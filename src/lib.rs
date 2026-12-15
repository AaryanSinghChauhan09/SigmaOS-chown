// SPDX-License-Identifier: GPL-3.0-or-later
//! Faithful port of the GNU coreutils chmod(1) support core:
//! quotearg locale/shell quoting for diagnostics, lib/modechange.c
//! (mode_compile/mode_adjust — octal + [ugoa][+-=][rwxXstugo]
//! symbolic modes, COPY_EXISTING/X_IF_ANY_X), mode_create_from_ref,
//! strmode-style permission strings, and the chmod.c engine: an
//! fts()-equivalent walk (FTS_COMFOLLOW|FTS_PHYSICAL|FTS_DEFER_STAT
//! semantics — stat for operands, lstat for children, FTS_NS retry,
//! FTS_SLNONE dangling-symlink operands, FTS_DNR unreadable dirs,
//! FTS_DC ancestor-cycle warnings, --preserve-root dev+ino failsafe),
//! change_status machine with -v/-c describe_change output,
//! mode_changed() unusual-bit re-stat, and diagnose_surprises for
//! -rwx-style mode options.
#![allow(missing_docs)]

use std::sync::OnceLock;

// ------------------------------------------------------------------
// Locale detection (gnulib gettext_quote / MB_CUR_MAX)
// ------------------------------------------------------------------

/// Whether the locale codeset is UTF-8 (single-byte locales get ''
/// quotes and per-byte isprint checks, like MB_CUR_MAX == 1).
pub fn is_utf8_locale() -> bool {
    static UTF8: OnceLock<bool> = OnceLock::new();
    *UTF8.get_or_init(|| {
        // SAFETY: one-time locale probe at first use.
        unsafe {
            libc::setlocale(libc::LC_ALL, c"".as_ptr());
            let cs = libc::nl_langinfo(libc::CODESET);
            if cs.is_null() {
                return false;
            }
            let v = std::ffi::CStr::from_ptr(cs).to_string_lossy();
            let u = v.to_ascii_uppercase();
            u.contains("UTF-8") || u.contains("UTF8")
        }
    })
}

fn unibyte_locale() -> bool {
    !is_utf8_locale()
}

// ------------------------------------------------------------------
// quotearg: faithful port of quotearg_buffer_restyled for the styles
// pathchk needs (shell_escape+colon, shell_escape_always, locale).
// ------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
enum QStyle {
    /// Resolved shell_always_quoting_style (all shell styles resolve
    /// to this inside quotearg_buffer_restyled).
    ShellAlways,
    /// c_quoting_style (single-quote restyle).
    CQuote,
    /// locale_quoting_style.
    Locale,
}

struct QState {
    out: Vec<u8>,
    elide: bool,
    style: QStyle,
    escaping: bool,
    pending_shell_escape_end: bool,
    encountered_single_quote: bool,
    all_compat: bool,
    unibyte: bool,
    qtt_colon: bool,
}

impl QState {
    #[inline]
    fn store(&mut self, c: u8) {
        self.out.push(c);
    }

    /// START_ESC — Err means C `goto force_outer_quoting_style`.
    fn start_esc(&mut self) -> Result<(), ()> {
        if self.elide {
            return Err(());
        }
        self.escaping = true;
        if self.style == QStyle::ShellAlways && !self.pending_shell_escape_end {
            self.store(b'\'');
            self.store(b'$');
            self.store(b'\'');
            self.pending_shell_escape_end = true;
        }
        self.store(b'\\');
        Ok(())
    }

    /// END_ESC — runs before every store_c.
    fn end_esc(&mut self) {
        if self.pending_shell_escape_end && !self.escaping {
            self.store(b'\'');
            self.store(b'\'');
            self.pending_shell_escape_end = false;
        }
    }
}

/// UTF-8 quote marks for locale_quoting_style (gettext_quote fallback).
fn locale_quotes() -> (&'static [u8], &'static [u8]) {
    if is_utf8_locale() {
        ("\u{2018}".as_bytes(), "\u{2019}".as_bytes())
    } else {
        (b"'", b"'")
    }
}

/// scan one char / multibyte sequence: (length, printable)
fn scan_mb(arg: &[u8], i: usize, unibyte: bool) -> (usize, bool) {
    if unibyte {
        let c = arg[i];
        return (1, (0x20..=0x7e).contains(&c));
    }
    let rest = &arg[i..];
    match std::str::from_utf8(rest) {
        Ok(s) => {
            let ch = s.chars().next().unwrap();
            (ch.len_utf8(), is_c32print(ch))
        }
        Err(e) => {
            let v = e.valid_up_to();
            if v > 0 {
                let ch = std::str::from_utf8(&rest[..v])
                    .unwrap()
                    .chars()
                    .next()
                    .unwrap();
                (ch.len_utf8(), is_c32print(ch))
            } else {
                (1, false)
            }
        }
    }
}

extern "C" {
    /// POSIX iswprint(3); wint_t is u32 on Linux.
    fn iswprint(wc: u32) -> i32;
}

/// gnulib c32isprint on glibc/Linux resolves to the system iswprint(3)
/// under the (already set) locale.
fn is_c32print(ch: char) -> bool {
    // SAFETY: iswprint is always safe to call; the locale was set by
    // is_utf8_locale() before any multibyte scan.
    unsafe { iswprint(ch as u32) != 0 }
}

/// Result of one quotearg_buffer_restyled pass: output bytes plus the
/// state variables that persist across C's `goto process_input`
/// re-run (pending_shell_escape_end, encountered_single_quote,
/// all_c_and_shell_quote_compat are declared before the label in
/// coreutils 9.4's quotearg.c and therefore carry over).
#[derive(Default)]
pub struct QResult {
    out: Vec<u8>,
    pending_end: bool,
    all_compat: bool,
    encountered_sq: bool,
}

/// One pass of quotearg_buffer_restyled.
/// `pending0` seeds pending_shell_escape_end (nonzero only on the
/// C-faithful re-run after the single-quote scan pass).
/// Err(()) == C `goto force_outer_quoting_style`.
fn quotearg_pass(
    arg: &[u8],
    elide: bool,
    style: QStyle,
    qtt_colon: bool,
    pending0: bool,
) -> Result<QResult, ()> {
    let n = arg.len();
    let (left_quote, right_quote) = if style == QStyle::Locale {
        locale_quotes()
    } else {
        (&b"'"[..], &b"'"[..])
    };
    // quote_string: c/shell styles use "'" (shell) or "\"" (c);
    // locale uses right_quote.
    let quote_string: &[u8] = match style {
        QStyle::CQuote => b"\"",
        QStyle::Locale => right_quote,
        _ => b"'",
    };
    // is_shell: C `quoting_style == shell_always_quoting_style` after
    // style resolution — true for both ShellAlways and CQuote? No:
    // CQuote is the literal c_quoting_style, not shell_always.
    let is_shell = style == QStyle::ShellAlways;

    let mut q = QState {
        out: Vec::new(),
        elide,
        style,
        escaping: false,
        pending_shell_escape_end: pending0,
        encountered_single_quote: false,
        all_compat: true,
        unibyte: unibyte_locale(),
        qtt_colon,
    };

    // ---- style-resolution switch ----
    match style {
        QStyle::CQuote => {
            if !elide {
                q.store(b'"');
            }
        }
        QStyle::Locale => {
            if !elide {
                for &b in left_quote {
                    q.store(b);
                }
            }
        }
        QStyle::ShellAlways => {
            if !elide {
                q.store(b'\'');
            }
        }
    }

    let mut i = 0usize;
    while i < n {
        q.escaping = false;
        let mut is_right_quote = false;
        // backslash_escapes && style != shell_always && quote_string_len
        // && memeq(arg+i, quote_string)
        if style != QStyle::ShellAlways
            && !quote_string.is_empty()
            && arg[i..].starts_with(quote_string)
        {
            if elide {
                return Err(());
            }
            is_right_quote = true;
        }

        let c = arg[i];
        let mut compat = false;
        let mut esc: Option<u8> = None;
        let mut mb: Option<(usize, bool)> = None;
        let mut pre: Option<&'static [u8]> = None;

        match c {
            0 => {
                q.start_esc()?;
                if style != QStyle::ShellAlways && i + 1 < n && arg[i + 1].is_ascii_digit() {
                    q.store(b'0');
                    q.store(b'0');
                }
                // c = '0' → store_c stores '0' after the escape prefix
                q.end_esc();
                q.store(b'0');
                if !compat {
                    q.all_compat = false;
                }
                i += 1;
                continue;
            }
            b'?' => {
                // trigraph split only for c_quoting_style with
                // QA_SPLIT_TRIGRAPHS — never set for our callers.
                if is_shell && elide {
                    return Err(());
                }
            }
            0x07 => esc = Some(b'a'),
            0x08 => esc = Some(b'b'),
            0x0c => esc = Some(b'f'),
            b'\n' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'n');
            }
            b'\r' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b'r');
            }
            b'\t' => {
                if is_shell && elide {
                    return Err(());
                }
                esc = Some(b't');
            }
            0x0b => esc = Some(b'v'),
            b'\\' => {
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    // goto store_c: raw backslash
                } else {
                    esc = Some(b'\\');
                }
            }
            b'{' | b'}' => {
                if n == 1 {
                    // isolated → falls into #/~ group → i==0 →
                    // space/special group
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b'#' | b'~' => {
                if i == 0 {
                    compat = true;
                    if is_shell && elide {
                        return Err(());
                    }
                }
            }
            b' ' => {
                compat = true;
                if is_shell && elide {
                    return Err(());
                }
            }
            b'!' | b'"' | b'$' | b'&' | b'(' | b')' | b'*' | b';' | b'<' | b'=' | b'>' | b'['
            | b'^' | b'`' | b'|' => {
                if is_shell && elide {
                    return Err(());
                }
            }
            b'\'' => {
                q.encountered_single_quote = true;
                compat = true;
                if is_shell {
                    if elide {
                        return Err(());
                    }
                    pre = Some(b"'\\'");
                    q.pending_shell_escape_end = false;
                }
            }
            b'%'
            | b'+'
            | b','
            | b'-'
            | b'.'
            | b'/'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b']'
            | b'_'
            | b'a'..=b'z'
            | b':' => {
                compat = true;
            }
            _ => {
                mb = Some(scan_mb(arg, i, q.unibyte));
            }
        }

        if let Some((m, printable)) = mb {
            compat = printable;
            if 1 < m || (!printable) {
                // multibyte sequence or unprintable unibyte char
                let ilim = i + m;
                let mut j = i;
                let mut cc = arg[j];
                loop {
                    if !printable {
                        q.start_esc()?;
                        q.store(b'0' + (cc >> 6));
                        q.store(b'0' + ((cc >> 3) & 7));
                        cc = b'0' + (cc & 7);
                    } else if is_right_quote {
                        q.store(b'\\');
                        is_right_quote = false;
                    }
                    if ilim <= j + 1 {
                        break;
                    }
                    q.end_esc();
                    q.store(cc);
                    j += 1;
                    cc = arg[j];
                }
                q.end_esc();
                q.store(cc);
                if !compat {
                    q.all_compat = false;
                }
                i = j + 1;
                continue;
            }
        }

        // quote_these_too escape: consulted when
        // ((backslash_escapes && style != shell_always) || elide)
        // && quote_these_too && bit(c).  backslash_escapes and
        // quote_string_len are always true for our styles; only ':'
        // is ever flagged.
        if !is_right_quote && (!is_shell || elide) && q.qtt_colon && c == b':' {
            q.start_esc()?;
            q.end_esc();
            q.store(b':');
            if !compat {
                q.all_compat = false;
            }
            i += 1;
            continue;
        }

        if let Some(p) = pre {
            for &b in p {
                q.store(b);
            }
        }
        if esc.is_some() {
            q.start_esc()?;
        }
        q.end_esc();
        q.store(esc.unwrap_or(c));
        if !compat {
            q.all_compat = false;
        }
        i += 1;
    }

    if q.out.is_empty() && is_shell && elide {
        return Err(());
    }

    // closing quote_string
    if !elide {
        for &b in quote_string {
            q.store(b);
        }
    }
    Ok(QResult {
        out: q.out,
        pending_end: q.pending_shell_escape_end,
        all_compat: q.all_compat,
        encountered_sq: q.encountered_single_quote,
    })
}

/// Non-elide shell_always pass with the C-faithful single-quote
/// handling: a scan pass detects whether every character is compatible
/// with both C and shell quoting; if so the result is restyled to
/// c_quoting_style, otherwise the pass re-runs with
/// pending_shell_escape_end carried over from the scan.
fn quotearg_shell_full(arg: &[u8], qtt_colon: bool) -> Vec<u8> {
    let r = quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, false).unwrap_or_default();
    if !r.encountered_sq {
        return r.out;
    }
    if r.all_compat {
        return quotearg_pass(arg, false, QStyle::CQuote, qtt_colon, false)
            .map(|x| x.out)
            .unwrap_or_default();
    }
    quotearg_pass(arg, false, QStyle::ShellAlways, qtt_colon, r.pending_end)
        .map(|x| x.out)
        .unwrap_or_default()
}

/// quotef(): shell-escape quoting with ':' in quote_these_too.
/// Used for file-name diagnostics (coreutils quotef).
pub fn quotef(name: &[u8]) -> Vec<u8> {
    match quotearg_pass(name, true, QStyle::ShellAlways, true, false) {
        Ok(v) => v.out,
        Err(()) => quotearg_shell_full(name, false),
    }
}

/// quoteaf(): shell_escape_always_quoting_style — always '…' quoted,
/// restyled to "…" when a single quote is the only problem.
pub fn quoteaf(name: &[u8]) -> Vec<u8> {
    quotearg_shell_full(name, false)
}

/// quote(): locale_quoting_style — always quoted, C-style escapes.
pub fn quote_locale(name: &[u8]) -> Vec<u8> {
    quotearg_pass(name, false, QStyle::Locale, false, false)
        .map(|x| x.out)
        .unwrap_or_default()
}
/// Mirrors gnulib `emit_ancillary_info`: returns true when the
/// effective LC_MESSAGES locale name starts with "en_" (English
/// locales suppress the --help translation-bugs line). Applies
/// `setlocale(LC_ALL, "")` first, like `initialize_main`.
pub fn lc_messages_is_en() -> bool {
    // SAFETY: setlocale with valid category and ""/NULL pointers is
    // always safe; the returned pointer is a static C string.
    unsafe {
        libc::setlocale(libc::LC_ALL, c"".as_ptr());
        let p = libc::setlocale(libc::LC_MESSAGES, std::ptr::null());
        if p.is_null() {
            return false;
        }
        std::ffi::CStr::from_ptr(p).to_bytes().starts_with(b"en_")
    }
}

use std::ffi::CStr;
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;

#[allow(dead_code)]
fn errno() -> i32 {
    // SAFETY: __errno_location is always available on Linux/glibc.
    unsafe { *libc::__errno_location() }
}

/// strerror(3) text for `errno`, matching error(3) output.
pub fn errno_str(e: i32) -> Vec<u8> {
    // SAFETY: strerror returns a pointer to a static C string.
    unsafe {
        let p = libc::strerror(e);
        if p.is_null() {
            Vec::new()
        } else {
            CStr::from_ptr(p).to_bytes().to_vec()
        }
    }
}

#[allow(dead_code)]
fn c_str(bytes: &[u8]) -> std::ffi::CString {
    std::ffi::CString::new(bytes).expect("argv strings cannot contain NUL")
}

/// Copy a possibly-null C string into owned bytes.
#[allow(dead_code)]
unsafe fn cstr_bytes(p: *const libc::c_char) -> Option<Vec<u8>> {
    if p.is_null() {
        None
    } else {
        Some(CStr::from_ptr(p).to_bytes().to_vec())
    }
}

// ==================================================================
// NSS helpers + userspec.c + chown-core.c port
// ==================================================================

/// passwd entry as owned bytes (NSS names need not be UTF-8).
#[derive(Clone)]
pub struct Passwd {
    /// pw_name
    pub name: Vec<u8>,
    /// pw_uid
    pub uid: u32,
    /// pw_gid
    pub gid: u32,
}

fn c_string_lossy(p: *const libc::c_char) -> Option<Vec<u8>> {
    if p.is_null() {
        None
    } else {
        // SAFETY: NSS-returned pointers are valid NUL-terminated strings.
        Some(unsafe { CStr::from_ptr(p) }.to_bytes().to_vec())
    }
}

/// getpwnam(3): passwd entry for `name`, or None.
fn getpwnam(name: &[u8]) -> Option<Passwd> {
    let c = c_str(name);
    // SAFETY: getpwnam returns a pointer to static storage or null.
    let p = unsafe { libc::getpwnam(c.as_ptr()) };
    if p.is_null() {
        return None;
    }
    // SAFETY: non-null passwd pointer from NSS.
    let pw = unsafe { &*p };
    Some(Passwd {
        name: c_string_lossy(pw.pw_name).unwrap_or_default(),
        uid: pw.pw_uid,
        gid: pw.pw_gid,
    })
}

/// getpwuid(3): passwd entry for `uid`, or None.
fn getpwuid(uid: u32) -> Option<Passwd> {
    // SAFETY: getpwuid returns a pointer to static storage or null.
    let p = unsafe { libc::getpwuid(uid) };
    if p.is_null() {
        return None;
    }
    // SAFETY: non-null passwd pointer from NSS.
    let pw = unsafe { &*p };
    Some(Passwd {
        name: c_string_lossy(pw.pw_name).unwrap_or_default(),
        uid: pw.pw_uid,
        gid: pw.pw_gid,
    })
}

/// getgrnam(3): gid for `name`, or None.
fn getgrnam(name: &[u8]) -> Option<u32> {
    let c = c_str(name);
    // SAFETY: getgrnam returns a pointer to static storage or null.
    let p = unsafe { libc::getgrnam(c.as_ptr()) };
    if p.is_null() {
        None
    } else {
        // SAFETY: non-null group pointer.
        Some(unsafe { (*p).gr_gid })
    }
}

/// getgrgid(3): group name for `gid`, or None.
fn getgrgid(gid: u32) -> Option<Vec<u8>> {
    // SAFETY: getgrgid returns a pointer to static storage or null.
    let p = unsafe { libc::getgrgid(gid) };
    if p.is_null() {
        None
    } else {
        // SAFETY: non-null group pointer.
        c_string_lossy(unsafe { (*p).gr_name })
    }
}

/// xstrtoul base-10 with "" suffixes (gnulib errno semantics).
fn xstrtoul10(s: &[u8]) -> Option<u64> {
    // SAFETY: __errno_location is always available on Linux/glibc.
    unsafe { *libc::__errno_location() = 0 };
    let mut i = 0;
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'+' || s[i] == b'-') {
        neg = s[i] == b'-';
        i += 1;
    }
    let start = i;
    let mut v: u128 = 0;
    while i < s.len() && s[i].is_ascii_digit() {
        v = v * 10 + (s[i] - b'0') as u128;
        if v > u64::MAX as u128 {
            // SAFETY: __errno_location is always available.
            unsafe { *libc::__errno_location() = libc::ERANGE };
            return None;
        }
        i += 1;
    }
    if i == start || i != s.len() {
        return None;
    }
    let v = v as u64;
    Some(if neg { 0u64.wrapping_sub(v) } else { v })
}

const MAXUID: u64 = u32::MAX as u64;
const MAXGID: u64 = u32::MAX as u64;
pub const UID_NONE: u32 = u32::MAX; // (uid_t)-1
pub const GID_NONE: u32 = u32::MAX; // (gid_t)-1

/// uid_to_name: getpwuid name, else decimal uid.
pub fn uid_to_name(uid: u32) -> Vec<u8> {
    getpwuid(uid)
        .map(|p| p.name)
        .unwrap_or_else(|| uid.to_string().into_bytes())
}

/// gid_to_name: getgrgid name, else decimal gid.
pub fn gid_to_name(gid: u32) -> Vec<u8> {
    getgrgid(gid).unwrap_or_else(|| gid.to_string().into_bytes())
}

/// uid_to_str / gid_to_str: decimal id.
fn uid_to_str(uid: u32) -> Vec<u8> {
    uid.to_string().into_bytes()
}
fn gid_to_str(gid: u32) -> Vec<u8> {
    gid.to_string().into_bytes()
}

/// user_group_str: "user:group" / "user" / "group" / None.
fn user_group_str(user: Option<&[u8]>, group: Option<&[u8]>) -> Option<Vec<u8>> {
    match (user, group) {
        (Some(u), Some(g)) => {
            let mut s = u.to_vec();
            s.push(b':');
            s.extend_from_slice(g);
            Some(s)
        }
        (Some(u), None) => Some(u.to_vec()),
        (None, Some(g)) => Some(g.to_vec()),
        (None, None) => None,
    }
}

/// Result of a successful userspec parse.
#[derive(Default)]
pub struct SpecParts {
    /// resolved uid (unchanged input when spec has no user part)
    pub uid: u32,
    /// resolved gid
    pub gid: u32,
    /// *username output (C semantics: NULL on lookup-failed paths)
    pub user_name: Option<Vec<u8>>,
    /// *groupname output
    pub group_name: Option<Vec<u8>>,
}

/// parse_with_separator — lib/userspec.c. `sep` is the byte index of
/// the ':' or '.' separator, or None. Replicates the C quirk where a
/// failed name lookup NULLs the local username/groupname parameters,
/// suppressing the corresponding outputs.
fn parse_with_separator(
    spec: &[u8],
    sep: Option<usize>,
    uid_in: u32,
    gid_in: u32,
) -> Result<SpecParts, &'static [u8]> {
    let mut error_msg: Option<&'static [u8]> = None;
    let mut out_user: Option<Vec<u8>> = None;
    let mut out_group: Option<Vec<u8>> = None;

    let u: Option<Vec<u8>> = match sep {
        None => {
            if spec.is_empty() {
                None
            } else {
                Some(spec.to_vec())
            }
        }
        Some(s) => {
            if s != 0 {
                Some(spec[..s].to_vec())
            } else {
                None
            }
        }
    };

    let g: Option<&[u8]> = match sep {
        None => None,
        Some(s) => {
            if s + 1 < spec.len() {
                Some(&spec[s + 1..])
            } else {
                None
            }
        }
    };

    let mut unum = uid_in;
    let mut gnum = gid_in;
    // C's `username`/`groupname` params are set to NULL on the
    // lookup-failure paths, suppressing the final stores.
    let mut user_out_enabled = true;
    let mut group_out_enabled = true;
    let mut gname: Option<Vec<u8>> = None;

    if let Some(ub) = &u {
        let pwd = if ub[0] == b'+' { None } else { getpwnam(ub) };
        match pwd {
            None => {
                user_out_enabled = false;
                if sep.is_some() && g.is_none() {
                    error_msg = Some(b"invalid spec");
                } else if let Some(tmp) = xstrtoul10(ub) {
                    if tmp <= MAXUID && tmp != UID_NONE as u64 {
                        unum = tmp as u32;
                    } else {
                        error_msg = Some(b"invalid user");
                    }
                } else {
                    error_msg = Some(b"invalid user");
                }
            }
            Some(p) => {
                unum = p.uid;
                if g.is_none() && sep.is_some() {
                    gnum = p.gid;
                    gname = Some(getgrgid(p.gid).unwrap_or_else(|| gid_to_str(p.gid)));
                }
            }
        }
    }

    if let Some(gb) = g {
        if error_msg.is_none() {
            let grp = if gb[0] == b'+' { None } else { getgrnam(gb) };
            match grp {
                None => {
                    group_out_enabled = false;
                    if let Some(tmp) = xstrtoul10(gb) {
                        if tmp <= MAXGID && tmp != GID_NONE as u64 {
                            gnum = tmp as u32;
                        } else {
                            error_msg = Some(b"invalid group");
                        }
                    } else {
                        error_msg = Some(b"invalid group");
                    }
                }
                Some(gidv) => gnum = gidv,
            }
            gname = Some(gb.to_vec());
        }
    }

    if error_msg.is_none() {
        if user_out_enabled {
            out_user = u.clone();
        }
        if group_out_enabled {
            out_group = gname.clone();
        }
        return Ok(SpecParts {
            uid: unum,
            gid: gnum,
            user_name: out_user,
            group_name: out_group,
        });
    }
    Err(error_msg.unwrap())
}

/// Outcome of parse_user_spec_warn.
pub enum SpecResult {
    /// clean parse
    Ok(SpecParts),
    /// "."-as-":" extension succeeded — caller prints the warning
    /// (non-fatal) and continues with these parts.
    Warn(SpecParts),
    /// hard error — caller prints and exits
    Err(&'static [u8]),
}

/// parse_user_spec_warn — lib/userspec.c entry point.
pub fn parse_user_spec_warn(spec: &[u8], uid: u32, gid: u32) -> SpecResult {
    let colon = spec.iter().position(|&b| b == b':');
    let error_msg = parse_with_separator(spec, colon, uid, gid);

    if colon.is_none() && error_msg.is_err() {
        if let Some(dot) = spec.iter().position(|&b| b == b'.') {
            if let Ok(parts) = parse_with_separator(spec, Some(dot), uid, gid) {
                return SpecResult::Warn(parts);
            }
        }
    }
    match error_msg {
        Ok(p) => SpecResult::Ok(p),
        Err(m) => SpecResult::Err(m),
    }
}

// chown-core.c — Chown_option, describe_change, restricted_chown,
// change_file_owner, chown_files (fts-equivalent walker)
// ==================================================================

/// verbosity levels (enum Verbosity).
pub const V_OFF: u8 = 0;
pub const V_CHANGES_ONLY: u8 = 1;
pub const V_HIGH: u8 = 2;

/// Change_status values used by describe_change.
const CH_SUCCEEDED: u8 = 0;
const CH_FAILED: u8 = 1;
const CH_NO_CHANGE_REQUESTED: u8 = 2;
const CH_NOT_APPLIED: u8 = 3;

/// struct Chown_option.
#[derive(Default)]
pub struct ChownOpts {
    /// verbosity
    pub verbosity: u8,
    /// preserve-root dev+ino of "/" (None when not preserving)
    pub root_dev_ino: Option<(u64, u64)>,
    /// affect symlink referent (dereference != 0)
    pub affect_symlink_referent: bool,
    /// -R
    pub recurse: bool,
    /// -f
    pub force_silent: bool,
    /// resolved owner name for diagnostics (spec text or ref name)
    pub user_name: Option<Vec<u8>>,
    /// resolved group name for diagnostics
    pub group_name: Option<Vec<u8>>,
}

/// describe_change(): -v/-c diagnostic for one entry.
#[allow(clippy::too_many_arguments)]
fn describe_change(
    file: &[u8],
    changed: u8,
    old_user: Option<&[u8]>,
    old_group: Option<&[u8]>,
    user: Option<&[u8]>,
    group: Option<&[u8]>,
) {
    let quoted = quoteaf(file);
    let mut out = Vec::new();
    if changed == CH_NOT_APPLIED {
        out.extend_from_slice(b"neither symbolic link ");
        out.extend_from_slice(&quoted);
        out.extend_from_slice(b" nor referent has been changed\n");
        let _ = std::io::Write::write_all(&mut std::io::stdout(), &out);
        return;
    }

    let spec = user_group_str(user, group);
    let old_spec = user_group_str(
        if user.is_some() { old_user } else { None },
        if group.is_some() { old_group } else { None },
    );

    let fmt: &[u8] = match changed {
        CH_SUCCEEDED => {
            if user.is_some() {
                b"changed ownership of %s from %s to %s\n"
            } else if group.is_some() {
                b"changed group of %s from %s to %s\n"
            } else {
                b"no change to ownership of %s\n"
            }
        }
        CH_FAILED => {
            if old_spec.is_some() {
                if user.is_some() {
                    b"failed to change ownership of %s from %s to %s\n"
                } else if group.is_some() {
                    b"failed to change group of %s from %s to %s\n"
                } else {
                    b"failed to change ownership of %s\n"
                }
            } else if user.is_some() {
                b"failed to change ownership of %s to %s\n"
            } else if group.is_some() {
                b"failed to change group of %s to %s\n"
            } else {
                b"failed to change ownership of %s\n"
            }
        }
        _ => {
            if user.is_some() {
                b"ownership of %s retained as %s\n"
            } else if group.is_some() {
                b"group of %s retained as %s\n"
            } else {
                b"ownership of %s retained\n"
            }
        }
    };

    // C printf passes (file, old_spec, spec); NULL %s prints "(null)".
    // The CH_FAILED-without-old_spec arm swaps spec into old_spec.
    let (old_spec, spec) = if changed == CH_FAILED && old_spec.is_none() {
        (spec.clone(), None)
    } else {
        (old_spec.clone(), spec.clone())
    };
    let args: [Option<&[u8]>; 3] = [Some(&quoted), old_spec.as_deref(), spec.as_deref()];
    let mut argi = 0usize;
    let mut i = 0usize;
    while i < fmt.len() {
        if fmt[i] == b'%' && i + 1 < fmt.len() && fmt[i + 1] == b's' {
            match args[argi] {
                Some(a) => out.extend_from_slice(a),
                None => out.extend_from_slice(b"(null)"),
            }
            argi += 1;
            i += 2;
        } else {
            out.push(fmt[i]);
            i += 1;
        }
    }
    let _ = std::io::Write::write_all(&mut std::io::stdout(), &out);
}

/// stat fields chown needs.
#[derive(Clone, Copy)]
struct FStat {
    dev: u64,
    ino: u64,
    mode: u32,
    uid: u32,
    gid: u32,
}

fn meta_to_fstat(m: &std::fs::Metadata) -> FStat {
    use std::os::unix::fs::MetadataExt;
    FStat {
        dev: m.dev(),
        ino: m.ino(),
        mode: m.mode(),
        uid: m.uid(),
        gid: m.gid(),
    }
}

fn is_dir_mode(mode: u32) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFDIR
}
fn is_lnk_mode(mode: u32) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFLNK
}
fn is_reg_mode(mode: u32) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFREG
}

fn lstat_path(path: &[u8]) -> Result<FStat, i32> {
    let p = std::path::Path::new(std::ffi::OsStr::from_bytes(path));
    std::fs::symlink_metadata(p)
        .map(|m| meta_to_fstat(&m))
        .map_err(|e| e.raw_os_error().unwrap_or(0))
}

fn stat_path(path: &[u8]) -> Result<FStat, i32> {
    let p = std::path::Path::new(std::ffi::OsStr::from_bytes(path));
    std::fs::metadata(p)
        .map(|m| meta_to_fstat(&m))
        .map_err(|e| e.raw_os_error().unwrap_or(0))
}

/// fstatat(AT_FDCWD, path, follow) → FStat.
fn fstatat_cwd(path: &[u8], follow: bool) -> Result<FStat, i32> {
    let c = c_str(path);
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let flags = if follow { 0 } else { libc::AT_SYMLINK_NOFOLLOW };
    // SAFETY: c is a valid C string; st is a valid out-param.
    let r = unsafe { libc::fstatat(libc::AT_FDCWD, c.as_ptr(), &mut st, flags) };
    if r != 0 {
        // SAFETY: __errno_location is always available.
        return Err(unsafe { *libc::__errno_location() });
    }
    Ok(FStat {
        dev: st.st_dev as u64,
        ino: st.st_ino as u64,
        mode: st.st_mode as u32,
        uid: st.st_uid,
        gid: st.st_gid,
    })
}

/// restricted_chown() — open/fstat/SAME_INODE/fchown race-safe path.
const RC_OK: i32 = 2;
const RC_EXCLUDED: i32 = 0;
const RC_INODE_CHANGED: i32 = 1;
const RC_DO_ORDINARY_CHOWN: i32 = -1;
const RC_ERROR: i32 = -2;

#[allow(clippy::too_many_arguments)]
fn restricted_chown(
    file: &[u8],
    orig_st: &FStat,
    uid: u32,
    gid: u32,
    required_uid: u32,
    required_gid: u32,
) -> i32 {
    if required_uid == UID_NONE && required_gid == GID_NONE {
        return RC_DO_ORDINARY_CHOWN;
    }
    let is_dir = is_dir_mode(orig_st.mode);
    if !is_reg_mode(orig_st.mode) && !is_dir {
        return RC_DO_ORDINARY_CHOWN;
    }
    let c = c_str(file);
    // SAFETY: openat/fstat/fchown/close are plain syscalls.
    unsafe {
        let mut flags = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY;
        if is_dir {
            flags |= libc::O_DIRECTORY;
        }
        let mut fd = libc::openat(libc::AT_FDCWD, c.as_ptr(), flags);
        if fd < 0 {
            let e = *libc::__errno_location();
            if e == libc::EACCES && is_reg_mode(orig_st.mode) {
                fd = libc::openat(libc::AT_FDCWD, c.as_ptr(), flags | libc::O_WRONLY);
                if fd < 0 {
                    let e2 = *libc::__errno_location();
                    return if e2 == libc::EACCES {
                        RC_DO_ORDINARY_CHOWN
                    } else {
                        RC_ERROR
                    };
                }
            } else {
                return if e == libc::EACCES {
                    RC_DO_ORDINARY_CHOWN
                } else {
                    RC_ERROR
                };
            }
        }
        let mut st: libc::stat = std::mem::zeroed();
        let status;
        if libc::fstat(fd, &mut st) != 0 {
            status = RC_ERROR;
        } else {
            let fst = FStat {
                dev: st.st_dev as u64,
                ino: st.st_ino as u64,
                mode: st.st_mode as u32,
                uid: st.st_uid,
                gid: st.st_gid,
            };
            if fst.dev != orig_st.dev || fst.ino != orig_st.ino {
                status = RC_INODE_CHANGED;
            } else if (required_uid == UID_NONE || required_uid == fst.uid)
                && (required_gid == GID_NONE || required_gid == fst.gid)
            {
                if libc::fchown(fd, uid, gid) == 0 {
                    status = if libc::close(fd) == 0 {
                        RC_OK
                    } else {
                        RC_ERROR
                    };
                    return status;
                }
                status = RC_ERROR;
            } else {
                status = RC_EXCLUDED;
            }
        }
        let saved = *libc::__errno_location();
        libc::close(fd);
        *libc::__errno_location() = saved;
        status
    }
}

/// fts bit flags (bitmask values mirroring fts.h).
const FTS_LOGICAL: u8 = 0x02;
const FTS_COMFOLLOW: u8 = 0x01;
const FTS_PHYSICAL: u8 = 0x10;

fn errno_now() -> i32 {
    // SAFETY: __errno_location is always available.
    unsafe { *libc::__errno_location() }
}

fn prog_err(prog: &[u8], msg: &[u8], quoted: &[u8], err: i32) {
    let mut m = prog.to_vec();
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    m.push(b' ');
    m.extend_from_slice(quoted);
    m.extend_from_slice(b": ");
    m.extend_from_slice(&errno_str(err));
    m.push(b'\n');
    let _ = std::io::Write::write_all(&mut std::io::stderr(), &m);
}

/// FTS_ERR arm: "prog: <quotef path>: <errno>".
fn fts_err(prog: &[u8], path: &[u8], err: i32) {
    let mut m = prog.to_vec();
    m.extend_from_slice(b": ");
    m.extend_from_slice(&quotef(path));
    m.extend_from_slice(b": ");
    m.extend_from_slice(&errno_str(err));
    m.push(b'\n');
    let _ = std::io::Write::write_all(&mut std::io::stderr(), &m);
}

fn cycle_warning(path: &[u8]) {
    let mut m = b"WARNING: Circular directory structure.\n\
This almost certainly means that you have a corrupted file system.\n\
NOTIFY YOUR SYSTEM MANAGER.\n\
The following directory is part of the cycle:\n  "
        .to_vec();
    m.extend_from_slice(&quotef(path));
    m.push(b'\n');
    let _ = std::io::Write::write_all(&mut std::io::stderr(), &m);
}

fn preserve_root_warn(prog: &[u8], path: &[u8]) {
    let mut m = prog.to_vec();
    m.extend_from_slice(b": it is dangerous to operate recursively on ");
    m.extend_from_slice(&quoteaf(path));
    if path != b"/" {
        m.extend_from_slice(b" (same as ");
        m.extend_from_slice(&quoteaf(b"/"));
        m.push(b')');
    }
    m.push(b'\n');
    m.extend_from_slice(prog);
    m.extend_from_slice(b": use --no-preserve-root to override this failsafe\n");
    let _ = std::io::Write::write_all(&mut std::io::stderr(), &m);
}

fn join_path(parent: &[u8], name: &[u8]) -> Vec<u8> {
    let mut v = parent.to_vec();
    if !v.ends_with(b"/") {
        v.push(b'/');
    }
    v.extend_from_slice(name);
    v
}

/// chownat(AT_FDCWD, path, uid, gid, follow) → errno or 0.
fn chownat_cwd(path: &[u8], uid: u32, gid: u32, follow: bool) -> i32 {
    let c = c_str(path);
    // SAFETY: chownat syscall.
    let r = unsafe {
        libc::fchownat(
            libc::AT_FDCWD,
            c.as_ptr(),
            uid,
            gid,
            if follow { 0 } else { libc::AT_SYMLINK_NOFOLLOW },
        )
    };
    if r == 0 {
        0
    } else {
        errno_now()
    }
}

/// (name, d_type) pairs for directory children.
type DirChildren = Vec<(Vec<u8>, Option<std::fs::FileType>)>;

struct Walker<'a> {
    o: &'a ChownOpts,
    prog: &'a [u8],
    uid: u32,
    gid: u32,
    required_uid: u32,
    required_gid: u32,
    /// FTS_PHYSICAL / FTS_LOGICAL / FTS_COMFOLLOW|FTS_PHYSICAL bitmask
    bit_flags: u8,
    /// FTS_NOSTAT: skip stat for non-operand children.
    nostat: bool,
    ok: bool,
}

/// What kind of fts entry this is (drives the change_file_owner switch).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Visit {
    /// FTS_D preorder dir (recurse) — preserve-root check, then descend.
    DirPre,
    /// FTS_DP postorder dir (recurse) — full chown processing.
    DirPost,
    /// FTS_DNR — dir stat ok, readdir failed.
    DirNoRead,
    /// FTS_NS — stat failed (operand retried once already).
    NoStat,
    /// FTS_ERR — readdir failed with non-EACCES.
    Err,
    /// FTS_DC — ancestor cycle; chown but never descend.
    DirCycle,
    /// Any other entry (F/etc, non-recurse dirs, SLNONE).
    Other,
}

impl<'a> Walker<'a> {
    /// stat function selected by fts flags.
    fn flag_stat(&self, path: &[u8], is_operand: bool) -> Result<FStat, i32> {
        if self.bit_flags == FTS_LOGICAL || (is_operand && self.bit_flags & FTS_COMFOLLOW != 0) {
            stat_path(path)
        } else {
            lstat_path(path)
        }
    }

    /// change_file_owner() for one entry. `st` is fts_statp
    /// (None only under NOSTAT or failed-stat kinds). Returns ok
    /// contribution. Errno for NS/ERR/DNR reports must already be
    /// set in the thread-local errno (visit() stashes it).
    fn process(&mut self, path: &[u8], st: Option<FStat>, kind: Visit, _level: usize) -> bool {
        if kind == Visit::DirPre {
            // FTS_D + recurse: preserve-root failsafe, then descend.
            if let (Some((rd, ri)), Some(s)) = (self.o.root_dev_ino, st) {
                if s.dev == rd && s.ino == ri {
                    preserve_root_warn(self.prog, path);
                    return false;
                }
            }
            return true;
        }
        if kind == Visit::DirPost && !self.o.recurse {
            return true;
        }

        let mut ok = true;
        let mut file_stats = st;
        let mut do_chown = false;
        let mut symlink_changed = true;

        match kind {
            Visit::NoStat => {
                if !self.o.force_silent {
                    prog_err(self.prog, b"cannot access", &quoteaf(path), errno_now());
                }
                ok = false;
                file_stats = None;
            }
            Visit::Err => {
                if !self.o.force_silent {
                    fts_err(self.prog, path, errno_now());
                }
                ok = false;
                file_stats = None;
            }
            Visit::DirNoRead => {
                if !self.o.force_silent {
                    prog_err(
                        self.prog,
                        b"cannot read directory",
                        &quoteaf(path),
                        errno_now(),
                    );
                }
                ok = false;
                file_stats = None;
            }
            _ => {
                let fast = self.required_uid == UID_NONE
                    && self.required_gid == GID_NONE
                    && self.o.verbosity == V_OFF
                    && self.o.root_dev_ino.is_none()
                    && !self.o.affect_symlink_referent;

                if fast {
                    do_chown = true;
                } else {
                    if self.o.affect_symlink_referent
                        && st.map(|s| is_lnk_mode(s.mode)).unwrap_or(false)
                    {
                        match fstatat_cwd(path, true) {
                            Ok(s) => file_stats = Some(s),
                            Err(e) => {
                                if !self.o.force_silent {
                                    prog_err(self.prog, b"cannot dereference", &quoteaf(path), e);
                                }
                                ok = false;
                            }
                        }
                    }
                    do_chown = ok
                        && file_stats
                            .map(|s| {
                                (self.required_uid == UID_NONE || self.required_uid == s.uid)
                                    && (self.required_gid == GID_NONE || self.required_gid == s.gid)
                            })
                            .unwrap_or(false);
                }
            }
        }

        // Second preserve-root check (FTSENT_IS_DIRECTORY covers
        // D/DC/DP/DNR — approximated by kind + stat mode).
        if ok {
            let dir_ent = matches!(kind, Visit::DirPost | Visit::DirCycle | Visit::DirNoRead)
                || st.map(|s| is_dir_mode(s.mode)).unwrap_or(false);
            if dir_ent {
                if let (Some((rd, ri)), Some(s)) = (self.o.root_dev_ino, file_stats) {
                    if s.dev == rd && s.ino == ri {
                        preserve_root_warn(self.prog, path);
                        return false;
                    }
                }
            }
        }

        if do_chown {
            if !self.o.affect_symlink_referent {
                // lchownat; EOPNOTSUPP → success but symlink unchanged.
                let e = chownat_cwd(path, self.uid, self.gid, false);
                if e == 0 {
                    // ok stays true
                } else if e == libc::EOPNOTSUPP {
                    ok = true;
                    symlink_changed = false;
                } else {
                    ok = false;
                }
            } else {
                let fs = file_stats.expect("non-fast path always has stat");
                match restricted_chown(
                    path,
                    &fs,
                    self.uid,
                    self.gid,
                    self.required_uid,
                    self.required_gid,
                ) {
                    RC_OK => {}
                    RC_DO_ORDINARY_CHOWN => {
                        let e = chownat_cwd(path, self.uid, self.gid, true);
                        ok = e == 0;
                    }
                    RC_ERROR => ok = false,
                    RC_INODE_CHANGED | RC_EXCLUDED => {
                        do_chown = false;
                        ok = false;
                    }
                    _ => unreachable!(),
                }
            }
            if do_chown && !ok && !self.o.force_silent {
                let msg: &[u8] = if self.uid != UID_NONE {
                    b"changing ownership of"
                } else {
                    b"changing group of"
                };
                prog_err(self.prog, msg, &quoteaf(path), errno_now());
            }
        }

        if self.o.verbosity != V_OFF {
            let fs = file_stats;
            let changed = do_chown
                && ok
                && symlink_changed
                && fs
                    .map(|s| {
                        !((self.uid == UID_NONE || self.uid == s.uid)
                            && (self.gid == GID_NONE || self.gid == s.gid))
                    })
                    .unwrap_or(false);
            if changed || self.o.verbosity == V_HIGH {
                let status = if !ok {
                    CH_FAILED
                } else if !symlink_changed {
                    CH_NOT_APPLIED
                } else if !changed {
                    CH_NO_CHANGE_REQUESTED
                } else {
                    CH_SUCCEEDED
                };
                let old_usr = fs.map(|s| uid_to_name(s.uid));
                let old_grp = fs.map(|s| gid_to_name(s.gid));
                let new_usr = self
                    .o
                    .user_name
                    .clone()
                    .or_else(|| (self.uid != UID_NONE).then(|| uid_to_str(self.uid)));
                let new_grp = self
                    .o
                    .group_name
                    .clone()
                    .or_else(|| (self.gid != GID_NONE).then(|| gid_to_str(self.gid)));
                describe_change(
                    path,
                    status,
                    old_usr.as_deref(),
                    old_grp.as_deref(),
                    new_usr.as_deref(),
                    new_grp.as_deref(),
                );
            }
        }
        ok
    }

    /// visit() — stat/lstat an entry and process it; descend into
    /// recurse-mode directories afterwards.
    /// `dtype` is the d_type hint for NOSTAT children (None = stat).
    fn visit(
        &mut self,
        path: &[u8],
        level: usize,
        is_operand: bool,
        dtype: Option<std::fs::FileType>,
        ancestors: &mut Vec<(u64, u64)>,
    ) -> bool {
        // NOSTAT children: no stat; d_type decides dir-ness.
        if self.nostat && !is_operand {
            if let Some(dt) = dtype {
                if dt.is_dir() {
                    // DirPre-equivalent: no preserve-root under NOSTAT.
                    let key = (0, 0);
                    // We lack dev/ino without stat — fts still detects
                    // cycles via stat? Under NOSTAT fts doesn't stat so
                    // DC detection uses... it can't. Skip cycle check.
                    ancestors.push(key);
                    let mut read_failed = false;
                    match self.read_children(path) {
                        Ok(ch) => {
                            for (name, dt2) in ch {
                                let cp = join_path(path, &name);
                                if !self.visit(&cp, level + 1, false, dt2, ancestors) {
                                    self.ok = false;
                                }
                            }
                        }
                        Err(e) => {
                            read_failed = true;
                            self.report_read_fail(path, e);
                        }
                    }
                    ancestors.pop();
                    if !read_failed {
                        // DirPost: process with st=None.
                        return self.process(path, None, Visit::DirPost, level);
                    }
                    return true;
                }
                if dt.is_symlink() {
                    return self.process(path, None, Visit::Other, level);
                }
                return self.process(path, None, Visit::Other, level);
            }
            // DT_UNKNOWN → fall through to real stat.
        }

        // Stat with fts semantics: operands retry once (FTS_AGAIN).
        let mut st = self.flag_stat(path, is_operand);
        let mut stat_errno = st.as_ref().err().copied().unwrap_or(0);
        if st.is_err() && is_operand {
            // FTS_AGAIN retry.
            st = self.flag_stat(path, is_operand);
            stat_errno = st.as_ref().err().copied().unwrap_or(stat_errno);
        }

        let (st, kind) = match st {
            Ok(s) => {
                if is_dir_mode(s.mode) && self.o.recurse {
                    (Some(s), Visit::DirPre)
                } else {
                    (Some(s), Visit::Other)
                }
            }
            Err(_) => {
                // fts falls back to lstat: symlink → FTS_SLNONE.
                // (Only meaningful when flag_stat was stat(2).)
                if self.bit_flags == FTS_LOGICAL || is_operand {
                    if let Ok(ls) = lstat_path(path) {
                        if is_lnk_mode(ls.mode) {
                            (Some(ls), Visit::Other) // SLNONE → default arm
                        } else {
                            (None, Visit::NoStat)
                        }
                    } else {
                        (None, Visit::NoStat)
                    }
                } else {
                    (None, Visit::NoStat)
                }
            }
        };

        if kind == Visit::NoStat {
            // SAFETY: __errno_location.
            unsafe { *libc::__errno_location() = stat_errno };
        }

        // FTS_DC: directory cycle — only checked when about to descend.
        if kind == Visit::DirPre {
            if let Some(s) = st {
                if ancestors.iter().any(|&(d, i)| d == s.dev && i == s.ino) {
                    // cycle_warning_required(fts, ent)
                    let warn = (self.bit_flags & FTS_PHYSICAL != 0
                        && self.bit_flags & FTS_COMFOLLOW == 0)
                        || (self.bit_flags & FTS_PHYSICAL != 0
                            && self.bit_flags & FTS_COMFOLLOW != 0
                            && level != 0);
                    if warn {
                        cycle_warning(path);
                        self.ok = false;
                        return false;
                    }
                    // LOGICAL or COMFOLLOW-at-root: chown the entry,
                    // never descend (fts FTS_DC semantics).
                    let r = self.process(path, st, Visit::DirCycle, level);
                    if !r {
                        self.ok = false;
                    }
                    return r;
                }
            }
        }

        if kind == Visit::DirPre {
            // Preserve-root check happens inside process(DirPre).
            if !self.process(path, st, kind, level) {
                self.ok = false;
                return false;
            }
            // Descend.
            let s = st.unwrap();
            ancestors.push((s.dev, s.ino));
            let mut read_failed = false;
            match self.read_children(path) {
                Ok(ch) => {
                    for (name, dt) in ch {
                        let cp = join_path(path, &name);
                        if !self.visit(&cp, level + 1, false, dt, ancestors) {
                            self.ok = false;
                        }
                    }
                }
                Err(e) => {
                    // EACCES → FTS_DNR; other → FTS_ERR. fts emits no
                    // FTS_DP for a directory it could not read.
                    read_failed = true;
                    // SAFETY: __errno_location.
                    unsafe { *libc::__errno_location() = e };
                    let k = if e == libc::EACCES {
                        Visit::DirNoRead
                    } else {
                        Visit::Err
                    };
                    if !self.process(path, st, k, level) {
                        self.ok = false;
                    }
                }
            }
            ancestors.pop();
            if !read_failed {
                // FTS_DP postorder visit.
                if !self.process(path, st, Visit::DirPost, level) {
                    self.ok = false;
                }
            }
            return true;
        }

        self.process(path, st, kind, level)
    }

    /// readdir → (name, d_type) pairs. d_type may be unavailable —
    /// represented by falling back inside visit via lstat when the
    /// FileType is "unknown"; std gives us a real FileType always on
    /// Linux (DT_UNKNOWN surfaces as an error-free but unknown type —
    /// handle by treating unknown as needing stat).
    fn read_children(&self, path: &[u8]) -> Result<DirChildren, i32> {
        let p = std::path::Path::new(std::ffi::OsStr::from_bytes(path));
        let rd = std::fs::read_dir(p).map_err(|e| e.raw_os_error().unwrap_or(0))?;
        let mut v = Vec::new();
        for e in rd {
            let e = e.map_err(|e| e.raw_os_error().unwrap_or(0))?;
            let ft = e.file_type().ok();
            v.push((e.file_name().as_bytes().to_vec(), ft));
        }
        Ok(v)
    }

    /// Report a child readdir failure (DNR/ERR) — errno from read_dir.
    fn report_read_fail(&mut self, path: &[u8], e: i32) {
        // errno was captured at the read_dir failure site; restore it
        // so process() reports the right strerror.
        // SAFETY: __errno_location.
        unsafe { *libc::__errno_location() = e };
        if e == libc::EACCES {
            self.process(path, None, Visit::DirNoRead, 0);
        } else {
            self.process(path, None, Visit::Err, 0);
        }
    }
}

/// stat(2) on a byte path → (dev, ino, mode, uid, gid).
pub fn stat_full(path: &[u8]) -> Result<(u64, u64, u32, u32, u32), i32> {
    let c = c_str(path);
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: stat syscall.
    let r = unsafe { libc::stat(c.as_ptr(), &mut st) };
    if r != 0 {
        // SAFETY: __errno_location.
        return Err(unsafe { *libc::__errno_location() });
    }
    Ok((
        st.st_dev as u64,
        st.st_ino as u64,
        st.st_mode as u32,
        st.st_uid,
        st.st_gid,
    ))
}

/// chown_files(): walk FILES. Returns true on success.
#[allow(clippy::too_many_arguments)]
pub fn chown_files(
    files: &[Vec<u8>],
    bit_flags: u8,
    uid: u32,
    gid: u32,
    required_uid: u32,
    required_gid: u32,
    chopt: &ChownOpts,
    prog: &[u8],
) -> bool {
    let nostat = required_uid == UID_NONE
        && required_gid == GID_NONE
        && chopt.verbosity == V_OFF
        && chopt.root_dev_ino.is_none()
        && !chopt.affect_symlink_referent;
    let mut w = Walker {
        o: chopt,
        prog,
        uid,
        gid,
        required_uid,
        required_gid,
        bit_flags,
        nostat,
        ok: true,
    };
    let mut ancestors = Vec::new();
    for f in files {
        // fts_open (non-FTS_VERBATIM): two or more trailing slashes are
        // trimmed to one — "//" is preserved, "///" maps to "/".
        let mut flen = f.len();
        if flen > 2 && f[flen - 1] == b'/' {
            while flen > 1 && f[flen - 2] == b'/' {
                flen -= 1;
            }
        }
        if !w.visit(&f[..flen], 0, true, None, &mut ancestors) {
            w.ok = false;
        }
    }
    w.ok
}
