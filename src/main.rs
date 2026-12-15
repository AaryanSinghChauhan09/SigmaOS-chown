// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI for the SigmaOS `chown` port — faithful to GNU coreutils chown:
//! getopt_long "HLPRcfhv" (permuting, unique-prefix long options,
//! pseudo-option codes for --dereference/--from/--preserve-root/
//! --reference), -H/-L/-P fts traversal flags, --from spec parsing,
//! --reference stat, preserve-root failsafe, verbatim argv[0]
//! diagnostics, GNU-exact --help/--version.
#![forbid(unsafe_code)]

use sigmaos_chown::{
    chown_files, errno_str, gid_to_name, lc_messages_is_en, parse_user_spec_warn, quote_locale,
    quoteaf, stat_full, uid_to_name, ChownOpts, SpecResult, V_CHANGES_ONLY, V_HIGH, V_OFF,
};
use std::env;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::process::ExitCode;

const UID_NONE: u32 = u32::MAX;
const GID_NONE: u32 = u32::MAX;

// fts bit flags (mirror fts.h values used by chown.c)
const FTS_LOGICAL: u8 = 0x02;
const FTS_COMFOLLOW: u8 = 0x01;
const FTS_PHYSICAL: u8 = 0x10;

fn prog() -> Vec<u8> {
    env::args_os()
        .next()
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_else(|| b"chown".to_vec())
}

fn stderr_write(b: &[u8]) {
    let _ = std::io::stderr().write_all(b);
}
fn stdout_write(b: &[u8]) {
    let _ = std::io::stdout().write_all(b);
}

const HELP: &str = r#"Usage: %s [OPTION]... [OWNER][:[GROUP]] FILE...
  or:  %s [OPTION]... --reference=RFILE FILE...
Change the owner and/or group of each FILE to OWNER and/or GROUP.
With --reference, change the owner and group of each FILE to those of RFILE.

  -c, --changes          like verbose but report only when a change is made
  -f, --silent, --quiet  suppress most error messages
  -v, --verbose          output a diagnostic for every file processed
      --dereference      affect the referent of each symbolic link (this is
                         the default), rather than the symbolic link itself
  -h, --no-dereference   affect symbolic links instead of any referenced file
                         (useful only on systems that can change the
                         ownership of a symlink)
      --from=CURRENT_OWNER:CURRENT_GROUP
                         change the owner and/or group of each file only if
                         its current owner and/or group match those specified
                         here.  Either may be omitted, in which case a match
                         is not required for the omitted attribute
      --no-preserve-root  do not treat '/' specially (the default)
      --preserve-root    fail to operate recursively on '/'
      --reference=RFILE  use RFILE's owner and group rather than specifying
                         OWNER:GROUP values.  RFILE is always dereferenced.
  -R, --recursive        operate on files and directories recursively

The following options modify how a hierarchy is traversed when the -R
option is also specified.  If more than one is specified, only the final
one takes effect.

  -H                     if a command line argument is a symbolic link
                         to a directory, traverse it
  -L                     traverse every symbolic link to a directory
                         encountered
  -P                     do not traverse any symbolic links (default)

      --help        display this help and exit
      --version     output version information and exit

Owner is unchanged if missing.  Group is unchanged if missing, but changed
to login group if implied by a ':' following a symbolic OWNER.
OWNER and GROUP may be numeric as well as symbolic.

Examples:
  %s root /u        Change the owner of /u to "root".
  %s root:staff /u  Likewise, but also change its group to "staff".
  %s -hR root /u    Change the owner of /u and subfiles to "root".

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/chown>
or available locally via: info '(coreutils) chown invocation'
"#;

const TRANSLATION_BUGS: &str =
    "Report any translation bugs to <https://translationproject.org/team/>\n";

const VERSION: &str = "chown (GNU coreutils) 9.4\n\
Copyright (C) 2023 Free Software Foundation, Inc.\n\
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n\
This is free software: you are free to change and redistribute it.\n\
There is NO WARRANTY, to the extent permitted by law.\n\
\n\
Written by David MacKenzie and Jim Meyering.\n";

fn usage_success() -> ! {
    let p = prog();
    let mut out = Vec::new();
    let mut rest = HELP.as_bytes();
    while let Some(i) = rest.windows(2).position(|w| w == b"%s") {
        out.extend_from_slice(&rest[..i]);
        out.extend_from_slice(&p);
        rest = &rest[i + 2..];
    }
    out.extend_from_slice(rest);
    if !lc_messages_is_en() {
        let marker = b"\nFull documentation";
        if let Some(i) = out.windows(marker.len()).position(|w| w == marker) {
            let tail: Vec<u8> = out.split_off(i + 1);
            out.extend_from_slice(TRANSLATION_BUGS.as_bytes());
            out.extend_from_slice(&tail);
        } else {
            out.extend_from_slice(TRANSLATION_BUGS.as_bytes());
        }
    }
    stdout_write(&out);
    std::process::exit(0);
}

fn try_help() -> ! {
    let mut m = b"Try '".to_vec();
    m.extend_from_slice(&prog());
    m.extend_from_slice(b" --help' for more information.\n");
    stderr_write(&m);
    std::process::exit(1);
}

fn usage_error(msg: &[u8]) -> ! {
    let mut m = prog();
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    m.push(b'\n');
    stderr_write(&m);
    try_help();
}

/// error(status, errno, fmt, args...) — status 0 prints only,
/// EXIT_FAILURE exits after printing.
fn error_msg(msg: &[u8]) {
    let mut m = prog();
    m.extend_from_slice(b": ");
    m.extend_from_slice(msg);
    m.push(b'\n');
    stderr_write(&m);
}

#[derive(Clone, Copy, PartialEq)]
enum HasArg {
    None,
    Required,
}

struct LongOpt {
    name: &'static [u8],
    code: i32,
    has_arg: HasArg,
}

// Pseudo-option codes (CHAR_MAX + 1 …) for options without shorts.
const DEREFERENCE_OPTION: i32 = 0x110000;
const FROM_OPTION: i32 = 0x110001;
const NO_PRESERVE_ROOT: i32 = 0x110002;
const PRESERVE_ROOT: i32 = 0x110003;
const REFERENCE_FILE_OPTION: i32 = 0x110004;

// Order matches chown.c long_options[].
const LONGOPTS: &[LongOpt] = &[
    LongOpt {
        name: b"recursive",
        code: b'R' as i32,
        has_arg: HasArg::None,
    },
    LongOpt {
        name: b"changes",
        code: b'c' as i32,
        has_arg: HasArg::None,
    },
    LongOpt {
        name: b"dereference",
        code: DEREFERENCE_OPTION,
        has_arg: HasArg::None,
    },
    LongOpt {
        name: b"from",
        code: FROM_OPTION,
        has_arg: HasArg::Required,
    },
    LongOpt {
        name: b"no-dereference",
        code: b'h' as i32,
        has_arg: HasArg::None,
    },
    LongOpt {
        name: b"no-preserve-root",
        code: NO_PRESERVE_ROOT,
        has_arg: HasArg::None,
    },
    LongOpt {
        name: b"preserve-root",
        code: PRESERVE_ROOT,
        has_arg: HasArg::None,
    },
    LongOpt {
        name: b"quiet",
        code: b'f' as i32,
        has_arg: HasArg::None,
    },
    LongOpt {
        name: b"silent",
        code: b'f' as i32,
        has_arg: HasArg::None,
    },
    LongOpt {
        name: b"reference",
        code: REFERENCE_FILE_OPTION,
        has_arg: HasArg::Required,
    },
    LongOpt {
        name: b"verbose",
        code: b'v' as i32,
        has_arg: HasArg::None,
    },
    LongOpt {
        name: b"help",
        code: -2,
        has_arg: HasArg::None,
    },
    LongOpt {
        name: b"version",
        code: -3,
        has_arg: HasArg::None,
    },
];

fn main() -> ExitCode {
    let pr = prog();
    let args: Vec<Vec<u8>> = env::args_os()
        .skip(1)
        .map(|s| s.as_bytes().to_vec())
        .collect();

    let mut preserve_root = false;
    let uid: u32;
    let gid: u32;
    let mut required_uid = UID_NONE;
    let mut required_gid = GID_NONE;
    let mut bit_flags: u8 = FTS_PHYSICAL;
    let mut dereference: i32 = -1;
    let mut reference_file: Option<Vec<u8>> = None;
    let mut chopt = ChownOpts {
        verbosity: V_OFF,
        root_dev_ino: None,
        affect_symlink_referent: true,
        recurse: false,
        force_silent: false,
        user_name: None,
        group_name: None,
    };

    // ---- getopt_long "HLPRcfhv" ----
    let posix = env::var_os("POSIXLY_CORRECT").is_some();
    let mut options = true;
    let mut operands: Vec<Vec<u8>> = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if options && a.as_slice() == b"--" {
            options = false;
        } else if options && a.len() > 2 && a[0] == b'-' && a[1] == b'-' {
            let body = &a[2..];
            let eq = body.iter().position(|&b| b == b'=');
            let (name, inline_arg) = match eq {
                Some(p) => (&body[..p], Some(&body[p + 1..])),
                None => (body, None),
            };
            if name.is_empty() {
                usage_error(b"unrecognized option '--'");
            }
            let mut found: Option<&LongOpt> = LONGOPTS.iter().find(|o| o.name == name);
            if found.is_none() {
                let matches: Vec<&LongOpt> = LONGOPTS
                    .iter()
                    .filter(|o| o.name.len() > name.len() && o.name.starts_with(name))
                    .collect();
                if !matches.is_empty()
                    && matches
                        .iter()
                        .all(|m| m.code == matches[0].code && m.has_arg == matches[0].has_arg)
                {
                    found = Some(matches[0]);
                } else if matches.len() > 1 {
                    let mut msg = b"option '--".to_vec();
                    msg.extend_from_slice(name);
                    msg.extend_from_slice(b"' is ambiguous; possibilities:");
                    for m in &matches {
                        msg.extend_from_slice(b" '--");
                        msg.extend_from_slice(m.name);
                        msg.push(b'\'');
                    }
                    usage_error(&msg);
                }
            }
            let lo = match found {
                Some(lo) => lo,
                None => {
                    let mut msg = b"unrecognized option '--".to_vec();
                    msg.extend_from_slice(name);
                    msg.push(b'\'');
                    usage_error(&msg);
                }
            };
            match lo.has_arg {
                HasArg::None => {
                    if inline_arg.is_some() {
                        let mut msg = b"option '--".to_vec();
                        msg.extend_from_slice(lo.name);
                        msg.extend_from_slice(b"' doesn't allow an argument");
                        usage_error(&msg);
                    }
                    apply_code(
                        &mut chopt,
                        &mut bit_flags,
                        &mut dereference,
                        &mut preserve_root,
                        &mut reference_file,
                        &mut required_uid,
                        &mut required_gid,
                        lo.code,
                        None,
                    );
                }
                HasArg::Required => {
                    let arg: Vec<u8> = match inline_arg {
                        Some(v) => v.to_vec(),
                        None => {
                            i += 1;
                            if i >= args.len() {
                                let mut msg = b"option '--".to_vec();
                                msg.extend_from_slice(lo.name);
                                msg.extend_from_slice(b"' requires an argument");
                                usage_error(&msg);
                            }
                            args[i].clone()
                        }
                    };
                    apply_code(
                        &mut chopt,
                        &mut bit_flags,
                        &mut dereference,
                        &mut preserve_root,
                        &mut reference_file,
                        &mut required_uid,
                        &mut required_gid,
                        lo.code,
                        Some(&arg),
                    );
                }
            }
        } else if options && a.len() > 1 && a[0] == b'-' {
            let mut j = 1usize;
            while j < a.len() {
                let c = a[j];
                match c {
                    b'H' | b'L' | b'P' | b'R' | b'c' | b'f' | b'h' | b'v' => {
                        apply_code(
                            &mut chopt,
                            &mut bit_flags,
                            &mut dereference,
                            &mut preserve_root,
                            &mut reference_file,
                            &mut required_uid,
                            &mut required_gid,
                            c as i32,
                            None,
                        );
                        j += 1;
                    }
                    _ => {
                        let mut msg = b"invalid option -- '".to_vec();
                        msg.push(c);
                        msg.push(b'\'');
                        usage_error(&msg);
                    }
                }
            }
        } else {
            operands.push(a.clone());
            if posix {
                options = false;
            }
        }
        i += 1;
    }

    // ---- post-parse (chown.c main) ----
    if chopt.recurse {
        if bit_flags == FTS_PHYSICAL {
            if dereference == 1 {
                let mut m = pr.clone();
                m.extend_from_slice(b": -R --dereference requires either -H or -L\n");
                stderr_write(&m);
                return ExitCode::from(1);
            }
            dereference = 0;
        }
    } else {
        bit_flags = FTS_PHYSICAL;
    }
    chopt.affect_symlink_referent = dereference != 0;

    if operands.len() < if reference_file.is_some() { 1 } else { 2 } {
        if operands.is_empty() && reference_file.is_none() {
            error_msg(b"missing operand");
        } else {
            // missing operand after 'LAST'
            let last = operands.last().or_else(|| args.last());
            let lq = last.map(|l| quote_locale(l)).unwrap_or_default();
            let mut m = b"missing operand after ".to_vec();
            m.extend_from_slice(&lq);
            error_msg(&m);
        }
        try_help();
    }

    if let Some(rf) = &reference_file {
        match stat_full(rf) {
            Err(e) => {
                let mut m = b"failed to get attributes of ".to_vec();
                m.extend_from_slice(&quoteaf(rf));
                let mut f = pr.clone();
                f.extend_from_slice(b": ");
                f.extend_from_slice(&m);
                f.extend_from_slice(b": ");
                f.extend_from_slice(&errno_str(e));
                f.push(b'\n');
                stderr_write(&f);
                return ExitCode::from(1);
            }
            Ok((_, _, _, u, g)) => {
                uid = u;
                gid = g;
                chopt.user_name = Some(uid_to_name(u));
                chopt.group_name = Some(gid_to_name(g));
            }
        }
    } else {
        let spec = &operands[0];
        match parse_user_spec_warn(spec, UID_NONE, GID_NONE) {
            SpecResult::Ok(p) => {
                uid = p.uid;
                gid = p.gid;
                chopt.user_name = p.user_name;
                chopt.group_name = p.group_name;
            }
            SpecResult::Warn(p) => {
                // "warning: '.' should be ':'" — non-fatal diagnostic.
                let mut m = b"warning: '.' should be ':'".to_vec();
                m.extend_from_slice(b": ");
                m.extend_from_slice(&quote_locale(spec));
                error_msg(&m);
                uid = p.uid;
                gid = p.gid;
                chopt.user_name = p.user_name;
                chopt.group_name = p.group_name;
            }
            SpecResult::Err(e) => {
                let mut m = e.to_vec();
                m.extend_from_slice(b": ");
                m.extend_from_slice(&quote_locale(spec));
                // error(warn?0:EXIT_FAILURE): hard error → exit 1.
                let mut f = pr.clone();
                f.extend_from_slice(b": ");
                f.extend_from_slice(&m);
                f.push(b'\n');
                stderr_write(&f);
                return ExitCode::from(1);
            }
        }
        if chopt.user_name.is_none() && chopt.group_name.is_some() {
            chopt.user_name = Some(Vec::new());
        }
        operands.remove(0);
    }

    if chopt.recurse && preserve_root {
        match stat_full(b"/") {
            Err(e) => {
                let mut f = pr.clone();
                f.extend_from_slice(b": failed to get attributes of ");
                f.extend_from_slice(&quoteaf(b"/"));
                f.extend_from_slice(b": ");
                f.extend_from_slice(&errno_str(e));
                f.push(b'\n');
                stderr_write(&f);
                return ExitCode::from(1);
            }
            Ok((d, i, _, _, _)) => chopt.root_dev_ino = Some((d, i)),
        }
    }

    let ok = chown_files(
        &operands,
        bit_flags,
        uid,
        gid,
        required_uid,
        required_gid,
        &chopt,
        &pr,
    );
    ExitCode::from(if ok { 0 } else { 1 })
}

#[allow(clippy::too_many_arguments)]
fn apply_code(
    chopt: &mut ChownOpts,
    bit_flags: &mut u8,
    dereference: &mut i32,
    preserve_root: &mut bool,
    reference_file: &mut Option<Vec<u8>>,
    required_uid: &mut u32,
    required_gid: &mut u32,
    code: i32,
    arg: Option<&[u8]>,
) {
    match code {
        c if c == b'H' as i32 => *bit_flags = FTS_COMFOLLOW | FTS_PHYSICAL,
        c if c == b'L' as i32 => *bit_flags = FTS_LOGICAL,
        c if c == b'P' as i32 => *bit_flags = FTS_PHYSICAL,
        c if c == b'h' as i32 => *dereference = 0,
        c if c == DEREFERENCE_OPTION => *dereference = 1,
        c if c == NO_PRESERVE_ROOT => *preserve_root = false,
        c if c == PRESERVE_ROOT => *preserve_root = true,
        c if c == REFERENCE_FILE_OPTION => *reference_file = arg.map(|a| a.to_vec()),
        c if c == FROM_OPTION => {
            let spec = arg.unwrap_or(b"");
            match parse_user_spec_warn(spec, UID_NONE, GID_NONE) {
                SpecResult::Ok(p) => {
                    *required_uid = p.uid;
                    *required_gid = p.gid;
                }
                SpecResult::Warn(p) => {
                    // '.'-as-':' extension — non-fatal warning.
                    let mut m = b"warning: '.' should be ':'".to_vec();
                    m.extend_from_slice(b": ");
                    m.extend_from_slice(&quote_locale(spec));
                    error_msg(&m);
                    *required_uid = p.uid;
                    *required_gid = p.gid;
                }
                SpecResult::Err(e) => {
                    let mut m = e.to_vec();
                    m.extend_from_slice(b": ");
                    m.extend_from_slice(&quote_locale(spec));
                    let mut f = prog();
                    f.extend_from_slice(b": ");
                    f.extend_from_slice(&m);
                    f.push(b'\n');
                    stderr_write(&f);
                    std::process::exit(1);
                }
            }
        }
        c if c == b'R' as i32 => chopt.recurse = true,
        c if c == b'c' as i32 => chopt.verbosity = V_CHANGES_ONLY,
        c if c == b'f' as i32 => chopt.force_silent = true,
        c if c == b'v' as i32 => chopt.verbosity = V_HIGH,
        -2 => usage_success(),
        -3 => {
            stdout_write(VERSION.as_bytes());
            std::process::exit(0);
        }
        _ => unreachable!(),
    }
}
