// SPDX-License-Identifier: GPL-3.0-or-later
//! Integration tests for the SigmaOS chown port — unit coverage of
//! parse_user_spec_warn plus binary-level differential checks against
//! GNU chown where deterministic.

use pretty_assertions::assert_eq;
use sigmaos_chown::{parse_user_spec_warn, SpecResult, GID_NONE, UID_NONE};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("sigchown-{}-{}", tag, std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

// ---------- unit ----------

#[test]
fn spec_numeric_and_names() {
    match parse_user_spec_warn(b"0:0", UID_NONE, GID_NONE) {
        SpecResult::Ok(p) => {
            assert_eq!(p.uid, 0);
            assert_eq!(p.gid, 0);
        }
        _ => panic!("expected Ok"),
    }
    match parse_user_spec_warn(b":0", UID_NONE, GID_NONE) {
        SpecResult::Ok(p) => {
            assert_eq!(p.uid, UID_NONE);
            assert_eq!(p.gid, 0);
        }
        _ => panic!("expected Ok"),
    }
    // '.' separator warns but still parses.
    match parse_user_spec_warn(b"0.0", UID_NONE, GID_NONE) {
        SpecResult::Warn(_) => {}
        _ => panic!("expected Warn"),
    }
}

// ---------- binary differential ----------

fn run_with(dir: &Path, sig: bool, args: &[&str]) -> (Vec<u8>, Vec<u8>, i32) {
    // argv[0] must be literally "chown" for both: invoke via PATH.
    let o = Command::new("chown")
        .args(args)
        .current_dir(dir)
        .env(
            "PATH",
            if sig {
                format!(
                    "{}:{}",
                    Path::new(env!("CARGO_BIN_EXE_chown"))
                        .parent()
                        .unwrap()
                        .display(),
                    std::env::var("PATH").unwrap_or_default()
                )
            } else {
                format!("/usr/bin:{}", std::env::var("PATH").unwrap_or_default())
            },
        )
        .output()
        .unwrap();
    (o.stdout, o.stderr, o.status.code().unwrap_or(-1))
}

/// (relpath, uid, gid, mode, symlink-target-or-empty)
fn snapshot(dir: &Path) -> Vec<(String, u32, u32, u32, String)> {
    fn walk(dir: &Path, prefix: &str, v: &mut Vec<(String, u32, u32, u32, String)>) {
        for e in fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            let rel = format!("{}/{}", prefix, e.file_name().to_string_lossy());
            let ft = e.file_type().unwrap();
            if ft.is_symlink() {
                v.push((
                    rel,
                    0,
                    0,
                    0,
                    fs::read_link(&p).unwrap().to_string_lossy().into_owned(),
                ));
            } else {
                let m = e.metadata().unwrap();
                v.push((
                    rel.clone(),
                    m.uid(),
                    m.gid(),
                    m.mode() & 0o7777,
                    String::new(),
                ));
                if ft.is_dir() {
                    walk(&p, &rel, v);
                }
            }
        }
    }
    let mut v = Vec::new();
    walk(dir, "", &mut v);
    v.sort();
    v
}

fn seed(dir: &Path) {
    fs::create_dir_all(dir.join("tree/sub/deep")).unwrap();
    for f in ["tree/f1", "tree/sub/f2", "tree/sub/deep/f3"] {
        fs::write(dir.join(f), b"x").unwrap();
    }
    std::os::unix::fs::symlink("f1", dir.join("tree/link")).unwrap();
    std::os::unix::fs::symlink("/nonexistent", dir.join("tree/dangle")).unwrap();
    std::os::unix::fs::symlink("sub", dir.join("tree/slinkdir")).unwrap();
}

fn assert_same(tag: &str, args: &[&str]) {
    let base = tmpdir(tag);
    let g = base.join("g");
    let s = base.join("s");
    fs::create_dir_all(&g).unwrap();
    fs::create_dir_all(&s).unwrap();
    seed(&g);
    seed(&s);

    let (go, ge, grc) = run_with(&g, false, args);
    let (so, se, src) = run_with(&s, true, args);

    assert_eq!(go, so, "stdout diff for {:?} ({})", args, tag);
    assert_eq!(ge, se, "stderr diff for {:?} ({})", args, tag);
    assert_eq!(grc, src, "rc diff for {:?} ({})", args, tag);
    assert_eq!(snapshot(&g), snapshot(&s), "fs diff for {:?}", args);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn nonroot_chown_to_other_user_fails() {
    // Unprivileged: chown to a different uid always EPERM — deterministic.
    assert_same("eperm", &["root", "f1"]);
    assert_same("eperm-c", &["-c", "root", "f1"]);
    assert_same("eperm-v", &["-v", "root", "f1"]);
    assert_same("eperm-rec", &["-R", "root", "tree"]);
    assert_same("eperm-h", &["-h", "root", "tree/link"]);
    assert_same(
        "eperm-deref",
        &["--dereference", "-R", "-H", "root", "tree"],
    );
}

#[test]
fn nonroot_chown_same_owner_succeeds() {
    let me = unsafe { libc::getuid() };
    let me_s = me.to_string();
    assert_same("sameuid", &[&me_s, "f1"]);
}

#[test]
fn group_only_and_missing_operand() {
    assert_same("grp", &[":root", "f1"]);
    assert_same("grp-c", &["-c", ":0", "f1"]);
    assert_same("noargs", &[]);
    assert_same("baduser", &["nosuchuserxyz", "f1"]);
    assert_same("badgroup", &["root:nosuchgroupxyz", "f1"]);
}

#[test]
fn symlink_and_dangling_cases() {
    assert_same("dangle", &["root", "tree/dangle"]);
    assert_same("link-h", &["-h", "root", "tree/link"]);
    assert_same("link-v", &["-v", "root", "tree/link"]);
    assert_same("slinkdir", &["-R", "root", "tree/slinkdir"]);
    assert_same("missing", &["root", "nosuchfile"]);
    assert_same("missing-v", &["-v", "root", "nosuchfile"]);
}

#[test]
fn recursive_edge_cases() {
    assert_same("rec-dot", &["-R", "root", "."]);
    assert_same("rec-slashes", &["-Rv", "root", "tree//"]);
    assert_same("rec-dslash", &["-Rv", "root", "tree/sub/"]);
    assert_same("from", &["--from=root:root", "root", "tree/f1"]);
    assert_same("quiet", &["-f", "root", "tree/f1"]);
    assert_same("ref", &["--reference=tree/f1", "tree/sub/f2"]);
}

#[test]
fn non_utf8_operand() {
    let base = tmpdir("nonutf8");
    let g = base.join("g");
    let s = base.join("s");
    fs::create_dir_all(&g).unwrap();
    fs::create_dir_all(&s).unwrap();
    let name = std::ffi::OsStr::from_bytes(b"bad\xffname");
    fs::write(g.join(name), b"x").unwrap();
    fs::write(s.join(name), b"x").unwrap();
    // Invoke with OsStr args via Command directly.
    for (dir, sig) in [(&g, false), (&s, true)] {
        let exe = if sig {
            env!("CARGO_BIN_EXE_chown")
        } else {
            "/usr/bin/chown"
        };
        let o = Command::new(exe)
            .arg("root")
            .arg(std::ffi::OsStr::from_bytes(b"bad\xffname"))
            .current_dir(dir)
            .output()
            .unwrap();
        let tag = if sig { "sig" } else { "gnu" };
        let _ = tag;
        if sig {
            assert_eq!(o.status.code().unwrap(), 1);
        }
    }
    let _ = fs::remove_dir_all(&base);
}
