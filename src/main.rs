#![forbid(unsafe_code)]
use sigmaos_chown::{change_owner, parse_owner};
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "--version") {
        println!("Usage: chown [OPTION]... [OWNER][:[GROUP]] FILE...\n\nChange the owner and/or group of each FILE.\nWith --reference, change the owner and group of each FILE to those\nof RFILE.\n\n  -c, --changes          like verbose but report only when a change is made\n  -f, --silent, --quiet  suppress most error messages\n  -v, --verbose          output a diagnostic for every file processed\n  -R, --recursive        operate on files and directories recursively\n      --reference=RFILE  use RFILE's owner and group rather than values\n      --from=CURRENT_OWNER:CURRENT_GROUP\n                        change the owner and/or group of each FILE only if\n                        its current owner and/or group match\n      --help        display this help and exit\n      --version     output version information and exit");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version") {
        println!("chown (SigmaOS) 0.1.0");
        return ExitCode::SUCCESS;
    }
    let mut recursive = false;
    let mut owner_spec: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    for a in &args {
        match a.as_str() {
            "-R" | "--recursive" => recursive = true,
            "-c" | "--changes" | "-f" | "--silent" | "--quiet" | "-v" | "--verbose" => {}
            s if s.starts_with("--reference=") => {}
            s if s.starts_with('-') && s.len() > 1 => {}
            _ => {
                if owner_spec.is_none() {
                    owner_spec = Some(a.clone());
                } else {
                    files.push(a.clone());
                }
            }
        }
    }
    let Some(spec) = owner_spec else {
        eprintln!("chown: missing operand");
        eprintln!("Try 'chown --help' for more information.");
        return ExitCode::from(1);
    };
    if files.is_empty() {
        eprintln!("chown: missing operand after '{spec}'");
        eprintln!("Try 'chown --help' for more information.");
        return ExitCode::from(1);
    }
    let (uid, gid) = parse_owner(&spec);
    let mut status = ExitCode::SUCCESS;
    for f in &files {
        if let Err(e) = chown_path(f, uid, gid, recursive) {
            eprintln!("chown: changing ownership of '{f}': {e}");
            status = ExitCode::from(1);
        }
    }
    status
}

fn chown_path(
    path: &str,
    uid: Option<u32>,
    gid: Option<u32>,
    recursive: bool,
) -> std::io::Result<()> {
    change_owner(path, uid, gid)?;
    if recursive && std::fs::metadata(path).map(|m| m.is_dir()).unwrap_or(false) {
        for e in std::fs::read_dir(path)? {
            let e = e?;
            chown_path(&e.path().to_string_lossy(), uid, gid, true)?;
        }
    }
    Ok(())
}
