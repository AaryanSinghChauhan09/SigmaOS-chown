//! chown — change file owner and group.
#![forbid(unsafe_code)]

use rustix::fs::{chown, Gid, Uid};
use std::io;
use std::path::Path;

/// Parse "owner[:group]" or ":group" or "owner" into (uid, gid) options.
/// Numeric ids or names resolved via /etc/passwd and /etc/group.
pub fn parse_owner(spec: &str) -> (Option<u32>, Option<u32>) {
    let (user, group) = if let Some((u, g)) = spec.split_once(':') {
        (u, Some(g))
    } else {
        (spec, None)
    };
    let uid = if user.is_empty() {
        None
    } else {
        resolve_user(user)
    };
    let gid = group.and_then(|g| if g.is_empty() { None } else { resolve_group(g) });
    (uid, gid)
}

fn resolve_user(name: &str) -> Option<u32> {
    if let Ok(n) = name.parse::<u32>() {
        return Some(n);
    }
    // /etc/passwd: name:x:uid:gid:...
    if let Ok(data) = std::fs::read_to_string("/etc/passwd") {
        for line in data.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 3 && f[0] == name {
                return f[2].parse().ok();
            }
        }
    }
    None
}

fn resolve_group(name: &str) -> Option<u32> {
    if let Ok(n) = name.parse::<u32>() {
        return Some(n);
    }
    if let Ok(data) = std::fs::read_to_string("/etc/group") {
        for line in data.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() >= 3 && f[0] == name {
                return f[2].parse().ok();
            }
        }
    }
    None
}

/// Change owner/group of path.
pub fn change_owner(path: &str, uid: Option<u32>, gid: Option<u32>) -> io::Result<()> {
    chown(
        Path::new(path),
        uid.map(Uid::from_raw),
        gid.map(Gid::from_raw),
    )
    .map_err(|e| io::Error::other(e.to_string()))
}
