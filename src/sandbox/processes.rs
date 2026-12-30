//! Finding processes in `/proc`.

use std::io;
use std::path::Path;

/// The parent of `pid`, from `/proc/<pid>/stat`, or `None` if it is gone.
fn parent_of(pid: libc::pid_t) -> io::Result<Option<libc::pid_t>> {
    match std::fs::read(format!("/proc/{pid}/stat")) {
        Ok(stat) => parse_parent(&stat)
            .map(Some)
            .ok_or_else(|| io::Error::other(format!("/proc/{pid}/stat has no parent"))),
        Err(error) if is_gone(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether reading a process's `/proc` files failed because it exited.
pub(super) fn is_gone(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound || error.raw_os_error() == Some(libc::ESRCH)
}

/// The parent PID in a `/proc/<pid>/stat` record. The name in parentheses
/// may hold spaces, parentheses or bytes that are not UTF-8, so the fields
/// are read after its last `)`.
fn parse_parent(stat: &[u8]) -> Option<libc::pid_t> {
    let rest = &stat[stat.iter().rposition(|&byte| byte == b')')? + 1..];
    let field = rest
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|field| !field.is_empty())
        .nth(1)?;
    std::str::from_utf8(field).ok()?.parse().ok()
}

/// The children of `parent`, from the `children` file of each of its threads,
/// which needs no access to other processes. A process handed to fnox when
/// its parent exits can be the child of any of fnox's. The kernel may leave
/// out a child while another one exits, so `landlock::stop_remaining` does
/// not take an empty list as final. Any error other than a thread exiting while it is
/// read is returned. A kernel without those files has [`children_by_parent`]
/// answer instead.
pub(super) fn children(parent: libc::pid_t) -> io::Result<Vec<libc::pid_t>> {
    if !Path::new(&format!("/proc/{parent}/task/{parent}/children")).exists() {
        return children_by_parent(parent);
    }
    let mut children = Vec::new();
    for entry in std::fs::read_dir(format!("/proc/{parent}/task"))? {
        let list = match std::fs::read(entry?.path().join("children")) {
            Ok(list) => list,
            // The thread exited after it was listed.
            Err(error) if is_gone(&error) => continue,
            Err(error) => return Err(error),
        };
        children.extend(parse_pids(&list)?);
    }
    Ok(children)
}

/// The PIDs in a `children` file, separated by spaces.
fn parse_pids(list: &[u8]) -> io::Result<Vec<libc::pid_t>> {
    list.split(|byte| byte.is_ascii_whitespace())
        .filter(|field| !field.is_empty())
        .map(|field| {
            std::str::from_utf8(field)
                .ok()
                .and_then(|pid| pid.parse().ok())
                .ok_or_else(|| io::Error::other("a children file holds something other than PIDs"))
        })
        .collect()
}

/// The children of `parent`, found by checking the parent of every process in
/// `/proc`. One fnox may not read, such as another user's under
/// `hidepid=1`, can't be one, since the sandboxes keep fnox's user.
pub(super) fn children_by_parent(parent: libc::pid_t) -> io::Result<Vec<libc::pid_t>> {
    let mut children = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let Some(pid) = entry?
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<libc::pid_t>().ok())
        else {
            continue;
        };
        match parent_of(pid) {
            Ok(Some(of)) if of == parent => children.push(pid),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {}
            Err(error) => return Err(error),
        }
    }
    Ok(children)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn children_files_hold_pids() {
        assert_eq!(parse_pids(b"12 345 6 ").unwrap(), [12, 345, 6]);
        assert_eq!(parse_pids(b"").unwrap(), Vec::<libc::pid_t>::new());
        assert!(parse_pids(b"12 x").is_err());
    }

    #[test]
    fn this_process_lists_its_children() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        // SAFETY: getpid takes no arguments.
        let me = unsafe { libc::getpid() };
        let pid = child.id() as libc::pid_t;
        assert!(children(me).unwrap().contains(&pid));
        assert!(children_by_parent(me).unwrap().contains(&pid));
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn the_parent_is_read_past_any_process_name() {
        assert_eq!(parse_parent(b"42 (sleep) S 7 42 42 0 -1"), Some(7));
        assert_eq!(parse_parent(b"42 (a) b (c) R 9 42 42 0"), Some(9));
        assert_eq!(parse_parent(b"42 (\xff\xfe) S 11 42 42 0"), Some(11));
        assert_eq!(parse_parent(b"42 sleep S 7"), None);
    }
}
