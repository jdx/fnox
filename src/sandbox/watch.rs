//! Keeps `bwrap`'s protected paths protected while the command runs.
//!
//! `bwrap` hides a file by mounting over it, and the mount belongs to the
//! directory entry, not to the path. When something outside the sandbox
//! renames another file over it or deletes it, as `sed -i`, many editors and
//! `git checkout` do, the kernel detaches the mount in every other mount
//! namespace. When the file is moved aside, the mount goes with it. Either
//! way the sandbox then shows whatever takes its place.
//!
//! No unprivileged mechanism denies access by path instead: Landlock can only
//! grant access, to files that already exist. So fnox looks at each path the
//! way the sandbox sees it, and mounts over a replacement as soon as it
//! appears. The same goes for a hidden path that did not exist when the
//! command started, once something creates it, and for a symlink to a hidden
//! path, once something else takes its place. A command that is waiting for
//! that moment can still win the race.
//! If fnox can't look or mount, it stops the command.

use super::processes::{children, is_gone};
use super::{
    Mask, MountPoint, SANDBOX_DIR, SandboxPolicy, first_link, git_dir_of, hidden_masks,
    links_to_hidden, mask_target, mount_point, read_only_mounts, writable_mount_target,
};
use std::collections::HashSet;
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How often every path is checked without an inotify event, which covers
/// what the watched directories miss, such as a replaced ancestor.
const CHECK_INTERVAL: Duration = Duration::from_millis(500);

/// How long a path may be missing before fnox puts a placeholder there.
/// Editors that move the old file aside write the new one right after.
const MISSING_GRACE: Duration = Duration::from_secs(1);

/// How many times in a row fnox protects replaced paths again without a pause.
/// Only a mount that doesn't take, or a program that never stops replacing
/// one, gets there.
const MAX_REPEATS: u32 = 100;

/// How long fnox tries to open the sandbox's view of the filesystem.
const OPEN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Hidden,
    ReadOnly,
    /// Writable, but mounted so that the command can't rename it.
    Pinned,
}

struct Protection {
    path: PathBuf,
    kind: Kind,
    /// Whether the command could create the path if it went missing, and
    /// must not.
    keep: bool,
    /// The Git directory that `path` is part of, if the command may write the
    /// rest of it. When that is removed, such as with a worktree, there is
    /// nothing left to keep: the command may create repositories anyway.
    git_dir: Option<PathBuf>,
}

/// The paths of one sandbox that need watching. The default has none.
#[derive(Default)]
pub struct Protections {
    paths: Vec<Protection>,
    /// `SandboxPolicy::hide`
    hidden: Vec<PathBuf>,
}

impl Protections {
    pub(super) fn new(policy: &SandboxPolicy) -> Self {
        let mut protections: Vec<Protection> = hidden_masks(policy)
            .into_iter()
            .map(|mask| {
                let (Mask::Mount(path, _) | Mask::WhenCreated(path)) = mask;
                Protection {
                    // A command that can remove a link may put its own file
                    // there, and a placeholder would break making it again.
                    keep: !policy.links_to_hidden(&path)
                        && writable_mount_target(&path, policy).is_some(),
                    path,
                    kind: Kind::Hidden,
                    git_dir: None,
                }
            })
            .collect();
        // Before what is in them: a mount takes the ones below it along.
        let git_dirs: std::collections::BTreeSet<&Path> = policy
            .read_only
            .iter()
            .filter_map(|path| git_dir_of(path))
            .filter(|dir| policy.writable.iter().any(|root| root == dir))
            .collect();
        protections.extend(git_dirs.into_iter().map(|dir| Protection {
            path: dir.to_path_buf(),
            kind: Kind::Pinned,
            keep: false,
            git_dir: None,
        }));
        for (path, exists) in read_only_mounts(policy) {
            // Hidden paths are mounted last, over what is in them.
            if protections
                .iter()
                .any(|hidden| hidden.kind == Kind::Hidden && path.starts_with(&hidden.path))
            {
                continue;
            }
            protections.push(Protection {
                // A placeholder would get in the way of `git init` or a new
                // clone, and the command may create repositories anyway.
                keep: !path.ends_with(".git") && writable_mount_target(path, policy).is_some(),
                path: if exists {
                    path.to_path_buf()
                } else {
                    mask_target(path)
                },
                kind: Kind::ReadOnly,
                git_dir: git_dir_of(path).map(Path::to_path_buf),
            });
        }
        Self {
            paths: protections,
            hidden: policy.hide.iter().map(|h| h.path.clone()).collect(),
        }
    }

    /// Watches the sandbox of the `bwrap` process that `child` is, until the
    /// returned value is dropped.
    pub fn watch(self, child: &tokio::process::Child) -> io::Result<Watch> {
        let (Some(pid), false) = (child.id(), self.paths.is_empty()) else {
            return Ok(Watch::default());
        };
        let (stop, stopped) = UnixStream::pair()?;
        let (report, failure) = tokio::sync::oneshot::channel();
        let thread = std::thread::Builder::new()
            .name("fnox-sandbox-watch".to_string())
            .spawn(move || {
                let mut watcher = Watcher {
                    names: names_in(&self.paths),
                    protections: self.paths,
                    hidden: self.hidden,
                    stopped,
                    placeholders: Vec::new(),
                };
                if let Err(error) = watcher.run(pid as libc::pid_t) {
                    let _ = report.send(error);
                    // The placeholders stay until the command has ended.
                    let _ = watcher.wait(None, None);
                }
            })?;
        Ok(Watch {
            stop: Some(stop),
            failure: Some(failure),
            thread: Some(thread),
        })
    }
}

/// A running watch. Drop it once the command has ended, as that removes the
/// placeholder files it made.
#[derive(Default)]
pub struct Watch {
    stop: Option<UnixStream>,
    failure: Option<tokio::sync::oneshot::Receiver<io::Error>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Watch {
    /// Completes only if the paths can't be kept protected, so the command
    /// has to be stopped, and only once.
    pub async fn failed(&mut self) -> io::Error {
        match self.failure.take() {
            Some(failure) => match failure.await {
                Ok(error) => error,
                Err(_) => io::Error::other("the sandbox watcher ended early"),
            },
            None => std::future::pending().await,
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Watcher {
    protections: Vec<Protection>,
    /// Every hidden path, each with a protection unless the sandbox does not
    /// show it.
    hidden: Vec<PathBuf>,
    /// The names of the protected paths and of the directories they are in.
    names: HashSet<OsString>,
    /// Reaches its end when the watch is dropped.
    stopped: UnixStream,
    /// Placeholder files made for paths that went missing.
    placeholders: Vec<MountPoint>,
}

/// What the sandbox shows at a protected path.
enum Seen {
    Protected,
    Exposed(File),
    Missing,
}

impl Watcher {
    fn run(&mut self, bwrap: libc::pid_t) -> io::Result<()> {
        let Some(view) = self.open_view(bwrap)? else {
            return Ok(());
        };
        // Without inotify, such as when the user's watches are used up, the
        // regular checks still notice a replacement, only later.
        let events = inotify();
        let mut missing: Vec<Option<Instant>> = vec![None; self.protections.len()];
        let mut repeats = 0;
        loop {
            // Before the check, so a replacement during it is an event.
            if let Some(events) = &events {
                self.add_watches(events);
            }
            let mut changed = false;
            for (protection, missing) in self.protections.iter().zip(&mut missing) {
                let path = &protection.path;
                let failed = |error: io::Error| {
                    io::Error::other(format!(
                        "{} was created, replaced or removed while the command ran, and fnox could not \
                         protect it in the sandbox, so it stopped the command: {error}",
                        path.display()
                    ))
                };
                // While a link leads to a hidden path, there is nothing to hide
                // here, and what it leads to has a protection of its own.
                if protection.kind == Kind::Hidden
                    && links_to_hidden(path, self.hidden.iter().map(PathBuf::as_path))
                {
                    *missing = None;
                    continue;
                }
                match look(&view.root, path).map_err(failed)? {
                    Seen::Protected => *missing = None,
                    Seen::Exposed(file) => {
                        match view.protect(&file, protection.kind) {
                            Ok(()) => {
                                tracing::debug!(path = %path.display(), "protected a new or replaced path in the sandbox")
                            }
                            // It was replaced or removed once more before the
                            // mount, so look at what is there now.
                            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                            Err(error) => return Err(failed(error)),
                        }
                        *missing = None;
                        // It may have been replaced once more meanwhile.
                        changed = true;
                    }
                    // The command can't create it, and if something else does
                    // it is exposed until the next check.
                    Seen::Missing if !protection.keep => {}
                    Seen::Missing
                        if protection
                            .git_dir
                            .as_ref()
                            .is_some_and(|dir| dir.symlink_metadata().is_err()) =>
                    {
                        *missing = None;
                    }
                    Seen::Missing => {
                        let since = *missing.get_or_insert_with(Instant::now);
                        if since.elapsed() >= MISSING_GRACE {
                            match MountPoint::acquire(path.clone()) {
                                Ok(point) => self.placeholders.extend(point),
                                // Something else just created it.
                                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                                // Waiting for the directory to come back would
                                // let the command create both, and fnox would
                                // read that file outside the sandbox later. A
                                // placeholder for the directory would block
                                // whatever wants to make it again.
                                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                                    return Err(failed(io::Error::other(
                                        "its directory was removed, so the command could create it",
                                    )));
                                }
                                Err(error) => return Err(failed(error)),
                            }
                            changed = true;
                        }
                    }
                }
            }
            if changed {
                repeats += 1;
                if repeats > MAX_REPEATS {
                    return Err(io::Error::other(
                        "hidden files kept being replaced while the command ran, so fnox stopped it",
                    ));
                }
                continue;
            }
            repeats = 0;
            if self.wait(events.as_ref(), Some(CHECK_INTERVAL))? {
                return Ok(());
            }
        }
    }

    /// The sandbox's mounts, once `bwrap` has made all of them. `None` if the
    /// command ended first.
    fn open_view(&self, bwrap: libc::pid_t) -> io::Result<Option<View>> {
        let mut failing: Option<Instant> = None;
        loop {
            match View::open(bwrap) {
                Ok(Some(view)) => return Ok(Some(view)),
                Ok(None) => failing = None,
                Err(error) if is_gone(&error) => failing = None,
                // Access can be denied for a moment while `bwrap` changes
                // its privileges.
                Err(error) => {
                    if failing.get_or_insert_with(Instant::now).elapsed() > OPEN_TIMEOUT {
                        return Err(io::Error::other(format!(
                            "fnox cannot check that hidden files stay hidden in the bwrap \
                             sandbox, so it stopped the command: {error}"
                        )));
                    }
                }
            }
            if self.wait(None, Some(Duration::from_millis(5)))? {
                return Ok(None);
            }
        }
    }

    /// Watches the directories that hold the protected paths, or the nearest
    /// one that exists, and the ones that hold a symlink on the way. Adding one
    /// again changes nothing, unless it was replaced.
    fn add_watches(&self, events: &OwnedFd) {
        let mask = libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_MOVED_FROM
            | libc::IN_MOVED_TO
            | libc::IN_ONLYDIR;
        let mut watched = HashSet::new();
        let links: Vec<PathBuf> = self
            .protections
            .iter()
            .filter_map(|protection| Some(first_link(&protection.path)?.path))
            .collect();
        let paths = self.protections.iter().map(|protection| &protection.path);
        for path in paths.chain(&links) {
            for parent in path.ancestors().skip(1) {
                if !watched.insert(parent) {
                    break;
                }
                let Ok(name) = CString::new(parent.as_os_str().as_bytes()) else {
                    break;
                };
                // SAFETY: `name` is a C string that outlives the call.
                let added =
                    unsafe { libc::inotify_add_watch(events.as_raw_fd(), name.as_ptr(), mask) };
                if added >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::NotFound {
                    break;
                }
            }
        }
    }

    /// Waits for an event that may concern a protected path, or `timeout`.
    /// Returns whether the watch has been dropped.
    fn wait(&self, events: Option<&OwnedFd>, timeout: Option<Duration>) -> io::Result<bool> {
        let entry = |fd: RawFd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // A negative descriptor is ignored.
        let mut fds = [
            entry(self.stopped.as_raw_fd()),
            entry(events.map_or(-1, AsRawFd::as_raw_fd)),
        ];
        let deadline = timeout.map(|timeout| Instant::now() + timeout);
        loop {
            let left = deadline.map_or(-1, |deadline| {
                let left = deadline.saturating_duration_since(Instant::now());
                // Rounded up, so it doesn't spin through the last millisecond
                left.as_micros().div_ceil(1000) as libc::c_int
            });
            // SAFETY: `fds` holds two entries.
            if unsafe { libc::poll(fds.as_mut_ptr(), 2, left) } < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
                return Ok(false);
            }
            if fds[0].revents != 0 {
                return Ok(true);
            }
            let Some(events) = events.filter(|_| fds[1].revents != 0) else {
                return Ok(false);
            };
            // One batch at a time, so a busy directory can't hold up the
            // check; what is left ends the next wait at once.
            let mut buffer = [0u8; 16 * 1024];
            // SAFETY: the buffer is as long as stated.
            let length =
                unsafe { libc::read(events.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
            // Every path is checked, unless only other files changed, as when
            // the command writes many files in the project.
            let batch = usize::try_from(length).map_or(&[][..], |length| &buffer[..length]);
            if batch.is_empty()
                || concerns(batch, &self.names)
                || deadline.is_some_and(|deadline| Instant::now() >= deadline)
            {
                return Ok(false);
            }
        }
    }
}

fn names_in(protections: &[Protection]) -> HashSet<OsString> {
    protections
        .iter()
        .flat_map(|protection| protection.path.iter())
        .map(OsStr::to_os_string)
        .collect()
}

/// Whether one of the inotify events in `batch` is for one of `names`. One
/// without a name, such as for lost events or a removed directory, counts.
fn concerns(mut batch: &[u8], names: &HashSet<OsString>) -> bool {
    const HEADER: usize = size_of::<libc::inotify_event>();
    while let Some((header, rest)) = batch.split_at_checked(HEADER) {
        // The last field of the header is the length of the padded name.
        let length = u32::from_ne_bytes(header[HEADER - 4..].try_into().expect("four bytes"));
        let Some((name, rest)) = rest.split_at_checked(length as usize) else {
            return true;
        };
        let name = name.split(|&byte| byte == 0).next().unwrap_or_default();
        if name.is_empty() || names.contains(OsStr::from_bytes(name)) {
            return true;
        }
        batch = rest;
    }
    false
}

fn inotify() -> Option<OwnedFd> {
    // SAFETY: takes only flags, and a returned descriptor is ours.
    unsafe {
        let fd = libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK);
        (fd >= 0).then(|| OwnedFd::from_raw_fd(fd))
    }
}

/// The sandbox's filesystem and the namespaces it belongs to.
struct View {
    root: File,
    mounts: File,
    /// The user namespace that owns the mounts.
    user: OwnedFd,
}

impl View {
    /// `None` until the sandbox of the `bwrap` process is complete.
    fn open(bwrap: libc::pid_t) -> io::Result<Option<Self>> {
        // The process that sets up the mounts and then waits in the sandbox.
        let Some(pid) = children(bwrap)?.first().copied() else {
            return Ok(None);
        };
        let root = mount_point::open_path(Path::new(&format!("/proc/{pid}/root")), 0)?;
        // `bwrap` switches to the new root only when everything is mounted.
        let ready = look(&root, &Path::new(SANDBOX_DIR).join("fnox"))?;
        if !matches!(ready, Seen::Protected) {
            return Ok(None);
        }
        let mounts = File::open(format!("/proc/{pid}/ns/mnt"))?;
        // SAFETY: the ioctl takes no argument and returns a new descriptor.
        let user = unsafe {
            let fd = libc::ioctl(mounts.as_raw_fd(), libc::NS_GET_USERNS);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        Ok(Some(Self { root, mounts, user }))
    }

    /// Mounts over `target`, which was opened in this view. A process has to
    /// join the sandbox's namespaces for that, so a child does.
    fn protect(&self, target: &File, kind: Kind) -> io::Result<()> {
        let metadata = target.metadata()?;
        if metadata.is_symlink() {
            // A mount would go over what it points at, not over the link.
            return Err(io::Error::other("it is a symlink now"));
        }
        let mount = match kind {
            Kind::ReadOnly => Mount::ReadOnly,
            Kind::Pinned => Mount::Same,
            Kind::Hidden if metadata.is_dir() => Mount::EmptyDir,
            Kind::Hidden => Mount::EmptyFile,
        };
        // SAFETY: the child only makes system calls before `_exit`.
        let pid = unsafe { libc::fork() };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            // SAFETY: as above. An errno fits in an exit status.
            unsafe {
                let failed = join_and_mount(
                    self.user.as_raw_fd(),
                    self.mounts.as_raw_fd(),
                    target.as_raw_fd(),
                    mount,
                )
                .is_none();
                libc::_exit(if failed {
                    (*libc::__errno_location()).clamp(1, 255)
                } else {
                    0
                });
            }
        }
        let mut status = 0;
        // SAFETY: waits for the child forked above.
        while unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        if !libc::WIFEXITED(status) {
            return Err(io::Error::other("the process that mounts over it died"));
        }
        match libc::WEXITSTATUS(status) {
            0 => Ok(()),
            errno => Err(io::Error::from_raw_os_error(errno)),
        }
    }
}

/// What the sandbox shows at `path`, which is absolute and has no symlinks.
/// Something is mounted there if it is on another mount than its parent. A
/// path that fnox may not reach is missing for the command too, which runs as
/// the same user.
fn look(root: &File, path: &Path) -> io::Result<Seen> {
    let missing = |error: &io::Error| {
        matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
        )
    };
    let (parent, leaf) = match mount_point::pinned_below(root.try_clone()?, path) {
        Ok(pinned) => pinned,
        Err(error) if missing(&error) => return Ok(Seen::Missing),
        Err(error)
            if error.kind() == io::ErrorKind::NotADirectory && file_in_the_way(root, path) =>
        {
            return Ok(Seen::Missing);
        }
        Err(error) => return Err(error),
    };
    let file = match mount_point::open_path(&leaf, libc::O_NOFOLLOW) {
        Ok(file) => file,
        Err(error) if missing(&error) => return Ok(Seen::Missing),
        Err(error) => return Err(error),
    };
    Ok(if mount_id(&file)? == mount_id(&parent)? {
        Seen::Exposed(file)
    } else {
        Seen::Protected
    })
}

/// Whether an ancestor of `path` is a file, so nothing can be at `path`. A
/// symlink there is not one: it could lead the command somewhere else.
fn file_in_the_way(root: &File, path: &Path) -> bool {
    path.ancestors()
        .skip(1)
        // The nearest one whose own ancestors are all directories
        .find_map(|ancestor| mount_point::pinned_below(root.try_clone().ok()?, ancestor).ok())
        .and_then(|(_parent, leaf)| {
            let file = mount_point::open_path(&leaf, libc::O_NOFOLLOW).ok()?;
            file.metadata().ok()
        })
        .is_some_and(|metadata| !metadata.is_symlink() && !metadata.is_dir())
}

fn mount_id(file: &File) -> io::Result<u64> {
    std::fs::read_to_string(format!("/proc/self/fdinfo/{}", file.as_raw_fd()))?
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:")?.trim().parse().ok())
        .ok_or_else(|| io::Error::other("the kernel does not report mount IDs"))
}

#[derive(Clone, Copy)]
enum Mount {
    /// `/dev/null`, as `bwrap` mounts it over a file.
    EmptyFile,
    /// A fresh tmpfs, as `bwrap` mounts it over a directory.
    EmptyDir,
    /// The target itself, read-only.
    ReadOnly,
    /// The target itself, as it is.
    Same,
}

// From the kernel's `linux/mount.h`; `libc` has them for few targets.
const OPEN_TREE_CLONE: libc::c_int = 1;
const MOVE_MOUNT_F_EMPTY_PATH: libc::c_int = 0x4;
const MOVE_MOUNT_T_EMPTY_PATH: libc::c_int = 0x40;
const FSOPEN_CLOEXEC: libc::c_int = 1;
const FSMOUNT_CLOEXEC: libc::c_int = 1;
const FSCONFIG_SET_STRING: libc::c_int = 1;
const FSCONFIG_CMD_CREATE: libc::c_int = 6;
const MOUNT_ATTR_RDONLY: u64 = 0x1;
const MOUNT_ATTR_NOSUID: u64 = 0x2;
const MOUNT_ATTR_NODEV: u64 = 0x4;

#[repr(C)]
struct MountAttr {
    attr_set: u64,
    attr_clr: u64,
    propagation: u64,
    userns_fd: u64,
}

/// Joins the namespaces and mounts over `target`. `None` leaves the reason in
/// errno.
///
/// # Safety
///
/// For a freshly forked child, which must end with `_exit`: it changes the
/// namespaces of the process. Only makes system calls.
unsafe fn join_and_mount(user: RawFd, mounts: RawFd, target: RawFd, mount: Mount) -> Option<()> {
    let checked = |result: libc::c_long| (result >= 0).then_some(result as libc::c_int);
    let empty = c"".as_ptr();
    let null = std::ptr::null::<libc::c_char>();
    // SAFETY: every pointer is to a static string, null where the kernel
    // allows it, or to `attributes`, whose size is passed along.
    unsafe {
        // It fails with EINVAL when fnox is in that namespace already, as
        // when root runs it. If it was needed, the next call fails.
        if libc::setns(user, libc::CLONE_NEWUSER) < 0 && *libc::__errno_location() != libc::EINVAL {
            return None;
        }
        checked(libc::setns(mounts, libc::CLONE_NEWNS).into())?;
        let clone_flags = OPEN_TREE_CLONE | libc::O_CLOEXEC;
        let (tree, attr_set) = match mount {
            Mount::EmptyFile => (
                checked(libc::syscall(
                    libc::SYS_open_tree,
                    libc::AT_FDCWD,
                    c"/dev/null".as_ptr(),
                    clone_flags,
                ))?,
                MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
            ),
            Mount::ReadOnly | Mount::Same => (
                checked(libc::syscall(
                    libc::SYS_open_tree,
                    target,
                    empty,
                    clone_flags | libc::AT_EMPTY_PATH | libc::AT_RECURSIVE,
                ))?,
                if matches!(mount, Mount::ReadOnly) {
                    MOUNT_ATTR_RDONLY
                } else {
                    0
                },
            ),
            Mount::EmptyDir => {
                let context = checked(libc::syscall(
                    libc::SYS_fsopen,
                    c"tmpfs".as_ptr(),
                    FSOPEN_CLOEXEC,
                ))?;
                checked(libc::syscall(
                    libc::SYS_fsconfig,
                    context,
                    FSCONFIG_SET_STRING,
                    c"mode".as_ptr(),
                    c"0755".as_ptr(),
                    0,
                ))?;
                checked(libc::syscall(
                    libc::SYS_fsconfig,
                    context,
                    FSCONFIG_CMD_CREATE,
                    null,
                    null,
                    0,
                ))?;
                (
                    checked(libc::syscall(
                        libc::SYS_fsmount,
                        context,
                        FSMOUNT_CLOEXEC,
                        0,
                    ))?,
                    MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV,
                )
            }
        };
        let attributes = MountAttr {
            attr_set,
            attr_clr: 0,
            propagation: 0,
            userns_fd: 0,
        };
        checked(libc::syscall(
            libc::SYS_mount_setattr,
            tree,
            empty,
            libc::AT_EMPTY_PATH | libc::AT_RECURSIVE,
            &raw const attributes,
            size_of::<MountAttr>(),
        ))?;
        checked(libc::syscall(
            libc::SYS_move_mount,
            tree,
            empty,
            target,
            empty,
            MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_EMPTY_PATH,
        ))?;
    }
    Some(())
}

#[test]
fn a_path_below_a_file_is_missing_and_one_below_a_link_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let home = std::fs::canonicalize(dir.path()).unwrap();
    let root = File::open("/").unwrap();
    let missing =
        |path: &str| look(&root, &home.join(path)).map(|seen| matches!(seen, Seen::Missing));
    assert!(missing("none/config.json").unwrap());
    std::fs::write(home.join("file"), "").unwrap();
    assert!(missing("file/config.json").unwrap());
    assert!(missing("file/deeper/config.json").unwrap());
    assert!(!missing("file").unwrap());
    std::os::unix::fs::symlink("file", home.join("link")).unwrap();
    assert!(missing("link/config.json").is_err());
}

#[test]
fn only_events_for_protected_names_matter() {
    let names = names_in(&[Protection {
        path: PathBuf::from("/home/me/.config/gh"),
        kind: Kind::Hidden,
        keep: false,
        git_dir: None,
    }]);
    let event = |name: &[u8]| {
        let mut event = vec![0u8; size_of::<libc::inotify_event>() - 4];
        event.extend((name.len() as u32).to_ne_bytes());
        event.extend(name);
        event
    };
    assert!(!concerns(&event(b"main.rs\0\0"), &names));
    assert!(concerns(&event(b".config\0"), &names));
    let both = [event(b"main.rs\0\0"), event(b"gh\0\0")].concat();
    assert!(concerns(&both, &names));
    // Lost events and removed directories have no name.
    assert!(concerns(&event(b""), &names));
}
