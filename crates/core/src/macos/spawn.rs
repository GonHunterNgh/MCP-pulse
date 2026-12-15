use std::fmt;
use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;

static SPAWN_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CleanStdio {
    #[default]
    Null,
    Piped,
    Inherit,
}

impl CleanStdio {
    fn into_stdio(self) -> Stdio {
        match self {
            CleanStdio::Null => Stdio::null(),
            CleanStdio::Piped => Stdio::piped(),
            CleanStdio::Inherit => Stdio::inherit(),
        }
    }
}

#[derive(Clone)]
pub struct CleanSpawnSpec {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env: Vec<(String, String)>,
    pub clear_env: bool,
    pub path_env: Option<String>,
    pub stdin: CleanStdio,
    pub stdout: CleanStdio,
    pub stderr: CleanStdio,
    pub new_process_group: bool,
}

impl Default for CleanSpawnSpec {
    fn default() -> Self {
        Self {
            program: PathBuf::new(),
            args: Vec::new(),
            cwd: None,
            env: Vec::new(),
            clear_env: true,
            path_env: None,
            stdin: CleanStdio::Null,
            stdout: CleanStdio::Null,
            stderr: CleanStdio::Null,
            new_process_group: true,
        }
    }
}

impl fmt::Debug for CleanSpawnSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let env_keys: Vec<&str> = self.env.iter().map(|(k, _)| k.as_str()).collect();
        f.debug_struct("CleanSpawnSpec")
            .field("program", &self.program)
            .field("args_len", &self.args.len())
            .field("cwd", &self.cwd)
            .field("env_keys", &env_keys)
            .field("clear_env", &self.clear_env)
            .field("has_path_env", &self.path_env.is_some())
            .field("stdin", &self.stdin)
            .field("stdout", &self.stdout)
            .field("stderr", &self.stderr)
            .field("new_process_group", &self.new_process_group)
            .finish()
    }
}

/// Central clean process spawn wrapper (`SPEC_V2_3.md §2.3`):
/// - Serialized across `fork`/`exec` by global `SPAWN_LOCK`
/// - Collision-free exact target FD remapping (`keep_fd_map: &[(src_fd, target_fd)]`)
/// - Marks all other FDs `3..kern.maxfilesperproc` `FD_CLOEXEC` in async-signal-safe `pre_exec`
///   without calling `close()` (preserving Rust `Command`'s internal exec-error pipe) and without
///   calling `getdtablesize()` or capping down to lowered `RLIMIT_NOFILE.rlim_cur`
/// - Optional `setpgid(0, 0)` and live `PATH` injection
pub fn spawn_clean(spec: &CleanSpawnSpec, keep_fd_map: &[(RawFd, RawFd)]) -> io::Result<Child> {
    if spec.program.as_os_str().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "CleanSpawnSpec.program must not be empty",
        ));
    }

    let mut target_fds: Vec<RawFd> = Vec::with_capacity(keep_fd_map.len());
    for &(src_fd, target_fd) in keep_fd_map {
        if src_fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid negative source fd {src_fd}"),
            ));
        }
        if target_fd < 3 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("keep_fd_map target_fd {target_fd} must be >= 3"),
            ));
        }
        if target_fds.contains(&target_fd) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("duplicate keep_fd_map target_fd {target_fd}"),
            ));
        }
        target_fds.push(target_fd);
    }

    let _spawn_guard = SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let max_fd_sys = read_max_files_per_proc();
    let max_target = target_fds.iter().copied().max().unwrap_or(2);
    let sweep_end = max_fd_sys.max(max_target.saturating_add(1));

    let mut temp_owned_fds: Vec<OwnedFd> = Vec::new();
    let mut resolved_pairs: Vec<(RawFd, RawFd)> = Vec::with_capacity(keep_fd_map.len());
    let min_safe_fd = max_target.saturating_add(1);

    for &(src_fd, target_fd) in keep_fd_map {
        if src_fd != target_fd && target_fds.contains(&src_fd) {
            // Avoid clobbering `src_fd` when another pair writes to `target_fd == src_fd`.
            let duped = unsafe { libc::fcntl(src_fd, libc::F_DUPFD_CLOEXEC, min_safe_fd) };
            if duped == -1 {
                return Err(io::Error::last_os_error());
            }
            let owned = unsafe { OwnedFd::from_raw_fd(duped) };
            resolved_pairs.push((owned.as_raw_fd(), target_fd));
            temp_owned_fds.push(owned);
        } else {
            resolved_pairs.push((src_fd, target_fd));
        }
    }

    // Reserve any currently-free target_fd with a CLOEXEC `/dev/null` fd in parent while holding
    // `SPAWN_LOCK` so Rust `Command::spawn()` internal pipes cannot land on `target_fd`.
    if !target_fds.is_empty() {
        let null_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC)
            .open("/dev/null")?;
        for &target_fd in &target_fds {
            let probe =
                unsafe { libc::fcntl(null_file.as_raw_fd(), libc::F_DUPFD_CLOEXEC, target_fd) };
            if probe >= 0 {
                let owned = unsafe { OwnedFd::from_raw_fd(probe) };
                if probe == target_fd {
                    temp_owned_fds.push(owned);
                }
                // Otherwise `probe > target_fd`, meaning `target_fd` is already occupied in parent;
                // dropping `owned` closes `probe` immediately without touching `target_fd`.
            }
        }
    }

    let mut cmd = Command::new(&spec.program);
    cmd.args(&spec.args);
    if spec.clear_env {
        cmd.env_clear();
    }
    for (k, v) in &spec.env {
        cmd.env(k, v);
    }
    if let Some(ref path_val) = spec.path_env {
        cmd.env("PATH", path_val);
    }
    if let Some(ref cwd) = spec.cwd {
        cmd.current_dir(cwd);
    }
    cmd.stdin(spec.stdin.into_stdio())
        .stdout(spec.stdout.into_stdio())
        .stderr(spec.stderr.into_stdio());

    let new_pgid = spec.new_process_group;
    // SAFETY: Closure performs strictly async-signal-safe syscalls (`dup2`, `fcntl`, `setpgid`)
    // and zero heap allocations on pre-allocated slices captured by move.
    unsafe {
        cmd.pre_exec(move || {
            for &(src_fd, target_fd) in resolved_pairs.iter() {
                if src_fd != target_fd {
                    if libc::dup2(src_fd, target_fd) == -1 {
                        return Err(io::Error::last_os_error());
                    }
                } else if libc::fcntl(target_fd, libc::F_SETFD, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
            }

            for fd in 3..sweep_end {
                let mut is_target = false;
                for &t in target_fds.iter() {
                    if t == fd {
                        is_target = true;
                        break;
                    }
                }
                if !is_target {
                    let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
                }
            }

            if new_pgid && libc::setpgid(0, 0) == -1 {
                return Err(io::Error::last_os_error());
            }

            Ok(())
        });
    }

    let child = cmd.spawn();
    drop(temp_owned_fds);
    child
}

fn read_max_files_per_proc() -> RawFd {
    const FALLBACK_MAX_FD: RawFd = 65_536;
    let name = b"kern.maxfilesperproc\0";
    let mut val: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr() as *const libc::c_char,
            (&mut val as *mut libc::c_int) as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && val > 3 {
        val
    } else {
        FALLBACK_MAX_FD
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tempfile::TempDir;

    #[test]
    fn test_spawn_clean_exact_fd3_when_fd3_occupied_in_parent() {
        let tmp = TempDir::new().unwrap();

        // Ensure FD 3 is actively occupied in the parent process with exclusive single ownership
        // (wait briefly if a parallel test holds FD 3 temporarily so we don't race its drop).
        let mut occupied_guard: Option<OwnedFd> = None;
        for _ in 0..150 {
            if unsafe { libc::fcntl(3, libc::F_GETFD) } == -1 {
                let sentinel = File::create(tmp.path().join("fd3_sentinel.txt")).unwrap();
                if sentinel.as_raw_fd() == 3 {
                    occupied_guard = Some(OwnedFd::from(sentinel));
                    break;
                }
            } else {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        assert_ne!(
            unsafe { libc::fcntl(3, libc::F_GETFD) },
            -1,
            "FD 3 must be occupied in parent before spawn"
        );

        let mut pipe_fds = [-1 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let read_end = unsafe { OwnedFd::from_raw_fd(pipe_fds[0]) };
        let write_end = unsafe { OwnedFd::from_raw_fd(pipe_fds[1]) };
        unsafe {
            libc::fcntl(read_end.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
            libc::fcntl(write_end.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        }
        assert!(write_end.as_raw_fd() > 3);

        let spec = CleanSpawnSpec {
            program: PathBuf::from("/bin/sh"),
            args: vec!["-c".into(), "printf 'ok-fd3' >&3".into()],
            path_env: Some("/usr/bin:/bin".into()),
            stdin: CleanStdio::Null,
            stdout: CleanStdio::Null,
            stderr: CleanStdio::Piped,
            new_process_group: true,
            ..Default::default()
        };

        let mut child = spawn_clean(&spec, &[(write_end.as_raw_fd(), 3)]).unwrap();
        let child_pid = child.id() as libc::pid_t;
        let child_pgid = unsafe { libc::getpgid(child_pid) };
        if child_pgid > 0 {
            assert_eq!(child_pgid, child_pid, "child must run in its own PGID");
        }
        drop(write_end);

        let mut buf = String::new();
        let mut reader = File::from(read_end);
        reader.read_to_string(&mut buf).unwrap();
        let status = child.wait().unwrap();
        assert!(status.success(), "child exit status={status}");
        assert_eq!(buf, "ok-fd3");

        // Parent's FD 3 remained untouched and valid.
        assert_ne!(unsafe { libc::fcntl(3, libc::F_GETFD) }, -1);
        drop(occupied_guard);
    }

    #[test]
    fn test_concurrent_fd_open_during_spawn_never_leaks_fd() {
        let tmp = TempDir::new().unwrap();
        let sentinel_path = tmp.path().join("leaked_without_cloexec.marker");
        let mut sentinel_file = File::create(&sentinel_path).unwrap();
        sentinel_file.write_all(b"secret").unwrap();
        // Deliberately clear FD_CLOEXEC in parent to prove spawn_clean closes it via FD_CLOEXEC!
        assert_eq!(
            unsafe { libc::fcntl(sentinel_file.as_raw_fd(), libc::F_SETFD, 0) },
            0
        );

        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = Arc::clone(&stop);
        let marker_dir = tmp.path().to_path_buf();
        let opener_handle = std::thread::spawn(move || {
            let mut idx = 0usize;
            while !stop_t.load(Ordering::Relaxed) {
                let p = marker_dir.join(format!("concurrent_{}.tmp", idx % 4));
                if let Ok(f) = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open(&p)
                {
                    // Deliberately clear FD_CLOEXEC to stress FD leak protection.
                    unsafe { libc::fcntl(f.as_raw_fd(), libc::F_SETFD, 0) };
                    std::thread::yield_now();
                    drop(f);
                }
                idx += 1;
            }
        });

        let sentinel_fd = sentinel_file.as_raw_fd();
        for _ in 0..5 {
            let spec = CleanSpawnSpec {
                program: PathBuf::from("/bin/sleep"),
                args: vec!["0.4".into()],
                stdin: CleanStdio::Null,
                stdout: CleanStdio::Null,
                stderr: CleanStdio::Null,
                new_process_group: true,
                ..Default::default()
            };
            let mut child = spawn_clean(&spec, &[]).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(40));
            let fds = crate::macos::fd_probe::probe_process_fds(child.id()).unwrap();
            let leaked_sentinel = fds
                .vnodes
                .iter()
                .any(|v| v.fd == sentinel_fd || v.path.ends_with("leaked_without_cloexec.marker"));
            let leaked_concurrent = fds
                .vnodes
                .iter()
                .any(|v| v.path.contains("concurrent_") && v.path.ends_with(".tmp"));
            let _ = child.kill();
            let _ = child.wait();
            assert!(!leaked_sentinel, "parent non-CLOEXEC fd leaked into child");
            assert!(
                !leaked_concurrent,
                "concurrently opened non-CLOEXEC fd leaked into child"
            );
        }

        stop.store(true, Ordering::Relaxed);
        opener_handle.join().unwrap();
    }
}
