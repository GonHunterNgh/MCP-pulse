use std::fs::{self, File, Permissions};
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use mcp_pulse_core::fs_sync::{
    atomic_write_0600, full_fsync_dir, full_fsync_file, zero_and_unlink,
};
use mcp_pulse_core::macos::code_sign::{
    verify_peer_audit_token, PeerAuditToken, PeerCodeSignStatus,
};
use mcp_pulse_core::macos::fd_probe::{probe_capabilities, probe_process_fds, TSI_S_ESTABLISHED};
use mcp_pulse_core::macos::proc_collect::{collect_all_processes, verify_pid_identity};
use mcp_pulse_core::macos::sys_memory::{read_system_memory, MemoryPressure};
use mcp_pulse_core::paths::AppPaths;
use secrecy::ExposeSecret;
use tempfile::TempDir;

#[test]
fn test_read_system_memory_sanity() {
    let mem = read_system_memory().expect("read_system_memory should succeed on macOS");
    println!("[PoC] SystemMemory: {mem:?}");

    assert!(mem.total_bytes > 1024 * 1024 * 1024, "total RAM > 1 GiB");
    assert!(mem.used_bytes > 0, "used RAM > 0");
    assert!(
        mem.used_bytes <= mem.total_bytes,
        "used_bytes ({}) <= total_bytes ({})",
        mem.used_bytes,
        mem.total_bytes
    );
    assert!(mem.wired_bytes > 0, "wired_bytes > 0");
    assert!(
        matches!(
            mem.pressure,
            MemoryPressure::Normal | MemoryPressure::Warn | MemoryPressure::Critical
        ),
        "expected valid macOS pressure level, got {:?}",
        mem.pressure
    );
}

#[test]
fn test_child_sleep_helper() {
    if let Some(ms) = std::env::var_os("MCP_PULSE_CHILD_SLEEP_MS") {
        let millis: u64 = ms.to_string_lossy().parse().unwrap_or(2000);
        thread::sleep(Duration::from_millis(millis));
    }
}

#[test]
fn test_collect_all_processes_and_secret_redaction() {
    let secret_val = "super-secret-token-value-12345";
    let current_exe = std::env::current_exe().expect("current_exe");
    let mut child = Command::new(&current_exe)
        .args(["--exact", "test_child_sleep_helper"])
        .env("TEST_SECRET_API_KEY", secret_val)
        .env("MCP_PULSE_CHILD_SLEEP_MS", "5000")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn child test binary");

    // Allow execve to settle
    thread::sleep(Duration::from_millis(50));

    let procs = collect_all_processes().expect("collect_all_processes should succeed");
    assert!(!procs.is_empty(), "process list should not be empty");

    let self_pid = std::process::id();
    let self_proc = procs
        .iter()
        .find(|p| p.pid == self_pid)
        .expect("current test PID must appear in collect_all_processes");
    println!(
        "[PoC] Self process: pid={}, phys_footprint_bytes={}, resident_bytes={}, start_abstime={}, exe={}",
        self_proc.pid,
        self_proc.phys_footprint_bytes,
        self_proc.resident_bytes,
        self_proc.start_abstime,
        self_proc.exe_path
    );
    assert!(self_proc.phys_footprint_bytes > 0);
    assert!(self_proc.start_abstime > 0);
    assert!(!self_proc.exe_path.is_empty());

    let child_pid = child.id();
    let child_proc = procs
        .iter()
        .find(|p| p.pid == child_pid)
        .expect("spawned child PID must appear in collect_all_processes");

    assert_eq!(child_proc.ppid, self_pid);
    assert!(
        child_proc.exe_path.contains("macos_telemetry_poc"),
        "expected exe_path containing macos_telemetry_poc, got {}",
        child_proc.exe_path
    );
    assert!(
        child_proc
            .args
            .iter()
            .any(|a| a == "test_child_sleep_helper"),
        "expected arg 'test_child_sleep_helper' in {:?}",
        child_proc.args
    );
    assert!(child_proc.cwd.is_some(), "child should have a readable cwd");

    let found_env = child_proc
        .env_pairs_redacted_handle
        .iter()
        .find(|(k, _)| k == "TEST_SECRET_API_KEY")
        .expect("KERN_PROCARGS2 must parse child envp");
    assert_eq!(found_env.1.expose_secret(), secret_val);
    assert!(
        !child_proc
            .env_pairs_redacted_handle
            .iter()
            .any(|(k, _)| k == "executable_cdhash" || k == "main_stack"),
        "apple[] auxiliary entries must not leak into envp: {:?}",
        child_proc.env_pairs_redacted_handle
    );

    let debug_str = format!("{child_proc:?}");
    assert!(
        !debug_str.contains(secret_val),
        "Debug formatting MUST redact secret env values! Got: {debug_str}"
    );

    let id = verify_pid_identity(child_pid)
        .expect("verify_pid_identity should succeed")
        .expect("live child should have ProcessIdentity");
    assert_eq!(id.pid, child_pid);
    assert_eq!(id.start_abstime, child_proc.start_abstime);
    assert_eq!(id.exe_path, child_proc.exe_path);

    let missing = verify_pid_identity(999_999_999).expect("nonexistent PID returns Ok(None)");
    assert!(missing.is_none());

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn test_fd_probe_pipe_eof_and_capabilities() {
    let caps = probe_capabilities();
    println!("[PoC] FdProbeCapabilities on this macOS: {caps:?}");

    let mut child = Command::new("/bin/sleep")
        .arg("5")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn /bin/sleep with piped stdin");

    thread::sleep(Duration::from_millis(30));

    let before = probe_process_fds(child.id()).expect("probe_process_fds before drop");
    let pipe_before = before
        .pipes
        .iter()
        .find(|p| p.fd == 0)
        .expect("child fd 0 should be detected as PIPE");
    println!("[PoC] Child stdin pipe BEFORE parent drop: {pipe_before:?}");
    assert!(
        !pipe_before.is_eof,
        "pipe should NOT be EOF while write end is open"
    );

    // Drop parent write-end of stdin pipe
    drop(child.stdin.take());
    thread::sleep(Duration::from_millis(30));

    let after = probe_process_fds(child.id()).expect("probe_process_fds after drop");
    let pipe_after = after
        .pipes
        .iter()
        .find(|p| p.fd == 0)
        .expect("child fd 0 should still be a PIPE");
    println!("[PoC] Child stdin pipe AFTER parent drop: {pipe_after:?}");
    assert_eq!(
        pipe_after.is_eof, caps.pipe_eof_supported,
        "child pipe EOF detection must match empirical capability flag"
    );

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn test_fd_probe_tcp_socket_and_vnode() {
    let caps = probe_capabilities();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
    let listen_addr = listener.local_addr().expect("listener local_addr");

    let client = TcpStream::connect(listen_addr).expect("connect to loopback listener");
    let (_server_stream, _) = listener.accept().expect("accept loopback connection");
    let client_fd: OwnedFd = client.into();

    let tmp = TempDir::new().expect("tempdir");
    let marker_path = tmp.path().join("opened_vnode.txt");
    let marker_file = File::create(&marker_path).expect("create marker file");
    let marker_fd: OwnedFd = marker_file.into();

    let mut child = Command::new("/bin/sleep")
        .arg("5")
        .stdin(Stdio::from(client_fd))
        .stdout(Stdio::from(marker_fd))
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn /bin/sleep holding tcp socket and vnode");

    thread::sleep(Duration::from_millis(30));

    let summary = probe_process_fds(child.id()).expect("probe_process_fds on child");
    println!("[PoC] Child TCP + Vnode FdSummary: {summary:?}");

    let sock = summary
        .sockets
        .iter()
        .find(|s| s.fd == 0)
        .expect("child fd 0 should be detected as SOCKET");
    assert_eq!(sock.remote_port, Some(listen_addr.port()));
    assert!(sock.is_connected);
    if caps.socket_state_supported {
        assert_eq!(sock.tcp_state, Some(TSI_S_ESTABLISHED));
    }

    let vnode = summary
        .vnodes
        .iter()
        .find(|v| v.fd == 1)
        .expect("child fd 1 should be detected as VNODE");
    assert!(
        vnode.path.ends_with("opened_vnode.txt"),
        "expected vnode path ending in opened_vnode.txt, got {}",
        vnode.path
    );

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn test_app_paths_permissions_xattr_and_socket_fallback() {
    let tmp = TempDir::new().expect("tempdir");
    let fake_home = tmp.path();

    // Pre-create config_dir with overly permissive mode 0o755 to verify repair -> 0o700
    let pre_config = fake_home.join(".config").join("mcp-pulse");
    fs::create_dir_all(&pre_config).unwrap();
    fs::set_permissions(&pre_config, Permissions::from_mode(0o755)).unwrap();

    let paths = AppPaths::resolve_with_home(fake_home).expect("resolve_with_home");
    for dir in [
        &paths.config_dir,
        &paths.stash_dir,
        &paths.data_dir,
        &paths.backups_dir,
        &paths.audit_dir,
        &paths.logs_dir,
    ] {
        assert!(dir.is_dir(), "expected dir to exist: {}", dir.display());
        let mode = fs::metadata(dir).unwrap().mode() & 0o777;
        assert_eq!(mode, 0o700, "dir {} must be 0o700", dir.display());
    }

    // Verify Time Machine exclusion xattr is applied on config_dir and data_dir
    for dir in [&paths.config_dir, &paths.data_dir] {
        let c_path = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
        let c_attr =
            std::ffi::CString::new("com.apple.metadata:com_apple_backup_excludeItem").unwrap();
        let mut buf = [0u8; 128];
        let len = unsafe {
            libc::getxattr(
                c_path.as_ptr(),
                c_attr.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
                0,
            )
        };
        assert!(len > 0, "Time Machine xattr missing on {}", dir.display());
        assert!(buf[..len as usize].starts_with(b"bplist00"));
    }

    assert!(
        paths.socket_path.as_os_str().as_encoded_bytes().len() <= 103,
        "socket path must fit sun_path"
    );

    // Test sun_path > 103 fallback to /tmp/mcp-pulse-<uid>/pulse.sock
    let uid = unsafe { libc::getuid() };
    let tmp_sock_dir = PathBuf::from(format!("/tmp/mcp-pulse-{uid}"));
    let tmp_sock_dir_preexisted = tmp_sock_dir.exists();
    let long_home = fake_home.join("a_very_long_directory_name_to_exceed_103_bytes_limit_for_unix_domain_socket_paths_on_macos_kernel");
    fs::create_dir_all(&long_home).unwrap();
    let fallback_paths = AppPaths::resolve_with_home(&long_home).expect("fallback resolve");
    let sock_str = fallback_paths.socket_path.to_string_lossy();
    assert!(
        sock_str.starts_with("/tmp/mcp-pulse-") && sock_str.ends_with("/pulse.sock"),
        "expected /tmp/mcp-pulse-<uid>/pulse.sock fallback, got {sock_str}"
    );
    assert!(
        fallback_paths
            .socket_path
            .as_os_str()
            .as_encoded_bytes()
            .len()
            <= 103
    );
    let sock_parent = fallback_paths.socket_path.parent().unwrap();
    assert_eq!(fs::metadata(sock_parent).unwrap().mode() & 0o777, 0o700);
    let _ = fs::remove_dir(sock_parent);
    if !tmp_sock_dir_preexisted {
        let _ = fs::remove_dir(&tmp_sock_dir);
    }
}

#[test]
fn test_fs_sync_atomic_write_0600_and_zero_and_unlink() {
    let tmp = TempDir::new().expect("tempdir");
    let target = tmp.path().join("secret_stash.json");

    // Pre-create with 0o644 to prove atomic_write_0600 enforces 0o600
    {
        let mut f = File::create(&target).unwrap();
        f.write_all(b"old").unwrap();
        fs::set_permissions(&target, Permissions::from_mode(0o644)).unwrap();
        full_fsync_file(&f).expect("full_fsync_file");
    }
    full_fsync_dir(tmp.path()).expect("full_fsync_dir");

    let payload = b"{\"secret\":\"do-not-leak-me\"}";
    atomic_write_0600(&target, payload).expect("atomic_write_0600");

    assert_eq!(fs::read(&target).unwrap(), payload);
    assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o600);

    // Ensure no leftover .tmp files
    let entries: Vec<PathBuf> = fs::read_dir(tmp.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1, "no leftover temp files: {entries:?}");

    // Hardlink before zero_and_unlink to verify zeroing happened prior to unlink!
    let shadow_link = tmp.path().join("shadow_inode_observer");
    fs::hard_link(&target, &shadow_link).unwrap();

    zero_and_unlink(&target).expect("zero_and_unlink");
    assert!(!target.exists(), "target must be unlinked");

    let observed_after_zero = fs::read(&shadow_link).unwrap();
    assert_eq!(observed_after_zero.len(), payload.len());
    assert!(
        observed_after_zero.iter().all(|&b| b == 0),
        "bytes must be zeroed before unlink"
    );
}

#[test]
fn test_verify_peer_audit_token_codesign() {
    // Retrieve current process audit_token_t via Mach task_info(TASK_AUDIT_TOKEN)
    const TASK_AUDIT_TOKEN: u32 = 15;
    extern "C" {
        static mach_task_self_: libc::mach_port_t;
        fn task_info(
            target_task: libc::mach_port_t,
            flavor: u32,
            task_info_out: *mut u32,
            task_info_outCnt: *mut u32,
        ) -> libc::kern_return_t;
    }

    let mut token = [0u32; 8];
    let mut count = 8u32;
    let kr = unsafe {
        task_info(
            mach_task_self_,
            TASK_AUDIT_TOKEN,
            token.as_mut_ptr(),
            &mut count,
        )
    };
    assert_eq!(kr, libc::KERN_SUCCESS, "task_info(TASK_AUDIT_TOKEN) failed");

    let status = verify_peer_audit_token(PeerAuditToken(token), "dev.mcppulse.app");
    println!("[PoC] Self code_sign check vs dev.mcppulse.app: {status:?}");

    match status {
        PeerCodeSignStatus::IdentifierMismatch {
            actual: Some(actual_id),
            ..
        } => {
            assert!(!actual_id.is_empty());
            let matched = verify_peer_audit_token(PeerAuditToken(token), &actual_id);
            println!("[PoC] Self code_sign check vs actual ({actual_id}): {matched:?}");
            assert!(matches!(matched, PeerCodeSignStatus::Valid { .. }));
        }
        other => panic!("unexpected code_sign status for self binary: {other:?}"),
    }

    let invalid = verify_peer_audit_token(PeerAuditToken([0; 8]), "dev.mcppulse.app");
    assert!(matches!(
        invalid,
        PeerCodeSignStatus::UnsignedOrError { .. }
    ));
}
