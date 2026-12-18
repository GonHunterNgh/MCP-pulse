use std::mem::{size_of, zeroed};
use std::ptr;
use std::sync::OnceLock;

use secrecy::zeroize::Zeroize;
use secrecy::SecretString;
use sha2::{Digest, Sha256};

use crate::{CoreError, Result};

const PROC_ALL_PIDS: u32 = 1;
const DEFAULT_ARGMAX: usize = 1024 * 1024;

#[derive(Debug, Clone)]
pub struct RawProcess {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub uid: u32,
    pub start_abstime: u64,
    pub comm: String,
    pub exe_path: String,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub env_pairs_redacted_handle: Vec<(String, SecretString)>,
    pub phys_footprint_bytes: u64,
    pub resident_bytes: u64,
    pub user_time_ns: u64,
    pub sys_time_ns: u64,
    pub disk_read_bytes: u64,
    pub disk_write_bytes: u64,
    pub has_controlling_tty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub uid: u32,
    pub start_abstime: u64,
    pub exe_path: String,
    pub args_sha256: [u8; 32],
}

pub fn collect_all_processes() -> Result<Vec<RawProcess>> {
    let pids = list_all_pids()?;
    let my_uid = unsafe { libc::geteuid() };
    let argmax = query_argmax();
    let mut procargs_buf = vec![0u8; argmax];
    let mut result = Vec::with_capacity(pids.len());

    for pid in pids {
        if pid <= 0 {
            continue;
        }
        if let Some(proc_info) = collect_one_process(pid, my_uid, &mut procargs_buf) {
            result.push(proc_info);
        }
    }

    procargs_buf.zeroize();
    Ok(result)
}

pub fn verify_pid_identity(pid: u32) -> Result<Option<ProcessIdentity>> {
    if pid == 0 || pid > i32::MAX as u32 {
        return Ok(None);
    }
    let ipid = pid as libc::c_int;
    let Some(bsd) = read_bsdinfo(ipid) else {
        return Ok(None);
    };
    let Some(rusage) = read_rusage_v4(ipid) else {
        // Fallback: if rusage is inaccessible, cannot establish start_abstime reliably.
        return Ok(None);
    };
    let exe_path = read_pidpath(ipid);
    let mut buf = vec![0u8; query_argmax()];
    let (args, _) = read_procargs2(ipid, &mut buf, false);
    buf.zeroize();

    Ok(Some(ProcessIdentity {
        pid,
        ppid: bsd.pbi_ppid,
        pgid: bsd.pbi_pgid,
        uid: bsd.pbi_uid,
        start_abstime: rusage.ri_proc_start_abstime,
        exe_path,
        args_sha256: hash_args(&args),
    }))
}

pub fn collect_process_identity_with_meta(
    pid: u32,
) -> Result<Option<(ProcessIdentity, String, Vec<String>)>> {
    if pid == 0 || pid > i32::MAX as u32 {
        return Ok(None);
    }
    let ipid = pid as libc::c_int;
    let Some(bsd) = read_bsdinfo(ipid) else {
        return Ok(None);
    };
    let Some(rusage) = read_rusage_v4(ipid) else {
        return Ok(None);
    };
    let comm = crate::macos::c_char_array_to_string(&bsd.pbi_comm);
    let mut exe_path = read_pidpath(ipid);
    let mut buf = vec![0u8; query_argmax()];
    let (args, _) = read_procargs2(ipid, &mut buf, false);
    buf.zeroize();
    if exe_path.is_empty() {
        if let Some(arg0) = args.first() {
            exe_path = arg0.clone();
        }
    }
    let identity = ProcessIdentity {
        pid,
        ppid: bsd.pbi_ppid,
        pgid: bsd.pbi_pgid,
        uid: bsd.pbi_uid,
        start_abstime: rusage.ri_proc_start_abstime,
        exe_path,
        args_sha256: hash_args(&args),
    };
    Ok(Some((identity, comm, args)))
}

pub fn hash_args(args: &[String]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    for arg in args {
        hasher.update(arg.as_bytes());
        hasher.update([0u8]);
    }
    hasher.finalize().into()
}

pub fn is_pid_alive_non_zombie(pid: u32) -> bool {
    const SZOMB: u32 = 5;
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    let Some(bsd) = read_bsdinfo(pid as libc::c_int) else {
        return false;
    };
    bsd.pbi_status != SZOMB
}

pub fn read_process_footprint_bytes(pid: u32) -> Option<u64> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let ipid = pid as libc::c_int;
    if let Some(r) = read_rusage_v4(ipid) {
        Some(r.ri_phys_footprint)
    } else {
        read_taskinfo(ipid).map(|t| t.pti_resident_size)
    }
}

pub fn read_process_cwd(pid: u32) -> Option<String> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    read_cwd(pid as libc::c_int)
}

pub fn read_process_pidpath(pid: u32) -> Option<String> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let path = read_pidpath(pid as libc::c_int);
    if path.is_empty() {
        None
    } else {
        Some(path)
    }
}

pub fn read_process_args_and_env(
    pid: u32,
    parse_env: bool,
) -> (Vec<String>, Vec<(String, SecretString)>) {
    if pid == 0 || pid > i32::MAX as u32 {
        return (Vec::new(), Vec::new());
    }
    let mut buf = vec![0u8; query_argmax()];
    let res = read_procargs2(pid as libc::c_int, &mut buf, parse_env);
    buf.zeroize();
    res
}

/// Returns `(start_abstime, cpu_ns, disk_io_bytes)` via `proc_pid_rusage(RUSAGE_INFO_V4)`.
pub fn read_process_rusage_sample(pid: u32) -> Option<(u64, u64, u64)> {
    if pid == 0 || pid > i32::MAX as u32 {
        return None;
    }
    let r = read_rusage_v4(pid as libc::c_int)?;
    let cpu_ns =
        mach_ticks_to_ns(r.ri_user_time).saturating_add(mach_ticks_to_ns(r.ri_system_time));
    let disk_bytes = r
        .ri_diskio_bytesread
        .saturating_add(r.ri_diskio_byteswritten);
    Some((r.ri_proc_start_abstime, cpu_ns, disk_bytes))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TreeRusageTotals {
    pub total_cpu_ns: u64,
    pub total_disk_io_bytes: u64,
    pub sampled_pids: usize,
    pub missing_pids: usize,
}

/// Sums `proc_pid_rusage` (`ri_user_time + ri_system_time` and
/// `ri_diskio_bytesread + ri_diskio_byteswritten`) across `root_pid` and all unique `child_pids`.
pub fn collect_tree_rusage_totals(root_pid: u32, child_pids: &[u32]) -> TreeRusageTotals {
    let mut seen = std::collections::HashSet::with_capacity(child_pids.len() + 1);
    let mut totals = TreeRusageTotals::default();

    for pid in std::iter::once(root_pid).chain(child_pids.iter().copied()) {
        if pid == 0 || !seen.insert(pid) {
            continue;
        }
        if let Some((_, cpu_ns, disk_bytes)) = read_process_rusage_sample(pid) {
            totals.total_cpu_ns = totals.total_cpu_ns.saturating_add(cpu_ns);
            totals.total_disk_io_bytes = totals.total_disk_io_bytes.saturating_add(disk_bytes);
            totals.sampled_pids += 1;
        } else {
            totals.missing_pids += 1;
        }
    }

    totals
}

/// Recursively collects descendant PIDs of `root_pid` via macOS `proc_listchildpids`.
/// Note: on macOS Darwin, `proc_listchildpids` returns the **count of `pid_t` entries**
/// (unlike `proc_listpids`, which returns byte count), while `buffersize` is in bytes.
pub fn collect_descendants_via_proc_listchildpids(root_pid: u32) -> Vec<u32> {
    extern "C" {
        fn proc_listchildpids(
            ppid: libc::pid_t,
            buffer: *mut libc::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }

    if root_pid == 0 || root_pid > i32::MAX as u32 {
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut queue = std::collections::VecDeque::new();
    let mut buf = vec![0 as libc::pid_t; 64];
    seen.insert(root_pid);
    queue.push_back(root_pid);

    while let Some(cur) = queue.pop_front() {
        let Ok(iparent) = i32::try_from(cur) else {
            continue;
        };
        let mut count = 0usize;
        while let Ok(buf_bytes) = libc::c_int::try_from(buf.len() * size_of::<libc::pid_t>()) {
            let rc = unsafe {
                proc_listchildpids(iparent, buf.as_mut_ptr() as *mut libc::c_void, buf_bytes)
            };
            if rc <= 0 {
                count = 0;
                break;
            }
            let n = rc as usize;
            if n < buf.len() {
                count = n;
                break;
            }
            let next_len = buf.len().saturating_mul(2).min(65_536);
            if next_len == buf.len() {
                count = n.min(buf.len());
                break;
            }
            buf.resize(next_len, 0);
        }
        for &child in &buf[..count] {
            if child > 1 {
                let c = child as u32;
                if seen.insert(c) {
                    out.push(c);
                    queue.push_back(c);
                }
            }
        }
    }

    out
}

/// Kills the child's process group (`kill(-pgid, SIGKILL)`) when isolated from parent's PGID,
/// and recursively kills remaining descendants via `proc_listchildpids`.
pub fn kill_pgid_and_descendants(root_pid: u32) {
    if root_pid <= 1 || root_pid > i32::MAX as u32 {
        return;
    }
    let initial_desc = collect_descendants_via_proc_listchildpids(root_pid);
    let ipid = root_pid as libc::pid_t;
    let pgid = unsafe { libc::getpgid(ipid) };
    let self_pgid = unsafe { libc::getpgrp() };
    if pgid > 1 && pgid != self_pgid {
        unsafe { libc::kill(-pgid, libc::SIGKILL) };
    }
    unsafe { libc::kill(ipid, libc::SIGKILL) };
    for dpid in initial_desc
        .into_iter()
        .chain(collect_descendants_via_proc_listchildpids(root_pid))
    {
        if dpid > 1 && dpid != std::process::id() && dpid <= i32::MAX as u32 {
            unsafe { libc::kill(dpid as libc::pid_t, libc::SIGKILL) };
        }
    }
}

/// Collects all descendant PIDs of `root_pid` using lightweight `proc_bsdinfo` parent-child links.
pub fn collect_descendant_pids(root_pid: u32) -> Vec<u32> {
    let Ok(all_pids) = list_all_pids() else {
        return Vec::new();
    };
    let mut children_map: std::collections::HashMap<u32, Vec<u32>> =
        std::collections::HashMap::new();
    for pid in all_pids {
        if pid <= 0 {
            continue;
        }
        if let Some(bsd) = read_bsdinfo(pid) {
            let p = pid as u32;
            if bsd.pbi_ppid > 0 && bsd.pbi_ppid != p {
                children_map.entry(bsd.pbi_ppid).or_default().push(p);
            }
        }
    }
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut queue = std::collections::VecDeque::new();
    seen.insert(root_pid);
    queue.push_back(root_pid);
    while let Some(cur) = queue.pop_front() {
        if let Some(kids) = children_map.get(&cur) {
            for &kid in kids {
                if seen.insert(kid) {
                    out.push(kid);
                    queue.push_back(kid);
                }
            }
        }
    }
    out
}

fn collect_one_process(
    pid: libc::pid_t,
    my_uid: libc::uid_t,
    procargs_buf: &mut Vec<u8>,
) -> Option<RawProcess> {
    let bsd = read_bsdinfo(pid)?;

    let (
        start_abstime,
        phys_footprint_bytes,
        resident_bytes,
        user_time_ns,
        sys_time_ns,
        disk_read_bytes,
        disk_write_bytes,
    ) = if let Some(r) = read_rusage_v4(pid) {
        (
            r.ri_proc_start_abstime,
            r.ri_phys_footprint,
            r.ri_resident_size,
            mach_ticks_to_ns(r.ri_user_time),
            mach_ticks_to_ns(r.ri_system_time),
            r.ri_diskio_bytesread,
            r.ri_diskio_byteswritten,
        )
    } else if let Some(t) = read_taskinfo(pid) {
        (
            0,
            t.pti_resident_size,
            t.pti_resident_size,
            mach_ticks_to_ns(t.pti_total_user),
            mach_ticks_to_ns(t.pti_total_system),
            0,
            0,
        )
    } else {
        (0, 0, 0, 0, 0, 0, 0)
    };

    let comm = crate::macos::c_char_array_to_string(&bsd.pbi_comm);
    let mut exe_path = read_pidpath(pid);
    // On macOS, non-root callers always receive EPERM from KERN_PROCARGS2 and
    // PROC_PIDVNODEPATHINFO for other UIDs; skip those guaranteed-failing syscalls.
    let can_inspect_priv = my_uid == 0 || bsd.pbi_uid == my_uid;
    let (args, env_pairs_redacted_handle, cwd) = if can_inspect_priv {
        // Skip full env-var secret scanning only for SIP-protected macOS daemons/apps,
        // keeping `/System/Library/Frameworks/*` interpreters (e.g. Ruby) parsed so
        // `MCP_TRANSPORT` and other classification env vars are never dropped.
        let parse_env = !exe_path.starts_with("/System/Library/CoreServices/")
            && !exe_path.starts_with("/System/Library/PrivateFrameworks/")
            && !exe_path.starts_with("/System/Applications/")
            && !exe_path.starts_with("/usr/libexec/")
            && !exe_path.starts_with("/usr/sbin/");
        let (args, env) = read_procargs2(pid, procargs_buf, parse_env);
        if exe_path.is_empty() {
            if let Some(arg0) = args.first() {
                exe_path = arg0.clone();
            }
        }
        let cwd = read_cwd(pid);
        (args, env, cwd)
    } else {
        (Vec::new(), Vec::new(), None)
    };
    const PROC_FLAG_CTTY: u32 = 0x40;
    const PROC_FLAG_CONTROLT: u32 = 0x80;
    let has_controlling_tty = (bsd.pbi_flags & (PROC_FLAG_CTTY | PROC_FLAG_CONTROLT)) != 0
        || (bsd.e_tdev != 0 && bsd.e_tdev != u32::MAX);

    Some(RawProcess {
        pid: pid as u32,
        ppid: bsd.pbi_ppid,
        pgid: bsd.pbi_pgid,
        uid: bsd.pbi_uid,
        start_abstime,
        comm,
        exe_path,
        args,
        cwd,
        env_pairs_redacted_handle,
        phys_footprint_bytes,
        resident_bytes,
        user_time_ns,
        sys_time_ns,
        disk_read_bytes,
        disk_write_bytes,
        has_controlling_tty,
    })
}

fn list_all_pids() -> Result<Vec<libc::pid_t>> {
    let needed = unsafe { libc::proc_listpids(PROC_ALL_PIDS, 0, ptr::null_mut(), 0) };
    if needed <= 0 {
        return Err(CoreError::Io(std::io::Error::last_os_error()));
    }
    let count = (needed as usize / size_of::<libc::pid_t>()) + 64;
    let mut pids = vec![0 as libc::pid_t; count];
    let bytes = unsafe {
        libc::proc_listpids(
            PROC_ALL_PIDS,
            0,
            pids.as_mut_ptr() as *mut libc::c_void,
            (pids.len() * size_of::<libc::pid_t>()) as libc::c_int,
        )
    };
    if bytes < 0 {
        return Err(CoreError::Io(std::io::Error::last_os_error()));
    }
    let actual = (bytes as usize) / size_of::<libc::pid_t>();
    pids.truncate(actual);
    Ok(pids)
}

pub(crate) fn read_bsdinfo(pid: libc::c_int) -> Option<libc::proc_bsdinfo> {
    read_bsdinfo_result(pid).ok()
}

pub(crate) fn read_bsdinfo_result(
    pid: libc::c_int,
) -> std::result::Result<libc::proc_bsdinfo, std::io::Error> {
    let mut info: libc::proc_bsdinfo = unsafe { zeroed() };
    unsafe { *libc::__error() = 0 };
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo) as *mut libc::c_void,
            size_of::<libc::proc_bsdinfo>() as libc::c_int,
        )
    };
    if ret == size_of::<libc::proc_bsdinfo>() as libc::c_int {
        Ok(info)
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error().is_some_and(|e| e != 0) {
            Err(err)
        } else {
            Err(std::io::Error::from_raw_os_error(libc::ESRCH))
        }
    }
}

pub(crate) fn read_rusage_v4(pid: libc::c_int) -> Option<libc::rusage_info_v4> {
    let mut info: libc::rusage_info_v4 = unsafe { zeroed() };
    let ret = unsafe {
        libc::proc_pid_rusage(
            pid,
            libc::RUSAGE_INFO_V4,
            (&mut info as *mut libc::rusage_info_v4) as *mut libc::rusage_info_t,
        )
    };
    if ret == 0 {
        Some(info)
    } else {
        None
    }
}

pub(crate) fn read_taskinfo(pid: libc::c_int) -> Option<libc::proc_taskinfo> {
    let mut info: libc::proc_taskinfo = unsafe { zeroed() };
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTASKINFO,
            0,
            (&mut info as *mut libc::proc_taskinfo) as *mut libc::c_void,
            size_of::<libc::proc_taskinfo>() as libc::c_int,
        )
    };
    if ret == size_of::<libc::proc_taskinfo>() as libc::c_int {
        Some(info)
    } else {
        None
    }
}

pub(crate) fn read_pidpath(pid: libc::c_int) -> String {
    let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let ret =
        unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
    if ret <= 0 {
        return String::new();
    }
    let len = (ret as usize).min(buf.len());
    let actual = buf[..len].iter().position(|&b| b == 0).unwrap_or(len);
    String::from_utf8_lossy(&buf[..actual]).into_owned()
}

fn read_cwd(pid: libc::c_int) -> Option<String> {
    let mut info: libc::proc_vnodepathinfo = unsafe { zeroed() };
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            (&mut info as *mut libc::proc_vnodepathinfo) as *mut libc::c_void,
            size_of::<libc::proc_vnodepathinfo>() as libc::c_int,
        )
    };
    if ret <= 0 {
        return None;
    }
    let s = crate::macos::c_char_array_to_string(info.pvi_cdir.vip_path.as_flattened());
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub(crate) fn read_procargs2(
    pid: libc::c_int,
    buf: &mut Vec<u8>,
    parse_env: bool,
) -> (Vec<String>, Vec<(String, SecretString)>) {
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut size = buf.len();
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr() as *mut libc::c_void,
            &mut size,
            ptr::null_mut(),
            0,
        )
    };
    if rc == -1 || size < size_of::<libc::c_int>() {
        return (Vec::new(), Vec::new());
    }

    let parsed = parse_procargs2_bytes(&buf[..size], parse_env);
    buf[..size].zeroize();
    parsed
}

fn parse_procargs2_bytes(
    data: &[u8],
    parse_env: bool,
) -> (Vec<String>, Vec<(String, SecretString)>) {
    if data.len() < 4 {
        return (Vec::new(), Vec::new());
    }
    let argc = i32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
    if argc < 0 {
        return (Vec::new(), Vec::new());
    }
    let argc = argc as usize;

    // Skip exec_path (NUL-terminated) and trailing alignment NUL bytes.
    let mut pos = 4;
    while pos < data.len() && data[pos] != 0 {
        pos += 1;
    }
    while pos < data.len() && data[pos] == 0 {
        pos += 1;
    }

    let mut args = Vec::with_capacity(argc.min(128));
    for _ in 0..argc {
        if pos >= data.len() {
            break;
        }
        let start = pos;
        while pos < data.len() && data[pos] != 0 {
            pos += 1;
        }
        args.push(String::from_utf8_lossy(&data[start..pos]).into_owned());
        if pos < data.len() {
            pos += 1;
        }
    }

    let mut envs = Vec::new();
    if parse_env {
        while pos < data.len() {
            if data[pos] == 0 {
                // Empty string marks end of envp before macOS apple[] auxiliary entries.
                break;
            }
            let start = pos;
            while pos < data.len() && data[pos] != 0 {
                pos += 1;
            }
            let entry = &data[start..pos];
            if let Some(eq) = entry.iter().position(|&b| b == b'=') {
                let key = String::from_utf8_lossy(&entry[..eq]).into_owned();
                let mut val_str = String::from_utf8_lossy(&entry[eq + 1..]).into_owned();
                let secret = SecretString::from(std::mem::take(&mut val_str));
                envs.push((key, secret));
            }
            if pos < data.len() {
                pos += 1;
            }
        }
    }

    (args, envs)
}

pub(crate) fn query_argmax() -> usize {
    static ARGMAX: OnceLock<usize> = OnceLock::new();
    *ARGMAX.get_or_init(|| {
        let mut mib = [libc::CTL_KERN, libc::KERN_ARGMAX];
        let mut argmax: libc::c_int = 0;
        let mut size = size_of::<libc::c_int>();
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                2,
                (&mut argmax as *mut libc::c_int) as *mut libc::c_void,
                &mut size,
                ptr::null_mut(),
                0,
            )
        };
        if rc == 0 && argmax > 4096 {
            argmax as usize
        } else {
            DEFAULT_ARGMAX
        }
    })
}

pub(crate) fn mach_ticks_to_ns(ticks: u64) -> u64 {
    #[repr(C)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }
    extern "C" {
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> libc::c_int;
    }

    static TIMEBASE: OnceLock<(u64, u64)> = OnceLock::new();
    let &(numer, denom) = TIMEBASE.get_or_init(|| {
        let mut info = MachTimebaseInfo { numer: 1, denom: 1 };
        let rc = unsafe { mach_timebase_info(&mut info) };
        if rc == 0 && info.denom > 0 {
            (info.numer as u64, info.denom as u64)
        } else {
            (1, 1)
        }
    });
    ((ticks as u128 * numer as u128) / denom as u128) as u64
}

#[cfg(test)]
mod tests {
    use crate::macos::c_char_array_to_string;

    #[test]
    fn test_kernel_cstr_bounded_slice_never_overreads_without_nul() {
        // Place canary bytes 'Z' immediately after an 8-byte slice that has NO NUL byte.
        let mut backing = [b'Z' as libc::c_char; 16];
        for slot in &mut backing[..8] {
            *slot = b'A' as libc::c_char;
        }
        let s = c_char_array_to_string(&backing[..8]);
        assert_eq!(s, "AAAAAAAA");
        assert!(!s.contains('Z'));

        // Empty slice and leading NUL and embedded NUL cases
        assert_eq!(c_char_array_to_string(&[]), "");
        let mut nul_mid = [b'B' as libc::c_char; 8];
        nul_mid[3] = 0;
        assert_eq!(c_char_array_to_string(&nul_mid), "BBB");
        let nul_first = [0 as libc::c_char, b'C' as libc::c_char];
        assert_eq!(c_char_array_to_string(&nul_first), "");
    }

    #[test]
    fn test_collect_descendants_via_proc_listchildpids_finds_one_two_and_grandchild() {
        use std::io::{BufRead, BufReader};
        use std::path::PathBuf;
        use std::process::Child;

        use super::{collect_descendants_via_proc_listchildpids, kill_pgid_and_descendants};
        use crate::macos::spawn::{spawn_clean, CleanSpawnSpec, CleanStdio};

        struct TreeGuard(Vec<Child>);
        impl Drop for TreeGuard {
            fn drop(&mut self) {
                for child in &mut self.0 {
                    kill_pgid_and_descendants(child.id());
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }

        let spawn_sh = |script: &str| -> Child {
            let spec = CleanSpawnSpec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".into(), script.into()],
                clear_env: true,
                path_env: Some("/usr/bin:/bin".into()),
                stdin: CleanStdio::Null,
                stdout: CleanStdio::Piped,
                stderr: CleanStdio::Null,
                new_process_group: true,
                ..Default::default()
            };
            spawn_clean(&spec, &[]).expect("spawn_clean /bin/sh")
        };

        let mut guard = TreeGuard(Vec::new());

        // 1. Exactly 1 direct child (previously dropped to 0 when dividing PID count by 4!).
        let mut one_child_root = spawn_sh("sleep 30 & echo $!; wait");
        let one_root_pid = one_child_root.id();
        let mut r1 = BufReader::new(one_child_root.stdout.take().expect("stdout"));
        let mut line1 = String::new();
        r1.read_line(&mut line1).expect("read child pid");
        let only_child_pid: u32 = line1.trim().parse().expect("parse single child pid");
        guard.0.push(one_child_root);

        let desc_one = collect_descendants_via_proc_listchildpids(one_root_pid);
        assert!(
            desc_one.contains(&only_child_pid),
            "expected 1 direct child {only_child_pid} in {desc_one:?}"
        );
        // Leaf process with 0 children returns empty vec cleanly.
        assert!(collect_descendants_via_proc_listchildpids(only_child_pid).is_empty());

        // 2. Two direct children + 1 grandchild (3 total descendants).
        let mut tree_root = spawn_sh(
            "sleep 30 & c1=$!; /bin/sh -c 'sleep 30 & echo GC:$!; wait' & c2=$!; echo C1:$c1; echo C2:$c2; wait",
        );
        let tree_root_pid = tree_root.id();
        let mut r2 = BufReader::new(tree_root.stdout.take().expect("stdout"));
        let mut c1: Option<u32> = None;
        let mut c2: Option<u32> = None;
        let mut gc: Option<u32> = None;
        let mut buf = String::new();
        while c1.is_none() || c2.is_none() || gc.is_none() {
            buf.clear();
            let n = r2.read_line(&mut buf).expect("read tree pid line");
            assert!(n > 0, "unexpected EOF waiting for child/grandchild PIDs");
            let trimmed = buf.trim();
            if let Some(v) = trimmed.strip_prefix("C1:") {
                c1 = Some(v.parse().expect("parse C1"));
            } else if let Some(v) = trimmed.strip_prefix("C2:") {
                c2 = Some(v.parse().expect("parse C2"));
            } else if let Some(v) = trimmed.strip_prefix("GC:") {
                gc = Some(v.parse().expect("parse GC"));
            }
        }
        guard.0.push(tree_root);

        let c1 = c1.unwrap();
        let c2 = c2.unwrap();
        let gc = gc.unwrap();
        let desc_tree = collect_descendants_via_proc_listchildpids(tree_root_pid);
        assert!(
            desc_tree.contains(&c1),
            "expected direct child c1={c1} in {desc_tree:?}"
        );
        assert!(
            desc_tree.contains(&c2),
            "expected direct child c2={c2} in {desc_tree:?}"
        );
        assert!(
            desc_tree.contains(&gc),
            "expected grandchild gc={gc} in {desc_tree:?}"
        );
    }
}
