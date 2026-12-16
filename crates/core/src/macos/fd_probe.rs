use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::OnceLock;

use crate::{CoreError, Result};

pub const PROC_PIDFDVNODEPATHINFO: libc::c_int = 2;
pub const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
pub const PROC_PIDFDPIPEINFO: libc::c_int = 6;

pub const PIPE_EOF: libc::c_int = 0x080;
pub const PIPE_DRAIN: libc::c_int = 0x2000;
pub const PIPE_DEAD: libc::c_int = 0x8000;

pub const SOCKINFO_IN: libc::c_int = 1;
pub const SOCKINFO_TCP: libc::c_int = 2;
pub const SOCKINFO_UN: libc::c_int = 3;

pub const TSI_S_LISTEN: libc::c_int = 1;
pub const TSI_S_ESTABLISHED: libc::c_int = 4;
pub const TSI_S_CLOSE_WAIT: libc::c_int = 5;
pub const TSI_S_TIME_WAIT: libc::c_int = 10;

pub const INI_IPV4: u8 = 0x1;
pub const INI_IPV6: u8 = 0x2;

pub const SOI_S_ISCONNECTED: libc::c_short = 0x0002;
pub const SOI_S_CANTRCVMORE: libc::c_short = 0x0020;
pub const SOI_S_ISDISCONNECTED: libc::c_short = 0x2000;

#[repr(C)]
#[derive(Copy, Clone)]
struct ProcFileInfo {
    fi_openflags: u32,
    fi_status: u32,
    fi_offset: libc::off_t,
    fi_type: i32,
    fi_guardflags: u32,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct PipeInfo {
    pipe_stat: libc::vinfo_stat,
    pipe_handle: u64,
    pipe_peerhandle: u64,
    pipe_status: libc::c_int,
    rfu_1: libc::c_int,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct PipeFdInfo {
    pfi: ProcFileInfo,
    pipeinfo: PipeInfo,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct VnodeFdInfoWithPath {
    pfi: ProcFileInfo,
    pvip: libc::vnode_info_path,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct SockbufInfo {
    sbi_cc: u32,
    sbi_hiwat: u32,
    sbi_mbcnt: u32,
    sbi_mbmax: u32,
    sbi_lowat: u32,
    sbi_flags: libc::c_short,
    sbi_timeo: libc::c_short,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct In4In6Addr {
    i46a_pad32: [u32; 3],
    i46a_addr4: libc::in_addr,
}

#[repr(C)]
#[derive(Copy, Clone)]
union InAddrUnion {
    ina_46: In4In6Addr,
    ina_6: libc::in6_addr,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct InSockInfo {
    insi_fport: libc::c_int,
    insi_lport: libc::c_int,
    insi_gencnt: u64,
    insi_flags: u32,
    insi_flow: u32,
    insi_vflag: u8,
    insi_ip_ttl: u8,
    rfu_1: u32,
    insi_faddr: InAddrUnion,
    insi_laddr: InAddrUnion,
    insi_v4_tos: u8,
    insi_v6_hlim: u8,
    insi_v6_cksum: libc::c_int,
    insi_v6_ifindex: u16,
    insi_v6_hops: libc::c_short,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct TcpSockInfo {
    tcpsi_ini: InSockInfo,
    tcpsi_state: libc::c_int,
    tcpsi_timer: [libc::c_int; 4],
    tcpsi_mss: libc::c_int,
    tcpsi_flags: u32,
    rfu_1: u32,
    tcpsi_tp: u64,
}

#[repr(C)]
#[derive(Copy, Clone)]
union SockaddrUnBuf {
    ua_sun: libc::sockaddr_un,
    ua_dummy: [u8; 255],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct UnSockInfo {
    unsi_conn_so: u64,
    unsi_conn_pcb: u64,
    unsi_addr: SockaddrUnBuf,
    unsi_caddr: SockaddrUnBuf,
}

#[repr(C)]
#[derive(Copy, Clone)]
union SocketProto {
    pri_in: InSockInfo,
    pri_tcp: TcpSockInfo,
    pri_un: UnSockInfo,
    _raw_padding: [u64; 66],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct SocketInfo {
    soi_stat: libc::vinfo_stat,
    soi_so: u64,
    soi_pcb: u64,
    soi_type: libc::c_int,
    soi_protocol: libc::c_int,
    soi_family: libc::c_int,
    soi_options: libc::c_short,
    soi_linger: libc::c_short,
    soi_state: libc::c_short,
    soi_qlen: libc::c_short,
    soi_incqlen: libc::c_short,
    soi_qlimit: libc::c_short,
    soi_timeo: libc::c_short,
    soi_error: u16,
    soi_oobmark: u32,
    soi_rcv: SockbufInfo,
    soi_snd: SockbufInfo,
    soi_kind: libc::c_int,
    rfu_1: u32,
    soi_proto: SocketProto,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct SocketFdInfo {
    pfi: ProcFileInfo,
    psi: SocketInfo,
}

const _: () = assert!(size_of::<ProcFileInfo>() == 24);
const _: () = assert!(size_of::<PipeInfo>() == 160);
const _: () = assert!(size_of::<PipeFdInfo>() == 184);
const _: () = assert!(size_of::<VnodeFdInfoWithPath>() == 1200);
const _: () = assert!(size_of::<InSockInfo>() == 80);
const _: () = assert!(size_of::<TcpSockInfo>() == 120);
const _: () = assert!(size_of::<UnSockInfo>() == 528);
const _: () = assert!(size_of::<SocketInfo>() == 768);
const _: () = assert!(size_of::<SocketFdInfo>() == 792);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdProbeCapabilities {
    pub pipe_eof_supported: bool,
    pub socket_state_supported: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeFdSummary {
    pub fd: i32,
    pub pipe_handle: u64,
    pub pipe_peerhandle: u64,
    pub pipe_status: i32,
    pub is_eof: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdinPipeState {
    ClosedPeer,
    OpenPeer,
    NotAPipeOrError,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SocketFdSummary {
    pub fd: i32,
    pub family: i32,
    pub sock_type: i32,
    pub protocol: i32,
    pub soi_kind: i32,
    pub soi_state: i16,
    pub tcp_state: Option<i32>,
    pub local_port: Option<u16>,
    pub local_addr: Option<IpAddr>,
    pub remote_port: Option<u16>,
    pub remote_addr: Option<IpAddr>,
    pub unix_path: Option<String>,
    pub is_connected: bool,
    pub is_listening: bool,
    pub peer_closed_read: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListeningTcpProbeResult {
    pub sockets: Vec<SocketFdSummary>,
    pub total_fds: usize,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VnodeFdSummary {
    pub fd: i32,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdSummary {
    pub pipes: Vec<PipeFdSummary>,
    pub sockets: Vec<SocketFdSummary>,
    pub vnodes: Vec<VnodeFdSummary>,
    pub total_fds: usize,
}

/// Queries fd `0` (`stdin`) via `PROC_PIDFDPIPEINFO`.
/// Returns `ClosedPeer` iff `pipeinfo.pipe_peerhandle == 0`, `OpenPeer` if non-zero,
/// or `NotAPipeOrError` on error or non-pipe fd (`SPEC_V2_3.md §6.3`, fail-safe).
pub fn check_stdin_pipe_peer_closed(pid: u32) -> StdinPipeState {
    if pid == 0 || pid > i32::MAX as u32 {
        return StdinPipeState::NotAPipeOrError;
    }
    let mut info: PipeFdInfo = unsafe { zeroed() };
    let ret = unsafe {
        libc::proc_pidfdinfo(
            pid as libc::c_int,
            0,
            PROC_PIDFDPIPEINFO,
            (&mut info as *mut PipeFdInfo) as *mut libc::c_void,
            size_of::<PipeFdInfo>() as libc::c_int,
        )
    };
    if ret != size_of::<PipeFdInfo>() as libc::c_int {
        return StdinPipeState::NotAPipeOrError;
    }
    if info.pfi.fi_type != libc::PROX_FDTYPE_PIPE {
        return StdinPipeState::NotAPipeOrError;
    }
    if info.pipeinfo.pipe_peerhandle == 0 {
        StdinPipeState::ClosedPeer
    } else {
        StdinPipeState::OpenPeer
    }
}

/// Returns `true` iff `sock` is an `AF_INET`/`AF_INET6` `IPPROTO_TCP` socket in `TSI_S_ESTABLISHED` (4)
/// with a non-loopback remote IP address, excluding DNS (`53`) and mDNS (`5353`).
pub fn is_established_non_loopback_tcp_socket(sock: &SocketFdSummary) -> bool {
    if sock.family != libc::AF_INET && sock.family != libc::AF_INET6 {
        return false;
    }
    if sock.protocol != libc::IPPROTO_TCP || sock.soi_kind != SOCKINFO_TCP {
        return false;
    }
    if sock.tcp_state != Some(TSI_S_ESTABLISHED) {
        return false;
    }
    if sock.remote_port == Some(53)
        || sock.remote_port == Some(5353)
        || sock.local_port == Some(5353)
    {
        return false;
    }
    sock.remote_addr
        .is_some_and(|ip| !is_loopback_or_unspecified_ip(ip))
}

pub fn fd_summary_has_established_non_loopback_tcp(summary: &FdSummary) -> bool {
    summary
        .sockets
        .iter()
        .any(is_established_non_loopback_tcp_socket)
}

/// Scans `PROC_PIDLISTFDS` + `PROC_PIDFDSOCKETINFO` across `root_pid` and all `child_pids`.
/// Returns `true` ONLY when at least one `AF_INET`/`AF_INET6` `IPPROTO_TCP` socket is
/// `TSI_S_ESTABLISHED` with a non-loopback remote address (ignoring LISTEN, loopback, UDP, DNS 53, mDNS 5353).
pub fn tree_has_established_non_loopback_tcp(root_pid: u32, child_pids: &[u32]) -> bool {
    let mut seen = std::collections::HashSet::with_capacity(child_pids.len() + 1);
    for pid in std::iter::once(root_pid).chain(child_pids.iter().copied()) {
        if pid == 0 || !seen.insert(pid) {
            continue;
        }
        if let Ok(summary) = probe_process_fds(pid) {
            if fd_summary_has_established_non_loopback_tcp(&summary) {
                return true;
            }
        }
    }
    false
}

fn is_loopback_or_unspecified_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
    }
}

pub fn probe_capabilities() -> FdProbeCapabilities {
    static CAPS: OnceLock<FdProbeCapabilities> = OnceLock::new();
    *CAPS.get_or_init(|| FdProbeCapabilities {
        pipe_eof_supported: test_pipe_eof_capability(),
        socket_state_supported: test_socket_state_capability(),
    })
}

/// Lightweight fast-path TCP `LISTEN` probe for Dev Ports discovery and pre-signal revalidation.
/// - Reads `PROC_PIDLISTFDS` with bounded buffer growth (max 3 retries).
/// - Sets `truncated = true` when `total_fds > max_fds` (or buffer growth hits retry cap).
/// - Skips `PIPE`, `VNODE`, and all non-socket FDs completely.
/// - Calls `PROC_PIDFDSOCKETINFO` ONLY for `PROX_FDTYPE_SOCKET`, keeping ONLY `SOCKINFO_TCP` + `TSI_S_LISTEN`.
pub fn probe_process_listening_tcp_fds(
    pid: u32,
    max_fds: usize,
) -> Result<ListeningTcpProbeResult> {
    if pid == 0 || pid > i32::MAX as u32 {
        return Err(CoreError::Syscall {
            op: "proc_pidinfo(PROC_PIDLISTFDS)",
            detail: format!("invalid pid {pid}"),
        });
    }
    let ipid = pid as libc::c_int;

    unsafe { *libc::__error() = 0 };
    let bytes_needed =
        unsafe { libc::proc_pidinfo(ipid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if bytes_needed < 0 {
        return Err(CoreError::Io(std::io::Error::last_os_error()));
    }
    if bytes_needed == 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error().is_some_and(|e| e != 0) {
            return Err(CoreError::Io(err));
        }
        return Ok(ListeningTcpProbeResult {
            sockets: Vec::new(),
            total_fds: 0,
            truncated: false,
        });
    }

    let initial_fds = (bytes_needed as usize) / size_of::<libc::proc_fdinfo>();
    let max_alloc = max_fds.saturating_add(16).max(16);
    let mut cap = (initial_fds.saturating_add(16)).min(max_alloc).max(16);
    let mut fds = Vec::new();
    let mut actual = 0usize;

    for attempt in 0..3 {
        fds.resize(cap, unsafe { zeroed::<libc::proc_fdinfo>() });
        unsafe { *libc::__error() = 0 };
        let bytes = unsafe {
            libc::proc_pidinfo(
                ipid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr() as *mut libc::c_void,
                (fds.len() * size_of::<libc::proc_fdinfo>()) as libc::c_int,
            )
        };
        if bytes < 0 {
            return Err(CoreError::Io(std::io::Error::last_os_error()));
        }
        if bytes == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error().is_some_and(|e| e != 0) {
                return Err(CoreError::Io(err));
            }
            return Ok(ListeningTcpProbeResult {
                sockets: Vec::new(),
                total_fds: 0,
                truncated: false,
            });
        }
        actual = (bytes as usize) / size_of::<libc::proc_fdinfo>();
        if actual < cap || cap > max_fds {
            break;
        }
        if attempt < 2 {
            cap = cap.saturating_mul(2).min(max_alloc);
        }
    }

    let hit_retry_cap = actual >= cap && cap <= max_fds;
    let truncated = actual > max_fds || hit_retry_cap;
    let scan_len = actual.min(max_fds);

    let mut sockets = Vec::new();
    for fd_entry in &fds[..scan_len] {
        if fd_entry.proc_fdtype as libc::c_int != libc::PROX_FDTYPE_SOCKET {
            continue;
        }
        match query_listening_tcp_socket_fd(ipid, fd_entry.proc_fd)? {
            Some(sock) => sockets.push(sock),
            None => continue,
        }
    }

    Ok(ListeningTcpProbeResult {
        sockets,
        total_fds: actual,
        truncated,
    })
}

fn query_listening_tcp_socket_fd(pid: libc::c_int, fd: i32) -> Result<Option<SocketFdSummary>> {
    let mut info: SocketFdInfo = unsafe { zeroed() };
    unsafe { *libc::__error() = 0 };
    let ret = unsafe {
        libc::proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDSOCKETINFO,
            (&mut info as *mut SocketFdInfo) as *mut libc::c_void,
            size_of::<SocketFdInfo>() as libc::c_int,
        )
    };
    if ret != size_of::<SocketFdInfo>() as libc::c_int {
        if ret <= 0 {
            let err = std::io::Error::last_os_error();
            if let Some(code) = err.raw_os_error() {
                if code == libc::EPERM || code == libc::ESRCH {
                    return Err(CoreError::Io(err));
                }
            }
        }
        return Ok(None);
    }

    let psi = &info.psi;
    if psi.soi_kind != SOCKINFO_TCP {
        return Ok(None);
    }
    if psi.soi_family != libc::AF_INET && psi.soi_family != libc::AF_INET6 {
        return Ok(None);
    }

    let tcp = unsafe { psi.soi_proto.pri_tcp };
    Ok(parse_listening_tcp_sock_info(
        fd,
        psi.soi_family,
        psi.soi_type,
        psi.soi_protocol,
        psi.soi_state,
        &tcp,
    ))
}

fn parse_listening_tcp_sock_info(
    fd: i32,
    family: i32,
    sock_type: i32,
    protocol: i32,
    soi_state: i16,
    tcp: &TcpSockInfo,
) -> Option<SocketFdSummary> {
    if tcp.tcpsi_state != TSI_S_LISTEN {
        return None;
    }
    let local_port = nz_be_port(tcp.tcpsi_ini.insi_lport)?;
    let local_addr = unsafe { parse_in_local_addr(&tcp.tcpsi_ini) }?;
    let remote_port = nz_be_port(tcp.tcpsi_ini.insi_fport);
    let remote_addr = unsafe { parse_in_remote_addr(&tcp.tcpsi_ini) };

    Some(SocketFdSummary {
        fd,
        family,
        sock_type,
        protocol,
        soi_kind: SOCKINFO_TCP,
        soi_state,
        tcp_state: Some(tcp.tcpsi_state),
        local_port: Some(local_port),
        local_addr: Some(local_addr),
        remote_port,
        remote_addr,
        unix_path: None,
        is_connected: false,
        is_listening: true,
        peer_closed_read: false,
    })
}

pub fn probe_process_fds(pid: u32) -> Result<FdSummary> {
    if pid == 0 || pid > i32::MAX as u32 {
        return Err(CoreError::Syscall {
            op: "proc_pidinfo(PROC_PIDLISTFDS)",
            detail: format!("invalid pid {pid}"),
        });
    }
    let ipid = pid as libc::c_int;

    let bytes_needed =
        unsafe { libc::proc_pidinfo(ipid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if bytes_needed < 0 {
        return Err(CoreError::Io(std::io::Error::last_os_error()));
    }

    let fd_count = (bytes_needed as usize / size_of::<libc::proc_fdinfo>()) + 16;
    let mut fds = vec![unsafe { zeroed::<libc::proc_fdinfo>() }; fd_count];
    let bytes = unsafe {
        libc::proc_pidinfo(
            ipid,
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr() as *mut libc::c_void,
            (fds.len() * size_of::<libc::proc_fdinfo>()) as libc::c_int,
        )
    };
    if bytes < 0 {
        return Err(CoreError::Io(std::io::Error::last_os_error()));
    }
    let actual = (bytes as usize) / size_of::<libc::proc_fdinfo>();
    fds.truncate(actual);

    let mut summary = FdSummary {
        pipes: Vec::new(),
        sockets: Vec::new(),
        vnodes: Vec::new(),
        total_fds: actual,
    };

    for fd_entry in fds {
        match fd_entry.proc_fdtype as libc::c_int {
            libc::PROX_FDTYPE_PIPE => {
                if let Some(p) = query_pipe_fd(ipid, fd_entry.proc_fd) {
                    summary.pipes.push(p);
                }
            }
            libc::PROX_FDTYPE_SOCKET => {
                if let Some(s) = query_socket_fd(ipid, fd_entry.proc_fd) {
                    summary.sockets.push(s);
                }
            }
            libc::PROX_FDTYPE_VNODE => {
                if let Some(v) = query_vnode_fd(ipid, fd_entry.proc_fd) {
                    summary.vnodes.push(v);
                }
            }
            _ => {}
        }
    }

    Ok(summary)
}

fn query_pipe_fd(pid: libc::c_int, fd: i32) -> Option<PipeFdSummary> {
    let mut info: PipeFdInfo = unsafe { zeroed() };
    let ret = unsafe {
        libc::proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDPIPEINFO,
            (&mut info as *mut PipeFdInfo) as *mut libc::c_void,
            size_of::<PipeFdInfo>() as libc::c_int,
        )
    };
    if ret != size_of::<PipeFdInfo>() as libc::c_int {
        return None;
    }
    let st = info.pipeinfo.pipe_status;
    let is_eof = (st & (PIPE_EOF | PIPE_DRAIN | PIPE_DEAD)) != 0;
    Some(PipeFdSummary {
        fd,
        pipe_handle: info.pipeinfo.pipe_handle,
        pipe_peerhandle: info.pipeinfo.pipe_peerhandle,
        pipe_status: st,
        is_eof,
    })
}

fn query_socket_fd(pid: libc::c_int, fd: i32) -> Option<SocketFdSummary> {
    let mut info: SocketFdInfo = unsafe { zeroed() };
    let ret = unsafe {
        libc::proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDSOCKETINFO,
            (&mut info as *mut SocketFdInfo) as *mut libc::c_void,
            size_of::<SocketFdInfo>() as libc::c_int,
        )
    };
    if ret != size_of::<SocketFdInfo>() as libc::c_int {
        return None;
    }
    let psi = &info.psi;
    let mut tcp_state = None;
    let mut local_port = None;
    let mut local_addr = None;
    let mut remote_port = None;
    let mut remote_addr = None;
    let mut unix_path = None;

    unsafe {
        match psi.soi_kind {
            SOCKINFO_TCP => {
                let tcp = psi.soi_proto.pri_tcp;
                tcp_state = Some(tcp.tcpsi_state);
                local_port = nz_be_port(tcp.tcpsi_ini.insi_lport);
                local_addr = parse_in_local_addr(&tcp.tcpsi_ini);
                remote_port = nz_be_port(tcp.tcpsi_ini.insi_fport);
                remote_addr = parse_in_remote_addr(&tcp.tcpsi_ini);
            }
            SOCKINFO_IN => {
                let ini = psi.soi_proto.pri_in;
                local_port = nz_be_port(ini.insi_lport);
                local_addr = parse_in_local_addr(&ini);
                remote_port = nz_be_port(ini.insi_fport);
                remote_addr = parse_in_remote_addr(&ini);
            }
            SOCKINFO_UN => {
                let un = psi.soi_proto.pri_un;
                let path = crate::macos::c_char_array_to_string(&un.unsi_addr.ua_sun.sun_path);
                let cpath = crate::macos::c_char_array_to_string(&un.unsi_caddr.ua_sun.sun_path);
                let chosen = if !path.is_empty() { path } else { cpath };
                if !chosen.is_empty() {
                    unix_path = Some(chosen);
                }
            }
            _ => {}
        }
    }

    let is_connected =
        (psi.soi_state & SOI_S_ISCONNECTED) != 0 || tcp_state == Some(TSI_S_ESTABLISHED);
    let is_listening = tcp_state == Some(TSI_S_LISTEN);
    let peer_closed_read = (psi.soi_state & (SOI_S_CANTRCVMORE | SOI_S_ISDISCONNECTED)) != 0
        || tcp_state == Some(TSI_S_CLOSE_WAIT);

    Some(SocketFdSummary {
        fd,
        family: psi.soi_family,
        sock_type: psi.soi_type,
        protocol: psi.soi_protocol,
        soi_kind: psi.soi_kind,
        soi_state: psi.soi_state,
        tcp_state,
        local_port,
        local_addr,
        remote_port,
        remote_addr,
        unix_path,
        is_connected,
        is_listening,
        peer_closed_read,
    })
}

/// Parses `insi_laddr` from `InSockInfo`, preserving `0.0.0.0` and `::` wildcard listening binds.
/// Checks `INI_IPV6` before `INI_IPV4` because macOS dual-stack `[::]` sockets set `INI_IPV4 | INI_IPV6`.
unsafe fn parse_in_local_addr(ini: &InSockInfo) -> Option<IpAddr> {
    if (ini.insi_vflag & INI_IPV6) != 0 {
        return Some(IpAddr::V6(Ipv6Addr::from(ini.insi_laddr.ina_6.s6_addr)));
    }
    if (ini.insi_vflag & INI_IPV4) != 0 {
        return Some(IpAddr::V4(Ipv4Addr::from(
            ini.insi_laddr.ina_46.i46a_addr4.s_addr.to_ne_bytes(),
        )));
    }
    None
}

unsafe fn parse_in_remote_addr(ini: &InSockInfo) -> Option<IpAddr> {
    if (ini.insi_vflag & INI_IPV4) != 0 {
        let addr4 = Ipv4Addr::from(ini.insi_faddr.ina_46.i46a_addr4.s_addr.to_ne_bytes());
        if !addr4.is_unspecified() {
            return Some(IpAddr::V4(addr4));
        }
    }
    if (ini.insi_vflag & INI_IPV6) != 0 {
        let addr6 = Ipv6Addr::from(ini.insi_faddr.ina_6.s6_addr);
        if !addr6.is_unspecified() {
            return Some(IpAddr::V6(addr6));
        }
    }
    None
}

fn query_vnode_fd(pid: libc::c_int, fd: i32) -> Option<VnodeFdSummary> {
    let mut info: VnodeFdInfoWithPath = unsafe { zeroed() };
    let ret = unsafe {
        libc::proc_pidfdinfo(
            pid,
            fd,
            PROC_PIDFDVNODEPATHINFO,
            (&mut info as *mut VnodeFdInfoWithPath) as *mut libc::c_void,
            size_of::<VnodeFdInfoWithPath>() as libc::c_int,
        )
    };
    if ret <= 0 {
        return None;
    }
    let path = crate::macos::c_char_array_to_string(info.pvip.vip_path.as_flattened());
    if path.is_empty() {
        None
    } else {
        Some(VnodeFdSummary { fd, path })
    }
}

fn nz_be_port(raw_port: libc::c_int) -> Option<u16> {
    let p = u16::from_be(raw_port as u16);
    if p == 0 {
        None
    } else {
        Some(p)
    }
}

fn test_pipe_eof_capability() -> bool {
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return false;
    }
    let self_pid = unsafe { libc::getpid() };
    let before = query_pipe_fd(self_pid, fds[0]);
    unsafe { libc::close(fds[1]) };
    let after = query_pipe_fd(self_pid, fds[0]);
    unsafe { libc::close(fds[0]) };

    match (before, after) {
        (Some(b), Some(a)) => !b.is_eof && a.is_eof,
        _ => false,
    }
}

fn test_socket_state_capability() -> bool {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return false;
    };
    let Ok(addr) = listener.local_addr() else {
        return false;
    };
    let Ok(stream) = TcpStream::connect(addr) else {
        return false;
    };
    let Ok(_accepted) = listener.accept() else {
        return false;
    };
    let self_pid = unsafe { libc::getpid() };
    let Some(sock) = query_socket_fd(self_pid, stream.as_raw_fd()) else {
        return false;
    };
    sock.soi_kind == SOCKINFO_TCP
        && sock.tcp_state == Some(TSI_S_ESTABLISHED)
        && sock.is_connected
        && sock.remote_port == Some(addr.port())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_in_sock_v4(port_host_order: u16, addr: Ipv4Addr) -> InSockInfo {
        let mut ini: InSockInfo = unsafe { zeroed() };
        ini.insi_lport = port_host_order.to_be() as libc::c_int;
        ini.insi_vflag = INI_IPV4;
        ini.insi_laddr.ina_46.i46a_addr4.s_addr = u32::from_ne_bytes(addr.octets());
        ini
    }

    fn make_in_sock_v6(port_host_order: u16, addr: Ipv6Addr, dual_stack: bool) -> InSockInfo {
        let mut ini: InSockInfo = unsafe { zeroed() };
        ini.insi_lport = port_host_order.to_be() as libc::c_int;
        ini.insi_vflag = if dual_stack {
            INI_IPV4 | INI_IPV6
        } else {
            INI_IPV6
        };
        ini.insi_laddr.ina_6.s6_addr = addr.octets();
        ini
    }

    #[test]
    fn test_parse_listening_tcp_byte_order_wildcards_and_non_listen_filtered() {
        let mut tcp_v4: TcpSockInfo = unsafe { zeroed() };
        tcp_v4.tcpsi_ini = make_in_sock_v4(5173, Ipv4Addr::UNSPECIFIED);
        tcp_v4.tcpsi_state = TSI_S_LISTEN;

        let parsed_v4 = parse_listening_tcp_sock_info(
            10,
            libc::AF_INET,
            libc::SOCK_STREAM,
            libc::IPPROTO_TCP,
            0,
            &tcp_v4,
        )
        .expect("0.0.0.0:5173 LISTEN must parse");
        assert_eq!(parsed_v4.local_port, Some(5173));
        assert_eq!(
            parsed_v4.local_addr,
            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
        );
        assert!(parsed_v4.is_listening);

        // Port > 32767 verifies high-bit u16::from_be correctness
        let mut tcp_hi: TcpSockInfo = unsafe { zeroed() };
        tcp_hi.tcpsi_ini = make_in_sock_v4(60751, Ipv4Addr::LOCALHOST);
        tcp_hi.tcpsi_state = TSI_S_LISTEN;
        let parsed_hi = parse_listening_tcp_sock_info(
            11,
            libc::AF_INET,
            libc::SOCK_STREAM,
            libc::IPPROTO_TCP,
            0,
            &tcp_hi,
        )
        .expect("127.0.0.1:60751 LISTEN must parse");
        assert_eq!(parsed_hi.local_port, Some(60751));
        assert_eq!(parsed_hi.local_addr, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));

        // Dual-stack [::] has INI_IPV4 | INI_IPV6; must decode as IpAddr::V6(::), NEVER 0.0.0.0!
        let mut tcp_v6_dual: TcpSockInfo = unsafe { zeroed() };
        tcp_v6_dual.tcpsi_ini = make_in_sock_v6(3000, Ipv6Addr::UNSPECIFIED, true);
        tcp_v6_dual.tcpsi_state = TSI_S_LISTEN;
        let parsed_v6 = parse_listening_tcp_sock_info(
            12,
            libc::AF_INET6,
            libc::SOCK_STREAM,
            libc::IPPROTO_TCP,
            0,
            &tcp_v6_dual,
        )
        .expect("[::]:3000 dual-stack LISTEN must parse");
        assert_eq!(parsed_v6.local_port, Some(3000));
        assert_eq!(
            parsed_v6.local_addr,
            Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
        );

        // Non-LISTEN TCP states (ESTABLISHED, TIME_WAIT, CLOSE_WAIT) MUST be filtered out
        for state in [TSI_S_ESTABLISHED, TSI_S_TIME_WAIT, TSI_S_CLOSE_WAIT] {
            let mut non_listen = tcp_v4;
            non_listen.tcpsi_state = state;
            assert!(
                parse_listening_tcp_sock_info(
                    13,
                    libc::AF_INET,
                    libc::SOCK_STREAM,
                    libc::IPPROTO_TCP,
                    0,
                    &non_listen,
                )
                .is_none(),
                "TCP state {state} must be filtered"
            );
        }
    }
}
