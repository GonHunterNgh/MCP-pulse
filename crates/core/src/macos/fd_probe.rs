use std::ffi::CStr;
use std::mem::{size_of, zeroed};
use std::net::{TcpListener, TcpStream};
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketFdSummary {
    pub fd: i32,
    pub family: i32,
    pub sock_type: i32,
    pub soi_kind: i32,
    pub soi_state: i16,
    pub tcp_state: Option<i32>,
    pub local_port: Option<u16>,
    pub remote_port: Option<u16>,
    pub unix_path: Option<String>,
    pub is_connected: bool,
    pub is_listening: bool,
    pub peer_closed_read: bool,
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

pub fn probe_capabilities() -> FdProbeCapabilities {
    static CAPS: OnceLock<FdProbeCapabilities> = OnceLock::new();
    *CAPS.get_or_init(|| FdProbeCapabilities {
        pipe_eof_supported: test_pipe_eof_capability(),
        socket_state_supported: test_socket_state_capability(),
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
    let mut remote_port = None;
    let mut unix_path = None;

    unsafe {
        match psi.soi_kind {
            SOCKINFO_TCP => {
                let tcp = psi.soi_proto.pri_tcp;
                tcp_state = Some(tcp.tcpsi_state);
                local_port = nz_be_port(tcp.tcpsi_ini.insi_lport);
                remote_port = nz_be_port(tcp.tcpsi_ini.insi_fport);
            }
            SOCKINFO_IN => {
                let ini = psi.soi_proto.pri_in;
                local_port = nz_be_port(ini.insi_lport);
                remote_port = nz_be_port(ini.insi_fport);
            }
            SOCKINFO_UN => {
                let un = psi.soi_proto.pri_un;
                let path = c_char_buf_to_string(&un.unsi_addr.ua_sun.sun_path);
                let cpath = c_char_buf_to_string(&un.unsi_caddr.ua_sun.sun_path);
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
        soi_kind: psi.soi_kind,
        soi_state: psi.soi_state,
        tcp_state,
        local_port,
        remote_port,
        unix_path,
        is_connected,
        is_listening,
        peer_closed_read,
    })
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
    let path = c_char_buf_to_string(info.pvip.vip_path.as_flattened());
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

fn c_char_buf_to_string(buf: &[libc::c_char]) -> String {
    let bytes: &[u8] = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len()) };
    if let Some(nul) = bytes.iter().position(|&b| b == 0) {
        String::from_utf8_lossy(&bytes[..nul]).into_owned()
    } else {
        unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .into_owned()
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
