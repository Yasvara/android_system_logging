// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency POSIX/Linux/Android syscall and socket wrappers for `logd`.

#![allow(dead_code, non_camel_case_types)]

use std::ffi::{c_char, c_int, c_long, c_uint, c_ulong, c_void};
#[cfg(target_os = "android")]
use std::ffi::{CStr, CString};
use std::mem;
use std::os::unix::io::RawFd;
use std::ptr;

pub const AF_UNIX: c_int = 1;
pub const AF_NETLINK: c_int = 16;
pub const SOCK_STREAM: c_int = 1;
pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_RAW: c_int = 3;
pub const SOCK_SEQPACKET: c_int = 5;
pub const SOCK_CLOEXEC: c_int = 0o2000000;
pub const SOCK_NONBLOCK: c_int = 0o0004000;

pub const SOL_SOCKET: c_int = 1;
pub const SO_SNDBUF: c_int = 7;
pub const SO_RCVBUF: c_int = 8;
pub const SO_PASSCRED: c_int = 16;
pub const SO_PEERCRED: c_int = 17;
pub const SO_RCVTIMEO: c_int = 20;
pub const SO_SNDTIMEO: c_int = 21;
pub const SO_PEERGROUPS: c_int = 59;

pub const SCM_CREDENTIALS: c_int = 2;
pub const MSG_DONTWAIT: c_int = 0x40;
pub const MSG_NOSIGNAL: c_int = 0x4000;
pub const MSG_WAITFORONE: c_uint = 0x10000;
pub const SHUT_RDWR: c_int = 2;

pub const NETLINK_AUDIT: c_int = 9;
pub const AUDIT_SET: u16 = 1001;
pub const AUDIT_STATUS_PID: u32 = 0x0004;
pub const NLM_F_REQUEST: u16 = 0x01;
pub const NLM_F_ACK: u16 = 0x04;

pub const CLOCK_REALTIME: c_int = 0;
pub const CLOCK_MONOTONIC: c_int = 1;

pub const PR_SET_DUMPABLE: c_int = 4;
pub const PR_SET_KEEPCAPS: c_int = 8;
pub const PR_SET_NAME: c_int = 15;

pub const POLLIN: i16 = 0x0001;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;

pub const EAGAIN: c_int = 11;
pub const EINTR: c_int = 4;

pub const SYSLOG_ACTION_READ: c_int = 2;
pub const SYSLOG_ACTION_READ_ALL: c_int = 3;
pub const SYSLOG_ACTION_SIZE_BUFFER: c_int = 10;

pub const AID_ROOT: u32 = 0;
pub const AID_SYSTEM: u32 = 1000;
pub const AID_LOG: u32 = 1007;
pub const AID_LOGD: u32 = 1036;
pub const AID_APP_START: u32 = 10000;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct UCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Timespec {
    pub tv_sec: c_long,
    pub tv_nsec: c_long,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Timeval {
    pub tv_sec: c_long,
    pub tv_usec: c_long,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct IoVec {
    pub iov_base: *mut c_void,
    pub iov_len: usize,
}

#[repr(C)]
pub struct MsgHdr {
    pub msg_name: *mut c_void,
    pub msg_namelen: u32,
    pub msg_iov: *mut IoVec,
    pub msg_iovlen: usize,
    pub msg_control: *mut c_void,
    pub msg_controllen: usize,
    pub msg_flags: c_int,
}

#[repr(C)]
pub struct MMsgHdr {
    pub msg_hdr: MsgHdr,
    pub msg_len: c_uint,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct CMsgHdr {
    pub cmsg_len: usize,
    pub cmsg_level: c_int,
    pub cmsg_type: c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrUn {
    pub sun_family: u16,
    pub sun_path: [u8; 108],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockAddrNl {
    pub nl_family: u16,
    pub nl_pad: u16,
    pub nl_pid: u32,
    pub nl_groups: u32,
}

extern "C" {
    pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    pub fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    pub fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    pub fn listen(fd: c_int, backlog: c_int) -> c_int;
    pub fn accept4(fd: c_int, addr: *mut c_void, len: *mut u32, flags: c_int) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn shutdown(fd: c_int, how: c_int) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, count: usize) -> isize;
    pub fn write(fd: c_int, buf: *const c_void, count: usize) -> isize;
    pub fn recvmsg(fd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
    pub fn recvmmsg(
        fd: c_int,
        msgvec: *mut MMsgHdr,
        vlen: c_uint,
        flags: c_uint,
        timeout: *mut Timespec,
    ) -> c_int;
    pub fn sendmsg(fd: c_int, msg: *const MsgHdr, flags: c_int) -> isize;
    pub fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: u32,
    ) -> c_int;
    pub fn getsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut u32,
    ) -> c_int;
    pub fn poll(fds: *mut PollFd, nfds: c_ulong, timeout: c_int) -> c_int;
    pub fn prctl(
        option: c_int,
        arg2: c_ulong,
        arg3: c_ulong,
        arg4: c_ulong,
        arg5: c_ulong,
    ) -> c_int;
    pub fn clock_gettime(clk_id: c_int, tp: *mut Timespec) -> c_int;
    pub fn getpid() -> i32;
    pub fn getuid() -> u32;
    pub fn setuid(uid: u32) -> c_int;
    pub fn setgid(gid: u32) -> c_int;
    pub fn klogctl(ty: c_int, bufp: *mut c_char, len: c_int) -> c_int;
    pub fn setpriority(which: c_int, who: c_uint, prio: c_int) -> c_int;
    #[cfg(target_os = "android")]
    fn __system_property_get(name: *const c_char, value: *mut c_char) -> c_int;
    #[cfg(target_os = "android")]
    fn __system_property_set(key: *const c_char, value: *const c_char) -> c_int;
    #[cfg(target_os = "android")]
    fn __errno() -> *mut c_int;
    #[cfg(not(target_os = "android"))]
    fn __errno_location() -> *mut c_int;
}

#[inline]
pub fn last_errno() -> c_int {
    #[cfg(target_os = "android")]
    unsafe {
        *__errno()
    }
    #[cfg(not(target_os = "android"))]
    unsafe {
        *__errno_location()
    }
}

/// Aligns `len` up to `size_of::<usize>()` for ancillary `cmsghdr` traversal.
#[inline]
pub const fn cmsg_align(len: usize) -> usize {
    let align = mem::size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

#[inline]
pub const fn cmsg_space(len: usize) -> usize {
    cmsg_align(len) + cmsg_align(mem::size_of::<CMsgHdr>())
}

#[inline]
pub const fn cmsg_len(len: usize) -> usize {
    cmsg_align(mem::size_of::<CMsgHdr>()) + len
}

/// Extracts `SCM_CREDENTIALS` (`UCred`) from a `recvmsg` / `recvmmsg` control buffer.
pub unsafe fn extract_ucred(control: &[u8], controllen: usize) -> Option<UCred> {
    let limit = controllen.min(control.len());
    let mut offset = 0usize;
    let hdr_size = mem::size_of::<CMsgHdr>();
    while offset + hdr_size <= limit {
        let hdr = ptr::read_unaligned(control.as_ptr().add(offset) as *const CMsgHdr);
        if hdr.cmsg_len < hdr_size || offset + hdr.cmsg_len > limit {
            break;
        }
        if hdr.cmsg_level == SOL_SOCKET && hdr.cmsg_type == SCM_CREDENTIALS {
            let data_off = offset + cmsg_align(hdr_size);
            if data_off + mem::size_of::<UCred>() <= limit {
                return Some(ptr::read_unaligned(
                    control.as_ptr().add(data_off) as *const UCred,
                ));
            }
        }
        let step = cmsg_align(hdr.cmsg_len);
        if step == 0 {
            break;
        }
        offset += step;
    }
    None
}

/// Sets the calling thread name via `prctl(PR_SET_NAME)`.
pub fn set_thread_name(name: &str) {
    let mut buf = [0u8; 16];
    let bytes = name.as_bytes();
    let n = bytes.len().min(15);
    buf[..n].copy_from_slice(&bytes[..n]);
    unsafe {
        prctl(PR_SET_NAME, buf.as_ptr() as c_ulong, 0, 0, 0);
    }
}

/// Retrieves an init-opened socket FD from `ANDROID_SOCKET_<name>` environment variable.
pub fn get_control_socket(name: &str) -> Option<RawFd> {
    let key = format!("ANDROID_SOCKET_{name}");
    std::env::var(&key).ok()?.parse::<RawFd>().ok()
}

/// Reads an Android system property (on host, checks `YASVARA_PROP_<name>` env var).
pub fn get_property(name: &str) -> Option<String> {
    #[cfg(target_os = "android")]
    {
        let c_name = CString::new(name).ok()?;
        let mut buf = [0u8; 92];
        let len = unsafe { __system_property_get(c_name.as_ptr(), buf.as_mut_ptr() as *mut c_char) };
        if len > 0 {
            let s = CStr::from_bytes_until_nul(&buf).ok()?.to_str().ok()?;
            return Some(s.to_owned());
        }
        None
    }
    #[cfg(not(target_os = "android"))]
    {
        let env_key = format!("LOGD_PROP_{}", name.replace('.', "_"));
        std::env::var(env_key).ok()
    }
}

pub fn get_bool_property(name: &str, default: bool) -> bool {
    match get_property(name).as_deref() {
        Some("1" | "y" | "yes" | "on" | "true") => true,
        Some("0" | "n" | "no" | "off" | "false") => false,
        _ => default,
    }
}

pub fn set_property(name: &str, value: &str) -> bool {
    #[cfg(target_os = "android")]
    {
        let (Ok(k), Ok(v)) = (CString::new(name), CString::new(value)) else {
            return false;
        };
        unsafe { __system_property_set(k.as_ptr(), v.as_ptr()) == 0 }
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (name, value);
        true
    }
}

/// Queries `SO_PEERCRED` on a connected Unix domain socket.
pub fn get_peer_cred(fd: RawFd) -> Option<UCred> {
    let mut cred = UCred::default();
    let mut len = mem::size_of::<UCred>() as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_PEERCRED,
            (&mut cred as *mut UCred).cast::<c_void>(),
            &mut len,
        )
    };
    if rc == 0 { Some(cred) } else { None }
}

/// Queries `SO_PEERGROUPS` supplementary GIDs on a connected Unix domain socket.
pub fn get_peer_groups(fd: RawFd) -> Option<Vec<u32>> {
    let mut gids = vec![0u32; 64];
    let mut len = (gids.len() * mem::size_of::<u32>()) as u32;
    let rc = unsafe {
        getsockopt(
            fd,
            SOL_SOCKET,
            SO_PEERGROUPS,
            gids.as_mut_ptr().cast::<c_void>(),
            &mut len,
        )
    };
    if rc == 0 {
        let count = (len as usize) / mem::size_of::<u32>();
        gids.truncate(count);
        Some(gids)
    } else {
        None
    }
}

/// Sends a 1- or 2-segment `SOCK_SEQPACKET` / `SOCK_STREAM` message with `MSG_NOSIGNAL`.
pub fn send_iovec2(fd: RawFd, a: &[u8], b: &[u8]) -> bool {
    let mut iov = [
        IoVec {
            iov_base: a.as_ptr() as *mut c_void,
            iov_len: a.len(),
        },
        IoVec {
            iov_base: b.as_ptr() as *mut c_void,
            iov_len: b.len(),
        },
    ];
    let iovlen = if b.is_empty() { 1 } else { 2 };
    let msg = MsgHdr {
        msg_name: ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: iov.as_mut_ptr(),
        msg_iovlen: iovlen,
        msg_control: ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
    };
    let rc = unsafe { sendmsg(fd, &msg, MSG_NOSIGNAL) };
    rc >= 0
}

/// Connects to `/dev/socket/<name>` (`SOCK_STREAM`) and sends a command, reading reply.
pub fn connect_unix_stream(path: &str) -> Option<RawFd> {
    let fd = unsafe { socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }
    let mut addr = SockAddrUn {
        sun_family: AF_UNIX as u16,
        sun_path: [0u8; 108],
    };
    let bytes = path.as_bytes();
    if bytes.len() >= addr.sun_path.len() {
        unsafe { close(fd) };
        return None;
    }
    addr.sun_path[..bytes.len()].copy_from_slice(bytes);
    let addr_len = (mem::size_of::<u16>() + bytes.len() + 1) as u32;
    let rc = unsafe { connect(fd, (&addr as *const SockAddrUn).cast::<c_void>(), addr_len) };
    if rc < 0 {
        unsafe { close(fd) };
        return None;
    }
    Some(fd)
}
