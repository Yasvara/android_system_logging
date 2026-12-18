// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `LogAudit`: `NETLINK_AUDIT` listener forwarding SELinux AVC & kernel audit records
//! into `LOG_ID_MAIN` (and optionally `/dev/kmsg`).

use std::ffi::c_void;
use std::mem;
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use crate::buffer::SerializedLogBuffer;
use crate::simd;
use crate::sys::{
    self, AF_NETLINK, AID_ROOT, NETLINK_AUDIT, SOCK_CLOEXEC, SOCK_RAW, SockAddrNl,
};
use crate::wire::{LogId, LogTime};

const ANDROID_LOG_WARN: u8 = 5;
const ANDROID_LOG_INFO: u8 = 4;

#[repr(C)]
struct NlMsgHdr {
    nlmsg_len: u32,
    nlmsg_type: u16,
    nlmsg_flags: u16,
    nlmsg_seq: u32,
    nlmsg_pid: u32,
}

/// Opens and binds a `NETLINK_AUDIT` socket.
pub fn open_audit_socket() -> Option<RawFd> {
    let fd = unsafe { sys::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_AUDIT) };
    if fd < 0 {
        return None;
    }
    let addr = SockAddrNl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: unsafe { sys::getpid() as u32 },
        nl_groups: 1, // AUDIT_NLGRP_READLOG
    };
    let rc = unsafe {
        sys::bind(
            fd,
            (&addr as *const SockAddrNl).cast::<c_void>(),
            mem::size_of::<SockAddrNl>() as u32,
        )
    };
    if rc < 0 {
        unsafe { sys::close(fd) };
        return None;
    }
    Some(fd)
}

/// Spawns the `logd.auditd` netlink audit thread.
pub fn start_audit_reader(
    audit_fd: RawFd,
    buffer: Arc<SerializedLogBuffer>,
    shutdown: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        sys::set_thread_name("logd.auditd");

        let mut rbuf = [0u8; 8192];
        let mut payload = Vec::with_capacity(512);
        let hdr_len = mem::size_of::<NlMsgHdr>();

        while !shutdown.load(Ordering::Relaxed) {
            let n = unsafe { sys::read(audit_fd, rbuf.as_mut_ptr().cast::<c_void>(), rbuf.len()) };
            if n <= hdr_len as isize {
                let err = sys::last_errno();
                if err == sys::EINTR || err == sys::EAGAIN {
                    continue;
                }
                break;
            }

            let data = &rbuf[hdr_len..n as usize];
            let msg_end = simd::find_byte(data, 0).unwrap_or(data.len());
            let raw_msg = &data[..msg_end];
            if raw_msg.is_empty() {
                continue;
            }

            let is_avc = raw_msg.windows(4).any(|w| w == b"avc:");
            let prio = if is_avc {
                ANDROID_LOG_WARN
            } else {
                ANDROID_LOG_INFO
            };

            payload.clear();
            payload.push(prio);
            payload.extend_from_slice(b"auditd");
            payload.push(0);
            let start = payload.len();
            payload.extend_from_slice(raw_msg);
            simd::sanitize_control_bytes_inplace(&mut payload[start..]);
            payload.push(0);

            let rt = LogTime::now_realtime();
            let _ = buffer.log(LogId::Main, rt, AID_ROOT, 0, 0, &payload);
        }

        unsafe {
            sys::close(audit_fd);
        }
    })
}
