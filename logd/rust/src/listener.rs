// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! High-throughput `/dev/socket/logdw` datagram listener using `recvmmsg` batching
//! (up to 16 datagrams per syscall with `SCM_CREDENTIALS` and zero heap allocation).

use std::ffi::c_void;
use std::mem;
use std::os::unix::io::RawFd;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use crate::buffer::SerializedLogBuffer;
use crate::perms;
use crate::sys::{
    self, AID_LOGD, IoVec, MMsgHdr, MSG_WAITFORONE, MsgHdr, SO_PASSCRED, SO_RCVBUF, SOL_SOCKET,
    UCred,
};
use crate::wire::{
    ANDROID_LOG_HEADER_LEN, AndroidLogHeader, LOGGER_ENTRY_MAX_LEN, LogId, PmsgWriter,
};

/// Number of datagrams drained per `recvmmsg` syscall on `/dev/socket/logdw`.
pub const RECVMMSG_BATCH: usize = 16;

const CTRL_BUF_LEN: usize = sys::cmsg_space(mem::size_of::<UCred>()) + 32;
const PKT_BUF_LEN: usize = ANDROID_LOG_HEADER_LEN + LOGGER_ENTRY_MAX_LEN + 1;

/// Spawns the `logd.writer` listener thread on `/dev/socket/logdw`.
pub fn start_log_listener(
    fd: RawFd,
    buffer: Arc<SerializedLogBuffer>,
    pmsg: Arc<PmsgWriter>,
    shutdown: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    // Enable SCM_CREDENTIALS and enlarge receive buffer to absorb bursts.
    unsafe {
        let on: i32 = 1;
        sys::setsockopt(
            fd,
            SOL_SOCKET,
            SO_PASSCRED,
            (&on as *const i32).cast::<c_void>(),
            mem::size_of::<i32>() as u32,
        );
        let rcvbuf: i32 = 2 * 1024 * 1024;
        sys::setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVBUF,
            (&rcvbuf as *const i32).cast::<c_void>(),
            mem::size_of::<i32>() as u32,
        );
    }

    thread::spawn(move || {
        sys::set_thread_name("logd.writer");

        // Pre-allocate batch buffers once for the entire lifetime of `logd`.
        let mut pkt_bufs = vec![[0u8; PKT_BUF_LEN]; RECVMMSG_BATCH];
        let mut ctrl_bufs = vec![[0u8; CTRL_BUF_LEN]; RECVMMSG_BATCH];
        let mut iovs = vec![
            IoVec {
                iov_base: ptr::null_mut(),
                iov_len: PKT_BUF_LEN,
            };
            RECVMMSG_BATCH
        ];
        let mut msgs: Vec<MMsgHdr> = (0..RECVMMSG_BATCH)
            .map(|_| MMsgHdr {
                msg_hdr: MsgHdr {
                    msg_name: ptr::null_mut(),
                    msg_namelen: 0,
                    msg_iov: ptr::null_mut(),
                    msg_iovlen: 1,
                    msg_control: ptr::null_mut(),
                    msg_controllen: CTRL_BUF_LEN,
                    msg_flags: 0,
                },
                msg_len: 0,
            })
            .collect();

        while !shutdown.load(Ordering::Relaxed) {
            for i in 0..RECVMMSG_BATCH {
                iovs[i].iov_base = pkt_bufs[i].as_mut_ptr().cast::<c_void>();
                iovs[i].iov_len = PKT_BUF_LEN;
                msgs[i].msg_hdr.msg_iov = &mut iovs[i] as *mut IoVec;
                msgs[i].msg_hdr.msg_iovlen = 1;
                msgs[i].msg_hdr.msg_control = ctrl_bufs[i].as_mut_ptr().cast::<c_void>();
                msgs[i].msg_hdr.msg_controllen = CTRL_BUF_LEN;
                msgs[i].msg_hdr.msg_flags = 0;
                msgs[i].msg_len = 0;
            }

            let n = unsafe {
                sys::recvmmsg(
                    fd,
                    msgs.as_mut_ptr(),
                    RECVMMSG_BATCH as u32,
                    MSG_WAITFORONE,
                    ptr::null_mut(),
                )
            };

            if n <= 0 {
                let err = sys::last_errno();
                if err == sys::EINTR || err == sys::EAGAIN {
                    continue;
                }
                break;
            }

            for i in 0..(n as usize) {
                let pkt_len = msgs[i].msg_len as usize;
                if pkt_len <= ANDROID_LOG_HEADER_LEN {
                    continue;
                }
                let cred = unsafe {
                    sys::extract_ucred(&ctrl_bufs[i], msgs[i].msg_hdr.msg_controllen)
                };
                let Some(cred) = cred else {
                    continue;
                };
                // Ignore logs emitted by logd itself to prevent recursion.
                if cred.uid == AID_LOGD {
                    continue;
                }

                let pkt = &pkt_bufs[i][..pkt_len];
                let Some(hdr) = AndroidLogHeader::decode(pkt) else {
                    continue;
                };
                let Some(log_id) = LogId::from_u8(hdr.id) else {
                    continue;
                };
                if log_id == LogId::Kernel {
                    continue;
                }
                if log_id == LogId::Security && !perms::client_can_write_security_logs(cred) {
                    continue;
                }

                let payload = &pkt[ANDROID_LOG_HEADER_LEN..];
                let tid = if hdr.tid != 0 {
                    hdr.tid as u32
                } else {
                    cred.pid as u32
                };

                let _ = buffer.log(
                    log_id,
                    hdr.realtime,
                    cred.uid,
                    cred.pid as u32,
                    tid,
                    payload,
                );
                pmsg.write_entry(
                    log_id,
                    cred.uid,
                    cred.pid as u32,
                    tid,
                    hdr.realtime,
                    payload,
                );
            }
        }
    })
}
