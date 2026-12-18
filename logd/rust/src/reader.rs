// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `/dev/socket/logdr` `SOCK_SEQPACKET` reader server & query engine.
//!
//! Supports full `logcat` query grammar (`dumpAndClose`, `tail=N`, `start=S.NS`,
//! `timeout=S`, `lids=0,1,...`, `pid=N`), per-UID privilege filtering, and
//! `ILogd` / `ILogcatManagerService` Binder consent callbacks.

use std::ffi::c_void;
use std::os::unix::io::RawFd;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::buffer::{FilterResult, LogWriter, SerializedLogBuffer};
use crate::perms;
use crate::sys::{self, AID_APP_START, SHUT_RDWR, SOCK_CLOEXEC, UCred};
use crate::wire::{LOG_MASK_ALL, LogId, LogMask, LogTime, LoggerEntryV4};

/// Parsed `logdr` client request parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReaderQuery {
    pub non_block: bool,
    pub tail: usize,
    pub start_time: Option<LogTime>,
    pub timeout_secs: Option<u64>,
    pub log_mask: LogMask,
    pub pid_filter: u32,
}

impl Default for ReaderQuery {
    fn default() -> Self {
        Self {
            non_block: false,
            tail: 0,
            start_time: None,
            timeout_secs: None,
            log_mask: LOG_MASK_ALL,
            pid_filter: 0,
        }
    }
}

/// Parses a `logdr` query string (e.g. `"dumpAndClose tail=100 lids=0,3 pid=1234"`).
pub fn parse_reader_query(raw: &str) -> ReaderQuery {
    let mut q = ReaderQuery::default();
    let mut saw_lids = false;

    for tok in raw.split_whitespace() {
        if tok == "dumpAndClose" {
            q.non_block = true;
        } else if let Some(v) = tok.strip_prefix("tail=") {
            if let Ok(n) = v.parse::<usize>() {
                q.tail = n;
            }
        } else if let Some(v) = tok.strip_prefix("start=") {
            q.start_time = LogTime::parse_dot(v);
        } else if let Some(v) = tok.strip_prefix("timeout=") {
            if let Ok(s) = v.parse::<u64>() {
                q.timeout_secs = Some(s);
            }
        } else if let Some(v) = tok.strip_prefix("pid=") {
            if let Ok(p) = v.parse::<u32>() {
                q.pid_filter = p;
            }
        } else if let Some(v) = tok.strip_prefix("lids=") {
            let mut mask = 0u32;
            for part in v.split(',') {
                if let Ok(id_num) = part.parse::<u8>() {
                    if let Some(id) = LogId::from_u8(id_num) {
                        mask |= id.mask_bit();
                    }
                }
            }
            q.log_mask = mask;
            saw_lids = true;
        }
    }
    if !saw_lids {
        q.log_mask = LOG_MASK_ALL;
    }
    q
}

/// 2-iovec `SOCK_SEQPACKET` writer for `/dev/socket/logdr`.
struct SocketLogWriter {
    fd: RawFd,
}

impl LogWriter for SocketLogWriter {
    #[inline]
    fn write_entry(&mut self, hdr: &LoggerEntryV4, msg: &[u8]) -> bool {
        sys::send_iovec2(self.fd, hdr.as_bytes(), msg)
    }
}

/// Pending Binder consent decision for non-exempted app readers (`uid >= AID_APP_START`).
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConsentState {
    Pending,
    Approved,
    Declined,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PendingKey {
    uid: i32,
    gid: i32,
    pid: i32,
    fd: i32,
}

struct PendingEntry {
    key: PendingKey,
    state: Mutex<ConsentState>,
    cv: Condvar,
}

static PENDING_LIST: OnceLock<Mutex<Vec<Arc<PendingEntry>>>> = OnceLock::new();

fn pending_list() -> &'static Mutex<Vec<Arc<PendingEntry>>> {
    PENDING_LIST.get_or_init(|| Mutex::new(Vec::new()))
}

/// Callback invoked by the C++ `ILogd` Binder bridge on `approve`/`decline`.
#[no_mangle]
pub extern "C" fn logd_rs_handle_approval(uid: i32, gid: i32, pid: i32, fd: i32, approved: bool) {
    let key = PendingKey { uid, gid, pid, fd };
    let target = {
        let mut list = pending_list().lock().unwrap();
        if let Some(pos) = list.iter().position(|e| e.key == key) {
            Some(list.swap_remove(pos))
        } else {
            None
        }
    };
    if let Some(entry) = target {
        let mut st = entry.state.lock().unwrap();
        *st = if approved {
            ConsentState::Approved
        } else {
            ConsentState::Declined
        };
        entry.cv.notify_all();
    }
}

#[cfg(feature = "binder_bridge")]
extern "C" {
    fn logd_binder_init() -> bool;
    fn logd_binder_start_thread(uid: i32, gid: i32, pid: i32, fd: i32) -> bool;
    fn logd_binder_finish_thread(uid: i32, gid: i32, pid: i32, fd: i32);
}

#[cfg(feature = "binder_bridge")]
pub fn init_binder_service() -> bool {
    unsafe { logd_binder_init() }
}

#[cfg(not(feature = "binder_bridge"))]
pub fn init_binder_service() -> bool {
    false
}

/// Spawns the `/dev/socket/logdr` accept loop.
pub fn start_log_reader(
    listen_fd: RawFd,
    buffer: Arc<SerializedLogBuffer>,
    shutdown: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    unsafe {
        sys::listen(listen_fd, 64);
    }

    thread::spawn(move || {
        sys::set_thread_name("logd.reader");

        while !shutdown.load(Ordering::Relaxed) {
            let client_fd =
                unsafe { sys::accept4(listen_fd, ptr::null_mut(), ptr::null_mut(), SOCK_CLOEXEC) };
            if client_fd < 0 {
                let err = sys::last_errno();
                if err == sys::EINTR {
                    continue;
                }
                break;
            }

            let buf_clone = Arc::clone(&buffer);
            let shut_clone = Arc::clone(&shutdown);
            thread::spawn(move || {
                handle_reader_client(client_fd, buf_clone, shut_clone);
                unsafe {
                    sys::shutdown(client_fd, SHUT_RDWR);
                    sys::close(client_fd);
                }
            });
        }
    })
}

fn handle_reader_client(
    fd: RawFd,
    buffer: Arc<SerializedLogBuffer>,
    shutdown: Arc<AtomicBool>,
) {
    sys::set_thread_name("logd.reader.per");

    let Some(cred) = sys::get_peer_cred(fd) else {
        return;
    };

    let mut qbuf = [0u8; 256];
    let n = unsafe { sys::read(fd, qbuf.as_mut_ptr().cast::<c_void>(), qbuf.len() - 1) };
    if n <= 0 {
        return;
    }
    let query_str = String::from_utf8_lossy(&qbuf[..n as usize]);
    let mut query = parse_reader_query(query_str.trim_end_matches('\0'));

    // Mask out security log unless client has AID_SYSTEM privileges.
    if !perms::client_can_read_security_logs(cred) {
        query.log_mask &= !LogId::Security.mask_bit();
    }

    #[allow(unused_mut)]
    let mut privileged = perms::client_has_log_credentials(fd, cred);
    let mut tracked_by_logcat_mgr = false;

    // Non-exempted apps requesting privileged non-events access require LogcatManagerService consent.
    let events_only = query.log_mask == LogId::Events.mask_bit();
    if privileged && !events_only && cred.uid >= AID_APP_START {
        #[cfg(feature = "binder_bridge")]
        {
            let key = PendingKey {
                uid: cred.uid as i32,
                gid: cred.gid as i32,
                pid: cred.pid,
                fd,
            };
            let entry = Arc::new(PendingEntry {
                key,
                state: Mutex::new(ConsentState::Pending),
                cv: Condvar::new(),
            });
            pending_list().lock().unwrap().push(Arc::clone(&entry));
            let sent = unsafe { logd_binder_start_thread(key.uid, key.gid, key.pid, key.fd) };
            if !sent {
                let mut list = pending_list().lock().unwrap();
                list.retain(|e| e.key != key);
                privileged = false;
            } else {
                let st = entry.state.lock().unwrap();
                let (st, _) = entry
                    .cv
                    .wait_timeout_while(st, Duration::from_secs(60), |s| *s == ConsentState::Pending)
                    .unwrap();
                if *st == ConsentState::Approved {
                    tracked_by_logcat_mgr = true;
                } else {
                    privileged = false;
                }
            }
        }
        #[cfg(not(feature = "binder_bridge"))]
        {
            let _ = &mut tracked_by_logcat_mgr;
        }
    }

    run_reader_stream(fd, cred, privileged, query, &buffer, &shutdown);

    #[cfg(feature = "binder_bridge")]
    if tracked_by_logcat_mgr {
        unsafe {
            logd_binder_finish_thread(cred.uid as i32, cred.gid as i32, cred.pid, fd);
        }
    }
}

fn run_reader_stream(
    fd: RawFd,
    cred: UCred,
    privileged: bool,
    query: ReaderQuery,
    buffer: &SerializedLogBuffer,
    shutdown: &AtomicBool,
) {
    let mut writer = SocketLogWriter { fd };
    let mut cursor_seq = 1u64;
    let deadline = query
        .timeout_secs
        .map(|s| Instant::now() + Duration::from_secs(s));

    // If `tail=N` is requested, first collect matching sequence numbers to find the start offset.
    if query.tail > 0 {
        struct NullWriter;
        impl LogWriter for NullWriter {
            fn write_entry(&mut self, _hdr: &LoggerEntryV4, _msg: &[u8]) -> bool {
                true
            }
        }
        let mut null_writer = NullWriter;
        let mut seqs = Vec::new();
        let mut tmp_seq = 1u64;
        let _ = buffer.flush_to(
            &mut tmp_seq,
            query.log_mask,
            &mut null_writer,
            |_, uid, pid, seq, rt| {
                if !privileged && uid != cred.uid {
                    return FilterResult::Skip;
                }
                if query.pid_filter != 0 && pid != query.pid_filter {
                    return FilterResult::Skip;
                }
                if let Some(st) = query.start_time {
                    if rt < st {
                        return FilterResult::Skip;
                    }
                }
                seqs.push(seq);
                FilterResult::Skip
            },
        );
        if seqs.len() > query.tail {
            seqs.sort_unstable();
            cursor_seq = seqs[seqs.len() - query.tail];
        }
    }

    loop {
        let ok = buffer.flush_to(
            &mut cursor_seq,
            query.log_mask,
            &mut writer,
            |_, uid, pid, _, rt| {
                if !privileged && uid != cred.uid {
                    return FilterResult::Skip;
                }
                if query.pid_filter != 0 && pid != query.pid_filter {
                    return FilterResult::Skip;
                }
                if let Some(st) = query.start_time {
                    if rt < st {
                        return FilterResult::Skip;
                    }
                }
                FilterResult::Write
            },
        );

        if !ok || query.non_block || shutdown.load(Ordering::Relaxed) {
            break;
        }

        let wait_dur = match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    break;
                }
                Some((dl - now).min(Duration::from_millis(500)))
            }
            None => Some(Duration::from_millis(500)),
        };

        let _ = buffer.wait_for_new_entries(cursor_seq, wait_dur);
    }
}
