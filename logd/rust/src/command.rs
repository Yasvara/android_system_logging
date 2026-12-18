// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `/dev/socket/logd` `SOCK_STREAM` administrative command listener.
//!
//! Implements the full `CommandListener` protocol (`clear`, `getLogSize`, `setLogSize`,
//! `getLogSizeReadable`, `getLogSizeUsed`, `getStatistics`, `getPruneList`, `setPruneList`,
//! `getEventTag`, `reinit`, `exit`) with exact `PackageString` framing.

use std::ffi::c_void;
use std::os::unix::io::RawFd;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use crate::buffer::SerializedLogBuffer;
use crate::perms;
use crate::sys::{self, AID_ROOT, SHUT_RDWR, SOCK_CLOEXEC, UCred};
use crate::tags::LogTags;
use crate::wire::{LOG_MASK_ALL, LogId, LogMask};

/// Wraps a multi-line payload in exact AOSP `CommandListener::PackageString` framing:
/// `"<total_size>\n<payload>\n\f"`.
pub fn package_string(payload: &str) -> String {
    // Length prefix includes the header digits + '\n' + payload + "\n\f".
    let base = payload.len() + 3; // '\n' + '\n' + '\f'
    let mut digits = 1usize;
    let mut total = base + digits;
    while total.to_string().len() != digits {
        digits = total.to_string().len();
        total = base + digits;
    }
    format!("{total}\n{payload}\n\x0c")
}

/// Dispatches a single `/dev/socket/logd` command line and returns the response bytes.
pub fn dispatch_command(
    line: &str,
    cred: UCred,
    privileged: bool,
    buffer: &SerializedLogBuffer,
    tags: &LogTags,
    shutdown: &AtomicBool,
) -> String {
    let trimmed = line.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return "fail\0".to_owned();
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    match parts[0] {
        "clear" => {
            if parts.len() < 2 {
                return "fail\0".to_owned();
            }
            let Ok(id_num) = parts[1].parse::<u8>() else {
                return "fail\0".to_owned();
            };
            let Some(log_id) = LogId::from_u8(id_num) else {
                return "fail\0".to_owned();
            };
            let clear_uid = if privileged { AID_ROOT } else { cred.uid };
            if buffer.clear(log_id, clear_uid) {
                "success\0".to_owned()
            } else {
                "busy\0".to_owned()
            }
        }
        "getLogSize" => {
            let Some(log_id) = parts.get(1).and_then(|s| s.parse::<u8>().ok()).and_then(LogId::from_u8) else {
                return "fail\0".to_owned();
            };
            format!("{}\0", buffer.get_size(log_id))
        }
        "getLogSizeReadable" => {
            let Some(log_id) = parts.get(1).and_then(|s| s.parse::<u8>().ok()).and_then(LogId::from_u8) else {
                return "fail\0".to_owned();
            };
            format!("{}\0", buffer.get_size_readable(log_id))
        }
        "getLogSizeUsed" => {
            let Some(log_id) = parts.get(1).and_then(|s| s.parse::<u8>().ok()).and_then(LogId::from_u8) else {
                return "fail\0".to_owned();
            };
            format!("{}\0", buffer.get_size_used(log_id))
        }
        "setLogSize" => {
            if !privileged {
                return "Permission Denied\0".to_owned();
            }
            let (Some(log_id), Some(sz)) = (
                parts.get(1).and_then(|s| s.parse::<u8>().ok()).and_then(LogId::from_u8),
                parts.get(2).and_then(|s| s.parse::<usize>().ok()),
            ) else {
                return "fail\0".to_owned();
            };
            if buffer.set_size(log_id, sz) {
                "success\0".to_owned()
            } else {
                "fail\0".to_owned()
            }
        }
        "getStatistics" => {
            let mut pid = 0u32;
            let mut mask: LogMask = 0;
            for &arg in &parts[1..] {
                if let Some(p) = arg.strip_prefix("pid=") {
                    if let Ok(v) = p.parse::<u32>() {
                        pid = v;
                    }
                } else if let Ok(id_num) = arg.parse::<u8>() {
                    if let Some(id) = LogId::from_u8(id_num) {
                        mask |= id.mask_bit();
                    }
                }
            }
            if mask == 0 {
                mask = LOG_MASK_ALL;
            }
            let uid = if privileged { AID_ROOT } else { cred.uid };
            let body = buffer.stats.format(uid, pid, mask);
            package_string(&body)
        }
        "getPruneList" => {
            let body = buffer.prune_list.lock().unwrap().format();
            package_string(&body)
        }
        "setPruneList" => {
            if !privileged {
                return "Permission Denied\0".to_owned();
            }
            let spec = if parts.len() > 1 {
                parts[1..].join(" ")
            } else {
                String::new()
            };
            match buffer.prune_list.lock().unwrap().init(&spec) {
                Ok(()) => "success\0".to_owned(),
                Err(_) => "fail\0".to_owned(),
            }
        }
        "getEventTag" => {
            let mut id_arg: Option<u32> = None;
            let mut name_arg = String::new();
            let mut fmt_arg = String::new();
            for &arg in &parts[1..] {
                if let Some(v) = arg.strip_prefix("id=") {
                    id_arg = v.parse::<u32>().ok();
                } else if let Some(v) = arg.strip_prefix("name=") {
                    name_arg = v.to_owned();
                } else if let Some(v) = arg.strip_prefix("format=") {
                    fmt_arg = v.to_owned();
                }
            }
            let out = if let Some(tag) = id_arg {
                tags.format_entry(tag)
            } else if !name_arg.is_empty() {
                tags.format_get_event_tag(&name_arg, &fmt_arg)
            } else {
                String::new()
            };
            format!("{out}\0")
        }
        "reinit" => {
            buffer.reinit();
            "success\0".to_owned()
        }
        "exit" => {
            if !privileged {
                return "Permission Denied\0".to_owned();
            }
            shutdown.store(true, Ordering::Release);
            buffer.notify_readers();
            "success\0".to_owned()
        }
        _ => "fail\0".to_owned(),
    }
}

/// Spawns the `/dev/socket/logd` command server thread.
pub fn start_command_listener(
    listen_fd: RawFd,
    buffer: Arc<SerializedLogBuffer>,
    tags: Arc<LogTags>,
    shutdown: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    unsafe {
        sys::listen(listen_fd, 32);
    }

    thread::spawn(move || {
        sys::set_thread_name("logd.daemon");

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
            let tags_clone = Arc::clone(&tags);
            let shut_clone = Arc::clone(&shutdown);
            thread::spawn(move || {
                handle_command_client(client_fd, &buf_clone, &tags_clone, &shut_clone);
                unsafe {
                    sys::shutdown(client_fd, SHUT_RDWR);
                    sys::close(client_fd);
                }
            });
        }
    })
}

fn handle_command_client(
    fd: RawFd,
    buffer: &SerializedLogBuffer,
    tags: &LogTags,
    shutdown: &AtomicBool,
) {
    let Some(cred) = sys::get_peer_cred(fd) else {
        return;
    };
    let privileged = perms::client_has_log_credentials(fd, cred);
    let mut rbuf = [0u8; 4096];

    loop {
        let n = unsafe { sys::read(fd, rbuf.as_mut_ptr().cast::<c_void>(), rbuf.len()) };
        if n <= 0 {
            break;
        }
        let req = String::from_utf8_lossy(&rbuf[..n as usize]);
        let resp = dispatch_command(&req, cred, privileged, buffer, tags, shutdown);
        let bytes = resp.as_bytes();
        let mut written = 0usize;
        while written < bytes.len() {
            let w = unsafe {
                sys::write(
                    fd,
                    bytes[written..].as_ptr().cast::<c_void>(),
                    bytes.len() - written,
                )
            };
            if w <= 0 {
                return;
            }
            written += w as usize;
        }
    }
}
