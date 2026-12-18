// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `LogKlog`: `/proc/kmsg` & `klogctl` kernel log reader with NEON line splitting,
//! monotonic-to-realtime correction, and Yasvara build-time `klogd_default` gating.

use std::fs::File;
use std::io::Read;
use std::os::unix::io::{FromRawFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use crate::buffer::SerializedLogBuffer;
use crate::simd;
use crate::sys::{self, AID_ROOT};
use crate::wire::{LogId, LogTime};

/// Android log priority constants (`android_LogPriority`).
const ANDROID_LOG_VERBOSE: u8 = 2;
const ANDROID_LOG_DEBUG: u8 = 3;
const ANDROID_LOG_INFO: u8 = 4;
const ANDROID_LOG_WARN: u8 = 5;
const ANDROID_LOG_ERROR: u8 = 6;
const ANDROID_LOG_FATAL: u8 = 7;

/// Maps Linux kernel syslog level (`0..=7`) to Android log priority.
#[inline]
pub const fn klog_prio_to_android(level: u8) -> u8 {
    match level & 7 {
        0..=2 => ANDROID_LOG_FATAL,
        3 => ANDROID_LOG_ERROR,
        4 => ANDROID_LOG_WARN,
        5 | 6 => ANDROID_LOG_INFO,
        7 => ANDROID_LOG_DEBUG,
        _ => ANDROID_LOG_VERBOSE,
    }
}

/// Parses a single `/proc/kmsg` line (`"<N>[  sec.usec] message"` or `"<N>message"`),
/// returning `(android_prio, timestamp, tag, message)`.
pub fn parse_kmsg_line<'a>(
    line: &'a [u8],
    mono_to_real_ns: i64,
) -> (u8, LogTime, &'a [u8], &'a [u8]) {
    let mut s = line;
    let mut prio = ANDROID_LOG_INFO;

    // Parse leading `<N>` syslog priority.
    if s.starts_with(b"<") {
        if let Some(gt) = simd::find_byte(&s[1..s.len().min(8)], b'>') {
            if let Ok(num_str) = std::str::from_utf8(&s[1..1 + gt]) {
                if let Ok(raw_prio) = num_str.parse::<u8>() {
                    prio = klog_prio_to_android(raw_prio);
                }
            }
            s = &s[gt + 2..];
        }
    }

    // Parse optional `[  sec.usec] ` kernel monotonic timestamp.
    let mut rt = LogTime::now_realtime();
    if s.starts_with(b"[") {
        if let Some(rb) = simd::find_byte(&s[1..s.len().min(32)], b']') {
            if let Ok(ts_str) = std::str::from_utf8(&s[1..1 + rb]) {
                let ts_str = ts_str.trim();
                if let Some((sec_s, usec_s)) = ts_str.split_once('.') {
                    if let (Ok(sec), Ok(usec)) = (sec_s.parse::<u64>(), usec_s.parse::<u64>()) {
                        let mono_ns = sec * 1_000_000_000 + usec * 1_000;
                        let real_ns = (mono_ns as i64).saturating_add(mono_to_real_ns).max(0) as u64;
                        rt = LogTime::from_nanos(real_ns);
                    }
                }
            }
            s = &s[rb + 2..];
            while s.starts_with(b" ") {
                s = &s[1..];
            }
        }
    }

    // Extract optional `tag: message` prefix if short and printable.
    if let Some(colon) = simd::find_byte(&s[..s.len().min(48)], b':') {
        let candidate = &s[..colon];
        if !candidate.is_empty() && !candidate.contains(&b' ') && !candidate.contains(&b'=') {
            let mut rest = &s[colon + 1..];
            while rest.starts_with(b" ") {
                rest = &rest[1..];
            }
            return (prio, rt, candidate, rest);
        }
    }

    (prio, rt, b"kernel", s)
}

/// Computes `klogd_default` honoring Yasvara commit `b8cad4b5`:
/// enabled by default only on debuggable builds with `!ro.config.low_ram`.
pub fn klogd_enabled() -> bool {
    let low_ram = sys::get_bool_property("ro.config.low_ram", false);
    let build_debuggable =
        cfg!(feature = "android_debuggable") || sys::get_bool_property("ro.debuggable", false);
    let default_val = build_debuggable && !low_ram;
    sys::get_bool_property(
        "ro.logd.kernel",
        sys::get_bool_property("persist.logd.kernel", default_val),
    )
}

/// Spawns the `logd.klogd` reader thread on `/proc/kmsg`.
pub fn start_klog_reader(
    kmsg_fd: RawFd,
    auditd_active: bool,
    buffer: Arc<SerializedLogBuffer>,
    shutdown: Arc<AtomicBool>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        sys::set_thread_name("logd.klogd");

        let real_now = LogTime::now_realtime().as_nanos() as i64;
        let mono_now = LogTime::now_monotonic().as_nanos() as i64;
        let mono_to_real_ns = real_now - mono_now;

        let mut file = unsafe { File::from_raw_fd(kmsg_fd) };
        let mut rbuf = [0u8; 4096];
        let mut payload = Vec::with_capacity(512);

        while !shutdown.load(Ordering::Relaxed) {
            let n = match file.read(&mut rbuf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };

            let data = &rbuf[..n];
            let mut off = 0usize;
            while off < data.len() {
                let rem = &data[off..];
                let line_len = simd::find_byte(rem, b'\n').unwrap_or(rem.len());
                let line = &rem[..line_len];
                off += line_len + usize::from(line_len < rem.len());

                if line.is_empty() {
                    continue;
                }
                // Filter duplicate audit lines when auditd is active.
                if auditd_active && line.windows(6).any(|w| w == b"audit(") {
                    continue;
                }

                let (prio, rt, tag, msg) = parse_kmsg_line(line, mono_to_real_ns);
                payload.clear();
                payload.push(prio);
                payload.extend_from_slice(tag);
                payload.push(0);
                let msg_start = payload.len();
                payload.extend_from_slice(msg);
                simd::sanitize_control_bytes_inplace(&mut payload[msg_start..]);
                payload.push(0);

                let _ = buffer.log(LogId::Kernel, rt, AID_ROOT, 0, 0, &payload);
            }
        }
    })
}
