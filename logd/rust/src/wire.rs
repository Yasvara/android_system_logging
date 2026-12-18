// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Exact Android `logd` wire & serialized storage formats.
//!
//! Preserves 100% binary compatibility with:
//! - `/dev/socket/logdw` ingress `android_log_header_t` (11 bytes packed)
//! - `/dev/socket/logdr` egress `logger_entry` v4 (28 bytes `#[repr(C)]`)
//! - `SerializedLogEntry` internal chunk format (26 bytes packed)
//! - `/dev/pmsg0` mirroring gated behind `persist.logd.pmsg` (Yasvara patch `95079d0f`).

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::Mutex;

use crate::simd;
use crate::sys;

pub const LOGGER_ENTRY_MAX_LEN: usize = 5 * 1024;
pub const LOGGER_ENTRY_MAX_PAYLOAD: usize = 4068;
pub const ANDROID_LOG_HEADER_LEN: usize = 11;
pub const SERIALIZED_LOG_ENTRY_HDR_LEN: usize = 26;
pub const LOGGER_ENTRY_V4_HDR_LEN: u16 = 28;

pub const LOG_ID_MAX: usize = 8;

/// Android `log_id_t` buffer identifiers.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum LogId {
    Main = 0,
    Radio = 1,
    Events = 2,
    System = 3,
    Crash = 4,
    Stats = 5,
    Security = 6,
    Kernel = 7,
}

impl LogId {
    pub const ALL: [LogId; LOG_ID_MAX] = [
        LogId::Main,
        LogId::Radio,
        LogId::Events,
        LogId::System,
        LogId::Crash,
        LogId::Stats,
        LogId::Security,
        LogId::Kernel,
    ];

    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(LogId::Main),
            1 => Some(LogId::Radio),
            2 => Some(LogId::Events),
            3 => Some(LogId::System),
            4 => Some(LogId::Crash),
            5 => Some(LogId::Stats),
            6 => Some(LogId::Security),
            7 => Some(LogId::Kernel),
            _ => None,
        }
    }

    #[inline]
    pub const fn from_usize(v: usize) -> Option<Self> {
        if v < LOG_ID_MAX {
            Self::from_u8(v as u8)
        } else {
            None
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "main" => Some(LogId::Main),
            "radio" => Some(LogId::Radio),
            "events" => Some(LogId::Events),
            "system" => Some(LogId::System),
            "crash" => Some(LogId::Crash),
            "stats" => Some(LogId::Stats),
            "security" => Some(LogId::Security),
            "kernel" => Some(LogId::Kernel),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_usize(self) -> usize {
        self as usize
    }

    #[inline]
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    #[inline]
    pub const fn mask_bit(self) -> u32 {
        1u32 << (self as u32)
    }

    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            LogId::Main => "main",
            LogId::Radio => "radio",
            LogId::Events => "events",
            LogId::System => "system",
            LogId::Crash => "crash",
            LogId::Stats => "stats",
            LogId::Security => "security",
            LogId::Kernel => "kernel",
        }
    }

    /// Returns true for binary event-log buffers (`events`, `stats`, `security`).
    #[inline]
    pub const fn is_binary(self) -> bool {
        matches!(self, LogId::Events | LogId::Stats | LogId::Security)
    }
}

/// Bitmask of [`LogId`] buffers.
pub type LogMask = u32;
pub const LOG_MASK_ALL: LogMask = (1u32 << LOG_ID_MAX) - 1;

/// Android `log_time` (32-bit seconds + 32-bit nanoseconds).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LogTime {
    pub tv_sec: u32,
    pub tv_nsec: u32,
}

impl LogTime {
    pub const EPOCH: Self = Self {
        tv_sec: 0,
        tv_nsec: 0,
    };

    #[inline]
    pub const fn new(tv_sec: u32, tv_nsec: u32) -> Self {
        Self { tv_sec, tv_nsec }
    }

    #[inline]
    pub fn now_realtime() -> Self {
        let mut ts = sys::Timespec::default();
        unsafe {
            sys::clock_gettime(sys::CLOCK_REALTIME, &mut ts);
        }
        Self {
            tv_sec: ts.tv_sec as u32,
            tv_nsec: ts.tv_nsec as u32,
        }
    }

    #[inline]
    pub fn now_monotonic() -> Self {
        let mut ts = sys::Timespec::default();
        unsafe {
            sys::clock_gettime(sys::CLOCK_MONOTONIC, &mut ts);
        }
        Self {
            tv_sec: ts.tv_sec as u32,
            tv_nsec: ts.tv_nsec as u32,
        }
    }

    #[inline]
    pub const fn as_nanos(self) -> u64 {
        (self.tv_sec as u64) * 1_000_000_000 + (self.tv_nsec as u64)
    }

    #[inline]
    pub const fn from_nanos(ns: u64) -> Self {
        Self {
            tv_sec: (ns / 1_000_000_000) as u32,
            tv_nsec: (ns % 1_000_000_000) as u32,
        }
    }

    /// Parses `"sec.nsec"` (as used in `logdr` `start=S.NS` queries).
    pub fn parse_dot(s: &str) -> Option<Self> {
        if let Some((sec_s, nsec_s)) = s.split_once('.') {
            let tv_sec = sec_s.parse::<u32>().ok()?;
            let tv_nsec = nsec_s.parse::<u32>().ok()?;
            Some(Self { tv_sec, tv_nsec })
        } else {
            let tv_sec = s.parse::<u32>().ok()?;
            Some(Self { tv_sec, tv_nsec: 0 })
        }
    }
}

impl fmt::Display for LogTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{:09}", self.tv_sec, self.tv_nsec)
    }
}

/// Decoded 11-byte packed `android_log_header_t` from `/dev/socket/logdw`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AndroidLogHeader {
    pub id: u8,
    pub tid: u16,
    pub realtime: LogTime,
}

impl AndroidLogHeader {
    #[inline]
    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < ANDROID_LOG_HEADER_LEN {
            return None;
        }
        let id = buf[0];
        let tid = u16::from_le_bytes([buf[1], buf[2]]);
        let tv_sec = u32::from_le_bytes([buf[3], buf[4], buf[5], buf[6]]);
        let tv_nsec = u32::from_le_bytes([buf[7], buf[8], buf[9], buf[10]]);
        Some(Self {
            id,
            tid,
            realtime: LogTime { tv_sec, tv_nsec },
        })
    }

    #[inline]
    pub fn encode(self) -> [u8; ANDROID_LOG_HEADER_LEN] {
        let mut out = [0u8; ANDROID_LOG_HEADER_LEN];
        out[0] = self.id;
        out[1..3].copy_from_slice(&self.tid.to_le_bytes());
        out[3..7].copy_from_slice(&self.realtime.tv_sec.to_le_bytes());
        out[7..11].copy_from_slice(&self.realtime.tv_nsec.to_le_bytes());
        out
    }
}

/// Exact 28-byte `logger_entry` v4 egress header sent over `/dev/socket/logdr`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoggerEntryV4 {
    pub len: u16,
    pub hdr_size: u16,
    pub pid: i32,
    pub tid: u32,
    pub sec: u32,
    pub nsec: u32,
    pub lid: u32,
    pub uid: u32,
}

impl LoggerEntryV4 {
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        unsafe {
            std::slice::from_raw_parts(
                (self as *const Self).cast::<u8>(),
                std::mem::size_of::<Self>(),
            )
        }
    }
}

/// Exact 30-byte packed `SerializedLogEntry` stored inside `SerializedLogChunk`
/// (`uid(4) + pid(4) + tid(4) + sequence(8) + tv_sec(4) + tv_nsec(4) + msg_len(2) = 30`).
pub const SERIALIZED_ENTRY_HDR_SIZE: usize = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SerializedLogEntry {
    pub uid: u32,
    pub pid: u32,
    pub tid: u32,
    pub sequence: u64,
    pub realtime: LogTime,
    pub msg_len: u16,
}

impl SerializedLogEntry {
    #[inline]
    pub const fn encoded_len(&self) -> usize {
        SERIALIZED_ENTRY_HDR_SIZE + self.msg_len as usize
    }

    #[inline]
    pub fn write_to(&self, msg: &[u8], dst: &mut Vec<u8>) {
        debug_assert_eq!(msg.len(), self.msg_len as usize);
        dst.reserve(SERIALIZED_ENTRY_HDR_SIZE + msg.len());
        dst.extend_from_slice(&self.uid.to_le_bytes());
        dst.extend_from_slice(&self.pid.to_le_bytes());
        dst.extend_from_slice(&self.tid.to_le_bytes());
        dst.extend_from_slice(&self.sequence.to_le_bytes());
        dst.extend_from_slice(&self.realtime.tv_sec.to_le_bytes());
        dst.extend_from_slice(&self.realtime.tv_nsec.to_le_bytes());
        dst.extend_from_slice(&self.msg_len.to_le_bytes());
        dst.extend_from_slice(msg);
    }

    #[inline]
    pub fn decode_at(buf: &[u8], offset: usize) -> Option<(Self, &[u8])> {
        if offset + SERIALIZED_ENTRY_HDR_SIZE > buf.len() {
            return None;
        }
        let h = &buf[offset..offset + SERIALIZED_ENTRY_HDR_SIZE];
        let uid = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        let pid = u32::from_le_bytes([h[4], h[5], h[6], h[7]]);
        let tid = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
        let sequence = u64::from_le_bytes([h[12], h[13], h[14], h[15], h[16], h[17], h[18], h[19]]);
        let tv_sec = u32::from_le_bytes([h[20], h[21], h[22], h[23]]);
        let tv_nsec = u32::from_le_bytes([h[24], h[25], h[26], h[27]]);
        let msg_len = u16::from_le_bytes([h[28], h[29]]);
        let msg_start = offset + SERIALIZED_ENTRY_HDR_SIZE;
        let msg_end = msg_start + msg_len as usize;
        if msg_end > buf.len() {
            return None;
        }
        Some((
            Self {
                uid,
                pid,
                tid,
                sequence,
                realtime: LogTime { tv_sec, tv_nsec },
                msg_len,
            },
            &buf[msg_start..msg_end],
        ))
    }

    #[inline]
    pub fn to_logger_entry_v4(&self, log_id: LogId) -> LoggerEntryV4 {
        LoggerEntryV4 {
            len: self.msg_len,
            hdr_size: LOGGER_ENTRY_V4_HDR_LEN,
            pid: self.pid as i32,
            tid: self.tid,
            sec: self.realtime.tv_sec,
            nsec: self.realtime.tv_nsec,
            lid: log_id.as_u32(),
            uid: self.uid,
        }
    }
}

/// Extracts the tag slice from a text log payload (`[priority: u8][tag\0][message\0]`)
/// using AArch64 NEON `find_byte`.
#[inline]
pub fn extract_text_tag(msg: &[u8]) -> &[u8] {
    if msg.len() <= 1 {
        return b"";
    }
    let rest = &msg[1..];
    match simd::find_byte(rest, 0) {
        Some(pos) => &rest[..pos],
        None => rest,
    }
}

/// Extracts the 32-bit binary event tag from an `events`/`stats`/`security` payload.
#[inline]
pub fn extract_binary_tag(msg: &[u8]) -> Option<u32> {
    if msg.len() < 4 {
        return None;
    }
    Some(u32::from_le_bytes([msg[0], msg[1], msg[2], msg[3]]))
}

/// Optional `/dev/pmsg0` mirror strictly gated behind `persist.logd.pmsg`
/// (preserves Yasvara commit `95079d0f`).
pub struct PmsgWriter {
    file: Mutex<Option<File>>,
}

impl PmsgWriter {
    pub fn open_if_enabled() -> Self {
        let enabled = sys::get_bool_property("persist.logd.pmsg", false);
        let file = if enabled {
            OpenOptions::new().write(true).open("/dev/pmsg0").ok()
        } else {
            None
        };
        Self {
            file: Mutex::new(file),
        }
    }

    pub fn write_entry(
        &self,
        log_id: LogId,
        uid: u32,
        pid: u32,
        tid: u32,
        realtime: LogTime,
        msg: &[u8],
    ) {
        let Ok(mut guard) = self.file.lock() else {
            return;
        };
        let Some(ref mut f) = *guard else {
            return;
        };
        // android_pmsg_log_header_t (7B): magic('l'), len(u16), uid(u16), pid(u16)
        // followed by android_log_header_t (11B) + payload.
        let total_len = (7 + ANDROID_LOG_HEADER_LEN + msg.len()).min(u16::MAX as usize) as u16;
        let mut hdr = [0u8; 7 + ANDROID_LOG_HEADER_LEN];
        hdr[0] = b'l';
        hdr[1..3].copy_from_slice(&total_len.to_le_bytes());
        hdr[3..5].copy_from_slice(&(uid as u16).to_le_bytes());
        hdr[5..7].copy_from_slice(&(pid as u16).to_le_bytes());
        let log_hdr = AndroidLogHeader {
            id: log_id as u8,
            tid: tid as u16,
            realtime,
        }
        .encode();
        hdr[7..18].copy_from_slice(&log_hdr);
        let _ = f.write_all(&hdr);
        let _ = f.write_all(msg);
    }
}
