// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `LogStatistics`: hardware CRC32C-hashed per-buffer UID/PID/TID/Tag accounting
//! and `logcat -S` formatter.

use std::collections::HashMap;
use std::fmt::Write;
use std::sync::Mutex;

use crate::simd::Crc32cBuildHasher;
use crate::sys::AID_ROOT;
use crate::wire::{LOG_ID_MAX, LogId, LogMask};

type FastMap<K, V> = HashMap<K, V, Crc32cBuildHasher>;

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, Default)]
struct StatEntry {
    sizes: usize,
    sizes_total: usize,
    dropped: usize,
    uid: u32,
    pid: u32,
}

impl StatEntry {
    fn add(&mut self, len: usize) {
        self.sizes += len;
        self.sizes_total += len;
    }

    fn subtract(&mut self, len: usize) {
        self.sizes = self.sizes.saturating_sub(len);
    }

    fn drop_bytes(&mut self, len: usize) {
        self.dropped += len;
    }
}

#[derive(Default)]
struct PerBufferStats {
    sizes: usize,
    elements: usize,
    sizes_total: usize,
    elements_total: usize,
    overhead: usize,
    uid_table: FastMap<u32, StatEntry>,
}

/// Thread-safe log statistics collector backed by HW CRC32C hash maps.
pub struct LogStatistics {
    enabled: bool,
    buffers: [Mutex<PerBufferStats>; LOG_ID_MAX],
}

impl LogStatistics {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            buffers: std::array::from_fn(|_| Mutex::new(PerBufferStats::default())),
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Records a newly ingested log entry.
    pub fn add(
        &self,
        log_id: LogId,
        uid: u32,
        pid: u32,
        _tid: u32,
        _msg: &[u8],
        total_len: usize,
    ) {
        let Ok(mut st) = self.buffers[log_id.as_usize()].lock() else {
            return;
        };
        st.sizes += total_len;
        st.elements += 1;
        st.sizes_total += total_len;
        st.elements_total += 1;

        if !self.enabled {
            return;
        }

        let u = st.uid_table.entry(uid).or_insert_with(|| StatEntry {
            uid,
            pid,
            ..Default::default()
        });
        u.add(total_len);
    }

    /// Subtracts a pruned or cleared entry from live buffer statistics.
    pub fn subtract(&self, log_id: LogId, uid: u32, _pid: u32, _tid: u32, total_len: usize) {
        let Ok(mut st) = self.buffers[log_id.as_usize()].lock() else {
            return;
        };
        st.sizes = st.sizes.saturating_sub(total_len);
        st.elements = st.elements.saturating_sub(1);
        if !self.enabled {
            return;
        }
        if let Some(u) = st.uid_table.get_mut(&uid) {
            u.subtract(total_len);
            if u.sizes == 0 && u.dropped == 0 {
                st.uid_table.remove(&uid);
            }
        }
    }

    pub fn add_dropped(&self, log_id: LogId, uid: u32, len: usize) {
        if !self.enabled {
            return;
        }
        if let Ok(mut st) = self.buffers[log_id.as_usize()].lock() {
            let u = st.uid_table.entry(uid).or_insert_with(|| StatEntry {
                uid,
                ..Default::default()
            });
            u.drop_bytes(len);
        }
    }

    pub fn set_overhead(&self, log_id: LogId, overhead: usize) {
        if let Ok(mut st) = self.buffers[log_id.as_usize()].lock() {
            st.overhead = overhead;
        }
    }

    pub fn sizes(&self, log_id: LogId) -> usize {
        self.buffers[log_id.as_usize()]
            .lock()
            .map_or(0, |s| s.sizes)
    }

    pub fn sizes_total(&self, log_id: LogId) -> usize {
        self.buffers[log_id.as_usize()]
            .lock()
            .map_or(0, |s| s.sizes_total)
    }

    /// Formats `logcat -S` (`getStatistics`) output.
    pub fn format(&self, uid: u32, pid: u32, log_mask: LogMask) -> String {
        let mut out = String::with_capacity(2048);
        let _ = writeln!(
            out,
            "size/num\tmain\t\tradio\t\tevents\t\tsystem\t\tcrash\t\tstats\t\tsecurity\tkernel"
        );

        let mut total_line = String::from("Total\t");
        let mut now_line = String::from("Now\t");
        let mut ov_line = String::from("Overhead");

        for id in LogId::ALL {
            if let Ok(st) = self.buffers[id.as_usize()].lock() {
                let _ = write!(total_line, "\t{}/{}", st.sizes_total, st.elements_total);
                let _ = write!(now_line, "\t{}/{}", st.sizes, st.elements);
                let _ = write!(ov_line, "\t{}", st.overhead);
            }
        }
        let _ = writeln!(out, "{total_line}");
        let _ = writeln!(out, "{now_line}");
        let _ = writeln!(out, "{ov_line}\n");

        if !self.enabled {
            return out;
        }

        for id in LogId::ALL {
            if (log_mask & id.mask_bit()) == 0 {
                continue;
            }
            let Ok(st) = self.buffers[id.as_usize()].lock() else {
                continue;
            };
            if st.uid_table.is_empty() {
                continue;
            }
            let mut top_uids: Vec<(u32, usize, usize)> = st
                .uid_table
                .iter()
                .filter(|(&u, e)| {
                    (uid == AID_ROOT || uid == u) && (pid == 0 || e.pid == pid)
                })
                .map(|(&u, e)| (u, e.sizes, e.sizes_total))
                .collect();
            top_uids.sort_by(|a, b| b.1.cmp(&a.1));
            top_uids.truncate(10);

            if !top_uids.is_empty() {
                let _ = writeln!(out, "Chattiest UIDs in {} log buffer:", id.as_str());
                let _ = writeln!(out, "UID\tSize\tTotal");
                for (u, cur, tot) in top_uids {
                    let _ = writeln!(out, "{u}\t{cur}\t{tot}");
                }
                out.push('\n');
            }
        }
        out
    }
}
