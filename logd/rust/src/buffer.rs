// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Sharded `SerializedLogBuffer`: 8 independent per-`LogId` shards (eliminating C++ `logd`'s
//! global `logd_lock` contention) with reusable per-shard `ZstdCodec` and HW CRC32C chunks.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crate::chunk::SerializedLogChunk;
use crate::compress::ZstdCodec;
use crate::prune::PruneList;
use crate::stats::LogStatistics;
use crate::sys::{self, AID_ROOT};
use crate::wire::{
    LOG_ID_MAX, LOGGER_ENTRY_MAX_PAYLOAD, LogId, LogMask, LogTime, LoggerEntryV4,
    SERIALIZED_ENTRY_HDR_SIZE, SerializedLogEntry,
};

pub const DEFAULT_LOG_BUFFER_SIZE: usize = 256 * 1024;
pub const LOG_BUFFER_MIN_SIZE: usize = 64 * 1024;
pub const LOG_BUFFER_MAX_SIZE: usize = 256 * 1024 * 1024;
pub const CHUNK_SIZE_DIVISOR: usize = 4;
/// Cap uncompressed chunk capacity at 32 KiB so active chunks, decompress
/// buffers, and `ZSTD_compressBound` stay strictly inside Scudo's primary
/// allocator (avoiding `68K` `scudo:secondary` mmap churn).
pub const MAX_CHUNK_CAPACITY: usize = 32 * 1024;

/// Parses a `persist.logd.size` / `ro.logd.size` string (supports `K`/`M` suffix).
pub fn parse_log_size_str(s: &str) -> Option<usize> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (num_str, mult) = if let Some(n) = s.strip_suffix(['K', 'k']) {
        (n, 1024usize)
    } else if let Some(n) = s.strip_suffix(['M', 'm']) {
        (n, 1024 * 1024usize)
    } else {
        (s, 1usize)
    };
    let val = num_str.parse::<usize>().ok()?.checked_mul(mult)?;
    if (LOG_BUFFER_MIN_SIZE..=LOG_BUFFER_MAX_SIZE).contains(&val) {
        Some(val)
    } else {
        None
    }
}

/// Resolves initial buffer size for `log_id` from Android properties.
pub fn get_configured_buffer_size(log_id: LogId) -> usize {
    let name = log_id.as_str();
    let props = [
        format!("persist.logd.size.{name}"),
        format!("ro.logd.size.{name}"),
        "persist.logd.size".to_owned(),
        "ro.logd.size".to_owned(),
    ];
    for p in &props {
        if let Some(val) = sys::get_property(p).and_then(|s| parse_log_size_str(&s)) {
            return val;
        }
    }
    if sys::get_bool_property("ro.config.low_ram", false) {
        LOG_BUFFER_MIN_SIZE
    } else {
        DEFAULT_LOG_BUFFER_SIZE
    }
}

/// Filter verdict returned by a reader callback during `flush_to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterResult {
    Write,
    Skip,
    Stop,
}

/// Writer sink for `flush_to` (implemented by `SocketLogWriter` and unit tests).
pub trait LogWriter {
    fn write_entry(&mut self, hdr: &LoggerEntryV4, msg: &[u8]) -> bool;
}

/// Per-`LogId` independent shard: owns chunks, size budget, and reusable `ZstdCodec`.
struct LogIdShard {
    log_id: LogId,
    max_size: usize,
    chunks: VecDeque<SerializedLogChunk>,
    codec: ZstdCodec,
    bytes_used_compressed: usize,
    bytes_readable: usize,
}

impl LogIdShard {
    fn new(log_id: LogId, max_size: usize) -> Self {
        Self {
            log_id,
            max_size,
            chunks: VecDeque::new(),
            codec: ZstdCodec::new(),
            bytes_used_compressed: 0,
            bytes_readable: 0,
        }
    }

    #[inline]
    fn chunk_capacity(&self) -> usize {
        (self.max_size / CHUNK_SIZE_DIVISOR).clamp(4096, MAX_CHUNK_CAPACITY)
    }

    fn recompute_sizes(&mut self) {
        let mut comp = 0usize;
        let mut read = 0usize;
        for c in &self.chunks {
            comp += c.compressed_len();
            read += c.write_offset();
        }
        self.bytes_used_compressed = comp;
        self.bytes_readable = read;
    }

    fn log(
        &mut self,
        sequence: u64,
        realtime: LogTime,
        uid: u32,
        pid: u32,
        tid: u32,
        msg: &[u8],
        stats: &LogStatistics,
    ) -> usize {
        let entry_len = SERIALIZED_ENTRY_HDR_SIZE + msg.len();

        let need_new_chunk = match self.chunks.back() {
            Some(back) => !back.can_log(entry_len),
            None => true,
        };

        if need_new_chunk {
            if let Some(back) = self.chunks.back_mut() {
                back.finish_writing(&mut self.codec);
            }
            let cap = self.chunk_capacity().max(entry_len);
            self.chunks.push_back(SerializedLogChunk::new(cap));
            self.recompute_sizes();
            stats.set_overhead(self.log_id, self.bytes_used_compressed);
        }

        if let Some(back) = self.chunks.back_mut() {
            let _ = back.log(sequence, realtime, uid, pid, tid, msg);
        }

        self.bytes_readable += entry_len;
        self.bytes_used_compressed += entry_len;
        stats.add(self.log_id, uid, pid, tid, msg, entry_len);

        self.maybe_prune(stats);
        msg.len()
    }

    fn maybe_prune(&mut self, stats: &LogStatistics) {
        // Recompute exact compressed footprint when approaching budget.
        if self.bytes_used_compressed <= self.max_size {
            return;
        }
        self.recompute_sizes();
        while self.bytes_used_compressed > self.max_size && self.chunks.len() > 1 {
            // Never drop the front chunk if a reader currently holds it decompressed.
            if self.chunks.front().map_or(true, |c| c.reader_ref_count() > 0) {
                break;
            }
            if let Some(mut old) = self.chunks.pop_front() {
                let comp = old.compressed_len();
                let read = old.write_offset();
                let log_id = self.log_id;
                old.for_each_entry(&mut self.codec, |e, _| {
                    stats.subtract(log_id, e.uid, e.pid, e.tid, e.encoded_len());
                });
                self.bytes_used_compressed = self.bytes_used_compressed.saturating_sub(comp);
                self.bytes_readable = self.bytes_readable.saturating_sub(read);
            }
        }
        stats.set_overhead(self.log_id, self.bytes_used_compressed);
    }

    fn clear(&mut self, uid: u32, stats: &LogStatistics) -> bool {
        if uid == AID_ROOT {
            let log_id = self.log_id;
            while let Some(mut old) = self.chunks.pop_front() {
                old.for_each_entry(&mut self.codec, |e, _| {
                    stats.subtract(log_id, e.uid, e.pid, e.tid, e.encoded_len());
                });
            }
            self.chunks
                .push_back(SerializedLogChunk::new(self.chunk_capacity()));
            self.bytes_used_compressed = 0;
            self.bytes_readable = 0;
            stats.set_overhead(self.log_id, 0);
            return true;
        }

        // Per-UID clear.
        let mut any = false;
        let log_id = self.log_id;
        for chunk in &mut self.chunks {
            let (cnt, bytes) = chunk.clear_uid(uid, &mut self.codec);
            if cnt > 0 {
                any = true;
                stats.subtract(log_id, uid, 0, 0, bytes);
            }
        }
        // Drop completely empty sealed chunks (keep at least 1 chunk).
        while self.chunks.len() > 1
            && self
                .chunks
                .front()
                .map_or(false, |c| c.write_offset() == 0 && c.reader_ref_count() == 0)
        {
            self.chunks.pop_front();
        }
        self.recompute_sizes();
        stats.set_overhead(self.log_id, self.bytes_used_compressed);
        any || true
    }

    fn set_size(&mut self, new_size: usize, stats: &LogStatistics) -> bool {
        if !(LOG_BUFFER_MIN_SIZE..=LOG_BUFFER_MAX_SIZE).contains(&new_size) {
            return false;
        }
        self.max_size = new_size;
        self.maybe_prune(stats);
        true
    }

    /// Collects all entries with `sequence >= start_seq` matching `filter`.
    /// Decompresses sealed chunks on-demand using this shard's reusable `ZstdCodec`.
    fn collect_since<F>(
        &mut self,
        start_seq: u64,
        out: &mut Vec<(LogId, SerializedLogEntry, Vec<u8>)>,
        filter: &mut F,
    ) -> bool
    where
        F: FnMut(LogId, u32, u32, u64, LogTime) -> FilterResult,
    {
        let log_id = self.log_id;
        for chunk in &mut self.chunks {
            if chunk.highest_sequence() < start_seq {
                continue;
            }
            let need_dec = chunk.raw_bytes().is_none();
            if need_dec && !chunk.inc_reader_ref(&mut self.codec) {
                continue;
            }
            let mut stopped = false;
            if let Some(raw) = chunk.raw_bytes() {
                let mut off = 0usize;
                while let Some((entry, msg)) = SerializedLogEntry::decode_at(raw, off) {
                    off += entry.encoded_len();
                    if entry.sequence < start_seq {
                        continue;
                    }
                    match filter(log_id, entry.uid, entry.pid, entry.sequence, entry.realtime) {
                        FilterResult::Write => {
                            out.push((log_id, entry, msg.to_vec()));
                        }
                        FilterResult::Skip => {}
                        FilterResult::Stop => {
                            stopped = true;
                            break;
                        }
                    }
                }
            }
            if need_dec {
                chunk.dec_reader_ref();
            }
            if stopped {
                return false;
            }
        }
        true
    }
}

/// Multi-shard lock-free-across-buffers `SerializedLogBuffer`.
pub struct SerializedLogBuffer {
    shards: [Mutex<LogIdShard>; LOG_ID_MAX],
    sequence: AtomicU64,
    waiting_readers: AtomicU32,
    notify_lock: Mutex<u64>,
    notify_cv: Condvar,
    pub stats: Arc<LogStatistics>,
    pub prune_list: Mutex<PruneList>,
}

impl SerializedLogBuffer {
    pub fn new(stats: Arc<LogStatistics>) -> Self {
        let shards = std::array::from_fn(|i| {
            let id = LogId::from_usize(i).unwrap();
            let sz = get_configured_buffer_size(id);
            Mutex::new(LogIdShard::new(id, sz))
        });
        Self {
            shards,
            sequence: AtomicU64::new(1),
            waiting_readers: AtomicU32::new(0),
            notify_lock: Mutex::new(0),
            notify_cv: Condvar::new(),
            stats,
            prune_list: Mutex::new(PruneList::new()),
        }
    }

    pub fn with_uniform_size(size: usize, stats: Arc<LogStatistics>) -> Self {
        let clamped = size.clamp(LOG_BUFFER_MIN_SIZE, LOG_BUFFER_MAX_SIZE);
        let shards = std::array::from_fn(|i| {
            let id = LogId::from_usize(i).unwrap();
            Mutex::new(LogIdShard::new(id, clamped))
        });
        Self {
            shards,
            sequence: AtomicU64::new(1),
            waiting_readers: AtomicU32::new(0),
            notify_lock: Mutex::new(0),
            notify_cv: Condvar::new(),
            stats,
            prune_list: Mutex::new(PruneList::new()),
        }
    }

    #[inline]
    pub fn sequence(&self) -> u64 {
        self.sequence.load(Ordering::Acquire)
    }

    /// Re-initializes buffer sizes from properties (`logd --reinit`).
    pub fn reinit(&self) {
        for id in LogId::ALL {
            let sz = get_configured_buffer_size(id);
            let _ = self.set_size(id, sz);
        }
    }

    /// Ingests a single log record into its dedicated shard (no cross-buffer lock contention!).
    pub fn log(
        &self,
        log_id: LogId,
        realtime: LogTime,
        uid: u32,
        pid: u32,
        tid: u32,
        msg: &[u8],
    ) -> Result<usize, i32> {
        if msg.is_empty() {
            return Err(-22); // EINVAL
        }
        let clipped = &msg[..msg.len().min(LOGGER_ENTRY_MAX_PAYLOAD)];
        let seq = self.sequence.fetch_add(1, Ordering::AcqRel);

        let written = {
            let mut shard = self.shards[log_id.as_usize()].lock().unwrap();
            shard.log(seq, realtime, uid, pid, tid, clipped, &self.stats)
        };

        // Only acquire notify_lock if at least one `logdr` reader is actually sleeping.
        if self.waiting_readers.load(Ordering::Acquire) > 0 {
            if let Ok(mut gen) = self.notify_lock.lock() {
                *gen = seq;
                self.notify_cv.notify_all();
            }
        }
        Ok(written)
    }

    /// Waits until a new entry with sequence >= `min_seq` arrives or `timeout` elapses.
    pub fn wait_for_new_entries(&self, min_seq: u64, timeout: Option<Duration>) -> bool {
        if self.sequence.load(Ordering::Acquire) > min_seq {
            return true;
        }
        self.waiting_readers.fetch_add(1, Ordering::AcqRel);
        let res = if let Ok(mut gen) = self.notify_lock.lock() {
            if self.sequence.load(Ordering::Acquire) > min_seq {
                true
            } else {
                match timeout {
                    Some(dur) => {
                        let (g, _) = self.notify_cv.wait_timeout(gen, dur).unwrap();
                        *g >= min_seq || self.sequence.load(Ordering::Acquire) > min_seq
                    }
                    None => {
                        gen = self.notify_cv.wait(gen).unwrap();
                        *gen >= min_seq || self.sequence.load(Ordering::Acquire) > min_seq
                    }
                }
            }
        } else {
            false
        };
        self.waiting_readers.fetch_sub(1, Ordering::AcqRel);
        res
    }

    /// Wakes all waiting readers (e.g., on shutdown or client release).
    pub fn notify_readers(&self) {
        if let Ok(mut gen) = self.notify_lock.lock() {
            *gen = gen.wrapping_add(1);
            self.notify_cv.notify_all();
        }
    }

    /// Flushes entries across all masked buffers in strict global sequence order,
    /// advancing `cursor_seq` past the last delivered entry.
    pub fn flush_to<W, F>(
        &self,
        cursor_seq: &mut u64,
        log_mask: LogMask,
        writer: &mut W,
        mut filter: F,
    ) -> bool
    where
        W: LogWriter,
        F: FnMut(LogId, u32, u32, u64, LogTime) -> FilterResult,
    {
        let start_seq = *cursor_seq;
        let mut batch: Vec<(LogId, SerializedLogEntry, Vec<u8>)> = Vec::new();

        for id in LogId::ALL {
            if (log_mask & id.mask_bit()) == 0 {
                continue;
            }
            let mut shard = self.shards[id.as_usize()].lock().unwrap();
            if !shard.collect_since(start_seq, &mut batch, &mut filter) {
                break;
            }
        }

        // Merge across shards by exact global sequence number.
        if batch.len() > 1 {
            batch.sort_unstable_by_key(|(_, e, _)| e.sequence);
        }

        for (id, entry, msg) in batch {
            let hdr = entry.to_logger_entry_v4(id);
            if !writer.write_entry(&hdr, &msg) {
                return false;
            }
            *cursor_seq = entry.sequence + 1;
        }
        true
    }

    pub fn clear(&self, id: LogId, uid: u32) -> bool {
        let mut shard = self.shards[id.as_usize()].lock().unwrap();
        shard.clear(uid, &self.stats)
    }

    pub fn get_size(&self, id: LogId) -> usize {
        self.shards[id.as_usize()].lock().unwrap().max_size
    }

    pub fn set_size(&self, id: LogId, size: usize) -> bool {
        let mut shard = self.shards[id.as_usize()].lock().unwrap();
        shard.set_size(size, &self.stats)
    }

    pub fn get_size_used(&self, id: LogId) -> usize {
        self.shards[id.as_usize()]
            .lock()
            .unwrap()
            .bytes_used_compressed
    }

    pub fn get_size_readable(&self, id: LogId) -> usize {
        self.shards[id.as_usize()].lock().unwrap().bytes_readable
    }
}
