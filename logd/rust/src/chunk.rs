// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `SerializedLogChunk`: compressed ring-buffer chunk with HW CRC32C integrity
//! and reusable-context Zstd compression.

use crate::compress::ZstdCodec;
use crate::simd;
use crate::wire::{LogTime, SERIALIZED_ENTRY_HDR_SIZE, SerializedLogEntry};

/// A single serialized chunk inside a `LogId` ring buffer.
pub struct SerializedLogChunk {
    /// Target uncompressed capacity for this chunk (`max_size / 4`).
    capacity: usize,
    /// Uncompressed staging buffer (present while `write_active` or `reader_ref_count > 0`).
    contents: Option<Vec<u8>>,
    /// Zstd-compressed representation (populated once `finish_writing()` is called).
    compressed: Option<Vec<u8>>,
    /// Hardware CRC32C checksum over the uncompressed bytes for corruption detection.
    crc32c: u32,
    /// Active byte length of uncompressed serialized entries.
    write_offset: usize,
    /// Number of active readers holding this chunk decompressed.
    reader_ref_count: u32,
    /// Highest sequence number written into this chunk.
    highest_sequence: u64,
    /// True while this is the tail chunk accepting writes.
    write_active: bool,
}

impl SerializedLogChunk {
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(4096);
        Self {
            capacity: cap,
            contents: Some(Vec::with_capacity(cap)),
            compressed: None,
            crc32c: 0,
            write_offset: 0,
            reader_ref_count: 0,
            highest_sequence: 0,
            write_active: true,
        }
    }

    #[inline]
    pub fn can_log(&self, entry_total_len: usize) -> bool {
        self.write_active && (self.write_offset + entry_total_len <= self.capacity)
    }

    #[inline]
    pub fn write_offset(&self) -> usize {
        self.write_offset
    }

    #[inline]
    pub fn highest_sequence(&self) -> u64 {
        self.highest_sequence
    }

    #[inline]
    pub fn is_write_active(&self) -> bool {
        self.write_active
    }

    #[inline]
    pub fn reader_ref_count(&self) -> u32 {
        self.reader_ref_count
    }

    #[inline]
    pub fn crc32c_checksum(&self) -> u32 {
        self.crc32c
    }

    /// Approximate RAM footprint of this chunk (compressed bytes when sealed, else capacity).
    #[inline]
    pub fn memory_usage(&self) -> usize {
        if let Some(ref c) = self.compressed {
            c.len() + if self.contents.is_some() { self.write_offset } else { 0 }
        } else {
            self.write_offset
        }
    }

    /// Compressed size if sealed, or uncompressed size if still active.
    #[inline]
    pub fn compressed_len(&self) -> usize {
        self.compressed.as_ref().map_or(self.write_offset, Vec::len)
    }

    /// Appends an entry to an active chunk.
    pub fn log(
        &mut self,
        sequence: u64,
        realtime: LogTime,
        uid: u32,
        pid: u32,
        tid: u32,
        msg: &[u8],
    ) -> Option<SerializedLogEntry> {
        let entry = SerializedLogEntry {
            uid,
            pid,
            tid,
            sequence,
            realtime,
            msg_len: msg.len() as u16,
        };
        if !self.can_log(entry.encoded_len()) {
            return None;
        }
        let buf = self.contents.as_mut()?;
        entry.write_to(msg, buf);
        self.write_offset = buf.len();
        self.highest_sequence = sequence;
        Some(entry)
    }

    /// Seals this chunk for writing, computes HW CRC32C, compresses with reusable `ZstdCodec`,
    /// and releases the uncompressed staging buffer if no readers are currently attached.
    pub fn finish_writing(&mut self, codec: &mut ZstdCodec) {
        if !self.write_active {
            return;
        }
        self.write_active = false;
        if let Some(ref buf) = self.contents {
            self.crc32c = simd::crc32c(0, buf);
            if !buf.is_empty() {
                if let Some(comp) = codec.compress(buf) {
                    self.compressed = Some(comp);
                    if self.reader_ref_count == 0 {
                        self.contents = None;
                    }
                }
            }
        }
    }

    /// Increments reader reference count and decompresses the chunk if needed.
    pub fn inc_reader_ref(&mut self, codec: &mut ZstdCodec) -> bool {
        self.reader_ref_count += 1;
        if self.contents.is_none() {
            if let Some(ref comp) = self.compressed {
                if let Some(raw) = codec.decompress(comp, self.write_offset) {
                    debug_assert_eq!(simd::crc32c(0, &raw), self.crc32c);
                    self.contents = Some(raw);
                } else {
                    self.reader_ref_count -= 1;
                    return false;
                }
            } else {
                self.contents = Some(Vec::new());
            }
        }
        true
    }

    /// Decrements reader reference count and drops uncompressed buffer when idle.
    pub fn dec_reader_ref(&mut self) {
        if self.reader_ref_count > 0 {
            self.reader_ref_count -= 1;
        }
        if self.reader_ref_count == 0 && !self.write_active && self.compressed.is_some() {
            self.contents = None;
        }
    }

    /// Returns the uncompressed byte slice if currently resident in memory.
    #[inline]
    pub fn raw_bytes(&self) -> Option<&[u8]> {
        self.contents.as_deref()
    }

    /// Reads the entry at `offset` inside the resident uncompressed buffer.
    #[inline]
    pub fn entry_at(&self, offset: usize) -> Option<(SerializedLogEntry, &[u8])> {
        let raw = self.contents.as_deref()?;
        SerializedLogEntry::decode_at(raw, offset)
    }

    /// Iterates all entries in this chunk (decompressing temporarily if sealed & unreferenced).
    pub fn for_each_entry<F>(&mut self, codec: &mut ZstdCodec, mut f: F)
    where
        F: FnMut(SerializedLogEntry, &[u8]),
    {
        let need_dec = self.contents.is_none();
        if need_dec && !self.inc_reader_ref(codec) {
            return;
        }
        if let Some(raw) = self.contents.as_deref() {
            let mut off = 0usize;
            while let Some((entry, msg)) = SerializedLogEntry::decode_at(raw, off) {
                f(entry, msg);
                off += SERIALIZED_ENTRY_HDR_SIZE + entry.msg_len as usize;
            }
        }
        if need_dec {
            self.dec_reader_ref();
        }
    }

    /// Removes all entries belonging to `uid`, returning `(removed_count, removed_bytes)`.
    pub fn clear_uid(&mut self, uid: u32, codec: &mut ZstdCodec) -> (usize, usize) {
        let was_sealed = !self.write_active;
        let need_dec = self.contents.is_none();
        if need_dec && !self.inc_reader_ref(codec) {
            return (0, 0);
        }

        let mut kept = Vec::new();
        let mut removed_count = 0usize;
        let mut removed_bytes = 0usize;
        let mut new_highest = 0u64;

        if let Some(raw) = self.contents.as_deref() {
            kept.reserve(raw.len());
            let mut off = 0usize;
            while let Some((entry, msg)) = SerializedLogEntry::decode_at(raw, off) {
                let len = entry.encoded_len();
                if entry.uid == uid {
                    removed_count += 1;
                    removed_bytes += len;
                } else {
                    entry.write_to(msg, &mut kept);
                    new_highest = entry.sequence;
                }
                off += len;
            }
        }

        if removed_count > 0 {
            self.write_offset = kept.len();
            self.highest_sequence = new_highest;
            self.crc32c = simd::crc32c(0, &kept);
            if was_sealed {
                self.compressed = if kept.is_empty() {
                    None
                } else {
                    codec.compress(&kept)
                };
            }
            self.contents = Some(kept);
        }

        if need_dec {
            self.dec_reader_ref();
        }
        (removed_count, removed_bytes)
    }
}
