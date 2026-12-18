// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Full-Rust `system/logging/logd` library (`logd_rs`) for Yasvara OS.
//!
//! Hardware-accelerated with AArch64 NEON SIMD (`vceqq_u8` / `vbslq_u8`),
//! ARMv8.1+ HW CRC32C (`yasvara_hw::simd::crc32c_hw`), reusable per-shard Zstd
//! contexts (`ZSTD_CCtx`/`ZSTD_DCtx`), 8-way per-`LogId` sharded locking,
//! and 16-slot `recvmmsg` datagram batching.

pub mod audit;
pub mod buffer;
pub mod chunk;
pub mod command;
pub mod compress;
pub mod klog;
pub mod listener;
pub mod perms;
pub mod prune;
pub mod reader;
pub mod simd;
pub mod stats;
pub mod sys;
pub mod tags;
pub mod trusty;
pub mod wire;

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;

    use crate::buffer::{FilterResult, LogWriter, SerializedLogBuffer};
    use crate::chunk::SerializedLogChunk;
    use crate::command::{dispatch_command, package_string};
    use crate::compress::ZstdCodec;
    use crate::klog::parse_kmsg_line;
    use crate::prune::PruneList;
    use crate::reader::parse_reader_query;
    use crate::simd;
    use crate::stats::LogStatistics;
    use crate::sys::{AID_ROOT, UCred};
    use crate::tags::LogTags;
    use crate::wire::{
        AndroidLogHeader, LOG_MASK_ALL, LogId, LogTime, LoggerEntryV4, SerializedLogEntry,
        extract_text_tag,
    };

    #[test]
    fn simd_find_byte_and_either_parity() {
        let data = b"0123456789abcdef\x00hello\nworld!1234567890abcdef\r\n";
        for needle in [b'0', b'a', 0u8, b'\n', b'!', b'\r', b'Z'] {
            assert_eq!(
                simd::find_byte(data, needle),
                simd::find_byte_scalar(data, needle),
                "mismatch for needle {needle}"
            );
        }
        assert_eq!(
            simd::find_either_byte(data, b'\n', 0),
            simd::find_either_byte_scalar(data, b'\n', 0)
        );
        assert_eq!(simd::count_byte(data, b'a'), 2);
        assert_eq!(simd::count_byte(data, b'\n'), 2);

        let mut dirty = b"ok\tgood\x01\x02\x1fbad\x7fend0123456789abcdef".to_vec();
        simd::sanitize_control_bytes_inplace(&mut dirty);
        assert_eq!(&dirty, b"ok\tgood   bad end0123456789abcdef");
    }

    #[test]
    fn simd_crc32c_known_vector_and_parity() {
        // RFC 3720 / Castagnoli check value for "123456789" is 0xE3069283.
        let check = simd::crc32c(0, b"123456789");
        assert_eq!(check, 0xE306_9283);
        assert_eq!(check, simd::crc32c_scalar(0, b"123456789"));

        let mut payload = vec![0u8; 513];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = ((i * 37) ^ 0x5A) as u8;
        }
        assert_eq!(
            simd::crc32c(0x1234_5678, &payload),
            simd::crc32c_scalar(0x1234_5678, &payload)
        );
    }

    #[test]
    fn wire_headers_and_serialized_entry_roundtrip() {
        let hdr = AndroidLogHeader {
            id: LogId::Main as u8,
            tid: 4321,
            realtime: LogTime::new(1_700_000_000, 123_456_789),
        };
        let enc = hdr.encode();
        assert_eq!(AndroidLogHeader::decode(&enc), Some(hdr));

        let msg = b"\x04ActivityManager\0Start proc com.example\0";
        assert_eq!(extract_text_tag(msg), b"ActivityManager");

        let entry = SerializedLogEntry {
            uid: 1000,
            pid: 1234,
            tid: 1235,
            sequence: 42,
            realtime: hdr.realtime,
            msg_len: msg.len() as u16,
        };
        let mut buf = Vec::new();
        entry.write_to(msg, &mut buf);
        let (dec, dec_msg) = SerializedLogEntry::decode_at(&buf, 0).unwrap();
        assert_eq!(dec, entry);
        assert_eq!(dec_msg, msg);
    }

    #[test]
    fn chunk_compress_decompress_and_uid_clear() {
        let mut codec = ZstdCodec::new();
        let mut chunk = SerializedLogChunk::new(4096);
        for i in 0..20u64 {
            let uid = if i % 2 == 0 { 1000 } else { 10123 };
            let msg = format!("\x04Tag{i}\0Hello Yasvara log entry #{i}\0");
            assert!(
                chunk
                    .log(
                        i + 1,
                        LogTime::new(1000 + i as u32, 0),
                        uid,
                        100 + i as u32,
                        100 + i as u32,
                        msg.as_bytes()
                    )
                    .is_some()
            );
        }
        chunk.finish_writing(&mut codec);
        assert!(chunk.raw_bytes().is_none());

        assert!(chunk.inc_reader_ref(&mut codec));
        assert!(chunk.raw_bytes().is_some());
        chunk.dec_reader_ref();
        assert!(chunk.raw_bytes().is_none());

        let (removed, _) = chunk.clear_uid(10123, &mut codec);
        assert_eq!(removed, 10);

        let mut remaining = 0usize;
        chunk.for_each_entry(&mut codec, |e, _| {
            assert_eq!(e.uid, 1000);
            remaining += 1;
        });
        assert_eq!(remaining, 10);
    }

    #[test]
    fn sharded_buffer_log_flush_order_and_commands() {
        let stats = Arc::new(LogStatistics::new(true));
        let buf = SerializedLogBuffer::with_uniform_size(64 * 1024, Arc::clone(&stats));

        buf.log(LogId::Main, LogTime::new(10, 1), 1000, 100, 100, b"\x04A\0m1\0")
            .unwrap();
        buf.log(LogId::System, LogTime::new(10, 2), 1000, 200, 200, b"\x04B\0s1\0")
            .unwrap();
        buf.log(LogId::Main, LogTime::new(10, 3), 10100, 300, 300, b"\x04C\0m2\0")
            .unwrap();

        struct VecWriter(Vec<(u32, u32, Vec<u8>)>);
        impl LogWriter for VecWriter {
            fn write_entry(&mut self, hdr: &LoggerEntryV4, msg: &[u8]) -> bool {
                self.0.push((hdr.lid, hdr.uid, msg.to_vec()));
                true
            }
        }

        let mut w = VecWriter(Vec::new());
        let mut cursor = 1u64;
        assert!(buf.flush_to(&mut cursor, LOG_MASK_ALL, &mut w, |_, _, _, _, _| {
            FilterResult::Write
        }));
        assert_eq!(w.0.len(), 3);
        assert_eq!(w.0[0].0, LogId::Main as u32);
        assert_eq!(w.0[1].0, LogId::System as u32);
        assert_eq!(w.0[2].0, LogId::Main as u32);
        assert_eq!(cursor, 4);

        // Test command listener dispatch & PackageString framing.
        let tags = LogTags::new();
        tags.parse_bytes(b"30001 am_finish_activity (User|1|5),(Token|1|5)\n");
        let shutdown = AtomicBool::new(false);
        let root = UCred {
            pid: 1,
            uid: AID_ROOT,
            gid: AID_ROOT,
        };

        assert_eq!(
            dispatch_command("getLogSize 0", root, true, &buf, &tags, &shutdown),
            "65536\0"
        );
        assert_eq!(
            dispatch_command("setLogSize 0 131072", root, true, &buf, &tags, &shutdown),
            "success\0"
        );
        assert_eq!(
            dispatch_command("getLogSize 0", root, true, &buf, &tags, &shutdown),
            "131072\0"
        );
        let stats_resp = dispatch_command("getStatistics 0 3", root, true, &buf, &tags, &shutdown);
        assert!(stats_resp.ends_with("\n\x0c"));
        assert!(stats_resp.contains("Chattiest UIDs in main"));

        let tag_resp = dispatch_command("getEventTag id=30001", root, true, &buf, &tags, &shutdown);
        assert!(tag_resp.starts_with("30001 am_finish_activity"));

        let pkg = package_string("hello");
        assert_eq!(pkg, "9\nhello\n\x0c");
        assert_eq!(pkg.len(), 9);
    }

    #[test]
    fn prune_list_and_reader_query_and_kmsg() {
        let mut pl = PruneList::new();
        pl.init("~10! ~1000 ~/42 10123/55").unwrap();
        assert!(pl.high_water);
        assert_eq!(pl.worst_uid_limit, 10);
        assert!(pl.is_whitelisted(1000, 999));
        assert!(pl.is_whitelisted(555, 42));
        assert!(pl.is_blacklisted(10123, 55));
        assert!(!pl.is_blacklisted(10123, 56));
        assert_eq!(pl.format(), "~10! ~1000 ~/42 10123/55");

        let q = parse_reader_query("dumpAndClose tail=50 start=1700.500 timeout=3 lids=0,3 pid=99");
        assert!(q.non_block);
        assert_eq!(q.tail, 50);
        assert_eq!(q.start_time, Some(LogTime::new(1700, 500)));
        assert_eq!(q.timeout_secs, Some(3));
        assert_eq!(q.log_mask, LogId::Main.mask_bit() | LogId::System.mask_bit());
        assert_eq!(q.pid_filter, 99);

        let (prio, _rt, tag, msg) = parse_kmsg_line(b"<3>[   12.345678] kgsl: GPU fault", 0);
        assert_eq!(prio, 6); // ANDROID_LOG_ERROR
        assert_eq!(tag, b"kgsl");
        assert_eq!(msg, b"GPU fault");
    }
}
