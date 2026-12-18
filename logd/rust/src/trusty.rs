// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `TrustyLog`: optional `/dev/trusty-log0` TEE log reader forwarding to `LOG_ID_KERNEL`.

use std::fs::File;
use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

use crate::buffer::SerializedLogBuffer;
use crate::simd;
use crate::sys::{self, AID_ROOT};
use crate::wire::{LogId, LogTime};

const ANDROID_LOG_INFO: u8 = 4;

/// Spawns `logd.trusty` if `/dev/trusty-log0` exists on the device.
pub fn start_trusty_reader_if_present(
    buffer: Arc<SerializedLogBuffer>,
    shutdown: Arc<AtomicBool>,
) -> Option<thread::JoinHandle<()>> {
    let mut file = File::open("/dev/trusty-log0").ok()?;
    Some(thread::spawn(move || {
        sys::set_thread_name("logd.trusty");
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
                payload.clear();
                payload.push(ANDROID_LOG_INFO);
                payload.extend_from_slice(b"trusty");
                payload.push(0);
                let start = payload.len();
                payload.extend_from_slice(line);
                simd::sanitize_control_bytes_inplace(&mut payload[start..]);
                payload.push(0);

                let _ = buffer.log(
                    LogId::Kernel,
                    LogTime::now_realtime(),
                    AID_ROOT,
                    0,
                    0,
                    &payload,
                );
            }
        }
    }))
}
