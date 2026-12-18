// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Zstd compression engine with reusable `ZSTD_CCtx` / `ZSTD_DCtx` per shard.
//!
//! C++ `logd` (`CompressionEngine.cpp`) calls one-shot `ZSTD_compress()` / `ZSTD_decompress()`,
//! which allocates and frees a full Zstd context (~256 KiB+) on every single chunk compression.
//! Reusing a per-shard `ZSTD_CCtx` / `ZSTD_DCtx` eliminates all context alloc/init overhead.

#[cfg(not(feature = "no_zstd"))]
mod ffi {
    use std::ffi::{c_int, c_void};

    #[repr(C)]
    pub struct ZSTD_CCtx {
        _private: [u8; 0],
    }

    #[repr(C)]
    pub struct ZSTD_DCtx {
        _private: [u8; 0],
    }

    extern "C" {
        pub fn ZSTD_createCCtx() -> *mut ZSTD_CCtx;
        pub fn ZSTD_freeCCtx(cctx: *mut ZSTD_CCtx) -> usize;
        pub fn ZSTD_compressCCtx(
            cctx: *mut ZSTD_CCtx,
            dst: *mut c_void,
            dst_capacity: usize,
            src: *const c_void,
            src_size: usize,
            compression_level: c_int,
        ) -> usize;

        pub fn ZSTD_createDCtx() -> *mut ZSTD_DCtx;
        pub fn ZSTD_freeDCtx(dctx: *mut ZSTD_DCtx) -> usize;
        pub fn ZSTD_decompressDCtx(
            dctx: *mut ZSTD_DCtx,
            dst: *mut c_void,
            dst_capacity: usize,
            src: *const c_void,
            src_size: usize,
        ) -> usize;

        pub fn ZSTD_compressBound(src_size: usize) -> usize;
        pub fn ZSTD_isError(code: usize) -> u32;
    }
}

/// Compression level matching AOSP `ZstdCompressionEngine` (`level = 1`).
pub const ZSTD_LEVEL: i32 = 1;

/// Per-shard reusable Zstd compression/decompression context.
pub struct ZstdCodec {
    #[cfg(not(feature = "no_zstd"))]
    cctx: *mut ffi::ZSTD_CCtx,
    #[cfg(not(feature = "no_zstd"))]
    dctx: *mut ffi::ZSTD_DCtx,
}

// SAFETY: `ZstdCodec` is owned by a single `Mutex<LogIdShard>` and never accessed concurrently.
unsafe impl Send for ZstdCodec {}

impl Default for ZstdCodec {
    fn default() -> Self {
        Self::new()
    }
}

impl ZstdCodec {
    pub fn new() -> Self {
        #[cfg(not(feature = "no_zstd"))]
        unsafe {
            Self {
                cctx: ffi::ZSTD_createCCtx(),
                dctx: ffi::ZSTD_createDCtx(),
            }
        }
        #[cfg(feature = "no_zstd")]
        {
            Self {}
        }
    }

    /// Compresses `src` using reusable `ZSTD_CCtx` at level 1.
    pub fn compress(&mut self, src: &[u8]) -> Option<Vec<u8>> {
        #[cfg(not(feature = "no_zstd"))]
        unsafe {
            if self.cctx.is_null() {
                return None;
            }
            let bound = ffi::ZSTD_compressBound(src.len());
            let mut out = vec![0u8; bound];
            let res = ffi::ZSTD_compressCCtx(
                self.cctx,
                out.as_mut_ptr().cast(),
                out.len(),
                src.as_ptr().cast(),
                src.len(),
                ZSTD_LEVEL,
            );
            if ffi::ZSTD_isError(res) != 0 {
                return None;
            }
            out.truncate(res);
            out.shrink_to_fit();
            Some(out)
        }
        #[cfg(feature = "no_zstd")]
        {
            Some(src.to_vec())
        }
    }

    /// Decompresses `src` into a `Vec<u8>` of exact `expected_len` bytes using reusable `ZSTD_DCtx`.
    pub fn decompress(&mut self, src: &[u8], expected_len: usize) -> Option<Vec<u8>> {
        #[cfg(not(feature = "no_zstd"))]
        unsafe {
            if self.dctx.is_null() {
                return None;
            }
            let mut out = vec![0u8; expected_len];
            let res = ffi::ZSTD_decompressDCtx(
                self.dctx,
                out.as_mut_ptr().cast(),
                out.len(),
                src.as_ptr().cast(),
                src.len(),
            );
            if ffi::ZSTD_isError(res) != 0 || res != expected_len {
                return None;
            }
            Some(out)
        }
        #[cfg(feature = "no_zstd")]
        {
            if src.len() != expected_len {
                return None;
            }
            Some(src.to_vec())
        }
    }
}

impl Drop for ZstdCodec {
    fn drop(&mut self) {
        #[cfg(not(feature = "no_zstd"))]
        unsafe {
            if !self.cctx.is_null() {
                ffi::ZSTD_freeCCtx(self.cctx);
                self.cctx = std::ptr::null_mut();
            }
            if !self.dctx.is_null() {
                ffi::ZSTD_freeDCtx(self.dctx);
                self.dctx = std::ptr::null_mut();
            }
        }
    }
}
