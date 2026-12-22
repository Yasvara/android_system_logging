// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! Hardware-accelerated AArch64 NEON + HW CRC32C primitives for `logd`.
//!
//! - 16-byte AArch64 NEON `vceqq_u8` + `shrn` 4-bit-per-lane bitmask byte & delimiter search
//!   (used on hot `logdw` tag parsing, `/proc/kmsg` line splitting, and `event-log-tags` scanning).
//! - ARMv8.1+ HW CRC32C (`__crc32cd`/`__crc32cb`, routed through `yasvara_hw::simd::crc32c_hw`
//!   when built in Soong) for `LogStatistics` / `LogTags` hash tables and chunk integrity checks.

use std::hash::{BuildHasher, Hasher};

// ---------------------------------------------------------------------------
// AArch64 NEON 16-byte Byte & Dual-Delimiter Search
// ---------------------------------------------------------------------------

/// Scalar reference implementation of single-byte search.
#[inline]
pub fn find_byte_scalar(haystack: &[u8], needle: u8) -> Option<usize> {
    haystack.iter().position(|&b| b == needle)
}

/// AArch64 NEON 16-byte single-byte search (`vceqq_u8` + `vshrn_n_u16` 4-bit lane mask).
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn find_byte_neon_impl(haystack: &[u8], needle: u8) -> Option<usize> {
    use core::arch::aarch64::*;
    let len = haystack.len();
    if len < 16 {
        return find_byte_scalar(haystack, needle);
    }
    let ptr = haystack.as_ptr();
    let vneedle = vdupq_n_u8(needle);
    let mut i = 0usize;

    while i + 16 <= len {
        let v = vld1q_u8(ptr.add(i));
        let cmp = vceqq_u8(v, vneedle);
        // Narrow 16x u8 (0x00 or 0xFF) -> 8x u8 where each nibble is 0x0 or 0xF.
        let narrowed = vshrn_n_u16(vreinterpretq_u16_u8(cmp), 4);
        let mask: u64 = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
        if mask != 0 {
            return Some(i + (mask.trailing_zeros() as usize >> 2));
        }
        i += 16;
    }

    while i < len {
        if *ptr.add(i) == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Finds the first occurrence of `needle` in `haystack` using AArch64 NEON when available.
#[inline]
pub fn find_byte(haystack: &[u8], needle: u8) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    unsafe {
        find_byte_neon_impl(haystack, needle)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        find_byte_scalar(haystack, needle)
    }
}

/// Scalar reference for finding the first occurrence of either `a` or `b`.
#[inline]
pub fn find_either_byte_scalar(haystack: &[u8], a: u8, b: u8) -> Option<usize> {
    haystack.iter().position(|&x| x == a || x == b)
}

/// AArch64 NEON 16-byte dual-delimiter search (`vorrq_u8(vceqq_u8(v, a), vceqq_u8(v, b))`).
#[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
#[inline]
unsafe fn find_either_byte_neon_impl(haystack: &[u8], a: u8, b: u8) -> Option<usize> {
    use core::arch::aarch64::*;
    let len = haystack.len();
    if len < 16 {
        return find_either_byte_scalar(haystack, a, b);
    }
    let ptr = haystack.as_ptr();
    let va = vdupq_n_u8(a);
    let vb = vdupq_n_u8(b);
    let mut i = 0usize;

    while i + 16 <= len {
        let v = vld1q_u8(ptr.add(i));
        let cmp = vorrq_u8(vceqq_u8(v, va), vceqq_u8(v, vb));
        let narrowed = vshrn_n_u16(vreinterpretq_u16_u8(cmp), 4);
        let mask: u64 = vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
        if mask != 0 {
            return Some(i + (mask.trailing_zeros() as usize >> 2));
        }
        i += 16;
    }

    while i < len {
        let x = *ptr.add(i);
        if x == a || x == b {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Finds the first occurrence of either byte `a` or byte `b` in `haystack`.
#[inline]
pub fn find_either_byte(haystack: &[u8], a: u8, b: u8) -> Option<usize> {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    unsafe {
        find_either_byte_neon_impl(haystack, a, b)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        find_either_byte_scalar(haystack, a, b)
    }
}

/// Counts occurrences of `needle` in `haystack` (16-byte NEON vector accumulate on AArch64).
#[inline]
pub fn count_byte(haystack: &[u8], needle: u8) -> usize {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    unsafe {
        use core::arch::aarch64::*;
        let len = haystack.len();
        let ptr = haystack.as_ptr();
        let vneedle = vdupq_n_u8(needle);
        let mut total = 0usize;
        let mut i = 0usize;

        while i + 16 <= len {
            let mut acc = vdupq_n_u8(0);
            let block_end = (i + 16 * 255).min(len & !15);
            while i < block_end {
                let v = vld1q_u8(ptr.add(i));
                // `vceqq_u8` produces 0xFF (-1 in u8) for matching lanes, so `vsubq_u8`
                // increments each matching lane by +1 without an extra `vandq_u8` + `vone`.
                let cmp = vceqq_u8(v, vneedle);
                acc = vsubq_u8(acc, cmp);
                i += 16;
            }
            total += vaddlvq_u8(acc) as usize;
        }
        while i < len {
            if *ptr.add(i) == needle {
                total += 1;
            }
            i += 1;
        }
        total
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        haystack.iter().filter(|&&b| b == needle).count()
    }
}

/// Replaces ASCII control bytes (`< 0x20` other than `\t`) in-place with spaces.
/// Uses NEON 16-byte vectorized branchless select (`vbslq_u8`) on AArch64.
#[inline]
pub fn sanitize_control_bytes_inplace(buf: &mut [u8]) {
    #[cfg(all(target_arch = "aarch64", target_feature = "neon"))]
    unsafe {
        use core::arch::aarch64::*;
        let len = buf.len();
        let ptr = buf.as_mut_ptr();
        let v20 = vdupq_n_u8(0x20);
        let vtab = vdupq_n_u8(b'\t');
        let v7f = vdupq_n_u8(0x7F);
        let mut i = 0usize;

        while i + 16 <= len {
            let v = vld1q_u8(ptr.add(i));
            let lt_space = vcltq_u8(v, v20);
            let is_tab = vceqq_u8(v, vtab);
            let is_del = vceqq_u8(v, v7f);
            let bad = vorrq_u8(vbicq_u8(lt_space, is_tab), is_del);
            let out = vbslq_u8(bad, v20, v);
            vst1q_u8(ptr.add(i), out);
            i += 16;
        }
        while i < len {
            let b = *ptr.add(i);
            if (b < 0x20 && b != b'\t') || b == 0x7F {
                *ptr.add(i) = b' ';
            }
            i += 1;
        }
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
    {
        for b in buf.iter_mut() {
            if (*b < 0x20 && *b != b'\t') || *b == 0x7F {
                *b = b' ';
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Hardware CRC32C (Castagnoli) + Fast `HashMap` Hasher
// ---------------------------------------------------------------------------

const CRC32C_POLY: u32 = 0x82F6_3B78;

const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = make_crc32c_table();

/// Scalar Castagnoli CRC32C reference implementation.
#[inline]
pub fn crc32c_scalar(seed: u32, data: &[u8]) -> u32 {
    let mut crc = !seed;
    for &b in data {
        crc = (crc >> 8) ^ CRC32C_TABLE[((crc as u8) ^ b) as usize];
    }
    !crc
}

/// Hardware-accelerated Castagnoli CRC32C.
/// Routes through `yasvara_hw::simd::crc32c_hw` in Soong builds, or direct AArch64
/// `__crc32cd`/`__crc32cw`/`__crc32ch`/`__crc32cb` instructions in standalone builds.
#[inline]
pub fn crc32c(seed: u32, data: &[u8]) -> u32 {
    #[cfg(feature = "yasvara_hw")]
    {
        yasvara_hw::simd::crc32c_hw(seed, data)
    }
    #[cfg(not(feature = "yasvara_hw"))]
    {
        #[cfg(all(target_arch = "aarch64", target_feature = "crc"))]
        unsafe {
            use core::arch::aarch64::*;
            let mut crc = !seed;
            let mut ptr = data.as_ptr();
            let mut rem = data.len();

            while rem >= 8 {
                let v = core::ptr::read_unaligned(ptr as *const u64);
                crc = __crc32cd(crc, v);
                ptr = ptr.add(8);
                rem -= 8;
            }
            if rem >= 4 {
                let v = core::ptr::read_unaligned(ptr as *const u32);
                crc = __crc32cw(crc, v);
                ptr = ptr.add(4);
                rem -= 4;
            }
            if rem >= 2 {
                let v = core::ptr::read_unaligned(ptr as *const u16);
                crc = __crc32ch(crc, v);
                ptr = ptr.add(2);
                rem -= 2;
            }
            if rem == 1 {
                crc = __crc32cb(crc, *ptr);
            }
            !crc
        }
        #[cfg(not(all(target_arch = "aarch64", target_feature = "crc")))]
        {
            crc32c_scalar(seed, data)
        }
    }
}

/// Ultra-fast hardware CRC32C-backed `Hasher` for `LogStatistics` & `LogTags` maps.
/// Uses two independent CRC32C lanes to produce a well-mixed 64-bit hash in ~2 cycles/8B.
#[derive(Clone, Copy, Debug)]
pub struct Crc32cHasher {
    lo: u32,
    hi: u32,
}

impl Default for Crc32cHasher {
    #[inline]
    fn default() -> Self {
        Self {
            lo: 0x9E37_79B9,
            hi: 0x85EB_CA6B,
        }
    }
}

impl Hasher for Crc32cHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.lo = crc32c(self.lo, bytes);
        self.hi = crc32c(self.hi ^ (bytes.len() as u32), bytes);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.lo = crc32c(self.lo, &i.to_ne_bytes());
        self.hi = self.hi.wrapping_mul(0x27D4_EB2D) ^ i;
    }

    #[inline]
    fn write_i32(&mut self, i: i32) {
        self.write_u32(i as u32);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        let bytes = i.to_ne_bytes();
        self.lo = crc32c(self.lo, &bytes);
        self.hi = crc32c(self.hi, &bytes[4..]);
    }

    #[inline]
    fn finish(&self) -> u64 {
        ((self.hi as u64) << 32) | (self.lo as u64)
    }
}

/// `BuildHasher` producing [`Crc32cHasher`].
#[derive(Clone, Copy, Debug, Default)]
pub struct Crc32cBuildHasher;

impl BuildHasher for Crc32cBuildHasher {
    type Hasher = Crc32cHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        Crc32cHasher::default()
    }
}
