//! Lightweight non-cryptographic integer hasher for hot internal state maps.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

const FIB_MULT: u64 = 0x517c_c1b7_2722_0a95;

/// Fast non-cryptographic multiplicative hasher optimized for `u32`/`u64` keys.
#[derive(Default)]
pub(crate) struct FastHasher {
    state: u64,
}

impl FastHasher {
    #[inline]
    fn mix(&mut self, word: u64) {
        self.state = (self.state.rotate_left(5) ^ word).wrapping_mul(FIB_MULT);
    }
}

impl Hasher for FastHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.state
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while bytes.len() >= 8 {
            let (chunk, rest) = bytes.split_at(8);
            let mut arr = [0u8; 8];
            arr.copy_from_slice(chunk);
            self.mix(u64::from_ne_bytes(arr));
            bytes = rest;
        }
        if bytes.len() >= 4 {
            let (chunk, rest) = bytes.split_at(4);
            let mut arr = [0u8; 4];
            arr.copy_from_slice(chunk);
            self.mix(u32::from_ne_bytes(arr) as u64);
            bytes = rest;
        }
        for &b in bytes {
            self.mix(b as u64);
        }
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.mix(i as u64);
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.mix(i as u64);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.mix(i as u64);
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.mix(i);
    }

    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.mix(i as u64);
    }
}

pub(crate) type FastBuildHasher = BuildHasherDefault<FastHasher>;
pub(crate) type FastMap<K, V> = HashMap<K, V, FastBuildHasher>;
