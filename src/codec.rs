//! Static LSB-first prefix code decoder and compile-time 11-bit lookup table.
//!
//! All 256 byte values plus the 11-bit stream terminator (`EOF_SYMBOL = 256`) form a
//! complete binary prefix tree of maximum depth 11 (2048 LUT entries = 4 KiB).
//! Symbol `0x00` is coded as a single `1` bit, enabling fast-path bulk consumption of
//! runs of unchanged delta bytes via `u64::trailing_ones()`.

/// Maximum prefix codeword length in bits.
pub(crate) const MAX_CODE_BITS: u32 = 11;

/// Lookup table size (`2^11 = 2048`).
const LUT_SIZE: usize = 1 << MAX_CODE_BITS;
const LUT_MASK: u64 = (LUT_SIZE as u64) - 1;

/// Sentinel symbol representing the stream end marker.
pub(crate) const EOF_SYMBOL: u16 = 256;

/// LSB-first `(bit_pattern, bit_len)` for bytes `0x00..=0xFF` and `EOF` (`256`).
pub(crate) const CODES: [(u16, u8); 257] = [
    (0x001,  1), (0x01a,  6), (0x0ba,  8), (0x1c6,  9), // 0x00..=0x03
    (0x01e,  5), (0x09c,  9), (0x0a4,  9), (0x188,  9), // 0x04..=0x07
    (0x17a,  9), (0x346, 10), (0x2fa, 10), (0x14a, 10), // 0x08..=0x0b
    (0x22e, 10), (0x3d2, 10), (0x362, 10), (0x152, 10), // 0x0c..=0x0f
    (0x048,  9), (0x35c, 10), (0x0ca, 10), (0x006,  7), // 0x10..=0x13
    (0x06e,  7), (0x2f2, 10), (0x1ec, 10), (0x0ec, 10), // 0x14..=0x17
    (0x3ae, 10), (0x26c, 10), (0x06c, 10), (0x3cc, 10), // 0x18..=0x1b
    (0x1b2, 10), (0x34c, 10), (0x14c, 10), (0x2cc, 10), // 0x1c..=0x1f
    (0x092,  9), (0x0cc, 10), (0x0e4, 10), (0x2e4, 10), // 0x20..=0x23
    (0x052, 10), (0x164, 10), (0x3e4, 10), (0x02e, 10), // 0x24..=0x27
    (0x146, 10), (0x1a4, 10), (0x024, 10), (0x3c4, 10), // 0x28..=0x2b
    (0x162, 10), (0x144, 10), (0x3f8, 10), (0x184, 10), // 0x2c..=0x2f
    (0x18a, 10), (0x3b8, 10), (0x0d8, 10), (0x138, 10), // 0x30..=0x33
    (0x082, 10), (0x338, 10), (0x038, 10), (0x398, 10), // 0x34..=0x37
    (0x03a, 10), (0x2e8, 10), (0x358, 10), (0x018, 10), // 0x38..=0x3b
    (0x2fc, 10), (0x0a8, 10), (0x2a8, 10), (0x1c4, 10), // 0x3c..=0x3f
    (0x072,  8), (0x264, 10), (0x00e,  6), (0x1f8, 10), // 0x40..=0x43
    (0x242, 10), (0x278, 10), (0x304, 10), (0x026,  6), // 0x44..=0x47
    (0x0f2, 10), (0x104, 10), (0x378, 10), (0x078, 10), // 0x48..=0x4b
    (0x202, 10), (0x0f8, 10), (0x244, 10), (0x3d8, 10), // 0x4c..=0x4f
    (0x3b2, 10), (0x2b8, 10), (0x0b8, 10), (0x1b8, 10), // 0x50..=0x53
    (0x2a2, 10), (0x158, 10), (0x298, 10), (0x118, 10), // 0x54..=0x57
    (0x0b2, 10), (0x098, 10), (0x318, 10), (0x218, 10), // 0x58..=0x5b
    (0x002, 10), (0x0e8, 10), (0x3a8, 10), (0x284, 10), // 0x5c..=0x5f
    (0x05c,  9), (0x0c8, 10), (0x016,  5), (0x34a, 10), // 0x60..=0x63
    (0x0bc, 10), (0x090, 10), (0x190, 10), (0x130, 10), // 0x64..=0x67
    (0x212, 10), (0x110, 10), (0x250, 10), (0x38a, 10), // 0x68..=0x6b
    (0x2bc, 10), (0x3d0, 10), (0x0b0, 10), (0x210, 10), // 0x6c..=0x6f
    (0x112, 10), (0x178, 10), (0x2c0, 10), (0x0d0, 10), // 0x70..=0x73
    (0x37c, 10), (0x2b0, 10), (0x2d0, 10), (0x010, 10), // 0x74..=0x77
    (0x392, 10), (0x4c0, 11), (0x1c0, 10), (0x290, 10), // 0x78..=0x7b
    (0x042, 10), (0x310, 10), (0x150, 10), (0x2ca, 10), // 0x7c..=0x7f
    (0x000,  7), (0x0d2,  9), (0x0e2,  9), (0x1a2,  9), // 0x80..=0x83
    (0x08a,  9), (0x022,  9), (0x1c2,  9), (0x122,  9), // 0x84..=0x87
    (0x13a,  9), (0x0c2,  9), (0x182,  9), (0x142,  9), // 0x88..=0x8b
    (0x00a,  9), (0x102,  9), (0x1fc,  9), (0x1e2,  9), // 0x8c..=0x8f
    (0x192, 10), (0x270, 10), (0x1d0, 10), (0x050, 10), // 0x90..=0x93
    (0x1bc, 10), (0x3c0, 10), (0x230, 10), (0x350, 10), // 0x94..=0x97
    (0x312, 10), (0x390, 10), (0x330, 10), (0x030, 10), // 0x98..=0x9b
    (0x07c, 10), (0x1b0, 10), (0x3b0, 10), (0x2d8, 10), // 0x9c..=0x9f
    (0x1e8,  9), (0x1a8, 10), (0x070, 10), (0x170, 10), // 0xa0..=0xa3
    (0x27c, 10), (0x3f0, 10), (0x0f0, 10), (0x370, 10), // 0xa4..=0xa7
    (0x1d2, 10), (0x1f0, 10), (0x1c8, 10), (0x2f0, 10), // 0xa8..=0xab
    (0x3bc, 10), (0x088, 10), (0x008, 10), (0x028, 10), // 0xac..=0xaf
    (0x252, 10), (0x148, 10), (0x288, 10), (0x208, 10), // 0xb0..=0xb3
    (0x17c, 10), (0x308, 10), (0x108, 10), (0x348, 10), // 0xb4..=0xb7
    (0x2b2, 10), (0x2c8, 10), (0x3c8, 10), (0x328, 10), // 0xb8..=0xbb
    (0x0fc, 10), (0x228, 10), (0x128, 10), (0x3a4, 10), // 0xbc..=0xbf
    (0x032,  8), (0x00c,  7), (0x060,  7), (0x014,  7), // 0xc0..=0xc3
    (0x02c,  7), (0x054,  7), (0x034,  7), (0x1d8, 10), // 0xc4..=0xc7
    (0x23a, 10), (0x058, 10), (0x198, 10), (0x258, 10), // 0xc8..=0xcb
    (0x282, 10), (0x074,  7), (0x238, 10), (0x2f8, 10), // 0xcc..=0xcf
    (0x30a, 10), (0x004, 10), (0x204, 10), (0x084, 10), // 0xd0..=0xd3
    (0x0a2, 10), (0x384, 10), (0x044, 10), (0x344, 10), // 0xd4..=0xd7
    (0x0fa, 10), (0x2c4, 10), (0x0c4, 10), (0x224, 10), // 0xd8..=0xdb
    (0x012, 10), (0x124, 10), (0x324, 10), (0x3ec, 10), // 0xdc..=0xdf
    (0x062,  9), (0x39c, 10), (0x064, 10), (0x364, 10), // 0xe0..=0xe3
    (0x352, 10), (0x1e4, 10), (0x04c, 10), (0x24c, 10), // 0xe4..=0xe7
    (0x1ae, 10), (0x1cc, 10), (0x16c, 10), (0x36c, 10), // 0xe8..=0xeb
    (0x10a, 10), (0x2ec, 10), (0x19c, 10), (0x15c, 10), // 0xec..=0xef
    (0x0ae,  9), (0x1ca,  9), (0x1f2,  9), (0x04a,  9), // 0xf0..=0xf3
    (0x0c6,  9), (0x07a,  9), (0x1fa,  9), (0x046,  9), // 0xf4..=0xf7
    (0x01c,  8), (0x12e,  9), (0x040,  8), (0x068,  8), // 0xf8..=0xfb
    (0x0dc,  8), (0x03c,  8), (0x020,  7), (0x02a,  6), // 0xfc..=0xff
    (0x0c0, 11), // EOF = 256
];

const fn build_decode_lut() -> [u16; LUT_SIZE] {
    let mut lut = [0u16; LUT_SIZE];
    let mut sym = 0usize;
    while sym < 257 {
        let (pat, len) = CODES[sym];
        let step = 1usize << len;
        let entry = ((sym as u16) << 4) | (len as u16);
        let mut idx = pat as usize;
        while idx < LUT_SIZE {
            lut[idx] = entry;
            idx += step;
        }
        sym += 1;
    }
    lut
}

/// Compile-time 4 KiB single-level decode table: `(symbol << 4) | bit_len`.
static DECODE_LUT: [u16; LUT_SIZE] = build_decode_lut();

/// Outcome of attempting to decode one byte or a bulk block from [`BitDecoder`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodeStatus {
    /// Successfully decoded all requested bytes.
    Ok,
    /// Encountered the explicit stream terminator symbol (`EOF_SYMBOL`) after `written` bytes.
    EndMarker { written: usize },
    /// Ran out of compressed input before completing the request, after `written` bytes.
    UnexpectedEof { written: usize, partial_bits: u8 },
}

/// Streaming, zero-allocation LSB-first prefix-code decoder over a compressed body slice.
pub(crate) struct BitDecoder<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bits_in_buf: u32,
    base_byte_offset: usize,
}

impl<'a> BitDecoder<'a> {
    #[inline]
    pub(crate) fn new(body: &'a [u8], base_byte_offset: usize) -> Self {
        Self {
            data: body,
            byte_pos: 0,
            bit_buf: 0,
            bits_in_buf: 0,
            base_byte_offset,
        }
    }

    /// Current exact compressed position `(file_byte_offset, bit_offset_0_to_7)`.
    #[inline]
    pub(crate) fn compressed_pos(&self) -> (usize, u8) {
        let total_bits = self.byte_pos * 8 - (self.bits_in_buf as usize);
        (self.base_byte_offset + (total_bits >> 3), (total_bits & 7) as u8)
    }

    #[inline(always)]
    fn refill(&mut self) {
        if self.byte_pos + 8 <= self.data.len() {
            let word = u64::from_le_bytes([
                self.data[self.byte_pos],
                self.data[self.byte_pos + 1],
                self.data[self.byte_pos + 2],
                self.data[self.byte_pos + 3],
                self.data[self.byte_pos + 4],
                self.data[self.byte_pos + 5],
                self.data[self.byte_pos + 6],
                self.data[self.byte_pos + 7],
            ]);
            self.bit_buf |= word << self.bits_in_buf;
            let consumed = ((63 - self.bits_in_buf) >> 3) as usize;
            self.byte_pos += consumed;
            self.bits_in_buf += (consumed as u32) << 3;
        } else {
            while self.bits_in_buf <= 56 && self.byte_pos < self.data.len() {
                self.bit_buf |= (self.data[self.byte_pos] as u64) << self.bits_in_buf;
                self.byte_pos += 1;
                self.bits_in_buf += 8;
            }
        }
    }

    /// Decode `out.len()` raw bytes into `out`.
    #[inline]
    pub(crate) fn read_bytes(&mut self, out: &mut [u8]) -> DecodeStatus {
        let mut i = 0;
        let len = out.len();
        while i < len {
            if self.bits_in_buf < MAX_CODE_BITS {
                self.refill();
            }
            // Fast path: bulk-consume consecutive `1` bits (= 0x00 bytes).
            let ones = self
                .bit_buf
                .trailing_ones()
                .min(self.bits_in_buf)
                .min((len - i) as u32);
            if ones > 0 {
                let n = ones as usize;
                out[i..i + n].fill(0);
                i += n;
                self.bit_buf >>= ones;
                self.bits_in_buf -= ones;
                continue;
            }
            if self.bits_in_buf == 0 {
                return DecodeStatus::UnexpectedEof {
                    written: i,
                    partial_bits: 0,
                };
            }
            let entry = DECODE_LUT[(self.bit_buf & LUT_MASK) as usize];
            let bit_len = (entry & 0xF) as u32;
            if bit_len > self.bits_in_buf {
                return DecodeStatus::UnexpectedEof {
                    written: i,
                    partial_bits: self.bits_in_buf as u8,
                };
            }
            let sym = entry >> 4;
            self.bit_buf >>= bit_len;
            self.bits_in_buf -= bit_len;
            if sym == EOF_SYMBOL {
                return DecodeStatus::EndMarker { written: i };
            }
            out[i] = sym as u8;
            i += 1;
        }
        DecodeStatus::Ok
    }

    /// Decode `state.len()` delta bytes and apply byte-wise `wrapping_add` directly
    /// into `state`, skipping runs of unchanged (`0x00` = `1`-bit) bytes without
    /// touching memory.
    #[inline]
    pub(crate) fn apply_delta_into(&mut self, state: &mut [u8]) -> DecodeStatus {
        let mut i = 0;
        let len = state.len();
        while i < len {
            if self.bits_in_buf < MAX_CODE_BITS {
                self.refill();
            }
            let ones = self
                .bit_buf
                .trailing_ones()
                .min(self.bits_in_buf)
                .min((len - i) as u32);
            if ones > 0 {
                i += ones as usize;
                self.bit_buf >>= ones;
                self.bits_in_buf -= ones;
                continue;
            }
            if self.bits_in_buf == 0 {
                return DecodeStatus::UnexpectedEof {
                    written: i,
                    partial_bits: 0,
                };
            }
            let entry = DECODE_LUT[(self.bit_buf & LUT_MASK) as usize];
            let bit_len = (entry & 0xF) as u32;
            if bit_len > self.bits_in_buf {
                return DecodeStatus::UnexpectedEof {
                    written: i,
                    partial_bits: self.bits_in_buf as u8,
                };
            }
            let sym = entry >> 4;
            self.bit_buf >>= bit_len;
            self.bits_in_buf -= bit_len;
            if sym == EOF_SYMBOL {
                return DecodeStatus::EndMarker { written: i };
            }
            state[i] = state[i].wrapping_add(sym as u8);
            i += 1;
        }
        DecodeStatus::Ok
    }

    /// Consume and discard `count` decoded bytes without touching any state buffer
    /// (fast path for unrecognized frames in semantic modes).
    #[inline]
    pub(crate) fn skip_bytes(&mut self, count: usize) -> DecodeStatus {
        let mut i = 0;
        while i < count {
            if self.bits_in_buf < MAX_CODE_BITS {
                self.refill();
            }
            let ones = self
                .bit_buf
                .trailing_ones()
                .min(self.bits_in_buf)
                .min((count - i) as u32);
            if ones > 0 {
                i += ones as usize;
                self.bit_buf >>= ones;
                self.bits_in_buf -= ones;
                continue;
            }
            if self.bits_in_buf == 0 {
                return DecodeStatus::UnexpectedEof {
                    written: i,
                    partial_bits: 0,
                };
            }
            let entry = DECODE_LUT[(self.bit_buf & LUT_MASK) as usize];
            let bit_len = (entry & 0xF) as u32;
            if bit_len > self.bits_in_buf {
                return DecodeStatus::UnexpectedEof {
                    written: i,
                    partial_bits: self.bits_in_buf as u8,
                };
            }
            let sym = entry >> 4;
            self.bit_buf >>= bit_len;
            self.bits_in_buf -= bit_len;
            if sym == EOF_SYMBOL {
                return DecodeStatus::EndMarker { written: i };
            }
            i += 1;
        }
        DecodeStatus::Ok
    }
}

/// Append the 11-bit stream terminator (`EOF_SYMBOL`) to a compressed byte buffer at
/// bit offset `bit_offset` (`0..8`) in the last byte, zero-padding the final byte.
pub(crate) fn append_eof_marker(out: &mut Vec<u8>, byte_end: usize, bit_offset: u8) {
    debug_assert!(bit_offset < 8);
    let (pat, len) = CODES[EOF_SYMBOL as usize];
    let mut acc: u32 = if bit_offset == 0 {
        out.truncate(byte_end);
        0
    } else {
        out.truncate(byte_end + 1);
        let mask = (1u8 << bit_offset) - 1;
        (out[byte_end] & mask) as u32
    };
    acc |= (pat as u32) << bit_offset;
    let total_bits = (bit_offset as u32) + (len as u32);
    if bit_offset != 0 {
        out[byte_end] = (acc & 0xFF) as u8;
        acc >>= 8;
        let rem = total_bits - 8;
        let full_bytes = rem.div_ceil(8);
        for _ in 0..full_bytes {
            out.push((acc & 0xFF) as u8);
            acc >>= 8;
        }
    } else {
        let full_bytes = total_bits.div_ceil(8);
        for _ in 0..full_bytes {
            out.push((acc & 0xFF) as u8);
            acc >>= 8;
        }
    }
}

/// LSB-first prefix-code encoder (used by internal tests).
#[cfg(test)]
#[allow(dead_code)]
pub(crate) struct BitEncoder {
    out: Vec<u8>,
    bit_buf: u64,
    bits_in_buf: u32,
}

#[cfg(test)]
#[allow(dead_code)]
impl BitEncoder {
    pub fn new(initial: Vec<u8>) -> Self {
        Self {
            out: initial,
            bit_buf: 0,
            bits_in_buf: 0,
        }
    }

    #[inline]
    pub fn write_byte(&mut self, b: u8) {
        let (pat, len) = CODES[b as usize];
        self.write_bits(pat as u64, len as u32);
    }

    #[inline]
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_byte(b);
        }
    }

    #[inline]
    fn write_bits(&mut self, pat: u64, len: u32) {
        self.bit_buf |= pat << self.bits_in_buf;
        self.bits_in_buf += len;
        while self.bits_in_buf >= 8 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bits_in_buf -= 8;
        }
    }

    pub fn finish_with_eof(mut self) -> Vec<u8> {
        let (pat, len) = CODES[EOF_SYMBOL as usize];
        self.write_bits(pat as u64, len as u32);
        if self.bits_in_buf > 0 {
            self.out.push((self.bit_buf & 0xFF) as u8);
        }
        self.out
    }

    pub fn finish_without_eof(mut self) -> Vec<u8> {
        if self.bits_in_buf > 0 {
            self.out.push((self.bit_buf & 0xFF) as u8);
        }
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huffman_kraft_sum_and_lut_completeness() {
        let mut kraft = 0u32;
        for &(pat, len) in &CODES {
            assert!((1..=MAX_CODE_BITS as u8).contains(&len));
            assert!((pat as usize) < (1usize << len));
            kraft += 1u32 << (MAX_CODE_BITS as usize - len as usize);
        }
        assert_eq!(kraft, LUT_SIZE as u32, "prefix code must be complete (Kraft sum == 1)");

        // Every LUT slot must be populated with a valid symbol and length.
        for &entry in &DECODE_LUT {
            let len = (entry & 0x0F) as usize;
            let sym = (entry >> 4) as usize;
            assert!((1..=MAX_CODE_BITS as usize).contains(&len));
            assert!(sym <= EOF_SYMBOL as usize);
        }
    }

    #[test]
    fn roundtrip_all_256_symbols_and_long_zero_runs() {
        let mut input = Vec::new();
        for b in 0u8..=255 {
            input.push(b);
        }
        // Long zero run spanning multiple 64-bit refill words to exercise trailing_ones fast path.
        input.extend(std::iter::repeat_n(0u8, 300));
        // Alternating zeros and non-zeros.
        for b in (0u8..=255).rev() {
            input.push(0);
            input.push(b);
            input.push(0);
            input.push(0);
        }

        let mut enc = BitEncoder::new(Vec::new());
        enc.write_bytes(&input);
        let compressed = enc.finish_with_eof();

        let mut dec = BitDecoder::new(&compressed, 0);
        let mut out = vec![0u8; input.len()];
        assert_eq!(dec.read_bytes(&mut out), DecodeStatus::Ok);
        assert_eq!(out, input);

        // Next read must hit EndMarker with 0 written.
        let mut extra = [0u8; 4];
        assert_eq!(
            dec.read_bytes(&mut extra),
            DecodeStatus::EndMarker { written: 0 }
        );
    }

    #[test]
    fn apply_delta_wrapping_add_and_zero_fast_path() {
        let mut state = [0u8; 64];
        for (i, b) in state.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(17);
        }
        let mut deltas = [0u8; 64];
        deltas[0] = 0xFF;
        deltas[15] = 0x01;
        deltas[63] = 0x80;

        let mut expected = state;
        for i in 0..64 {
            expected[i] = expected[i].wrapping_add(deltas[i]);
        }

        let mut enc = BitEncoder::new(Vec::new());
        enc.write_bytes(&deltas);
        let compressed = enc.finish_with_eof();

        let mut dec = BitDecoder::new(&compressed, 0);
        assert_eq!(dec.apply_delta_into(&mut state), DecodeStatus::Ok);
        assert_eq!(state, expected);
    }
}
