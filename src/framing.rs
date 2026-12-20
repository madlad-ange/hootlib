//! Low-level physical record framing, additive delta state, `RawFrameIter`, and `canonicalize_tail`.

use crate::codec::{BitDecoder, DecodeStatus, append_eof_marker};
use crate::error::{DecodeOptions, HootError, TailPolicy, TailRecovery};
use crate::hash::FastMap;
use crate::header::{HOOT_HEADER_LEN, HootHeader};

/// Fixed byte length of every decompressed record header (`arb_id: u32`, `ts: u40`, `dlc_bus: u8`).
pub const RECORD_HEADER_LEN: usize = 10;

/// Maximum payload length of a standard CAN / CAN-FD DLC frame (64 bytes).
pub const MAX_CANFD_LEN: usize = 64;

/// Convert a 4-bit ISO 11898-1 CAN-FD DLC nibble (`0..=15`) to payload byte length.
#[inline]
pub const fn dlc_to_len(dlc: u8) -> usize {
    const TABLE: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64];
    TABLE[(dlc & 0x0F) as usize] as usize
}

/// Convert a payload length (`0..=64`) to its CAN-FD DLC nibble (`0..=15`), rounding up
/// to the next valid CAN-FD length if needed.
#[cfg(test)]
#[allow(dead_code)]
pub(crate) const fn len_to_dlc(len: usize) -> u8 {
    match len {
        0..=8 => len as u8,
        9..=12 => 9,
        13..=16 => 10,
        17..=20 => 11,
        21..=24 => 12,
        25..=32 => 13,
        33..=48 => 14,
        _ => 15,
    }
}

/// Decoded 10-byte record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RecordHeader {
    pub arb_id: u32,
    pub raw_timestamp_us: u64,
    pub bus_index: u8,
    pub payload_len: usize,
}

impl RecordHeader {
    #[inline]
    pub(crate) fn from_bytes(h: &[u8; RECORD_HEADER_LEN]) -> Self {
        let arb_id = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
        let raw_timestamp_us = (h[4] as u64)
            | ((h[5] as u64) << 8)
            | ((h[6] as u64) << 16)
            | ((h[7] as u64) << 24)
            | ((h[8] as u64) << 32);
        let dlc_bus = h[9];
        let payload_len = dlc_to_len(dlc_bus >> 4);
        let bus_index = dlc_bus & 0x0F;
        Self {
            arb_id,
            raw_timestamp_us,
            bus_index,
            payload_len,
        }
    }

    /// Convert raw 40-bit timestamp to WPILOG-compatible microsecond timestamp
    /// (empirically `raw_ts + 1` for non-zero timestamps, `0` for metadata records).
    #[inline]
    pub(crate) fn timestamp_us(&self) -> Result<i64, HootError> {
        if self.raw_timestamp_us == 0 {
            return Ok(0);
        }
        let shifted = self
            .raw_timestamp_us
            .checked_add(1)
            .ok_or(HootError::TimestampOverflow {
                raw_timestamp: self.raw_timestamp_us,
            })?;
        i64::try_from(shifted).map_err(|_| HootError::TimestampOverflow {
            raw_timestamp: self.raw_timestamp_us,
        })
    }
}

/// Fixed-capacity inline payload storage (zero heap allocation per frame).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct InlinePayload {
    pub data: [u8; MAX_CANFD_LEN],
    pub len: u8,
}

impl InlinePayload {
    #[inline]
    pub(crate) const fn zeroed(len: usize) -> Self {
        Self {
            data: [0u8; MAX_CANFD_LEN],
            len: len as u8,
        }
    }

    #[inline]
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.data[..self.len as usize]
    }

    #[inline]
    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.data[..self.len as usize]
    }
}

/// Pack `(arb_id, bus_index)` into a compact `u64` key for delta-state hash maps.
#[inline]
pub(crate) const fn delta_key(arb_id: u32, bus_index: u8) -> u64 {
    ((bus_index as u64) << 32) | (arb_id as u64)
}

/// A single raw physical frame yielded by [`RawFrameIter`], after entropy decompression
/// and per-`(arb_id, bus)` additive delta reconstruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFrame {
    arb_id: u32,
    raw_timestamp_us: u64,
    timestamp_us: i64,
    bus_index: u8,
    sequence: u64,
    decoded_offset: usize,
    byte_end: usize,
    payload: InlinePayload,
}

impl RawFrame {
    /// Raw 32-bit arbitration/channel identifier (including top flags/class byte).
    #[inline]
    pub fn arbitration_id(&self) -> u32 {
        self.arb_id
    }

    /// Raw 40-bit timestamp field stored in the `.hoot` record header (microseconds).
    #[inline]
    pub fn raw_timestamp_us(&self) -> u64 {
        self.raw_timestamp_us
    }

    /// Normalized microsecond timestamp (`raw_timestamp_us + 1` when non-zero, `0` otherwise).
    #[inline]
    pub fn timestamp_us(&self) -> i64 {
        self.timestamp_us
    }

    /// 4-bit bus/network index from the record header.
    #[inline]
    pub fn bus_index(&self) -> u8 {
        self.bus_index
    }

    /// 0-based monotonically increasing frame sequence number.
    #[inline]
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Decoded byte offset of the start of this record.
    #[inline]
    pub fn decoded_offset(&self) -> usize {
        self.decoded_offset
    }

    /// Decoded byte offset immediately after the end of this record.
    #[inline]
    pub fn byte_end(&self) -> usize {
        self.byte_end
    }

    /// Reconstructed payload bytes after additive delta decoding.
    #[inline]
    pub fn payload(&self) -> &[u8] {
        self.payload.as_slice()
    }
}

/// Streaming low-level iterator over decoded physical frames (no device catalog applied).
pub struct RawFrameIter<'a> {
    dec: BitDecoder<'a>,
    options: DecodeOptions,
    states: FastMap<u64, InlinePayload>,
    decoded_offset: usize,
    sequence: u64,
    done: bool,
    saw_end_marker: bool,
    tail_recovery: Option<TailRecovery>,
}

impl<'a> RawFrameIter<'a> {
    pub(crate) fn new(bytes: &'a [u8], options: DecodeOptions) -> Self {
        let body = if bytes.len() >= HOOT_HEADER_LEN {
            &bytes[HOOT_HEADER_LEN..]
        } else {
            &[]
        };
        Self {
            dec: BitDecoder::new(body, HOOT_HEADER_LEN),
            options,
            states: FastMap::default(),
            decoded_offset: 0,
            sequence: 0,
            done: false,
            saw_end_marker: false,
            tail_recovery: None,
        }
    }

    /// True if the stream terminated cleanly with the explicit stream end marker.
    #[inline]
    pub fn saw_end_marker(&self) -> bool {
        self.saw_end_marker
    }

    /// Tail recovery diagnostics if the stream ended with a truncated record or missing
    /// end marker under [`TailPolicy::Lenient`].
    #[inline]
    pub fn tail_recovery(&self) -> Option<TailRecovery> {
        self.tail_recovery
    }
}

impl Iterator for RawFrameIter<'_> {
    type Item = Result<RawFrame, HootError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        let record_start_decoded = self.decoded_offset;
        let (record_start_byte, record_start_bit) = self.dec.compressed_pos();

        let mut hdr_buf = [0u8; RECORD_HEADER_LEN];
        match self.dec.read_bytes(&mut hdr_buf) {
            DecodeStatus::Ok => {}
            DecodeStatus::EndMarker { written: 0 } => {
                self.done = true;
                self.saw_end_marker = true;
                return None;
            }
            DecodeStatus::EndMarker { written } => {
                self.done = true;
                self.saw_end_marker = true;
                let rec = TailRecovery {
                    decoded_offset: record_start_decoded,
                    compressed_byte_offset: record_start_byte,
                    compressed_bit_offset: record_start_bit,
                    available_bytes: written,
                    needed_bytes: Some(RECORD_HEADER_LEN),
                    missing_end_marker: false,
                    partial_symbol_bits: 0,
                };
                self.tail_recovery = Some(rec);
                return match self.options.tail_policy {
                    TailPolicy::Strict => Some(Err(HootError::TruncatedRecord {
                        decoded_offset: record_start_decoded,
                        available: written,
                        needed: RECORD_HEADER_LEN,
                    })),
                    TailPolicy::Lenient => None,
                };
            }
            DecodeStatus::UnexpectedEof {
                written,
                partial_bits,
            } => {
                self.done = true;
                let rec = TailRecovery {
                    decoded_offset: record_start_decoded,
                    compressed_byte_offset: record_start_byte,
                    compressed_bit_offset: record_start_bit,
                    available_bytes: written,
                    needed_bytes: if written > 0 {
                        Some(RECORD_HEADER_LEN)
                    } else {
                        None
                    },
                    missing_end_marker: true,
                    partial_symbol_bits: partial_bits,
                };
                self.tail_recovery = Some(rec);
                return match self.options.tail_policy {
                    TailPolicy::Strict => {
                        if written > 0 {
                            Some(Err(HootError::TruncatedRecord {
                                decoded_offset: record_start_decoded,
                                available: written,
                                needed: RECORD_HEADER_LEN,
                            }))
                        } else {
                            Some(Err(HootError::MissingEndMarker {
                                byte_offset: record_start_byte,
                                bit_offset: record_start_bit,
                            }))
                        }
                    }
                    TailPolicy::Lenient => None,
                };
            }
        }

        let hdr = RecordHeader::from_bytes(&hdr_buf);
        if hdr.payload_len > self.options.max_record_len {
            self.done = true;
            return Some(Err(HootError::RecordTooLarge {
                decoded_offset: record_start_decoded,
                len: hdr.payload_len,
                max: self.options.max_record_len,
            }));
        }

        let ts = match hdr.timestamp_us() {
            Ok(t) => t,
            Err(e) => {
                self.done = true;
                return Some(Err(e));
            }
        };

        let key = delta_key(hdr.arb_id, hdr.bus_index);
        if !self.states.contains_key(&key) {
            if self.states.len() >= self.options.max_payload_states {
                self.done = true;
                return Some(Err(HootError::PayloadStateLimitExceeded {
                    limit: self.options.max_payload_states,
                }));
            }
            self.states.insert(key, InlinePayload::zeroed(hdr.payload_len));
        }

        // Snapshot previous state length in case the record truncates mid-payload.
        let mut next_pay = *self
            .states
            .get(&key)
            .expect("inserted immediately above");
        next_pay.len = hdr.payload_len as u8;

        match self.dec.apply_delta_into(next_pay.as_mut_slice()) {
            DecodeStatus::Ok => {
                if let Some(slot) = self.states.get_mut(&key) {
                    *slot = next_pay;
                }
                let byte_end = record_start_decoded + RECORD_HEADER_LEN + hdr.payload_len;
                let seq = self.sequence;
                self.decoded_offset = byte_end;
                self.sequence = self.sequence.wrapping_add(1);
                Some(Ok(RawFrame {
                    arb_id: hdr.arb_id,
                    raw_timestamp_us: hdr.raw_timestamp_us,
                    timestamp_us: ts,
                    bus_index: hdr.bus_index,
                    sequence: seq,
                    decoded_offset: record_start_decoded,
                    byte_end,
                    payload: next_pay,
                }))
            }
            DecodeStatus::EndMarker { written } => {
                self.done = true;
                self.saw_end_marker = true;
                let total_avail = RECORD_HEADER_LEN + written;
                let total_need = RECORD_HEADER_LEN + hdr.payload_len;
                let rec = TailRecovery {
                    decoded_offset: record_start_decoded,
                    compressed_byte_offset: record_start_byte,
                    compressed_bit_offset: record_start_bit,
                    available_bytes: total_avail,
                    needed_bytes: Some(total_need),
                    missing_end_marker: false,
                    partial_symbol_bits: 0,
                };
                self.tail_recovery = Some(rec);
                match self.options.tail_policy {
                    TailPolicy::Strict => Some(Err(HootError::TruncatedRecord {
                        decoded_offset: record_start_decoded,
                        available: total_avail,
                        needed: total_need,
                    })),
                    TailPolicy::Lenient => None,
                }
            }
            DecodeStatus::UnexpectedEof {
                written,
                partial_bits,
            } => {
                self.done = true;
                let total_avail = RECORD_HEADER_LEN + written;
                let total_need = RECORD_HEADER_LEN + hdr.payload_len;
                let rec = TailRecovery {
                    decoded_offset: record_start_decoded,
                    compressed_byte_offset: record_start_byte,
                    compressed_bit_offset: record_start_bit,
                    available_bytes: total_avail,
                    needed_bytes: Some(total_need),
                    missing_end_marker: true,
                    partial_symbol_bits: partial_bits,
                };
                self.tail_recovery = Some(rec);
                match self.options.tail_policy {
                    TailPolicy::Strict => Some(Err(HootError::TruncatedRecord {
                        decoded_offset: record_start_decoded,
                        available: total_avail,
                        needed: total_need,
                    })),
                    TailPolicy::Lenient => None,
                }
            }
        }
    }
}

/// Produce a strictly valid copy of `bytes` ending cleanly after the last complete
/// record with a valid stream terminator, without modifying the input slice.
///
/// If the input already ends cleanly with a valid stream terminator on a record boundary,
/// returns a valid copy and `None`. Otherwise returns the repaired bytes alongside the
/// exact [`TailRecovery`] describing what was discarded.
pub fn canonicalize_tail(bytes: &[u8]) -> Result<(Vec<u8>, Option<TailRecovery>), HootError> {
    let _header = HootHeader::parse(bytes)?;
    let mut dec = BitDecoder::new(&bytes[HOOT_HEADER_LEN..], HOOT_HEADER_LEN);
    let mut decoded_offset = 0usize;

    loop {
        let (rec_byte, rec_bit) = dec.compressed_pos();
        let mut hdr_buf = [0u8; RECORD_HEADER_LEN];
        match dec.read_bytes(&mut hdr_buf) {
            DecodeStatus::Ok => {}
            DecodeStatus::EndMarker { written: 0 } => {
                let (eof_byte, eof_bit) = dec.compressed_pos();
                let clean_len = if eof_bit == 0 { eof_byte } else { eof_byte + 1 };
                let mut out = bytes[..clean_len].to_vec();
                if eof_bit != 0 {
                    let mask = (1u8 << eof_bit) - 1;
                    out[eof_byte] &= mask;
                }
                return Ok((out, None));
            }
            DecodeStatus::EndMarker { written } => {
                let recovery = TailRecovery {
                    decoded_offset,
                    compressed_byte_offset: rec_byte,
                    compressed_bit_offset: rec_bit,
                    available_bytes: written,
                    needed_bytes: Some(RECORD_HEADER_LEN),
                    missing_end_marker: false,
                    partial_symbol_bits: 0,
                };
                let mut out = bytes[..bytes.len().min(rec_byte + 1)].to_vec();
                append_eof_marker(&mut out, rec_byte, rec_bit);
                return Ok((out, Some(recovery)));
            }
            DecodeStatus::UnexpectedEof {
                written,
                partial_bits,
            } => {
                let recovery = TailRecovery {
                    decoded_offset,
                    compressed_byte_offset: rec_byte,
                    compressed_bit_offset: rec_bit,
                    available_bytes: written,
                    needed_bytes: if written > 0 {
                        Some(RECORD_HEADER_LEN)
                    } else {
                        None
                    },
                    missing_end_marker: true,
                    partial_symbol_bits: partial_bits,
                };
                let mut out = bytes[..bytes.len().min(rec_byte + 1)].to_vec();
                append_eof_marker(&mut out, rec_byte, rec_bit);
                return Ok((out, Some(recovery)));
            }
        }

        let hdr = RecordHeader::from_bytes(&hdr_buf);
        match dec.skip_bytes(hdr.payload_len) {
            DecodeStatus::Ok => {
                decoded_offset += RECORD_HEADER_LEN + hdr.payload_len;
            }
            DecodeStatus::EndMarker { written } => {
                let recovery = TailRecovery {
                    decoded_offset,
                    compressed_byte_offset: rec_byte,
                    compressed_bit_offset: rec_bit,
                    available_bytes: RECORD_HEADER_LEN + written,
                    needed_bytes: Some(RECORD_HEADER_LEN + hdr.payload_len),
                    missing_end_marker: false,
                    partial_symbol_bits: 0,
                };
                let mut out = bytes[..bytes.len().min(rec_byte + 1)].to_vec();
                append_eof_marker(&mut out, rec_byte, rec_bit);
                return Ok((out, Some(recovery)));
            }
            DecodeStatus::UnexpectedEof {
                written,
                partial_bits,
            } => {
                let recovery = TailRecovery {
                    decoded_offset,
                    compressed_byte_offset: rec_byte,
                    compressed_bit_offset: rec_bit,
                    available_bytes: RECORD_HEADER_LEN + written,
                    needed_bytes: Some(RECORD_HEADER_LEN + hdr.payload_len),
                    missing_end_marker: true,
                    partial_symbol_bits: partial_bits,
                };
                let mut out = bytes[..bytes.len().min(rec_byte + 1)].to_vec();
                append_eof_marker(&mut out, rec_byte, rec_bit);
                return Ok((out, Some(recovery)));
            }
        }
    }
}
