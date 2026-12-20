//! Error types, decoding options, and tail-recovery diagnostics.

use std::fmt;

/// Policy controlling how truncated or unterminated file tails are handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TailPolicy {
    /// Return a structured error if the stream lacks a valid end marker,
    /// contains an invalid prefix code, or ends mid-record.
    Strict,
    /// Emit all complete records up to the truncation boundary and report
    /// exact diagnostics in [`TailRecovery`].
    #[default]
    Lenient,
}

/// Configuration options controlling decoder error handling and resource limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodeOptions {
    /// Policy for handling truncated or unterminated tails.
    pub tail_policy: TailPolicy,
    /// Maximum number of distinct `(arbitration_id, bus)` delta-state entries
    /// retained simultaneously. Bounds memory on adversarial inputs.
    pub max_payload_states: usize,
    /// Maximum allowed byte length of any single decoded record payload.
    pub max_record_len: usize,
}

impl Default for DecodeOptions {
    fn default() -> Self {
        Self {
            tail_policy: TailPolicy::Lenient,
            max_payload_states: 65_536,
            max_record_len: 65_536,
        }
    }
}

/// Exact location and cause of a discarded incomplete or unterminated tail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TailRecovery {
    /// Decoded byte offset at the end of the last complete record.
    pub decoded_offset: usize,
    /// Compressed byte offset in the input slice at the end of the last complete record.
    pub compressed_byte_offset: usize,
    /// Bit offset (`0..8`, LSB-first) within `compressed_byte_offset` at the end of
    /// the last complete record.
    pub compressed_bit_offset: u8,
    /// Decoded bytes available in the trailing incomplete record (0 if cut cleanly on
    /// a record boundary without a stream terminator).
    pub available_bytes: usize,
    /// Decoded bytes required to complete the trailing record, if known.
    pub needed_bytes: Option<usize>,
    /// True if the compressed stream ended without encountering the stream end marker.
    pub missing_end_marker: bool,
    /// Number of trailing unconsumed partial-symbol bits remaining at EOF (`0..11`).
    pub partial_symbol_bits: u8,
}

/// Structured error returned by `.hoot` parsing and decoding operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HootError {
    /// Input slice is shorter than the fixed file header.
    TruncatedHeader { available: usize, needed: usize },
    /// Header format or compliancy version is not supported by this decoder.
    UnsupportedVersion { compliancy: u8, format: u8 },
    /// Encountered a bit pattern that does not match any valid prefix code.
    InvalidPrefixCode { byte_offset: usize, bit_offset: u8 },
    /// Input ended before the stream terminator symbol in [`TailPolicy::Strict`] mode.
    MissingEndMarker { byte_offset: usize, bit_offset: u8 },
    /// Input ended mid-record in [`TailPolicy::Strict`] mode.
    TruncatedRecord {
        decoded_offset: usize,
        available: usize,
        needed: usize,
    },
    /// A single record's payload length exceeded [`DecodeOptions::max_record_len`].
    RecordTooLarge {
        decoded_offset: usize,
        len: usize,
        max: usize,
    },
    /// Distinct delta-state keys exceeded [`DecodeOptions::max_payload_states`].
    PayloadStateLimitExceeded { limit: usize },
    /// Decoded raw timestamp could not be represented in `i64` microseconds.
    TimestampOverflow { raw_timestamp: u64 },
    /// Custom signal definition or payload failed structural or UTF-8 validation.
    MalformedCustomPayload {
        signal_id: u32,
        reason: &'static str,
    },
}

impl fmt::Display for HootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TruncatedHeader { available, needed } => write!(
                f,
                "truncated hoot header: got {available} bytes, need {needed}"
            ),
            Self::UnsupportedVersion { compliancy, format } => write!(
                f,
                "unsupported hoot version: compliancy=0x{compliancy:02x}, format=0x{format:02x}"
            ),
            Self::InvalidPrefixCode {
                byte_offset,
                bit_offset,
            } => write!(
                f,
                "invalid entropy prefix code at byte {byte_offset}, bit {bit_offset}"
            ),
            Self::MissingEndMarker {
                byte_offset,
                bit_offset,
            } => write!(
                f,
                "missing stream end marker at byte {byte_offset}, bit {bit_offset}"
            ),
            Self::TruncatedRecord {
                decoded_offset,
                available,
                needed,
            } => write!(
                f,
                "truncated record at decoded offset {decoded_offset}: got {available} bytes, need {needed}"
            ),
            Self::RecordTooLarge {
                decoded_offset,
                len,
                max,
            } => write!(
                f,
                "record length {len} at decoded offset {decoded_offset} exceeds max {max}"
            ),
            Self::PayloadStateLimitExceeded { limit } => {
                write!(f, "payload delta-state table exceeded limit of {limit} entries")
            }
            Self::TimestampOverflow { raw_timestamp } => {
                write!(f, "raw timestamp {raw_timestamp} overflows i64 microseconds")
            }
            Self::MalformedCustomPayload { signal_id, reason } => {
                write!(f, "malformed custom payload for signal {signal_id}: {reason}")
            }
        }
    }
}

impl std::error::Error for HootError {}
