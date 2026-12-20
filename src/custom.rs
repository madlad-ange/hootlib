//! Empirically verified custom/system signal channel decoding (`0xe0` / `0xe1`).
//!
//! Verified wire layout from paired telemetry logs:
//! - `arb_id >> 24 == 0xe1`: custom signal name definition (timestamp 0).
//! - `arb_id >> 24 == 0xe0`: custom signal value sample.
//! - `(arb_id >> 20) & 0x0f`: verified type nibble (`0x0` = Boolean, `0x1` = UTF-8 String).
//! - `(arb_id >> 12) & 0x3f`: exact unpadded payload length (`0..=63`).
//! - `arb_id & 0x0fff`: 12-bit custom signal channel ID.
//!
//! Unverified custom type nibbles or channel flags are not guessed; callers report them
//! via [`crate::UnsupportedFrameSummary`].

use crate::types::SignalType;

/// Parsed header of a verified custom signal record (`0xe0` / `0xe1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CustomHeader {
    pub kind: CustomKind,
    pub ty: CustomType,
    pub exact_len: usize,
    pub channel_id: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CustomKind {
    /// `0xe1`: defines the signal name for `channel_id`.
    NameDef,
    /// `0xe0`: emits a value sample for `channel_id`.
    Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CustomType {
    Boolean,
    String,
}

impl CustomType {
    #[inline]
    pub(crate) fn to_signal_type(self) -> SignalType {
        match self {
            Self::Boolean => SignalType::Boolean,
            Self::String => SignalType::String,
        }
    }
}

/// Attempt to classify a record's arbitration ID as a verified custom signal record.
/// Returns `None` for non-custom frames and for unverified custom type nibbles so they
/// can be reported cleanly via [`crate::UnsupportedFrameSummary`].
#[inline]
pub(crate) fn parse_custom_header(arb_id: u32, payload_len: usize) -> Option<CustomHeader> {
    let top = (arb_id >> 24) as u8;
    let kind = match top {
        0xe0 => CustomKind::Value,
        0xe1 => CustomKind::NameDef,
        _ => return None,
    };
    // Empirically bit 18 (`0x0004_0000`) is set on standard custom records.
    if (arb_id & 0x0004_0000) == 0 {
        return None;
    }
    let type_nibble = ((arb_id >> 20) & 0x0F) as u8;
    let ty = match type_nibble {
        0x0 => CustomType::Boolean,
        0x1 => CustomType::String,
        _ => return None,
    };
    let exact_len = ((arb_id >> 12) & 0x3F) as usize;
    if exact_len > payload_len {
        return None;
    }
    let channel_id = (arb_id & 0x0FFF) as u16;
    Some(CustomHeader {
        kind,
        ty,
        exact_len,
        channel_id,
    })
}
