//! Signal metadata, zero-allocation borrowed sample values, events, and scan summaries.

use std::borrow::Cow;

use crate::error::TailRecovery;

/// Compact dense identifier assigned to each accepted signal during a streaming scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SignalId(pub u32);

/// Semantic data type of a telemetry signal, compatible with WPILib `.wpilog` types.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SignalType {
    Boolean,
    Int64,
    Float32,
    Float64,
    String,
    BooleanArray,
    Int64Array,
    Float32Array,
    Float64Array,
    StringArray,
    StructSchema,
    /// WPILib binary struct or struct array (inner string is the schema name, e.g.,
    /// `"Pose2d"` or `"SwerveModuleState[]"`).
    Struct(String),
}

impl SignalType {
    /// Return the canonical WPILOG type string for this signal type.
    pub fn wpilog_type(&self) -> Cow<'_, str> {
        match self {
            Self::Boolean => Cow::Borrowed("boolean"),
            Self::Int64 => Cow::Borrowed("int64"),
            Self::Float32 => Cow::Borrowed("float"),
            Self::Float64 => Cow::Borrowed("double"),
            Self::String => Cow::Borrowed("string"),
            Self::BooleanArray => Cow::Borrowed("boolean[]"),
            Self::Int64Array => Cow::Borrowed("int64[]"),
            Self::Float32Array => Cow::Borrowed("float[]"),
            Self::Float64Array => Cow::Borrowed("double[]"),
            Self::StringArray => Cow::Borrowed("string[]"),
            Self::StructSchema => Cow::Borrowed("structschema"),
            Self::Struct(name) => Cow::Owned(format!("struct:{name}")),
        }
    }
}

/// Origin of a decoded telemetry signal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignalSource {
    /// Custom or system-logged signal record (`0xe0`/`0xe1` channel).
    Custom,
    /// Hardware device telemetry decoded from a physical CAN / CAN-FD frame.
    Device {
        device_type: &'static str,
        device_id: u8,
    },
}

/// Static metadata describing a declared signal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignalInfo {
    pub id: SignalId,
    pub name: String,
    pub ty: SignalType,
    pub unit: Option<String>,
    pub source: SignalSource,
    pub bus: Option<String>,
}

/// Zero-copy validated view over a `string[]` sample stored in WPILOG count-prefixed format
/// (`count: u32 LE`, followed by `count` pairs of `len: u32 LE` + UTF-8 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringArrayRef<'a> {
    raw: &'a [u8],
    count: usize,
}

impl<'a> StringArrayRef<'a> {
    /// Validate and construct a `StringArrayRef` from standard WPILOG `string[]` bytes.
    pub fn from_wpilog_bytes(raw: &'a [u8]) -> Option<Self> {
        if raw.len() < 4 {
            return None;
        }
        let count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        let mut pos = 4usize;
        for _ in 0..count {
            if pos + 4 > raw.len() {
                return None;
            }
            let len = u32::from_le_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]])
                as usize;
            pos += 4;
            let end = pos.checked_add(len)?;
            if end > raw.len() {
                return None;
            }
            if std::str::from_utf8(&raw[pos..end]).is_err() {
                return None;
            }
            pos = end;
        }
        if pos != raw.len() {
            return None;
        }
        Some(Self { raw, count })
    }

    /// Number of strings in this array.
    #[inline]
    pub fn len(&self) -> usize {
        self.count
    }

    /// True if this array contains zero strings.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Zero-copy iterator over the UTF-8 string elements.
    pub fn iter(&self) -> impl Iterator<Item = &'a str> + 'a {
        StringArrayIter {
            raw: self.raw,
            pos: 4,
            remaining: self.count,
        }
    }

    /// Write standard WPILOG count-prefixed `string[]` bytes into `out`.
    pub fn write_wpilog(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.raw);
    }
}

struct StringArrayIter<'a> {
    raw: &'a [u8],
    pos: usize,
    remaining: usize,
}

impl<'a> Iterator for StringArrayIter<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 || self.pos + 4 > self.raw.len() {
            return None;
        }
        let len = u32::from_le_bytes([
            self.raw[self.pos],
            self.raw[self.pos + 1],
            self.raw[self.pos + 2],
            self.raw[self.pos + 3],
        ]) as usize;
        self.pos += 4;
        let end = self.pos.checked_add(len)?;
        let slice = self.raw.get(self.pos..end)?;
        self.pos = end;
        self.remaining -= 1;
        std::str::from_utf8(slice).ok()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for StringArrayIter<'_> {}

/// Borrowed, zero-allocation telemetry sample value yielded during streaming scans.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ValueRef<'a> {
    /// Emitted when `decode_values == false`.
    Omitted,
    Boolean(bool),
    Int64(i64),
    Float32(f32),
    Float64(f64),
    String(&'a str),
    /// Packed boolean array bytes (`0` = false, non-zero = true).
    BooleanArray(&'a [u8]),
    /// Validated packed little-endian `i64` bytes (length is a multiple of 8).
    Int64Array(&'a [u8]),
    /// Validated packed little-endian `f32` bytes (length is a multiple of 4).
    Float32Array(&'a [u8]),
    /// Validated packed little-endian `f64` bytes (length is a multiple of 8).
    Float64Array(&'a [u8]),
    /// Validated zero-copy `string[]` view.
    StringArray(StringArrayRef<'a>),
    /// Raw UTF-8 WPILib struct schema specification string.
    StructSchema(&'a str),
    /// Raw packed binary WPILib struct or struct-array payload.
    Struct(&'a [u8]),
}

impl<'a> ValueRef<'a> {
    /// Zero-copy iterator over `BooleanArray` elements, or `None` for other variants.
    pub fn iter_bool(&self) -> Option<impl Iterator<Item = bool> + 'a> {
        match *self {
            Self::BooleanArray(bytes) => Some(bytes.iter().map(|&b| b != 0)),
            _ => None,
        }
    }

    /// Zero-copy iterator over `Int64Array` elements, or `None` for other variants.
    pub fn iter_i64(&self) -> Option<impl Iterator<Item = i64> + 'a> {
        match *self {
            Self::Int64Array(bytes) => {
                Some(bytes.as_chunks::<8>().0.iter().map(|&c| i64::from_le_bytes(c)))
            }
            _ => None,
        }
    }

    /// Zero-copy iterator over `Float32Array` elements, or `None` for other variants.
    pub fn iter_f32(&self) -> Option<impl Iterator<Item = f32> + 'a> {
        match *self {
            Self::Float32Array(bytes) => {
                Some(bytes.as_chunks::<4>().0.iter().map(|&c| f32::from_le_bytes(c)))
            }
            _ => None,
        }
    }

    /// Zero-copy iterator over `Float64Array` elements, or `None` for other variants.
    pub fn iter_f64(&self) -> Option<impl Iterator<Item = f64> + 'a> {
        match *self {
            Self::Float64Array(bytes) => {
                Some(bytes.as_chunks::<8>().0.iter().map(|&c| f64::from_le_bytes(c)))
            }
            _ => None,
        }
    }
}

/// A single decoded telemetry sample yielded during [`crate::HootReader::scan`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SampleRef<'a> {
    pub signal: SignalId,
    pub timestamp_us: i64,
    pub sequence: u64,
    pub byte_end: usize,
    pub value: ValueRef<'a>,
}

/// Events emitted in file order during [`crate::HootReader::scan`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Event<'a> {
    /// Emitted once per accepted signal before its first [`Event::Sample`].
    Signal(&'a SignalInfo),
    /// Emitted when a WPILib struct schema declaration is encountered.
    Schema { name: &'a str, spec: &'a str },
    /// A decoded sample for a previously declared signal.
    Sample(SampleRef<'a>),
}

/// Diagnostic summary of physical frames not decoded by the active catalog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedFrameSummary {
    /// Bus/network index from the record header low nibble.
    pub bus_index: u8,
    /// Masked arbitration/class identifier (device ID bits cleared for CAN frames,
    /// or type/channel identifier for custom frames).
    pub frame_id: u32,
    /// Top flags/class byte (`arb_id >> 24`).
    pub flags: u8,
    /// Decoded payload byte length.
    pub payload_len: usize,
    /// Total occurrences observed in the scan.
    pub count: u64,
    /// Decoded stream byte offset of the first occurrence.
    pub first_decoded_offset: usize,
}

/// Summary statistics and diagnostics returned by [`crate::HootReader::scan`] and
/// [`crate::HootIndex::summary`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanSummary {
    /// Compressed bytes read from the input slice up to the last complete record
    /// (including header and stream terminator when present; excludes any incomplete tail).
    pub bytes_read: usize,
    /// True if the compressed stream ended cleanly with the explicit end marker.
    pub saw_end_marker: bool,
    /// Present if a truncated record, partial symbol, or missing end marker was
    /// recovered under [`crate::TailPolicy::Lenient`].
    pub tail_recovery: Option<TailRecovery>,
    /// Total complete physical records decoded.
    pub raw_frames: u64,
    /// Minimum non-zero sample timestamp in microseconds.
    pub min_timestamp_us: Option<i64>,
    /// Maximum non-zero sample timestamp in microseconds.
    pub max_timestamp_us: Option<i64>,
    /// Count of frames whose timestamp regressed relative to the immediately preceding frame.
    pub out_of_order_frames: u64,
    /// Largest single timestamp regression in microseconds.
    pub max_regression_us: u64,
    /// Summary of physical frames not decoded by the active catalog.
    pub unsupported_frames: Vec<UnsupportedFrameSummary>,
}
