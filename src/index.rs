//! Decompress-once lazy columnar index (`HootIndex`, `HootColumn`, `ColumnData`).
//!
//! Hardware frame payloads are kept packed contiguously in shared `Arc<[u8]>` buffers while
//! timestamps, sequences, and byte-end offsets are shared via `Arc<[i64]>`, `Arc<[u64]>`,
//! and `Arc<[usize]>` across every field extracted from the same frame.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::catalog::FieldSpec;
use crate::header::HootHeader;
use crate::types::{ScanSummary, SignalSource, SignalType};

/// Materialized columnar sample data returned by [`HootColumn::decode`].
#[derive(Debug, Clone, PartialEq)]
pub enum ColumnData {
    Float64(Vec<f64>),
    Float32(Vec<f32>),
    Int64(Vec<i64>),
    Boolean(Vec<bool>),
    /// Compact dictionary-encoded enum column (`dictionary[codes[i] as usize]` gives `&'static str`).
    Enum {
        codes: Vec<u8>,
        dictionary: &'static [&'static str],
    },
    /// Flat UTF-8 buffer with `len + 1` byte offsets.
    Strings {
        bytes: Vec<u8>,
        offsets: Vec<usize>,
    },
    /// Flat packed boolean arrays (`0` = false, non-zero = true) with `len + 1` element offsets.
    BooleanArrays {
        values: Vec<u8>,
        offsets: Vec<usize>,
    },
    /// Flat `i64` arrays with `len + 1` element offsets.
    Int64Arrays {
        values: Vec<i64>,
        offsets: Vec<usize>,
    },
    /// Flat `f32` arrays with `len + 1` element offsets.
    Float32Arrays {
        values: Vec<f32>,
        offsets: Vec<usize>,
    },
    /// Flat `f64` arrays with `len + 1` element offsets.
    Float64Arrays {
        values: Vec<f64>,
        offsets: Vec<usize>,
    },
    /// Flat UTF-8 buffer with per-string byte offsets (`str_offsets`) and per-row string-index
    /// offsets (`row_offsets`, length `len + 1`).
    StringArrays {
        bytes: Vec<u8>,
        str_offsets: Vec<usize>,
        row_offsets: Vec<usize>,
    },
    /// Flat packed binary WPILib structs with `len + 1` byte offsets.
    Structs {
        bytes: Vec<u8>,
        offsets: Vec<usize>,
    },
}

impl ColumnData {
    /// Number of samples in this column.
    pub fn len(&self) -> usize {
        match self {
            Self::Float64(v) => v.len(),
            Self::Float32(v) => v.len(),
            Self::Int64(v) => v.len(),
            Self::Boolean(v) => v.len(),
            Self::Enum { codes, .. } => codes.len(),
            Self::Strings { offsets, .. }
            | Self::BooleanArrays { offsets, .. }
            | Self::Int64Arrays { offsets, .. }
            | Self::Float32Arrays { offsets, .. }
            | Self::Float64Arrays { offsets, .. }
            | Self::Structs { offsets, .. } => offsets.len().saturating_sub(1),
            Self::StringArrays { row_offsets, .. } => row_offsets.len().saturating_sub(1),
        }
    }

    /// True if this column contains zero samples.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Borrow string sample `i` if this is [`ColumnData::Strings`] or [`ColumnData::Enum`].
    pub fn get_str(&self, i: usize) -> Option<&str> {
        match self {
            Self::Strings { bytes, offsets } => {
                let start = *offsets.get(i)?;
                let end = *offsets.get(i + 1)?;
                std::str::from_utf8(bytes.get(start..end)?).ok()
            }
            Self::Enum { codes, dictionary } => {
                let code = *codes.get(i)? as usize;
                dictionary.get(code).copied()
            }
            _ => None,
        }
    }

    /// Iterate over all string samples if this is [`ColumnData::Strings`] or [`ColumnData::Enum`].
    pub fn iter_strs(&self) -> Option<impl Iterator<Item = &str> + '_> {
        let len = match self {
            Self::Strings { .. } | Self::Enum { .. } => self.len(),
            _ => return None,
        };
        Some((0..len).map(move |i| self.get_str(i).unwrap_or("")))
    }
}

/// Internal backing representation of a lazy [`HootColumn`].
#[derive(Debug)]
pub(crate) enum ColumnBacking {
    /// Hardware frame bitfield decoded lazily from a shared packed payload buffer.
    DeviceField {
        payloads: Arc<[u8]>,
        stride: usize,
        field: &'static FieldSpec,
    },
    /// Synthetic per-device `Timestamp` signal derived directly from shared timestamps.
    DeviceTimestamp,
    /// Pre-materialized scalar/flat column (e.g., `ResetCount` or custom signals).
    Materialized(ColumnData),
}

/// Lazy, thread-safe (`Send + Sync`) telemetry column inside a [`HootIndex`].
#[derive(Debug)]
pub struct HootColumn {
    pub(crate) name: String,
    pub(crate) ty: SignalType,
    pub(crate) unit: Option<String>,
    pub(crate) source: SignalSource,
    pub(crate) bus: Option<String>,
    pub(crate) timestamps: Arc<[i64]>,
    pub(crate) sequences: Arc<[u64]>,
    pub(crate) byte_ends: Arc<[usize]>,
    pub(crate) backing: ColumnBacking,
}

impl HootColumn {
    /// Canonical signal name (e.g., `"Phoenix6/TalonFX-10/Position"` or `"RobotMode"`).
    #[inline]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Semantic signal type.
    #[inline]
    pub fn ty(&self) -> &SignalType {
        &self.ty
    }

    /// Optional unit string (e.g., `"V"`, `"A"`, `"rotations"`).
    #[inline]
    pub fn unit(&self) -> Option<&str> {
        self.unit.as_deref()
    }

    /// Origin of this column (custom or hardware device).
    #[inline]
    pub fn source(&self) -> SignalSource {
        self.source
    }

    /// Optional bus name associated with this column.
    #[inline]
    pub fn bus(&self) -> Option<&str> {
        self.bus.as_deref()
    }

    /// Number of samples in this column.
    #[inline]
    pub fn len(&self) -> usize {
        self.timestamps.len()
    }

    /// True if this column contains zero samples.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.timestamps.is_empty()
    }

    /// Sample timestamps in microseconds.
    #[inline]
    pub fn timestamps(&self) -> &[i64] {
        &self.timestamps
    }

    /// Shared `Arc<[i64]>` timestamp buffer (enables `Arc::ptr_eq` deduplication across
    /// columns originating from the same physical hardware frame).
    #[inline]
    pub fn timestamps_arc(&self) -> &Arc<[i64]> {
        &self.timestamps
    }

    /// Monotonic frame sequence numbers for exact file-order merging across columns.
    #[inline]
    pub fn sequences(&self) -> &[u64] {
        &self.sequences
    }

    /// Shared `Arc<[u64]>` sequence buffer.
    #[inline]
    pub fn sequences_arc(&self) -> &Arc<[u64]> {
        &self.sequences
    }

    /// Decoded stream byte-end offsets for each sample.
    #[inline]
    pub fn byte_ends(&self) -> &[usize] {
        &self.byte_ends
    }

    /// Shared `Arc<[usize]>` byte-end buffer.
    #[inline]
    pub fn byte_ends_arc(&self) -> &Arc<[usize]> {
        &self.byte_ends
    }

    /// Decode this column's values on demand. Safe to invoke concurrently from multiple
    /// threads on different columns of the same [`HootIndex`].
    pub fn decode(&self) -> ColumnData {
        match &self.backing {
            ColumnBacking::DeviceField {
                payloads,
                stride,
                field,
            } => {
                let n = self.timestamps.len();
                if field.is_boolean() {
                    let mut values = Vec::with_capacity(n);
                    for chunk in payloads.chunks_exact(*stride) {
                        values.push(field.decode_bool(chunk));
                    }
                    ColumnData::Boolean(values)
                } else if let Some(dict) = field.enum_dict() {
                    let mut codes = Vec::with_capacity(n);
                    for chunk in payloads.chunks_exact(*stride) {
                        codes.push(field.decode_enum(chunk).0);
                    }
                    ColumnData::Enum {
                        codes,
                        dictionary: dict,
                    }
                } else {
                    let mut values = Vec::with_capacity(n);
                    for chunk in payloads.chunks_exact(*stride) {
                        values.push(field.decode_f64(chunk));
                    }
                    ColumnData::Float64(values)
                }
            }
            ColumnBacking::DeviceTimestamp => {
                let mut values = Vec::with_capacity(self.timestamps.len());
                for &ts in self.timestamps.iter() {
                    values.push((ts as f64) * 1e-6);
                }
                ColumnData::Float64(values)
            }
            ColumnBacking::Materialized(data) => data.clone(),
        }
    }
}

/// Decompress-once, lazy columnar index of an entire `.hoot` log (`Send + Sync`).
#[derive(Debug)]
pub struct HootIndex {
    pub(crate) header: HootHeader,
    pub(crate) columns: Vec<HootColumn>,
    pub(crate) schemas: BTreeMap<String, String>,
    pub(crate) summary: ScanSummary,
}

impl HootIndex {
    /// Parsed `.hoot` file header.
    #[inline]
    pub fn header(&self) -> &HootHeader {
        &self.header
    }

    /// All decoded columns in declaration order. Multiple columns may share a `name`
    /// if a signal spans multiple frame layouts or changes type/unit; callers can merge
    /// them in exact file order using [`HootColumn::sequences`] or [`HootColumn::byte_ends`].
    #[inline]
    pub fn columns(&self) -> &[HootColumn] {
        &self.columns
    }

    /// WPILib struct schema declarations (`schema_name -> raw UTF-8 spec string`).
    #[inline]
    pub fn schemas(&self) -> &BTreeMap<String, String> {
        &self.schemas
    }

    /// Scan summary and tail-recovery diagnostics from the indexing pass.
    #[inline]
    pub fn summary(&self) -> &ScanSummary {
        &self.summary
    }
}

// Compile-time guarantee that `HootIndex` and `HootColumn` are `Send + Sync`.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<HootIndex>();
    assert_send_sync::<HootColumn>();
};
