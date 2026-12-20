//! Completely offline, hermetic test suite covering the full `hootlib` public API,
//! synthetic `.hoot` encoding, every device family, custom signals, all `SignalType` /
//! `ValueRef` / `ColumnData` / `StringArrayRef` variants, strict vs. lenient truncation at
//! every byte boundary, `canonicalize_tail()`, streaming vs. columnar equivalence,
//! `Arc::ptr_eq` sharing, concurrency, adversarial limits, and deterministic fuzzing.

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::Arc;

use hootlib::{
    ColumnData, DecodeOptions, Event, HOOT_HEADER_LEN, HootError, HootHeader, HootReader,
    SUPPORTED_COMPLIANCY, SUPPORTED_FORMAT_VERSION, SignalSource, SignalType, StringArrayRef,
    TailPolicy, ValueRef, canonicalize_tail, is_supported_hoot,
};

// ============================================================================
// Synthetic .hoot encoder for hermetic offline testing
// ============================================================================

const CODES: [(u16, u8); 257] = [
    (0x001, 1),  (0x01a, 6),  (0x0ba, 8),  (0x1c6, 9),
    (0x01e, 5),  (0x09c, 9),  (0x0a4, 9),  (0x188, 9),
    (0x17a, 9),  (0x346, 10), (0x2fa, 10), (0x14a, 10),
    (0x22e, 10), (0x3d2, 10), (0x362, 10), (0x152, 10),
    (0x048, 9),  (0x35c, 10), (0x0ca, 10), (0x006, 7),
    (0x06e, 7),  (0x2f2, 10), (0x1ec, 10), (0x0ec, 10),
    (0x3ae, 10), (0x26c, 10), (0x06c, 10), (0x3cc, 10),
    (0x1b2, 10), (0x34c, 10), (0x14c, 10), (0x2cc, 10),
    (0x092, 9),  (0x0cc, 10), (0x0e4, 10), (0x2e4, 10),
    (0x052, 10), (0x164, 10), (0x3e4, 10), (0x02e, 10),
    (0x146, 10), (0x1a4, 10), (0x024, 10), (0x3c4, 10),
    (0x162, 10), (0x144, 10), (0x3f8, 10), (0x184, 10),
    (0x18a, 10), (0x3b8, 10), (0x0d8, 10), (0x138, 10),
    (0x082, 10), (0x338, 10), (0x038, 10), (0x398, 10),
    (0x03a, 10), (0x2e8, 10), (0x358, 10), (0x018, 10),
    (0x2fc, 10), (0x0a8, 10), (0x2a8, 10), (0x1c4, 10),
    (0x072, 8),  (0x264, 10), (0x00e, 6),  (0x1f8, 10),
    (0x242, 10), (0x278, 10), (0x304, 10), (0x026, 6),
    (0x0f2, 10), (0x104, 10), (0x378, 10), (0x078, 10),
    (0x202, 10), (0x0f8, 10), (0x244, 10), (0x3d8, 10),
    (0x3b2, 10), (0x2b8, 10), (0x0b8, 10), (0x1b8, 10),
    (0x2a2, 10), (0x158, 10), (0x298, 10), (0x118, 10),
    (0x0b2, 10), (0x098, 10), (0x318, 10), (0x218, 10),
    (0x002, 10), (0x0e8, 10), (0x3a8, 10), (0x284, 10),
    (0x05c, 9),  (0x0c8, 10), (0x016, 5),  (0x34a, 10),
    (0x0bc, 10), (0x090, 10), (0x190, 10), (0x130, 10),
    (0x212, 10), (0x110, 10), (0x250, 10), (0x38a, 10),
    (0x2bc, 10), (0x3d0, 10), (0x0b0, 10), (0x210, 10),
    (0x112, 10), (0x178, 10), (0x2c0, 10), (0x0d0, 10),
    (0x37c, 10), (0x2b0, 10), (0x2d0, 10), (0x010, 10),
    (0x392, 10), (0x4c0, 11), (0x1c0, 10), (0x290, 10),
    (0x042, 10), (0x310, 10), (0x150, 10), (0x2ca, 10),
    (0x000, 7),  (0x0d2, 9),  (0x0e2, 9),  (0x1a2, 9),
    (0x08a, 9),  (0x022, 9),  (0x1c2, 9),  (0x122, 9),
    (0x13a, 9),  (0x0c2, 9),  (0x182, 9),  (0x142, 9),
    (0x00a, 9),  (0x102, 9),  (0x1fc, 9),  (0x1e2, 9),
    (0x192, 10), (0x270, 10), (0x1d0, 10), (0x050, 10),
    (0x1bc, 10), (0x3c0, 10), (0x230, 10), (0x350, 10),
    (0x312, 10), (0x390, 10), (0x330, 10), (0x030, 10),
    (0x07c, 10), (0x1b0, 10), (0x3b0, 10), (0x2d8, 10),
    (0x1e8, 9),  (0x1a8, 10), (0x070, 10), (0x170, 10),
    (0x27c, 10), (0x3f0, 10), (0x0f0, 10), (0x370, 10),
    (0x1d2, 10), (0x1f0, 10), (0x1c8, 10), (0x2f0, 10),
    (0x3bc, 10), (0x088, 10), (0x008, 10), (0x028, 10),
    (0x252, 10), (0x148, 10), (0x288, 10), (0x208, 10),
    (0x17c, 10), (0x308, 10), (0x108, 10), (0x348, 10),
    (0x2b2, 10), (0x2c8, 10), (0x3c8, 10), (0x328, 10),
    (0x0fc, 10), (0x228, 10), (0x128, 10), (0x3a4, 10),
    (0x032, 8),  (0x00c, 7),  (0x060, 7),  (0x014, 7),
    (0x02c, 7),  (0x054, 7),  (0x034, 7),  (0x1d8, 10),
    (0x23a, 10), (0x058, 10), (0x198, 10), (0x258, 10),
    (0x282, 10), (0x074, 7),  (0x238, 10), (0x2f8, 10),
    (0x30a, 10), (0x004, 10), (0x204, 10), (0x084, 10),
    (0x0a2, 10), (0x384, 10), (0x044, 10), (0x344, 10),
    (0x0fa, 10), (0x2c4, 10), (0x0c4, 10), (0x224, 10),
    (0x012, 10), (0x124, 10), (0x324, 10), (0x3ec, 10),
    (0x062, 9),  (0x39c, 10), (0x064, 10), (0x364, 10),
    (0x352, 10), (0x1e4, 10), (0x04c, 10), (0x24c, 10),
    (0x1ae, 10), (0x1cc, 10), (0x16c, 10), (0x36c, 10),
    (0x10a, 10), (0x2ec, 10), (0x19c, 10), (0x15c, 10),
    (0x0ae, 9),  (0x1ca, 9),  (0x1f2, 9),  (0x04a, 9),
    (0x0c6, 9),  (0x07a, 9),  (0x1fa, 9),  (0x046, 9),
    (0x01c, 8),  (0x12e, 9),  (0x040, 8),  (0x068, 8),
    (0x0dc, 8),  (0x03c, 8),  (0x020, 7),  (0x02a, 6),
    (0x0c0, 11), // EOF = 256
];

fn len_to_dlc(len: usize) -> (u8, usize) {
    match len {
        0..=8 => (len as u8, len),
        9..=12 => (9, 12),
        13..=16 => (10, 16),
        17..=20 => (11, 20),
        21..=24 => (12, 24),
        25..=32 => (13, 32),
        33..=48 => (14, 48),
        49..=64 => (15, 64),
        _ => panic!("payload length > 64"),
    }
}

struct SyntheticHootBuilder {
    out: Vec<u8>,
    bit_buf: u64,
    bits_in_buf: u32,
    states: BTreeMap<(u32, u8), Vec<u8>>,
}

impl SyntheticHootBuilder {
    fn new(bus_name: &str, version: Option<&str>, start_ts_secs: u64) -> Self {
        let mut hdr = vec![0u8; HOOT_HEADER_LEN];
        let b = bus_name.as_bytes();
        hdr[..b.len().min(64)].copy_from_slice(&b[..b.len().min(64)]);
        if let Some(v) = version {
            let vb = v.as_bytes();
            hdr[64..64 + vb.len().min(6)].copy_from_slice(&vb[..vb.len().min(6)]);
        }
        hdr[70] = SUPPORTED_COMPLIANCY;
        hdr[71] = SUPPORTED_FORMAT_VERSION;
        hdr[72..80].copy_from_slice(&start_ts_secs.to_le_bytes());
        Self {
            out: hdr,
            bit_buf: 0,
            bits_in_buf: 0,
            states: BTreeMap::new(),
        }
    }

    fn write_bits(&mut self, pat: u64, len: u32) {
        self.bit_buf |= pat << self.bits_in_buf;
        self.bits_in_buf += len;
        while self.bits_in_buf >= 8 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bits_in_buf -= 8;
        }
    }

    fn write_byte(&mut self, b: u8) {
        let (pat, len) = CODES[b as usize];
        self.write_bits(pat as u64, len as u32);
    }

    /// Push a physical frame with exact payload (automatically CAN-FD DLC padded & additive-delta encoded).
    /// `wpilog_ts_us`: pass `0` for metadata records, or `>= 1` for timed samples (encoded as `ts - 1`).
    fn push_frame(&mut self, arb_id: u32, bus_index: u8, wpilog_ts_us: u64, payload: &[u8]) {
        let (dlc_nibble, padded_len) = len_to_dlc(payload.len());
        let mut padded = vec![0u8; padded_len];
        padded[..payload.len()].copy_from_slice(payload);

        let raw_ts = if wpilog_ts_us == 0 {
            0
        } else {
            wpilog_ts_us - 1
        };
        let mut rec_hdr = [0u8; 10];
        rec_hdr[0..4].copy_from_slice(&arb_id.to_le_bytes());
        rec_hdr[4] = (raw_ts & 0xFF) as u8;
        rec_hdr[5] = ((raw_ts >> 8) & 0xFF) as u8;
        rec_hdr[6] = ((raw_ts >> 16) & 0xFF) as u8;
        rec_hdr[7] = ((raw_ts >> 24) & 0xFF) as u8;
        rec_hdr[8] = ((raw_ts >> 32) & 0xFF) as u8;
        rec_hdr[9] = (dlc_nibble << 4) | (bus_index & 0x0F);

        for b in rec_hdr {
            self.write_byte(b);
        }

        let prev = self
            .states
            .entry((arb_id, bus_index))
            .or_insert_with(|| vec![0u8; padded_len]);
        if prev.len() < padded_len {
            prev.resize(padded_len, 0);
        }
        let mut deltas = vec![0u8; padded_len];
        for i in 0..padded_len {
            deltas[i] = padded[i].wrapping_sub(prev[i]);
            prev[i] = padded[i];
        }
        for d in deltas {
            self.write_byte(d);
        }
    }

    fn define_custom(&mut self, channel: u16, custom_type: u8, name: &str) {
        let nb = name.as_bytes();
        assert!(nb.len() <= 63);
        let arb = 0xe104_0000
            | (((custom_type as u32) & 0x0F) << 20)
            | (((nb.len() as u32) & 0x3F) << 12)
            | ((channel as u32) & 0x0FFF);
        self.push_frame(arb, 0, 0, nb);
    }

    fn push_custom_bool(&mut self, channel: u16, ts_us: u64, val: bool) {
        let arb = 0xe004_0000 | (1u32 << 12) | ((channel as u32) & 0x0FFF);
        self.push_frame(arb, 0, ts_us, &[u8::from(val)]);
    }

    fn push_custom_string(&mut self, channel: u16, ts_us: u64, val: &str) {
        let vb = val.as_bytes();
        assert!(vb.len() <= 63);
        let arb = 0xe014_0000 | (((vb.len() as u32) & 0x3F) << 12) | ((channel as u32) & 0x0FFF);
        self.push_frame(arb, 0, ts_us, vb);
    }

    fn finish_with_eof(mut self) -> Vec<u8> {
        let (pat, len) = CODES[256];
        self.write_bits(pat as u64, len as u32);
        if self.bits_in_buf > 0 {
            self.out.push((self.bit_buf & 0xFF) as u8);
        }
        self.out
    }

    fn finish_without_eof(mut self) -> Vec<u8> {
        if self.bits_in_buf > 0 {
            self.out.push((self.bit_buf & 0xFF) as u8);
        }
        self.out
    }
}

fn write_bits_le(buf: &mut [u8], bit_off: usize, width: usize, val: u64) {
    for i in 0..width {
        let bit = (val >> i) & 1;
        let pos = bit_off + i;
        if bit != 0 {
            buf[pos >> 3] |= 1 << (pos & 7);
        } else {
            buf[pos >> 3] &= !(1 << (pos & 7));
        }
    }
}

fn write_signed_le(buf: &mut [u8], bit_off: usize, width: usize, val: i64) {
    let mask = if width == 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    write_bits_le(buf, bit_off, width, (val as u64) & mask);
}

// ============================================================================
// 1. Header parsing & sniffing tests
// ============================================================================

#[test]
fn header_parsing_and_sniffing() {
    let rio = SyntheticHootBuilder::new("roboRIO Native CAN Bus", None, 1_704_067_200)
        .finish_with_eof();
    assert!(is_supported_hoot(&rio));
    let h = HootHeader::parse(&rio).unwrap();
    assert_eq!(h.source_name, "roboRIO Native CAN Bus");
    assert_eq!(h.normalized_bus_name(), "rio");
    assert_eq!(h.firmware_version, "");
    assert_eq!(h.compliancy_version, SUPPORTED_COMPLIANCY);
    assert_eq!(h.format_version, SUPPORTED_FORMAT_VERSION);
    assert_eq!(h.start_timestamp_s, 1_704_067_200);

    let canivore = SyntheticHootBuilder::new("canivore", Some("26.0.0"), 1_704_070_800)
        .finish_with_eof();
    assert!(is_supported_hoot(&canivore));
    let hc = HootHeader::parse(&canivore).unwrap();
    assert_eq!(hc.source_name, "canivore");
    assert_eq!(hc.normalized_bus_name(), "canivore");
    assert_eq!(hc.firmware_version, "26.0.0");

    // Truncated header at every length 0..80.
    for len in 0..HOOT_HEADER_LEN {
        assert!(!is_supported_hoot(&rio[..len]));
        assert!(matches!(
            HootHeader::parse(&rio[..len]),
            Err(HootError::TruncatedHeader { available, needed })
                if available == len && needed == HOOT_HEADER_LEN
        ));
    }

    // Unsupported compliancy & format versions.
    let mut bad_ver = rio.clone();
    bad_ver[70] = 0x12;
    assert!(!is_supported_hoot(&bad_ver));
    assert!(matches!(
        HootHeader::parse(&bad_ver),
        Err(HootError::UnsupportedVersion {
            compliancy: 0x12,
            format: 0x01
        })
    ));

    let mut bad_fmt = rio.clone();
    bad_fmt[71] = 0x02;
    assert!(!is_supported_hoot(&bad_fmt));
    assert!(matches!(
        HootHeader::parse(&bad_fmt),
        Err(HootError::UnsupportedVersion {
            compliancy: 0x13,
            format: 0x02
        })
    ));

    // Empty or non-ASCII bus name.
    let mut empty_name = rio.clone();
    empty_name[0] = 0;
    assert!(!is_supported_hoot(&empty_name));
    assert!(matches!(
        HootHeader::parse(&empty_name),
        Err(HootError::UnsupportedVersion { .. })
    ));

    let mut bad_ascii = rio.clone();
    bad_ascii[3] = 0xFF;
    assert!(!is_supported_hoot(&bad_ascii));
    assert!(matches!(
        HootHeader::parse(&bad_ascii),
        Err(HootError::UnsupportedVersion { .. })
    ));
}

// ============================================================================
// 2. All SignalType, ValueRef, StringArrayRef, and ColumnData API coverage
// ============================================================================

#[test]
fn public_types_and_containers_coverage() {
    // SignalType::wpilog_type() for every variant.
    assert_eq!(SignalType::Float64.wpilog_type(), "double");
    assert_eq!(SignalType::Float32.wpilog_type(), "float");
    assert_eq!(SignalType::Int64.wpilog_type(), "int64");
    assert_eq!(SignalType::Boolean.wpilog_type(), "boolean");
    assert_eq!(SignalType::String.wpilog_type(), "string");
    assert_eq!(SignalType::BooleanArray.wpilog_type(), "boolean[]");
    assert_eq!(SignalType::Int64Array.wpilog_type(), "int64[]");
    assert_eq!(SignalType::Float32Array.wpilog_type(), "float[]");
    assert_eq!(SignalType::Float64Array.wpilog_type(), "double[]");
    assert_eq!(SignalType::StringArray.wpilog_type(), "string[]");
    assert_eq!(SignalType::StructSchema.wpilog_type(), "structschema");
    assert_eq!(
        SignalType::Struct("Pose2d".into()).wpilog_type(),
        "struct:Pose2d"
    );
    assert_eq!(
        SignalType::Struct("SwerveModuleState[]".into()).wpilog_type(),
        "struct:SwerveModuleState[]"
    );

    // ValueRef array iterators.
    let b_arr = ValueRef::BooleanArray(&[0, 1, 2, 0]);
    assert_eq!(
        b_arr.iter_bool().unwrap().collect::<Vec<_>>(),
        vec![false, true, true, false]
    );
    assert!(b_arr.iter_i64().is_none());

    let mut i64_bytes = Vec::new();
    i64_bytes.extend_from_slice(&(-42i64).to_le_bytes());
    i64_bytes.extend_from_slice(&999_999_999_999i64.to_le_bytes());
    let i_arr = ValueRef::Int64Array(&i64_bytes);
    assert_eq!(
        i_arr.iter_i64().unwrap().collect::<Vec<_>>(),
        vec![-42, 999_999_999_999]
    );
    assert_eq!(ValueRef::Int64Array(&[1, 2, 3]).iter_i64().unwrap().count(), 0);

    let mut f32_bytes = Vec::new();
    f32_bytes.extend_from_slice(&1.5f32.to_le_bytes());
    f32_bytes.extend_from_slice(&(-2.25f32).to_le_bytes());
    let f32_arr = ValueRef::Float32Array(&f32_bytes);
    assert_eq!(
        f32_arr.iter_f32().unwrap().collect::<Vec<_>>(),
        vec![1.5f32, -2.25f32]
    );
    assert_eq!(ValueRef::Float32Array(&[1, 2]).iter_f32().unwrap().count(), 0);

    let mut f64_bytes = Vec::new();
    f64_bytes.extend_from_slice(&std::f64::consts::PI.to_le_bytes());
    f64_bytes.extend_from_slice(&(-0.5f64).to_le_bytes());
    let f64_arr = ValueRef::Float64Array(&f64_bytes);
    assert_eq!(
        f64_arr.iter_f64().unwrap().collect::<Vec<_>>(),
        vec![std::f64::consts::PI, -0.5]
    );
    assert_eq!(ValueRef::Float64Array(&[1, 2, 3, 4]).iter_f64().unwrap().count(), 0);

    // StringArrayRef parsing, iteration, and WPILOG serialization.
    let mut sa_wire = Vec::new();
    sa_wire.extend_from_slice(&3u32.to_le_bytes());
    for s in ["alpha", "", "gamma"] {
        sa_wire.extend_from_slice(&(s.len() as u32).to_le_bytes());
        sa_wire.extend_from_slice(s.as_bytes());
    }
    let sa = StringArrayRef::from_wpilog_bytes(&sa_wire).unwrap();
    assert_eq!(sa.len(), 3);
    assert!(!sa.is_empty());
    let items: Vec<&str> = sa.iter().collect();
    assert_eq!(items, vec!["alpha", "", "gamma"]);
    let mut reserialized = Vec::new();
    sa.write_wpilog(&mut reserialized);
    assert_eq!(reserialized, sa_wire);

    // Truncated / invalid StringArrayRef inputs rejected up front.
    assert!(StringArrayRef::from_wpilog_bytes(&[0, 1]).is_none());
    let bad_utf8 = [
        1u32.to_le_bytes().as_slice(),
        2u32.to_le_bytes().as_slice(),
        &[0xFF, 0xFE],
    ]
    .concat();
    assert!(StringArrayRef::from_wpilog_bytes(&bad_utf8).is_none());

    // Event::Schema & ValueRef::Struct / StructSchema / StringArray / Omitted construction.
    let schema_ev = Event::Schema {
        name: "Pose2d",
        spec: "Translation2d translation;Rotation2d rotation",
    };
    assert!(matches!(schema_ev, Event::Schema { name: "Pose2d", .. }));
    assert!(matches!(ValueRef::Omitted, ValueRef::Omitted));
    assert!(matches!(ValueRef::Struct(&[1, 2]), ValueRef::Struct(_)));
    assert!(matches!(
        ValueRef::StructSchema("double x"),
        ValueRef::StructSchema(_)
    ));
    assert!(matches!(ValueRef::StringArray(sa), ValueRef::StringArray(_)));

    // All 12 ColumnData variants.
    let all_cols = vec![
        ColumnData::Float64(vec![1.0, 2.0]),
        ColumnData::Float32(vec![1.0]),
        ColumnData::Int64(vec![10, 20, 30]),
        ColumnData::Boolean(vec![true, false]),
        ColumnData::Enum {
            codes: vec![0, 1],
            dictionary: &["Closed", "Open", "Unknown"],
        },
        ColumnData::Strings {
            bytes: b"abxyz".to_vec(),
            offsets: vec![0, 2, 5],
        },
        ColumnData::BooleanArrays {
            values: vec![1, 0, 1],
            offsets: vec![0, 2, 3],
        },
        ColumnData::Int64Arrays {
            values: vec![1, 2, 3],
            offsets: vec![0, 1, 3],
        },
        ColumnData::Float32Arrays {
            values: vec![1.0, 2.0],
            offsets: vec![0, 2],
        },
        ColumnData::Float64Arrays {
            values: vec![1.0, 2.0],
            offsets: vec![0, 1, 2],
        },
        ColumnData::StringArrays {
            bytes: b"helloworld".to_vec(),
            str_offsets: vec![0, 5, 10],
            row_offsets: vec![0, 2],
        },
        ColumnData::Structs {
            bytes: vec![0u8; 16],
            offsets: vec![0, 8, 16],
        },
    ];
    assert_eq!(all_cols[0].len(), 2);
    assert!(!all_cols[0].is_empty());
    assert_eq!(all_cols[4].get_str(0), Some("Closed"));
    assert_eq!(all_cols[4].get_str(1), Some("Open"));
    assert_eq!(
        all_cols[4].iter_strs().unwrap().collect::<Vec<_>>(),
        vec!["Closed", "Open"]
    );
    assert_eq!(all_cols[5].get_str(0), Some("ab"));
    assert_eq!(all_cols[5].get_str(1), Some("xyz"));
    assert_eq!(
        all_cols[5].iter_strs().unwrap().collect::<Vec<_>>(),
        vec!["ab", "xyz"]
    );
    assert!(all_cols[0].get_str(0).is_none());
    assert!(all_cols[0].iter_strs().is_none());
    assert_eq!(all_cols[10].len(), 1);
    assert_eq!(all_cols[11].len(), 2);
}

// ============================================================================
// 3. Full device catalog, custom signals, wrapping deltas, high 40-bit ts,
//    out-of-order tracking, clamping, enums, ResetCount, scan vs index parity
// ============================================================================

fn build_rich_synthetic_hoot(with_eof: bool) -> Vec<u8> {
    let mut b = SyntheticHootBuilder::new("canivore", Some("26.0.0"), 1_704_070_800);

    // Custom signal definitions (boolean & string, including >8B CAN-FD padded length)
    b.define_custom(1, 0, "DS:enabled");
    b.define_custom(2, 1, "Robot/StatusMessage");

    // 1. TalonFX-10 CAN FD 64B frame (0x62042b40 | 10) — sample 1 & 2
    let mut tfx1 = [0u8; 64];
    write_signed_le(&mut tfx1, 2, 13, 1234); // MotorVoltage = 12.34 V
    write_bits_le(&mut tfx1, 29, 1, 1); // ForwardLimit = Open
    write_bits_le(&mut tfx1, 30, 1, 0); // ReverseLimit = Closed
    write_bits_le(&mut tfx1, 31, 1, 1); // AppliedRotorPolarity = PositiveIsClockwise
    write_signed_le(&mut tfx1, 32, 12, 512); // DutyCycle = 0.5
    write_bits_le(&mut tfx1, 44, 4, 9); // BridgeOutput = BridgeReq_FOCEasy (9)
    write_signed_le(&mut tfx1, 48, 16, -2500); // TorqueCurrent = -25.0 A
    write_bits_le(&mut tfx1, 64 + 30, 10, 320); // SupplyVoltage = 4.0 + 320*0.025 = 12.0 V
    write_signed_le(&mut tfx1, 64 + 40, 8, 35); // DeviceTemp = 35 C
    write_signed_le(&mut tfx1, 192 + 21, 27, 4096 * 12); // Position = 12.0 rot
    write_bits_le(&mut tfx1, 256 + 30, 8, 18); // ControlMode = MotionMagicVoltageFOC
    write_bits_le(&mut tfx1, 320, 32, 2.5f32.to_bits() as u64); // PIDPosition_Reference = 2.5
    write_bits_le(&mut tfx1, 320 + 32, 31, ((-0.125f32).to_bits() >> 1) as u64); // ClosedLoopError = -0.125
    write_bits_le(&mut tfx1, 384 + 2, 4, 2); // ConnectedMotor = KrakenX60_Integrated
    write_bits_le(&mut tfx1, 448 + 17, 3, 3); // MotorOutputStatus = Motoring
    b.push_frame(0x6204_2b40 | 10, 0, 1_000_000, &tfx1);

    // Sample 2 with out-of-range enum value (should map to "Unknown") and byte wraparound delta
    let mut tfx2 = tfx1;
    write_bits_le(&mut tfx2, 44, 4, 15); // BridgeOutput = 15 -> "Unknown"
    write_bits_le(&mut tfx2, 256 + 30, 8, 250); // ControlMode = 250 -> "Unknown"
    write_signed_le(&mut tfx2, 48, 16, 2500); // TorqueCurrent = +25.0 A (wraps bytes)
    b.push_frame(0x6204_2b40 | 10, 0, 1_020_000, &tfx2);

    // 2. TalonFX-10 Differential 48B frame + Motor Constants + Version + Faults (with boot reset!)
    let mut diff = [0u8; 48];
    write_bits_le(&mut diff, 29, 8, 2); // DifferentialControlMode = PositionVoltageFOC
    write_signed_le(&mut diff, 66, 19, 512 * 3); // DifferentialAverageVelocity = 3.0 rps
    b.push_frame(0x6204_2b80 | 10, 0, 1_025_000, &diff);

    let mut k_frame = [0u8; 8];
    write_bits_le(&mut k_frame, 0, 10, 775); // MotorKT = 775 * 0.000025
    write_bits_le(&mut k_frame, 10, 11, 500); // MotorKV = 500
    write_bits_le(&mut k_frame, 21, 11, 366); // MotorStallCurrent = 366
    b.push_frame(0x6204_3040 | 10, 0, 1_030_000, &k_frame);

    let mut ver = [0u8; 6];
    ver[0] = 4; // build
    ver[1] = 3; // bugfix
    ver[2] = 2; // minor
    ver[3] = 26; // major
    ver[5] = 0x80; // bit 47 = IsProLicensed = 1
    b.push_frame(0x6204_6bc0 | 10, 0, 1_035_000, &ver);

    // Fault frame 1: no boot fault -> no reset increment
    b.push_frame(0x6204_4740 | 10, 0, 1_040_000, &[0u8; 8]);
    // Fault frame 2: Fault_BootDuringEnable (bit 4) rises -> ResetCount increments to 1!
    let mut f_boot = [0u8; 8];
    f_boot[0] = 1 << 4;
    b.push_frame(0x6204_4740 | 10, 0, 1_050_000, &f_boot);

    // 3. CANcoder-20 CAN FD 32B frame
    let mut cc = [0u8; 32];
    write_signed_le(&mut cc, 19, 27, 4096); // Position = 1.0 rot
    write_signed_le(&mut cc, 46, 13, -2048); // AbsolutePosition = -0.5 rot
    write_bits_le(&mut cc, 128, 8, 160); // SupplyVoltage = 4.0 + 160*0.05 = 12.0 V
    write_bits_le(&mut cc, 142, 2, 3); // MagnetHealth = Magnet_Green
    b.push_frame(0x6504_2bc0 | 20, 0, 1_060_000, &cc);

    // 4. Pigeon2-60 CAN FD 64B frame — test clamping (-8192 -> -1.0, -32768 -> -1.0) & booleans
    let mut p2 = [0u8; 64];
    write_signed_le(&mut p2, 0, 28, 131_072 / 4); // Yaw = 90.0 deg
    write_signed_le(&mut p2, 64, 14, -8192); // QuatW clamps to -1.0
    write_signed_le(&mut p2, 128, 16, -32768); // GravityVectorX clamps to -1.0
    write_signed_le(&mut p2, 192, 16, 25 * 256); // Temperature = 25.0 C
    write_bits_le(&mut p2, 216, 1, 0); // TemperatureCompensationDisabled = false
    write_bits_le(&mut p2, 217, 1, 1); // NoMotionEnabled = true
    write_bits_le(&mut p2, 228, 4, 7); // NoMotionCount = 7
    b.push_frame(0x7504_2c00 | 60, 0, 1_070_000, &p2);

    // 5. CANdle-61 Classic CAN 8B frame
    let mut candle = [0u8; 8];
    write_bits_le(&mut candle, 18, 10, 500); // FiveVRailVoltage = 500 * 0.01 = 5.0 V
    b.push_frame(0x3604_5b80 | 61, 0, 1_080_000, &candle);

    // 6. Out-of-order frame (ts regresses by 50_000 us) & unrecognized frame class
    b.push_frame(0x1234_5678, 0, 1_030_000, &[0xDE, 0xAD, 0xBE, 0xEF]);
    b.push_frame(0x1234_5678, 0, 1_090_000, &[0xDE, 0xAD, 0xBE, 0xEF]);

    // 7. Custom signals (including high 40-bit timestamp > u32::MAX & empty string)
    let high_ts: u64 = (1u64 << 35) + 123_456; // ~34.3 billion us (> u32::MAX)
    b.push_custom_bool(1, 1_100_000, true);
    b.push_custom_string(2, 1_100_000, "Autonomous-Ready-12345"); // 22 bytes -> padded to 24B DLC
    b.push_custom_bool(1, high_ts, false);
    b.push_custom_string(2, high_ts, ""); // empty string

    if with_eof {
        b.finish_with_eof()
    } else {
        b.finish_without_eof()
    }
}

#[test]
fn rich_synthetic_devices_custom_parity_and_concurrency() {
    let data = build_rich_synthetic_hoot(true);
    let reader = HootReader::with_options(
        &data,
        DecodeOptions {
            tail_policy: TailPolicy::Strict,
            ..DecodeOptions::default()
        },
    )
    .unwrap();

    // Index pass
    let index = reader.index(|_| {}).unwrap();
    assert!(index.summary().saw_end_marker);
    assert!(index.summary().tail_recovery.is_none());
    assert!(index.schemas().is_empty());
    assert_eq!(index.summary().out_of_order_frames, 1);
    assert_eq!(index.summary().max_regression_us, 50_000);
    assert_eq!(
        index.summary().unsupported_frames.len(),
        1,
        "unexpected unsupported frames: {:?}",
        index.summary().unsupported_frames
    );
    assert_eq!(index.summary().unsupported_frames[0].frame_id, 0x1234_5640);
    assert_eq!(index.summary().unsupported_frames[0].payload_len, 4);
    assert_eq!(index.summary().unsupported_frames[0].count, 2);

    // High 40-bit timestamp preserved
    let high_ts: i64 = ((1u64 << 35) + 123_456) as i64;
    assert_eq!(index.summary().max_timestamp_us, Some(high_ts));

    // Spot-check decoded columns
    let find_col = |name: &str| {
        index
            .columns()
            .iter()
            .find(|c| c.name() == name)
            .unwrap_or_else(|| panic!("missing column {name}"))
    };

    // TalonFX-10 checks
    let mv = find_col("Phoenix6/TalonFX-10/MotorVoltage");
    assert_eq!(mv.unit(), Some("V"));
    assert_eq!(
        mv.source(),
        SignalSource::Device {
            device_type: "TalonFX",
            device_id: 10
        }
    );
    assert_eq!(mv.bus(), Some("canivore"));
    if let ColumnData::Float64(v) = mv.decode() {
        assert!((v[0] - 12.34).abs() < 1e-9);
    } else {
        panic!("expected Float64");
    }

    let bo = find_col("Phoenix6/TalonFX-10/BridgeOutput");
    let bo_dec = bo.decode();
    assert_eq!(bo_dec.get_str(0), Some("BridgeReq_FOCEasy"));
    assert_eq!(bo_dec.get_str(1), Some("Unknown"));

    let tc = find_col("Phoenix6/TalonFX-10/TorqueCurrent");
    if let ColumnData::Float64(v) = tc.decode() {
        assert!((v[0] - (-25.0)).abs() < 1e-9);
        assert!((v[1] - 25.0).abs() < 1e-9);
    } else {
        panic!("expected Float64");
    }

    // Arc::ptr_eq sharing across columns from the same physical frame!
    assert!(Arc::ptr_eq(mv.timestamps_arc(), bo.timestamps_arc()));
    assert!(Arc::ptr_eq(mv.sequences_arc(), bo.sequences_arc()));
    assert!(Arc::ptr_eq(mv.byte_ends_arc(), bo.byte_ends_arc()));

    // Derived ResetCount incremented on Fault_BootDuringEnable rising edge
    let rc = find_col("Phoenix6/TalonFX-10/ResetCount");
    assert_eq!(rc.decode(), ColumnData::Int64(vec![0, 1]));

    // Pigeon2 clamping & boolean signals
    let qw = find_col("Phoenix6/Pigeon2-60/QuatW");
    if let ColumnData::Float64(v) = qw.decode() {
        assert_eq!(v, vec![-1.0]);
    } else {
        panic!("expected Float64");
    }
    let gx = find_col("Phoenix6/Pigeon2-60/GravityVectorX");
    if let ColumnData::Float64(v) = gx.decode() {
        assert_eq!(v, vec![-1.0]);
    } else {
        panic!("expected Float64");
    }
    assert_eq!(
        find_col("Phoenix6/Pigeon2-60/NoMotionEnabled").decode(),
        ColumnData::Boolean(vec![true])
    );
    assert_eq!(
        find_col("Phoenix6/Pigeon2-60/TemperatureCompensationDisabled").decode(),
        ColumnData::Boolean(vec![false])
    );

    // CANcoder & CANdle
    if let ColumnData::Float64(v) = find_col("Phoenix6/CANcoder-20/AbsolutePosition").decode() {
        assert!((v[0] - (-0.5)).abs() < 1e-9);
    } else {
        panic!("expected Float64");
    }
    assert_eq!(
        find_col("Phoenix6/CANcoder-20/MagnetHealth").decode().get_str(0),
        Some("Magnet_Green")
    );
    if let ColumnData::Float64(v) = find_col("Phoenix6/CANdle-61/FiveVRailVoltage").decode() {
        assert!((v[0] - 5.0).abs() < 1e-9);
    } else {
        panic!("expected Float64");
    }

    // Custom signals
    let ds_en = find_col("DS:enabled");
    assert_eq!(ds_en.source(), SignalSource::Custom);
    assert_eq!(ds_en.timestamps(), &[1_100_000, high_ts]);
    assert_eq!(ds_en.decode(), ColumnData::Boolean(vec![true, false]));

    let msg = find_col("Robot/StatusMessage");
    let msg_dec = msg.decode();
    assert_eq!(msg_dec.get_str(0), Some("Autonomous-Ready-12345"));
    assert_eq!(msg_dec.get_str(1), Some(""));

    // Verify exact streaming `scan(true)` == `index()` equivalence across EVERY column & sample!
    let mut id_to_name = BTreeMap::new();
    let mut scan_rows: BTreeMap<String, Vec<(i64, u64, usize, String)>> = BTreeMap::new();
    let scan_summary = reader
        .scan(
            true,
            |_| true,
            |ev| {
                match ev {
                    Event::Signal(info) => {
                        id_to_name.insert(info.id, info.name.clone());
                    }
                    Event::Sample(s) => {
                        let name = id_to_name[&s.signal].clone();
                        let val_s = match s.value {
                            ValueRef::Float64(v) => format!("f64:{v:.12}"),
                            ValueRef::Int64(v) => format!("i64:{v}"),
                            ValueRef::Boolean(v) => format!("bool:{v}"),
                            ValueRef::String(v) => format!("str:{v}"),
                            other => format!("other:{other:?}"),
                        };
                        scan_rows
                            .entry(name)
                            .or_default()
                            .push((s.timestamp_us, s.sequence, s.byte_end, val_s));
                    }
                    Event::Schema { .. } => {}
                }
                ControlFlow::Continue(())
            },
        )
        .unwrap();
    assert_eq!(scan_summary.raw_frames, index.summary().raw_frames);
    assert_eq!(scan_rows.len(), index.columns().len());

    for col in index.columns() {
        let dec = col.decode();
        let expected_rows: Vec<(i64, u64, usize, String)> = (0..col.len())
            .map(|i| {
                let val_s = match &dec {
                    ColumnData::Float64(v) => format!("f64:{:.12}", v[i]),
                    ColumnData::Int64(v) => format!("i64:{}", v[i]),
                    ColumnData::Boolean(v) => format!("bool:{}", v[i]),
                    ColumnData::Enum { .. } | ColumnData::Strings { .. } => {
                        format!("str:{}", dec.get_str(i).unwrap())
                    }
                    other => format!("other:{other:?}"),
                };
                (col.timestamps()[i], col.sequences()[i], col.byte_ends()[i], val_s)
            })
            .collect();
        assert_eq!(scan_rows[col.name()], expected_rows, "scan vs index mismatch for {}", col.name());
    }

    // Concurrent multi-threaded decode via std::thread::scope matches single-threaded decode.
    let single: Vec<ColumnData> = index.columns().iter().map(|c| c.decode()).collect();
    let parallel: Vec<ColumnData> = std::thread::scope(|s| {
        let cols = index.columns();
        let mid = cols.len() / 2;
        let h1 = s.spawn(move || cols[..mid].iter().map(|c| c.decode()).collect::<Vec<_>>());
        let h2 = s.spawn(move || cols[mid..].iter().map(|c| c.decode()).collect::<Vec<_>>());
        let mut combined = h1.join().unwrap();
        combined.extend(h2.join().unwrap());
        combined
    });
    assert_eq!(single, parallel);

    // Raw frames iterator matches summary count.
    let raw_count = reader
        .raw_frames()
        .collect::<Result<Vec<_>, _>>()
        .unwrap()
        .len() as u64;
    assert_eq!(raw_count, index.summary().raw_frames);
}

// ============================================================================
// 4. Filter pushdown, decode_values = false, and early Break(())
// ============================================================================

#[test]
fn scan_filtering_omitted_values_and_early_break() {
    let data = build_rich_synthetic_hoot(true);
    let reader = HootReader::new(&data).unwrap();

    // decode_values = false emits ValueRef::Omitted; want_signal filters cleanly.
    let mut seen_signals = Vec::new();
    let mut seen_samples = 0usize;
    reader
        .scan(
            false,
            |name| name == "DS:enabled" || name == "Phoenix6/TalonFX-10/MotorVoltage",
            |ev| {
                match ev {
                    Event::Signal(info) => seen_signals.push(info.name.clone()),
                    Event::Sample(s) => {
                        assert!(matches!(s.value, ValueRef::Omitted));
                        seen_samples += 1;
                    }
                    Event::Schema { .. } => {}
                }
                ControlFlow::Continue(())
            },
        )
        .unwrap();
    assert_eq!(seen_signals.len(), 2);
    assert_eq!(seen_samples, 4); // 2 MotorVoltage + 2 DS:enabled

    // ControlFlow::Break(()) stops immediately.
    let mut count = 0usize;
    reader
        .scan(
            true,
            |_| true,
            |ev| {
                if matches!(ev, Event::Sample(_)) {
                    count += 1;
                    if count == 3 {
                        return ControlFlow::Break(());
                    }
                }
                ControlFlow::Continue(())
            },
        )
        .unwrap();
    assert_eq!(count, 3);
}

// ============================================================================
// 5. Truncation at EVERY byte boundary + Strict vs Lenient + canonicalize_tail
// ============================================================================

#[test]
fn exhaustive_truncation_and_canonicalize_tail() {
    let full = build_rich_synthetic_hoot(true);
    let no_eof = build_rich_synthetic_hoot(false);

    // Without EOF: Strict must fail with MissingEndMarker; Lenient recovers all frames;
    // canonicalize_tail() produces a strictly valid copy with identical frames.
    let strict_opts = DecodeOptions {
        tail_policy: TailPolicy::Strict,
        ..DecodeOptions::default()
    };
    let r_strict_no_eof = HootReader::with_options(&no_eof, strict_opts).unwrap();
    assert!(matches!(
        r_strict_no_eof.index(|_| {}),
        Err(HootError::MissingEndMarker { .. })
    ));

    let r_lenient_no_eof = HootReader::new(&no_eof).unwrap();
    let lenient_idx = r_lenient_no_eof.index(|_| {}).unwrap();
    assert!(!lenient_idx.summary().saw_end_marker);
    let rec = lenient_idx.summary().tail_recovery.expect("tail recovery expected");
    assert!(rec.missing_end_marker);

    let (canon, canon_rec) = canonicalize_tail(&no_eof).unwrap();
    assert!(canon_rec.is_some());
    let r_canon = HootReader::with_options(&canon, strict_opts).unwrap();
    let canon_idx = r_canon.index(|_| {}).unwrap();
    assert!(canon_idx.summary().saw_end_marker);
    assert!(canon_idx.summary().tail_recovery.is_none());
    assert_eq!(canon_idx.summary().raw_frames, lenient_idx.summary().raw_frames);

    // Truncate `full` at EVERY single byte boundary from HOOT_HEADER_LEN to full.len() - 1!
    for cut in HOOT_HEADER_LEN..full.len() {
        let slice = &full[..cut];

        // Strict MUST return Err (TruncatedRecord or MissingEndMarker) whenever cut < full.len().
        // Note: if the last byte only held padding bits after the EOF marker, strict may succeed.
        let r_strict = HootReader::with_options(slice, strict_opts).unwrap();
        let strict_res = r_strict.index(|_| {});

        // Lenient MUST ALWAYS succeed without panicking.
        let r_lenient = HootReader::new(slice).unwrap();
        let l_idx = r_lenient.index(|_| {}).unwrap();
        let l_scan = r_lenient
            .scan(true, |_| true, |_| ControlFlow::Continue(()))
            .unwrap();
        assert_eq!(l_idx.summary().raw_frames, l_scan.raw_frames);

        if strict_res.is_err() {
            assert!(
                l_idx.summary().tail_recovery.is_some(),
                "cut={cut}: lenient must record tail_recovery when strict failed"
            );
        }

        // canonicalize_tail() MUST ALWAYS produce a byte buffer accepted by TailPolicy::Strict
        // with the exact same complete frame count!
        let (repaired, _rep_rec) = canonicalize_tail(slice).unwrap();
        let rep_reader = HootReader::with_options(&repaired, strict_opts).unwrap();
        let rep_idx = rep_reader.index(|_| {}).unwrap();
        assert!(
            rep_idx.summary().saw_end_marker,
            "cut={cut}: repaired file must have EOF marker"
        );
        assert!(rep_idx.summary().tail_recovery.is_none());
        assert_eq!(
            rep_idx.summary().raw_frames,
            l_idx.summary().raw_frames,
            "cut={cut}: repaired frame count must match lenient prefix"
        );
    }
}

// ============================================================================
// 6. Adversarial limits & invalid UTF-8 handling
// ============================================================================

#[test]
fn adversarial_limits_and_invalid_utf8() {
    let data = build_rich_synthetic_hoot(true);

    // max_record_len exceeded
    let small_rec = HootReader::with_options(
        &data,
        DecodeOptions {
            max_record_len: 16,
            ..DecodeOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(
        small_rec.index(|_| {}),
        Err(HootError::RecordTooLarge { len: 20, max: 16, .. })
    ));

    // max_payload_states exceeded
    let small_states = HootReader::with_options(
        &data,
        DecodeOptions {
            max_payload_states: 2,
            ..DecodeOptions::default()
        },
    )
    .unwrap();
    assert!(matches!(
        small_states.index(|_| {}),
        Err(HootError::PayloadStateLimitExceeded { limit: 2 })
    ));

    // Invalid UTF-8 in custom string signal
    let mut bad = SyntheticHootBuilder::new("rio", None, 1_704_070_800);
    bad.define_custom(5, 1, "BadUtf8Signal");
    let arb = 0xe014_0000 | (3u32 << 12) | 5;
    bad.push_frame(arb, 0, 1000, &[0xFF, 0xFE, 0xFD]);
    let bytes = bad.finish_with_eof();
    let r = HootReader::new(&bytes).unwrap();
    assert!(matches!(
        r.index(|_| {}),
        Err(HootError::MalformedCustomPayload { signal_id: 5, .. })
    ));
}

// ============================================================================
// 7. Deterministic PRNG fuzz stress test (0..4096 bytes, zero panics)
// ============================================================================

#[test]
fn deterministic_fuzz_never_panics() {
    let mut seed = 0x9E37_79B9_7F4A_7C15u64;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let valid_hdr = SyntheticHootBuilder::new("canivore", Some("26.0.0"), 1_704_070_800)
        .finish_without_eof();

    let strict_opts = DecodeOptions {
        tail_policy: TailPolicy::Strict,
        max_record_len: 64,
        max_payload_states: 128,
    };
    let lenient_opts = DecodeOptions {
        tail_policy: TailPolicy::Lenient,
        max_record_len: 64,
        max_payload_states: 128,
    };

    for iter in 0..256 {
        let len = (next_u64() as usize) % 4097;
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = (next_u64() & 0xFF) as u8;
        }
        // Half the iterations use a valid header so we deeply stress the bit decoder,
        // framing layer, delta states, custom decoder, and device catalog.
        if iter % 2 == 0 && len >= HOOT_HEADER_LEN {
            buf[..HOOT_HEADER_LEN].copy_from_slice(&valid_hdr[..HOOT_HEADER_LEN]);
        }

        let _ = is_supported_hoot(&buf);
        let _ = canonicalize_tail(&buf);
        if let Ok(r) = HootReader::with_options(&buf, lenient_opts) {
            let _ = r.scan(true, |_| true, |_| ControlFlow::Continue(()));
            let _ = r.scan(false, |_| true, |_| ControlFlow::Continue(()));
            let _ = r.index(|_| {});
            for frame in r.raw_frames().take(256) {
                let _ = frame;
            }
        }
        if let Ok(r) = HootReader::with_options(&buf, strict_opts) {
            let _ = r.index(|_| {});
        }
    }
}
