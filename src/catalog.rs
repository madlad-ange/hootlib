//! Empirically verified device telemetry frame catalog and fast wide-load bitfield extraction.
//!
//! All signal names, units, bit offsets, widths, signedness, scaling factors, and enum labels
//! in this module were empirically discovered and verified purely from paired `.hoot` and
//! `.wpilog` telemetry data files. No vendor prose or documentation is included.

use crate::types::SignalType;

/// Decoding rule for a single field inside a hardware status frame.
#[derive(Debug, Clone, Copy)]
pub(crate) enum FieldEncoding {
    Unsigned {
        scale: f64,
        offset: f64,
    },
    Signed {
        scale: f64,
        offset: f64,
    },
    SignedClamped {
        scale: f64,
        min: f64,
        max: f64,
    },
    /// Standard 32-bit IEEE-754 little-endian float.
    Float32,
    /// 31-bit truncated IEEE-754 float shifted left by 1 bit (`f32::from_bits(raw << 1)`).
    Float31Shift1,
    /// 1-bit boolean flag decoded as `SignalType::Boolean`.
    Boolean,
    /// Dictionary-encoded unsigned enum; the last element of `dict` is `"Unknown"` fallback.
    Enum {
        dict: &'static [&'static str],
    },
}

/// Static descriptor for one field extracted from a hardware frame.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FieldSpec {
    pub name: &'static str,
    pub unit: Option<&'static str>,
    pub bit_offset: u16,
    pub bit_width: u8,
    pub encoding: FieldEncoding,
}

impl FieldSpec {
    #[inline]
    pub(crate) fn signal_type(&self) -> SignalType {
        match self.encoding {
            FieldEncoding::Boolean => SignalType::Boolean,
            FieldEncoding::Enum { .. } => SignalType::String,
            _ => SignalType::Float64,
        }
    }

    #[inline]
    pub(crate) fn is_boolean(&self) -> bool {
        matches!(self.encoding, FieldEncoding::Boolean)
    }

    #[inline]
    pub(crate) fn is_enum(&self) -> bool {
        matches!(self.encoding, FieldEncoding::Enum { .. })
    }

    #[inline]
    pub(crate) fn enum_dict(&self) -> Option<&'static [&'static str]> {
        match self.encoding {
            FieldEncoding::Enum { dict } => Some(dict),
            _ => None,
        }
    }

    /// Decode a 1-bit boolean field.
    #[inline]
    pub(crate) fn decode_bool(&self, payload: &[u8]) -> bool {
        extract_unsigned(payload, self.bit_offset as usize, self.bit_width as usize) != 0
    }

    /// Decode a numeric field to `f64`.
    #[inline]
    pub(crate) fn decode_f64(&self, payload: &[u8]) -> f64 {
        let off = self.bit_offset as usize;
        let width = self.bit_width as usize;
        match self.encoding {
            FieldEncoding::Unsigned { scale, offset } => {
                (extract_unsigned(payload, off, width) as f64) * scale + offset
            }
            FieldEncoding::Signed { scale, offset } => {
                (extract_signed(payload, off, width) as f64) * scale + offset
            }
            FieldEncoding::SignedClamped { scale, min, max } => {
                ((extract_signed(payload, off, width) as f64) * scale).clamp(min, max)
            }
            FieldEncoding::Float32 => {
                let raw = extract_unsigned(payload, off, 32) as u32;
                f32::from_bits(raw) as f64
            }
            FieldEncoding::Float31Shift1 => {
                let raw = (extract_unsigned(payload, off, 31) as u32) << 1;
                f32::from_bits(raw) as f64
            }
            FieldEncoding::Boolean | FieldEncoding::Enum { .. } => {
                extract_unsigned(payload, off, width) as f64
            }
        }
    }

    /// Decode an enum field to `(compact_code, &'static str)`.
    #[inline]
    pub(crate) fn decode_enum(&self, payload: &[u8]) -> (u8, &'static str) {
        match self.encoding {
            FieldEncoding::Enum { dict } => {
                let raw = extract_unsigned(payload, self.bit_offset as usize, self.bit_width as usize);
                let fallback_idx = dict.len().saturating_sub(1);
                let idx = if (raw as usize) < dict.len() {
                    raw as usize
                } else {
                    fallback_idx
                };
                (idx as u8, dict[idx])
            }
            _ => (0, "Unknown"),
        }
    }
}

/// Static descriptor for a recognized hardware status frame layout.
#[derive(Debug, Clone, Copy)]
pub(crate) struct FrameSpec {
    pub device_type: &'static str,
    pub base_arb_id: u32,
    pub payload_len: u8,
    pub fields: &'static [FieldSpec],
}

/// Fast unsigned bitfield extraction (`1..=32` bits) using a single wide `u64::from_le_bytes`
/// load whenever payload bounds allow, falling back to a byte loop near the payload tail.
#[inline(always)]
pub(crate) fn extract_unsigned(payload: &[u8], bit_offset: usize, bit_width: usize) -> u64 {
    debug_assert!((1..=32).contains(&bit_width));
    let byte_off = bit_offset >> 3;
    let bit_shift = bit_offset & 7;
    let mask = if bit_width == 64 {
        u64::MAX
    } else {
        (1u64 << bit_width) - 1
    };

    if byte_off + 8 <= payload.len() {
        let word = u64::from_le_bytes([
            payload[byte_off],
            payload[byte_off + 1],
            payload[byte_off + 2],
            payload[byte_off + 3],
            payload[byte_off + 4],
            payload[byte_off + 5],
            payload[byte_off + 6],
            payload[byte_off + 7],
        ]);
        return (word >> bit_shift) & mask;
    }

    let bytes_needed = (bit_shift + bit_width).div_ceil(8);
    let mut word = 0u64;
    let mut i = 0;
    while i < bytes_needed && byte_off + i < payload.len() {
        word |= (payload[byte_off + i] as u64) << (i * 8);
        i += 1;
    }
    (word >> bit_shift) & mask
}

/// Fast signed two's-complement bitfield extraction (`1..=32` bits).
#[inline(always)]
pub(crate) fn extract_signed(payload: &[u8], bit_offset: usize, bit_width: usize) -> i64 {
    let raw = extract_unsigned(payload, bit_offset, bit_width);
    let shift = 64 - bit_width;
    ((raw << shift) as i64) >> shift
}

// ============================================================================
// Enum dictionaries (last entry is always the "Unknown" fallback sentinel)
// ============================================================================

pub(crate) static ENUM_LIMIT: &[&str] = &["Closed", "Open", "Unknown"];

pub(crate) static ENUM_POLARITY: &[&str] = &[
    "PositiveIsCounterClockwise",
    "PositiveIsClockwise",
    "Unknown",
];

pub(crate) static ENUM_ENABLE: &[&str] = &["Disabled", "Enabled", "Unknown"];

pub(crate) static ENUM_BRIDGE_OUTPUT: &[&str] = &[
    "BridgeReq_Coast",       // 0
    "BridgeReq_Brake",       // 1
    "Unknown",               // 2
    "Unknown",               // 3
    "Unknown",               // 4
    "Unknown",               // 5
    "BridgeReq_Trapez",      // 6
    "Unknown",               // 7
    "BridgeReq_MusicTone",   // 8
    "BridgeReq_FOCEasy",     // 9
    "Unknown",               // 10
    "Unknown",               // 11
    "BridgeReq_FaultBrake",  // 12
    "Unknown",               // 13
    "BridgeReq_ActiveBrake", // 14
    "Unknown",               // 15 (fallback)
];

pub(crate) static ENUM_CONTROL_MODE: &[&str] = &[
    "DisabledOutput",        // 0
    "Unknown",               // 1
    "Unknown",               // 2
    "Unknown",               // 3
    "Unknown",               // 4
    "Unknown",               // 5
    "Unknown",               // 6
    "DutyCycleFOC",          // 7
    "Unknown",               // 8
    "Unknown",               // 9
    "Unknown",               // 10
    "Unknown",               // 11
    "Unknown",               // 12
    "Unknown",               // 13
    "MotionMagicVoltage",    // 14
    "VoltageFOC",            // 15
    "PositionVoltageFOC",    // 16
    "VelocityVoltageFOC",    // 17
    "MotionMagicVoltageFOC", // 18
    "Unknown",               // 19
    "Unknown",               // 20
    "Unknown",               // 21
    "Unknown",               // 22
    "Follower",              // 23
    "Unknown",               // 24 (fallback)
];

pub(crate) static ENUM_DIFF_CONTROL_MODE: &[&str] = &[
    "DisabledOutput",       // 0
    "PositionDutyCycleFOC", // 1
    "PositionVoltageFOC",   // 2
    "Unknown",              // 3 (fallback)
];

pub(crate) static ENUM_CONNECTED_MOTOR: &[&str] = &[
    "Unknown",              // 0
    "Unknown",              // 1
    "KrakenX60_Integrated", // 2
    "KrakenX44_Integrated", // 3
    "Unknown",              // 4 (fallback)
];

pub(crate) static ENUM_MOTOR_OUTPUT_STATUS: &[&str] = &[
    "Unknown",            // 0
    "Off",                // 1
    "StaticBraking",      // 2
    "Motoring",           // 3
    "DiscordantMotoring", // 4
    "RegenBraking",       // 5
    "Unknown",            // 6 (fallback)
];

pub(crate) static ENUM_MAGNET_HEALTH: &[&str] = &[
    "Unknown",      // 0
    "Unknown",      // 1
    "Unknown",      // 2
    "Magnet_Green", // 3
    "Unknown",      // 4 (fallback)
];

// ============================================================================
// Helper macros for concise, zero-boilerplate bitfield definitions
// ============================================================================

macro_rules! u_field {
    ($name:expr, $unit:expr, $off:expr, $w:expr, $scale:expr, $bias:expr) => {
        FieldSpec {
            name: $name,
            unit: $unit,
            bit_offset: $off,
            bit_width: $w,
            encoding: FieldEncoding::Unsigned {
                scale: $scale,
                offset: $bias,
            },
        }
    };
}

macro_rules! s_field {
    ($name:expr, $unit:expr, $off:expr, $w:expr, $scale:expr, $bias:expr) => {
        FieldSpec {
            name: $name,
            unit: $unit,
            bit_offset: $off,
            bit_width: $w,
            encoding: FieldEncoding::Signed {
                scale: $scale,
                offset: $bias,
            },
        }
    };
}

macro_rules! sc_field {
    ($name:expr, $unit:expr, $off:expr, $w:expr, $scale:expr, $min:expr, $max:expr) => {
        FieldSpec {
            name: $name,
            unit: $unit,
            bit_offset: $off,
            bit_width: $w,
            encoding: FieldEncoding::SignedClamped {
                scale: $scale,
                min: $min,
                max: $max,
            },
        }
    };
}

macro_rules! e_field {
    ($name:expr, $off:expr, $w:expr, $dict:expr) => {
        FieldSpec {
            name: $name,
            unit: None,
            bit_offset: $off,
            bit_width: $w,
            encoding: FieldEncoding::Enum { dict: $dict },
        }
    };
}

macro_rules! f32_field {
    ($name:expr, $unit:expr, $off:expr) => {
        FieldSpec {
            name: $name,
            unit: $unit,
            bit_offset: $off,
            bit_width: 32,
            encoding: FieldEncoding::Float32,
        }
    };
}

macro_rules! f31_field {
    ($name:expr, $unit:expr, $off:expr) => {
        FieldSpec {
            name: $name,
            unit: $unit,
            bit_offset: $off,
            bit_width: 31,
            encoding: FieldEncoding::Float31Shift1,
        }
    };
}

macro_rules! bit_field {
    ($name:expr, $off:expr) => {
        u_field!($name, None, $off, 1, 1.0, 0.0)
    };
}

macro_rules! bool_field {
    ($name:expr, $off:expr) => {
        FieldSpec {
            name: $name,
            unit: None,
            bit_offset: $off,
            bit_width: 1,
            encoding: FieldEncoding::Boolean,
        }
    };
}

// ============================================================================
// Shared Version & Licensing frame (0x__046bc0, 6 bytes)
// ============================================================================

static VERSION_FIELDS: &[FieldSpec] = &[
    u_field!("VersionMajor", None, 24, 8, 1.0, 0.0),
    u_field!("VersionMinor", None, 16, 8, 1.0, 0.0),
    u_field!("VersionBugfix", None, 8, 8, 1.0, 0.0),
    u_field!("VersionBuild", None, 0, 8, 1.0, 0.0),
    u_field!("Version", None, 0, 32, 1.0, 0.0),
    bit_field!("IsProLicensed", 47),
];

// ============================================================================
// TalonFX classic CAN split chunks & bundled CAN FD frame (0x62042b40)
// ============================================================================

static TALON_2C40_FIELDS: &[FieldSpec] = &[
    s_field!("MotorVoltage", Some("V"), 2, 13, 0.01, 0.0),
    e_field!("ForwardLimit", 29, 1, ENUM_LIMIT),
    e_field!("ReverseLimit", 30, 1, ENUM_LIMIT),
    e_field!("AppliedRotorPolarity", 31, 1, ENUM_POLARITY),
    s_field!("DutyCycle", Some("fractional"), 32, 12, 1.0 / 1024.0, 0.0),
    s_field!("TorqueCurrent", Some("A"), 48, 16, 0.01, 0.0),
    e_field!("BridgeOutput", 44, 4, ENUM_BRIDGE_OUTPUT),
];

static TALON_2D40_FIELDS: &[FieldSpec] = &[
    s_field!("StatorCurrent", Some("A"), 0, 15, 0.02, 0.0),
    s_field!("SupplyCurrent", Some("A"), 15, 15, 0.02, 0.0),
    u_field!("SupplyVoltage", Some("V"), 30, 10, 0.025, 4.0),
    s_field!("DeviceTemp", Some("℃"), 40, 8, 1.0, 0.0),
    s_field!("ProcessorTemp", Some("℃"), 48, 8, 1.0, 0.0),
    s_field!("AncillaryDeviceTemp", Some("℃"), 56, 8, 1.0, 0.0),
];

static TALON_2D80_FIELDS: &[FieldSpec] = &[
    s_field!("RotorVelocity", Some("rotations per second"), 2, 19, 1.0 / 512.0, 0.0),
    s_field!("RotorPosition", Some("rotations"), 21, 27, 1.0 / 4096.0, 0.0),
];

static TALON_2DC0_FIELDS: &[FieldSpec] = &[
    s_field!("Velocity", Some("rotations per second"), 2, 19, 1.0 / 512.0, 0.0),
    s_field!("Position", Some("rotations"), 21, 27, 1.0 / 4096.0, 0.0),
    s_field!("Acceleration", Some("rotations per second²"), 48, 14, 0.25, 0.0),
];

static TALON_2E00_FIELDS: &[FieldSpec] = &[
    e_field!("ControlMode", 30, 8, ENUM_CONTROL_MODE),
    bit_field!("MotionMagicAtTarget", 59),
    bit_field!("MotionMagicIsRunning", 60),
    e_field!("RobotEnable", 61, 1, ENUM_ENABLE),
    e_field!("DeviceEnable", 62, 1, ENUM_ENABLE),
    s_field!("PIDDutyCycle_IntegratedAccum", Some("fractional"), 0, 18, 1.0 / 1024.0, 0.0),
    s_field!("PIDMotorVoltage_IntegratedAccum", Some("V"), 0, 18, 0.01, 0.0),
    s_field!("PIDTorqueCurrent_IntegratedAccum", Some("A"), 0, 18, 0.1, 0.0),
    s_field!("PIDDutyCycle_FeedForward", Some("fractional"), 18, 12, 1.0 / 1024.0, 0.0),
    s_field!("PIDMotorVoltage_FeedForward", Some("V"), 18, 12, 0.02, 0.0),
    s_field!("PIDTorqueCurrent_FeedForward", Some("A"), 18, 12, 0.2, 0.0),
];

static TALON_2E40_FIELDS: &[FieldSpec] = &[
    f32_field!("PIDPosition_Reference", Some("rotations"), 0),
    f32_field!("PIDVelocity_Reference", Some("rotations per second"), 0),
    f31_field!("PIDPosition_ClosedLoopError", Some("rotations"), 32),
    f31_field!("PIDVelocity_ClosedLoopError", Some("rotations per second"), 32),
];

static TALON_2E80_FIELDS: &[FieldSpec] = &[
    u_field!("ClosedLoopSlot", None, 0, 2, 1.0, 0.0),
    e_field!("ConnectedMotor", 2, 4, ENUM_CONNECTED_MOTOR),
    s_field!("PIDDutyCycle_ProportionalOutput", Some("fractional"), 8, 18, 1.0 / 1024.0, 0.0),
    s_field!("PIDMotorVoltage_ProportionalOutput", Some("V"), 8, 18, 0.01, 0.0),
    s_field!("PIDTorqueCurrent_ProportionalOutput", Some("A"), 8, 18, 0.1, 0.0),
    s_field!("PIDDutyCycle_DerivativeOutput", Some("fractional"), 26, 18, 1.0 / 1024.0, 0.0),
    s_field!("PIDMotorVoltage_DerivativeOutput", Some("V"), 26, 18, 0.01, 0.0),
    s_field!("PIDTorqueCurrent_DerivativeOutput", Some("A"), 26, 18, 0.1, 0.0),
    s_field!("PIDDutyCycle_Output", Some("fractional"), 44, 18, 1.0 / 1024.0, 0.0),
    s_field!("PIDMotorVoltage_Output", Some("V"), 44, 18, 0.01, 0.0),
    s_field!("PIDTorqueCurrent_Output", Some("A"), 44, 18, 0.1, 0.0),
];

static TALON_2EC0_FIELDS: &[FieldSpec] = &[
    e_field!("MotorOutputStatus", 17, 3, ENUM_MOTOR_OUTPUT_STATUS),
    s_field!("PIDPosition_ReferenceSlope", Some("rotations per second"), 0, 16, 1.0 / 64.0, 0.0),
    s_field!("PIDVelocity_ReferenceSlope", Some("rotations per second²"), 0, 16, 1.0 / 64.0, 0.0),
];

const fn build_talon_fd_fields() -> [FieldSpec; 47] {
    let dummy = FieldSpec {
        name: "",
        unit: None,
        bit_offset: 0,
        bit_width: 1,
        encoding: FieldEncoding::Unsigned {
            scale: 1.0,
            offset: 0.0,
        },
    };
    let mut out = [dummy; 47];
    let chunks: [(&[FieldSpec], u16); 8] = [
        (TALON_2C40_FIELDS, 0),
        (TALON_2D40_FIELDS, 64),
        (TALON_2D80_FIELDS, 128),
        (TALON_2DC0_FIELDS, 192),
        (TALON_2E00_FIELDS, 256),
        (TALON_2E40_FIELDS, 320),
        (TALON_2E80_FIELDS, 384),
        (TALON_2EC0_FIELDS, 448),
    ];
    let mut dst = 0usize;
    let mut c = 0usize;
    while c < chunks.len() {
        let (slice, base) = chunks[c];
        let mut i = 0usize;
        while i < slice.len() {
            let mut f = slice[i];
            f.bit_offset += base;
            out[dst] = f;
            dst += 1;
            i += 1;
        }
        c += 1;
    }
    assert!(dst == 47);
    out
}

static TALON_2B40_FD_FIELDS_ARR: [FieldSpec; 47] = build_talon_fd_fields();
static TALON_2B40_FD_FIELDS: &[FieldSpec] = &TALON_2B40_FD_FIELDS_ARR;

static TALON_2B80_DIFF_FIELDS: &[FieldSpec] = &[
    // Chunk 0 (0..64)
    e_field!("DifferentialControlMode", 29, 8, ENUM_DIFF_CONTROL_MODE),
    s_field!("DifferentialDutyCycle", Some("fractional"), 2, 16, 1.0 / 1024.0, 0.0),
    s_field!("DifferentialMotorVoltage", Some("V"), 2, 16, 0.01, 0.0),
    s_field!("DifferentialTorqueCurrent", Some("A"), 2, 16, 0.01, 0.0),
    s_field!("Differential_PIDDutyCycle_IntegratedAccum", Some("fractional"), 37, 15, 1.0 / 1024.0, 0.0),
    s_field!("Differential_PIDMotorVoltage_IntegratedAccum", Some("V"), 37, 15, 0.01, 0.0),
    s_field!("Differential_PIDTorqueCurrent_IntegratedAccum", Some("A"), 37, 15, 0.1, 0.0),
    s_field!("Differential_PIDDutyCycle_FeedForward", Some("fractional"), 52, 12, 1.0 / 1024.0, 0.0),
    s_field!("Differential_PIDMotorVoltage_FeedForward", Some("V"), 52, 12, 0.02, 0.0),
    s_field!("Differential_PIDTorqueCurrent_FeedForward", Some("A"), 52, 12, 0.2, 0.0),
    // Chunk 1 (64..128)
    s_field!("DifferentialAverageVelocity", Some("rotations per second"), 66, 19, 1.0 / 512.0, 0.0),
    s_field!("DifferentialAveragePosition", Some("rotations"), 85, 27, 1.0 / 4096.0, 0.0),
    // Chunk 2 (128..192)
    s_field!("DifferentialDifferenceVelocity", Some("rotations per second"), 130, 19, 1.0 / 512.0, 0.0),
    s_field!("DifferentialDifferencePosition", Some("rotations"), 149, 27, 1.0 / 4096.0, 0.0),
    // Chunk 3 (192..256)
    f32_field!("Differential_PIDPosition_Reference", Some("rotations"), 192),
    f32_field!("Differential_PIDVelocity_Reference", Some("rotations per second"), 192),
    f31_field!("Differential_PIDPosition_ClosedLoopError", Some("rotations"), 224),
    f31_field!("Differential_PIDVelocity_ClosedLoopError", Some("rotations per second"), 224),
    // Chunk 4 (256..320)
    u_field!("DifferentialClosedLoopSlot", None, 256, 2, 1.0, 0.0),
    s_field!("Differential_PIDDutyCycle_ProportionalOutput", Some("fractional"), 264, 18, 1.0 / 1024.0, 0.0),
    s_field!("Differential_PIDMotorVoltage_ProportionalOutput", Some("V"), 264, 18, 0.01, 0.0),
    s_field!("Differential_PIDTorqueCurrent_ProportionalOutput", Some("A"), 264, 18, 0.1, 0.0),
    s_field!("Differential_PIDDutyCycle_DerivativeOutput", Some("fractional"), 282, 18, 1.0 / 1024.0, 0.0),
    s_field!("Differential_PIDMotorVoltage_DerivativeOutput", Some("V"), 282, 18, 0.01, 0.0),
    s_field!("Differential_PIDTorqueCurrent_DerivativeOutput", Some("A"), 282, 18, 0.1, 0.0),
    s_field!("Differential_PIDDutyCycle_Output", Some("fractional"), 300, 18, 1.0 / 1024.0, 0.0),
    s_field!("Differential_PIDMotorVoltage_Output", Some("V"), 300, 18, 0.01, 0.0),
    s_field!("Differential_PIDTorqueCurrent_Output", Some("A"), 300, 18, 0.1, 0.0),
    // Chunk 5 (320..384)
    s_field!("Differential_PIDPosition_ReferenceSlope", Some("rotations per second"), 320, 16, 1.0 / 64.0, 0.0),
    s_field!("Differential_PIDVelocity_ReferenceSlope", Some("rotations per second²"), 320, 16, 1.0 / 64.0, 0.0),
];

static TALON_3040_CONSTANTS_FIELDS: &[FieldSpec] = &[
    u_field!("MotorKT", Some("Nm/A"), 0, 10, 0.000025, 0.0),
    u_field!("MotorKV", Some("RPM/V"), 10, 11, 1.0, 0.0),
    u_field!("MotorStallCurrent", Some("A"), 21, 11, 1.0, 0.0),
];

static TALON_4740_FAULTS_FIELDS: &[FieldSpec] = &[
    u_field!("FaultField", None, 0, 32, 1.0, 0.0),
    u_field!("StickyFaultField", None, 32, 32, 1.0, 0.0),
    bit_field!("Fault_Hardware", 0),
    bit_field!("StickyFault_Hardware", 32),
    bit_field!("Fault_ProcTemp", 1),
    bit_field!("StickyFault_ProcTemp", 33),
    bit_field!("Fault_DeviceTemp", 2),
    bit_field!("StickyFault_DeviceTemp", 34),
    bit_field!("Fault_Undervoltage", 3),
    bit_field!("StickyFault_Undervoltage", 35),
    bit_field!("Fault_BootDuringEnable", 4),
    bit_field!("StickyFault_BootDuringEnable", 36),
    bit_field!("Fault_UnlicensedFeatureInUse", 5),
    bit_field!("StickyFault_UnlicensedFeatureInUse", 37),
    bit_field!("Fault_StaticBrakeDisabled", 6),
    bit_field!("StickyFault_StaticBrakeDisabled", 38),
    bit_field!("Fault_UsingFusedCANcoderWhileUnlicensed", 7),
    bit_field!("StickyFault_UsingFusedCANcoderWhileUnlicensed", 39),
    bit_field!("Fault_SupplyCurrLimit", 8),
    bit_field!("StickyFault_SupplyCurrLimit", 40),
    bit_field!("Fault_StatorCurrLimit", 9),
    bit_field!("StickyFault_StatorCurrLimit", 41),
    bit_field!("Fault_FusedSensorOutOfSync", 10),
    bit_field!("StickyFault_FusedSensorOutOfSync", 42),
    bit_field!("Fault_RemoteSensorDataInvalid", 11),
    bit_field!("StickyFault_RemoteSensorDataInvalid", 43),
    bit_field!("Fault_MissingHardLimitRemote", 12),
    bit_field!("StickyFault_MissingHardLimitRemote", 44),
    bit_field!("Fault_MissingSoftLimitRemote", 13),
    bit_field!("StickyFault_MissingSoftLimitRemote", 45),
    bit_field!("Fault_ForwardSoftLimit", 14),
    bit_field!("StickyFault_ForwardSoftLimit", 46),
    bit_field!("Fault_ReverseSoftLimit", 15),
    bit_field!("StickyFault_ReverseSoftLimit", 47),
    bit_field!("Fault_ForwardHardLimit", 16),
    bit_field!("StickyFault_ForwardHardLimit", 48),
    bit_field!("Fault_ReverseHardLimit", 17),
    bit_field!("StickyFault_ReverseHardLimit", 49),
    bit_field!("Fault_OverSupplyV", 18),
    bit_field!("StickyFault_OverSupplyV", 50),
    bit_field!("Fault_UnstableSupplyV", 19),
    bit_field!("StickyFault_UnstableSupplyV", 51),
    bit_field!("Fault_RemoteSensorPosOverflow", 20),
    bit_field!("StickyFault_RemoteSensorPosOverflow", 52),
    bit_field!("Fault_MissingDifferentialFX", 21),
    bit_field!("StickyFault_MissingDifferentialFX", 53),
    bit_field!("Fault_RemoteSensorReset", 22),
    bit_field!("StickyFault_RemoteSensorReset", 54),
    bit_field!("Fault_BridgeBrownout", 23),
    bit_field!("StickyFault_BridgeBrownout", 55),
    bit_field!("Fault_RotorFault1", 24),
    bit_field!("StickyFault_RotorFault1", 56),
    bit_field!("Fault_RotorFault2", 25),
    bit_field!("StickyFault_RotorFault2", 57),
];

// ============================================================================
// CANcoder CAN FD frames (0x65042bc0, 0x65044740, 0x65046bc0)
// ============================================================================

static CANCODER_2BC0_FIELDS: &[FieldSpec] = &[
    s_field!("Velocity", Some("rotations per second"), 0, 19, 1.0 / 512.0, 0.0),
    s_field!("Position", Some("rotations"), 19, 27, 1.0 / 4096.0, 0.0),
    s_field!("AbsolutePosition", Some("rotations"), 46, 13, 1.0 / 4096.0, 0.0),
    s_field!("UnfilteredVelocity", Some("rotations per second"), 64, 19, 1.0 / 512.0, 0.0),
    s_field!("PositionSinceBoot", Some("rotations"), 83, 27, 1.0 / 4096.0, 0.0),
    u_field!("SupplyVoltage", Some("V"), 128, 8, 0.05, 4.0),
    e_field!("MagnetHealth", 142, 2, ENUM_MAGNET_HEALTH),
];

static CANCODER_4740_FAULTS_FIELDS: &[FieldSpec] = &[
    u_field!("FaultField", None, 0, 32, 1.0, 0.0),
    u_field!("StickyFaultField", None, 32, 32, 1.0, 0.0),
    bit_field!("Fault_Hardware", 0),
    bit_field!("StickyFault_Hardware", 32),
    bit_field!("Fault_Undervoltage", 3),
    bit_field!("StickyFault_Undervoltage", 35),
    bit_field!("Fault_BootDuringEnable", 4),
    bit_field!("StickyFault_BootDuringEnable", 36),
    bit_field!("Fault_UnlicensedFeatureInUse", 5),
    bit_field!("StickyFault_UnlicensedFeatureInUse", 37),
    bit_field!("Fault_BadMagnet", 6),
    bit_field!("StickyFault_BadMagnet", 38),
];

// ============================================================================
// Pigeon2 CAN FD frames (0x75042c00, 0x750433c0, 0x75043400, 0x75044740, 0x75046bc0)
// ============================================================================

const PIGEON_YAW_SCALE: f64 = 360.0 / 131_072.0;
const PIGEON_ANGLE_SCALE: f64 = 360.0 / 8_192.0;
const PIGEON_QUAT_SCALE: f64 = 1.0 / 8_191.0;
const PIGEON_GRAV_SCALE: f64 = 1.0 / 32_767.0;
const PIGEON_GYRO_DEV_SCALE: f64 = 1.0 / 16.4;

static PIGEON2_2C00_FIELDS: &[FieldSpec] = &[
    s_field!("Yaw", Some("deg"), 0, 28, PIGEON_YAW_SCALE, 0.0),
    s_field!("Pitch", Some("deg"), 28, 12, PIGEON_ANGLE_SCALE, 0.0),
    s_field!("Roll", Some("deg"), 40, 13, PIGEON_ANGLE_SCALE, 0.0),
    sc_field!("QuatW", None, 64, 14, PIGEON_QUAT_SCALE, -1.0, 1.0),
    sc_field!("QuatX", None, 78, 14, PIGEON_QUAT_SCALE, -1.0, 1.0),
    sc_field!("QuatY", None, 92, 14, PIGEON_QUAT_SCALE, -1.0, 1.0),
    sc_field!("QuatZ", None, 106, 14, PIGEON_QUAT_SCALE, -1.0, 1.0),
    sc_field!("GravityVectorX", None, 128, 16, PIGEON_GRAV_SCALE, -1.0, 1.0),
    sc_field!("GravityVectorY", None, 144, 16, PIGEON_GRAV_SCALE, -1.0, 1.0),
    sc_field!("GravityVectorZ", None, 160, 16, PIGEON_GRAV_SCALE, -1.0, 1.0),
    s_field!("Temperature", Some("℃"), 192, 16, 1.0 / 256.0, 0.0),
    bool_field!("TemperatureCompensationDisabled", 216),
    bool_field!("NoMotionEnabled", 217),
    u_field!("NoMotionCount", None, 228, 4, 1.0, 0.0),
    u_field!("UpTime", Some("s"), 248, 8, 1.0, 0.0),
    s_field!("AccumGyroX", Some("deg"), 256, 20, PIGEON_ANGLE_SCALE, 0.0),
    s_field!("AccumGyroY", Some("deg"), 276, 20, PIGEON_ANGLE_SCALE, 0.0),
    s_field!("AccumGyroZ", Some("deg"), 296, 20, PIGEON_ANGLE_SCALE, 0.0),
    s_field!("AngularVelocityXWorld", Some("dps"), 320, 20, 1.0 / 256.0, 0.0),
    s_field!("AngularVelocityYWorld", Some("dps"), 340, 20, 1.0 / 256.0, 0.0),
    s_field!("AngularVelocityZWorld", Some("dps"), 360, 20, 1.0 / 256.0, 0.0),
    s_field!("AccelerationX", Some("g"), 384, 16, 1.0 / 16_384.0, 0.0),
    s_field!("AccelerationY", Some("g"), 400, 16, 1.0 / 16_384.0, 0.0),
    s_field!("AccelerationZ", Some("g"), 416, 16, 1.0 / 16_384.0, 0.0),
    u_field!("SupplyVoltage", Some("V"), 448, 16, 1.0 / 2_048.0, 0.0),
];

static PIGEON2_33C0_FIELDS: &[FieldSpec] = &[
    s_field!("AngularVelocityXDevice", Some("dps"), 64, 16, PIGEON_GYRO_DEV_SCALE, 0.0),
    s_field!("AngularVelocityYDevice", Some("dps"), 80, 16, PIGEON_GYRO_DEV_SCALE, 0.0),
    s_field!("AngularVelocityZDevice", Some("dps"), 96, 16, PIGEON_GYRO_DEV_SCALE, 0.0),
];

static PIGEON2_3400_FIELDS: &[FieldSpec] = &[
    s_field!("MagneticFieldX", Some("uT"), 80, 16, 0.6, 0.0),
    s_field!("MagneticFieldY", Some("uT"), 96, 16, 0.6, 0.0),
    s_field!("MagneticFieldZ", Some("uT"), 112, 16, 0.6, 0.0),
    s_field!("RawMagneticFieldX", Some("uT"), 128, 16, 0.6, 0.0),
    s_field!("RawMagneticFieldY", Some("uT"), 144, 16, 0.6, 0.0),
    s_field!("RawMagneticFieldZ", Some("uT"), 160, 16, 0.6, 0.0),
];

static PIGEON2_4740_FAULTS_FIELDS: &[FieldSpec] = &[
    u_field!("FaultField", None, 0, 32, 1.0, 0.0),
    u_field!("StickyFaultField", None, 32, 32, 1.0, 0.0),
    bit_field!("Fault_Hardware", 0),
    bit_field!("StickyFault_Hardware", 32),
    bit_field!("Fault_Undervoltage", 3),
    bit_field!("StickyFault_Undervoltage", 35),
    bit_field!("Fault_BootDuringEnable", 4),
    bit_field!("StickyFault_BootDuringEnable", 36),
    bit_field!("Fault_UnlicensedFeatureInUse", 5),
    bit_field!("StickyFault_UnlicensedFeatureInUse", 37),
    bit_field!("Fault_BootupAccelerometer", 10),
    bit_field!("StickyFault_BootupAccelerometer", 42),
    bit_field!("Fault_BootupGyroscope", 11),
    bit_field!("StickyFault_BootupGyroscope", 43),
    bit_field!("Fault_BootupMagnetometer", 12),
    bit_field!("StickyFault_BootupMagnetometer", 44),
    bit_field!("Fault_BootIntoMotion", 13),
    bit_field!("StickyFault_BootIntoMotion", 45),
    bit_field!("Fault_DataAcquiredLate", 14),
    bit_field!("StickyFault_DataAcquiredLate", 46),
    bit_field!("Fault_LoopTimeSlow", 15),
    bit_field!("StickyFault_LoopTimeSlow", 47),
    bit_field!("Fault_SaturatedMagnetometer", 17),
    bit_field!("StickyFault_SaturatedMagnetometer", 49),
    bit_field!("Fault_SaturatedAccelerometer", 18),
    bit_field!("StickyFault_SaturatedAccelerometer", 50),
    bit_field!("Fault_SaturatedGyroscope", 19),
    bit_field!("StickyFault_SaturatedGyroscope", 51),
];

// ============================================================================
// CANdle Classic CAN frames (0x36045b80, 0x36044740, 0x36046bc0)
// ============================================================================

static CANDLE_5B80_FIELDS: &[FieldSpec] = &[
    u_field!("SupplyVoltage", Some("V"), 3, 15, 0.001, 0.0),
    u_field!("FiveVRailVoltage", Some("V"), 18, 10, 0.01, 0.0),
    u_field!("OutputCurrent", Some("A"), 28, 10, 0.01, 0.0),
    s_field!("DeviceTemp", Some("℃"), 38, 8, 1.0, 0.0),
    u_field!("VBatModulation", Some("frac"), 46, 9, 1.0 / 256.0, 0.0),
    u_field!("MaxSimultaneousAnimationCount", None, 55, 8, 1.0, 0.0),
];

static CANDLE_4740_FAULTS_FIELDS: &[FieldSpec] = &[
    u_field!("FaultField", None, 0, 32, 1.0, 0.0),
    u_field!("StickyFaultField", None, 32, 32, 1.0, 0.0),
    bit_field!("Fault_Hardware", 0),
    bit_field!("StickyFault_Hardware", 32),
    bit_field!("Fault_Undervoltage", 3),
    bit_field!("StickyFault_Undervoltage", 35),
    bit_field!("Fault_BootDuringEnable", 4),
    bit_field!("StickyFault_BootDuringEnable", 36),
    bit_field!("Fault_UnlicensedFeatureInUse", 5),
    bit_field!("StickyFault_UnlicensedFeatureInUse", 37),
    bit_field!("Fault_Overvoltage", 6),
    bit_field!("StickyFault_Overvoltage", 38),
    bit_field!("Fault_5VTooHigh", 7),
    bit_field!("StickyFault_5VTooHigh", 39),
    bit_field!("Fault_5VTooLow", 8),
    bit_field!("StickyFault_5VTooLow", 40),
    bit_field!("Fault_Thermal", 9),
    bit_field!("StickyFault_Thermal", 41),
    bit_field!("Fault_SoftwareFuse", 10),
    bit_field!("StickyFault_SoftwareFuse", 42),
    bit_field!("Fault_ShortCircuit", 11),
    bit_field!("StickyFault_ShortCircuit", 43),
];

// ============================================================================
// Master Frame Catalog Lookup
// ============================================================================

pub(crate) static ALL_FRAME_SPECS: &[FrameSpec] = &[
    // TalonFX Classic CAN (11 frames)
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x2204_2c40, payload_len: 8, fields: TALON_2C40_FIELDS },
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x2204_2d40, payload_len: 8, fields: TALON_2D40_FIELDS },
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x2204_2d80, payload_len: 8, fields: TALON_2D80_FIELDS },
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x2204_2dc0, payload_len: 8, fields: TALON_2DC0_FIELDS },
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x2204_2e00, payload_len: 8, fields: TALON_2E00_FIELDS },
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x2204_2e40, payload_len: 8, fields: TALON_2E40_FIELDS },
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x2204_2e80, payload_len: 8, fields: TALON_2E80_FIELDS },
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x2204_2ec0, payload_len: 8, fields: TALON_2EC0_FIELDS },
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x2204_3040, payload_len: 8, fields: TALON_3040_CONSTANTS_FIELDS },
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x2204_4740, payload_len: 8, fields: TALON_4740_FAULTS_FIELDS },
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x2204_6bc0, payload_len: 6, fields: VERSION_FIELDS },
    // TalonFX CAN FD (5 frames)
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x6204_2b40, payload_len: 64, fields: TALON_2B40_FD_FIELDS },
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x6204_2b80, payload_len: 48, fields: TALON_2B80_DIFF_FIELDS },
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x6204_3040, payload_len: 8, fields: TALON_3040_CONSTANTS_FIELDS },
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x6204_4740, payload_len: 8, fields: TALON_4740_FAULTS_FIELDS },
    FrameSpec { device_type: "TalonFX", base_arb_id: 0x6204_6bc0, payload_len: 6, fields: VERSION_FIELDS },
    // CANcoder CAN FD (3 frames)
    FrameSpec { device_type: "CANcoder", base_arb_id: 0x6504_2bc0, payload_len: 32, fields: CANCODER_2BC0_FIELDS },
    FrameSpec { device_type: "CANcoder", base_arb_id: 0x6504_4740, payload_len: 8, fields: CANCODER_4740_FAULTS_FIELDS },
    FrameSpec { device_type: "CANcoder", base_arb_id: 0x6504_6bc0, payload_len: 6, fields: VERSION_FIELDS },
    // Pigeon2 CAN FD (5 frames)
    FrameSpec { device_type: "Pigeon2", base_arb_id: 0x7504_2c00, payload_len: 64, fields: PIGEON2_2C00_FIELDS },
    FrameSpec { device_type: "Pigeon2", base_arb_id: 0x7504_33c0, payload_len: 16, fields: PIGEON2_33C0_FIELDS },
    FrameSpec { device_type: "Pigeon2", base_arb_id: 0x7504_3400, payload_len: 24, fields: PIGEON2_3400_FIELDS },
    FrameSpec { device_type: "Pigeon2", base_arb_id: 0x7504_4740, payload_len: 8, fields: PIGEON2_4740_FAULTS_FIELDS },
    FrameSpec { device_type: "Pigeon2", base_arb_id: 0x7504_6bc0, payload_len: 6, fields: VERSION_FIELDS },
    // CANdle Classic CAN (3 frames)
    FrameSpec { device_type: "CANdle", base_arb_id: 0x3604_5b80, payload_len: 8, fields: CANDLE_5B80_FIELDS },
    FrameSpec { device_type: "CANdle", base_arb_id: 0x3604_4740, payload_len: 8, fields: CANDLE_4740_FAULTS_FIELDS },
    FrameSpec { device_type: "CANdle", base_arb_id: 0x3604_6bc0, payload_len: 6, fields: VERSION_FIELDS },
];

/// Fast O(1) lookup of a device frame specification by masked arbitration ID and payload length.
#[inline]
pub(crate) fn lookup_device_frame(arb_id: u32, payload_len: usize) -> Option<&'static FrameSpec> {
    let base = arb_id & !0x3F;
    let spec = match base {
        // Hot path: CAN FD bundled frames first
        0x6204_2b40 => &ALL_FRAME_SPECS[11],
        0x6504_2bc0 => &ALL_FRAME_SPECS[16],
        0x7504_2c00 => &ALL_FRAME_SPECS[19],
        0x6204_2b80 => &ALL_FRAME_SPECS[12],
        // TalonFX classic CAN
        0x2204_2c40 => &ALL_FRAME_SPECS[0],
        0x2204_2d40 => &ALL_FRAME_SPECS[1],
        0x2204_2d80 => &ALL_FRAME_SPECS[2],
        0x2204_2dc0 => &ALL_FRAME_SPECS[3],
        0x2204_2e00 => &ALL_FRAME_SPECS[4],
        0x2204_2e40 => &ALL_FRAME_SPECS[5],
        0x2204_2e80 => &ALL_FRAME_SPECS[6],
        0x2204_2ec0 => &ALL_FRAME_SPECS[7],
        0x2204_3040 => &ALL_FRAME_SPECS[8],
        0x2204_4740 => &ALL_FRAME_SPECS[9],
        0x2204_6bc0 => &ALL_FRAME_SPECS[10],
        // TalonFX CAN FD auxiliary
        0x6204_3040 => &ALL_FRAME_SPECS[13],
        0x6204_4740 => &ALL_FRAME_SPECS[14],
        0x6204_6bc0 => &ALL_FRAME_SPECS[15],
        // CANcoder auxiliary
        0x6504_4740 => &ALL_FRAME_SPECS[17],
        0x6504_6bc0 => &ALL_FRAME_SPECS[18],
        // Pigeon2 auxiliary
        0x7504_33c0 => &ALL_FRAME_SPECS[20],
        0x7504_3400 => &ALL_FRAME_SPECS[21],
        0x7504_4740 => &ALL_FRAME_SPECS[22],
        0x7504_6bc0 => &ALL_FRAME_SPECS[23],
        // CANdle classic CAN
        0x3604_5b80 => &ALL_FRAME_SPECS[24],
        0x3604_4740 => &ALL_FRAME_SPECS[25],
        0x3604_6bc0 => &ALL_FRAME_SPECS[26],
        _ => return None,
    };
    if payload_len >= spec.payload_len as usize {
        Some(spec)
    } else {
        None
    }
}

/// Extract the 6-bit CAN device ID (`0..=63`) from a standard FRC arbitration ID.
#[inline]
pub(crate) const fn device_id_from_arb(arb_id: u32) -> u8 {
    (arb_id & 0x3F) as u8
}

/// Compact device identity key (`(bus_index, device_type_code, device_id)`) for per-device
/// `Timestamp` and `ResetCount` tracking.
#[inline]
pub(crate) const fn device_key(bus_index: u8, arb_id: u32) -> u32 {
    let dev_type = (arb_id >> 24) & 0x1F;
    let dev_id = arb_id & 0x3F;
    ((bus_index as u32) << 16) | (dev_type << 8) | dev_id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_catalog_fields_fit_within_payload_and_valid_enums() {
        for spec in ALL_FRAME_SPECS {
            assert!(
                spec.payload_len <= 64,
                "frame {:08x} payload_len {} > 64",
                spec.base_arb_id,
                spec.payload_len
            );
            let max_bits = (spec.payload_len as usize) * 8;
            for f in spec.fields {
                assert!(
                    (1..=32).contains(&f.bit_width),
                    "field {} invalid width {}",
                    f.name,
                    f.bit_width
                );
                assert!(
                    (f.bit_offset as usize) + (f.bit_width as usize) <= max_bits,
                    "field {} ({}..{}) exceeds frame {:08x} ({} bits)",
                    f.name,
                    f.bit_offset,
                    f.bit_offset as usize + f.bit_width as usize,
                    spec.base_arb_id,
                    max_bits
                );
                if let FieldEncoding::Enum { dict } = f.encoding {
                    assert_eq!(
                        dict.last().copied(),
                        Some("Unknown"),
                        "enum field {} dictionary must end with \"Unknown\"",
                        f.name
                    );
                }
            }
            // Verify lookup returns this exact frame for any device ID 0..=63.
            let found = lookup_device_frame(spec.base_arb_id | 42, spec.payload_len as usize);
            assert!(found.is_some());
            assert_eq!(found.unwrap().base_arb_id, spec.base_arb_id);
        }
    }

    #[test]
    fn talon_classic_chunks_match_canfd_bundled_frame() {
        let fd_spec = lookup_device_frame(0x6204_2b40 | 7, 64).unwrap();
        let classic_bases = [
            0x2204_2c40u32,
            0x2204_2d40,
            0x2204_2d80,
            0x2204_2dc0,
            0x2204_2e00,
            0x2204_2e40,
            0x2204_2e80,
            0x2204_2ec0,
        ];

        // Deterministic 64-byte payload covering signed, unsigned, float, and enum fields.
        let mut payload = [0u8; 64];
        let mut seed = 0x1234_5678_9abc_def0u64;
        for b in &mut payload {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = seed as u8;
        }

        let mut classic_decoded: Vec<(&'static str, Option<&'static str>, SignalType, String)> =
            Vec::new();
        for (chunk_idx, &base) in classic_bases.iter().enumerate() {
            let spec = lookup_device_frame(base | 7, 8).unwrap();
            let slice = &payload[chunk_idx * 8..(chunk_idx + 1) * 8];
            for f in spec.fields {
                let val_str = if f.is_enum() {
                    f.decode_enum(slice).1.to_owned()
                } else {
                    format!("{:.12}", f.decode_f64(slice))
                };
                classic_decoded.push((f.name, f.unit, f.signal_type(), val_str));
            }
        }

        assert_eq!(classic_decoded.len(), fd_spec.fields.len());
        for (idx, f) in fd_spec.fields.iter().enumerate() {
            let val_str = if f.is_enum() {
                f.decode_enum(&payload).1.to_owned()
            } else {
                format!("{:.12}", f.decode_f64(&payload))
            };
            assert_eq!(
                (f.name, f.unit, f.signal_type(), val_str),
                classic_decoded[idx],
                "mismatch at field {}",
                f.name
            );
        }
    }
}
