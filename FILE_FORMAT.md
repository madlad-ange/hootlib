# `.hoot` Binary Protocol & File Format Specification

This document specifies the `.hoot` binary telemetry protocol in implementation-ready detail,
derived purely from empirical analysis of paired `.hoot` and `.wpilog` data files. Only
functional interoperability facts verified directly in those files are documented here.

> **Independent Project Notice:** This specification is not affiliated with, sponsored by, or
> endorsed by Cross The Road Electronics (CTRE).

---

## 0. Underlying Technologies & Invention Dates

Nothing in the `.hoot` container is a novel cryptographic or compression primitive; the format
strings together classic, textbook building blocks that are decades old:

| Format Layer | Underlying Technology | Year Invented / Published |
| --- | --- | --- |
| Layer 0 (Header) | ASCII (`ASA X3.4-1963`), C NUL-terminated strings, Unix epoch time | **1963** / **1970** |
| Layer 1 (Entropy) | Static Huffman prefix coding (David A. Huffman) | **1952** |
| Layer 2 (Framing) | Controller Area Network (CAN, Bosch) & CAN FD flexible DLC table | **1986** (CAN) / **2012** (CAN FD) |
| Layer 3 (Payloads) | Byte-wise additive delta coding / DPCM (C. Chapin Cutler, Bell Labs) | **1950** |
| Layer 4 (Fields) | Two's-complement packed bitfields & IEEE-754 floating point | **1945** (two's complement) / **1985** (IEEE 754) |

---

## 1. High-Level Pipeline

A `.hoot` file is a single sequential binary stream organized into five layers:

```text
+-------------------------------------------------------------------+
| Layer 0: Fixed 80-byte Uncompressed Header (bytes 0..80)          |
+-------------------------------------------------------------------+
| Layer 1: Continuous LSB-First Static Prefix-Coded Bitstream       |
|          (256 byte symbols + 11-bit EOF terminator, bytes 80..)   |
+-------------------------------------------------------------------+
            |  (decompress stream of bytes)
            v
+-------------------------------------------------------------------+
| Layer 2: Sequence of Variable-Length Records                      |
|          [10-byte Record Header] + [payload_len delta bytes]      |
+-------------------------------------------------------------------+
            |  (per-(arb_id, bus_index) byte-wise wrapping_add)
            v
+-------------------------------------------------------------------+
| Layer 3: Reconstructed Physical CAN / CAN-FD Frame Payloads       |
+-------------------------------------------------------------------+
            |  (dispatch by arb_id)
            v
+-------------------------------+-----------------------------------+
| Layer 4a: Hardware Telemetry  | Layer 4b: Custom Signals          |
| Bit-packed LE fields +        | 0xe1 (name def) / 0xe0 (value)    |
| Timestamp & ResetCount        | multiplexed on CAN arb_id space   |
+-------------------------------+-----------------------------------+
```

There is no seek index, block framing, LZ77 dictionary, or checksum layer. Decoding must
proceed sequentially from byte `80`.

---

## 2. Layer 0 — Fixed 80-Byte File Header

Bytes `0..80` are stored uncompressed:

| Offset | Length | Type | Description |
| --- | --- | --- | --- |
| `0..64` | 64 | Null-padded ASCII | Bus / source name (e.g., `"roboRIO Native CAN Bus"`, `"canivore"`) |
| `64..70` | 6 | Null-padded ASCII | Optional interface/firmware version string (e.g., `"26.0.0"`; all `0x00` on native roboRIO) |
| `70` | 1 | `u8` | Protocol compliancy version (verified: `0x13` = 19) |
| `71` | 1 | `u8` | Container format layout version (verified: `0x01`) |
| `72..80` | 8 | `u64` LE | Recording start timestamp in Unix epoch seconds |

### Header Validation & Bus Normalization

- A reader supporting this revision checks `bytes.len() >= 80`, `bytes[70] == 0x13`,
  `bytes[71] == 0x01`, a non-empty printable ASCII source name (`0x20..=0x7E` up to the first
  NUL), and a printable ASCII (or empty) version string.
- `"roboRIO Native CAN Bus"` is conventionally normalized to `"rio"`.

---

## 3. Layer 1 — Static LSB-First Prefix Code (Entropy Layer)

Bytes `80..` contain a continuous **LSB-first** bit stream (bit `0` of byte `80` is consumed
first). Each symbol decodes either to a literal byte (`0x00..=0xFF`) or to the stream end
marker (`EOF = 256`).

- **Maximum codeword length**: `11` bits (`2^11 = 2048` slots in a single-level decode LUT).
- **Completeness**: Exact Kraft sum `sum(2^(11 - len_i)) == 2048` (no invalid prefixes exist
  for any 11-bit window).
- **Zero-byte fast path**: Symbol `0x00` has codeword `1` (`pattern = 0x001`, `len = 1`).
  Because unchanged delta bytes are `0x00`, a decoder with a `u64` LSB-first bit buffer can
  consume long zero runs in bulk via `bit_buf.trailing_ones()`.
- **EOF marker (`256`)**: `pattern = 0x0c0` (`00000011000` LSB-first), `len = 11`.

### Complete 257-Symbol Code Table

Each entry is formatted as `(hex_pattern, bit_len)`, where `hex_pattern` is the LSB-first bit
pattern (consume bit 0 first, then bit 1, ..., up to bit `bit_len - 1`):

```text
Sym    +0          +1          +2          +3          +4          +5          +6          +7
0x00: (0x001,  1) (0x01a,  6) (0x0ba,  8) (0x1c6,  9) (0x01e,  5) (0x09c,  9) (0x0a4,  9) (0x188,  9)
0x08: (0x17a,  9) (0x346, 10) (0x2fa, 10) (0x14a, 10) (0x22e, 10) (0x3d2, 10) (0x362, 10) (0x152, 10)
0x10: (0x048,  9) (0x35c, 10) (0x0ca, 10) (0x006,  7) (0x06e,  7) (0x2f2, 10) (0x1ec, 10) (0x0ec, 10)
0x18: (0x3ae, 10) (0x26c, 10) (0x06c, 10) (0x3cc, 10) (0x1b2, 10) (0x34c, 10) (0x14c, 10) (0x2cc, 10)
0x20: (0x092,  9) (0x0cc, 10) (0x0e4, 10) (0x2e4, 10) (0x052, 10) (0x164, 10) (0x3e4, 10) (0x02e, 10)
0x28: (0x146, 10) (0x1a4, 10) (0x024, 10) (0x3c4, 10) (0x162, 10) (0x144, 10) (0x3f8, 10) (0x184, 10)
0x30: (0x18a, 10) (0x3b8, 10) (0x0d8, 10) (0x138, 10) (0x082, 10) (0x338, 10) (0x038, 10) (0x398, 10)
0x38: (0x03a, 10) (0x2e8, 10) (0x358, 10) (0x018, 10) (0x2fc, 10) (0x0a8, 10) (0x2a8, 10) (0x1c4, 10)
0x40: (0x072,  8) (0x264, 10) (0x00e,  6) (0x1f8, 10) (0x242, 10) (0x278, 10) (0x304, 10) (0x026,  6)
0x48: (0x0f2, 10) (0x104, 10) (0x378, 10) (0x078, 10) (0x202, 10) (0x0f8, 10) (0x244, 10) (0x3d8, 10)
0x50: (0x3b2, 10) (0x2b8, 10) (0x0b8, 10) (0x1b8, 10) (0x2a2, 10) (0x158, 10) (0x298, 10) (0x118, 10)
0x58: (0x0b2, 10) (0x098, 10) (0x318, 10) (0x218, 10) (0x002, 10) (0x0e8, 10) (0x3a8, 10) (0x284, 10)
0x60: (0x05c,  9) (0x0c8, 10) (0x016,  5) (0x34a, 10) (0x0bc, 10) (0x090, 10) (0x190, 10) (0x130, 10)
0x68: (0x212, 10) (0x110, 10) (0x250, 10) (0x38a, 10) (0x2bc, 10) (0x3d0, 10) (0x0b0, 10) (0x210, 10)
0x70: (0x112, 10) (0x178, 10) (0x2c0, 10) (0x0d0, 10) (0x37c, 10) (0x2b0, 10) (0x2d0, 10) (0x010, 10)
0x78: (0x392, 10) (0x4c0, 11) (0x1c0, 10) (0x290, 10) (0x042, 10) (0x310, 10) (0x150, 10) (0x2ca, 10)
0x80: (0x000,  7) (0x0d2,  9) (0x0e2,  9) (0x1a2,  9) (0x08a,  9) (0x022,  9) (0x1c2,  9) (0x122,  9)
0x88: (0x13a,  9) (0x0c2,  9) (0x182,  9) (0x142,  9) (0x00a,  9) (0x102,  9) (0x1fc,  9) (0x1e2,  9)
0x90: (0x192, 10) (0x270, 10) (0x1d0, 10) (0x050, 10) (0x1bc, 10) (0x3c0, 10) (0x230, 10) (0x350, 10)
0x98: (0x312, 10) (0x390, 10) (0x330, 10) (0x030, 10) (0x07c, 10) (0x1b0, 10) (0x3b0, 10) (0x2d8, 10)
0xa0: (0x1e8,  9) (0x1a8, 10) (0x070, 10) (0x170, 10) (0x27c, 10) (0x3f0, 10) (0x0f0, 10) (0x370, 10)
0xa8: (0x1d2, 10) (0x1f0, 10) (0x1c8, 10) (0x2f0, 10) (0x3bc, 10) (0x088, 10) (0x008, 10) (0x028, 10)
0xb0: (0x252, 10) (0x148, 10) (0x288, 10) (0x208, 10) (0x17c, 10) (0x308, 10) (0x108, 10) (0x348, 10)
0xb8: (0x2b2, 10) (0x2c8, 10) (0x3c8, 10) (0x328, 10) (0x0fc, 10) (0x228, 10) (0x128, 10) (0x3a4, 10)
0xc0: (0x032,  8) (0x00c,  7) (0x060,  7) (0x014,  7) (0x02c,  7) (0x054,  7) (0x034,  7) (0x1d8, 10)
0xc8: (0x23a, 10) (0x058, 10) (0x198, 10) (0x258, 10) (0x282, 10) (0x074,  7) (0x238, 10) (0x2f8, 10)
0xd0: (0x30a, 10) (0x004, 10) (0x204, 10) (0x084, 10) (0x0a2, 10) (0x384, 10) (0x044, 10) (0x344, 10)
0xd8: (0x0fa, 10) (0x2c4, 10) (0x0c4, 10) (0x224, 10) (0x012, 10) (0x124, 10) (0x324, 10) (0x3ec, 10)
0xe0: (0x062,  9) (0x39c, 10) (0x064, 10) (0x364, 10) (0x352, 10) (0x1e4, 10) (0x04c, 10) (0x24c, 10)
0xe8: (0x1ae, 10) (0x1cc, 10) (0x16c, 10) (0x36c, 10) (0x10a, 10) (0x2ec, 10) (0x19c, 10) (0x15c, 10)
0xf0: (0x0ae,  9) (0x1ca,  9) (0x1f2,  9) (0x04a,  9) (0x0c6,  9) (0x07a,  9) (0x1fa,  9) (0x046,  9)
0xf8: (0x01c,  8) (0x12e,  9) (0x040,  8) (0x068,  8) (0x0dc,  8) (0x03c,  8) (0x020,  7) (0x02a,  6)
EOF : (0x0c0, 11)
```

### Decoding Lookup Table Construction

To build a single-level 2048-entry decode LUT:

```text
for sym in 0..=256:
    (pat, len) = CODES[sym]
    step = 1 << len
    for idx in (pat .. 2048).step_by(step):
        LUT[idx] = (sym, len)
```

At decode time, peek the low 11 bits (`bit_buf & 0x7FF`), look up `(sym, len)`, verify at
least `len` input bits remain, and shift `bit_buf >>= len`.

### Truncated / Unterminated Tails

Real-world logs flushed on fixed page boundaries (e.g., 16 KiB / 32 KiB / 64 KiB) commonly
omit the 11-bit `EOF` marker and end mid-record or mid-symbol.

- **Lenient recovery**: Track the compressed `(byte_offset, bit_offset)` immediately before
  each record header. If `EOF` or input exhaustion occurs mid-record, discard only the
  incomplete trailing record and keep every preceding complete record.
- **Canonicalizing a tail**: Copy bytes up to the last complete record's `(byte_offset, bit_offset)`,
  mask off trailing bits above `bit_offset`, append the 11-bit `EOF` codeword (`0x0c0`), and
  zero-pad the final byte.

---

## 4. Layer 2 & 3 — Record Framing & Byte-Wise Additive Delta State

Decompressing Layer 1 yields a stream of concatenated records. Each record consists of a
10-byte uncompressed header followed by `payload_len` delta bytes:

| Offset | Length | Encoding | Field |
| --- | --- | --- | --- |
| `0..4` | 4 | `u32` LE | `arb_id` (CAN arbitration ID or synthetic custom channel ID) |
| `4..9` | 5 | `u40` LE | `raw_ts` (raw microsecond timestamp) |
| `9` | 1 | `u8` | `dlc_bus = (dlc_nibble << 4) | (bus_index & 0x0F)` |
| `10..10+N` | `N` | `u8[N]` | Byte-wise additive payload deltas (`N = dlc_to_len(dlc_nibble)`) |

### ISO CAN-FD DLC Table

| `dlc_nibble` | `0..=8` | `9` | `10` | `11` | `12` | `13` | `14` | `15` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `payload_len` (`N`) | `0..=8` | `12` | `16` | `20` | `24` | `32` | `48` | `64` |

### Timestamps

- `raw_ts == 0`: Metadata/declaration record (`timestamp_us = 0`).
- `raw_ts > 0`: Timed sample (`timestamp_us = raw_ts + 1`, matching WPILOG microsecond timestamps).
- Records may occasionally arrive out of timestamp order across devices or bus threads.

### Payload Delta Reconstruction

Maintain a map `state[(arb_id, bus_index)] -> [u8; 64]`, initialized to all zeroes on first
sight of each `(arb_id, bus_index)` pair. For each record of length `N`:

```text
for i in 0..N:
    state[i] = (state[i] + delta[i]) mod 256
payload = state[0..N]
```

*(Note: Delta coding is byte-wise `wrapping_add`, **not** XOR.)*

---

## 5. Layer 4b — Custom Signal Channel (`0xe1` / `0xe0`)

Custom/system signals share the record stream using reserved top-byte IDs:

| Bit Range in `arb_id` | Mask | Meaning |
| --- | --- | --- |
| `24..32` | `0xFF00_0000` | `0xe1` = signal name declaration (`raw_ts == 0`); `0xe0` = value sample |
| `20..24` | `0x00F0_0000` | Verified type nibble: `0x0` = `boolean`, `0x1` = UTF-8 `string` |
| `18` | `0x0004_0000` | Standard custom channel bit (set on observed custom records) |
| `12..18` | `0x0003_F000` | `exact_len`: exact unpadded payload length (`0..=63`, `<= payload_len`) |
| `0..12` | `0x0000_0FFF` | 12-bit channel ID (`0..=4095`) |

- **`0xe1` (Name Definition)**: Bytes `0..exact_len` of the reconstructed payload are the
  UTF-8 signal name (e.g., `"DS:enabled"`).
- **`0xe0` (Boolean, `type = 0x0`)**: `exact_len >= 1`; value is `payload[0] != 0`.
- **`0xe0` (String, `type = 0x1`)**: Bytes `0..exact_len` are the UTF-8 string value (CAN-FD
  padding bytes beyond `exact_len` are ignored).

Unobserved custom type nibbles should not be guessed; report them as unsupported frame classes.

---

## 6. Layer 4a — Hardware Device Telemetry Catalog

Hardware status frames encode:
- `device_id = arb_id & 0x3F` (`0..=63`)
- `base_arb_id = arb_id & !0x3F`
- Canonical signal name: `Phoenix6/<DeviceType>-<device_id>/<FieldName>`

### Bitfield Extraction Rules

All bit offsets are **little-endian, LSB-first** within the reconstructed payload:
- `bit_pos` maps to byte `bit_pos >> 3`, bit `bit_pos & 7`.
- **Unsigned (`uN`)**: `raw * scale + offset` → `f64`
- **Signed (`sN`)**: sign-extend `N`-bit two's-complement integer, then `val * scale + offset` → `f64`
- **Signed Clamped (`scN`)**: `clamp(val * scale, min, max)` → `f64`
- **`f32`**: 32-bit IEEE-754 LE float widened to `f64`
- **`f31<<1`**: 31-bit truncated IEEE-754 float decoded as `f32::from_bits((raw_31 as u32) << 1) as f64`
- **`bit`**: 1-bit unsigned integer (`0.0` or `1.0`) emitted as `f64`
- **`bool`**: 1-bit boolean (`raw != 0`) emitted as `boolean`
- **`enum`**: unsigned index into the field's static string dictionary; any unmapped value
  decodes to `"Unknown"`

### Derived Per-Device Signals

For every unique `(bus_index, device_type_code, device_id)`:
- `Phoenix6/<Device>-<Id>/Timestamp`: `f64`, unit `"seconds"`, value `(timestamp_us as f64) * 1e-6`, emitted on every decoded frame for that device.
- `Phoenix6/<Device>-<Id>/ResetCount`: `i64`, no unit, emitted as `0` on the device's first decoded frame and incremented by `1` whenever bit `4` (`Fault_BootDuringEnable`) of the device's `0x__044740` fault frame rises from `0` to `1`.

### Shared Version & Licensing Frame (`0x__046bc0`, 6 bytes)

Used by `TalonFX` (`0x22046bc0` / `0x62046bc0`), `CANcoder` (`0x65046bc0`), `Pigeon2`
(`0x75046bc0`), and `CANdle` (`0x36046bc0`):

| Field | Bit Offset | Width | Encoding | Unit |
| --- | --- | --- | --- | --- |
| `VersionBuild` | `0` | `8` | `u8` | — |
| `VersionBugfix` | `8` | `8` | `u8` | — |
| `VersionMinor` | `16` | `8` | `u8` | — |
| `VersionMajor` | `24` | `8` | `u8` | — |
| `Version` | `0` | `32` | `u32` | — |
| `IsProLicensed` | `47` | `1` | `bit` | — |

### `TalonFX` Classic CAN (`0x2204____`) & CAN FD (`0x6204____`)

The 64-byte CAN FD bundled frame `0x62042b40` is **bit-for-bit identical** to the 8 Classic
CAN 8-byte status frames concatenated at bit offsets `0, 64, 128, 192, 256, 320, 384, 448`:

| Classic Base ID | CAN FD Bit Base | Fields (Bit Offset Within Chunk, Width, Encoding, Unit) |
| --- | --- | --- |
| `0x22042c40` | `0` | `MotorVoltage` (2, 13, `s * 0.01`, `"V"`), `ForwardLimit` (29, 1, `ENUM_LIMIT`), `ReverseLimit` (30, 1, `ENUM_LIMIT`), `AppliedRotorPolarity` (31, 1, `ENUM_POLARITY`), `DutyCycle` (32, 12, `s / 1024`, `"fractional"`), `BridgeOutput` (44, 4, `ENUM_BRIDGE_OUTPUT`), `TorqueCurrent` (48, 16, `s * 0.01`, `"A"`) |
| `0x22042d40` | `64` | `StatorCurrent` (0, 15, `s * 0.02`, `"A"`), `SupplyCurrent` (15, 15, `s * 0.02`, `"A"`), `SupplyVoltage` (30, 10, `u * 0.025 + 4.0`, `"V"`), `DeviceTemp` (40, 8, `s`, `"℃"`), `ProcessorTemp` (48, 8, `s`, `"℃"`), `AncillaryDeviceTemp` (56, 8, `s`, `"℃"`) |
| `0x22042d80` | `128` | `RotorVelocity` (2, 19, `s / 512`, `"rotations per second"`), `RotorPosition` (21, 27, `s / 4096`, `"rotations"`) |
| `0x22042dc0` | `192` | `Velocity` (2, 19, `s / 512`, `"rotations per second"`), `Position` (21, 27, `s / 4096`, `"rotations"`), `Acceleration` (48, 14, `s * 0.25`, `"rotations per second²"`) |
| `0x22042e00` | `256` | `PID{DutyCycle,MotorVoltage,TorqueCurrent}_IntegratedAccum` (0, 18, `s / 1024` / `s * 0.01` / `s * 0.1`), `PID{DutyCycle,MotorVoltage,TorqueCurrent}_FeedForward` (18, 12, `s / 1024` / `s * 0.02` / `s * 0.2`), `ControlMode` (30, 8, `ENUM_CONTROL_MODE`), `MotionMagicAtTarget` (59, 1, `bit`), `MotionMagicIsRunning` (60, 1, `bit`), `RobotEnable` (61, 1, `ENUM_ENABLE`), `DeviceEnable` (62, 1, `ENUM_ENABLE`) |
| `0x22042e40` | `320` | `PID{Position,Velocity}_Reference` (0, 32, `f32`), `PID{Position,Velocity}_ClosedLoopError` (32, 31, `f31<<1`) |
| `0x22042e80` | `384` | `ClosedLoopSlot` (0, 2, `u`), `ConnectedMotor` (2, 4, `ENUM_CONNECTED_MOTOR`), `PID*_ProportionalOutput` (8, 18), `PID*_DerivativeOutput` (26, 18), `PID*_Output` (44, 18) — scales `1/1024` (DutyCycle), `0.01` (Voltage), `0.1` (TorqueCurrent) |
| `0x22042ec0` | `448` | `PID{Position,Velocity}_ReferenceSlope` (0, 16, `s / 64`), `MotorOutputStatus` (17, 3, `ENUM_MOTOR_OUTPUT_STATUS`) |

Additional `TalonFX` frames:
- **Differential (`0x62042b80`, 48 bytes)**: `DifferentialControlMode` (29, 8, `ENUM_DIFF_CONTROL_MODE`), `Differential{DutyCycle,MotorVoltage,TorqueCurrent}` (2, 16, `1/1024` / `0.01` / `0.01`), `Differential_PID*_IntegratedAccum` (37, 15), `Differential_PID*_FeedForward` (52, 12), `DifferentialAverageVelocity` (66, 19, `s / 512`), `DifferentialAveragePosition` (85, 27, `s / 4096`), `DifferentialDifferenceVelocity` (130, 19, `s / 512`), `DifferentialDifferencePosition` (149, 27, `s / 4096`), `Differential_PID*_Reference` (192, 32, `f32`), `Differential_PID*_ClosedLoopError` (224, 31, `f31<<1`), `DifferentialClosedLoopSlot` (256, 2, `u`), `Differential_PID*_{ProportionalOutput,DerivativeOutput,Output}` (264 / 282 / 300, 18), `Differential_PID*_ReferenceSlope` (320, 16, `s / 64`).
- **Motor Constants (`0x22043040` / `0x62043040`, 8 bytes)**: `MotorKT` (0, 10, `u * 0.000025`, `"Nm/A"`), `MotorKV` (10, 11, `u`, `"RPM/V"`), `MotorStallCurrent` (21, 11, `u`, `"A"`).
- **Faults (`0x22044740` / `0x62044740`, 8 bytes)**: `FaultField` (0, 32, `u32`), `StickyFaultField` (32, 32, `u32`), and individual active/sticky fault bit pairs at bit `b` / `b + 32` for `b ∈ {0..=25}`.

### `CANcoder` CAN FD (`0x6504____`)

- **Status (`0x65042bc0`, 32 bytes)**: `Velocity` (0, 19, `s / 512`, `"rotations per second"`), `Position` (19, 27, `s / 4096`, `"rotations"`), `AbsolutePosition` (46, 13, `s / 4096`, `"rotations"`), `UnfilteredVelocity` (64, 19, `s / 512`, `"rotations per second"`), `PositionSinceBoot` (83, 27, `s / 4096`, `"rotations"`), `SupplyVoltage` (128, 8, `u * 0.05 + 4.0`, `"V"`), `MagnetHealth` (142, 2, `ENUM_MAGNET_HEALTH`).
- **Faults (`0x65044740`, 8 bytes)**: `FaultField` (0, 32), `StickyFaultField` (32, 32), fault/sticky bit pairs for `b ∈ {0, 3, 4, 5, 6}`.

### `Pigeon2` CAN FD (`0x7504____`)

- **Primary IMU (`0x75042c00`, 64 bytes)**: `Yaw` (0, 28, `s * 360 / 131072`, `"deg"`), `Pitch` (28, 12, `s * 360 / 8192`, `"deg"`), `Roll` (40, 13, `s * 360 / 8192`, `"deg"`), `Quat{W,X,Y,Z}` (64 / 78 / 92 / 106, 14, `sc / 8191`, clamped `[-1, 1]`), `GravityVector{X,Y,Z}` (128 / 144 / 160, 16, `sc / 32767`, clamped `[-1, 1]`), `Temperature` (192, 16, `s / 256`, `"℃"`), `TemperatureCompensationDisabled` (216, 1, `bool`), `NoMotionEnabled` (217, 1, `bool`), `NoMotionCount` (228, 4, `u`), `UpTime` (248, 8, `u`, `"s"`), `AccumGyro{X,Y,Z}` (256 / 276 / 296, 20, `s * 360 / 8192`, `"deg"`), `AngularVelocity{X,Y,Z}World` (320 / 340 / 360, 20, `s / 256`, `"dps"`), `Acceleration{X,Y,Z}` (384 / 400 / 416, 16, `s / 16384`, `"g"`), `SupplyVoltage` (448, 16, `u / 2048`, `"V"`).
- **Device-Frame Gyro (`0x750433c0`, 16 bytes)**: `AngularVelocity{X,Y,Z}Device` (64 / 80 / 96, 16, `s / 16.4`, `"dps"`).
- **Magnetometer (`0x75043400`, 24 bytes)**: `MagneticField{X,Y,Z}` (80 / 96 / 112, 16, `s * 0.6`, `"uT"`), `RawMagneticField{X,Y,Z}` (128 / 144 / 160, 16, `s * 0.6`, `"uT"`).
- **Faults (`0x75044740`, 8 bytes)**: `FaultField` (0, 32), `StickyFaultField` (32, 32), fault/sticky bit pairs for `b ∈ {0, 3, 4, 5, 10, 11, 12, 13, 14, 15, 17, 18, 19}`.

### `CANdle` Classic CAN (`0x3604____`)

- **Status (`0x36045b80`, 8 bytes)**: `SupplyVoltage` (3, 15, `u * 0.001`, `"V"`), `FiveVRailVoltage` (18, 10, `u * 0.01`, `"V"`), `OutputCurrent` (28, 10, `u * 0.01`, `"A"`), `DeviceTemp` (38, 8, `s`, `"℃"`), `VBatModulation` (46, 9, `u / 256`, `"frac"`), `MaxSimultaneousAnimationCount` (55, 8, `u`).
- **Faults (`0x36044740`, 8 bytes)**: `FaultField` (0, 32), `StickyFaultField` (32, 32), fault/sticky bit pairs for `b ∈ {0, 3, 4, 5, 6, 7, 8, 9, 10, 11}`.

### Verified Enum Dictionaries

Unlisted values map to `"Unknown"`:

- `ENUM_LIMIT`: `0 = "Closed"`, `1 = "Open"`
- `ENUM_POLARITY`: `0 = "PositiveIsCounterClockwise"`, `1 = "PositiveIsClockwise"`
- `ENUM_ENABLE`: `0 = "Disabled"`, `1 = "Enabled"`
- `ENUM_BRIDGE_OUTPUT`: `0 = "BridgeReq_Coast"`, `1 = "BridgeReq_Brake"`, `6 = "BridgeReq_Trapez"`, `8 = "BridgeReq_MusicTone"`, `9 = "BridgeReq_FOCEasy"`, `12 = "BridgeReq_FaultBrake"`, `14 = "BridgeReq_ActiveBrake"`
- `ENUM_CONTROL_MODE`: `0 = "DisabledOutput"`, `7 = "DutyCycleFOC"`, `14 = "MotionMagicVoltage"`, `15 = "VoltageFOC"`, `16 = "PositionVoltageFOC"`, `17 = "VelocityVoltageFOC"`, `18 = "MotionMagicVoltageFOC"`, `23 = "Follower"`
- `ENUM_DIFF_CONTROL_MODE`: `0 = "DisabledOutput"`, `1 = "PositionDutyCycleFOC"`, `2 = "PositionVoltageFOC"`
- `ENUM_CONNECTED_MOTOR`: `2 = "KrakenX60_Integrated"`, `3 = "KrakenX44_Integrated"`
- `ENUM_MOTOR_OUTPUT_STATUS`: `1 = "Off"`, `2 = "StaticBraking"`, `3 = "Motoring"`, `4 = "DiscordantMotoring"`, `5 = "RegenBraking"`
- `ENUM_MAGNET_HEALTH`: `3 = "Magnet_Green"`

See [src/catalog.rs](src/catalog.rs) for the complete exact fault name lists and [docs/compatibility.md](docs/compatibility.md) for the verified compatibility matrix.
