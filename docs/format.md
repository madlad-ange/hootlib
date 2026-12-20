# `.hoot` Binary Wire Format (Overview)

> For the complete, implementation-ready protocol specification (including the full 257-symbol
> prefix code table and per-field device bitfield catalog), see [FILE_FORMAT.md](../FILE_FORMAT.md).

This document summarizes the purely functional binary layout of `.hoot` telemetry files as
empirically determined from paired `.hoot` and `.wpilog` data files. Only interoperability
facts observed directly in those files are documented here.

---

## 1. File Header (80 Bytes, Uncompressed)

Every supported `.hoot` file begins with a fixed 80-byte uncompressed header:

| Byte Offset | Length | Encoding | Meaning |
| --- | --- | --- | --- |
| `0..64` | 64 | Null-padded ASCII | Bus / source name (e.g., `"roboRIO Native CAN Bus"`, `"canivore"`) |
| `64..70` | 6 | Null-padded ASCII | Optional interface/firmware version string (e.g., `"26.0.0"` on CANivore; zeroed on roboRIO) |
| `70` | 1 | `u8` | Protocol compliancy version (`0x13` = 19) |
| `71` | 1 | `u8` | Container format layout version (`0x01`) |
| `72..80` | 8 | `u64` LE | Recording start timestamp in Unix epoch seconds |

---

## 2. Entropy Compression Layer (Bytes `80..`)

Immediately following the 80-byte header is a single continuous LSB-first bit stream encoded
with a static 257-symbol canonical-like prefix code:

- **Alphabet**: `0x00..=0xFF` (256 byte values) plus `EOF = 256` (stream end marker).
- **Bit order**: LSB-first within each byte (`bit 0` is read first).
- **Maximum codeword length**: `11` bits (`2^11 = 2048` single-level lookup table entries).
- **Completeness**: Exact Kraft sum equals `1.0` (`2048 / 2048` slots populated).
- **High-frequency zero optimization**: Byte `0x00` is coded as a single `1` bit (`pattern = 0x001`, `len = 1`), enabling bulk zero-delta runs to be consumed via `trailing_ones()` on a 64-bit bit buffer.
- **Stream terminator (`EOF`)**: `pattern = 0x0c0` (`00000011000` LSB-first), `len = 11`.

Real-world logs flushed on fixed page/block boundaries frequently omit the `EOF` marker and
end mid-record or mid-symbol. `TailPolicy::Lenient` recovers all complete prefix records and
reports the exact compressed `(byte_offset, bit_offset)` boundary in `TailRecovery`, while
`canonicalize_tail()` truncates to that bit boundary and appends the 11-bit `EOF` marker.

---

## 3. Record Framing & Payload Delta Coding

Decompressing the bit stream produces a sequence of variable-length records. Each record
consists of a 10-byte uncompressed header followed by `payload_len` delta-encoded payload bytes:

| Offset | Length | Encoding | Meaning |
| --- | --- | --- | --- |
| `0..4` | 4 | `u32` LE | Arbitration / record ID (`arb_id`) |
| `4..9` | 5 | `u40` LE | Raw timestamp in microseconds (`raw_ts`) |
| `9` | 1 | `u8` | Packed `(dlc_nibble << 4) | (bus_index & 0x0F)` |
| `10..10+N` | `N` | Delta bytes | Byte-wise additive payload deltas (`N = dlc_to_len(dlc_nibble)`) |

### ISO CAN-FD DLC Length Mapping

| `dlc_nibble` | `0..=8` | `9` | `10` | `11` | `12` | `13` | `14` | `15` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `payload_len` (bytes) | `0..=8` | `12` | `16` | `20` | `24` | `32` | `48` | `64` |

### Timestamp Convention

- `raw_ts == 0`: Metadata / declaration record (`timestamp_us = 0`).
- `raw_ts > 0`: Timed sample (`timestamp_us = raw_ts + 1`, matching WPILOG microsecond timestamps).

### Byte-Wise Additive Delta State

For each distinct `(arb_id, bus_index)` key, a zero-initialized state buffer of up to 64 bytes
is maintained. Each incoming record reconstructs its payload via byte-wise wrapping addition:

```text
state[i] = state[i].wrapping_add(delta[i])   for i in 0..payload_len
```

---

## 4. Custom Signal Channel (`0xe1` / `0xe0`)

Custom/system signals share the record stream using top-byte `0xe1` (name declaration,
`raw_ts == 0`) and `0xe0` (value sample):

| Bit Range in `arb_id` | Mask | Meaning |
| --- | --- | --- |
| `24..32` | `0xFF00_0000` | Record kind: `0xe1` = name definition, `0xe0` = sample value |
| `20..24` | `0x00F0_0000` | Verified type nibble: `0x0` = `boolean`, `0x1` = UTF-8 `string` |
| `18` | `0x0004_0000` | Standard custom channel flag (set on observed custom records) |
| `12..18` | `0x0003_F000` | Exact unpadded payload byte length (`0..=63`, <= CAN-FD DLC length) |
| `0..12` | `0x0000_0FFF` | 12-bit channel identifier |

Unobserved custom type nibbles are not guessed and are reported cleanly via
`ScanSummary::unsupported_frames`.

---

## 5. Hardware Device Frames

Hardware device records encode the 6-bit CAN device ID (`0..=63`) in `arb_id & 0x3F`, and the
frame class in `base_arb_id = arb_id & !0x3F`. Signals are named `Phoenix6/<Device>-<Id>/<Field>`.

- **Bit ordering**: Little-endian LSB-first bit offsets within the reconstructed payload.
- **Numeric encodings**:
  - Unsigned scaled: `(raw as f64) * scale + offset`
  - Signed two's-complement scaled: `(sign_extend(raw, width) as f64) * scale + offset`
  - Signed clamped (e.g., unit quaternion / gravity vector components): clamped to `[min, max]`
  - IEEE-754 `f32`: 32-bit LE float widened to `f64`
  - 31-bit truncated IEEE-754 float (`ClosedLoopError`): `f32::from_bits((raw_31 as u32) << 1) as f64`
  - 1-bit boolean: `raw != 0`
  - Enum: unsigned index into a static string dictionary, with out-of-range fallback `"Unknown"`
- **Synthetic per-device signals**:
  - `Phoenix6/<Device>-<Id>/Timestamp`: `Float64`, unit `"seconds"`, `(timestamp_us as f64) * 1e-6`, emitted on each decoded frame for the device.
  - `Phoenix6/<Device>-<Id>/ResetCount`: `Int64`, emitted as `0` on the device's first decoded frame and incremented when `Fault_BootDuringEnable` (bit `4` of `0x__044740`) transitions from `0` to `1`.

### Verified Frame Classes

| Device Family | Transport | Base `arb_id` | Payload Bytes | Summary |
| --- | --- | --- | --- | --- |
| `TalonFX` | Classic CAN | `0x22042c40`..`0x22042ec0` (8 frames) | `8` each | Split 8-byte status chunks matching CAN FD `0x62042b40` bit-for-bit |
| `TalonFX` | Classic CAN | `0x22043040`, `0x22044740`, `0x22046bc0` | `8`, `8`, `6` | Motor constants, faults/sticky faults, firmware version & licensing |
| `TalonFX` | CAN FD | `0x62042b40` | `64` | Bundled 47-field status frame (identical layout to 8 classic chunks) |
| `TalonFX` | CAN FD | `0x62042b80` | `48` | Differential control/closed-loop status frame (30 fields) |
| `TalonFX` | CAN FD | `0x62043040`, `0x62044740`, `0x62046bc0` | `8`, `8`, `6` | Motor constants, faults/sticky faults, firmware version & licensing |
| `CANcoder` | CAN FD | `0x65042bc0`, `0x65044740`, `0x65046bc0` | `32`, `8`, `6` | Position/velocity/voltage/magnet health, faults, firmware version |
| `Pigeon2` | CAN FD | `0x75042c00`, `0x750433c0`, `0x75043400`, `0x75044740`, `0x75046bc0` | `64`, `16`, `24`, `8`, `6` | IMU orientation/quaternions/gravity/gyro/accel/temp/voltage, device-frame gyro, magnetometer, faults, version |
| `CANdle` | Classic CAN | `0x36045b80`, `0x36044740`, `0x36046bc0` | `8`, `8`, `6` | Supply/5V rail/current/temp/modulation/animation count, faults, version |
