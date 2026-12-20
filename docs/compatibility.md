# Compatibility Matrix

`hootlib` only decodes wire formats, device frames, and custom signal encodings that have
been empirically verified directly from paired `.hoot` and `.wpilog` telemetry data files.
Any unrecognized or unverified frame class is skipped cleanly during semantic decoding and
aggregated in `ScanSummary::unsupported_frames` (`UnsupportedFrameSummary`) without failing
or corrupting recognized signals.

---

## Container & Header Versions

| Feature | Status | Notes |
| --- | --- | --- |
| Compliancy `0x13` (19), Format `0x01` | **Verified** | Checked by `HootHeader::parse` and `is_supported_hoot` |
| Other compliancy/format versions | Unsupported | Rejected cleanly with `HootError::UnsupportedVersion` |
| Truncated / unterminated tails | **Verified** | Recovered by `TailPolicy::Lenient` (default) and repairable via `canonicalize_tail()`; rejected in `TailPolicy::Strict` |
| Single-bus logs (roboRIO native CAN, CANivore CAN FD) | **Verified** | Normalized bus names (`"rio"`, `"canivore"`, etc.) |
| Multi-bus logs (`bus_index > 0`) | Partial / Unverified | `RawFrame` and delta state track `bus_index` independently; multi-bus name tables have not been observed in paired data |

---

## Hardware Device Families

| Device Family | Transport | Verified Frame IDs | Notes |
| --- | --- | --- | --- |
| `TalonFX` | Classic CAN | `0x22042c40`..`0x22042ec0`, `0x22043040`, `0x22044740`, `0x22046bc0` | 100% verified (11 frames) |
| `TalonFX` | CAN FD | `0x62042b40`, `0x62042b80` (Differential), `0x62043040`, `0x62044740`, `0x62046bc0` | 100% verified (5 frames, including Differential) |
| `CANcoder` | CAN FD | `0x65042bc0`, `0x65044740`, `0x65046bc0` | 100% verified (3 frames) |
| `Pigeon2` | CAN FD | `0x75042c00`, `0x750433c0`, `0x75043400`, `0x75044740`, `0x75046bc0` | 100% verified (5 frames); note below on constant flags |
| `CANdle` | Classic CAN | `0x36045b80`, `0x36044740`, `0x36046bc0` | 100% verified (3 frames) |
| Other device families (e.g., `TalonFXS`, `CANrange`, `CANdi`, Classic CAN `CANcoder`/`Pigeon2`) | Unverified | Reported via `UnsupportedFrameSummary` | Accessible raw via `HootReader::raw_frames()` |

### Notes on Rarely Varying Fields

- **Enum labels**: Only enum discriminants observed in paired logs are mapped to their verified
  string names. Any unobserved discriminant value safely decodes to `"Unknown"`.
- **Pigeon2 constant boolean flags**: `NoMotionEnabled` (bit `217`) and
  `TemperatureCompensationDisabled` (bit `216`) in `0x75042c00` were constant (`true` and
  `false`, respectively) throughout the verified logs.

---

## Custom Signal Types (`0xe0` / `0xe1`)

| Signal Type | Public API Representation | Wire Decoding Status |
| --- | --- | --- |
| `boolean` | `SignalType::Boolean` / `ValueRef::Boolean` / `ColumnData::Boolean` | **Verified** (`type_nibble = 0x0`) |
| `string` | `SignalType::String` / `ValueRef::String` / `ColumnData::Strings` | **Verified** (`type_nibble = 0x1`, up to 63 bytes) |
| `int64`, `float`, `double`, arrays (`boolean[]`, `int64[]`, `float[]`, `double[]`, `string[]`), WPILib `struct` / `structschema`, extended >64B payloads | Full public API types (`SignalType`, `ValueRef`, `StringArrayRef`, `ColumnData`, `Event::Schema`, `HootIndex::schemas`) | **Unverified on wire** — not present in the available paired logs; not guessed, reported via `UnsupportedFrameSummary` if encountered |

---

## Resource & Safety Limits

- `#![forbid(unsafe_code)]`, zero external crate dependencies.
- `DecodeOptions::max_payload_states` (default `65_536`) bounds delta-state memory on adversarial inputs.
- `DecodeOptions::max_record_len` (default `65_536`) bounds per-record payload size.
- Operates strictly on `&[u8]` slices; never performs filesystem or network I/O.
