//! Primary entry point [`HootReader`] providing streaming `scan()`, lazy columnar `index()`,
//! and low-level `raw_frames()` access over `&[u8]` byte slices.

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::Arc;

use crate::catalog::{FieldSpec, FrameSpec, device_id_from_arb, device_key, lookup_device_frame};
use crate::codec::{BitDecoder, DecodeStatus};
use crate::custom::{CustomKind, CustomType, parse_custom_header};
use crate::error::{DecodeOptions, HootError, TailPolicy, TailRecovery};
use crate::framing::{
    InlinePayload, RECORD_HEADER_LEN, RawFrameIter, RecordHeader, delta_key,
};
use crate::hash::FastMap;
use crate::header::{HOOT_HEADER_LEN, HootHeader};
use crate::index::{ColumnBacking, ColumnData, HootColumn, HootIndex};
use crate::types::{
    Event, SampleRef, ScanSummary, SignalId, SignalInfo, SignalSource, SignalType,
    UnsupportedFrameSummary, ValueRef,
};

/// High-performance, zero-dependency `.hoot` telemetry reader operating strictly on `&[u8]`.
pub struct HootReader<'a> {
    bytes: &'a [u8],
    header: HootHeader,
    options: DecodeOptions,
}

impl<'a> HootReader<'a> {
    /// Construct a reader with default [`DecodeOptions`] (`TailPolicy::Lenient`).
    pub fn new(bytes: &'a [u8]) -> Result<Self, HootError> {
        Self::with_options(bytes, DecodeOptions::default())
    }

    /// Construct a reader with custom [`DecodeOptions`].
    pub fn with_options(bytes: &'a [u8], options: DecodeOptions) -> Result<Self, HootError> {
        let header = HootHeader::parse(bytes)?;
        Ok(Self {
            bytes,
            header,
            options,
        })
    }

    /// Parsed and validated `.hoot` file header.
    #[inline]
    pub fn header(&self) -> &HootHeader {
        &self.header
    }

    /// Low-level streaming iterator over raw decoded physical frames without applying
    /// the device telemetry catalog.
    pub fn raw_frames(&self) -> RawFrameIter<'a> {
        RawFrameIter::new(self.bytes, self.options)
    }

    /// Mode 1: Single-pass, bounded-memory `O(signals)` streaming scan.
    ///
    /// - `decode_values == false`: skips per-field value decoding and emits [`ValueRef::Omitted`].
    /// - `want_signal`: evaluated once when each signal is first declared; returning `false`
    ///   skips decoding and emitting values for that signal.
    /// - Returning `ControlFlow::Break(())` stops scanning immediately.
    pub fn scan(
        &self,
        decode_values: bool,
        mut want_signal: impl FnMut(&str) -> bool,
        mut on_event: impl FnMut(Event<'_>) -> ControlFlow<()>,
    ) -> Result<ScanSummary, HootError> {
        let mut dec = BitDecoder::new(&self.bytes[HOOT_HEADER_LEN..], HOOT_HEADER_LEN);
        let bus_name = Some(self.header.normalized_bus_name().to_owned());

        let mut states: FastMap<u64, InlinePayload> = FastMap::default();
        let mut device_frame_cache: FastMap<u64, CachedDeviceFrame> = FastMap::default();
        let mut device_meta_cache: FastMap<u32, CachedDeviceMeta> = FastMap::default();
        let mut custom_defs: FastMap<u16, CustomChannelState> = FastMap::default();
        let mut unsupported: FastMap<(u8, u32, usize), UnsupportedFrameSummary> = FastMap::default();

        let mut next_signal_id = 0u32;
        let mut decoded_offset = 0usize;
        let mut sequence = 0u64;
        let mut raw_frames = 0u64;
        let mut min_ts: Option<i64> = None;
        let mut max_ts: Option<i64> = None;
        let mut last_ts: Option<i64> = None;
        let mut out_of_order_frames = 0u64;
        let mut max_regression_us = 0u64;
        let mut saw_end_marker = false;
        let mut tail_recovery: Option<TailRecovery> = None;
        let mut last_good_compressed_bytes = HOOT_HEADER_LEN;

        loop {
            let record_start_decoded = decoded_offset;
            let (rec_byte, rec_bit) = dec.compressed_pos();

            let mut hdr_buf = [0u8; RECORD_HEADER_LEN];
            match dec.read_bytes(&mut hdr_buf) {
                DecodeStatus::Ok => {}
                DecodeStatus::EndMarker { written: 0 } => {
                    saw_end_marker = true;
                    let (eb, ebit) = dec.compressed_pos();
                    last_good_compressed_bytes = if ebit == 0 { eb } else { eb + 1 };
                    break;
                }
                DecodeStatus::EndMarker { written } => {
                    saw_end_marker = true;
                    if self.options.tail_policy == TailPolicy::Strict {
                        return Err(HootError::TruncatedRecord {
                            decoded_offset: record_start_decoded,
                            available: written,
                            needed: RECORD_HEADER_LEN,
                        });
                    }
                    tail_recovery = Some(TailRecovery {
                        decoded_offset: record_start_decoded,
                        compressed_byte_offset: rec_byte,
                        compressed_bit_offset: rec_bit,
                        available_bytes: written,
                        needed_bytes: Some(RECORD_HEADER_LEN),
                        missing_end_marker: false,
                        partial_symbol_bits: 0,
                    });
                    break;
                }
                DecodeStatus::UnexpectedEof {
                    written,
                    partial_bits,
                } => {
                    if self.options.tail_policy == TailPolicy::Strict {
                        if written > 0 {
                            return Err(HootError::TruncatedRecord {
                                decoded_offset: record_start_decoded,
                                available: written,
                                needed: RECORD_HEADER_LEN,
                            });
                        }
                        return Err(HootError::MissingEndMarker {
                            byte_offset: rec_byte,
                            bit_offset: rec_bit,
                        });
                    }
                    tail_recovery = Some(TailRecovery {
                        decoded_offset: record_start_decoded,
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
                    });
                    break;
                }
            }

            let hdr = RecordHeader::from_bytes(&hdr_buf);
            if hdr.payload_len > self.options.max_record_len {
                return Err(HootError::RecordTooLarge {
                    decoded_offset: record_start_decoded,
                    len: hdr.payload_len,
                    max: self.options.max_record_len,
                });
            }
            let ts_us = hdr.timestamp_us()?;

            // Classify record before storing delta state: unrecognized frames skip state storage.
            let dev_spec = lookup_device_frame(hdr.arb_id, hdr.payload_len);
            let custom_hdr = if dev_spec.is_none() {
                parse_custom_header(hdr.arb_id, hdr.payload_len)
            } else {
                None
            };

            let recognized = dev_spec.is_some() || custom_hdr.is_some();
            let mut pay_copy = InlinePayload::zeroed(hdr.payload_len);

            if recognized {
                let dkey = delta_key(hdr.arb_id, hdr.bus_index);
                if !states.contains_key(&dkey) {
                    if states.len() >= self.options.max_payload_states {
                        return Err(HootError::PayloadStateLimitExceeded {
                            limit: self.options.max_payload_states,
                        });
                    }
                    states.insert(dkey, InlinePayload::zeroed(hdr.payload_len));
                }
                pay_copy = *states.get(&dkey).expect("inserted above");
                pay_copy.len = hdr.payload_len as u8;

                match dec.apply_delta_into(pay_copy.as_mut_slice()) {
                    DecodeStatus::Ok => {
                        if let Some(slot) = states.get_mut(&dkey) {
                            *slot = pay_copy;
                        }
                    }
                    DecodeStatus::EndMarker { written } => {
                        saw_end_marker = true;
                        let avail = RECORD_HEADER_LEN + written;
                        let need = RECORD_HEADER_LEN + hdr.payload_len;
                        if self.options.tail_policy == TailPolicy::Strict {
                            return Err(HootError::TruncatedRecord {
                                decoded_offset: record_start_decoded,
                                available: avail,
                                needed: need,
                            });
                        }
                        tail_recovery = Some(TailRecovery {
                            decoded_offset: record_start_decoded,
                            compressed_byte_offset: rec_byte,
                            compressed_bit_offset: rec_bit,
                            available_bytes: avail,
                            needed_bytes: Some(need),
                            missing_end_marker: false,
                            partial_symbol_bits: 0,
                        });
                        break;
                    }
                    DecodeStatus::UnexpectedEof {
                        written,
                        partial_bits,
                    } => {
                        let avail = RECORD_HEADER_LEN + written;
                        let need = RECORD_HEADER_LEN + hdr.payload_len;
                        if self.options.tail_policy == TailPolicy::Strict {
                            return Err(HootError::TruncatedRecord {
                                decoded_offset: record_start_decoded,
                                available: avail,
                                needed: need,
                            });
                        }
                        tail_recovery = Some(TailRecovery {
                            decoded_offset: record_start_decoded,
                            compressed_byte_offset: rec_byte,
                            compressed_bit_offset: rec_bit,
                            available_bytes: avail,
                            needed_bytes: Some(need),
                            missing_end_marker: true,
                            partial_symbol_bits: partial_bits,
                        });
                        break;
                    }
                }
            } else {
                match dec.skip_bytes(hdr.payload_len) {
                    DecodeStatus::Ok => {}
                    DecodeStatus::EndMarker { written } => {
                        saw_end_marker = true;
                        let avail = RECORD_HEADER_LEN + written;
                        let need = RECORD_HEADER_LEN + hdr.payload_len;
                        if self.options.tail_policy == TailPolicy::Strict {
                            return Err(HootError::TruncatedRecord {
                                decoded_offset: record_start_decoded,
                                available: avail,
                                needed: need,
                            });
                        }
                        tail_recovery = Some(TailRecovery {
                            decoded_offset: record_start_decoded,
                            compressed_byte_offset: rec_byte,
                            compressed_bit_offset: rec_bit,
                            available_bytes: avail,
                            needed_bytes: Some(need),
                            missing_end_marker: false,
                            partial_symbol_bits: 0,
                        });
                        break;
                    }
                    DecodeStatus::UnexpectedEof {
                        written,
                        partial_bits,
                    } => {
                        let avail = RECORD_HEADER_LEN + written;
                        let need = RECORD_HEADER_LEN + hdr.payload_len;
                        if self.options.tail_policy == TailPolicy::Strict {
                            return Err(HootError::TruncatedRecord {
                                decoded_offset: record_start_decoded,
                                available: avail,
                                needed: need,
                            });
                        }
                        tail_recovery = Some(TailRecovery {
                            decoded_offset: record_start_decoded,
                            compressed_byte_offset: rec_byte,
                            compressed_bit_offset: rec_bit,
                            available_bytes: avail,
                            needed_bytes: Some(need),
                            missing_end_marker: true,
                            partial_symbol_bits: partial_bits,
                        });
                        break;
                    }
                }
            }

            // Record complete! Update stream accounting.
            let byte_end = record_start_decoded + RECORD_HEADER_LEN + hdr.payload_len;
            decoded_offset = byte_end;
            let seq = sequence;
            sequence = sequence.wrapping_add(1);
            raw_frames += 1;
            let (end_byte, end_bit) = dec.compressed_pos();
            last_good_compressed_bytes = if end_bit == 0 { end_byte } else { end_byte + 1 };

            if ts_us > 0 {
                min_ts = Some(min_ts.map_or(ts_us, |m| m.min(ts_us)));
                max_ts = Some(max_ts.map_or(ts_us, |m| m.max(ts_us)));
                if let Some(prev) = last_ts
                    && ts_us < prev
                {
                    out_of_order_frames += 1;
                    let reg = (prev - ts_us) as u64;
                    if reg > max_regression_us {
                        max_regression_us = reg;
                    }
                }
                last_ts = Some(ts_us);
            }

            if let Some(spec) = dev_spec {
                let dkey = delta_key(hdr.arb_id, hdr.bus_index);
                let dev_id = device_id_from_arb(hdr.arb_id);

                // Resolve & emit declarations for this frame's fields on first sight.
                let cached = match device_frame_cache.get(&dkey) {
                    Some(c) => c,
                    None => {
                        let mut active_fields = Vec::with_capacity(spec.fields.len());
                        for field in spec.fields {
                            let full_name =
                                format!("Phoenix6/{}-{}/{}", spec.device_type, dev_id, field.name);
                            if want_signal(&full_name) {
                                let id = SignalId(next_signal_id);
                                next_signal_id += 1;
                                let info = SignalInfo {
                                    id,
                                    name: full_name,
                                    ty: field.signal_type(),
                                    unit: field.unit.map(str::to_owned),
                                    source: SignalSource::Device {
                                        device_type: spec.device_type,
                                        device_id: dev_id,
                                    },
                                    bus: bus_name.clone(),
                                };
                                if on_event(Event::Signal(&info)).is_break() {
                                    return Ok(build_summary(
                                        last_good_compressed_bytes,
                                        saw_end_marker,
                                        tail_recovery,
                                        raw_frames,
                                        min_ts,
                                        max_ts,
                                        out_of_order_frames,
                                        max_regression_us,
                                        unsupported,
                                    ));
                                }
                                active_fields.push((id, field));
                            }
                        }
                        device_frame_cache.insert(dkey, CachedDeviceFrame { active_fields });
                        device_frame_cache.get(&dkey).expect("just inserted")
                    }
                };

                // Emit field samples.
                let pay = pay_copy.as_slice();
                for &(sig_id, field) in &cached.active_fields {
                    let value = if !decode_values {
                        ValueRef::Omitted
                    } else if field.is_boolean() {
                        ValueRef::Boolean(field.decode_bool(pay))
                    } else if field.is_enum() {
                        ValueRef::String(field.decode_enum(pay).1)
                    } else {
                        ValueRef::Float64(field.decode_f64(pay))
                    };
                    if on_event(Event::Sample(SampleRef {
                        signal: sig_id,
                        timestamp_us: ts_us,
                        sequence: seq,
                        byte_end,
                        value,
                    }))
                    .is_break()
                    {
                        return Ok(build_summary(
                            last_good_compressed_bytes,
                            saw_end_marker,
                            tail_recovery,
                            raw_frames,
                            min_ts,
                            max_ts,
                            out_of_order_frames,
                            max_regression_us,
                            unsupported,
                        ));
                    }
                }

                // Resolve & emit synthetic per-device Timestamp and ResetCount.
                let dk = device_key(hdr.bus_index, hdr.arb_id);
                let mut emit_initial_reset = false;
                let meta = match device_meta_cache.get_mut(&dk) {
                    Some(m) => m,
                    None => {
                        let ts_name = format!("Phoenix6/{}-{}/Timestamp", spec.device_type, dev_id);
                        let ts_sig = if want_signal(&ts_name) {
                            let id = SignalId(next_signal_id);
                            next_signal_id += 1;
                            let info = SignalInfo {
                                id,
                                name: ts_name,
                                ty: SignalType::Float64,
                                unit: Some("seconds".to_owned()),
                                source: SignalSource::Device {
                                    device_type: spec.device_type,
                                    device_id: dev_id,
                                },
                                bus: bus_name.clone(),
                            };
                            if on_event(Event::Signal(&info)).is_break() {
                                return Ok(build_summary(
                                    last_good_compressed_bytes,
                                    saw_end_marker,
                                    tail_recovery,
                                    raw_frames,
                                    min_ts,
                                    max_ts,
                                    out_of_order_frames,
                                    max_regression_us,
                                    unsupported,
                                ));
                            }
                            Some(id)
                        } else {
                            None
                        };

                        let rc_name =
                            format!("Phoenix6/{}-{}/ResetCount", spec.device_type, dev_id);
                        let rc_sig = if want_signal(&rc_name) {
                            let id = SignalId(next_signal_id);
                            next_signal_id += 1;
                            let info = SignalInfo {
                                id,
                                name: rc_name,
                                ty: SignalType::Int64,
                                unit: None,
                                source: SignalSource::Device {
                                    device_type: spec.device_type,
                                    device_id: dev_id,
                                },
                                bus: bus_name.clone(),
                            };
                            if on_event(Event::Signal(&info)).is_break() {
                                return Ok(build_summary(
                                    last_good_compressed_bytes,
                                    saw_end_marker,
                                    tail_recovery,
                                    raw_frames,
                                    min_ts,
                                    max_ts,
                                    out_of_order_frames,
                                    max_regression_us,
                                    unsupported,
                                ));
                            }
                            Some(id)
                        } else {
                            None
                        };

                        emit_initial_reset = true;
                        device_meta_cache.insert(
                            dk,
                            CachedDeviceMeta {
                                timestamp_sig: ts_sig,
                                reset_sig: rc_sig,
                                reset_count: 0,
                                last_boot_fault: false,
                            },
                        );
                        device_meta_cache.get_mut(&dk).expect("just inserted")
                    }
                };

                if let Some(ts_id) = meta.timestamp_sig {
                    let val = if decode_values {
                        ValueRef::Float64((ts_us as f64) * 1e-6)
                    } else {
                        ValueRef::Omitted
                    };
                    if on_event(Event::Sample(SampleRef {
                        signal: ts_id,
                        timestamp_us: ts_us,
                        sequence: seq,
                        byte_end,
                        value: val,
                    }))
                    .is_break()
                    {
                        return Ok(build_summary(
                            last_good_compressed_bytes,
                            saw_end_marker,
                            tail_recovery,
                            raw_frames,
                            min_ts,
                            max_ts,
                            out_of_order_frames,
                            max_regression_us,
                            unsupported,
                        ));
                    }
                }

                // Detect rising edge of Fault_BootDuringEnable (bit 4 in 0x__044740) as a reset.
                let mut reset_changed = emit_initial_reset;
                if (spec.base_arb_id & 0xFFFF) == 0x4740 {
                    let boot_fault = (pay[0] & 0x10) != 0;
                    if boot_fault && !meta.last_boot_fault && !emit_initial_reset {
                        meta.reset_count += 1;
                        reset_changed = true;
                    }
                    meta.last_boot_fault = boot_fault;
                }
                if reset_changed && let Some(rc_id) = meta.reset_sig {
                    let val = if decode_values {
                        ValueRef::Int64(meta.reset_count)
                    } else {
                        ValueRef::Omitted
                    };
                    if on_event(Event::Sample(SampleRef {
                        signal: rc_id,
                        timestamp_us: ts_us,
                        sequence: seq,
                        byte_end,
                        value: val,
                    }))
                    .is_break()
                    {
                        return Ok(build_summary(
                            last_good_compressed_bytes,
                            saw_end_marker,
                            tail_recovery,
                            raw_frames,
                            min_ts,
                            max_ts,
                            out_of_order_frames,
                            max_regression_us,
                            unsupported,
                        ));
                    }
                }
            } else if let Some(ch) = custom_hdr {
                let exact = &pay_copy.as_slice()[..ch.exact_len];
                match ch.kind {
                    CustomKind::NameDef => {
                        let name = std::str::from_utf8(exact).map_err(|_| {
                            HootError::MalformedCustomPayload {
                                signal_id: ch.channel_id as u32,
                                reason: "custom signal name is not valid UTF-8",
                            }
                        })?;
                        let wanted = want_signal(name);
                        let sig_id = if wanted {
                            let id = SignalId(next_signal_id);
                            next_signal_id += 1;
                            let info = SignalInfo {
                                id,
                                name: name.to_owned(),
                                ty: ch.ty.to_signal_type(),
                                unit: None,
                                source: SignalSource::Custom,
                                bus: bus_name.clone(),
                            };
                            if on_event(Event::Signal(&info)).is_break() {
                                return Ok(build_summary(
                                    last_good_compressed_bytes,
                                    saw_end_marker,
                                    tail_recovery,
                                    raw_frames,
                                    min_ts,
                                    max_ts,
                                    out_of_order_frames,
                                    max_regression_us,
                                    unsupported,
                                ));
                            }
                            Some(id)
                        } else {
                            None
                        };
                        custom_defs.insert(
                            ch.channel_id,
                            CustomChannelState {
                                ty: ch.ty,
                                signal_id: sig_id,
                            },
                        );
                    }
                    CustomKind::Value => {
                        if let Some(def) = custom_defs.get(&ch.channel_id)
                            && let Some(sig_id) = def.signal_id
                        {
                            let val = if !decode_values {
                                ValueRef::Omitted
                            } else {
                                match def.ty {
                                    CustomType::Boolean => {
                                        if exact.is_empty() {
                                            return Err(HootError::MalformedCustomPayload {
                                                signal_id: ch.channel_id as u32,
                                                reason: "empty boolean payload",
                                            });
                                        }
                                        ValueRef::Boolean(exact[0] != 0)
                                    }
                                    CustomType::String => {
                                        let s = std::str::from_utf8(exact).map_err(|_| {
                                            HootError::MalformedCustomPayload {
                                                signal_id: ch.channel_id as u32,
                                                reason: "custom string payload is not valid UTF-8",
                                            }
                                        })?;
                                        ValueRef::String(s)
                                    }
                                }
                            };
                            if on_event(Event::Sample(SampleRef {
                                signal: sig_id,
                                timestamp_us: ts_us,
                                sequence: seq,
                                byte_end,
                                value: val,
                            }))
                            .is_break()
                            {
                                return Ok(build_summary(
                                    last_good_compressed_bytes,
                                    saw_end_marker,
                                    tail_recovery,
                                    raw_frames,
                                    min_ts,
                                    max_ts,
                                    out_of_order_frames,
                                    max_regression_us,
                                    unsupported,
                                ));
                            }
                        }
                    }
                }
            } else {
                record_unsupported(
                    &mut unsupported,
                    hdr.bus_index,
                    hdr.arb_id,
                    hdr.payload_len,
                    record_start_decoded,
                );
            }
        }

        Ok(build_summary(
            last_good_compressed_bytes,
            saw_end_marker,
            tail_recovery,
            raw_frames,
            min_ts,
            max_ts,
            out_of_order_frames,
            max_regression_us,
            unsupported,
        ))
    }

    /// Mode 2: Decompress-once, lazy columnar index (`Send + Sync`).
    ///
    /// Keeps hardware frame payloads packed contiguously while sharing `Arc<[i64]>`
    /// timestamps, `Arc<[u64]>` sequences, and `Arc<[usize]>` byte-end offsets across
    /// every signal extracted from the same hardware frame. `on_progress` is invoked
    /// periodically (~1% intervals) with `bytes_read`.
    pub fn index(&self, mut on_progress: impl FnMut(usize)) -> Result<HootIndex, HootError> {
        let mut dec = BitDecoder::new(&self.bytes[HOOT_HEADER_LEN..], HOOT_HEADER_LEN);
        let bus_name = Some(self.header.normalized_bus_name().to_owned());

        let total_bytes = self.bytes.len();
        let progress_step = (total_bytes / 100).max(4096);
        let mut next_progress_at = progress_step;

        let mut states: FastMap<u64, InlinePayload> = FastMap::default();
        let mut frame_groups: FastMap<u64, usize> = FastMap::default();
        let mut group_builders: Vec<DeviceFrameGroupBuilder> = Vec::new();
        let mut dev_meta_idx: FastMap<u32, usize> = FastMap::default();
        let mut dev_meta_builders: Vec<DeviceMetaBuilder> = Vec::new();
        let mut custom_idx: FastMap<u16, usize> = FastMap::default();
        let mut custom_builders: Vec<CustomColBuilder> = Vec::new();
        let mut unsupported: FastMap<(u8, u32, usize), UnsupportedFrameSummary> = FastMap::default();

        let mut decoded_offset = 0usize;
        let mut sequence = 0u64;
        let mut raw_frames = 0u64;
        let mut min_ts: Option<i64> = None;
        let mut max_ts: Option<i64> = None;
        let mut last_ts: Option<i64> = None;
        let mut out_of_order_frames = 0u64;
        let mut max_regression_us = 0u64;
        let mut saw_end_marker = false;
        let mut tail_recovery: Option<TailRecovery> = None;
        let mut last_good_compressed_bytes = HOOT_HEADER_LEN;

        loop {
            let record_start_decoded = decoded_offset;
            let (rec_byte, rec_bit) = dec.compressed_pos();

            if rec_byte >= next_progress_at {
                on_progress(rec_byte);
                while next_progress_at <= rec_byte {
                    next_progress_at = next_progress_at.saturating_add(progress_step);
                }
            }

            let mut hdr_buf = [0u8; RECORD_HEADER_LEN];
            match dec.read_bytes(&mut hdr_buf) {
                DecodeStatus::Ok => {}
                DecodeStatus::EndMarker { written: 0 } => {
                    saw_end_marker = true;
                    let (eb, ebit) = dec.compressed_pos();
                    last_good_compressed_bytes = if ebit == 0 { eb } else { eb + 1 };
                    break;
                }
                DecodeStatus::EndMarker { written } => {
                    saw_end_marker = true;
                    if self.options.tail_policy == TailPolicy::Strict {
                        return Err(HootError::TruncatedRecord {
                            decoded_offset: record_start_decoded,
                            available: written,
                            needed: RECORD_HEADER_LEN,
                        });
                    }
                    tail_recovery = Some(TailRecovery {
                        decoded_offset: record_start_decoded,
                        compressed_byte_offset: rec_byte,
                        compressed_bit_offset: rec_bit,
                        available_bytes: written,
                        needed_bytes: Some(RECORD_HEADER_LEN),
                        missing_end_marker: false,
                        partial_symbol_bits: 0,
                    });
                    break;
                }
                DecodeStatus::UnexpectedEof {
                    written,
                    partial_bits,
                } => {
                    if self.options.tail_policy == TailPolicy::Strict {
                        if written > 0 {
                            return Err(HootError::TruncatedRecord {
                                decoded_offset: record_start_decoded,
                                available: written,
                                needed: RECORD_HEADER_LEN,
                            });
                        }
                        return Err(HootError::MissingEndMarker {
                            byte_offset: rec_byte,
                            bit_offset: rec_bit,
                        });
                    }
                    tail_recovery = Some(TailRecovery {
                        decoded_offset: record_start_decoded,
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
                    });
                    break;
                }
            }

            let hdr = RecordHeader::from_bytes(&hdr_buf);
            if hdr.payload_len > self.options.max_record_len {
                return Err(HootError::RecordTooLarge {
                    decoded_offset: record_start_decoded,
                    len: hdr.payload_len,
                    max: self.options.max_record_len,
                });
            }
            let ts_us = hdr.timestamp_us()?;

            let dev_spec = lookup_device_frame(hdr.arb_id, hdr.payload_len);
            let custom_hdr = if dev_spec.is_none() {
                parse_custom_header(hdr.arb_id, hdr.payload_len)
            } else {
                None
            };

            let recognized = dev_spec.is_some() || custom_hdr.is_some();
            let mut pay_copy = InlinePayload::zeroed(hdr.payload_len);

            if recognized {
                let dkey = delta_key(hdr.arb_id, hdr.bus_index);
                if !states.contains_key(&dkey) {
                    if states.len() >= self.options.max_payload_states {
                        return Err(HootError::PayloadStateLimitExceeded {
                            limit: self.options.max_payload_states,
                        });
                    }
                    states.insert(dkey, InlinePayload::zeroed(hdr.payload_len));
                }
                pay_copy = *states.get(&dkey).expect("inserted above");
                pay_copy.len = hdr.payload_len as u8;

                match dec.apply_delta_into(pay_copy.as_mut_slice()) {
                    DecodeStatus::Ok => {
                        if let Some(slot) = states.get_mut(&dkey) {
                            *slot = pay_copy;
                        }
                    }
                    DecodeStatus::EndMarker { written } => {
                        saw_end_marker = true;
                        let avail = RECORD_HEADER_LEN + written;
                        let need = RECORD_HEADER_LEN + hdr.payload_len;
                        if self.options.tail_policy == TailPolicy::Strict {
                            return Err(HootError::TruncatedRecord {
                                decoded_offset: record_start_decoded,
                                available: avail,
                                needed: need,
                            });
                        }
                        tail_recovery = Some(TailRecovery {
                            decoded_offset: record_start_decoded,
                            compressed_byte_offset: rec_byte,
                            compressed_bit_offset: rec_bit,
                            available_bytes: avail,
                            needed_bytes: Some(need),
                            missing_end_marker: false,
                            partial_symbol_bits: 0,
                        });
                        break;
                    }
                    DecodeStatus::UnexpectedEof {
                        written,
                        partial_bits,
                    } => {
                        let avail = RECORD_HEADER_LEN + written;
                        let need = RECORD_HEADER_LEN + hdr.payload_len;
                        if self.options.tail_policy == TailPolicy::Strict {
                            return Err(HootError::TruncatedRecord {
                                decoded_offset: record_start_decoded,
                                available: avail,
                                needed: need,
                            });
                        }
                        tail_recovery = Some(TailRecovery {
                            decoded_offset: record_start_decoded,
                            compressed_byte_offset: rec_byte,
                            compressed_bit_offset: rec_bit,
                            available_bytes: avail,
                            needed_bytes: Some(need),
                            missing_end_marker: true,
                            partial_symbol_bits: partial_bits,
                        });
                        break;
                    }
                }
            } else {
                match dec.skip_bytes(hdr.payload_len) {
                    DecodeStatus::Ok => {}
                    DecodeStatus::EndMarker { written } => {
                        saw_end_marker = true;
                        let avail = RECORD_HEADER_LEN + written;
                        let need = RECORD_HEADER_LEN + hdr.payload_len;
                        if self.options.tail_policy == TailPolicy::Strict {
                            return Err(HootError::TruncatedRecord {
                                decoded_offset: record_start_decoded,
                                available: avail,
                                needed: need,
                            });
                        }
                        tail_recovery = Some(TailRecovery {
                            decoded_offset: record_start_decoded,
                            compressed_byte_offset: rec_byte,
                            compressed_bit_offset: rec_bit,
                            available_bytes: avail,
                            needed_bytes: Some(need),
                            missing_end_marker: false,
                            partial_symbol_bits: 0,
                        });
                        break;
                    }
                    DecodeStatus::UnexpectedEof {
                        written,
                        partial_bits,
                    } => {
                        let avail = RECORD_HEADER_LEN + written;
                        let need = RECORD_HEADER_LEN + hdr.payload_len;
                        if self.options.tail_policy == TailPolicy::Strict {
                            return Err(HootError::TruncatedRecord {
                                decoded_offset: record_start_decoded,
                                available: avail,
                                needed: need,
                            });
                        }
                        tail_recovery = Some(TailRecovery {
                            decoded_offset: record_start_decoded,
                            compressed_byte_offset: rec_byte,
                            compressed_bit_offset: rec_bit,
                            available_bytes: avail,
                            needed_bytes: Some(need),
                            missing_end_marker: true,
                            partial_symbol_bits: partial_bits,
                        });
                        break;
                    }
                }
            }

            let byte_end = record_start_decoded + RECORD_HEADER_LEN + hdr.payload_len;
            decoded_offset = byte_end;
            let seq = sequence;
            sequence = sequence.wrapping_add(1);
            raw_frames += 1;
            let (end_byte, end_bit) = dec.compressed_pos();
            last_good_compressed_bytes = if end_bit == 0 { end_byte } else { end_byte + 1 };

            if ts_us > 0 {
                min_ts = Some(min_ts.map_or(ts_us, |m| m.min(ts_us)));
                max_ts = Some(max_ts.map_or(ts_us, |m| m.max(ts_us)));
                if let Some(prev) = last_ts
                    && ts_us < prev
                {
                    out_of_order_frames += 1;
                    let reg = (prev - ts_us) as u64;
                    if reg > max_regression_us {
                        max_regression_us = reg;
                    }
                }
                last_ts = Some(ts_us);
            }

            if let Some(spec) = dev_spec {
                let dkey = delta_key(hdr.arb_id, hdr.bus_index);
                let dev_id = device_id_from_arb(hdr.arb_id);
                let gidx = match frame_groups.get(&dkey) {
                    Some(&idx) => idx,
                    None => {
                        let idx = group_builders.len();
                        frame_groups.insert(dkey, idx);
                        group_builders.push(DeviceFrameGroupBuilder {
                            spec,
                            device_id: dev_id,
                            stride: spec.payload_len as usize,
                            payloads: Vec::new(),
                            timestamps: Vec::new(),
                            sequences: Vec::new(),
                            byte_ends: Vec::new(),
                        });
                        idx
                    }
                };
                let gb = &mut group_builders[gidx];
                gb.payloads
                    .extend_from_slice(&pay_copy.as_slice()[..gb.stride]);
                gb.timestamps.push(ts_us);
                gb.sequences.push(seq);
                gb.byte_ends.push(byte_end);

                // Per-device Timestamp and ResetCount builders
                let dk = device_key(hdr.bus_index, hdr.arb_id);
                let midx = match dev_meta_idx.get(&dk) {
                    Some(&idx) => idx,
                    None => {
                        let idx = dev_meta_builders.len();
                        dev_meta_idx.insert(dk, idx);
                        dev_meta_builders.push(DeviceMetaBuilder {
                            device_type: spec.device_type,
                            device_id: dev_id,
                            ts_timestamps: Vec::new(),
                            ts_sequences: Vec::new(),
                            ts_byte_ends: Vec::new(),
                            rc_timestamps: Vec::new(),
                            rc_sequences: Vec::new(),
                            rc_byte_ends: Vec::new(),
                            rc_values: Vec::new(),
                            reset_count: 0,
                            last_boot_fault: false,
                        });
                        idx
                    }
                };
                let mb = &mut dev_meta_builders[midx];
                let first_frame = mb.ts_timestamps.is_empty();
                mb.ts_timestamps.push(ts_us);
                mb.ts_sequences.push(seq);
                mb.ts_byte_ends.push(byte_end);

                let mut reset_changed = first_frame;
                if (spec.base_arb_id & 0xFFFF) == 0x4740 {
                    let boot_fault = (pay_copy.as_slice()[0] & 0x10) != 0;
                    if boot_fault && !mb.last_boot_fault && !first_frame {
                        mb.reset_count += 1;
                        reset_changed = true;
                    }
                    mb.last_boot_fault = boot_fault;
                }
                if reset_changed {
                    mb.rc_timestamps.push(ts_us);
                    mb.rc_sequences.push(seq);
                    mb.rc_byte_ends.push(byte_end);
                    mb.rc_values.push(mb.reset_count);
                }
            } else if let Some(ch) = custom_hdr {
                let exact = &pay_copy.as_slice()[..ch.exact_len];
                match ch.kind {
                    CustomKind::NameDef => {
                        let name = std::str::from_utf8(exact).map_err(|_| {
                            HootError::MalformedCustomPayload {
                                signal_id: ch.channel_id as u32,
                                reason: "custom signal name is not valid UTF-8",
                            }
                        })?;
                        let idx = custom_builders.len();
                        custom_idx.insert(ch.channel_id, idx);
                        custom_builders.push(CustomColBuilder::new(name.to_owned(), ch.ty));
                    }
                    CustomKind::Value => {
                        if let Some(&idx) = custom_idx.get(&ch.channel_id) {
                            custom_builders[idx].push(ch.channel_id, ts_us, seq, byte_end, exact)?;
                        }
                    }
                }
            } else {
                record_unsupported(
                    &mut unsupported,
                    hdr.bus_index,
                    hdr.arb_id,
                    hdr.payload_len,
                    record_start_decoded,
                );
            }
        }

        on_progress(last_good_compressed_bytes);

        // Materialize lazy `HootColumn` list with shared Arc buffers per hardware frame group.
        let mut columns = Vec::new();

        for gb in group_builders {
            let payloads: Arc<[u8]> = Arc::from(gb.payloads);
            let timestamps: Arc<[i64]> = Arc::from(gb.timestamps);
            let sequences: Arc<[u64]> = Arc::from(gb.sequences);
            let byte_ends: Arc<[usize]> = Arc::from(gb.byte_ends);

            for field in gb.spec.fields {
                columns.push(HootColumn {
                    name: format!(
                        "Phoenix6/{}-{}/{}",
                        gb.spec.device_type, gb.device_id, field.name
                    ),
                    ty: field.signal_type(),
                    unit: field.unit.map(str::to_owned),
                    source: SignalSource::Device {
                        device_type: gb.spec.device_type,
                        device_id: gb.device_id,
                    },
                    bus: bus_name.clone(),
                    timestamps: Arc::clone(&timestamps),
                    sequences: Arc::clone(&sequences),
                    byte_ends: Arc::clone(&byte_ends),
                    backing: ColumnBacking::DeviceField {
                        payloads: Arc::clone(&payloads),
                        stride: gb.stride,
                        field,
                    },
                });
            }
        }

        for mb in dev_meta_builders {
            let source = SignalSource::Device {
                device_type: mb.device_type,
                device_id: mb.device_id,
            };
            columns.push(HootColumn {
                name: format!("Phoenix6/{}-{}/Timestamp", mb.device_type, mb.device_id),
                ty: SignalType::Float64,
                unit: Some("seconds".to_owned()),
                source,
                bus: bus_name.clone(),
                timestamps: Arc::from(mb.ts_timestamps),
                sequences: Arc::from(mb.ts_sequences),
                byte_ends: Arc::from(mb.ts_byte_ends),
                backing: ColumnBacking::DeviceTimestamp,
            });
            columns.push(HootColumn {
                name: format!("Phoenix6/{}-{}/ResetCount", mb.device_type, mb.device_id),
                ty: SignalType::Int64,
                unit: None,
                source,
                bus: bus_name.clone(),
                timestamps: Arc::from(mb.rc_timestamps),
                sequences: Arc::from(mb.rc_sequences),
                byte_ends: Arc::from(mb.rc_byte_ends),
                backing: ColumnBacking::Materialized(ColumnData::Int64(mb.rc_values)),
            });
        }

        for cb in custom_builders {
            columns.push(cb.finish(bus_name.clone()));
        }

        let summary = build_summary(
            last_good_compressed_bytes,
            saw_end_marker,
            tail_recovery,
            raw_frames,
            min_ts,
            max_ts,
            out_of_order_frames,
            max_regression_us,
            unsupported,
        );

        Ok(HootIndex {
            header: self.header.clone(),
            columns,
            schemas: BTreeMap::new(),
            summary,
        })
    }
}

struct CachedDeviceFrame {
    active_fields: Vec<(SignalId, &'static FieldSpec)>,
}

struct CachedDeviceMeta {
    timestamp_sig: Option<SignalId>,
    reset_sig: Option<SignalId>,
    reset_count: i64,
    last_boot_fault: bool,
}

struct CustomChannelState {
    ty: CustomType,
    signal_id: Option<SignalId>,
}

struct DeviceFrameGroupBuilder {
    spec: &'static FrameSpec,
    device_id: u8,
    stride: usize,
    payloads: Vec<u8>,
    timestamps: Vec<i64>,
    sequences: Vec<u64>,
    byte_ends: Vec<usize>,
}

struct DeviceMetaBuilder {
    device_type: &'static str,
    device_id: u8,
    ts_timestamps: Vec<i64>,
    ts_sequences: Vec<u64>,
    ts_byte_ends: Vec<usize>,
    rc_timestamps: Vec<i64>,
    rc_sequences: Vec<u64>,
    rc_byte_ends: Vec<usize>,
    rc_values: Vec<i64>,
    reset_count: i64,
    last_boot_fault: bool,
}

enum CustomColData {
    Booleans(Vec<bool>),
    Strings {
        bytes: Vec<u8>,
        offsets: Vec<usize>,
    },
}

struct CustomColBuilder {
    name: String,
    ty: CustomType,
    timestamps: Vec<i64>,
    sequences: Vec<u64>,
    byte_ends: Vec<usize>,
    data: CustomColData,
}

impl CustomColBuilder {
    fn new(name: String, ty: CustomType) -> Self {
        let data = match ty {
            CustomType::Boolean => CustomColData::Booleans(Vec::new()),
            CustomType::String => CustomColData::Strings {
                bytes: Vec::new(),
                offsets: vec![0],
            },
        };
        Self {
            name,
            ty,
            timestamps: Vec::new(),
            sequences: Vec::new(),
            byte_ends: Vec::new(),
            data,
        }
    }

    fn push(
        &mut self,
        channel_id: u16,
        ts_us: i64,
        seq: u64,
        byte_end: usize,
        exact: &[u8],
    ) -> Result<(), HootError> {
        match &mut self.data {
            CustomColData::Booleans(v) => {
                if exact.is_empty() {
                    return Err(HootError::MalformedCustomPayload {
                        signal_id: channel_id as u32,
                        reason: "empty boolean payload",
                    });
                }
                v.push(exact[0] != 0);
            }
            CustomColData::Strings { bytes, offsets } => {
                if std::str::from_utf8(exact).is_err() {
                    return Err(HootError::MalformedCustomPayload {
                        signal_id: channel_id as u32,
                        reason: "custom string payload is not valid UTF-8",
                    });
                }
                bytes.extend_from_slice(exact);
                offsets.push(bytes.len());
            }
        }
        self.timestamps.push(ts_us);
        self.sequences.push(seq);
        self.byte_ends.push(byte_end);
        Ok(())
    }

    fn finish(self, bus: Option<String>) -> HootColumn {
        let data = match self.data {
            CustomColData::Booleans(v) => ColumnData::Boolean(v),
            CustomColData::Strings { bytes, offsets } => ColumnData::Strings { bytes, offsets },
        };
        HootColumn {
            name: self.name,
            ty: self.ty.to_signal_type(),
            unit: None,
            source: SignalSource::Custom,
            bus,
            timestamps: Arc::from(self.timestamps),
            sequences: Arc::from(self.sequences),
            byte_ends: Arc::from(self.byte_ends),
            backing: ColumnBacking::Materialized(data),
        }
    }
}

#[inline]
fn record_unsupported(
    map: &mut FastMap<(u8, u32, usize), UnsupportedFrameSummary>,
    bus_index: u8,
    arb_id: u32,
    payload_len: usize,
    decoded_offset: usize,
) {
    let flags = (arb_id >> 24) as u8;
    let frame_id = if flags >= 0x80 {
        arb_id & 0xFFF0_0000
    } else {
        arb_id & !0x3F
    };
    map.entry((bus_index, frame_id, payload_len))
        .and_modify(|e| e.count += 1)
        .or_insert(UnsupportedFrameSummary {
            bus_index,
            frame_id,
            flags,
            payload_len,
            count: 1,
            first_decoded_offset: decoded_offset,
        });
}

#[allow(clippy::too_many_arguments)]
fn build_summary(
    bytes_read: usize,
    saw_end_marker: bool,
    tail_recovery: Option<TailRecovery>,
    raw_frames: u64,
    min_timestamp_us: Option<i64>,
    max_timestamp_us: Option<i64>,
    out_of_order_frames: u64,
    max_regression_us: u64,
    unsupported: FastMap<(u8, u32, usize), UnsupportedFrameSummary>,
) -> ScanSummary {
    let mut unsupported_frames: Vec<UnsupportedFrameSummary> = unsupported.into_values().collect();
    unsupported_frames.sort_by_key(|u| (u.bus_index, u.frame_id, u.payload_len));
    ScanSummary {
        bytes_read,
        saw_end_marker,
        tail_recovery,
        raw_frames,
        min_timestamp_us,
        max_timestamp_us,
        out_of_order_frames,
        max_regression_us,
        unsupported_frames,
    }
}
