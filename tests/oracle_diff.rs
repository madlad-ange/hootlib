//! Ignored differential oracle test verifying `hootlib` against locally supplied
//! paired `.hoot` and `.wpilog` files specified via environment variables:
//!
//! - `HOOTLIB_ORACLE_HOOT`: path to the `.hoot` file
//! - `HOOTLIB_ORACLE_WPILOG`: path(s) to the corresponding `.wpilog` file(s), separated by `;`
//!
//! No third-party logs or absolute paths are committed to the repository.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{BufReader, Read};
use std::time::Instant;

use hootlib::{ColumnData, HootReader};

fn read_le_uint(buf: &[u8]) -> u64 {
    let mut val = 0u64;
    for (i, &b) in buf.iter().enumerate() {
        val |= (b as u64) << (8 * i);
    }
    val
}

fn extract_unit(meta: &str) -> Option<String> {
    if let Some(u_idx) = meta.find("\"units\": \"") {
        let rest = &meta[u_idx + 10..];
        let u = rest.split('"').next().unwrap_or("");
        if !u.is_empty() {
            return Some(u.to_owned());
        }
    } else if meta.contains("Units: seconds") {
        return Some("seconds".to_owned());
    }
    None
}

#[derive(Debug)]
enum DecodedCol {
    Float64(Vec<(i64, f64)>),
    Int64(Vec<(i64, i64)>),
    Boolean(Vec<(i64, bool)>),
    Strings(Vec<(i64, String)>),
}

struct ColCursor {
    ty: String,
    unit: Option<String>,
    data: DecodedCol,
    idx: usize,
    resync_needed: bool,
    mismatches: usize,
    ts_mismatches: usize,
    first_err: Option<String>,
}

impl ColCursor {
    fn ts_at(&self, i: usize) -> Option<i64> {
        match &self.data {
            DecodedCol::Float64(v) => v.get(i).map(|x| x.0),
            DecodedCol::Int64(v) => v.get(i).map(|x| x.0),
            DecodedCol::Boolean(v) => v.get(i).map(|x| x.0),
            DecodedCol::Strings(v) => v.get(i).map(|x| x.0),
        }
    }

    fn len(&self) -> usize {
        match &self.data {
            DecodedCol::Float64(v) => v.len(),
            DecodedCol::Int64(v) => v.len(),
            DecodedCol::Boolean(v) => v.len(),
            DecodedCol::Strings(v) => v.len(),
        }
    }
}

#[test]
#[ignore = "requires HOOTLIB_ORACLE_HOOT and HOOTLIB_ORACLE_WPILOG env vars"]
fn differential_oracle_against_wpilog() {
    let hoot_path =
        std::env::var("HOOTLIB_ORACLE_HOOT").expect("set HOOTLIB_ORACLE_HOOT to .hoot file path");
    let wpilog_paths_raw = std::env::var("HOOTLIB_ORACLE_WPILOG")
        .expect("set HOOTLIB_ORACLE_WPILOG to .wpilog path(s) separated by ';'");
    let wpilog_paths: Vec<&str> = wpilog_paths_raw
        .split(';')
        .filter(|s| !s.is_empty())
        .collect();

    let hoot_bytes = std::fs::read(&hoot_path).expect("read hoot");
    let t0 = Instant::now();
    let reader = HootReader::new(&hoot_bytes).expect("parse hoot header");
    let index = reader.index(|_| {}).expect("index hoot");
    let idx_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "Indexed {:.2} MB ({} raw frames, {} columns, {} unsupported classes) in {:.1} ms ({:.1} MB/s)",
        hoot_bytes.len() as f64 / 1e6,
        index.summary().raw_frames,
        index.columns().len(),
        index.summary().unsupported_frames.len(),
        idx_ms,
        (hoot_bytes.len() as f64 / 1e6) / (idx_ms / 1000.0)
    );

    // Build per-signal merged columns sorted by (sequence) in case a signal spans multiple columns.
    let mut by_name: HashMap<String, ColCursor> = HashMap::new();
    for col in index.columns() {
        let name = col.name().to_owned();
        let ty = col.ty().wpilog_type().into_owned();
        let unit = col.unit().map(str::to_owned);
        let ts = col.timestamps();
        let dec = col.decode();
        let decoded = match dec {
            ColumnData::Float64(v) => DecodedCol::Float64(ts.iter().copied().zip(v).collect()),
            ColumnData::Int64(v) => DecodedCol::Int64(ts.iter().copied().zip(v).collect()),
            ColumnData::Boolean(v) => DecodedCol::Boolean(ts.iter().copied().zip(v).collect()),
            ColumnData::Enum { codes, dictionary } => DecodedCol::Strings(
                ts.iter()
                    .copied()
                    .zip(codes.into_iter().map(|c| dictionary[c as usize].to_owned()))
                    .collect(),
            ),
            ColumnData::Strings { bytes, offsets } => {
                let mut v = Vec::with_capacity(ts.len());
                for (i, &t) in ts.iter().enumerate() {
                    let s = std::str::from_utf8(&bytes[offsets[i]..offsets[i + 1]])
                        .unwrap()
                        .to_owned();
                    v.push((t, s));
                }
                DecodedCol::Strings(v)
            }
            other => panic!("unexpected column data variant: {other:?}"),
        };
        if by_name.contains_key(&name) {
            panic!("duplicate column name in test fixture: {name}");
        }
        by_name.insert(
            name,
            ColCursor {
                ty,
                unit,
                data: decoded,
                idx: 0,
                resync_needed: false,
                mismatches: 0,
                ts_mismatches: 0,
                first_err: None,
            },
        );
    }

    // Also verify `scan()` agrees with `index()` on frame count, min/max timestamps, and sample count.
    let mut scan_samples = 0u64;
    let scan_summary = reader
        .scan(
            false,
            |_| true,
            |ev| {
                if matches!(ev, hootlib::Event::Sample(_)) {
                    scan_samples += 1;
                }
                std::ops::ControlFlow::Continue(())
            },
        )
        .expect("scan hoot");
    let index_samples: u64 = index.columns().iter().map(|c| c.len() as u64).sum();
    assert_eq!(scan_summary.raw_frames, index.summary().raw_frames);
    assert_eq!(scan_summary.min_timestamp_us, index.summary().min_timestamp_us);
    assert_eq!(scan_summary.max_timestamp_us, index.summary().max_timestamp_us);
    assert_eq!(scan_samples, index_samples, "scan() vs index() total samples");

    // Stream through all wpilog part files and compare every single record!
    let multi_part = wpilog_paths.len() > 1;
    let mut wpi_records = 0u64;
    let mut missing_in_hoot: BTreeMap<String, String> = BTreeMap::new();
    let mut meta_diffs: Vec<String> = Vec::new();
    let mut checked_meta: HashMap<String, bool> = HashMap::new();

    for (part_idx, wpath) in wpilog_paths.iter().enumerate() {
        if part_idx > 0 {
            for cur in by_name.values_mut() {
                cur.resync_needed = true;
            }
        }
        let f = File::open(wpath).expect("open wpilog");
        let mut r = BufReader::with_capacity(4 << 20, f);
        let mut whdr = [0u8; 12];
        r.read_exact(&mut whdr).expect("read wpilog header");
        assert_eq!(&whdr[0..6], b"WPILOG");
        let extra_len = u32::from_le_bytes(whdr[8..12].try_into().unwrap()) as usize;
        let mut extra = vec![0u8; extra_len];
        r.read_exact(&mut extra).expect("read extra");

        let mut eid_map: HashMap<u32, (String, String)> = HashMap::new();
        let mut payload = Vec::new();

        loop {
            let mut bf = [0u8; 1];
            if r.read(&mut bf).unwrap() == 0 {
                break;
            }
            let b = bf[0];
            let id_len = ((b & 0x03) + 1) as usize;
            let size_len = (((b >> 2) & 0x03) + 1) as usize;
            let ts_len = (((b >> 4) & 0x07) + 1) as usize;
            let mut hbuf = [0u8; 16];
            let hlen = id_len + size_len + ts_len;
            if r.read_exact(&mut hbuf[..hlen]).is_err() {
                break;
            }
            let id = read_le_uint(&hbuf[..id_len]) as u32;
            let size = read_le_uint(&hbuf[id_len..id_len + size_len]) as usize;
            let ts = read_le_uint(&hbuf[id_len + size_len..hlen]) as i64;
            payload.resize(size, 0);
            if r.read_exact(&mut payload).is_err() {
                break;
            }

            if id == 0 {
                if !payload.is_empty() && payload[0] == 0 {
                    let mut p = 1;
                    let eid = u32::from_le_bytes(payload[p..p + 4].try_into().unwrap());
                    p += 4;
                    let nlen = u32::from_le_bytes(payload[p..p + 4].try_into().unwrap()) as usize;
                    p += 4;
                    let name = String::from_utf8_lossy(&payload[p..p + nlen]).into_owned();
                    p += nlen;
                    let tlen = u32::from_le_bytes(payload[p..p + 4].try_into().unwrap()) as usize;
                    p += 4;
                    let ty = String::from_utf8_lossy(&payload[p..p + tlen]).into_owned();
                    p += tlen;
                    let mlen = u32::from_le_bytes(payload[p..p + 4].try_into().unwrap()) as usize;
                    p += 4;
                    let meta = String::from_utf8_lossy(&payload[p..p + mlen]).into_owned();
                    let unit = extract_unit(&meta);

                    if !checked_meta.contains_key(&name) {
                        checked_meta.insert(name.clone(), true);
                        if let Some(cur) = by_name.get(&name) {
                            if cur.ty != ty {
                                meta_diffs.push(format!(
                                    "TYPE diff {name}: hoot={} wpi={ty}",
                                    cur.ty
                                ));
                            }
                            if cur.unit != unit {
                                meta_diffs.push(format!(
                                    "UNIT diff {name}: hoot={:?} wpi={unit:?}",
                                    cur.unit
                                ));
                            }
                        } else {
                            missing_in_hoot.insert(name.clone(), ty.clone());
                        }
                    }
                    eid_map.insert(eid, (name, ty));
                }
            } else if let Some((name, _ty)) = eid_map.get(&id) {
                wpi_records += 1;
                if let Some(cur) = by_name.get_mut(name) {
                    if cur.resync_needed {
                        cur.resync_needed = false;
                        // Advance past any gap created when a 1 GB WPILOG rolled over to part 2.
                        while let Some(ht) = cur.ts_at(cur.idx) {
                            if ht >= ts {
                                break;
                            }
                            cur.idx += 1;
                        }
                    }
                    let i = cur.idx;
                    cur.idx += 1;
                    match &cur.data {
                        DecodedCol::Float64(v) => {
                            if let Some(&(ht, hv)) = v.get(i) {
                                let wv = f64::from_le_bytes(payload.as_slice().try_into().unwrap());
                                if ht != ts {
                                    cur.ts_mismatches += 1;
                                    if cur.first_err.is_none() {
                                        cur.first_err =
                                            Some(format!("idx {i}: ts hoot={ht} wpi={ts}"));
                                    }
                                }
                                let tol = 1e-6 * wv.abs().max(1.0);
                                if (hv - wv).abs() > tol && !(hv.is_nan() && wv.is_nan()) {
                                    cur.mismatches += 1;
                                    if cur.first_err.is_none() {
                                        cur.first_err = Some(format!(
                                            "idx {i} @{ts}: val hoot={hv} wpi={wv}"
                                        ));
                                    }
                                }
                            } else {
                                cur.mismatches += 1;
                            }
                        }
                        DecodedCol::Int64(v) => {
                            if let Some(&(ht, hv)) = v.get(i) {
                                let wv = i64::from_le_bytes(payload.as_slice().try_into().unwrap());
                                if ht != ts {
                                    cur.ts_mismatches += 1;
                                }
                                if hv != wv {
                                    cur.mismatches += 1;
                                    if cur.first_err.is_none() {
                                        cur.first_err = Some(format!(
                                            "idx {i} @{ts}: val hoot={hv} wpi={wv}"
                                        ));
                                    }
                                }
                            } else {
                                cur.mismatches += 1;
                            }
                        }
                        DecodedCol::Boolean(v) => {
                            if let Some(&(ht, hv)) = v.get(i) {
                                let wv = payload.first().copied().unwrap_or(0) != 0;
                                if ht != ts {
                                    cur.ts_mismatches += 1;
                                }
                                if hv != wv {
                                    cur.mismatches += 1;
                                    if cur.first_err.is_none() {
                                        cur.first_err = Some(format!(
                                            "idx {i} @{ts}: val hoot={hv} wpi={wv}"
                                        ));
                                    }
                                }
                            } else {
                                cur.mismatches += 1;
                            }
                        }
                        DecodedCol::Strings(v) => {
                            if let Some((ht, hv)) = v.get(i) {
                                let wv = String::from_utf8_lossy(&payload);
                                if *ht != ts {
                                    cur.ts_mismatches += 1;
                                }
                                if hv != wv.as_ref() {
                                    cur.mismatches += 1;
                                    if cur.first_err.is_none() {
                                        cur.first_err = Some(format!(
                                            "idx {i} @{ts}: val hoot={hv:?} wpi={wv:?}"
                                        ));
                                    }
                                }
                            } else {
                                cur.mismatches += 1;
                            }
                        }
                    }
                }
            }
        }
    }

    println!("Checked {wpi_records} WPILOG data records across {} entries.", checked_meta.len());
    if !missing_in_hoot.is_empty() {
        println!("MISSING in hootlib ({}): {:?}", missing_in_hoot.len(), missing_in_hoot);
    }
    if !meta_diffs.is_empty() {
        println!("META DIFFS ({}):", meta_diffs.len());
        for d in meta_diffs.iter().take(20) {
            println!("  {d}");
        }
    }

    let mut total_val_mismatches = 0usize;
    let mut total_ts_mismatches = 0usize;
    let mut count_diffs = 0usize;
    let mut sorted_names: Vec<&String> = by_name.keys().collect();
    sorted_names.sort();
    for name in sorted_names {
        let cur = &by_name[name];
        let hoot_len = cur.len();
        if !multi_part && cur.idx != hoot_len {
            count_diffs += 1;
            if count_diffs <= 20 {
                println!("  COUNT DIFF {name}: hoot={hoot_len} wpi={}", cur.idx);
            }
        } else if multi_part && cur.idx > hoot_len {
            count_diffs += 1;
            if count_diffs <= 20 {
                println!("  COUNT OVERFLOW {name}: hoot={hoot_len} wpi={}", cur.idx);
            }
        }
        if cur.mismatches > 0 || cur.ts_mismatches > 0 {
            total_val_mismatches += cur.mismatches;
            total_ts_mismatches += cur.ts_mismatches;
            println!(
                "  MISMATCH {name}: val_err={} ts_err={} ({:?})",
                cur.mismatches, cur.ts_mismatches, cur.first_err
            );
        }
    }

    assert!(missing_in_hoot.is_empty(), "missing signals in hootlib");
    assert!(meta_diffs.is_empty(), "type/unit metadata mismatches");
    assert_eq!(count_diffs, 0, "sample count mismatches");
    assert_eq!(total_ts_mismatches, 0, "timestamp mismatches");
    assert_eq!(total_val_mismatches, 0, "value mismatches");
}
