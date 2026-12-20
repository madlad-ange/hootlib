//! Self-contained throughput benchmark for `hootlib`.
//!
//! Run with:
//! ```sh
//! cargo run --release --example bench
//! ```
//!
//! Optionally pass a local `.hoot` file path as the first argument to benchmark it instead
//! of the built-in synthetic multi-device CAN FD telemetry log.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::ops::ControlFlow;
use std::time::Instant;

use hootlib::{HOOT_HEADER_LEN, HootReader, SUPPORTED_COMPLIANCY, SUPPORTED_FORMAT_VERSION};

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
    (0x0c0, 11),
];

struct SynthEncoder {
    out: Vec<u8>,
    bit_buf: u64,
    bits_in_buf: u32,
    states: BTreeMap<u32, [u8; 64]>,
}

impl SynthEncoder {
    fn new(capacity: usize) -> Self {
        let mut out = Vec::with_capacity(capacity);
        let mut hdr = [0u8; HOOT_HEADER_LEN];
        hdr[..8].copy_from_slice(b"canivore");
        hdr[64..70].copy_from_slice(b"26.0.0");
        hdr[70] = SUPPORTED_COMPLIANCY;
        hdr[71] = SUPPORTED_FORMAT_VERSION;
        hdr[72..80].copy_from_slice(&1_704_067_200u64.to_le_bytes());
        out.extend_from_slice(&hdr);
        Self {
            out,
            bit_buf: 0,
            bits_in_buf: 0,
            states: BTreeMap::new(),
        }
    }

    #[inline(always)]
    fn write_bits(&mut self, pat: u64, len: u32) {
        self.bit_buf |= pat << self.bits_in_buf;
        self.bits_in_buf += len;
        while self.bits_in_buf >= 8 {
            self.out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bits_in_buf -= 8;
        }
    }

    #[inline(always)]
    fn write_byte(&mut self, b: u8) {
        let (pat, len) = CODES[b as usize];
        self.write_bits(pat as u64, len as u32);
    }

    fn push_frame(&mut self, arb_id: u32, dlc_nibble: u8, payload: &[u8], ts_us: u64) {
        let raw_ts = ts_us.saturating_sub(1);
        let mut hdr = [0u8; 10];
        hdr[0..4].copy_from_slice(&arb_id.to_le_bytes());
        hdr[4] = (raw_ts & 0xFF) as u8;
        hdr[5] = ((raw_ts >> 8) & 0xFF) as u8;
        hdr[6] = ((raw_ts >> 16) & 0xFF) as u8;
        hdr[7] = ((raw_ts >> 24) & 0xFF) as u8;
        hdr[8] = ((raw_ts >> 32) & 0xFF) as u8;
        hdr[9] = dlc_nibble << 4;
        for b in hdr {
            self.write_byte(b);
        }

        let prev = self.states.entry(arb_id).or_insert([0u8; 64]);
        let mut deltas = [0u8; 64];
        let n = payload.len();
        for i in 0..n {
            deltas[i] = payload[i].wrapping_sub(prev[i]);
            prev[i] = payload[i];
        }
        for &d in &deltas[..n] {
            self.write_byte(d);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        let (pat, len) = CODES[256];
        self.write_bits(pat as u64, len as u32);
        if self.bits_in_buf > 0 {
            self.out.push((self.bit_buf & 0xFF) as u8);
        }
        self.out
    }
}

/// Generate a realistic ~10 MB synthetic CAN FD `.hoot` log with 8 TalonFX, 4 CANcoder,
/// 1 Pigeon2, and 2 custom signals (smoothly evolving telemetry for realistic delta ratios).
fn generate_synthetic_hoot(target_bytes: usize) -> Vec<u8> {
    let mut enc = SynthEncoder::new(target_bytes + 65_536);

    // Custom signal definitions
    let name0 = b"DS:enabled";
    let mut pad12 = [0u8; 12];
    pad12[..name0.len()].copy_from_slice(name0);
    enc.push_frame(0xe104_0000 | ((name0.len() as u32) << 12) | 1, 9, &pad12, 0);

    let name1 = b"Robot/Mode";
    pad12.fill(0);
    pad12[..name1.len()].copy_from_slice(name1);
    enc.push_frame(0xe114_0000 | ((name1.len() as u32) << 12) | 2, 9, &pad12, 0);

    let mut ts = 500_000u64;
    let mut tick = 0u64;
    let mut tfx = [0u8; 64];
    let mut cc = [0u8; 32];
    let mut p2 = [0u8; 64];

    while enc.out.len() < target_bytes {
        // 8 TalonFX CAN FD 64B frames
        for id in 1u32..=8 {
            let pos = ((tick.wrapping_mul(17) + id as u64 * 100) & 0xFFFF) as u16;
            let vel = ((tick.wrapping_mul(3) + id as u64 * 11) & 0x0FFF) as u16;
            tfx[0..2].copy_from_slice(&vel.to_le_bytes());
            tfx[6..8].copy_from_slice(&pos.to_le_bytes());
            tfx[16..18].copy_from_slice(&pos.to_le_bytes());
            tfx[24..26].copy_from_slice(&pos.to_le_bytes());
            tfx[40..44].copy_from_slice(&(tick as f32 * 0.01).to_le_bytes());
            enc.push_frame(0x6204_2b40 | id, 15, &tfx, ts);
            ts += 250;
        }
        // 4 CANcoder CAN FD 32B frames
        for id in 21u32..=24 {
            let pos = ((tick.wrapping_mul(13) + id as u64 * 37) & 0xFFFF) as u16;
            cc[2..4].copy_from_slice(&pos.to_le_bytes());
            cc[10..12].copy_from_slice(&pos.to_le_bytes());
            cc[16] = 160;
            enc.push_frame(0x6504_2bc0 | id, 13, &cc, ts);
            ts += 250;
        }
        // 1 Pigeon2 CAN FD 64B frame
        let yaw = (tick.wrapping_mul(29) & 0x0FFF_FFFF) as u32;
        p2[0..4].copy_from_slice(&yaw.to_le_bytes());
        p2[24..26].copy_from_slice(&(26i16 * 256).to_le_bytes());
        p2[27] = 0x06;
        p2[56..58].copy_from_slice(&24_576u16.to_le_bytes());
        enc.push_frame(0x7504_2c00 | 60, 15, &p2, ts);
        ts += 1_000;

        // Periodic custom signal updates
        if tick.is_multiple_of(5) {
            enc.push_frame(0xe004_1001, 1, &[1], ts);
            let mode = if (tick / 50).is_multiple_of(2) {
                b"Teleop  "
            } else {
                b"Auton   "
            };
            enc.push_frame(0xe014_8002, 8, mode, ts + 10);
        }

        tick += 1;
    }

    enc.finish()
}

fn print_result(label: &str, bytes: usize, frames: u64, elapsed_s: f64) {
    let mb = bytes as f64 / 1e6;
    let mb_s = mb / elapsed_s;
    let kframes_s = (frames as f64 / 1e3) / elapsed_s;
    println!(
        "  {label:<32} {:>7.1} ms  |  {:>6.1} MB/s  |  {:>7.1} kframes/s",
        elapsed_s * 1000.0,
        mb_s,
        kframes_s
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (label, data) = if let Some(path) = args.get(1) {
        let bytes = std::fs::read(path).expect("failed to read input .hoot file");
        (format!("file ({path})"), bytes)
    } else {
        let t_gen = Instant::now();
        let bytes = generate_synthetic_hoot(10_000_000);
        println!(
            "Generated {:.2} MB synthetic CAN FD .hoot log in {:.1} ms",
            bytes.len() as f64 / 1e6,
            t_gen.elapsed().as_secs_f64() * 1000.0
        );
        ("synthetic CAN FD log".to_owned(), bytes)
    };

    let reader = HootReader::new(&data).expect("valid .hoot header");
    println!(
        "Benchmarking {label}: {:.2} MB (bus={:?})\n",
        data.len() as f64 / 1e6,
        reader.header().normalized_bus_name()
    );

    // 1. scan(decode_values = false)
    let t0 = Instant::now();
    let mut count_omitted = 0u64;
    let s1 = reader
        .scan(
            false,
            |_| true,
            |ev| {
                if matches!(ev, hootlib::Event::Sample(_)) {
                    count_omitted += 1;
                }
                ControlFlow::Continue(())
            },
        )
        .unwrap();
    black_box(count_omitted);
    print_result("1. scan(decode_values = false)", data.len(), s1.raw_frames, t0.elapsed().as_secs_f64());

    // 2. scan(decode_values = true)
    let t0 = Instant::now();
    let mut sum_f64 = 0.0f64;
    let s2 = reader
        .scan(
            true,
            |_| true,
            |ev| {
                if let hootlib::Event::Sample(s) = ev
                    && let hootlib::ValueRef::Float64(v) = s.value
                {
                    sum_f64 += v;
                }
                ControlFlow::Continue(())
            },
        )
        .unwrap();
    black_box(sum_f64);
    print_result("2. scan(decode_values = true)", data.len(), s2.raw_frames, t0.elapsed().as_secs_f64());

    // 3. index() alone
    let t0 = Instant::now();
    let index = reader.index(|_| {}).unwrap();
    let idx_elapsed = t0.elapsed().as_secs_f64();
    print_result("3. index() alone", data.len(), index.summary().raw_frames, idx_elapsed);

    // 4. index() + 1 column decode
    let t0 = Instant::now();
    let index_one = reader.index(|_| {}).unwrap();
    let one_col = index_one.columns()[0].decode();
    black_box(&one_col);
    print_result(
        "4. index() + 1 column decode",
        data.len(),
        index_one.summary().raw_frames,
        t0.elapsed().as_secs_f64(),
    );

    // 5. index() + parallel full decode across available threads
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let t0 = Instant::now();
    let index_par = reader.index(|_| {}).unwrap();
    let cols = index_par.columns();
    let chunk_size = cols.len().div_ceil(threads).max(1);
    let total_samples: usize = std::thread::scope(|s| {
        let mut handles = Vec::new();
        for chunk in cols.chunks(chunk_size) {
            handles.push(s.spawn(move || {
                let mut n = 0usize;
                for col in chunk {
                    let dec = col.decode();
                    n += dec.len();
                    black_box(dec);
                }
                n
            }));
        }
        handles.into_iter().map(|h| h.join().unwrap()).sum()
    });
    let par_elapsed = t0.elapsed().as_secs_f64();
    print_result(
        &format!("5. index() + parallel ({threads}T) all"),
        data.len(),
        index_par.summary().raw_frames,
        par_elapsed,
    );

    println!(
        "\nSummary: {} raw frames, {} columns, {} total decoded samples",
        index.summary().raw_frames,
        index.columns().len(),
        total_samples
    );
}
