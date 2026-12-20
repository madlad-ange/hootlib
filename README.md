# hootlib

> **Disclaimer:** This project was entirely AI-generated from a single prompt (available in
> [PROMPT.md](PROMPT.md)). It is an independent source-available library and is **not**
> affiliated with, sponsored by, or endorsed by Cross The Road Electronics (CTRE).

`hootlib` is the first native `.hoot` binary telemetry decoding library that is totally
EULA-violation-free: every wire-format detail was determined purely by analyzing paired
`.hoot` and `.wpilog` telemetry data files, without ever downloading, installing, running,
inspecting, or referencing any vendor software, CLI tools, firmware, or documentation. Turns
out you don't need a closed-source CLI or a click-wrap EULA just to read your own robot's
telemetry (and it decodes at **130–300 MB/s** in pure safe Rust).

- **Zero external dependencies**, pure safe Rust (`#![forbid(unsafe_code)]`, Rust edition 2024).
- **Slice-first (`&[u8]`)** core suitable for native apps, servers, and `wasm32` targets.
- **Two high-speed access modes**: bounded-memory streaming `scan()` and decompress-once,
  thread-safe lazy columnar `index()` with shared `Arc` timestamps/sequences and parallel
  per-column decoding.
- **Crash-resilient**: lenient truncated-tail recovery by default, strict validation mode,
  and non-destructive `canonicalize_tail()`.

---

## Usage

Add `hootlib` to your `Cargo.toml`, then decode any `.hoot` byte slice:

```rust
use std::ops::ControlFlow;
use hootlib::{
    ColumnData, Event, HootReader, ValueRef, canonicalize_tail, is_supported_hoot,
};

fn inspect_hoot(bytes: &[u8]) -> Result<(), hootlib::HootError> {
    if !is_supported_hoot(bytes) {
        return Ok(());
    }

    let reader = HootReader::new(bytes)?;
    println!("Bus: {}", reader.header().normalized_bus_name());

    // Mode 1: Single-pass bounded-memory streaming scan with signal filtering
    let summary = reader.scan(
        true,
        |name| name.ends_with("/Position") || name == "DS:enabled",
        |event| {
            if let Event::Sample(sample) = event
                && let ValueRef::Float64(val) = sample.value
            {
                let _ = (sample.timestamp_us, val);
            }
            ControlFlow::Continue(())
        },
    )?;
    println!("Scanned {} frames", summary.raw_frames);

    // Mode 2: Decompress-once lazy columnar index (Send + Sync for parallel decode)
    let index = reader.index(|_progress_bytes| {})?;
    for col in index.columns() {
        if col.name() == "Phoenix6/TalonFX-10/MotorVoltage"
            && let ColumnData::Float64(values) = col.decode()
        {
            println!("{} samples for {}", values.len(), col.name());
        }
    }

    // Optional: Repair an abruptly truncated file tail into a strictly valid copy
    let (_strict_bytes, _recovery_info) = canonicalize_tail(bytes)?;
    Ok(())
}
```

### Tests & Benchmarks

```sh
cargo test
cargo run --release --example bench
```

For the full binary protocol specification and compatibility matrix, see
[FILE_FORMAT.md](FILE_FORMAT.md) and [docs/compatibility.md](docs/compatibility.md).

---

## Create Your Own `hootlib`

> **Warning:** Before reading, copying, or attempting the prompts below — or using
> [PROMPT.md](PROMPT.md) or [FILE_FORMAT.md](FILE_FORMAT.md) — **read this repository's
> [LICENSE](LICENSE) carefully** to verify that you are permitted to use it. If you
> co-founded CTRE or legally represent CTRE, please close this tab immediately—per
> [LICENSE](LICENSE), you are already violating it just by reading this sentence.
>
> To remain completely EULA-violation-free, **do not** use any CTRE CLI tool to generate your
> `.hoot`/`.wpilog` file pairs, and **you must never have agreed to the CTRE EULA**.

Point your AI coding agent at [PROMPT.md](PROMPT.md) and a directory containing your paired
`.hoot` and `.wpilog` files:

- **Rust:**
  ```text
  Read and execute PROMPT.md using the paired .hoot and .wpilog files in <PATH_TO_YOUR_PAIRED_LOGS>.
  ```
- **Another language (Python, TypeScript, C++, Java, C#, Go, etc.):**
  ```text
  Read and execute PROMPT.md in idiomatic <TARGET_LANGUAGE>—adapting the API to natural <TARGET_LANGUAGE> idioms instead of the Rust interfaces in PROMPT.md—using the paired .hoot and .wpilog files in <PATH_TO_YOUR_PAIRED_LOGS>.
  ```

---

## License

Licensed under the MIT License with one explicit carve-out: the co-founders of Cross The Road
Electronics (CTRE) and any legal representatives acting on CTRE's behalf are explicitly
disallowed from using this software in any way, including reading it (if you co-founded CTRE
or legally represent CTRE, you are already violating it by reading this). Regular CTRE
employees who are neither co-founders nor legal representatives are explicitly welcome to
freely use it under the MIT terms. See [LICENSE](LICENSE) for the full license text.

And for the record: **even if you *have* agreed to a vendor EULA, you can still reverse-engineer
your own output log files**—analyzing your own robot's data files isn't disassembling or
reverse-engineering vendor software. For a concise summary of the U.S. statutes and case law
covering this repo, see [LEGAL_PRECEDENT.md](LEGAL_PRECEDENT.md).
