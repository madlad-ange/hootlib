Build a complete, production-quality, zero-dependency Rust library crate (edition 2024, `#![forbid(unsafe_code)]`) for natively decoding CTRE Phoenix 6 `.hoot` binary telemetry logs.

Do NOT assume or hardcode the internal `.hoot` wire format from prior knowledge—the format evolves across releases. Instead, discover and verify the wire format purely by analyzing already-existing paired telemetry data files (`.hoot` files alongside their already-decoded `.wpilog`/CSV/JSON counterparts) without ever downloading, accessing, or using any vendor software, then implement the decoder cleanly to match the API, architecture, performance, and quality requirements below.

The crate must serve as a minimal, reusable, high-performance foundation for every major class of downstream telemetry tool:
1. Streaming CLI tools and log converters (JSON Lines, metadata/info inspection, point-in-time snapshots, summary statistics over 1 GB+ logs in bounded memory).
2. Analytical, SQL, DataFrame, Arrow, and Parquet ingestion pipelines (batched or columnar loading, projection pushdown, out-of-order diagnostics).
3. Interactive desktop and web/WASM log viewers (decompress-once lazy columnar access, shared timestamps across signals in the same hardware frame, instant decoding of visible dashboard signals first, progress reporting, and graceful handling of logs truncated by robot power loss).

Operate strictly on `&[u8]` byte slices in the core crate (no required filesystem, network, or external crate dependencies) so callers can pass memory-mapped files, in-memory buffers, embedded logs, or WASM byte arrays seamlessly. Do not bundle a WPILib struct DSL parser—expose raw WPILib struct schema strings and raw binary struct payloads so downstream consumers decode structs using their own representation.

---

### 1. Strict Legal & EULA-Avoidance Guardrails (MUST FOLLOW)

Neither the user nor you have agreed to Cross The Road Electronics' (CTRE) End User License Agreement (EULA), and this project must remain strictly independent without ever triggering or violating that EULA:

1. **Zero Vendor Software Access**: Do **NOT** download, install, access, link against, execute, inspect, or use **any** software supplied by CTRE—including Phoenix 5/6 libraries or simulators, device firmware (`.crf`), configuration/tuner applications, vendor `.hoot` extraction/conversion CLIs, CAN utilities, diagnostic servers, vendor binaries, vendor source repositories, or vendor-supplied documentation. (CTRE's EULA defines all of these—including binaries, libraries, firmware, source, and documentation—as "Software" and states that downloading, installing, accessing, or using any of them constitutes agreeing to the EULA and its restrictions.)
2. **No Reverse Engineering of Software or Copying of Vendor Content**:
   - Do **NOT** decompile, disassemble, decrypt, reverse-compile, or inspect any proprietary binary, library, or firmware.
   - Do **NOT** copy or paraphrase vendor-authored prose, signal summary descriptions, documentation, logos, or proprietary assets into code, metadata, comments, tests, or docs. Retain only purely functional interoperability facts (identifiers, wire layouts, bit positions, numeric transforms, units, and enum identifiers) in original code.
   - Include a clear independent-project disclaimer noting that the crate is not affiliated with or endorsed by the hardware vendor, using product names solely as necessary to describe compatibility.
3. **Permitted Sources Only**:
   - Use **only** (a) already-existing paired `.hoot` and decoded `.wpilog` (or CSV/JSON) telemetry data files provided locally by the user, (b) publicly shared third-party paired `.hoot` and decoded `.wpilog` data files published by independent robotics teams or community datasets (strictly data files, never vendor software), and (c) open public standards (such as the open-source WPILib `.wpilog` container format and standard ISO CAN/CAN-FD framing).
   - If you cannot find sufficient paired `.hoot` and already-decoded reference data files locally or from public third-party data sources, **stop and ask the user to provide paired data files**—never fall back to downloading or running any vendor tool. Warn the user to not violate the EULA when collecting the paired files.
4. **Data Hygiene**: Do **NOT** commit third-party robot logs, converted reference logs, identifying team telemetry, absolute paths, or file hashes into the repository. Keep any differential oracle verification ephemeral/outside the repository (or behind an ignored environment-variable test).

---

### 2. Phase 1: Data-Only Empirical Format Discovery & Oracle Verification

Using **only** permitted third-party or user-provided paired data files (`.hoot` files + their already-decoded `.wpilog` counterparts):

1. **Parse the open-source `.wpilog` reference files first**:
   - Implement a small, temporary (or test-only) reader for the open-source WPILib `.wpilog` format to inspect the ground-truth entries `(name, type, metadata/units, timestamp_us, value)` present in each paired reference file. You can use any open source tool for this if you want as well.
   - Prefer diverse paired datasets that collectively cover:
     - Custom logged signals across scalar and array types (boolean, int64, float32, float64, UTF-8 string, arrays including `string[]`, units, long/extended payloads, high timestamps, and WPILib structs + struct arrays with schemas).
     - Single-bus and multi-bus recordings (native roboRIO bus, named CANivore buses, simulation) across the observed format/compliancy versions.
     - Common device telemetry (e.g., motor controllers on both CAN FD and classic CAN, encoders, IMUs) spanning voltages, currents, temperatures, motion signals, closed-loop PID signals, faults/sticky faults, version/licensing, motor constants, and derived signals such as per-device `Timestamp` and `ResetCount`.

2. **Deduce and verify the `.hoot` data layout purely from paired data correlation**:
   - Compare raw `.hoot` files against their paired `.wpilog` ground truth to empirically determine and cross-validate:
     - **File header**: fixed header layout, version/compliancy/layout identifiers, bus/source naming, start timestamps, and exact criteria for cleanly rejecting unsupported versions.
     - **Compression / entropy layer**: symbol coding, bit ordering, stream termination, and exact behavior on truncated tails.
     - **Record framing & state**: record headers, timestamp bit width/units/offset, length encoding (standard vs. extended lengths, exact vs. padded lengths), bus/network multiplexing, and any per-ID delta or stateful payload reconstruction.
     - **Custom signals**: metadata/definition records (names, units, schemas, bus tables) and exact payload encodings for every scalar, array, string-array, struct-schema, and struct type.
     - **Device signals**: frame/arbitration IDs, transport variants (e.g., CAN FD bundled frames vs. classic CAN split frames), bit positions/widths/signedness/scaling/clamping, enum labels, units, and any derived per-device signals.
   - Only emit signals whose decoding is verified against the paired reference data; explicitly report unrecognized frames via `UnsupportedFrameSummary` rather than guessing semantics.

---

### 3. Phase 2: Minimal, Composable Public Rust API

Design a clean, minimal public API organized into cohesive internal modules (e.g., `header`, `entropy`/`codec`, `framing`, `catalog`, `stream`, `index`, `error`):

#### Header & Fast Format Sniffing
- `pub fn is_supported_hoot(bytes: &[u8]) -> bool`: fast O(1) sniff on a leading slice suitable for format detection in streaming downloads or embedded log containers.
- `pub struct HootHeader`: parsed, validated file header metadata (source/bus name, version/compliancy/layout identifiers, start timestamp if present, and any relevant normalized bus-name helper).
  - `HootHeader::parse(bytes: &[u8]) -> Result<Self, HootError>`

#### Configuration, Typed Errors, & Tail Recovery
- `pub enum TailPolicy { Strict, Lenient }` (`Default` = `Lenient`):
  - `Strict`: returns a structured error on missing stream terminator, invalid encoded symbol, or truncated final record.
  - `Lenient`: emits all complete records up to the truncation point and reports exact truncation diagnostics in `TailRecovery`.
- `pub struct DecodeOptions`:
  - `pub tail_policy: TailPolicy`
  - Resource limits bounding memory on untrusted/corrupted inputs (e.g., `max_payload_states: usize`, `max_record_len: usize`) with safe, practical defaults.
- `pub struct TailRecovery`: exact location and cause of a discarded truncated tail (decoded byte offset, compressed byte/bit offset, available vs. needed bytes, whether the stream terminator was missing, partial symbol bits) sufficient to report unread bytes or perform lossless tail repair.
- `pub enum HootError` (implements `Debug`, `Display`, `std::error::Error`): structured variants for truncated header, unsupported format/compliancy version, invalid entropy/prefix code, missing stream terminator, truncated record, exceeded record-length or state-table limits, timestamp overflow, and malformed custom payload.

#### Signal Metadata & Zero-Allocation Borrowed Values
- `#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)] pub struct SignalId(pub u32);`
- `pub enum SignalType`:
  - `Boolean`, `Int64`, `Float32`, `Float64`, `String`,
  - `BooleanArray`, `Int64Array`, `Float32Array`, `Float64Array`, `StringArray`,
  - `StructSchema`, `Struct(String)` (where the inner string is the schema name, including `[]` for struct arrays).
  - Provide `pub fn wpilog_type(&self) -> Cow<'_, str>` mapping cleanly to standard WPILOG type strings (`"boolean"`, `"int64"`, `"float"`, `"double"`, `"string"`, `"boolean[]"`, `"int64[]"`, `"float[]"`, `"double[]"`, `"string[]"`, `"structschema"`, `"struct:<name>"`).
- `pub enum SignalSource { Custom, Device { device_type: &'static str, device_id: u8 } }`
- `pub struct SignalInfo { pub id: SignalId, pub name: String, pub ty: SignalType, pub unit: Option<String>, pub source: SignalSource, pub bus: Option<String> }`
  - Match the canonical signal naming and unit conventions observed in the paired reference `.wpilog` files (without copying any prose descriptions/summaries) so downstream tools get drop-in compatibility.
- `pub struct StringArrayRef<'a>(...)`: zero-copy validated view over a `string[]` sample with:
  - `pub fn iter(&self) -> impl Iterator<Item = &'a str> + 'a`
  - `pub fn write_wpilog(&self, out: &mut Vec<u8>)` (writes standard WPILOG count-prefixed string array bytes).
- `pub enum ValueRef<'a>` (borrowed, zero-allocation per sample):
  - `Omitted` (used when `decode_values == false`)
  - `Boolean(bool)`, `Int64(i64)`, `Float32(f32)`, `Float64(f64)`, `String(&'a str)`
  - `BooleanArray(&'a [u8])`, `Int64Array(&'a [u8])`, `Float32Array(&'a [u8])`, `Float64Array(&'a [u8])` (validated packed slices with zero-copy typed iterator helpers `iter_bool()`, `iter_i64()`, `iter_f32()`, `iter_f64()`)
  - `StringArray(StringArrayRef<'a>)`
  - `StructSchema(&'a str)`
  - `Struct(&'a [u8])`
- `pub struct SampleRef<'a> { pub signal: SignalId, pub timestamp_us: i64, pub sequence: u64, pub byte_end: usize, pub value: ValueRef<'a> }`
- `pub enum Event<'a>`:
  - `Signal(&'a SignalInfo)` (emitted once per accepted signal before its first `Sample`)
  - `Schema { name: &'a str, spec: &'a str }` (emitted for WPILib struct schema declarations)
  - `Sample(SampleRef<'a>)`
- `pub struct UnsupportedFrameSummary`: summary of physical frames not decoded by the active device catalog (bus/network, frame/arbitration identifier, class/flags, payload length, count, first decoded offset) so unrecognized traffic is visible rather than silently dropped.
- `pub struct ScanSummary`:
  - `pub bytes_read: usize` (excludes any incomplete tail)
  - `pub saw_end_marker: bool`
  - `pub tail_recovery: Option<TailRecovery>`
  - `pub raw_frames: u64`
  - `pub min_timestamp_us: Option<i64>`
  - `pub max_timestamp_us: Option<i64>`
  - `pub out_of_order_frames: u64`
  - `pub max_regression_us: u64`
  - `pub unsupported_frames: Vec<UnsupportedFrameSummary>`

#### Primary Entry Point: `HootReader<'a>` (Three Complementary Access Modes)
```rust
pub struct HootReader<'a> { /* ... */ }

impl<'a> HootReader<'a> {
    pub fn new(bytes: &'a [u8]) -> Result<Self, HootError>;
    pub fn with_options(bytes: &'a [u8], options: DecodeOptions) -> Result<Self, HootError>;
    pub fn header(&self) -> &HootHeader;

    /// Mode 1: Single-pass, bounded-memory O(signals) streaming scan.
    /// - `decode_values == false`: skips per-field value decoding and emits `ValueRef::Omitted`
    ///   for ultra-fast metadata, record-count, and time-range scans.
    /// - `want_signal`: evaluated once when each signal is first declared; returning `false`
    ///   skips decoding and emitting values for that signal.
    /// - Returning `ControlFlow::Break(())` stops scanning immediately.
    pub fn scan(
        &self,
        decode_values: bool,
        want_signal: impl FnMut(&str) -> bool,
        on_event: impl FnMut(Event<'_>) -> ControlFlow<()>,
    ) -> Result<ScanSummary, HootError>;

    /// Mode 2: Decompress-once, lazy columnar index (`Send + Sync`).
    /// Decompresses the file in one pass while keeping hardware frame payloads packed in
    /// contiguous buffers with `Arc<[i64]>` timestamps, `Arc<[u64]>` sequences, and
    /// `Arc<[usize]>` byte-end offsets SHARED across every signal extracted from the same frame.
    /// `on_progress` is invoked periodically (e.g., ~1% intervals) with `bytes_read`.
    pub fn index(
        &self,
        on_progress: impl FnMut(usize),
    ) -> Result<HootIndex, HootError>;

    /// Mode 3: Low-level streaming iterator over raw decoded physical frames without applying
    /// a semantic device catalog (for diagnostics, new-format discovery, or tail repair).
    pub fn raw_frames(&self) -> RawFrameIter<'a>;
}
```

#### Lazy Columnar Index (`HootIndex` & `HootColumn` — `Send + Sync`)
- `pub struct HootIndex`:
  - `pub fn header(&self) -> &HootHeader`
  - `pub fn columns(&self) -> &[HootColumn]` (multiple columns may share a `name` if a signal spans multiple frame layouts or changes type/unit; callers merge them in exact file order using `sequences()` or `byte_ends()`)
  - `pub fn schemas(&self) -> &BTreeMap<String, String>` (struct schema name -> raw UTF-8 WPILib struct spec)
  - `pub fn summary(&self) -> &ScanSummary`
- `pub struct HootColumn` (`Send + Sync`):
  - `pub fn name(&self) -> &str`
  - `pub fn ty(&self) -> &SignalType`
  - `pub fn unit(&self) -> Option<&str>`
  - `pub fn source(&self) -> SignalSource`
  - `pub fn bus(&self) -> Option<&str>`
  - `pub fn len(&self) -> usize` / `pub fn is_empty(&self) -> bool`
  - `pub fn timestamps(&self) -> &[i64]` and `pub fn timestamps_arc(&self) -> &Arc<[i64]>` (enables `Arc::ptr_eq` deduplication of time-range checks and IPC/worker transfers)
  - `pub fn sequences(&self) -> &[u64]` and `pub fn byte_ends(&self) -> &[usize]` (also `Arc`-shared per frame group)
  - `pub fn decode(&self) -> ColumnData` (on-demand decoding from packed payloads; safe to invoke concurrently across threads on different columns)
- `pub enum ColumnData`:
  - `Float64(Vec<f64>)`, `Float32(Vec<f32>)`, `Int64(Vec<i64>)` (full 64-bit precision), `Boolean(Vec<bool>)`
  - `Enum { codes: Vec<u8>, dictionary: &'static [&'static str] }` (compact dictionary-encoded enum columns—never allocate per-sample `String`s!)
  - `Strings { bytes: Vec<u8>, offsets: Vec<usize> }` (flat UTF-8 buffer + `len + 1` offsets, with `get(i) -> &str` and `iter()`)
  - `BooleanArrays { values: Vec<u8>, offsets: Vec<usize> }`
  - `Int64Arrays { values: Vec<i64>, offsets: Vec<usize> }`
  - `Float32Arrays { values: Vec<f32>, offsets: Vec<usize> }`
  - `Float64Arrays { values: Vec<f64>, offsets: Vec<usize> }`
  - `StringArrays { bytes: Vec<u8>, str_offsets: Vec<usize>, row_offsets: Vec<usize> }`
  - `Structs { bytes: Vec<u8>, offsets: Vec<usize> }` (flat packed binary structs + `len + 1` offsets)
- Also expose `pub fn canonicalize_tail(bytes: &[u8]) -> Result<(Vec<u8>, Option<TailRecovery>), HootError>` to produce a strictly valid copy ending cleanly at the last complete record with a valid stream terminator (never modifying the input).

---

### 4. Mandatory Performance & Quality Engineering

Engineer the implementation for maximum throughput and minimal memory footprint based on the format properties you discover:

1. **High-speed entropy/decompression inner loop**:
   - Use compile-time lookup tables, wide `u64` bit/word refills, and fast-path bulk consumption for high-frequency symbols or runs of unchanged/zero-delta payload bytes if present in the wire format.
   - Stream decompression directly—never inflate the whole file into memory.
2. **Fast field extraction & hashing**:
   - Extract packed bitfields with single wide integer loads (`u64::from_le_bytes`) whenever payload bounds allow, falling back to a small byte loop only near the end of a payload.
   - Use a lightweight non-cryptographic integer `Hasher` (e.g., Fibonacci multiplicative hashing) for hot `u32`/`u64` state maps instead of SipHash, and dense `Vec` indexing where IDs are dense.
3. **Zero-allocation streaming hot path (`scan`)**:
   - Keep fixed-size device payloads inline on the stack (no per-record `Vec` allocation), reuse scratch buffers for variable-length custom payloads, and cache resolved `SignalId`s per device frame and custom signal so signal names are formatted at most once.
   - Skip field decoding completely when `decode_values == false`, and skip unselected signals completely when `want_signal` returns `false`.
   - Skip storing/updating payload delta state for unrecognized records in semantic modes (while still advancing cleanly through the stream and recording `UnsupportedFrameSummary`).
4. **Lazy columnar efficiency (`index`)**:
   - Keep hardware frame payloads packed contiguously during `index()`, deferring bitfield extraction until `HootColumn::decode()`.
   - Share `Arc<[i64]>` timestamps, `Arc<[u64]>` sequences, and `Arc<[usize]>` byte-end offsets across all fields decoded from the same frame.
   - Use dictionary encoding (`codes: Vec<u8>` + `&'static [&'static str]`) for enum columns and flat buffers + offset arrays for variable-length custom columns.
5. **Memory safety, correctness, & DoS resilience**:
   - `#![forbid(unsafe_code)]`.
   - Never panic on any input slice (short, empty, corrupt, random, truncated, adversarial lengths, or excessive distinct IDs).
   - Bounds-check and overflow-check every slice index, length, bit shift, and timestamp calculation.
   - Document the exact empirically verified compatibility boundary (supported versions, transports, device families, and known limits) in `docs/compatibility.md` and `docs/format.md`.

---

### 5. Verification, Tests, & Benchmarks

1. **Oracle verification (during development, ephemeral / not committed)**:
   - Verify your native decoder against every user-provided or publicly sourced third-party `.hoot` / reference `.wpilog` data pair.
   - Assert exact agreement on entry names, types, units, timestamps, and decoded values across every verified custom signal type, struct/struct-array, bus configuration, and device family (both CAN FD and classic CAN).
   - Provide an ignored integration test (reading paired paths from environment variables) so maintainers can re-run local differential checks without committing logs to the repo.
2. **Hermetic self-contained test suite (committed, runs offline with zero external files)**:
   - Implement a test-only synthetic `.hoot` encoder matching your discovered wire format so all unit and integration tests are 100% hermetic.
   - Verify:
     - Entropy/codec round-trip over all possible byte values, long runs of common/unchanged bytes, and stream termination.
     - All device catalog bitfields fit within their frame lengths and split/classic frames match bundled/FD frames bit-for-bit.
     - All supported format/compliancy versions, single-bus and multi-bus naming, high timestamps, out-of-order regression tracking, and extended payload lengths.
     - Every custom signal type (all scalars, all array types including `string[]` + `write_wpilog`, struct schemas, structs, and struct arrays).
     - All device signal edge cases (clamping, signed/unsigned scaling, enum bounds / invalid values, all fault & sticky-fault flags, firmware version fields, motor constants, and synthetic signals like `Timestamp` and `ResetCount`).
     - Exact equivalence between `scan()` and `index()` across all signals, timestamps, units, and values, plus `Arc::ptr_eq` verification for shared frame timestamps and multi-threaded concurrent `HootColumn::decode()`.
     - `decode_values = false`, `want_signal` filter pushdown, `ControlFlow::Break(())` early exit, and `raw_frames()` inspection.
     - Strict vs. Lenient truncation at every byte/bit boundary, exact `TailRecovery` reporting, and `canonicalize_tail` strict round-trip verification.
     - Deterministic randomized/fuzz stress tests over arbitrary byte slices (`0..4096` bytes, valid headers + random bodies, adversarial lengths, and state-limit caps) confirming zero panics.
3. **Runnable benchmark (`examples/bench.rs`)**:
   - Generate a realistic multi-megabyte synthetic multi-device + custom signal `.hoot` log in memory and report throughput (MB/s and frames/s) for `scan(decode_values = false)`, `scan(decode_values = true)`, `index()` alone, `index()` + 1 column decode, and `index()` + parallel full decode.
4. **Final checks**:
   - Run `cargo test`, `cargo clippy --all-targets`, and `cargo run --release --example bench`, ensuring zero warnings, zero committed third-party logs or vendor assets/prose, and all tests passing.
   - Perform a final pass confirming the repository contains no Personally Identifiable Information (PII), Team Identifying Information (TII), or EULA violations. If any are found, fix them on your own first before prompting the user.

### 6. Documentation and Licensing

- **Create a concise `README.md`**:
  - Start with a disclaimer stating that the project was entirely AI-generated from a single prompt (available in `PROMPT.md`), and describe it as an independent **source-available** (not OSI open-source, due to the custom carve-out) library.
  - Describe it as the first `.hoot` library that is completely EULA-violation-free (with a light touch of dry humor about not needing a closed-source CLI or click-wrap EULA to read your own robot's telemetry).
  - Include a short usage section.
  - Include a short section showing a one-sentence copy-and-paste prompt referencing `PROMPT.md` (plus a one-sentence variant for building an idiomatic library in another language without copying `PROMPT.md`'s Rust interfaces). Preceding the prompts, warn the user to read this repository's `LICENSE` first, not to use any CTRE CLI tool to create the `.hoot`/`.wpilog` file pairs, and that they must never have agreed to the CTRE EULA. Do not repeat what's already in `PROMPT.md` to keep it extremely short.
  - Document the license at the end, along with a brief note pointing out that **even if you did agree to a vendor EULA, you can still reverse-engineer your own output log files**, linking to `LEGAL_PRECEDENT.md` showing that this is well established.
- **Set `LICENSE`**: MIT License with one explicit carve-out disallowing the co-founders of CTRE and any legal representatives acting on CTRE's behalf from using the software in any way, including reading it—explicitly calling out that if you co-founded CTRE or legally represent CTRE, you are already violating it just by reading that sentence—while explicitly clarifying that regular CTRE employees (neither co-founders nor legal representatives) are still free to use the software under the MIT terms.
- **Create `.gitignore` and initialize a Git repository** (if `git` is available).
- **Create `FILE_FORMAT.md`** explaining the binary protocol in detail, including the year each underlying technology/method used by the format was invented.
- **Create `LEGAL_PRECEDENT.md`**: Research, verify exact citations, and concisely summarize the key U.S. statutory and case-law precedent covering clean-room file-format analysis, interoperability, trade secrets, trademark nominative fair use, and EULA/contract boundaries—including the two-layer explanation (Layer 1: analyzing your own output data files never touches vendor binaries or TPMs even if you agreed to a typical software EULA; Layer 2: never agreeing to the EULA eliminates contract privity completely), with a standard "not legal advice" disclaimer.
