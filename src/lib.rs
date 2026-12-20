//! # hootlib
//!
//! A zero-dependency, safe (`#![forbid(unsafe_code)]`) Rust library crate for natively decoding
//! CTRE Phoenix 6 `.hoot` binary telemetry logs directly from `&[u8]` byte slices.
//!
//! ## Independent Project Disclaimer
//!
//! This crate is an independent source-available project and is **not** affiliated with, sponsored by,
//! or endorsed by Cross The Road Electronics (CTRE). Product names such as Phoenix 6, TalonFX,
//! CANcoder, Pigeon2, CANdle, and CANivore are used solely as necessary to describe compatibility.
//! All wire-format details were determined purely by analyzing paired `.hoot` and `.wpilog`
//! telemetry data files without accessing or using any vendor software or documentation.

#![forbid(unsafe_code)]

mod catalog;
mod codec;
mod custom;
mod error;
mod framing;
mod hash;
mod header;
mod index;
mod stream;
mod types;

pub use crate::error::{DecodeOptions, HootError, TailPolicy, TailRecovery};
pub use crate::framing::{RawFrame, RawFrameIter, canonicalize_tail};
pub use crate::header::{
    HOOT_HEADER_LEN, HootHeader, SUPPORTED_COMPLIANCY, SUPPORTED_FORMAT_VERSION, is_supported_hoot,
};
pub use crate::index::{ColumnData, HootColumn, HootIndex};
pub use crate::stream::HootReader;
pub use crate::types::{
    Event, SampleRef, ScanSummary, SignalId, SignalInfo, SignalSource, SignalType, StringArrayRef,
    UnsupportedFrameSummary, ValueRef,
};
