//! Fixed 80-byte `.hoot` file header parsing and O(1) format sniffing.

use crate::error::HootError;

/// Fixed byte length of the `.hoot` file header.
pub const HOOT_HEADER_LEN: usize = 80;

/// Empirically verified compliancy version byte observed in supported `.hoot` files.
pub const SUPPORTED_COMPLIANCY: u8 = 0x13;

/// Empirically verified format layout byte observed in supported `.hoot` files.
pub const SUPPORTED_FORMAT_VERSION: u8 = 0x01;

/// Parsed and validated `.hoot` file header metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HootHeader {
    /// Bus or source name stored in bytes `0..64` (null-terminated UTF-8/ASCII).
    pub source_name: String,
    /// Optional 6-byte firmware/interface version string stored in bytes `64..70`
    /// (e.g., `"26.0.0"` for CANivore logs, empty for native roboRIO logs).
    pub firmware_version: String,
    /// Protocol compliancy identifier stored at byte `70` (`0x13` = 19).
    pub compliancy_version: u8,
    /// Container layout version stored at byte `71` (`0x01`).
    pub format_version: u8,
    /// Recording start time as Unix epoch seconds (bytes `72..80`, little-endian `u64`).
    pub start_timestamp_s: u64,
}

impl HootHeader {
    /// Parse and validate the 80-byte `.hoot` header from a leading byte slice.
    pub fn parse(bytes: &[u8]) -> Result<Self, HootError> {
        if bytes.len() < HOOT_HEADER_LEN {
            return Err(HootError::TruncatedHeader {
                available: bytes.len(),
                needed: HOOT_HEADER_LEN,
            });
        }

        let compliancy_version = bytes[70];
        let format_version = bytes[71];
        if !is_supported_version(compliancy_version, format_version) {
            return Err(HootError::UnsupportedVersion {
                compliancy: compliancy_version,
                format: format_version,
            });
        }

        let source_slice = trim_cstr(&bytes[0..64]);
        let source_name = std::str::from_utf8(source_slice)
            .map_err(|_| HootError::UnsupportedVersion {
                compliancy: compliancy_version,
                format: format_version,
            })?
            .to_owned();

        // Reject empty or non-printable source names so random bytes with accidental
        // bytes[70..72] == [0x13, 0x01] are not misidentified as valid headers.
        if source_name.is_empty() || !source_name.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(HootError::UnsupportedVersion {
                compliancy: compliancy_version,
                format: format_version,
            });
        }

        let fw_slice = trim_cstr(&bytes[64..70]);
        let firmware_version = std::str::from_utf8(fw_slice)
            .map_err(|_| HootError::UnsupportedVersion {
                compliancy: compliancy_version,
                format: format_version,
            })?
            .to_owned();
        if !firmware_version
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(HootError::UnsupportedVersion {
                compliancy: compliancy_version,
                format: format_version,
            });
        }

        let mut ts_bytes = [0u8; 8];
        ts_bytes.copy_from_slice(&bytes[72..80]);
        let start_timestamp_s = u64::from_le_bytes(ts_bytes);

        Ok(Self {
            source_name,
            firmware_version,
            compliancy_version,
            format_version,
            start_timestamp_s,
        })
    }

    /// Return a short normalized bus identifier suitable for downstream grouping
    /// (maps `"roboRIO Native CAN Bus"` to `"rio"`, otherwise returns the trimmed source name).
    pub fn normalized_bus_name(&self) -> &str {
        if self.source_name == "roboRIO Native CAN Bus" {
            "rio"
        } else {
            self.source_name.trim()
        }
    }
}

#[inline]
const fn is_supported_version(compliancy: u8, format: u8) -> bool {
    compliancy == SUPPORTED_COMPLIANCY && format == SUPPORTED_FORMAT_VERSION
}

#[inline]
fn trim_cstr(slice: &[u8]) -> &[u8] {
    match slice.iter().position(|&b| b == 0) {
        Some(pos) => &slice[..pos],
        None => slice,
    }
}

/// Fast O(1) sniff on a leading byte slice to detect whether `bytes` begins with a
/// supported `.hoot` header.
pub fn is_supported_hoot(bytes: &[u8]) -> bool {
    if bytes.len() < HOOT_HEADER_LEN {
        return false;
    }
    if !is_supported_version(bytes[70], bytes[71]) {
        return false;
    }
    let src = trim_cstr(&bytes[0..64]);
    if src.is_empty() || !src.iter().all(|&b| (0x20..=0x7e).contains(&b)) {
        return false;
    }
    let fw = trim_cstr(&bytes[64..70]);
    fw.iter().all(|&b| (0x20..=0x7e).contains(&b))
}
