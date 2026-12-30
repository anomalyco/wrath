//! Pure Apple iBeacon advertisement decoder.
//!
//! iBeacon advertisements are broadcast as manufacturer specific data (AD type `0xFF`) under
//! Apple's Bluetooth company identifier `0x004C`, which appears on the wire as the little-endian
//! byte pair `4C 00`. The record after the company identifier is strictly 23 bytes:
//!
//! | Offset | Length | Field |
//! | --- | --- | --- |
//! | 0 | 1 | subtype, always `0x02` |
//! | 1 | 1 | remaining length, always `0x15` (21 bytes) |
//! | 2 | 16 | proximity UUID, network byte order |
//! | 18 | 2 | major identifier, big-endian unsigned 16-bit |
//! | 20 | 2 | minor identifier, big-endian unsigned 16-bit |
//! | 22 | 1 | calibrated RSSI at 1 metre, signed 8-bit dBm |
//!
//! # Strict framing
//!
//! Apple shares company identifier `0x004C` with other Continuity broadcasts (such as AirDrop,
//! Handoff, Nearby and Find My). Any subtype other than `0x02`, any declared length byte other
//! than `0x15`, any short record and any trailing bytes past byte 23 are rejected.
//!
//! # Distance estimation
//!
//! [`estimate_distance_m`] applies the standard log-distance path-loss model,
//! `d = 10 ^ ((tx_power - rssi) / (10 * n))`, returning `None` for uncalibrated or sentinel
//! `tx_power_dbm` values (`0`, `-128` or positive), out-of-range RSSI values (including `-128`
//! and `127`), non-positive or non-finite path-loss exponents, or extreme exponents that would
//! overflow. Returned distances are always finite and within `0.0..=MAX_ESTIMATED_DISTANCE_M`.
//!
//! # No allocation on the decode path
//!
//! [`decode_ibeacon`] and [`decode_ibeacon_manufacturer_data`] borrow the payload and return
//! plain `Copy` values.
//!
//! # Sources
//!
//! Company identifier `0x004C` is from the Bluetooth SIG *Company Identifiers* assigned numbers
//! (<https://www.bluetooth.com/specifications/assigned-numbers/>). The 23-byte iBeacon payload
//! layout is from Apple's *Proximity Beacon Specification* and *Getting Started with iBeacon*
//! (<https://developer.apple.com/ibeacon/>). Nothing here is copied from another project.

use std::fmt;

use thiserror::Error;

use crate::adv::manufacturer_data;

/// Bluetooth company identifier assigned to Apple Inc. (little-endian `4C 00` on the wire).
pub const APPLE_COMPANY_ID: u16 = 0x004C;
/// Apple manufacturer-data subtype for iBeacon.
pub const IBEACON_TYPE: u8 = 0x02;
/// Declared remaining byte count in an iBeacon header (16 UUID + 2 major + 2 minor + 1 power).
pub const IBEACON_DATA_LEN: u8 = 0x15;
/// Total length of one iBeacon record after the two company-identifier bytes.
pub const IBEACON_RECORD_LEN: usize = 23;
/// Length of the proximity UUID, in bytes.
pub const IBEACON_UUID_LEN: usize = 16;
/// Offset of the 16-byte proximity UUID.
pub const IBEACON_UUID_OFFSET: usize = 2;
/// Offset of the 16-bit big-endian major field.
pub const IBEACON_MAJOR_OFFSET: usize = 18;
/// Offset of the 16-bit big-endian minor field.
pub const IBEACON_MINOR_OFFSET: usize = 20;
/// Offset of the signed 8-bit calibrated transmit-power field.
pub const IBEACON_TX_POWER_OFFSET: usize = 22;

/// Lowest calibrated 1-metre RSSI accepted for distance estimation (`-128` is treated as unset).
pub const MIN_CALIBRATED_TX_POWER_DBM: i8 = -127;
/// Highest calibrated 1-metre RSSI accepted for distance estimation (`0` and positive are unset).
pub const MAX_CALIBRATED_TX_POWER_DBM: i8 = -1;
/// Lowest observed RSSI accepted as a valid measurement, in dBm (`-128` is rejected).
pub const MIN_VALID_RSSI_DBM: i8 = -127;
/// Highest observed RSSI accepted as a valid measurement, in dBm (`127` is HCI unavailable).
pub const MAX_VALID_RSSI_DBM: i8 = 20;
/// Default free-space path-loss exponent used when estimating distance.
pub const DEFAULT_PATH_LOSS_EXPONENT: f64 = 2.0;
/// Upper clamp on an estimated distance, in metres.
pub const MAX_ESTIMATED_DISTANCE_M: f64 = 1000.0;
/// Bound on the base-10 exponent in [`estimate_distance_m`] so `powf` cannot overflow.
const MAX_PATH_LOSS_EXPONENT_MAGNITUDE: f64 = 6.0;

/// Why a payload is not an iBeacon frame this decoder can read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum IbeaconError {
    /// The advertisement carries no manufacturer data for `0x004C`.
    #[error("the advertisement carries no Apple manufacturer data")]
    NotIbeacon,
    /// The first byte names an Apple subtype other than `0x02`.
    #[error("Apple manufacturer data subtype 0x{0:02x} is not iBeacon (0x02)")]
    UnsupportedSubtype(u8),
    /// The declared remaining-length byte is not `0x15`.
    #[error("iBeacon length byte 0x{0:02x} is not 0x15")]
    InvalidLengthByte(u8),
    /// The record is shorter or longer than the fixed 23-byte iBeacon layout.
    #[error("iBeacon record is {actual} bytes, expected {expected}")]
    WrongLength {
        /// Bytes actually present.
        actual: usize,
        /// Bytes the layout requires.
        expected: usize,
    },
}

/// A 128-bit iBeacon proximity UUID, stored in wire (most significant byte first) order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IbeaconUuid([u8; IBEACON_UUID_LEN]);

impl IbeaconUuid {
    /// Builds a proximity UUID from its 16 raw bytes.
    pub const fn new(bytes: [u8; IBEACON_UUID_LEN]) -> Self {
        Self(bytes)
    }

    /// Returns the 16 raw bytes in wire order.
    pub const fn as_bytes(self) -> [u8; IBEACON_UUID_LEN] {
        self.0
    }
}

impl fmt::Display for IbeaconUuid {
    /// Formats the UUID in canonical lowercase hyphenated `8-4-4-4-12` form.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, byte) in self.0.iter().enumerate() {
            if matches!(index, 4 | 6 | 8 | 10) {
                f.write_str("-")?;
            }
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Stable logical identity of an iBeacon: `(uuid, major, minor)`.
///
/// iBeacon transmitters commonly rotate their Bluetooth device address, so callers key tracked
/// beacons by this tuple rather than by MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IbeaconId {
    /// 128-bit proximity UUID.
    pub uuid: IbeaconUuid,
    /// Major group identifier.
    pub major: u16,
    /// Minor identifier.
    pub minor: u16,
}

impl fmt::Display for IbeaconId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}-{}", self.uuid, self.major, self.minor)
    }
}

/// One decoded iBeacon advertisement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IbeaconFrame {
    /// 128-bit proximity UUID.
    pub uuid: IbeaconUuid,
    /// Major group identifier (big-endian on the wire).
    pub major: u16,
    /// Minor identifier (big-endian on the wire).
    pub minor: u16,
    /// Calibrated RSSI at 1 metre in dBm, exactly as broadcast.
    pub tx_power_dbm: i8,
}

impl IbeaconFrame {
    /// Returns the beacon's stable `(uuid, major, minor)` identity.
    pub const fn id(self) -> IbeaconId {
        IbeaconId {
            uuid: self.uuid,
            major: self.major,
            minor: self.minor,
        }
    }

    /// Returns `tx_power_dbm` when it lies in the calibrated negative range (`-127..=-1`).
    ///
    /// Returns `None` for `0`, `-128` and positive values, which beacons emit when uncalibrated
    /// or unset.
    pub const fn calibrated_tx_power_dbm(self) -> Option<i8> {
        match self.tx_power_dbm {
            MIN_CALIBRATED_TX_POWER_DBM..=MAX_CALIBRATED_TX_POWER_DBM => Some(self.tx_power_dbm),
            _ => None,
        }
    }

    /// Estimates distance in metres from an observed RSSI using [`DEFAULT_PATH_LOSS_EXPONENT`].
    pub fn estimate_distance_m(self, rssi_dbm: i8) -> Option<f64> {
        estimate_distance_m(self.tx_power_dbm, rssi_dbm, DEFAULT_PATH_LOSS_EXPONENT)
    }
}

/// Estimates distance in metres from a calibrated 1-metre RSSI and an observed RSSI using the
/// log-distance path-loss model `10 ^ ((tx_power_dbm - rssi_dbm) / (10 * path_loss_exponent))`.
///
/// Returns `None` when `tx_power_dbm` is outside `-127..=-1` (rejecting `0`, `-128` and positive
/// values), `rssi_dbm` is outside `-127..=20` (rejecting `-128` and HCI unavailable `127`),
/// `path_loss_exponent` is not finite and positive, or the computed exponent is outside
/// `-6.0..=6.0`. Valid results are finite and clamped to `0.0..=MAX_ESTIMATED_DISTANCE_M`.
#[allow(clippy::arithmetic_side_effects)]
pub fn estimate_distance_m(
    tx_power_dbm: i8,
    rssi_dbm: i8,
    path_loss_exponent: f64,
) -> Option<f64> {
    if !(MIN_CALIBRATED_TX_POWER_DBM..=MAX_CALIBRATED_TX_POWER_DBM).contains(&tx_power_dbm)
        || !(MIN_VALID_RSSI_DBM..=MAX_VALID_RSSI_DBM).contains(&rssi_dbm)
        || !path_loss_exponent.is_finite()
        || path_loss_exponent <= 0.0
    {
        return None;
    }
    let exponent =
        (f64::from(tx_power_dbm) - f64::from(rssi_dbm)) / (10.0 * path_loss_exponent);
    if !exponent.is_finite()
        || !(-MAX_PATH_LOSS_EXPONENT_MAGNITUDE..=MAX_PATH_LOSS_EXPONENT_MAGNITUDE)
            .contains(&exponent)
    {
        return None;
    }
    let distance = 10f64.powf(exponent);
    if !distance.is_finite() || distance < 0.0 {
        return None;
    }
    Some(distance.min(MAX_ESTIMATED_DISTANCE_M))
}

fn u16_be(data: &[u8]) -> Option<u16> {
    let high = *data.first()?;
    let low = *data.get(1)?;
    Some(u16::from_be_bytes([high, low]))
}

/// Decodes one iBeacon manufacturer-data record, without the two company-identifier bytes.
///
/// # Errors
///
/// - [`IbeaconError::UnsupportedSubtype`] when the first byte is not [`IBEACON_TYPE`] (`0x02`).
/// - [`IbeaconError::InvalidLengthByte`] when the second byte is not [`IBEACON_DATA_LEN`]
///   (`0x15`).
/// - [`IbeaconError::WrongLength`] when `record` is shorter or longer than
///   [`IBEACON_RECORD_LEN`] (23 bytes).
pub fn decode_ibeacon_manufacturer_data(record: &[u8]) -> Result<IbeaconFrame, IbeaconError> {
    let wrong_len = IbeaconError::WrongLength {
        actual: record.len(),
        expected: IBEACON_RECORD_LEN,
    };
    let subtype = *record.first().ok_or(wrong_len)?;
    if subtype != IBEACON_TYPE {
        return Err(IbeaconError::UnsupportedSubtype(subtype));
    }
    let declared_len = *record.get(1).ok_or(wrong_len)?;
    if declared_len != IBEACON_DATA_LEN {
        return Err(IbeaconError::InvalidLengthByte(declared_len));
    }
    if record.len() != IBEACON_RECORD_LEN {
        return Err(wrong_len);
    }

    let uuid_slice = record
        .get(IBEACON_UUID_OFFSET..IBEACON_MAJOR_OFFSET)
        .ok_or(wrong_len)?;
    let uuid_bytes: [u8; IBEACON_UUID_LEN] = uuid_slice.try_into().map_err(|_| wrong_len)?;
    let major = record
        .get(IBEACON_MAJOR_OFFSET..IBEACON_MINOR_OFFSET)
        .and_then(u16_be)
        .ok_or(wrong_len)?;
    let minor = record
        .get(IBEACON_MINOR_OFFSET..IBEACON_TX_POWER_OFFSET)
        .and_then(u16_be)
        .ok_or(wrong_len)?;
    let tx_raw = *record.get(IBEACON_TX_POWER_OFFSET).ok_or(wrong_len)?;

    Ok(IbeaconFrame {
        uuid: IbeaconUuid::new(uuid_bytes),
        major,
        minor,
        tx_power_dbm: i8::from_be_bytes([tx_raw]),
    })
}

/// Decodes the iBeacon record carried by one advertising payload.
///
/// # Errors
///
/// [`IbeaconError::NotIbeacon`] when the payload carries no manufacturer data for `0x004C`, and
/// whatever [`decode_ibeacon_manufacturer_data`] reports otherwise.
pub fn decode_ibeacon(payload: &[u8]) -> Result<IbeaconFrame, IbeaconError> {
    let record = manufacturer_data(payload, APPLE_COMPANY_ID).ok_or(IbeaconError::NotIbeacon)?;
    decode_ibeacon_manufacturer_data(record)
}
