//! Wire encoding and decoding errors for OSPFv2 and OSPFv3.

use thiserror::Error;

/// Errors produced when decoding or validating OSPF wire packets and LSAs.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WireError {
    /// Input buffer ended before a fixed header or field could be read.
    #[error("truncated {context}: need at least {needed} bytes, got {actual}")]
    Truncated {
        /// Human-readable structure being decoded.
        context: &'static str,
        /// Minimum bytes required.
        needed: usize,
        /// Actual bytes available.
        actual: usize,
    },
    /// OSPF version field did not match expected version (2 or 3).
    #[error("invalid OSPF version: expected {expected}, got {actual}")]
    InvalidVersion {
        /// Expected version number.
        expected: u8,
        /// Actual version byte on wire.
        actual: u8,
    },
    /// Unknown OSPF packet type value.
    #[error("invalid OSPF packet type: {0}")]
    InvalidPacketType(u8),
    /// Packet length field is smaller than the header or exceeds buffer length.
    #[error("invalid packet length {declared} for buffer of {actual} bytes")]
    InvalidLength {
        /// Declared length in header.
        declared: usize,
        /// Actual buffer length.
        actual: usize,
    },
    /// Packet or LSA checksum validation failed.
    #[error("invalid {kind} checksum: expected 0x{expected:04x}, got 0x{actual:04x}")]
    InvalidChecksum {
        /// Checksum category (`OSPFv2`, `OSPFv3`, or `Fletcher-16 LSA`).
        kind: &'static str,
        /// Computed checksum.
        expected: u16,
        /// Checksum found in packet/LSA.
        actual: u16,
    },
    /// Invalid or unsupported LSA length field.
    #[error("invalid LSA length {declared} (remaining {remaining})")]
    InvalidLsaLength {
        /// Declared LSA length.
        declared: usize,
        /// Remaining bytes in buffer.
        remaining: usize,
    },
    /// Invalid IPv6 prefix length in an OSPFv3 LSA (> 128).
    #[error("invalid IPv6 prefix length: {0}")]
    InvalidPrefixLength(u8),
    /// Invalid Router-LSA link type.
    #[error("invalid router link type: {0}")]
    InvalidLinkType(u8),
}
