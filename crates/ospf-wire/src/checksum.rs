//! Checksum utilities for OSPFv2 (RFC 1071), OSPFv3 (RFC 5340), and LSAs (RFC 1008 Fletcher-16).

use std::net::Ipv6Addr;

/// Compute the standard RFC 1071 ones'-complement Internet checksum.
#[must_use]
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    fold_checksum(sum)
}

/// Compute the OSPFv2 packet checksum (RFC 2328 §A.3.1), zeroing bytes 12..14
/// (checksum field) and skipping bytes 16..24 (authentication field).
#[must_use]
pub fn ospfv2_checksum(packet: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut idx = 0;
    while idx < packet.len() {
        let b0 = if idx == 12 || idx == 13 || (16..24).contains(&idx) {
            0
        } else {
            packet[idx]
        };
        let b1 = if idx + 1 >= packet.len()
            || idx + 1 == 12
            || idx + 1 == 13
            || (16..24).contains(&(idx + 1))
        {
            0
        } else {
            packet[idx + 1]
        };
        sum += u32::from(u16::from_be_bytes([b0, b1]));
        idx += 2;
    }
    fold_checksum(sum)
}

/// Compute the OSPFv3 packet checksum (RFC 5340 §A.3.1) over the IPv6
/// pseudo-header (next header = 89) and the OSPFv3 packet (with bytes 12..14 zeroed).
#[must_use]
pub fn ospfv3_checksum(src: Ipv6Addr, dst: Ipv6Addr, packet: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in src.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    for chunk in dst.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    let len = u32::try_from(packet.len()).unwrap_or(u32::MAX);
    sum += len >> 16;
    sum += len & 0xffff;
    sum += 89; // IPPROTO_OSPF

    let mut idx = 0;
    while idx < packet.len() {
        let b0 = if idx == 12 || idx == 13 {
            0
        } else {
            packet[idx]
        };
        let b1 = if idx + 1 >= packet.len() || idx + 1 == 12 || idx + 1 == 13 {
            0
        } else {
            packet[idx + 1]
        };
        sum += u32::from(u16::from_be_bytes([b0, b1]));
        idx += 2;
    }
    fold_checksum(sum)
}

fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum & 0xffff).unwrap_or(0)
}

/// Compute the RFC 1008 / RFC 2328 Annex B Fletcher-16 checksum for an LSA.
///
/// `lsa_bytes` must start at byte 2 of the LSA (immediately after `ls_age`),
/// with the two checksum bytes located at `checksum_offset..checksum_offset + 2`
/// (which is `14` for standard 20-byte OSPF LSA headers).
#[must_use]
pub fn fletcher16(lsa_without_age: &[u8], checksum_offset: usize) -> u16 {
    let mut c0: i32 = 0;
    let mut c1: i32 = 0;
    for (idx, &byte) in lsa_without_age.iter().enumerate() {
        let val = if idx == checksum_offset || idx == checksum_offset + 1 {
            0
        } else {
            i32::from(byte)
        };
        c0 = (c0 + val) % 255;
        c1 = (c1 + c0) % 255;
    }
    let len = i32::try_from(lsa_without_age.len()).unwrap_or(0);
    let offset_1based = i32::try_from(checksum_offset + 1).unwrap_or(0);

    let mut x = ((len - offset_1based) * c0 - c1).rem_euclid(255);
    if x == 0 {
        x = 255;
    }
    let mut y = (510 - c0 - x).rem_euclid(255);
    if y == 0 {
        y = 255;
    }
    let hi = u8::try_from(x).unwrap_or(0);
    let lo = u8::try_from(y).unwrap_or(0);
    u16::from_be_bytes([hi, lo])
}

/// Verify an LSA's Fletcher-16 checksum (where `lsa_without_age` starts after `ls_age`).
#[must_use]
pub fn verify_fletcher16(lsa_without_age: &[u8]) -> bool {
    let mut c0: u32 = 0;
    let mut c1: u32 = 0;
    for &byte in lsa_without_age {
        c0 = (c0 + u32::from(byte)) % 255;
        c1 = (c1 + c0) % 255;
    }
    c0 == 0 && c1 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fletcher16_roundtrip_verifies_to_zero() {
        let mut lsa_no_age = vec![
            0x02, 0x01, // options, type=Router
            10, 0, 0, 1, // link state id
            10, 0, 0, 1, // advertising router
            0x80, 0x00, 0x00, 0x01, // seq
            0x00, 0x00, // checksum placeholder at offset 14
            0x00, 0x24, // length = 36
            0x00, 0x00, 0x00, 0x01, // flags, 1 link
            10, 0, 0, 2, 10, 0, 1, 1, 0x01, 0x00, 0x00, 0x0a,
        ];
        let csum = fletcher16(&lsa_no_age, 14);
        let bytes = csum.to_be_bytes();
        lsa_no_age[14] = bytes[0];
        lsa_no_age[15] = bytes[1];
        assert!(verify_fletcher16(&lsa_no_age));
    }

    #[test]
    fn ospfv2_checksum_verifies() {
        let mut pkt = vec![0u8; 44];
        pkt[0] = 2;
        pkt[1] = 1;
        pkt[2..4].copy_from_slice(&44u16.to_be_bytes());
        pkt[4..8].copy_from_slice(&[1, 1, 1, 1]);
        let csum = ospfv2_checksum(&pkt);
        pkt[12..14].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(ospfv2_checksum(&pkt), csum);
        // Zeroing auth bytes (16..24) must not affect checksum
        pkt[16..24].copy_from_slice(&[0xaa; 8]);
        assert_eq!(ospfv2_checksum(&pkt), csum);
    }

    #[test]
    fn ospfv3_checksum_verifies() {
        let src = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let dst = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 5);
        let mut pkt = vec![0u8; 36];
        pkt[0] = 3;
        pkt[1] = 1;
        pkt[2..4].copy_from_slice(&36u16.to_be_bytes());
        pkt[4..8].copy_from_slice(&[1, 1, 1, 1]);
        let csum = ospfv3_checksum(src, dst, &pkt);
        pkt[12..14].copy_from_slice(&csum.to_be_bytes());
        assert_eq!(ospfv3_checksum(src, dst, &pkt), csum);
    }
}
