//! OSPFv3 (RFC 5340) packet and LSA wire codec for IPv6.

use std::cmp::Ordering;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::MAX_AGE;
use crate::checksum::{fletcher16, ospfv3_checksum, verify_fletcher16};
use crate::error::WireError;
use crate::v2::{DbdFlags, PacketType, RouterLinkType};

/// OSPFv3 LSA type constants (RFC 5340 §A.4).
pub const LSA_V3_ROUTER: u16 = 0x2001;
/// OSPFv3 Network-LSA type.
pub const LSA_V3_NETWORK: u16 = 0x2002;
/// OSPFv3 Link-LSA type (link-local scope).
pub const LSA_V3_LINK: u16 = 0x0008;
/// OSPFv3 Intra-Area-Prefix-LSA type.
pub const LSA_V3_INTRA_AREA_PREFIX: u16 = 0x2009;
/// OSPFv3 AS-External-LSA type.
pub const LSA_V3_AS_EXTERNAL: u16 = 0x4005;

/// 16-byte OSPFv3 common header (RFC 5340 §A.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfV3Header {
    /// Originating Router ID (32-bit, formatted as IPv4).
    pub router_id: Ipv4Addr,
    /// Area ID.
    pub area_id: Ipv4Addr,
    /// Instance ID (0 for default IPv6 unicast).
    pub instance_id: u8,
}

/// Complete OSPFv3 packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfV3Packet {
    /// Common 16-byte header.
    pub header: OspfV3Header,
    /// Typed body.
    pub body: OspfV3Body,
}

/// OSPFv3 packet body variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OspfV3Body {
    /// Hello (Type 1).
    Hello(HelloV3),
    /// Database Description (Type 2).
    Dbd(DbdV3),
    /// Link State Request (Type 3).
    Lsr(Vec<LsrEntryV3>),
    /// Link State Update (Type 4).
    Lsu(Vec<LsaV3>),
    /// Link State Ack (Type 5).
    LsAck(Vec<LsaHeaderV3>),
}

/// OSPFv3 Hello body (RFC 5340 §A.3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloV3 {
    /// Interface ID on the originating router.
    pub interface_id: u32,
    /// Router priority.
    pub router_priority: u8,
    /// 24-bit OSPFv3 options (`V6 | E | R = 0x000013`).
    pub options: u32,
    /// Hello interval in seconds.
    pub hello_interval: u16,
    /// Dead interval in seconds.
    pub dead_interval: u16,
    /// Designated Router ID.
    pub designated_router: Ipv4Addr,
    /// Backup Designated Router ID.
    pub backup_designated_router: Ipv4Addr,
    /// Seen neighbor Router IDs.
    pub neighbors: Vec<Ipv4Addr>,
}

/// OSPFv3 Database Description body (RFC 5340 §A.3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbdV3 {
    /// 24-bit options.
    pub options: u32,
    /// Interface MTU.
    pub interface_mtu: u16,
    /// `I`, `M`, `MS` flags.
    pub flags: DbdFlags,
    /// DD sequence number.
    pub dd_seq_number: u32,
    /// Summarized LSA headers.
    pub lsa_headers: Vec<LsaHeaderV3>,
}

/// OSPFv3 Link State Request entry (RFC 5340 §A.3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LsrEntryV3 {
    /// 16-bit LS Type.
    pub ls_type: u16,
    /// Link State ID.
    pub link_state_id: u32,
    /// Advertising Router ID.
    pub advertising_router: Ipv4Addr,
}

/// Unique key identifying an OSPFv3 LSA in the LSDB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LsaKeyV3 {
    /// 16-bit LS Type.
    pub ls_type: u16,
    /// 32-bit Link State ID.
    pub link_state_id: u32,
    /// Advertising Router ID.
    pub advertising_router: Ipv4Addr,
}

/// 20-byte OSPFv3 LSA header (RFC 5340 §A.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LsaHeaderV3 {
    /// LSA age in seconds.
    pub ls_age: u16,
    /// 16-bit LS Type.
    pub ls_type: u16,
    /// Link State ID.
    pub link_state_id: u32,
    /// Advertising Router ID.
    pub advertising_router: Ipv4Addr,
    /// Sequence number.
    pub ls_sequence_number: i32,
    /// Fletcher-16 checksum.
    pub ls_checksum: u16,
    /// Total length including 20-byte header.
    pub length: u16,
}

impl LsaHeaderV3 {
    /// Size of an OSPFv3 LSA header in bytes.
    pub const LEN: usize = 20;

    /// Return the LSDB key for this header.
    #[must_use]
    pub const fn key(&self) -> LsaKeyV3 {
        LsaKeyV3 {
            ls_type: self.ls_type,
            link_state_id: self.link_state_id,
            advertising_router: self.advertising_router,
        }
    }

    /// True if LSA reached `MaxAge`.
    #[must_use]
    pub const fn is_max_age(&self) -> bool {
        self.ls_age >= MAX_AGE
    }

    /// Compare LSA freshness (RFC 5340 / RFC 2328 §13.1).
    #[must_use]
    pub fn cmp_freshness(&self, other: &Self) -> Ordering {
        match self.ls_sequence_number.cmp(&other.ls_sequence_number) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match self.ls_checksum.cmp(&other.ls_checksum) {
            Ordering::Equal => {}
            ord => return ord,
        }
        match (self.is_max_age(), other.is_max_age()) {
            (true, false) => Ordering::Greater,
            (false, true) => Ordering::Less,
            _ => {
                if self.ls_age.abs_diff(other.ls_age) > 900 {
                    other.ls_age.cmp(&self.ls_age)
                } else {
                    Ordering::Equal
                }
            }
        }
    }

    /// Encode this 20-byte header into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ls_age.to_be_bytes());
        out.extend_from_slice(&self.ls_type.to_be_bytes());
        out.extend_from_slice(&self.link_state_id.to_be_bytes());
        out.extend_from_slice(&self.advertising_router.octets());
        out.extend_from_slice(&self.ls_sequence_number.to_be_bytes());
        out.extend_from_slice(&self.ls_checksum.to_be_bytes());
        out.extend_from_slice(&self.length.to_be_bytes());
    }

    /// Decode a 20-byte header from `buf`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::Truncated`] if fewer than 20 bytes remain.
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < Self::LEN {
            return Err(WireError::Truncated {
                context: "OSPFv3 LSA header",
                needed: Self::LEN,
                actual: buf.len(),
            });
        }
        Ok(Self {
            ls_age: u16::from_be_bytes([buf[0], buf[1]]),
            ls_type: u16::from_be_bytes([buf[2], buf[3]]),
            link_state_id: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            advertising_router: Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]),
            ls_sequence_number: i32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
            ls_checksum: u16::from_be_bytes([buf[16], buf[17]]),
            length: u16::from_be_bytes([buf[18], buf[19]]),
        })
    }
}

/// IPv6 prefix entry used in Link-LSA and Intra-Area-Prefix-LSA (RFC 5340 §A.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OspfV3Prefix {
    /// Prefix length in bits (`0..=128`).
    pub prefix_len: u8,
    /// Prefix options byte.
    pub prefix_options: u8,
    /// Metric (0 in Link-LSA).
    pub metric: u16,
    /// Masked IPv6 prefix address.
    pub address: Ipv6Addr,
}

impl OspfV3Prefix {
    fn encode_into(&self, out: &mut Vec<u8>) {
        out.push(self.prefix_len);
        out.push(self.prefix_options);
        out.extend_from_slice(&self.metric.to_be_bytes());
        let words = usize::from(self.prefix_len).div_ceil(32);
        let octets = self.address.octets();
        out.extend_from_slice(&octets[..words * 4]);
    }

    fn decode(buf: &[u8]) -> Result<(Self, usize), WireError> {
        if buf.len() < 4 {
            return Err(WireError::Truncated {
                context: "OSPFv3 prefix header",
                needed: 4,
                actual: buf.len(),
            });
        }
        let prefix_len = buf[0];
        if prefix_len > 128 {
            return Err(WireError::InvalidPrefixLength(prefix_len));
        }
        let prefix_options = buf[1];
        let metric = u16::from_be_bytes([buf[2], buf[3]]);
        let byte_len = usize::from(prefix_len).div_ceil(32) * 4;
        if buf.len() < 4 + byte_len {
            return Err(WireError::Truncated {
                context: "OSPFv3 prefix address",
                needed: 4 + byte_len,
                actual: buf.len(),
            });
        }
        let mut octets = [0u8; 16];
        octets[..byte_len].copy_from_slice(&buf[4..4 + byte_len]);
        Ok((
            Self {
                prefix_len,
                prefix_options,
                metric,
                address: Ipv6Addr::from(octets),
            },
            4 + byte_len,
        ))
    }
}

/// Interface entry inside an OSPFv3 Router-LSA (RFC 5340 §A.4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterLinkV3 {
    /// Link type (1=P2P, 2=Transit, 4=Virtual).
    pub link_type: RouterLinkType,
    /// Interface metric.
    pub metric: u16,
    /// Local interface ID.
    pub interface_id: u32,
    /// Neighbor interface ID.
    pub neighbor_interface_id: u32,
    /// Neighbor Router ID.
    pub neighbor_router_id: Ipv4Addr,
}

/// OSPFv3 Router-LSA body (0x2001).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterLsaV3 {
    /// Router-LSA flags.
    pub flags: u8,
    /// 24-bit options.
    pub options: u32,
    /// Interface descriptors.
    pub links: Vec<RouterLinkV3>,
}

/// OSPFv3 Link-LSA body (0x0008).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkLsaV3 {
    /// Router priority on this link.
    pub router_priority: u8,
    /// 24-bit options.
    pub options: u32,
    /// Router's link-local IPv6 address on this interface.
    pub link_local_address: Ipv6Addr,
    /// Prefixes configured on this link.
    pub prefixes: Vec<OspfV3Prefix>,
}

/// OSPFv3 Intra-Area-Prefix-LSA body (0x2009).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntraAreaPrefixLsaV3 {
    /// Referenced LS Type (e.g. `0x2001` Router-LSA).
    pub ref_ls_type: u16,
    /// Referenced Link State ID.
    pub ref_link_state_id: u32,
    /// Referenced Advertising Router.
    pub ref_advertising_router: Ipv4Addr,
    /// Advertised IPv6 prefixes.
    pub prefixes: Vec<OspfV3Prefix>,
}

/// OSPFv3 LSA body variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LsaBodyV3 {
    /// Router-LSA (`0x2001`).
    Router(RouterLsaV3),
    /// Link-LSA (`0x0008`).
    Link(LinkLsaV3),
    /// Intra-Area-Prefix-LSA (`0x2009`).
    IntraAreaPrefix(IntraAreaPrefixLsaV3),
    /// Unparsed/other LSA preserved verbatim.
    Unknown(Vec<u8>),
}

/// Complete OSPFv3 LSA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsaV3 {
    /// 20-byte header.
    pub header: LsaHeaderV3,
    /// Typed body.
    pub body: LsaBodyV3,
}

impl LsaV3 {
    /// Create and finalize an OSPFv3 LSA with valid length and Fletcher-16 checksum.
    #[must_use]
    pub fn new(
        ls_age: u16,
        link_state_id: u32,
        advertising_router: Ipv4Addr,
        ls_sequence_number: i32,
        body: LsaBodyV3,
    ) -> Self {
        let ls_type = match &body {
            LsaBodyV3::Router(_) => LSA_V3_ROUTER,
            LsaBodyV3::Link(_) => LSA_V3_LINK,
            LsaBodyV3::IntraAreaPrefix(_) => LSA_V3_INTRA_AREA_PREFIX,
            LsaBodyV3::Unknown(_) => LSA_V3_AS_EXTERNAL,
        };
        let mut lsa = Self {
            header: LsaHeaderV3 {
                ls_age,
                ls_type,
                link_state_id,
                advertising_router,
                ls_sequence_number,
                ls_checksum: 0,
                length: 0,
            },
            body,
        };
        lsa.finalize();
        lsa
    }

    /// Recompute `length` and Fletcher-16 checksum.
    pub fn finalize(&mut self) {
        let mut buf = Vec::new();
        self.encode_raw(&mut buf);
        let len = u16::try_from(buf.len()).unwrap_or(u16::MAX);
        self.header.length = len;
        buf[18..20].copy_from_slice(&len.to_be_bytes());
        self.header.ls_checksum = fletcher16(&buf[2..], 14);
    }

    /// Encode this LSA into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.encode_raw(out);
        let len = u16::try_from(out.len() - start).unwrap_or(u16::MAX);
        out[start + 18..start + 20].copy_from_slice(&len.to_be_bytes());
        let csum = fletcher16(&out[start + 2..], 14);
        out[start + 16..start + 18].copy_from_slice(&csum.to_be_bytes());
    }

    fn encode_raw(&self, out: &mut Vec<u8>) {
        self.header.encode_into(out);
        match &self.body {
            LsaBodyV3::Router(r) => {
                let opt = r.options.to_be_bytes();
                out.extend_from_slice(&[r.flags, opt[1], opt[2], opt[3]]);
                for link in &r.links {
                    out.push(link.link_type as u8);
                    out.push(0);
                    out.extend_from_slice(&link.metric.to_be_bytes());
                    out.extend_from_slice(&link.interface_id.to_be_bytes());
                    out.extend_from_slice(&link.neighbor_interface_id.to_be_bytes());
                    out.extend_from_slice(&link.neighbor_router_id.octets());
                }
            }
            LsaBodyV3::Link(l) => {
                let opt = l.options.to_be_bytes();
                out.extend_from_slice(&[l.router_priority, opt[1], opt[2], opt[3]]);
                out.extend_from_slice(&l.link_local_address.octets());
                let count = u32::try_from(l.prefixes.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&count.to_be_bytes());
                for p in &l.prefixes {
                    p.encode_into(out);
                }
            }
            LsaBodyV3::IntraAreaPrefix(p) => {
                let count = u16::try_from(p.prefixes.len()).unwrap_or(u16::MAX);
                out.extend_from_slice(&count.to_be_bytes());
                out.extend_from_slice(&p.ref_ls_type.to_be_bytes());
                out.extend_from_slice(&p.ref_link_state_id.to_be_bytes());
                out.extend_from_slice(&p.ref_advertising_router.octets());
                for prefix in &p.prefixes {
                    prefix.encode_into(out);
                }
            }
            LsaBodyV3::Unknown(bytes) => out.extend_from_slice(bytes),
        }
    }

    /// Decode an OSPFv3 LSA from `buf`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on truncation, invalid length, or checksum mismatch.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), WireError> {
        let header = LsaHeaderV3::decode(buf)?;
        let len = usize::from(header.length);
        if len < LsaHeaderV3::LEN || len > buf.len() {
            return Err(WireError::InvalidLsaLength {
                declared: len,
                remaining: buf.len(),
            });
        }
        let slice = &buf[..len];
        if !verify_fletcher16(&slice[2..]) {
            let expected = fletcher16(&slice[2..], 14);
            return Err(WireError::InvalidChecksum {
                kind: "Fletcher-16 LSA",
                expected,
                actual: header.ls_checksum,
            });
        }
        let payload = &slice[LsaHeaderV3::LEN..];
        let body = match header.ls_type {
            LSA_V3_ROUTER => LsaBodyV3::Router(decode_router_v3(payload)?),
            LSA_V3_LINK => LsaBodyV3::Link(decode_link_v3(payload)?),
            LSA_V3_INTRA_AREA_PREFIX => {
                LsaBodyV3::IntraAreaPrefix(decode_intra_area_prefix_v3(payload)?)
            }
            _ => LsaBodyV3::Unknown(payload.to_vec()),
        };
        Ok((Self { header, body }, len))
    }
}

fn decode_router_v3(buf: &[u8]) -> Result<RouterLsaV3, WireError> {
    if buf.len() < 4 {
        return Err(WireError::Truncated {
            context: "OSPFv3 Router-LSA",
            needed: 4,
            actual: buf.len(),
        });
    }
    let flags = buf[0];
    let options = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]);
    let mut links = Vec::new();
    for chunk in buf[4..].chunks_exact(16) {
        links.push(RouterLinkV3 {
            link_type: RouterLinkType::try_from(chunk[0])?,
            metric: u16::from_be_bytes([chunk[2], chunk[3]]),
            interface_id: u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            neighbor_interface_id: u32::from_be_bytes([chunk[8], chunk[9], chunk[10], chunk[11]]),
            neighbor_router_id: Ipv4Addr::new(chunk[12], chunk[13], chunk[14], chunk[15]),
        });
    }
    Ok(RouterLsaV3 {
        flags,
        options,
        links,
    })
}

fn decode_link_v3(buf: &[u8]) -> Result<LinkLsaV3, WireError> {
    if buf.len() < 24 {
        return Err(WireError::Truncated {
            context: "OSPFv3 Link-LSA",
            needed: 24,
            actual: buf.len(),
        });
    }
    let router_priority = buf[0];
    let options = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]);
    let mut addr = [0u8; 16];
    addr.copy_from_slice(&buf[4..20]);
    let count =
        usize::try_from(u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]])).unwrap_or(0);
    let mut offset = 24;
    let mut prefixes = Vec::with_capacity(count.min(buf.len() / 4));
    for _ in 0..count {
        let (p, used) = OspfV3Prefix::decode(&buf[offset..])?;
        prefixes.push(p);
        offset += used;
    }
    Ok(LinkLsaV3 {
        router_priority,
        options,
        link_local_address: Ipv6Addr::from(addr),
        prefixes,
    })
}

fn decode_intra_area_prefix_v3(buf: &[u8]) -> Result<IntraAreaPrefixLsaV3, WireError> {
    if buf.len() < 12 {
        return Err(WireError::Truncated {
            context: "OSPFv3 Intra-Area-Prefix-LSA",
            needed: 12,
            actual: buf.len(),
        });
    }
    let count = usize::from(u16::from_be_bytes([buf[0], buf[1]]));
    let ref_ls_type = u16::from_be_bytes([buf[2], buf[3]]);
    let ref_link_state_id = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let ref_advertising_router = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    let mut offset = 12;
    let mut prefixes = Vec::with_capacity(count.min(buf.len() / 4));
    for _ in 0..count {
        let (p, used) = OspfV3Prefix::decode(&buf[offset..])?;
        prefixes.push(p);
        offset += used;
    }
    Ok(IntraAreaPrefixLsaV3 {
        ref_ls_type,
        ref_link_state_id,
        ref_advertising_router,
        prefixes,
    })
}

impl OspfV3Packet {
    /// Encode this OSPFv3 packet using `src` and `dst` IPv6 addresses for the checksum.
    #[must_use]
    pub fn encode(&self, src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        let ptype = match &self.body {
            OspfV3Body::Hello(_) => PacketType::Hello,
            OspfV3Body::Dbd(_) => PacketType::DatabaseDescription,
            OspfV3Body::Lsr(_) => PacketType::LinkStateRequest,
            OspfV3Body::Lsu(_) => PacketType::LinkStateUpdate,
            OspfV3Body::LsAck(_) => PacketType::LinkStateAck,
        };
        out.push(3); // version
        out.push(ptype as u8);
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&self.header.router_id.octets());
        out.extend_from_slice(&self.header.area_id.octets());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.push(self.header.instance_id);
        out.push(0);

        match &self.body {
            OspfV3Body::Hello(h) => {
                out.extend_from_slice(&h.interface_id.to_be_bytes());
                let opt = h.options.to_be_bytes();
                out.extend_from_slice(&[h.router_priority, opt[1], opt[2], opt[3]]);
                out.extend_from_slice(&h.hello_interval.to_be_bytes());
                out.extend_from_slice(&h.dead_interval.to_be_bytes());
                out.extend_from_slice(&h.designated_router.octets());
                out.extend_from_slice(&h.backup_designated_router.octets());
                for nbr in &h.neighbors {
                    out.extend_from_slice(&nbr.octets());
                }
            }
            OspfV3Body::Dbd(d) => {
                let opt = d.options.to_be_bytes();
                out.extend_from_slice(&[0, opt[1], opt[2], opt[3]]);
                out.extend_from_slice(&d.interface_mtu.to_be_bytes());
                out.push(0);
                out.push(d.flags.to_byte());
                out.extend_from_slice(&d.dd_seq_number.to_be_bytes());
                for hdr in &d.lsa_headers {
                    hdr.encode_into(&mut out);
                }
            }
            OspfV3Body::Lsr(entries) => {
                for e in entries {
                    out.extend_from_slice(&0u16.to_be_bytes());
                    out.extend_from_slice(&e.ls_type.to_be_bytes());
                    out.extend_from_slice(&e.link_state_id.to_be_bytes());
                    out.extend_from_slice(&e.advertising_router.octets());
                }
            }
            OspfV3Body::Lsu(lsas) => {
                let count = u32::try_from(lsas.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&count.to_be_bytes());
                for lsa in lsas {
                    lsa.encode_into(&mut out);
                }
            }
            OspfV3Body::LsAck(headers) => {
                for hdr in headers {
                    hdr.encode_into(&mut out);
                }
            }
        }

        let len = u16::try_from(out.len()).unwrap_or(u16::MAX);
        out[2..4].copy_from_slice(&len.to_be_bytes());
        let csum = ospfv3_checksum(src, dst, &out);
        out[12..14].copy_from_slice(&csum.to_be_bytes());
        out
    }

    /// Decode and validate an OSPFv3 packet.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on truncation, version mismatch, bad checksum, or malformed body.
    pub fn decode(buf: &[u8], src: Ipv6Addr, dst: Ipv6Addr) -> Result<Self, WireError> {
        if buf.len() < 16 {
            return Err(WireError::Truncated {
                context: "OSPFv3 header",
                needed: 16,
                actual: buf.len(),
            });
        }
        if buf[0] != 3 {
            return Err(WireError::InvalidVersion {
                expected: 3,
                actual: buf[0],
            });
        }
        let ptype = PacketType::try_from(buf[1])?;
        let declared = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        if declared < 16 || declared > buf.len() {
            return Err(WireError::InvalidLength {
                declared,
                actual: buf.len(),
            });
        }
        let pkt = &buf[..declared];
        let actual_csum = u16::from_be_bytes([pkt[12], pkt[13]]);
        let expected_csum = ospfv3_checksum(src, dst, pkt);
        if actual_csum != expected_csum {
            return Err(WireError::InvalidChecksum {
                kind: "OSPFv3",
                expected: expected_csum,
                actual: actual_csum,
            });
        }
        let header = OspfV3Header {
            router_id: Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]),
            area_id: Ipv4Addr::new(pkt[8], pkt[9], pkt[10], pkt[11]),
            instance_id: pkt[14],
        };
        let payload = &pkt[16..];
        let body = match ptype {
            PacketType::Hello => OspfV3Body::Hello(decode_hello_v3(payload)?),
            PacketType::DatabaseDescription => OspfV3Body::Dbd(decode_dbd_v3(payload)?),
            PacketType::LinkStateRequest => OspfV3Body::Lsr(decode_lsr_v3(payload)),
            PacketType::LinkStateUpdate => OspfV3Body::Lsu(decode_lsu_v3(payload)?),
            PacketType::LinkStateAck => OspfV3Body::LsAck(decode_lsack_v3(payload)?),
        };
        Ok(Self { header, body })
    }
}

fn decode_hello_v3(buf: &[u8]) -> Result<HelloV3, WireError> {
    if buf.len() < 20 {
        return Err(WireError::Truncated {
            context: "OSPFv3 Hello",
            needed: 20,
            actual: buf.len(),
        });
    }
    let mut neighbors = Vec::new();
    for chunk in buf[20..].chunks_exact(4) {
        neighbors.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
    }
    Ok(HelloV3 {
        interface_id: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
        router_priority: buf[4],
        options: u32::from_be_bytes([0, buf[5], buf[6], buf[7]]),
        hello_interval: u16::from_be_bytes([buf[8], buf[9]]),
        dead_interval: u16::from_be_bytes([buf[10], buf[11]]),
        designated_router: Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]),
        backup_designated_router: Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]),
        neighbors,
    })
}

fn decode_dbd_v3(buf: &[u8]) -> Result<DbdV3, WireError> {
    if buf.len() < 12 {
        return Err(WireError::Truncated {
            context: "OSPFv3 DBD",
            needed: 12,
            actual: buf.len(),
        });
    }
    let mut lsa_headers = Vec::new();
    let mut offset = 12;
    while offset + LsaHeaderV3::LEN <= buf.len() {
        lsa_headers.push(LsaHeaderV3::decode(&buf[offset..])?);
        offset += LsaHeaderV3::LEN;
    }
    Ok(DbdV3 {
        options: u32::from_be_bytes([0, buf[1], buf[2], buf[3]]),
        interface_mtu: u16::from_be_bytes([buf[4], buf[5]]),
        flags: DbdFlags::from_byte(buf[7]),
        dd_seq_number: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
        lsa_headers,
    })
}

fn decode_lsr_v3(buf: &[u8]) -> Vec<LsrEntryV3> {
    let mut entries = Vec::new();
    for chunk in buf.chunks_exact(12) {
        entries.push(LsrEntryV3 {
            ls_type: u16::from_be_bytes([chunk[2], chunk[3]]),
            link_state_id: u32::from_be_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]),
            advertising_router: Ipv4Addr::new(chunk[8], chunk[9], chunk[10], chunk[11]),
        });
    }
    entries
}

fn decode_lsu_v3(buf: &[u8]) -> Result<Vec<LsaV3>, WireError> {
    if buf.len() < 4 {
        return Err(WireError::Truncated {
            context: "OSPFv3 LSU count",
            needed: 4,
            actual: buf.len(),
        });
    }
    let count = usize::try_from(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]])).unwrap_or(0);
    let mut offset = 4;
    let mut lsas = Vec::with_capacity(count.min(buf.len() / LsaHeaderV3::LEN));
    for _ in 0..count {
        let (lsa, used) = LsaV3::decode(&buf[offset..])?;
        lsas.push(lsa);
        offset += used;
    }
    Ok(lsas)
}

fn decode_lsack_v3(buf: &[u8]) -> Result<Vec<LsaHeaderV3>, WireError> {
    let mut headers = Vec::new();
    let mut offset = 0;
    while offset + LsaHeaderV3::LEN <= buf.len() {
        headers.push(LsaHeaderV3::decode(&buf[offset..])?);
        offset += LsaHeaderV3::LEN;
    }
    Ok(headers)
}
