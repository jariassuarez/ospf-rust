//! OSPFv2 (RFC 2328) packet and LSA wire codec.

use std::cmp::Ordering;
use std::net::Ipv4Addr;

use crate::checksum::{fletcher16, ospfv2_checksum, verify_fletcher16};
use crate::error::WireError;
use crate::{INITIAL_SEQUENCE_NUMBER, MAX_AGE};

/// OSPF packet type discriminator (RFC 2328 §A.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PacketType {
    /// Type 1: Hello.
    Hello = 1,
    /// Type 2: Database Description.
    DatabaseDescription = 2,
    /// Type 3: Link State Request.
    LinkStateRequest = 3,
    /// Type 4: Link State Update.
    LinkStateUpdate = 4,
    /// Type 5: Link State Acknowledgment.
    LinkStateAck = 5,
}

impl TryFrom<u8> for PacketType {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Hello),
            2 => Ok(Self::DatabaseDescription),
            3 => Ok(Self::LinkStateRequest),
            4 => Ok(Self::LinkStateUpdate),
            5 => Ok(Self::LinkStateAck),
            other => Err(WireError::InvalidPacketType(other)),
        }
    }
}

/// 24-byte OSPFv2 common header (RFC 2328 §A.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfV2Header {
    /// Router ID of the originating router.
    pub router_id: Ipv4Addr,
    /// Area ID of the packet.
    pub area_id: Ipv4Addr,
    /// Authentication type (0 = Null).
    pub au_type: u16,
    /// 8-byte authentication field.
    pub authentication: [u8; 8],
}

/// Complete OSPFv2 packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfV2Packet {
    /// Common 24-byte header.
    pub header: OspfV2Header,
    /// Typed packet body.
    pub body: OspfV2Body,
}

/// OSPFv2 packet body variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OspfV2Body {
    /// Hello packet (Type 1).
    Hello(HelloV2),
    /// Database Description packet (Type 2).
    Dbd(DbdV2),
    /// Link State Request packet (Type 3).
    Lsr(Vec<LsrEntry>),
    /// Link State Update packet (Type 4).
    Lsu(Vec<LsaV2>),
    /// Link State Acknowledgment packet (Type 5).
    LsAck(Vec<LsaHeaderV2>),
}

/// OSPFv2 Hello body (RFC 2328 §A.3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloV2 {
    /// Interface subnet mask.
    pub network_mask: Ipv4Addr,
    /// Hello interval in seconds.
    pub hello_interval: u16,
    /// OSPF options bitfield (e.g. `0x02` for E-bit).
    pub options: u8,
    /// Router priority (0 = ineligible for DR/BDR).
    pub router_priority: u8,
    /// Router dead interval in seconds.
    pub dead_interval: u32,
    /// Designated Router IPv4 address (`0.0.0.0` on P2P).
    pub designated_router: Ipv4Addr,
    /// Backup Designated Router IPv4 address (`0.0.0.0` on P2P).
    pub backup_designated_router: Ipv4Addr,
    /// Recently seen neighbor Router IDs.
    pub neighbors: Vec<Ipv4Addr>,
}

/// DBD flags (`I`, `M`, `MS` bits, RFC 2328 §A.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DbdFlags {
    /// Init bit (`0x04`).
    pub init: bool,
    /// More bit (`0x02`).
    pub more: bool,
    /// Master/Slave bit (`0x01`).
    pub master: bool,
}

impl DbdFlags {
    /// Encode flags into wire byte.
    #[must_use]
    pub const fn to_byte(self) -> u8 {
        ((self.init as u8) << 2) | ((self.more as u8) << 1) | (self.master as u8)
    }

    /// Decode flags from wire byte.
    #[must_use]
    pub const fn from_byte(b: u8) -> Self {
        Self {
            init: (b & 0x04) != 0,
            more: (b & 0x02) != 0,
            master: (b & 0x01) != 0,
        }
    }
}

/// OSPFv2 Database Description body (RFC 2328 §A.3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DbdV2 {
    /// Interface MTU in bytes.
    pub interface_mtu: u16,
    /// OSPF options bitfield.
    pub options: u8,
    /// `I`, `M`, `MS` flags.
    pub flags: DbdFlags,
    /// DD sequence number.
    pub dd_seq_number: u32,
    /// LSA headers summarized in this DBD packet.
    pub lsa_headers: Vec<LsaHeaderV2>,
}

/// Single entry in a Link State Request packet (RFC 2328 §A.3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LsrEntry {
    /// LSA type (1..=5).
    pub ls_type: u32,
    /// Link State ID.
    pub link_state_id: Ipv4Addr,
    /// Advertising Router ID.
    pub advertising_router: Ipv4Addr,
}

/// Unique key identifying an OSPFv2 LSA in the LSDB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LsaKeyV2 {
    /// LS Type.
    pub ls_type: u8,
    /// Link State ID.
    pub link_state_id: Ipv4Addr,
    /// Advertising Router ID.
    pub advertising_router: Ipv4Addr,
}

/// 20-byte OSPFv2 LSA header (RFC 2328 §A.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LsaHeaderV2 {
    /// LSA age in seconds (`0..=3600`).
    pub ls_age: u16,
    /// OSPF options.
    pub options: u8,
    /// LS Type (1=Router, 2=Network, 3=Summary, 5=AS-External).
    pub ls_type: u8,
    /// Link State ID.
    pub link_state_id: Ipv4Addr,
    /// Advertising Router ID.
    pub advertising_router: Ipv4Addr,
    /// Signed 32-bit sequence number starting at `0x80000001`.
    pub ls_sequence_number: i32,
    /// Fletcher-16 checksum.
    pub ls_checksum: u16,
    /// Total LSA length including the 20-byte header.
    pub length: u16,
}

impl LsaHeaderV2 {
    /// Size of an OSPFv2 LSA header in bytes.
    pub const LEN: usize = 20;

    /// Return the LSDB lookup key for this header.
    #[must_use]
    pub const fn key(&self) -> LsaKeyV2 {
        LsaKeyV2 {
            ls_type: self.ls_type,
            link_state_id: self.link_state_id,
            advertising_router: self.advertising_router,
        }
    }

    /// True if this LSA has reached `MaxAge` (3600s).
    #[must_use]
    pub const fn is_max_age(&self) -> bool {
        self.ls_age >= MAX_AGE
    }

    /// Compare LSA freshness according to RFC 2328 §13.1.
    ///
    /// Returns `Ordering::Greater` if `self` is newer than `other`.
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
                let diff = self.ls_age.abs_diff(other.ls_age);
                if diff > 900 {
                    // Smaller age is newer (MaxAgeDiff = 900s).
                    other.ls_age.cmp(&self.ls_age)
                } else {
                    Ordering::Equal
                }
            }
        }
    }

    /// Encode this 20-byte LSA header into `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.ls_age.to_be_bytes());
        out.push(self.options);
        out.push(self.ls_type);
        out.extend_from_slice(&self.link_state_id.octets());
        out.extend_from_slice(&self.advertising_router.octets());
        out.extend_from_slice(&self.ls_sequence_number.to_be_bytes());
        out.extend_from_slice(&self.ls_checksum.to_be_bytes());
        out.extend_from_slice(&self.length.to_be_bytes());
    }

    /// Decode a 20-byte LSA header from `buf`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::Truncated`] if `buf.len() < 20`.
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < Self::LEN {
            return Err(WireError::Truncated {
                context: "OSPFv2 LSA header",
                needed: Self::LEN,
                actual: buf.len(),
            });
        }
        Ok(Self {
            ls_age: u16::from_be_bytes([buf[0], buf[1]]),
            options: buf[2],
            ls_type: buf[3],
            link_state_id: Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]),
            advertising_router: Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]),
            ls_sequence_number: i32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
            ls_checksum: u16::from_be_bytes([buf[16], buf[17]]),
            length: u16::from_be_bytes([buf[18], buf[19]]),
        })
    }
}

/// Router-LSA link type (RFC 2328 §A.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RouterLinkType {
    /// 1: Point-to-point connection to another router.
    PointToPoint = 1,
    /// 2: Connection to a transit network.
    Transit = 2,
    /// 3: Connection to a stub network.
    Stub = 3,
    /// 4: Virtual link.
    Virtual = 4,
}

impl TryFrom<u8> for RouterLinkType {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::PointToPoint),
            2 => Ok(Self::Transit),
            3 => Ok(Self::Stub),
            4 => Ok(Self::Virtual),
            other => Err(WireError::InvalidLinkType(other)),
        }
    }
}

/// Single link entry in an OSPFv2 Router-LSA (RFC 2328 §A.4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterLinkV2 {
    /// Link ID (neighbor router ID for P2P, DR IP for transit, network IP for stub).
    pub link_id: Ipv4Addr,
    /// Link Data (interface IP for P2P/transit, subnet mask for stub).
    pub link_data: Ipv4Addr,
    /// Link type.
    pub link_type: RouterLinkType,
    /// Metric cost.
    pub metric: u16,
}

/// OSPFv2 Router-LSA body (Type 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterLsaV2 {
    /// Router-LSA flags (`V=0x04`, `E=0x02`, `B=0x01`).
    pub flags: u8,
    /// Links advertised by this router.
    pub links: Vec<RouterLinkV2>,
}

/// OSPFv2 Network-LSA body (Type 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkLsaV2 {
    /// Network subnet mask.
    pub network_mask: Ipv4Addr,
    /// Attached router IDs.
    pub attached_routers: Vec<Ipv4Addr>,
}

/// OSPFv2 Summary-LSA body (Type 3 / Type 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryLsaV2 {
    /// Network subnet mask.
    pub network_mask: Ipv4Addr,
    /// 24-bit metric.
    pub metric: u32,
}

/// OSPFv2 AS-External-LSA body (Type 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsExternalLsaV2 {
    /// Network subnet mask.
    pub network_mask: Ipv4Addr,
    /// E-bit (`true` = Type 2 external metric, `false` = Type 1).
    pub external_type2: bool,
    /// 24-bit metric.
    pub metric: u32,
    /// Forwarding address (`0.0.0.0` = advertising router).
    pub forwarding_address: Ipv4Addr,
    /// External route tag.
    pub external_route_tag: u32,
}

/// OSPFv2 LSA body variants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LsaBodyV2 {
    /// Type 1: Router-LSA.
    Router(RouterLsaV2),
    /// Type 2: Network-LSA.
    Network(NetworkLsaV2),
    /// Type 3 / 4: Summary-LSA.
    Summary(SummaryLsaV2),
    /// Type 5: AS-External-LSA.
    AsExternal(AsExternalLsaV2),
    /// Any other / opaque LSA preserved verbatim.
    Unknown(Vec<u8>),
}

/// Complete OSPFv2 LSA (header + body).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LsaV2 {
    /// 20-byte LSA header.
    pub header: LsaHeaderV2,
    /// Typed LSA body.
    pub body: LsaBodyV2,
}

impl LsaV2 {
    /// Construct a fresh LSA and compute its `length` and Fletcher-16 `ls_checksum`.
    #[must_use]
    pub fn new(
        ls_age: u16,
        options: u8,
        link_state_id: Ipv4Addr,
        advertising_router: Ipv4Addr,
        ls_sequence_number: i32,
        body: LsaBodyV2,
    ) -> Self {
        let ls_type = match &body {
            LsaBodyV2::Router(_) => 1,
            LsaBodyV2::Network(_) => 2,
            LsaBodyV2::Summary(_) => 3,
            LsaBodyV2::AsExternal(_) => 5,
            LsaBodyV2::Unknown(_) => 10,
        };
        let mut lsa = Self {
            header: LsaHeaderV2 {
                ls_age,
                options,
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

    /// Recompute `header.length` and `header.ls_checksum` from the current body.
    pub fn finalize(&mut self) {
        let mut buf = Vec::new();
        self.encode_raw(&mut buf);
        let len = u16::try_from(buf.len()).unwrap_or(u16::MAX);
        self.header.length = len;
        buf[18..20].copy_from_slice(&len.to_be_bytes());
        let csum = fletcher16(&buf[2..], 14);
        self.header.ls_checksum = csum;
    }

    /// Encode this LSA into `out`, ensuring length and Fletcher-16 checksum are populated.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let start = out.len();
        self.encode_raw(out);
        let total = out.len() - start;
        let len = u16::try_from(total).unwrap_or(u16::MAX);
        out[start + 18..start + 20].copy_from_slice(&len.to_be_bytes());
        let csum = fletcher16(&out[start + 2..], 14);
        out[start + 16..start + 18].copy_from_slice(&csum.to_be_bytes());
    }

    fn encode_raw(&self, out: &mut Vec<u8>) {
        self.header.encode_into(out);
        match &self.body {
            LsaBodyV2::Router(r) => {
                out.push(r.flags);
                out.push(0);
                let count = u16::try_from(r.links.len()).unwrap_or(u16::MAX);
                out.extend_from_slice(&count.to_be_bytes());
                for link in &r.links {
                    out.extend_from_slice(&link.link_id.octets());
                    out.extend_from_slice(&link.link_data.octets());
                    out.push(link.link_type as u8);
                    out.push(0); // TOS count = 0
                    out.extend_from_slice(&link.metric.to_be_bytes());
                }
            }
            LsaBodyV2::Network(n) => {
                out.extend_from_slice(&n.network_mask.octets());
                for router in &n.attached_routers {
                    out.extend_from_slice(&router.octets());
                }
            }
            LsaBodyV2::Summary(s) => {
                out.extend_from_slice(&s.network_mask.octets());
                let m = s.metric.to_be_bytes();
                out.extend_from_slice(&[0, m[1], m[2], m[3]]);
            }
            LsaBodyV2::AsExternal(e) => {
                out.extend_from_slice(&e.network_mask.octets());
                let m = e.metric.to_be_bytes();
                let flag = if e.external_type2 { 0x80 } else { 0x00 };
                out.extend_from_slice(&[flag, m[1], m[2], m[3]]);
                out.extend_from_slice(&e.forwarding_address.octets());
                out.extend_from_slice(&e.external_route_tag.to_be_bytes());
            }
            LsaBodyV2::Unknown(bytes) => out.extend_from_slice(bytes),
        }
    }

    /// Decode an OSPFv2 LSA from `buf`, returning `(lsa, bytes_consumed)`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on truncation, invalid length, checksum failure, or malformed body.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), WireError> {
        let header = LsaHeaderV2::decode(buf)?;
        let len = usize::from(header.length);
        if len < LsaHeaderV2::LEN || len > buf.len() {
            return Err(WireError::InvalidLsaLength {
                declared: len,
                remaining: buf.len(),
            });
        }
        let lsa_slice = &buf[..len];
        if !verify_fletcher16(&lsa_slice[2..]) {
            let expected = fletcher16(&lsa_slice[2..], 14);
            return Err(WireError::InvalidChecksum {
                kind: "Fletcher-16 LSA",
                expected,
                actual: header.ls_checksum,
            });
        }
        let payload = &lsa_slice[LsaHeaderV2::LEN..];
        let body = match header.ls_type {
            1 => LsaBodyV2::Router(decode_router_lsa_v2(payload)?),
            2 => LsaBodyV2::Network(decode_network_lsa_v2(payload)?),
            3 | 4 => LsaBodyV2::Summary(decode_summary_lsa_v2(payload)?),
            5 => LsaBodyV2::AsExternal(decode_as_external_lsa_v2(payload)?),
            _ => LsaBodyV2::Unknown(payload.to_vec()),
        };
        Ok((Self { header, body }, len))
    }

    /// Return the next valid LSA sequence number.
    #[must_use]
    pub const fn next_seq(current: i32) -> i32 {
        if current == i32::MAX {
            INITIAL_SEQUENCE_NUMBER
        } else {
            current.wrapping_add(1)
        }
    }
}

fn decode_router_lsa_v2(buf: &[u8]) -> Result<RouterLsaV2, WireError> {
    if buf.len() < 4 {
        return Err(WireError::Truncated {
            context: "Router-LSA header",
            needed: 4,
            actual: buf.len(),
        });
    }
    let flags = buf[0];
    let num_links = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    let mut offset = 4;
    let mut links = Vec::with_capacity(num_links.min(buf.len() / 12));
    for _ in 0..num_links {
        if offset + 12 > buf.len() {
            return Err(WireError::Truncated {
                context: "Router-LSA link",
                needed: offset + 12,
                actual: buf.len(),
            });
        }
        let link_id = Ipv4Addr::new(
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        );
        let link_data = Ipv4Addr::new(
            buf[offset + 4],
            buf[offset + 5],
            buf[offset + 6],
            buf[offset + 7],
        );
        let link_type = RouterLinkType::try_from(buf[offset + 8])?;
        let tos_count = usize::from(buf[offset + 9]);
        let metric = u16::from_be_bytes([buf[offset + 10], buf[offset + 11]]);
        offset += 12;
        let tos_bytes = tos_count.saturating_mul(4);
        if offset + tos_bytes > buf.len() {
            return Err(WireError::Truncated {
                context: "Router-LSA TOS entries",
                needed: offset + tos_bytes,
                actual: buf.len(),
            });
        }
        offset += tos_bytes;
        links.push(RouterLinkV2 {
            link_id,
            link_data,
            link_type,
            metric,
        });
    }
    Ok(RouterLsaV2 { flags, links })
}

fn decode_network_lsa_v2(buf: &[u8]) -> Result<NetworkLsaV2, WireError> {
    if buf.len() < 4 {
        return Err(WireError::Truncated {
            context: "Network-LSA",
            needed: 4,
            actual: buf.len(),
        });
    }
    let network_mask = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
    let mut attached_routers = Vec::new();
    for chunk in buf[4..].chunks_exact(4) {
        attached_routers.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
    }
    Ok(NetworkLsaV2 {
        network_mask,
        attached_routers,
    })
}

fn decode_summary_lsa_v2(buf: &[u8]) -> Result<SummaryLsaV2, WireError> {
    if buf.len() < 8 {
        return Err(WireError::Truncated {
            context: "Summary-LSA",
            needed: 8,
            actual: buf.len(),
        });
    }
    let network_mask = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
    let metric = u32::from_be_bytes([0, buf[5], buf[6], buf[7]]);
    Ok(SummaryLsaV2 {
        network_mask,
        metric,
    })
}

fn decode_as_external_lsa_v2(buf: &[u8]) -> Result<AsExternalLsaV2, WireError> {
    if buf.len() < 16 {
        return Err(WireError::Truncated {
            context: "AS-External-LSA",
            needed: 16,
            actual: buf.len(),
        });
    }
    let network_mask = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
    let external_type2 = (buf[4] & 0x80) != 0;
    let metric = u32::from_be_bytes([0, buf[5], buf[6], buf[7]]);
    let forwarding_address = Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]);
    let external_route_tag = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
    Ok(AsExternalLsaV2 {
        network_mask,
        external_type2,
        metric,
        forwarding_address,
        external_route_tag,
    })
}

impl OspfV2Packet {
    /// Encode this OSPFv2 packet into wire bytes, populating length and checksum.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        let ptype = match &self.body {
            OspfV2Body::Hello(_) => PacketType::Hello,
            OspfV2Body::Dbd(_) => PacketType::DatabaseDescription,
            OspfV2Body::Lsr(_) => PacketType::LinkStateRequest,
            OspfV2Body::Lsu(_) => PacketType::LinkStateUpdate,
            OspfV2Body::LsAck(_) => PacketType::LinkStateAck,
        };
        out.push(2); // version
        out.push(ptype as u8);
        out.extend_from_slice(&0u16.to_be_bytes()); // length placeholder
        out.extend_from_slice(&self.header.router_id.octets());
        out.extend_from_slice(&self.header.area_id.octets());
        out.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
        out.extend_from_slice(&self.header.au_type.to_be_bytes());
        out.extend_from_slice(&self.header.authentication);

        match &self.body {
            OspfV2Body::Hello(h) => {
                out.extend_from_slice(&h.network_mask.octets());
                out.extend_from_slice(&h.hello_interval.to_be_bytes());
                out.push(h.options);
                out.push(h.router_priority);
                out.extend_from_slice(&h.dead_interval.to_be_bytes());
                out.extend_from_slice(&h.designated_router.octets());
                out.extend_from_slice(&h.backup_designated_router.octets());
                for nbr in &h.neighbors {
                    out.extend_from_slice(&nbr.octets());
                }
            }
            OspfV2Body::Dbd(d) => {
                out.extend_from_slice(&d.interface_mtu.to_be_bytes());
                out.push(d.options);
                out.push(d.flags.to_byte());
                out.extend_from_slice(&d.dd_seq_number.to_be_bytes());
                for hdr in &d.lsa_headers {
                    hdr.encode_into(&mut out);
                }
            }
            OspfV2Body::Lsr(entries) => {
                for e in entries {
                    out.extend_from_slice(&e.ls_type.to_be_bytes());
                    out.extend_from_slice(&e.link_state_id.octets());
                    out.extend_from_slice(&e.advertising_router.octets());
                }
            }
            OspfV2Body::Lsu(lsas) => {
                let count = u32::try_from(lsas.len()).unwrap_or(u32::MAX);
                out.extend_from_slice(&count.to_be_bytes());
                for lsa in lsas {
                    lsa.encode_into(&mut out);
                }
            }
            OspfV2Body::LsAck(headers) => {
                for hdr in headers {
                    hdr.encode_into(&mut out);
                }
            }
        }

        let total_len = u16::try_from(out.len()).unwrap_or(u16::MAX);
        out[2..4].copy_from_slice(&total_len.to_be_bytes());
        let csum = ospfv2_checksum(&out);
        out[12..14].copy_from_slice(&csum.to_be_bytes());
        out
    }

    /// Decode and validate an OSPFv2 packet from raw bytes.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on truncation, version mismatch, bad checksum, or malformed payload.
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < 24 {
            return Err(WireError::Truncated {
                context: "OSPFv2 header",
                needed: 24,
                actual: buf.len(),
            });
        }
        if buf[0] != 2 {
            return Err(WireError::InvalidVersion {
                expected: 2,
                actual: buf[0],
            });
        }
        let ptype = PacketType::try_from(buf[1])?;
        let declared = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
        if declared < 24 || declared > buf.len() {
            return Err(WireError::InvalidLength {
                declared,
                actual: buf.len(),
            });
        }
        let pkt = &buf[..declared];
        let actual_csum = u16::from_be_bytes([pkt[12], pkt[13]]);
        let expected_csum = ospfv2_checksum(pkt);
        if actual_csum != expected_csum {
            return Err(WireError::InvalidChecksum {
                kind: "OSPFv2",
                expected: expected_csum,
                actual: actual_csum,
            });
        }

        let mut authentication = [0u8; 8];
        authentication.copy_from_slice(&pkt[16..24]);
        let header = OspfV2Header {
            router_id: Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]),
            area_id: Ipv4Addr::new(pkt[8], pkt[9], pkt[10], pkt[11]),
            au_type: u16::from_be_bytes([pkt[14], pkt[15]]),
            authentication,
        };
        let payload = &pkt[24..];
        let body = match ptype {
            PacketType::Hello => OspfV2Body::Hello(decode_hello_v2(payload)?),
            PacketType::DatabaseDescription => OspfV2Body::Dbd(decode_dbd_v2(payload)?),
            PacketType::LinkStateRequest => OspfV2Body::Lsr(decode_lsr_v2(payload)),
            PacketType::LinkStateUpdate => OspfV2Body::Lsu(decode_lsu_v2(payload)?),
            PacketType::LinkStateAck => OspfV2Body::LsAck(decode_lsack_v2(payload)?),
        };
        Ok(Self { header, body })
    }
}

fn decode_hello_v2(buf: &[u8]) -> Result<HelloV2, WireError> {
    if buf.len() < 20 {
        return Err(WireError::Truncated {
            context: "OSPFv2 Hello",
            needed: 20,
            actual: buf.len(),
        });
    }
    let mut neighbors = Vec::new();
    for chunk in buf[20..].chunks_exact(4) {
        neighbors.push(Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]));
    }
    Ok(HelloV2 {
        network_mask: Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]),
        hello_interval: u16::from_be_bytes([buf[4], buf[5]]),
        options: buf[6],
        router_priority: buf[7],
        dead_interval: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
        designated_router: Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]),
        backup_designated_router: Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]),
        neighbors,
    })
}

fn decode_dbd_v2(buf: &[u8]) -> Result<DbdV2, WireError> {
    if buf.len() < 8 {
        return Err(WireError::Truncated {
            context: "OSPFv2 DBD",
            needed: 8,
            actual: buf.len(),
        });
    }
    let mut lsa_headers = Vec::new();
    let mut offset = 8;
    while offset + LsaHeaderV2::LEN <= buf.len() {
        lsa_headers.push(LsaHeaderV2::decode(&buf[offset..])?);
        offset += LsaHeaderV2::LEN;
    }
    Ok(DbdV2 {
        interface_mtu: u16::from_be_bytes([buf[0], buf[1]]),
        options: buf[2],
        flags: DbdFlags::from_byte(buf[3]),
        dd_seq_number: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
        lsa_headers,
    })
}

fn decode_lsr_v2(buf: &[u8]) -> Vec<LsrEntry> {
    let mut entries = Vec::new();
    for chunk in buf.chunks_exact(12) {
        entries.push(LsrEntry {
            ls_type: u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]),
            link_state_id: Ipv4Addr::new(chunk[4], chunk[5], chunk[6], chunk[7]),
            advertising_router: Ipv4Addr::new(chunk[8], chunk[9], chunk[10], chunk[11]),
        });
    }
    entries
}

fn decode_lsu_v2(buf: &[u8]) -> Result<Vec<LsaV2>, WireError> {
    if buf.len() < 4 {
        return Err(WireError::Truncated {
            context: "OSPFv2 LSU count",
            needed: 4,
            actual: buf.len(),
        });
    }
    let count = usize::try_from(u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]])).unwrap_or(0);
    let mut offset = 4;
    let mut lsas = Vec::with_capacity(count.min(buf.len() / LsaHeaderV2::LEN));
    for _ in 0..count {
        let (lsa, consumed) = LsaV2::decode(&buf[offset..])?;
        lsas.push(lsa);
        offset += consumed;
    }
    Ok(lsas)
}

fn decode_lsack_v2(buf: &[u8]) -> Result<Vec<LsaHeaderV2>, WireError> {
    let mut headers = Vec::new();
    let mut offset = 0;
    while offset + LsaHeaderV2::LEN <= buf.len() {
        headers.push(LsaHeaderV2::decode(&buf[offset..])?);
        offset += LsaHeaderV2::LEN;
    }
    Ok(headers)
}
