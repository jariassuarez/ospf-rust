//! Zero-panic OSPFv2 (RFC 2328) and OSPFv3 (RFC 5340) wire codecs and checksums.

use std::net::{Ipv4Addr, Ipv6Addr};

pub mod checksum;
pub mod error;
pub mod v2;
pub mod v3;

pub use error::WireError;

/// IP protocol number for OSPF (`IPPROTO_OSPF`).
pub const OSPF_IP_PROTO: i32 = 89;
/// `AllSPFRouters` IPv4 multicast address (`224.0.0.5`).
pub const ALL_SPF_ROUTERS_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 5);
/// `AllDRouters` IPv4 multicast address (`224.0.0.6`).
pub const ALL_DR_ROUTERS_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 6);
/// `AllSPFRouters` IPv6 multicast address (`ff02::5`).
pub const ALL_SPF_ROUTERS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 5);
/// `AllDRouters` IPv6 multicast address (`ff02::6`).
pub const ALL_DR_ROUTERS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 6);
/// Maximum LSA age in seconds (`MaxAge`, RFC 2328).
pub const MAX_AGE: u16 = 3600;
/// Initial LSA sequence number (`0x80000001`, RFC 2328).
pub const INITIAL_SEQUENCE_NUMBER: i32 = i32::MIN + 1;

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;

    use crate::v2::{
        AsExternalLsaV2, DbdFlags, DbdV2, HelloV2, LsaBodyV2, LsaV2, LsrEntry, NetworkLsaV2,
        OspfV2Body, OspfV2Header, OspfV2Packet, RouterLinkType, RouterLinkV2, RouterLsaV2,
        SummaryLsaV2,
    };
    use crate::v3::{
        DbdV3, HelloV3, IntraAreaPrefixLsaV3, LinkLsaV3, LsaBodyV3, LsaV3, LsrEntryV3, OspfV3Body,
        OspfV3Header, OspfV3Packet, OspfV3Prefix, RouterLinkV3, RouterLsaV3,
    };
    use crate::{ALL_SPF_ROUTERS_V6, INITIAL_SEQUENCE_NUMBER};

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ospfv2_all_packet_types_roundtrip() {
        let header = OspfV2Header {
            router_id: Ipv4Addr::new(10, 0, 0, 1),
            area_id: Ipv4Addr::UNSPECIFIED,
            au_type: 0,
            authentication: [0; 8],
        };

        let router_lsa = LsaV2::new(
            12,
            0x02,
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 1),
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::Router(RouterLsaV2 {
                flags: 0x02,
                links: vec![
                    RouterLinkV2 {
                        link_id: Ipv4Addr::new(10, 0, 0, 2),
                        link_data: Ipv4Addr::new(10, 0, 1, 1),
                        link_type: RouterLinkType::PointToPoint,
                        metric: 10,
                    },
                    RouterLinkV2 {
                        link_id: Ipv4Addr::new(10, 0, 1, 0),
                        link_data: Ipv4Addr::new(255, 255, 255, 252),
                        link_type: RouterLinkType::Stub,
                        metric: 10,
                    },
                ],
            }),
        );
        let net_lsa = LsaV2::new(
            5,
            0x02,
            Ipv4Addr::new(10, 0, 2, 1),
            Ipv4Addr::new(10, 0, 0, 1),
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::Network(NetworkLsaV2 {
                network_mask: Ipv4Addr::new(255, 255, 255, 0),
                attached_routers: vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)],
            }),
        );
        let sum_lsa = LsaV2::new(
            0,
            0x02,
            Ipv4Addr::new(10, 1, 0, 0),
            Ipv4Addr::new(10, 0, 0, 1),
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::Summary(SummaryLsaV2 {
                network_mask: Ipv4Addr::new(255, 255, 0, 0),
                metric: 25,
            }),
        );
        let ext_lsa = LsaV2::new(
            1,
            0x02,
            Ipv4Addr::new(192, 168, 1, 0),
            Ipv4Addr::new(10, 0, 0, 1),
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::AsExternal(AsExternalLsaV2 {
                network_mask: Ipv4Addr::new(255, 255, 255, 0),
                external_type2: true,
                metric: 20,
                forwarding_address: Ipv4Addr::UNSPECIFIED,
                external_route_tag: 42,
            }),
        );

        let packets = vec![
            OspfV2Packet {
                header: header.clone(),
                body: OspfV2Body::Hello(HelloV2 {
                    network_mask: Ipv4Addr::new(255, 255, 255, 252),
                    hello_interval: 2,
                    options: 0x02,
                    router_priority: 1,
                    dead_interval: 6,
                    designated_router: Ipv4Addr::UNSPECIFIED,
                    backup_designated_router: Ipv4Addr::UNSPECIFIED,
                    neighbors: vec![Ipv4Addr::new(10, 0, 0, 2)],
                }),
            },
            OspfV2Packet {
                header: header.clone(),
                body: OspfV2Body::Dbd(DbdV2 {
                    interface_mtu: 1500,
                    options: 0x02,
                    flags: DbdFlags {
                        init: true,
                        more: true,
                        master: true,
                    },
                    dd_seq_number: 12345,
                    lsa_headers: vec![router_lsa.header],
                }),
            },
            OspfV2Packet {
                header: header.clone(),
                body: OspfV2Body::Lsr(vec![LsrEntry {
                    ls_type: 1,
                    link_state_id: Ipv4Addr::new(10, 0, 0, 2),
                    advertising_router: Ipv4Addr::new(10, 0, 0, 2),
                }]),
            },
            OspfV2Packet {
                header: header.clone(),
                body: OspfV2Body::Lsu(vec![router_lsa.clone(), net_lsa, sum_lsa, ext_lsa]),
            },
            OspfV2Packet {
                header,
                body: OspfV2Body::LsAck(vec![router_lsa.header]),
            },
        ];

        for pkt in packets {
            let bytes = pkt.encode();
            let decoded = OspfV2Packet::decode(&bytes);
            assert_eq!(decoded, Ok(pkt));
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn ospfv3_all_packet_types_roundtrip() {
        let src = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let dst = ALL_SPF_ROUTERS_V6;
        let header = OspfV3Header {
            router_id: Ipv4Addr::new(10, 0, 0, 1),
            area_id: Ipv4Addr::UNSPECIFIED,
            instance_id: 0,
        };
        let r_lsa = LsaV3::new(
            1,
            0,
            Ipv4Addr::new(10, 0, 0, 1),
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV3::Router(RouterLsaV3 {
                flags: 0,
                options: 0x13,
                links: vec![RouterLinkV3 {
                    link_type: RouterLinkType::PointToPoint,
                    metric: 10,
                    interface_id: 2,
                    neighbor_interface_id: 3,
                    neighbor_router_id: Ipv4Addr::new(10, 0, 0, 2),
                }],
            }),
        );
        let link_lsa = LsaV3::new(
            0,
            2,
            Ipv4Addr::new(10, 0, 0, 1),
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV3::Link(LinkLsaV3 {
                router_priority: 1,
                options: 0x13,
                link_local_address: src,
                prefixes: vec![OspfV3Prefix {
                    prefix_len: 64,
                    prefix_options: 0,
                    metric: 0,
                    address: Ipv6Addr::new(0x2001, 0x0db8, 1, 0, 0, 0, 0, 0),
                }],
            }),
        );
        let iap_lsa = LsaV3::new(
            0,
            0,
            Ipv4Addr::new(10, 0, 0, 1),
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV3::IntraAreaPrefix(IntraAreaPrefixLsaV3 {
                ref_ls_type: 0x2001,
                ref_link_state_id: 0,
                ref_advertising_router: Ipv4Addr::new(10, 0, 0, 1),
                prefixes: vec![OspfV3Prefix {
                    prefix_len: 128,
                    prefix_options: 0x02,
                    metric: 0,
                    address: Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
                }],
            }),
        );

        let packets = vec![
            OspfV3Packet {
                header: header.clone(),
                body: OspfV3Body::Hello(HelloV3 {
                    interface_id: 2,
                    router_priority: 1,
                    options: 0x13,
                    hello_interval: 2,
                    dead_interval: 6,
                    designated_router: Ipv4Addr::UNSPECIFIED,
                    backup_designated_router: Ipv4Addr::UNSPECIFIED,
                    neighbors: vec![Ipv4Addr::new(10, 0, 0, 2)],
                }),
            },
            OspfV3Packet {
                header: header.clone(),
                body: OspfV3Body::Dbd(DbdV3 {
                    options: 0x13,
                    interface_mtu: 1500,
                    flags: DbdFlags {
                        init: false,
                        more: true,
                        master: false,
                    },
                    dd_seq_number: 77,
                    lsa_headers: vec![r_lsa.header],
                }),
            },
            OspfV3Packet {
                header: header.clone(),
                body: OspfV3Body::Lsr(vec![LsrEntryV3 {
                    ls_type: 0x2001,
                    link_state_id: 0,
                    advertising_router: Ipv4Addr::new(10, 0, 0, 2),
                }]),
            },
            OspfV3Packet {
                header: header.clone(),
                body: OspfV3Body::Lsu(vec![r_lsa.clone(), link_lsa, iap_lsa]),
            },
            OspfV3Packet {
                header,
                body: OspfV3Body::LsAck(vec![r_lsa.header]),
            },
        ];

        for pkt in packets {
            let bytes = pkt.encode(src, dst);
            let decoded = OspfV3Packet::decode(&bytes, src, dst);
            assert_eq!(decoded, Ok(pkt));
        }
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic_v2_or_v3(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = OspfV2Packet::decode(&data);
            let src = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
            let _ = OspfV3Packet::decode(&data, src, ALL_SPF_ROUTERS_V6);
        }
    }
}
