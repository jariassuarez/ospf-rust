//! Deterministic multi-router simulation tests for `ospf-core`.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use ospf_core::{
    EngineConfig, InterfaceConfig, NeighborState, NetworkType, OspfAction, OspfEngine, OspfEvent,
    SpfDelayConfig,
};

struct VirtualBus {
    routers: BTreeMap<String, OspfEngine>,
    /// Point-to-point links: `(router_a, if_a) <-> (router_b, if_b)`.
    links: BTreeMap<(String, String), (String, String)>,
    /// Interface IPv4 source addresses for packet delivery.
    iface_v4: BTreeMap<(String, String), Ipv4Addr>,
    now_ms: u64,
}

impl VirtualBus {
    fn new() -> Self {
        Self {
            routers: BTreeMap::new(),
            links: BTreeMap::new(),
            iface_v4: BTreeMap::new(),
            now_ms: 0,
        }
    }

    fn add_router(&mut self, name: &str, cfg: EngineConfig) {
        for iface in &cfg.interfaces {
            if let Some(v4) = iface.ipv4 {
                self.iface_v4
                    .insert((name.to_string(), iface.name.clone()), v4.addr());
            }
        }
        self.routers.insert(name.to_string(), OspfEngine::new(cfg));
    }

    fn connect(&mut self, a: (&str, &str), b: (&str, &str)) {
        self.links.insert(
            (a.0.to_string(), a.1.to_string()),
            (b.0.to_string(), b.1.to_string()),
        );
        self.links.insert(
            (b.0.to_string(), b.1.to_string()),
            (a.0.to_string(), a.1.to_string()),
        );
    }

    fn step(&mut self, delta_ms: u64) {
        self.now_ms += delta_ms;
        let names: Vec<String> = self.routers.keys().cloned().collect();
        let mut queue: VecDeque<(String, OspfEvent)> = VecDeque::new();
        for name in names {
            queue.push_back((
                name,
                OspfEvent::Tick {
                    now_ms: self.now_ms,
                },
            ));
        }
        self.drain(queue);
    }

    fn set_link_state(&mut self, router: &str, iface: &str, up: bool) {
        let mut queue = VecDeque::new();
        queue.push_back((
            router.to_string(),
            OspfEvent::LinkStateChanged {
                iface: iface.to_string(),
                up,
                now_ms: self.now_ms,
            },
        ));
        if let Some((peer, peer_if)) = self.links.get(&(router.to_string(), iface.to_string())) {
            queue.push_back((
                peer.clone(),
                OspfEvent::LinkStateChanged {
                    iface: peer_if.clone(),
                    up,
                    now_ms: self.now_ms,
                },
            ));
        }
        self.drain(queue);
    }

    fn drain(&mut self, mut queue: VecDeque<(String, OspfEvent)>) {
        let mut guard = 0usize;
        while let Some((target, event)) = queue.pop_front() {
            guard += 1;
            assert!(
                guard < 10_000,
                "simulation event loop exceeded safety bound"
            );
            let Some(engine) = self.routers.get_mut(&target) else {
                continue;
            };
            let actions = engine.handle_event(event);
            for action in actions {
                match action {
                    OspfAction::SendV2 { iface, dst, bytes } => {
                        if let Some((peer, peer_if)) =
                            self.links.get(&(target.clone(), iface.clone()))
                        {
                            let src = self
                                .iface_v4
                                .get(&(target.clone(), iface))
                                .copied()
                                .unwrap_or(Ipv4Addr::UNSPECIFIED);
                            queue.push_back((
                                peer.clone(),
                                OspfEvent::PacketV2 {
                                    iface: peer_if.clone(),
                                    src,
                                    dst,
                                    bytes,
                                    now_ms: self.now_ms,
                                },
                            ));
                        }
                    }
                    OspfAction::SendV3 {
                        iface,
                        src,
                        dst,
                        bytes,
                    } => {
                        if let Some((peer, peer_if)) = self.links.get(&(target.clone(), iface)) {
                            queue.push_back((
                                peer.clone(),
                                OspfEvent::PacketV3 {
                                    iface: peer_if.clone(),
                                    src,
                                    dst,
                                    bytes,
                                    now_ms: self.now_ms,
                                },
                            ));
                        }
                    }
                    OspfAction::Fib(_) => {}
                }
            }
        }
    }
}

fn p2p_iface(
    name: &str,
    if_index: u32,
    v4: Ipv4Net,
    ll: Ipv6Addr,
    v6: Ipv6Net,
    cost: u16,
) -> InterfaceConfig {
    InterfaceConfig {
        name: name.to_string(),
        if_index,
        ipv4: Some(v4),
        ipv6_link_local: Some(ll),
        ipv6_prefixes: vec![v6],
        area: Ipv4Addr::UNSPECIFIED,
        cost,
        hello_interval: 1,
        dead_interval: 3,
        priority: 1,
        mtu: 1500,
        network_type: NetworkType::PointToPoint,
        passive: false,
        up: true,
    }
}

fn lo_iface(v4: Ipv4Addr, v6: Ipv6Addr) -> InterfaceConfig {
    InterfaceConfig {
        name: "lo".to_string(),
        if_index: 1,
        ipv4: Ipv4Net::new(v4, 32).ok(),
        ipv6_link_local: None,
        ipv6_prefixes: Ipv6Net::new(v6, 128).into_iter().collect(),
        area: Ipv4Addr::UNSPECIFIED,
        cost: 0,
        hello_interval: 1,
        dead_interval: 3,
        priority: 1,
        mtu: 65535,
        network_type: NetworkType::PointToPoint,
        passive: true,
        up: true,
    }
}

fn fast_spf() -> SpfDelayConfig {
    SpfDelayConfig {
        init_delay_ms: 50,
        short_delay_ms: 50,
        long_delay_ms: 100,
        holddown_ms: 200,
        time_to_learn_ms: 100,
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn three_router_dual_stack_chain_converges_and_installs_routes() {
    let mut bus = VirtualBus::new();

    let r1_lo_v4 = Ipv4Addr::new(10, 255, 0, 1);
    let r2_lo_v4 = Ipv4Addr::new(10, 255, 0, 2);
    let r3_lo_v4 = Ipv4Addr::new(10, 255, 0, 3);
    let r1_lo_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let r2_lo_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    let r3_lo_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3);

    let link12_v4_a = Ipv4Net::new(Ipv4Addr::new(10, 0, 12, 1), 30).unwrap_or_default();
    let link12_v4_b = Ipv4Net::new(Ipv4Addr::new(10, 0, 12, 2), 30).unwrap_or_default();
    let link23_v4_a = Ipv4Net::new(Ipv4Addr::new(10, 0, 23, 1), 30).unwrap_or_default();
    let link23_v4_b = Ipv4Net::new(Ipv4Addr::new(10, 0, 23, 2), 30).unwrap_or_default();

    let link12_v6_a =
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, 12, 0, 0, 0, 0, 1), 64).unwrap_or_default();
    let link12_v6_b =
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, 12, 0, 0, 0, 0, 2), 64).unwrap_or_default();
    let link23_v6_a =
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, 23, 0, 0, 0, 0, 1), 64).unwrap_or_default();
    let link23_v6_b =
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, 23, 0, 0, 0, 0, 2), 64).unwrap_or_default();

    bus.add_router(
        "R1",
        EngineConfig {
            router_id: r1_lo_v4,
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: true,
            redistribute_connected: false,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo_iface(r1_lo_v4, r1_lo_v6),
                p2p_iface(
                    "eth0",
                    2,
                    link12_v4_a,
                    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
                    link12_v6_a,
                    10,
                ),
            ],
            connected_v4: vec![],
            connected_v6: vec![],
        },
    );
    bus.add_router(
        "R2",
        EngineConfig {
            router_id: r2_lo_v4,
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: true,
            redistribute_connected: false,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo_iface(r2_lo_v4, r2_lo_v6),
                p2p_iface(
                    "eth0",
                    2,
                    link12_v4_b,
                    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                    link12_v6_b,
                    10,
                ),
                p2p_iface(
                    "eth1",
                    3,
                    link23_v4_a,
                    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2),
                    link23_v6_a,
                    10,
                ),
            ],
            connected_v4: vec![],
            connected_v6: vec![],
        },
    );
    bus.add_router(
        "R3",
        EngineConfig {
            router_id: r3_lo_v4,
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: true,
            redistribute_connected: false,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo_iface(r3_lo_v4, r3_lo_v6),
                p2p_iface(
                    "eth0",
                    2,
                    link23_v4_b,
                    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 3),
                    link23_v6_b,
                    10,
                ),
            ],
            connected_v4: vec![],
            connected_v6: vec![],
        },
    );

    bus.connect(("R1", "eth0"), ("R2", "eth0"));
    bus.connect(("R2", "eth1"), ("R3", "eth0"));

    // Run 3 seconds of simulated time in 100ms ticks.
    for _ in 0..30 {
        bus.step(100);
    }

    // All adjacencies must be Full.
    let r1 = &bus.routers["R1"];
    let snap = r1.snapshot(bus.now_ms);
    assert_eq!(snap.neighbors.len(), 2); // 1 IPv4 + 1 IPv6
    assert!(
        snap.neighbors
            .iter()
            .all(|n| n.state == NeighborState::Full)
    );

    // R1 must have IPv4 and IPv6 routes to R3's loopback with metric 20 via R2.
    let r3_v4_prefix = IpNet::V4(Ipv4Net::new(r3_lo_v4, 32).unwrap_or_default());
    let r3_v6_prefix = IpNet::V6(Ipv6Net::new(r3_lo_v6, 128).unwrap_or_default());

    let route_v4 = r1.routes().iter().find(|r| r.prefix == r3_v4_prefix);
    assert!(route_v4.is_some(), "R1 missing IPv4 route to R3 loopback");
    if let Some(r) = route_v4 {
        assert_eq!(r.metric, 20);
        assert_eq!(
            r.nexthops[0].gateway,
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 12, 2)))
        );
    }

    let route_v6 = r1.routes().iter().find(|r| r.prefix == r3_v6_prefix);
    assert!(route_v6.is_some(), "R1 missing IPv6 route to R3 loopback");
    if let Some(r) = route_v6 {
        assert_eq!(r.metric, 20);
        assert_eq!(
            r.nexthops[0].gateway,
            Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2)))
        );
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn four_router_ring_ecmp_and_link_failure_reconvergence() {
    let mut bus = VirtualBus::new();
    let lo = |i: u8| Ipv4Addr::new(10, 255, 0, i);
    let lo6 = |i: u16| Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i);

    let mk_v4 = |a: u8, b: u8| Ipv4Net::new(Ipv4Addr::new(10, 0, a, b), 30).unwrap_or_default();
    let mk_v6 = |a: u16, b: u16| {
        Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, a, 0, 0, 0, 0, b), 64).unwrap_or_default()
    };
    let ll = |i: u16| Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, i);

    // Ring: R1 - R2 - R3 - R4 - R1
    bus.add_router(
        "R1",
        EngineConfig {
            router_id: lo(1),
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: false,
            redistribute_connected: false,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo_iface(lo(1), lo6(1)),
                p2p_iface("eth0", 2, mk_v4(12, 1), ll(1), mk_v6(12, 1), 10),
                p2p_iface("eth1", 3, mk_v4(14, 1), ll(1), mk_v6(14, 1), 10),
            ],
            connected_v4: vec![],
            connected_v6: vec![],
        },
    );
    bus.add_router(
        "R2",
        EngineConfig {
            router_id: lo(2),
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: false,
            redistribute_connected: false,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo_iface(lo(2), lo6(2)),
                p2p_iface("eth0", 2, mk_v4(12, 2), ll(2), mk_v6(12, 2), 10),
                p2p_iface("eth1", 3, mk_v4(23, 1), ll(2), mk_v6(23, 1), 10),
            ],
            connected_v4: vec![],
            connected_v6: vec![],
        },
    );
    bus.add_router(
        "R3",
        EngineConfig {
            router_id: lo(3),
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: false,
            redistribute_connected: false,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo_iface(lo(3), lo6(3)),
                p2p_iface("eth0", 2, mk_v4(23, 2), ll(3), mk_v6(23, 2), 10),
                p2p_iface("eth1", 3, mk_v4(34, 1), ll(3), mk_v6(34, 1), 10),
            ],
            connected_v4: vec![],
            connected_v6: vec![],
        },
    );
    bus.add_router(
        "R4",
        EngineConfig {
            router_id: lo(4),
            area: Ipv4Addr::UNSPECIFIED,
            ipv6_enabled: false,
            redistribute_connected: false,
            spf_delay: fast_spf(),
            interfaces: vec![
                lo_iface(lo(4), lo6(4)),
                p2p_iface("eth0", 2, mk_v4(34, 2), ll(4), mk_v6(34, 2), 10),
                p2p_iface("eth1", 3, mk_v4(14, 2), ll(4), mk_v6(14, 2), 10),
            ],
            connected_v4: vec![],
            connected_v6: vec![],
        },
    );

    bus.connect(("R1", "eth0"), ("R2", "eth0"));
    bus.connect(("R2", "eth1"), ("R3", "eth0"));
    bus.connect(("R3", "eth1"), ("R4", "eth0"));
    bus.connect(("R4", "eth1"), ("R1", "eth1"));

    for _ in 0..30 {
        bus.step(100);
    }

    let r3_prefix = IpNet::V4(Ipv4Net::new(lo(3), 32).unwrap_or_default());
    let route = bus.routers["R1"]
        .routes()
        .iter()
        .find(|r| r.prefix == r3_prefix);
    assert!(route.is_some());
    if let Some(r) = route {
        assert_eq!(r.metric, 20);
        assert_eq!(r.nexthops.len(), 2, "R1->R3 should have 2 ECMP paths");
    }

    // Drop link R1<->R2: R1->R3 must reconverge to single path via R4 (eth1).
    bus.set_link_state("R1", "eth0", false);
    for _ in 0..10 {
        bus.step(100);
    }
    let route_after = bus.routers["R1"]
        .routes()
        .iter()
        .find(|r| r.prefix == r3_prefix);
    assert!(route_after.is_some());
    if let Some(r) = route_after {
        assert_eq!(r.metric, 20);
        assert_eq!(r.nexthops.len(), 1);
        assert_eq!(r.nexthops[0].interface, "eth1");
    }

    // Live config reload with redistributed connected prefix and metric change.
    let mut updated_cfg = bus.routers["R1"].config().clone();
    updated_cfg.redistribute_connected = true;
    updated_cfg
        .connected_v4
        .push(Ipv4Net::new(Ipv4Addr::new(192, 168, 99, 0), 24).unwrap_or_default());
    updated_cfg.interfaces[2].cost = 50;
    let mut q = VecDeque::new();
    q.push_back((
        "R1".to_string(),
        OspfEvent::ConfigUpdated {
            config: updated_cfg,
            now_ms: bus.now_ms,
        },
    ));
    bus.drain(q);
    for _ in 0..5 {
        bus.step(100);
    }
    let ext_prefix =
        IpNet::V4(Ipv4Net::new(Ipv4Addr::new(192, 168, 99, 0), 24).unwrap_or_default());
    assert!(
        bus.routers["R3"]
            .routes()
            .iter()
            .any(|r| r.prefix == ext_prefix)
    );

    // Dead timer expiration when link is silently blackholed.
    bus.links.clear();
    for _ in 0..45 {
        bus.step(100);
    }
    assert!(bus.routers["R1"].snapshot(bus.now_ms).neighbors.is_empty());

    // Graceful shutdown withdraws all routes.
    if let Some(r3) = bus.routers.get_mut("R3") {
        let _ = r3.withdraw_all_routes();
    }
    assert!(bus.routers["R3"].routes().is_empty());
}
