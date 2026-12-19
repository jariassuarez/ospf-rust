//! Dijkstra SPF computation (OSPFv2 & OSPFv3), IETF RFC 8405 SPF delay, and sorted-vector RIB diffing.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use ospf_wire::v2::{LsaBodyV2, LsaKeyV2, LsaV2, RouterLinkType};
use ospf_wire::v3::{LSA_V3_ROUTER, LsaBodyV3, LsaKeyV3, LsaV3};

use crate::types::{FibUpdate, InterfaceConfig, Nexthop, RouteEntry, SpfDelayConfig};

/// IETF RFC 8405 SPF backoff state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackoffState {
    Quiet,
    ShortWait,
    LongWait,
}

/// Deterministic RFC 8405 SPF delay scheduler.
#[derive(Debug, Clone)]
pub struct SpfDelay {
    cfg: SpfDelayConfig,
    state: BackoffState,
    spf_due_ms: Option<u64>,
    holddown_until_ms: Option<u64>,
    time_to_learn_until_ms: Option<u64>,
}

impl SpfDelay {
    /// Create a new SPF delay scheduler in `Quiet` state.
    #[must_use]
    pub const fn new(cfg: SpfDelayConfig) -> Self {
        Self {
            cfg,
            state: BackoffState::Quiet,
            spf_due_ms: None,
            holddown_until_ms: None,
            time_to_learn_until_ms: None,
        }
    }

    /// Update configuration parameters without resetting an already scheduled run.
    pub const fn update_config(&mut self, cfg: SpfDelayConfig) {
        self.cfg = cfg;
    }

    /// Notify the scheduler of an IGP topology event at `now_ms`.
    pub fn trigger(&mut self, now_ms: u64) {
        self.holddown_until_ms = Some(now_ms.saturating_add(self.cfg.holddown_ms));
        match self.state {
            BackoffState::Quiet => {
                self.state = BackoffState::ShortWait;
                self.time_to_learn_until_ms =
                    Some(now_ms.saturating_add(self.cfg.time_to_learn_ms));
                self.schedule(now_ms.saturating_add(self.cfg.init_delay_ms));
            }
            BackoffState::ShortWait => {
                self.schedule(now_ms.saturating_add(self.cfg.short_delay_ms));
            }
            BackoffState::LongWait => {
                self.schedule(now_ms.saturating_add(self.cfg.long_delay_ms));
            }
        }
    }

    fn schedule(&mut self, due_ms: u64) {
        if self.spf_due_ms.is_none() {
            self.spf_due_ms = Some(due_ms);
        }
    }

    /// Advance timers to `now_ms`; returns `true` if an SPF calculation should run now.
    pub fn poll(&mut self, now_ms: u64) -> bool {
        if let Some(ttl) = self.time_to_learn_until_ms
            && now_ms >= ttl
        {
            self.time_to_learn_until_ms = None;
            if self.state == BackoffState::ShortWait {
                self.state = BackoffState::LongWait;
            }
        }
        if let Some(hd) = self.holddown_until_ms
            && now_ms >= hd
        {
            self.holddown_until_ms = None;
            self.time_to_learn_until_ms = None;
            self.state = BackoffState::Quiet;
        }
        if let Some(due) = self.spf_due_ms
            && now_ms >= due
        {
            self.spf_due_ms = None;
            return true;
        }
        false
    }
}

/// Vertex in the OSPFv2 SPF graph (router or transit network).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum VertexV2 {
    Router(Ipv4Addr),
    Network(Ipv4Addr),
}

/// Compute the OSPFv2 IPv4 RIB from the current LSDB using Dijkstra with ECMP.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn compute_spf_v2(
    self_router_id: Ipv4Addr,
    lsdb: &BTreeMap<LsaKeyV2, LsaV2>,
    interfaces: &[InterfaceConfig],
    peer_ips: &BTreeMap<(String, Ipv4Addr), Ipv4Addr>,
) -> Vec<RouteEntry> {
    let mut dist: BTreeMap<VertexV2, u32> = BTreeMap::new();
    let mut first_hops: BTreeMap<VertexV2, BTreeSet<Nexthop>> = BTreeMap::new();
    let mut heap: BinaryHeap<Reverse<(u32, VertexV2)>> = BinaryHeap::new();

    let root = VertexV2::Router(self_router_id);
    dist.insert(root, 0);
    heap.push(Reverse((0, root)));

    // Pre-index Router-LSAs and Network-LSAs (ignoring MaxAge LSAs).
    let mut router_lsas: BTreeMap<Ipv4Addr, &LsaV2> = BTreeMap::new();
    let mut network_lsas: BTreeMap<Ipv4Addr, &LsaV2> = BTreeMap::new();
    let mut external_lsas: Vec<&LsaV2> = Vec::new();
    for lsa in lsdb.values() {
        if lsa.header.is_max_age() {
            continue;
        }
        match &lsa.body {
            LsaBodyV2::Router(_) => {
                router_lsas.insert(lsa.header.advertising_router, lsa);
            }
            LsaBodyV2::Network(_) => {
                network_lsas.insert(lsa.header.link_state_id, lsa);
            }
            LsaBodyV2::AsExternal(_) => external_lsas.push(lsa),
            LsaBodyV2::Summary(_) | LsaBodyV2::Unknown(_) => {}
        }
    }

    while let Some(Reverse((cost, u))) = heap.pop() {
        if dist.get(&u).is_some_and(|&best| cost > best) {
            continue;
        }
        let u_hops = first_hops.get(&u).cloned().unwrap_or_default();
        match u {
            VertexV2::Router(rid) => {
                let Some(lsa) = router_lsas.get(&rid) else {
                    continue;
                };
                let LsaBodyV2::Router(rlsa) = &lsa.body else {
                    continue;
                };
                for link in &rlsa.links {
                    let target = match link.link_type {
                        RouterLinkType::PointToPoint => VertexV2::Router(link.link_id),
                        RouterLinkType::Transit => VertexV2::Network(link.link_id),
                        RouterLinkType::Stub | RouterLinkType::Virtual => continue,
                    };
                    // Verify bidirectional adjacency in target's LSA.
                    if !has_back_link_v2(rid, target, &router_lsas, &network_lsas) {
                        continue;
                    }
                    let next_cost = cost.saturating_add(u32::from(link.metric));
                    let hops = if u == root {
                        resolve_root_hop_v2(link.link_id, link.link_data, interfaces, peer_ips)
                    } else {
                        u_hops.clone()
                    };
                    if hops.is_empty() {
                        continue;
                    }
                    relax_vertex(
                        target,
                        next_cost,
                        hops,
                        &mut dist,
                        &mut first_hops,
                        &mut heap,
                    );
                }
            }
            VertexV2::Network(dr_ip) => {
                let Some(lsa) = network_lsas.get(&dr_ip) else {
                    continue;
                };
                let LsaBodyV2::Network(nlsa) = &lsa.body else {
                    continue;
                };
                for &attached in &nlsa.attached_routers {
                    let target = VertexV2::Router(attached);
                    if !has_back_link_v2_from_net(dr_ip, attached, &router_lsas) {
                        continue;
                    }
                    let hops = u_hops.clone();
                    if hops.is_empty() {
                        continue;
                    }
                    relax_vertex(target, cost, hops, &mut dist, &mut first_hops, &mut heap);
                }
            }
        }
    }

    // Collect directly connected IPv4 prefixes so we don't overwrite them.
    let local_prefixes: BTreeSet<Ipv4Net> = interfaces
        .iter()
        .filter(|i| i.up)
        .filter_map(|i| i.ipv4.as_ref().map(Ipv4Net::trunc))
        .collect();

    let mut routes: BTreeMap<IpNet, (u32, BTreeSet<Nexthop>)> = BTreeMap::new();

    // 1. Stub networks from every reachable Router-LSA.
    for (&rid, lsa) in &router_lsas {
        if rid == self_router_id {
            continue;
        }
        let Some(&router_cost) = dist.get(&VertexV2::Router(rid)) else {
            continue;
        };
        let Some(hops) = first_hops.get(&VertexV2::Router(rid)) else {
            continue;
        };
        if let LsaBodyV2::Router(rlsa) = &lsa.body {
            for link in &rlsa.links {
                if link.link_type == RouterLinkType::Stub
                    && let Some(net) = ipv4_net_from_mask(link.link_id, link.link_data)
                {
                    if local_prefixes.contains(&net) {
                        continue;
                    }
                    let total = router_cost.saturating_add(u32::from(link.metric));
                    insert_route(&mut routes, IpNet::V4(net), total, hops);
                }
            }
        }
    }

    // 2. Transit networks from reachable Network-LSAs.
    for (&dr_ip, lsa) in &network_lsas {
        let Some(&net_cost) = dist.get(&VertexV2::Network(dr_ip)) else {
            continue;
        };
        let Some(hops) = first_hops.get(&VertexV2::Network(dr_ip)) else {
            continue;
        };
        if let LsaBodyV2::Network(nlsa) = &lsa.body
            && let Some(net) = ipv4_net_from_mask(dr_ip, nlsa.network_mask)
            && !local_prefixes.contains(&net)
        {
            insert_route(&mut routes, IpNet::V4(net), net_cost, hops);
        }
    }

    // 3. AS-External-LSAs from reachable advertising routers.
    for lsa in external_lsas {
        let adv = lsa.header.advertising_router;
        if adv == self_router_id {
            continue;
        }
        let Some(&router_cost) = dist.get(&VertexV2::Router(adv)) else {
            continue;
        };
        let Some(hops) = first_hops.get(&VertexV2::Router(adv)) else {
            continue;
        };
        if let LsaBodyV2::AsExternal(ext) = &lsa.body
            && let Some(net) = ipv4_net_from_mask(lsa.header.link_state_id, ext.network_mask)
            && !local_prefixes.contains(&net)
        {
            let total = if ext.external_type2 {
                ext.metric
            } else {
                router_cost.saturating_add(ext.metric)
            };
            insert_route(&mut routes, IpNet::V4(net), total, hops);
        }
    }

    finalize_routes(routes)
}

fn has_back_link_v2(
    src_router: Ipv4Addr,
    target: VertexV2,
    router_lsas: &BTreeMap<Ipv4Addr, &LsaV2>,
    network_lsas: &BTreeMap<Ipv4Addr, &LsaV2>,
) -> bool {
    match target {
        VertexV2::Router(nbr_rid) => router_lsas.get(&nbr_rid).is_some_and(|lsa| {
            matches!(&lsa.body, LsaBodyV2::Router(r) if r.links.iter().any(|l| {
                l.link_type == RouterLinkType::PointToPoint && l.link_id == src_router
            }))
        }),
        VertexV2::Network(dr_ip) => network_lsas.get(&dr_ip).is_some_and(|lsa| {
            matches!(&lsa.body, LsaBodyV2::Network(n) if n.attached_routers.contains(&src_router))
        }),
    }
}

fn has_back_link_v2_from_net(
    dr_ip: Ipv4Addr,
    attached_router: Ipv4Addr,
    router_lsas: &BTreeMap<Ipv4Addr, &LsaV2>,
) -> bool {
    router_lsas.get(&attached_router).is_some_and(|lsa| {
        matches!(&lsa.body, LsaBodyV2::Router(r) if r.links.iter().any(|l| {
            l.link_type == RouterLinkType::Transit && l.link_id == dr_ip
        }))
    })
}

fn resolve_root_hop_v2(
    link_id: Ipv4Addr,
    link_data: Ipv4Addr,
    interfaces: &[InterfaceConfig],
    peer_ips: &BTreeMap<(String, Ipv4Addr), Ipv4Addr>,
) -> BTreeSet<Nexthop> {
    let mut hops = BTreeSet::new();
    for iface in interfaces {
        if !iface.up {
            continue;
        }
        if iface.ipv4.is_some_and(|net| net.addr() == link_data) {
            let gw = peer_ips
                .get(&(iface.name.clone(), link_id))
                .copied()
                .map(IpAddr::V4);
            hops.insert(Nexthop {
                interface: iface.name.clone(),
                gateway: gw,
            });
        }
    }
    hops
}

/// Compute the OSPFv3 IPv6 RIB from the current OSPFv3 LSDB using Dijkstra with ECMP.
#[must_use]
pub fn compute_spf_v3(
    self_router_id: Ipv4Addr,
    lsdb: &BTreeMap<LsaKeyV3, LsaV3>,
    interfaces: &[InterfaceConfig],
    peer_ll: &BTreeMap<(String, Ipv4Addr), Ipv6Addr>,
) -> Vec<RouteEntry> {
    let mut dist: BTreeMap<Ipv4Addr, u32> = BTreeMap::new();
    let mut first_hops: BTreeMap<Ipv4Addr, BTreeSet<Nexthop>> = BTreeMap::new();
    let mut heap: BinaryHeap<Reverse<(u32, Ipv4Addr)>> = BinaryHeap::new();

    let mut router_lsas: BTreeMap<Ipv4Addr, &LsaV3> = BTreeMap::new();
    let mut prefix_lsas: Vec<&LsaV3> = Vec::new();
    for lsa in lsdb.values() {
        if lsa.header.is_max_age() {
            continue;
        }
        match &lsa.body {
            LsaBodyV3::Router(_) => {
                router_lsas.insert(lsa.header.advertising_router, lsa);
            }
            LsaBodyV3::IntraAreaPrefix(_) => prefix_lsas.push(lsa),
            LsaBodyV3::Link(_) | LsaBodyV3::Unknown(_) => {}
        }
    }

    dist.insert(self_router_id, 0);
    heap.push(Reverse((0, self_router_id)));

    while let Some(Reverse((cost, u))) = heap.pop() {
        if dist.get(&u).is_some_and(|&best| cost > best) {
            continue;
        }
        let u_hops = first_hops.get(&u).cloned().unwrap_or_default();
        let Some(lsa) = router_lsas.get(&u) else {
            continue;
        };
        let LsaBodyV3::Router(rlsa) = &lsa.body else {
            continue;
        };
        for link in &rlsa.links {
            if link.link_type != RouterLinkType::PointToPoint {
                continue;
            }
            let nbr = link.neighbor_router_id;
            let back_ok = router_lsas.get(&nbr).is_some_and(|nlsa| {
                matches!(&nlsa.body, LsaBodyV3::Router(nr) if nr.links.iter().any(|nl| {
                    nl.link_type == RouterLinkType::PointToPoint && nl.neighbor_router_id == u
                }))
            });
            if !back_ok {
                continue;
            }
            let next_cost = cost.saturating_add(u32::from(link.metric));
            let hops = if u == self_router_id {
                let mut set = BTreeSet::new();
                for iface in interfaces {
                    if iface.up && iface.if_index == link.interface_id {
                        let gw = peer_ll
                            .get(&(iface.name.clone(), nbr))
                            .copied()
                            .map(IpAddr::V6);
                        set.insert(Nexthop {
                            interface: iface.name.clone(),
                            gateway: gw,
                        });
                    }
                }
                set
            } else {
                u_hops.clone()
            };
            if hops.is_empty() {
                continue;
            }
            relax_vertex(nbr, next_cost, hops, &mut dist, &mut first_hops, &mut heap);
        }
    }

    let local_prefixes: BTreeSet<Ipv6Net> = interfaces
        .iter()
        .filter(|i| i.up)
        .flat_map(|i| i.ipv6_prefixes.iter().map(Ipv6Net::trunc))
        .collect();

    let mut routes: BTreeMap<IpNet, (u32, BTreeSet<Nexthop>)> = BTreeMap::new();
    for lsa in prefix_lsas {
        let LsaBodyV3::IntraAreaPrefix(iap) = &lsa.body else {
            continue;
        };
        if iap.ref_ls_type != LSA_V3_ROUTER || iap.ref_advertising_router == self_router_id {
            continue;
        }
        let Some(&router_cost) = dist.get(&iap.ref_advertising_router) else {
            continue;
        };
        let Some(hops) = first_hops.get(&iap.ref_advertising_router) else {
            continue;
        };
        for p in &iap.prefixes {
            if let Ok(net) = Ipv6Net::new(p.address, p.prefix_len) {
                let trunc = net.trunc();
                if local_prefixes.contains(&trunc) {
                    continue;
                }
                let total = router_cost.saturating_add(u32::from(p.metric));
                insert_route(&mut routes, IpNet::V6(trunc), total, hops);
            }
        }
    }

    finalize_routes(routes)
}

fn relax_vertex<V: Ord + Copy>(
    target: V,
    next_cost: u32,
    hops: BTreeSet<Nexthop>,
    dist: &mut BTreeMap<V, u32>,
    first_hops: &mut BTreeMap<V, BTreeSet<Nexthop>>,
    heap: &mut BinaryHeap<Reverse<(u32, V)>>,
) {
    match dist.get(&target).copied() {
        None => {
            dist.insert(target, next_cost);
            first_hops.insert(target, hops);
            heap.push(Reverse((next_cost, target)));
        }
        Some(best) if next_cost < best => {
            dist.insert(target, next_cost);
            first_hops.insert(target, hops);
            heap.push(Reverse((next_cost, target)));
        }
        Some(best) if next_cost == best => {
            first_hops.entry(target).or_default().extend(hops);
        }
        Some(_) => {}
    }
}

fn insert_route(
    routes: &mut BTreeMap<IpNet, (u32, BTreeSet<Nexthop>)>,
    prefix: IpNet,
    cost: u32,
    hops: &BTreeSet<Nexthop>,
) {
    match routes.get_mut(&prefix) {
        None => {
            routes.insert(prefix, (cost, hops.clone()));
        }
        Some((best, existing)) if cost < *best => {
            *best = cost;
            existing.clone_from(hops);
        }
        Some((best, existing)) if cost == *best => {
            existing.extend(hops.iter().cloned());
        }
        Some(_) => {}
    }
}

fn finalize_routes(routes: BTreeMap<IpNet, (u32, BTreeSet<Nexthop>)>) -> Vec<RouteEntry> {
    routes
        .into_iter()
        .map(|(prefix, (metric, hops))| RouteEntry {
            prefix,
            nexthops: hops.into_iter().collect(),
            metric,
        })
        .collect()
}

fn ipv4_net_from_mask(addr: Ipv4Addr, mask: Ipv4Addr) -> Option<Ipv4Net> {
    let prefix_len = u8::try_from(u32::from(mask).leading_ones()).ok()?;
    Ipv4Net::new(addr, prefix_len).ok().map(|n| n.trunc())
}

/// Compute minimal incremental [`FibUpdate`] operations between two sorted RIBs.
#[must_use]
pub fn diff_rib(old: &[RouteEntry], new: &[RouteEntry]) -> Vec<FibUpdate> {
    let mut updates = Vec::new();
    let mut i = 0;
    let mut j = 0;
    while i < old.len() && j < new.len() {
        match old[i].prefix.cmp(&new[j].prefix) {
            std::cmp::Ordering::Less => {
                updates.push(FibUpdate::Remove(old[i].prefix));
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                updates.push(FibUpdate::Install(new[j].clone()));
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                if old[i] != new[j] {
                    updates.push(FibUpdate::Install(new[j].clone()));
                }
                i += 1;
                j += 1;
            }
        }
    }
    while i < old.len() {
        updates.push(FibUpdate::Remove(old[i].prefix));
        i += 1;
    }
    while j < new.len() {
        updates.push(FibUpdate::Install(new[j].clone()));
        j += 1;
    }
    updates
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spf_delay_transitions_quiet_short_long_quiet() {
        let mut delay = SpfDelay::new(SpfDelayConfig {
            init_delay_ms: 50,
            short_delay_ms: 100,
            long_delay_ms: 500,
            holddown_ms: 1000,
            time_to_learn_ms: 200,
        });
        delay.trigger(0);
        assert!(!delay.poll(49));
        assert!(delay.poll(50));
        // Still within time_to_learn (200ms) -> ShortWait
        delay.trigger(60);
        assert!(!delay.poll(159));
        assert!(delay.poll(160));
        // Past time_to_learn -> LongWait
        assert!(!delay.poll(210));
        delay.trigger(220);
        assert!(!delay.poll(719));
        assert!(delay.poll(720));
        // Holddown expires at 220 + 1000 = 1220 -> Quiet
        assert!(!delay.poll(1250));
        delay.trigger(1300);
        assert!(delay.poll(1350));
    }

    #[test]
    fn diff_rib_emits_only_changes() {
        let p1 = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 0, 1, 0), 24).unwrap_or_default());
        let p2 = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 0, 2, 0), 24).unwrap_or_default());
        let p3 = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 0, 3, 0), 24).unwrap_or_default());
        let nh = vec![Nexthop {
            interface: "eth0".to_string(),
            gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        }];
        let old = vec![
            RouteEntry {
                prefix: p1,
                nexthops: nh.clone(),
                metric: 10,
            },
            RouteEntry {
                prefix: p2,
                nexthops: nh.clone(),
                metric: 10,
            },
        ];
        let new = vec![
            RouteEntry {
                prefix: p2,
                nexthops: nh.clone(),
                metric: 20,
            },
            RouteEntry {
                prefix: p3,
                nexthops: nh,
                metric: 30,
            },
        ];
        let diff = diff_rib(&old, &new);
        assert_eq!(diff.len(), 3);
        assert_eq!(diff[0], FibUpdate::Remove(p1));
        assert_eq!(diff[1], FibUpdate::Install(new[0].clone()));
        assert_eq!(diff[2], FibUpdate::Install(new[1].clone()));
    }

    #[test]
    fn spf_v2_traverses_transit_network_lsa() {
        use ospf_wire::INITIAL_SEQUENCE_NUMBER;
        use ospf_wire::v2::{NetworkLsaV2, RouterLinkV2, RouterLsaV2};

        let _ = SpfDelayConfig::default();
        let r1 = Ipv4Addr::new(10, 0, 0, 1);
        let r2 = Ipv4Addr::new(10, 0, 0, 2);
        let dr_ip = Ipv4Addr::new(10, 1, 1, 2);
        let mut lsdb = BTreeMap::new();
        let lsa_r1 = LsaV2::new(
            0,
            0x02,
            r1,
            r1,
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::Router(RouterLsaV2 {
                flags: 0,
                links: vec![RouterLinkV2 {
                    link_id: dr_ip,
                    link_data: Ipv4Addr::new(10, 1, 1, 1),
                    link_type: RouterLinkType::Transit,
                    metric: 10,
                }],
            }),
        );
        let lsa_r2 = LsaV2::new(
            0,
            0x02,
            r2,
            r2,
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::Router(RouterLsaV2 {
                flags: 0,
                links: vec![
                    RouterLinkV2 {
                        link_id: dr_ip,
                        link_data: dr_ip,
                        link_type: RouterLinkType::Transit,
                        metric: 10,
                    },
                    RouterLinkV2 {
                        link_id: Ipv4Addr::new(10, 2, 0, 0),
                        link_data: Ipv4Addr::new(255, 255, 255, 0),
                        link_type: RouterLinkType::Stub,
                        metric: 5,
                    },
                ],
            }),
        );
        let lsa_net = LsaV2::new(
            0,
            0x02,
            dr_ip,
            r2,
            INITIAL_SEQUENCE_NUMBER,
            LsaBodyV2::Network(NetworkLsaV2 {
                network_mask: Ipv4Addr::new(255, 255, 255, 0),
                attached_routers: vec![r1, r2],
            }),
        );
        lsdb.insert(lsa_r1.header.key(), lsa_r1);
        lsdb.insert(lsa_r2.header.key(), lsa_r2);
        lsdb.insert(lsa_net.header.key(), lsa_net);

        let ifaces = vec![InterfaceConfig {
            name: "eth0".to_string(),
            if_index: 2,
            ipv4: Ipv4Net::new(Ipv4Addr::new(10, 1, 1, 1), 24).ok(),
            ipv6_link_local: None,
            ipv6_prefixes: vec![],
            area: Ipv4Addr::UNSPECIFIED,
            cost: 10,
            hello_interval: 2,
            dead_interval: 6,
            priority: 1,
            mtu: 1500,
            network_type: crate::NetworkType::Broadcast,
            passive: false,
            up: true,
        }];
        let mut peer_ips = BTreeMap::new();
        peer_ips.insert(("eth0".to_string(), dr_ip), dr_ip);
        let routes = compute_spf_v2(r1, &lsdb, &ifaces, &peer_ips);
        let target = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 2, 0, 0), 24).unwrap_or_default());
        assert!(routes.iter().any(|r| r.prefix == target && r.metric == 15));
    }
}
