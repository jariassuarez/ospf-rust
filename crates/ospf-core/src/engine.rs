//! Sans-I/O OSPFv2 and OSPFv3 protocol state machine.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ospf_wire::v2::{
    AsExternalLsaV2, DbdFlags, DbdV2, HelloV2, LsaBodyV2, LsaHeaderV2, LsaKeyV2, LsaV2, LsrEntry,
    OspfV2Body, OspfV2Header, OspfV2Packet, RouterLinkType, RouterLinkV2, RouterLsaV2,
};
use ospf_wire::v3::{
    DbdV3, HelloV3, IntraAreaPrefixLsaV3, LSA_V3_ROUTER, LinkLsaV3, LsaBodyV3, LsaHeaderV3,
    LsaKeyV3, LsaV3, LsrEntryV3, OspfV3Body, OspfV3Header, OspfV3Packet, OspfV3Prefix,
    RouterLinkV3, RouterLsaV3,
};
use ospf_wire::{ALL_SPF_ROUTERS_V4, ALL_SPF_ROUTERS_V6, INITIAL_SEQUENCE_NUMBER, MAX_AGE};

use crate::spf::{SpfDelay, compute_spf_v2, compute_spf_v3, diff_rib};
use crate::types::{
    EngineConfig, EngineSnapshot, FibUpdate, InterfaceConfig, LsdbEntrySnapshot, NeighborSnapshot,
    NeighborState, RouteEntry,
};

/// Input event fed into [`OspfEngine::handle_event`].
#[derive(Debug, Clone)]
pub enum OspfEvent {
    /// Periodic clock tick (monotonic milliseconds).
    Tick {
        /// Current monotonic timestamp in milliseconds.
        now_ms: u64,
    },
    /// Inbound OSPFv2 packet received on `iface`.
    PacketV2 {
        /// Receiving interface name.
        iface: String,
        /// Source IPv4 address.
        src: Ipv4Addr,
        /// Destination IPv4 address.
        dst: Ipv4Addr,
        /// Raw OSPFv2 payload bytes (IP header stripped).
        bytes: Vec<u8>,
        /// Current monotonic timestamp in milliseconds.
        now_ms: u64,
    },
    /// Inbound OSPFv3 packet received on `iface`.
    PacketV3 {
        /// Receiving interface name.
        iface: String,
        /// Source link-local IPv6 address.
        src: Ipv6Addr,
        /// Destination IPv6 address.
        dst: Ipv6Addr,
        /// Raw OSPFv3 payload bytes.
        bytes: Vec<u8>,
        /// Current monotonic timestamp in milliseconds.
        now_ms: u64,
    },
    /// Kernel carrier/admin link state transition.
    LinkStateChanged {
        /// Interface name.
        iface: String,
        /// New link state (`true` = up, `false` = down).
        up: bool,
        /// Current monotonic timestamp in milliseconds.
        now_ms: u64,
    },
    /// Live configuration reload.
    ConfigUpdated {
        /// New engine configuration.
        config: EngineConfig,
        /// Current monotonic timestamp in milliseconds.
        now_ms: u64,
    },
}

/// Output side-effect emitted by [`OspfEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OspfAction {
    /// Transmit an OSPFv2 packet on `iface` to `dst`.
    SendV2 {
        /// Outgoing interface name.
        iface: String,
        /// Destination IPv4 address (multicast or neighbor unicast).
        dst: Ipv4Addr,
        /// Encoded OSPFv2 packet bytes.
        bytes: Vec<u8>,
    },
    /// Transmit an OSPFv3 packet on `iface` to `dst`.
    SendV3 {
        /// Outgoing interface name.
        iface: String,
        /// Source link-local IPv6 address.
        src: Ipv6Addr,
        /// Destination IPv6 address.
        dst: Ipv6Addr,
        /// Encoded OSPFv3 packet bytes.
        bytes: Vec<u8>,
    },
    /// Apply incremental route updates to the kernel FIB.
    Fib(Vec<FibUpdate>),
}

#[derive(Debug, Clone)]
struct NeighborV2 {
    router_id: Ipv4Addr,
    src_ip: Ipv4Addr,
    state: NeighborState,
    dead_at_ms: u64,
    is_master: bool,
    dd_seq: u32,
    dbd_sent: bool,
    requested: BTreeSet<LsaKeyV2>,
}

#[derive(Debug, Clone)]
struct NeighborV3 {
    router_id: Ipv4Addr,
    src_ip: Ipv6Addr,
    peer_if_id: u32,
    state: NeighborState,
    dead_at_ms: u64,
    is_master: bool,
    dd_seq: u32,
    dbd_sent: bool,
    requested: BTreeSet<LsaKeyV3>,
}

/// Sans-I/O OSPFv2 + OSPFv3 protocol engine.
#[derive(Debug)]
pub struct OspfEngine {
    config: EngineConfig,
    /// Active OSPFv2 neighbors keyed by `(iface_name, neighbor_router_id)`.
    neighbors_v2: BTreeMap<(String, Ipv4Addr), NeighborV2>,
    /// Active OSPFv3 neighbors keyed by `(iface_name, neighbor_router_id)`.
    neighbors_v3: BTreeMap<(String, Ipv4Addr), NeighborV3>,
    /// OSPFv2 Link State Database.
    lsdb_v2: BTreeMap<LsaKeyV2, LsaV2>,
    /// OSPFv3 Link State Database.
    lsdb_v3: BTreeMap<LsaKeyV3, LsaV3>,
    /// Next Hello transmission timestamp per interface (ms).
    next_hello_ms: BTreeMap<String, u64>,
    /// Last LSDB aging timestamp (ms).
    last_age_ms: u64,
    /// Local sequence number counter for self-originated LSAs.
    self_seq: i32,
    /// RFC 8405 SPF delay scheduler.
    spf_delay: SpfDelay,
    /// Currently installed sorted RIB (IPv4 + IPv6).
    installed_rib: Vec<RouteEntry>,
}

impl OspfEngine {
    /// Construct a new [`OspfEngine`] from an initial [`EngineConfig`].
    #[must_use]
    pub fn new(config: EngineConfig) -> Self {
        let spf_delay = SpfDelay::new(config.spf_delay);
        let mut engine = Self {
            config,
            neighbors_v2: BTreeMap::new(),
            neighbors_v3: BTreeMap::new(),
            lsdb_v2: BTreeMap::new(),
            lsdb_v3: BTreeMap::new(),
            next_hello_ms: BTreeMap::new(),
            last_age_ms: 0,
            self_seq: INITIAL_SEQUENCE_NUMBER,
            spf_delay,
            installed_rib: Vec::new(),
        };
        let _ = engine.originate_self_lsas_v2();
        if engine.config.ipv6_enabled {
            let _ = engine.originate_self_lsas_v3();
        }
        engine
    }

    /// Return the current configuration.
    #[must_use]
    pub const fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// Return the currently installed routes.
    #[must_use]
    pub fn routes(&self) -> &[RouteEntry] {
        &self.installed_rib
    }

    /// Produce a serializable status snapshot for `ospf-rpc` / `ospfctl`.
    #[must_use]
    pub fn snapshot(&self, now_ms: u64) -> EngineSnapshot {
        let mut neighbors = Vec::new();
        for ((iface, _), n) in &self.neighbors_v2 {
            neighbors.push(NeighborSnapshot {
                family: "ipv4".to_string(),
                interface: iface.clone(),
                router_id: n.router_id,
                address: IpAddr::V4(n.src_ip),
                state: n.state,
                dead_remaining_ms: n.dead_at_ms.saturating_sub(now_ms),
            });
        }
        for ((iface, _), n) in &self.neighbors_v3 {
            neighbors.push(NeighborSnapshot {
                family: "ipv6".to_string(),
                interface: iface.clone(),
                router_id: n.router_id,
                address: IpAddr::V6(n.src_ip),
                state: n.state,
                dead_remaining_ms: n.dead_at_ms.saturating_sub(now_ms),
            });
        }
        let mut lsdb = Vec::new();
        for lsa in self.lsdb_v2.values() {
            lsdb.push(LsdbEntrySnapshot {
                family: "ipv4".to_string(),
                ls_type: u16::from(lsa.header.ls_type),
                link_state_id: lsa.header.link_state_id.to_string(),
                advertising_router: lsa.header.advertising_router,
                sequence_number: lsa.header.ls_sequence_number,
                age: lsa.header.ls_age,
                checksum: lsa.header.ls_checksum,
            });
        }
        for lsa in self.lsdb_v3.values() {
            lsdb.push(LsdbEntrySnapshot {
                family: "ipv6".to_string(),
                ls_type: lsa.header.ls_type,
                link_state_id: format!("0x{:08x}", lsa.header.link_state_id),
                advertising_router: lsa.header.advertising_router,
                sequence_number: lsa.header.ls_sequence_number,
                age: lsa.header.ls_age,
                checksum: lsa.header.ls_checksum,
            });
        }
        EngineSnapshot {
            router_id: self.config.router_id,
            neighbors,
            lsdb,
            routes: self.installed_rib.clone(),
        }
    }

    /// Withdraw all routes currently installed by this engine (used on graceful shutdown).
    pub fn withdraw_all_routes(&mut self) -> Vec<FibUpdate> {
        let updates = self
            .installed_rib
            .iter()
            .map(|r| FibUpdate::Remove(r.prefix))
            .collect();
        self.installed_rib.clear();
        updates
    }

    /// Process one [`OspfEvent`] and return all resulting [`OspfAction`]s.
    pub fn handle_event(&mut self, event: OspfEvent) -> Vec<OspfAction> {
        let mut actions = Vec::new();
        match event {
            OspfEvent::Tick { now_ms } => self.on_tick(now_ms, &mut actions),
            OspfEvent::PacketV2 {
                iface,
                src,
                dst: _,
                bytes,
                now_ms,
            } => self.on_packet_v2(&iface, src, &bytes, now_ms, &mut actions),
            OspfEvent::PacketV3 {
                iface,
                src,
                dst,
                bytes,
                now_ms,
            } => self.on_packet_v3(&iface, src, dst, &bytes, now_ms, &mut actions),
            OspfEvent::LinkStateChanged { iface, up, now_ms } => {
                self.on_link_state(&iface, up, now_ms, &mut actions);
            }
            OspfEvent::ConfigUpdated { config, now_ms } => {
                self.on_config_updated(config, now_ms, &mut actions);
            }
        }
        actions
    }

    fn iface(&self, name: &str) -> Option<&InterfaceConfig> {
        self.config.interfaces.iter().find(|i| i.name == name)
    }

    fn on_tick(&mut self, now_ms: u64, actions: &mut Vec<OspfAction>) {
        // 1. Send periodic Hellos on active, non-passive interfaces.
        let ifaces: Vec<InterfaceConfig> = self.config.interfaces.clone();
        for iface in &ifaces {
            if !iface.up || iface.passive {
                continue;
            }
            let due = self.next_hello_ms.get(&iface.name).copied().unwrap_or(0);
            if now_ms >= due {
                self.emit_hello_v2(iface, actions);
                if self.config.ipv6_enabled {
                    self.emit_hello_v3(iface, actions);
                }
                let interval_ms = u64::from(iface.hello_interval).max(1) * 1000;
                self.next_hello_ms
                    .insert(iface.name.clone(), now_ms.saturating_add(interval_ms));
            }
        }

        // 2. Expire dead neighbors.
        let expired_v2: Vec<(String, Ipv4Addr)> = self
            .neighbors_v2
            .iter()
            .filter(|(_, n)| now_ms >= n.dead_at_ms)
            .map(|(k, _)| k.clone())
            .collect();
        let mut topology_changed_v2 = false;
        for key in expired_v2 {
            if let Some(n) = self.neighbors_v2.remove(&key)
                && n.state == NeighborState::Full
            {
                topology_changed_v2 = true;
            }
        }

        let expired_v3: Vec<(String, Ipv4Addr)> = self
            .neighbors_v3
            .iter()
            .filter(|(_, n)| now_ms >= n.dead_at_ms)
            .map(|(k, _)| k.clone())
            .collect();
        let mut topology_changed_v3 = false;
        for key in expired_v3 {
            if let Some(n) = self.neighbors_v3.remove(&key)
                && n.state == NeighborState::Full
            {
                topology_changed_v3 = true;
            }
        }

        // 3. Age LSDB entries once per second.
        if now_ms >= self.last_age_ms.saturating_add(1000) {
            let elapsed_secs =
                u16::try_from((now_ms - self.last_age_ms) / 1000).unwrap_or(u16::MAX);
            self.last_age_ms = now_ms;
            let mut aged_out_v2 = false;
            self.lsdb_v2.retain(|_, lsa| {
                lsa.header.ls_age = lsa.header.ls_age.saturating_add(elapsed_secs).min(MAX_AGE);
                if lsa.header.is_max_age() && lsa.header.advertising_router != self.config.router_id
                {
                    aged_out_v2 = true;
                    return false;
                }
                true
            });
            let mut aged_out_v3 = false;
            self.lsdb_v3.retain(|_, lsa| {
                lsa.header.ls_age = lsa.header.ls_age.saturating_add(elapsed_secs).min(MAX_AGE);
                if lsa.header.is_max_age() && lsa.header.advertising_router != self.config.router_id
                {
                    aged_out_v3 = true;
                    return false;
                }
                true
            });
            if aged_out_v2 || aged_out_v3 {
                self.spf_delay.trigger(now_ms);
            }
        }

        if topology_changed_v2 {
            let lsas = self.originate_self_lsas_v2();
            self.flood_v2(&lsas, None, actions);
            self.spf_delay.trigger(now_ms);
        }
        if topology_changed_v3 && self.config.ipv6_enabled {
            let lsas = self.originate_self_lsas_v3();
            self.flood_v3(&lsas, None, actions);
            self.spf_delay.trigger(now_ms);
        }

        // 4. Poll RFC 8405 SPF scheduler.
        if self.spf_delay.poll(now_ms) {
            self.run_spf(actions);
        }
    }

    fn on_link_state(
        &mut self,
        iface_name: &str,
        up: bool,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        let mut changed = false;
        if let Some(iface) = self
            .config
            .interfaces
            .iter_mut()
            .find(|i| i.name == iface_name)
            && iface.up != up
        {
            iface.up = up;
            changed = true;
        }
        if !changed {
            return;
        }
        if up {
            self.next_hello_ms.insert(iface_name.to_string(), now_ms);
        } else {
            self.neighbors_v2.retain(|(i, _), _| i != iface_name);
            self.neighbors_v3.retain(|(i, _), _| i != iface_name);
        }
        let v2 = self.originate_self_lsas_v2();
        self.flood_v2(&v2, None, actions);
        if self.config.ipv6_enabled {
            let v3 = self.originate_self_lsas_v3();
            self.flood_v3(&v3, None, actions);
        }
        self.spf_delay.trigger(now_ms);
    }

    fn on_config_updated(
        &mut self,
        new_config: EngineConfig,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        let valid_ifaces: BTreeSet<String> = new_config
            .interfaces
            .iter()
            .filter(|i| i.up && !i.passive)
            .map(|i| i.name.clone())
            .collect();
        self.neighbors_v2
            .retain(|(iface, _), _| valid_ifaces.contains(iface));
        self.neighbors_v3
            .retain(|(iface, _), _| valid_ifaces.contains(iface));
        self.spf_delay.update_config(new_config.spf_delay);
        self.config = new_config;

        let v2 = self.originate_self_lsas_v2();
        self.flood_v2(&v2, None, actions);
        if self.config.ipv6_enabled {
            let v3 = self.originate_self_lsas_v3();
            self.flood_v3(&v3, None, actions);
        }
        self.spf_delay.trigger(now_ms);
    }

    // -------------------------------------------------------------------------
    // OSPFv2 Packet Handling
    // -------------------------------------------------------------------------

    fn emit_hello_v2(&self, iface: &InterfaceConfig, actions: &mut Vec<OspfAction>) {
        let Some(ipv4) = iface.ipv4 else {
            return;
        };
        let neighbors: Vec<Ipv4Addr> = self
            .neighbors_v2
            .iter()
            .filter(|((name, _), _)| name == &iface.name)
            .map(|((_, rid), _)| *rid)
            .collect();
        let pkt = OspfV2Packet {
            header: OspfV2Header {
                router_id: self.config.router_id,
                area_id: iface.area,
                au_type: 0,
                authentication: [0; 8],
            },
            body: OspfV2Body::Hello(HelloV2 {
                network_mask: ipv4.netmask(),
                hello_interval: iface.hello_interval,
                options: 0x02, // E-bit
                router_priority: iface.priority,
                dead_interval: iface.dead_interval,
                designated_router: Ipv4Addr::UNSPECIFIED,
                backup_designated_router: Ipv4Addr::UNSPECIFIED,
                neighbors,
            }),
        };
        actions.push(OspfAction::SendV2 {
            iface: iface.name.clone(),
            dst: ALL_SPF_ROUTERS_V4,
            bytes: pkt.encode(),
        });
    }

    fn on_packet_v2(
        &mut self,
        iface_name: &str,
        src: Ipv4Addr,
        bytes: &[u8],
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        let Some(iface) = self.iface(iface_name).cloned() else {
            return;
        };
        if !iface.up || iface.passive {
            return;
        }
        let Ok(pkt) = OspfV2Packet::decode(bytes) else {
            return;
        };
        let peer_rid = pkt.header.router_id;
        if peer_rid == self.config.router_id || pkt.header.area_id != iface.area {
            return;
        }
        match pkt.body {
            OspfV2Body::Hello(hello) => {
                self.handle_hello_v2(&iface, peer_rid, src, &hello, now_ms, actions);
            }
            OspfV2Body::Dbd(dbd) => {
                self.handle_dbd_v2(&iface, peer_rid, src, &dbd, now_ms, actions);
            }
            OspfV2Body::Lsr(entries) => {
                self.handle_lsr_v2(&iface, src, &entries, actions);
            }
            OspfV2Body::Lsu(lsas) => {
                self.handle_lsu_v2(&iface, peer_rid, src, lsas, now_ms, actions);
            }
            OspfV2Body::LsAck(_) => {}
        }
    }

    fn handle_hello_v2(
        &mut self,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv4Addr,
        hello: &HelloV2,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        if hello.hello_interval != iface.hello_interval
            || hello.dead_interval != iface.dead_interval
        {
            return;
        }
        let dead_at = now_ms.saturating_add(u64::from(iface.dead_interval) * 1000);
        let key = (iface.name.clone(), peer_rid);
        let two_way = hello.neighbors.contains(&self.config.router_id);
        let entry = self
            .neighbors_v2
            .entry(key.clone())
            .or_insert_with(|| NeighborV2 {
                router_id: peer_rid,
                src_ip: src,
                state: NeighborState::Init,
                dead_at_ms: dead_at,
                is_master: self.config.router_id > peer_rid,
                dd_seq: 1,
                dbd_sent: false,
                requested: BTreeSet::new(),
            });
        entry.src_ip = src;
        entry.dead_at_ms = dead_at;

        if two_way && entry.state < NeighborState::ExStart {
            entry.state = NeighborState::ExStart;
            entry.is_master = self.config.router_id > peer_rid;
            let dd_seq = entry.dd_seq;
            // Send initial DBD with I|M|MS bits set.
            let dbd = OspfV2Packet {
                header: self.v2_header(iface.area),
                body: OspfV2Body::Dbd(DbdV2 {
                    interface_mtu: iface.mtu,
                    options: 0x02,
                    flags: DbdFlags {
                        init: true,
                        more: true,
                        master: true,
                    },
                    dd_seq_number: dd_seq,
                    lsa_headers: Vec::new(),
                }),
            };
            actions.push(OspfAction::SendV2 {
                iface: iface.name.clone(),
                dst: src,
                bytes: dbd.encode(),
            });
        } else if !two_way {
            // Immediately reply with Hello listing peer_rid to speed up 2-Way formation.
            self.emit_hello_v2(iface, actions);
        }
    }

    fn handle_dbd_v2(
        &mut self,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv4Addr,
        dbd: &DbdV2,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        let key = (iface.name.clone(), peer_rid);
        let Some(nbr) = self.neighbors_v2.get_mut(&key) else {
            return;
        };

        // Record any LSAs advertised by the peer that are missing or newer than our LSDB.
        for hdr in &dbd.lsa_headers {
            let lsa_key = hdr.key();
            let need = match self.lsdb_v2.get(&lsa_key) {
                None => true,
                Some(existing) => hdr.cmp_freshness(&existing.header) == Ordering::Greater,
            };
            if need {
                nbr.requested.insert(lsa_key);
            }
        }

        if nbr.state == NeighborState::ExStart {
            nbr.state = NeighborState::Exchange;
            nbr.is_master = self.config.router_id > peer_rid;
            if !nbr.is_master {
                nbr.dd_seq = dbd.dd_seq_number;
            }
        }

        if nbr.state == NeighborState::Exchange && !nbr.dbd_sent {
            nbr.dbd_sent = true;
            let dd_seq = if nbr.is_master {
                nbr.dd_seq = nbr.dd_seq.wrapping_add(1);
                nbr.dd_seq
            } else {
                dbd.dd_seq_number
            };
            let is_master = nbr.is_master;
            let headers: Vec<LsaHeaderV2> = self.lsdb_v2.values().map(|l| l.header).collect();
            let reply = OspfV2Packet {
                header: self.v2_header(iface.area),
                body: OspfV2Body::Dbd(DbdV2 {
                    interface_mtu: iface.mtu,
                    options: 0x02,
                    flags: DbdFlags {
                        init: false,
                        more: false,
                        master: is_master,
                    },
                    dd_seq_number: dd_seq,
                    lsa_headers: headers,
                }),
            };
            actions.push(OspfAction::SendV2 {
                iface: iface.name.clone(),
                dst: src,
                bytes: reply.encode(),
            });
        }

        // If peer finished sending DBD (`!dbd.flags.init && !dbd.flags.more`), transition to Loading or Full.
        if !dbd.flags.init && !dbd.flags.more {
            let reqs: Vec<LsrEntry> = self
                .neighbors_v2
                .get(&key)
                .map(|n| {
                    n.requested
                        .iter()
                        .map(|k| LsrEntry {
                            ls_type: u32::from(k.ls_type),
                            link_state_id: k.link_state_id,
                            advertising_router: k.advertising_router,
                        })
                        .collect()
                })
                .unwrap_or_default();

            if reqs.is_empty() {
                self.promote_neighbor_v2_full(&key, now_ms, actions);
            } else {
                if let Some(n) = self.neighbors_v2.get_mut(&key) {
                    n.state = NeighborState::Loading;
                }
                let lsr = OspfV2Packet {
                    header: self.v2_header(iface.area),
                    body: OspfV2Body::Lsr(reqs),
                };
                actions.push(OspfAction::SendV2 {
                    iface: iface.name.clone(),
                    dst: src,
                    bytes: lsr.encode(),
                });
            }
        }
    }

    fn handle_lsr_v2(
        &self,
        iface: &InterfaceConfig,
        src: Ipv4Addr,
        entries: &[LsrEntry],
        actions: &mut Vec<OspfAction>,
    ) {
        let mut lsas = Vec::new();
        for e in entries {
            let Ok(ls_type) = u8::try_from(e.ls_type) else {
                continue;
            };
            let key = LsaKeyV2 {
                ls_type,
                link_state_id: e.link_state_id,
                advertising_router: e.advertising_router,
            };
            if let Some(lsa) = self.lsdb_v2.get(&key) {
                lsas.push(lsa.clone());
            }
        }
        if !lsas.is_empty() {
            let lsu = OspfV2Packet {
                header: self.v2_header(iface.area),
                body: OspfV2Body::Lsu(lsas),
            };
            actions.push(OspfAction::SendV2 {
                iface: iface.name.clone(),
                dst: src,
                bytes: lsu.encode(),
            });
        }
    }

    fn handle_lsu_v2(
        &mut self,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv4Addr,
        lsas: Vec<LsaV2>,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        let mut acks = Vec::new();
        let mut to_flood = Vec::new();
        let mut changed = false;

        for lsa in lsas {
            acks.push(lsa.header);
            let key = lsa.header.key();
            let is_newer = match self.lsdb_v2.get(&key) {
                None => true,
                Some(existing) => lsa.header.cmp_freshness(&existing.header) == Ordering::Greater,
            };
            if is_newer {
                self.lsdb_v2.insert(key, lsa.clone());
                to_flood.push(lsa);
                changed = true;
            }
            if let Some(nbr) = self.neighbors_v2.get_mut(&(iface.name.clone(), peer_rid)) {
                nbr.requested.remove(&key);
            }
        }

        if !acks.is_empty() {
            let ack_pkt = OspfV2Packet {
                header: self.v2_header(iface.area),
                body: OspfV2Body::LsAck(acks),
            };
            actions.push(OspfAction::SendV2 {
                iface: iface.name.clone(),
                dst: src,
                bytes: ack_pkt.encode(),
            });
        }

        if !to_flood.is_empty() {
            self.flood_v2(&to_flood, Some((&iface.name, peer_rid)), actions);
        }

        let nbr_key = (iface.name.clone(), peer_rid);
        let loading_done = self
            .neighbors_v2
            .get(&nbr_key)
            .is_some_and(|n| n.state == NeighborState::Loading && n.requested.is_empty());
        if loading_done {
            self.promote_neighbor_v2_full(&nbr_key, now_ms, actions);
        } else if changed {
            self.spf_delay.trigger(now_ms);
        }
    }

    fn promote_neighbor_v2_full(
        &mut self,
        key: &(String, Ipv4Addr),
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        let became_full = if let Some(n) = self.neighbors_v2.get_mut(key)
            && n.state != NeighborState::Full
        {
            n.state = NeighborState::Full;
            true
        } else {
            false
        };
        if became_full {
            let lsas = self.originate_self_lsas_v2();
            self.flood_v2(&lsas, None, actions);
            self.spf_delay.trigger(now_ms);
        }
    }

    fn originate_self_lsas_v2(&mut self) -> Vec<LsaV2> {
        self.self_seq = LsaV2::next_seq(self.self_seq);
        let seq = self.self_seq;
        let mut links = Vec::new();
        for iface in &self.config.interfaces {
            if !iface.up {
                continue;
            }
            let Some(ipv4) = iface.ipv4 else {
                continue;
            };
            // Point-to-point links to Full neighbors on this interface.
            for ((name, rid), nbr) in &self.neighbors_v2 {
                if name == &iface.name && nbr.state == NeighborState::Full {
                    links.push(RouterLinkV2 {
                        link_id: *rid,
                        link_data: ipv4.addr(),
                        link_type: RouterLinkType::PointToPoint,
                        metric: iface.cost,
                    });
                }
            }
            // Stub link for the interface subnet (including passive loopback).
            links.push(RouterLinkV2 {
                link_id: ipv4.network(),
                link_data: ipv4.netmask(),
                link_type: RouterLinkType::Stub,
                metric: if iface.passive { 0 } else { iface.cost },
            });
        }
        let router_lsa = LsaV2::new(
            0,
            0x02,
            self.config.router_id,
            self.config.router_id,
            seq,
            LsaBodyV2::Router(RouterLsaV2 {
                flags: if self.config.redistribute_connected {
                    0x02 // E-bit (ASBR)
                } else {
                    0
                },
                links,
            }),
        );
        self.lsdb_v2
            .insert(router_lsa.header.key(), router_lsa.clone());
        let mut generated = vec![router_lsa];

        if self.config.redistribute_connected {
            for net in &self.config.connected_v4 {
                let ext = LsaV2::new(
                    0,
                    0x02,
                    net.network(),
                    self.config.router_id,
                    seq,
                    LsaBodyV2::AsExternal(AsExternalLsaV2 {
                        network_mask: net.netmask(),
                        external_type2: true,
                        metric: 20,
                        forwarding_address: Ipv4Addr::UNSPECIFIED,
                        external_route_tag: 0,
                    }),
                );
                self.lsdb_v2.insert(ext.header.key(), ext.clone());
                generated.push(ext);
            }
        }
        generated
    }

    fn flood_v2(
        &self,
        lsas: &[LsaV2],
        exclude: Option<(&str, Ipv4Addr)>,
        actions: &mut Vec<OspfAction>,
    ) {
        if lsas.is_empty() {
            return;
        }
        for ((iface_name, rid), nbr) in &self.neighbors_v2 {
            if nbr.state < NeighborState::Exchange {
                continue;
            }
            if exclude.is_some_and(|(ex_if, ex_rid)| ex_if == iface_name && ex_rid == *rid) {
                continue;
            }
            let Some(iface) = self.iface(iface_name) else {
                continue;
            };
            let pkt = OspfV2Packet {
                header: self.v2_header(iface.area),
                body: OspfV2Body::Lsu(lsas.to_vec()),
            };
            actions.push(OspfAction::SendV2 {
                iface: iface_name.clone(),
                dst: nbr.src_ip,
                bytes: pkt.encode(),
            });
        }
    }

    const fn v2_header(&self, area: Ipv4Addr) -> OspfV2Header {
        OspfV2Header {
            router_id: self.config.router_id,
            area_id: area,
            au_type: 0,
            authentication: [0; 8],
        }
    }

    // -------------------------------------------------------------------------
    // OSPFv3 Packet Handling
    // -------------------------------------------------------------------------

    fn emit_hello_v3(&self, iface: &InterfaceConfig, actions: &mut Vec<OspfAction>) {
        let Some(src) = iface.ipv6_link_local else {
            return;
        };
        let neighbors: Vec<Ipv4Addr> = self
            .neighbors_v3
            .iter()
            .filter(|((name, _), _)| name == &iface.name)
            .map(|((_, rid), _)| *rid)
            .collect();
        let pkt = OspfV3Packet {
            header: self.v3_header(iface.area),
            body: OspfV3Body::Hello(HelloV3 {
                interface_id: iface.if_index,
                router_priority: iface.priority,
                options: 0x0000_0013, // V6 | E | R
                hello_interval: iface.hello_interval,
                dead_interval: u16::try_from(iface.dead_interval).unwrap_or(u16::MAX),
                designated_router: Ipv4Addr::UNSPECIFIED,
                backup_designated_router: Ipv4Addr::UNSPECIFIED,
                neighbors,
            }),
        };
        actions.push(OspfAction::SendV3 {
            iface: iface.name.clone(),
            src,
            dst: ALL_SPF_ROUTERS_V6,
            bytes: pkt.encode(src, ALL_SPF_ROUTERS_V6),
        });
    }

    fn on_packet_v3(
        &mut self,
        iface_name: &str,
        src: Ipv6Addr,
        dst: Ipv6Addr,
        bytes: &[u8],
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        if !self.config.ipv6_enabled {
            return;
        }
        let Some(iface) = self.iface(iface_name).cloned() else {
            return;
        };
        if !iface.up || iface.passive {
            return;
        }
        let Ok(pkt) = OspfV3Packet::decode(bytes, src, dst) else {
            return;
        };
        let peer_rid = pkt.header.router_id;
        if peer_rid == self.config.router_id || pkt.header.area_id != iface.area {
            return;
        }
        match pkt.body {
            OspfV3Body::Hello(h) => {
                self.handle_hello_v3(&iface, peer_rid, src, &h, now_ms, actions);
            }
            OspfV3Body::Dbd(d) => self.handle_dbd_v3(&iface, peer_rid, src, &d, now_ms, actions),
            OspfV3Body::Lsr(e) => self.handle_lsr_v3(&iface, src, &e, actions),
            OspfV3Body::Lsu(lsas) => {
                self.handle_lsu_v3(&iface, peer_rid, src, lsas, now_ms, actions);
            }
            OspfV3Body::LsAck(_) => {}
        }
    }

    fn handle_hello_v3(
        &mut self,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv6Addr,
        hello: &HelloV3,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        if hello.hello_interval != iface.hello_interval
            || u32::from(hello.dead_interval) != iface.dead_interval
        {
            return;
        }
        let Some(local_ll) = iface.ipv6_link_local else {
            return;
        };
        let dead_at = now_ms.saturating_add(u64::from(iface.dead_interval) * 1000);
        let key = (iface.name.clone(), peer_rid);
        let two_way = hello.neighbors.contains(&self.config.router_id);
        let entry = self.neighbors_v3.entry(key).or_insert_with(|| NeighborV3 {
            router_id: peer_rid,
            src_ip: src,
            peer_if_id: hello.interface_id,
            state: NeighborState::Init,
            dead_at_ms: dead_at,
            is_master: self.config.router_id > peer_rid,
            dd_seq: 1,
            dbd_sent: false,
            requested: BTreeSet::new(),
        });
        entry.src_ip = src;
        entry.peer_if_id = hello.interface_id;
        entry.dead_at_ms = dead_at;

        if two_way && entry.state < NeighborState::ExStart {
            entry.state = NeighborState::ExStart;
            entry.is_master = self.config.router_id > peer_rid;
            let dd_seq = entry.dd_seq;
            let dbd = OspfV3Packet {
                header: self.v3_header(iface.area),
                body: OspfV3Body::Dbd(DbdV3 {
                    options: 0x13,
                    interface_mtu: iface.mtu,
                    flags: DbdFlags {
                        init: true,
                        more: true,
                        master: true,
                    },
                    dd_seq_number: dd_seq,
                    lsa_headers: Vec::new(),
                }),
            };
            actions.push(OspfAction::SendV3 {
                iface: iface.name.clone(),
                src: local_ll,
                dst: src,
                bytes: dbd.encode(local_ll, src),
            });
        } else if !two_way {
            self.emit_hello_v3(iface, actions);
        }
    }

    fn handle_dbd_v3(
        &mut self,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv6Addr,
        dbd: &DbdV3,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        let Some(local_ll) = iface.ipv6_link_local else {
            return;
        };
        let key = (iface.name.clone(), peer_rid);
        let Some(nbr) = self.neighbors_v3.get_mut(&key) else {
            return;
        };
        for hdr in &dbd.lsa_headers {
            let lsa_key = hdr.key();
            let need = match self.lsdb_v3.get(&lsa_key) {
                None => true,
                Some(existing) => hdr.cmp_freshness(&existing.header) == Ordering::Greater,
            };
            if need {
                nbr.requested.insert(lsa_key);
            }
        }
        if nbr.state == NeighborState::ExStart {
            nbr.state = NeighborState::Exchange;
            nbr.is_master = self.config.router_id > peer_rid;
            if !nbr.is_master {
                nbr.dd_seq = dbd.dd_seq_number;
            }
        }
        if nbr.state == NeighborState::Exchange && !nbr.dbd_sent {
            nbr.dbd_sent = true;
            let dd_seq = if nbr.is_master {
                nbr.dd_seq = nbr.dd_seq.wrapping_add(1);
                nbr.dd_seq
            } else {
                dbd.dd_seq_number
            };
            let is_master = nbr.is_master;
            let headers: Vec<LsaHeaderV3> = self.lsdb_v3.values().map(|l| l.header).collect();
            let reply = OspfV3Packet {
                header: self.v3_header(iface.area),
                body: OspfV3Body::Dbd(DbdV3 {
                    options: 0x13,
                    interface_mtu: iface.mtu,
                    flags: DbdFlags {
                        init: false,
                        more: false,
                        master: is_master,
                    },
                    dd_seq_number: dd_seq,
                    lsa_headers: headers,
                }),
            };
            actions.push(OspfAction::SendV3 {
                iface: iface.name.clone(),
                src: local_ll,
                dst: src,
                bytes: reply.encode(local_ll, src),
            });
        }
        if !dbd.flags.init && !dbd.flags.more {
            let reqs: Vec<LsrEntryV3> = self
                .neighbors_v3
                .get(&key)
                .map(|n| {
                    n.requested
                        .iter()
                        .map(|k| LsrEntryV3 {
                            ls_type: k.ls_type,
                            link_state_id: k.link_state_id,
                            advertising_router: k.advertising_router,
                        })
                        .collect()
                })
                .unwrap_or_default();
            if reqs.is_empty() {
                self.promote_neighbor_v3_full(&key, now_ms, actions);
            } else {
                if let Some(n) = self.neighbors_v3.get_mut(&key) {
                    n.state = NeighborState::Loading;
                }
                let lsr = OspfV3Packet {
                    header: self.v3_header(iface.area),
                    body: OspfV3Body::Lsr(reqs),
                };
                actions.push(OspfAction::SendV3 {
                    iface: iface.name.clone(),
                    src: local_ll,
                    dst: src,
                    bytes: lsr.encode(local_ll, src),
                });
            }
        }
    }

    fn handle_lsr_v3(
        &self,
        iface: &InterfaceConfig,
        src: Ipv6Addr,
        entries: &[LsrEntryV3],
        actions: &mut Vec<OspfAction>,
    ) {
        let Some(local_ll) = iface.ipv6_link_local else {
            return;
        };
        let mut lsas = Vec::new();
        for e in entries {
            let key = LsaKeyV3 {
                ls_type: e.ls_type,
                link_state_id: e.link_state_id,
                advertising_router: e.advertising_router,
            };
            if let Some(lsa) = self.lsdb_v3.get(&key) {
                lsas.push(lsa.clone());
            }
        }
        if !lsas.is_empty() {
            let lsu = OspfV3Packet {
                header: self.v3_header(iface.area),
                body: OspfV3Body::Lsu(lsas),
            };
            actions.push(OspfAction::SendV3 {
                iface: iface.name.clone(),
                src: local_ll,
                dst: src,
                bytes: lsu.encode(local_ll, src),
            });
        }
    }

    fn handle_lsu_v3(
        &mut self,
        iface: &InterfaceConfig,
        peer_rid: Ipv4Addr,
        src: Ipv6Addr,
        lsas: Vec<LsaV3>,
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        let Some(local_ll) = iface.ipv6_link_local else {
            return;
        };
        let mut acks = Vec::new();
        let mut to_flood = Vec::new();
        let mut changed = false;

        for lsa in lsas {
            acks.push(lsa.header);
            let key = lsa.header.key();
            let is_newer = match self.lsdb_v3.get(&key) {
                None => true,
                Some(existing) => lsa.header.cmp_freshness(&existing.header) == Ordering::Greater,
            };
            if is_newer {
                self.lsdb_v3.insert(key, lsa.clone());
                to_flood.push(lsa);
                changed = true;
            }
            if let Some(nbr) = self.neighbors_v3.get_mut(&(iface.name.clone(), peer_rid)) {
                nbr.requested.remove(&key);
            }
        }
        if !acks.is_empty() {
            let ack = OspfV3Packet {
                header: self.v3_header(iface.area),
                body: OspfV3Body::LsAck(acks),
            };
            actions.push(OspfAction::SendV3 {
                iface: iface.name.clone(),
                src: local_ll,
                dst: src,
                bytes: ack.encode(local_ll, src),
            });
        }
        if !to_flood.is_empty() {
            self.flood_v3(&to_flood, Some((&iface.name, peer_rid)), actions);
        }
        let nbr_key = (iface.name.clone(), peer_rid);
        let loading_done = self
            .neighbors_v3
            .get(&nbr_key)
            .is_some_and(|n| n.state == NeighborState::Loading && n.requested.is_empty());
        if loading_done {
            self.promote_neighbor_v3_full(&nbr_key, now_ms, actions);
        } else if changed {
            self.spf_delay.trigger(now_ms);
        }
    }

    fn promote_neighbor_v3_full(
        &mut self,
        key: &(String, Ipv4Addr),
        now_ms: u64,
        actions: &mut Vec<OspfAction>,
    ) {
        let became_full = if let Some(n) = self.neighbors_v3.get_mut(key)
            && n.state != NeighborState::Full
        {
            n.state = NeighborState::Full;
            true
        } else {
            false
        };
        if became_full {
            let lsas = self.originate_self_lsas_v3();
            self.flood_v3(&lsas, None, actions);
            self.spf_delay.trigger(now_ms);
        }
    }

    fn originate_self_lsas_v3(&mut self) -> Vec<LsaV3> {
        self.self_seq = LsaV2::next_seq(self.self_seq);
        let seq = self.self_seq;
        let mut links = Vec::new();
        let mut prefixes = Vec::new();
        let mut generated = Vec::new();

        for iface in &self.config.interfaces {
            if !iface.up {
                continue;
            }
            for ((name, rid), nbr) in &self.neighbors_v3 {
                if name == &iface.name && nbr.state == NeighborState::Full {
                    links.push(RouterLinkV3 {
                        link_type: RouterLinkType::PointToPoint,
                        metric: iface.cost,
                        interface_id: iface.if_index,
                        neighbor_interface_id: nbr.peer_if_id,
                        neighbor_router_id: *rid,
                    });
                }
            }
            let mut link_prefixes = Vec::new();
            for p in &iface.ipv6_prefixes {
                let entry = OspfV3Prefix {
                    prefix_len: p.prefix_len(),
                    prefix_options: if p.prefix_len() == 128 { 0x02 } else { 0 },
                    metric: if iface.passive { 0 } else { iface.cost },
                    address: p.network(),
                };
                prefixes.push(entry);
                link_prefixes.push(OspfV3Prefix { metric: 0, ..entry });
            }
            if let Some(ll) = iface.ipv6_link_local
                && !iface.passive
            {
                let link_lsa = LsaV3::new(
                    0,
                    iface.if_index,
                    self.config.router_id,
                    seq,
                    LsaBodyV3::Link(LinkLsaV3 {
                        router_priority: iface.priority,
                        options: 0x13,
                        link_local_address: ll,
                        prefixes: link_prefixes,
                    }),
                );
                self.lsdb_v3.insert(link_lsa.header.key(), link_lsa.clone());
                generated.push(link_lsa);
            }
        }
        for p in &self.config.connected_v6 {
            prefixes.push(OspfV3Prefix {
                prefix_len: p.prefix_len(),
                prefix_options: 0,
                metric: 0,
                address: p.network(),
            });
        }

        let r_lsa = LsaV3::new(
            0,
            0,
            self.config.router_id,
            seq,
            LsaBodyV3::Router(RouterLsaV3 {
                flags: 0,
                options: 0x13,
                links,
            }),
        );
        self.lsdb_v3.insert(r_lsa.header.key(), r_lsa.clone());
        generated.push(r_lsa);

        let iap_lsa = LsaV3::new(
            0,
            0,
            self.config.router_id,
            seq,
            LsaBodyV3::IntraAreaPrefix(IntraAreaPrefixLsaV3 {
                ref_ls_type: LSA_V3_ROUTER,
                ref_link_state_id: 0,
                ref_advertising_router: self.config.router_id,
                prefixes,
            }),
        );
        self.lsdb_v3.insert(iap_lsa.header.key(), iap_lsa.clone());
        generated.push(iap_lsa);
        generated
    }

    fn flood_v3(
        &self,
        lsas: &[LsaV3],
        exclude: Option<(&str, Ipv4Addr)>,
        actions: &mut Vec<OspfAction>,
    ) {
        if lsas.is_empty() {
            return;
        }
        for ((iface_name, rid), nbr) in &self.neighbors_v3 {
            if nbr.state < NeighborState::Exchange {
                continue;
            }
            if exclude.is_some_and(|(ex_if, ex_rid)| ex_if == iface_name && ex_rid == *rid) {
                continue;
            }
            let Some(iface) = self.iface(iface_name) else {
                continue;
            };
            let Some(local_ll) = iface.ipv6_link_local else {
                continue;
            };
            let pkt = OspfV3Packet {
                header: self.v3_header(iface.area),
                body: OspfV3Body::Lsu(lsas.to_vec()),
            };
            actions.push(OspfAction::SendV3 {
                iface: iface_name.clone(),
                src: local_ll,
                dst: nbr.src_ip,
                bytes: pkt.encode(local_ll, nbr.src_ip),
            });
        }
    }

    const fn v3_header(&self, area: Ipv4Addr) -> OspfV3Header {
        OspfV3Header {
            router_id: self.config.router_id,
            area_id: area,
            instance_id: 0,
        }
    }

    // -------------------------------------------------------------------------
    // SPF & RIB Diff
    // -------------------------------------------------------------------------

    fn run_spf(&mut self, actions: &mut Vec<OspfAction>) {
        let peer_ips: BTreeMap<(String, Ipv4Addr), Ipv4Addr> = self
            .neighbors_v2
            .iter()
            .filter(|(_, n)| n.state == NeighborState::Full)
            .map(|(k, n)| (k.clone(), n.src_ip))
            .collect();
        let mut new_rib = compute_spf_v2(
            self.config.router_id,
            &self.lsdb_v2,
            &self.config.interfaces,
            &peer_ips,
        );

        if self.config.ipv6_enabled {
            let peer_ll: BTreeMap<(String, Ipv4Addr), Ipv6Addr> = self
                .neighbors_v3
                .iter()
                .filter(|(_, n)| n.state == NeighborState::Full)
                .map(|(k, n)| (k.clone(), n.src_ip))
                .collect();
            let v6_rib = compute_spf_v3(
                self.config.router_id,
                &self.lsdb_v3,
                &self.config.interfaces,
                &peer_ll,
            );
            new_rib.extend(v6_rib);
        }

        new_rib.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        let updates = diff_rib(&self.installed_rib, &new_rib);
        self.installed_rib = new_rib;
        if !updates.is_empty() {
            actions.push(OspfAction::Fib(updates));
        }
    }
}
