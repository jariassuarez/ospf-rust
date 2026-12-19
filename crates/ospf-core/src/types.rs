//! Core domain types, configuration structures, RIB entries, and status snapshots.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

/// OSPF interface network type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NetworkType {
    /// Point-to-point link (no DR/BDR election).
    #[default]
    PointToPoint,
    /// Multi-access broadcast network (DR/BDR election).
    Broadcast,
}

/// OSPF neighbor state machine state (RFC 2328 §10.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum NeighborState {
    /// Initial state; no recent Hellos received.
    Down,
    /// Hello received from neighbor, but our Router ID not yet listed.
    Init,
    /// Bidirectional communication established.
    TwoWay,
    /// Negotiating DBD master/slave and initial DD sequence number.
    ExStart,
    /// Exchanging Database Description packets.
    Exchange,
    /// Requesting missing/newer LSAs via LSR/LSU.
    Loading,
    /// Fully adjacent; LSDBs synchronized.
    Full,
}

/// IETF RFC 8405 SPF delay parameters (milliseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpfDelayConfig {
    /// Initial delay before first SPF run (ms).
    pub init_delay_ms: u64,
    /// Short delay during transient bursts (ms).
    pub short_delay_ms: u64,
    /// Long delay during sustained instability (ms).
    pub long_delay_ms: u64,
    /// Holddown timer before resetting to Quiet state (ms).
    pub holddown_ms: u64,
    /// Time-to-learn window before entering `LongWait` (ms).
    pub time_to_learn_ms: u64,
}

impl Default for SpfDelayConfig {
    fn default() -> Self {
        Self {
            init_delay_ms: 50,
            short_delay_ms: 100,
            long_delay_ms: 2000,
            holddown_ms: 2000,
            time_to_learn_ms: 500,
        }
    }
}

/// Per-interface runtime configuration passed into [`crate::OspfEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceConfig {
    /// Linux interface name (e.g. `eth0`, `lo`).
    pub name: String,
    /// Kernel interface index (used as OSPFv3 interface ID).
    pub if_index: u32,
    /// Primary IPv4 address + mask on this interface, if any.
    pub ipv4: Option<Ipv4Net>,
    /// Link-local IPv6 address on this interface, if any.
    pub ipv6_link_local: Option<Ipv6Addr>,
    /// Global/ULA IPv6 prefixes configured on this interface.
    pub ipv6_prefixes: Vec<Ipv6Net>,
    /// OSPF area ID.
    pub area: Ipv4Addr,
    /// Interface OSPF cost (`1..=65535`).
    pub cost: u16,
    /// Hello interval in seconds.
    pub hello_interval: u16,
    /// Dead interval in seconds.
    pub dead_interval: u32,
    /// Router priority (for broadcast DR/BDR election).
    pub priority: u8,
    /// Interface MTU in bytes.
    pub mtu: u16,
    /// Network type (`point-to-point` or `broadcast`).
    pub network_type: NetworkType,
    /// Passive interface (advertised as stub, no Hellos sent).
    pub passive: bool,
    /// Whether the interface link is currently administratively/carrier up.
    pub up: bool,
}

/// Complete engine configuration snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineConfig {
    /// 32-bit OSPF Router ID.
    pub router_id: Ipv4Addr,
    /// Primary area ID (default `0.0.0.0`).
    pub area: Ipv4Addr,
    /// Enable OSPFv3 (IPv6) alongside OSPFv2 (IPv4).
    pub ipv6_enabled: bool,
    /// Redistribute connected non-OSPF prefixes as external LSAs.
    pub redistribute_connected: bool,
    /// IETF RFC 8405 SPF backoff timers.
    pub spf_delay: SpfDelayConfig,
    /// Configured OSPF interfaces.
    pub interfaces: Vec<InterfaceConfig>,
    /// Extra connected IPv4 prefixes to redistribute when `redistribute_connected` is true.
    pub connected_v4: Vec<Ipv4Net>,
    /// Extra connected IPv6 prefixes to advertise when `ipv6_enabled` is true.
    pub connected_v6: Vec<Ipv6Net>,
}

/// Single next-hop for a computed RIB entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Nexthop {
    /// Outgoing interface name.
    pub interface: String,
    /// Next-hop IP address (`None` for directly connected / P2P unnumbered).
    pub gateway: Option<IpAddr>,
}

/// Computed routing table entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    /// Destination prefix.
    pub prefix: IpNet,
    /// Equal-cost next-hops (sorted & deduplicated).
    pub nexthops: Vec<Nexthop>,
    /// Total OSPF path metric.
    pub metric: u32,
}

/// Incremental FIB update emitted by [`crate::OspfEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FibUpdate {
    /// Install or replace a route in the kernel FIB.
    Install(RouteEntry),
    /// Delete a previously installed route from the kernel FIB.
    Remove(IpNet),
}

/// Serializable neighbor status snapshot for RPC/CLI inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborSnapshot {
    /// Address family (`"ipv4"` or `"ipv6"`).
    pub family: String,
    /// Interface name.
    pub interface: String,
    /// Neighbor Router ID.
    pub router_id: Ipv4Addr,
    /// Neighbor source IP address.
    pub address: IpAddr,
    /// Current FSM state.
    pub state: NeighborState,
    /// Remaining dead timer in milliseconds.
    pub dead_remaining_ms: u64,
}

/// Serializable LSDB entry summary for RPC/CLI inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsdbEntrySnapshot {
    /// Address family (`"ipv4"` or `"ipv6"`).
    pub family: String,
    /// Numeric LS type.
    pub ls_type: u16,
    /// Link State ID (dotted IPv4 or hex u32).
    pub link_state_id: String,
    /// Advertising Router ID.
    pub advertising_router: Ipv4Addr,
    /// Sequence number (hex).
    pub sequence_number: i32,
    /// Current LSA age in seconds.
    pub age: u16,
    /// Checksum.
    pub checksum: u16,
}

/// Full daemon status snapshot returned over `ospf-rpc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineSnapshot {
    /// Local Router ID.
    pub router_id: Ipv4Addr,
    /// Active neighbors across OSPFv2 and OSPFv3.
    pub neighbors: Vec<NeighborSnapshot>,
    /// Installed LSDB summaries.
    pub lsdb: Vec<LsdbEntrySnapshot>,
    /// Currently installed routes.
    pub routes: Vec<RouteEntry>,
}
