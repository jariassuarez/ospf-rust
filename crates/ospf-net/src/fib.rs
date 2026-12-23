//! Kernel FIB abstraction, `rtnetlink` IPv4/IPv6 route installer, and interface discovery.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use async_trait::async_trait;
use futures_util::TryStreamExt;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use netlink_packet_route::address::AddressAttribute;
use netlink_packet_route::link::{LinkAttribute, LinkFlags};
use netlink_packet_route::route::{
    RouteAddress, RouteMessage, RouteNextHop, RouteNextHopAttribute, RouteProtocol,
};
use ospf_core::{FibUpdate, RouteEntry};
use rtnetlink::{Handle, RouteMessageBuilder};

use crate::error::NetError;

/// Linux `RTPROT_OSPF` (188) protocol identifier for kernel routes owned by `ospfd`.
pub const RTPROT_OSPF: u8 = 188;

/// Kernel interface state discovered via `rtnetlink`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelInterface {
    /// Interface name.
    pub name: String,
    /// Kernel interface index.
    pub if_index: u32,
    /// MTU in bytes.
    pub mtu: u16,
    /// True if interface is administratively up and carrier running.
    pub up: bool,
    /// Primary IPv4 address + mask, if assigned.
    pub ipv4: Option<Ipv4Net>,
    /// Link-local IPv6 address (`fe80::/10`), if assigned.
    pub ipv6_link_local: Option<Ipv6Addr>,
    /// Global/ULA IPv6 prefixes assigned on this interface.
    pub ipv6_prefixes: Vec<Ipv6Net>,
}

/// Port for installing and withdrawing OSPF routes in a forwarding table.
#[async_trait]
pub trait FibBackend: Send + Sync {
    /// Apply a batch of incremental [`FibUpdate`] operations.
    ///
    /// # Errors
    ///
    /// Returns [`NetError`] if any route installation or removal fails.
    async fn apply(&self, updates: &[FibUpdate]) -> Result<(), NetError>;
}

/// In-memory [`FibBackend`] used for unit tests without root privileges.
#[derive(Debug, Default)]
pub struct FakeFibBackend {
    routes: Mutex<BTreeMap<IpNet, RouteEntry>>,
}

impl FakeFibBackend {
    /// Create an empty fake FIB.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot currently installed routes.
    #[must_use]
    pub fn snapshot(&self) -> Vec<RouteEntry> {
        self.routes
            .lock()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }
}

#[async_trait]
impl FibBackend for FakeFibBackend {
    async fn apply(&self, updates: &[FibUpdate]) -> Result<(), NetError> {
        if let Ok(mut map) = self.routes.lock() {
            for upd in updates {
                match upd {
                    FibUpdate::Install(entry) => {
                        map.insert(entry.prefix, entry.clone());
                    }
                    FibUpdate::Remove(prefix) => {
                        map.remove(prefix);
                    }
                }
            }
        }
        Ok(())
    }
}

/// Linux `rtnetlink` implementation of [`FibBackend`].
#[derive(Clone)]
pub struct RtnetlinkFibBackend {
    handle: Handle,
    // Linux includes priority in the route key. A replace with a new
    // priority leaves the previous route live until explicitly withdrawn.
    priorities: std::sync::Arc<tokio::sync::Mutex<BTreeMap<IpNet, u32>>>,
}

impl RtnetlinkFibBackend {
    /// Wrap an existing `rtnetlink::Handle`.
    #[must_use]
    pub fn new(handle: Handle) -> Self {
        Self {
            handle,
            priorities: std::sync::Arc::default(),
        }
    }

    fn withdrawal(prefix: IpNet, metric: u32) -> RouteMessage {
        let proto = RouteProtocol::Other(RTPROT_OSPF);
        match prefix {
            IpNet::V4(v4) => RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(v4.network(), v4.prefix_len())
                .protocol(proto)
                .priority(metric)
                .build(),
            IpNet::V6(v6) => RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(v6.network(), v6.prefix_len())
                .protocol(proto)
                .priority(metric)
                .build(),
        }
    }

    async fn remove_route(&self, prefix: IpNet, metric: u32) -> Result<(), NetError> {
        let msg = Self::withdrawal(prefix, metric);
        match self.handle.route().del(msg).execute().await {
            Ok(()) => Ok(()),
            // The kernel also withdraws routes when a link goes down.
            Err(rtnetlink::Error::NetlinkError(err))
                if err.code == -nix::libc::ESRCH || err.code == -nix::libc::ENOENT =>
            {
                Ok(())
            }
            Err(source) => Err(NetError::Rtnetlink {
                context: format!("remove route {prefix} metric {metric}"),
                source,
            }),
        }
    }

    async fn resolve_if_indices(&self) -> Result<BTreeMap<String, u32>, NetError> {
        let mut links = self.handle.link().dump().execute();
        let mut map = BTreeMap::new();
        while let Some(link) = links
            .try_next()
            .await
            .map_err(|source| NetError::Rtnetlink {
                context: "list links".to_string(),
                source,
            })?
        {
            let idx = link.header.index;
            for attr in link.attributes {
                if let LinkAttribute::IfName(name) = attr {
                    map.insert(name, idx);
                }
            }
        }
        Ok(map)
    }

    fn build_route_message(
        entry: &RouteEntry,
        if_map: &BTreeMap<String, u32>,
    ) -> Result<RouteMessage, NetError> {
        let proto = RouteProtocol::Other(RTPROT_OSPF);
        match entry.prefix {
            IpNet::V4(v4) => {
                let mut builder = RouteMessageBuilder::<Ipv4Addr>::new_static()
                    .destination_prefix(v4.network(), v4.prefix_len())
                    .protocol(proto)
                    .priority(entry.metric);
                if entry.nexthops.len() == 1 {
                    let nh = &entry.nexthops[0];
                    let if_idx = *if_map
                        .get(&nh.interface)
                        .ok_or_else(|| NetError::InterfaceNotFound(nh.interface.clone()))?;
                    builder = builder.output_interface(if_idx);
                    if let Some(IpAddr::V4(gw)) = nh.gateway {
                        builder = builder.gateway(gw);
                    }
                } else if entry.nexthops.len() > 1 {
                    let mut hops = Vec::with_capacity(entry.nexthops.len());
                    for nh in &entry.nexthops {
                        let if_idx = *if_map
                            .get(&nh.interface)
                            .ok_or_else(|| NetError::InterfaceNotFound(nh.interface.clone()))?;
                        let mut rnh = RouteNextHop::default();
                        rnh.interface_index = if_idx;
                        if let Some(IpAddr::V4(gw)) = nh.gateway {
                            rnh.attributes
                                .push(RouteNextHopAttribute::Gateway(RouteAddress::Inet(gw)));
                        }
                        hops.push(rnh);
                    }
                    builder = builder.multipath(hops);
                }
                Ok(builder.build())
            }
            IpNet::V6(v6) => {
                let mut builder = RouteMessageBuilder::<Ipv6Addr>::new_static()
                    .destination_prefix(v6.network(), v6.prefix_len())
                    .protocol(proto)
                    .priority(entry.metric);
                if let Some(nh) = entry.nexthops.first() {
                    let if_idx = *if_map
                        .get(&nh.interface)
                        .ok_or_else(|| NetError::InterfaceNotFound(nh.interface.clone()))?;
                    builder = builder.output_interface(if_idx);
                    if let Some(IpAddr::V6(gw)) = nh.gateway {
                        builder = builder.gateway(gw);
                    }
                }
                Ok(builder.build())
            }
        }
    }
}

#[async_trait]
impl FibBackend for RtnetlinkFibBackend {
    async fn apply(&self, updates: &[FibUpdate]) -> Result<(), NetError> {
        if updates.is_empty() {
            return Ok(());
        }
        let mut priorities = self.priorities.lock().await;
        let if_map = self.resolve_if_indices().await?;
        for upd in updates {
            match upd {
                FibUpdate::Install(entry) => {
                    let msg = Self::build_route_message(entry, &if_map)?;
                    self.handle
                        .route()
                        .replace(msg)
                        .execute()
                        .await
                        .map_err(|source| NetError::Rtnetlink {
                            context: format!("install route {}", entry.prefix),
                            source,
                        })?;
                    if let Some(&old) = priorities.get(&entry.prefix)
                        && old != entry.metric
                    {
                        self.remove_route(entry.prefix, old).await?;
                    }
                    priorities.insert(entry.prefix, entry.metric);
                }
                FibUpdate::Remove(prefix) => {
                    if let Some(&metric) = priorities.get(prefix) {
                        self.remove_route(*prefix, metric).await?;
                        priorities.remove(prefix);
                    }
                }
            }
        }
        Ok(())
    }
}

/// Discover all network interfaces and their IPv4/IPv6 addresses via `rtnetlink`.
///
/// # Errors
///
/// Returns [`NetError::Rtnetlink`] if querying links or addresses fails.
pub async fn discover_interfaces(handle: &Handle) -> Result<Vec<KernelInterface>, NetError> {
    let mut by_idx: BTreeMap<u32, KernelInterface> = BTreeMap::new();
    let mut links = handle.link().dump().execute();
    while let Some(link) = links
        .try_next()
        .await
        .map_err(|source| NetError::Rtnetlink {
            context: "discover links".to_string(),
            source,
        })?
    {
        let idx = link.header.index;
        let up = link.header.flags.contains(LinkFlags::Up);
        let mut name = String::new();
        let mut mtu: u16 = 1500;
        for attr in link.attributes {
            match attr {
                LinkAttribute::IfName(n) => name = n,
                LinkAttribute::Mtu(m) => mtu = u16::try_from(m).unwrap_or(1500),
                _ => {}
            }
        }
        if !name.is_empty() {
            by_idx.insert(
                idx,
                KernelInterface {
                    name,
                    if_index: idx,
                    mtu,
                    up,
                    ipv4: None,
                    ipv6_link_local: None,
                    ipv6_prefixes: Vec::new(),
                },
            );
        }
    }

    let mut addrs = handle.address().dump().execute();
    while let Some(addr) = addrs
        .try_next()
        .await
        .map_err(|source| NetError::Rtnetlink {
            context: "discover addresses".to_string(),
            source,
        })?
    {
        let idx = addr.header.index;
        let prefix_len = addr.header.prefix_len;
        let Some(entry) = by_idx.get_mut(&idx) else {
            continue;
        };
        for attr in addr.attributes {
            if let AddressAttribute::Address(ip) = attr {
                match ip {
                    IpAddr::V4(v4) => {
                        if !v4.is_loopback()
                            && entry.ipv4.is_none()
                            && let Ok(net) = Ipv4Net::new(v4, prefix_len)
                        {
                            entry.ipv4 = Some(net);
                        }
                    }
                    IpAddr::V6(v6) => {
                        if v6.is_unicast_link_local() {
                            if entry.ipv6_link_local.is_none() {
                                entry.ipv6_link_local = Some(v6);
                            }
                        } else if !v6.is_loopback()
                            && let Ok(net) = Ipv6Net::new(v6, prefix_len)
                        {
                            entry.ipv6_prefixes.push(net);
                        }
                    }
                }
            }
        }
    }

    Ok(by_idx.into_values().collect())
}

#[cfg(test)]
mod tests {
    #[test]
    fn withdrawal_selects_only_the_previous_protocol_priority() -> Result<(), ipnet::AddrParseError>
    {
        use netlink_packet_route::route::RouteAttribute;
        for address in ["10.128.0.1/32", "2001:db8::1/128"] {
            let prefix = address.parse()?;
            let old = RtnetlinkFibBackend::withdrawal(prefix, 27);
            assert_eq!(old.header.protocol, RouteProtocol::Other(RTPROT_OSPF));
            assert_eq!(old.header.destination_prefix_length, prefix.prefix_len());
            assert!(old.attributes.contains(&RouteAttribute::Priority(27)));
            assert!(!old.attributes.contains(&RouteAttribute::Priority(29)));
        }
        Ok(())
    }

    use ospf_core::Nexthop;

    use super::*;

    #[tokio::test]
    async fn fake_fib_applies_install_and_remove() {
        let fib = FakeFibBackend::new();
        let p = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 1, 0, 0), 24).unwrap_or_default());
        let entry = RouteEntry {
            prefix: p,
            nexthops: vec![Nexthop {
                interface: "eth0".to_string(),
                gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            }],
            metric: 10,
        };
        assert!(fib.apply(&[FibUpdate::Install(entry)]).await.is_ok());
        assert_eq!(fib.snapshot().len(), 1);
        assert!(fib.apply(&[FibUpdate::Remove(p)]).await.is_ok());
        assert!(fib.snapshot().is_empty());
    }

    #[test]
    fn build_route_message_supports_v4_ecmp_v6_and_missing_iface() {
        let mut if_map = BTreeMap::new();
        if_map.insert("eth0".to_string(), 2);
        if_map.insert("eth1".to_string(), 3);

        let v4_single = RouteEntry {
            prefix: IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 1, 0, 0), 24).unwrap_or_default()),
            nexthops: vec![Nexthop {
                interface: "eth0".to_string(),
                gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            }],
            metric: 10,
        };
        assert!(
            RtnetlinkFibBackend::build_route_message(&v4_single, &if_map).is_ok_and(|msg| {
                msg.header.kind == netlink_packet_route::route::RouteType::Unicast
                    && msg.header.table == netlink_packet_route::route::RouteHeader::RT_TABLE_MAIN
                    && msg.header.scope == netlink_packet_route::route::RouteScope::Universe
            })
        );

        let v4_ecmp = RouteEntry {
            prefix: IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 2, 0, 0), 24).unwrap_or_default()),
            nexthops: vec![
                Nexthop {
                    interface: "eth0".to_string(),
                    gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
                },
                Nexthop {
                    interface: "eth1".to_string(),
                    gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2))),
                },
            ],
            metric: 20,
        };
        assert!(RtnetlinkFibBackend::build_route_message(&v4_ecmp, &if_map).is_ok());

        let v6_single = RouteEntry {
            prefix: IpNet::V6(
                Ipv6Net::new(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0), 64)
                    .unwrap_or_default(),
            ),
            nexthops: vec![Nexthop {
                interface: "eth0".to_string(),
                gateway: Some(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2))),
            }],
            metric: 10,
        };
        assert!(
            RtnetlinkFibBackend::build_route_message(&v6_single, &if_map).is_ok_and(|msg| {
                msg.header.kind == netlink_packet_route::route::RouteType::Unicast
                    && msg.header.table == netlink_packet_route::route::RouteHeader::RT_TABLE_MAIN
                    && msg.header.scope == netlink_packet_route::route::RouteScope::Universe
            })
        );

        let missing = RouteEntry {
            prefix: v4_single.prefix,
            nexthops: vec![Nexthop {
                interface: "eth99".to_string(),
                gateway: None,
            }],
            metric: 10,
        };
        assert!(RtnetlinkFibBackend::build_route_message(&missing, &if_map).is_err());
    }

    #[tokio::test]
    async fn discover_interfaces_lists_loopback_unprivileged() {
        let Ok((conn, handle, _)) = rtnetlink::new_connection() else {
            return;
        };
        tokio::spawn(conn);
        let ifaces = discover_interfaces(&handle).await;
        assert!(ifaces.is_ok());
        if let Ok(list) = ifaces {
            assert!(list.iter().any(|i| i.name == "lo"));
        }
    }
}
