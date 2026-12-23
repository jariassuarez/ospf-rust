//! Minimalist pure-Rust OSPFv2/OSPFv3 routing daemon (`ospfd`).

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use clap::Parser;
use ospf_config::{ConfigNetworkType, OspfConfig};
use ospf_core::{
    EngineConfig, InterfaceConfig, NetworkType, OspfAction, OspfEngine, OspfEvent, SpfDelayConfig,
};
use ospf_net::{
    FibBackend, KernelInterface, RawOspfV4Socket, RawOspfV6Socket, RtnetlinkFibBackend,
    discover_interfaces, enter_netns,
};
use ospf_rpc::{RpcRequest, RpcResponse, serve_connection};
#[cfg(test)]
use ospf_wire::ALL_SPF_ROUTERS_V6;
use tokio::net::UnixListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tracing::{error, info, warn};

/// Minimalist pure-Rust OSPFv2/OSPFv3 routing daemon.
#[derive(Debug, Parser)]
#[command(name = "ospfd", version, about)]
struct Cli {
    /// Path to YAML or JSON configuration file.
    #[arg(short, long)]
    config: PathBuf,
    /// Unix domain socket path for `ospfctl` control queries.
    #[arg(long, default_value = "/run/ospfd.sock")]
    control_socket: PathBuf,
    /// Optional Linux network namespace name or path to enter before starting.
    #[arg(long)]
    netns: Option<String>,
    /// Log output format (`text` or `json`).
    #[arg(long, default_value = "text")]
    log_format: String,
}

enum InboundPacket {
    V2 {
        iface: String,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        bytes: Vec<u8>,
    },
    V3 {
        iface: String,
        src: Ipv6Addr,
        dst: Ipv6Addr,
        bytes: Vec<u8>,
    },
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    init_tracing(&cli.log_format);

    if let Some(ns) = &cli.netns {
        enter_netns(ns).with_context(|| format!("failed to enter netns {ns}"))?;
        info!(netns = %ns, "entered network namespace");
    }

    daemon_runtime()?.block_on(run_daemon(cli))
}

fn daemon_runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to build tokio runtime")
}

#[test]
fn one_event_loop_per_router() -> Result<()> {
    let runtime = daemon_runtime()?;
    assert_eq!(
        runtime.handle().runtime_flavor(),
        tokio::runtime::RuntimeFlavor::CurrentThread
    );
    Ok(())
}

fn init_tracing(format: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    if format.eq_ignore_ascii_case("json") {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .json()
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();
    }
}

fn build_engine_config(file_cfg: &OspfConfig, kernel_ifaces: &[KernelInterface]) -> EngineConfig {
    let by_name: BTreeMap<&str, &KernelInterface> =
        kernel_ifaces.iter().map(|k| (k.name.as_str(), k)).collect();
    let mut interfaces = Vec::with_capacity(file_cfg.interfaces.len());
    for ic in &file_cfg.interfaces {
        let kernel = by_name.get(ic.name.as_str()).copied();
        interfaces.push(InterfaceConfig {
            name: ic.name.clone(),
            if_index: kernel.map_or(0, |k| k.if_index),
            ipv4: kernel.and_then(|k| k.ipv4),
            ipv6_link_local: kernel.and_then(|k| k.ipv6_link_local),
            ipv6_prefixes: kernel.map_or_else(Vec::new, |k| k.ipv6_prefixes.clone()),
            area: ic.area.unwrap_or(file_cfg.area),
            cost: ic.cost,
            hello_interval: ic.hello_interval.unwrap_or(file_cfg.hello_interval),
            dead_interval: ic.dead_interval.unwrap_or(file_cfg.dead_interval),
            priority: ic.priority,
            mtu: kernel.map_or(1500, |k| k.mtu),
            network_type: match ic.network_type {
                ConfigNetworkType::PointToPoint => NetworkType::PointToPoint,
                ConfigNetworkType::Broadcast => NetworkType::Broadcast,
            },
            passive: ic.passive,
            up: kernel.is_some_and(|k| k.up),
        });
    }
    EngineConfig {
        router_id: file_cfg.router_id,
        area: file_cfg.area,
        ipv6_enabled: file_cfg.ipv6,
        redistribute_connected: file_cfg.redistribute_connected,
        spf_delay: SpfDelayConfig {
            init_delay_ms: file_cfg.spf_delay.init_delay_ms,
            short_delay_ms: file_cfg.spf_delay.short_delay_ms,
            long_delay_ms: file_cfg.spf_delay.long_delay_ms,
            holddown_ms: file_cfg.spf_delay.holddown_ms,
            time_to_learn_ms: file_cfg.spf_delay.time_to_learn_ms,
        },
        interfaces,
        connected_v4: Vec::new(),
        connected_v6: Vec::new(),
    }
}

fn bind_sockets(
    cfg: &EngineConfig,
    pkt_tx: &mpsc::Sender<InboundPacket>,
) -> (
    BTreeMap<String, Arc<RawOspfV4Socket>>,
    BTreeMap<String, Arc<RawOspfV6Socket>>,
) {
    let mut v4_socks = BTreeMap::new();
    let mut v6_socks = BTreeMap::new();

    for iface in &cfg.interfaces {
        if iface.passive || !iface.up {
            continue;
        }
        if let Some(v4) = iface.ipv4 {
            match RawOspfV4Socket::bind(&iface.name, v4.addr()) {
                Ok(sock) => {
                    let sock = Arc::new(sock);
                    v4_socks.insert(iface.name.clone(), Arc::clone(&sock));
                    let tx = pkt_tx.clone();
                    let name = iface.name.clone();
                    tokio::spawn(async move {
                        loop {
                            match sock.recv().await {
                                Ok((src, dst, bytes)) => {
                                    if tx
                                        .send(InboundPacket::V2 {
                                            iface: name.clone(),
                                            src,
                                            dst,
                                            bytes,
                                        })
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                Err(err) => {
                                    warn!(iface = %name, %err, "OSPFv2 recv error");
                                    tokio::time::sleep(Duration::from_millis(250)).await;
                                }
                            }
                        }
                    });
                }
                Err(err) => warn!(iface = %iface.name, %err, "failed to bind OSPFv2 socket"),
            }
        }
        if cfg.ipv6_enabled && iface.if_index > 0 {
            match RawOspfV6Socket::bind(&iface.name, iface.if_index) {
                Ok(sock) => {
                    let sock = Arc::new(sock);
                    v6_socks.insert(iface.name.clone(), Arc::clone(&sock));
                    let tx = pkt_tx.clone();
                    let name = iface.name.clone();
                    tokio::spawn(async move {
                        loop {
                            match sock.recv_with_destination().await {
                                Ok((src, dst, bytes)) => {
                                    if tx
                                        .send(InboundPacket::V3 {
                                            iface: name.clone(),
                                            src,
                                            dst,
                                            bytes,
                                        })
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                Err(err) => {
                                    warn!(iface = %name, %err, "OSPFv3 recv error");
                                    tokio::time::sleep(Duration::from_millis(250)).await;
                                }
                            }
                        }
                    });
                }
                Err(err) => warn!(iface = %iface.name, %err, "failed to bind OSPFv3 socket"),
            }
        }
    }
    (v4_socks, v6_socks)
}

async fn apply_actions(
    actions: Vec<OspfAction>,
    v4_socks: &BTreeMap<String, Arc<RawOspfV4Socket>>,
    v6_socks: &BTreeMap<String, Arc<RawOspfV6Socket>>,
    fib: &dyn FibBackend,
) {
    for action in actions {
        match action {
            OspfAction::SendV2 { iface, dst, bytes } => {
                if let Some(sock) = v4_socks.get(&iface)
                    && let Err(err) = sock.send_to(dst, &bytes).await
                {
                    warn!(%iface, %dst, %err, "failed to send OSPFv2 packet");
                }
            }
            OspfAction::SendV3 {
                iface,
                src: _,
                dst,
                bytes,
            } => {
                if let Some(sock) = v6_socks.get(&iface)
                    && let Err(err) = sock.send_to(dst, &bytes).await
                {
                    warn!(%iface, %dst, %err, "failed to send OSPFv3 packet");
                }
            }
            OspfAction::Fib(updates) => {
                if let Err(err) = fib.apply(&updates).await {
                    error!(%err, count = updates.len(), "failed to apply FIB updates");
                }
            }
        }
    }
}

fn prepare_socket_listener(path: &Path) -> Result<UnixListener> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    UnixListener::bind(path).with_context(|| format!("bind control socket {}", path.display()))
}

#[allow(clippy::too_many_lines)]
async fn run_daemon(cli: Cli) -> Result<()> {
    let file_cfg = OspfConfig::from_file(&cli.config)
        .with_context(|| format!("load config {}", cli.config.display()))?;

    let (conn, handle, _) = rtnetlink::new_connection().context("open rtnetlink connection")?;
    tokio::spawn(conn);

    let kernel_ifaces = discover_interfaces(&handle).await?;
    let engine_cfg = build_engine_config(&file_cfg, &kernel_ifaces);
    let mut engine = OspfEngine::new(engine_cfg.clone());
    let fib = RtnetlinkFibBackend::new(handle.clone());

    let (pkt_tx, mut pkt_rx) = mpsc::channel::<InboundPacket>(1024);
    let (mut v4_socks, mut v6_socks) = bind_sockets(&engine_cfg, &pkt_tx);

    let listener = prepare_socket_listener(&cli.control_socket)?;
    info!(
        router_id = %engine_cfg.router_id,
        socket = %cli.control_socket.display(),
        "ospfd started"
    );

    let start = Instant::now();
    let now_ms = || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut sighup = signal(SignalKind::hangup()).context("register SIGHUP")?;
    let mut sigterm = signal(SignalKind::terminate()).context("register SIGTERM")?;
    let mut sigint = signal(SignalKind::interrupt()).context("register SIGINT")?;

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let actions = engine.handle_event(OspfEvent::Tick { now_ms: now_ms() });
                apply_actions(actions, &v4_socks, &v6_socks, &fib).await;
            }
            Some(pkt) = pkt_rx.recv() => {
                let event = match pkt {
                    InboundPacket::V2 { iface, src, dst, bytes } => OspfEvent::PacketV2 {
                        iface, src, dst, bytes, now_ms: now_ms(),
                    },
                    InboundPacket::V3 { iface, src, dst, bytes } => OspfEvent::PacketV3 {
                        iface, src, dst, bytes, now_ms: now_ms(),
                    },
                };
                let actions = engine.handle_event(event);
                apply_actions(actions, &v4_socks, &v6_socks, &fib).await;
            }
            accept_res = listener.accept() => {
                if let Ok((stream, _)) = accept_res {
                    let ts = now_ms();
                    let snap = engine.snapshot(ts);
                    let mut should_reload = false;
                    let _ = serve_connection(stream, |req| {
                        let resp = match req {
                            RpcRequest::Health => RpcResponse::Ok {
                                data: serde_json::json!({
                                    "status": "ok",
                                    "router_id": snap.router_id,
                                    "neighbors": snap.neighbors.len(),
                                    "routes": snap.routes.len(),
                                }),
                            },
                            RpcRequest::Snapshot => to_rpc_ok(&snap),
                            RpcRequest::Neighbors => to_rpc_ok(&snap.neighbors),
                            RpcRequest::Lsdb => to_rpc_ok(&snap.lsdb),
                            RpcRequest::Routes => to_rpc_ok(&snap.routes),
                            RpcRequest::Reload => {
                                should_reload = true;
                                RpcResponse::Ok {
                                    data: serde_json::json!({ "reloaded": true }),
                                }
                            }
                        };
                        async move { resp }
                    }).await;
                    if should_reload {
                        reload_config(&cli.config, &handle, &mut engine, &mut v4_socks, &mut v6_socks, &pkt_tx, &fib, now_ms()).await;
                    }
                }
            }
            _ = sighup.recv() => {
                info!("received SIGHUP, reloading configuration");
                reload_config(&cli.config, &handle, &mut engine, &mut v4_socks, &mut v6_socks, &pkt_tx, &fib, now_ms()).await;
            }
            _ = sigterm.recv() => {
                info!("received SIGTERM, shutting down");
                break;
            }
            _ = sigint.recv() => {
                info!("received SIGINT, shutting down");
                break;
            }
        }
    }

    let withdraw = engine.withdraw_all_routes();
    if let Err(err) = fib.apply(&withdraw).await {
        warn!(%err, "failed to withdraw routes on shutdown");
    }
    let _ = std::fs::remove_file(&cli.control_socket);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn reload_config(
    config_path: &Path,
    handle: &rtnetlink::Handle,
    engine: &mut OspfEngine,
    v4_socks: &mut BTreeMap<String, Arc<RawOspfV4Socket>>,
    v6_socks: &mut BTreeMap<String, Arc<RawOspfV6Socket>>,
    pkt_tx: &mpsc::Sender<InboundPacket>,
    fib: &dyn FibBackend,
    ts_ms: u64,
) {
    match OspfConfig::from_file(config_path) {
        Ok(new_file) => match discover_interfaces(handle).await {
            Ok(k_ifaces) => {
                let new_cfg = build_engine_config(&new_file, &k_ifaces);
                let (new_v4, new_v6) = bind_sockets(&new_cfg, pkt_tx);
                *v4_socks = new_v4;
                *v6_socks = new_v6;
                let actions = engine.handle_event(OspfEvent::ConfigUpdated {
                    config: new_cfg,
                    now_ms: ts_ms,
                });
                apply_actions(actions, v4_socks, v6_socks, fib).await;
                info!("configuration reloaded successfully");
            }
            Err(err) => error!(%err, "failed to re-discover interfaces on reload"),
        },
        Err(err) => error!(%err, "failed to reload configuration"),
    }
}

fn to_rpc_ok<T: serde::Serialize>(val: &T) -> RpcResponse {
    match serde_json::to_value(val) {
        Ok(data) => RpcResponse::Ok { data },
        Err(err) => RpcResponse::Error {
            message: err.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_engine_config_merges_kernel_interfaces() {
        let cfg = OspfConfig::from_yaml_str(
            "router_id: 10.255.0.1\nipv6: true\ninterfaces:\n  - name: lo\n    passive: true\n  - name: eth0\n    cost: 15\n",
        );
        assert!(cfg.is_ok());
        let Ok(cfg) = cfg else { return };
        let k_ifaces = vec![
            KernelInterface {
                name: "lo".to_string(),
                if_index: 1,
                mtu: 65535,
                up: true,
                ipv4: ipnet::Ipv4Net::new(Ipv4Addr::new(10, 255, 0, 1), 32).ok(),
                ipv6_link_local: None,
                ipv6_prefixes: vec![],
            },
            KernelInterface {
                name: "eth0".to_string(),
                if_index: 2,
                mtu: 1500,
                up: true,
                ipv4: ipnet::Ipv4Net::new(Ipv4Addr::new(10, 0, 1, 1), 30).ok(),
                ipv6_link_local: Some(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                ipv6_prefixes: vec![],
            },
        ];
        let eng = build_engine_config(&cfg, &k_ifaces);
        assert_eq!(eng.interfaces.len(), 2);
        assert_eq!(eng.interfaces[1].if_index, 2);
        assert_eq!(eng.interfaces[1].cost, 15);
        assert!(matches!(to_rpc_ok(&eng.router_id), RpcResponse::Ok { .. }));
    }

    #[test]
    fn cli_parses_flags() {
        let cli = Cli::try_parse_from([
            "ospfd",
            "--config",
            "/tmp/ospf.yaml",
            "--control-socket",
            "/tmp/ospf.sock",
            "--netns",
            "sat-1",
            "--log-format",
            "json",
        ]);
        assert!(cli.is_ok());
    }

    #[tokio::test]
    async fn apply_actions_and_prepare_socket_listener_work() {
        let fib = ospf_net::FakeFibBackend::new();
        let v4 = BTreeMap::new();
        let v6 = BTreeMap::new();
        let p = ipnet::IpNet::V4(
            ipnet::Ipv4Net::new(Ipv4Addr::new(10, 9, 0, 0), 24).unwrap_or_default(),
        );
        let actions = vec![
            OspfAction::SendV2 {
                iface: "eth0".to_string(),
                dst: Ipv4Addr::new(224, 0, 0, 5),
                bytes: vec![],
            },
            OspfAction::SendV3 {
                iface: "eth0".to_string(),
                src: Ipv6Addr::LOCALHOST,
                dst: ALL_SPF_ROUTERS_V6,
                bytes: vec![],
            },
            OspfAction::Fib(vec![ospf_core::FibUpdate::Install(ospf_core::RouteEntry {
                prefix: p,
                nexthops: vec![],
                metric: 10,
            })]),
        ];
        apply_actions(actions, &v4, &v6, &fib).await;
        assert_eq!(fib.snapshot().len(), 1);

        let dir = tempfile::tempdir();
        assert!(dir.is_ok());
        if let Ok(d) = dir {
            let sock = d.path().join("sub").join("ospfd.sock");
            assert!(prepare_socket_listener(&sock).is_ok());
            assert!(prepare_socket_listener(&sock).is_ok());
        }
    }
}
