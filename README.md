# ospf-rust

A **minimalist**, pure-Rust OSPFv2 (RFC 2328) and OSPFv3 (RFC 5340) routing daemon (`ospfd`) and control CLI (`ospfctl`).

## Design Goals

- **Minimalist & focused:** Implements the core OSPF control plane needed for point-to-point and broadcast IPv4/IPv6 networks (Hello, DBD, LSR, LSU, LSAck, neighbor FSM, LSDB aging/flooding, Dijkstra SPF with ECMP, IETF SPF backoff, and connected route redistribution) without legacy daemon bloat.
- **Sans-I/O protocol core:** `ospf-core` is deterministic and I/O-free, enabling fast multi-router simulation tests without root privileges or sockets.
- **Pure-netns native:** Designed to run dozens or hundreds of isolated instances inside Linux network namespaces (`--netns`, per-instance `--control-socket`, live config reload) with a tiny memory footprint.
- **Direct Linux Netlink FIB:** Programs kernel IPv4 and IPv6 routes via `rtnetlink` (`RTPROT_OSPF` = 188) with zero shell-outs.
- **Strict safety:** `#![forbid(unsafe_code)]`, zero-panic wire codecs, pedantic Clippy, and `cargo-deny` quality gates.

## Workspace Crates

| Crate | Role |
| :--- | :--- |
| `ospf-wire` | Zero-panic OSPFv2 & OSPFv3 packet/LSA codecs and checksums |
| `ospf-core` | Sans-I/O neighbor/interface FSMs, LSDB, flooding, Dijkstra SPF, RIB diffing |
| `ospf-config` | Declarative YAML/JSON configuration schema, validation, and live reload diffing |
| `ospf-net` | Linux raw IPv4/IPv6 proto-89 sockets, `rtnetlink` FIB adapter, link/address watcher |
| `ospf-rpc` | Unix-socket NDJSON control protocol for status queries and live reload |
| `ospfd` | Async daemon binary wiring `ospf-core`, `ospf-net`, and `ospf-rpc` |
| `ospfctl` | CLI client (`neighbors`, `lsdb`, `routes`, `reload`, `health`) |

## Quick Start

```bash
# Run full quality gates
make ci

# Start a daemon in a network namespace
ospfd --config /path/to/ospf.yaml --control-socket /run/ospf/sat-1.sock

# Inspect state
ospfctl --socket /run/ospf/sat-1.sock neighbors --json
ospfctl --socket /run/ospf/sat-1.sock routes
```

## License

Licensed under [GPL-3.0-only](LICENSE).
