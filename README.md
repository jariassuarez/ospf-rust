# ospf-rust

A **minimalist**, pure-Rust OSPFv2 (RFC 2328) and OSPFv3 (RFC 5340) routing daemon (`ospfd`) and control CLI (`ospfctl`).

## Design Goals

- **Minimalist & focused:** Implements the core OSPF control plane needed for point-to-point and broadcast IPv4/IPv6 networks (Hello, DBD, LSR, LSU, LSAck, neighbor FSM, LSDB aging/flooding, Dijkstra SPF with ECMP, IETF SPF backoff, and connected route redistribution) without legacy daemon bloat.
- **Sans-I/O protocol core:** `ospf-core` is deterministic and I/O-free, enabling fast multi-router simulation tests without root privileges or sockets.
- **Pure-netns native:** Designed to run dozens or hundreds of isolated instances inside Linux network namespaces (`--netns`, per-instance `--control-socket`, live config reload) with a tiny memory footprint.
- **Direct Linux Netlink FIB:** Programs kernel IPv4 and IPv6 routes via `rtnetlink` (`RTPROT_OSPF` = 188) with zero shell-outs.
- **Strict safety:** `#![forbid(unsafe_code)]`, zero-panic wire codecs, pedantic Clippy, and `cargo-deny` quality gates.

## Documentation

- [Configuration Reference](docs/configuration.md) — full YAML/JSON schema, defaults, and validation rules
- [Usage Guide](docs/usage.md) — privileges, CLI flags, 2-node Linux `netns` walkthrough, live reload, and `ospfctl`
- [RFC Compliance Matrix](docs/rfc-matrix.md) — implemented RFC sections
- Examples: [`examples/minimal.yaml`](examples/minimal.yaml), [`examples/dual-stack.yaml`](examples/dual-stack.yaml)

## Quick Start

Create a minimal config (`ospf.yaml`):

```yaml
router_id: 10.255.0.1
interfaces:
  - name: lo
    passive: true
  - name: eth0
    cost: 10
```

Build and run:

```bash
# Build release binaries
cargo build --release --bins

# Start ospfd inside a network namespace
sudo ./target/release/ospfd --netns sat-1 --config ospf.yaml --control-socket /run/ospf/sat-1.sock

# Inspect neighbors, LSDB, and routes
./target/release/ospfctl --socket /run/ospf/sat-1.sock neighbors --json
./target/release/ospfctl --socket /run/ospf/sat-1.sock routes --json

# Reload after editing ospf.yaml
./target/release/ospfctl --socket /run/ospf/sat-1.sock reload
```

## Workspace Crates

| Crate | Role |
| :--- | :--- |
| `ospf-wire` | Zero-panic OSPFv2 & OSPFv3 packet/LSA codecs and checksums |
| `ospf-core` | Sans-I/O neighbor/interface FSMs, LSDB, flooding, Dijkstra SPF, RIB diffing |
| `ospf-config` | Declarative YAML/JSON configuration schema and validator |
| `ospf-net` | Linux raw IPv4/IPv6 proto-89 sockets, `rtnetlink` FIB adapter, interface discovery |
| `ospf-rpc` | Unix-socket NDJSON control protocol for status queries and live reload |
| `ospfd` | Async daemon binary wiring `ospf-core`, `ospf-net`, and `ospf-rpc` |
| `ospfctl` | CLI client (`health`, `neighbors`, `lsdb`, `routes`, `snapshot`, `reload`) |

## Development

```bash
make ci   # fmt-check, clippy -D warnings, nextest, llvm-cov >= 80%, cargo-deny, cargo doc
```

## License

Licensed under [GPL-3.0-only](LICENSE).
