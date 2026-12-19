# Usage Guide — `ospf-rust`

## Building

```bash
cargo build --release --bins
# Binaries:
#   target/release/ospfd
#   target/release/ospfctl
```

---

## Required Privileges

Because `ospfd` opens raw IPv4/IPv6 protocol-89 sockets and programs Linux kernel routes via Netlink:
- `CAP_NET_RAW` — send/receive IP protocol 89 (`OSPF`) packets.
- `CAP_NET_ADMIN` — install/remove routes in the Linux FIB (`RTPROT_OSPF = 188`).
- `CAP_SYS_ADMIN` — only required if passing `--netns` so `ospfd` can call `setns(CLONE_NEWNET)` itself (alternatively launch via `ip netns exec <ns> ospfd ...`).

---

## Running `ospfd`

```bash
ospfd \
  --config /path/to/ospf.yaml \
  --control-socket /run/ospf/router1.sock \
  --netns router1 \
  --log-format text
```

### CLI Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-c, --config <PATH>` | *(required)* | Path to YAML or JSON config file. |
| `--control-socket <PATH>` | `/run/ospfd.sock` | Unix domain socket path for `ospfctl`. |
| `--netns <NAME_OR_PATH>` | *(none)* | Enter a named namespace (`/var/run/netns/<name>`) or explicit path (`/proc/<pid>/ns/net`) before starting Tokio. |
| `--log-format <text\|json>` | `text` | Structured log format (`RUST_LOG=debug` controls verbosity). |

---

## End-to-End 2-Node Linux Netns Example

Create two namespaces connected by a `veth` pair:

```bash
# 1. Create namespaces and veth link
sudo ip netns add r1
sudo ip netns add r2
sudo ip link add veth-r1 type veth peer name veth-r2
sudo ip link set veth-r1 netns r1
sudo ip link set veth-r2 netns r2

# 2. Configure loopbacks, link IPs, and IP forwarding
sudo ip -n r1 addr add 10.255.0.1/32 dev lo
sudo ip -n r1 link set lo up
sudo ip -n r1 addr add 10.0.12.1/30 dev veth-r1
sudo ip -n r1 link set veth-r1 up
sudo ip netns exec r1 sysctl -qw net.ipv4.ip_forward=1

sudo ip -n r2 addr add 10.255.0.2/32 dev lo
sudo ip -n r2 link set lo up
sudo ip -n r2 addr add 10.0.12.2/30 dev veth-r2
sudo ip -n r2 link set veth-r2 up
sudo ip netns exec r2 sysctl -qw net.ipv4.ip_forward=1

# 3. Start one ospfd per namespace
sudo ./target/release/ospfd --netns r1 --config r1.yaml --control-socket /tmp/ospf-r1.sock &
sudo ./target/release/ospfd --netns r2 --config r2.yaml --control-socket /tmp/ospf-r2.sock &

# 4. Inspect adjacencies, LSDB, and kernel routes
./target/release/ospfctl --socket /tmp/ospf-r1.sock neighbors --json
./target/release/ospfctl --socket /tmp/ospf-r1.sock routes --json
sudo ip -n r1 route show proto 188
sudo ip netns exec r1 ping -c 2 10.255.0.2
```

---

## Control CLI (`ospfctl`)

```bash
ospfctl --socket /run/ospf/r1.sock health --json
ospfctl --socket /run/ospf/r1.sock neighbors --json
ospfctl --socket /run/ospf/r1.sock lsdb --json
ospfctl --socket /run/ospf/r1.sock routes --json
ospfctl --socket /run/ospf/r1.sock snapshot --json
ospfctl --socket /run/ospf/r1.sock reload
```

## Live Configuration Reload

Edit the YAML/JSON config file on disk, then either:
- Run `ospfctl --socket /run/ospf/r1.sock reload`, or
- Send `SIGHUP` to `ospfd` (`kill -HUP <pid>`).

`ospfd` re-validates the file, re-discovers kernel interfaces, updates interface metrics/timers, re-originates self-LSAs, and runs incremental SPF without tearing down unaffected `Full` adjacencies.

## Graceful Shutdown

Sending `SIGTERM` or `SIGINT` causes `ospfd` to withdraw all kernel routes it installed (`RTPROT_OSPF = 188`), remove its control socket, and exit cleanly.
