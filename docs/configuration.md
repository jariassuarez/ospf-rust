# Configuration Reference — `ospf-rust`

`ospfd` reads a declarative **YAML** (`.yaml` / `.yml`) or **JSON** (`.json`) configuration file. Unknown keys are rejected (`deny_unknown_fields`) so typos fail fast at startup or reload.

---

## Minimal Example (IPv4 Point-to-Point)

```yaml
router_id: 10.255.0.1
interfaces:
  - name: lo
    passive: true
  - name: eth0
```

## Full Dual-Stack Example (OSPFv2 + OSPFv3)

```yaml
router_id: 10.255.0.1
area: 0.0.0.0
ipv6: true
redistribute_connected: true
hello_interval: 2
dead_interval: 6

spf_delay:
  init_delay_ms: 50
  short_delay_ms: 100
  long_delay_ms: 2000
  holddown_ms: 2000
  time_to_learn_ms: 500

interfaces:
  - name: lo
    passive: true
  - name: eth0
    cost: 10
    network_type: point-to-point
  - name: eth1
    cost: 20
    hello_interval: 1
    dead_interval: 3
    network_type: point-to-point
```

## JSON Example

```json
{
  "router_id": "10.255.0.1",
  "area": "0.0.0.0",
  "ipv6": false,
  "interfaces": [
    { "name": "lo", "passive": true },
    { "name": "eth0", "cost": 10 }
  ]
}
```

---

## Top-Level Fields

| Field | Type | Required | Default | Description |
| :--- | :--- | :---: | :--- | :--- |
| `router_id` | IPv4 string | Yes | — | 32-bit OSPF Router ID. Must not be `0.0.0.0`. |
| `area` | IPv4 string | No | `0.0.0.0` | Default OSPF area ID for interfaces that do not override `area`. |
| `ipv6` | bool | No | `false` | Enable OSPFv3 (RFC 5340) alongside OSPFv2 (RFC 2328). |
| `redistribute_connected` | bool | No | `true` | Advertise connected prefixes as AS-External LSAs. |
| `hello_interval` | `u16` (seconds) | No | `2` | Default Hello interval. Must be `>= 1`. |
| `dead_interval` | `u32` (seconds) | No | `6` | Default Router Dead interval. Must be strictly greater than `hello_interval`. |
| `spf_delay` | object | No | See below | IETF RFC 8405 SPF delay backoff timers. |
| `interfaces` | list | Yes | — | Non-empty list of participating Linux interfaces. Names must be unique. |

## `spf_delay` Fields (RFC 8405)

| Field | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `init_delay_ms` | `u64` | `50` | Delay before the first SPF run after a quiet period. |
| `short_delay_ms` | `u64` | `100` | Delay during transient topology bursts (`ShortWait`). |
| `long_delay_ms` | `u64` | `2000` | Delay during sustained instability (`LongWait`). |
| `holddown_ms` | `u64` | `2000` | Quiet period required before resetting back to `Quiet`. |
| `time_to_learn_ms` | `u64` | `500` | Window before escalating from `ShortWait` to `LongWait`. |

## `interfaces[]` Fields

| Field | Type | Required | Default | Description |
| :--- | :--- | :---: | :--- | :--- |
| `name` | string | Yes | — | Linux interface name (e.g. `lo`, `eth0`). Must be non-empty and unique. |
| `area` | IPv4 string | No | Top-level `area` | Per-interface OSPF area override. |
| `cost` | `u16` | No | `10` | OSPF interface metric. Must be `>= 1` on non-passive interfaces. |
| `hello_interval` | `u16` (seconds) | No | Top-level `hello_interval` | Per-interface Hello interval override. |
| `dead_interval` | `u32` (seconds) | No | Top-level `dead_interval` | Per-interface Dead interval override. Must be `> hello_interval`. |
| `priority` | `u8` | No | `1` | Router priority for broadcast DR/BDR election (`0` = ineligible). |
| `network_type` | enum | No | `point-to-point` | Either `point-to-point` or `broadcast`. |
| `passive` | bool | No | `false` | Advertise the interface subnet as a stub without sending or accepting Hellos (typical for `lo`). |

---

## Validation Rules

`ospfd` rejects the configuration if any of the following hold:
- `router_id` is `0.0.0.0`.
- `hello_interval == 0` or `dead_interval <= hello_interval` (globally or on any interface).
- `interfaces` is empty, contains an empty `name`, or has duplicate interface names.
- Any non-passive interface has `cost == 0`.
- Any unknown key is present in YAML or JSON.
