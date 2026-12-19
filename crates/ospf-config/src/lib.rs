//! Declarative YAML/JSON configuration schema and validator for `ospfd`.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors returned when loading or validating an `ospfd` configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Underlying filesystem error.
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    /// YAML deserialization error.
    #[error("invalid YAML config: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    /// JSON deserialization error.
    #[error("invalid JSON config: {0}")]
    Json(#[from] serde_json::Error),
    /// Semantic validation failure.
    #[error("invalid OSPF configuration: {0}")]
    Validation(String),
}

/// Interface network type in config files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConfigNetworkType {
    /// Point-to-point link.
    #[default]
    PointToPoint,
    /// Broadcast multi-access link.
    Broadcast,
}

/// IETF RFC 8405 SPF delay timers in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpfDelayFileConfig {
    /// Initial delay before first SPF run (ms).
    #[serde(default = "default_init_delay")]
    pub init_delay_ms: u64,
    /// Short delay during transient bursts (ms).
    #[serde(default = "default_short_delay")]
    pub short_delay_ms: u64,
    /// Long delay during sustained instability (ms).
    #[serde(default = "default_long_delay")]
    pub long_delay_ms: u64,
    /// Holddown timer before returning to Quiet state (ms).
    #[serde(default = "default_holddown")]
    pub holddown_ms: u64,
    /// Time-to-learn window before entering `LongWait` (ms).
    #[serde(default = "default_time_to_learn")]
    pub time_to_learn_ms: u64,
}

impl Default for SpfDelayFileConfig {
    fn default() -> Self {
        Self {
            init_delay_ms: default_init_delay(),
            short_delay_ms: default_short_delay(),
            long_delay_ms: default_long_delay(),
            holddown_ms: default_holddown(),
            time_to_learn_ms: default_time_to_learn(),
        }
    }
}

const fn default_init_delay() -> u64 {
    50
}
const fn default_short_delay() -> u64 {
    100
}
const fn default_long_delay() -> u64 {
    2000
}
const fn default_holddown() -> u64 {
    2000
}
const fn default_time_to_learn() -> u64 {
    500
}
const fn default_area() -> Ipv4Addr {
    Ipv4Addr::UNSPECIFIED
}
const fn default_hello_interval() -> u16 {
    2
}
const fn default_dead_interval() -> u32 {
    6
}
const fn default_cost() -> u16 {
    10
}
const fn default_priority() -> u8 {
    1
}
const fn default_true() -> bool {
    true
}

/// Per-interface OSPF configuration block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceFileConfig {
    /// Linux interface name (e.g. `lo`, `eth0`).
    pub name: String,
    /// Optional per-interface area override.
    #[serde(default)]
    pub area: Option<Ipv4Addr>,
    /// OSPF link cost (`1..=65535`).
    #[serde(default = "default_cost")]
    pub cost: u16,
    /// Optional per-interface hello interval override (seconds).
    #[serde(default)]
    pub hello_interval: Option<u16>,
    /// Optional per-interface dead interval override (seconds).
    #[serde(default)]
    pub dead_interval: Option<u32>,
    /// Router priority (0..=255).
    #[serde(default = "default_priority")]
    pub priority: u8,
    /// Network type (`point-to-point` or `broadcast`).
    #[serde(default)]
    pub network_type: ConfigNetworkType,
    /// Passive interface (advertised as stub without sending Hellos).
    #[serde(default)]
    pub passive: bool,
}

/// Top-level `ospfd` configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OspfConfig {
    /// 32-bit OSPF Router ID (must be non-zero).
    pub router_id: Ipv4Addr,
    /// Default OSPF area ID (default `0.0.0.0`).
    #[serde(default = "default_area")]
    pub area: Ipv4Addr,
    /// Enable OSPFv3 (IPv6) alongside OSPFv2 (IPv4).
    #[serde(default)]
    pub ipv6: bool,
    /// Redistribute connected non-OSPF prefixes as external LSAs.
    #[serde(default = "default_true")]
    pub redistribute_connected: bool,
    /// Default hello interval in seconds.
    #[serde(default = "default_hello_interval")]
    pub hello_interval: u16,
    /// Default dead interval in seconds.
    #[serde(default = "default_dead_interval")]
    pub dead_interval: u32,
    /// IETF RFC 8405 SPF delay parameters.
    #[serde(default)]
    pub spf_delay: SpfDelayFileConfig,
    /// Participating interfaces.
    pub interfaces: Vec<InterfaceFileConfig>,
}

impl OspfConfig {
    /// Parse and validate configuration from a YAML string.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on syntax or semantic validation failure.
    pub fn from_yaml_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = serde_yaml_ng::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Parse and validate configuration from a JSON string.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on syntax or semantic validation failure.
    pub fn from_json_str(input: &str) -> Result<Self, ConfigError> {
        let cfg: Self = serde_json::from_str(input)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load and validate configuration from a YAML or JSON file path.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] on I/O, parse, or validation error.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path)?;
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            Self::from_json_str(&text)
        } else {
            Self::from_yaml_str(&text)
        }
    }

    /// Validate semantic invariants of this configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Validation`] if any invariant is violated.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.router_id.is_unspecified() {
            return Err(ConfigError::Validation(
                "router_id must not be 0.0.0.0".to_string(),
            ));
        }
        if self.hello_interval == 0 {
            return Err(ConfigError::Validation(
                "hello_interval must be >= 1".to_string(),
            ));
        }
        if self.dead_interval <= u32::from(self.hello_interval) {
            return Err(ConfigError::Validation(
                "dead_interval must be strictly greater than hello_interval".to_string(),
            ));
        }
        if self.interfaces.is_empty() {
            return Err(ConfigError::Validation(
                "at least one interface must be configured".to_string(),
            ));
        }
        let mut seen = BTreeSet::new();
        for iface in &self.interfaces {
            if iface.name.trim().is_empty() {
                return Err(ConfigError::Validation(
                    "interface name must not be empty".to_string(),
                ));
            }
            if !seen.insert(iface.name.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate interface name: {}",
                    iface.name
                )));
            }
            let hi = iface.hello_interval.unwrap_or(self.hello_interval);
            let di = iface.dead_interval.unwrap_or(self.dead_interval);
            if hi == 0 || di <= u32::from(hi) {
                return Err(ConfigError::Validation(format!(
                    "interface {} has invalid hello/dead intervals ({hi}/{di})",
                    iface.name
                )));
            }
            if !iface.passive && iface.cost == 0 {
                return Err(ConfigError::Validation(format!(
                    "non-passive interface {} must have cost >= 1",
                    iface.name
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_config_parses_and_validates() {
        let yaml = r"
router_id: 10.255.0.1
area: 0.0.0.0
ipv6: true
hello_interval: 2
dead_interval: 6
interfaces:
  - name: lo
    passive: true
  - name: eth0
    cost: 10
    network_type: point-to-point
";
        let cfg = OspfConfig::from_yaml_str(yaml);
        assert!(cfg.is_ok());
        if let Ok(c) = cfg {
            assert_eq!(c.router_id, Ipv4Addr::new(10, 255, 0, 1));
            assert!(c.ipv6);
            assert_eq!(c.interfaces.len(), 2);
        }
    }

    #[test]
    fn rejects_invalid_router_id_and_duplicate_interfaces() {
        let bad_rid = "router_id: 0.0.0.0\ninterfaces:\n  - name: eth0\n";
        assert!(OspfConfig::from_yaml_str(bad_rid).is_err());

        let dup = "router_id: 1.1.1.1\ninterfaces:\n  - name: eth0\n  - name: eth0\n";
        assert!(OspfConfig::from_yaml_str(dup).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let unknown = "router_id: 1.1.1.1\nlegacy_option: true\ninterfaces:\n  - name: eth0\n";
        assert!(OspfConfig::from_yaml_str(unknown).is_err());
    }

    #[test]
    fn json_and_file_loading_and_validation_edges() {
        let json = r#"{"router_id":"2.2.2.2","interfaces":[{"name":"eth0","cost":5}]}"#;
        let cfg = OspfConfig::from_json_str(json);
        assert!(cfg.is_ok());

        let dir = tempfile::tempdir();
        assert!(dir.is_ok());
        if let Ok(d) = dir {
            let yaml_path = d.path().join("ospf.yaml");
            let json_path = d.path().join("ospf.json");
            let _ = std::fs::write(
                &yaml_path,
                "router_id: 1.1.1.1\ninterfaces:\n  - name: eth0\n",
            );
            let _ = std::fs::write(&json_path, json);
            assert!(OspfConfig::from_file(&yaml_path).is_ok());
            assert!(OspfConfig::from_file(&json_path).is_ok());
        }

        // Invalid intervals & empty interfaces & zero cost
        assert!(
            OspfConfig::from_yaml_str(
                "router_id: 1.1.1.1\nhello_interval: 0\ninterfaces:\n  - name: eth0\n"
            )
            .is_err()
        );
        assert!(OspfConfig::from_yaml_str("router_id: 1.1.1.1\nhello_interval: 5\ndead_interval: 5\ninterfaces:\n  - name: eth0\n").is_err());
        assert!(OspfConfig::from_yaml_str("router_id: 1.1.1.1\ninterfaces: []\n").is_err());
        assert!(
            OspfConfig::from_yaml_str("router_id: 1.1.1.1\ninterfaces:\n  - name: \"\"\n").is_err()
        );
        assert!(
            OspfConfig::from_yaml_str(
                "router_id: 1.1.1.1\ninterfaces:\n  - name: eth0\n    cost: 0\n"
            )
            .is_err()
        );
        assert!(OspfConfig::from_yaml_str("router_id: 1.1.1.1\ninterfaces:\n  - name: eth0\n    hello_interval: 10\n    dead_interval: 5\n").is_err());
    }

    #[test]
    fn bundled_example_configs_validate() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
        for name in ["minimal.yaml", "dual-stack.yaml"] {
            let p = root.join(name);
            assert!(
                OspfConfig::from_file(&p).is_ok(),
                "example config {} failed validation",
                p.display()
            );
        }
    }
}
