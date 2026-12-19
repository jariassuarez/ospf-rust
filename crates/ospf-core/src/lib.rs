//! Sans-I/O OSPFv2/OSPFv3 protocol engine: FSMs, LSDB, flooding, SPF, and RIB diffing.

pub mod engine;
pub mod spf;
pub mod types;

pub use engine::{OspfAction, OspfEngine, OspfEvent};
pub use spf::{SpfDelay, compute_spf_v2, compute_spf_v3, diff_rib};
pub use types::{
    EngineConfig, EngineSnapshot, FibUpdate, InterfaceConfig, LsdbEntrySnapshot, NeighborSnapshot,
    NeighborState, NetworkType, Nexthop, RouteEntry, SpfDelayConfig,
};
