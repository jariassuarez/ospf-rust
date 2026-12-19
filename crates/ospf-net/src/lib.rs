//! Linux raw IPv4/IPv6 protocol-89 transport, rtnetlink FIB backend, and netns entry.

pub mod error;
pub mod fib;
pub mod transport;

pub use error::NetError;
pub use fib::{
    FakeFibBackend, FibBackend, KernelInterface, RTPROT_OSPF, RtnetlinkFibBackend,
    discover_interfaces,
};
pub use transport::{RawOspfV4Socket, RawOspfV6Socket, enter_netns};
