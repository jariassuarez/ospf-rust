//! Error types for `ospf-net`.

use thiserror::Error;

/// Errors produced by Linux raw socket transport, netns entry, or Netlink FIB operations.
#[derive(Debug, Error)]
pub enum NetError {
    /// OS / socket I/O error.
    #[error("network I/O error ({context}): {source}")]
    Io {
        /// Operation description.
        context: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// `nix` syscall error.
    #[error("syscall error ({context}): {source}")]
    Nix {
        /// Operation description.
        context: String,
        /// Underlying errno.
        #[source]
        source: nix::Error,
    },
    /// `rtnetlink` error.
    #[error("rtnetlink error ({context}): {source}")]
    Rtnetlink {
        /// Operation description.
        context: String,
        /// Underlying rtnetlink error.
        #[source]
        source: rtnetlink::Error,
    },
    /// Requested interface was not found in the kernel.
    #[error("interface not found: {0}")]
    InterfaceNotFound(String),
}
