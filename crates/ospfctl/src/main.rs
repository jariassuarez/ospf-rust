//! Control CLI (`ospfctl`) for inspecting and reloading a running `ospfd` instance.

use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand};
use ospf_rpc::{RpcRequest, send_request};

/// Control CLI for `ospfd`.
#[derive(Debug, Parser)]
#[command(name = "ospfctl", version, about)]
struct Cli {
    /// Path to `ospfd` Unix control socket.
    #[arg(short, long, global = true, default_value = "/run/ospfd.sock")]
    socket: PathBuf,
    /// Pretty-print JSON output.
    #[arg(long, global = true)]
    json: bool,
    /// Command to execute.
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Check daemon health and summary counters.
    Health,
    /// Display active OSPFv2/OSPFv3 neighbors.
    Neighbors,
    /// Display LSDB entries.
    Lsdb,
    /// Display routes computed and installed by `ospfd`.
    Routes,
    /// Display full daemon snapshot.
    Snapshot,
    /// Trigger live configuration reload.
    Reload,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let req = match cli.command {
        Command::Health => RpcRequest::Health,
        Command::Neighbors => RpcRequest::Neighbors,
        Command::Lsdb => RpcRequest::Lsdb,
        Command::Routes => RpcRequest::Routes,
        Command::Snapshot => RpcRequest::Snapshot,
        Command::Reload => RpcRequest::Reload,
    };
    let data = send_request(&cli.socket, &req).await?;
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&data)?);
    } else {
        println!("{}", serde_json::to_string(&data)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_all_subcommands() {
        for sub in [
            "health",
            "neighbors",
            "lsdb",
            "routes",
            "snapshot",
            "reload",
        ] {
            let before = Cli::try_parse_from(["ospfctl", "--socket", "/tmp/a.sock", "--json", sub]);
            assert!(before.is_ok(), "failed to parse subcommand {sub}");
            let after = Cli::try_parse_from(["ospfctl", "--socket", "/tmp/a.sock", sub, "--json"]);
            assert!(after.is_ok(), "failed to parse trailing --json for {sub}");
        }
    }
}
