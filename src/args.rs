use clap::{Parser, Subcommand};
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::str::FromStr;

const DEFAULT_RELAY_ADDRESS: &str = "[::1]:443";

/// Nada's command-line entry point.
#[derive(Parser, Debug)]
#[command(
    name = "nada",
    version,
    about = "Forward TCP and UDP over HTTP/3 using CONNECT and CONNECT-UDP"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run a relay that accepts CONNECT and CONNECT-UDP requests over HTTP/3.
    Relay(RelayArgs),
}

#[derive(clap::Args, Debug, Clone)]
pub struct RelayArgs {
    /// Local UDP address and port on which to accept QUIC connections.
    #[arg(long, env = "RELAY_ADDRESS", value_name = "ADDRESS", default_value = DEFAULT_RELAY_ADDRESS)]
    pub listen: SocketAddr,

    /// Path to the TLS certificate.
    #[arg(long, env = "RELAY_CERT")]
    pub cert: PathBuf,

    /// Path to the private TLS key.
    #[arg(long, env = "RELAY_KEY")]
    pub key: PathBuf,

    /// Send all relay-to-client UDP payloads in reliable DATAGRAM capsules.
    #[arg(long)]
    pub reliable: bool,

    /// Time allowed for destination DNS resolution and, for TCP tunnels, connecting to the destination.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..))]
    pub connect_timeout: u64,

    /// Allowed destination ports, or "all"; explicit values replace the environment/default list.
    #[arg(long = "connect-port", env = "RELAY_CONNECT_PORTS", value_name = "PORT|all", value_delimiter = ',', default_values = ["53", "80", "443"])]
    pub connect_ports: Vec<ConnectPort>,

    /// Log verbosity.
    #[arg(long, visible_alias = "loglevel", default_value = "info", value_parser = ["off", "info", "debug", "trace"])]
    pub log_level: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectPort {
    All,
    Port(NonZeroU16),
}

impl FromStr for ConnectPort {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "all" {
            return Ok(Self::All);
        }
        value
            .parse::<NonZeroU16>()
            .map(Self::Port)
            .map_err(|_| "expected 'all' or a port from 1 to 65535")
    }
}

impl ConnectPort {
    pub fn allows(self, port: u16) -> bool {
        port != 0
            && match self {
                Self::All => true,
                Self::Port(allowed) => allowed.get() == port,
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_ports_are_explicit_and_replace_defaults() {
        let Command::Relay(default) = Cli::try_parse_from([
            "nada",
            "relay",
            "--cert",
            "unused-cert",
            "--key",
            "unused-key",
        ])
        .unwrap()
        .command;
        assert_eq!(default.listen, "[::1]:443".parse::<SocketAddr>().unwrap());
        assert_eq!(
            default.connect_ports,
            [53, 80, 443].map(|port| ConnectPort::Port(NonZeroU16::new(port).unwrap()))
        );
        let Command::Relay(custom) = Cli::try_parse_from([
            "nada",
            "relay",
            "--cert",
            "unused-cert",
            "--key",
            "unused-key",
            "--connect-port",
            "53",
            "--connect-port",
            "8443",
        ])
        .unwrap()
        .command;
        assert_eq!(
            custom.connect_ports,
            [53, 8443].map(|port| ConnectPort::Port(NonZeroU16::new(port).unwrap()))
        );
        let Command::Relay(comma_separated) = Cli::try_parse_from([
            "nada",
            "relay",
            "--cert",
            "unused-cert",
            "--key",
            "unused-key",
            "--connect-port",
            "53,8443",
        ])
        .unwrap()
        .command;
        assert_eq!(comma_separated.connect_ports, custom.connect_ports);
        for port in [
            "0",
            "65536",
            "-1",
            "53,0",
            "53,65536",
            "53,invalid",
            "*",
            "1-65535",
        ] {
            assert!(Cli::try_parse_from([
                "nada",
                "relay",
                "--cert",
                "unused-cert",
                "--key",
                "unused-key",
                "--connect-port",
                port,
            ])
            .is_err());
        }
    }

    #[test]
    fn relay_all_ports_and_explicit_overrides() {
        let Command::Relay(all) = Cli::try_parse_from([
            "nada",
            "relay",
            "--cert",
            "unused-cert",
            "--key",
            "unused-key",
            "--connect-port",
            "all",
        ])
        .unwrap()
        .command;
        assert_eq!(all.connect_ports, [ConnectPort::All]);
        for port in 1..=u16::MAX {
            assert!(all.connect_ports.iter().any(|rule| rule.allows(port)));
        }
        assert!(!ConnectPort::All.allows(0));

        let Command::Relay(restricted) = Cli::try_parse_from([
            "nada",
            "relay",
            "--cert",
            "unused-cert",
            "--key",
            "unused-key",
            "--connect-port",
            "443",
        ])
        .unwrap()
        .command;
        assert_eq!(
            restricted.connect_ports,
            [ConnectPort::Port(NonZeroU16::new(443).unwrap())]
        );
        assert!(restricted.connect_ports[0].allows(443));
        assert!(!restricted.connect_ports[0].allows(4432));
    }
}
