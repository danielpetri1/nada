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

    /// Force CONNECT-UDP replies to use reliable DATAGRAM capsules.
    #[arg(long)]
    pub reliable: bool,

    /// Timeout in seconds for peer settings, destination DNS, or establishing a TCP connection.
    #[arg(long, default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..))]
    pub connect_timeout: u64,

    /// Allowed destination ports. Repeat the flag or separate ports with commas. An empty value allows every port.
    #[arg(
        long = "connect-port",
        env = "RELAY_CONNECT_PORTS",
        value_name = "PORTS",
        default_value = "53,80,443"
    )]
    pub connect_ports: Vec<ConnectPorts>,

    /// Log verbosity.
    #[arg(long, visible_alias = "loglevel", default_value = "info", value_parser = ["off", "info", "debug", "trace"])]
    pub log_level: String,

    /// Append TLS session secrets to the checkout's secrets/tls-relay.key file.
    #[arg(long)]
    pub log_keys: bool,

    /// Write per-connection QUIC traces to the checkout's qlog/ directory.
    #[arg(long)]
    pub qlog: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectPorts {
    All,
    Only(Vec<NonZeroU16>),
}

impl FromStr for ConnectPorts {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.is_empty() {
            return Ok(Self::All);
        }
        let mut all = false;
        let mut ports = Vec::new();
        for entry in value.split(',') {
            if entry == "all" {
                all = true;
            } else {
                let port = entry.parse::<NonZeroU16>().map_err(|_| {
                    "expected ports from 1 to 65535, or an empty value to allow every port"
                })?;
                ports.push(port);
            }
        }
        Ok(if all { Self::All } else { Self::Only(ports) })
    }
}

impl ConnectPorts {
    pub fn allows(&self, port: u16) -> bool {
        NonZeroU16::new(port).is_some_and(|port| match self {
            Self::All => true,
            Self::Only(ports) => ports.contains(&port),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_relay(options: &[&str]) -> Result<RelayArgs, clap::Error> {
        let Command::Relay(args) = Cli::try_parse_from(
            [
                "nada",
                "relay",
                "--cert",
                "unused-cert",
                "--key",
                "unused-key",
            ]
            .into_iter()
            .chain(options.iter().copied()),
        )?
        .command;
        Ok(args)
    }

    fn allows(args: &RelayArgs, port: u16) -> bool {
        args.connect_ports.iter().any(|rule| rule.allows(port))
    }

    #[test]
    fn reliable_is_an_explicit_relay_override() {
        assert!(!parse_relay(&[]).unwrap().reliable);
        assert!(parse_relay(&["--reliable"]).unwrap().reliable);
    }

    #[test]
    fn relay_ports_are_explicit_and_replace_defaults() {
        let default = parse_relay(&[]).unwrap();
        assert_eq!(default.listen, "[::1]:443".parse::<SocketAddr>().unwrap());
        assert_eq!(
            default.connect_ports,
            ["53,80,443".parse::<ConnectPorts>().unwrap()]
        );

        for options in [
            &["--connect-port", "53", "--connect-port", "8443"][..],
            &["--connect-port", "53,8443"][..],
        ] {
            let custom = parse_relay(options).unwrap();
            assert!(allows(&custom, 53));
            assert!(allows(&custom, 8443));
            assert!(!allows(&custom, 443));
        }

        for value in [
            "0",
            "65536",
            "-1",
            "53,0",
            "53,65536",
            "53,invalid",
            "*",
            "1-65535",
            ",",
            "53,",
            ",53",
            "53,,443",
        ] {
            assert!(parse_relay(&["--connect-port", value]).is_err(), "{value}");
        }
    }

    #[test]
    fn an_explicitly_empty_port_list_allows_all_ports() {
        for value in ["", "all"] {
            let all = parse_relay(&["--connect-port", value]).unwrap();
            assert_eq!(all.connect_ports, [ConnectPorts::All]);
            assert!((1..=u16::MAX).all(|port| allows(&all, port)));
            assert!(!allows(&all, 0));
        }

        let restricted = parse_relay(&["--connect-port", "443"]).unwrap();
        assert!(allows(&restricted, 443));
        assert!(!allows(&restricted, 4432));
    }
}
