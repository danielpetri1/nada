use clap::{builder::TypedValueParser, Parser, Subcommand, ValueEnum};
use noq::congestion::{Bbr3Config, ControllerFactory, CubicConfig, NewRenoConfig};
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_RELAY_ADDRESS: &str = "[::1]:443";

/// Nada's command-line entry point.
#[derive(Parser, Debug)]
#[command(name = "nada", version, about = "Tunnel TCP, UDP, and IP over HTTP/3")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run the HTTP/3 MASQUE relay.
    Relay(RelayArgs),
}

#[derive(clap::Args, Debug, Clone)]
pub struct RelayArgs {
    /// Local UDP address and port on which to accept QUIC connections.
    #[arg(long, env = "RELAY_ADDRESS", value_name = "ADDRESS", default_value = DEFAULT_RELAY_ADDRESS)]
    pub listen: SocketAddr,

    /// Minimum UDP receive buffer request in bytes for the endpoint and each CONNECT-UDP socket.
    /// Use 0 to keep the system default. Linux caps the request at net.core.rmem_max.
    #[arg(long, env = "RELAY_UDP_RECV_BUFFER", value_name = "BYTES", default_value_t = 8 * 1024 * 1024, value_parser = clap::value_parser!(u32).range(..=i32::MAX as i64))]
    pub udp_recv_buffer: u32,

    /// Negotiate QUIC multipath with one primary path and extra paths for failover.
    #[arg(long)]
    pub multipath: bool,

    /// Maximum concurrent QUIC paths per connection, including the primary.
    #[arg(long, requires = "multipath", default_value_t = 2, value_parser = clap::value_parser!(u32).range(2..))]
    pub max_paths: u32,

    /// Path to the TLS certificate.
    #[arg(long, env = "RELAY_CERT")]
    pub cert: PathBuf,

    /// Path to the private TLS key.
    #[arg(long, env = "RELAY_KEY")]
    pub key: PathBuf,

    /// Transport for UDP and IP tunnel replies.
    #[arg(long, value_enum, default_value = "auto")]
    pub substrate: Substrate,

    /// QUIC congestion controller (`bbr3`, `cubic`, or `newreno`).
    #[arg(
        long,
        env = "NADA_CC",
        value_enum,
        ignore_case = true,
        default_value_t = CongestionController::Bbr3
    )]
    pub cc: CongestionController,

    /// Timeout in seconds for peer settings, destination DNS, or establishing a TCP connection.
    #[arg(long, default_value = "10", value_parser = clap::value_parser!(u64).range(1..).map(Duration::from_secs))]
    pub connect_timeout: Duration,

    /// Allowed destination ports. Repeat the flag or separate ports with commas. An empty value allows every port.
    #[arg(
        long = "connect-port",
        env = "RELAY_CONNECT_PORTS",
        value_name = "PORTS",
        default_value = "53,80,443"
    )]
    pub connect_ports: Vec<ConnectPorts>,

    /// Attach an existing Linux TUN and assign its peer address(es) to one CONNECT-IP session. Repeat per interface.
    #[arg(
        long,
        env = "RELAY_CONNECT_IP",
        value_name = "TUN=PEER[+PEER]",
        value_delimiter = ','
    )]
    pub connect_ip: Vec<IpInterface>,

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

#[derive(Debug, Clone)]
pub struct IpInterface {
    pub name: String,
    pub peers: Vec<IpAddr>,
}

fn interface_name(value: &str) -> Result<String, &'static str> {
    if value.is_empty()
        || value.len() > 15
        || matches!(value, "." | "..")
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    {
        return Err("expected a Linux interface name of 1 to 15 letters, digits, dots, underscores or hyphens");
    }
    Ok(value.to_owned())
}

impl FromStr for IpInterface {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (name, values) = value.split_once('=').ok_or("expected TUN=PEER[+PEER]")?;
        let mut peers: Vec<IpAddr> = Vec::new();
        for value in values.split('+') {
            let peer: IpAddr = value
                .parse()
                .map_err(|_| "expected an IPv4 or IPv6 peer address")?;
            if peer.is_unspecified()
                || peer.is_loopback()
                || peer.is_multicast()
                || matches!(peer, IpAddr::V4(v4) if v4.is_broadcast())
                || matches!(peer, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
            {
                return Err("expected a unicast peer address");
            }
            if peers.iter().any(|ip| ip.is_ipv4() == peer.is_ipv4()) {
                return Err("each TUN accepts one address per IP version");
            }
            peers.push(peer);
        }
        Ok(Self {
            name: interface_name(name)?,
            peers,
        })
    }
}

impl RelayArgs {
    pub fn validate_interfaces(&self) -> Result<(), &'static str> {
        if self.connect_ip.is_empty() {
            return Ok(());
        }
        if !cfg!(target_os = "linux") {
            return Err("CONNECT-IP forwarding requires Linux");
        }
        let mut names = HashSet::new();
        let mut peers = HashSet::new();
        for ip in &self.connect_ip {
            if !names.insert(&ip.name) {
                return Err("each CONNECT-IP tunnel needs a distinct interface");
            }
            if !ip.peers.iter().all(|addr| peers.insert(*addr)) {
                return Err("each CONNECT-IP interface needs a unique peer address");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Substrate {
    /// Prefer QUIC DATAGRAM frames when negotiated, falling back to capsules.
    Auto,
    /// Send DATAGRAM capsules over the request stream.
    Reliable,
    /// Require QUIC DATAGRAM support to establish a datagram-based tunnel.
    Unreliable,
}

impl fmt::Display for Substrate {
    /// Print the value as it is spelled on the command line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = self.to_possible_value().expect("no variant is skipped");
        f.write_str(value.get_name())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CongestionController {
    /// BBRv3 congestion control.
    Bbr3,
    /// RFC 8312 CUBIC congestion control.
    Cubic,
    /// RFC 6582 / RFC 9002 NewReno congestion control.
    #[value(name = "newreno", alias = "new-reno", alias = "new_reno")]
    NewReno,
}

impl CongestionController {
    /// Build a `noq` congestion controller factory for the selected algorithm.
    pub fn factory(self) -> Arc<dyn ControllerFactory + Send + Sync + 'static> {
        match self {
            Self::Bbr3 => Arc::new(Bbr3Config::default()),
            Self::Cubic => Arc::new(CubicConfig::default()),
            Self::NewReno => Arc::new(NewRenoConfig::default()),
        }
    }
}

impl fmt::Display for CongestionController {
    /// Print the value as it is spelled on the command line.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = self.to_possible_value().expect("no variant is skipped");
        f.write_str(value.get_name())
    }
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
    fn relay_substrate_defaults_to_auto_and_accepts_explicit_modes() {
        assert_eq!(parse_relay(&[]).unwrap().substrate, Substrate::Auto);
        for (value, substrate) in [
            ("auto", Substrate::Auto),
            ("reliable", Substrate::Reliable),
            ("unreliable", Substrate::Unreliable),
        ] {
            assert_eq!(
                parse_relay(&["--substrate", value]).unwrap().substrate,
                substrate
            );
            assert_eq!(substrate.to_string(), value);
        }
    }

    #[test]
    fn connect_timeout_is_a_positive_number_of_seconds() {
        assert_eq!(
            parse_relay(&[]).unwrap().connect_timeout,
            Duration::from_secs(10)
        );
        assert_eq!(
            parse_relay(&["--connect-timeout", "3"])
                .unwrap()
                .connect_timeout,
            Duration::from_secs(3)
        );
        for value in ["0", "-1", "1.5", "1s"] {
            assert!(
                parse_relay(&["--connect-timeout", value]).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn parses_dual_stack_and_single_family_interfaces() {
        let relay = parse_relay(&[
            "--connect-ip",
            "tun0=192.0.2.2+2001:db8::2,tun1=2001:db8::3",
        ])
        .unwrap();
        assert_eq!(relay.connect_ip[0].peers.len(), 2);
        assert_eq!(
            relay.connect_ip[1].peers,
            ["2001:db8::3".parse::<IpAddr>().unwrap()]
        );
        for entry in [
            "tun0",
            "../tun=192.0.2.1",
            "tun0=::",
            "tun0=::ffff:192.0.2.2",
            "tun0=ff02::1",
            "tun0=192.0.2.2+192.0.2.3",
        ] {
            assert!(parse_relay(&["--connect-ip", entry]).is_err(), "{entry}");
        }
    }

    #[test]
    fn relay_rejects_the_removed_reliable_flag() {
        assert_eq!(
            parse_relay(&["--reliable"]).unwrap_err().kind(),
            clap::error::ErrorKind::UnknownArgument
        );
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

    #[test]
    fn relay_cc_defaults_to_bbr3_and_builds_each_controller() {
        use clap::CommandFactory;
        use noq::congestion::{Bbr3, Cubic, NewReno};
        use std::ffi::OsStr;
        use std::time::Instant;

        let command = Cli::command();
        let relay_cmd = command.find_subcommand("relay").unwrap();
        let cc_arg = relay_cmd
            .get_arguments()
            .find(|a| a.get_id() == "cc")
            .unwrap();
        assert_eq!(cc_arg.get_env(), Some(OsStr::new("NADA_CC")));
        assert_eq!(cc_arg.get_default_values(), [OsStr::new("bbr3")]);

        if std::env::var_os("NADA_CC").is_none() {
            assert_eq!(parse_relay(&[]).unwrap().cc, CongestionController::Bbr3);
        }

        for (value, expected, canonical) in [
            ("bbr3", CongestionController::Bbr3, "bbr3"),
            ("BBR3", CongestionController::Bbr3, "bbr3"),
            ("cubic", CongestionController::Cubic, "cubic"),
            ("Cubic", CongestionController::Cubic, "cubic"),
            ("newreno", CongestionController::NewReno, "newreno"),
            ("new-reno", CongestionController::NewReno, "newreno"),
            ("new_reno", CongestionController::NewReno, "newreno"),
            ("NewReno", CongestionController::NewReno, "newreno"),
        ] {
            let parsed = parse_relay(&["--cc", value]).unwrap().cc;
            assert_eq!(parsed, expected, "{value}");
            assert_eq!(parsed.to_string(), canonical, "{value}");
        }

        for invalid in ["", "bbr", "bbr2", "reno", "unknown"] {
            assert!(parse_relay(&["--cc", invalid]).is_err(), "{invalid}");
        }

        let now = Instant::now();
        assert!(CongestionController::Bbr3
            .factory()
            .build(now, 1200)
            .into_any()
            .is::<Bbr3>());
        assert!(CongestionController::Cubic
            .factory()
            .build(now, 1200)
            .into_any()
            .is::<Cubic>());
        assert!(CongestionController::NewReno
            .factory()
            .build(now, 1200)
            .into_any()
            .is::<NewReno>());
    }
}
