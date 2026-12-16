use crate::destination::{tcp_target, usable_address, Destination};
use clap::{
    builder::{ArgPredicate, TypedValueParser},
    Parser, Subcommand, ValueEnum,
};
use noq::congestion::{Bbr3Config, ControllerFactory, CubicConfig, NewRenoConfig};
use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

const DEFAULT_RELAY_ADDRESS: &str = "[::1]:443";
const DEFAULT_LOCAL_PROXY_ADDRESS: &str = "[::1]:18018";
const DEFAULT_TOKENS_FILE: &str = "secrets/tokens.txt";

/// Nada's command-line entry point.
#[derive(Parser, Debug)]
#[command(
    name = "nada",
    version,
    about = "Tunnel TCP, UDP, IP, and Ethernet over HTTP/3"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Print the eight-word code to stdout and the token's SHA-256 hash and Bearer header to stderr.
    Token {
        /// Append the token's SHA-256 hash to the relay's token file. An empty path skips saving.
        #[arg(long, env = "RELAY_TOKENS", value_name = "FILE", default_value = DEFAULT_TOKENS_FILE, value_parser = clap::builder::OsStringValueParser::new().map(PathBuf::from))]
        tokens: PathBuf,
    },
    /// Run the HTTP/3 MASQUE relay.
    Relay(Box<RelayArgs>),
    /// Connect a local TCP or UDP socket, TUN or TAP to a MASQUE relay.
    Client(Box<ClientArgs>),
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

    /// Accept client certificates signed by this CA instead of bearer tokens.
    #[arg(long, env = "RELAY_CLIENT_CA")]
    pub client_ca: Option<PathBuf>,

    /// Token file with one SHA-256 verifier per line. An empty path disables token authentication.
    #[arg(long, env = "RELAY_TOKENS", value_name = "FILE", default_value = DEFAULT_TOKENS_FILE, value_parser = clap::builder::OsStringValueParser::new().map(PathBuf::from))]
    pub tokens: PathBuf,

    /// Path to the private TLS key.
    #[arg(long, env = "RELAY_KEY")]
    pub key: PathBuf,

    /// Transport for UDP, IP, and Ethernet tunnel replies.
    #[arg(long, value_enum, default_value = "auto")]
    pub substrate: Substrate,

    /// QUIC congestion controller.
    #[arg(
        long,
        env = "NADA_CC",
        value_enum,
        ignore_case = true,
        default_value_t = CongestionController::Bbr3
    )]
    pub cc: CongestionController,

    /// Timeout in seconds for tunnel setup, peer settings, or destination DNS.
    #[arg(long, default_value = "10", value_parser = clap::value_parser!(u64).range(1..).map(Duration::from_secs))]
    pub connect_timeout: Duration,

    /// Log verbosity.
    #[arg(long, visible_alias = "loglevel", default_value = "info", value_parser = ["off", "info", "debug", "trace"])]
    pub log_level: String,

    /// Append TLS session secrets to the checkout's secrets/tls-relay.key file.
    #[arg(long)]
    pub log_keys: bool,

    /// Write per-connection QUIC traces to the checkout's qlog/ directory.
    #[arg(long)]
    pub qlog: bool,

    #[command(flatten, next_help_heading = "Tunnels (enable one or more)")]
    pub tunnels: RelayTunnels,
}

#[derive(clap::Args, Debug, Clone, Default)]
#[group(required = true, multiple = true)]
pub struct RelayTunnels {
    /// Enable CONNECT-UDP for these destination ports. Repeat, separate with commas, or use "all".
    #[arg(long = "connect-udp", env = "RELAY_CONNECT_UDP", value_name = "PORTS")]
    pub udp: Vec<ConnectPorts>,

    /// Enable CONNECT (TCP) for these destination ports. Repeat, separate with commas, or use "all".
    #[arg(long = "connect-tcp", env = "RELAY_CONNECT_TCP", value_name = "PORTS")]
    pub tcp: Vec<ConnectPorts>,

    /// Enable CONNECT-IP on a Linux TUN. Use PEER[+PEER] for remote access or LOCAL_CIDR+REMOTE_CIDR for two LANs. Repeat per interface.
    #[arg(
        long = "connect-ip",
        env = "RELAY_CONNECT_IP",
        value_name = "TUN=ADDRESSES",
        value_delimiter = ','
    )]
    pub ip: Vec<Interface>,

    /// Attach an existing Linux TAP to one CONNECT-Ethernet session. Repeat per interface.
    #[arg(
        long = "connect-ethernet",
        env = "RELAY_CONNECT_ETHERNET",
        value_name = "TAP",
        value_delimiter = ',',
        value_parser = tap_interface
    )]
    pub ethernet: Vec<Interface>,
}

#[derive(clap::Args, Debug)]
#[command(group(clap::ArgGroup::new("tunnel").required(true)
    .args(["connect_udp", "connect_tcp", "connect_ip", "connect_ethernet"])))]
pub struct ClientArgs {
    /// Local QUIC socket. Use a wildcard address for multiple source IPs.
    #[arg(long, default_value = "[::]:0")]
    pub bind: SocketAddr,
    /// Relay hostname or IP address. Defaults to port 443. Use [IPv6]:PORT for a custom port.
    #[arg(long, value_name = "HOST[:PORT]", value_parser = relay_address)]
    pub relay: Destination,
    /// Override the TLS server name and HTTP authority inferred from --relay.
    #[arg(long)]
    pub relay_name: Option<String>,
    /// Use these PEM trust anchors instead of the system trust store.
    #[arg(long)]
    pub relay_ca: Option<PathBuf>,
    /// Eight-word access code from 'nada token'. Quote the entire phrase.
    #[arg(long, env = "NADA_TOKEN", hide_env_values = true, value_name = "WORDS", value_parser = AccessCodeParser)]
    pub token: Option<http::HeaderValue>,
    /// PEM certificate chain for mutual TLS.
    #[arg(long, requires = "client_key")]
    pub client_cert: Option<PathBuf>,
    /// PEM private key for mutual TLS.
    #[arg(long, requires = "client_cert")]
    pub client_key: Option<PathBuf>,
    /// Backup relay address, paired by position with --extra-source.
    #[arg(long)]
    pub extra_relay: Vec<SocketAddr>,
    /// Backup path source address. Defaults to the primary relay if --extra-relay is absent.
    #[arg(long)]
    pub extra_source: Vec<IpAddr>,
    /// TCP destination at the relay. Each local connection opens a CONNECT request.
    #[arg(long, value_name = "IP:PORT")]
    pub connect_tcp: Option<SocketAddr>,
    /// Loopback TCP listen address. Defaults to [::1]:18018 with --connect-tcp.
    #[arg(
        long,
        requires = "connect_tcp",
        conflicts_with_all = ["connect_udp", "connect_ip", "connect_ethernet"],
        value_name = "IP:PORT",
        default_value_if("connect_tcp", ArgPredicate::IsPresent, DEFAULT_LOCAL_PROXY_ADDRESS)
    )]
    pub tcp_listen: Option<SocketAddr>,
    /// UDP destination at the relay. Each local source address and port gets a CONNECT-UDP request.
    #[arg(long, value_name = "IP:PORT")]
    pub connect_udp: Option<SocketAddr>,
    /// Loopback UDP listen address. Defaults to [::1]:18018 with --connect-udp.
    #[arg(
        long,
        requires = "connect_udp",
        conflicts_with_all = ["connect_tcp", "connect_ip", "connect_ethernet"],
        value_name = "IP:PORT",
        default_value_if("connect_udp", ArgPredicate::IsPresent, DEFAULT_LOCAL_PROXY_ADDRESS)
    )]
    pub udp_listen: Option<SocketAddr>,
    /// Use a Linux TUN with ADDRESS[+ADDRESS] for remote access or LOCAL_CIDR+REMOTE_CIDR for two LANs.
    #[arg(long, value_name = "TUN=ADDRESSES")]
    pub connect_ip: Option<Interface>,
    /// Attach an existing Linux TAP, optionally bridged to a LAN.
    #[arg(long, value_name = "TAP", value_parser = tap_interface)]
    pub connect_ethernet: Option<Interface>,
    /// TLS 1.3 key agreement group(s), separated by colons.
    #[arg(long, env = "TLS_CURVES_LIST", default_value = crate::tls::DEFAULT_TLS_CURVES_LIST)]
    pub tunnel_tls_group: String,
    /// Delivery mode for CONNECT-UDP, CONNECT-IP and CONNECT-Ethernet.
    #[arg(long, value_enum, default_value = "auto")]
    pub substrate: Substrate,
    #[arg(long, env = "NADA_CC", value_enum, ignore_case = true, default_value_t = CongestionController::Bbr3)]
    pub cc: CongestionController,
    /// HTTP Priority for the CONNECT request.
    #[arg(long, default_value = "u=3,i")]
    pub priority: String,
    /// Time limit in seconds for connection setup and each new tunnel.
    #[arg(long, default_value = "30", value_parser = clap::value_parser!(u64).range(1..).map(Duration::from_secs))]
    pub timeout_secs: Duration,
    #[arg(long, default_value = "info", value_parser = ["off", "info", "debug", "trace"])]
    pub log_level: String,
    /// Write client traces under client-qlog/ in the working directory.
    #[arg(long)]
    pub qlog: bool,
    /// Append TLS secrets to tls-client.key in the working directory.
    #[arg(long)]
    pub log_keys: bool,
}

fn relay_address(value: &str) -> Result<Destination, &'static str> {
    let address = if let Ok(ip) = value.parse::<IpAddr>() {
        let address = SocketAddr::new(ip, 443);
        usable_address(&address).then_some(Destination::Address(address))
    } else if !value.contains(':') || value.ends_with(']') {
        tcp_target(&format!("{value}:443"))
    } else {
        tcp_target(value)
    };
    address.ok_or("expected a relay hostname or IP address with an optional port")
}

/// A preconfigured TUN with the peer addresses of its IP tunnel, or a TAP without any.
#[derive(Debug, Clone)]
pub struct Interface {
    pub name: String,
    pub peers: Vec<IpAddr>,
    pub site: Option<crate::packet::ip::Site>,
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

fn tap_interface(value: &str) -> Result<Interface, &'static str> {
    Ok(Interface {
        name: interface_name(value)?,
        peers: Vec::new(),
        site: None,
    })
}

impl FromStr for Interface {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (name, values) = value.split_once('=').ok_or("expected TUN=ADDRESSES")?;
        let name = interface_name(name)?;
        if values.contains('/') {
            let site = values.parse::<crate::packet::ip::Site>()?;
            return Ok(Self {
                name,
                peers: vec![site.local.address],
                site: Some(site),
            });
        }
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
        // RFC 9484 §4.7.3 requires IPv4 routes before IPv6 routes.
        peers.sort_unstable();
        Ok(Self {
            name,
            peers,
            site: None,
        })
    }
}

// Clap's default validation errors include the offending value, even for env vars.
#[derive(Clone)]
struct AccessCodeParser;

impl TypedValueParser for AccessCodeParser {
    type Value = http::HeaderValue;

    fn parse_ref(
        &self,
        _: &clap::Command,
        _: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<Self::Value, clap::Error> {
        crate::token::authorization(value.to_str().unwrap_or_default()).map_err(|reason| {
            clap::Error::raw(
                clap::error::ErrorKind::ValueValidation,
                format!("invalid access code: {reason}\n"),
            )
        })
    }
}

impl RelayArgs {
    pub fn token_file(&self) -> Option<&Path> {
        (!self.tokens.as_os_str().is_empty()).then_some(self.tokens.as_path())
    }
}

impl RelayTunnels {
    pub fn remote_access(&self) -> impl Iterator<Item = &Interface> {
        self.ip.iter().filter(|tun| tun.site.is_none())
    }

    pub fn sites(&self) -> impl Iterator<Item = &Interface> {
        self.ip.iter().filter(|tun| tun.site.is_some())
    }

    pub fn validate_interfaces(&self) -> Result<(), &'static str> {
        // All site requests use /corp, so there is no way to select among multiple pairs.
        if self.sites().count() > 1 {
            return Err("only one site-to-site CONNECT-IP interface is supported per listener");
        }
        let mut names = HashSet::new();
        let mut peers = HashSet::new();
        for interface in self.ip.iter().chain(&self.ethernet) {
            if !names.insert(&interface.name) {
                return Err(
                    "each CONNECT-IP or CONNECT-Ethernet tunnel needs a distinct interface",
                );
            }
            if !interface.peers.iter().all(|addr| peers.insert(*addr)) {
                return Err("each CONNECT-IP interface needs a unique peer address");
            }
        }
        if !names.is_empty() && !cfg!(target_os = "linux") {
            return Err("CONNECT-IP and CONNECT-Ethernet forwarding require Linux");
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

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CongestionController {
    Bbr3,
    Cubic,
    #[value(name = "newreno", alias = "new-reno", alias = "new_reno")]
    NewReno,
}

impl CongestionController {
    pub fn factory(self) -> Arc<dyn ControllerFactory + Send + Sync> {
        match self {
            Self::Bbr3 => Arc::new(Bbr3Config::default()),
            Self::Cubic => Arc::new(CubicConfig::default()),
            Self::NewReno => Arc::new(NewRenoConfig::default()),
        }
    }
}

impl fmt::Display for CongestionController {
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
        if value == "all" {
            return Ok(Self::All);
        }
        value
            .split(',')
            .map(str::parse)
            .collect::<Result<_, _>>()
            .map(Self::Only)
            .map_err(|_| "expected ports from 1 to 65535 or 'all'")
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
    use clap::{CommandFactory, FromArgMatches};

    fn parse_relay(options: &[&str]) -> Result<RelayArgs, clap::Error> {
        // A sourced env.sh must not enable extra tunnels in CLI-only tests.
        let command =
            Cli::command().mut_subcommand("relay", |cmd| cmd.mut_args(|arg| arg.env(None)));
        let matches = command.try_get_matches_from(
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
        )?;
        let Command::Relay(args) = Cli::from_arg_matches(&matches)?.command else {
            unreachable!()
        };
        Ok(*args)
    }

    #[test]
    fn relay_requires_tokens_by_default_and_only_empty_disables_them() {
        let relay = parse_relay(&["--connect-udp", "53"]).unwrap();
        assert_eq!(relay.token_file(), Some(Path::new("secrets/tokens.txt")));
        let relay = parse_relay(&["--connect-udp", "53", "--tokens", ""]).unwrap();
        assert_eq!(relay.token_file(), None);
        let relay = parse_relay(&["--connect-udp", "53", "--tokens", "other.txt"]).unwrap();
        assert_eq!(relay.token_file(), Some(Path::new("other.txt")));
        let relay = parse_relay(&["--connect-udp", "53", "--client-ca", "ca.pem"]).unwrap();
        assert_eq!(relay.token_file(), Some(Path::new("secrets/tokens.txt")));
        assert_eq!(relay.client_ca.as_deref(), Some(Path::new("ca.pem")));
    }

    #[test]
    fn relay_substrate_defaults_to_auto_and_accepts_explicit_modes() {
        assert_eq!(
            parse_relay(&["--connect-udp", "53"]).unwrap().substrate,
            Substrate::Auto
        );
        for (value, substrate) in [
            ("auto", Substrate::Auto),
            ("reliable", Substrate::Reliable),
            ("unreliable", Substrate::Unreliable),
        ] {
            assert_eq!(
                parse_relay(&["--connect-udp", "53", "--substrate", value])
                    .unwrap()
                    .substrate,
                substrate
            );
            assert_eq!(substrate.to_string(), value);
        }
    }

    #[test]
    fn connect_timeout_is_a_positive_number_of_seconds() {
        assert_eq!(
            parse_relay(&["--connect-tcp", "443"])
                .unwrap()
                .connect_timeout,
            Duration::from_secs(10)
        );
        assert_eq!(
            parse_relay(&["--connect-tcp", "443", "--connect-timeout", "3"])
                .unwrap()
                .connect_timeout,
            Duration::from_secs(3)
        );
        for value in ["0", "-1", "1.5", "1s"] {
            assert!(
                parse_relay(&["--connect-tcp", "443", "--connect-timeout", value]).is_err(),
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
        assert_eq!(relay.tunnels.ip[0].peers.len(), 2);
        assert_eq!(
            relay.tunnels.ip[1].peers,
            ["2001:db8::3".parse::<IpAddr>().unwrap()]
        );
        for entry in [
            "tun0",
            "../tun=192.0.2.1",
            "tun0=::",
            "tun0=::ffff:192.0.2.2",
            "tun0=ff02::1",
            "tun0=192.0.2.2+192.0.2.3",
            "tun0=192.0.2.2/24",
            "tun0=192.0.2.2/24+203.0.113.1",
            "tun0=192.0.2.2+203.0.113.1/24",
            "tun0=192.0.2.2/24,203.0.113.1/24",
            "tun0=192.0.2.2/24+203.0.113.1/24+198.51.100.1/24",
        ] {
            assert!(parse_relay(&["--connect-ip", entry]).is_err(), "{entry}");
        }
    }

    #[test]
    fn remote_access_and_site_requests_use_separate_tuns() {
        let relay = parse_relay(&[
            "--connect-ip",
            "site0=203.0.113.100/24+192.0.2.200/24,tun0=192.0.2.1",
            "--connect-ip",
            "tun1=2001:db8::1",
        ])
        .unwrap();
        let tunnels = &relay.tunnels;
        let access: Vec<_> = tunnels
            .remote_access()
            .map(|tun| tun.name.as_str())
            .collect();
        assert_eq!(access, ["tun0", "tun1"]);
        let site = tunnels.sites().next().unwrap();
        assert_eq!(site.name, "site0");
        assert_eq!(site.peers, ["203.0.113.100".parse::<IpAddr>().unwrap()]);
        assert!(tunnels.tcp.is_empty() && tunnels.udp.is_empty());

        let two_sites = parse_relay(&[
            "--connect-ip",
            "tun0=192.0.2.1/24+203.0.113.1/24",
            "--connect-ip",
            "tun1=2001:db8:1::1/64+2001:db8:2::1/64",
        ])
        .unwrap();
        assert_eq!(
            two_sites.tunnels.validate_interfaces(),
            Err("only one site-to-site CONNECT-IP interface is supported per listener")
        );
    }

    #[test]
    fn parses_ethernet_interfaces_and_requires_distinct_names() {
        for options in [
            &["--connect-ethernet", "tap0,tap1"][..],
            &["--connect-ethernet", "tap0", "--connect-ethernet", "tap1"][..],
        ] {
            let relay = parse_relay(options).unwrap();
            let names: Vec<_> = relay.tunnels.ethernet.iter().map(|tap| &tap.name).collect();
            assert_eq!(names, ["tap0", "tap1"]);
            assert!(relay
                .tunnels
                .ethernet
                .iter()
                .all(|tap| tap.peers.is_empty()));
        }
        for entry in ["", "tap0,", "../tap", "tap0=192.0.2.2", "a-sixteen-byte-x"] {
            assert!(
                parse_relay(&["--connect-ethernet", entry]).is_err(),
                "{entry}"
            );
        }

        for options in [
            &["--connect-ethernet", "tap0,tap0"][..],
            &[
                "--connect-ethernet",
                "nada0",
                "--connect-ip",
                "nada0=192.0.2.2",
            ][..],
        ] {
            assert_eq!(
                parse_relay(options).unwrap().tunnels.validate_interfaces(),
                Err("each CONNECT-IP or CONNECT-Ethernet tunnel needs a distinct interface")
            );
        }
    }

    #[test]
    fn relay_requires_an_enabled_tunnel_and_rejects_removed_flags() {
        assert_eq!(
            parse_relay(&[]).unwrap_err().kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        for flag in ["--reliable", "--connect-port", "--connect-ip-site"] {
            assert_eq!(
                parse_relay(&[flag]).unwrap_err().kind(),
                clap::error::ErrorKind::UnknownArgument
            );
        }
    }

    #[test]
    fn relay_port_lists_are_independent_and_repeatable() {
        for options in [
            &[
                "--connect-udp",
                "53",
                "--connect-udp",
                "8443",
                "--connect-tcp",
                "443",
            ][..],
            &["--connect-udp", "53,8443", "--connect-tcp", "443"][..],
        ] {
            let relay = parse_relay(options).unwrap();
            assert_eq!(relay.listen, "[::1]:443".parse::<SocketAddr>().unwrap());
            let udp = &relay.tunnels.udp;
            assert!(udp.iter().any(|rule| rule.allows(53)));
            assert!(udp.iter().any(|rule| rule.allows(8443)));
            assert!(!udp.iter().any(|rule| rule.allows(443)));
            assert_eq!(relay.tunnels.tcp, ["443".parse().unwrap()]);
            assert!(relay.tunnels.validate_interfaces().is_ok());
        }
    }

    #[test]
    fn both_protocols_require_valid_ports_or_explicit_all() {
        for value in [
            "",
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
            for flag in ["--connect-udp", "--connect-tcp"] {
                assert!(parse_relay(&[flag, value]).is_err(), "{flag} {value}");
            }
        }
        let udp = parse_relay(&["--connect-udp", "all"]).unwrap().tunnels;
        let tcp = parse_relay(&["--connect-tcp", "all"]).unwrap().tunnels;
        assert!(udp.tcp.is_empty() && tcp.udp.is_empty());
        for rules in [udp.udp, tcp.tcp] {
            assert_eq!(rules, [ConnectPorts::All]);
            assert!((1..=u16::MAX).all(|port| rules[0].allows(port)));
            assert!(!rules[0].allows(0));
        }
    }

    #[test]
    fn relay_cc_defaults_to_bbr3() {
        use noq::congestion::Bbr3;
        use std::time::Instant;

        let command = Cli::command();
        let relay_cmd = command.find_subcommand("relay").unwrap();
        let cc_arg = relay_cmd
            .get_arguments()
            .find(|a| a.get_id() == "cc")
            .unwrap();
        assert_eq!(cc_arg.get_default_values(), ["bbr3"]);
        let args = parse_relay(&["--connect-udp", "443", "--cc", "bbr3"]).unwrap();
        assert!(args
            .cc
            .factory()
            .build(Instant::now(), 1200)
            .into_any()
            .is::<Bbr3>());
    }
}
