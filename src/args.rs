use clap::{
    builder::{ArgPredicate, TypedValueParser},
    Parser, Subcommand, ValueEnum,
};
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
const DEFAULT_LOCAL_PROXY_ADDRESS: &str = "[::1]:18018";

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

    /// Require clients to present certificates signed by this CA.
    #[arg(long, env = "RELAY_CLIENT_CA")]
    pub client_ca: Option<PathBuf>,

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
    pub connect_ip: Vec<Interface>,

    /// Route two LANs over /corp. Each CIDR names the address reserved for the opposite gateway.
    #[arg(long, env = "RELAY_CONNECT_IP_SITE", value_name = "TUN=LOCAL_CIDR,REMOTE_CIDR", value_parser = site_interface)]
    pub connect_ip_site: Option<Interface>,

    /// Attach an existing Linux TAP to one CONNECT-Ethernet session. Repeat per interface.
    #[arg(
        long,
        env = "RELAY_CONNECT_ETHERNET",
        value_name = "TAP",
        value_delimiter = ',',
        value_parser = tap_interface
    )]
    pub connect_ethernet: Vec<Interface>,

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

#[derive(clap::Args, Debug)]
#[command(group(clap::ArgGroup::new("tunnel").required(true)
    .args(["connect_tcp", "connect_udp", "connect_ip", "connect_ip_site", "connect_ethernet"])))]
pub struct ClientArgs {
    /// Local QUIC socket. Use a wildcard address for multiple source IPs.
    #[arg(long)]
    pub bind: SocketAddr,
    /// QUIC address of the relay.
    #[arg(long)]
    pub relay: SocketAddr,
    /// TLS server name and HTTP authority.
    #[arg(long)]
    pub relay_name: String,
    /// PEM trust anchors for the relay certificate.
    #[arg(long)]
    pub relay_ca: PathBuf,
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
        conflicts_with_all = ["connect_udp", "connect_ip", "connect_ip_site", "connect_ethernet"],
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
        conflicts_with_all = ["connect_tcp", "connect_ip", "connect_ip_site", "connect_ethernet"],
        value_name = "IP:PORT",
        default_value_if("connect_udp", ArgPredicate::IsPresent, DEFAULT_LOCAL_PROXY_ADDRESS)
    )]
    pub udp_listen: Option<SocketAddr>,
    /// Request the preconfigured remote-access address(es) on a Linux TUN.
    #[arg(long, value_name = "TUN=ADDRESS[+ADDRESS]")]
    pub connect_ip: Option<Interface>,
    /// Route two LANs over /corp. Each CIDR names the address reserved for the opposite gateway.
    #[arg(long, value_name = "TUN=LOCAL_CIDR,REMOTE_CIDR", value_parser = site_interface)]
    pub connect_ip_site: Option<Interface>,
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

fn site_interface(value: &str) -> Result<Interface, &'static str> {
    let (name, sites) = value
        .split_once('=')
        .ok_or("expected TUN=LOCAL_CIDR,REMOTE_CIDR")?;
    let site = sites.parse::<crate::packet::ip::Site>()?;
    Ok(Interface {
        name: interface_name(name)?,
        peers: vec![site.local.address],
        site: Some(site),
    })
}

impl FromStr for Interface {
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
        // RFC 9484 §4.7.3 requires IPv4 routes before IPv6 routes.
        peers.sort_unstable();
        Ok(Self {
            name: interface_name(name)?,
            peers,
            site: None,
        })
    }
}

impl RelayArgs {
    pub fn validate_interfaces(&self) -> Result<(), &'static str> {
        let mut names = HashSet::new();
        let mut peers = HashSet::new();
        for interface in self
            .connect_ip
            .iter()
            .chain(&self.connect_ip_site)
            .chain(&self.connect_ethernet)
        {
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
        .command
        else {
            unreachable!()
        };
        Ok(*args)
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
    fn parses_ethernet_interfaces_and_requires_distinct_names() {
        for options in [
            &["--connect-ethernet", "tap0,tap1"][..],
            &["--connect-ethernet", "tap0", "--connect-ethernet", "tap1"][..],
        ] {
            let relay = parse_relay(options).unwrap();
            let names: Vec<_> = relay.connect_ethernet.iter().map(|tap| &tap.name).collect();
            assert_eq!(names, ["tap0", "tap1"]);
            assert!(relay
                .connect_ethernet
                .iter()
                .all(|tap| tap.peers.is_empty()));
        }
        for entry in ["", "tap0,", "../tap", "tap0=192.0.2.2", "a-sixteen-byte-x"] {
            assert!(
                parse_relay(&["--connect-ethernet", entry]).is_err(),
                "{entry}"
            );
        }

        assert!(parse_relay(&[]).unwrap().validate_interfaces().is_ok());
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
                parse_relay(options).unwrap().validate_interfaces(),
                Err("each CONNECT-IP or CONNECT-Ethernet tunnel needs a distinct interface")
            );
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
    fn relay_cc_defaults_to_bbr3() {
        use clap::CommandFactory;
        use noq::congestion::Bbr3;
        use std::time::Instant;

        let command = Cli::command();
        let relay_cmd = command.find_subcommand("relay").unwrap();
        let cc_arg = relay_cmd
            .get_arguments()
            .find(|a| a.get_id() == "cc")
            .unwrap();
        assert_eq!(cc_arg.get_default_values(), ["bbr3"]);
        let args = parse_relay(&["--cc", "bbr3"]).unwrap();
        assert!(args
            .cc
            .factory()
            .build(Instant::now(), 1200)
            .into_any()
            .is::<Bbr3>());
    }
}
