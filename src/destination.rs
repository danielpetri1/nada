use percent_encoding::percent_decode;
use std::net::SocketAddr;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Destination {
    Address(SocketAddr),
    Hostname { host: String, port: u16 },
}

impl Destination {
    pub fn hostname(host: &str, port: u16) -> Option<Self> {
        let name = host.strip_suffix('.').unwrap_or(host);
        if port == 0 || name.len() > 253 {
            return None;
        }
        let valid = name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
        valid.then(|| Self::Hostname {
            host: host.to_owned(),
            port,
        })
    }

    pub fn port(&self) -> u16 {
        match self {
            Self::Address(address) => address.port(),
            Self::Hostname { port, .. } => *port,
        }
    }
}

pub fn tcp_target(authority: &str) -> Option<Destination> {
    if let Ok(address) = authority.parse() {
        return usable_address(&address).then_some(Destination::Address(address));
    }

    let (host, port) = authority.rsplit_once(':')?;
    Destination::hostname(host, parse_port(port)?)
}

pub fn masque_target(path: &str) -> Option<Destination> {
    let path = path.strip_prefix("/.well-known/masque/udp/")?;
    let (host, port) = path.strip_suffix('/').unwrap_or(path).split_once('/')?;
    let host = percent_decode(host.as_bytes()).decode_utf8().ok()?;
    let port = parse_port(port)?;
    match host.parse() {
        Ok(ip) => {
            let address = SocketAddr::new(ip, port);
            usable_address(&address).then_some(Destination::Address(address))
        }
        Err(_) => Destination::hostname(&host, port),
    }
}

fn parse_port(port: &str) -> Option<u16> {
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port.parse().ok().filter(|port| *port != 0)
}

pub fn usable_address(address: &SocketAddr) -> bool {
    address.port() != 0 && !address.ip().is_unspecified() && !address.ip().is_multicast()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_ipv6_targets() {
        for (path, expected) in [
            ("/.well-known/masque/udp/192.0.2.1/443", "192.0.2.1:443"),
            (
                "/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/",
                "[2001:db8::1]:443",
            ),
        ] {
            assert_eq!(
                masque_target(path),
                Some(Destination::Address(expected.parse().unwrap()))
            );
        }
    }

    #[test]
    fn rejects_invalid_targets() {
        for path in [
            "/.well-known/masque/udp/invalid../443",
            "/.well-known/masque/udp/192.0.2.1/65536",
            "/.well-known/masque/udp/2001:db8::1/invalid",
            "/.well-known/masque/udp//443",
            "/.well-known/masque/udp/192.0.2.1/",
            "/.well-known/masque/udp/192.0.2.1",
            "/.well-known/masque/udp/192.0.2.1/0",
            "/.well-known/masque/udp/192.0.2.1/443/extra",
        ] {
            assert_eq!(masque_target(path), None);
        }
    }

    #[test]
    fn decodes_udp_hostnames_without_accepting_invalid_authority_characters() {
        assert_eq!(
            masque_target("/.well-known/masque/udp/a%2Eexample/443/"),
            Some(Destination::Hostname {
                host: "a.example".into(),
                port: 443,
            })
        );
        for host in ["a%2Fexample", "a%40example", "a%ff.example", "a..example"] {
            assert!(masque_target(&format!("/.well-known/masque/udp/{host}/443/")).is_none());
        }
    }
}
