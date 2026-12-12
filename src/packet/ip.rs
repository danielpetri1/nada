//! CONNECT-IP address assignment and routing (RFC 9484 §§4.7 and 8).
use super::Role;
use crate::capsules::{
    append_capsule, ADDRESS_ASSIGN, ADDRESS_REQUEST, DRAFT_ADDRESS_REQUEST, ROUTE_ADVERTISEMENT,
};
use bytes::{Bytes, BytesMut};
use octets::{Octets, OctetsMut};
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

fn malformed() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "malformed CONNECT-IP address request",
    )
}

/// Return both addresses only for an entire IPv4 or IPv6 packet. In particular
/// a short TUN read must not turn a truncated packet into a valid datagram.
pub fn endpoints(packet: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match packet.first()? >> 4 {
        4 if packet.len() >= 20 => {
            let header_len = usize::from(packet[0] & 15) * 4;
            if !(20..=packet.len()).contains(&header_len)
                || usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len()
            {
                return None;
            }
            Some((
                IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?),
                IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?),
            ))
        }
        6 if packet.len() >= 40
            && packet.len() == 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]])) =>
        {
            Some((
                IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?),
                IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?),
            ))
        }
        _ => None,
    }
}

fn append_address(out: &mut BytesMut, id: u64, ip: IpAddr) {
    let mut buffer = [0; 8];
    let mut encoded = OctetsMut::with_slice(&mut buffer);
    encoded.put_varint(id).expect("decoded request ID fits");
    let len = encoded.off();
    out.extend_from_slice(&buffer[..len]);
    match ip {
        IpAddr::V4(ip) => {
            out.extend_from_slice(&[4]);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&[32]);
        }
        IpAddr::V6(ip) => {
            out.extend_from_slice(&[6]);
            out.extend_from_slice(&ip.octets());
            out.extend_from_slice(&[128]);
        }
    }
}

fn address_reply(
    kind: u64,
    body: &[u8],
    peers: &[IpAddr],
    advertise_default: bool,
) -> io::Result<Bytes> {
    let mut input = Octets::with_slice(body);
    if input.cap() == 0 {
        return Err(malformed());
    }
    let mut assigned = BytesMut::new();
    let mut ids = HashSet::new();
    let mut included = HashSet::new();
    while input.cap() != 0 {
        let id = input.get_varint().map_err(|_| malformed())?;
        if id == 0 || !ids.insert(id) {
            return Err(malformed());
        }
        let version = input.get_u8().map_err(|_| malformed())?;
        let (size, unspecified): (usize, IpAddr) = match version {
            4 => (4, Ipv4Addr::UNSPECIFIED.into()),
            6 => (16, Ipv6Addr::UNSPECIFIED.into()),
            _ => return Err(malformed()),
        };
        let raw = input.get_bytes(size).map_err(|_| malformed())?;
        let requested: IpAddr = if size == 4 {
            IpAddr::from(<[u8; 4]>::try_from(raw.buf()).unwrap())
        } else {
            IpAddr::from(<[u8; 16]>::try_from(raw.buf()).unwrap())
        };
        let prefix = usize::from(input.get_u8().map_err(|_| malformed())?);
        if prefix > size * 8
            || (prefix..size * 8).any(|bit| raw.buf()[bit / 8] & (0x80 >> (bit % 8)) != 0)
        {
            return Err(malformed());
        }
        // The prototype treats the requested address as a preference. With the
        // final codepoints, reject an unavailable preference and offer our /32
        // or /128 separately as an unsolicited assignment.
        let peer = peers.iter().copied().find(|peer| {
            peer.is_ipv4() == (version == 4)
                && (kind == DRAFT_ADDRESS_REQUEST
                    || requested.is_unspecified()
                    || (requested == *peer && prefix == size * 8))
        });
        append_address(&mut assigned, id, peer.unwrap_or(unspecified));
        if let Some(peer) = peer {
            included.insert(peer);
        }
    }

    let mut routes = BytesMut::new();
    for &peer in peers {
        if !included.contains(&peer) {
            // The paper client requests a single address and accepts exactly one assignment.
            if kind == DRAFT_ADDRESS_REQUEST {
                continue;
            }
            append_address(&mut assigned, 0, peer);
        }
        if !advertise_default {
            continue;
        }
        let (version, size) = if peer.is_ipv4() { (4, 4) } else { (6, 16) };
        routes.extend_from_slice(&[version]);
        routes.extend_from_slice(&[0; 16][..size]);
        routes.extend_from_slice(&[255; 16][..size]);
        routes.extend_from_slice(&[0]); // all IP protocols
    }
    let mut response = BytesMut::new();
    // In both the RFC and the paper's draft, ASSIGN and ROUTE are the two
    // adjacent codepoints around REQUEST.
    append_capsule(&mut response, kind - 1, &assigned);
    if advertise_default {
        append_capsule(&mut response, kind + 1, &routes);
    }
    Ok(response.freeze())
}

/// The CIDR's host part is the address this LAN reserves for the other gateway.
#[derive(Clone, Debug)]
pub struct Lan {
    pub address: IpAddr,
    first: IpAddr,
    last: IpAddr,
}

impl FromStr for Lan {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = value.split_once('/').ok_or("expected address/prefix")?;
        let address: IpAddr = address.parse().map_err(|_| "invalid site address")?;
        let prefix: u32 = prefix.parse().map_err(|_| "invalid site prefix")?;
        let (first, last) = match address {
            IpAddr::V4(ip) if (1..=32).contains(&prefix) => {
                let mask = u32::MAX << (32 - prefix);
                let ip = u32::from(ip);
                let (start, end) = (ip & mask, ip | !mask);
                if prefix < 31 && (ip == start || ip == end) {
                    return Err("site assignment must be a host address");
                }
                (
                    IpAddr::from(start.to_be_bytes()),
                    IpAddr::from(end.to_be_bytes()),
                )
            }
            IpAddr::V6(ip) if (1..=128).contains(&prefix) => {
                let mask = u128::MAX << (128 - prefix);
                let ip = u128::from(ip);
                (
                    IpAddr::from((ip & mask).to_be_bytes()),
                    IpAddr::from((ip | !mask).to_be_bytes()),
                )
            }
            _ => return Err("site prefix must be nonzero and fit the address family"),
        };
        let lan = Self {
            address,
            first,
            last,
        };
        if !lan.contains(address) {
            return Err("site assignment must be a unicast address");
        }
        Ok(lan)
    }
}

impl Lan {
    fn contains(&self, ip: IpAddr) -> bool {
        (self.first..=self.last).contains(&ip)
            && !ip.is_unspecified()
            && !ip.is_loopback()
            && !ip.is_multicast()
            && match ip {
                IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_broadcast(),
                IpAddr::V6(v6) => !v6.is_unicast_link_local() && v6.to_ipv4_mapped().is_none(),
            }
    }

    fn advertisement(&self) -> Bytes {
        let mut controls = BytesMut::new();
        let mut body = BytesMut::new();
        append_address(&mut body, 0, self.address);
        append_capsule(&mut controls, ADDRESS_ASSIGN, &body);
        body.clear();
        match (self.first, self.last) {
            (IpAddr::V4(first), IpAddr::V4(last)) => {
                body.extend_from_slice(&[4]);
                body.extend_from_slice(&first.octets());
                body.extend_from_slice(&last.octets());
            }
            (IpAddr::V6(first), IpAddr::V6(last)) => {
                body.extend_from_slice(&[6]);
                body.extend_from_slice(&first.octets());
                body.extend_from_slice(&last.octets());
            }
            _ => unreachable!("one LAN always has one address family"),
        }
        body.extend_from_slice(&[0]); // all IP protocols
        append_capsule(&mut controls, ROUTE_ADVERTISEMENT, &body);
        controls.freeze()
    }
}

#[derive(Clone, Debug)]
pub struct Site {
    pub local: Lan,
    pub remote: Lan,
}

impl FromStr for Site {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let (local, remote) = value
            .split_once(',')
            .ok_or("expected LOCAL_CIDR,REMOTE_CIDR")?;
        let (local, remote) = (local.parse::<Lan>()?, remote.parse::<Lan>()?);
        if local.address.is_ipv4() != remote.address.is_ipv4()
            || (local.first <= remote.last && remote.first <= local.last)
        {
            return Err("site LANs must be disjoint and use the same address family");
        }
        Ok(Self { local, remote })
    }
}

impl Site {
    // Each gateway can also originate traffic with the address assigned by the
    // other LAN (the maintenance example in RFC 9484 §8.2).
    pub fn permits(&self, src: IpAddr, dst: IpAddr, incoming: bool) -> bool {
        let (local, remote) = if incoming { (dst, src) } else { (src, dst) };
        let belongs = |ip, here: &Lan, there: &Lan| {
            (here.contains(ip) && ip != here.address) || ip == there.address
        };
        belongs(local, &self.local, &self.remote) && belongs(remote, &self.remote, &self.local)
    }
}

fn invalid_control() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid or unexpected CONNECT-IP assignment or route",
    )
}

fn read_ip(input: &mut Octets<'_>, version: u8) -> io::Result<IpAddr> {
    match version {
        4 => Ok(Ipv4Addr::from(input.get_u32().map_err(|_| invalid_control())?).into()),
        6 => {
            let raw = input.get_bytes(16).map_err(|_| invalid_control())?;
            Ok(IpAddr::from(<[u8; 16]>::try_from(raw.buf()).unwrap()))
        }
        _ => Err(invalid_control()),
    }
}

/// The receiver signals readiness once, or asks the sender to write a reply.
#[derive(Debug)]
pub enum Control {
    Ready,
    Reply(Bytes),
}

/// Static policy: a peer may confirm the configured addresses and routes, never
/// expand them. A replacement that withdraws a required entry closes the link.
pub struct Negotiation<'a> {
    interface: &'a crate::args::Interface,
    role: Role,
    assigned: bool,
    routed: bool,
}

impl<'a> Negotiation<'a> {
    pub fn new(interface: &'a crate::args::Interface, role: Role) -> Self {
        let site = interface.site.is_some();
        Self {
            interface,
            role,
            assigned: !site && (role == Role::Relay || interface.peers.is_empty()),
            routed: !site,
        }
    }

    pub fn initial(&self) -> Option<Bytes> {
        if let Some(site) = &self.interface.site {
            return Some(site.local.advertisement());
        }
        if self.ready() {
            return None;
        }
        let mut addresses = BytesMut::new();
        for (id, &ip) in (1..).zip(&self.interface.peers) {
            append_address(&mut addresses, id, ip);
        }
        let mut request = BytesMut::new();
        append_capsule(&mut request, ADDRESS_REQUEST, &addresses);
        Some(request.freeze())
    }

    pub fn ready(&self) -> bool {
        self.assigned && self.routed
    }

    pub fn receive(&mut self, kind: u64, body: &[u8]) -> io::Result<Option<Control>> {
        let was_ready = self.ready();
        let site = self.interface.site.as_ref();
        match kind {
            ADDRESS_REQUEST | DRAFT_ADDRESS_REQUEST => {
                if kind == DRAFT_ADDRESS_REQUEST && site.is_some() {
                    return Ok(None);
                }
                let peers = if self.role == Role::Client && site.is_none() {
                    &[][..]
                } else {
                    &self.interface.peers
                };
                let advertise_default = site.is_none() && self.role == Role::Relay;
                return address_reply(kind, body, peers, advertise_default)
                    .map(|reply| Some(Control::Reply(reply)));
            }
            ADDRESS_ASSIGN if site.is_some() || self.role == Role::Client => {
                let mut input = Octets::with_slice(body);
                let mut expected = match site {
                    Some(site) => vec![site.remote.address],
                    None => self.interface.peers.clone(),
                };
                while input.cap() > 0 {
                    let id = input.get_varint().map_err(|_| invalid_control())?;
                    let version = input.get_u8().map_err(|_| invalid_control())?;
                    let ip = read_ip(&mut input, version)?;
                    let prefix = input.get_u8().map_err(|_| invalid_control())?;
                    if (site.is_some() && id != 0) || prefix != if version == 4 { 32 } else { 128 }
                    {
                        return Err(invalid_control());
                    }
                    let index = expected
                        .iter()
                        .position(|&addr| addr == ip)
                        .ok_or_else(invalid_control)?;
                    expected.swap_remove(index);
                }
                if !expected.is_empty() {
                    return Err(invalid_control());
                }
                self.assigned = true;
            }
            ROUTE_ADVERTISEMENT => {
                let mut input = Octets::with_slice(body);
                let mut previous = None;
                while input.cap() > 0 {
                    let version = input.get_u8().map_err(|_| invalid_control())?;
                    let first = read_ip(&mut input, version)?;
                    let last = read_ip(&mut input, version)?;
                    let protocol = input.get_u8().map_err(|_| invalid_control())?;
                    if first > last
                        || previous.is_some_and(|prev| prev >= (version, protocol, first))
                    {
                        return Err(invalid_control());
                    }
                    if let Some(site) = site {
                        if previous.is_some()
                            || (first, last, protocol) != (site.remote.first, site.remote.last, 0)
                        {
                            return Err(invalid_control());
                        }
                    }
                    previous = Some((version, protocol, last));
                }
                if site.is_some() && previous.is_none() {
                    return Err(invalid_control());
                }
                self.routed = true;
            }
            _ => {}
        }
        Ok((!was_ready && self.ready()).then_some(Control::Ready))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capsules::ADDRESS_REQUEST;

    #[test]
    fn address_assignments_echo_request_ids_and_advertise_both_families() {
        let v4 = Ipv4Addr::new(192, 0, 2, 2);
        let v6: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let peers = [IpAddr::V4(v4), IpAddr::V6(v6)];
        let mut request = vec![1, 4, 0, 0, 0, 0, 32, 0x40, 0x40, 6];
        request.extend([0; 16]);
        request.push(128);
        for kind in [ADDRESS_REQUEST, DRAFT_ADDRESS_REQUEST] {
            let response = address_reply(kind, &request, &peers, true).unwrap();
            let mut r = Octets::with_slice(&response);
            assert_eq!(r.get_varint().unwrap(), kind - 1);
            let assign = r.get_bytes_with_varint_length().unwrap();
            let mut expected = vec![1, 4, 192, 0, 2, 2, 32, 0x40, 0x40, 6];
            expected.extend(v6.octets());
            expected.push(128);
            assert_eq!(assign.buf(), expected);
            assert_eq!(r.get_varint().unwrap(), kind + 1);
            let routes = r.get_bytes_with_varint_length().unwrap();
            let mut expected = vec![4, 0, 0, 0, 0, 255, 255, 255, 255, 0, 6];
            expected.extend([0; 16]);
            expected.extend([255; 16]);
            expected.push(0);
            assert_eq!(routes.buf(), expected);
            assert_eq!(r.cap(), 0);
        }
    }

    #[test]
    fn ipv6_only_link_declines_ipv4_and_offers_its_ipv6_address() {
        let v6: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let r =
            address_reply(ADDRESS_REQUEST, &[1, 4, 0, 0, 0, 0, 32], &[v6.into()], true).unwrap();
        let mut r = Octets::with_slice(&r);
        assert_eq!(r.get_varint().unwrap(), 1);
        let assign = r.get_bytes_with_varint_length().unwrap();
        let mut expected = vec![1, 4, 0, 0, 0, 0, 32, 0, 6];
        expected.extend(v6.octets());
        expected.push(128);
        assert_eq!(assign.buf(), expected);
    }

    #[test]
    fn paper_client_receives_one_address_on_a_dual_stack_tunnel() {
        let peers = ["192.0.2.2".parse().unwrap(), "2001:db8::2".parse().unwrap()];
        let response = address_reply(
            DRAFT_ADDRESS_REQUEST,
            &[1, 4, 192, 168, 0, 10, 32],
            &peers,
            true,
        )
        .unwrap();
        let mut r = Octets::with_slice(&response);
        assert_eq!(r.get_varint().unwrap(), DRAFT_ADDRESS_REQUEST - 1);
        assert_eq!(
            r.get_bytes_with_varint_length().unwrap().buf(),
            [1, 4, 192, 0, 2, 2, 32]
        );
        assert_eq!(r.get_varint().unwrap(), DRAFT_ADDRESS_REQUEST + 1);
        assert_eq!(r.get_bytes_with_varint_length().unwrap().len(), 10);
    }

    #[test]
    fn invalid_address_requests_are_rejected() {
        for body in [
            &[][..],
            &[1, 6, 0],
            &[1, 5],
            &[0, 4, 0, 0, 0, 0, 32],
            &[1, 4, 0, 0, 0, 0, 33],
            &[1, 4, 192, 0, 2, 1, 24],
            &[1, 4, 0, 0, 0, 0, 32, 1, 4, 0, 0, 0, 0, 32],
        ] {
            assert!(address_reply(ADDRESS_REQUEST, body, &[], true).is_err());
        }
    }

    #[test]
    fn packet_addresses_require_the_complete_ip_header_and_payload() {
        let mut v6 = [0; 41];
        v6[0] = 0x60;
        v6[5] = 1;
        v6[23] = 1;
        v6[39] = 2;
        assert_eq!(
            endpoints(&v6),
            Some(("::1".parse().unwrap(), "::2".parse().unwrap()))
        );
        assert_eq!(endpoints(&v6[..40]), None);
        let mut v4 = [0; 24];
        v4[0] = 0x46;
        v4[3] = 24;
        v4[15] = 1;
        v4[19] = 2;
        assert_eq!(
            endpoints(&v4),
            Some(("0.0.0.1".parse().unwrap(), "0.0.0.2".parse().unwrap()))
        );
        v4[0] = 0x47;
        assert_eq!(endpoints(&v4), None);
    }
}

#[cfg(test)]
mod site_tests {
    use super::*;
    use crate::{
        args::Interface,
        capsules::{Capsule, CapsuleDeframer},
    };

    const BRANCH: &str = "192.0.2.200/24,203.0.113.100/24";
    const CORPORATE: &str = "203.0.113.100/24,192.0.2.200/24";

    fn interface(sites: &str) -> Interface {
        let site: Site = sites.parse().unwrap();
        Interface {
            name: "tun0".into(),
            peers: vec![site.local.address],
            site: Some(site),
        }
    }

    #[test]
    fn both_gateways_send_rfc9484_figure_18_without_a_request() {
        let branch = interface(BRANCH);
        let corp = interface(CORPORATE);
        let mut client = Negotiation::new(&branch, Role::Client);
        let mut relay = Negotiation::new(&corp, Role::Relay);
        let from_client = client.initial().unwrap();
        let from_relay = relay.initial().unwrap();
        assert_eq!(
            &from_client[..],
            &[1, 7, 0, 4, 192, 0, 2, 200, 32, 3, 10, 4, 192, 0, 2, 0, 192, 0, 2, 255, 0,]
        );
        assert_eq!(
            &from_relay[..],
            &[1, 7, 0, 4, 203, 0, 113, 100, 32, 3, 10, 4, 203, 0, 113, 0, 203, 0, 113, 255, 0,]
        );
        for (state, wire) in [(&mut client, from_relay), (&mut relay, from_client)] {
            let mut decoder = CapsuleDeframer::new(65575, true);
            for mut part in wire.chunks(1) {
                assert!(!state.ready());
                if let Some(Capsule::IpControl { kind, body }) =
                    decoder.read_capsule(&mut part).unwrap()
                {
                    let control = state.receive(kind, body).unwrap();
                    assert_eq!(
                        matches!(control, Some(Control::Ready)),
                        kind == ROUTE_ADVERTISEMENT
                    );
                }
            }
            decoder.finish().unwrap();
            assert!(state.ready());
            assert!(state.receive(ADDRESS_ASSIGN, &[]).is_err());
            assert!(state.receive(ROUTE_ADVERTISEMENT, &[]).is_err());
        }
    }

    #[test]
    fn sites_reject_spoofing_and_allow_maintenance_addresses() {
        let site: Site = BRANCH.parse().unwrap();
        let permitted = |a: &str, b: &str| {
            let (a, b) = (a.parse().unwrap(), b.parse().unwrap());
            let outgoing = site.permits(a, b, false);
            assert_eq!(outgoing, site.permits(b, a, true));
            outgoing
        };
        assert!(permitted("192.0.2.11", "203.0.113.11"));
        assert!(permitted("192.0.2.11", "192.0.2.200"));
        assert!(permitted("203.0.113.100", "203.0.113.11"));
        assert!(!permitted("192.0.2.200", "203.0.113.11"));
        assert!(!permitted("192.0.2.11", "203.0.113.100"));
        assert!(!permitted("192.0.2.11", "198.51.100.11"));
        assert!(!permitted("198.51.100.11", "203.0.113.11"));
        assert!(!permitted("203.0.113.11", "192.0.2.11"));
    }

    #[test]
    fn mismatches_withdrawals_and_default_routes_fail_closed() {
        let link = interface(BRANCH);
        let mut state = Negotiation::new(&link, Role::Client);
        for body in [
            &[1, 4, 203, 0, 113, 100, 32][..],
            &[0, 4, 203, 0, 113, 101, 32],
            &[0, 4, 203, 0, 113, 100, 24],
            &[0, 4, 203, 0, 113, 100],
        ] {
            assert!(state.receive(ADDRESS_ASSIGN, body).is_err());
        }
        for body in [
            &[4, 0, 0, 0, 0, 255, 255, 255, 255, 0][..],
            &[4, 203, 0, 113, 0, 203, 0, 113, 255, 6],
            &[4, 203, 0, 113, 1, 203, 0, 113, 0, 0],
            &[4, 203, 0, 113, 0, 203, 0, 113, 255],
        ] {
            assert!(state.receive(ROUTE_ADVERTISEMENT, body).is_err());
        }
        assert!(!state.ready());
        let Some(Control::Reply(data)) = state
            .receive(ADDRESS_REQUEST, &[7, 4, 0, 0, 0, 0, 32])
            .unwrap()
        else {
            panic!("missing reply")
        };
        assert_eq!(&data[..], &[1, 7, 7, 4, 192, 0, 2, 200, 32]);
        assert!(!state.ready());
    }

    #[test]
    fn ipv6_site_ranges_are_inclusive_and_controls_can_arrive_in_either_order() {
        let link = interface("2001:db8:1::100/64,2001:db8:2::200/65");
        let remote = &link.site.as_ref().unwrap().remote;
        assert_eq!(
            remote.last,
            "2001:db8:2:0:7fff:ffff:ffff:ffff"
                .parse::<IpAddr>()
                .unwrap()
        );
        let wire = remote.advertisement();
        let mut state = Negotiation::new(&link, Role::Relay);
        assert!(state
            .receive(ROUTE_ADVERTISEMENT, &wire[23..])
            .unwrap()
            .is_none());
        assert!(!state.ready());
        assert!(matches!(
            state.receive(ADDRESS_ASSIGN, &wire[2..21]).unwrap(),
            Some(Control::Ready)
        ));
        assert!(state
            .receive(ADDRESS_ASSIGN, &wire[2..21])
            .unwrap()
            .is_none());
        assert!(state.ready());
    }

    #[test]
    fn invalid_site_configuration_is_rejected() {
        for value in [
            "192.0.2.2/0,203.0.113.2/24",
            "192.0.2.1/24,192.0.2.129/25",
            "192.0.2.0/24,203.0.113.1/24",
            "192.0.2.255/24,203.0.113.1/24",
            "192.0.2.2/24,2001:db8::1/64",
            "192.0.2.1/33,203.0.113.2/24",
            "fe80::2/64,2001:db8::1/64",
            "192.0.2.2/24",
            "192.0.2.2,203.0.113.2",
        ] {
            assert!(value.parse::<Site>().is_err(), "{value}");
        }
    }
}
