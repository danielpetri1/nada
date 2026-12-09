//! CONNECT-IP address assignment and full-tunnel routing (RFC 9484 §4.7).
use crate::capsules::{append_capsule, DRAFT_ADDRESS_REQUEST};
use bytes::{Bytes, BytesMut};
use octets::{Octets, OctetsMut};
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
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

pub fn address_reply(kind: u64, body: &[u8], peers: &[IpAddr]) -> io::Result<Bytes> {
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
    append_capsule(&mut response, kind + 1, &routes);
    Ok(response.freeze())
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
            let response = address_reply(kind, &request, &peers).unwrap();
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
        let r = address_reply(ADDRESS_REQUEST, &[1, 4, 0, 0, 0, 0, 32], &[v6.into()]).unwrap();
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
        let response =
            address_reply(DRAFT_ADDRESS_REQUEST, &[1, 4, 192, 168, 0, 10, 32], &peers).unwrap();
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
            assert!(address_reply(ADDRESS_REQUEST, body, &[]).is_err());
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
