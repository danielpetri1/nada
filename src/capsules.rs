//! Capsule Protocol implementation by Alexander Fink

use crate::dgrams::{decode_dgram, CONTEXT_ID_VARINT_LEN, MAX_UDP_PAYLOAD, PAYLOAD_CONTEXT_ID};
use bytes::BytesMut;
use octets::{varint_len, Octets, OctetsMut};
use std::io;

/// See RFC 9297, Section 3.5.
const CAPSULE_TYPE_DATAGRAM: u64 = 0x00;
const DGRAM_CAPSULE_TYPE_LEN: usize = varint_len(CAPSULE_TYPE_DATAGRAM);
const MAX_VARINT_SIZE_BYTES: usize = 8;

/// Append a Datagram Capsule without allocating a separate buffer for it.
pub fn append_datagram_capsule(batch: &mut BytesMut, payload: &[u8]) {
    let mut header = [0; DGRAM_CAPSULE_TYPE_LEN + MAX_VARINT_SIZE_BYTES + CONTEXT_ID_VARINT_LEN];
    let mut output = OctetsMut::with_slice(&mut header);
    output
        .put_varint(CAPSULE_TYPE_DATAGRAM)
        .expect("capsule type fits");
    output
        .put_varint((CONTEXT_ID_VARINT_LEN + payload.len()) as u64)
        .expect("capsule length fits");
    output
        .put_varint(PAYLOAD_CONTEXT_ID)
        .expect("context ID fits");
    let header_len = output.off();
    batch.reserve(header_len + payload.len());
    batch.extend_from_slice(&header[..header_len]);
    batch.extend_from_slice(payload);
}

pub const ADDRESS_ASSIGN: u64 = 0x01;
pub const ROUTE_ADVERTISEMENT: u64 = 0x03;
pub const ADDRESS_REQUEST: u64 = 0x02;
pub const DRAFT_ADDRESS_REQUEST: u64 = 0x1eca6a01;

pub fn append_capsule(batch: &mut BytesMut, kind: u64, body: &[u8]) {
    let mut buffer = [0; 2 * MAX_VARINT_SIZE_BYTES];
    let mut header = OctetsMut::with_slice(&mut buffer);
    header.put_varint(kind).expect("known capsule type");
    header
        .put_varint(body.len() as u64)
        .expect("bounded capsule body");
    let len = header.off();
    batch.extend_from_slice(&buffer[..len]);
    batch.extend_from_slice(body);
}

pub enum Capsule<'a> {
    Datagram(&'a [u8]),
    IpControl { kind: u64, body: &'a [u8] },
}

/// Incrementally decodes capsules, preserving packet boundaries.
/// Unknown capsule types/context IDs are skipped.
pub struct CapsuleDeframer {
    header: [u8; 2 * MAX_VARINT_SIZE_BYTES],
    header_len: usize,
    remaining: u64,
    kind: Option<u64>,
    max_payload: usize,
    ip_controls: bool,
    partial_body: Vec<u8>,
}

impl Default for CapsuleDeframer {
    fn default() -> Self {
        Self::new(MAX_UDP_PAYLOAD, false)
    }
}

impl CapsuleDeframer {
    pub fn new(max_payload: usize, ip_controls: bool) -> Self {
        Self {
            header: [0; 2 * MAX_VARINT_SIZE_BYTES],
            header_len: 0,
            remaining: 0,
            kind: None,
            max_payload,
            ip_controls,
            partial_body: Vec::new(),
        }
    }

    /// Consume part or all of one capsule. The caller keeps reading while input remains.
    pub fn read_capsule<'a, 'input: 'a>(
        &'a mut self,
        input: &mut &'input [u8],
    ) -> io::Result<Option<Capsule<'a>>> {
        if self.remaining == 0 {
            self.partial_body.clear();
            let Some((kind, length)) = self.read_header(input) else {
                return Ok(None);
            };
            self.remaining = length;
            self.kind = match kind {
                CAPSULE_TYPE_DATAGRAM
                    if length <= (self.max_payload + MAX_VARINT_SIZE_BYTES) as u64 =>
                {
                    Some(kind)
                }
                ADDRESS_ASSIGN | ROUTE_ADVERTISEMENT | ADDRESS_REQUEST | DRAFT_ADDRESS_REQUEST
                    if self.ip_controls =>
                {
                    if length > u16::MAX as u64 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "IP control capsule too large",
                        ));
                    }
                    Some(kind)
                }
                _ => None,
            };
        }

        let count = self.remaining.min(input.len() as u64) as usize;
        let (body, rest) = input.split_at(count);
        *input = rest;
        self.remaining -= count as u64;
        let Some(kind) = self.kind else {
            return Ok(None);
        };

        // Borrow a contiguous body directly. Only fragmented bodies need scratch space.
        let body = if self.remaining == 0 && self.partial_body.is_empty() {
            body
        } else {
            self.partial_body.extend_from_slice(body);
            if self.remaining != 0 {
                return Ok(None);
            }
            &self.partial_body
        };
        if kind == CAPSULE_TYPE_DATAGRAM {
            Ok(decode_dgram(body)?
                .filter(|payload| payload.len() <= self.max_payload)
                .map(Capsule::Datagram))
        } else {
            Ok(Some(Capsule::IpControl { kind, body }))
        }
    }

    pub fn finish(&self) -> io::Result<()> {
        if self.header_len == 0 && self.remaining == 0 {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated capsule",
            ))
        }
    }

    fn read_header(&mut self, input: &mut &[u8]) -> Option<(u64, u64)> {
        if self.header_len == 0 {
            if let Some((kind, length, consumed)) = decode_header(input) {
                *input = &input[consumed..];
                return Some((kind, length));
            }
        }
        while let Some((&byte, rest)) = input.split_first() {
            *input = rest;
            self.header[self.header_len] = byte;
            self.header_len += 1;
            if let Some((kind, length, _)) = decode_header(&self.header[..self.header_len]) {
                self.header_len = 0;
                return Some((kind, length));
            }
        }
        None
    }
}

fn decode_header(bytes: &[u8]) -> Option<(u64, u64, usize)> {
    let mut input = Octets::with_slice(bytes);
    let kind = input.get_varint().ok()?;
    let length = input.get_varint().ok()?;
    Some((kind, length, input.off()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn dgram_capsule_from_udp_payload(payload: &[u8]) -> Bytes {
        let mut capsule = BytesMut::new();
        append_datagram_capsule(&mut capsule, payload);
        capsule.freeze()
    }

    fn read<'a, 'input: 'a>(
        decoder: &'a mut CapsuleDeframer,
        input: &mut &'input [u8],
    ) -> io::Result<Option<&'a [u8]>> {
        match decoder.read_capsule(input)? {
            Some(Capsule::Datagram(payload)) => Ok(Some(payload)),
            _ => Ok(None),
        }
    }

    fn read_chunk(
        decoder: &mut CapsuleDeframer,
        mut chunk: &[u8],
        payloads: &mut Vec<Vec<u8>>,
    ) -> io::Result<()> {
        while !chunk.is_empty() {
            if let Some(payload) = read(decoder, &mut chunk)? {
                payloads.push(payload.to_vec());
            }
        }
        Ok(())
    }

    #[test]
    fn fragmented_and_coalesced_capsules_preserve_empty_and_binary_payloads() {
        let expected = [vec![], vec![0, 255, 128], vec![42; MAX_UDP_PAYLOAD]];
        let mut bytes = BytesMut::new();
        for payload in &expected {
            append_datagram_capsule(&mut bytes, payload);
        }
        for chunk_size in [1, 2, 7, bytes.len()] {
            let mut decoder = CapsuleDeframer::default();
            let mut payloads = Vec::new();
            for chunk in bytes.chunks(chunk_size) {
                read_chunk(&mut decoder, chunk, &mut payloads).unwrap();
            }
            decoder.finish().unwrap();
            assert_eq!(payloads, expected);
        }
    }

    #[test]
    fn contiguous_capsule_payloads_borrow_the_input() {
        let encoded = dgram_capsule_from_udp_payload(b"udp");
        let mut wide_header = [0; 20];
        let mut output = OctetsMut::with_slice(&mut wide_header);
        output.put_varint_with_len(0, 8).unwrap();
        output.put_varint_with_len(4, 8).unwrap();
        wide_header[17..].copy_from_slice(b"udp");

        for encoded in [encoded.as_ref(), &wide_header] {
            let header_len = encoded.len() - 4;
            for header_split in 0..=header_len {
                let (mut prefix, mut rest) = encoded.split_at(header_split);
                let mut decoder = CapsuleDeframer::default();
                if !prefix.is_empty() {
                    assert!(read(&mut decoder, &mut prefix).unwrap().is_none());
                    assert!(prefix.is_empty());
                }
                let payload = read(&mut decoder, &mut rest).unwrap().unwrap();
                assert_eq!(payload, b"udp");
                assert_eq!(payload.as_ptr(), encoded[header_len + 1..].as_ptr());
                assert!(rest.is_empty());
                decoder.finish().unwrap();
            }
        }
    }

    #[test]
    fn skips_unknown_capsules_and_contexts_and_rejects_malformed_input() {
        let mut bytes = vec![0x40, 0x25, 3, 1, 2, 3]; // unknown two-byte capsule type
        bytes.extend_from_slice(&[0, 2, 7, 99]); // unknown context ID
        bytes.extend_from_slice(&dgram_capsule_from_udp_payload(b"valid"));
        let mut decoder = CapsuleDeframer::default();
        let mut payloads = Vec::new();
        for byte in bytes {
            read_chunk(&mut decoder, &[byte], &mut payloads).unwrap();
        }
        assert_eq!(payloads, [b"valid"]);
        decoder.finish().unwrap();
        assert!(read(&mut CapsuleDeframer::default(), &mut &[0, 0][..]).is_err());
        for mut truncated in [&[0, 0x40][..], &[0, 3, 0, 42], &[0x25, 2, 42]] {
            let mut decoder = CapsuleDeframer::default();
            assert!(read(&mut decoder, &mut truncated).unwrap().is_none());
            assert!(decoder.finish().is_err());
        }
    }

    #[test]
    fn packet_tunnels_preserve_large_ipv6_packets_and_fragmented_address_requests() {
        let max_ipv6 = 40 + usize::from(u16::MAX);
        let payload = vec![0x60; max_ipv6];
        let request = [1, 4, 0, 0, 0, 0, 32];
        let mut wire = BytesMut::new();
        append_capsule(&mut wire, DRAFT_ADDRESS_REQUEST, &request);
        append_datagram_capsule(&mut wire, &payload);
        let mut decoder = CapsuleDeframer::new(max_ipv6, true);
        let mut count = 0;
        for mut chunk in wire.chunks(3) {
            while !chunk.is_empty() {
                match decoder.read_capsule(&mut chunk).unwrap() {
                    Some(Capsule::IpControl { kind, body }) => {
                        assert_eq!(kind, DRAFT_ADDRESS_REQUEST);
                        assert_eq!(body, request);
                        assert_eq!(count, 0);
                        count += 1;
                    }
                    Some(Capsule::Datagram(packet)) => {
                        assert_eq!(packet, payload);
                        assert_eq!(count, 1);
                        count += 1;
                    }
                    None => {}
                }
            }
        }
        assert_eq!(count, 2);
        decoder.finish().unwrap();
    }

    #[test]
    fn skips_oversized_capsules_without_buffering_the_payload() {
        let oversized = dgram_capsule_from_udp_payload(&vec![42; MAX_UDP_PAYLOAD + 8]);
        let mut decoder = CapsuleDeframer::default();
        let mut payloads = Vec::new();
        for chunk in oversized.chunks(1024) {
            read_chunk(&mut decoder, chunk, &mut payloads).unwrap();
            assert_eq!(decoder.partial_body.capacity(), 0);
        }
        read_chunk(
            &mut decoder,
            &dgram_capsule_from_udp_payload(b"next"),
            &mut payloads,
        )
        .unwrap();
        assert_eq!(payloads, [b"next"]);
        decoder.finish().unwrap();
    }
}
