//! Capsule Protocol implementation by Alexander Fink

use crate::dgrams::{decode_dgram, CONTEXT_ID_VARINT_LEN, MAX_UDP_PAYLOAD, UDP_PAYLOAD_CONTEXT_ID};
use bytes::BytesMut;
use octets::{varint_len, Octets, OctetsMut};
use std::io;

/// See RFC 9297, Section 3.5.
const CAPSULE_TYPE_DATAGRAM: u64 = 0x00;
const DGRAM_CAPSULE_TYPE_LEN: usize = varint_len(CAPSULE_TYPE_DATAGRAM);
const MAX_VARINT_SIZE_BYTES: usize = 8;

/// Append a Datagram Capsule without allocating a separate buffer for it.
pub fn append_datagram_capsule(batch: &mut BytesMut, udp_payload: &[u8]) {
    let mut header = [0; DGRAM_CAPSULE_TYPE_LEN + MAX_VARINT_SIZE_BYTES + CONTEXT_ID_VARINT_LEN];
    let mut output = OctetsMut::with_slice(&mut header);
    output
        .put_varint(CAPSULE_TYPE_DATAGRAM)
        .expect("capsule type fits");
    output
        .put_varint((CONTEXT_ID_VARINT_LEN + udp_payload.len()) as u64)
        .expect("capsule length fits");
    output
        .put_varint(UDP_PAYLOAD_CONTEXT_ID)
        .expect("context ID fits");
    let header_len = output.off();
    batch.reserve(header_len + udp_payload.len());
    batch.extend_from_slice(&header[..header_len]);
    batch.extend_from_slice(udp_payload);
}

/// Incrementally decodes capsules, preserving UDP message boundaries.
/// Unknown capsule types/context IDs are skipped.
#[derive(Default)]
pub struct CapsuleDeframer {
    header: [u8; 2 * MAX_VARINT_SIZE_BYTES],
    header_len: usize,
    remaining: u64,
    is_datagram: bool,
    partial_body: Vec<u8>,
}

impl CapsuleDeframer {
    /// Consume part or all of one capsule. The caller keeps reading while input remains.
    pub fn read<'a, 'input: 'a>(
        &'a mut self,
        input: &mut &'input [u8],
    ) -> io::Result<Option<&'a [u8]>> {
        if self.remaining == 0 {
            self.partial_body.clear();
            let Some((kind, length)) = self.read_header(input) else {
                return Ok(None);
            };
            self.remaining = length;
            self.is_datagram = kind == CAPSULE_TYPE_DATAGRAM
                && length <= (MAX_UDP_PAYLOAD + MAX_VARINT_SIZE_BYTES) as u64;
        }

        let count = self.remaining.min(input.len() as u64) as usize;
        let (body, rest) = input.split_at(count);
        *input = rest;
        self.remaining -= count as u64;
        if !self.is_datagram {
            return Ok(None);
        }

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
        Ok(decode_dgram(body)?.filter(|payload| payload.len() <= MAX_UDP_PAYLOAD))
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

    fn read_chunk(
        decoder: &mut CapsuleDeframer,
        mut chunk: &[u8],
        payloads: &mut Vec<Vec<u8>>,
    ) -> io::Result<()> {
        while !chunk.is_empty() {
            if let Some(payload) = decoder.read(&mut chunk)? {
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
                    assert!(decoder.read(&mut prefix).unwrap().is_none());
                    assert!(prefix.is_empty());
                }
                let payload = decoder.read(&mut rest).unwrap().unwrap();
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
        assert!(CapsuleDeframer::default().read(&mut &[0, 0][..]).is_err());
        for mut truncated in [&[0, 0x40][..], &[0, 3, 0, 42], &[0x25, 2, 42]] {
            let mut decoder = CapsuleDeframer::default();
            assert!(decoder.read(&mut truncated).unwrap().is_none());
            assert!(decoder.finish().is_err());
        }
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
