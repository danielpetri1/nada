//! Capsule Protocol implementation by Alexander Fink

use crate::dgrams::{decode_dgram, CONTEXT_ID_VARINT_LEN, MAX_UDP_PAYLOAD, UDP_PAYLOAD_CONTEXT_ID};
use bytes::{Buf, Bytes, BytesMut};
use octets::{varint_len, Octets, OctetsMut};
use std::collections::VecDeque;

/// See RFC 9297, Section 3.5.
const CAPSULE_TYPE_DATAGRAM: u64 = 0x00;
const DGRAM_CAPSULE_TYPE_LEN: usize = varint_len(CAPSULE_TYPE_DATAGRAM);
const MAX_VARINT_SIZE_BYTES: usize = 8;

/// Build a Datagram Capsule that carries a UDP payload
pub fn dgram_capsule_from_udp_payload(udp_payload: &[u8]) -> Bytes {
    // Calculate sizes upfront
    // HTTP Datagram Payload = Context ID + UDP payload
    let http_datagram_payload_len = CONTEXT_ID_VARINT_LEN + udp_payload.len();
    let payload_len_varint_size = varint_len(http_datagram_payload_len as u64);

    // Capsule = Type (CAPSULE_TYPE_DATAGRAM) + Length + HTTP Datagram Payload
    let capsule_capacity =
        DGRAM_CAPSULE_TYPE_LEN + payload_len_varint_size + http_datagram_payload_len;
    let mut capsule = vec![0u8; capsule_capacity];
    let mut o = OctetsMut::with_slice(&mut capsule);

    // Write capsule type
    o.put_varint(CAPSULE_TYPE_DATAGRAM)
        .expect("failed to write Datagram capsule type");

    // Write capsule length
    o.put_varint(http_datagram_payload_len as u64)
        .expect("failed to write Datagram capsule length");

    // Write HTTP Datagram Payload directly (Context ID + UDP payload)
    o.put_varint(UDP_PAYLOAD_CONTEXT_ID)
        .expect("failed to write context ID");
    o.put_bytes(udp_payload)
        .expect("failed to write UDP payload");

    Bytes::from(capsule)
}

/// Incrementally decodes capsules, preserving UDP message boundaries.
/// Unknown capsule types/context IDs are skipped.
#[derive(Default)]
pub struct CapsuleDeframer {
    buffer: BytesMut,
    skip: u64,
    udp_payloads: VecDeque<Bytes>,
}

impl CapsuleDeframer {
    pub fn feed(&mut self, new_data: &[u8]) -> std::io::Result<()> {
        // Limit temporary buffering even for large stream chunks.
        for chunk in new_data.chunks(4096) {
            self.buffer.extend_from_slice(chunk);
            loop {
                if self.skip != 0 {
                    let n = self.skip.min(self.buffer.len() as u64) as usize;
                    self.buffer.advance(n);
                    self.skip -= n as u64;
                    if self.skip != 0 {
                        break;
                    }
                }
                let mut input = Octets::with_slice(&self.buffer);
                let Ok(kind) = input.get_varint() else {
                    break;
                };
                let Ok(length) = input.get_varint() else {
                    break;
                };
                let header_len = input.off();
                // Skip unknown types and capsules too large to carry UDP, without buffering their bodies.
                if kind != CAPSULE_TYPE_DATAGRAM
                    || length > (MAX_UDP_PAYLOAD + MAX_VARINT_SIZE_BYTES) as u64
                {
                    self.buffer.advance(header_len);
                    self.skip = length;
                    continue;
                }
                let end = header_len + length as usize;
                if self.buffer.len() < end {
                    break;
                }
                let capsule = self.buffer.split_to(end).freeze();
                let body = capsule.slice(header_len..);
                if let Some(payload) = decode_dgram(&body)? {
                    if payload.len() <= MAX_UDP_PAYLOAD {
                        self.udp_payloads
                            .push_back(body.slice(body.len() - payload.len()..));
                    }
                }
            }
        }
        Ok(())
    }

    pub fn finish(&self) -> std::io::Result<()> {
        if self.buffer.is_empty() && self.skip == 0 {
            Ok(())
        } else {
            Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "truncated capsule",
            ))
        }
    }

    pub fn pop_udp_payload(&mut self) -> Option<Bytes> {
        self.udp_payloads.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragmented_and_coalesced_capsules_preserve_empty_and_binary_payloads() {
        let expected = [vec![], vec![0, 255, 128], vec![42; MAX_UDP_PAYLOAD]];
        let bytes: Vec<u8> = expected
            .iter()
            .flat_map(|p| dgram_capsule_from_udp_payload(p))
            .collect();
        for chunk_size in [1, 2, 7, bytes.len()] {
            let mut decoder = CapsuleDeframer::default();
            for chunk in bytes.chunks(chunk_size) {
                decoder.feed(chunk).unwrap();
            }
            decoder.finish().unwrap();
            for payload in &expected {
                assert_eq!(
                    decoder.pop_udp_payload().as_deref(),
                    Some(payload.as_slice())
                );
            }
            assert!(decoder.pop_udp_payload().is_none());
        }
    }

    #[test]
    fn skips_unknown_capsules_and_contexts_and_rejects_malformed_input() {
        let mut bytes = vec![0x40, 0x25, 3, 1, 2, 3]; // unknown two-byte capsule type
        bytes.extend_from_slice(&[0, 2, 7, 99]); // unknown context ID
        bytes.extend_from_slice(&dgram_capsule_from_udp_payload(b"valid"));
        let mut decoder = CapsuleDeframer::default();
        for byte in bytes {
            decoder.feed(&[byte]).unwrap();
        }
        assert_eq!(
            decoder.pop_udp_payload().as_deref(),
            Some(b"valid".as_slice())
        );
        assert!(decoder.pop_udp_payload().is_none());
        decoder.finish().unwrap();
        assert!(CapsuleDeframer::default().feed(&[0, 0]).is_err());
        let mut truncated = CapsuleDeframer::default();
        truncated.feed(&[0, 3, 0, 42]).unwrap();
        assert!(truncated.finish().is_err());
    }

    #[test]
    fn skips_oversized_capsules_without_buffering_the_payload() {
        let oversized = dgram_capsule_from_udp_payload(&vec![42; MAX_UDP_PAYLOAD + 8]);
        let mut decoder = CapsuleDeframer::default();
        for chunk in oversized.chunks(1024) {
            decoder.feed(chunk).unwrap();
            assert!(decoder.buffer.is_empty());
        }
        decoder
            .feed(&dgram_capsule_from_udp_payload(b"next"))
            .unwrap();
        assert_eq!(
            decoder.pop_udp_payload().as_deref(),
            Some(b"next".as_slice())
        );
        assert!(decoder.pop_udp_payload().is_none());
        decoder.finish().unwrap();
    }
}
