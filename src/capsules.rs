//! Capsule Protocol implementation by Alexander Fink

use crate::dgrams::{decode_dgram, CONTEXT_ID_VARINT_LEN, MAX_UDP_PAYLOAD, UDP_PAYLOAD_CONTEXT_ID};
use bytes::{Buf, Bytes, BytesMut};
use octets::{varint_len, Octets, OctetsMut};
use std::collections::VecDeque;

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

    fn dgram_capsule_from_udp_payload(payload: &[u8]) -> Bytes {
        let mut capsule = BytesMut::new();
        append_datagram_capsule(&mut capsule, payload);
        capsule.freeze()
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
