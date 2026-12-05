use bytes::{Buf, Bytes};
use h3::{error::internal_error::InternalConnectionError, quic::StreamId};
use h3_datagram::datagram::Datagram;
use octets::{varint_len, Octets};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex},
};
use tokio::sync::mpsc;

/// Maximum UDP payload carried in a capsule, valid for IPv4 and IPv6.
pub const MAX_UDP_PAYLOAD: usize = 65_507;
pub const UDP_PAYLOAD_CONTEXT_ID: u64 = 0;
pub const CONTEXT_ID_VARINT_LEN: usize = varint_len(UDP_PAYLOAD_CONTEXT_ID);

const RECEIVE_QUEUE: usize = 64;

pub fn encode(stream_id: StreamId, udp_payload: &[u8]) -> Bytes {
    let payload = [0].as_slice().chain(udp_payload);
    let mut datagram = Datagram::new(stream_id, payload).encode();
    datagram.copy_to_bytes(datagram.remaining())
}

/// Decode a context ID. Unknown contexts are ignored, malformed IDs are errors.
pub fn decode_dgram(datagram: &[u8]) -> io::Result<Option<&[u8]>> {
    let mut input = Octets::with_slice(datagram);
    let context = input.get_varint().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "missing or truncated datagram context ID",
        )
    })?;
    Ok((context == UDP_PAYLOAD_CONTEXT_ID).then(|| &datagram[input.off()..]))
}

#[derive(Clone, Default)]
pub struct DatagramRouter {
    routes: Arc<Mutex<HashMap<StreamId, mpsc::Sender<Bytes>>>>,
}

impl DatagramRouter {
    pub fn register(&self, id: StreamId) -> DatagramFlow {
        let (send, receive) = mpsc::channel(RECEIVE_QUEUE);
        let previous = self.routes.lock().unwrap().insert(id, send);
        debug_assert!(previous.is_none(), "request stream IDs are unique");
        DatagramFlow {
            id,
            receive,
            router: self.clone(),
        }
    }

    pub fn route(&self, bytes: Bytes) -> Result<(), InternalConnectionError> {
        let datagram = Datagram::decode(bytes)?;
        if let Some(send) = self.routes.lock().unwrap().get(&datagram.stream_id()) {
            // Unreliable traffic for a slow or closed tunnel must leave other streams runnable.
            let _ = send.try_send(datagram.into_payload());
        }
        Ok(())
    }
}

pub struct DatagramFlow {
    id: StreamId,
    receive: mpsc::Receiver<Bytes>,
    router: DatagramRouter,
}

impl DatagramFlow {
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.receive.recv().await
    }
}

impl Drop for DatagramFlow {
    fn drop(&mut self) {
        self.router.routes.lock().unwrap().remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_datagrams_use_the_quarter_stream_id_followed_by_context_zero() {
        let id = StreamId::try_from(256).unwrap();
        let data = encode(id, b"udp");
        assert_eq!(data.as_ref(), b"\x40\x40\0udp");
        let decoded = Datagram::decode(data).unwrap();
        assert_eq!(decoded.stream_id(), id);
        assert_eq!(
            decode_dgram(decoded.payload()).unwrap(),
            Some(b"udp".as_slice())
        );
    }

    #[test]
    fn full_tunnel_queues_leave_other_datagram_routes_runnable() {
        let router = DatagramRouter::default();
        let first = StreamId::try_from(0).unwrap();
        let second = StreamId::try_from(4).unwrap();
        let tunnel = router.register(first);
        let mut other = router.register(second);
        for _ in 0..RECEIVE_QUEUE + 1 {
            router.route(encode(first, b"traffic")).unwrap();
        }
        assert_eq!(tunnel.receive.len(), RECEIVE_QUEUE);
        router.route(encode(second, b"other")).unwrap();
        assert_eq!(other.receive.try_recv().unwrap().as_ref(), b"\0other");
        drop(tunnel);
        assert!(!router.routes.lock().unwrap().contains_key(&first));
    }

    #[test]
    fn rejects_invalid_http_datagram_stream_ids() {
        let router = DatagramRouter::default();
        assert!(router.route(Bytes::new()).is_err());
        assert!(router.route(Bytes::from_static(&[0xff; 8])).is_err());
    }
}
