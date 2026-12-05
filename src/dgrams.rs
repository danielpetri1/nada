use bytes::{Bytes, BytesMut};
use h3::{error::internal_error::InternalConnectionError, quic::StreamId};
use h3_datagram::datagram::Datagram;
use octets::{varint_len, Octets, OctetsMut};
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

pub struct DatagramHeader {
    bytes: [u8; 8 + CONTEXT_ID_VARINT_LEN],
    len: usize,
}

impl DatagramHeader {
    pub fn new(stream_id: StreamId) -> Self {
        let mut bytes = [0; 8 + CONTEXT_ID_VARINT_LEN];
        let mut header = OctetsMut::with_slice(&mut bytes);
        let id = stream_id.into_inner();
        debug_assert_eq!(id % 4, 0, "HTTP datagrams use request stream IDs");
        header.put_varint(id / 4).expect("quarter stream ID fits");
        header
            .put_varint(UDP_PAYLOAD_CONTEXT_ID)
            .expect("context ID fits");
        let len = header.off();
        Self { bytes, len }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn encode(&self, udp_payload: &[u8]) -> Bytes {
        let mut datagram = BytesMut::with_capacity(self.len + udp_payload.len());
        datagram.extend_from_slice(&self.bytes[..self.len]);
        datagram.extend_from_slice(udp_payload);
        datagram.freeze()
    }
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

struct Route {
    send: mpsc::Sender<Bytes>,
    dropped: u64,
}

#[derive(Clone)]
pub struct DatagramRouter {
    connection_id: usize,
    routes: Arc<Mutex<HashMap<StreamId, Route>>>,
}

impl DatagramRouter {
    pub fn new(connection_id: usize) -> Self {
        Self {
            connection_id,
            routes: Arc::default(),
        }
    }

    pub fn register(&self, id: StreamId) -> DatagramFlow {
        let (send, receive) = mpsc::channel(RECEIVE_QUEUE);
        let previous = self
            .routes
            .lock()
            .unwrap()
            .insert(id, Route { send, dropped: 0 });
        debug_assert!(previous.is_none(), "request stream IDs are unique");
        DatagramFlow {
            id,
            receive,
            router: self.clone(),
        }
    }

    pub fn route(
        &self,
        datagrams: impl IntoIterator<Item = Bytes>,
    ) -> Result<(), InternalConnectionError> {
        let mut routes = self.routes.lock().unwrap();
        for bytes in datagrams {
            let datagram = Datagram::decode(bytes)?;
            if let Some(route) = routes.get_mut(&datagram.stream_id()) {
                // A full tunnel queue must leave other streams runnable.
                if matches!(
                    route.send.try_send(datagram.into_payload()),
                    Err(mpsc::error::TrySendError::Full(_))
                ) {
                    route.dropped += 1;
                }
            }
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
        let route = self.router.routes.lock().unwrap().remove(&self.id);
        if let Some(route) = route.filter(|route| route.dropped > 0) {
            tracing::debug!(
                id = self.router.connection_id,
                stream_id = %self.id,
                receive_queue_drops = route.dropped,
                "UDP tunnel receive queue overflowed"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_datagrams_use_the_quarter_stream_id_followed_by_context_zero() {
        for (stream, expected) in [
            (252, b"\x3f\0".as_slice()),
            (256, b"\x40\x40\0"),
            (1 << 16, b"\x80\x00\x40\x00\0"),
            (1 << 32, b"\xc0\x00\x00\x00\x40\x00\x00\x00\0"),
        ] {
            let id = StreamId::try_from(stream).unwrap();
            let header = DatagramHeader::new(id);
            assert_eq!(header.len(), expected.len());
            let data = header.encode(b"udp");
            assert_eq!(&data[..header.len()], expected);
            let decoded = Datagram::decode(data).unwrap();
            assert_eq!(decoded.stream_id(), id);
            assert_eq!(
                decode_dgram(decoded.payload()).unwrap(),
                Some(b"udp".as_slice())
            );
        }
    }

    #[test]
    fn full_tunnel_queues_leave_other_datagram_routes_runnable() {
        let router = DatagramRouter::new(0);
        let first = StreamId::try_from(0).unwrap();
        let second = StreamId::try_from(4).unwrap();
        let tunnel = router.register(first);
        let mut other = router.register(second);
        let traffic = DatagramHeader::new(first).encode(b"traffic");
        let other_packet = DatagramHeader::new(second).encode(b"other");
        router
            .route(std::iter::repeat_n(traffic, RECEIVE_QUEUE + 1).chain([other_packet]))
            .unwrap();
        assert_eq!(tunnel.receive.len(), RECEIVE_QUEUE);
        assert_eq!(router.routes.lock().unwrap()[&first].dropped, 1);
        assert_eq!(other.receive.try_recv().unwrap().as_ref(), b"\0other");
        drop(tunnel);
        assert!(!router.routes.lock().unwrap().contains_key(&first));
    }

    #[test]
    fn rejects_invalid_http_datagram_stream_ids() {
        let router = DatagramRouter::new(0);
        assert!(router.route([Bytes::new()]).is_err());
        assert!(router.route([Bytes::from_static(&[0xff; 8])]).is_err());
    }
}
