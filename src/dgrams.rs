use bytes::{Buf, Bytes, BytesMut};
use h3::{error::internal_error::InternalConnectionError, quic::StreamId};
use h3_datagram::datagram::Datagram;
use octets::{varint_len, Octets, OctetsMut};
use std::{
    collections::HashMap,
    io,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc, Mutex,
    },
};
use tokio::sync::{mpsc, oneshot};

/// Maximum UDP payload carried in a capsule, valid for IPv4 and IPv6.
pub const MAX_UDP_PAYLOAD: usize = 65_507;
pub const PAYLOAD_CONTEXT_ID: u64 = 0;
pub const CONTEXT_ID_VARINT_LEN: usize = varint_len(PAYLOAD_CONTEXT_ID);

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
            .put_varint(PAYLOAD_CONTEXT_ID)
            .expect("context ID fits");
        let len = header.off();
        Self { bytes, len }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn encode(&self, payload: &[u8]) -> Bytes {
        let mut datagram = BytesMut::with_capacity(self.len + payload.len());
        datagram.extend_from_slice(&self.bytes[..self.len]);
        datagram.extend_from_slice(payload);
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
    Ok((context == PAYLOAD_CONTEXT_ID).then(|| &datagram[input.off()..]))
}

enum Route {
    Stream(Option<oneshot::Sender<()>>),
    Datagrams {
        send: mpsc::Sender<Bytes>,
        dropped: u64,
    },
}

#[derive(Default)]
pub struct DatagramDrops {
    pub send_buffer_full: AtomicU64,
    pub no_route: AtomicU64,
    pub queue_full: AtomicU64,
    pub invalid_context: AtomicU64,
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

    /// Remember a datagram even if it races the request headers. Plain CONNECT
    /// rejects it, while datagram-capable requests can discard early packets.
    pub fn watch_stream(&self, id: StreamId) -> StreamWatch {
        let (send, received) = oneshot::channel();
        let previous = self
            .routes
            .lock()
            .unwrap()
            .insert(id, Route::Stream(Some(send)));
        debug_assert!(previous.is_none(), "request stream IDs are unique");
        StreamWatch {
            route: RouteGuard {
                id,
                router: self.clone(),
            },
            received,
        }
    }

    pub fn register(&self, id: StreamId) -> DatagramFlow {
        RouteGuard {
            id,
            router: self.clone(),
        }
        .into_flow()
    }

    pub fn route(
        &self,
        datagrams: impl IntoIterator<Item = Bytes>,
        drops: &DatagramDrops,
    ) -> Result<(), InternalConnectionError> {
        let mut routes = self.routes.lock().unwrap();
        for bytes in datagrams {
            let datagram = Datagram::decode(bytes)?;
            let (send, dropped) = match routes.get_mut(&datagram.stream_id()) {
                Some(Route::Datagrams { send, dropped }) => (send, dropped),
                Some(Route::Stream(signal)) => {
                    // Plain CONNECT rejects even an empty HTTP Datagram (RFC 9297 §2).
                    if let Some(signal) = signal.take() {
                        let _ = signal.send(());
                    }
                    continue;
                }
                None => {
                    drops.no_route.fetch_add(1, Relaxed);
                    continue;
                }
            };
            let mut datagram = datagram.into_payload();
            let payload_len = match decode_dgram(&datagram) {
                Ok(Some(payload)) => payload.len(),
                Ok(None) => continue,
                Err(_) => {
                    // An unreadable Context ID only invalidates this QUIC datagram.
                    drops.invalid_context.fetch_add(1, Relaxed);
                    continue;
                }
            };
            datagram.advance(datagram.len() - payload_len);
            // A full tunnel queue must leave other streams runnable.
            if let Err(mpsc::error::TrySendError::Full(_)) = send.try_send(datagram) {
                *dropped += 1;
                drops.queue_full.fetch_add(1, Relaxed);
            }
        }
        Ok(())
    }
}

pub struct StreamWatch {
    pub route: RouteGuard,
    pub received: oneshot::Receiver<()>,
}

pub struct RouteGuard {
    id: StreamId,
    router: DatagramRouter,
}

impl RouteGuard {
    pub fn into_flow(self) -> DatagramFlow {
        let (send, receive) = mpsc::channel(RECEIVE_QUEUE);
        let previous = self
            .router
            .routes
            .lock()
            .unwrap()
            .insert(self.id, Route::Datagrams { send, dropped: 0 });
        debug_assert!(!matches!(previous, Some(Route::Datagrams { .. })));
        DatagramFlow {
            _route: self,
            receive,
        }
    }
}

pub struct DatagramFlow {
    _route: RouteGuard,
    receive: mpsc::Receiver<Bytes>,
}

impl DatagramFlow {
    /// Receive a packet after the router has validated its Context ID.
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.receive.recv().await
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        let route = self.router.routes.lock().unwrap().remove(&self.id);
        if let Some(Route::Datagrams {
            dropped: dropped @ 1..,
            ..
        }) = route
        {
            tracing::debug!(
                id = self.router.connection_id,
                stream_id = %self.id,
                receive_queue_drops = dropped,
                "Tunnel receive queue overflowed"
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
            (0, b"\0\0".as_slice()),
            (4, b"\x01\0"),
            (8, b"\x02\0"),
            (252, b"\x3f\0"),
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
        let drops = DatagramDrops::default();
        let first = StreamId::try_from(0).unwrap();
        let second = StreamId::try_from(4).unwrap();
        let tunnel = router.register(first);
        let mut other = router.register(second);
        let traffic = DatagramHeader::new(first).encode(b"traffic");
        let other_packet = DatagramHeader::new(second).encode(b"other");
        router
            .route(
                std::iter::repeat_n(traffic, RECEIVE_QUEUE + 1).chain([other_packet]),
                &drops,
            )
            .unwrap();
        assert_eq!(tunnel.receive.len(), RECEIVE_QUEUE);
        assert!(matches!(
            router.routes.lock().unwrap()[&first],
            Route::Datagrams { dropped: 1, .. }
        ));
        assert_eq!(drops.queue_full.load(Relaxed), 1);
        assert_eq!(other.receive.try_recv().unwrap().as_ref(), b"other");
        drop(tunnel);
        assert!(!router.routes.lock().unwrap().contains_key(&first));
    }

    #[test]
    fn datagram_route_accepts_packets_after_an_early_drop() {
        let router = DatagramRouter::new(0);
        let drops = DatagramDrops::default();
        let stream = StreamId::try_from(0).unwrap();
        let watch = router.watch_stream(stream);
        router
            .route([Bytes::from_static(b"\0\0early")], &drops)
            .unwrap();
        let mut flow = watch.route.into_flow();
        router
            .route([Bytes::from_static(b"\0\0ready")], &drops)
            .unwrap();
        assert_eq!(flow.receive.try_recv().unwrap().as_ref(), b"ready");
        drop(flow);
        assert!(router.routes.lock().unwrap().is_empty());
    }

    #[test]
    fn counts_datagrams_without_a_live_route() {
        let router = DatagramRouter::new(0);
        let drops = DatagramDrops::default();
        let stream = StreamId::try_from(0).unwrap();
        let packet = DatagramHeader::new(stream).encode(b"udp");
        router.route([packet.clone()], &drops).unwrap();
        assert_eq!(drops.no_route.load(Relaxed), 1);

        let mut tunnel = router.register(stream);
        assert!(tunnel.receive.is_empty());
        router.route([packet.clone()], &drops).unwrap();
        assert_eq!(tunnel.receive.try_recv().unwrap().as_ref(), b"udp");

        drop(tunnel);
        router.route([packet], &drops).unwrap();
        assert_eq!(drops.no_route.load(Relaxed), 2);
    }

    #[test]
    fn drops_invalid_contexts_and_delivers_following_datagrams() {
        let router = DatagramRouter::new(0);
        let drops = DatagramDrops::default();
        let mut tunnel = router.register(StreamId::try_from(0).unwrap());
        let datagrams = [
            Bytes::from_static(b"\0"),          // Missing Context ID.
            Bytes::from_static(b"\0\x40"),      // Truncated Context ID.
            Bytes::from_static(b"\0\x01data"),  // Unknown Context ID.
            Bytes::from_static(b"\0\0"),        // Empty UDP payload.
            Bytes::from_static(b"\0\x40\0udp"), // Two-byte Context ID zero.
        ];
        router.route(datagrams, &drops).unwrap();
        assert_eq!(drops.invalid_context.load(Relaxed), 2);
        assert_eq!(tunnel.receive.len(), 2);
        assert!(tunnel.receive.try_recv().unwrap().is_empty());
        assert_eq!(tunnel.receive.try_recv().unwrap().as_ref(), b"udp");
    }

    #[test]
    fn rejects_invalid_http_datagram_stream_ids() {
        let router = DatagramRouter::new(0);
        let drops = DatagramDrops::default();
        for bytes in [&[][..], &[0x40], &[0xff; 8]] {
            assert!(router.route([Bytes::from_static(bytes)], &drops).is_err());
        }
    }
}
