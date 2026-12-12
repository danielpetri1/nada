use super::{accept_datagrams, Datagrams, Result, SendRequest};
use crate::{
    capsules::{Capsule, CapsuleDeframer},
    dgrams::{DatagramHeader, MAX_UDP_PAYLOAD},
};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::{stream::FuturesUnordered, StreamExt};
use http::Request;
use std::{cell::Cell, collections::HashMap, net::SocketAddr, time::Duration};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    time::{sleep_until, timeout_at, Instant},
};

const MAX_TUNNELS: usize = 256;
const QUEUE_SIZE: usize = 64;
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

// A new receiver starts exactly one request, including while its response is pending.
fn dispatch(
    peers: &mut HashMap<SocketAddr, mpsc::Sender<Bytes>>,
    peer: SocketAddr,
    packet: &[u8],
) -> Option<mpsc::Receiver<Bytes>> {
    if let Some(queue) = peers.get(&peer) {
        if let Ok(slot) = queue.try_reserve() {
            slot.send(Bytes::copy_from_slice(packet));
        } else {
            tracing::debug!(%peer, "Dropped UDP packet at full tunnel queue");
        }
        return None;
    }
    if peers.len() >= MAX_TUNNELS {
        tracing::debug!(%peer, "Dropped UDP packet at tunnel limit");
        return None;
    }
    let (queue, packets) = mpsc::channel(QUEUE_SIZE);
    queue
        .try_send(Bytes::copy_from_slice(packet))
        .expect("new queue has capacity");
    peers.insert(peer, queue);
    Some(packets)
}

pub(super) async fn serve(
    socket: &UdpSocket,
    sender: &SendRequest,
    request: Request<()>,
    datagrams: &Datagrams<'_>,
    timeout: Duration,
    start: Instant,
) -> Result<()> {
    tracing::info!(
        listen = %socket.local_addr()?,
        use_datagrams = datagrams.use_datagrams,
        setup_us = start.elapsed().as_micros(),
        "CONNECT-UDP listener ready"
    );
    let mut peers = HashMap::new();
    let mut tunnels = FuturesUnordered::new();
    let mut buffer = vec![0; MAX_UDP_PAYLOAD + 1];
    loop {
        tokio::select! {
            result = socket.recv_from(&mut buffer) => {
                let (size, peer) = result?;
                if size > MAX_UDP_PAYLOAD {
                    continue;
                }
                let Some(packets) = dispatch(&mut peers, peer, &buffer[..size]) else {
                    continue;
                };
                let mut sender = sender.clone();
                let request = request.clone();
                tunnels.push(async move {
                    let result = forward(socket, peer, packets, &mut sender, request, datagrams, timeout).await;
                    (peer, result)
                });
            }
            Some((peer, result)) = tunnels.next() => {
                peers.remove(&peer);
                if let Err(error) = result {
                    tracing::warn!(%peer, %error, "CONNECT-UDP tunnel failed");
                }
            }
        }
    }
}

async fn forward(
    socket: &UdpSocket,
    peer: SocketAddr,
    mut packets: mpsc::Receiver<Bytes>,
    sender: &mut SendRequest,
    request: Request<()>,
    datagrams: &Datagrams<'_>,
    timeout: Duration,
) -> Result<()> {
    let start = Instant::now();
    let deadline = start + timeout;
    let mut stream = timeout_at(deadline, sender.send_request(request)).await??;
    let id = stream.id();
    let mut flow = datagrams.router.register(id);
    accept_datagrams(&mut stream, deadline).await?;
    tracing::info!(
        %peer,
        stream_id = id.into_inner(),
        quarter_stream_id = id.into_inner() / 4,
        use_datagrams = datagrams.use_datagrams,
        connect_us = start.elapsed().as_micros(),
        "CONNECT-UDP tunnel established"
    );

    let (mut send, mut receive) = stream.split();
    let last_activity = Cell::new(Instant::now());
    let upload = async {
        let header = DatagramHeader::new(id);
        let mut batch = BytesMut::new();
        while let Some(payload) = packets.recv().await {
            datagrams
                .send(&header, &mut send, &mut batch, &payload)
                .await?;
            last_activity.set(Instant::now());
        }
        Result::Ok(())
    };
    let download = async {
        let mut decoder = CapsuleDeframer::default();
        loop {
            tokio::select! {
                Some(payload) = flow.recv(), if datagrams.use_datagrams => {
                    if payload.len() <= MAX_UDP_PAYLOAD {
                        socket.send_to(&payload, peer).await?;
                        last_activity.set(Instant::now());
                    }
                }
                data = receive.recv_data() => {
                    let Some(mut data) = data? else {
                        decoder.finish()?;
                        return Result::Ok(());
                    };
                    while data.has_remaining() {
                        let mut chunk = data.chunk();
                        let len = chunk.len();
                        while !chunk.is_empty() {
                            if let Some(Capsule::Datagram(payload)) = decoder.read_capsule(&mut chunk)? {
                                socket.send_to(payload, peer).await?;
                                last_activity.set(Instant::now());
                            }
                        }
                        data.advance(len);
                    }
                }
            }
        }
    };
    // UDP has no FIN. Retire a mapping only after both directions have gone quiet.
    let idle = async {
        while last_activity.get().elapsed() < IDLE_TIMEOUT {
            sleep_until(last_activity.get() + IDLE_TIMEOUT).await;
        }
    };
    tokio::select! {
        result = download => result?,
        result = upload => result?,
        () = idle => tracing::debug!(%peer, "CONNECT-UDP tunnel expired"),
    }
    // A stalled capsule write must not prevent the mapping from being released.
    match tokio::time::timeout(timeout, send.finish()).await {
        Ok(result) => result?,
        Err(_) => send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reuses_a_pending_tunnel_only_for_the_same_address_and_port() {
        let mut peers = HashMap::new();
        let a = "127.0.0.1:5000".parse().unwrap();
        let b = "127.0.0.1:5001".parse().unwrap();
        let c = "127.0.0.2:5000".parse().unwrap();
        let mut first = dispatch(&mut peers, a, b"first").unwrap();
        let mut second = dispatch(&mut peers, b, b"").unwrap();
        let mut third = dispatch(&mut peers, c, b"other").unwrap();
        assert!(dispatch(&mut peers, a, b"next").is_none());
        assert_eq!(first.try_recv().unwrap(), b"first"[..]);
        assert_eq!(first.try_recv().unwrap(), b"next"[..]);
        assert!(second.try_recv().unwrap().is_empty());
        assert_eq!(third.try_recv().unwrap(), b"other"[..]);
        assert_eq!(peers.len(), 3);
    }

    #[test]
    fn a_full_queue_only_drops_packets_for_its_sender() {
        let mut peers = HashMap::new();
        let a = "[::1]:5000".parse().unwrap();
        let b = "[::1]:5001".parse().unwrap();
        let mut full = dispatch(&mut peers, a, b"first").unwrap();
        for _ in 1..=QUEUE_SIZE {
            assert!(dispatch(&mut peers, a, b"burst").is_none());
        }
        assert_eq!(full.len(), QUEUE_SIZE);
        assert_eq!(full.try_recv().unwrap(), b"first"[..]);
        let mut other = dispatch(&mut peers, b, b"other").unwrap();
        assert_eq!(other.try_recv().unwrap(), b"other"[..]);
    }

    #[test]
    fn tunnel_limit_preserves_existing_senders_and_releases_slots() {
        let mut peers = HashMap::new();
        let address = |port| SocketAddr::from(([127, 0, 0, 1], port));
        let mut receivers: Vec<_> = (1..=MAX_TUNNELS)
            .map(|port| dispatch(&mut peers, address(port as u16), b"").unwrap())
            .collect();
        assert!(dispatch(&mut peers, address(5000), b"over limit").is_none());
        assert!(dispatch(&mut peers, address(1), b"still active").is_none());
        assert!(receivers[0].try_recv().unwrap().is_empty());
        assert_eq!(receivers[0].try_recv().unwrap(), b"still active"[..]);
        peers.remove(&address(1));
        assert!(receivers[0].is_closed());
        let mut reopened = dispatch(&mut peers, address(1), b"new").unwrap();
        assert_eq!(reopened.try_recv().unwrap(), b"new"[..]);
    }
}
