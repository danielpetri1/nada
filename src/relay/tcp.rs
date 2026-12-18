use super::{
    connect_error, reply, resolve_hostname, stream_error, Destination, RelaySession, RequestRecv,
    RequestSend, TunnelResult, TunnelStats,
};
use crate::{
    dgrams::{RouteGuard, StreamWatch},
    tcp::TcpTunnelSocket,
};
use bytes::{Buf, BytesMut};
use h3::error::Code;
use http::{Response, StatusCode};
use std::{future::Future, io, sync::atomic::Ordering::Relaxed};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::oneshot,
    time::timeout,
};

pub async fn forward(
    destination: Destination,
    session: &RelaySession,
    send: &mut RequestSend,
    receive: &mut RequestRecv,
    watch: StreamWatch,
) -> TunnelResult {
    let forwarding = forward_stream(destination, session, send, receive, watch.route);
    reject_datagrams(watch.received, forwarding).await
}

// RFC 9297 §2: abort only this request, including during TCP setup.
async fn reject_datagrams(
    received: oneshot::Receiver<()>,
    forward: impl Future<Output = TunnelResult>,
) -> TunnelResult {
    tokio::select! {
        biased;
        Ok(()) = received => Err((Code::H3_DATAGRAM_ERROR, "HTTP Datagram on TCP CONNECT".into())),
        result = forward => result,
    }
}

async fn forward_stream(
    destination: Destination,
    session: &RelaySession,
    send: &mut RequestSend,
    receive: &mut RequestRecv,
    route: RouteGuard,
) -> TunnelResult {
    let id = session.id;
    let connect_timeout = session.relay.args.connect_timeout;
    let stream_id = send.send_id();
    let socket = match timeout(connect_timeout, connect(&destination)).await {
        Ok(Ok(socket)) => socket,
        Ok(Err(error)) => {
            tracing::debug!(id, %stream_id, target = ?destination, %error, "Could not connect to TCP target");
            return reply(send, receive, StatusCode::BAD_GATEWAY, None)
                .await
                .map_err(stream_error);
        }
        Err(error) => {
            tracing::debug!(id, %stream_id, target = ?destination, %error, "TCP target connect timed out");
            return reply(send, receive, StatusCode::GATEWAY_TIMEOUT, None)
                .await
                .map_err(stream_error);
        }
    };
    let mut target = TcpTunnelSocket::new(socket);
    let address = target.stream.peer_addr().map_err(connect_error)?;
    send.send_response(Response::new(()))
        .await
        .map_err(stream_error)?;
    session.relay.tcp_tunnels.fetch_add(1, Relaxed);
    tracing::debug!(id, %stream_id, %address, "TCP tunnel established");
    let mut stats = TunnelStats::new(id, stream_id);

    let (mut target_read, mut target_write) = target.stream.split();
    let upload_bytes = &mut stats.upload_bytes;
    let download_bytes = &mut stats.download.bytes;
    let upload = async {
        while let Some(mut data) = receive.recv_data().await.map_err(stream_error)? {
            let count = data.remaining();
            target_write
                .write_all_buf(&mut data)
                .await
                .map_err(connect_error)?;
            *upload_bytes += count as u64;
        }
        // RFC 9297 §2.1: ignore late datagrams after FIN, even during download.
        drop(route);
        target_write.shutdown().await.map_err(connect_error)
    };
    let download = async {
        const READ_SIZE: usize = 16 * 1024;
        let mut buffer = BytesMut::new();
        loop {
            // send_data finishes consuming the split before the next read reclaims its space.
            buffer.reserve(READ_SIZE);
            let count = target_read
                .read_buf(&mut buffer)
                .await
                .map_err(connect_error)?;
            if count == 0 {
                return send.finish().await.map_err(stream_error);
            }
            send.send_data(buffer.split().freeze())
                .await
                .map_err(stream_error)?;
            *download_bytes += count as u64;
        }
    };
    // A clean FIN ends one direction. An error aborts the whole tunnel.
    tokio::try_join!(upload, download)?;
    target.finish();
    Ok(())
}

async fn connect(destination: &Destination) -> io::Result<TcpStream> {
    let socket = match destination {
        Destination::Address(address) => TcpStream::connect(address).await,
        Destination::Hostname { host, port } => {
            let (first, remaining) = resolve_hostname(host, *port).await?;
            let addresses: Vec<_> = std::iter::once(first).chain(remaining).collect();
            TcpStream::connect(addresses.as_slice()).await
        }
    }?;
    socket.set_nodelay(true)?;
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dgrams::{DatagramDrops, DatagramRouter};
    use bytes::Bytes;
    use futures_util::FutureExt;
    use h3::quic::StreamId;
    use std::{future::pending, pin::pin};

    #[tokio::test]
    async fn unexpected_datagram_aborts_only_its_tcp_request() {
        let router = DatagramRouter::new(0);
        let drops = DatagramDrops::default();
        let tcp = router.watch_stream(StreamId::try_from(0).unwrap());
        let sibling = router.watch_stream(StreamId::try_from(4).unwrap());
        let mut udp = router
            .watch_stream(StreamId::try_from(8).unwrap())
            .route
            .into_flow();
        let mut forwarding = pin!(reject_datagrams(tcp.received, async move {
            let _route = tcp.route;
            pending().await
        }));
        assert!(forwarding.as_mut().now_or_never().is_none());

        router
            .route(
                [
                    Bytes::from_static(b"\0\0data"),
                    Bytes::from_static(b"\0\0duplicate"),
                    Bytes::from_static(b"\x02\0udp"),
                ],
                &drops,
            )
            .unwrap();
        let result = forwarding.now_or_never().unwrap();
        assert_eq!(result.unwrap_err().0, Code::H3_DATAGRAM_ERROR);
        assert!(sibling.received.now_or_never().is_none());
        assert_eq!(
            udp.recv().now_or_never().flatten(),
            Some(Bytes::from_static(b"udp"))
        );
        assert_eq!(drops.no_route.load(Relaxed), 0);
        router.route([Bytes::from_static(b"\0")], &drops).unwrap();
        assert_eq!(drops.no_route.load(Relaxed), 1);
        assert_eq!(drops.invalid_context.load(Relaxed), 0);
    }

    #[tokio::test]
    async fn early_datagram_rejects_tcp_before_connect_without_parsing_a_context_id() {
        let router = DatagramRouter::new(0);
        let drops = DatagramDrops::default();
        let tcp = router.watch_stream(StreamId::try_from(0).unwrap());
        router.route([Bytes::from_static(b"\0")], &drops).unwrap();
        let result =
            reject_datagrams(tcp.received, async { panic!("unexpected TCP connect") }).await;
        assert_eq!(result.unwrap_err().0, Code::H3_DATAGRAM_ERROR);
        assert_eq!(drops.invalid_context.load(Relaxed), 0);
    }

    #[tokio::test]
    async fn datagram_after_request_fin_does_not_interrupt_download() {
        let router = DatagramRouter::new(0);
        let drops = DatagramDrops::default();
        let tcp = router.watch_stream(StreamId::try_from(0).unwrap());
        let (finish, download) = oneshot::channel();
        let mut forwarding = pin!(reject_datagrams(tcp.received, async {
            drop(tcp.route);
            download.await.unwrap()
        }));
        assert!(forwarding.as_mut().now_or_never().is_none());
        router
            .route([Bytes::from_static(b"\0\0late")], &drops)
            .unwrap();
        assert_eq!(drops.no_route.load(Relaxed), 1);
        finish.send(Ok(())).unwrap();
        forwarding.await.unwrap();
    }
}
