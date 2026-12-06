use super::{
    connect_error, reply, resolve_hostname, stream_error, Destination, RequestRecv, RequestSend,
    TunnelResult, TunnelStats,
};
use bytes::{Buf, BytesMut};
use http::{Response, StatusCode};
use std::{
    io,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub async fn forward(
    destination: Destination,
    connect_timeout: Duration,
    send: &mut RequestSend,
    receive: &mut RequestRecv,
    id: usize,
    established_tunnels: &AtomicU64,
) -> TunnelResult {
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
    let mut target = TcpTarget {
        socket,
        finished: false,
    };
    let address = target.socket.peer_addr().map_err(connect_error)?;
    send.send_response(Response::new(()))
        .await
        .map_err(stream_error)?;
    established_tunnels.fetch_add(1, Relaxed);
    tracing::debug!(id, %stream_id, %address, "TCP tunnel established");
    let mut stats = TunnelStats::new(id, stream_id);

    let (mut target_read, mut target_write) = target.socket.split();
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
    target.finished = true;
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

struct TcpTarget {
    socket: TcpStream,
    finished: bool,
}

impl Drop for TcpTarget {
    fn drop(&mut self) {
        // RFC 9114 §4.4. Abort the target connection on a failed or cancelled tunnel.
        if !self.finished {
            if let Err(error) = self.socket.set_zero_linger() {
                tracing::debug!(%error, "Could not configure TCP reset on close");
            }
        }
    }
}
