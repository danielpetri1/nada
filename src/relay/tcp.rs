use super::{
    connect_error, reply, resolve_hostname, Destination, RequestRecv, RequestSend, TunnelResult,
};
use bytes::Bytes;
use http::{Response, StatusCode};
use std::{io, time::Duration};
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
) -> TunnelResult {
    let socket = match timeout(connect_timeout, connect(destination)).await {
        Ok(Ok(socket)) => socket,
        Ok(Err(error)) => {
            tracing::debug!(%error, "Could not connect to TCP target");
            return reply(send, receive, StatusCode::BAD_GATEWAY, None)
                .await
                .map_err(connect_error);
        }
        Err(_) => {
            return reply(send, receive, StatusCode::GATEWAY_TIMEOUT, None)
                .await
                .map_err(connect_error);
        }
    };
    let mut target = TcpTarget {
        socket,
        finished: false,
    };
    let address = target.socket.peer_addr().map_err(connect_error)?;
    let id = send.send_id();
    send.send_response(Response::new(()))
        .await
        .map_err(connect_error)?;
    tracing::debug!(stream_id = %id, %address, "TCP tunnel established");

    let (mut target_read, mut target_write) = target.socket.split();
    let upload = async {
        while let Some(mut data) = receive.recv_data().await.map_err(connect_error)? {
            target_write
                .write_all_buf(&mut data)
                .await
                .map_err(connect_error)?;
        }
        target_write.shutdown().await.map_err(connect_error)
    };
    let download = async {
        let mut buffer = [0; 16 * 1024];
        loop {
            let count = target_read.read(&mut buffer).await.map_err(connect_error)?;
            if count == 0 {
                return send.finish().await.map_err(connect_error);
            }
            send.send_data(Bytes::copy_from_slice(&buffer[..count]))
                .await
                .map_err(connect_error)?;
        }
    };
    // A clean FIN ends one direction. An error aborts the whole tunnel.
    tokio::try_join!(upload, download)?;
    target.finished = true;
    Ok(())
}

async fn connect(destination: Destination) -> io::Result<TcpStream> {
    match destination {
        Destination::Address(address) => TcpStream::connect(address).await,
        Destination::Hostname { host, port } => {
            let (first, remaining) = resolve_hostname(&host, port).await?;
            let addresses: Vec<_> = std::iter::once(first).chain(remaining).collect();
            TcpStream::connect(addresses.as_slice()).await
        }
    }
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
