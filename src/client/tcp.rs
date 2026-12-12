use super::{Result, SendRequest, Stream};
use crate::{tcp::TcpTunnelSocket, Error};
use bytes::BytesMut;
use h3::error::Code;
use http::Request;
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{timeout_at, Instant},
};

const MAX_TCP_TUNNELS: usize = 64;

pub(super) async fn serve(
    listener: TcpListener,
    sender: &SendRequest,
    request: Request<()>,
    timeout: Duration,
    start: Instant,
) -> Result<()> {
    tracing::info!(
        listen = %listener.local_addr()?,
        setup_us = start.elapsed().as_micros(),
        "CONNECT TCP listener ready"
    );
    let mut tunnels = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept(), if tunnels.len() < MAX_TCP_TUNNELS => {
                let (socket, peer) = accepted?;
                let mut sender = sender.clone();
                let request = request.clone();
                tunnels.spawn(async move {
                    if let Err(error) = connect(&mut sender, request, socket, timeout).await {
                        tracing::warn!(%peer, %error, "CONNECT TCP tunnel failed");
                    }
                });
            }
            Some(result) = tunnels.join_next() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "CONNECT TCP task failed");
                }
            }
        }
    }
}

async fn connect(
    sender: &mut SendRequest,
    request: Request<()>,
    socket: TcpStream,
    timeout: Duration,
) -> Result<()> {
    let mut socket = TcpTunnelSocket::new(socket);
    socket.stream.set_nodelay(true)?;
    let start = Instant::now();
    let deadline = start + timeout;
    let mut stream = timeout_at(deadline, sender.send_request(request)).await??;
    let response: Result<()> = async {
        let response = timeout_at(deadline, stream.recv_response()).await??;
        if !response.status().is_success() {
            return Err(format!("relay returned {}", response.status()).into());
        }
        Ok(())
    }
    .await;
    if let Err(error) = response {
        stream.stop_sending(Code::H3_CONNECT_ERROR);
        stream.stop_stream(Code::H3_CONNECT_ERROR);
        return Err(error);
    }
    tracing::info!(
        stream_id = %stream.id(),
        connect_us = start.elapsed().as_micros(),
        "CONNECT TCP tunnel established"
    );
    forward(stream, &mut socket.stream).await?;
    socket.finish();
    Ok(())
}

async fn forward(stream: Stream, socket: &mut TcpStream) -> Result<()> {
    let (mut send, mut receive) = stream.split();
    let (mut read, mut write) = socket.split();
    let upload = async {
        const READ_SIZE: usize = 16 * 1024;
        let mut buffer = BytesMut::new();
        loop {
            buffer.reserve(READ_SIZE);
            if read.read_buf(&mut buffer).await? == 0 {
                return send.finish().await.map_err(Error::from);
            }
            send.send_data(buffer.split().freeze()).await?;
        }
    };
    let download = async {
        while let Some(mut data) = receive.recv_data().await? {
            write.write_all_buf(&mut data).await?;
        }
        write.shutdown().await.map_err(Error::from)
    };
    // Let each direction finish independently when its peer sends a FIN.
    if let Err(error) = tokio::try_join!(upload, download) {
        receive.stop_sending(Code::H3_CONNECT_ERROR);
        send.stop_stream(Code::H3_CONNECT_ERROR);
        return Err(error);
    }
    Ok(())
}
