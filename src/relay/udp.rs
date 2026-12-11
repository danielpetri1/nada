use super::datagram::{DatagramSender, Transport};
use super::{
    connect_error, reply, resolve_hostname, stream_error, Destination, DownloadStats, RequestRecv,
    RequestSend, TunnelResult, TunnelStats,
};
use crate::{
    args::RelayArgs,
    capsules::{append_datagram_capsule, CapsuleDeframer},
    dgrams::{self, DatagramFlow, DatagramHeader},
    Error,
};
use bytes::{Buf, BytesMut};
use h3::error::Code;
use http::StatusCode;
use std::{io, net::SocketAddr, time::Duration};
use tokio::{
    net::UdpSocket,
    time::{error::Elapsed, timeout},
};

const UDP_READ_SIZE: usize = 65_536;
const CAPSULE_BATCH_BYTES: usize = 32 * 1024;
const CAPSULE_BATCH_PACKETS: usize = 32;

pub async fn forward(
    destination: Destination,
    args: &RelayArgs,
    send: &mut RequestSend,
    receive: &mut RequestRecv,
    mut transport: Transport<'_>,
) -> TunnelResult {
    let id = transport.connection.stable_id();
    let stream_id = send.send_id();
    let header = DatagramHeader::new(stream_id);
    let connect_timeout = Duration::from_secs(args.connect_timeout);
    let mode = async {
        transport
            .use_capsules(header.len(), connect_timeout)
            .await
            .map_err(|_| SetupError::DatagramsRequired)
    };
    let (send_capsules, socket) = match tokio::try_join!(
        mode,
        connect_target(&destination, connect_timeout, args.udp_recv_buffer)
    ) {
        Ok(setup) => setup,
        Err(error) => {
            let (status, proxy_status, error): (_, _, Error) = match error {
                SetupError::DatagramsRequired => (
                    StatusCode::FORBIDDEN,
                    None,
                    "the selected substrate requires QUIC and HTTP/3 datagram support".into(),
                ),
                SetupError::Dns(error) => (
                    StatusCode::BAD_GATEWAY,
                    Some("nada; error=dns_error"),
                    error.into(),
                ),
                SetupError::DnsTimeout(error) => (
                    StatusCode::GATEWAY_TIMEOUT,
                    Some("nada; error=dns_timeout"),
                    error.into(),
                ),
                SetupError::Socket(error) => (StatusCode::BAD_GATEWAY, None, error.into()),
            };
            tracing::debug!(id, %stream_id, target = ?destination, %error, "Could not establish UDP tunnel");
            return reply(send, receive, status, proxy_status)
                .await
                .map_err(stream_error);
        }
    };

    let target = socket.peer_addr().map_err(connect_error)?;
    transport.accept(send).await?;
    let max_datagram_size = transport.connection.max_datagram_size();
    let max_udp_payload = max_datagram_size.and_then(|size| size.checked_sub(header.len()));
    tracing::debug!(
        id,
        %stream_id,
        %target,
        reliable = send_capsules,
        ?max_datagram_size,
        ?max_udp_payload,
        "UDP tunnel established"
    );
    if !send_capsules && max_udp_payload.is_some_and(|size| size < 1200) {
        tracing::debug!(id, %stream_id, ?max_udp_payload, "QUIC DATAGRAM payload limit is below 1200 bytes");
    }

    let mut stats = TunnelStats::new(id, stream_id);
    {
        let upload = from_client(
            receive,
            &socket,
            &mut transport.flow,
            &mut stats.upload_bytes,
        );
        let download_stats = &mut stats.download;
        let download = async {
            if send_capsules {
                from_target_capsules(send, &socket, download_stats).await
            } else {
                from_target_datagrams(
                    &socket,
                    transport.connection,
                    DatagramSender::new(
                        transport.session,
                        header,
                        stream_id,
                        max_datagram_size,
                        dgrams::MAX_UDP_PAYLOAD,
                    ),
                    download_stats,
                )
                .await
            }
        };
        tokio::select! {
            result = upload => result?,
            result = download => result?,
        }
    }
    send.finish().await.map_err(stream_error)
}

async fn from_client(
    receive: &mut RequestRecv,
    socket: &UdpSocket,
    flow: &mut DatagramFlow,
    bytes: &mut u64,
) -> TunnelResult {
    let mut capsules = CapsuleDeframer::default();
    loop {
        tokio::select! {
            result = receive.recv_data() => {
                let Some(mut data) = result.map_err(stream_error)? else {
                    return capsules.finish().map_err(message_error);
                };
                while data.has_remaining() {
                    let mut chunk = data.chunk();
                    let len = chunk.len();
                    while !chunk.is_empty() {
                        if let Some(payload) = capsules.read(&mut chunk).map_err(message_error)? {
                            *bytes += send_to_target(socket, payload).await.map_err(connect_error)? as u64;
                        }
                    }
                    data.advance(len);
                }
            }
            Some(payload) = flow.recv() => {
                *bytes += send_to_target(socket, &payload).await.map_err(connect_error)? as u64;
            }
        }
    }
}

async fn from_target_capsules(
    send: &mut RequestSend,
    socket: &UdpSocket,
    stats: &mut DownloadStats,
) -> TunnelResult {
    let mut buffer = Vec::with_capacity(UDP_READ_SIZE);
    let mut batch = BytesMut::new();
    loop {
        buffer.clear();
        socket.recv_buf(&mut buffer).await.map_err(connect_error)?;
        let mut bytes = 0;
        let mut receive_result = Ok(());
        for packet in 1..=CAPSULE_BATCH_PACKETS {
            if buffer.len() <= dgrams::MAX_UDP_PAYLOAD {
                append_datagram_capsule(&mut batch, &buffer);
                bytes += buffer.len() as u64;
            } else {
                stats.oversized_datagrams = stats.oversized_datagrams.saturating_add(1);
            }
            // Only drain packets already available. One capsule can cross the byte threshold.
            if packet == CAPSULE_BATCH_PACKETS || batch.len() >= CAPSULE_BATCH_BYTES {
                break;
            }
            buffer.clear();
            match socket.try_recv_buf(&mut buffer) {
                Ok(_) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => {
                    receive_result = Err(error);
                    break;
                }
            }
        }
        if !batch.is_empty() {
            let frame_len = batch.len();
            send.send_data(batch.split().freeze())
                .await
                .map_err(stream_error)?;
            stats.bytes += bytes;
            batch.reserve(frame_len);
        }
        receive_result.map_err(connect_error)?;
    }
}

async fn from_target_datagrams(
    socket: &UdpSocket,
    connection: &noq::Connection,
    mut datagrams: DatagramSender<'_>,
    stats: &mut DownloadStats,
) -> TunnelResult {
    let mut buffer = Vec::with_capacity(UDP_READ_SIZE);
    loop {
        buffer.clear();
        socket.recv_buf(&mut buffer).await.map_err(connect_error)?;
        datagrams.send(connection, &buffer, stats)?;
    }
}

fn message_error(error: io::Error) -> (Code, Error) {
    (Code::H3_MESSAGE_ERROR, error.into())
}

#[derive(Debug)]
enum SetupError {
    DatagramsRequired,
    Dns(io::Error),
    DnsTimeout(Elapsed),
    Socket(io::Error),
}

async fn connect_target(
    destination: &Destination,
    connect_timeout: Duration,
    recv_buffer: u32,
) -> Result<UdpSocket, SetupError> {
    let (first, remaining) = match destination {
        Destination::Address(address) => {
            return open_target_socket(*address, recv_buffer)
                .await
                .map_err(SetupError::Socket);
        }
        Destination::Hostname { host, port } => {
            timeout(connect_timeout, resolve_hostname(host, *port))
                .await
                .map_err(SetupError::DnsTimeout)?
                .map_err(SetupError::Dns)?
        }
    };
    let mut result = open_target_socket(first, recv_buffer).await;
    for address in remaining {
        if result.is_ok() {
            break;
        }
        result = open_target_socket(address, recv_buffer).await;
    }
    result.map_err(SetupError::Socket)
}

async fn open_target_socket(target: SocketAddr, recv_buffer: u32) -> io::Result<UdpSocket> {
    let bind = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    let effective =
        super::socket::configure_recv_buffer(&socket2::SockRef::from(&socket), recv_buffer)?;
    tracing::debug!(%target, requested_bytes = recv_buffer, effective_bytes = effective, "Tunnel SO_RCVBUF");
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    set_dont_fragment(&socket, target)?;
    socket.connect(target).await?;
    Ok(socket)
}

async fn send_to_target(socket: &UdpSocket, payload: &[u8]) -> io::Result<usize> {
    match socket.send(payload).await {
        // A payload that exceeds the target path's MTU is dropped per RFC 9298.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Err(error) if error.raw_os_error() == Some(libc::EMSGSIZE) => Ok(0),
        result => result,
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn set_dont_fragment(socket: &UdpSocket, target: SocketAddr) -> io::Result<()> {
    use std::os::fd::AsRawFd;

    #[cfg(target_os = "linux")]
    let ipv4 = (
        libc::IPPROTO_IP,
        libc::IP_MTU_DISCOVER,
        libc::IP_PMTUDISC_DO,
    );
    #[cfg(target_os = "macos")]
    let ipv4 = (libc::IPPROTO_IP, libc::IP_DONTFRAG, 1);

    let (level, option, value) = if target.is_ipv4() {
        ipv4
    } else {
        (libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 1)
    };

    // The socket owns a valid descriptor and setsockopt reads one c_int.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            level,
            option,
            (&value as *const libc::c_int).cast(),
            std::mem::size_of_val(&value) as libc::socklen_t,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
