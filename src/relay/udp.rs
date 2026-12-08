use super::{
    connect_error, reply, resolve_hostname, stream_error, Destination, DownloadStats, RequestRecv,
    RequestSend, TunnelResult, TunnelStats,
};
use crate::{
    args::Substrate,
    capsules::{append_datagram_capsule, CapsuleDeframer},
    dgrams::{self, DatagramFlow, DatagramHeader},
    Error,
};
use bytes::{Buf, BytesMut};
use h3::{error::Code, quic::StreamId};
use http::{HeaderValue, Response, StatusCode};
use std::{
    io,
    net::SocketAddr,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::watch,
    time::{error::Elapsed, timeout},
};

const UDP_READ_SIZE: usize = 65_536;
const CAPSULE_BATCH_BYTES: usize = 32 * 1024;
const CAPSULE_BATCH_PACKETS: usize = 32;

pub struct Transport<'a> {
    pub connection: &'a noq::Connection,
    pub settings: watch::Receiver<Option<bool>>,
    pub flow: DatagramFlow,
    pub substrate: Substrate,
    pub established_tunnels: &'a AtomicU64,
}

pub async fn forward(
    destination: Destination,
    connect_timeout: Duration,
    send: &mut RequestSend,
    receive: &mut RequestRecv,
    mut transport: Transport<'_>,
) -> TunnelResult {
    let id = transport.connection.stable_id();
    let stream_id = send.send_id();
    let header = DatagramHeader::new(stream_id);
    let quic_datagrams_available = transport
        .connection
        .max_datagram_size()
        .is_some_and(|size| size >= header.len());
    let mode = use_capsules(
        transport.substrate,
        quic_datagrams_available,
        &mut transport.settings,
        connect_timeout,
    );
    let (send_capsules, socket) = match tokio::try_join!(
        mode,
        connect_target(&destination, connect_timeout)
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
    let mut response = Response::new(());
    response
        .headers_mut()
        .insert("capsule-protocol", HeaderValue::from_static("?1"));
    send.send_response(response).await.map_err(stream_error)?;
    transport.established_tunnels.fetch_add(1, Relaxed);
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
                    stream_id,
                    &header,
                    max_datagram_size,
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

async fn use_capsules(
    substrate: Substrate,
    quic_datagrams_available: bool,
    settings: &mut watch::Receiver<Option<bool>>,
    connect_timeout: Duration,
) -> Result<bool, SetupError> {
    if substrate == Substrate::Reliable {
        return Ok(true);
    }

    // A request can arrive before the peer's SETTINGS on its separate control stream.
    let use_datagrams = quic_datagrams_available
        && matches!(
            timeout(connect_timeout, settings.wait_for(Option::is_some)).await,
            Ok(Ok(setting)) if *setting == Some(true)
        );
    if !use_datagrams && substrate == Substrate::Unreliable {
        return Err(SetupError::DatagramsRequired);
    }
    Ok(!use_datagrams)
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
            Some(datagram) = flow.recv() => {
                if let Some(payload) = dgrams::decode_dgram(&datagram).map_err(message_error)? {
                    *bytes += send_to_target(socket, payload).await.map_err(connect_error)? as u64;
                }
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
    stream_id: StreamId,
    header: &DatagramHeader,
    mut max_size: Option<usize>,
    stats: &mut DownloadStats,
) -> TunnelResult {
    let mut buffer = Vec::with_capacity(UDP_READ_SIZE);
    loop {
        buffer.clear();
        let udp_payload_bytes = socket.recv_buf(&mut buffer).await.map_err(connect_error)?;
        let size = udp_payload_bytes + header.len();

        // Most packets fit the last known limit. Check again before dropping one in case it grew.
        if udp_payload_bytes > dgrams::MAX_UDP_PAYLOAD || max_size.is_some_and(|max| size > max) {
            max_size = connection.max_datagram_size();
        }
        if udp_payload_bytes <= dgrams::MAX_UDP_PAYLOAD && max_size.is_none_or(|max| size <= max) {
            match connection.send_datagram(header.encode(&buffer)) {
                Ok(()) => {
                    stats.bytes += udp_payload_bytes as u64;
                    continue;
                }
                Err(noq::SendDatagramError::TooLarge) => {
                    // Noq can reject a send if the live limit fell since the last check.
                    max_size = connection.max_datagram_size();
                }
                Err(error) => return Err(connect_error(error)),
            }
        }

        stats.oversized_datagrams = stats.oversized_datagrams.saturating_add(1);
        if stats.oversized_datagrams == 1 {
            let max_udp_payload_bytes = max_size
                .and_then(|max| max.checked_sub(header.len()))
                .map(|max| max.min(dgrams::MAX_UDP_PAYLOAD));
            tracing::warn!(
                id = connection.stable_id(),
                %stream_id,
                udp_payload_bytes,
                max_udp_payload_bytes,
                "Dropping oversized CONNECT-UDP reply"
            );
        }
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
) -> Result<UdpSocket, SetupError> {
    let (first, remaining) = match destination {
        Destination::Address(address) => {
            return open_target_socket(*address)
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
    let mut result = open_target_socket(first).await;
    for address in remaining {
        if result.is_ok() {
            break;
        }
        result = open_target_socket(address).await;
    }
    result.map_err(SetupError::Socket)
}

async fn open_target_socket(target: SocketAddr) -> io::Result<UdpSocket> {
    let bind = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn selects_the_reply_transport_for_each_substrate() {
        for (substrate, quic, http, expected) in [
            (Substrate::Auto, true, Some(true), Some(false)),
            (Substrate::Auto, true, Some(false), Some(true)),
            (Substrate::Auto, false, Some(true), Some(true)),
            (Substrate::Auto, true, None, Some(true)),
            (Substrate::Reliable, true, Some(true), Some(true)),
            (Substrate::Unreliable, true, Some(true), Some(false)),
            (Substrate::Unreliable, true, Some(false), None),
            (Substrate::Unreliable, false, Some(true), None),
            (Substrate::Unreliable, true, None, None),
        ] {
            let (_send, mut settings) = watch::channel(http);
            assert_eq!(
                use_capsules(substrate, quic, &mut settings, Duration::ZERO)
                    .await
                    .ok(),
                expected
            );
        }
    }

    #[tokio::test]
    async fn waits_for_peer_datagram_settings_before_selecting_a_mode() {
        let (send, mut settings) = watch::channel(None);
        let mode = use_capsules(Substrate::Auto, true, &mut settings, Duration::from_secs(5));
        let peer_settings = async {
            tokio::task::yield_now().await;
            send.send(Some(true)).unwrap();
        };

        let (capsules, ()) = tokio::join!(mode, peer_settings);
        assert!(!capsules.unwrap());
    }
}
