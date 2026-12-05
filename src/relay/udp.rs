use super::{
    connect_error, reply, resolve_hostname, Destination, RequestRecv, RequestSend, TunnelResult,
};
use crate::{
    capsules::{dgram_capsule_from_udp_payload, CapsuleDeframer},
    dgrams::{self, DatagramFlow, CONTEXT_ID_VARINT_LEN},
    Error,
};
use bytes::Buf;
use h3::{error::Code, quic::StreamId};
use http::{HeaderValue, Response, StatusCode};
use std::{io, net::SocketAddr, time::Duration};
use tokio::{net::UdpSocket, sync::watch, time::timeout};

pub struct Transport<'a> {
    pub connection: &'a noq::Connection,
    pub settings: watch::Receiver<Option<bool>>,
    pub flow: DatagramFlow,
    pub force_reliable: bool,
}

pub async fn forward(
    destination: Destination,
    connect_timeout: Duration,
    send: &mut RequestSend,
    receive: &mut RequestRecv,
    mut transport: Transport<'_>,
) -> TunnelResult {
    let id = send.send_id();
    let header_len = octets::varint_len(id.into_inner() / 4) + CONTEXT_ID_VARINT_LEN;
    let quic_datagrams_available = transport
        .connection
        .max_datagram_size()
        .is_some_and(|size| size >= header_len);
    let send_capsules = use_capsules(
        transport.force_reliable,
        quic_datagrams_available,
        &mut transport.settings,
        connect_timeout,
    )
    .await;

    let target = match destination {
        Destination::Address(address) => address,
        Destination::Hostname { host, port } => {
            match timeout(connect_timeout, resolve_hostname(&host, port)).await {
                Ok(Ok((address, _))) => address,
                Ok(Err(error)) => {
                    tracing::debug!(%error, "Could not resolve UDP target");
                    return reply(
                        send,
                        receive,
                        StatusCode::BAD_GATEWAY,
                        Some("nada; error=dns_error"),
                    )
                    .await
                    .map_err(connect_error);
                }
                Err(_) => {
                    return reply(
                        send,
                        receive,
                        StatusCode::GATEWAY_TIMEOUT,
                        Some("nada; error=dns_timeout"),
                    )
                    .await
                    .map_err(connect_error);
                }
            }
        }
    };

    let socket = match open_target_socket(target).await {
        Ok(socket) => socket,
        Err(error) => {
            tracing::debug!(%target, %error, "Could not open UDP target socket");
            return reply(send, receive, StatusCode::BAD_GATEWAY, None)
                .await
                .map_err(connect_error);
        }
    };

    let mut response = Response::new(());
    response
        .headers_mut()
        .insert("capsule-protocol", HeaderValue::from_static("?1"));
    send.send_response(response).await.map_err(connect_error)?;
    tracing::debug!(stream_id = %id, %target, reliable = send_capsules, "UDP tunnel established");

    tokio::select! {
        result = from_client(receive, &socket, &mut transport.flow) => result?,
        result = from_target(send, &socket, transport.connection, id, send_capsules) => result?,
    }
    send.finish().await.map_err(connect_error)
}

async fn use_capsules(
    force_reliable: bool,
    quic_datagrams_available: bool,
    settings: &mut watch::Receiver<Option<bool>>,
    connect_timeout: Duration,
) -> bool {
    if force_reliable || !quic_datagrams_available {
        return true;
    }

    // A request can arrive before the peer's SETTINGS on its separate control stream.
    !matches!(
        timeout(connect_timeout, settings.wait_for(Option::is_some)).await,
        Ok(Ok(setting)) if *setting == Some(true)
    )
}

async fn from_client(
    receive: &mut RequestRecv,
    socket: &UdpSocket,
    flow: &mut DatagramFlow,
) -> TunnelResult {
    let mut capsules = CapsuleDeframer::default();
    loop {
        tokio::select! {
            result = receive.recv_data() => {
                let Some(mut data) = result.map_err(connect_error)? else {
                    return capsules.finish().map_err(message_error);
                };
                while data.has_remaining() {
                    let chunk = data.chunk();
                    capsules.feed(chunk).map_err(message_error)?;
                    data.advance(chunk.len());
                    while let Some(payload) = capsules.pop_udp_payload() {
                        send_to_target(socket, &payload).await.map_err(connect_error)?;
                    }
                }
            }
            Some(datagram) = flow.recv() => {
                if let Some(payload) = dgrams::decode_dgram(&datagram).map_err(message_error)? {
                    send_to_target(socket, payload).await.map_err(connect_error)?;
                }
            }
        }
    }
}

async fn from_target(
    send: &mut RequestSend,
    socket: &UdpSocket,
    connection: &noq::Connection,
    id: StreamId,
    send_capsules: bool,
) -> TunnelResult {
    let mut buffer = vec![0; 65_536];
    loop {
        let count = socket.recv(&mut buffer).await.map_err(connect_error)?;
        if count > dgrams::MAX_UDP_PAYLOAD {
            continue;
        }
        let payload = &buffer[..count];
        if send_capsules {
            send.send_data(dgram_capsule_from_udp_payload(payload))
                .await
                .map_err(connect_error)?;
        } else {
            // Path MTU can change while a tunnel is active.
            match connection.send_datagram(dgrams::encode(id, payload)) {
                Ok(()) | Err(noq::SendDatagramError::TooLarge) => {}
                Err(error) => return Err(connect_error(error)),
            }
        }
    }
}

fn message_error(error: io::Error) -> (Code, Error) {
    (Code::H3_MESSAGE_ERROR, error.into())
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

async fn send_to_target(socket: &UdpSocket, payload: &[u8]) -> io::Result<()> {
    match socket.send(payload).await {
        Ok(_) => Ok(()),
        // A payload that exceeds the target path's MTU is dropped per RFC 9298.
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Err(error) if error.raw_os_error() == Some(libc::EMSGSIZE) => Ok(()),
        Err(error) => Err(error),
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
    async fn selects_capsules_for_the_override_or_missing_datagram_support() {
        for (force, quic, http, expected) in [
            (false, true, Some(true), false),
            (false, true, Some(false), true),
            (false, false, Some(true), true),
            (false, true, None, true),
            (true, true, Some(true), true),
        ] {
            let (_send, mut settings) = watch::channel(http);
            assert_eq!(
                use_capsules(force, quic, &mut settings, Duration::ZERO).await,
                expected
            );
        }
    }

    #[tokio::test]
    async fn waits_for_peer_datagram_settings_before_selecting_a_mode() {
        let (send, mut settings) = watch::channel(None);
        let mode = use_capsules(false, true, &mut settings, Duration::from_secs(5));
        let peer_settings = async {
            tokio::task::yield_now().await;
            send.send(Some(true)).unwrap();
        };

        let (capsules, ()) = tokio::join!(mode, peer_settings);
        assert!(!capsules);
    }
}
