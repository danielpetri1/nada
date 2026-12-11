use super::{
    connect_error,
    datagram::{DatagramSender, Transport},
    device::Device,
    ip, reply, stream_error, RequestRecv, RequestSend, TunnelResult, TunnelStats,
};
use crate::{
    args::{IpInterface, RelayArgs},
    capsules::{append_datagram_capsule, Capsule, CapsuleDeframer},
    dgrams::{DatagramFlow, DatagramHeader},
    Error,
};
use bytes::{Buf, Bytes, BytesMut};
use h3::error::Code;
use http::StatusCode;
use std::{io, net::IpAddr, time::Duration};
use tokio::sync::mpsc;

// An ordinary IPv6 packet has a 40-byte header and up to 65535 payload bytes.
const MAX_PACKET: usize = 40 + u16::MAX as usize;
const IPV6_MIN_MTU: usize = 1280;

struct Link<'a> {
    device: Device,
    name: &'a str,
    peers: &'a [IpAddr],
}

impl<'a> Link<'a> {
    fn open(interfaces: &'a [IpInterface]) -> Result<Self, StatusCode> {
        let mut status = StatusCode::FORBIDDEN;
        for IpInterface { name, peers } in interfaces {
            status = StatusCode::SERVICE_UNAVAILABLE;
            match Device::attach(
                name,
                peers.iter().any(IpAddr::is_ipv6).then_some(IPV6_MIN_MTU),
            ) {
                Ok(device) => {
                    return Ok(Link {
                        device,
                        name,
                        peers,
                    })
                }
                Err(error) => tracing::debug!(name, %error, "Packet interface unavailable"),
            }
        }
        Err(status)
    }

    fn accepts(&self, packet: &[u8], from_client: bool) -> bool {
        ip::endpoints(packet).is_some_and(|(source, destination)| {
            self.peers
                .contains(&if from_client { source } else { destination })
        })
    }

    async fn inject(&self, packet: &[u8], bytes: &mut u64) -> TunnelResult {
        if self.accepts(packet, true) {
            self.device.write(packet).await.map_err(connect_error)?;
            *bytes += packet.len() as u64;
        }
        Ok(())
    }
}

pub async fn forward(
    args: &RelayArgs,
    send: &mut RequestSend,
    receive: &mut RequestRecv,
    mut transport: Transport<'_>,
) -> TunnelResult {
    let link = match Link::open(&args.connect_ip) {
        Ok(link) => link,
        Err(status) => {
            return reply(send, receive, status, None)
                .await
                .map_err(stream_error)
        }
    };
    let stream_id = send.send_id();
    let header = DatagramHeader::new(stream_id);
    let min_payload = if link.peers.iter().any(IpAddr::is_ipv6) {
        IPV6_MIN_MTU
    } else {
        0
    };
    let Ok(capsules) = transport
        .use_capsules(
            header.len() + min_payload,
            Duration::from_secs(args.connect_timeout),
        )
        .await
    else {
        return reply(send, receive, StatusCode::FORBIDDEN, None)
            .await
            .map_err(stream_error);
    };
    transport.accept(send).await?;
    let conn = transport.connection;
    let id = conn.stable_id();
    tracing::debug!(id, %stream_id, interface = link.name, peers = ?link.peers, reliable = capsules, "IP tunnel established");
    let mut stats = TunnelStats::new(id, stream_id);
    // Keep reading client uploads while a capsule download waits for stream credit.
    let (control, mut replies) = mpsc::channel::<Bytes>(1);
    let upload = from_client(
        receive,
        &mut transport.flow,
        &link,
        control,
        &mut stats.upload_bytes,
    );
    let download = async {
        let min_datagram = header.len() + min_payload;
        let mut sender = DatagramSender::new(
            transport.session,
            header,
            stream_id,
            conn.max_datagram_size(),
            MAX_PACKET,
        );
        let mut packet = vec![0; MAX_PACKET + 1];
        let mut batch = BytesMut::new();
        loop {
            tokio::select! {
                response = replies.recv() => {
                    let Some(response) = response else { return Ok(()); };
                    send.send_data(response).await.map_err(stream_error)?;
                }
                received = link.device.read(&mut packet) => {
                    let len = received.map_err(connect_error)?;
                    if len == 0 { return Err(connect_error("packet interface closed")); }
                    let payload = &packet[..len];
                    if !link.accepts(payload, false) { continue; }
                    if capsules {
                        append_datagram_capsule(&mut batch, payload);
                        send.send_data(batch.split().freeze()).await.map_err(stream_error)?;
                        stats.download.bytes += len as u64;
                    } else {
                        if min_payload != 0 && conn.max_datagram_size().is_none_or(|max| max < min_datagram) {
                            return Err(connect_error("QUIC path can no longer carry the IPv6 minimum MTU"));
                        }
                        sender.send(conn, payload, &mut stats.download)?;
                    }
                }
            }
        }
    };
    // A client FIN closes the control channel. Drain queued address replies
    // and finish any pending stream write before sending our FIN.
    tokio::try_join!(upload, download)?;
    send.finish().await.map_err(stream_error)
}

async fn from_client(
    receive: &mut RequestRecv,
    flow: &mut DatagramFlow,
    link: &Link<'_>,
    control: mpsc::Sender<Bytes>,
    bytes: &mut u64,
) -> TunnelResult {
    let mut decoder = CapsuleDeframer::new(MAX_PACKET, true);
    let message_error = |e: io::Error| -> (Code, Error) { (Code::H3_MESSAGE_ERROR, e.into()) };
    loop {
        tokio::select! {
            result = receive.recv_data() => {
                let Some(mut data) = result.map_err(stream_error)? else {
                    return decoder.finish().map_err(message_error);
                };
                while data.has_remaining() {
                    let mut chunk = data.chunk();
                    let len = chunk.len();
                    while !chunk.is_empty() {
                        match decoder.read_capsule(&mut chunk).map_err(message_error)? {
                            Some(Capsule::Datagram(packet)) => link.inject(packet, bytes).await?,
                            Some(Capsule::AddressRequest { kind, body }) => {
                                let response = ip::address_reply(kind, body, link.peers).map_err(message_error)?;
                                control.send(response).await.map_err(connect_error)?;
                            }
                            None => {}
                        }
                    }
                    data.advance(len);
                }
            }
            Some(packet) = flow.recv() => link.inject(&packet, bytes).await?,
        }
    }
}
