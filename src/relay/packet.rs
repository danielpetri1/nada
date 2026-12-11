use super::{
    connect_error,
    datagram::{from_client, CapsuleSink, DatagramSender, Transport},
    device::Device,
    ip, message_error, reply, stream_error, RequestRecv, RequestSend, TunnelResult, TunnelStats,
};
use crate::{
    args::{IpInterface, RelayArgs},
    capsules::{append_datagram_capsule, Capsule, CapsuleDeframer},
    dgrams::DatagramHeader,
};
use bytes::{Bytes, BytesMut};
use http::StatusCode;
use std::net::IpAddr;
use tokio::{
    sync::mpsc,
    time::{sleep, timeout_at, Duration, Instant},
};

// An ordinary IPv6 packet has a 40-byte header and up to 65535 payload bytes.
const MAX_PACKET: usize = 40 + u16::MAX as usize;
const IPV6_MIN_MTU: usize = 1280;

struct Link<'a> {
    device: Device,
    name: &'a str,
    peers: &'a [IpAddr],
    /// Packet size that both the interface and a QUIC DATAGRAM must carry whole.
    min_mtu: Option<usize>,
}

impl<'a> Link<'a> {
    fn open(interfaces: &'a [IpInterface]) -> Result<Self, StatusCode> {
        let mut status = StatusCode::FORBIDDEN;
        for IpInterface { name, peers } in interfaces {
            status = StatusCode::SERVICE_UNAVAILABLE;
            let min_mtu = peers.iter().any(IpAddr::is_ipv6).then_some(IPV6_MIN_MTU);
            match Device::attach(name, min_mtu) {
                Ok(device) => {
                    return Ok(Link {
                        device,
                        name,
                        peers,
                        min_mtu,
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
    let min_datagram = link.min_mtu.map(|mtu| header.len() + mtu);
    let deadline = Instant::now() + args.connect_timeout;
    let Ok(capsules) = transport.use_capsules(None, args.connect_timeout).await else {
        return reply(send, receive, StatusCode::FORBIDDEN, None)
            .await
            .map_err(stream_error);
    };
    let conn = transport.connection;
    if let Some(min_datagram) = min_datagram.filter(|_| !capsules) {
        // QUIC can still be probing for a usable path MTU after negotiation.
        let mtu_ready = async {
            while conn
                .max_datagram_size()
                .is_none_or(|max| max < min_datagram)
            {
                sleep(Duration::from_millis(20)).await;
            }
        };
        if timeout_at(deadline, mtu_ready).await.is_err() {
            tracing::debug!(%stream_id, "QUIC path cannot carry the IPv6 minimum MTU");
            return reply(send, receive, StatusCode::FORBIDDEN, None)
                .await
                .map_err(stream_error);
        }
    }
    transport.accept(send).await?;
    let id = conn.stable_id();
    tracing::debug!(id, %stream_id, interface = link.name, peers = ?link.peers, reliable = capsules, "IP tunnel established");
    let mut stats = TunnelStats::new(id, stream_id);
    // Keep reading client uploads while a capsule download waits for stream credit.
    let (control, mut replies) = mpsc::channel::<Bytes>(1);
    let upload = from_client(
        receive,
        &mut transport.flow,
        CapsuleDeframer::new(MAX_PACKET, true),
        Upload {
            link: &link,
            control,
            bytes: &mut stats.upload_bytes,
        },
    );
    let download = async {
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
                        if min_datagram.is_some_and(|min| conn.max_datagram_size().is_none_or(|max| max < min)) {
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

struct Upload<'a> {
    link: &'a Link<'a>,
    // Owned, so the channel closes once the client has finished uploading.
    control: mpsc::Sender<Bytes>,
    bytes: &'a mut u64,
}

impl CapsuleSink for Upload<'_> {
    async fn deliver(&mut self, capsule: Capsule<'_>) -> TunnelResult {
        match capsule {
            Capsule::Datagram(packet) => self.link.inject(packet, self.bytes).await,
            Capsule::AddressRequest { kind, body } => {
                let response =
                    ip::address_reply(kind, body, self.link.peers).map_err(message_error)?;
                self.control.send(response).await.map_err(connect_error)
            }
        }
    }
}
