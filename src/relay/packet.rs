use super::{
    connect_error,
    datagram::{from_client, CapsuleSink, DatagramSender, Transport},
    device::{Device, Kind},
    ethernet, ip, message_error, reply, stream_error, RequestRecv, RequestSend, TunnelResult,
    TunnelStats,
};
use crate::{
    args::{Interface, RelayArgs, Substrate},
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
const _: () = assert!(ethernet::MAX_FRAME <= MAX_PACKET);
const IPV6_MIN_MTU: usize = 1280;

fn decoder(kind: Kind) -> CapsuleDeframer {
    match kind {
        Kind::Tun => CapsuleDeframer::new(MAX_PACKET, true),
        Kind::Tap => CapsuleDeframer::new(ethernet::MAX_FRAME, false),
    }
}

struct Link<'a> {
    device: Device,
    interface: &'a Interface,
    kind: Kind,
    min_ip_mtu: Option<usize>,
}

impl<'a> Link<'a> {
    fn open(kind: Kind, args: &'a RelayArgs) -> Result<Self, StatusCode> {
        let interfaces = match kind {
            Kind::Tun => &args.connect_ip,
            Kind::Tap => &args.connect_ethernet,
        };
        if interfaces.is_empty() {
            return Err(StatusCode::FORBIDDEN);
        }
        for interface in interfaces {
            let name = &interface.name;
            let min_ip_mtu = interface
                .peers
                .iter()
                .any(IpAddr::is_ipv6)
                .then_some(IPV6_MIN_MTU);
            match Device::attach(name, kind, min_ip_mtu) {
                Ok(device) => {
                    return Ok(Link {
                        device,
                        interface,
                        kind,
                        min_ip_mtu,
                    })
                }
                Err(error) => tracing::debug!(name, %error, "Packet interface unavailable"),
            }
        }
        Err(StatusCode::SERVICE_UNAVAILABLE)
    }

    fn accepts(&self, packet: &[u8], from_client: bool) -> bool {
        match self.kind {
            Kind::Tap => ethernet::is_frame(packet, self.device.mtu()),
            Kind::Tun => ip::endpoints(packet).is_some_and(|(source, destination)| {
                self.interface
                    .peers
                    .contains(&if from_client { source } else { destination })
            }),
        }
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
    kind: Kind,
    args: &RelayArgs,
    send: &mut RequestSend,
    receive: &mut RequestRecv,
    mut transport: Transport<'_>,
) -> TunnelResult {
    let link = match Link::open(kind, args) {
        Ok(link) => link,
        Err(status) => {
            return reply(send, receive, status, None)
                .await
                .map_err(stream_error)
        }
    };
    let stream_id = send.send_id();
    let header = DatagramHeader::new(stream_id);
    // A reduced path MTU invalidates IPv6. Ethernet drops individual oversized frames.
    let ipv6_min = link.min_ip_mtu.map(|mtu| header.len() + mtu);
    let frame_size =
        (kind == Kind::Tap).then(|| header.len() + ethernet::HEADER_LEN + link.device.mtu());
    // Auto can select capsules before accepting a TAP. In forced datagram
    // mode, allow path MTU discovery to finish first.
    let required = frame_size.filter(|_| args.substrate == Substrate::Auto);
    let deadline = Instant::now() + args.connect_timeout;
    let Ok(capsules) = transport.use_capsules(required, args.connect_timeout).await else {
        return reply(send, receive, StatusCode::FORBIDDEN, None)
            .await
            .map_err(stream_error);
    };
    let conn = transport.connection;
    if let Some(min_datagram) = ipv6_min.or(frame_size).filter(|_| !capsules) {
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
            tracing::debug!(%stream_id, min_datagram, "QUIC path cannot carry the required packet size");
            return reply(send, receive, StatusCode::FORBIDDEN, None)
                .await
                .map_err(stream_error);
        }
    }
    transport.accept(send).await?;
    let id = conn.stable_id();
    let interface = &link.interface.name;
    match kind {
        Kind::Tun => {
            tracing::debug!(id, %stream_id, interface, peers = ?link.interface.peers, reliable = capsules, "IP tunnel established")
        }
        Kind::Tap => {
            tracing::debug!(id, %stream_id, interface, mtu = link.device.mtu(), reliable = capsules, "Ethernet tunnel established")
        }
    }
    let mut stats = TunnelStats::new(id, stream_id);
    // Keep reading client uploads while a capsule download waits for stream credit.
    let (control, mut replies) = mpsc::channel::<Bytes>(1);
    let upload = from_client(
        receive,
        &mut transport.flow,
        decoder(kind),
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
                        if ipv6_min.is_some_and(|min| conn.max_datagram_size().is_none_or(|max| max < min)) {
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
                let response = ip::address_reply(kind, body, &self.link.interface.peers)
                    .map_err(message_error)?;
                self.control.send(response).await.map_err(connect_error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        capsules::{append_capsule, ADDRESS_REQUEST},
        dgrams::{DatagramDrops, DatagramRouter},
    };
    use futures_util::FutureExt;
    use h3::quic::StreamId;

    #[test]
    fn ethernet_datagrams_and_capsules_preserve_the_entire_frame() {
        let frame = b"\x00\x11\x22\x33\x44\x55\x02\xaa\xbb\xcc\xdd\xee\x08\x06";
        let stream = StreamId::try_from(256).unwrap();
        let datagram = DatagramHeader::new(stream).encode(frame);
        assert_eq!(&datagram[..3], &[0x40, 0x40, 0]);
        assert_eq!(&datagram[3..], frame);
        let router = DatagramRouter::new(0);
        let mut flow = router.register(stream);
        let drops = DatagramDrops::default();
        let wide = [&[0x40, 0x40, 0x40, 0][..], frame].concat();
        router.route([datagram, wide.into()], &drops).unwrap();
        for _ in 0..2 {
            assert_eq!(
                flow.recv().now_or_never().flatten().unwrap().as_ref(),
                frame
            );
        }

        let mut wire = BytesMut::new();
        append_capsule(&mut wire, ADDRESS_REQUEST, b"ignored");
        append_datagram_capsule(&mut wire, frame);
        let mut input = &wire[..];
        let mut decoder = decoder(Kind::Tap);
        assert!(decoder.read_capsule(&mut input).unwrap().is_none());
        assert_eq!(&input[..3], &[0, 15, 0]);
        let Some(Capsule::Datagram(packet)) = decoder.read_capsule(&mut input).unwrap() else {
            panic!("expected an Ethernet frame");
        };
        assert_eq!(packet, frame);
        assert!(input.is_empty());
        decoder.finish().unwrap();
    }
}
