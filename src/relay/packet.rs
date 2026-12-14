use super::{
    connect_error,
    datagram::{from_client, CapsuleSink, DatagramSender, Transport},
    message_error, reply, stream_error, RequestRecv, RequestSend, TunnelResult, TunnelStats,
};
use crate::{
    args::{Interface, RelayArgs, Substrate},
    capsules::{append_datagram_capsule, Capsule},
    dgrams::DatagramHeader,
    packet::{
        ip::{Control, Negotiation},
        Link, Role, MAX_PACKET,
    },
};
use bytes::BytesMut;
use http::StatusCode;
use tokio::{sync::mpsc, time::Instant};

fn open<'a>(interfaces: impl Iterator<Item = &'a Interface>) -> Result<Link<'a>, StatusCode> {
    let mut status = StatusCode::FORBIDDEN;
    for interface in interfaces {
        match Link::attach(interface, Role::Relay) {
            Ok(link) => return Ok(link),
            Err(error) => {
                status = StatusCode::SERVICE_UNAVAILABLE;
                tracing::debug!(name = interface.name, %error, "Packet interface unavailable")
            }
        }
    }
    Err(status)
}

pub async fn forward<'a>(
    interfaces: impl Iterator<Item = &'a Interface>,
    args: &RelayArgs,
    send: &mut RequestSend,
    receive: &mut RequestRecv,
    mut transport: Transport<'_>,
) -> TunnelResult {
    let link = match open(interfaces) {
        Ok(link) => link,
        Err(status) => {
            return reply(send, receive, status, None)
                .await
                .map_err(stream_error)
        }
    };
    let stream_id = send.send_id();
    let header = DatagramHeader::new(stream_id);
    let required = link
        .frame_size(header.len())
        .filter(|_| args.substrate == Substrate::Auto);
    let deadline = Instant::now() + args.connect_timeout;
    let Ok(capsules) = transport.use_capsules(required, args.connect_timeout).await else {
        return reply(send, receive, StatusCode::FORBIDDEN, None)
            .await
            .map_err(stream_error);
    };
    let conn = transport.connection;
    if !capsules
        && link
            .wait_for_mtu(conn, header.len(), deadline)
            .await
            .is_err()
    {
        return reply(send, receive, StatusCode::FORBIDDEN, None)
            .await
            .map_err(stream_error);
    }
    transport.accept(send).await?;
    let negotiation = link.negotiation();
    let mut ready = negotiation.ready();
    if let Some(initial) = negotiation.initial() {
        send.send_data(initial).await.map_err(stream_error)?;
    }
    let id = conn.stable_id();
    let interface = &link.interface.name;
    let established = || {
        if link.ethernet() {
            tracing::debug!(id, %stream_id, interface, mtu = link.device.mtu(), reliable = capsules, "Ethernet tunnel established");
        } else {
            tracing::debug!(id, %stream_id, interface, peers = ?link.interface.peers, reliable = capsules, "IP tunnel established");
        }
    };
    if ready {
        established();
    }
    let mut stats = TunnelStats::new(id, stream_id);
    // Keep reading client uploads while a capsule download waits for stream credit.
    let (control, mut replies) = mpsc::channel(1);
    let upload = from_client(
        receive,
        &mut transport.flow,
        link.decoder(),
        Upload {
            link: &link,
            negotiation,
            control,
            bytes: &mut stats.upload_bytes,
        },
    );
    let download = async {
        let header_len = header.len();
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
                    match response {
                        None => return Ok(()),
                        Some(Control::Reply(data)) => send.send_data(data).await.map_err(stream_error)?,
                        Some(Control::Ready) => {
                            ready = true;
                            established();
                        }
                    }
                }
                _ = tokio::time::sleep_until(deadline), if !ready => {
                    return Err(connect_error("site control exchange timed out"));
                }
                received = link.device.read(&mut packet), if ready => {
                    let len = received.map_err(connect_error)?;
                    if len == 0 { return Err(connect_error("packet interface closed")); }
                    let payload = &packet[..len];
                    if !link.accepts(payload, false) { continue; }
                    if capsules {
                        append_datagram_capsule(&mut batch, payload);
                        send.send_data(batch.split().freeze()).await.map_err(stream_error)?;
                        stats.download.bytes += len as u64;
                    } else {
                        link.check_ipv6(conn, header_len).map_err(connect_error)?;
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
    negotiation: Negotiation<'a>,
    link: &'a Link<'a>,
    // Owned, so the channel closes once the client has finished uploading.
    control: mpsc::Sender<Control>,
    bytes: &'a mut u64,
}

impl CapsuleSink for Upload<'_> {
    async fn deliver(&mut self, capsule: Capsule<'_>) -> TunnelResult {
        match capsule {
            Capsule::Datagram(packet) => {
                if self.negotiation.ready() && self.link.accepts(packet, true) {
                    self.link
                        .device
                        .write(packet)
                        .await
                        .map_err(connect_error)?;
                    *self.bytes += packet.len() as u64;
                }
            }
            Capsule::IpControl { kind, body } => {
                if let Some(response) = self
                    .negotiation
                    .receive(kind, body)
                    .map_err(message_error)?
                {
                    self.control.send(response).await.map_err(connect_error)?;
                }
            }
        }
        Ok(())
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
    fn disabled_packet_tunnels_are_forbidden() {
        let tunnels = crate::args::RelayTunnels::default();
        assert_eq!(
            open(tunnels.remote_access()).err(),
            Some(StatusCode::FORBIDDEN)
        );
        assert_eq!(open(tunnels.sites()).err(), Some(StatusCode::FORBIDDEN));
        assert_eq!(
            open(tunnels.ethernet.iter()).err(),
            Some(StatusCode::FORBIDDEN)
        );
    }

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
        let mut decoder = crate::capsules::CapsuleDeframer::new(MAX_PACKET, false);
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
