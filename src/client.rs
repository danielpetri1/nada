//! One long-lived Extended CONNECT request per client. The application or LAN
//! stays outside Nada, using a local UDP port, a TUN or a bridged TAP.
use crate::{
    args::{ClientArgs, Substrate},
    capsules::{append_datagram_capsule, Capsule, CapsuleDeframer},
    dgrams::{DatagramDrops, DatagramHeader, DatagramRouter, MAX_UDP_PAYLOAD},
    h3_noq,
    packet::{
        ip::{Control, Negotiation},
        Link, Role, ETHERNET_PATH, MAX_PACKET, SITE_PATH,
    },
    tls, Error,
};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::StreamExt;
use h3::{client, ext::Protocol, ConnectionState};
use http::{Method, Request, Uri};
use std::{borrow::Cow, collections::HashSet, future::poll_fn, task::Poll, time::Duration};
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    time::{timeout, timeout_at, Instant},
};

type Result<T> = std::result::Result<T, Error>;
type Stream = client::RequestStream<h3_noq::BidiStream<Bytes>, Bytes>;

impl ClientArgs {
    fn request(&self) -> Result<Request<()>> {
        let (protocol, path) = if let Some(target) = self.connect_udp {
            if target.port() == 0 {
                return Err("target port must be nonzero".into());
            }
            let host = target.ip().to_string().replace(':', "%3A");
            (
                Protocol::CONNECT_UDP,
                format!("/.well-known/masque/udp/{host}/{}/", target.port()),
            )
        } else if self.connect_ethernet.is_some() {
            (Protocol::CONNECT_ETHERNET, ETHERNET_PATH.to_owned())
        } else if self.connect_ip_site.is_some() {
            (Protocol::CONNECT_IP, SITE_PATH.to_owned())
        } else {
            (
                Protocol::CONNECT_IP,
                "/.well-known/masque/ip/%2A/%2A/".to_owned(),
            )
        };
        let uri = Uri::builder()
            .scheme("https")
            .authority(format!("{}:{}", self.relay_name, self.relay.port()))
            .path_and_query(path)
            .build()?;
        Ok(Request::builder()
            .method(Method::CONNECT)
            .uri(uri)
            .extension(protocol)
            .header("capsule-protocol", "?1")
            .header("priority", &self.priority)
            .body(())?)
    }

    fn extra_paths(&self) -> Result<Vec<noq::FourTuple>> {
        if !self.extra_source.is_empty() && !self.bind.ip().is_unspecified() {
            return Err("--extra-source requires a wildcard --bind address".into());
        }
        let count = self.extra_source.len().max(self.extra_relay.len());
        let mut paths = Vec::with_capacity(count);
        for i in 0..count {
            let remote = self.extra_relay.get(i).copied().unwrap_or(self.relay);
            let source = self.extra_source.get(i).copied();
            let path = noq::FourTuple::new(remote, source);
            if source.is_some_and(|ip| ip.is_unspecified() || ip.is_ipv4() != remote.is_ipv4())
                || (source.is_none() && remote == self.relay)
                || paths.contains(&path)
            {
                return Err(format!("invalid or duplicate extra path {path}").into());
            }
            paths.push(path);
        }
        Ok(paths)
    }
}

// As in Höpfner's nada-client, require both peers to put each extra path
// into backup mode before handing traffic to the tunnel.
async fn open_backups(conn: &noq::Connection, paths: Vec<noq::FourTuple>) -> Result<()> {
    use noq::{PathError, PathEvent, PathStatus};
    if !paths.is_empty() && !conn.is_multipath_enabled() {
        return Err("relay did not negotiate QUIC multipath".into());
    }
    let mut ids = HashSet::from([noq::PathId::ZERO]);
    for network_path in paths {
        let mut events = conn.path_events();
        let path = loop {
            match conn
                .open_path_ensure(network_path, PathStatus::Backup)
                .await
            {
                Ok(path) => break path,
                Err(PathError::RemoteCidsExhausted) => {
                    tokio::time::sleep(Duration::from_millis(100)).await
                }
                Err(error) => return Err(error.into()),
            }
        };
        let path_id = path.id();
        if !ids.insert(path_id) {
            return Err(format!("duplicate path {path_id}").into());
        }
        path.set_max_idle_timeout(Some(Duration::from_secs(10)))?;
        loop {
            match events
                .next()
                .await
                .ok_or("connection closed during path setup")??
            {
                PathEvent::RemoteStatus {
                    id,
                    status: PathStatus::Backup,
                    ..
                } if id == path_id => break,
                PathEvent::Abandoned { id, reason, .. } if id == path_id => {
                    return Err(format!("path {path_id} abandoned: {reason:?}").into())
                }
                _ => {}
            }
        }
        tracing::info!(%path_id, %network_path, "QUIC extra path established on both peers");
    }
    Ok(())
}

enum Local<'a> {
    Packet(Link<'a>),
    Udp(UdpSocket),
}

impl<'a> Local<'a> {
    async fn open(args: &'a ClientArgs) -> Result<Self> {
        if let Some(addr) = args.udp_listen {
            if !addr.ip().is_loopback() {
                return Err("--udp-listen requires a loopback address".into());
            }
            return Ok(Self::Udp(UdpSocket::bind(addr).await?));
        }
        let interface = args
            .connect_ip
            .as_ref()
            .or(args.connect_ip_site.as_ref())
            .or(args.connect_ethernet.as_ref())
            .ok_or("missing interface")?;
        Ok(Self::Packet(Link::attach(interface, Role::Client)?))
    }

    async fn read(&self, buffer: &mut [u8]) -> Result<usize> {
        match self {
            Self::Udp(socket) => {
                if socket.peer_addr().is_ok() {
                    return Ok(socket.recv(buffer).await?);
                }
                let (size, sender) = socket.recv_from(buffer).await?;
                socket.connect(sender).await?;
                Ok(size)
            }
            Self::Packet(link) => loop {
                let size = link.device.read(buffer).await?;
                if size == 0 {
                    return Err("packet interface closed".into());
                }
                if link.accepts(&buffer[..size], false) {
                    return Ok(size);
                }
            },
        }
    }

    async fn write(&self, payload: &[u8]) -> Result<()> {
        match self {
            Self::Udp(socket) if payload.len() <= MAX_UDP_PAYLOAD && socket.peer_addr().is_ok() => {
                socket.send(payload).await?;
            }
            Self::Packet(link) if link.accepts(payload, true) => link.device.write(payload).await?,
            _ => {}
        }
        Ok(())
    }

    fn established(&self, use_datagrams: bool, start: Instant) -> Result<()> {
        let setup_us = start.elapsed().as_micros();
        match self {
            Self::Udp(socket) => {
                tracing::info!(listen = %socket.local_addr()?, use_datagrams, setup_us, "CONNECT-UDP tunnel established")
            }
            Self::Packet(link) if link.ethernet() => tracing::info!(
                interface = link.interface.name,
                use_datagrams,
                setup_us,
                "CONNECT-Ethernet tunnel established"
            ),
            Self::Packet(link) => {
                tracing::info!(interface = link.interface.name, site = ?link.interface.site, use_datagrams, setup_us, "CONNECT-IP tunnel established")
            }
        }
        Ok(())
    }
}

pub async fn run(args: ClientArgs) -> Result<()> {
    let request = args.request()?;
    let local = Local::open(&args).await?;
    let paths = args.extra_paths()?;
    let config = tls::client_config(&args, (1 + paths.len()).try_into()?)?;
    let endpoint = noq::Endpoint::client(args.bind)?;
    let start = Instant::now();
    let deadline = start + args.timeout_secs;
    let conn = timeout_at(
        deadline,
        endpoint.connect_with(config, args.relay, &args.relay_name)?,
    )
    .await??;
    let outer_connect_us = start.elapsed().as_micros();
    timeout_at(deadline, open_backups(&conn, paths)).await??;
    // The first and only request has quarter stream ID zero and context ID zero.
    let offer_datagrams = match (&local, args.substrate) {
        (_, Substrate::Reliable) => false,
        (Local::Packet(link), Substrate::Auto) => link
            .frame_size(2)
            .is_none_or(|required| conn.max_datagram_size().is_some_and(|max| max >= required)),
        _ => true,
    };
    let (mut driver, mut sender) = timeout_at(
        deadline,
        client::builder()
            .enable_datagram(offer_datagrams)
            .build::<_, _, Bytes>(h3_noq::Connection::new(conn.clone())),
    )
    .await??;
    let (extended, datagrams) = timeout_at(
        deadline,
        poll_fn(|cx| {
            if let Poll::Ready(error) = driver.poll_close(cx) {
                return Poll::Ready(Err(error));
            }
            let Cow::Borrowed(settings) = driver.settings() else {
                return Poll::Pending;
            };
            Poll::Ready(Ok((
                settings.enable_extended_connect(),
                settings.enable_datagram(),
            )))
        }),
    )
    .await??;
    if !extended {
        return Err("relay did not enable Extended CONNECT".into());
    }
    let use_datagrams = offer_datagrams && datagrams && conn.max_datagram_size().is_some();
    if args.substrate == Substrate::Unreliable && !use_datagrams {
        return Err("relay did not negotiate QUIC and HTTP Datagrams".into());
    }
    tracing::info!(outer_connect_us, use_datagrams, cc = %args.cc, "Outer HTTP/3 connection established");
    let result = tokio::select! {
        error = driver.wait_idle() => Err(format!("HTTP/3 connection closed: {error}").into()),
        result = async {
            let stream = timeout_at(deadline, sender.send_request(request)).await??;
            forward(stream, &local, &conn, use_datagrams, start, deadline).await
        } => result,
        result = crate::stopped() => result.map_err(Error::from),
    };
    conn.close(noq::VarInt::from_u32(0x100), b"client stopped");
    drop(driver);
    drop(sender);
    drop(conn);
    let _ = timeout(Duration::from_secs(2), endpoint.wait_idle()).await;
    result
}

async fn forward(
    mut stream: Stream,
    local: &Local<'_>,
    conn: &noq::Connection,
    use_datagrams: bool,
    start: Instant,
    deadline: Instant,
) -> Result<()> {
    let header = DatagramHeader::new(stream.id());
    let router = DatagramRouter::new(conn.stable_id());
    let mut flow = router.register(stream.id());
    let drops = DatagramDrops::default();
    let (mut decoder, mut negotiation) = match local {
        Local::Packet(link) => {
            if use_datagrams {
                link.wait_for_mtu(conn, header.len(), deadline).await?;
            }
            (link.decoder(), Some(link.negotiation()))
        }
        Local::Udp(_) => (CapsuleDeframer::default(), None),
    };
    let response = timeout_at(deadline, stream.recv_response()).await??;
    if !response.status().is_success() {
        return Err(format!("relay returned {}", response.status()).into());
    }
    if response
        .headers()
        .get("capsule-protocol")
        .is_none_or(|value| value != "?1")
    {
        return Err("relay did not opt into the Capsule Protocol".into());
    }
    let (mut send, mut receive) = stream.split();
    if let Some(data) = negotiation.as_ref().and_then(Negotiation::initial) {
        timeout_at(deadline, send.send_data(data)).await??;
    }
    let mut ready = negotiation.as_ref().is_none_or(Negotiation::ready);
    if ready {
        local.established(use_datagrams, start)?;
    }

    // Keep consuming responses while a reliable upload waits for stream credit.
    let (controls, mut replies) = mpsc::channel(1);
    let download = async {
        while let Some(mut data) = receive.recv_data().await? {
            while data.has_remaining() {
                let mut chunk = data.chunk();
                let len = chunk.len();
                while !chunk.is_empty() {
                    match decoder.read_capsule(&mut chunk)? {
                        Some(Capsule::Datagram(payload))
                            if negotiation.as_ref().is_none_or(Negotiation::ready) =>
                        {
                            local.write(payload).await?
                        }
                        Some(Capsule::IpControl { kind, body }) => {
                            let Some(state) = negotiation.as_mut() else {
                                continue;
                            };
                            if let Some(control) = state.receive(kind, body)? {
                                controls.send(control).await?;
                            }
                        }
                        _ => {}
                    }
                }
                data.advance(len);
            }
        }
        decoder.finish()?;
        Err("relay closed the tunnel stream".into())
    };
    let upload = async {
        let mut packet = vec![0; MAX_PACKET + 1];
        let mut batch = BytesMut::new();
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline), if !ready => return Err("CONNECT-IP control exchange timed out".into()),
                Some(response) = replies.recv() => {
                    match response {
                        Control::Reply(data) => send.send_data(data).await?,
                        Control::Ready => {
                            ready = true;
                            local.established(use_datagrams, start)?;
                        }
                    }
                }
                Some(data) = flow.recv(), if ready && use_datagrams => local.write(&data).await?,
                size = local.read(&mut packet), if ready => {
                    let payload = &packet[..size?];
                    if use_datagrams {
                        if let Local::Packet(link) = local { link.check_ipv6(conn, header.len())?; }
                        match conn.send_datagram_wait(header.encode(payload)).await {
                            Ok(()) => {}
                            Err(noq::SendDatagramError::TooLarge) => tracing::debug!(bytes = payload.len(), "Dropped oversized outgoing datagram"),
                            Err(error) => return Err(error.into()),
                        }
                    } else {
                        append_datagram_capsule(&mut batch, payload);
                        send.send_data(batch.split().freeze()).await?;
                    }
                }
            }
        }
    };
    tokio::select! {
        result = download => result,
        result = upload => result,
        result = async {
            loop {
                let data = conn.read_datagram().await?;
                if let Err(error) = router.route([data], &drops) {
                    conn.close(noq::VarInt::from_u32(0x33), b"Invalid HTTP Datagram");
                    return Err(format!("invalid HTTP Datagram: {error:?}").into());
                }
            }
        }, if use_datagrams => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{Cli, Command};
    use clap::Parser;

    fn parse(extra: &[&str]) -> std::result::Result<ClientArgs, clap::Error> {
        let command = Cli::try_parse_from(
            [
                "nada",
                "client",
                "--bind",
                "[::]:0",
                "--relay",
                "[::1]:443",
                "--relay-name",
                "relay.example",
                "--relay-ca",
                "relay.pem",
            ]
            .into_iter()
            .chain(extra.iter().copied()),
        )?
        .command;
        let Command::Client(args) = command else {
            unreachable!()
        };
        Ok(*args)
    }

    #[test]
    fn selects_only_the_requested_tunnel_and_path() {
        for (args, protocol, path) in [
            (
                &["--connect-ip-site", "tun0=192.0.2.200/24,203.0.113.100/24"][..],
                Protocol::CONNECT_IP,
                "/corp",
            ),
            (
                &["--connect-ip", "tun0=192.0.2.2"],
                Protocol::CONNECT_IP,
                "/.well-known/masque/ip/%2A/%2A/",
            ),
            (
                &["--connect-ethernet", "tap0"],
                Protocol::CONNECT_ETHERNET,
                "/.well-known/masque/ethernet/",
            ),
            (
                &[
                    "--connect-udp",
                    "[2001:db8::1]:443",
                    "--udp-listen",
                    "[::1]:4433",
                ],
                Protocol::CONNECT_UDP,
                "/.well-known/masque/udp/2001%3Adb8%3A%3A1/443/",
            ),
        ] {
            let request = parse(args).unwrap().request().unwrap();
            assert_eq!(request.method(), Method::CONNECT);
            assert_eq!(request.extensions().get::<Protocol>(), Some(&protocol));
            assert_eq!(request.uri().path(), path);
            assert_eq!(request.headers()["capsule-protocol"], "?1");
        }
        for invalid in [
            &[][..],
            &["--connect-udp", "127.0.0.1:53"],
            &[
                "--connect-ethernet",
                "tap0",
                "--connect-ip",
                "tun0=192.0.2.2",
            ],
            &[
                "--connect-ip-site",
                "tun0=192.0.2.2/24,203.0.113.2/24",
                "--connect-ip",
                "tun1=192.0.2.2",
            ],
            &["--connect-ethernet", "tap0", "--client-cert", "cert.pem"],
        ] {
            assert!(parse(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn validates_backup_paths() {
        let mut args = parse(&[
            "--connect-ethernet",
            "tap0",
            "--extra-source",
            "2001:db8::2",
        ])
        .unwrap();
        assert_eq!(args.extra_paths().unwrap().len(), 1);
        args.extra_source.push(args.extra_source[0]);
        assert!(args.extra_paths().is_err());
        args.extra_source = vec!["192.0.2.2".parse().unwrap()];
        assert!(args.extra_paths().is_err());
    }
}
