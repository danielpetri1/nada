//! Tunnel traffic from a local TCP or UDP socket, TUN or TAP over HTTP/3.
mod tcp;
mod udp;
use crate::{
    args::{ClientArgs, Substrate},
    capsules::{append_datagram_capsule, Capsule},
    destination::{usable_address, Destination},
    dgrams::{DatagramDrops, DatagramHeader, DatagramRouter},
    h3_noq,
    packet::{ip::Control, Link, Role, ETHERNET_PATH, MAX_PACKET, SITE_PATH},
    tls, Error,
};
use bytes::{Buf, Bytes, BytesMut};
use futures_util::{stream::FuturesUnordered, StreamExt};
use h3::{client, ext::Protocol, ConnectionState};
use http::{Method, Request, Uri};
use std::{
    borrow::Cow,
    collections::HashSet,
    future::poll_fn,
    net::{Ipv6Addr, SocketAddr},
    task::Poll,
    time::Duration,
};
use tokio::{
    net::{lookup_host, TcpListener, UdpSocket},
    sync::mpsc,
    time::{sleep, timeout, timeout_at, Instant},
};

type Result<T> = std::result::Result<T, Error>;
type Stream = client::RequestStream<h3_noq::BidiStream<Bytes>, Bytes>;
type RequestSend = client::RequestStream<h3_noq::SendStream<Bytes>, Bytes>;
type SendRequest = client::SendRequest<h3_noq::OpenStreams, Bytes>;

impl ClientArgs {
    fn relay_name(&self) -> Cow<'_, str> {
        match (&self.relay_name, &self.relay) {
            (Some(name), _) | (None, Destination::Hostname { host: name, .. }) => {
                Cow::Borrowed(name)
            }
            (None, Destination::Address(addr)) => Cow::Owned(addr.ip().to_string()),
        }
    }

    fn request(&self) -> Result<Request<()>> {
        let mut request = self.tunnel_request()?;
        if let Some(token) = &self.token {
            request
                .headers_mut()
                .insert(http::header::AUTHORIZATION, token.clone());
        }
        Ok(request)
    }

    fn tunnel_request(&self) -> Result<Request<()>> {
        if let Some(target) = self.connect_tcp {
            if target.port() == 0 {
                return Err("target port must be nonzero".into());
            }
            let uri = Uri::builder().authority(target.to_string()).build()?;
            return Ok(Request::connect(uri)
                .header("priority", &self.priority)
                .body(())?);
        }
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
        } else if self
            .connect_ip
            .as_ref()
            .is_some_and(|tun| tun.site.is_some())
        {
            (Protocol::CONNECT_IP, SITE_PATH.to_owned())
        } else {
            (
                Protocol::CONNECT_IP,
                "/.well-known/masque/ip/%2A/%2A/".to_owned(),
            )
        };
        let name = self.relay_name();
        let port = self.relay.port();
        let authority = if name.parse::<Ipv6Addr>().is_ok() {
            format!("[{name}]:{port}")
        } else {
            format!("{name}:{port}")
        };
        let uri = Uri::builder()
            .scheme("https")
            .authority(authority)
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

    fn extra_paths(&self, relay: SocketAddr) -> Result<Vec<noq::FourTuple>> {
        if !self.extra_source.is_empty() && !self.bind.ip().is_unspecified() {
            return Err("--extra-source requires a wildcard --bind address".into());
        }
        let count = self.extra_source.len().max(self.extra_relay.len());
        let mut paths = Vec::with_capacity(count);
        for i in 0..count {
            let remote = self.extra_relay.get(i).copied().unwrap_or(relay);
            let source = self.extra_source.get(i).copied();
            let path = noq::FourTuple::new(remote, source);
            if source.is_some_and(|ip| ip.is_unspecified() || ip.is_ipv4() != remote.is_ipv4())
                || (source.is_none() && remote == relay)
                || paths.contains(&path)
            {
                return Err(format!("invalid or duplicate extra path {path}").into());
            }
            paths.push(path);
        }
        Ok(paths)
    }

    async fn connect_relay(
        &self,
        endpoint: &noq::Endpoint,
        config: noq::ClientConfig,
    ) -> Result<(noq::Connection, Vec<noq::FourTuple>)> {
        let addresses = match &self.relay {
            Destination::Address(addr) => vec![*addr],
            Destination::Hostname { host, port } => lookup_host((host.as_str(), *port))
                .await?
                .filter(usable_address)
                .filter(|addr| {
                    self.bind.ip().is_unspecified() && self.bind.is_ipv6()
                        || self.bind.is_ipv4() == addr.is_ipv4()
                })
                .collect(),
        };
        let name = self.relay_name();
        let connect = async |addr| {
            let paths = self.extra_paths(addr)?;
            let conn = endpoint.connect_with(config.clone(), addr, &name)?.await?;
            Ok::<_, Error>((conn, paths))
        };
        let mut attempts = FuturesUnordered::new();
        let mut addresses = addresses.into_iter();
        let mut last_error: Error = "no usable relay address for --bind".into();
        while !attempts.is_empty() || addresses.len() > 0 {
            if let Some(addr) = addresses.next() {
                attempts.push(connect(addr));
            }
            // Stagger handshakes so a slow address doesn't block other DNS answers.
            tokio::select! {
                Some(result) = attempts.next() => match result {
                    Ok(connected) => return Ok(connected),
                    Err(error) => last_error = error,
                },
                _ = sleep(Duration::from_millis(250)), if addresses.len() > 0 => {}
            }
        }
        Err(last_error)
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
    Udp(UdpSocket),
    Tcp(TcpListener),
    Packet(Link<'a>),
}

impl<'a> Local<'a> {
    async fn open(args: &'a ClientArgs) -> Result<Self> {
        if let Some(addr) = args.tcp_listen {
            if !addr.ip().is_loopback() {
                return Err("--tcp-listen requires a loopback address".into());
            }
            return Ok(Self::Tcp(TcpListener::bind(addr).await?));
        }
        if let Some(addr) = args.udp_listen {
            if !addr.ip().is_loopback() {
                return Err("--udp-listen requires a loopback address".into());
            }
            return Ok(Self::Udp(UdpSocket::bind(addr).await?));
        }
        let interface = args
            .connect_ip
            .as_ref()
            .or(args.connect_ethernet.as_ref())
            .ok_or("missing interface")?;
        Ok(Self::Packet(Link::attach(interface, Role::Client)?))
    }
}

pub async fn run(args: ClientArgs) -> Result<()> {
    let request = args.request()?;
    let local = Local::open(&args).await?;
    let extra_paths = args.extra_source.len().max(args.extra_relay.len());
    let config = tls::client_config(&args, (1 + extra_paths).try_into()?)?;
    let endpoint = noq::Endpoint::client(args.bind)?;
    let start = Instant::now();
    let deadline = start + args.timeout_secs;
    let (conn, paths) = timeout_at(deadline, args.connect_relay(&endpoint, config)).await??;
    let outer_connect_us = start.elapsed().as_micros();
    timeout_at(deadline, open_backups(&conn, paths)).await??;
    let offer_datagrams = match (&local, args.substrate) {
        (Local::Tcp(_), _) | (_, Substrate::Reliable) => false,
        // A TUN or TAP uses one stream with quarter stream ID zero and context ID zero.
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
    let use_datagrams = offer_datagrams && datagrams && conn.max_datagram_size().is_some();
    if !matches!(local, Local::Tcp(_)) {
        if !extended {
            return Err("relay did not enable Extended CONNECT".into());
        }
        if args.substrate == Substrate::Unreliable && !use_datagrams {
            return Err("relay did not negotiate QUIC and HTTP Datagrams".into());
        }
    }
    tracing::info!(outer_connect_us, use_datagrams, cc = %args.cc, "Outer HTTP/3 connection established");
    let datagrams = Datagrams {
        conn: &conn,
        router: DatagramRouter::new(conn.stable_id()),
        use_datagrams,
    };
    let result = tokio::select! {
        result = datagrams.route(), if use_datagrams => result,
        error = driver.wait_idle() => Err(format!("HTTP/3 connection closed: {error}").into()),
        result = async {
            match local {
                Local::Tcp(listener) => tcp::serve(listener, &sender, request, args.timeout_secs, start).await,
                Local::Udp(socket) => udp::serve(&socket, &sender, request, &datagrams, args.timeout_secs, start).await,
                Local::Packet(link) => {
                    let stream = timeout_at(deadline, sender.send_request(request)).await??;
                    forward_packets(stream, &link, &datagrams, start, deadline).await
                }
            }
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

struct Datagrams<'a> {
    conn: &'a noq::Connection,
    router: DatagramRouter,
    use_datagrams: bool,
}

impl Datagrams<'_> {
    // All request streams on this connection share a single QUIC datagram reader.
    async fn route(&self) -> Result<()> {
        let drops = DatagramDrops::default();
        loop {
            let data = self.conn.read_datagram().await?;
            if let Err(error) = self.router.route([data], &drops) {
                self.conn
                    .close(noq::VarInt::from_u32(0x33), b"Invalid HTTP Datagram");
                return Err(format!("invalid HTTP Datagram: {error:?}").into());
            }
        }
    }

    async fn send(
        &self,
        header: &DatagramHeader,
        stream: &mut RequestSend,
        batch: &mut BytesMut,
        payload: &[u8],
    ) -> Result<()> {
        if self.use_datagrams {
            match self.conn.send_datagram_wait(header.encode(payload)).await {
                Ok(()) => {}
                Err(noq::SendDatagramError::TooLarge) => {
                    tracing::debug!(bytes = payload.len(), "Dropped oversized outgoing datagram")
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            append_datagram_capsule(batch, payload);
            stream.send_data(batch.split().freeze()).await?;
        }
        Ok(())
    }
}

async fn accept_datagrams(stream: &mut Stream, deadline: Instant) -> Result<()> {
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
    Ok(())
}

async fn forward_packets(
    mut stream: Stream,
    link: &Link<'_>,
    datagrams: &Datagrams<'_>,
    start: Instant,
    deadline: Instant,
) -> Result<()> {
    let header = DatagramHeader::new(stream.id());
    let mut flow = datagrams.router.register(stream.id());
    let use_datagrams = datagrams.use_datagrams;
    if use_datagrams {
        link.wait_for_mtu(datagrams.conn, header.len(), deadline)
            .await?;
    }
    accept_datagrams(&mut stream, deadline).await?;
    let (mut send, mut receive) = stream.split();
    let mut decoder = link.decoder();
    let mut negotiation = link.negotiation();
    if let Some(data) = negotiation.initial() {
        timeout_at(deadline, send.send_data(data)).await??;
    }
    let established = || {
        let setup_us = start.elapsed().as_micros();
        if link.ethernet() {
            tracing::info!(
                interface = link.interface.name,
                use_datagrams,
                setup_us,
                "CONNECT-Ethernet tunnel established"
            );
        } else {
            tracing::info!(interface = link.interface.name, site = ?link.interface.site, use_datagrams, setup_us, "CONNECT-IP tunnel established");
        }
    };
    let mut ready = negotiation.ready();
    if ready {
        established();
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
                            if negotiation.ready() && link.accepts(payload, true) =>
                        {
                            link.device.write(payload).await?
                        }
                        Some(Capsule::IpControl { kind, body }) => {
                            if let Some(control) = negotiation.receive(kind, body)? {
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
                            established();
                        }
                    }
                }
                Some(data) = flow.recv(), if ready && use_datagrams => {
                    if link.accepts(&data, true) {
                        link.device.write(&data).await?;
                    }
                }
                size = link.device.read(&mut packet), if ready => {
                    let size = size?;
                    if size == 0 {
                        return Err("packet interface closed".into());
                    }
                    let payload = &packet[..size];
                    if !link.accepts(payload, false) {
                        continue;
                    }
                    if use_datagrams {
                        link.check_ipv6(datagrams.conn, header.len())?;
                    }
                    datagrams.send(&header, &mut send, &mut batch, payload).await?;
                }
            }
        }
    };
    tokio::select! {
        result = download => result,
        result = upload => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{Cli, Command};
    use clap::{CommandFactory, FromArgMatches};

    fn parse(extra: &[&str]) -> std::result::Result<ClientArgs, clap::Error> {
        parse_relay("relay.example", extra)
    }

    fn parse_relay(relay: &str, extra: &[&str]) -> std::result::Result<ClientArgs, clap::Error> {
        let matches = Cli::command()
            .mut_subcommand("client", |cmd| cmd.mut_arg("token", |arg| arg.env(None)))
            .try_get_matches_from(
                ["nada", "client", "--relay", relay]
                    .into_iter()
                    .chain(extra.iter().copied()),
            )?;
        let command = Cli::from_arg_matches(&matches)?.command;
        let Command::Client(args) = command else {
            unreachable!()
        };
        Ok(*args)
    }

    #[test]
    fn relay_defaults_keep_tls_name_and_http_authority_independent_of_dns_resolution() {
        for (relay, name, authority) in [
            ("relay.example", "relay.example", "relay.example:443"),
            ("relay.example:8443", "relay.example", "relay.example:8443"),
            ("192.0.2.1", "192.0.2.1", "192.0.2.1:443"),
            ("192.0.2.1:8443", "192.0.2.1", "192.0.2.1:8443"),
            ("::1", "::1", "[::1]:443"),
            ("[::1]", "::1", "[::1]:443"),
            ("[::1]:8443", "::1", "[::1]:8443"),
        ] {
            let args = parse_relay(relay, &["--connect-udp", "1.1.1.1:53"]).unwrap();
            assert_eq!(args.bind, "[::]:0".parse().unwrap());
            assert!(args.relay_ca.is_none());
            assert_eq!(args.relay_name(), name);
            let request = args.request().unwrap();
            assert_eq!(request.uri().authority().unwrap().as_str(), authority);
            assert_eq!(request.uri().path(), "/.well-known/masque/udp/1.1.1.1/53/");
        }
    }

    #[test]
    fn explicit_client_settings_override_defaults() {
        let args = parse_relay(
            "[::1]:8443",
            &[
                "--bind",
                "[::1]:0",
                "--relay-name",
                "relay.example",
                "--relay-ca",
                "relay.pem",
                "--connect-udp",
                "1.1.1.1:53",
            ],
        )
        .unwrap();
        assert_eq!(args.bind, "[::1]:0".parse().unwrap());
        assert_eq!(
            args.relay_ca.as_deref(),
            Some(std::path::Path::new("relay.pem"))
        );
        assert_eq!(args.relay_name(), "relay.example");
        assert_eq!(
            args.request().unwrap().uri().authority().unwrap().as_str(),
            "relay.example:8443"
        );
    }

    #[test]
    fn rejects_invalid_relay_addresses() {
        for relay in [
            "",
            "https://relay.example",
            "relay.example:",
            "host:0",
            "[::1]:65536",
            "bad..name",
            "::",
        ] {
            assert!(
                parse_relay(relay, &["--connect-udp", "1.1.1.1:53"]).is_err(),
                "{relay}"
            );
        }
    }

    #[test]
    fn optional_tokens_cover_every_tunnel_and_stay_out_of_errors() {
        let token = "opaque.secret-42_~+/==";
        for (flag, target) in [
            ("--connect-tcp", "127.0.0.1:443"),
            ("--connect-udp", "127.0.0.1:443"),
            ("--connect-ip", "tun0=192.0.2.2"),
            ("--connect-ethernet", "tap0"),
        ] {
            let plain = parse(&[flag, target]).unwrap().request().unwrap();
            assert!(!plain.headers().contains_key(http::header::AUTHORIZATION));
            let args = parse(&[flag, target, "--token", token]).unwrap();
            let request = args.request().unwrap();
            let header = &request.headers()[http::header::AUTHORIZATION];
            assert_eq!(header, "Bearer opaque.secret-42_~+/==");
            assert!(header.is_sensitive());
        }
        let invalid = "invalid secret";
        let err = parse(&["--connect-ethernet", "tap0", "--token", invalid]).unwrap_err();
        assert!(!err.to_string().contains(invalid));
    }

    #[test]
    fn selects_only_the_requested_tunnel_and_path() {
        for (args, protocol, path) in [
            (
                &["--connect-ip", "tun0=192.0.2.200/24+203.0.113.100/24"][..],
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
                &["--connect-udp", "[2001:db8::1]:443"],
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
            &["--connect-ethernet", "tap0", "--udp-listen", "[::1]:4433"],
            &[
                "--connect-ethernet",
                "tap0",
                "--connect-ip",
                "tun0=192.0.2.2",
            ],
            &[
                "--connect-ip",
                "tun0=192.0.2.2/24+203.0.113.2/24",
                "--connect-ip",
                "tun1=192.0.2.2",
            ],
            &["--connect-ethernet", "tap0", "--client-cert", "cert.pem"],
        ] {
            assert!(parse(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn udp_listener_defaults_to_port_18018_only_for_connect_udp() {
        let target = ["--connect-udp", "127.0.0.1:53"];
        assert_eq!(
            parse(&target).unwrap().udp_listen,
            Some("[::1]:18018".parse().unwrap())
        );
        let args = parse(&[target[0], target[1], "--udp-listen", "127.0.0.1:5353"]).unwrap();
        assert_eq!(args.udp_listen, Some("127.0.0.1:5353".parse().unwrap()));
        assert_eq!(
            parse(&["--connect-ethernet", "tap0"]).unwrap().udp_listen,
            None
        );
    }

    #[test]
    fn tcp_listener_opens_an_authority_only_connect_request() {
        let args = parse(&["--connect-tcp", "[2001:db8::1]:443"]).unwrap();
        assert_eq!(args.tcp_listen, Some("[::1]:18018".parse().unwrap()));
        assert_eq!(args.udp_listen, None);
        let request = args.request().unwrap();
        assert_eq!(request.method(), Method::CONNECT);
        assert_eq!(
            request.uri().authority().unwrap().as_str(),
            "[2001:db8::1]:443"
        );
        assert!(request.uri().scheme().is_none());
        assert!(request.uri().path_and_query().is_none());
        assert!(request.extensions().get::<Protocol>().is_none());
        assert!(!request.headers().contains_key("capsule-protocol"));

        let args = parse(&[
            "--connect-tcp",
            "127.0.0.1:443",
            "--tcp-listen",
            "127.0.0.1:8443",
        ])
        .unwrap();
        assert_eq!(args.tcp_listen, Some("127.0.0.1:8443".parse().unwrap()));
        assert!(parse(&[
            "--connect-udp",
            "127.0.0.1:53",
            "--tcp-listen",
            "[::1]:4433"
        ])
        .is_err());
        assert!(parse(&[
            "--connect-tcp",
            "127.0.0.1:443",
            "--connect-udp",
            "127.0.0.1:53"
        ])
        .is_err());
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
        let relay = "[::1]:443".parse().unwrap();
        assert_eq!(args.extra_paths(relay).unwrap().len(), 1);
        args.extra_source.push(args.extra_source[0]);
        assert!(args.extra_paths(relay).is_err());
        args.extra_source = vec!["192.0.2.2".parse().unwrap()];
        assert!(args.extra_paths(relay).is_err());
    }
}
