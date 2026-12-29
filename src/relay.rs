mod datagram;
mod packet;
mod socket;
mod stats;
mod tcp;
mod udp;

use crate::{
    args::{RelayArgs, RelayTunnels},
    destination::{masque_target, tcp_target, usable_address, Destination},
    dgrams::{DatagramDrops, DatagramRouter, StreamWatch},
    h3_noq::{self, RequestControl},
    prios::Priority,
    tls,
    token::TokenDb,
    Error,
};
use bytes::Bytes;
use futures_util::StreamExt;
use h3::{
    error::{Code, StreamError},
    ext::Protocol,
    frame::FrameStream,
    quic::StreamId,
    server::{self, RequestResolver, RequestStream},
    stream::BufRecvStream,
    ConnectionState,
};
use http::{header, HeaderValue, Method, Request, Response, StatusCode};
use noq::{Endpoint, VarInt};
use std::{
    borrow::Cow,
    future::{pending, poll_fn},
    io,
    net::SocketAddr,
    pin::pin,
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{net::lookup_host, sync::watch, task::JoinSet, time};

type H3 = server::Connection<h3_noq::Connection, Bytes>;
type Resolver = RequestResolver<h3_noq::Connection, Bytes>;
type RequestSend = RequestStream<h3_noq::SendStream<Bytes>, Bytes>;
type RequestRecv = RequestStream<h3_noq::RecvStream, Bytes>;
type TunnelResult = Result<(), (Code, Error)>;

const DATAGRAM_READ_BATCH: usize = 32;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(60);
const EXTRA_PATH_IDLE_TIMEOUT: Duration = Duration::from_secs(10);

struct RelayState {
    args: RelayArgs,
    tokens: Option<TokenDb>,
    h3_connections: AtomicU64,
    tcp_tunnels: AtomicU64,
    udp_tunnels: AtomicU64,
    ip_tunnels: AtomicU64,
    ethernet_tunnels: AtomicU64,
    datagram_drops: DatagramDrops,
}

impl RelayState {
    fn authorizes(&self, headers: &http::HeaderMap, client_authenticated: bool) -> bool {
        if self.args.client_ca.is_some() && client_authenticated {
            return true;
        }
        match &self.tokens {
            Some(tokens) => tokens.authorizes(headers),
            None => self.args.client_ca.is_none(),
        }
    }
}

struct RelaySession {
    id: usize,
    peer: SocketAddr,
    relay: Arc<RelayState>,
    router: DatagramRouter,
    send_buffer_drops: AtomicU64,
}

fn heartbeat_interval() -> time::Interval {
    let mut interval = time::interval_at(
        time::Instant::now() + HEARTBEAT_INTERVAL,
        HEARTBEAT_INTERVAL,
    );
    interval.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    interval
}

pub async fn serve(args: RelayArgs) -> Result<(), Error> {
    args.tunnels.validate_interfaces()?;
    let tokens = match args.token_file() {
        Some(path) => Some(TokenDb::open(path.to_owned()).await?),
        None => None,
    };
    if args.client_ca.is_none()
        && tokens.is_none()
        && (args.tunnels.sites().next().is_some() || !args.tunnels.ethernet.is_empty())
    {
        tracing::warn!("LAN access without client authentication. Use --client-ca to restrict access to trusted gateways.");
    }
    let endpoint = socket::endpoint(&args, tls::server_config(&args)?)?;
    tracing::info!(
        address = %endpoint.local_addr()?,
        token_required = tokens.is_some(),
        substrate = %args.substrate,
        cc = %args.cc,
        multipath = args.multipath,
        "HTTP/3 relay listening"
    );

    let relay = Arc::new(RelayState {
        tokens,
        args,
        h3_connections: AtomicU64::default(),
        tcp_tunnels: AtomicU64::default(),
        udp_tunnels: AtomicU64::default(),
        ip_tunnels: AtomicU64::default(),
        ethernet_tunnels: AtomicU64::default(),
        datagram_drops: DatagramDrops::default(),
    });
    log_heartbeat(&endpoint, &relay);
    let mut heartbeat = heartbeat_interval();
    let mut connections = JoinSet::new();
    let mut stopped = pin!(crate::stopped());
    loop {
        tokio::select! {
            result = &mut stopped => {
                result?;
                break;
            }
            _ = heartbeat.tick() => {
                log_heartbeat(&endpoint, &relay);
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                let relay = relay.clone();
                connections.spawn(async move {
                    let peer = incoming.remote_address();
                    if let Err(error) = accept_connection(incoming, relay).await {
                        tracing::debug!(%peer, %error, "HTTP/3 connection ended");
                    }
                });
            }
            Some(result) = connections.join_next() => {
                if let Err(error) = result {
                    tracing::warn!(%error, "Connection task failed");
                }
            }
        }
    }

    endpoint.close(h3_code(Code::H3_NO_ERROR), b"Relay shutting down");
    endpoint.wait_idle().await;
    while let Some(result) = connections.join_next().await {
        if let Err(error) = result {
            tracing::warn!(%error, "Connection task failed");
        }
    }
    log_heartbeat(&endpoint, &relay);
    Ok(())
}

fn log_heartbeat(endpoint: &Endpoint, relay: &RelayState) {
    tracing::info!(
        open_quic_connections = endpoint.open_connections(),
        h3_connections = relay.h3_connections.load(Relaxed),
        tcp_tunnels = relay.tcp_tunnels.load(Relaxed),
        udp_tunnels = relay.udp_tunnels.load(Relaxed),
        ip_tunnels = relay.ip_tunnels.load(Relaxed),
        ethernet_tunnels = relay.ethernet_tunnels.load(Relaxed),
        datagram_drops_send_buffer_full = relay.datagram_drops.send_buffer_full.load(Relaxed),
        datagram_drops_no_route = relay.datagram_drops.no_route.load(Relaxed),
        datagram_drops_queue_full = relay.datagram_drops.queue_full.load(Relaxed),
        datagram_drops_invalid_context = relay.datagram_drops.invalid_context.load(Relaxed),
    );
}

async fn accept_connection(incoming: noq::Incoming, relay: Arc<RelayState>) -> Result<(), Error> {
    let peer = incoming.remote_address();
    let connection = incoming.await?;
    let id = connection.stable_id();
    let session = Arc::new(RelaySession {
        id,
        peer,
        relay,
        router: DatagramRouter::new(id),
        send_buffer_drops: AtomicU64::default(),
    });
    let mut paths = stats::Paths::new(&connection);
    let result = serve_connection(&connection, &session, &mut paths).await;
    let closed = connection.on_closed();
    drop(connection);
    let closed = closed.await;
    paths.log_closed(&closed, &session);
    result
}

async fn serve_connection(
    connection: &noq::Connection,
    session: &Arc<RelaySession>,
    paths: &mut stats::Paths,
) -> Result<(), Error> {
    let multipath = connection.is_multipath_enabled();
    let mut http = server::builder()
        .enable_extended_connect(true)
        .enable_datagram(true)
        .max_field_section_size(16 * 1024)
        .build(h3_noq::Connection::new(connection.clone()))
        .await?;

    let id = session.id;
    session.relay.h3_connections.fetch_add(1, Relaxed);
    tracing::debug!(id, peer = %session.peer, multipath, "HTTP/3 connection accepted");
    let mut heartbeat = heartbeat_interval();
    let (settings_send, mut settings) = watch::channel(None);
    let mut peer_datagrams = None;
    let mut datagrams = [const { Bytes::new() }; DATAGRAM_READ_BATCH];
    let mut requests = JoinSet::new();
    loop {
        tokio::select! {
            Some(event) = paths.events.next(), if multipath => {
                paths.handle(connection, event);
            }
            _ = heartbeat.tick() => {
                paths.log_active(connection, session);
            }
            accepted = accept_request(&mut http, &settings_send) => {
                let Some((resolver, control)) = accepted? else {
                    http.shutdown(0).await?;
                    return Ok(());
                };
                let stream_id = resolver.frame_stream.id();
                let watch = session.router.watch_stream(stream_id);
                let session = session.clone();
                let connection = connection.clone();
                let settings = settings.clone();
                requests.spawn(async move {
                    if let Err(error) =
                        serve_request(resolver, control, &session, connection, settings, watch).await
                    {
                        tracing::debug!(id, stream_id = %stream_id, %error, "Tunnel ended");
                    }
                });
            }
            Ok(()) = settings.changed(), if peer_datagrams.is_none() => {
                peer_datagrams = *settings.borrow_and_update();
            }
            received = connection.read_many_datagrams(&mut datagrams), if peer_datagrams == Some(true) => {
                let count = received?;
                if let Err(error) = session.router.route(
                    datagrams[..count].iter_mut().map(std::mem::take),
                    &session.relay.datagram_drops,
                ) {
                    connection.close(h3_code(Code::H3_DATAGRAM_ERROR), b"Invalid HTTP Datagram");
                    return Err(h3::error::internal_error::ErrorOrigin::from(error).into());
                }
            }
            Some(result) = requests.join_next() => {
                if let Err(error) = result {
                    tracing::warn!(id, %error, "Request task failed");
                }
            }
        }
    }
}

async fn accept_request(
    http: &mut H3,
    settings: &watch::Sender<Option<bool>>,
) -> Result<Option<(Resolver, RequestControl)>, h3::error::ConnectionError> {
    poll_fn(|cx| {
        // The control stream can progress even when no new request is ready.
        let accepted = http.poll_accept_request_stream(cx);
        if settings.borrow().is_none() {
            if let Cow::Borrowed(peer) = http.settings() {
                settings.send_replace(Some(peer.enable_datagram()));
            }
        }
        accepted.map_ok(|stream| {
            stream.map(|stream| {
                let control = http
                    .inner
                    .conn
                    .take_request_control()
                    .expect("accepted request has transport controls");
                let resolver = http.create_resolver(FrameStream::new(BufRecvStream::new(stream)));
                (resolver, control)
            })
        })
    })
    .await
}

async fn serve_request(
    resolver: Resolver,
    control: RequestControl,
    session: &RelaySession,
    connection: noq::Connection,
    settings: watch::Receiver<Option<bool>>,
    watch: StreamWatch,
) -> Result<(), Error> {
    let relay = &session.relay;
    let (request, stream) = resolver.resolve_request().await?;
    let stream_id = stream.id();
    let id = connection.stable_id();
    let priority = Priority::from_headers(request.headers());
    let stopped = control.set_priority(priority);
    let (mut send, mut receive) = stream.split();
    let tunnels = &relay.args.tunnels;
    let target = if relay.authorizes(request.headers(), connection.peer_identity().is_some()) {
        request_target(&request, tunnels)
    } else {
        Err(
            if request.headers().contains_key(header::PROXY_AUTHORIZATION) {
                StatusCode::PROXY_AUTHENTICATION_REQUIRED
            } else {
                StatusCode::UNAUTHORIZED
            },
        )
    };
    let destination = match target {
        Ok(destination) => destination,
        Err(status) => {
            tracing::info!(id, %stream_id, peer = %session.peer, status = status.as_u16(), "Request refused");
            reply(&mut send, &mut receive, status, None).await?;
            return Ok(());
        }
    };

    let transport = |established_tunnels, watch: StreamWatch| datagram::Transport {
        connection: &connection,
        session,
        settings,
        flow: watch.route.into_flow(),
        substrate: relay.args.substrate,
        established_tunnels,
    };

    let result = tokio::select! {
        result = async {
            match destination {
                RequestTarget::Tcp(destination) => {
                    tcp::forward(destination, session, &mut send, &mut receive, watch).await
                }
                RequestTarget::Udp(destination) => {
                    udp::forward(destination, &relay.args, &mut send, &mut receive, transport(&relay.udp_tunnels, watch)).await
                }
                RequestTarget::Ip => {
                    packet::forward(tunnels.remote_access(), &relay.args, &mut send, &mut receive, transport(&relay.ip_tunnels, watch)).await
                }
                RequestTarget::Site => {
                    packet::forward(tunnels.sites(), &relay.args, &mut send, &mut receive, transport(&relay.ip_tunnels, watch)).await
                }
                RequestTarget::Ethernet => {
                    packet::forward(tunnels.ethernet.iter(), &relay.args, &mut send, &mut receive, transport(&relay.ethernet_tunnels, watch)).await
                }
            }
        } => result,
        error = peer_cancelled(stopped) => Err(error),
    };

    if let Err((code, error)) = result {
        receive.stop_sending(code);
        send.stop_stream(code);
        return Err(error);
    }
    Ok(())
}

async fn peer_cancelled(stopped: noq::Stopped) -> (Code, Error) {
    match stopped.await {
        Ok(Some(code)) => (
            peer_close_code(code.into_inner().into()),
            io::Error::new(
                io::ErrorKind::ConnectionAborted,
                format!("peer sent STOP_SENDING with code {code}"),
            )
            .into(),
        ),
        Ok(None) => pending().await, // The response finished cleanly. The TCP upload can continue.
        Err(error) => connect_error(error),
    }
}

async fn reply(
    send: &mut RequestSend,
    receive: &mut RequestRecv,
    status: StatusCode,
    proxy_status: Option<&'static str>,
) -> Result<(), StreamError> {
    let mut response = Response::new(());
    *response.status_mut() = status;
    if status == StatusCode::UNAUTHORIZED {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    if status == StatusCode::PROXY_AUTHENTICATION_REQUIRED {
        response.headers_mut().insert(
            header::PROXY_AUTHENTICATE,
            HeaderValue::from_static("Bearer"),
        );
    }
    if let Some(value) = proxy_status {
        response
            .headers_mut()
            .insert("proxy-status", HeaderValue::from_static(value));
    }
    send.send_response(response).await?;
    receive.stop_sending(Code::H3_NO_ERROR);
    send.finish().await
}

fn connect_error(error: impl Into<Error>) -> (Code, Error) {
    (Code::H3_CONNECT_ERROR, error.into())
}

fn message_error(error: io::Error) -> (Code, Error) {
    (Code::H3_MESSAGE_ERROR, error.into())
}

fn stream_error(error: StreamError) -> (Code, Error) {
    match error {
        StreamError::RemoteTerminate { code } => (peer_close_code(code), error.into()),
        _ => connect_error(error),
    }
}

fn peer_close_code(code: Code) -> Code {
    match code {
        Code::H3_REQUEST_CANCELLED => code,
        // RFC 9114 §8.1 treats unknown and unexpected codes as H3_NO_ERROR.
        _ => Code::H3_NO_ERROR,
    }
}

struct TunnelStats {
    id: usize,
    stream_id: StreamId,
    started: Instant,
    upload_bytes: u64,
    download: DownloadStats,
}

#[derive(Default)]
struct DownloadStats {
    bytes: u64,
    oversized_datagrams: u64,
}

impl TunnelStats {
    fn new(id: usize, stream_id: StreamId) -> Self {
        Self {
            id,
            stream_id,
            started: Instant::now(),
            upload_bytes: 0,
            download: DownloadStats::default(),
        }
    }
}

impl Drop for TunnelStats {
    fn drop(&mut self) {
        tracing::debug!(
            id = self.id,
            stream_id = %self.stream_id,
            duration_ms = self.started.elapsed().as_secs_f64() * 1_000.0,
            upload_bytes = self.upload_bytes,
            download_bytes = self.download.bytes,
            oversized_datagrams = self.download.oversized_datagrams,
            "Tunnel traffic"
        );
    }
}

fn h3_code(code: Code) -> VarInt {
    VarInt::from_u64(code.value()).expect("valid HTTP/3 code")
}

#[derive(Debug, PartialEq, Eq)]
enum RequestTarget {
    Tcp(Destination),
    Udp(Destination),
    Ip,
    Site,
    Ethernet,
}

fn request_target(
    request: &Request<()>,
    tunnels: &RelayTunnels,
) -> Result<RequestTarget, StatusCode> {
    let uri = request.uri();
    let protocol = request.extensions().get::<Protocol>();
    if request.method() != Method::CONNECT {
        return Err(match *request.method() {
            Method::GET | Method::HEAD => StatusCode::NOT_FOUND,
            _ => StatusCode::METHOD_NOT_ALLOWED,
        });
    }

    let target = match protocol {
        None if uri.scheme().is_none() && uri.path_and_query().is_none() => uri
            .authority()
            .and_then(|authority| tcp_target(authority.as_str()))
            .map(RequestTarget::Tcp),
        Some(
            &protocol @ (Protocol::CONNECT_UDP | Protocol::CONNECT_IP | Protocol::CONNECT_ETHERNET),
        ) => {
            if uri.scheme_str() != Some("https")
                || uri.authority().is_none()
                || uri.query().is_some()
                || [
                    header::CONTENT_LENGTH,
                    header::CONTENT_TYPE,
                    header::TRANSFER_ENCODING,
                ]
                .iter()
                .any(|name| request.headers().contains_key(name))
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            match protocol {
                Protocol::CONNECT_UDP => masque_target(uri.path()).map(RequestTarget::Udp),
                Protocol::CONNECT_IP if uri.path() == crate::packet::SITE_PATH => {
                    Some(RequestTarget::Site)
                }
                Protocol::CONNECT_IP if ip_path(uri.path()) => Some(RequestTarget::Ip),
                Protocol::CONNECT_ETHERNET if ethernet_path(uri.path()) => {
                    Some(RequestTarget::Ethernet)
                }
                _ => None,
            }
        }
        None => None,
        Some(_) => return Err(StatusCode::METHOD_NOT_ALLOWED),
    }
    .ok_or(StatusCode::BAD_REQUEST)?;
    let (destination, ports) = match &target {
        RequestTarget::Tcp(destination) => (destination, &tunnels.tcp),
        RequestTarget::Udp(destination) => (destination, &tunnels.udp),
        RequestTarget::Ip | RequestTarget::Site | RequestTarget::Ethernet => return Ok(target),
    };
    if !ports.iter().any(|rule| rule.allows(destination.port())) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(target)
}

fn ip_path(path: &str) -> bool {
    match path.strip_prefix("/.well-known/masque/ip") {
        Some("" | "/") => true, // Full-tunnel URI used by the paper's client.
        Some(suffix) => {
            let wildcard = |s: &str| s == "*" || s.eq_ignore_ascii_case("%2A");
            let Some((target, protocol)) = suffix
                .strip_prefix('/')
                .and_then(|s| s.strip_suffix('/'))
                .and_then(|s| s.split_once('/'))
            else {
                return false;
            };
            wildcard(target) && wildcard(protocol)
        }
        None => false,
    }
}

/// The URI Template has no variables. The paper's client omits the trailing slash.
fn ethernet_path(path: &str) -> bool {
    matches!(
        path.strip_prefix("/.well-known/masque/ethernet"),
        Some("" | "/")
    )
}

async fn resolve_hostname(
    host: &str,
    port: u16,
) -> io::Result<(SocketAddr, impl Iterator<Item = SocketAddr> + '_)> {
    let mut addresses = lookup_host((host, port)).await?.filter(usable_address);
    let first = addresses.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "hostname resolved to no usable addresses",
        )
    })?;
    Ok((first, addresses))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn client_certificates_and_tokens_grant_access_independently() {
        use crate::args::{Cli, Command};
        use aws_lc_rs::digest::{digest, SHA256};
        use clap::{CommandFactory, FromArgMatches};
        use http::header::AUTHORIZATION;

        let path = std::env::temp_dir().join(format!(
            "nada-auth-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        std::io::Write::write_all(
            &mut file,
            hex::encode(digest(&SHA256, b"External.ABC-012_~+/==")).as_bytes(),
        )
        .unwrap();
        let tokens = TokenDb::open(path.clone()).await;
        std::fs::remove_file(path).unwrap();

        let command =
            Cli::command().mut_subcommand("relay", |cmd| cmd.mut_args(|arg| arg.env(None)));
        let matches = command
            .try_get_matches_from([
                "nada",
                "relay",
                "--cert",
                "unused",
                "--key",
                "unused",
                "--connect-udp",
                "53",
            ])
            .unwrap();
        let Command::Relay(args) = Cli::from_arg_matches(&matches).unwrap().command else {
            unreachable!()
        };
        let mut relay = RelayState {
            args: *args,
            tokens: Some(tokens.unwrap()),
            h3_connections: AtomicU64::default(),
            tcp_tunnels: AtomicU64::default(),
            udp_tunnels: AtomicU64::default(),
            ip_tunnels: AtomicU64::default(),
            ethernet_tunnels: AtomicU64::default(),
            datagram_drops: DatagramDrops::default(),
        };
        let missing = http::HeaderMap::new();
        let mut valid = http::HeaderMap::new();
        valid.insert(
            AUTHORIZATION,
            "Bearer External.ABC-012_~+/==".parse().unwrap(),
        );
        let mut invalid = http::HeaderMap::new();
        invalid.insert(AUTHORIZATION, "Bearer wrong".parse().unwrap());

        for certificates in [false, true] {
            relay.args.client_ca = certificates.then(|| "unused-ca".into());
            for client_authenticated in [false, true] {
                assert!(relay.authorizes(&valid, client_authenticated));
                for headers in [&missing, &invalid] {
                    assert_eq!(
                        relay.authorizes(headers, client_authenticated),
                        certificates && client_authenticated
                    );
                }
            }
        }

        relay.tokens = None;
        for certificates in [false, true] {
            relay.args.client_ca = certificates.then(|| "unused-ca".into());
            for client_authenticated in [false, true] {
                assert_eq!(
                    relay.authorizes(&valid, client_authenticated),
                    !certificates || client_authenticated
                );
                assert_eq!(
                    relay.authorizes(&missing, client_authenticated),
                    !certificates || client_authenticated
                );
            }
        }
    }

    fn request(uri: &str, protocol: Option<Protocol>) -> Request<()> {
        let mut request = Request::connect(uri).body(()).unwrap();
        if let Some(protocol) = protocol {
            request.extensions_mut().insert(protocol);
        }
        request
    }

    #[test]
    fn tcp_and_udp_check_separate_port_lists_before_resolution() {
        let tunnels = RelayTunnels {
            tcp: vec!["443".parse().unwrap()],
            udp: vec!["53".parse().unwrap()],
            ..Default::default()
        };
        let tcp = request("dns.example:443", None);
        let udp = request(
            "https://relay.example/.well-known/masque/udp/dns.example/53/",
            Some(Protocol::CONNECT_UDP),
        );
        assert_eq!(
            request_target(&tcp, &tunnels),
            Ok(RequestTarget::Tcp(Destination::Hostname {
                host: "dns.example".into(),
                port: 443
            }))
        );
        assert!(matches!(
            request_target(&udp, &tunnels),
            Ok(RequestTarget::Udp(_))
        ));
        for req in [
            request("192.0.2.1:53", None),
            request("dns.example:53", None),
            request(
                "https://relay.example/.well-known/masque/udp/192.0.2.1/443/",
                Some(Protocol::CONNECT_UDP),
            ),
            request(
                "https://relay.example/.well-known/masque/udp/dns.example/443/",
                Some(Protocol::CONNECT_UDP),
            ),
        ] {
            assert_eq!(request_target(&req, &tunnels), Err(StatusCode::FORBIDDEN));
        }
        let udp_only = RelayTunnels {
            udp: vec!["all".parse().unwrap()],
            ..Default::default()
        };
        let tcp_only = RelayTunnels {
            tcp: vec!["all".parse().unwrap()],
            ..Default::default()
        };
        assert_eq!(request_target(&tcp, &udp_only), Err(StatusCode::FORBIDDEN));
        assert_eq!(request_target(&udp, &tcp_only), Err(StatusCode::FORBIDDEN));
    }

    #[test]
    fn connect_ip_site_uses_its_own_path() {
        assert_eq!(
            request_target(
                &request("https://relay.example/corp", Some(Protocol::CONNECT_IP)),
                &RelayTunnels::default()
            ),
            Ok(RequestTarget::Site)
        );
    }

    #[test]
    fn extended_connect_matches_the_protocol_and_path() {
        let allowed = RelayTunnels {
            udp: vec!["53".parse().unwrap()],
            ..Default::default()
        };
        let uri = "https://relay.example/.well-known/masque/udp/192.0.2.1/53/";
        let udp = request(uri, Some(Protocol::CONNECT_UDP));
        assert_eq!(
            request_target(&udp, &allowed),
            Ok(RequestTarget::Udp(Destination::Address(
                "192.0.2.1:53".parse().unwrap()
            )))
        );
        assert_eq!(
            request_target(&request(uri, None), &allowed),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            request_target(&request(uri, Some(Protocol::CONNECT_IP)), &allowed),
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn connect_ip_accepts_full_tunnel_paths() {
        for path in ["ip", "ip/*/*/", "ip/%2A/%2a/"] {
            let uri = format!("https://relay.example/.well-known/masque/{path}");
            let req = request(&uri, Some(Protocol::CONNECT_IP));
            assert_eq!(
                request_target(&req, &RelayTunnels::default()),
                Ok(RequestTarget::Ip)
            );
        }
        for path in ["ip/192.0.2.1/*/", "ip/*/17/", "ipx", "ip/*/*/?id=1"] {
            let uri = format!("https://relay.example/.well-known/masque/{path}");
            assert_eq!(
                request_target(
                    &request(&uri, Some(Protocol::CONNECT_IP)),
                    &RelayTunnels::default()
                ),
                Err(StatusCode::BAD_REQUEST)
            );
        }
    }

    #[test]
    fn connect_ethernet_accepts_the_well_known_path() {
        let target = |path: &str, protocol| {
            let uri = format!("https://relay.example/.well-known/masque/{path}");
            request_target(&request(&uri, Some(protocol)), &RelayTunnels::default())
        };
        for path in ["ethernet/", "ethernet"] {
            assert_eq!(
                target(path, Protocol::CONNECT_ETHERNET),
                Ok(RequestTarget::Ethernet)
            );
            assert_eq!(
                target(path, Protocol::CONNECT_IP),
                Err(StatusCode::BAD_REQUEST)
            );
        }
        for path in ["ethernet/1/", "ethernetx", "ethernet/?vlan=1", "ip/*/*/"] {
            assert_eq!(
                target(path, Protocol::CONNECT_ETHERNET),
                Err(StatusCode::BAD_REQUEST),
                "{path}"
            );
        }
        assert_eq!(
            request_target(
                &request(
                    "http://relay.example/.well-known/masque/ethernet/",
                    Some(Protocol::CONNECT_ETHERNET)
                ),
                &RelayTunnels::default()
            ),
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn capsule_requests_reject_message_content_fields() {
        let mut request = request(
            "https://relay.example/.well-known/masque/udp/192.0.2.1/53/",
            Some(Protocol::CONNECT_UDP),
        );
        request
            .headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        assert_eq!(
            request_target(&request, &RelayTunnels::default()),
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn peer_termination_preserves_http_cancellation_and_normalizes_unknown_codes() {
        for (code, expected) in [
            (Code::H3_REQUEST_CANCELLED, Code::H3_REQUEST_CANCELLED),
            (Code::H3_NO_ERROR, Code::H3_NO_ERROR),
            (Code::from(0), Code::H3_NO_ERROR),
        ] {
            assert_eq!(peer_close_code(code), expected);
            assert_eq!(
                stream_error(StreamError::RemoteTerminate { code }).0,
                expected
            );
        }
    }
}
