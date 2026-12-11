use crate::{args::RelayArgs, Error};
use noq::{crypto::rustls::QuicServerConfig, ServerConfig, TransportConfig, VarInt};
use rustls::{
    crypto::{aws_lc_rs, CryptoProvider},
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    KeyLog,
};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    env,
    fmt::Write as _,
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

const QLOG_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/qlog");
const TLS_KEY_LOG_PATH: &str = "secrets/tls-relay.key";
const DEFAULT_TLS_CURVES_LIST: &str = "X25519MLKEM768:SecP256r1MLKEM768";
// Leave space for QUIC and HTTP Datagram headers around a 1200-byte inner packet.
const INITIAL_MTU: u16 = 1280;

pub fn server_config(args: &RelayArgs) -> Result<ServerConfig, Error> {
    let provider = match env::var("TLS_CURVES_LIST") {
        Ok(curves) => crypto_provider(&curves),
        Err(env::VarError::NotPresent) => crypto_provider(DEFAULT_TLS_CURVES_LIST),
        Err(error) => Err(format!("invalid TLS_CURVES_LIST: {error}").into()),
    }?;
    let certs = CertificateDer::pem_file_iter(&args.cert)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&args.key)?;

    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    tls.alpn_protocols.push(b"h3".to_vec());
    if args.log_keys {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(TLS_KEY_LOG_PATH);
        let key_log = TlsKeyLog::open(&path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "could not set up TLS key logging at {}: {error}",
                    path.display()
                ),
            )
        })?;
        tls.key_log = Arc::new(key_log);
        tracing::warn!(
            path = TLS_KEY_LOG_PATH,
            "TLS key logging is enabled. Secrets can decrypt captured relay traffic."
        );
    }

    let transport = transport_config(args)?;

    let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

fn transport_config(args: &RelayArgs) -> Result<TransportConfig, Error> {
    let mut transport = TransportConfig::default();
    transport
        .initial_mtu(INITIAL_MTU)
        .max_idle_timeout(Some(Duration::from_secs(120).try_into()?))
        .max_concurrent_bidi_streams(VarInt::from_u32(1000))
        .receive_window(VarInt::from_u32(8 * 1024 * 1024))
        .stream_receive_window(VarInt::from_u32(2 * 1024 * 1024))
        .datagram_receive_buffer_size(Some(1024 * 1024))
        .datagram_send_buffer_size(1024 * 1024)
        .congestion_controller_factory(args.cc.factory());

    if args.multipath {
        transport
            .max_concurrent_multipath_paths(args.max_paths)
            .default_path_keep_alive_interval(Some(Duration::from_secs(1)))
            .default_path_max_idle_timeout(Some(Duration::from_secs(3)));
    }

    if args.qlog {
        fs::create_dir_all(QLOG_DIR).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("could not create qlog directory {QLOG_DIR}: {error}"),
            )
        })?;
        transport.qlog_from_path(QLOG_DIR, "nada");
    }

    Ok(transport)
}

#[derive(Debug)]
struct TlsKeyLog(Mutex<File>);

impl TlsKeyLog {
    fn open(path: &Path) -> io::Result<Self> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        options.mode(0o600);
        let file = options.open(path)?;
        #[cfg(unix)]
        file.set_permissions(fs::Permissions::from_mode(0o600))?;

        Ok(Self(Mutex::new(file)))
    }
}

impl KeyLog for TlsKeyLog {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        let mut line = String::from(label);
        for bytes in [client_random, secret] {
            line.push(' ');
            for byte in bytes {
                write!(line, "{byte:02x}").expect("writing to a string cannot fail");
            }
        }
        line.push('\n');

        if let Err(error) = self.0.lock().unwrap().write_all(line.as_bytes()) {
            tracing::warn!(%error, "Could not write to TLS key log");
        }
    }
}

fn crypto_provider(curves: &str) -> Result<CryptoProvider, Error> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = curves
        .split(':')
        .map(|curve| {
            let name = match curve {
                "P-256" | "prime256v1" => "secp256r1",
                "P-384" => "secp384r1",
                _ => curve,
            };
            aws_lc_rs::ALL_KX_GROUPS
                .iter()
                .copied()
                .find(|group| {
                    group
                        .name()
                        .as_str()
                        .is_some_and(|supported| supported.eq_ignore_ascii_case(name))
                })
                .ok_or_else(|| format!("invalid TLS_CURVES_LIST: unsupported group {curve:?}"))
        })
        .collect::<Result<_, _>>()?;
    Ok(provider)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn both_hybrid_groups_are_enabled_by_default() {
        let provider = crypto_provider(DEFAULT_TLS_CURVES_LIST).unwrap();
        assert_eq!(provider.kx_groups.len(), 2);
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert_eq!(provider.kx_groups[1].name(), NamedGroup::secp256r1MLKEM768);
    }

    #[test]
    fn configured_groups_replace_the_default() {
        let provider = crypto_provider("X25519:P-256:P-384").unwrap();
        let groups: Vec<_> = provider
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(
            groups,
            [
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1
            ]
        );
    }

    #[test]
    fn invalid_group_lists_are_rejected() {
        for curves in ["", "X25519:", "X25519MLKEM768:invalid"] {
            assert!(crypto_provider(curves).is_err(), "{curves:?}");
        }
    }

    #[test]
    fn transport_config_accepts_every_congestion_controller() {
        use crate::args::{Cli, Command};
        use clap::Parser;

        for cc in ["bbr3", "cubic", "newreno"] {
            let Command::Relay(args) = Cli::try_parse_from([
                "nada",
                "relay",
                "--cert",
                "unused-cert",
                "--key",
                "unused-key",
                "--cc",
                cc,
            ])
            .unwrap()
            .command;
            assert!(transport_config(&args).is_ok(), "{cc}");
        }
    }
}
