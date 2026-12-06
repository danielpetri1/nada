use crate::{args::RelayArgs, Error};
use noq::{crypto::rustls::QuicServerConfig, ServerConfig, TransportConfig, VarInt};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::{fs, io, sync::Arc, time::Duration};

const QLOG_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/qlog");

pub fn server_config(args: &RelayArgs) -> Result<ServerConfig, Error> {
    let certs = CertificateDer::pem_file_iter(&args.cert)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&args.key)?;

    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(crypto_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    tls.alpn_protocols.push(b"h3".to_vec());

    let mut transport = TransportConfig::default();
    transport
        .max_idle_timeout(Some(Duration::from_secs(120).try_into()?))
        .max_concurrent_bidi_streams(VarInt::from_u32(1000))
        .receive_window(VarInt::from_u32(8 * 1024 * 1024))
        .stream_receive_window(VarInt::from_u32(2 * 1024 * 1024))
        .datagram_receive_buffer_size(Some(1024 * 1024))
        .datagram_send_buffer_size(1024 * 1024);

    if args.qlog {
        fs::create_dir_all(QLOG_DIR).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("could not create qlog directory {QLOG_DIR}: {error}"),
            )
        })?;
        transport.qlog_from_path(QLOG_DIR, "nada");
    }

    let mut config = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    config.transport_config(Arc::new(transport));
    Ok(config)
}

fn crypto_provider() -> rustls::crypto::CryptoProvider {
    use rustls::crypto::aws_lc_rs;

    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
    provider
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::NamedGroup;

    #[test]
    fn only_the_hybrid_group_is_enabled() {
        let provider = crypto_provider();
        assert_eq!(provider.kx_groups.len(), 1);
        assert_eq!(provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }
}
