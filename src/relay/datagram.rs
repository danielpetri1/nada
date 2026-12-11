use super::{
    connect_error, message_error, stream_error, DownloadStats, RelaySession, RequestRecv,
    RequestSend, TunnelResult,
};
use crate::{
    args::Substrate,
    capsules::{Capsule, CapsuleDeframer},
    dgrams::{DatagramFlow, DatagramHeader},
};
use bytes::Buf;
use futures_util::FutureExt;
use h3::quic::StreamId;
use http::{HeaderValue, Response};
use std::{
    future::Future,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::Duration,
};
use tokio::{sync::watch, time::timeout};

pub struct Transport<'a> {
    pub connection: &'a noq::Connection,
    pub session: &'a RelaySession,
    pub settings: watch::Receiver<Option<bool>>,
    pub flow: DatagramFlow,
    pub substrate: Substrate,
    pub established_tunnels: &'a AtomicU64,
}

#[derive(Debug)]
pub struct DatagramsRequired;

impl Transport<'_> {
    pub async fn use_capsules(
        &mut self,
        required_size: Option<usize>,
        wait: Duration,
    ) -> Result<bool, DatagramsRequired> {
        let available = self
            .connection
            .max_datagram_size()
            .is_some_and(|size| required_size.is_none_or(|required| size >= required));
        use_capsules(self.substrate, available, &mut self.settings, wait).await
    }

    pub async fn accept(&self, send: &mut RequestSend) -> TunnelResult {
        let mut response = Response::new(());
        response
            .headers_mut()
            .insert("capsule-protocol", HeaderValue::from_static("?1"));
        send.send_response(response).await.map_err(stream_error)?;
        self.established_tunnels.fetch_add(1, Relaxed);
        Ok(())
    }
}

async fn use_capsules(
    substrate: Substrate,
    quic_datagrams_available: bool,
    settings: &mut watch::Receiver<Option<bool>>,
    connect_timeout: Duration,
) -> Result<bool, DatagramsRequired> {
    if substrate == Substrate::Reliable {
        return Ok(true);
    }

    // A request can arrive before the peer's SETTINGS on its separate control stream.
    let use_datagrams = quic_datagrams_available
        && matches!(
            timeout(connect_timeout, settings.wait_for(Option::is_some)).await,
            Ok(Ok(setting)) if *setting == Some(true)
        );
    if !use_datagrams && substrate == Substrate::Unreliable {
        return Err(DatagramsRequired);
    }
    Ok(!use_datagrams)
}

/// Where a datagram tunnel delivers what its client sends.
pub trait CapsuleSink {
    fn deliver(&mut self, capsule: Capsule<'_>) -> impl Future<Output = TunnelResult> + Send;
}

/// Feed `sink` until the client finishes the request stream. A QUIC DATAGRAM frame carries
/// the same HTTP Datagram as a DATAGRAM capsule, so both arrive as [`Capsule::Datagram`].
pub async fn from_client(
    receive: &mut RequestRecv,
    flow: &mut DatagramFlow,
    mut capsules: CapsuleDeframer,
    mut sink: impl CapsuleSink,
) -> TunnelResult {
    loop {
        tokio::select! {
            result = receive.recv_data() => {
                let Some(mut data) = result.map_err(stream_error)? else {
                    return capsules.finish().map_err(message_error);
                };
                while data.has_remaining() {
                    let mut chunk = data.chunk();
                    let len = chunk.len();
                    while !chunk.is_empty() {
                        if let Some(capsule) = capsules.read_capsule(&mut chunk).map_err(message_error)? {
                            sink.deliver(capsule).await?;
                        }
                    }
                    data.advance(len);
                }
            }
            Some(payload) = flow.recv() => sink.deliver(Capsule::Datagram(&payload)).await?,
        }
    }
}

pub struct DatagramSender<'a> {
    session: &'a RelaySession,
    header: DatagramHeader,
    stream_id: StreamId,
    max_size: Option<usize>,
    max_payload: usize,
}

impl<'a> DatagramSender<'a> {
    pub fn new(
        session: &'a RelaySession,
        header: DatagramHeader,
        stream_id: StreamId,
        max_size: Option<usize>,
        max_payload: usize,
    ) -> Self {
        Self {
            session,
            header,
            stream_id,
            max_size,
            max_payload,
        }
    }

    pub fn send(
        &mut self,
        connection: &noq::Connection,
        payload: &[u8],
        stats: &mut DownloadStats,
    ) -> TunnelResult {
        let payload_bytes = payload.len();
        let size = payload_bytes + self.header.len();

        // Most packets fit the last known limit. Check again before dropping one in case it grew.
        if payload_bytes > self.max_payload || self.max_size.is_some_and(|max| size > max) {
            self.max_size = connection.max_datagram_size();
        }
        if payload_bytes <= self.max_payload && self.max_size.is_none_or(|max| size <= max) {
            // Poll once: a pending send means the queue was full under noq's connection lock.
            // Drop this reply immediately so an accepted send cannot silently evict older ones.
            match connection
                .send_datagram_wait(self.header.encode(payload))
                .now_or_never()
            {
                Some(Ok(())) => {
                    stats.bytes += payload_bytes as u64;
                    return Ok(());
                }
                None => {
                    self.session.send_buffer_drops.fetch_add(1, Relaxed);
                    self.session
                        .relay
                        .datagram_drops
                        .send_buffer_full
                        .fetch_add(1, Relaxed);
                    return Ok(());
                }
                Some(Err(noq::SendDatagramError::TooLarge)) => {
                    // Noq can reject a send if the live limit fell since the last check.
                    self.max_size = connection.max_datagram_size();
                }
                Some(Err(error)) => return Err(connect_error(error)),
            }
        }

        stats.oversized_datagrams = stats.oversized_datagrams.saturating_add(1);
        if stats.oversized_datagrams == 1 {
            let max_payload_bytes = self
                .max_size
                .and_then(|max| max.checked_sub(self.header.len()))
                .map(|max| max.min(self.max_payload));
            tracing::warn!(
                id = connection.stable_id(),
                stream_id = %self.stream_id,
                payload_bytes,
                max_payload_bytes,
                "Dropping oversized tunnel reply"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn selects_the_reply_transport_for_each_substrate() {
        for (substrate, quic, http, expected) in [
            (Substrate::Auto, true, Some(true), Some(false)),
            (Substrate::Auto, true, Some(false), Some(true)),
            (Substrate::Auto, false, Some(true), Some(true)),
            (Substrate::Auto, true, None, Some(true)),
            (Substrate::Reliable, true, Some(true), Some(true)),
            (Substrate::Unreliable, true, Some(true), Some(false)),
            (Substrate::Unreliable, true, Some(false), None),
            (Substrate::Unreliable, false, Some(true), None),
            (Substrate::Unreliable, true, None, None),
        ] {
            let (_send, mut settings) = watch::channel(http);
            assert_eq!(
                use_capsules(substrate, quic, &mut settings, Duration::ZERO)
                    .await
                    .ok(),
                expected
            );
        }
    }

    #[tokio::test]
    async fn waits_for_peer_datagram_settings_before_selecting_a_mode() {
        let (send, mut settings) = watch::channel(None);
        let mode = use_capsules(Substrate::Auto, true, &mut settings, Duration::from_secs(5));
        let peer_settings = async {
            tokio::task::yield_now().await;
            send.send(Some(true)).unwrap();
        };

        let (capsules, ()) = tokio::join!(mode, peer_settings);
        assert!(!capsules.unwrap());
    }
}
