use super::{RelaySession, EXTRA_PATH_IDLE_TIMEOUT};
use futures_util::{FutureExt, StreamExt};
use noq::{Closed, Connection, ConnectionStats, Lagged, PathEvent, PathEvents, PathId, PathStatus};
use std::{collections::BTreeSet, sync::atomic::Ordering::Relaxed};

// noq aggregates lost packets across all paths, but exposes congestion events per path.
pub(super) struct Paths {
    pub events: PathEvents,
    active: BTreeSet<PathId>,
    retired_congestion_events: u64,
    missed_events: u64,
}

impl Paths {
    pub fn new(connection: &Connection) -> Self {
        Self {
            events: connection.path_events(),
            active: BTreeSet::from([PathId::ZERO]),
            retired_congestion_events: 0,
            missed_events: 0,
        }
    }

    pub fn handle(&mut self, connection: &Connection, event: Result<PathEvent, Lagged>) {
        let id = connection.stable_id();
        match event {
            Ok(PathEvent::Established { id: path_id, .. }) if path_id != PathId::ZERO => {
                self.active.insert(path_id);
                if let Some(path) = connection.path(path_id) {
                    // noq schedules by local status. Keep backups alive during primary path failure.
                    let _ = path.set_max_idle_timeout(Some(EXTRA_PATH_IDLE_TIMEOUT));
                    match path.set_status(PathStatus::Backup) {
                        Ok(_) => tracing::debug!(id, %path_id, "QUIC extra path established"),
                        Err(error) => {
                            tracing::debug!(id, %path_id, %error, "Could not set QUIC extra path status")
                        }
                    }
                }
            }
            Ok(PathEvent::Abandoned {
                id: path_id,
                reason,
                ..
            }) => {
                self.active.insert(path_id);
                tracing::debug!(id, %path_id, ?reason, "QUIC path abandoned");
            }
            Ok(PathEvent::Discarded { id, path_stats, .. }) => {
                self.active.remove(&id);
                self.retired_congestion_events += path_stats.congestion_events;
            }
            Ok(_) => {}
            Err(error) => {
                self.missed_events += error.0;
                tracing::warn!(id, %error, "Missed QUIC path events");
            }
        }
    }

    pub fn log_active(&self, connection: &Connection, session: &RelaySession) {
        let congestion_events = self
            .active
            .iter()
            .try_fold(self.retired_congestion_events, |count, &path| {
                Some(count + connection.path_stats(path)?.congestion_events)
            });
        self.log(session, &connection.stats(), congestion_events, None);
    }

    pub fn log_closed(&mut self, closed: &Closed, session: &RelaySession) {
        // A request or datagram error can end the HTTP loop before it reads the last path events.
        // Paths still present in the close snapshot are already accounted for there.
        while let Some(Some(event)) = self.events.next().now_or_never() {
            match event {
                Ok(PathEvent::Discarded { id, path_stats, .. })
                    if !closed.path_stats.iter().any(|(path, _)| *path == id) =>
                {
                    self.retired_congestion_events += path_stats.congestion_events;
                }
                Err(error) => self.missed_events += error.0,
                _ => {}
            }
        }
        let congestion_events = self.retired_congestion_events
            + closed
                .path_stats
                .iter()
                .map(|(_, p)| p.congestion_events)
                .sum::<u64>();
        self.log(
            session,
            &closed.stats,
            Some(congestion_events),
            Some(&closed.reason),
        );
    }

    fn log(
        &self,
        session: &RelaySession,
        stats: &ConnectionStats,
        congestion_events: Option<u64>,
        close_reason: Option<&noq::ConnectionError>,
    ) {
        tracing::info!(
            id = session.id, peer = %session.peer,
            sent_packets = stats.sent_packets,
            lost_packets = stats.lost_packets,
            congestion_events = congestion_events.filter(|_| self.missed_events == 0),
            missed_path_events = self.missed_events,
            datagram_drops_send_buffer_full = session.send_buffer_drops.load(Relaxed),
            close_reason = close_reason.map(tracing::field::display),
            "QUIC connection statistics"
        );
    }
}
