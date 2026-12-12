use tokio::net::TcpStream;

/// Abort the local TCP connection if forwarding fails or is cancelled.
pub struct TcpTunnelSocket {
    pub stream: TcpStream,
    finished: bool,
}

impl TcpTunnelSocket {
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            finished: false,
        }
    }

    pub fn finish(mut self) {
        self.finished = true;
    }
}

impl Drop for TcpTunnelSocket {
    fn drop(&mut self) {
        // RFC 9114 §4.4 requires a TCP reset when the tunnel fails.
        if !self.finished {
            if let Err(error) = self.stream.set_zero_linger() {
                tracing::debug!(%error, "Could not configure TCP reset on close");
            }
        }
    }
}
