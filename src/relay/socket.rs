use crate::args::RelayArgs;
use noq::{Endpoint, EndpointConfig, ServerConfig, TokioRuntime};
use socket2::{Domain, Protocol, Socket, Type};
use std::{io, sync::Arc};

pub(super) fn endpoint(args: &RelayArgs, config: ServerConfig) -> io::Result<Endpoint> {
    let addr = args.listen;
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        if let Err(error) = socket.set_only_v6(false) {
            tracing::debug!(%error, "Could not make endpoint socket dual-stack");
        }
    }
    let effective = configure_recv_buffer(&socket, args.udp_recv_buffer)?;
    tracing::info!(
        requested_bytes = args.udp_recv_buffer,
        effective_bytes = effective,
        "Endpoint SO_RCVBUF"
    );
    #[cfg(target_os = "linux")]
    if effective < expected_recv_buffer(args.udp_recv_buffer) {
        tracing::warn!(
            requested_bytes = args.udp_recv_buffer,
            effective_bytes = effective,
            "UDP receive buffer limited, check net.core.rmem_max"
        );
    }
    socket.bind(&addr.into())?;
    Endpoint::new(
        EndpointConfig::default(),
        Some(config),
        socket.into(),
        Arc::new(TokioRuntime),
    )
}

fn expected_recv_buffer(request: u32) -> usize {
    // Linux reports twice the setsockopt value to account for kernel bookkeeping.
    if cfg!(target_os = "linux") {
        request as usize * 2
    } else {
        request as usize
    }
}

pub(super) fn configure_recv_buffer(socket: &Socket, request: u32) -> io::Result<usize> {
    let current = socket.recv_buffer_size()?;
    if current >= expected_recv_buffer(request) {
        return Ok(current);
    }
    if let Err(error) = socket.set_recv_buffer_size(request as usize) {
        tracing::warn!(%error, requested_bytes = request, effective_bytes = current, "Keeping system UDP receive buffer");
        return Ok(current);
    }
    socket.recv_buffer_size()
}
