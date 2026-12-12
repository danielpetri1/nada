//! Shared Linux link and packet policy for both HTTP roles.
mod device;
mod ethernet;
pub mod ip;

use crate::{args::Interface, capsules::CapsuleDeframer};
use device::{Device, Kind};
use std::{io, net::IpAddr};
use tokio::time::{sleep, timeout_at, Duration, Instant};

pub const SITE_PATH: &str = "/corp";
pub const ETHERNET_PATH: &str = "/.well-known/masque/ethernet/";
pub const MAX_PACKET: usize = 40 + u16::MAX as usize;
const _: () = assert!(ethernet::MAX_FRAME <= MAX_PACKET);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Relay,
}

pub struct Link<'a> {
    pub device: Device,
    pub interface: &'a Interface,
    role: Role,
    ipv6: bool,
}

impl<'a> Link<'a> {
    pub fn attach(interface: &'a Interface, role: Role) -> io::Result<Self> {
        let kind = if interface.peers.is_empty() {
            Kind::Tap
        } else {
            Kind::Tun
        };
        let ipv6 = interface.peers.iter().any(IpAddr::is_ipv6);
        let device = Device::attach(&interface.name, kind, ipv6.then_some(1280))?;
        Ok(Self {
            device,
            interface,
            role,
            ipv6,
        })
    }

    pub fn negotiation(&self) -> ip::Negotiation<'a> {
        ip::Negotiation::new(self.interface, self.role)
    }

    pub fn ethernet(&self) -> bool {
        self.interface.peers.is_empty()
    }

    pub fn decoder(&self) -> CapsuleDeframer {
        if self.ethernet() {
            CapsuleDeframer::new(ethernet::MAX_FRAME, false)
        } else {
            CapsuleDeframer::new(MAX_PACKET, true)
        }
    }

    pub fn accepts(&self, packet: &[u8], incoming: bool) -> bool {
        if self.ethernet() {
            return ethernet::is_frame(packet, self.device.mtu());
        }
        ip::endpoints(packet).is_some_and(|(source, destination)| {
            if let Some(site) = &self.interface.site {
                site.permits(source, destination, incoming)
            } else {
                self.interface
                    .peers
                    .contains(&if incoming == (self.role == Role::Relay) {
                        source
                    } else {
                        destination
                    })
            }
        })
    }

    pub fn frame_size(&self, header_len: usize) -> Option<usize> {
        self.ethernet()
            .then(|| header_len + ethernet::HEADER_LEN + self.device.mtu())
    }

    pub fn check_ipv6(&self, conn: &noq::Connection, header_len: usize) -> io::Result<()> {
        if self.ipv6
            && conn
                .max_datagram_size()
                .is_none_or(|size| size < header_len + 1280)
        {
            return Err(io::Error::other(
                "QUIC path cannot carry the IPv6 minimum MTU",
            ));
        }
        Ok(())
    }

    pub async fn wait_for_mtu(
        &self,
        conn: &noq::Connection,
        header_len: usize,
        deadline: Instant,
    ) -> io::Result<()> {
        let Some(required) = self
            .frame_size(header_len)
            .or_else(|| self.ipv6.then_some(header_len + 1280))
        else {
            return Ok(());
        };
        timeout_at(deadline, async {
            while conn.max_datagram_size().is_none_or(|size| size < required) {
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("need QUIC DATAGRAM payloads of {required} bytes"),
            )
        })
    }
}
