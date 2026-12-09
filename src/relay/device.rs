//! Attach one request to a preconfigured, single-queue Linux TUN.
//! Closing the descriptor detaches the queue, including on request cancellation.

use std::io;
#[cfg(unix)]
use std::{
    fs::File,
    io::{Read, Write},
};
#[cfg(unix)]
use tokio::io::{unix::AsyncFd, Interest};

pub struct Device {
    #[cfg(unix)]
    fd: AsyncFd<File>,
}

impl Device {
    #[cfg(target_os = "linux")]
    pub fn attach(name: &str, min_mtu: Option<usize>) -> io::Result<Self> {
        use std::{
            fs,
            os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
        };

        // Require an existing plain, single-queue interface. In particular, two
        // sessions must never attach different queues of the same interface.
        let interface = std::path::Path::new("/sys/class/net").join(name);
        let flags = fs::read_to_string(interface.join("tun_flags"))?;
        let flags = i32::from_str_radix(flags.trim().trim_start_matches("0x"), 16)
            .map_err(io::Error::other)?;
        let mask = libc::IFF_TUN
            | libc::IFF_TAP
            | libc::IFF_MULTI_QUEUE
            | libc::IFF_NO_PI
            | libc::IFF_VNET_HDR
            | libc::IFF_PERSIST;
        if flags & mask != libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_PERSIST {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a single-queue TUN without packet information or virtio headers",
            ));
        }

        let link_flags = fs::read_to_string(interface.join("flags"))?;
        let link_flags = i32::from_str_radix(link_flags.trim().trim_start_matches("0x"), 16)
            .map_err(io::Error::other)?;
        if link_flags & libc::IFF_UP == 0 {
            return Err(io::Error::other("packet interface is down"));
        }
        if let Some(min_mtu) = min_mtu {
            let mtu = fs::read_to_string(interface.join("mtu"))?;
            if mtu.trim().parse::<usize>().map_err(io::Error::other)? < min_mtu {
                return Err(io::Error::other("TUN MTU below the IPv6 minimum"));
            }
        }

        let file = File::options()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")?;
        // A zero-initialized ifreq is valid. The CLI has already checked that
        // the name fits with a terminating NUL. The kernel copies the ifreq.
        let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
        for (dst, src) in request.ifr_name.iter_mut().zip(name.bytes()) {
            *dst = src as libc::c_char;
        }
        request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            // The owned File keeps the same descriptor until the AsyncFd drops.
            fd: unsafe { AsyncFd::register(file) }?,
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn attach(_name: &str, _min_mtu: Option<usize>) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Linux TUN required",
        ))
    }

    #[cfg(unix)]
    pub async fn read(&self, out: &mut [u8]) -> io::Result<usize> {
        self.fd
            .async_io(Interest::READABLE, |mut file| file.read(out))
            .await
    }

    #[cfg(unix)]
    pub async fn write(&self, packet: &[u8]) -> io::Result<()> {
        let n = self
            .fd
            .async_io(Interest::WRITABLE, |mut file| file.write(packet))
            .await?;
        if n != packet.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "short TUN packet write",
            ));
        }
        Ok(())
    }

    #[cfg(not(unix))]
    pub async fn read(&self, _: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    #[cfg(not(unix))]
    pub async fn write(&self, _: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}
