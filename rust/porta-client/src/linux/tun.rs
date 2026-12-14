use std::ffi::CStr;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::sync::{Arc, Mutex};

use bytes::{Bytes, BytesMut};
use tokio::io::unix::AsyncFd;

const TUN_PATH: &CStr = c"/dev/net/tun";
const READ_SLAB_BYTES: usize = 64 * 1024;

struct SlabGuard<'a> {
    slot: &'a Mutex<BytesMut>,
    slab: BytesMut,
}

impl<'a> SlabGuard<'a> {
    fn checkout(slot: &'a Mutex<BytesMut>, min_capacity: usize) -> Self {
        let mut slab = {
            let mut locked = slot.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *locked)
        };
        slab.clear();
        if slab.capacity() < min_capacity {
            slab = BytesMut::with_capacity(min_capacity.max(READ_SLAB_BYTES));
        }
        Self { slot, slab }
    }
}

impl Drop for SlabGuard<'_> {
    fn drop(&mut self) {
        let mut locked = self.slot.lock().unwrap_or_else(|e| e.into_inner());
        if locked.capacity() < self.slab.capacity() {
            *locked = std::mem::take(&mut self.slab);
        }
    }
}

#[derive(Clone)]
pub struct Tun {
    name: String,
    mtu: u16,
    descriptor: Arc<AsyncFd<OwnedFd>>,
    read_slab: Arc<Mutex<BytesMut>>,
}

impl Tun {
    pub fn open(name: &str, mtu: u16) -> io::Result<Self> {
        validate_name(name)?;
        if !(576..=9000).contains(&mtu) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("MTU {mtu} is outside 576..9000"),
            ));
        }
        let descriptor = unsafe {
            libc::open(
                TUN_PATH.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if descriptor < 0 {
            return Err(io::Error::last_os_error());
        }
        let descriptor = unsafe { OwnedFd::from_raw_fd(descriptor) };
        let mut request = MaybeUninit::<libc::ifreq>::zeroed();
        let request = unsafe { request.assume_init_mut() };
        for (target, source) in request
            .ifr_name
            .iter_mut()
            .zip(name.as_bytes().iter().copied())
        {
            *target = source as libc::c_char;
        }
        request.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as libc::c_short;
        if unsafe {
            libc::ioctl(
                descriptor.as_raw_fd(),
                libc::TUNSETIFF,
                std::ptr::from_mut(&mut *request),
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let actual = unsafe { CStr::from_ptr(request.ifr_name.as_ptr()) }
            .to_str()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "TUN name is not UTF-8"))?
            .to_owned();
        // SAFETY: the OwnedFd keeps its descriptor open and unchanged until
        // the AsyncFd that owns it is dropped.
        let descriptor =
            unsafe { AsyncFd::register(descriptor) }.map_err(|error| error.into_parts().1)?;
        Ok(Self {
            name: actual,
            mtu,
            descriptor: Arc::new(descriptor),
            read_slab: Arc::new(Mutex::new(BytesMut::with_capacity(READ_SLAB_BYTES))),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    pub async fn read_packet(&self) -> io::Result<Vec<u8>> {
        self.read_packet_bytes().await.map(|bytes| bytes.to_vec())
    }

    /// Reads one IP packet from the TUN device into a reusable `BytesMut` slab
    /// without per-packet heap allocation or zero-fill.
    pub async fn read_packet_bytes(&self) -> io::Result<Bytes> {
        let cap = usize::from(self.mtu) + 256;
        let mut guard = SlabGuard::checkout(&self.read_slab, cap);
        loop {
            let mut ready = self.descriptor.readable().await?;
            match ready.try_io(|descriptor| {
                // SAFETY: `guard.slab` is empty with capacity >= `cap`.
                let read = unsafe {
                    libc::read(
                        descriptor.get_ref().as_raw_fd(),
                        guard.slab.as_mut_ptr().cast(),
                        cap,
                    )
                };
                if read < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(read as usize)
                }
            }) {
                Ok(Ok(0)) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof)),
                Ok(Ok(length)) => {
                    // SAFETY: `libc::read` initialized `0..length` bytes (`length <= cap`).
                    unsafe { guard.slab.set_len(length) };
                    return Ok(guard.slab.split_to(length).freeze());
                }
                Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => {}
                Ok(Err(error)) => return Err(error),
                Err(_) => {}
            }
        }
    }

    pub async fn write_packet(&self, packet: &[u8]) -> io::Result<()> {
        if packet.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot write an empty TUN packet",
            ));
        }
        if packet.len() > usize::from(self.mtu) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "packet length {} exceeds TUN MTU {}",
                    packet.len(),
                    self.mtu
                ),
            ));
        }
        loop {
            let mut ready = self.descriptor.writable().await?;
            match ready.try_io(|descriptor| {
                let written = unsafe {
                    libc::write(
                        descriptor.get_ref().as_raw_fd(),
                        packet.as_ptr().cast(),
                        packet.len(),
                    )
                };
                if written < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(written as usize)
                }
            }) {
                Ok(Ok(length)) if length == packet.len() => return Ok(()),
                Ok(Ok(length)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        format!("TUN wrote {length} of {} bytes", packet.len()),
                    ));
                }
                Ok(Err(error)) => return Err(error),
                Err(_) => {}
            }
        }
    }
}

fn validate_name(name: &str) -> io::Result<()> {
    if name.is_empty()
        || name.len() >= libc::IFNAMSIZ
        || name == "lo"
        || !name
            .bytes()
            .all(|value| value.is_ascii_alphanumeric() || matches!(value, b'_' | b'-' | b'.'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Linux TUN interface name",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_linux_interface_names() {
        for valid in ["porta0", "Porta", "vpn.test_1"] {
            assert!(validate_name(valid).is_ok(), "{valid}");
        }
        for invalid in ["", "lo", "has space", "1234567890123456", "eth0;reboot"] {
            assert!(validate_name(invalid).is_err(), "{invalid}");
        }
    }
}
