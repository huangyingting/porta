use super::router::PacketDevice;
use bytes::{Bytes, BytesMut};
use std::future::Future;
use std::io;
use std::pin::Pin;
use thiserror::Error;

pub const MIN_MTU: usize = 576;
pub const MAX_MTU: usize = 9000;
pub const MAX_TUN_QUEUES: usize = 16;

#[derive(Debug, Error)]
pub enum TunError {
    #[error("TUN interface name is required")]
    EmptyName,
    #[error("invalid TUN interface name {0:?}")]
    InvalidName(String),
    #[error("MTU {0} is outside 576..9000")]
    InvalidMtu(usize),
    #[error("native TUN devices are unsupported on this operating system")]
    Unsupported,
    #[error("{context}: {source}")]
    Io {
        context: &'static str,
        #[source]
        source: io::Error,
    },
}

fn validate(name: &str, mtu: usize) -> Result<(), TunError> {
    if name.is_empty() {
        return Err(TunError::EmptyName);
    }
    let valid_name = name.len() < 16
        && name
            .bytes()
            .all(|value| value.is_ascii_alphanumeric() || matches!(value, b'_' | b'-' | b'.'));
    if !valid_name {
        return Err(TunError::InvalidName(name.to_owned()));
    }
    if !(MIN_MTU..=MAX_MTU).contains(&mtu) {
        return Err(TunError::InvalidMtu(mtu));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod native {
    use super::*;
    use parking_lot::Mutex;
    use std::fs::{File, OpenOptions};
    use std::io::Write;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::os::fd::{AsFd, AsRawFd, RawFd};
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::unix::AsyncFd;

    const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
    const TUNGETIFF: libc::c_ulong = 0x8004_54d2;
    const SIOCSIFMTU: libc::c_ulong = 0x8922;
    const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
    const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
    const SIOCSIFADDR: libc::c_ulong = 0x8916;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_MULTI_QUEUE: libc::c_short = 0x0100;
    const IFF_NO_PI: libc::c_short = 0x1000;
    const READ_SLAB_BYTES: usize = 64 * 1024;
    #[cfg(target_pointer_width = "64")]
    const IFREQ_DATA_SIZE: usize = 24;
    #[cfg(target_pointer_width = "32")]
    const IFREQ_DATA_SIZE: usize = 16;

    #[repr(C)]
    union IfReqData {
        flags: libc::c_short,
        mtu: libc::c_int,
        address: libc::sockaddr_in,
        padding: [u8; IFREQ_DATA_SIZE],
    }

    #[repr(C)]
    struct IfReq {
        name: [libc::c_char; libc::IFNAMSIZ],
        data: IfReqData,
    }

    impl IfReq {
        fn new(name: &str) -> Self {
            let mut request = Self {
                name: [0; libc::IFNAMSIZ],
                data: IfReqData {
                    padding: [0; IFREQ_DATA_SIZE],
                },
            };
            for (target, source) in request.name.iter_mut().zip(name.bytes()) {
                *target = source as libc::c_char;
            }
            request
        }

        fn actual_name(&self) -> String {
            let length = self
                .name
                .iter()
                .position(|value| *value == 0)
                .unwrap_or(self.name.len());
            String::from_utf8_lossy(
                &self.name[..length]
                    .iter()
                    .map(|value| *value as u8)
                    .collect::<Vec<_>>(),
            )
            .into_owned()
        }
    }

    struct TunQueue {
        fd: AsyncFd<File>,
        read_slab: Mutex<BytesMut>,
    }

    impl TunQueue {
        fn new(file: File) -> io::Result<Self> {
            // SAFETY: the File keeps its descriptor open and unchanged until
            // the AsyncFd that owns it is dropped.
            let fd = unsafe { AsyncFd::register(file) }.map_err(|error| error.into_parts().1)?;
            Ok(Self {
                fd,
                read_slab: Mutex::new(BytesMut::with_capacity(READ_SLAB_BYTES)),
            })
        }
    }

    /// Returns the checked-out `BytesMut` slab to its queue even if an async
    /// read future is cancelled while awaiting readiness.
    struct SlabGuard<'a> {
        slot: &'a Mutex<BytesMut>,
        slab: BytesMut,
    }

    impl<'a> SlabGuard<'a> {
        fn checkout(slot: &'a Mutex<BytesMut>, min_capacity: usize) -> Self {
            let mut slab = std::mem::take(&mut *slot.lock());
            slab.clear();
            if slab.capacity() < min_capacity {
                slab = BytesMut::with_capacity(min_capacity.max(READ_SLAB_BYTES));
            }
            Self { slot, slab }
        }
    }

    impl Drop for SlabGuard<'_> {
        fn drop(&mut self) {
            let mut guard = self.slot.lock();
            if guard.capacity() < self.slab.capacity() {
                *guard = std::mem::take(&mut self.slab);
            }
        }
    }

    pub struct NativeTun {
        queues: Vec<TunQueue>,
        next_write: AtomicUsize,
        name: String,
        mtu: AtomicUsize,
    }

    impl NativeTun {
        /// Opens or creates the TUN device `name`, or adopts it from the
        /// previous program after an in-place restart. Either way the device
        /// is kept for the next restart.
        pub fn open(name: &str, mtu: usize) -> Result<Self, TunError> {
            Self::open_queues(name, mtu, 1)
        }

        /// Opens `name` with up to `requested_queues` parallel Linux
        /// `IFF_MULTI_QUEUE` queues (falling back gracefully to a single queue
        /// when adopting an inherited restart descriptor or on kernels that
        /// reject `IFF_MULTI_QUEUE`).
        pub fn open_queues(
            name: &str,
            mtu: usize,
            requested_queues: usize,
        ) -> Result<Self, TunError> {
            validate(name, mtu)?;
            let desired = requested_queues.clamp(1, MAX_TUN_QUEUES);
            let device = match crate::ops::handoff::take_tun(name) {
                Some(fd) => {
                    if desired > 1 {
                        tracing::info!(
                            interface = %name,
                            requested_queues = desired,
                            "adopting inherited TUN descriptor in single-queue mode"
                        );
                    }
                    Self::adopt(fd, name, mtu)?
                }
                None => Self::create(name, mtu, desired)?,
            };
            crate::ops::handoff::pass_tun(&device.name, device.queues[0].fd.get_ref().as_fd())
                .map_err(|source| TunError::Io {
                    context: "keep TUN device for restarts",
                    source,
                })?;
            Ok(device)
        }

        fn adopt(fd: std::os::fd::OwnedFd, name: &str, mtu: usize) -> Result<Self, TunError> {
            let file = File::from(fd);
            let mut request = IfReq::new("");
            ioctl(file.as_raw_fd(), TUNGETIFF, &mut request).map_err(|source| TunError::Io {
                context: "inspect inherited TUN device",
                source,
            })?;
            if request.actual_name() != name {
                return Err(TunError::Io {
                    context: "adopt inherited TUN device",
                    source: io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("inherited device is {}, not {name}", request.actual_name()),
                    ),
                });
            }
            // SAFETY: reading and setting status flags of an owned descriptor.
            unsafe {
                let flags = libc::fcntl(file.as_raw_fd(), libc::F_GETFL);
                libc::fcntl(file.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
            set_mtu(name, mtu)?;
            Self::from_files(vec![file], name.to_owned(), mtu).map_err(|source| TunError::Io {
                context: "register TUN with async runtime",
                source,
            })
        }

        fn open_tun_file() -> Result<File, TunError> {
            OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open("/dev/net/tun")
                .map_err(|source| TunError::Io {
                    context: "open /dev/net/tun",
                    source,
                })
        }

        fn create(name: &str, mtu: usize, desired_queues: usize) -> Result<Self, TunError> {
            let mut files = Vec::with_capacity(desired_queues);
            let mut actual_name = String::new();
            let mut multi_queue = desired_queues > 1;

            let first = Self::open_tun_file()?;
            let mut request = IfReq::new(name);
            request.data.flags = if multi_queue {
                IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE
            } else {
                IFF_TUN | IFF_NO_PI
            };
            if let Err(err) = ioctl(first.as_raw_fd(), TUNSETIFF, &mut request) {
                if multi_queue
                    && matches!(
                        err.raw_os_error(),
                        Some(libc::EINVAL) | Some(libc::EOPNOTSUPP)
                    )
                {
                    tracing::warn!(
                        interface = %name,
                        %err,
                        "kernel rejected IFF_MULTI_QUEUE; falling back to single-queue TUN"
                    );
                    multi_queue = false;
                    request = IfReq::new(name);
                    request.data.flags = IFF_TUN | IFF_NO_PI;
                    ioctl(first.as_raw_fd(), TUNSETIFF, &mut request).map_err(|source| {
                        TunError::Io {
                            context: "configure TUNSETIFF",
                            source,
                        }
                    })?;
                } else {
                    return Err(TunError::Io {
                        context: "configure TUNSETIFF",
                        source: err,
                    });
                }
            }
            actual_name.push_str(&request.actual_name());
            files.push(first);

            if multi_queue {
                for queue_idx in 1..desired_queues {
                    let extra = Self::open_tun_file()?;
                    let mut extra_req = IfReq::new(&actual_name);
                    extra_req.data.flags = IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE;
                    if let Err(err) = ioctl(extra.as_raw_fd(), TUNSETIFF, &mut extra_req) {
                        tracing::warn!(
                            interface = %actual_name,
                            attached_queues = queue_idx,
                            requested_queues = desired_queues,
                            %err,
                            "stopped attaching additional TUN queues"
                        );
                        break;
                    }
                    files.push(extra);
                }
                tracing::info!(
                    interface = %actual_name,
                    queues = files.len(),
                    "opened multi-queue Linux TUN interface"
                );
            }

            set_mtu(&actual_name, mtu)?;
            Self::from_files(files, actual_name, mtu).map_err(|source| TunError::Io {
                context: "register TUN with async runtime",
                source,
            })
        }

        pub fn name(&self) -> &str {
            &self.name
        }

        pub fn mtu(&self) -> usize {
            self.mtu.load(Ordering::Relaxed)
        }

        pub fn queue_count(&self) -> usize {
            self.queues.len()
        }

        /// Changes the live interface MTU and the packet bound used by reads and writes.
        pub fn set_mtu(&self, mtu: usize) -> Result<(), TunError> {
            validate(&self.name, mtu)?;
            set_mtu(&self.name, mtu)?;
            self.mtu.store(mtu, Ordering::Relaxed);
            Ok(())
        }

        /// Replaces the interface's primary IPv4 address. Point-to-point TUN
        /// devices receive a /32 address without a connected prefix route.
        pub fn set_ipv4_address(&self, address: Ipv4Addr) -> Result<(), TunError> {
            let socket = configuration_socket()?;
            let mut request = IfReq::new(&self.name);
            request.data.address = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: 0,
                sin_addr: libc::in_addr {
                    s_addr: u32::from(address).to_be(),
                },
                sin_zero: [0; 8],
            };
            ioctl(socket.as_raw_fd(), SIOCSIFADDR, &mut request).map_err(|source| TunError::Io {
                context: "configure TUN IPv4 address",
                source,
            })
        }

        pub fn set_up(&self) -> Result<(), TunError> {
            let socket = configuration_socket()?;
            let mut request = IfReq::new(&self.name);
            ioctl(socket.as_raw_fd(), SIOCGIFFLAGS, &mut request).map_err(|source| {
                TunError::Io {
                    context: "read TUN interface flags",
                    source,
                }
            })?;
            // SAFETY: SIOCGIFFLAGS initialized the flags member.
            let flags = unsafe { request.data.flags };
            request.data.flags = flags | libc::IFF_UP as libc::c_short;
            ioctl(socket.as_raw_fd(), SIOCSIFFLAGS, &mut request).map_err(|source| TunError::Io {
                context: "bring TUN interface up",
                source,
            })
        }

        pub async fn read_packet(&self) -> io::Result<Vec<u8>> {
            use std::io::Read as _;
            let mtu = self.mtu();
            let mut packet = vec![0; mtu + 1];
            let queue = &self.queues[0];
            loop {
                let mut ready = queue.fd.readable().await?;
                match ready.try_io(|inner| {
                    let mut file = inner.get_ref();
                    file.read(&mut packet)
                }) {
                    Ok(Ok(0)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TUN device closed",
                        ));
                    }
                    Ok(Ok(length)) if length > mtu => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("TUN packet length {length} exceeds MTU {mtu}"),
                        ));
                    }
                    Ok(Ok(length)) => {
                        packet.truncate(length);
                        return Ok(packet);
                    }
                    Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(error)) => return Err(error),
                    Err(_) => continue,
                }
            }
        }

        /// Reads a single IP packet from `queue_index` into a reusable slab
        /// buffer, returning an immutable zero-copy `Bytes` slice without a
        /// per-packet heap allocation or zero-fill.
        pub async fn read_packet_queue(&self, queue_index: usize) -> io::Result<Bytes> {
            let queue = self.queues.get(queue_index).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "TUN queue index out of range")
            })?;
            let mtu = self.mtu();
            let cap = mtu + 1;
            let mut guard = SlabGuard::checkout(&queue.read_slab, cap);
            loop {
                let mut ready = queue.fd.readable().await?;
                match ready.try_io(|inner| {
                    let raw_fd = inner.get_ref().as_raw_fd();
                    // SAFETY: `guard.slab` is empty and has capacity >= `cap`.
                    // `libc::read` writes at most `cap` bytes into the spare
                    // region and returns the exact count initialized.
                    let n = unsafe {
                        libc::read(raw_fd, guard.slab.as_mut_ptr().cast::<libc::c_void>(), cap)
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                }) {
                    Ok(Ok(0)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "TUN device closed",
                        ));
                    }
                    Ok(Ok(length)) if length > mtu => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("TUN packet length {length} exceeds MTU {mtu}"),
                        ));
                    }
                    Ok(Ok(length)) => {
                        // SAFETY: `libc::read` initialized `0..length` bytes (`length <= mtu < cap`).
                        unsafe { guard.slab.set_len(length) };
                        return Ok(guard.slab.split_to(length).freeze());
                    }
                    Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(error)) => return Err(error),
                    Err(_) => continue,
                }
            }
        }

        pub async fn read_packet_bytes(&self) -> io::Result<Bytes> {
            self.read_packet_queue(0).await
        }

        pub async fn write_packet(&self, packet: &[u8]) -> io::Result<()> {
            if packet.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "cannot write an empty TUN packet",
                ));
            }
            let mtu = self.mtu();
            if packet.len() > mtu {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("packet length {} exceeds TUN MTU {mtu}", packet.len()),
                ));
            }
            let queue_index = if self.queues.len() == 1 {
                0
            } else {
                self.next_write.fetch_add(1, Ordering::Relaxed) % self.queues.len()
            };
            let queue = &self.queues[queue_index];
            loop {
                let mut ready = queue.fd.writable().await?;
                match ready.try_io(|inner| {
                    let mut file = inner.get_ref();
                    file.write(packet)
                }) {
                    Ok(Ok(length)) if length == packet.len() => return Ok(()),
                    Ok(Ok(length)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            format!("TUN wrote {length} of {} packet bytes", packet.len()),
                        ));
                    }
                    Ok(Err(error)) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Ok(Err(error)) => return Err(error),
                    Err(_) => continue,
                }
            }
        }

        pub fn close(self) -> io::Result<()> {
            drop(self);
            Ok(())
        }

        #[cfg(test)]
        fn from_file(file: File, name: String, mtu: usize) -> io::Result<Self> {
            Self::from_files(vec![file], name, mtu)
        }

        fn from_files(files: Vec<File>, name: String, mtu: usize) -> io::Result<Self> {
            let mut queues = Vec::with_capacity(files.len());
            for file in files {
                queues.push(TunQueue::new(file)?);
            }
            Ok(Self {
                queues,
                next_write: AtomicUsize::new(0),
                name,
                mtu: AtomicUsize::new(mtu),
            })
        }
    }

    impl PacketDevice for NativeTun {
        fn read_packet(&self) -> Pin<Box<dyn Future<Output = io::Result<Vec<u8>>> + Send + '_>> {
            Box::pin(NativeTun::read_packet(self))
        }

        fn read_packet_bytes(
            &self,
        ) -> Pin<Box<dyn Future<Output = io::Result<Bytes>> + Send + '_>> {
            Box::pin(NativeTun::read_packet_bytes(self))
        }

        fn queue_count(&self) -> usize {
            NativeTun::queue_count(self)
        }

        fn read_packet_queue(
            &self,
            queue: usize,
        ) -> Pin<Box<dyn Future<Output = io::Result<Bytes>> + Send + '_>> {
            Box::pin(NativeTun::read_packet_queue(self, queue))
        }

        fn write_packet<'a>(
            &'a self,
            packet: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>> {
            Box::pin(NativeTun::write_packet(self, packet))
        }

        fn name(&self) -> &str {
            NativeTun::name(self)
        }
    }

    fn set_mtu(name: &str, mtu: usize) -> Result<(), TunError> {
        let socket = configuration_socket()?;
        let mut request = IfReq::new(name);
        request.data.mtu = mtu as libc::c_int;
        ioctl(socket.as_raw_fd(), SIOCSIFMTU, &mut request).map_err(|source| TunError::Io {
            context: "configure TUN MTU",
            source,
        })
    }

    fn configuration_socket() -> Result<UdpSocket, TunError> {
        UdpSocket::bind("0.0.0.0:0").map_err(|source| TunError::Io {
            context: "open interface configuration socket",
            source,
        })
    }

    fn ioctl(fd: RawFd, operation: libc::c_ulong, request: &mut IfReq) -> io::Result<()> {
        // The kernel ABI requires a mutable ifreq pointer; all fields are initialized above.
        let result = unsafe { libc::ioctl(fd, operation, request as *mut IfReq) };
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::io::Read as _;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        fn pair(mtu: usize) -> (NativeTun, UnixStream) {
            let (device, peer) = UnixStream::pair().unwrap();
            device.set_nonblocking(true).unwrap();
            let owned: OwnedFd = device.into();
            let file = File::from(owned);
            (
                NativeTun::from_file(file, "fake0".to_owned(), mtu).unwrap(),
                peer,
            )
        }

        #[tokio::test]
        async fn reads_into_an_owned_packet_buffer() {
            let (device, mut peer) = pair(1300);
            let expected = vec![0x45, 0, 0, 20];
            peer.write_all(&expected).unwrap();
            let packet = device.read_packet().await.unwrap();
            assert_eq!(packet, expected);
            assert_eq!(packet.capacity(), 1301);
        }

        #[tokio::test]
        async fn writes_without_packet_copy_or_headroom() {
            let (device, mut peer) = pair(1300);
            let packet = [0x45, 0, 0, 20];
            device.write_packet(&packet).await.unwrap();
            let mut received = [0; 4];
            peer.read_exact(&mut received).unwrap();
            assert_eq!(received, packet);
        }

        #[tokio::test]
        async fn enforces_packet_boundaries() {
            let (device, _) = pair(576);
            assert_eq!(
                device.write_packet(&[]).await.unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
            assert_eq!(
                device.write_packet(&vec![0; 577]).await.unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        }

        #[tokio::test]
        async fn close_releases_the_device_file() {
            let (device, mut peer) = pair(1300);
            device.close().unwrap();
            let mut byte = [0; 1];
            assert_eq!(peer.read(&mut byte).unwrap(), 0);
        }

        #[test]
        fn ifreq_matches_linux_abi() {
            #[cfg(target_pointer_width = "64")]
            assert_eq!(std::mem::size_of::<IfReq>(), 40);
            #[cfg(target_pointer_width = "32")]
            assert_eq!(std::mem::size_of::<IfReq>(), 32);
        }

        #[tokio::test]
        async fn slab_reads_zero_copy_bytes_and_multi_queue_round_robins() {
            use std::io::Read as _;
            let (d0, mut p0) = UnixStream::pair().unwrap();
            let (d1, mut p1) = UnixStream::pair().unwrap();
            d0.set_nonblocking(true).unwrap();
            d1.set_nonblocking(true).unwrap();
            let tun = NativeTun::from_files(
                vec![File::from(OwnedFd::from(d0)), File::from(OwnedFd::from(d1))],
                "fake-mq0".to_owned(),
                1300,
            )
            .unwrap();
            assert_eq!(tun.queue_count(), 2);

            p0.write_all(&[0x45, 0, 0, 20]).unwrap();
            p1.write_all(&[0x45, 0, 0, 21]).unwrap();
            let b0 = tun.read_packet_queue(0).await.unwrap();
            let b1 = tun.read_packet_queue(1).await.unwrap();
            assert_eq!(&b0[..], &[0x45, 0, 0, 20]);
            assert_eq!(&b1[..], &[0x45, 0, 0, 21]);

            // Round-robin writes alternate across queues 0 and 1.
            tun.write_packet(&[0x45, 1, 0, 20]).await.unwrap();
            tun.write_packet(&[0x45, 2, 0, 20]).await.unwrap();
            let mut r0 = [0_u8; 4];
            let mut r1 = [0_u8; 4];
            p0.read_exact(&mut r0).unwrap();
            p1.read_exact(&mut r1).unwrap();
            assert_eq!(r0, [0x45, 1, 0, 20]);
            assert_eq!(r1, [0x45, 2, 0, 20]);
        }
    }
}

#[cfg(target_os = "linux")]
pub use native::NativeTun;

#[cfg(not(target_os = "linux"))]
pub struct NativeTun;

#[cfg(not(target_os = "linux"))]
impl NativeTun {
    pub fn open(name: &str, mtu: usize) -> Result<Self, TunError> {
        Self::open_queues(name, mtu, 1)
    }

    pub fn open_queues(name: &str, mtu: usize, _queues: usize) -> Result<Self, TunError> {
        validate(name, mtu)?;
        Err(TunError::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_name_and_mtu_without_root() {
        assert!(matches!(validate("", 1300), Err(TunError::EmptyName)));
        assert!(matches!(
            validate("invalid/name", 1300),
            Err(TunError::InvalidName(_))
        ));
        assert!(matches!(
            validate("interface-name-too-long", 1300),
            Err(TunError::InvalidName(_))
        ));
        assert!(matches!(
            validate("tun0", 575),
            Err(TunError::InvalidMtu(575))
        ));
        assert!(validate("tun0", 1300).is_ok());
        assert!(matches!(
            NativeTun::open("", 1300),
            Err(TunError::EmptyName)
        ));
        assert!(matches!(
            NativeTun::open("tun0", 575),
            Err(TunError::InvalidMtu(575))
        ));
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn reports_unsupported_platform() {
        assert!(matches!(
            NativeTun::open("tun0", 1300),
            Err(TunError::Unsupported)
        ));
    }
}
