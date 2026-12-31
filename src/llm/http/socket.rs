//! One owned TCP socket per address. A readiness timeout never restarts a dial.
use super::{
    io, Duration, ErrorKind, PocketError, Result, RunControl, SocketAddr, TcpStream, SLICE,
};

pub(super) fn dial(addr: SocketAddr, control: RunControl<'_>) -> Result<TcpStream> {
    control.remaining()?;
    let (tcp, connected) = os::start(addr)?;
    if !connected {
        loop {
            let wait = control.remaining()?.min(SLICE);
            match os::ready(&tcp, true, true, wait) {
                Ok(false) => continue,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
                Ok(true) => break,
            }
        }
    }
    control.remaining()?;
    // TcpStream::take_error reads SO_ERROR, including asynchronous refusal.
    if let Some(error) = tcp.take_error()? {
        return Err(PocketError::Io(error));
    }
    tcp.set_nonblocking(false)?;
    Ok(tcp)
}

#[cfg(unix)]
mod os {
    use super::*;
    use std::mem::size_of_val;
    use std::os::fd::{AsRawFd, FromRawFd};

    pub(super) fn start(addr: SocketAddr) -> io::Result<(TcpStream, bool)> {
        let family = if addr.is_ipv4() {
            libc::AF_INET
        } else {
            libc::AF_INET6
        };
        // SAFETY: transfer the fd exactly once, before any further fallible operations.
        let fd = unsafe { libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let tcp = unsafe { TcpStream::from_raw_fd(fd) };
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: initialized sockaddr of the selected family, valid for the syscall.
        let rc = unsafe {
            match addr {
                SocketAddr::V4(a) => {
                    let mut sa: libc::sockaddr_in = std::mem::zeroed();
                    sa.sin_family = family as _;
                    sa.sin_port = a.port().to_be();
                    sa.sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
                    libc::connect(fd, (&raw const sa).cast(), size_of_val(&sa) as _)
                }
                SocketAddr::V6(a) => {
                    let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                    sa.sin6_family = family as _;
                    sa.sin6_port = a.port().to_be();
                    sa.sin6_addr.s6_addr = a.ip().octets();
                    sa.sin6_flowinfo = a.flowinfo().to_be();
                    sa.sin6_scope_id = a.scope_id();
                    libc::connect(fd, (&raw const sa).cast(), size_of_val(&sa) as _)
                }
            }
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if !matches!(
                err.raw_os_error(),
                Some(libc::EINPROGRESS | libc::EINTR | libc::EALREADY)
            ) {
                return Err(err);
            }
        }
        Ok((tcp, rc == 0))
    }

    pub(super) fn ready(tcp: &TcpStream, _: bool, _: bool, wait: Duration) -> io::Result<bool> {
        let mut pfd = libc::pollfd {
            fd: tcp.as_raw_fd(),
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: one borrowed fd and an initialized single-element poll array.
        let rc = unsafe { libc::poll(&mut pfd, 1, wait.as_millis().max(1) as i32) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc != 0)
        }
    }
}

#[cfg(windows)]
pub(super) use os::ready;

#[cfg(windows)]
mod os {
    use super::*;
    use std::os::windows::io::{AsRawSocket, FromRawSocket};
    use std::ptr::null_mut;
    use std::sync::OnceLock;

    #[repr(C)]
    struct FdSet {
        count: u32,
        sockets: [usize; 64],
    }
    #[repr(C)]
    struct Timeval {
        seconds: i32,
        micros: i32,
    }
    #[repr(C)]
    struct Address {
        family: u16,
        port: u16,
        data: [u8; 24],
    }
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAStartup(version: u16, data: *mut std::ffi::c_void) -> i32;
        fn WSAGetLastError() -> i32;
        fn WSASocketW(
            af: i32,
            kind: i32,
            protocol: i32,
            info: *mut std::ffi::c_void,
            group: u32,
            flags: u32,
        ) -> usize;
        fn ioctlsocket(s: usize, cmd: i32, value: *mut u32) -> i32;
        fn connect(s: usize, addr: *const Address, len: i32) -> i32;
        fn select(
            n: i32,
            read: *mut FdSet,
            write: *mut FdSet,
            except: *mut FdSet,
            timeout: *const Timeval,
        ) -> i32;
    }

    fn last_error() -> io::Error {
        io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
    }

    pub(super) fn start(addr: SocketAddr) -> io::Result<(TcpStream, bool)> {
        // A literal IP may precede all std networking. Initialize Winsock once
        // for process lifetime, with aligned storage larger than WSADATA.
        static START: OnceLock<i32> = OnceLock::new();
        let code =
            *START.get_or_init(|| unsafe { WSAStartup(0x202, [0u64; 64].as_mut_ptr().cast()) });
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code));
        }
        let mut sa = Address {
            family: 2,
            port: addr.port().to_be(),
            data: [0; 24],
        };
        let len = match addr {
            SocketAddr::V4(a) => {
                sa.data[..4].copy_from_slice(&a.ip().octets());
                16
            }
            SocketAddr::V6(a) => {
                sa.family = 23;
                sa.data[..4].copy_from_slice(&a.flowinfo().to_be_bytes());
                sa.data[4..20].copy_from_slice(&a.ip().octets());
                sa.data[20..].copy_from_slice(&a.scope_id().to_ne_bytes());
                28
            }
        };
        // SAFETY: AF_INET/6, SOCK_STREAM, IPPROTO_TCP, OVERLAPPED | NO_HANDLE_INHERIT.
        let s = unsafe { WSASocketW(sa.family.into(), 1, 6, null_mut(), 0, 0x81) };
        if s == usize::MAX {
            return Err(last_error());
        }
        let tcp = unsafe { TcpStream::from_raw_socket(s as _) };
        if unsafe { ioctlsocket(s, 0x8004667eu32 as i32, &mut 1) } != 0 {
            return Err(last_error());
        }
        let rc = unsafe { connect(s, &sa, len) };
        if rc != 0 {
            let err = last_error();
            if err.raw_os_error() != Some(10035) {
                return Err(err);
            }
        }
        Ok((tcp, rc == 0))
    }

    pub(crate) fn ready(
        tcp: &TcpStream,
        write: bool,
        connecting: bool,
        wait: Duration,
    ) -> io::Result<bool> {
        let set = || {
            let mut fds = FdSet {
                count: 1,
                sockets: [0; 64],
            };
            fds.sockets[0] = tcp.as_raw_socket() as usize;
            fds
        };
        let mut rw = set();
        let mut except = set();
        let tv = Timeval {
            seconds: 0,
            micros: wait.as_micros().max(1) as i32,
        };
        let (r, w) = if write {
            (null_mut(), &raw mut rw)
        } else {
            (&raw mut rw, null_mut())
        };
        // SAFETY: select mutates only these disjoint sets. Failed connects
        // signal exceptfds, so dial must inspect SO_ERROR on either outcome.
        // Urgent data on an established stream does not make ordinary I/O ready.
        let except = if connecting {
            &raw mut except
        } else {
            null_mut()
        };
        let rc = unsafe { select(0, r, w, except, &tv) };
        if rc < 0 {
            Err(last_error())
        } else {
            Ok(rc != 0)
        }
    }
}
