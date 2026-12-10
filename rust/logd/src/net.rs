//! The system calls a collector's connection needs that std doesn't give: a TCP connection from a
//! chosen source address, the send queue's depth (SIOCOUTQ), an interface's addresses, poll and an
//! eventfd. Declared by hand against musl, as flintwall-connlog's are.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::os::raw::{c_char, c_int, c_short, c_uint, c_ulong, c_void};
use std::os::unix::io::{FromRawFd, RawFd};
use std::time::Duration;

#[repr(C)]
pub struct PollFd {
    pub fd: c_int,
    pub events: c_short,
    pub revents: c_short,
}

#[repr(C)]
struct IfAddrs {
    next: *mut IfAddrs,
    name: *const c_char,
    flags: c_uint,
    addr: *const SockAddr,
    netmask: *const c_void,
    ifu: *const c_void,
    data: *const c_void,
}

#[repr(C)]
struct SockAddr {
    family: u16,
    data: [u8; 26],
}

extern "C" {
    fn socket(domain: c_int, ty: c_int, proto: c_int) -> c_int;
    fn bind(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn connect(fd: c_int, addr: *const c_void, len: u32) -> c_int;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, val: *mut c_void, len: *mut u32) -> c_int;
    fn setsockopt(fd: c_int, level: c_int, name: c_int, val: *const c_void, len: u32) -> c_int;
    fn ioctl(fd: c_int, req: c_ulong, ...) -> c_int;
    fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
    fn poll(fds: *mut PollFd, n: c_ulong, timeout: c_int) -> c_int;
    fn eventfd(init: c_uint, flags: c_int) -> c_int;
    fn read(fd: c_int, buf: *mut c_void, n: usize) -> isize;
    fn write(fd: c_int, buf: *const c_void, n: usize) -> isize;
    fn getifaddrs(out: *mut *mut IfAddrs) -> c_int;
    fn freeifaddrs(p: *mut IfAddrs);
}

const AF_INET: c_int = 2;
const AF_INET6: c_int = 10;
const SOCK_STREAM: c_int = 1;
const SOCK_NONBLOCK: c_int = 0o4000;
const SOCK_CLOEXEC: c_int = 0o2000000;
const SOL_SOCKET: c_int = 1;
const SO_ERROR: c_int = 4;
const SO_KEEPALIVE: c_int = 9;
const IPPROTO_TCP: c_int = 6;
const TCP_KEEPIDLE: c_int = 4;
const TCP_KEEPINTVL: c_int = 5;
const F_GETFL: c_int = 3;
const F_SETFL: c_int = 4;
const O_NONBLOCK: c_int = 0o4000;
const EINPROGRESS: i32 = 115;
const SIOCOUTQ: c_ulong = 0x5411;
pub const POLLIN: c_short = 1;
pub const POLLOUT: c_short = 4;
const EFD_CLOEXEC: c_int = 0o2000000;
const EFD_NONBLOCK: c_int = 0o4000;

fn sockaddr(a: &SocketAddr) -> ([u8; 28], u32) {
    let mut b = [0u8; 28];
    match a {
        SocketAddr::V4(v) => {
            b[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
            b[2..4].copy_from_slice(&v.port().to_be_bytes());
            b[4..8].copy_from_slice(&v.ip().octets());
            (b, 16)
        }
        SocketAddr::V6(v) => {
            b[0..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
            b[2..4].copy_from_slice(&v.port().to_be_bytes());
            b[8..24].copy_from_slice(&v.ip().octets());
            b[24..28].copy_from_slice(&v.scope_id().to_ne_bytes());
            (b, 28)
        }
    }
}

/// poll(2) on a set of fds. Says how many are ready.
pub fn poll_fds(fds: &mut [PollFd], timeout_ms: i32) -> io::Result<usize> {
    let n = unsafe { poll(fds.as_mut_ptr(), fds.len() as c_ulong, timeout_ms) };
    if n < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            return Ok(0);
        }
        return Err(e);
    }
    Ok(n as usize)
}

/// Waits for events on fd for up to timeout, looking at cancel every 100 ms. Ok(true) when fd is
/// ready, Ok(false) when the time ran out, and an Interrupted error when cancel says so (N-11).
pub fn wait_fd(
    fd: RawFd,
    events: c_short,
    timeout: Duration,
    cancel: &dyn Fn() -> bool,
) -> io::Result<bool> {
    let end = std::time::Instant::now() + timeout;
    loop {
        if cancel() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "cancelled"));
        }
        let left = end.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Ok(false);
        }
        let slice = left.min(Duration::from_millis(100));
        let mut p = [PollFd {
            fd,
            events,
            revents: 0,
        }];
        // Round up, so a last fraction of a millisecond still waits
        if poll_fds(&mut p, slice.as_millis().max(1) as i32)? > 0 {
            return Ok(true);
        }
    }
}

/// A TCP connection to dst, from local when it's set, within timeout, with keepalives every 30 s.
/// cancel is looked at every 100 ms while the connection is in progress, so a sender that is being
/// stopped doesn't wait out a collector that doesn't answer (N-11).
pub fn connect_tcp(
    dst: SocketAddr,
    local: Option<IpAddr>,
    timeout: Duration,
    cancel: &dyn Fn() -> bool,
) -> io::Result<TcpStream> {
    let fam = if dst.is_ipv4() { AF_INET } else { AF_INET6 };
    let fd = unsafe { socket(fam, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let s = unsafe { TcpStream::from_raw_fd(fd) }; // closes it on any return
    if let Some(l) = local {
        let (b, len) = sockaddr(&SocketAddr::new(l, 0));
        if unsafe { bind(fd, b.as_ptr() as *const c_void, len) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    let (b, len) = sockaddr(&dst);
    if unsafe { connect(fd, b.as_ptr() as *const c_void, len) } < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() != Some(EINPROGRESS) {
            return Err(e);
        }
        if !wait_fd(fd, POLLOUT, timeout, cancel)? {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("dial tcp {dst}: i/o timeout"),
            ));
        }
        let mut err: c_int = 0;
        let mut l: u32 = 4;
        unsafe {
            getsockopt(
                fd,
                SOL_SOCKET,
                SO_ERROR,
                &mut err as *mut _ as *mut c_void,
                &mut l,
            )
        };
        if err != 0 {
            return Err(io::Error::from_raw_os_error(err));
        }
    }
    unsafe {
        let fl = fcntl(fd, F_GETFL);
        fcntl(fd, F_SETFL, fl & !O_NONBLOCK);
        let one: c_int = 1;
        let secs: c_int = 30;
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_KEEPALIVE,
            &one as *const _ as *const c_void,
            4,
        );
        setsockopt(
            fd,
            IPPROTO_TCP,
            TCP_KEEPIDLE,
            &secs as *const _ as *const c_void,
            4,
        );
        setsockopt(
            fd,
            IPPROTO_TCP,
            TCP_KEEPINTVL,
            &secs as *const _ as *const c_void,
            4,
        );
    }
    Ok(s)
}

/// What's in a TCP socket's send queue: not sent, or sent and not acknowledged (tcp(7)).
pub fn outq(fd: RawFd) -> io::Result<i64> {
    let mut n: c_int = 0;
    if unsafe { ioctl(fd, SIOCOUTQ, &mut n as *mut c_int) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as i64)
}

/// An interface's addresses, as getifaddrs(3) has them.
pub fn interface_addrs(name: &str) -> io::Result<Option<Vec<IpAddr>>> {
    let mut head: *mut IfAddrs = std::ptr::null_mut();
    if unsafe { getifaddrs(&mut head) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut found = false;
    let mut out = Vec::new();
    let mut p = head;
    while !p.is_null() {
        let ifa = unsafe { &*p };
        let n = unsafe { std::ffi::CStr::from_ptr(ifa.name) };
        if n.to_bytes() == name.as_bytes() {
            found = true;
            if !ifa.addr.is_null() {
                let sa = unsafe { &*ifa.addr };
                if sa.family as c_int == AF_INET {
                    out.push(IpAddr::V4(Ipv4Addr::new(
                        sa.data[2], sa.data[3], sa.data[4], sa.data[5],
                    )));
                } else if sa.family as c_int == AF_INET6 {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(&sa.data[6..22]);
                    out.push(IpAddr::V6(Ipv6Addr::from(o)));
                }
            }
        }
        p = ifa.next;
    }
    unsafe { freeifaddrs(head) };
    Ok(if found { Some(out) } else { None })
}

/// An eventfd, to wake a sender out of poll.
pub struct EventFd(pub RawFd);

impl EventFd {
    pub fn new() -> io::Result<EventFd> {
        let fd = unsafe { eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(EventFd(fd))
    }
    pub fn notify(&self) {
        let one: u64 = 1;
        unsafe { write(self.0, &one as *const u64 as *const c_void, 8) };
    }
    pub fn drain(&self) {
        let mut v: u64 = 0;
        unsafe { read(self.0, &mut v as *mut u64 as *mut c_void, 8) };
    }
}

impl Drop for EventFd {
    fn drop(&mut self) {
        unsafe { close(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use std::time::Instant;

    // N-11: a wait that nothing will end stops when cancel says so, not when the timeout does.
    #[test]
    fn a_wait_stops_when_cancelled() {
        let efd = EventFd::new().unwrap(); // never readable: nothing writes to it
        let flag = AtomicBool::new(false);
        std::thread::scope(|sc| {
            sc.spawn(|| {
                std::thread::sleep(Duration::from_millis(300));
                flag.store(true, SeqCst);
            });
            let t = Instant::now();
            let r = wait_fd(efd.0, POLLIN, Duration::from_secs(10), &|| {
                flag.load(SeqCst)
            });
            let e = t.elapsed();
            assert_eq!(r.unwrap_err().kind(), io::ErrorKind::Interrupted);
            assert!(
                e >= Duration::from_millis(250),
                "cancelled before it was asked: {e:?}"
            );
            assert!(e < Duration::from_secs(2), "took {e:?} to see the cancel");
        });
    }

    // The controls: the timeout still ends a wait nobody cancels, and a ready fd is said ready.
    #[test]
    fn a_wait_times_out_and_sees_ready() {
        let efd = EventFd::new().unwrap();
        let t = Instant::now();
        assert!(!wait_fd(efd.0, POLLIN, Duration::from_millis(250), &|| false).unwrap());
        assert!(t.elapsed() >= Duration::from_millis(240));
        efd.notify();
        assert!(wait_fd(efd.0, POLLIN, Duration::from_secs(5), &|| false).unwrap());
    }
}
