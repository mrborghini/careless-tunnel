use std::{
    io,
    net::{IpAddr, SocketAddr},
};

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};

use crate::protocol::{PortProtocol, PortSpec, StatusCode};

pub enum BoundSocket {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

/// Binds a TCP listener. On Unix `SO_REUSEADDR` only allows a quick rebind
/// over `TIME_WAIT` connections. On Windows the same option would let another
/// local process bind the very same active address and intercept its traffic
/// (including admin API bearer tokens), so it is never set there; the socket
/// claims the address with `SO_EXCLUSIVEADDRUSE` instead.
pub fn bind_tcp_addr(address: SocketAddr) -> io::Result<TcpListener> {
    let domain = Domain::for_address(address);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    #[cfg(windows)]
    set_exclusive_address_use(&socket)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    let listener = std::net::TcpListener::from(socket);
    TcpListener::from_std(listener)
}

#[cfg(windows)]
fn set_exclusive_address_use(socket: &Socket) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;

    // ws2_32 is always linked by std on Windows.
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(socket: usize, level: i32, name: i32, value: *const u8, length: i32) -> i32;
    }
    const SOL_SOCKET: i32 = 0xffff;
    // `SO_EXCLUSIVEADDRUSE` is defined as `~SO_REUSEADDR` (`SO_REUSEADDR` = 4).
    const SO_EXCLUSIVEADDRUSE: i32 = !4;
    let enabled: i32 = 1;
    // SAFETY: the socket handle is valid for the lifetime of `socket`, and the
    // option value points at a live, correctly sized `i32`.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&enabled as *const i32).cast::<u8>(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn bind_public(bind_ip: IpAddr, spec: PortSpec) -> io::Result<BoundSocket> {
    let address = SocketAddr::new(bind_ip, spec.port);
    match spec.protocol {
        PortProtocol::Tcp => Ok(BoundSocket::Tcp(bind_tcp_addr(address)?)),
        PortProtocol::Udp => {
            let domain = Domain::for_address(address);
            let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
            socket.set_nonblocking(true)?;
            socket.bind(&address.into())?;
            let socket = std::net::UdpSocket::from(socket);
            Ok(BoundSocket::Udp(UdpSocket::from_std(socket)?))
        }
    }
}

pub fn bind_status(error: &io::Error) -> StatusCode {
    match error.kind() {
        io::ErrorKind::AddrInUse => StatusCode::AddrInUse,
        io::ErrorKind::PermissionDenied => StatusCode::PermissionDenied,
        _ => StatusCode::BindFailed,
    }
}
