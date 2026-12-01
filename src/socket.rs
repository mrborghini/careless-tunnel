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

pub fn bind_tcp_addr(address: SocketAddr) -> io::Result<TcpListener> {
    let domain = Domain::for_address(address);
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(1024)?;
    let listener = std::net::TcpListener::from(socket);
    TcpListener::from_std(listener)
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
