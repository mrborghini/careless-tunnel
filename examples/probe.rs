use std::{io, net::SocketAddr, time::Duration};

use clap::{Parser, ValueEnum};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};

#[derive(Clone, Copy, ValueEnum)]
enum Protocol {
    Tcp,
    Udp,
}

#[derive(Parser)]
struct Args {
    #[arg(value_enum)]
    protocol: Protocol,
    address: SocketAddr,
    #[arg(default_value = "careless-tunnel-probe")]
    message: String,
    #[arg(long, default_value = "10s", value_parser = humantime::parse_duration)]
    timeout: Duration,
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let args = Args::parse();
    let expected = args.message.into_bytes();
    let received = timeout(args.timeout, async {
        match args.protocol {
            Protocol::Tcp => probe_tcp(args.address, &expected).await,
            Protocol::Udp => probe_udp(args.address, &expected).await,
        }
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "probe timed out"))??;
    if received != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "echo response did not match the request",
        ));
    }
    println!("echo verified ({} bytes)", received.len());
    Ok(())
}

async fn probe_tcp(address: SocketAddr, message: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(address).await?;
    stream.write_all(message).await?;
    let mut response = vec![0_u8; message.len()];
    stream.read_exact(&mut response).await?;
    Ok(response)
}

async fn probe_udp(address: SocketAddr, message: &[u8]) -> io::Result<Vec<u8>> {
    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(address).await?;
    socket.send(message).await?;
    let mut response = vec![0_u8; 65_535];
    let length = socket.recv(&mut response).await?;
    response.truncate(length);
    Ok(response)
}
