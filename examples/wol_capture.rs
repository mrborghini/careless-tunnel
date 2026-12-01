use std::{io, net::SocketAddr, time::Duration};

use careless_tunnel::cli::MacAddress;
use clap::Parser;
use tokio::{net::UdpSocket, time::timeout};

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:19004")]
    bind: SocketAddr,
    #[arg(long)]
    mac: MacAddress,
    #[arg(long, default_value_t = 3)]
    packets: usize,
    #[arg(long, default_value = "10s", value_parser = humantime::parse_duration)]
    timeout: Duration,
}

#[tokio::main]
async fn main() -> io::Result<()> {
    let args = Args::parse();
    let socket = UdpSocket::bind(args.bind).await?;
    let expected = careless_tunnel::monitor::magic_packet(args.mac);
    let mut buffer = [0_u8; 102];
    for index in 1..=args.packets {
        let (length, peer) = timeout(args.timeout, socket.recv_from(&mut buffer))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "Wake-on-LAN capture timed out")
            })??;
        if length != expected.len() || buffer != expected {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Wake-on-LAN magic packet",
            ));
        }
        println!("captured valid magic packet {index} from {peer}");
    }
    Ok(())
}
