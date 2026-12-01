use std::{net::SocketAddr, sync::Arc};

use clap::Parser;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};

#[derive(Parser)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:19001")]
    bind: SocketAddr,
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args = Args::parse();
    let tcp = TcpListener::bind(args.bind).await?;
    let udp = Arc::new(UdpSocket::bind(args.bind).await?);
    eprintln!("TCP and UDP echo services listening on {}", args.bind);

    let mut udp_task = {
        let udp = udp.clone();
        tokio::spawn(async move {
            let mut buffer = vec![0_u8; 65_535];
            loop {
                let (length, peer) = udp.recv_from(&mut buffer).await?;
                udp.send_to(&buffer[..length], peer).await?;
            }
            #[allow(unreachable_code)]
            Ok::<(), std::io::Error>(())
        })
    };

    loop {
        tokio::select! {
            result = tcp.accept() => {
                let (stream, _) = result?;
                tokio::spawn(echo_tcp(stream));
            }
            result = &mut udp_task => {
                return result.map_err(std::io::Error::other)?;
            }
        }
    }
}

async fn echo_tcp(mut stream: TcpStream) -> std::io::Result<()> {
    let mut buffer = vec![0_u8; 16 * 1024];
    loop {
        let length = stream.read(&mut buffer).await?;
        if length == 0 {
            return Ok(());
        }
        stream.write_all(&buffer[..length]).await?;
    }
}
