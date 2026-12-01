use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    time::{sleep, timeout},
};
use tracing::{debug, info, warn};

use crate::{
    Result,
    cli::{MacAddress, MonitorConfig},
    error::Error,
    protocol::{ControlMessage, MonitorPolicy, SessionRole, bounded_message},
    session::{ClientSession, connect_client},
};

pub async fn run(config: MonitorConfig) -> Result<()> {
    let mut established = false;
    let mut delay = Duration::from_secs(1);
    loop {
        match connect_client(
            &config.server,
            SessionRole::Monitor,
            config.ports.clone(),
            config.domains.clone(),
            Some(MonitorPolicy {
                wake_timeout: config.wake_timeout,
                trigger: config.trigger,
            }),
            &config.token,
        )
        .await
        {
            Ok(session) => {
                established = true;
                delay = Duration::from_secs(1);
                info!(
                    server = %config.server,
                    ports = ?config.ports,
                    domains = ?config.domains,
                    "standby monitor established"
                );
                match run_session(&config, session).await {
                    Ok(MonitorExit::Shutdown) => return Ok(()),
                    Ok(MonitorExit::Disconnected) => warn!("monitor disconnected; reconnecting"),
                    Err(error) => warn!(%error, "monitor failed; reconnecting"),
                }
            }
            Err(error) if !established => return Err(error),
            Err(error) => warn!(%error, "monitor reconnect attempt failed"),
        }
        let jitter = 0.8 + rand::random::<f64>() * 0.4;
        tokio::select! {
            _ = sleep(delay.mul_f64(jitter)) => {},
            _ = shutdown_signal() => return Ok(()),
        }
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}

enum MonitorExit {
    Shutdown,
    Disconnected,
}

async fn run_session(config: &MonitorConfig, mut session: ClientSession) -> Result<MonitorExit> {
    loop {
        tokio::select! {
            _ = shutdown_signal() => {
                session.connection.close(0_u32.into(), b"monitor shutdown");
                timeout(Duration::from_secs(1), session.endpoint.wait_idle()).await.ok();
                return Ok(MonitorExit::Shutdown);
            }
            error = session.connection.closed() => {
                debug!(%error, "QUIC monitor connection closed");
                return Ok(MonitorExit::Disconnected);
            }
            message = session.reader.receive() => {
                match message {
                    Ok(ControlMessage::WakeRequest { attempt_id }) => {
                        match send_wake_on_lan(
                            config.mac,
                            config.destination,
                            config.bind_ip,
                        ).await {
                            Ok(()) => {
                                session.control.send(&ControlMessage::WakeDispatched { attempt_id }).await?;
                            }
                            Err(error) => {
                                session.control.send(&ControlMessage::WakeFailed {
                                    attempt_id,
                                    message: bounded_message(error.to_string()),
                                }).await?;
                            }
                        }
                    }
                    Ok(message) => debug!(?message, "monitor control event"),
                    Err(_) => return Ok(MonitorExit::Disconnected),
                }
            }
        }
    }
}

pub fn magic_packet(mac: MacAddress) -> [u8; 102] {
    let mut packet = [0_u8; 102];
    packet[..6].fill(0xff);
    for index in 0..16 {
        let start = 6 + index * 6;
        packet[start..start + 6].copy_from_slice(&mac.0);
    }
    packet
}

pub async fn send_wake_on_lan(
    mac: MacAddress,
    destination: SocketAddr,
    bind_ip: Option<IpAddr>,
) -> Result<()> {
    if !destination.is_ipv4() {
        return Err(Error::Cli("Wake-on-LAN destination must be IPv4".into()));
    }
    let bind_ip = bind_ip.unwrap_or(Ipv4Addr::UNSPECIFIED.into());
    if !bind_ip.is_ipv4() {
        return Err(Error::Cli("Wake-on-LAN source address must be IPv4".into()));
    }
    let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
    socket.set_broadcast(true)?;
    let packet = magic_packet(mac);
    for index in 0..3 {
        socket.send_to(&packet, destination).await?;
        if index != 2 {
            sleep(Duration::from_millis(250)).await;
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await.ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wake_packet_has_standard_layout() {
        let mac = MacAddress([0, 1, 2, 3, 4, 5]);
        let packet = magic_packet(mac);
        assert_eq!(&packet[..6], &[0xff; 6]);
        for chunk in packet[6..].chunks_exact(6) {
            assert_eq!(chunk, mac.0);
        }
    }

    #[tokio::test]
    async fn sends_three_packets_to_unicast_test_destination() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = receiver.local_addr().unwrap();
        let send = tokio::spawn(send_wake_on_lan(
            MacAddress([1, 2, 3, 4, 5, 6]),
            destination,
            Some(Ipv4Addr::LOCALHOST.into()),
        ));
        let mut packet = [0_u8; 102];
        for _ in 0..3 {
            assert_eq!(receiver.recv(&mut packet).await.unwrap(), 102);
            assert_eq!(&packet[6..12], &[1, 2, 3, 4, 5, 6]);
        }
        send.await.unwrap().unwrap();
    }
}
