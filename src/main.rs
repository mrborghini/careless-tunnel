use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use careless_tunnel::{
    Result,
    cli::{Cli, ParsedCommand},
};
use clap::Parser;
use rand::RngCore;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("careless-tunnel: {error}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .compact()
        .init();

    match Cli::parse().into_command()? {
        ParsedCommand::GenerateToken => {
            let mut token = [0_u8; 32];
            rand::rng().fill_bytes(&mut token);
            println!("{}", URL_SAFE_NO_PAD.encode(token));
            Ok(())
        }
        ParsedCommand::Server(config) => careless_tunnel::tunnel::run_server(config).await,
        ParsedCommand::Owner(config, ui) => careless_tunnel::client_ui::run_owner(config, ui).await,
        ParsedCommand::Monitor(config) => careless_tunnel::monitor::run(config).await,
        ParsedCommand::Invite(command) => careless_tunnel::invite::client::run(command).await,
        ParsedCommand::AutoHttpsSync(config) => {
            careless_tunnel::auto_https::sync::run(config).await
        }
    }
}
