mod args;
mod capsules;
mod destination;
mod dgrams;
mod h3_noq;
mod prios;
mod relay;
mod tls;

use args::{Cli, Command};
use clap::Parser;

type Error = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let Command::Relay(args) = Cli::parse().command;
    tracing_subscriber::fmt()
        .with_max_level(
            args.log_level
                .parse::<tracing::level_filters::LevelFilter>()?,
        )
        .with_writer(std::io::stderr)
        .init();
    relay::serve(args).await
}

async fn stopped() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => result,
            _ = terminate.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await
}
