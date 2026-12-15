mod args;
mod capsules;
mod client;
mod destination;
mod dgrams;
mod h3_noq;
mod packet;
mod prios;
mod relay;
mod tcp;
mod tls;
mod token;

use args::{Cli, Command};
use clap::Parser;
use std::io::{self, IsTerminal};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main]
async fn main() -> Result<(), Error> {
    let command = Cli::parse().command;
    let level = match &command {
        Command::Token { .. } => "off",
        Command::Relay(args) => &args.log_level,
        Command::Client(args) => &args.log_level,
    };
    let color = io::stderr().is_terminal()
        && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
        && std::env::var_os("TERM").as_deref() != Some(std::ffi::OsStr::new("dumb"));
    tracing_subscriber::fmt()
        .with_max_level(level.parse::<tracing::level_filters::LevelFilter>()?)
        .with_ansi(color)
        .with_writer(io::stderr)
        .init();
    match command {
        Command::Token { tokens } => token::issue(tokens.as_deref()),
        Command::Relay(args) => relay::serve(*args).await,
        Command::Client(args) => client::run(*args).await,
    }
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
