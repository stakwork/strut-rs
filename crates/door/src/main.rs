//! `strut-run-door <dir> <address:port> <server> <runner token file> <person token file> <trust file>`

use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use strut_run_door::Door;
use tokio::signal::unix::{SignalKind, signal};

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [dir, listen, server, runner, person, trust] = &args[..] else {
        bail!(
            "usage: strut-run-door <dir> <address:port> <server> <runner token file> <person token file> <trust file>"
        );
    };
    ensure!(
        sr_trust::json::is_name(server),
        "a server name is a-z, 0-9 and -"
    );
    let mut term = signal(SignalKind::terminate())?;
    let (runner, person) = tokio::select! {
        tokens = async { anyhow::Ok((token(runner).await?, token(person).await?)) } => tokens?,
        _ = term.recv() => return Ok(()),
    };
    ensure!(runner != person, "the two tokens must differ");
    let trust = Path::new(trust);
    let door = Door::new(Path::new(dir), server, net()?, &runner, &person, trust)
        .with_context(|| dir.clone())?;
    if !trust.exists() {
        println!(
            "nothing can be taken back until {} is there",
            trust.display()
        );
    }
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let app = door
        .app()
        .into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(door.keep_short());
    println!("the door is open at {listen}");
    // Every write is whole or not there, so it need not wait for anyone.
    tokio::select! {
        done = async { axum::serve(listener, app).await } => Ok(done?),
        _ = term.recv() => Ok(()),
    }
}

/// The tunnel's first three numbers, as `start` has them.
fn net() -> Result<[u8; 3]> {
    let net = std::env::var("TUNNEL_NET").unwrap_or_else(|_| "10.77.0".into());
    let whole: Ipv4Addr = format!("{net}.0").parse().context("TUNNEL_NET")?;
    let [a, b, c, _] = whole.octets();
    Ok([a, b, c])
}

/// Setup may write it only after we start.
async fn token(file: &str) -> Result<String> {
    if !Path::new(file).exists() {
        println!("waiting for {file}");
    }
    while !Path::new(file).exists() {
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let token = std::fs::read_to_string(file).with_context(|| file.to_owned())?;
    let token = token.trim();
    ensure!(token.len() >= 32, "{file} holds no token");
    Ok(token.to_owned())
}
