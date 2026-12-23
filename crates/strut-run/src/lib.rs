//! Runs signed workflows, and nothing else (PLAN.md). It listens on no port:
//! it reads a store it doesn't trust and writes signed answers back.
//!
//! What it can do to a server is in packages (`packages/`). Each has a program
//! of its own, which is [`main`] with that package's steps.

mod config;
mod crash;
mod disk;
mod line;
mod log;
mod offer;
mod packages;
mod runner;
mod send;
mod steps;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::json;
use sr_core::Package;
use sr_trust::RunnerKeys;
use tokio::signal::unix::{SignalKind, signal};

use config::File;
use disk::Disk;
use packages::Packages;
use runner::Runner;

const USAGE: &str = "usage:
  strut-run init <config.json>                 make the keys, or tell them again
  strut-run run <config.json>
  strut-run offer <config.json> <name>         offer the credential on stdin to a person
  strut-run offer-again <config.json> <name>   the last one, if it is for the binding on stdin (3: it isn't)
  strut-run passes                             each credential it asks for: package, name, limits
  strut-run read-line <text>                   what is in the line a person pasted
  strut-run start-over <config.json>           forget the organization, for a new trust file";

/// Longer than any one step takes, so a payment isn't cut off by a restart.
const STOP: Duration = Duration::from_secs(100);

pub fn main(packages: &[Package]) -> Result<()> {
    // A panic's own words could quote anything, so only its place is told.
    std::panic::set_hook(Box::new(|p| match p.location() {
        Some(at) => eprintln!("crashed at {at}"),
        None => eprintln!("crashed"),
    }));
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["init", config] => init(&File::read(Path::new(config))?, packages),
        ["run", config] => run(&File::read(Path::new(config))?, packages),
        ["offer", config, name] => offer::new(
            &File::read(Path::new(config))?,
            packages,
            name,
            std::io::stdin(),
        ),
        ["offer-again", config, name] => {
            let done = offer::again(
                &File::read(Path::new(config))?,
                packages,
                name,
                std::io::stdin(),
            )?;
            // Not a failure to tell of: its caller asks for a new one.
            std::process::exit(if done { 0 } else { 3 });
        }
        ["passes"] => {
            for pass in packages
                .iter()
                .flat_map(|p| p.passes.iter().map(move |q| (p.name, q)))
            {
                println!("{} {} {}", pass.0, pass.1.name, pass.1.limits.trim());
            }
            Ok(())
        }
        ["read-line", text] => {
            println!("{}", line::read(text)?);
            Ok(())
        }
        ["start-over", config] => start_over(&File::read(Path::new(config))?),
        _ => bail!("{USAGE}"),
    }
}

/// Makes the keys, or finds the ones that are there, and tells the public ones.
fn init(file: &File, packages: &[Package]) -> Result<()> {
    let keys = Disk::init(&file.data)?;
    tell_keys(&keys, &Packages::open(packages, &keys)?, file)
}

/// For a new organization. The runner must not be running.
fn start_over(file: &File) -> Result<()> {
    let (disk, trust) = (Disk::open(&file.data, &file.server)?, file.trust()?);
    if disk.is_of(&trust) {
        println!("it is this organization's already");
        return Ok(());
    }
    // First: whoever the old one let into the tunnel is out, whatever comes next.
    if let Some(path) = &file.macs_file {
        disk::write_public(path, "")?;
    }
    disk.start_over(&trust)?;
    println!("it starts over, with the same keys");
    Ok(())
}

fn tell_keys(keys: &RunnerKeys, packages: &Packages, file: &File) -> Result<()> {
    let public = json!({
        "v": 1, "server": file.server, "sign_key": keys.sign_key(),
        "seal_key": keys.seal_key(), "ids": packages.ids,
    });
    println!("{public}");
    if let Some(path) = &file.public_file {
        disk::write_public(path, &public.to_string())
            .with_context(|| path.display().to_string())?;
    }
    Ok(())
}

#[tokio::main]
async fn run(file: &File, packages: &[Package]) -> Result<()> {
    let mut end = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let disk = Disk::open(&file.data, &file.server)?;
    let packages = Packages::open(packages, disk.keys())?;
    tell_keys(disk.keys(), &packages, file)?;
    // Whoever sets up the org needs the keys first, so its file may be late.
    tokio::select! {
        _ = end.recv() => return Ok(()),
        _ = interrupt.recv() => return Ok(()),
        () = file.wait_for_trust() => {}
    }
    let runner = Runner::new(file.check()?, disk, packages)?;
    let mut work = tokio::task::JoinSet::new();
    work.spawn(runner.clone().poll());
    work.spawn(runner.clone().schedule());
    work.spawn(send::store_forever(Arc::clone(&runner)));
    work.spawn(send::push_forever(Arc::clone(&runner)));
    tokio::select! {
        _ = end.recv() => {}
        _ = interrupt.recv() => {}
        // None of them ends by itself: better to stop than to limp on.
        _ = work.join_next() => bail!("a part of the runner stopped"),
    }
    println!("stopping");
    runner.stop(STOP).await;
    // The sender still runs: give it a moment for the last results.
    for _ in 0..50 {
        if runner.disk.all_sent() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(())
}
