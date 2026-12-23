//! What a secure binary is made of. A new crate here should be a decision, so
//! the list is in the repo: `UPDATE=1 cargo test --test dependencies`.
//!
//! It checks whichever crate it is part of: a package's runner includes it too.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

/// Each would mean a server, a shell, or the test tools in the binary.
const NEVER: &[&str] = &[
    "strut-run-dev",
    "axum",
    "hyper",
    "tower",
    "warp",
    "actix-web",
    "tiny_http",
    "rouille",
    "h2",
    "reqwest",
    "openssl",
    "libloading",
    "wasmtime",
];

const PROGRAM: &str = env!("CARGO_PKG_NAME");
const DIR: &str = env!("CARGO_MANIFEST_DIR");

fn crates() -> BTreeSet<String> {
    let mut all = BTreeSet::new();
    // What it runs on, whatever machine this test is on.
    for target in ["aarch64-unknown-linux-musl", "x86_64-unknown-linux-musl"] {
        let out = Command::new(env!("CARGO"))
            .args(["tree", "-p", PROGRAM, "-e", "normal", "--prefix", "none"])
            .args(["--locked", "--format", "{p}", "--target", target])
            .current_dir(DIR)
            .output()
            .unwrap();
        let why = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{why}");
        let text = String::from_utf8(out.stdout).unwrap();
        let names = text.lines().filter_map(|l| l.split(' ').next());
        all.extend(names.map(String::from));
    }
    all
}

#[test]
fn the_binary_is_made_of_what_we_listed() {
    let all = crates();
    for name in NEVER {
        assert!(!all.contains(*name), "{name} is in {PROGRAM}");
    }
    let list: String = all.iter().map(|n| format!("{n}\n")).collect();
    let file = Path::new(DIR).join("dependencies.txt");
    if std::env::var_os("UPDATE").is_some() {
        std::fs::write(&file, &list).unwrap();
    }
    let listed = std::fs::read_to_string(&file).unwrap_or_default();
    assert_eq!(list, listed, "{} is another list", file.display());
}
