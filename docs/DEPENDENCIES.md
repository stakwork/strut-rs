# Dependencies

Why each crate is here. A runner gets those of `trust`, `core` and `strut-run`,
and its package's; `fixtures` is never part of it.

## `crates/trust`

| Crate | For |
| --- | --- |
| `baklava` | who may do what: every signature by a person or an agent. Our own, copied in whole: `vendor/README.md` |
| `ed25519-dalek` | the runner's own signatures |
| `sha2` | hashes of workflows and reports |
| `hpke` | sealed secrets by the standard (RFC 9180), so we build no construction of our own |
| `hmac` | makes each package a key of its own; `hpke` uses it already |
| `getrandom` | the runner's keys, from the system's randomness |
| `zeroize` | wipes keys and secrets from memory |
| `serde`, `serde_json` | JSON; our strict reader is a visitor on top |
| `base64`, `hex` | the two encodings in the formats |
| `regex` | a manifest's patterns, in linear time whatever the pattern; its Unicode tables name the characters nobody sees |
| `time` | RFC 3339 times |
| `ureq` | the store client: small, blocking, no async stack. TLS by rustls |
| `tokio` | runs those blocking calls off the engine's threads |
| `proptest` | tests only |

## `vendor/baklava`

| Crate | For |
| --- | --- |
| `ed25519-dalek` | Ed25519 signatures, checked strictly |
| `p256`, `k256` | P-256, the keys of a phone's or a laptop's secure chip, and secp256k1 |
| `sha2`, `hex`, `serde`, `serde_json`, `zeroize` | as above |
| `base64` | its tokens, which strut-run doesn't take |

## `crates/door`

`axum` serves the store; `anyhow`, `serde_json`, `sha2` and `tokio` as elsewhere.
Its image adds two Alpine packages: `wireguard-tools-wg`, which sets the kernel's
WireGuard up, and `setpriv`, which drops every right before the program starts.

## `crates/fixtures`

`anyhow`, `baklava`, `hex` and `serde_json`, as above.

## The engine (`crates/core`)

| Crate | Why |
| --- | --- |
| `saphyr-parser` | YAML events, in safe Rust with one small dependency of its own. We turn them into values ourselves, by js-yaml's rules |
| `serde_json`, `serde` | what a step takes and gives, and the run log. `float_roundtrip` reads numbers exactly, as JavaScript does |
| `tokio` | steps at the same time, and the time limit |
| `async-trait` | `Step` as a trait object |

## The runner (`crates/strut-run`)

| Crate | Why |
| --- | --- |
| `anyhow` | errors that stop the program, or that it prints |
| `async-trait` | `report` and `alert` are steps |
| `baklava` | what is revoked, and the record of requests used once |
| `serde`, `serde_json` | the config file, and what it keeps on the disk |
| `tokio` | the loop, the runs beside it, and SIGTERM |
| `ureq` | posts the open alerts to the push URL; the same client the store uses |
| `getrandom` | tests only: ids and random kills |

`dependencies.txt` in `crates/strut-run`, and beside each package's runner, lists
every crate in that binary on Linux. A test fails when a list changes, or if it
ever holds an HTTP server. After a change you meant:
`UPDATE=1 cargo test -p strut-run --test dependencies`.
