# Packages

The runner checks signatures, runs workflows, opens secrets, keeps what a
workflow remembers, and reports. What it can do to a server comes from a package,
compiled in: there is no way to load one into a running runner, so nobody can.

A package is in a repo of its own, or one of several, which has this repo as the
folder `strut-rs`: a git submodule, so at one commit. Its root is a cargo
workspace with `exclude = ["strut-rs"]`, and `packages/<folder>` has:

| | |
| --- | --- |
| a crate, e.g. `cln/` | the steps |
| `runner/` | a program of a few lines: `strut_run::main(&[my_steps::PACKAGE])`. Its crate is `strut-run-<folder>` |
| `workflows/` | YAML and manifests, published by a person |
| `strut/` | a strut package with an app, if there is one |

Build both images from the root of that repo:

```bash
docker build -f strut-rs/crates/strut-run/Dockerfile --build-arg RUNNER=strut-run-<folder> -t strut-run-<folder> .
docker build -f strut-rs/crates/door/Dockerfile -t strut-run-door strut-rs
```

Two of the runner's own test files work in the package's runner as well, each
with a `#[path]`: `tests/dependencies.rs` keeps a list of every crate in the
binary, and `tests/common` runs the real program against a store and an
organization made for the test.

## The steps

`Package` has a name and makes its steps (`crates/core/src/package.rs`). Every
type starts with the name: `cln/open`. A `Step` says (`crates/core/src/step.rs`):

- **`looks`**: it changes nothing, whatever its config. An agent may run such
  steps with nobody asked, so when in doubt leave it out. The default is no.
- **`counts`**: the units it holds to a permission's `limits`, by calling
  `ctx.grant.spend("sats", n)` BEFORE it acts, and stopping on `false`. Everything
  a person might want to limit should have a unit.
- **`run`**: plain data in, plain data out. A failure is a short code and a
  sentence of ours, never the text of another program's error.

It reaches the world with what a workflow names: a secret, opened with
`ctx.secrets`, used only where the secret's signed `binding` says. If the
credential can be locked to a key, the package gets one that is its own and
stays the same (`open`), and tells its public half as `id`.

## What must hold without the runner

Assume the runner is hacked. What then limits it is the credential it holds, and
nothing here. For a Lightning node that is a rune, narrow and locked to one method. On
AWS it would be a role for the one thing the runner is for: AWS can't check a
person's approval, so a hacked runner could do all that its role allows. So:

- one runner for one job, with a credential for that job;
- steps for one act each ("restart this server"), never "call any API".

## What an approval shows

A manifest's `does` has a line for each step that changes something. The runner
refuses a workflow that leaves one out, so a person is never shown less than the
steps that would run. The words are the author's.

A new package needs no change to the runner, the store or the signing.
