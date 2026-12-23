# strut-rs

`strut-run` runs signed workflows on a server, and nothing else: no open port, no
shell, no plugins. A person signs each action, that exact one, and an agent may
only look. A Mac reaches it through a private tunnel that ends at its door.

Unfinished, and no outsider has reviewed its security yet.

- [docs/FORMATS.md](docs/FORMATS.md): the contract between the parts
- [docs/PACKAGES.md](docs/PACKAGES.md): how to teach a runner something new
- [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md): why each crate is here

## The parts

| | |
| --- | --- |
| `crates/strut-run` | the runner. It knows no package |
| `crates/core` | the engine: [strut](https://github.com/stakwork/strut)'s workflow YAML and expressions |
| `crates/trust` | what a permission allows, sealed secrets, the store's client |
| `crates/door` | the store on the runner's own server, behind a WireGuard tunnel. A program of its own, with no key that counts |
| `crates/fixtures` | NOT part of it: writes `docs/fixtures`, the examples every implementation is tested against |
| `vendor/baklava` | who signed what, and what they were allowed: a copy, see [vendor/README.md](vendor/README.md) |

What a runner can do to its server is in a package, compiled in. So each kind of
server has a program of its own, holding no code for any other. There is no
package here: the runner alone can only wait, keep values and report.

## Rules that keep it small

1. The secure build never gets a shell, a plugin system, a generic HTTP step or
   an open port.
2. A new step needs a real workflow waiting for it, and goes in a package. A
   runner is built with the packages its server needs, and no other. Nothing
   here may name one, examples aside.
3. Where the YAML or an expression behaves differently from strut, that is a bug
   here.
4. A value from a request is never pasted into a command, a path or a URL.
5. A secret is never in a log, a report, an error or a step's output.

## Tests

```bash
cargo test --workspace
```
