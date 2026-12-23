# Fixtures

Examples of docs/FORMATS.md for every implementation to test against. The keys
are published here: never trust them with anything. The clock is `now` in
`trust.json`, in unix seconds, and the server is `lsp`. Baklava has fixtures of
its own, for what is the same in every app: `vendor/baklava/examples`.

Made by `cargo run -p strut-run-fixtures -- docs/fixtures`; a test fails
if a file differs from what that writes.

| File | Holds |
| --- | --- |
| `keys.json` | every key, both halves |
| `trust.json` | what a verifier is configured with: the trust record, server, clock |
| `json.json` | JSON texts with their canonical form, and texts to refuse |
| `grants.json` | good grants, with the id of each layer and the text its signatures cover. `signers` are the keys that sign an action under it |
| `signed.json` | one or more of each thing people sign, with its id and the text its signatures cover; and the proposals those requests approve |
| `refused.json` | the same as raw text, with the code each is refused with. `revoked` is what the reader has heard so far. `waiting` is neither good nor refused: more of a group must sign |
| `inputs.json` | a manifest, a filled-in title, and manifests to refuse (`bad_manifest`) |
| `secret.json` | a sealed secret, and what it opens to with `runner.seal` |
| `runner.json` | what a runner signs, good and bad |

`refused.json` cases are read as the object stored under `key`, by a server
that has the two workflows of `signed.json`.
