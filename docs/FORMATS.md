# Formats

The contract between the runner, the store, the signer, the app and Peel.

What a person or an agent signs is [Baklava](../vendor/baklava/SPEC.md),
version 1: who may do what, handed on from one to the next. This file says what
strut-run adds as an app of it: its terms, its three types of action, and where
each object is stored. What the runner itself signs, and sealed secrets, are
strut-run's own.

All JSON is signed as JCS (RFC 8785), and an unknown field, a null or a
duplicate key anywhere is refused. Numbers are whole, below 2^53 either side of
0, and written plainly (`1.0`, `1e3` and `-0` are refused). Hex is lowercase. A
list of names has no repeats.

| | What people sign | What the runner signs, and the store's own |
| --- | --- | --- |
| Times | unix seconds | RFC 3339, UTC, ending in `Z` |
| Size | 64 KiB with its grant (the revoked list: 1 MiB) | 1 MiB |
| Nested | at most 16 deep | at most 32 deep |

`docs/fixtures/` has examples of all of this, good and bad, with the code each
bad one is refused with.

## The store

A dumb key/value server that nobody trusts. A bearer token keeps strangers
out; it grants no authority. An object is at most 1 MiB.

| Call | Answer |
| --- | --- |
| `PUT /o/<key>` | 204 |
| `GET /o/<key>` | the bytes, or 404 |
| `GET /l?prefix=<p>&after=<key>&limit=<n>` | `{ "keys": [...] }`, sorted |

The door (`crates/door`) takes two tokens. The runner's writes `info`, `reports`,
`results` and `offers`, people's writes the rest, and both read everything: another `PUT`
is 403, and so is a key that isn't in the table below for this server. Everyone
let in has the same token, so a Mac on the signed list, which the door knows by
its address, writes only `proposals`, `requests` and `declined`, and those only in
the first half of people's room. The runner
has 2 GB, and past that its oldest reports and results go. People have 32 MB, and
past that get 507.

The connection code a person pastes is `srun1_` and the base64url of
`{ "url", "token", "server", "key", "tunnel": { "address", "peer", "endpoint" } }`:
the door, people's token, the server's name and the runner's `sign_key`. `tunnel`
is what a Mac needs to get in: its own address there, the door's WireGuard key
and where the door is (`host:port`). A reader that is in already leaves it out.
A code may also have `approval`, the JSON text of `{ "trust": {}, "permission": {} }`:
the organization's `trust.json` and a permission it signed for the reader's own
key. The server never makes one: whoever holds the organization's keys puts it
in. So a reader that set the server up itself, and has those keys, takes none.
And it may have `app`, the digest (64 hex) of the app that shows this server, as strut
counts a package's: the SHA-256 over a line `<path>\0<sha256 of the file>` for each of its
files, sorted. The reader gets `servers/<server>/app.zip`, and takes no app with another
digest. The server doesn't make this one either, as the app runs on the reader's machine:
whoever hands out the code puts it in.

The line a person pastes on a server ends in the base64url, with no `=`, of
`{ "v": 1, "server", "endpoint": "host:port", "trust": {}, "mac": { "name", "key" } }`:
the name for the server, where a Mac reaches it, the organization's
`trust.json`, and one Mac's name and WireGuard public key. Nothing in it is
secret. The whole line, which Peel makes from the app's `server.json`
(PACKAGES.md), is

```
mkdir -p ~/strut-run && cd ~/strut-run && curl -fsSLo server.tar.gz '<url>' && echo '<sha256>  server.tar.gz' | sha256sum -c - && tar -xzf server.tar.gz && ./setup <base64url>
```

A key matches `[a-z0-9._-]+(/[a-z0-9._-]+)*`, with no `.` or `..` segment, and
is at most 300 bytes. `limit` is at most 1000. `after` may be left out.

| Key | Holds | Signed by |
| --- | --- | --- |
| `servers/<server>/info.json` | the runner's public keys and workflows | runner |
| `servers/<server>/workflows/<name>.json` | `{ action, grant }`, type `workflow` | person |
| `servers/<server>/secrets/<name>.json` | `{ action, grant }`, type `secret` | person |
| `servers/<server>/macs.json` | `{ action, grant }`, type `macs`: who may use the tunnel | person |
| `servers/<server>/offers/<name>.json` | a secret the server made, for a person to sign | runner |
| `servers/<server>/revoked.json` | the organization's list of what it took back | organization |
| `servers/<server>/revokes/<layer id>.json` | `{ revoke, grant }`: one layer taken back | whoever may |
| `servers/<server>/proposals/<id>.json` | what is asked for, no authority | nobody |
| `servers/<server>/declined/<id>.json` | `{ id, at }`: a person said no. A hint, no authority | nobody |
| `servers/<server>/requests/<id>.json` | `{ action, grant }`, type `request` | person or agent |
| `servers/<server>/reports/<seq>.json` | a report, `seq` as 12 digits | runner |
| `servers/<server>/results/<id>.json` | a request's outcome | runner |
| `servers/<server>/app.zip` | the app that shows this server, a strut package. No token writes it: whoever runs the server puts it in the store's folder | nobody: a code names its digest |

A server, workflow or secret name matches `[a-z0-9-]{1,40}`. Since the store
can put any object under any key, a reader refuses one whose own server, name
or id isn't the key's.

A store may drop proposals, requests and declines a day old, and results and
reports a month old, so that a list stays short. A reader pages through a list
to its end and never takes a missing object as proof of anything.

## The organization

`trust.json`, in the runner's own config and never read from the store, is
Baklava's trust record: whose signatures make a permission, and whose change
that.

```json
{ "v": 1, "org": "demo", "seq": 1, "prev": "",
  "grants": { "need": 1, "of": [{ "alg": "ed25519", "key": "<hex>" }, { "alg": "p256", "key": "<hex>" }] },
  "changes": { "need": 2, "of": [] } }
```

`grants` here is two people, either enough. A key is `ed25519`, `p256` or
`secp256k1`, everywhere.

The runner reads it once, at its start, laid out as you like. It takes no signed change of it from the
store: to change the organization's keys, put the new record there by hand and
start the runner again. From then on every permission the new `grants` did not
sign is refused, the workflows and secrets in use among them. The runner's data
folder belongs to one organization, and it won't start on that of another.

`strut-run start-over`, which `setup` runs when it is given another organization,
makes the folder that one's: it drops the workflows, secrets and list of Macs of
the one before, and keeps the runner's own keys, its ids and which requests ran.
Which versions and revocations it had seen it puts away by the id of the record,
and has again if that one comes back. A changed record has another id, so it is
another organization here, also under the same name: it starts with no versions
seen, and only what was taken back stays so. Whoever changes a record therefore
takes back the permissions that old lists of Macs were signed with.

## A permission

A Baklava grant with `"app": "strut-run"`: a stack of layers, each signed by the
holder of the one below, the first by the organization's `grants`.

```json
{ "v": 1, "org": "demo", "app": "strut-run", "layers": [
  { "nonce": "<32 hex>", "from": 1797768000, "until": 1805544000,
    "holder": { "alg": "p256", "key": "<hex>" }, "proof": "sign", "pass": 1,
    "terms": { "who": "Alice", "servers": ["lsp"], "levels": ["look", "fix"] },
    "sigs": [{ "by": "<key>", "sig": "<128 hex>" }] } ] }
```

Its `holder` may be a group, `{ "need": 2, "of": [...] }`. `pass` is how many
more layers may go on top: an agent's 0 means it can hand on nothing. Every
layer's terms apply, so nobody can hand on more than they have. They are a fixed
list, and one that is not in it, or not written like this, is refused
(`unknown_term`):

| Term | Required | Meaning |
| --- | --- | --- |
| `who` | yes | a name for people to read, at most 80 bytes |
| `servers` | yes | non-empty list of names. No wildcard |
| `levels` | yes | non-empty subset of `look`, `fix`, `author` |
| `workflows` | no | only these. Who has it can't sign a `secret` or `macs`, which are about no one workflow |
| `limits` | no | the most of each unit one run may use, e.g. `{ "sats": 50000 }`: at least one, each above 0. A unit is named like an input field. For each, the smallest in the stack counts |

## What people and agents sign

A Baklava action, sent and stored with the grant it is signed under:

```json
{ "action": { "v": 1, "grant": "<id of the last layer>", "at": "lsp", "type": "request",
              "id": "<32 hex>", "from": 1797854340, "until": 1797854940, "body": {},
              "sigs": [{ "by": "<key>", "sig": "<128 hex>" }] },
  "grant": {} }
```

`at` is the server's name. Each folder of the store takes its own type and no
other (`unknown_type`).

| Type | Level | Used | Lasts at most |
| --- | --- | --- | --- |
| `request` | the workflow's own | once | 10 minutes |
| `workflow` | `author` | for as long as it stands | 365 days |
| `secret` | `author` | for as long as it stands | 365 days |
| `macs` | `author` | for as long as it stands | 365 days |

The runner takes no Baklava token and no `carry` layer's secret: only actions.

### Asking and approving

A proposal is what is asked for, with nobody's signature:

`{ "id": 32 hex, "workflow": "open-channel", "workflow_hash": hex, "input": {}, "from", "until" }`

**Everyone who approves it signs exactly its `id`, `from` and `until`**, at most
10 minutes apart, and never times of their own: section 7 of Baklava's spec. The
body is the rest:

`{ "workflow", "workflow_hash", "input" }`

So two people who approve one proposal make two requests with one id and one
end, and the runner's record of that id outlives both: they cause one run. With
times of their own, the later one could still be good after the record of the
first was dropped.

The signer refuses a proposal that has ended, hasn't started, lasts too long, or
whose `workflow_hash` isn't the stored workflow's.

- `workflow_hash` is `hex(sha256(JCS(body of the workflow)))`: what the signer
  saw is what runs. It is of the body alone, so signing a workflow again, under
  a newer grant, changes no hash.
- The workflow's own permission must still be good as well.
- The runner writes `id` to disk, synced, BEFORE the run starts. An id runs at
  most once, whatever crashes and whatever the clock says. A run cut short by a crash is reported as
  `unknown` and never retried.
- An id that was refused is used up as well: ask again, with a new one. So
  whoever has the store's token can spoil a request, and never make one.
- **A group.** While too few of it have signed, but at least one has, the
  request waits: its id is not used up. The next to approve adds their signature
  to the same action's `sigs` and puts it back. It is over at its `until`.

### `workflow` (level `author`)

`{ "name", "version": 1, "yaml": "...", "manifest": { ... } }`

`yaml` is a strut workflow and must also load in strut. `manifest`:

| Field | Meaning |
| --- | --- |
| `level` | `look` or `fix` |
| `does` | `{ "<step type>": "Opens a channel" }`: what each step that changes something does, in a person's words. An approval shows them. May be left out if there are none |
| `every` | seconds between scheduled runs, 10 or more. Only with `look`, and only with an empty `input` |
| `steps` | every step type it uses; one missing from the list refuses the workflow. A `look` workflow may list only steps that change nothing |
| `secrets` | the secret names its steps may use |
| `input` | field name to `{ type: string, int or bool, pattern?, enum?, min?, max?, label }`, at most 32. Every field is required. A string has a `pattern` or an `enum`, not both; an int has `min` and `max`. A field name matches `[a-z][a-z0-9_]{0,39}` |
| `title` | what the approval shows: one line, at most 200 bytes, with `{field}` from the input |

Every manifest field but `every` and `does` is required; `secrets` and `input` may be
empty. A `pattern` must match the whole value and mean the same in Rust,
JavaScript and Swift: ASCII, at most 200 characters, no `(?` but `(?:`, no
nested classes, and a backslash only before one of `^ $ \ . * + ? ( ) [ ] { } |
/`. So no `\d` (write `[0-9]`), and no `\<`, which is a word's start in Rust and
a plain `<` elsewhere. One that takes the runner more than 1 MiB, such as
`(?:[^a]{99}){99}`, is refused.

Which steps change something, only the runner knows: it has their code. It
refuses (`bad_manifest`) a `look` workflow that lists one that does, and any
workflow whose `does` leaves one out or names one that changes nothing. Whoever
else reads a manifest takes `does` as the author's words, and shows the step
types beside them.

A string value is at most 4096 bytes. It, a title, a label, an `enum` option
and a layer's `who` hold nothing a person would not see, so an approval can't
show something other than what it signs. In JavaScript's words, none matches
`/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\u2800]/u`: control
characters, joiners, text-direction marks, blank letters (U+3164), the empty
Braille pattern. That refuses an emoji written with U+FE0F too.

`version` only goes up; the runner remembers the highest for each name, with
its hash, and refuses an older one or the same one with other content. A
scheduled run needs no request: the signed workflow is its authority. When the
action or a layer under it ends, or is revoked, it stops, and the runner reports
that. Signed again with the same version and body, it goes on. The older
signature still counts too, for as long as it lasts: to leave a workflow less
than it had, raise its version, or take back the permission it was signed under.

### `secret` (level `author`)

`{ "name", "version", "steps": ["cln/state"], "binding": {}, "sealed": "<base64url>" }`

`sealed` is HPKE (RFC 9180) to the runner's seal key: base mode, X25519 with
HKDF-SHA256, HKDF-SHA256, ChaCha20-Poly1305; `info` is `strut-run/v1/seal` and
`aad` the JCS of `{ server, name, version, steps, binding }`. The bytes are the
32-byte encapsulated key, then the ciphertext with its tag. A secret is UTF-8,
at most 16 KiB. It stops working when its action ends, or when a layer under it
ends or is revoked. `version` works as a workflow's does. Names in `binding`
match `[A-Za-z0-9_.:/-]{1,128}`, as all names in a Baklava message do.

Whoever seals must know the `seal_key` is the runner's: read it from an `info`
signed by a `sign_key` that came from the server itself, never from the store
alone. At its start the runner writes its public keys to a file there,
`runner.json`: `{ "v": 1, "server", "sign_key", "seal_key", "ids" }`. A store that could swap `info`
unnoticed would be handed the next secret.

A secret is usable only by the step types it names. What `binding` says is
up to the package, and its steps use the secret only there. No step, log,
error or report ever gets the value back.

### `macs` (level `author`)

`{ "version", "macs": [{ "name", "key", "host" }] }`

Everyone who may use the tunnel but for those let in on the server by hand. It
is the whole list: whoever is not in it is out within a minute of
the runner reading it. `key` is a
WireGuard public key, `host` 100 to 254, the last number of the Mac's address
(`10.77.0.<host>`), and no two share a name, a key or a host. `version` works as
a workflow's does. When the action or a layer under it ends or is revoked, the
list counts as empty, also while the store can't be read. The door takes one it
can't read for half a minute as empty; while the runner is stopped, the last one
stays.

The store can keep a new list from the runner, but not hide that it did: a person
is told that a Mac is out only once `info.macs`, below, has reached the list's
`version`. A new list's `version` is above both `info.macs` and the last one that
was signed. Quicker, and whatever the store does, is `mac remove <name>` on the
server.

It opens the tunnel and nothing more. What that Mac may ask for is in the
permission its own key holds.

To let one in, a person needs its name and its public key, and gives it back a
connection code with `tunnel.address` `10.77.0.<host>` and everything else as in
their own.

### Taking a permission back

Taking back a layer cuts off its holder and all they passed on: their requests,
and the workflows and secrets they signed. A layer's id is Baklava's, the
SHA-256 of what was signed. There are two ways.

- **`revoked.json`**: the organization's own list,
  `{ "v": 1, "org", "seq", "from", "ids": [{ "id", "until" }], "sigs" }`, signed
  by its `grants`. `seq` only goes up, and an older list is refused. Each list
  repeats the ids of the one before until they have ended by themselves, so a
  runner that is built again learns them all from the last.
- **`revokes/<layer id>.json`**: one layer, taken back by its holder, by whoever
  stands below it, or by the organization: `{ "revoke": { "v": 1, "org", "id",
  "sigs" }, "grant" }`. For a person who cuts off their own agent without asking
  anyone.

The runner never forgets what it heard: a list that leaves an id out brings
nothing back, and neither does a wrong clock. A revocation counts from the
moment it is read, and until it is on the disk no request runs.

Of layers taken back one by one, it remembers at most 4,096 that stand on the
same first layer, half as many on the same second one, a third on the same third,
and so on; the next is refused (`too_many`). So an agent that keeps handing on and
taking back can't use up the room of whoever let it in, nor of anyone beside it.
A layer that goes takes those above it along, and their room is free again. The
organization's list always has room.

The door takes neither unless the runner would, and no list older than the one it
has. So nobody who is let in can write over a good one before the runner reads it,
nor fill the store to keep the list out. For this it reads the same `trust.json`.

The store itself can keep either from the runner. For the list, `info.revocations`
shows it, below. What always ends a permission is its `until`: keep them short.

A runner that loses its disk forgets the versions and ids it has seen. Ids
don't matter after ten minutes; an old version could come back until the
newest is read again.

## What the runner signs

With its own Ed25519 key, over
`utf8("strut-run/v1/" + kind + "\n") ++ utf8(JCS({ "server", "body" }))`,
as `{ "v": 1, "kind", "server", "body", "sig" }`.

- `info`: `{ sign_key, seal_key, ids, workflows: [{ name, version, hash, level }], revocations, macs, at }`.
  The keys are 64 hex characters. `ids` is
  `{ "<package>": "<id>" }`: who the runner is to what a package manages, for
  each package that has such an id. `{}` if none does.
  `hash` is a workflow's `workflow_hash`. `revocations` is the highest `seq` of
  the organization's list that the runner has on its disk, 0 for none. The
  store can keep a list from the runner, but not hide that it did: once a list
  is published, this number must reach its `seq` within two minutes. `macs` is the
  same for the list of Macs: the highest `version` the runner has taken, 0 for
  none. An older runner leaves it out.
- `report`: `{ seq, prev, at, type, data }`. `seq` starts at 1. `prev` is the
  hex SHA-256 of the JCS of the whole signed report before, and `""` for the
  first, so a gap or an edit shows.
- `result`: `{ id, workflow?, status, at, output?, error? }`. `status` is
  `running`, `done`, `failed`, `refused` or `unknown`. A refused request may
  not have a readable `workflow`.
- `offer`: `{ secret, limits, trust, at }`. `secret` is the whole body of a
  `secret` action, sealed on the server to the runner itself. `limits` is what
  the credential in it may do, in the package's words: the runner read it off
  the credential, and offers none whose limits are not exactly those the package
  declares. `trust` is the id of the `trust.json` the runner obeys.
  Whoever signs `secret` must check all of these: the runner's signature, by the
  `sign_key` from the connection code; `trust`, against their own; `name`,
  `steps` and `limits`, against the package's `passes` (PACKAGES.md). They sign
  the body as it is, and never see the credential.

| Report `type` | `data` |
| --- | --- |
| `state` | what the workflow reported, an object |
| `alert` | `{ alerts: [alert], cleared: ["<key>"] }` |
| `run` | `{ workflow, status, error? }`, for a scheduled run |
| `refused` | `{ id?, workflow?, error }` |

`error` is `{ code, message }`: a short code and a sentence, never a raw error
from the node.

`watch` puts every alert that is still true in its `state` report, as
`data.alerts`, with `answering` and, when the node doesn't answer,
`seconds_old` for how old the figures are, so a reader needs no history to know what is wrong now. The
`alert` reports are the history.

An alert is `{ key, severity: "high" | "low", title, detail }`. `key` names
the thing it is about, so the same trouble alerts once until it clears.

### The push

If the box has a `push_url`, the alerts that are open are also sent there, straight
from the runner, so it needs neither the store nor room on the disk:

```
POST <push_url>
content-type: application/json
authorization: Bearer <what push_token_file holds, if there is one>

{ "input": { "server": "lsp", "alerts": [{ "workflow", "key", "severity", "title" }] } }
```

All of them, each time that one comes, goes or changes its severity, at the start,
and every ten minutes (`push_seconds`) though nothing changed. So one that isn't in
the list is over, a push that was lost is made up for by the next, and whoever gets
them can tell a quiet server from one that is gone. `workflow` is the one that found
it. An alert's `detail`, which can have amounts and names, is only in the report.

The body is the input of a strut workflow: `push_url` is its `/run`, and the token a
key that starts that one and nothing else.

Any 2xx is an answer. For anything else, a redirect, or none in 15 seconds, it is sent
again every 5 seconds, as it is by then. One that came and went in between is only in
the reports. It isn't signed. A scheduled workflow that fails is an alert of the
runner's own, `run-failed:<workflow>`; a full disk shows as that.

Reports are signed but not encrypted in this version: whoever has the store's
token can read balances.

## Built-in steps

From strut: `if`, `foreach`, `wait`, `log`. Ours:

| Step | Config | Does |
| --- | --- | --- |
| `state/get` | `key`, `workflow?` | a value kept between runs. `workflow` reads another workflow's, never writes it; it is a literal name, not a template |
| `state/set` | `key`, `value` | keep a value for this workflow's later runs |
| `report` | `data` | write a `state` report |
| `alert` | `alerts: []` | write every alert that is true now, and push them if a push URL is configured on the box |

These change nothing. Every other step is a package's, and its type starts with
the package's name: its own README has them.

A step that uses something with a limit counts it, with what the run's steps
before it asked for, against the grant's `limits` before it does anything. The
limits of who asked and of the workflow's author both count. A
limit in a unit that no step of this runner counts would hold nobody back, so
the request or workflow that carries it is refused (`unknown_limit`).

## Why something was refused

`error.code` is one of [Baklava's own](../vendor/baklava/SPEC.md#10-verifying)
or one of these:

| Code | |
| --- | --- |
| `wrong_name` | stored under a name that isn't its own |
| `wrong_server`, `level_not_allowed`, `workflow_not_allowed` | a layer of the permission doesn't reach this far |
| `unknown_workflow`, `workflow_changed`, `bad_input` | the request doesn't fit a workflow the server has |
| `old_version` | below the highest version seen, or the same one with other content |
| `bad_manifest`, `bad_yaml` | the workflow doesn't hold together |
| `unknown_limit`, `over_limit` | a limit nobody here counts, or one that was reached |
| `unknown_field`, `malformed` | a body that is not of its shape |
| `secret_refused`, `secret_not_for_step`, `cannot_unseal` | a secret that may not be used there |
| `too_large`, `too_many` | more than the runner takes in |
