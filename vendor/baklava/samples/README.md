# Samples

What every implementation of [SPEC.md](../SPEC.md) is tested against (its
section 12): it must accept the good ones, and refuse each other one with the
code given.

The keys are made from public text. Never use them for anything.

| File | What is in it |
| --- | --- |
| `setup.json` | what all samples share: the verifier, the app, the keys |
| `rules.json` | every rule of the spec, with the names of its samples |
| the others | the samples, by subject |

## One sample

```json
{ "name": "...", "rule": "4.need", "check": "grant", "sent": "...", "expect": "ok" }
```

- `name`: no two are the same.
- `rule`: the `id` of a rule in `rules.json`.
- `check`: what the verifier is asked to do with it, below.
- `sent`: the text that arrives, whose UTF-8 bytes are what counts. `sent_hex`
  is there instead where the bytes are not UTF-8.
- `given`: what differs from `given` in `setup.json`, field by field.
- `expect`: `ok`, a code of section 10, or `app_says_no`: the grant and the
  action are good, and the app does not allow it. The spec has no code for that.
- `gives`: for a good one, what the verifier returns.
- `signed`: for a good one, everything in it that is signed, in order: its
  `kind`, the exact `bytes`, their `id`, and the `sigs`.

A refused sample breaks one rule, so the order you check in does not matter. Some
cannot help breaking another: a grant signed by a stranger alone also lacks a
signature, 17 layers cannot each have a lower `pass` than the one before, and an
app whose name has a capital letter is not the one expected either. For those:

- `malformed` comes before every other code;
- `not_enough` is only said when every signature there is good, so
  `bad_signature` comes before it.

The good ones in `large.json` have no `gives` and `signed`: they are long enough
as they are.

## `check`

| `check` | `sent` is | `gives` |
| --- | --- | --- |
| `json` | any JSON, read by section 2 alone | `{}` |
| `grant` | a grant by itself | `org`, `app`, and each layer's `id`, `holder`, `from`, `until`, `terms` |
| `action` | `{ "action", "grant" }` | the same; `type`, `body`, `signed_by`; and `records` |
| `token` | the text of a token, for something that asks for `asks` sats | as `grant` |
| `revoke` | `{ "grant", "revoke" }` | `revoked`: what the verifier knows to be revoked after it |
| `revoked` | the organization's list | the same |
| `root` | the next trust record | `trust`, the record to keep, and its `id` |

A refused one changes nothing the verifier keeps.

`records` is what is written down for an action used once: its `org`, `app` and
`id`, and `keep_until`. For one that stands it is `"nothing"`.

## `given`

| Field | What it is |
| --- | --- |
| `now` | the verifier's clock |
| `trust` | the trust record it holds. In four samples this is what breaks the rule, and `expect` is what taking it in gives |
| `names` | the names it answers to, its own first |
| `algs` | the algorithms its app takes |
| `revoked` | what it knows to be revoked: `ids` with their `until`; `seq` and `from` of the newest list, 0 if it has none |
| `used` | the actions recorded before |
| `asks` | for `token`: the sats asked for |
| `list_age` | the greatest age of a revoked list, in seconds. Not there: no limit |

## The app

The samples are for an app named `demo`. Its action types and the size of its
list are in `setup.json`. Its terms, none of which has to be there:

| Term | Written as | Allows |
| --- | --- | --- |
| `who` | text | anything: it is for people to read |
| `sats` | a whole number, 0 or more | what asks for no more than that |
| `servers` | a list of text | only a verifier whose own name is in it |

`pay` asks for the `sats` in its `body`, a whole number; without one the app says
no. `publish` asks for 0.

## Making them

The Rust crate makes these files, the same each time, and its tests fail if they
differ:

```
cd rust && UPDATE=1 cargo test --test samples the_committed
```

`node examples/samples.mjs` checks the bytes, ids and signatures of the good ones
with nothing but Node.
