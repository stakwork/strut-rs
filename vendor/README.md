# Copied in

`baklava/` is all of [stakwork/baklava](https://github.com/stakwork/baklava), as
it is in one commit. Never change it here: change it there, and copy it again.

| | |
| --- | --- |
| commit | `5020c525a0ac5ace30223b456c45104a035f804c` |
| tree | `9f6d11df0d132ffdacf9a24ea2574acdc1becf83` |

A copy, so that every change to who may do what is in a diff here. The tree's id
covers every file: `cargo test -p sr-trust
--test vendored` works it out from what is here and compares. To copy another
commit, from a checkout of baklava:

```bash
rm -r vendor/baklava && mkdir vendor/baklava
git -C ../baklava archive <commit> | tar -x -C vendor/baklava
git -C ../baklava rev-parse <commit> '<commit>^{tree}'
```

and write both ids above.
