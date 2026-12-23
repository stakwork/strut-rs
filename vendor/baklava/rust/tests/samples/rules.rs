//! Every rule of SPEC.md, sentence by sentence, and the samples it has.
//!
//! A quote must stand in the spec as it is here, so a sentence that changes
//! there fails the test until someone looks at its samples.

pub struct Rule {
    pub id: &'static str,
    pub says: &'static str,
    /// Why no sample is refused for it, if none is.
    pub unrefused: Option<&'static str>,
}

const fn rule(id: &'static str, says: &'static str) -> Rule {
    let unrefused = None;
    Rule {
        id,
        says,
        unrefused,
    }
}

/// A rule that nothing sent to a verifier can break.
const fn only(id: &'static str, says: &'static str, why: &'static str) -> Rule {
    let unrefused = Some(why);
    Rule {
        id,
        says,
        unrefused,
    }
}

const ALLOWS: &str = "It allows something: its samples are good ones.";
const CALLER: &str = "It is about what a verifier keeps or does, which nothing sent can show.";
const PEOPLE: &str = "It is for the software that makes or shows a thing, not for a verifier.";

pub const RULES: &[Rule] = &[
    // 2. Encoding
    rule("2.same", "refuse them unless the two are identical"),
    rule(
        "2.utf8",
        "bytes that are not UTF-8, and strings with a lone surrogate",
    ),
    rule("2.null", "`null`, and any number"),
    rule("2.whole", "any number that is not whole"),
    rule("2.big", "beyond 2^53 - 1 either way"),
    rule(
        "2.key",
        "an object key that does not match `[A-Za-z0-9_.:/-]{1,128}`",
    ),
    rule("2.deep", "nesting deeper than 16"),
    rule("2.size", "more than 64 KiB in all"),
    rule("2.field", "a field this document does not name"),
    rule(
        "2.missing",
        "or a missing one. Every field is required unless it says otherwise",
    ),
    rule("2.time", "Times are whole seconds since 1970, UTC"),
    rule("2.hex", "Binary is lowercase hex"),
    rule("2.name", "`org`, `app`, `at`, `type` and `alg` are names"),
    // 3. Keys
    rule(
        "3.key",
        "the exact form of its keys and signatures, and their lengths",
    ),
    rule("3.sig", "`r` then `s`, 32 bytes each"),
    rule("3.over", "| their SHA-256 |"),
    rule("3.no-alg", "A signature never names one"),
    rule("3.low-s", "`s` MUST be in the lower half"),
    rule("3.big-s", "`S` MUST be below the group order"),
    rule("3.small", "a verifier MUST refuse a key of small order"),
    rule("3.short", "and one that is not in its shortest form"),
    rule(
        "3.libraries",
        "Libraries differ here, so the samples (section 12) must cover it",
    ),
    rule("3.takes", "A verifier's app says which algorithms it takes"),
    rule("3.rest", "the rest of its group too"),
    rule(
        "3.lacks",
        "A verifier that lacks one refuses it, as it does any its app did not list",
    ),
    // 4. Signers and groups
    rule("4.signer", "A signer is a key, or a group"),
    rule(
        "4.need",
        "`need` is any number from 1 to the number of members",
    ),
    rule("4.members", "`of` has 1 to 16 of them"),
    rule("4.two-deep", "groups go two deep"),
    rule("4.keys", "with at most 32 keys in all"),
    rule("4.person", "A group inside counts as one member, once"),
    rule("4.all", "With all needed it is one person's two keys"),
    rule(
        "4.twice",
        "No `key` text may appear twice anywhere in a signer, whatever its `alg`",
    ),
    rule(
        "4.list",
        "Signatures are always a list, for a single key too",
    ),
    rule("4.sorted", "It is sorted by `by` and names no key twice"),
    rule("4.by", "**Every** entry MUST be by a key in the signer"),
    rule(
        "4.beside",
        "one bad entry refuses the whole, even if enough others are good",
    ),
    rule("4.enough", "at least `need` members are satisfied"),
    // 5. What is signed
    rule(
        "5.bytes",
        "utf8(\"baklava/v1/\" + kind + \"\\n\") ++ utf8(JCS(content))",
    ),
    rule(
        "5.kind",
        "a signature of one kind is never good for another",
    ),
    only(
        "5.id",
        "the same action signed by other members of the group keeps its id",
        ALLOWS,
    ),
    // 6. Grants
    rule("6.nonce", "\"nonce\": \"<32 hex, random>\""),
    rule(
        "6.prev",
        "`prev` is the id of the layer before, or `\"\"` for the first",
    ),
    rule("6.never-sent", "`prev` is worked out, never sent"),
    rule("6.layers", "A grant has 1 to 16 layers"),
    rule(
        "6.first",
        "The **first** layer is signed by the organization",
    ),
    rule(
        "6.next",
        "each later one by the `holder` of the layer before",
    ),
    rule("6.after", "`until` is after `from`"),
    rule(
        "6.now",
        "Each layer MUST be good at the verifier's own time",
    ),
    only(
        "6.longer",
        "No layer needs to end before the one it stands on",
        ALLOWS,
    ),
    rule(
        "6.pass-range",
        "`pass` is how many more layers may follow, 0 to 15",
    ),
    rule("6.pass", "Each layer's MUST be less than the one before"),
    rule("6.proof", "one a verifier does not know is refused"),
    rule("6.carry-one", "A `carry` layer's `holder` is a single key"),
    rule(
        "6.carry-then",
        "After a `carry` layer, only `carry` may follow",
    ),
    rule("6.app", "`app` is signed into every layer"),
    // 7. Actions
    rule("7.holder", "It is signed by the `holder` of the last layer"),
    rule("7.proof", "whose `proof` MUST be `sign`"),
    rule("7.travels", "It travels with its grant"),
    rule("7.grant", "`grant` ties it to that whole stack"),
    rule("7.id", "\"id\": \"<32 hex, random>\""),
    rule("7.at", "it refuses any other"),
    only(
        "7.at-group",
        "MAY answer to a group's as well, such as `fleet`",
        ALLOWS,
    ),
    rule("7.type", "One the app does not know MUST be refused"),
    rule("7.body", "`body` is the app's"),
    rule(
        "7.lasts",
        "`until - from` is at most what the app allows for its `type`",
    ),
    only(
        "7.should",
        "SHOULD: 10 minutes for one person",
        "It is advice to an app, which says how long.",
    ),
    rule("7.once", "in one step that fails if it is already there"),
    only("7.under", "under its organization and app", ALLOWS),
    only("7.survives", "in storage that survives a crash", CALLER),
    only(
        "7.keeps",
        "It keeps it until `until` plus the clock allowance",
        CALLER,
    ),
    rule(
        "7.field",
        "It is the field that is recorded, not the hash of section 5",
    ),
    only("7.standing", "may be checked any number of times", ALLOWS),
    rule("7.ends", "It ends with its grant"),
    only(
        "7.newer",
        "which one counts is the app's",
        "A version is in `body`, which is the app's.",
    ),
    only(
        "7.anyone",
        "anyone may put the signatures in one list",
        ALLOWS,
    ),
    rule(
        "7.too-few",
        "Too few is `not_enough`, not a bad signature, and does not use the `id` up",
    ),
    only(
        "7.shown",
        "MUST refuse to sign what it cannot show whole",
        PEOPLE,
    ),
    // 8. Tokens
    rule(
        "8.prefix",
        "\"bklv1_\" ++ base64url(JCS({ \"grant\": ..., \"secret\": \"<hex>\" }))",
    ),
    rule("8.proof", "The last layer's `proof` MUST be `carry`"),
    rule(
        "8.secret",
        "`secret` is the private half of its `holder`'s key",
    ),
    rule("8.form", "in the form section 3 gives"),
    rule("8.padding", "The base64url has no padding"),
    rule("8.spelling", "a token has one spelling"),
    only("8.encrypted", "A token MUST only travel encrypted", PEOPLE),
    only("8.day", "SHOULD end within a day", PEOPLE),
    rule("8.made-for", "A carried key MUST be made for its one layer"),
    rule(
        "8.adds",
        "Its holder can add a layer (if `pass` allows) with a fresh key",
    ),
    rule("8.off", "so the layer cannot be taken off"),
    rule(
        "8.decides",
        "Nothing in a grant or token can ask for the weaker one",
    ),
    // 9. The app's part
    rule(
        "9.holds",
        "`terms` holds everything only the app understands",
    ),
    rule(
        "9.unknown",
        "A term the app does not know MUST be refused, never skipped",
    ),
    rule("9.written", "the terms it knows and how each is written"),
    rule("9.every", "allow something only if every layer does"),
    only(
        "9.first",
        "reads it from the first layer, which the organization signed",
        CALLER,
    ),
    only("9.counts", "It must reserve before it acts", CALLER),
    // 10. Verifying
    rule("10.version", "`malformed`, `wrong_version`"),
    rule("10.org", "`org` and `app` are the ones expected"),
    rule("10.app", "2. `org` and `app`"),
    rule("10.revoked", "its id is not revoked"),
    rule(
        "10.ahead",
        "`from` may be up to 60 seconds ahead of the verifier's clock",
    ),
    rule("10.until", "`until` gets no allowance"),
    // 11. The organization
    rule("11.grants", "`grants` signs first layers and revocations"),
    rule("11.changes", "`changes` signs only the next record"),
    only(
        "11.differ",
        "They SHOULD differ",
        "It is advice to an organization.",
    ),
    rule("11.seq", "with `seq` one higher"),
    rule("11.prev", "`prev` the id of the record the verifier holds"),
    rule(
        "11.first",
        "`prev` is the id of the record before, and `\"\"` in the first",
    ),
    rule(
        "11.three",
        "MUST satisfy the `changes` signer of the record before **and** both signers of the new one",
    ),
    rule(
        "11.any",
        "Here alone, the list may hold signatures from all three",
    ),
    only(
        "11.restart",
        "MUST keep the last it took where it survives a restart",
        CALLER,
    ),
    rule(
        "11.stop",
        "First layers that do not satisfy the new `grants` signer stop working at once",
    ),
    rule(
        "11.beside",
        "It travels with the grant, up to that layer at least",
    ),
    rule(
        "11.good",
        "It counts if the grant's signatures are good (whether or not its times hold)",
    ),
    rule("11.org", "the organization's `grants` signer;"),
    rule("11.below", "the `holder` of any layer below it"),
    only(
        "11.own",
        "the layer's own `holder`: giving up what one holds",
        ALLOWS,
    ),
    rule("11.by-grants", "Signed by `grants`"),
    rule("11.sorted", "`ids` is sorted by `id`"),
    only(
        "11.own-until",
        "`until` is the layer's own, after which its entry can go",
        "A list does not hold the layer, so a verifier cannot compare.",
    ),
    only(
        "11.all",
        "Each list holds all that are still in force",
        "It is for the organization. A verifier drops nothing that a later list leaves out.",
    ),
    rule(
        "11.higher",
        "keeps the highest it has seen and refuses a lower one",
    ),
    rule(
        "11.larger",
        "A list may be larger than section 2 allows; the app says how large",
    ),
    rule("11.above", "takes everything above it with it, for good"),
    only(
        "11.keeps",
        "a single one until the earliest `until` among its layer and those under it",
        CALLER,
    ),
    rule("11.age", "refuses everything (`list_too_old`) past it"),
];
