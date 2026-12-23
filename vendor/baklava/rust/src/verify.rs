//! Sections 9 and 10: the app's part, and checking everything in one place.

use std::collections::BTreeSet;
use std::fmt;

use serde_json::{Map, Value};

use crate::action::Action;
use crate::error::{Code, Refusal, Result, printable, refuse};
use crate::grant::{Grant, MADE_FOR_ONE, Proof};
use crate::json::{self, Fields, Id, Nonce, is_name};
use crate::keys::{Alg, PublicKey};
use crate::org::{Revoke, Revoked, RevokedList, Trust};
use crate::signed::Signed;
use crate::signer::Signer;
use crate::token::Token;

/// How far `from` may be ahead of the verifier's clock. `until` gets nothing.
pub const AHEAD: u64 = 60;

/// What an app is specified by, but for its terms and bodies (section 9).
#[derive(Clone, Copy, Debug)]
pub struct Rules<'a> {
    pub name: &'a str,
    /// The kinds of key it takes. Any other refuses whatever names it.
    pub algs: &'a [Alg],
    /// Each action type by name. Any other is refused.
    pub types: &'a [(&'a str, Lasts)],
    /// The most bytes a revoked list may have.
    pub list_bytes: usize,
    /// The greatest age, in seconds, of the newest revoked list. Past it, or
    /// with no list yet, everything is refused. `None` asks for no list.
    pub list_age: Option<u64>,
}

/// Whether an action type is used once or stands, and the most seconds
/// between its `from` and `until`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lasts {
    Once(u64),
    Standing(u64),
}

/// The app's part. It reads the terms of one layer and judges one layer at a
/// time. That every layer must allow is not up to it.
pub trait App {
    /// One layer's terms, read.
    type Terms;
    /// What is asked for: an action's body, read, or what an endpoint that
    /// takes tokens was called for.
    type Ask;
    /// Why the app itself says no. Baklava has no code for that.
    type No;

    fn rules(&self) -> Rules<'_>;

    /// Reads the terms of one layer. Whatever is not [taken](Terms::take) is a
    /// term this app does not know, and refuses the grant: so a term cannot be
    /// overlooked.
    fn terms(&self, terms: &mut Terms) -> Result<Self::Terms>;

    /// Reads the body of an action, whose type is one of the rules'. Its
    /// signatures and times are good by now; no layer has been judged.
    ///
    /// Nobody can tell what the app leaves unread in it, so say no to a field
    /// that is not known.
    fn ask(&self, action: &Action) -> Result<Self::Ask, Self::No>;

    /// Whether this one layer allows it. Terms only limit: nothing in one
    /// layer can make up for another. What a missing term means is the app's,
    /// and the same in every layer.
    ///
    /// What was spent so far is not for here: a limit that counts is reserved
    /// under every layer's id, before acting.
    fn judge(&self, layer: &OneLayer<Self::Terms>, ask: &Self::Ask) -> Result<(), Self::No>;
}

/// The terms of one layer, which keep track of what the app has read.
#[derive(Debug)]
pub struct Terms<'a> {
    all: &'a Map<String, Value>,
    known: BTreeSet<&'static str>,
}

impl<'a> Terms<'a> {
    /// Reads the term `name`, which the app knows. `None` if this layer lacks
    /// it. If `read` gives `None` it is not written as the app says, and what
    /// the app cannot read it must refuse. That goes for what is inside it too:
    /// only the names of the terms themselves are kept track of.
    pub fn take<T>(
        &mut self,
        name: &'static str,
        read: impl FnOnce(&'a Value) -> Option<T>,
    ) -> Result<Option<T>> {
        self.known.insert(name);
        let Some(value) = self.all.get(name) else {
            return Ok(None);
        };
        match read(value) {
            Some(term) => Ok(Some(term)),
            None => refuse(
                Code::UnknownTerm,
                format!("{name} is not written as it must be"),
            ),
        }
    }

    fn read<A: App>(app: &A, all: &'a Map<String, Value>) -> Result<A::Terms> {
        let mut terms = Terms {
            all,
            known: BTreeSet::new(),
        };
        let read = app.terms(&mut terms)?;
        match all.keys().find(|k| !terms.known.contains(k.as_str())) {
            Some(k) => refuse(Code::UnknownTerm, format!("no such term: {}", printable(k))),
            None => Ok(read),
        }
    }
}

/// One layer of a grant that was checked.
#[derive(Clone, Debug)]
pub struct OneLayer<T> {
    /// What an app counts under: no holder can choose it.
    pub id: Id,
    pub holder: Signer,
    pub from: u64,
    pub until: u64,
    pub terms: T,
}

/// Every layer of a grant whose signatures, times and terms are good.
///
/// By itself this is NOT permission: a grant is no secret, and nobody has
/// shown yet that they hold it.
#[derive(Clone, Debug)]
pub struct Stack<T> {
    org: String,
    app: String,
    layers: Vec<OneLayer<T>>,
}

impl<T> Stack<T> {
    pub fn org(&self) -> &str {
        &self.org
    }

    pub fn app(&self) -> &str {
        &self.app
    }

    /// The organization's layer first. An app that counts, counts under each.
    pub fn layers(&self) -> &[OneLayer<T>] {
        &self.layers
    }

    /// The one layer the organization signed itself. A name an app must be
    /// able to rely on is read from here.
    pub fn first(&self) -> &OneLayer<T> {
        &self.layers[0]
    }

    pub fn last(&self) -> &OneLayer<T> {
        &self.layers[self.layers.len() - 1]
    }
}

/// An action that may be done: its signatures, times and place are good, every
/// layer allows it, and if it is used once, that is recorded. Only this crate
/// can make one.
///
/// If the app counts (section 9), it has yet to reserve under each layer.
pub struct Allowed<A: App> {
    stack: Stack<A::Terms>,
    action: Action,
    ask: A::Ask,
    signed_id: Id,
    signed_by: Vec<PublicKey>,
}

impl<A: App> Allowed<A> {
    pub fn stack(&self) -> &Stack<A::Terms> {
        &self.stack
    }

    pub fn action(&self) -> &Action {
        &self.action
    }

    /// The body, as the app read it.
    pub fn ask(&self) -> &A::Ask {
        &self.ask
    }

    /// The id of what was signed: the same content always has the same one.
    /// Not the action's own `id` field, which its signer chose.
    pub fn signed_id(&self) -> Id {
        self.signed_id
    }

    /// The keys that signed the action.
    pub fn signed_by(&self) -> &[PublicKey] {
        &self.signed_by
    }
}

/// An action that was checked in full.
#[must_use = "an action used once must be recorded first"]
pub enum Checked<A: App> {
    /// It may be done, now, and again as long as it still passes this check.
    /// Check it anew each time: its grant may have been revoked, or the
    /// organization's keys changed.
    Standing(Allowed<A>),
    /// It may be done once it is recorded.
    Once(Unrecorded<A>),
}

/// An action used once that passed every check but the last: whether it was
/// used before. It can be looked at, and it is not permission.
#[must_use = "it must be recorded before it is done"]
pub struct Unrecorded<A: App>(Allowed<A>);

impl<A: App> Unrecorded<A> {
    pub fn stack(&self) -> &Stack<A::Terms> {
        &self.0.stack
    }

    pub fn action(&self) -> &Action {
        &self.0.action
    }

    pub fn ask(&self) -> &A::Ask {
        &self.0.ask
    }

    /// Records it, and only then hands out the permission. Do this soon after
    /// the check, which was for the time given then; `now` is the time now.
    pub fn record<U: Used>(
        self,
        now: u64,
        used: &mut U,
    ) -> Result<Allowed<A>, NotRecorded<U::Error>> {
        // Past it, a record of an earlier use may be gone already.
        let Action { from, until, .. } = self.0.action;
        check_times("the action", from, until, now).map_err(NotRecorded::Refused)?;
        for layer in self.0.stack.layers() {
            check_times("a layer", layer.from, layer.until, now).map_err(NotRecorded::Refused)?;
        }
        let Stack { org, app, .. } = &self.0.stack;
        let this = Use {
            org,
            app,
            id: self.0.action.id,
            keep_until: self.0.action.until.saturating_add(AHEAD),
        };
        match used.record(&this) {
            Ok(Recorded::New) => Ok(self.0),
            Ok(Recorded::Known) => Err(NotRecorded::Refused(Refusal::new(
                Code::AlreadyUsed,
                "this action was used before",
            ))),
            Err(e) => Err(NotRecorded::Failed(e)),
        }
    }
}

/// What is recorded of an action used once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Use<'a> {
    pub org: &'a str,
    pub app: &'a str,
    /// The action's `id` field.
    pub id: Nonce,
    /// When it may be forgotten.
    pub keep_until: u64,
}

/// Where a verifier records the actions it has used.
pub trait Used {
    type Error;

    /// Records it, unless it is there already, in ONE step: of two calls at
    /// once for the same `org`, `app` and `id`, one gets [`Recorded::New`].
    /// Return only when it would survive a crash.
    fn record(&mut self, this: &Use<'_>) -> Result<Recorded, Self::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// It was not there, and is now.
    New,
    /// It was there.
    Known,
}

/// Why an action used once may not be done after all.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotRecorded<E> {
    /// `already_used`, or it or a layer of its grant has ended since it was
    /// checked.
    Refused(Refusal),
    /// The record could not be kept, so it is not known whether it is there.
    Failed(E),
}

/// Why something is not allowed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Denied<N> {
    /// Baklava's own reason, with one of its codes.
    Refused(Refusal),
    /// The app's reason: what is asked for is not right in itself, or some
    /// layer does not allow it.
    App(N),
}

impl<N> From<Refusal> for Denied<N> {
    fn from(refusal: Refusal) -> Self {
        Denied::Refused(refusal)
    }
}

impl<N> Denied<N> {
    pub fn code(&self) -> Option<Code> {
        match self {
            Denied::Refused(refusal) => Some(refusal.code),
            Denied::App(_) => None,
        }
    }
}

impl<N: fmt::Display> fmt::Display for Denied<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Denied::Refused(refusal) => refusal.fmt(f),
            Denied::App(no) => no.fmt(f),
        }
    }
}

/// Checks what comes in, for one organization and one app, under the names
/// this verifier answers to.
///
/// It keeps nothing: the caller gives the time and what it knows to be
/// revoked, and makes a new one when the organization's keys change.
#[derive(Clone, Debug)]
pub struct Verifier<A> {
    app: A,
    trust: Trust,
    names: Vec<String>,
}

impl<A: App> Verifier<A> {
    /// `names` is the verifier's own, and those of groups it is in.
    pub fn new<S: Into<String>>(
        app: A,
        trust: Trust,
        names: impl IntoIterator<Item = S>,
    ) -> Result<Self> {
        let rules = app.rules();
        let mut types = BTreeSet::new();
        if !is_name(rules.name)
            || !rules
                .types
                .iter()
                .all(|(t, _)| is_name(t) && types.insert(t))
        {
            let detail = "an app and its action types have names, each once";
            return refuse(Code::Malformed, detail);
        }
        let names: Vec<String> = names.into_iter().map(Into::into).collect();
        if names.is_empty() || !names.iter().all(|n| is_name(n)) {
            return refuse(Code::Malformed, "a verifier has a name");
        }
        let keys = [trust.grants().keys(), trust.changes().keys()].concat();
        if !keys.iter().all(|k| rules.algs.contains(&k.alg())) {
            let detail = "the trust record has a kind of key this app does not take";
            return refuse(Code::UnknownAlg, detail);
        }
        Ok(Self { app, trust, names })
    }

    pub fn app(&self) -> &A {
        &self.app
    }

    pub fn trust(&self) -> &Trust {
        &self.trust
    }

    /// Checks `{ "action", "grant" }`, for an endpoint that takes actions.
    pub fn action(
        &self,
        bytes: &[u8],
        now: u64,
        revoked: &Revoked,
    ) -> Result<Checked<A>, Denied<A::No>> {
        let rules = self.app.rules();
        let value = json::parse(bytes)?;
        let f = Fields::new(&value, "message", &["action", "grant"])?;
        let grant = Grant::read(f.get("grant")?, rules.algs)?;
        let signed = Signed::<Action>::read(f.get("action")?, rules.algs)?;
        let stack = self.stack(&grant, now, revoked)?;

        let (action, last) = (signed.content(), grant.last());
        if last.proof != Proof::Sign {
            let detail = "this grant is for a token, not for actions";
            return Err(Refusal::new(Code::WrongProof, detail).into());
        }
        if action.grant != grant.id() {
            let detail = "the action was signed under another grant";
            return Err(Refusal::new(Code::BadSignature, detail).into());
        }
        if !self.names.contains(&action.at) {
            return Err(Refusal::new(Code::WrongPlace, "the action is for another place").into());
        }
        let Some((_, lasts)) = rules.types.iter().find(|(t, _)| *t == action.type_name) else {
            let detail = format!("no such type: {}", printable(&action.type_name));
            return Err(Refusal::new(Code::UnknownType, detail).into());
        };
        check_times("the action", action.from, action.until, now)?;
        let (Lasts::Once(most) | Lasts::Standing(most)) = *lasts;
        if action.until - action.from > most {
            let detail = format!("it may last {most} seconds at most");
            return Err(Refusal::new(Code::LastsTooLong, detail).into());
        }
        let signed_by = last.holder.check(signed.message(), signed.sigs())?;

        let ask = self.app.ask(action).map_err(Denied::App)?;
        self.judge(&stack, &ask)?;
        let allowed = Allowed {
            stack,
            action: action.clone(),
            ask,
            signed_id: signed.id(),
            signed_by,
        };
        Ok(match lasts {
            Lasts::Once(_) => Checked::Once(Unrecorded(allowed)),
            Lasts::Standing(_) => Checked::Standing(allowed),
        })
    }

    /// Checks a token against what the endpoint was called for. Only for an
    /// endpoint that takes tokens: whoever sees one can use it.
    pub fn token(
        &self,
        text: &str,
        ask: A::Ask,
        now: u64,
        revoked: &Revoked,
    ) -> Result<Carried<A>, Denied<A::No>> {
        // This also checks that its secret is the last holder's.
        let token = Token::parse(text, self.app.rules().algs)?;
        let stack = self.stack(token.grant(), now, revoked)?;
        self.judge(&stack, &ask)?;
        Ok(Carried { stack, ask })
    }

    /// Checks a grant by itself, to show what it says or whether it is still
    /// good. It proves nothing about whoever sent it.
    pub fn grant(&self, bytes: &[u8], now: u64, revoked: &Revoked) -> Result<Stack<A::Terms>> {
        let grant = Grant::parse(bytes, self.app.rules().algs)?;
        self.stack(&grant, now, revoked)
    }

    /// Takes `{ "grant", "revoke" }`: one layer, taken back by someone who may.
    pub fn revoke(&self, bytes: &[u8], revoked: &mut Revoked) -> Result<()> {
        self.check_org(&revoked.org)?;
        let algs = self.app.rules().algs;
        let value = json::parse(bytes)?;
        let f = Fields::new(&value, "message", &["grant", "revoke"])?;
        let grant = Grant::read(f.get("grant")?, algs)?;
        let revoke = Signed::<Revoke>::read(f.get("revoke")?, algs)?;
        self.check_for_us(&grant)?;
        self.check_org(&revoke.content().org)?;
        grant.check_signatures(self.trust.grants())?;

        let id = revoke.content().id;
        let Some(at) = grant.position(id) else {
            let detail = "the layer it takes back is not in the grant beside it";
            return refuse(Code::Malformed, detail);
        };
        // The organization, whoever stands under the layer, or its holder.
        let under: Vec<_> = grant.layers().take(at + 1).map(|(_, l)| l).collect();
        let holders = under.iter().map(|l| &l.holder);
        let mut why = Refusal::new(Code::BadSignature, "signed by someone who may not");
        for signer in std::iter::once(self.trust.grants()).chain(holders) {
            match signer.check(revoke.message(), revoke.sigs()) {
                Ok(_) => {
                    let until = under.iter().map(|l| l.until).min().unwrap_or(u64::MAX);
                    revoked.add(id, until);
                    return Ok(());
                }
                Err(e) if e.code == Code::NotEnough => why = e,
                Err(_) => {}
            }
        }
        Err(why)
    }

    /// Takes the organization's own revoked list.
    pub fn revoked_list(&self, bytes: &[u8], now: u64, revoked: &mut Revoked) -> Result<()> {
        self.check_org(&revoked.org)?;
        let rules = self.app.rules();
        let value = json::parse_up_to(bytes, rules.list_bytes)?;
        let list = Signed::<RevokedList>::read(&value, rules.algs)?;
        self.check_org(&list.content().org)?;
        if list.content().from > now.saturating_add(AHEAD) {
            return refuse(Code::NotYet, "the list is dated in the future");
        }
        self.trust.grants().check(list.message(), list.sigs())?;
        revoked.take_list(list.content())
    }

    /// Checks the next trust record. Keep what this gives where it survives a
    /// restart, then make a new verifier with it: grants that do not satisfy
    /// the new keys stop at once.
    pub fn change(&self, bytes: &[u8]) -> Result<Trust> {
        self.trust
            .take_next(Signed::parse(bytes, self.app.rules().algs)?)
    }

    fn check_org(&self, org: &str) -> Result<()> {
        if org != self.trust.org() {
            return refuse(Code::WrongOrg, "it is another organization's");
        }
        Ok(())
    }

    fn check_for_us(&self, grant: &Grant) -> Result<()> {
        self.check_org(grant.org())?;
        if grant.app() != self.app.rules().name {
            return refuse(Code::WrongApp, "the grant is for another app");
        }
        Ok(())
    }

    /// Steps 2 and 3 of section 10.
    fn stack(&self, grant: &Grant, now: u64, revoked: &Revoked) -> Result<Stack<A::Terms>> {
        if let Some(most) = self.app.rules().list_age
            && (revoked.seq == 0 || now.saturating_sub(revoked.from) > most)
        {
            return refuse(Code::ListTooOld, "no word on what is revoked for too long");
        }
        self.check_org(&revoked.org)?;
        self.check_for_us(grant)?;
        grant.check_signatures(self.trust.grants())?;
        let ours = [self.trust.grants(), self.trust.changes()];
        let one = |(id, layer): (Id, &crate::Layer)| {
            if let Some(key) = layer.carried()
                && ours.iter().any(|signer| signer.names(key))
            {
                return refuse(Code::WrongProof, MADE_FOR_ONE);
            }
            check_times("a layer", layer.from, layer.until, now)?;
            if revoked.ids.contains_key(&id) {
                return refuse(Code::Revoked, format!("layer {id} was taken back"));
            }
            Ok(OneLayer {
                id,
                holder: layer.holder.clone(),
                from: layer.from,
                until: layer.until,
                terms: Terms::read(&self.app, &layer.terms)?,
            })
        };
        Ok(Stack {
            org: grant.org().into(),
            app: grant.app().into(),
            layers: grant.layers().map(one).collect::<Result<_>>()?,
        })
    }

    /// Step 5: every layer must allow it.
    fn judge(&self, stack: &Stack<A::Terms>, ask: &A::Ask) -> Result<(), Denied<A::No>> {
        let one = |layer| self.app.judge(layer, ask).map_err(Denied::App);
        stack.layers.iter().try_for_each(one)
    }
}

fn check_times(what: &str, from: u64, until: u64, now: u64) -> Result<()> {
    if from > now.saturating_add(AHEAD) {
        return refuse(Code::NotYet, format!("{what} has not started"));
    }
    if now >= until {
        return refuse(Code::Expired, format!("{what} has ended"));
    }
    Ok(())
}

/// What a good token allows: [`ask`](Self::ask), and nothing else.
///
/// If the app counts (section 9), it has yet to reserve under each layer.
pub struct Carried<A: App> {
    stack: Stack<A::Terms>,
    ask: A::Ask,
}

impl<A: App> Carried<A> {
    pub fn stack(&self) -> &Stack<A::Terms> {
        &self.stack
    }

    /// What it was checked for.
    pub fn ask(&self) -> &A::Ask {
        &self.ask
    }
}

macro_rules! debug_by_id {
    ($($name:ident: $what:literal, $id:expr;)*) => {$(
        impl<A: App> fmt::Debug for $name<A> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let id: fn(&Self) -> Id = $id;
                write!(f, "{} {}", $what, id(self))
            }
        }
    )*};
}

debug_by_id! {
    Allowed: "allowed", |a| a.signed_id;
    Unrecorded: "not recorded yet", |u| u.0.signed_id;
    Carried: "token under", |c| c.stack().last().id;
}

impl<A: App> fmt::Debug for Checked<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Checked::Standing(allowed) => allowed.fmt(f),
            Checked::Once(unrecorded) => unrecorded.fmt(f),
        }
    }
}
