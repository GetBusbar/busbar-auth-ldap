// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DOOR: the LDAP module on the auth kind's table (`busbar_contract::abi::auth`, v3).
//! Login uses the module's need ([`LdapModule::need`]): [`NEED`] or [`NEED_ANCHORED`] when
//! `ca_cert_pem` is set; [`NEEDS`] declares both.

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::task::Poll;

use busbar_contract::abi::auth::{
    AuthTail, BeginLoginIn, BeginLoginOut, CompleteLoginIn, FieldsIn, FieldsOut, IdentifyOut,
    LoginField, OpenOutboundIn, OpenOutboundOut, OutboundReadyIn, OutboundReadyOut, VerifyIn,
    BEGIN_FORM, CANCEL_ABANDONED, CAP_LOGIN, FORM_PASSWORD, FORM_TEXT, LOGIN_BAD_CREDENTIAL,
    LOGIN_KIND_CREDENTIAL, LOGIN_OUTAGE,
};
use busbar_contract::abi::host::conn::connector::{
    Need, DIRECTION_OUTBOUND, EGRESS_OPERATOR_INFRASTRUCTURE, KEEP_NAMED,
};
use busbar_contract::abi::host::service::ClockReading;
use busbar_contract::abi::mechanism::call::{AbiStr, Outcome};
use busbar_contract::abi::mechanism::door::{Rewrite, Statement};
use busbar_contract::abi::mechanism::ticket::Ticket;
use busbar_contract::abi::sdk::auth_door::with_tail;
use busbar_contract::abi::sdk::auth_kit::login_identity;
use busbar_contract::abi::sdk::conn::{Answer, ConnFailure, Connector, Host};
use busbar_contract::abi::sdk::cred::{Cred, SealedWrite, NOT_SECURE};
use busbar_contract::abi::sdk::door::{abi_str, alias, statement, AbiIn, AbiOut};
use busbar_contract::abi::sdk::life::{Held, Life, Refreshed, Refusal};
use busbar_contract::abi::sdk::{Instance, Lent, Out, Safe, SafeSlot};
use busbar_contract::auth::Principal;
use zeroize::Zeroizing;

use crate::conversation::{error_text, Conversation, Wire};
use crate::{LdapModule, Login, PASSWORD, USERNAME};

/// The plugin's registry name.
pub const NAME: &str = "busbar-auth-ldap";
/// The name an operator's `module:` gives it.
pub const ALIAS: &str = "ldap";

/// The most logins one instance holds in flight.
const MAX_INFLIGHT: u32 = 64;

/// The other name config may call it by.
const REWRITES: &[Rewrite] = &[alias(ALIAS)];

/// The auth tail: the credential login alone. LDAP judges no bearer credential on the data plane,
/// so it states no inbound family (`verify` is never called) and no fact about verify answers.
const TAIL: AuthTail = {
    let mut t = AuthTail::EMPTY;
    t.caps = CAP_LOGIN;
    t.login_kind = LOGIN_KIND_CREDENTIAL;
    t
};

/// The need a login dials on when the operator names no private CA.
pub const NEED: u32 = 0;
/// The need a login dials on when the operator names a private CA (`ca_cert_pem`).
pub const NEED_ANCHORED: u32 = 1;

/// One need: outbound, a raw byte stream over the host's `tcp` carrier (the plugin frames LDAP
/// itself), under the `operator-infrastructure` egress class (directories: private, loopback and
/// plaintext allowed; pinned; cloud metadata hosts refused), trusting `trust_from`. The plugin
/// names the target per login (`host:port`, read off the `url` setting), so no `target_from`. The
/// timeout is the module's own, per operation (`timeout_secs`), and the dial is handed the same
/// bound ([`LdapModule::dial_timeout_ms`]).
const fn stream(trust_from: AbiStr) -> Need {
    let mut n = Need::EMPTY;
    n.direction = DIRECTION_OUTBOUND;
    n.egress_class = EGRESS_OPERATOR_INFRASTRUCTURE;
    n.transport = abi_str("tcp");
    n.trust_from = trust_from;
    n.timeout_ms = 0;

    n.keep_mode = KEEP_NAMED;
    n
}

/// The two needs, one dialled per instance ([`LdapModule::need`]): [`NEED`] on the connector's own
/// trust (the public roots), and [`NEED_ANCHORED`], whose connections the connector secures with
/// the operator's private CA (`ca_cert_pem`) on top of the public roots, for `ldaps://` and
/// STARTTLS alike. A need whose `trust_from` resolves to nothing is refused at its declaration, so
/// one need cannot serve both: an instance with no `ca_cert_pem` dials the public need.
pub const NEEDS: &[Need] = &NEED_TABLE;

/// [`NEEDS`], each placed AT its index ([`NEED`], [`NEED_ANCHORED`]), so reordering or adding a need
/// cannot swap which logins dial the public need and which the private CA.
const NEED_TABLE: [Need; 2] = {
    let mut table = [stream(AbiStr::ABSENT), stream(AbiStr::ABSENT)];
    table[NEED as usize] = stream(AbiStr::ABSENT);
    table[NEED_ANCHORED as usize] = stream(abi_str("settings.ca_cert_pem"));
    table
};
const _: () = assert!(NEED != NEED_ANCHORED, "the two needs are two indices");

/// The settings keys whose values are secret references, resolved in this order into
/// `OpenIn.secrets` (a literal value refuses boot).
pub const SECRET_REFS: &[AbiStr] = &[abi_str("bind_service_password")];

/// JSON Schema for the lifecycle settings document, embedded in the signed Statement.
const SETTINGS_SCHEMA: &[u8] = include_bytes!("../settings.schema.json");

/// This plugin's Statement.
pub const STATEMENT: Statement = with_tail(
    Statement {
        settings_schema: busbar_contract::abi::mechanism::call::Blob::json(SETTINGS_SCHEMA),
        ..statement(NAME, env!("CARGO_PKG_VERSION"), MAX_INFLIGHT)
            .with_rewrites(REWRITES)
            .with_needs(NEEDS)
            .with_secret_refs(SECRET_REFS)
    },
    &TAIL,
);

/// The credential form `begin_login` answers: `'static`, so it holds no lease.
const FORM: &[LoginField] = &[
    LoginField {
        name: abi_str(USERNAME.0),
        label: abi_str(USERNAME.1),
        kind: FORM_TEXT,
        required: 1,
    },
    LoginField {
        name: abi_str(PASSWORD.0),
        label: abi_str(PASSWORD.1),
        kind: FORM_PASSWORD,
        required: 1,
    },
];

/// The most short answers kept for their re-call at once: one per login the instance holds in
/// flight (an answer is kept only for its own ticket's one re-call).
const REACHED_MAX: usize = MAX_INFLIGHT as usize;

/// How long a short answer's identity is kept for its re-call: 10 minutes on the host's clock.
const REACHED_TTL_NS: u64 = 10 * 60 * crate::NS_PER_SEC;

/// The identities short answers reached, by ticket `(slot, generation)`, each stamped with the
/// order it was kept in and the host clock's reading then. `timed` indexes the entries kept with a
/// clock reading by `(reading, order)`, so the expired ones are its first entries.
#[derive(Default)]
struct Reached {
    map: BTreeMap<(u32, u32), (u64, Option<u64>, Principal)>,
    timed: BTreeMap<(u64, u64), (u32, u32)>,
    next: u64,
}

/// One instance: the module (swapped whole on `refresh`), and the identity a short answer reached,
/// by ticket, for its one re-call.
pub struct Ldap {
    module: RwLock<Arc<LdapModule>>,
    reached: Mutex<Reached>,
}

/// Take `key`'s kept entry out of `reached` (and out of its clock index).
fn drop_reached(reached: &mut Reached, key: (u32, u32)) -> Option<Principal> {
    let (order, at, p) = reached.map.remove(&key)?;
    if let Some(at) = at {
        reached.timed.remove(&(at, order));
    }
    Some(p)
}

/// Drop every kept identity older than [`REACHED_TTL_NS`] at `now_ns` (none without a clock, or for
/// an entry kept without one: the count bound still holds them). An entry kept at `at` is expired
/// when `now - at >= REACHED_TTL_NS`, i.e. `at <= now - REACHED_TTL_NS`: a prefix of `timed`.
fn sweep_reached(reached: &mut Reached, now_ns: Option<u64>) {
    let Some(oldest_live) = now_ns.and_then(|now| now.checked_sub(REACHED_TTL_NS)) else {
        return;
    };
    while let Some((&(at, _), &key)) = reached.timed.first_key_value() {
        if at > oldest_live {
            break;
        }
        drop_reached(reached, key);
    }
}

/// Keep `p` for `key`'s re-call, at most `max` at once and for at most [`REACHED_TTL_NS`]: expired
/// entries are swept first, then at the cap the OLDEST entry goes, never the rest (an in-flight
/// short answer awaiting its re-call must survive).
fn keep_reached(
    reached: &mut Reached,
    max: usize,
    key: (u32, u32),
    p: Principal,
    now_ns: Option<u64>,
) {
    sweep_reached(reached, now_ns);
    if reached.map.len() >= max && !reached.map.contains_key(&key) {
        let oldest = reached
            .map
            .iter()
            .min_by_key(|(_, (order, _, _))| *order)
            .map(|(k, _)| *k);
        if let Some(oldest) = oldest {
            drop_reached(reached, oldest);
        }
    }
    drop_reached(reached, key);
    reached.next += 1;
    if let Some(at) = now_ns {
        reached.timed.insert((at, reached.next), key);
    }
    reached.map.insert(key, (reached.next, now_ns, p));
}

/// The identity a short answer kept for `key`'s re-call, taken, unless it expired (expired entries
/// are swept first). Nothing else is left behind for that ticket SLOT: an op on the slot under
/// another generation proves the earlier op is over (the map is ordered by ticket, so the slot's
/// entries are one range). A call on no ticket (generation `0`, never minted) proves nothing and
/// drops nothing.
fn take_reached(reached: &mut Reached, key: (u32, u32), now_ns: Option<u64>) -> Option<Principal> {
    sweep_reached(reached, now_ns);
    if key.1 != 0 {
        while let Some(stale) = reached
            .map
            .range((key.0, 0)..=(key.0, u32::MAX))
            .map(|(k, _)| *k)
            .find(|k| k.1 != key.1)
        {
            drop_reached(reached, stale);
        }
    }
    drop_reached(reached, key)
}

impl Ldap {
    fn module(&self) -> Arc<LdapModule> {
        self.module
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Life for Ldap {
    type Kind = busbar_contract::plugin::markers::AuthKind;
    const CANCEL: u32 = CANCEL_ABANDONED;

    /// The settings-only checks: `validate` is handed no secrets, so a secret-referenced service
    /// password's presence is `open`'s to check ([`LdapModule::validate_settings`]).
    fn validate(settings: &[u8]) -> Result<(), Refusal> {
        LdapModule::validate_settings(settings).map_err(Refusal::failed)
    }

    fn open(settings: &[u8], secrets: &[&[u8]], _: u64) -> Result<Self, Refusal> {
        let module = LdapModule::from_settings_with(settings, secrets).map_err(Refusal::failed)?;
        Ok(Self {
            module: RwLock::new(Arc::new(module)),
            reached: Mutex::default(),
        })
    }

    fn refresh(&self, settings: &[u8], secrets: &[&[u8]], _: u64) -> Result<Refreshed, Refusal> {
        let module = LdapModule::from_settings_with(settings, secrets).map_err(Refusal::failed)?;
        *self.module.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(module);
        Ok(Refreshed::default())
    }
}

/// `begin_login`: the credential form.
pub struct BeginLogin;

impl SafeSlot for BeginLogin {
    type Kind = busbar_contract::plugin::markers::AuthKind;
    type In = BeginLoginIn;
    type Out = BeginLoginOut;
    type State = Held<Ldap>;
    fn call(
        _: Instance<'_, Held<Ldap>, busbar_contract::plugin::markers::AuthKind>,
        _: Lent<'_, BeginLoginIn>,
        mut out: Out<'_, BeginLoginOut>,
    ) -> Outcome {
        out.set(|o| &o.shape, BEGIN_FORM);
        out.list(|o| &o.form, |o| &o.form_len, FORM);
        Outcome::Ready
    }
}

/// The submitted form fields `(name, value)`, lent for the call and read where they lie.
fn submitted<'a>(
    input: Lent<'a, CompleteLoginIn>,
) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + Clone + 'a {
    input
        .submitted()
        .iter()
        .map(|f| (f.name().bytes(), f.value().bytes()))
}

/// The submitted value of the field `name` among `fields`, when it is text.
fn field_in<'n, 'a>(
    fields: impl Iterator<Item = (&'n [u8], &'a [u8])>,
    name: &str,
) -> Option<&'a str> {
    for (n, v) in fields {
        if n == name.as_bytes() {
            return std::str::from_utf8(v).ok();
        }
    }
    None
}

/// The submitted value of the field `name`, when it is text.
#[cfg(test)]
fn field<'a>(fields: &[(&[u8], &'a [u8])], name: &str) -> Option<&'a str> {
    field_in(fields.iter().copied(), name)
}

/// A login's run as `drive` begins it from the submitted `username` and `password`: the module it
/// began with, the username, and the password captured by the chip ([`Cred`], wiped on drop).
fn begin_with(
    module: Arc<LdapModule>,
    username: Option<&str>,
    password: Option<&str>,
    release: Option<Release>,
) -> Run {
    Run {
        module,
        username: username.map(crate::owned),
        password: password.map(|p| {
            let mut secret = Zeroizing::new(Vec::with_capacity(p.len()));
            secret.extend_from_slice(p.as_bytes());
            Cred::captured(secret)
        }),
        conv: Conversation::new(),
        stream: None,
        at: 0,
        release,
    }
}

/// [`begin_with`] from a slice of submitted `fields`.
#[cfg(test)]
fn begin(module: Arc<LdapModule>, fields: &[(&[u8], &[u8])], release: Option<Release>) -> Run {
    begin_with(
        module,
        field(fields, USERNAME.0),
        field(fields, PASSWORD.0),
        release,
    )
}

/// Why a submission the form's fields cannot be read from is refused, when a field was submitted
/// but is not text, or the password contains a control character.
fn unreadable_in<'n, 'a>(
    fields: &(impl Iterator<Item = (&'n [u8], &'a [u8])> + Clone),
) -> Option<&'static str> {
    let not_text = |name: &str| {
        fields
            .clone()
            .any(|(n, v)| n == name.as_bytes() && std::str::from_utf8(v).is_err())
    };
    if not_text(USERNAME.0) {
        Some("the username field is not UTF-8")
    } else if not_text(PASSWORD.0) {
        Some("the password field is not UTF-8")
    } else if fields.clone().any(|(name, value)| {
        name == PASSWORD.0.as_bytes()
            && std::str::from_utf8(value).is_ok_and(|text| text.chars().any(char::is_control))
    }) {
        Some("the password field contains a control character")
    } else {
        None
    }
}

/// [`unreadable_in`] over a slice of fields.
#[cfg(test)]
fn unreadable(fields: &[(&[u8], &[u8])]) -> Option<&'static str> {
    unreadable_in(&fields.iter().copied())
}

/// The host clock's reading, or why there is none.
fn clock_ns(answer: Answer<ClockReading>) -> Result<u64, String> {
    match answer {
        Poll::Ready(Ok(r)) => Ok(r.mono_ns),
        Poll::Ready(Err(e)) => Err(error_text(&format_args!("the host clock failed: {e}"))),
        Poll::Pending => Err(crate::owned("the host clock pended (it must never pend)")),
    }
}

/// One login in flight, parked on its ticket across its PENDING answers: the module it began with
/// (a `refresh` meanwhile does not change it), the submitted credential (the password held by the
/// chip, `Cred`), the conversation, the stream once established, and the handle of the first
/// connector service not yet completed.
struct Run {
    module: Arc<LdapModule>,
    username: Option<String>,
    password: Option<Cred>,
    conv: Conversation,
    stream: Option<u64>,
    at: u32,
    /// What closes `stream` when no entry of the op will ([`Release`]).
    release: Option<Release>,
}

/// WHAT CLOSES A LOGIN'S STREAM WITH NO ENTRY OF ITS OP RUNNING: the host reclaims a connection
/// only on its CLOSE.
pub(crate) struct Release(Box<dyn Fn(u64) + Send + Sync>);

impl Release {
    /// A release that runs `close` on the stream.
    pub(crate) fn new(close: impl Fn(u64) + Send + Sync + 'static) -> Self {
        Self(Box::new(close))
    }

    /// The release through `host`'s connector on no ticket, as the SDK closes a parked exchange
    /// it gives up (a close never pends); a host refusal is logged.
    fn through(host: Host<busbar_contract::plugin::markers::AuthKind>) -> Self {
        Self::new(
            move |stream| match host.connector(Ticket::NONE).close(stream) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => tracing::warn!(
                    module = "ldap", reason = "close-failed", refusal = %error,
                    "ldap stream release failed"
                ),
                Poll::Pending => tracing::warn!(
                    module = "ldap",
                    reason = "close-pended",
                    "ldap stream release pended although no-ticket close must finish"
                ),
            },
        )
    }
}

/// Release the stream on completion or cancellation before any conversation buffers are dropped.
/// No-ticket CLOSE cannot collide with a service still pending on the login ticket.
impl Drop for Run {
    fn drop(&mut self) {
        if let (Some(stream), Some(release)) = (self.stream.take(), self.release.as_ref()) {
            (release.0)(stream);
        }
    }
}

/// The host connector's stream as the conversation's [`Wire`], for one entry of the op: its
/// services count from the handle of the one that pended last (`Host::connector_from`), so the
/// replay re-issues exactly that one and the host answers its result.
struct HostWire<'h> {
    conn: Option<Connector<'h, busbar_contract::plugin::markers::AuthKind>>,
    /// The host and the op's ticket, for the clock read between messages ([`Wire::now_ns`]).
    clock: Option<(&'h Host<busbar_contract::plugin::markers::AuthKind>, Ticket)>,
    /// Whether a failing clock between messages was already said ([`mid_call_reading`]).
    clock_failed: bool,
    need: u32,
    /// How long the host may take to dial ([`LdapModule::dial_timeout_ms`]).
    dial_timeout_ms: u32,
    stream: Option<u64>,
    at: u32,
}

impl HostWire<'_> {
    /// Make one service through `f`: a pending one leaves `at` on its own handle.
    fn serve<T>(
        &mut self,
        f: impl FnOnce(&mut Connector<'_, busbar_contract::plugin::markers::AuthKind>, u64) -> Answer<T>,
    ) -> Poll<Result<T, String>> {
        let Some(c) = self.conn.as_mut() else {
            return Poll::Ready(Err(crate::owned("the instance was handed no host tables")));
        };
        match f(c, self.stream.unwrap_or(0)) {
            Poll::Pending => {
                self.at = c.issued().saturating_sub(1);
                Poll::Pending
            }
            Poll::Ready(r) => {
                self.at = c.issued();
                Poll::Ready(r.map_err(|e| error_text(&e)))
            }
        }
    }
}

impl Wire for HostWire<'_> {
    fn establish(&mut self, target: &str) -> Poll<Result<(), String>> {
        let (need, timeout_ms) = (self.need, self.dial_timeout_ms);
        let opened = self.serve(|c, _| c.establish_timed(need, Some(target), "", timeout_ms));
        opened.map(|r| {
            r.map(|stream| {
                self.stream = Some(stream);
            })
        })
    }

    fn secure(&mut self) -> Poll<Result<(), String>> {
        self.serve(|c, s| c.upgrade_secure(s, None, None))
    }

    fn write(&mut self, bytes: &[u8]) -> Poll<Result<usize, String>> {
        self.serve(|c, s| c.write(s, bytes))
    }

    fn read(&mut self, buf: &mut [u8]) -> Poll<Result<usize, String>> {
        self.serve(|c, s| c.read(s, buf))
    }

    fn write_sealed(&mut self, w: &mut SealedWrite) -> Poll<Result<(), String>> {
        let mut refused = false;
        let answer = self.serve(|c, s| {
            let answer = w.poll(c, s);
            refused =
                matches!(&answer, Poll::Ready(Err(ConnFailure::Refused(t))) if t == NOT_SECURE);
            answer
        });
        if refused {
            // The chip closed the stream it would not bind on: nothing is left to release.
            self.stream = None;
        }
        answer
    }

    fn now_ns(&mut self) -> Option<u64> {
        let (host, ticket) = self.clock?;
        mid_call_reading(
            clock_ns(host.connector(ticket).clock_now()),
            &mut self.clock_failed,
        )
    }
}

/// A host clock reading between messages: a failing one is said once per entry of the op, at warn
/// (the deadline is then checked on the reading the entry began with).
fn mid_call_reading(reading: Result<u64, String>, said: &mut bool) -> Option<u64> {
    match reading {
        Ok(ns) => Some(ns),
        Err(reason) => {
            if !std::mem::replace(said, true) {
                tracing::warn!(
                    module = "ldap",
                    reason = "clock-failed",
                    refusal = %reason,
                    "ldap login: no host clock reading between messages; the deadline is checked \
                     on the reading the call began with"
                );
            }
            None
        }
    }
}

/// The host's monotonic clock, when it offers one; a clock that fails says why, at warn (the
/// login then refuses to run untimed: [`LdapModule::login_over`]).
fn now(
    host: Option<&Host<busbar_contract::plugin::markers::AuthKind>>,
    ticket: Ticket,
) -> Option<u64> {
    match clock_ns(host?.connector(ticket).clock_now()) {
        Ok(ns) => Some(ns),
        Err(reason) => {
            tracing::warn!(
                module = "ldap",
                reason = "clock-failed",
                refusal = %reason,
                "ldap login: no host clock reading"
            );
            None
        }
    }
}

/// Run (or resume) the login on this call's ticket: PENDING while a stream service pends (the
/// run parked, the op's timer set to the operation's deadline), else what it came to, the stream
/// closed. `now` is the host clock's reading this call began with.
fn drive(
    h: &Held<Ldap>,
    instance: &Instance<'_, Held<Ldap>, busbar_contract::plugin::markers::AuthKind>,
    input: Lent<'_, CompleteLoginIn>,
    out: &mut Out<'_, IdentifyOut>,
    now: Option<u64>,
) -> Poll<Login> {
    let ticket = instance.ticket();
    // Taken by value: `resume` would box it afresh only for this entry to move it back out.
    let mut run = match instance.resume_value::<Run>() {
        Some(run) => run,
        None => {
            let fields = submitted(input);

            if let Some(reason) = unreadable_in(&fields) {
                tracing::info!(
                    module = "ldap",
                    reason = "invalid-field",
                    refusal = %reason,
                    "ldap login refused: invalid submitted field"
                );
                return Poll::Ready(Login::BadCredential);
            }
            begin_with(
                h.life().module(),
                field_in(fields.clone(), USERNAME.0),
                field_in(fields, PASSWORD.0),
                h.host().map(|host| Release::through(*host)),
            )
        }
    };
    let host = h.host();
    let mut wire = HostWire {
        conn: host.map(|host| host.connector_from(ticket, run.at)),
        clock: host.map(|host| (host, ticket)),
        clock_failed: false,
        need: run.module.need(),
        dial_timeout_ms: run.module.dial_timeout_ms(),
        stream: run.stream,
        at: run.at,
    };
    let answer = run.module.login_over(
        &mut run.conv,
        &mut wire,
        run.username.as_deref(),
        run.password.as_ref(),
        now,
    );
    match answer {
        Poll::Pending => {
            run.stream = wire.stream;
            run.at = wire.at;
            if let Some(deadline) = run.conv.deadline_ns() {
                out.wake_at(deadline);
            }
            instance.park(run);
            Poll::Pending
        }
        Poll::Ready(login) => {
            run.stream = wire.stream;

            Poll::Ready(login)
        }
    }
}

/// `complete_login`: BIND the submitted credential over the host's stream (see
/// [`LdapModule::login_over`]); PENDING while the stream pends.
pub struct CompleteLogin;

impl SafeSlot for CompleteLogin {
    type Kind = busbar_contract::plugin::markers::AuthKind;
    type In = CompleteLoginIn;
    type Out = IdentifyOut;
    type State = Held<Ldap>;
    fn call(
        instance: Instance<'_, Held<Ldap>, busbar_contract::plugin::markers::AuthKind>,
        input: Lent<'_, CompleteLoginIn>,
        mut out: Out<'_, IdentifyOut>,
    ) -> Outcome {
        let Some(h) = instance.get() else {
            return Outcome::Fault;
        };
        let ldap = h.life();
        let ticket = instance.ticket();
        let key = (ticket.slot, ticket.generation);
        let now_ns = now(h.host(), ticket);
        let kept = take_reached(
            &mut ldap.reached.lock().unwrap_or_else(PoisonError::into_inner),
            key,
            now_ns,
        );
        let login = match kept {
            Some(p) => Login::Identity(p),
            None => match drive(h, &instance, input, &mut out, now_ns) {
                Poll::Ready(login) => login,
                Poll::Pending => return Outcome::Pending,
            },
        };
        match login {
            Login::BadCredential => {
                out.set(|o| &o.verdict, LOGIN_BAD_CREDENTIAL);
                Outcome::Ready
            }
            Login::Outage => {
                out.set(|o| &o.verdict, LOGIN_OUTAGE);
                Outcome::Ready
            }
            Login::Identity(p) => {
                let answer = login_identity(&p, input.out_buf(), &mut out);

                if answer == Outcome::Failed && ticket.generation != 0 {
                    let now_ns = now(h.host(), ticket);
                    keep_reached(
                        &mut ldap.reached.lock().unwrap_or_else(PoisonError::into_inner),
                        REACHED_MAX,
                        key,
                        p,
                        now_ns,
                    );
                }
                answer
            }
        }
    }
}

/// An auth op this plugin does not serve (the tail states neither `CAP_INBOUND` nor
/// `CAP_OUTBOUND`): REFUSED, never called.
pub struct NotServed<I, O>(PhantomData<(I, O)>);

impl<I: AbiIn, O: AbiOut> SafeSlot for NotServed<I, O> {
    type Kind = busbar_contract::plugin::markers::AuthKind;
    type In = I;
    type Out = O;
    type State = Held<Ldap>;
    fn call(
        _: Instance<'_, Held<Ldap>, busbar_contract::plugin::markers::AuthKind>,
        _: Lent<'_, I>,
        _: Out<'_, O>,
    ) -> Outcome {
        Outcome::Refused
    }
}

mod table {
    use super::{
        BeginLogin, CompleteLogin, FieldsIn, FieldsOut, IdentifyOut, Ldap, NotServed,
        OpenOutboundIn, OpenOutboundOut, OutboundReadyIn, OutboundReadyOut, Safe, VerifyIn,
    };

    busbar_contract::plugin_door! {
        ops: busbar_contract::abi::auth::Ops,
        statement: super::STATEMENT,
        lifecycle: life(Ldap),
        migrate: busbar_contract::abi::sdk::migrate::Migrator<crate::migrate::LdapMigration>,
        kind_ops: {
            verify: Safe<NotServed<VerifyIn, IdentifyOut>>,
            begin_login: Safe<BeginLogin>,
            complete_login: Safe<CompleteLogin>,
            open_outbound: Safe<NotServed<OpenOutboundIn, OpenOutboundOut>>,
            outbound_ready: Safe<NotServed<OutboundReadyIn, OutboundReadyOut>>,
            fields: Safe<NotServed<FieldsIn, FieldsOut>>,
        },
    }
}

/// This plugin's door: the one a compiled-in build links and the dropped-in image exports.
pub use table::{door, MACRO_DOOR};

#[cfg(test)]
#[path = "tests/door_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "settings_schema_tests.rs"]
mod settings_schema_tests;
