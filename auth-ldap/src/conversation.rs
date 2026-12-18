// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One login's conversation with the directory: the codec's bytes ([`crate::codec`]) over a byte
//! stream someone else owns ([`Stream`]: in the plugin, one host connection on the Need steps; the plugin
//! opens no socket, dials, binds or does TLS). The logic is plain async code: each directory operation writes
//! its request, then reads messages until its answer, awaiting the host's steps as it goes. There is no replay
//! machinery: a step the host answers later parks the chain and resumes it where it stopped (IF §6.4).
//!
//! The connection: `ldap://` is a plain stream; `ldaps://` is secured by the host from the first byte;
//! `ldap://` with `starttls` is opened for an in-band upgrade (TLS_INBAND), the StartTLS extended request is
//! sent in the clear, its answer read, then the host is asked to secure the stream (the one STARTTLS step).
//! Deadlines are core's (`limits.timeout_ms`, the chain deadline): the plugin has no timer.
//!
//! Pooled connections (IF §6.1, round 19): `Over` remembers whom the session is bound as. A reused
//! connection the plugin holds the entry for, left bound as the service account, skips the service
//! bind; a connection left bound as a user is never handed back (it is closed non-reusable).

use std::future::Future;

use crate::ber;
use crate::codec::{self, Message, Reply};
use crate::notes::Notes;
use crate::{DirEntry, Found, Io, LdapBackend, SearchScope};
use busbar_plugin_sdk::secure::SecureVec;

/// THE BYTE STREAM a conversation runs over: one host connection (or, in the tests, a script).
pub(crate) trait Stream: Send {
    /// Writes all of `bytes`.
    fn write(&mut self, bytes: &[u8]) -> impl Future<Output = Result<(), Io>> + Send;
    /// Appends what arrives (at most `max` bytes) to `buf`. `Ok(true)` = the far end closed.
    fn read(
        &mut self,
        buf: &mut SecureVec,
        max: u32,
    ) -> impl Future<Output = Result<bool, Io>> + Send;
    /// Secures the open stream (the host upgrades it to verified TLS).
    fn secure(&mut self) -> impl Future<Output = Result<(), Io>> + Send;
}

/// How the connection is secured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    /// None: plaintext `ldap://`.
    Plain,
    /// `ldaps://`: secured from the first byte.
    Implicit,
    /// `ldap://` upgraded by the StartTLS extended operation.
    StartTls,
}

/// Where the directory is: the host and port the stream dials and how it is secured, read off the
/// URL it was configured with (the host borrows the URL).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Url<'a> {
    /// The host alone.
    pub(crate) host: &'a str,
    /// The port (the scheme's default when the URL names none).
    pub(crate) port: u16,
    /// How the stream is secured.
    pub(crate) security: Security,
}

impl Url<'_> {
    /// Decimal port text in its exact u16 protocol bound, without an owned target allocation.
    pub(crate) fn port_text<'a>(&self, out: &'a mut [u8; 5]) -> &'a str {
        let mut value = self.port;
        let mut at = out.len();
        loop {
            at -= 1;
            out[at] = b'0' + (value % 10) as u8;
            value /= 10;
            if value == 0 {
                break;
            }
        }
        std::str::from_utf8(&out[at..]).expect("decimal port bytes")
    }

    /// The unchanged host:port spelling, borrowed until the OPEN future completes.
    pub(crate) fn target_parts<'a>(&'a self, port: &'a str) -> [&'a str; 4] {
        if self.host.contains(':') {
            ["[", self.host, "]:", port]
        } else {
            ["", self.host, ":", port]
        }
    }
}

/// Read an `ldap://` or `ldaps://` URL (the port defaults to 389 and 636; userinfo, a path and a
/// query are ignored). A URL that names no host is refused.
///
/// # Errors
/// Another scheme, no host, whitespace or a control character in the host, an invalid
/// bracketed IPv6 literal, or a bad port.
pub(crate) fn read_url(url: &str, start_tls: bool) -> Result<Url<'_>, &'static str> {
    let url = url.trim();
    let (scheme, rest) = url
        .split_once("://")
        .ok_or("url parse error: relative URL without a base")?;
    let (implicit, default_port) = if scheme.eq_ignore_ascii_case("ldap") {
        (false, 389)
    } else if scheme.eq_ignore_ascii_case("ldaps") {
        (true, 636)
    } else {
        return Err("unknown LDAP URL scheme (expected ldap or ldaps)");
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let bracketed = hostport.starts_with('[');
    let (host, after) = if let Some(v6) = hostport.strip_prefix('[') {
        v6.split_once(']')
            .ok_or("url parse error: invalid IPv6 address")?
    } else {
        hostport.split_at(hostport.find(':').unwrap_or(hostport.len()))
    };
    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("url parse error: whitespace or control character in host");
    }
    if bracketed {
        // Leave the scope's spelling intact for the host's connector.
        let address = match host.split_once('%') {
            Some((_, "")) => return Err("url parse error: invalid IPv6 address"),
            Some((address, _)) => address,
            None => host,
        };
        if address.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("url parse error: invalid IPv6 address");
        }
    }
    if host.is_empty() {
        return Err("the URL names no host");
    }
    let port = match after {
        "" | ":" => default_port,
        // Port 0 names no listener: no directory can answer on it.
        _ => after
            .strip_prefix(':')
            .filter(|p| p.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|port| *port != 0)
            .ok_or("url parse error: invalid port number")?,
    };
    let security = match (implicit, start_tls) {
        (true, _) => Security::Implicit,
        (false, true) => Security::StartTls,
        (false, false) => Security::Plain,
    };
    Ok(Url {
        host,
        port,
        security,
    })
}

pub(crate) use crate::error_text;

/// How many entries of one search are kept: the module reads the first entry and needs to know
/// only whether a second exists. Later entries are read and dropped.
const MAX_ENTRIES_KEPT: usize = 2;

/// The most messages one operation reads. A directory that answers without end (entries, or messages for
/// another id) is cut off here. A group read answers one entry and a user search is refused past one; 1024 is
/// far above any.
const MAX_MESSAGES: u32 = 1024;

/// The most bytes one operation reads from the directory in all, however many messages carry them:
/// 16 MiB (one message alone may hold as much: [`ber::INBOUND_CAP`]).
const OP_BYTES_CAP: usize = 16 * 1024 * 1024;

/// How much one read asks for while a message's header is not yet in (once it is, the rest of the message).
const READ_CHUNK: u32 = 16 * 1024;

/// Whom the directory session on this connection is bound as, as far as this plugin knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Bound {
    /// Not known (a fresh connection, or one reused whose id the plugin no longer holds), or bound as a
    /// user, or a bind failed: the next bind must be made and the connection is never handed back.
    Unknown,
    /// Bound as this instance's service account (`bind_service_dn`).
    Service,
}

/// What one operation in progress has used.
#[derive(Debug, Default)]
struct Op {
    id: i32,
    budget: usize,
    warned: u32,
    received: u32,
    read_bytes: usize,
    entries: Vec<DirEntry>,
    references: u64,
}

impl Op {
    fn new(id: i32) -> Self {
        Self {
            id,
            budget: codec::DECODE_BUDGET,
            ..Self::default()
        }
    }
}

/// The module's [`LdapBackend`] over a [`Stream`]: one login, one connection.
pub(crate) struct Over<S: Stream> {
    stream: S,
    security: Security,
    /// The connection is already upgraded (a pooled in-band connection that kept its TLS).
    secured: bool,
    inbound: SecureVec,
    /// Reused non-secret StartTLS, search and unbind request encoding.
    request: Vec<u8>,
    /// The login's one BIND message block, wiped after each write and built again for the next bind: the
    /// message carries the password.
    bind: SecureVec,
    next_id: i32,
    bound: Bound,
    notes: Notes,
    /// A step of the stream failed or its replies are out of step.
    broken: bool,
    /// The far end closed. Complete replies already buffered can still be read.
    eof: bool,
}

impl<S: Stream> Over<S> {
    /// The backend over `stream`, opened as `security` says. `secured`: the open already answered TLS_DONE (no
    /// StartTLS to run). `bound` is what the plugin held for this pooled connection.
    pub(crate) fn new(stream: S, security: Security, secured: bool, bound: Bound) -> Self {
        Self {
            stream,
            security,
            secured,
            inbound: SecureVec::new(),
            request: Vec::new(),
            bind: SecureVec::new(),
            next_id: 0,
            bound,
            notes: Notes::default(),
            broken: false,
            eof: false,
        }
    }

    /// Whether CLOSE may hand back a healthy service-bound connection with no buffered input.
    pub(crate) fn reusable(&self) -> bool {
        !self.broken && !self.eof && self.bound == Bound::Service && self.inbound.is_empty()
    }

    /// The lines the login produced, taken.
    pub(crate) fn take_notes(&mut self) -> Notes {
        std::mem::take(&mut self.notes)
    }

    /// Gives the stream back (the caller closes it).
    pub(crate) fn into_stream(self) -> S {
        self.stream
    }

    /// Writes the prepared non-secret request; a failure breaks the connection.
    async fn put_request(&mut self) -> Result<(), Io> {
        self.stream
            .write(&self.request)
            .await
            .inspect_err(|_| self.broken = true)
    }

    /// Writes the prepared BIND message; a failure breaks the connection.
    async fn put_bind(&mut self) -> Result<(), Io> {
        self.stream
            .write(self.bind.as_slice())
            .await
            .inspect_err(|_| self.broken = true)
    }

    /// Reads what arrives into the inbound buffer; failure or EOF makes it ineligible for reuse.
    async fn pull(&mut self, max: u32) -> Result<(), Io> {
        self.stream
            .read(&mut self.inbound, max)
            .await
            .inspect_err(|_| self.broken = true)
            .map(|eof| self.eof = eof)
    }

    /// A reply of the wrong kind: the stream is out of step, so the connection is never handed back.
    fn malformed<T>(&mut self, what: &str) -> Result<T, Io> {
        self.broken = true;
        Err(Io::Failed(error_text(&format_args!(
            "malformed reply: {what}"
        ))))
    }

    fn check_start_tls_reply(&mut self, reply: Reply) -> Result<(), Io> {
        match reply {
            Reply::Extended { result, .. } if result.rc != 0 => {
                Err(Io::Failed(error_text(&result)))
            }
            Reply::Extended {
                valid_start_tls_shape: true,
                ..
            } => Ok(()),
            Reply::Extended { .. } => self.malformed("invalid StartTLS response fields"),
            _ => self.malformed("not an extended response"),
        }
    }

    fn next_id(&mut self) -> i32 {
        self.next_id = if self.next_id == i32::MAX {
            1
        } else {
            self.next_id + 1
        };
        self.next_id
    }

    /// The next whole message off the stream. One operation reads at most [`OP_BYTES_CAP`] and decodes
    /// within its budget. An entry keeps only the attributes `wanted` names.
    async fn receive_wanted(
        &mut self,
        op: &mut Op,
        retain: bool,
        wanted: &(dyn Fn(&str) -> bool + Sync),
    ) -> Result<Message, Io> {
        loop {
            let measured = match ber::measure(&self.inbound) {
                Err(e) => return Err(Io::Failed(error_text(&e))),
                Ok(Some(n)) if self.inbound.len() >= n => {
                    let msg = codec::decode_filtered_with_retain(
                        &self.inbound[..n],
                        &mut op.budget,
                        &mut op.warned,
                        &mut self.notes,
                        retain,
                        wanted,
                    );
                    self.inbound.consume(n);
                    return msg.map_err(|e| Io::Failed(error_text(&e)));
                }
                Ok(measured) => measured,
            };
            if self.eof {
                return Err(Io::Failed("the directory closed the connection".into()));
            }
            let remaining = OP_BYTES_CAP - op.read_bytes;
            if remaining == 0 {
                break;
            }
            // Once the header has said how long the message is, the rest of it is asked for in one read (a
            // large entry is one host step, not one per chunk); never less than a chunk, never past the cap.
            let owed = measured.map_or(0, |n| n.saturating_sub(self.inbound.len()));
            let want = owed.max(READ_CHUNK as usize).min(remaining);
            let before = self.inbound.len();
            self.pull(want as u32).await?;
            let got = self.inbound.len().saturating_sub(before);
            if got == 0 && !self.eof {
                return Err(Io::Failed(
                    "the directory stream returned zero bytes without EOF".into(),
                ));
            }
            if got > remaining {
                break;
            }
            op.read_bytes += got;
        }
        Err(Io::Failed(error_text(&format_args!(
            "the directory sent more than {} MiB for one operation",
            OP_BYTES_CAP / (1024 * 1024)
        ))))
    }

    /// The next message for the operation in progress: an unsolicited notice (id 0) ends it, a message for
    /// another id is skipped. An entry keeps only the attributes `wanted` names. Any failure leaves the stream
    /// out of step (replies unread, or the session ended), so it breaks the connection.
    async fn reply(
        &mut self,
        op: &mut Op,
        wanted: &(dyn Fn(&str) -> bool + Sync),
    ) -> Result<Reply, Io> {
        self.reply_with_retain(op, true, wanted).await
    }

    async fn reply_with_retain(
        &mut self,
        op: &mut Op,
        retain: bool,
        wanted: &(dyn Fn(&str) -> bool + Sync),
    ) -> Result<Reply, Io> {
        let reply = self.next_reply(op, retain, wanted).await;
        self.broken |= reply.is_err();
        reply
    }

    async fn next_reply(
        &mut self,
        op: &mut Op,
        retain: bool,
        wanted: &(dyn Fn(&str) -> bool + Sync),
    ) -> Result<Reply, Io> {
        loop {
            if op.received >= MAX_MESSAGES {
                return Err(Io::Failed(error_text(&format_args!(
                    "the directory sent more than {MAX_MESSAGES} messages for one operation"
                ))));
            }
            let m = self.receive_wanted(op, retain, wanted).await?;
            op.received += 1;
            if m.id == op.id {
                return Ok(m.reply);
            }
            if m.id == 0 {
                return Err(Io::Failed(match m.reply {
                    Reply::Extended { result, .. } => {
                        error_text(&format_args!("the directory ended the session: {result}"))
                    }
                    _ => "the directory ended the session: an unsolicited notification".into(),
                }));
            }
        }
    }
}

/// Whether a search for `attrs` asked for the attribute `description`: its type (options
/// ignored, case-insensitive) is one asked for. `1.1` asks for none (RFC 4511 §4.5.1.8).
fn asked(attrs: &[&str], description: &str) -> bool {
    let kind = crate::attribute_type(description);
    attrs
        .iter()
        .filter(|a| **a != crate::NO_ATTRIBUTES)
        .any(|a| crate::attribute_type(a).eq_ignore_ascii_case(kind))
}

/// Every attribute: what an operation that reads no entry keeps.
fn any_attribute(_: &str) -> bool {
    true
}

impl<S: Stream> LdapBackend for Over<S> {
    async fn connect(&mut self) -> Result<(), Io> {
        if self.security != Security::StartTls || self.secured {
            return Ok(());
        }
        let id = self.next_id();
        let mut op = Op::new(id);
        self.request.clear();
        codec::start_tls_into(&mut self.request, id);
        self.put_request().await?;
        let reply = self.reply(&mut op, &any_attribute).await?;
        self.check_start_tls_reply(reply)?;
        if !self.inbound.is_empty() {
            self.broken = true;
            return Err(Io::Failed(
                "the directory sent data after the StartTLS response, before TLS".into(),
            ));
        }
        self.stream
            .secure()
            .await
            .inspect_err(|_| self.broken = true)?;
        self.secured = true;
        Ok(())
    }

    async fn simple_bind(&mut self, dn: &str, password: &SecureVec) -> Result<u32, Io> {
        // A bind of any kind leaves the session's identity unknown until it is known to have succeeded as the
        // service account (`LdapBackend::serving`).
        self.bound = Bound::Unknown;
        let id = self.next_id();
        let mut op = Op::new(id);
        codec::simple_bind_into(&mut self.bind, id, dn, password, SecureVec::with_capacity)
            .map_err(|_| Io::Failed("could not allocate the BIND message".into()))?;
        let written = self.put_bind().await;
        // The password leaves the block as soon as the message is written, whatever the write came to.
        self.bind.clear();
        written?;
        match self.reply(&mut op, &any_attribute).await? {
            Reply::Bind(r) => {
                if r.ad_account_locked() {
                    self.notes.info(
                        "bind-account-locked",
                        format_args!(
                            "rc={} ad_data=775 the directory reports an account lockout",
                            r.rc
                        ),
                    );
                }
                // Only the result code survives: neither the diagnostic nor the matched DN is kept.
                Ok(r.rc)
            }
            _ => self.malformed("not a bind response"),
        }
    }

    async fn search(
        &mut self,
        base: &str,
        scope: SearchScope,
        filter: &str,
        attrs: &[&str],
    ) -> Result<Found, Io> {
        let scope = match scope {
            SearchScope::Base => codec::SCOPE_BASE,
            SearchScope::Subtree => codec::SCOPE_SUBTREE,
        };
        let id = self.next_id();
        let mut op = Op::new(id);
        self.request.clear();
        codec::search_into(&mut self.request, id, base, scope, filter, attrs)
            .map_err(|e| Io::Failed(error_text(e)))?;
        self.put_request().await?;
        loop {
            // Only what the search asked for is kept: a directory may answer `1.1` or one attribute with
            // more. The others are never copied.
            let retain = op.entries.len() < MAX_ENTRIES_KEPT;
            match self
                .reply_with_retain(&mut op, retain, &|description: &str| {
                    asked(attrs, description)
                })
                .await?
            {
                Reply::Entry(e) => {
                    if retain {
                        op.entries.push(e);
                    }
                }
                Reply::Done(r) => {
                    // One line per search, however many references it answered.
                    if op.references > 0 {
                        self.notes.debug(
                            "reference-skipped",
                            format_args!(
                                "{} search references skipped (referrals are not chased)",
                                op.references
                            ),
                        );
                    }
                    return match r.rc {
                        0 => Ok(op.entries),
                        rc => {
                            // A refused search may mean the session lost its authorization: never
                            // pooled as the service account unless `conclude` binds it again.
                            self.bound = Bound::Unknown;
                            Err(Io::Refused(rc))
                        }
                    };
                }
                Reply::Reference => op.references += 1,
                _ => return self.malformed("not a search result"),
            }
        }
    }

    async fn unbind(&mut self) -> Result<(), Io> {
        let id = self.next_id();
        self.request.clear();
        codec::unbind_into(&mut self.request, id);
        self.put_request().await
    }

    fn serving(&mut self) {
        self.bound = Bound::Service;
    }

    fn bound_as_service(&self) -> bool {
        self.bound == Bound::Service
    }

    async fn conclude(&mut self, service: Option<(&str, &SecureVec)>) -> Result<(), Io> {
        // Search-then-bind: re-bind as the service account so the connection goes back to the pool in the
        // state the plugin records (IF §6.1 rule (d)); a failed re-bind closes it instead. A broken or
        // closed stream is retired as it stands: nothing more can be written to or answered on it.
        if self.broken || self.eof {
            return Ok(());
        }
        if let Some((dn, password)) = service {
            match self.simple_bind(dn, password).await {
                Ok(0) => {
                    self.serving();
                    return Ok(());
                }
                Ok(rc) | Err(Io::Refused(rc)) => self.notes.debug(
                    "service-rebind-failed",
                    format_args!("rc={rc} ({})", codec::rc_name(rc)),
                ),
                Err(Io::Need(error)) => self.notes.debug(
                    "service-rebind-failed",
                    format_args!("host step failed: {error:?}"),
                ),
                Err(Io::Failed(_)) => self.notes.debug(
                    "service-rebind-failed",
                    format_args!("directory operation failed"),
                ),
            }
        }
        // Direct bind (or a failed re-bind): the session stays bound as a user, so it is never handed back.
        if self.broken || self.eof {
            return Ok(());
        }
        self.unbind().await
    }

    fn note(&mut self) -> &mut Notes {
        &mut self.notes
    }
}

#[cfg(test)]
#[path = "tests/conversation_tests.rs"]
mod tests;
