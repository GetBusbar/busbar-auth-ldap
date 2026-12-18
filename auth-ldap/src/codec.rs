// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The LDAP codec (RFC 4511), sans-IO: the requests the module sends as bytes, and the replies it
//! reads back from bytes, as pure functions. What crosses the host's stream is exactly these
//! bytes; nothing here opens a socket or does TLS.
//!
//! Requests carry the encoding ldap3 writes: a SEARCH (never dereferencing aliases, no size or time
//! limit, types and values), an UNBIND, and the StartTLS extended request. The simple BIND, which
//! carries a password, is built into a block that is wiped when it drops ([`crate::SecureVec`]).
//! Replies decode fail-closed ([`crate::ber`]): a malformed message,
//! an overrunning nested length or a message past the 16 MiB cap is an error, never a panic.

use std::borrow::Cow;

use crate::ber::{self, BerError, Tlv};
use crate::filter;
use crate::notes::Notes;
pub(crate) use crate::Entry;
use busbar_plugin_sdk::secure::{Overflow, SecureVec};

/// The StartTLS extended operation's name (RFC 4511 §4.14.1).
const START_TLS_OID: &str = "1.3.6.1.4.1.1466.20037";

const BIND_RESPONSE: u8 = 0x61;
const UNBIND_REQUEST: u8 = 0x42;
const SEARCH_REQUEST: u8 = 0x63;
const SEARCH_RESULT_ENTRY: u8 = 0x64;
const SEARCH_RESULT_DONE: u8 = 0x65;
const SEARCH_RESULT_REFERENCE: u8 = 0x73;
const EXTENDED_REQUEST: u8 = 0x77;
const EXTENDED_RESPONSE: u8 = 0x78;
/// ExtendedRequest's `requestName` [0] (RFC 4511 §4.12).
const REQUEST_NAME: u8 = 0x80;
/// ExtendedResponse's `responseName` [10] and `responseValue` [11] (RFC 4511 §4.12).
const RESPONSE_NAME: u8 = 0x8a;
const RESPONSE_VALUE: u8 = 0x8b;
const CONSTRUCTED_BIT: u8 = 0x20;

/// The most values one attribute keeps: one past the group cap, so the module still sees (and
/// logs) a truncation; the rest are skipped, never turned into strings.
pub(crate) const MAX_VALUES_KEPT: usize = crate::MAX_GROUP_VALUES + 1;

/// What one operation's replies may decode into memory (DNs, attribute names, values): 4 MiB. A
/// 16 MiB message of tiny values would otherwise become millions of strings.
pub const DECODE_BUDGET: usize = 4 * 1024 * 1024;

/// What each decoded string is charged on top of its bytes: its allocation's bookkeeping.
const PER_STRING: usize = 32;

/// The most warn lines about an attribute's values (`not-utf8-values`, `over-cap`) one operation
/// logs. A real reply carries only the attributes asked for; a hostile one naming a fresh attribute
/// per value would otherwise be one log line per attribute. Past it the values are still dropped
/// (the decode and the login go on as before), unlogged.
pub const MAX_VALUE_WARNS: u32 = 64;

/// Whether one more warn line about an attribute's values may be logged, counting it in `warned`
/// (this operation's lines so far, [`MAX_VALUE_WARNS`] at most).
fn may_warn(warned: &mut u32) -> bool {
    if *warned < MAX_VALUE_WARNS {
        *warned += 1;
        true
    } else {
        false
    }
}

/// Charge `n` decoded bytes (one string) to `budget`.
fn charge(budget: &mut usize, n: usize) -> Result<(), BerError> {
    *budget = budget
        .checked_sub(n.saturating_add(PER_STRING))
        .ok_or(BerError::OverBudget)?;
    Ok(())
}

/// SEARCH scope `baseObject`.
pub const SCOPE_BASE: i64 = 0;
/// SEARCH scope `wholeSubtree`.
pub const SCOPE_SUBTREE: i64 = 2;

/// Begin one LDAPMessage: its SEQUENCE and message id. Write the protocol op after it, then
/// [`ber::close`] at the position this answers.
fn begin_message(out: &mut Vec<u8>, id: i32) -> usize {
    let at = ber::open(out, ber::SEQUENCE);
    ber::int(out, ber::INTEGER, i64::from(id));
    at
}

/// The least a BIND block is reserved to: far above any DN and password a login binds with, so the
/// login's one block serves every bind it makes.
const BIND_BLOCK: usize = 512;

/// An LDAPv3 simple BIND, built into a block of its own (the tests' form of [`simple_bind_into`]).
///
/// # Errors
/// The secure buffer could not reserve enough space for the message.
#[cfg(test)]
pub(crate) fn simple_bind(id: i32, dn: &str, password: &SecureVec) -> Result<SecureVec, Overflow> {
    simple_bind_with_allocator(id, dn, password, SecureVec::with_capacity)
}

#[cfg(test)]
fn simple_bind_with_allocator(
    id: i32,
    dn: &str,
    password: &SecureVec,
    allocate: impl FnOnce(usize) -> Result<SecureVec, Overflow>,
) -> Result<SecureVec, Overflow> {
    let mut message = SecureVec::new();
    simple_bind_into(&mut message, id, dn, password, allocate)?;
    Ok(message)
}

/// An LDAPv3 simple BIND, built into `message` (its bytes wiped first, so the login's one block serves
/// each of its binds): the message carries the password, so it is held like one, in a block that is
/// wiped when it drops. Every length is known before a byte is written, so a block too small for the
/// message is replaced by one reserved (through `allocate`) to at least its size, and the message is
/// written once, front to back (a regrowth would leave a copy of the password behind, unwiped).
///
/// # Errors
/// The secure buffer could not reserve enough space for the message.
pub(crate) fn simple_bind_into(
    message: &mut SecureVec,
    id: i32,
    dn: &str,
    password: &SecureVec,
    allocate: impl FnOnce(usize) -> Result<SecureVec, Overflow>,
) -> Result<(), Overflow> {
    let head = |n: usize| ber::tlv_len(n) - n;
    let bind_public = ber::int_len(3) + ber::tlv_len(dn.len()) + head(password.len());
    let op_len = bind_public + password.len();
    let content_len = ber::int_len(i64::from(id)) + head(op_len) + op_len;
    let size = ber::tlv_len(content_len);
    message.clear();
    if message.capacity() < size {
        // The block this login keeps for its BINDs (the old one, wiped, drops here).
        #[cfg(test)]
        crate::counts::copy();
        *message = allocate(size.max(BIND_BLOCK))?;
    }
    let out = message;
    ber::push_header(out, ber::SEQUENCE, content_len);
    ber::int(out, ber::INTEGER, i64::from(id));
    ber::push_header(out, 0x60, op_len); // BindRequest
    ber::int(out, ber::INTEGER, 3);
    ber::tlv(out, ber::OCTET_STRING, dn.as_bytes());
    ber::push_header(out, 0x80, password.len()); // authentication: simple [0]
    out.extend_from_slice(password.as_slice());
    Ok(())
}

/// A SEARCH under `base` at `scope` (`SCOPE_*`) for `filter`, asking for `attrs`, written into the
/// caller's `out` (cleared first). The filter is parsed once, as it is written; each element is
/// written in place (opened, filled, closed), none built apart and copied into its parent; and `out`
/// is reserved once, to more than any encoding of these fields takes.
///
/// # Errors
/// The filter does not parse: [`filter::PARSE_ERROR`]. `out` is then left empty.
pub fn search_into(
    out: &mut Vec<u8>,
    id: i32,
    base: &str,
    scope: i64,
    filter: &str,
    attrs: &[&str],
) -> Result<(), &'static str> {
    out.clear();
    out.reserve(search_capacity(id, base, scope, filter.len(), attrs));
    let message = begin_message(out, id);
    let op = ber::open(out, SEARCH_REQUEST);
    ber::tlv(out, ber::OCTET_STRING, base.as_bytes());
    ber::int(out, ber::ENUMERATED, scope);
    ber::int(out, ber::ENUMERATED, 0);
    ber::int(out, ber::INTEGER, 0);
    ber::int(out, ber::INTEGER, 0);
    ber::boolean(out, ber::BOOLEAN, false);
    if let Err(refused) = filter::encode_into(filter, out) {
        out.clear();
        return Err(refused);
    }
    let list = ber::open(out, ber::SEQUENCE);
    for a in attrs {
        ber::tlv(out, ber::OCTET_STRING, a.as_bytes());
    }
    ber::close(out, list);
    ber::close(out, op);
    ber::close(out, message);
    Ok(())
}

fn search_capacity(id: i32, base: &str, scope: i64, filter_len: usize, attrs: &[&str]) -> usize {
    const MAX_HEADER: usize = 2 + std::mem::size_of::<usize>();
    // A string element costs at most twice its text bytes plus two. Item punctuation and
    // wildcard bytes pay for those two bytes per string, including empty substring parts.
    // Each item then needs at most two headers (the filter and substring sequence). For items
    // under MAX_HEADER text bytes both headers are short; every item has at least four text
    // bytes. Each logical wrapper has three text bytes for one header.
    let filter_bound = 4 * filter_len;
    let fields: usize = attrs.iter().map(|a| ber::tlv_len(a.len())).sum();
    // Message, search operation and attribute-list headers; ID, scope and four one-byte fields.
    3 * MAX_HEADER
        + ber::int_len(i64::from(id))
        + ber::int_len(scope)
        + 4 * ber::tlv_len(1)
        + ber::tlv_len(base.len())
        + filter_bound
        + fields
}

/// [`search_into`] into a buffer of its own (the tests' form).
///
/// # Errors
/// The filter does not parse: [`filter::PARSE_ERROR`].
#[cfg(test)]
pub fn search(
    id: i32,
    base: &str,
    scope: i64,
    filter: &str,
    attrs: &[&str],
) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    search_into(&mut out, id, base, scope, filter, attrs)?;
    Ok(out)
}

/// [`search`] as it was first built (nested elements copied into their
/// parents): the oracle its bytes are pinned against.
#[cfg(test)]
pub(crate) fn search_nested(
    id: i32,
    base: &str,
    scope: i64,
    filter: &str,
    attrs: &[&str],
) -> Result<Vec<u8>, &'static str> {
    let filter = filter::encode(filter)?;
    let mut op = Vec::new();
    ber::tlv(&mut op, ber::OCTET_STRING, base.as_bytes());
    ber::tlv(&mut op, ber::ENUMERATED, &ber::int_content(scope));
    ber::tlv(&mut op, ber::ENUMERATED, &ber::int_content(0));
    ber::tlv(&mut op, ber::INTEGER, &ber::int_content(0));
    ber::tlv(&mut op, ber::INTEGER, &ber::int_content(0));
    ber::boolean(&mut op, ber::BOOLEAN, false);
    op.extend_from_slice(&filter);
    let mut list = Vec::new();
    for a in attrs {
        ber::tlv(&mut list, ber::OCTET_STRING, a.as_bytes());
    }
    ber::tlv(&mut op, ber::SEQUENCE, &list);
    let mut content = Vec::new();
    ber::tlv(&mut content, ber::INTEGER, &ber::int_content(i64::from(id)));
    content.extend_from_slice(&ber::element(SEARCH_REQUEST, &op));
    Ok(ber::element(ber::SEQUENCE, &content))
}

/// An UNBIND, written into the caller's `out` (cleared first).
pub fn unbind_into(out: &mut Vec<u8>, id: i32) {
    out.clear();
    let message = begin_message(out, id);
    ber::tlv(out, UNBIND_REQUEST, &[]);
    ber::close(out, message);
}

/// [`unbind_into`] into a buffer of its own (the tests' form).
#[cfg(test)]
#[must_use]
pub fn unbind(id: i32) -> Vec<u8> {
    let mut out = Vec::new();
    unbind_into(&mut out, id);
    out
}

/// The StartTLS extended request, written into the caller's `out` (cleared first).
pub fn start_tls_into(out: &mut Vec<u8>, id: i32) {
    out.clear();
    let message = begin_message(out, id);
    let request = ber::open(out, EXTENDED_REQUEST);
    ber::tlv(out, REQUEST_NAME, START_TLS_OID.as_bytes());
    ber::close(out, request);
    ber::close(out, message);
}

/// [`start_tls_into`] into a buffer of its own (the tests' form).
#[cfg(test)]
#[must_use]
pub fn start_tls(id: i32) -> Vec<u8> {
    let mut out = Vec::new();
    start_tls_into(&mut out, id);
    out
}

/// An LDAPResult: the code, the matched DN and the diagnostic text.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LdapResult {
    /// The result code (0 = success, 49 = invalidCredentials).
    pub rc: u32,
    /// The matched DN.
    pub matched: String,
    /// The diagnostic message.
    pub text: String,
}

impl LdapResult {
    /// Recognize AD's account-lockout subcode without returning directory-controlled text.
    /// A replacement character may represent invalid UTF-8 decoded lossily; fail closed on it.
    /// AD terminates its diagnostic with a NUL, which is the one control character allowed.
    pub(crate) fn ad_account_locked(&self) -> bool {
        const PREFIX: &str = "80090308: LdapErr:";
        let text = self.text.strip_suffix('\0').unwrap_or(&self.text);
        if self.rc != crate::LDAP_INVALID_CREDENTIALS
            || text.chars().any(|c| c.is_control() || c == '\u{fffd}')
        {
            return false;
        }
        let text = text.trim();
        if !text
            .get(..PREFIX.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(PREFIX))
        {
            return false;
        }
        let mut fields = text.split(',').skip(1).map(str::trim);
        let context =
            fields.any(|field| field.eq_ignore_ascii_case("comment: AcceptSecurityContext error"));
        if !context {
            return false;
        }
        // Only an entire data field matches, never 7750, x775 or text containing "data 775".
        // Conflicting/duplicate data fields are not a trustworthy diagnostic classification.
        let mut data = text.split(',').skip(1).map(str::trim).filter(|field| {
            field
                .get(..5)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("data "))
        });
        data.next()
            .is_some_and(|field| field.eq_ignore_ascii_case("data 775"))
            && data.next().is_none()
    }
}

/// RFC 4511's name for a result code, as it is spelled in error text.
#[must_use]
pub const fn rc_name(rc: u32) -> &'static str {
    match rc {
        0 => "success",
        1 => "operationsError",
        2 => "protocolError",
        3 => "timeLimitExceeded",
        4 => "sizeLimitExceeded",
        5 => "compareFalse",
        6 => "compareTrue",
        7 => "authMethodNotSupported",
        8 => "strongerAuthRequired",
        10 => "referral",
        11 => "adminLimitExceeded",
        12 => "unavailableCriticalExtension",
        13 => "confidentialityRequired",
        14 => "saslBindInProgress",
        16 => "noSuchAttribute",
        17 => "undefinedAttributeType",
        18 => "inappropriateMatching",
        19 => "constraintViolation",
        20 => "attributeOrValueExists",
        21 => "invalidAttributeSyntax",
        32 => "noSuchObject",
        33 => "aliasProblem",
        34 => "invalidDNSyntax",
        36 => "aliasDereferencingProblem",
        48 => "inappropriateAuthentication",
        49 => "invalidCredentials",
        50 => "insufficientAccessRights",
        51 => "busy",
        52 => "unavailable",
        53 => "unwillingToPerform",
        54 => "loopDetect",
        64 => "namingViolation",
        65 => "objectClassViolation",
        66 => "notAllowedOnNonLeaf",
        67 => "notAllowedOnRDN",
        68 => "entryAlreadyExists",
        69 => "objectClassModsProhibited",
        71 => "affectsMultipleDSAs",
        80 => "other",
        88 => "abandoned",
        122 => "assertionFailed",
        _ => "unknown",
    }
}

/// The most characters of a directory-supplied field name shown in a note.
const SHOWN_TEXT: usize = 128;

/// The directory's text `t` as a note shows it: its first [`SHOWN_TEXT`] characters (then `...`),
/// escaped (`\n`, `\u{1b}`, ...) so no newline or control character reaches a log line raw.
pub(crate) fn shown(t: &str) -> Shown<'_> {
    Shown(t)
}

/// The text [`shown`] answers, written as it is displayed: no `String` is built first.
pub(crate) struct Shown<'a>(&'a str);

impl std::fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::fmt::Write as _;
        let mut chars = self.0.chars();
        for c in chars.by_ref().take(SHOWN_TEXT) {
            for e in c.escape_debug() {
                f.write_char(e)?;
            }
        }
        if chars.next().is_some() {
            f.write_str("...")?;
        }
        Ok(())
    }
}

impl std::fmt::Display for LdapResult {
    /// An operation failure as reported to the host: its code and the static name for that code.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "LDAP operation result: rc={} ({})",
            self.rc,
            rc_name(self.rc)
        )
    }
}

/// What one reply message carries.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(Clone))]
pub enum Reply {
    /// A BindResponse.
    Bind(LdapResult),
    /// A SearchResultEntry.
    Entry(Entry),
    /// A SearchResultReference (a referral the module does not follow).
    Reference,
    /// A SearchResultDone.
    Done(LdapResult),
    /// An ExtendedResponse with its result and whether its optional fields are valid for StartTLS.
    Extended {
        result: LdapResult,
        valid_start_tls_shape: bool,
    },
    /// Any other protocol op.
    Other,
}

/// One reply message: its message id and what it carries.
#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(test, derive(Clone))]
pub struct Message {
    /// The messageID (0 = an unsolicited notification).
    pub id: i32,
    /// The protocol op.
    pub reply: Reply,
}

/// The length of `bytes` read as text with each invalid UTF-8 sequence replaced by U+FFFD, as
/// `String::from_utf8_lossy` reads it: what the text costs the decode budget.
fn lossy_len(bytes: &[u8]) -> usize {
    let mut remaining = bytes;
    let mut len = 0;
    loop {
        match std::str::from_utf8(remaining) {
            Ok(valid) => {
                len += valid.len();
                break;
            }
            Err(error) => {
                len += error.valid_up_to() + '\u{fffd}'.len_utf8();
                match error.error_len() {
                    Some(n) => remaining = &remaining[error.valid_up_to() + n..],
                    None => break,
                }
            }
        }
    }
    len
}

impl LdapResult {
    /// The result's matched DN and diagnostic, each charged to `budget` and kept in its own field: text that is
    /// UTF-8 already is copied once, at its exact size; repaired text is the one String the repair made.
    fn keep_texts(
        &mut self,
        matched: &[u8],
        diag: &[u8],
        budget: &mut usize,
    ) -> Result<(), BerError> {
        charge(budget, lossy_len(matched))?;
        self.matched = match String::from_utf8_lossy(matched) {
            Cow::Borrowed(valid) => {
                #[cfg(test)]
                crate::counts::copied(valid);
                String::from(valid)
            }
            Cow::Owned(repaired) => repaired,
        };
        charge(budget, lossy_len(diag))?;
        self.text = match String::from_utf8_lossy(diag) {
            Cow::Borrowed(valid) => {
                #[cfg(test)]
                crate::counts::copied(valid);
                String::from(valid)
            }
            Cow::Owned(repaired) => repaired,
        };
        Ok(())
    }
}

/// An LDAPResult's three leading components and the remaining optional fields.
fn ldap_result<'a>(
    content: &'a [u8],
    budget: &mut usize,
) -> Result<(LdapResult, &'a [u8]), BerError> {
    let (code, rest) = ber::expect(content, ber::ENUMERATED, "a result without its code")?;
    let rc = u32::try_from(ber::int_value(code)?)
        .map_err(|_| BerError::Malformed("a result code out of range"))?;
    let (matched, rest) = ber::expect(rest, ber::OCTET_STRING, "a result without its matched DN")?;
    let (diag, rest) = ber::expect(rest, ber::OCTET_STRING, "a result without its diagnostic")?;
    let mut result = LdapResult {
        rc,
        matched: String::new(),
        text: String::new(),
    };
    result.keep_texts(matched, diag, budget)?;
    Ok((result, rest))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StartTlsShape {
    Unnamed,
    Named,
    Invalid,
}

impl StartTlsShape {
    fn observe(self, field: Tlv<'_>) -> Self {
        match field.tag & !CONSTRUCTED_BIT {
            RESPONSE_NAME
                if self == Self::Unnamed
                    && field.tag == RESPONSE_NAME
                    && field.content == START_TLS_OID.as_bytes() =>
            {
                Self::Named
            }
            RESPONSE_NAME | RESPONSE_VALUE => Self::Invalid,
            _ => self,
        }
    }
}

fn extended_response(content: &[u8], budget: &mut usize) -> Result<Reply, BerError> {
    let (result, mut rest) = ldap_result(content, budget)?;
    let mut shape = StartTlsShape::Unnamed;
    while !rest.is_empty() {
        let (field, remaining) = ber::read(rest)?;
        shape = shape.observe(field);
        rest = remaining;
    }
    Ok(Reply::Extended {
        result,
        valid_start_tls_shape: shape != StartTlsShape::Invalid,
    })
}

/// Check the referral's URI list without retaining it. RFC 4511 §4.5.3 allows URI schemes
/// other than LDAP, and this client ignores every continuation reference.
fn search_reference(mut content: &[u8]) -> Result<Reply, BerError> {
    if content.is_empty() {
        return Err(BerError::Malformed("a search reference without URIs"));
    }
    while !content.is_empty() {
        let (uri, rest) = ber::expect(
            content,
            ber::OCTET_STRING,
            "a search reference URI that is not an OCTET STRING",
        )?;
        if uri.is_empty() || std::str::from_utf8(uri).is_err() {
            return Err(BerError::Malformed(
                "an empty or non-UTF-8 search reference URI",
            ));
        }
        content = rest;
    }
    Ok(Reply::Reference)
}

/// An entry, decoded within `budget` ([`DECODE_BUDGET`]): every string it keeps is charged as it
/// is made, and an attribute keeps at most [`MAX_VALUES_KEPT`] values, so what a hostile reply
/// costs is bounded WHILE it decodes. `warned` counts the operation's value warn lines
/// ([`MAX_VALUE_WARNS`]). Only the attributes `wanted` names are kept: the others are read,
/// charged, counted and warned of the same, but none of their text is copied.
fn entry(
    content: &[u8],
    budget: &mut usize,
    warned: &mut u32,
    notes: &mut Notes,
    retain: bool,
    wanted: &dyn Fn(&str) -> bool,
) -> Result<Entry, BerError> {
    let (dn, rest) = ber::expect(content, ber::OCTET_STRING, "an entry without its DN")?;
    charge(budget, dn.len())?;
    let dn = std::str::from_utf8(dn)
        .map_err(|_| BerError::Malformed("an entry DN that is not UTF-8"))?;
    let (mut list, _) = ber::expect(rest, ber::SEQUENCE, "an entry without its attributes")?;
    let mut found = Entry::default();
    if retain {
        found.keep_dn(dn);
    }
    while !list.is_empty() {
        let (Tlv { tag, content }, next) = ber::read(list)?;
        list = next;
        if tag != ber::SEQUENCE {
            return Err(BerError::Malformed("an attribute that is not a SEQUENCE"));
        }
        let (name, rest) =
            ber::expect(content, ber::OCTET_STRING, "an attribute without its type")?;
        charge(budget, name.len())?;
        let name = std::str::from_utf8(name)
            .map_err(|_| BerError::Malformed("an attribute type that is not UTF-8"))?;
        let (vals, _) = ber::expect(rest, ber::SET, "an attribute without its values")?;
        found.read_attribute(name, vals, budget, warned, notes, retain && wanted(name))?;
    }
    Ok(found)
}

impl Entry {
    /// The entry's DN, copied once at its exact size into the entry that keeps it.
    fn keep_dn(&mut self, dn: &str) {
        #[cfg(test)]
        crate::counts::copied(dn);
        self.dn = String::from(dn);
    }

    /// One attribute of the entry: its values (`vals`, a SET) read within `budget`, kept only when
    /// `keep_attr` is true, each copied once at its exact size into the entry's own list.
    fn read_attribute(
        &mut self,
        name: &str,
        mut vals: &[u8],
        budget: &mut usize,
        warned: &mut u32,
        notes: &mut Notes,
        keep_attr: bool,
    ) -> Result<(), BerError> {
        // The name is copied once, for the map's own key (only when it is new and wanted); the
        // warn lines below read the borrowed one. The key is kept even when every value is then
        // dropped: the attribute was on the entry, and the subject reads presence from the key.
        // An attribute the operation does not want is never a key, so it has no values here.
        if keep_attr && !self.attrs.contains_key(name) {
            #[cfg(test)]
            crate::counts::copied(name);
            self.attrs.insert(String::from(name), Vec::new());
        }
        // A binary attribute (`objectGUID`) is never read as text, even when its bytes happen to be UTF-8:
        // each value is kept as the lowercase hex of its bytes.
        let binary = crate::is_binary_attribute(name);
        let mut values = self.attrs.get_mut(name);
        let mut held = values.as_ref().map_or(0, |v| v.len());
        if let Some(values) = values.as_mut() {
            let room = MAX_VALUES_KEPT.saturating_sub(held);
            let retained = count_retained_values(vals, room, *budget, binary);
            if values.capacity() == 0 {
                values.reserve_exact(retained);
            } else {
                // Repeated attribute descriptions grow the same vector amortized.
                values.reserve(retained);
            }
        }
        let mut dropped = 0_usize;
        let mut skipped = 0_usize;
        while !vals.is_empty() {
            let (v, next) = ber::read(vals)?;
            vals = next;
            if v.tag != ber::OCTET_STRING {
                return Err(BerError::Malformed("a value that is not an OCTET STRING"));
            }
            if binary {
                if held < MAX_VALUES_KEPT {
                    charge(budget, v.content.len().saturating_mul(2))?;
                    if let Some(values) = values.as_mut() {
                        values.push(busbar_plugin_sdk::codec::hex_lower(v.content));
                    }
                    held += 1;
                } else {
                    skipped += 1;
                }
                continue;
            }
            match std::str::from_utf8(v.content) {
                Ok(s) if held < MAX_VALUES_KEPT => {
                    charge(budget, s.len())?;
                    if let Some(values) = values.as_mut() {
                        #[cfg(test)]
                        crate::counts::copied(s);
                        values.push(String::from(s));
                    }
                    held += 1;
                }
                // Past the cap a value is only counted (warned once per attribute below, at most
                // MAX_VALUE_WARNS lines per operation); the
                // module still sees `MAX_VALUES_KEPT` and applies its own cap.
                Ok(_) => skipped += 1,
                Err(_) => dropped += 1,
            }
        }
        if dropped > 0 && keep_attr {
            if let Some(count) = self.dropped.get_mut(name) {
                *count = count.saturating_add(dropped);
            } else {
                // The name's second copy (beside the `attrs` key) is charged as well.
                charge(budget, name.len())?;
                #[cfg(test)]
                crate::counts::copied(name);
                self.dropped.insert(String::from(name), dropped);
            }
        }
        if dropped > 0 && may_warn(warned) {
            notes.warn(
                "not-utf8-values",
                format_args!(
                    "attribute {}: {dropped} values that are not UTF-8 were dropped (kept {held})",
                    shown(name)
                ),
            );
        }
        if skipped > 0 && may_warn(warned) {
            notes.warn(
                "over-cap",
                format_args!(
                    "attribute {}: {skipped} values past the per-attribute cap were skipped (kept {held})",
                    shown(name)
                ),
            );
        }
        Ok(())
    }
}

/// Count values that fit the remaining attribute slots and decoding budget.
/// The decoding walk reports errors and warnings using the operation's actual budget.
fn count_retained_values(
    mut content: &[u8],
    room: usize,
    mut budget: usize,
    binary: bool,
) -> usize {
    let mut retained = 0;
    while retained < room && !content.is_empty() {
        let Ok((value, rest)) = ber::expect(
            content,
            ber::OCTET_STRING,
            "a value that is not an OCTET STRING",
        ) else {
            break;
        };
        content = rest;
        let charged = if binary {
            value.len().saturating_mul(2)
        } else {
            let Ok(value) = std::str::from_utf8(value) else {
                continue;
            };
            value.len()
        };
        if charge(&mut budget, charged).is_err() {
            break;
        }
        retained += 1;
    }
    retained
}

/// Decode one whole message (exactly the bytes [`ber::measure`] measured), charging what it decodes
/// to `budget`: what remains of one operation's [`DECODE_BUDGET`]. `warned` is how many value warn
/// lines the operation has logged so far ([`MAX_VALUE_WARNS`]); an entry keeps only the attributes
/// `wanted` names when `retain` is true, or validates without allocating entry storage when `retain`
/// is false.
///
/// # Errors
/// [`BerError::Malformed`] for anything that is not an LDAPMessage, [`BerError::Overrun`] for a
/// nested length past its parent, [`BerError::OverBudget`] once the budget is spent.
#[cfg(test)]
pub fn decode_filtered(
    bytes: &[u8],
    budget: &mut usize,
    warned: &mut u32,
    notes: &mut Notes,
    wanted: &dyn Fn(&str) -> bool,
) -> Result<Message, BerError> {
    decode_filtered_with_retain(bytes, budget, warned, notes, true, wanted)
}

/// Decode one whole message (exactly the bytes [`ber::measure`] measured), charging what it decodes
/// to `budget`: what remains of one operation's [`DECODE_BUDGET`]. `warned` is how many value warn
/// lines the operation has logged so far ([`MAX_VALUE_WARNS`]); an entry keeps only the attributes
/// `wanted` names when `retain` is true, or validates excess search entries without allocating
/// retained entry storage when `retain` is false.
///
/// # Errors
/// [`BerError::Malformed`] for anything that is not an LDAPMessage, [`BerError::Overrun`] for a
/// nested length past its parent, [`BerError::OverBudget`] once the budget is spent.
pub fn decode_filtered_with_retain(
    bytes: &[u8],
    budget: &mut usize,
    warned: &mut u32,
    notes: &mut Notes,
    retain: bool,
    wanted: &dyn Fn(&str) -> bool,
) -> Result<Message, BerError> {
    let (content, rest) = ber::expect(bytes, ber::SEQUENCE, "a message that is not a SEQUENCE")?;
    if !rest.is_empty() {
        return Err(BerError::Malformed("bytes after the message"));
    }
    // LDAP sequences are extensible: ignore unknown well-formed optional fields, but never
    // ignore an incomplete BER tail, including inside controls, results and attributes.
    ber::validate_elements(content)?;
    let (id, rest) = ber::expect(content, ber::INTEGER, "a message without its id")?;
    let id = i32::try_from(ber::int_value(id)?)
        .map_err(|_| BerError::Malformed("a message id out of range"))?;
    if id < 0 {
        return Err(BerError::Malformed("a negative message id"));
    }

    let (op, _) = ber::read(rest)?;
    let reply = match op.tag {
        BIND_RESPONSE => Reply::Bind(ldap_result(op.content, budget)?.0),
        SEARCH_RESULT_ENTRY => {
            Reply::Entry(entry(op.content, budget, warned, notes, retain, wanted)?)
        }
        SEARCH_RESULT_REFERENCE => search_reference(op.content)?,
        SEARCH_RESULT_DONE => Reply::Done(ldap_result(op.content, budget)?.0),
        EXTENDED_RESPONSE => extended_response(op.content, budget)?,
        _ => Reply::Other,
    };
    Ok(Message { id, reply })
}

/// [`decode_filtered`] keeping every attribute.
///
/// # Errors
/// As [`decode_filtered`].
#[cfg(test)]
pub fn decode_within(
    bytes: &[u8],
    budget: &mut usize,
    warned: &mut u32,
    notes: &mut Notes,
) -> Result<Message, BerError> {
    decode_filtered(bytes, budget, warned, notes, &|_| true)
}

#[cfg(test)]
#[path = "tests/codec_tests.rs"]
mod tests;
