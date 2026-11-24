// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Pure helpers for the LDAP module: turning group DNs into role strings, and defending the two
//! places a username crosses into an LDAP wire syntax (a DN template, a search filter). These carry
//! no I/O, so they are fully unit-tested (the bind itself is tested over a scripted stream in
//! `tests/conversation_tests.rs`, and live in the plugin's e2e).
//!
//! ## Group DN → role normalization
//!
//! LDAP/AD groups are DNs: `CN=engineers,OU=Groups,DC=corp,DC=example`. An identity's `roles`
//! (its ID_GROUP records) is a `Vec<String>` and `auth.role_bindings.<provider>` keys policy on those
//! strings — so a DN "works" as a role verbatim. But it is a HOSTILE binding key: it has commas and
//! `=` (awkward YAML keys), it is case-insensitive in LDAP but case-SENSITIVE as a `role_bindings`
//! map key, and its OU path is deployment-specific. The engine offers no DN normalization, so the
//! module must decide the shape. [`RoleFrom`] lets the operator pick CN-only (the sane default) vs
//! full DN. The normalization decision sits with the plugin because the ABI has nowhere else to put
//! it; an engine-side DN-normalizing role mapper would be an additive improvement.

use std::collections::BTreeSet;

use crate::RoleFrom;

/// [`roles_of`] over owned values, into lists of its own (the tests' form).
#[cfg(test)]
pub fn roles_from_group_dns(group_dns: &[String], mode: RoleFrom) -> Vec<String> {
    let mut out = Vec::new();
    roles_of(
        group_dns.iter().map(String::as_str),
        mode,
        &mut out,
        &mut crate::notes::Notes::default(),
    );
    out
}

/// The most roles one call maps: one past the group cap, so the module still sees a truncation.
const MAX_ROLES: usize = crate::MAX_GROUP_VALUES + 1;

/// Map the raw group-membership DN values off the directory to role strings,
/// honoring [`RoleFrom`], de-duplicated and order-preserving, appended to the caller's `out` (the
/// list the identity carries). The module hands it the values borrowed from the directory's entry,
/// so a group DN is never copied before it becomes its role. Escaped CNs are decoded into the
/// login's reusable buffer. Each role is copied out once at its exact size.
pub(crate) fn roles_of<'a>(
    group_dns: impl Iterator<Item = &'a str>,
    mode: RoleFrom,
    out: &mut Vec<String>,
    notes: &mut crate::notes::Notes,
) {
    let mut omitted = 0_usize;
    for dn in group_dns.take(MAX_ROLES) {
        let role = match mode {
            RoleFrom::Cn => {
                // A memberOf value with no usable CN falls back to the whole trimmed value.
                let cn = cn_value(dn, notes.cn_buffer()).filter(|value| !value.is_empty());
                crate::owned(cn.unwrap_or_else(|| dn.trim()))
            }
            RoleFrom::Dn => crate::folded(dn.trim()),
        };
        if role.is_empty() {
            omitted += 1;
        } else {
            out.push(role);
        }
    }
    dedup_keeping_first(out);
    if omitted > 0 {
        notes.warn(
            "empty-group-role",
            format_args!("{omitted} group values map to an empty role and were omitted"),
        );
    }
}

/// Drop every role that repeats an earlier one, keeping the first of each in order. The set
/// borrows the roles (no copy of any string) and marks the repeats in a fixed bitmap; the firsts
/// then move down over the repeats in one pass, and the repeats are cut off the end.
fn dedup_keeping_first(roles: &mut Vec<String>) {
    const WORD_BITS: usize = u64::BITS as usize;
    if roles.len() < 2 {
        return;
    }
    let mut repeats = [0_u64; MAX_ROLES.div_ceil(WORD_BITS)];
    let mut any = false;
    {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for (at, role) in roles.iter().enumerate().take(MAX_ROLES) {
            if !seen.insert(role.as_str()) {
                repeats[at / WORD_BITS] |= 1 << (at % WORD_BITS);
                any = true;
            }
        }
    }
    if !any {
        return;
    }
    let mut kept = 0;
    for at in 0..roles.len().min(MAX_ROLES) {
        if repeats[at / WORD_BITS] >> (at % WORD_BITS) & 1 == 0 {
            roles.swap(kept, at);
            kept += 1;
        }
    }
    roles.truncate(kept);
}

/// Extract the value of the first `CN=` attribute of a DN, unescaping its RFC 4514 escapes (every
/// `\c` single-character escape and `\XX` hex pair). Case-insensitive on the `CN` attribute name (LDAP is). A
/// multi-valued RDN (`CN=a+UID=b`) is split at its unescaped `+`, and an RDN with no `=` is
/// skipped. The value borrows from the DN when unescaped and from `scratch` when it needs
/// decoding. An absent CN component or invalid UTF-8 in its escapes yields `None`.
fn cn_value<'a>(dn: &'a str, scratch: &'a mut String) -> Option<&'a str> {
    for rdn in split_unescaped(dn, b',') {
        for ava in split_unescaped(rdn, b'+') {
            let Some((attr, val)) = ava.split_once('=') else {
                continue;
            };
            if attr.trim().eq_ignore_ascii_case("cn") {
                let value = trim_unescaped(val);
                if !value.contains('\\') {
                    return Some(value);
                }
                scratch.clear();
                return unescape_rdn_value(value, scratch).then_some(scratch.as_str());
            }
        }
    }
    None
}

/// [`cn_value`] into a String of its own (the tests' form).
#[cfg(test)]
pub(crate) fn first_cn(dn: &str) -> Option<String> {
    cn_value(dn, &mut String::new()).map(crate::owned)
}

/// Trim `v` of leading whitespace and of trailing whitespace that is not escaped (RFC 4514: a
/// space after an odd run of backslashes is `\ `, part of the value).
fn trim_unescaped(v: &str) -> &str {
    let mut v = v.trim_start();
    while let Some(head) = v.strip_suffix(char::is_whitespace) {
        let backslashes = head.bytes().rev().take_while(|&b| b == b'\\').count();
        if backslashes % 2 == 1 {
            break;
        }
        v = head;
    }
    v
}

/// Split a DN at every unescaped `sep` (`,` between RDNs, `+` between the attribute-value
/// assertions of a multi-valued RDN), keeping each `\x` escape whole for the value unescaper. (A
/// minimal RFC 4514 split — enough for real AD/OpenLDAP memberOf values.) The parts borrow `dn`:
/// a directory value is split without an allocation per part. A trailing empty part is dropped.
fn split_unescaped(dn: &str, sep: u8) -> impl Iterator<Item = &str> {
    let bytes = dn.as_bytes();
    let (mut start, mut at, mut done) = (0, 0, false);
    std::iter::from_fn(move || {
        if done {
            return None;
        }
        while at < bytes.len() {
            match bytes[at] {
                // The escaped byte is never a separator: `sep` is ASCII, and a multi-byte
                // character's later bytes are all non-ASCII.
                b'\\' => at += 2,
                b if b == sep => {
                    let part = &dn[start..at];
                    at += 1;
                    start = at;
                    return Some(part);
                }
                _ => at += 1,
            }
        }
        done = true;
        (start < dn.len()).then(|| &dn[start..])
    })
}

/// Unescape the DN-value escapes that survive [`split_unescaped`], per RFC 4514:
///   - the single-char escape `\c` (e.g. `\,` `\=` `\+` `\\` `\"`) yields the literal char `c`, and
///   - the hex-pair escape `\XX` yields the raw byte `0xXX`.
///
/// Consecutive `\XX` bytes are buffered and decoded together as UTF-8, so a multi-byte character
/// encoded as several hex escapes (e.g. `\C3\A9` → `é`) round-trips correctly.
fn unescape_rdn_value(v: &str, out: &mut String) -> bool {
    let bytes = v.as_bytes();
    // A run of `\XX` bytes decodes as UTF-8 as a whole. A character is at most four bytes and is
    // written the moment it is complete, so the run is only ever held as one incomplete character.
    let mut pending = [0_u8; 4];
    let mut held = 0_usize;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = bytes.get(i + 2).and_then(|b| (*b as char).to_digit(16));
            if let (Some(hi), Some(lo)) = (hi, lo) {
                pending[held] = (hi * 16 + lo) as u8;
                held += 1;
                match std::str::from_utf8(&pending[..held]) {
                    Ok(text) => {
                        out.push_str(text);
                        held = 0;
                    }
                    Err(e) if e.error_len().is_none() && held < pending.len() => {}
                    Err(_) => return false,
                }
                i += 3;
                continue;
            }

            if held != 0 {
                return false;
            }
            if let Some(ch) = v[i + 1..].chars().next() {
                out.push(ch);
                i += 1 + ch.len_utf8();
            } else {
                i += 1;
            }
            continue;
        }

        if held != 0 {
            return false;
        }
        if let Some(ch) = v[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            i += 1;
        }
    }
    held == 0
}

/// Validate a username destined for a BIND-DN TEMPLATE. A DN component cannot safely contain the DN
/// special characters, and a username with them is either a typo or an injection attempt (e.g.
/// `admin,dc=corp,dc=example` trying to rewrite the DN). Reject rather than escape here: a login
/// username legitimately has none of these. Returns the username unchanged on success.
pub fn validate_username(username: &str) -> Result<&str, &'static str> {
    if username.is_empty() {
        return Err("empty username");
    }

    if username
        .chars()
        .any(|c| matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=') || c.is_control())
    {
        return Err("username contains characters not allowed in a bind DN");
    }

    if username.starts_with(' ') || username.ends_with(' ') || username.starts_with('#') {
        return Err(
            "username starts or ends with a space, or starts with `#`, which a bind DN value \
             cannot",
        );
    }
    Ok(username)
}

/// Escape a username for inclusion in an LDAP SEARCH FILTER (RFC4515). Used on the search-then-bind
/// path where the username goes into a filter like `(sAMAccountName={username})`. Unlike the DN path
/// we escape (not reject), because a search value can legitimately be broader — but `*()\NUL` must be
/// neutralized so a username can't inject filter syntax.
pub fn escape_into(out: &mut String, value: &str) {
    let mut start = 0;
    for (at, c) in value.char_indices() {
        let escaped = match c {
            '*' => "\\2a",
            '(' => "\\28",
            ')' => "\\29",
            '\\' => "\\5c",
            '\0' => "\\00",
            _ => continue,
        };
        out.push_str(&value[start..at]);
        out.push_str(escaped);
        start = at + c.len_utf8();
    }
    out.push_str(&value[start..]);
}
