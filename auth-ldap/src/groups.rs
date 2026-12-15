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

/// [`crate::Identity::map_roles`] appending to `out` (the tests' form).
#[cfg(test)]
pub(crate) fn roles_of<'a>(
    group_dns: impl Iterator<Item = &'a str>,
    mode: RoleFrom,
    out: &mut Vec<String>,
    notes: &mut crate::notes::Notes,
) {
    let mut identity = crate::Identity {
        subject: String::new(),
        roles: std::mem::take(out),
    };
    identity.map_roles(group_dns, mode, notes);
    *out = identity.roles;
}

impl crate::Identity {
    /// Map the raw group-membership DN values off the directory to role strings, honoring [`RoleFrom`],
    /// de-duplicated and order-preserving, appended to the identity's roles. The module hands it the values
    /// borrowed from the directory's entry, so a group DN is never copied before it becomes its role. A CN is
    /// unescaped into the login's one buffer ([`crate::notes::Notes::cn_buffer`], cleared per value) and
    /// copied once, at its exact size, into the roles that keep it: a role is one allocation with no spare
    /// room, and no other.
    pub(crate) fn map_roles<'a>(
        &mut self,
        group_dns: impl Iterator<Item = &'a str>,
        mode: RoleFrom,
        notes: &mut crate::notes::Notes,
    ) {
        let mut omitted = 0_usize;
        for dn in group_dns.take(MAX_ROLES) {
            match mode {
                RoleFrom::Cn => {
                    let scratch = notes.cn_buffer();
                    if first_cn_into(dn, scratch) && !scratch.is_empty() {
                        #[cfg(test)]
                        crate::counts::copied(scratch);
                        self.roles.push(String::from(scratch.as_str()));
                        continue;
                    }
                    // A memberOf value with no usable CN (no CN RDN, or an empty one) falls back
                    // to the whole trimmed value so membership is never silently dropped.
                    let whole = dn.trim();
                    if whole.is_empty() {
                        omitted += 1;
                    } else {
                        #[cfg(test)]
                        crate::counts::copied(whole);
                        self.roles.push(String::from(whole));
                    }
                }
                RoleFrom::Dn => {
                    let whole = dn.trim();
                    if whole.is_empty() {
                        omitted += 1;
                    } else {
                        self.push_folded(whole);
                    }
                }
            }
        }
        dedup_keeping_first(&mut self.roles);
        if omitted > 0 {
            notes.warn(
                "empty-group-role",
                format_args!("{omitted} group values map to an empty role and were omitted"),
            );
        }
    }

    /// `s` folded to lower case exactly as `str::to_lowercase` folds it (Unicode rules, final sigma included),
    /// appended to the roles as its one copy: an ASCII value is lowered in place, any other char by char as
    /// `str::to_lowercase` lowers it, but for a capital sigma, whose final form reads the letters around it
    /// ([`crate::cold::sigma_folded`]).
    pub(crate) fn push_folded(&mut self, s: &str) {
        if s.is_ascii() {
            #[cfg(test)]
            crate::counts::copied(s);
            self.roles.push(String::from(s));
            if let Some(role) = self.roles.last_mut() {
                role.make_ascii_lowercase();
            }
        } else if s.contains('Σ') {
            self.roles.push(crate::cold::sigma_folded(s));
        } else {
            self.roles.push(String::with_capacity(s.len()));
            if let Some(role) = self.roles.last_mut() {
                for c in s.chars() {
                    role.extend(c.to_lowercase());
                }
            }
        }
    }
}

/// Drop every role that repeats an earlier one, keeping the first of each in order. The set
/// borrows the roles (no copy of any string) and marks the repeats in a fixed bitmap; the firsts
/// then move down over the repeats in one pass, and the repeats are cut off the end.
fn dedup_keeping_first(roles: &mut Vec<String>) {
    if roles.len() < 2 {
        return;
    }
    let mut repeats = [0_u64; MAX_ROLES.div_ceil(64)];
    let mut any = false;
    {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        for (at, role) in roles.iter().enumerate().take(MAX_ROLES) {
            if !seen.insert(role.as_str()) {
                repeats[at / 64] |= 1 << (at % 64);
                any = true;
            }
        }
    }
    if !any {
        return;
    }
    let mut kept = 0;
    for at in 0..roles.len().min(MAX_ROLES) {
        if repeats[at / 64] >> (at % 64) & 1 == 0 {
            roles.swap(kept, at);
            kept += 1;
        }
    }
    roles.truncate(kept);
}

/// Extract the value of the `CN=` attribute from the leaf (first valid) RDN of a DN, unescaping
/// its RFC 4514 escapes (every `\c` single-character escape and `\XX` hex pair). Case-insensitive
/// on the `CN` attribute name (LDAP is). A multi-valued RDN (`CN=a+UID=b`) is split at its
/// unescaped `+`, and a leading malformed RDN with no `=` is skipped, while a valid non-CN leaf
/// RDN (such as `OU=Team,CN=Admins,DC=example`) stops the search so ancestor CNs are never
/// mistaken for the group's own name. `false` if there is no leaf CN component, or if its hex
/// escapes do not decode as UTF-8 (the caller then uses the whole value); the value is written
/// into `out`, cleared first.
pub(crate) fn first_cn_into(dn: &str, out: &mut String) -> bool {
    out.clear();
    for rdn in split_unescaped(dn, b',') {
        let mut saw_ava = false;
        for ava in split_unescaped(rdn, b'+') {
            let Some((attr, val)) = ava.split_once('=') else {
                continue;
            };
            saw_ava = true;
            if attr.trim().eq_ignore_ascii_case("cn") {
                return unescape_rdn_value(trim_unescaped(val), out);
            }
        }
        if saw_ava {
            return false;
        }
    }
    false
}

/// [`first_cn_into`] into a String of its own (the tests' form).
#[cfg(test)]
pub(crate) fn first_cn(dn: &str) -> Option<String> {
    let mut out = String::new();
    first_cn_into(dn, &mut out).then_some(out)
}

/// Trim unescaped ASCII spaces from the ends of `v`. A trailing space after an odd run of
/// backslashes is part of the value.
fn trim_unescaped(v: &str) -> &str {
    let mut v = v.trim_start_matches(' ');
    while let Some(head) = v.strip_suffix(' ') {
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
    // No escape at all (the common case): every character is copied as it is.
    if !v.contains('\\') {
        out.push_str(v);
        return true;
    }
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

    const FORBIDDEN: &[char] = &[',', '+', '"', '\\', '<', '>', ';', '='];
    if username
        .chars()
        .any(|c| FORBIDDEN.contains(&c) || c.is_control())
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
    for c in value.chars() {
        match c {
            '*' => out.push_str("\\2a"),
            '(' => out.push_str("\\28"),
            ')' => out.push_str("\\29"),
            '\\' => out.push_str("\\5c"),
            '\0' => out.push_str("\\00"),
            _ => out.push(c),
        }
    }
}
