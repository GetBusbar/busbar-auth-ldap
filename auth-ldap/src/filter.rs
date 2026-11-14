// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The search filter: an RFC 4515 string filter to its RFC 4511 BER `Filter`, as a pure function.
//! The grammar follows RFC 4515:
//!
//! * a filter is `(` and, or, not or an item `)`;
//! * an item is equality / presence / substrings (`attr=...`), `>=` `<=` `~=`, or an extensible
//!   match (`attr[:dn][:rule]:=v` or `[:dn]:rule:=v`);
//! * an attribute is a numeric OID (no superfluous leading zeroes) or a name starting with a
//!   letter, then `;option`s; a value takes `\XX` escapes and never a raw NUL, `(`, `)` or `*`
//!   (outside a substrings pattern).

use std::borrow::Cow;

use crate::ber;

/// Filter CHOICE tags (RFC 4511 §4.5.1).
const AND: u8 = 0xa0;
const OR: u8 = 0xa1;
const NOT: u8 = 0xa2;
const EQUALITY: u8 = 0xa3;
const SUBSTRINGS: u8 = 0xa4;
const GREATER_OR_EQUAL: u8 = 0xa5;
const LESS_OR_EQUAL: u8 = 0xa6;
const PRESENT: u8 = 0x87;
const APPROX: u8 = 0xa8;
const EXTENSIBLE: u8 = 0xa9;

/// SubstringFilter's CHOICE tags (RFC 4511 §4.5.1.7.2).
const SUB_INITIAL: u8 = 0x80;
const SUB_ANY: u8 = 0x81;
const SUB_FINAL: u8 = 0x82;

/// MatchingRuleAssertion's tags (RFC 4511 §4.5.1.7.7).
const MRA_RULE: u8 = 0x81;
const MRA_TYPE: u8 = 0x82;
const MRA_VALUE: u8 = 0x83;
const MRA_DN_ATTRIBUTES: u8 = 0x84;

/// The words answered for a filter that does not parse.
pub const PARSE_ERROR: &str = "filter parse error";

/// The deepest a filter may nest (`(a=b)` is one level, `(!(a=b))` two): the parser recurses once
/// per level, so an unbounded depth could overflow the stack (an abort, not a panic). No real
/// search filter comes near it.
pub const MAX_DEPTH: usize = 32;

/// Append `filter` as BER to `out` (a buffer the caller reuses), or answer [`PARSE_ERROR`] with
/// `out` as it was.
///
/// # Errors
/// The filter does not parse.
pub fn encode_into(text: &str, out: &mut Vec<u8>) -> Result<(), &'static str> {
    let at = out.len();
    if let Some([]) = filter(text.as_bytes(), 1, out) {
        Ok(())
    } else {
        out.truncate(at);
        Err(PARSE_ERROR)
    }
}

/// `filter` as its own BER bytes (what a test compares against).
///
/// # Errors
/// The filter does not parse.
#[cfg(test)]
pub fn encode(filter: &str) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    encode_into(filter, &mut out)?;
    Ok(out)
}

/// What a parser answers: the input after what it read, its BER appended to the output.
type Parsed<'a> = Option<&'a [u8]>;

/// Run `parse`; when it declines, take back whatever it appended to `out`.
fn attempt<'a>(out: &mut Vec<u8>, parse: impl FnOnce(&mut Vec<u8>) -> Parsed<'a>) -> Parsed<'a> {
    let at = out.len();
    let read = parse(out);
    if read.is_none() {
        out.truncate(at);
    }
    read
}

/// A parenthesised filter at nesting level `depth` (1 = outermost).
fn filter<'a>(i: &'a [u8], depth: usize, out: &mut Vec<u8>) -> Parsed<'a> {
    if depth > MAX_DEPTH {
        return None;
    }
    attempt(out, |out| {
        let i = i.strip_prefix(b"(")?;
        let i = filtercomp(i, depth, out)?;
        i.strip_prefix(b")")
    })
}

fn filtercomp<'a>(i: &'a [u8], depth: usize, out: &mut Vec<u8>) -> Parsed<'a> {
    attempt(out, |out| and_or(i, b'&', AND, depth, out))
        .or_else(|| attempt(out, |out| and_or(i, b'|', OR, depth, out)))
        .or_else(|| attempt(out, |out| not(i, depth, out)))
        .or_else(|| attempt(out, |out| item(i, out)))
}

/// An AND or OR of ONE OR MORE filters (RFC 4515 §3, `filterlist = 1*filter`): the empty `(&)` and
/// `(|)` (RFC 4526's absolute true and false) are refused, never sent as a filter that matches
/// everything or nothing.
fn and_or<'a>(i: &'a [u8], op: u8, tag: u8, depth: usize, out: &mut Vec<u8>) -> Parsed<'a> {
    let mut i = i.strip_prefix(&[op])?;
    ber::nest(out, tag, |out| {
        let before = out.len();
        while let Some(rest) = filter(i, depth + 1, out) {
            i = rest;
        }
        (out.len() > before).then_some(())
    })?;
    Some(i)
}

fn not<'a>(i: &'a [u8], depth: usize, out: &mut Vec<u8>) -> Parsed<'a> {
    let i = i.strip_prefix(b"!")?;
    ber::nest(out, NOT, |out| filter(i, depth + 1, out))
}

fn item<'a>(i: &'a [u8], out: &mut Vec<u8>) -> Parsed<'a> {
    attempt(out, |out| eq(i, out))
        .or_else(|| attempt(out, |out| non_eq(i, out)))
        .or_else(|| attempt(out, |out| extensible(i, out)))
}

/// Append an AttributeValueAssertion: two OCTET STRINGs (`attr` and the unescaped `value`) inside
/// `tag`.
fn assertion(tag: u8, attr: &[u8], value: &[u8], out: &mut Vec<u8>) -> Option<()> {
    ber::nest(out, tag, |out| {
        ber::tlv(out, ber::OCTET_STRING, attr);
        ber::nest(out, ber::OCTET_STRING, |out| unescape_into(value, out))
    })
}

fn non_eq<'a>(i: &'a [u8], out: &mut Vec<u8>) -> Parsed<'a> {
    let (attr, i) = attributedescription(i)?;
    let (tag, i) = [
        (&b">="[..], GREATER_OR_EQUAL),
        (&b"<="[..], LESS_OR_EQUAL),
        (&b"~="[..], APPROX),
    ]
    .into_iter()
    .find_map(|(op, tag)| i.strip_prefix(op).map(|r| (tag, r)))?;
    let (value, i) = value_span(i, false);
    assertion(tag, attr, value, out)?;
    Some(i)
}

fn eq<'a>(i: &'a [u8], out: &mut Vec<u8>) -> Parsed<'a> {
    let (attr, i) = attributedescription(i)?;
    let i = i.strip_prefix(b"=")?;
    // The whole pattern `initial *any... *final`, split at its `*`s without copying anything.
    let (raw, i) = value_span(i, true);
    let stars = raw.iter().filter(|c| **c == b'*').count();
    let mut parts = raw.split(|c| *c == b'*');
    let initial = parts.next().unwrap_or_default();
    // An empty part is only the last one (`a=x*`): `a=x**y` is no filter.
    if parts
        .clone()
        .enumerate()
        .any(|(k, p)| p.is_empty() && k + 1 != stars)
    {
        return None;
    }
    if stars == 0 {
        assertion(EQUALITY, attr, initial, out)?;
    } else if raw.len() == 1 {
        // `attr=*`: presence.
        ber::tlv(out, PRESENT, attr);
    } else {
        ber::nest(out, SUBSTRINGS, |out| {
            ber::tlv(out, ber::OCTET_STRING, attr);
            ber::nest(out, ber::SEQUENCE, |out| {
                if !initial.is_empty() {
                    ber::nest(out, SUB_INITIAL, |out| unescape_into(initial, out))?;
                }
                for (k, part) in parts.enumerate() {
                    if part.is_empty() {
                        break;
                    }
                    let tag = if k + 1 != stars { SUB_ANY } else { SUB_FINAL };
                    ber::nest(out, tag, |out| unescape_into(part, out))?;
                }
                Some(())
            })
        })?;
    }
    Some(i)
}

fn extensible<'a>(i: &'a [u8], out: &mut Vec<u8>) -> Parsed<'a> {
    attempt(out, |out| attr_dn_mrule(i, out)).or_else(|| attempt(out, |out| dn_mrule(i, out)))
}

/// The `:dn` dnAttributes marker (`dnattrs = COLON "dn"`, an ABNF string, so any case: RFC 5234
/// §2.3) when a `:` follows it: whether it is there, and what follows it (that `:` included).
fn dnattrs(i: &[u8]) -> (bool, &[u8]) {
    match i {
        [b':', d, n, b':', ..] if [*d, *n].eq_ignore_ascii_case(b"dn") => (true, &i[3..]),
        _ => (false, i),
    }
}

fn attr_dn_mrule<'a>(i: &'a [u8], out: &mut Vec<u8>) -> Parsed<'a> {
    let (attr, i) = attributedescription(i)?;
    let (dn, i) = dnattrs(i);
    let (mrule, i) = match i.strip_prefix(b":").and_then(attributetype) {
        Some((m, r)) => (Some(m), r),
        None => (None, i),
    };
    let i = i.strip_prefix(b":=")?;
    let (value, i) = value_span(i, false);
    extensible_tag(mrule, Some(attr), value, dn, out)?;
    Some(i)
}

fn dn_mrule<'a>(i: &'a [u8], out: &mut Vec<u8>) -> Parsed<'a> {
    let (dn, i) = dnattrs(i);
    let (mrule, i) = attributetype(i.strip_prefix(b":")?)?;
    let i = i.strip_prefix(b":=")?;
    let (value, i) = value_span(i, false);
    extensible_tag(Some(mrule), None, value, dn, out)?;
    Some(i)
}

fn extensible_tag(
    mrule: Option<&[u8]>,
    attr: Option<&[u8]>,
    value: &[u8],
    dn: bool,
    out: &mut Vec<u8>,
) -> Option<()> {
    ber::nest(out, EXTENSIBLE, |out| {
        if let Some(m) = mrule {
            ber::tlv(out, MRA_RULE, m);
        }
        if let Some(a) = attr {
            ber::tlv(out, MRA_TYPE, a);
        }
        ber::nest(out, MRA_VALUE, |out| unescape_into(value, out))?;
        if dn {
            ber::boolean(out, MRA_DN_ATTRIBUTES, true);
        }
        Some(())
    })
}

fn is_value_char(c: u8) -> bool {
    c != 0 && c != b'(' && c != b')' && c != b'*'
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// The assertion value at the head of `i`, still escaped, and what follows it: value characters
/// (and, in a substrings `pattern`, the `*`s between its parts).
fn value_span(i: &[u8], pattern: bool) -> (&[u8], &[u8]) {
    let end = i
        .iter()
        .position(|c| !(is_value_char(*c) || (pattern && *c == b'*')))
        .unwrap_or(i.len());
    i.split_at(end)
}

/// Append an assertion value with its `\XX` escapes decoded; `None` on a broken escape.
fn unescape_into(raw: &[u8], out: &mut Vec<u8>) -> Option<()> {
    let mut k = 0;
    while k < raw.len() {
        if raw[k] == b'\\' {
            let hi = raw.get(k + 1).copied().and_then(hex)?;
            let lo = raw.get(k + 2).copied().and_then(hex)?;
            out.push((hi << 4) | lo);
            k += 3;
        } else {
            out.push(raw[k]);
            k += 1;
        }
    }
    Some(())
}

fn is_alnum_hyphen(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-'
}

/// An attribute type then its `;option`s: the bytes it spans.
fn attributedescription(i: &[u8]) -> Option<(&[u8], &[u8])> {
    let (_, mut rest) = attributetype(i)?;
    while let Some(r) = rest.strip_prefix(b";") {
        let n = r.iter().take_while(|c| is_alnum_hyphen(**c)).count();
        if n == 0 {
            break;
        }
        rest = &r[n..];
    }
    let used = i.len() - rest.len();
    Some((&i[..used], rest))
}

fn attributetype(i: &[u8]) -> Option<(&[u8], &[u8])> {
    numericoid(i).or_else(|| descr(i))
}

/// A number: digits, `0` alone or no leading zero.
fn number(i: &[u8]) -> Option<usize> {
    let n = i.iter().take_while(|c| c.is_ascii_digit()).count();
    (n == 1 || (n > 1 && i[0] != b'0')).then_some(n)
}

fn numericoid(i: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut used = number(i)?;
    let first = used;
    while i.get(used) == Some(&b'.') {
        match number(&i[used + 1..]) {
            Some(n) => used += 1 + n,
            None => break,
        }
    }
    (used > first).then(|| i.split_at(used))
}

fn descr(i: &[u8]) -> Option<(&[u8], &[u8])> {
    if !i.first()?.is_ascii_alphabetic() {
        return None;
    }
    let used = 1 + i[1..].iter().take_while(|c| is_alnum_hyphen(**c)).count();
    Some(i.split_at(used))
}

#[cfg(test)]
#[path = "tests/filter_tests.rs"]
mod tests;
