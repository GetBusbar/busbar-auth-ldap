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

use crate::ber::{self, Measure, Sink};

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

/// `filter` as BER, written onto the end of the caller's `out`, or [`PARSE_ERROR`]: the filter is
/// parsed once and each element is written in place (opened, filled, closed), so no element is
/// built apart and copied into its parent. On an error `out` is left as it was.
///
/// # Errors
/// The filter does not parse.
pub fn encode_into(filter: &str, out: &mut Vec<u8>) -> Result<(), &'static str> {
    write(filter, out)
}

/// How many bytes [`encode_into`] writes for `filter`, or [`PARSE_ERROR`]: the same parse, counted
/// instead of written, so a request is sized before a byte of it is written.
///
/// # Errors
/// The filter does not parse.
pub fn encoded_len(filter: &str) -> Result<usize, &'static str> {
    let mut measure = Measure::default();
    write(filter, &mut measure)?;
    Ok(measure.len())
}

/// [`encode_into`] onto any [`Sink`].
fn write(filter: &str, out: &mut (impl Sink + ?Sized)) -> Result<(), &'static str> {
    let mark = out.len();
    match self::filter(filter.as_bytes(), 1, out) {
        Some([]) => Ok(()),
        _ => {
            out.truncate(mark);
            Err(PARSE_ERROR)
        }
    }
}

/// [`encode_into`] into a buffer of its own (the tests' form).
///
/// # Errors
/// The filter does not parse.
#[cfg(test)]
pub fn encode(filter: &str) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    encode_into(filter, &mut out)?;
    Ok(out)
}

/// What a parse step answers: the input left after it. The step writes its element onto the end of
/// the output buffer.
type Parsed<'a> = Option<&'a [u8]>;

/// Run `step`; when it fails, cut whatever it wrote back off `out`.
fn attempt<'a, S: Sink + ?Sized>(
    out: &mut S,
    step: impl FnOnce(&mut S) -> Parsed<'a>,
) -> Parsed<'a> {
    let mark = out.len();
    let rest = step(out);
    if rest.is_none() {
        out.truncate(mark);
    }
    rest
}

/// A parenthesised filter at nesting level `depth` (1 = outermost).
fn filter<'a, S: Sink + ?Sized>(i: &'a [u8], depth: usize, out: &mut S) -> Parsed<'a> {
    if depth > MAX_DEPTH {
        return None;
    }
    attempt(out, |out| {
        let i = i.strip_prefix(b"(")?;
        let i = filtercomp(i, depth, out)?;
        i.strip_prefix(b")")
    })
}

fn filtercomp<'a, S: Sink + ?Sized>(i: &'a [u8], depth: usize, out: &mut S) -> Parsed<'a> {
    attempt(out, |out| and_or(i, b'&', AND, depth, out))
        .or_else(|| attempt(out, |out| and_or(i, b'|', OR, depth, out)))
        .or_else(|| attempt(out, |out| not(i, depth, out)))
        .or_else(|| item(i, out))
}

/// An AND or OR of ONE OR MORE filters (RFC 4515 §3, `filterlist = 1*filter`): the empty `(&)` and
/// `(|)` (RFC 4526's absolute true and false) are refused, never sent as a filter that matches
/// everything or nothing.
fn and_or<'a, S: Sink + ?Sized>(
    i: &'a [u8],
    op: u8,
    tag: u8,
    depth: usize,
    out: &mut S,
) -> Parsed<'a> {
    let mut i = i.strip_prefix(&[op])?;
    let at = ber::open(out, tag);
    let content = out.len();
    while let Some(rest) = filter(i, depth + 1, out) {
        i = rest;
    }
    if out.len() == content {
        return None;
    }
    ber::close(out, at);
    Some(i)
}

fn not<'a, S: Sink + ?Sized>(i: &'a [u8], depth: usize, out: &mut S) -> Parsed<'a> {
    let i = i.strip_prefix(b"!")?;
    let at = ber::open(out, NOT);
    let i = filter(i, depth + 1, out)?;
    ber::close(out, at);
    Some(i)
}

fn item<'a, S: Sink + ?Sized>(i: &'a [u8], out: &mut S) -> Parsed<'a> {
    attempt(out, |out| eq(i, out))
        .or_else(|| attempt(out, |out| non_eq(i, out)))
        .or_else(|| extensible(i, out))
}

/// An assertion value as the filter spells it: its raw text, whose `\XX` escapes have been checked,
/// and how many bytes it decodes to. It is decoded straight into the output, never into a copy.
#[derive(Clone, Copy)]
struct Value<'a> {
    raw: &'a [u8],
    len: usize,
}

impl Value<'_> {
    fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Append the decoded bytes.
    fn push(&self, out: &mut (impl Sink + ?Sized)) {
        let mut k = 0;
        while k < self.raw.len() {
            if self.raw[k] == b'\\' {
                let hi = self.raw.get(k + 1).copied().and_then(hex).unwrap_or(0);
                let lo = self.raw.get(k + 2).copied().and_then(hex).unwrap_or(0);
                out.push((hi << 4) | lo);
                k += 3;
            } else {
                out.push(self.raw[k]);
                k += 1;
            }
        }
    }

    /// Append the value as one element, its length that of the decoded bytes.
    fn tlv(&self, out: &mut (impl Sink + ?Sized), tag: u8) {
        ber::push_header(out, tag, self.len);
        self.push(out);
    }
}

/// Two OCTET STRINGs (an AttributeValueAssertion) inside `tag`.
fn assertion(out: &mut (impl Sink + ?Sized), tag: u8, attr: &[u8], value: &Value<'_>) {
    ber::push_header(out, tag, ber::tlv_len(attr.len()) + ber::tlv_len(value.len));
    ber::tlv(out, ber::OCTET_STRING, attr);
    value.tlv(out, ber::OCTET_STRING);
}

fn non_eq<'a, S: Sink + ?Sized>(i: &'a [u8], out: &mut S) -> Parsed<'a> {
    let (attr, i) = attributedescription(i)?;
    let (tag, i) = [
        (&b">="[..], GREATER_OR_EQUAL),
        (&b"<="[..], LESS_OR_EQUAL),
        (&b"~="[..], APPROX),
    ]
    .into_iter()
    .find_map(|(op, tag)| i.strip_prefix(op).map(|r| (tag, r)))?;
    let (value, i) = value(i)?;
    assertion(out, tag, attr, &value);
    Some(i)
}

fn eq<'a, S: Sink + ?Sized>(i: &'a [u8], out: &mut S) -> Parsed<'a> {
    let (attr, i) = attributedescription(i)?;
    let i = i.strip_prefix(b"=")?;
    let (initial, mut i) = value(i)?;
    if !i.starts_with(b"*") {
        assertion(out, EQUALITY, attr, &initial);
        return Some(i);
    }
    if initial.is_empty() {
        // `attr=*`: presence, recognised before a byte is written, so nothing written is cut back
        // (a request sized exactly never holds more than its final bytes).
        let (part, rest) = value(i.strip_prefix(b"*")?)?;
        if part.is_empty() && !rest.starts_with(b"*") {
            ber::tlv(out, PRESENT, attr);
            return Some(rest);
        }
    }
    // Substrings: written as they are read. A part is ANY while another `*` follows it and FINAL
    // when none does; an empty part is only allowed last (`a=b*`), where it is omitted.
    let outer = ber::open(out, SUBSTRINGS);
    ber::tlv(out, ber::OCTET_STRING, attr);
    let subs = ber::open(out, ber::SEQUENCE);
    if !initial.is_empty() {
        initial.tlv(out, SUB_INITIAL);
    }
    while let Some(rest) = i.strip_prefix(b"*") {
        let (part, rest) = value(rest)?;
        let more = rest.starts_with(b"*");
        if part.is_empty() {
            if more {
                return None;
            }
        } else {
            part.tlv(out, if more { SUB_ANY } else { SUB_FINAL });
        }
        i = rest;
    }
    ber::close(out, subs);
    ber::close(out, outer);
    Some(i)
}

fn extensible<'a, S: Sink + ?Sized>(i: &'a [u8], out: &mut S) -> Parsed<'a> {
    attempt(out, |out| attr_dn_mrule(i, out)).or_else(|| dn_mrule(i, out))
}

/// The `:dn` dnAttributes marker (`dnattrs = COLON "dn"`, an ABNF string, so any case: RFC 5234
/// §2.3) when a `:` follows it: whether it is there, and what follows it (that `:` included).
fn dnattrs(i: &[u8]) -> (bool, &[u8]) {
    match i {
        [b':', d, n, b':', ..] if [*d, *n].eq_ignore_ascii_case(b"dn") => (true, &i[3..]),
        _ => (false, i),
    }
}

fn attr_dn_mrule<'a, S: Sink + ?Sized>(i: &'a [u8], out: &mut S) -> Parsed<'a> {
    let (attr, i) = attributedescription(i)?;
    let (dn, i) = dnattrs(i);
    let (mrule, i) = match i.strip_prefix(b":").and_then(attributetype) {
        Some((m, r)) => (Some(m), r),
        None => (None, i),
    };
    let i = i.strip_prefix(b":=")?;
    let (value, i) = value(i)?;
    extensible_tag(out, mrule, Some(attr), &value, dn);
    Some(i)
}

fn dn_mrule<'a, S: Sink + ?Sized>(i: &'a [u8], out: &mut S) -> Parsed<'a> {
    let (dn, i) = dnattrs(i);
    let (mrule, i) = attributetype(i.strip_prefix(b":")?)?;
    let i = i.strip_prefix(b":=")?;
    let (value, i) = value(i)?;
    extensible_tag(out, Some(mrule), None, &value, dn);
    Some(i)
}

fn extensible_tag(
    out: &mut (impl Sink + ?Sized),
    mrule: Option<&[u8]>,
    attr: Option<&[u8]>,
    value: &Value<'_>,
    dn: bool,
) {
    let at = ber::open(out, EXTENSIBLE);
    if let Some(m) = mrule {
        ber::tlv(out, MRA_RULE, m);
    }
    if let Some(a) = attr {
        ber::tlv(out, MRA_TYPE, a);
    }
    value.tlv(out, MRA_VALUE);
    if dn {
        ber::boolean(out, MRA_DN_ATTRIBUTES, true);
    }
    ber::close(out, at);
}

fn is_value_char(c: u8) -> bool {
    c != 0 && c != b'(' && c != b')' && c != b'*'
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// An assertion value: value characters, `\XX` escapes checked; `None` on a broken escape.
fn value(i: &[u8]) -> Option<(Value<'_>, &[u8])> {
    let end = i.iter().position(|c| !is_value_char(*c)).unwrap_or(i.len());
    let (raw, rest) = i.split_at(end);
    let mut k = 0;
    let mut len = 0;
    while k < raw.len() {
        if raw[k] == b'\\' {
            raw.get(k + 1).copied().and_then(hex)?;
            raw.get(k + 2).copied().and_then(hex)?;
            k += 3;
        } else {
            k += 1;
        }
        len += 1;
    }
    Some((Value { raw, len }, rest))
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
