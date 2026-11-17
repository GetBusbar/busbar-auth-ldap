// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! BER, the subset LDAP speaks (RFC 4511 §5.1: definite lengths, one-byte tags), as pure functions
//! over bytes. No I/O: the LDAP codec ([`crate::codec`]) builds and reads its messages with these.
//!
//! Reading is fail-closed:
//!
//! * a malformed element is an [`BerError`], never a panic;
//! * a nested element whose length overruns its parent fails at once ([`BerError::Overrun`]): the
//!   whole message is already read, so the bytes it promises can never come;
//! * a message longer than [`INBOUND_CAP`] (16 MiB) is refused from its header
//!   ([`BerError::TooLarge`]), before its bytes are buffered.

use std::fmt;

/// The most one inbound LDAP message may hold, header included: 16 MiB.
pub const INBOUND_CAP: usize = 16 * 1024 * 1024;

/// Universal BOOLEAN.
pub const BOOLEAN: u8 = 0x01;
/// Universal INTEGER.
pub const INTEGER: u8 = 0x02;
/// Universal OCTET STRING.
pub const OCTET_STRING: u8 = 0x04;
/// Universal ENUMERATED.
pub const ENUMERATED: u8 = 0x0a;
/// Universal SEQUENCE (constructed).
pub const SEQUENCE: u8 = 0x30;
/// Universal SET (constructed).
pub const SET: u8 = 0x31;

/// Why bytes are not the BER element they claim to be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BerError {
    /// The bytes break the encoding: what is wrong.
    Malformed(&'static str),
    /// A nested element's length runs past the end of the element that holds it.
    Overrun,
    /// A message's length passes [`INBOUND_CAP`]: how long it said it was.
    TooLarge(u64),
    /// What the operation's replies decode into passes the codec's per-operation budget
    /// (`codec::DECODE_BUDGET`).
    OverBudget,
}

impl fmt::Display for BerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(what) => write!(f, "malformed reply: {what}"),
            Self::Overrun => {
                f.write_str("malformed reply: a nested BER length overruns its parent")
            }
            Self::TooLarge(n) => write!(
                f,
                "the directory's message of {n} bytes passes the {} MiB inbound cap",
                INBOUND_CAP / (1024 * 1024)
            ),
            Self::OverBudget => write!(
                f,
                "the directory's decoded values pass the {} MiB per-operation budget",
                crate::codec::DECODE_BUDGET / (1024 * 1024)
            ),
        }
    }
}

impl std::error::Error for BerError {}

/// Where an encoder writes: a byte buffer, or a [`Measure`] that only counts the bytes the same
/// writes would leave in one. An encoder generic over it runs once to size its buffer and once to
/// fill it, so the buffer is reserved exactly before a byte is written.
pub trait Sink {
    /// How many bytes have been written.
    fn len(&self) -> usize;
    /// Write one byte.
    fn push(&mut self, byte: u8);
    /// Write `bytes`.
    fn extend_from_slice(&mut self, bytes: &[u8]);
    /// Cut what was written back to `len` bytes.
    fn truncate(&mut self, len: usize);
    /// End the element [`open`] began (its placeholder length byte at `at`).
    fn close(&mut self, at: usize);
}

impl Sink for Vec<u8> {
    fn len(&self) -> usize {
        Self::len(self)
    }

    fn push(&mut self, byte: u8) {
        Self::push(self, byte);
    }

    fn extend_from_slice(&mut self, bytes: &[u8]) {
        Self::extend_from_slice(self, bytes);
    }

    fn truncate(&mut self, len: usize) {
        Self::truncate(self, len);
    }

    fn close(&mut self, at: usize) {
        let len = Self::len(self) - at - 1;
        if len < 0x80 {
            self[at] = len as u8;
            return;
        }
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        let used = bytes.len() - skip;
        let mut head = [0_u8; 1 + std::mem::size_of::<usize>()];
        head[0] = 0x80 | used as u8;
        head[1..=used].copy_from_slice(&bytes[skip..]);
        self.splice(at..=at, head[..=used].iter().copied());
    }
}

/// Secure BER output; the BIND encoder writes already-measured lengths front to back.
impl Sink for busbar_plugin_abi::secure::SecureVec {
    fn len(&self) -> usize {
        Self::len(self)
    }

    fn push(&mut self, byte: u8) {
        Self::push(self, byte).expect("BER byte allocation");
    }

    fn extend_from_slice(&mut self, bytes: &[u8]) {
        Self::extend_from_slice(self, bytes);
    }

    fn truncate(&mut self, len: usize) {
        Self::truncate(self, len);
    }

    fn close(&mut self, at: usize) {
        let len = self.len() - at - 1;
        if len < 0x80 {
            self[at] = len as u8;
            return;
        }
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        let used = bytes.len() - skip;
        let old_len = self.len();
        for _ in 0..used {
            Self::push(self, 0).expect("BER length allocation");
        }
        self.copy_within(at + 1..old_len, at + 1 + used);
        self[at] = 0x80 | used as u8;
        self[at + 1..=at + used].copy_from_slice(&bytes[skip..]);
    }
}

/// A [`Sink`] that writes nothing and counts what a buffer would hold.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Measure(usize);

impl Sink for Measure {
    fn len(&self) -> usize {
        self.0
    }

    fn push(&mut self, _byte: u8) {
        self.0 += 1;
    }

    fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.0 += bytes.len();
    }

    fn truncate(&mut self, len: usize) {
        self.0 = self.0.min(len);
    }

    fn close(&mut self, at: usize) {
        // The placeholder byte grows into the long form's count byte plus its length octets.
        let len = self.0 - at - 1;
        self.0 += tlv_len(len) - len - 2;
    }
}

/// Append a definite length in its minimal form.
fn push_len(out: &mut (impl Sink + ?Sized), len: usize) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes = len.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    out.push(0x80 | (bytes.len() - skip) as u8);
    out.extend_from_slice(&bytes[skip..]);
}

/// How many bytes one element of `len` content bytes takes: its tag, its minimal length, and the
/// content. An encoder sizes its buffer with it once instead of nesting copies.
pub(crate) const fn tlv_len(len: usize) -> usize {
    let head = if len < 0x80 {
        2
    } else {
        2 + (usize::BITS - len.leading_zeros()).div_ceil(8) as usize
    };
    head + len
}

/// Append a tag and definite length, including for content held in sealed custody.
pub(crate) fn push_header(out: &mut (impl Sink + ?Sized), tag: u8, len: usize) {
    out.push(tag);
    push_len(out, len);
}

/// Append one element: `tag`, the length of `content`, `content`.
pub fn tlv(out: &mut (impl Sink + ?Sized), tag: u8, content: &[u8]) {
    push_header(out, tag, content.len());
    out.extend_from_slice(content);
}

/// One element as its own bytes (the tests' oracle form of [`tlv`]).
#[cfg(test)]
#[must_use]
pub fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    tlv(&mut out, tag, content);
    out
}

/// Begin an element whose length is not known yet: the tag, and one placeholder length byte. Write
/// the content straight after it, then [`close`] the element at the position this answers.
pub fn open(out: &mut (impl Sink + ?Sized), tag: u8) -> usize {
    out.push(tag);
    out.push(0);
    out.len() - 1
}

/// End the element [`open`] began (its placeholder length byte at `at`): its length is what was
/// written after the placeholder, in its minimal form.
pub fn close(out: &mut (impl Sink + ?Sized), at: usize) {
    out.close(at);
}

/// An integer's big-endian octets and where its minimal two's complement begins in them.
fn int_octets(v: i64) -> ([u8; 8], usize) {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < bytes.len() - 1 {
        let (b, next) = (bytes[start], bytes[start + 1]);
        let redundant = (b == 0x00 && next & 0x80 == 0) || (b == 0xff && next & 0x80 != 0);
        if !redundant {
            break;
        }
        start += 1;
    }
    (bytes, start)
}

/// An integer's content octets: minimal two's complement (the tests' oracle form of [`int`]).
#[cfg(test)]
#[must_use]
pub fn int_content(v: i64) -> Vec<u8> {
    let (bytes, start) = int_octets(v);
    bytes[start..].to_vec()
}

/// How many bytes [`int`] appends for `v`.
pub(crate) fn int_len(v: i64) -> usize {
    let (bytes, start) = int_octets(v);
    tlv_len(bytes.len() - start)
}

/// Append an INTEGER-shaped element (`tag` = INTEGER or ENUMERATED), its octets written in place.
pub fn int(out: &mut (impl Sink + ?Sized), tag: u8, v: i64) {
    let (bytes, start) = int_octets(v);
    tlv(out, tag, &bytes[start..]);
}

/// Append a BOOLEAN-shaped element: TRUE is `0xff`.
pub fn boolean(out: &mut (impl Sink + ?Sized), tag: u8, v: bool) {
    tlv(out, tag, &[if v { 0xff } else { 0x00 }]);
}

/// One element read off bytes: its tag and its content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    /// The tag byte.
    pub tag: u8,
    /// The content octets.
    pub content: &'a [u8],
}

/// A header: the tag, the content length, and how many bytes the header took.
fn header(input: &[u8]) -> Result<Option<(u8, u64, usize)>, BerError> {
    let Some(&tag) = input.first() else {
        return Ok(None);
    };
    if tag & 0x1f == 0x1f {
        return Err(BerError::Malformed("a multi-byte tag"));
    }
    let Some(&first) = input.get(1) else {
        return Ok(None);
    };
    if first < 0x80 {
        return Ok(Some((tag, u64::from(first), 2)));
    }
    let n = usize::from(first & 0x7f);
    if n == 0 {
        return Err(BerError::Malformed("an indefinite length"));
    }
    if n > 8 {
        return Err(BerError::Malformed("a length of more than eight octets"));
    }
    let Some(octets) = input.get(2..2 + n) else {
        return Ok(None);
    };
    let len = octets
        .iter()
        .fold(0_u64, |acc, b| (acc << 8) | u64::from(*b));
    Ok(Some((tag, len, 2 + n)))
}

/// How many bytes the first message at the head of `input` takes, once all of them are there:
/// `Ok(None)` while more are owed. A message whose stated length passes [`INBOUND_CAP`] is refused
/// from its header; one that is not a SEQUENCE is malformed.
///
/// # Errors
/// [`BerError::Malformed`], [`BerError::TooLarge`].
pub fn frame(input: &[u8]) -> Result<Option<usize>, BerError> {
    let Some((tag, len, head)) = header(input)? else {
        return Ok(None);
    };
    if tag != SEQUENCE {
        return Err(BerError::Malformed("a message that is not a SEQUENCE"));
    }
    let total = len.saturating_add(head as u64);
    if total > INBOUND_CAP as u64 {
        return Err(BerError::TooLarge(total));
    }
    let total = total as usize;
    Ok((input.len() >= total).then_some(total))
}

/// Read the element at the head of `input` (a whole parent's content): the element and what
/// follows it. Its length must fit in `input`; one that runs past it is an [`BerError::Overrun`].
///
/// # Errors
/// [`BerError::Malformed`] (no element, a multi-byte tag, an indefinite length),
/// [`BerError::Overrun`].
pub fn read(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), BerError> {
    let (tag, len, head) = match header(input)? {
        Some(h) => h,
        None if input.is_empty() => return Err(BerError::Malformed("a missing element")),
        None => return Err(BerError::Overrun),
    };
    let end = usize::try_from(len)
        .ok()
        .and_then(|l| l.checked_add(head))
        .filter(|end| *end <= input.len())
        .ok_or(BerError::Overrun)?;
    Ok((
        Tlv {
            tag,
            content: &input[head..end],
        },
        &input[end..],
    ))
}

/// Read the element at the head of `input`, which must carry `tag`.
///
/// # Errors
/// As [`read`]; a different tag is malformed (`what` names the element).
pub fn expect<'a>(
    input: &'a [u8],
    tag: u8,
    what: &'static str,
) -> Result<(&'a [u8], &'a [u8]), BerError> {
    let (t, rest) = read(input)?;
    if t.tag != tag {
        return Err(BerError::Malformed(what));
    }
    Ok((t.content, rest))
}

/// Validate every element, including ignored optional fields, without allocating or decoding
/// primitive payloads. Constructed extensions may nest at most 64 levels; an explicit stack
/// bounds work space even for a hostile reply. OCTET STRING control values remain opaque.
pub(crate) fn validate_elements(mut input: &[u8]) -> Result<(), BerError> {
    let mut parents: [&[u8]; 64] = [&[]; 64];
    let mut depth = 0;
    loop {
        if input.is_empty() {
            if depth == 0 {
                return Ok(());
            }
            depth -= 1;
            input = parents[depth];
            continue;
        }
        let (element, rest) = read(input)?;
        if element.tag & 0x20 != 0 && !element.content.is_empty() {
            let slot = parents.get_mut(depth).ok_or(BerError::Malformed(
                "constructed fields nested more than 64 levels",
            ))?;
            *slot = rest;
            depth += 1;
            input = element.content;
        } else {
            input = rest;
        }
    }
}

/// An INTEGER-shaped content as an `i64`.
///
/// # Errors
/// Empty, or more than eight octets: malformed.
pub fn int_value(content: &[u8]) -> Result<i64, BerError> {
    if content.is_empty() {
        return Err(BerError::Malformed("an empty integer"));
    }
    if content.len() > 8 {
        return Err(BerError::Malformed("an integer of more than eight octets"));
    }
    let negative = content[0] & 0x80 != 0;
    let mut v: i64 = if negative { -1 } else { 0 };
    for b in content {
        v = (v << 8) | i64::from(*b);
    }
    Ok(v)
}

#[cfg(test)]
#[path = "tests/ber_tests.rs"]
mod tests;
