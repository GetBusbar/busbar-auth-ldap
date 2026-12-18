// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The LDAP codec: requests byte for byte as 1.5.5's client wrote them (hand-assembled here, not
//! through the encoder under test), replies decoded, and every malformed reply an error — never a
//! panic (OWNER-SIGNED difference 1).

use std::collections::BTreeMap;

use super::{
    decode_within, search, start_tls, unbind, LdapResult, Message, Reply, StartTlsShape,
    CONSTRUCTED_BIT, DECODE_BUDGET, RESPONSE_NAME, RESPONSE_VALUE, SCOPE_BASE, SCOPE_SUBTREE,
    START_TLS_OID,
};
use crate::ber::{self, BerError};
use crate::notes::Notes;
use busbar_plugin_sdk::secure::{Overflow, SecureVec};

/// Decode one whole message within a fresh [`DECODE_BUDGET`], as the first message of an operation.
fn decode(bytes: &[u8]) -> Result<Message, BerError> {
    decode_noted(bytes).0
}

/// [`decode`], with the lines the decoder noted.
fn decode_noted(bytes: &[u8]) -> (Result<Message, BerError>, Notes) {
    let mut budget = DECODE_BUDGET;
    let mut notes = Notes::default();
    let got = decode_within(bytes, &mut budget, &mut 0, &mut notes);
    (got, notes)
}

/// `tag len content`, short form only (every hand-built message here is under 128 bytes).
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    assert!(content.len() < 128);
    [&[tag, content.len() as u8][..], content].concat()
}

fn attr(name: &[u8], vals: &[&[u8]]) -> Vec<u8> {
    let vals: Vec<u8> = vals.iter().flat_map(|v| tlv(0x04, v)).collect();
    tlv(0x30, &[tlv(0x04, name), tlv(0x31, &vals)].concat())
}

#[test]
fn an_anonymous_bind_is_the_textbook_bytes() {
    assert_eq!(
        bind(1, "", "")[..],
        [0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03, 0x04, 0x00, 0x80, 0x00]
    );
}

#[test]
fn a_simple_bind_carries_version_3_the_dn_and_the_password() {
    let op = [
        tlv(0x02, &[3]),
        tlv(0x04, b"cn=a,dc=x"),
        tlv(0x80, b"s3cret"),
    ]
    .concat();
    let want = tlv(0x30, &[tlv(0x02, &[2]), tlv(0x60, &op)].concat());
    assert_eq!(bind(2, "cn=a,dc=x", "s3cret")[..], want[..]);
}

#[test]
fn simple_bind_returns_a_reservation_error() {
    fn reject_reservation(_: usize) -> Result<SecureVec, Overflow> {
        Err(Overflow)
    }

    assert!(matches!(
        super::simple_bind_with_allocator(1, "", &SecureVec::new(), reject_reservation),
        Err(Overflow)
    ));
}

#[test]
fn simple_bind_preserves_long_ber_lengths_and_multibyte_ids() {
    // Hand-assembled lengths: bind content 394, message content 402.
    let mut expected = vec![
        0x30, 0x82, 0x01, 0x92, 0x02, 0x02, 0x00, 0x80, 0x60, 0x82, 0x01, 0x8a, 0x02, 0x01, 0x03,
        0x04, 0x81, 0x80,
    ];
    expected.extend_from_slice(&[b'd'; 128]);
    expected.extend_from_slice(&[0x80, 0x82, 0x01, 0x00]);
    expected.extend_from_slice(&[b'p'; 256]);
    assert_eq!(bind(128, &"d".repeat(128), &"p".repeat(256)), expected);

    for (length, message_len, bind_len, password_header) in [
        (127, 0x8c, 0x86, vec![0x80, 0x7f]),
        (128, 0x8e, 0x88, vec![0x80, 0x81, 0x80]),
    ] {
        let mut expected = vec![
            0x30,
            0x81,
            message_len,
            0x02,
            0x01,
            0x01,
            0x60,
            0x81,
            bind_len,
            0x02,
            0x01,
            0x03,
            0x04,
            0x00,
        ];
        expected.extend_from_slice(&password_header);
        expected.extend_from_slice(&vec![b'p'; length]);
        assert_eq!(bind(1, "", &"p".repeat(length)), expected);
    }
}

#[test]
fn unbind_and_start_tls_are_their_textbook_bytes() {
    assert_eq!(unbind(3), [0x30, 0x05, 0x02, 0x01, 0x03, 0x42, 0x00]);
    let ext = tlv(0x77, &tlv(0x80, b"1.3.6.1.4.1.1466.20037"));
    assert_eq!(start_tls(1), tlv(0x30, &[tlv(0x02, &[1]), ext].concat()));
}

/// The group read exactly as 1.5.5 sent it: base scope, never deref, no limits, types and values,
/// `(objectClass=*)`, the one attribute.
#[test]
fn the_group_read_is_1_5_5s_search() {
    let op = [
        tlv(0x04, b"uid=alice,dc=x"),
        tlv(0x0a, &[0]),
        tlv(0x0a, &[0]),
        tlv(0x02, &[0]),
        tlv(0x02, &[0]),
        tlv(0x01, &[0]),
        tlv(0x87, b"objectClass"),
        tlv(0x30, &tlv(0x04, b"memberOf")),
    ]
    .concat();
    let want = tlv(0x30, &[tlv(0x02, &[4]), tlv(0x63, &op)].concat());
    assert_eq!(
        search(
            4,
            "uid=alice,dc=x",
            SCOPE_BASE,
            "(objectClass=*)",
            &["memberOf"]
        ),
        Ok(want)
    );
    let sub = search(5, "dc=x", SCOPE_SUBTREE, "(uid=a)", &["dn"]).expect("encodes");
    assert!(
        sub.windows(3).any(|w| w == [0x0a, 0x01, 0x02]),
        "subtree scope"
    );
}

#[test]
fn a_filter_1_5_5_could_not_parse_is_its_words() {
    assert_eq!(
        search(1, "dc=x", SCOPE_SUBTREE, "(uid=a", &["dn"]),
        Err("filter parse error")
    );
}

fn result(rc: u8, matched: &[u8], text: &[u8]) -> Vec<u8> {
    [tlv(0x0a, &[rc]), tlv(0x04, matched), tlv(0x04, text)].concat()
}

fn msg(id: u8, op: &[u8]) -> Vec<u8> {
    tlv(0x30, &[tlv(0x02, &[id]), op.to_vec()].concat())
}

#[test]
fn a_bind_response_decodes() {
    let m = msg(1, &tlv(0x61, &result(49, b"", b"bad")));
    assert_eq!(ber::frame(&m), Ok(Some(m.len())));
    assert_eq!(
        decode(&m),
        Ok(Message {
            id: 1,
            reply: Reply::Bind(LdapResult {
                rc: 49,
                matched: String::new(),
                text: "bad".into()
            })
        })
    );

    let with_controls = msg(
        1,
        &[
            tlv(0x61, &result(0, b"", b"")),
            tlv(0xa0, &tlv(0x30, &tlv(0x04, b"1.2"))),
        ]
        .concat(),
    );
    assert!(
        matches!(decode(&with_controls), Ok(Message { id: 1, reply: Reply::Bind(r) }) if r.rc == 0)
    );
}

#[test]
fn a_search_entry_keeps_its_text_values_and_warns_of_the_rest() {
    fn attr(name: &[u8], vals: &[&[u8]]) -> Vec<u8> {
        let vals: Vec<u8> = vals.iter().flat_map(|v| tlv(0x04, v)).collect();
        tlv(0x30, &[tlv(0x04, name), tlv(0x31, &vals)].concat())
    }
    let attrs = [
        attr(b"memberOf", &[b"cn=a,dc=x", b"cn=b,dc=x"]),
        attr(b"jpegPhoto", &[b"\xff\xd8"]),
        attr(b"mixed", &[b"text", b"\xff"]),
        attr(b"empty", &[]),
    ]
    .concat();
    let m = msg(
        2,
        &tlv(
            0x64,
            &[tlv(0x04, b"uid=alice,dc=x"), tlv(0x30, &attrs)].concat(),
        ),
    );
    let want: BTreeMap<String, Vec<String>> = [
        (
            "memberOf".to_string(),
            vec!["cn=a,dc=x".to_string(), "cn=b,dc=x".to_string()],
        ),
        ("jpegPhoto".to_string(), Vec::new()),
        ("mixed".to_string(), vec!["text".to_string()]),
        ("empty".to_string(), Vec::new()),
    ]
    .into_iter()
    .collect();
    let (got, notes) = decode_noted(&m);
    let Ok(Message {
        id,
        reply: Reply::Entry(entry),
    }) = got
    else {
        panic!("a search entry: {got:?}");
    };
    assert_eq!(id, 2);
    assert_eq!(entry.dn, "uid=alice,dc=x");
    assert_eq!(entry.attrs, want);
    assert_eq!(
        entry.dropped,
        BTreeMap::from([("jpegPhoto".to_string(), 1), ("mixed".to_string(), 1)])
    );
    assert_eq!(notes.count("not UTF-8"), 2, "{:?}", notes.lines());
    assert!(notes.contains("attribute mixed"), "{:?}", notes.lines());
    assert!(
        notes.contains("1 values that are not UTF-8"),
        "{:?}",
        notes.lines()
    );
    assert!(!notes.contains("attribute memberOf"), "{:?}", notes.lines());
    assert_eq!(
        entry.attrs["jpegPhoto"].capacity(),
        0,
        "discarded values should leave no reserved slots"
    );
}

/// A failed search decodes the result code and the directory's text.
#[test]
fn a_search_done_decodes_its_result() {
    let m = msg(3, &tlv(0x65, &result(32, b"dc=x", b"no such entry")));
    let Ok(Message {
        id: 3,
        reply: Reply::Done(r),
    }) = decode(&m)
    else {
        panic!("a done");
    };
    assert_eq!(r.rc, 32);
    assert_eq!(r.matched, "dc=x");
    assert_eq!(r.text, "no such entry");
}

#[test]
fn a_search_reference_has_one_or_more_nonempty_uri_strings() {
    let uris = [
        tlv(0x04, b"ldap://example.org/dc=example"),
        tlv(0x04, b"https://example.org/directory"),
    ]
    .concat();
    let reference = |content: &[u8]| decode(&msg(3, &tlv(0x73, content))).map(|m| m.reply);
    assert_eq!(reference(&uris), Ok(Reply::Reference));
    assert!(matches!(reference(&[]), Err(BerError::Malformed(_))));
    assert!(matches!(
        reference(&tlv(0x04, b"")),
        Err(BerError::Malformed(_))
    ));
}

#[test]
fn an_extended_response_decodes_its_result() {
    let m = msg(
        1,
        &tlv(
            0x78,
            &[result(0, b"", b""), tlv(0x8a, b"1.3.6.1.4.1.1466.20037")].concat(),
        ),
    );
    assert_eq!(
        decode(&m).map(|m| m.reply),
        Ok(Reply::Extended {
            result: LdapResult::default(),
            valid_start_tls_shape: true,
        })
    );

    let notice = msg(
        0,
        &tlv(
            0x78,
            &[
                result(52, b"", b"bye"),
                tlv(0x8a, b"1.3.6.1.4.1.1466.20036"),
            ]
            .concat(),
        ),
    );
    assert!(
        matches!(decode(&notice), Ok(Message { id: 0, reply: Reply::Extended { result, .. } }) if result.rc == 52)
    );
}

#[test]
fn a_who_am_i_response_has_its_own_extended_response_shape() {
    // RFC 4532 §2.2 carries the authorization ID as its response value.
    let body = [result(0, b"", b""), tlv(0x8b, b"u:alice")].concat();
    let wire = msg(1, &tlv(0x78, &body));
    assert_eq!(
        decode(&wire).map(|m| m.reply),
        Ok(Reply::Extended {
            result: LdapResult::default(),
            valid_start_tls_shape: false,
        })
    );
}

#[test]
fn start_tls_allows_no_response_name_or_a_single_exact_name() {
    let initial = StartTlsShape::Unnamed;
    let name = ber::Tlv {
        tag: RESPONSE_NAME,
        content: START_TLS_OID.as_bytes(),
    };
    let unrelated = ber::Tlv {
        tag: 0x8c,
        content: b"example",
    };
    assert_eq!(initial.observe(unrelated), initial);
    let named = initial.observe(name);
    assert_eq!(named, StartTlsShape::Named);
    assert_eq!(named.observe(unrelated), named);
    assert_eq!(named.observe(name), StartTlsShape::Invalid);

    let other_name = ber::Tlv {
        tag: RESPONSE_NAME,
        content: b"1.3.6.1.4.1.32473.1",
    };
    let constructed_name = ber::Tlv {
        tag: RESPONSE_NAME | CONSTRUCTED_BIT,
        content: &[],
    };
    let value = ber::Tlv {
        tag: RESPONSE_VALUE,
        content: &[],
    };
    let constructed_value = ber::Tlv {
        tag: RESPONSE_VALUE | CONSTRUCTED_BIT,
        content: &[],
    };
    for optional in [other_name, constructed_name, value, constructed_value] {
        assert_eq!(initial.observe(optional), StartTlsShape::Invalid);
    }
}

#[test]
fn a_malformed_reply_is_an_error_never_a_panic() {
    for bad in [
        tlv(0x04, b"x"),
        tlv(0x30, &tlv(0x61, &result(0, b"", b""))),
        msg(1, &tlv(0x61, &tlv(0x04, b""))),
        msg(
            1,
            &tlv(
                0x61,
                &[tlv(0x0a, &[0xff]), tlv(0x04, b""), tlv(0x04, b"")].concat(),
            ),
        ),
        msg(
            2,
            &tlv(0x64, &[tlv(0x04, b"\xff"), tlv(0x30, &[])].concat()),
        ),
        msg(2, &tlv(0x64, &tlv(0x04, b"dn"))),
        msg(
            2,
            &tlv(
                0x64,
                &[
                    tlv(0x04, b"dn"),
                    tlv(
                        0x30,
                        &tlv(
                            0x30,
                            &[tlv(0x04, b"a"), tlv(0x31, &tlv(0x02, &[1]))].concat(),
                        ),
                    ),
                ]
                .concat(),
            ),
        ),
        [msg(1, &tlv(0x61, &result(0, b"", b""))), vec![0x00]].concat(),
    ] {
        assert!(decode(&bad).is_err(), "{bad:02x?}");
    }

    let m = msg(
        2,
        &tlv(
            0x64,
            &[
                tlv(0x04, b"uid=alice,dc=x"),
                tlv(
                    0x30,
                    &tlv(
                        0x30,
                        &[tlv(0x04, b"memberOf"), tlv(0x31, &tlv(0x04, b"cn=a"))].concat(),
                    ),
                ),
            ]
            .concat(),
        ),
    );
    for n in 0..m.len() {
        assert!(
            decode(&m[..n]).is_err(),
            "a truncated message is no message"
        );
    }
    for at in 0..m.len() {
        for b in [0x00, 0x01, 0x7f, 0x80, 0x82, 0xff] {
            let mut c = m.clone();
            c[at] = b;
            let _ = ber::frame(&c);
            let _ = decode(&c);
        }
    }
}

#[test]
fn an_overrunning_nested_length_fails_fast() {
    let inner = [tlv(0x04, b"dn"), vec![0x30, 0x7f, 0x30, 0x00]].concat();
    let m = msg(2, &tlv(0x64, &inner));
    assert_eq!(
        ber::frame(&m),
        Ok(Some(m.len())),
        "the message itself is whole"
    );
    assert_eq!(decode(&m), Err(BerError::Overrun));
}

/// The BIND message as the wire carries it: the bytes above are 1.5.5's, so this BIND is held to them.
fn bind(id: i32, dn: &str, password: &str) -> Vec<u8> {
    super::simple_bind(id, dn, &SecureVec::from(password.as_bytes()))
        .expect("encodes bind")
        .as_slice()
        .to_vec()
}

/// An entry of `n` values of `value` under `memberOf`, long-form lengths allowed.
fn big_entry(id: i32, n: usize, value: &[u8]) -> Vec<u8> {
    let mut vals = Vec::new();
    for _ in 0..n {
        ber::tlv(&mut vals, ber::OCTET_STRING, value);
    }
    let mut a = Vec::new();
    ber::tlv(&mut a, ber::OCTET_STRING, b"memberOf");
    ber::tlv(&mut a, ber::SET, &vals);
    let mut op = Vec::new();
    ber::tlv(&mut op, ber::OCTET_STRING, b"uid=alice,dc=x");
    ber::tlv(&mut op, ber::SEQUENCE, &ber::element(ber::SEQUENCE, &a));
    let mut content = Vec::new();
    ber::int(&mut content, ber::INTEGER, i64::from(id));
    content.extend_from_slice(&ber::element(0x64, &op));
    ber::element(ber::SEQUENCE, &content)
}

#[test]
fn an_attributes_values_are_capped_while_decoding() {
    let m = big_entry(2, 100_000, b"x");
    let Ok(Message {
        reply: Reply::Entry(e),
        ..
    }) = decode(&m)
    else {
        panic!("an entry");
    };
    assert_eq!(e.attrs["memberOf"].len(), crate::MAX_GROUP_VALUES + 1);
}

#[test]
fn decoded_values_past_the_budget_are_an_error() {
    let m = big_entry(2, 5, &vec![b'a'; 1024 * 1024]);
    assert!(m.len() < ber::INBOUND_CAP);
    let got = decode(&m);
    assert!(
        matches!(&got, Err(e) if e.to_string().contains("4 MiB")),
        "{:?}",
        got.map(|m| m.id)
    );
}

#[test]
fn a_result_display_omits_the_far_end_text() {
    let result = LdapResult {
        rc: 32,
        matched: "cn=example".to_string(),
        text: "sample directory message".to_string(),
    };
    assert_eq!(
        result.to_string(),
        "LDAP operation result: rc=32 (noSuchObject)"
    );
}

#[test]
fn directory_result_strings_share_the_decode_budget() {
    let bind = msg(1, &tlv(0x61, &result(0, b"dn", b"diagnostic")));
    let mut budget = 2 * super::PER_STRING + 2 + 10;
    assert!(super::decode_within(&bind, &mut budget, &mut 0, &mut Notes::default()).is_ok());
    assert_eq!(budget, 0);
    let mut short = 2 * super::PER_STRING + 2 + 9;
    assert_eq!(
        super::decode_within(&bind, &mut short, &mut 0, &mut Notes::default()),
        Err(BerError::OverBudget)
    );

    let extended = msg(
        1,
        &tlv(0x78, &[result(0, b"", b""), tlv(0x8a, b"name")].concat()),
    );
    // The responseName is not read, so it costs nothing: only the result's two strings.
    let mut budget = 2 * super::PER_STRING;
    assert!(super::decode_within(&extended, &mut budget, &mut 0, &mut Notes::default()).is_ok());
    assert_eq!(budget, 0);

    let lossy = msg(1, &tlv(0x61, &result(0, b"\xff", b"")));
    let mut budget = 2 * super::PER_STRING + 3;
    assert!(super::decode_within(&lossy, &mut budget, &mut 0, &mut Notes::default()).is_ok());
    assert_eq!(budget, 0);
}

#[test]
fn a_user_search_entry_with_no_requested_attributes_decodes() {
    let message = msg(
        1,
        &tlv(0x64, &[tlv(0x04, b"cn=a"), tlv(0x30, &[])].concat()),
    );
    let Reply::Entry(entry) = decode(&message).unwrap().reply else {
        panic!("entry")
    };
    assert_eq!(entry.dn, "cn=a");
    assert!(entry.attrs.is_empty());
}

#[test]
fn definite_nonminimal_ber_lengths_still_decode() {
    let message = [
        vec![0x30, 0x84, 0, 0, 0, 14],
        vec![
            0x02, 0x81, 1, 1, 0x61, 0x81, 7, 0x0a, 1, 0, 0x04, 0, 0x04, 0,
        ],
    ]
    .concat();
    assert_eq!(ber::frame(&message), Ok(Some(message.len())));
    assert!(matches!(
        decode(&message),
        Ok(Message {
            id: 1,
            reply: Reply::Bind(LdapResult { rc: 0, .. })
        })
    ));
}

#[test]
fn a_negative_message_id_is_malformed() {
    let message = msg(0xff, &tlv(0x61, &result(0, b"", b"")));
    assert!(matches!(decode(&message), Err(BerError::Malformed(_))));
}

/// A message id past `i32::MAX` is out of range, never wrapped onto a small id the module is
/// waiting for (2^32 + 1 would otherwise answer request 1).
#[test]
fn a_message_id_past_i32_max_is_malformed() {
    let bind = tlv(0x61, &result(0, b"", b""));
    for id in [&[0x00, 0x80, 0, 0, 0][..], &[0x01, 0, 0, 0, 1][..]] {
        let message = tlv(0x30, &[tlv(0x02, id), bind.clone()].concat());
        assert_eq!(
            decode(&message),
            Err(BerError::Malformed("a message id out of range")),
            "{id:?}"
        );
    }
    let max = tlv(0x30, &[tlv(0x02, &[0x7f, 0xff, 0xff, 0xff]), bind].concat());
    assert_eq!(decode(&max).map(|m| m.id), Ok(i32::MAX));
}

/// A SearchResultEntry that repeats an attribute description keeps the values of BOTH
/// PartialAttributes (a later one must not overwrite the earlier one's roles).
#[test]
fn a_repeated_attribute_description_keeps_every_value() {
    fn attr(name: &[u8], vals: &[&[u8]]) -> Vec<u8> {
        let vals: Vec<u8> = vals.iter().flat_map(|v| tlv(0x04, v)).collect();
        tlv(0x30, &[tlv(0x04, name), tlv(0x31, &vals)].concat())
    }
    let attrs = [
        attr(b"memberOf", &[b"cn=admins,dc=x"]),
        attr(b"memberOf", &[b"cn=users,dc=x"]),
    ]
    .concat();
    let m = msg(
        2,
        &tlv(
            0x64,
            &[tlv(0x04, b"uid=alice,dc=x"), tlv(0x30, &attrs)].concat(),
        ),
    );
    let Ok(Message {
        reply: Reply::Entry(e),
        ..
    }) = decode(&m)
    else {
        panic!("an entry");
    };
    assert_eq!(
        e.attrs["memberOf"],
        vec!["cn=admins,dc=x".to_string(), "cn=users,dc=x".to_string()]
    );
}

/// An attribute name the directory supplies is far-end text: a hostile name with a newline and an
/// ESC never reaches the log line raw, in the not-UTF-8 warn or the over-cap warn.
#[test]
fn a_hostile_attribute_name_is_escaped_in_the_logged_warnings() {
    let name = b"evil\n<forged line>\x1b[2J";
    let vals = [tlv(0x04, b"\xff"), tlv(0x04, b"ok")].concat();
    let attrs = tlv(0x30, &[tlv(0x04, name), tlv(0x31, &vals)].concat());
    let m = msg(
        2,
        &tlv(
            0x64,
            &[tlv(0x04, b"uid=alice,dc=x"), tlv(0x30, &attrs)].concat(),
        ),
    );
    let (got, notes) = decode_noted(&m);
    assert!(got.is_ok());
    let text: String = notes.lines().iter().map(|n| n.text.as_str()).collect();
    assert!(text.contains("not-utf8-values"), "{text:?}");
    assert!(
        !text.contains('\u{1b}') && !text.contains("evil\n"),
        "the attribute name reached the log raw: {text:?}"
    );
    assert!(text.contains("evil\\n"), "{text:?}");
}

/// Values past the per-attribute cap are counted and the loss is logged once per attribute, with
/// the real number skipped.
#[test]
fn values_past_the_cap_are_counted_and_warned() {
    let n = crate::MAX_GROUP_VALUES + 100;
    let m = big_entry(2, n, b"x");
    let (got, notes) = decode_noted(&m);
    assert!(got.is_ok());
    assert!(notes.contains("over-cap"), "{:?}", notes.lines());
    assert!(notes.contains("attribute memberOf"), "{:?}", notes.lines());
    assert!(notes.contains("99 values past"), "{:?}", notes.lines());
}

/// A result code is ENUMERATED `0..maxInt` (RFC 4511 §4.1.9): one below zero or past `u32::MAX`
/// is malformed, and its words say it is out of range (not "negative" for both).
#[test]
fn a_result_code_out_of_range_is_malformed_in_its_own_words() {
    for code in [&[0xff][..], &[0x01, 0x00, 0x00, 0x00, 0x00]] {
        let op = [tlv(0x0a, code), tlv(0x04, b""), tlv(0x04, b"")].concat();
        assert_eq!(
            decode(&msg(1, &tlv(0x61, &op))),
            Err(BerError::Malformed("a result code out of range")),
            "{code:02x?}"
        );
    }
}

/// The warn lines about an attribute's values are capped per OPERATION, not charged to its decode
/// budget: a hostile entry naming a fresh attribute per bad value logs at most
/// [`super::MAX_VALUE_WARNS`] lines across all its messages, and still decodes (the bad values
/// dropped, as one with fewer would).
#[test]
fn warnings_about_dropped_values_are_bounded_per_operation() {
    let bad = ber::element(
        0x30,
        &[
            ber::element(0x04, b"a"),
            ber::element(0x31, &ber::element(0x04, b"\xff")),
        ]
        .concat(),
    );
    let entry = |n: usize| {
        let entry = ber::element(
            0x64,
            &[
                ber::element(0x04, b"uid=a"),
                ber::element(0x30, &bad.repeat(n)),
            ]
            .concat(),
        );
        ber::element(0x30, &[ber::element(0x02, &[1]), entry].concat())
    };
    let (got, notes) = decode_noted(&entry(200));
    assert!(
        matches!(&got, Ok(Message { reply: Reply::Entry(e), .. }) if e.attrs["a"].is_empty()),
        "{got:?}"
    );
    assert_eq!(notes.count("not UTF-8"), 64);

    let mut notes = Notes::default();
    let (mut budget, mut warned) = (DECODE_BUDGET, 0);
    for _ in 0..3 {
        assert!(decode_within(&entry(40), &mut budget, &mut warned, &mut notes).is_ok());
    }
    assert_eq!(notes.count("not UTF-8"), 64, "the cap spans the operation");
    assert_eq!(warned, super::MAX_VALUE_WARNS);
}

#[test]
fn dropped_counts_accumulate_for_wanted_attributes_and_ignore_unwanted_ones() {
    let attrs = [
        attr(
            b"entryUUID",
            &[b"0b5c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3", b"\xff"],
        ),
        attr(b"entryUUID", &[b"\xfe", b"\x80"]),
        attr(b"ignored", &[b"\xff"]),
    ]
    .concat();
    let m = msg(
        2,
        &tlv(
            0x64,
            &[tlv(0x04, b"uid=alice,dc=x"), tlv(0x30, &attrs)].concat(),
        ),
    );
    let mut notes = Notes::default();
    let (mut budget, mut warned) = (DECODE_BUDGET, 0);
    let Ok(Message {
        reply: Reply::Entry(entry),
        ..
    }) = super::decode_filtered(&m, &mut budget, &mut warned, &mut notes, &|name| {
        name.eq_ignore_ascii_case("entryUUID")
    })
    else {
        panic!("expected SearchResultEntry");
    };
    assert_eq!(
        entry.attrs["entryUUID"],
        vec!["0b5c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3"]
    );
    assert_eq!(entry.dropped.get("entryUUID"), Some(&3));
    assert!(!entry.dropped.contains_key("ignored"));
}

/// A wanted attribute whose value is dropped keeps its name twice (the `attrs` and `dropped` keys):
/// both copies are charged, so a near-budget description cannot hold twice the budget.
#[test]
fn a_dropped_attribute_name_is_charged_for_both_copies() {
    let name = b"memberOf;x";
    let attr = tlv(
        0x30,
        &[tlv(0x04, name), tlv(0x31, &tlv(0x04, b"\xff"))].concat(),
    );
    let m = msg(
        2,
        &tlv(0x64, &[tlv(0x04, b"uid=a"), tlv(0x30, &attr)].concat()),
    );
    let cost = 5 + 2 * name.len() + 3 * super::PER_STRING;
    let mut budget = cost;
    let Ok(Message {
        reply: Reply::Entry(entry),
        ..
    }) = decode_within(&m, &mut budget, &mut 0, &mut Notes::default())
    else {
        panic!("expected SearchResultEntry");
    };
    assert_eq!(entry.dropped.get("memberOf;x"), Some(&1));
    assert_eq!(budget, 0);
    let mut short = cost - 1;
    assert_eq!(
        decode_within(&m, &mut short, &mut 0, &mut Notes::default()),
        Err(BerError::OverBudget)
    );
}

/// Active Directory ends a bind's diagnosticMessage with a NUL byte
/// (`80090308: LdapErr: ..., data 775, v4563\0`): the lockout marker is still recognised through
/// that terminator, while a NUL anywhere else still refuses the classification.
#[test]
fn an_ad_lockout_diagnostic_with_its_trailing_nul_is_recognised() {
    let context = "80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error";
    let result = |text: String| LdapResult {
        rc: 49,
        matched: String::new(),
        text,
    };
    assert!(result(format!("{context}, data 775, v4563\0")).ad_account_locked());
    assert!(result(format!("{context}, data 775, v4563")).ad_account_locked());
    assert!(!result(format!("{context}, data 775\0, v4563")).ad_account_locked());
    assert!(!result(format!("{context}, data 52e, v4563\0")).ad_account_locked());
}

/// Only an entire `data 775` field, once, after AD's prefix and its `AcceptSecurityContext` context, on an
/// invalidCredentials answer, is a lockout: a longer subcode, a field merely containing the marker, a
/// duplicate or conflicting `data` field, a missing context or prefix, or another result code is not.
#[test]
fn an_ad_lockout_is_only_the_exact_data_775_field() {
    let context = "80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error";
    let result = |rc: u32, text: String| LdapResult {
        rc,
        matched: String::new(),
        text,
    };
    assert!(result(49, format!("{context}, data 775, v4563")).ad_account_locked());
    for text in [
        format!("{context}, data 7750, v4563"),
        format!("{context}, x775, v4563"),
        format!("{context}, xdata 775, v4563"),
        format!("{context}, see data 775, v4563"),
        format!("{context}, data 775, data 52e, v4563"),
        format!("{context}, data 52e, data 775, v4563"),
        format!("{context}, data 775, data 775, v4563"),
        "80090308: LdapErr: DSID-0C09042A, data 775, v4563".to_string(),
        "LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data 775, v4563".to_string(),
        "data 775".to_string(),
    ] {
        assert!(!result(49, text.clone()).ad_account_locked(), "{text:?}");
    }
    assert!(!result(50, format!("{context}, data 775, v4563")).ad_account_locked());
}

/// Every result code RFC 4511 Appendix A names is spelled as the RFC spells it (these names reach
/// the operator's log lines next to the code), as are the two further codes the table carries; any
/// other code reads `unknown`.
#[test]
fn every_named_result_code_has_its_name() {
    use super::rc_name;
    for (rc, name) in [
        (0, "success"),
        (1, "operationsError"),
        (2, "protocolError"),
        (3, "timeLimitExceeded"),
        (4, "sizeLimitExceeded"),
        (5, "compareFalse"),
        (6, "compareTrue"),
        (7, "authMethodNotSupported"),
        (8, "strongerAuthRequired"),
        (10, "referral"),
        (11, "adminLimitExceeded"),
        (12, "unavailableCriticalExtension"),
        (13, "confidentialityRequired"),
        (14, "saslBindInProgress"),
        (16, "noSuchAttribute"),
        (17, "undefinedAttributeType"),
        (18, "inappropriateMatching"),
        (19, "constraintViolation"),
        (20, "attributeOrValueExists"),
        (21, "invalidAttributeSyntax"),
        (32, "noSuchObject"),
        (33, "aliasProblem"),
        (34, "invalidDNSyntax"),
        (36, "aliasDereferencingProblem"),
        (48, "inappropriateAuthentication"),
        (49, "invalidCredentials"),
        (50, "insufficientAccessRights"),
        (51, "busy"),
        (52, "unavailable"),
        (53, "unwillingToPerform"),
        (54, "loopDetect"),
        (64, "namingViolation"),
        (65, "objectClassViolation"),
        (66, "notAllowedOnNonLeaf"),
        (67, "notAllowedOnRDN"),
        (68, "entryAlreadyExists"),
        (69, "objectClassModsProhibited"),
        (71, "affectsMultipleDSAs"),
        (80, "other"),
        // Not RFC 4511: 88 as 1.5.5's client spelled it (the API-reserved range).
        (88, "abandoned"),
        // Not RFC 4511: RFC 4528's assertion control.
        (122, "assertionFailed"),
    ] {
        assert_eq!(rc_name(rc), name, "rc {rc}");
    }
    for rc in [9, 15, 22, 35, 55, 81, 4_000_000] {
        assert_eq!(rc_name(rc), "unknown", "rc {rc}");
    }
}

/// A diagnostic whose last character is cut short is charged as one replacement character, as
/// `from_utf8_lossy` renders it.
#[test]
fn a_truncated_character_is_charged_as_one_replacement() {
    let cut = msg(1, &tlv(0x61, &result(0, b"", b"ab\xe2\x82")));
    let mut budget = 2 * super::PER_STRING + 2 + '\u{fffd}'.len_utf8();
    let Ok(Message {
        reply: Reply::Bind(r),
        ..
    }) = super::decode_within(&cut, &mut budget, &mut 0, &mut Notes::default())
    else {
        panic!("a bind response");
    };
    assert_eq!(r.text, "ab\u{fffd}");
    assert_eq!(budget, 0);
}

#[test]
fn ignored_reply_tails_must_be_complete_ber() {
    // Formerly accepted: successful BindResponse followed by an OCTET STRING owing two bytes.
    let witness = [
        0x30, 0x0e, 0x02, 0x01, 0x01, 0x61, 0x09, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00, 0x04,
        0x02,
    ];
    assert_eq!(decode(&witness), Err(BerError::Overrun));
    for tag in [0x61, 0x65, 0x78] {
        let body = [result(0, b"", b""), vec![0x04, 0x02]].concat();
        assert_eq!(decode(&msg(1, &tlv(tag, &body))), Err(BerError::Overrun));
    }
    let bind = tlv(0x61, &result(0, b"", b""));
    for tail in [
        vec![0x04],
        vec![0x04, 0x02],
        tlv(0xa0, &tlv(0x30, &[0x04, 0x02])),
    ] {
        assert_eq!(
            decode(&msg(1, &[bind.clone(), tail].concat())),
            Err(BerError::Overrun)
        );
    }
    // Malformed tails after an entry's attributes and after an attribute's values.
    for attributes in [
        [tlv(0x30, &[]), vec![0x04, 0x02]].concat(),
        tlv(
            0x30,
            &tlv(
                0x30,
                &[tlv(0x04, b"cn"), tlv(0x31, &[]), vec![0x04, 0x02]].concat(),
            ),
        ),
    ] {
        let entry = tlv(0x64, &[tlv(0x04, b"dn"), attributes].concat());
        assert_eq!(decode(&msg(1, &entry)), Err(BerError::Overrun));
    }
}

#[test]
fn optional_controls_and_extensions_remain_opaque_and_bounded() {
    let control = tlv(
        0x30,
        &[
            tlv(0x04, b"1.2"),
            tlv(0x01, &[0xff]),
            tlv(0x04, &[0x04, 0xff]),
        ]
        .concat(),
    );
    let body = [
        result(0, b"", b""),
        tlv(0xa3, &tlv(0x04, b"ldap://example")),
        tlv(0x87, b"sasl"),
    ]
    .concat();
    let wire = msg(1, &[tlv(0x61, &body), tlv(0xa0, &control)].concat());
    assert!(matches!(
        decode(&wire),
        Ok(Message {
            reply: Reply::Bind(_),
            ..
        })
    ));
    let mut nested = vec![];
    for _ in 0..70 {
        nested = ber::element(ber::SEQUENCE, &nested);
    }
    let op = ber::element(0x61, &[result(0, b"", b""), nested].concat());
    let wire = ber::element(ber::SEQUENCE, &[tlv(0x02, &[1]), op].concat());
    assert!(matches!(decode(&wire), Err(BerError::Malformed(_))));
}

/// The search request is written in place into one buffer, reserved once, and its bytes are those of
/// the nested encoder it replaced (each element built apart and copied into its parent), for every
/// length form a field can take (short, one-octet and two-octet lengths) and every id width.
#[test]
fn the_search_request_written_in_place_is_the_nested_one_byte_for_byte() {
    let long_base = "dc=x,".repeat(60);
    let longer_base = "ou=y,".repeat(700);
    let long_attr = "a".repeat(200);
    let bases = [
        "",
        "dc=corp,dc=example",
        long_base.as_str(),
        longer_base.as_str(),
    ];
    let filters = [
        "(objectClass=*)",
        "(sAMAccountName=alice)",
        "(uid=al**ce)",
        "(&(objectClass=user)(|(uid=a*b*c)(cn~=x))(!(mail=\\2a)))",
    ];
    let attr_sets: [&[&str]; 4] = [&[], &["1.1"], &["memberOf", "cn"], &[long_attr.as_str(); 3]];
    for id in [1, 0x7f, 0x80, 0xffff, 0x0080_0000, i32::MAX] {
        for base in bases {
            for scope in [SCOPE_BASE, SCOPE_SUBTREE] {
                for filter in filters {
                    for attrs in attr_sets {
                        let got = search(id, base, scope, filter, attrs).expect("encodes");
                        let want =
                            super::search_nested(id, base, scope, filter, attrs).expect("encodes");
                        assert_eq!(got, want, "id={id} base={} {filter}", base.len());
                        let reserved = super::search_capacity(id, base, scope, filter.len(), attrs);
                        assert!(got.len() <= reserved, "the one reservation holds it");
                    }
                }
            }
        }
    }
    assert_eq!(
        search(1, "", SCOPE_BASE, "objectClass=*", &[]),
        Err(crate::filter::PARSE_ERROR)
    );
}

#[test]
fn the_search_request_reserves_its_output_buffer() {
    let filter = format!("(cn={})", r"\61".repeat(128));
    let out = search(1, "", SCOPE_BASE, &filter, &[]).expect("encodes");
    let reserved = super::search_capacity(1, "", SCOPE_BASE, filter.len(), &[]);

    assert!(
        out.len() < filter.len(),
        "escapes shrink in the encoded filter"
    );
    assert!(
        out.capacity() >= reserved,
        "buffer capacity {} falls short of the {reserved}-byte reservation",
        out.capacity()
    );
}

#[test]
fn the_search_reservation_covers_expansion_of_substring_items() {
    let wildcards = 130;
    let items = 128;
    let item_text_len = "(a=)".len() + wildcards;
    // Adjacent wildcards produce one empty ANY between each pair. The substring
    // item wraps the attribute and the sequence of ANY elements.
    let parts = ber::tlv_len((wildcards - 1) * ber::tlv_len(0));
    let item_ber_len = ber::tlv_len(ber::tlv_len(1) + parts);
    let filter_len = "(&)".len() + items * item_text_len;
    let filter_ber_len = ber::tlv_len(items * item_ber_len);

    let previous_capacity = 48 + ber::tlv_len(0) + 2 * filter_len;
    assert!(previous_capacity < filter_ber_len);
    assert!(super::search_capacity(1, "", SCOPE_BASE, filter_len, &[]) >= filter_ber_len);
}

/// BIND owns shared SDK custody even when a password crosses the growth threshold.
#[test]
fn a_long_bind_message_uses_shared_secure_custody() {
    let password = "p".repeat(4097);
    let message: busbar_plugin_sdk::secure::SecureVec =
        super::simple_bind(17, "cn=long,dc=x", &SecureVec::from(password.as_bytes()))
            .expect("encodes bind");
    let (outer, rest) = ber::expect(&message, ber::SEQUENCE, "message").expect("message");
    assert!(rest.is_empty());
    let (_, after_id) = ber::expect(outer, ber::INTEGER, "id").expect("id");
    let (bind, rest) = ber::expect(after_id, 0x60, "bind").expect("bind");
    assert!(rest.is_empty());
    let (_, after_version) = ber::expect(bind, ber::INTEGER, "version").expect("version");
    let (dn, after_dn) = ber::expect(after_version, ber::OCTET_STRING, "dn").expect("dn");
    assert_eq!(dn, b"cn=long,dc=x");
    let (encoded_password, rest) = ber::expect(after_dn, 0x80, "password").expect("password");
    assert!(rest.is_empty());
    assert_eq!(encoded_password, password.as_bytes());
}

/// Directory text a note shows is cut to its first 128 characters (then `...`) and escaped, so a
/// hostile attribute name or range option cannot write a megabyte, or a raw newline, into a log line.
#[test]
fn shown_directory_text_is_cut_to_128_characters_and_escaped() {
    let exact = "é".repeat(super::SHOWN_TEXT);
    assert_eq!(
        super::shown(&exact).to_string(),
        exact,
        "128 characters are shown whole"
    );
    let long = format!("{exact}tail");
    assert_eq!(super::shown(&long).to_string(), format!("{exact}..."));
    let hostile = "\n".repeat(1 << 20);
    let line = super::shown(&hostile).to_string();
    assert_eq!(line, format!("{}...", "\\n".repeat(super::SHOWN_TEXT)));
}

#[test]
fn non_utf8_binary_object_guid_values_are_sized_and_reserved_by_hex_length() {
    let raw = [0xff_u8; 16];
    let vals_list = [tlv(0x04, &raw), tlv(0x04, &raw), tlv(0x04, &raw)].concat();
    let expected_cost = 2 * (super::PER_STRING + 32);
    assert_eq!(
        super::count_retained_values(&vals_list, 10, expected_cost, true),
        2
    );

    let entry_attrs = attr(b"objectGUID", &[&raw[..], &raw[..], &raw[..]]);
    let m = msg(
        2,
        &tlv(
            0x64,
            &[tlv(0x04, b"uid=alice,dc=x"), tlv(0x30, &entry_attrs)].concat(),
        ),
    );
    let mut notes = Notes::default();
    let (mut budget, mut warned) = (DECODE_BUDGET, 0);
    let Ok(Message {
        reply: Reply::Entry(entry),
        ..
    }) = super::decode_filtered(&m, &mut budget, &mut warned, &mut notes, &|name| {
        name.eq_ignore_ascii_case("objectGUID")
    })
    else {
        panic!("expected SearchResultEntry");
    };
    assert_eq!(entry.attrs["objectGUID"].len(), 3);
    assert_eq!(entry.attrs["objectGUID"].capacity(), 3);
}
