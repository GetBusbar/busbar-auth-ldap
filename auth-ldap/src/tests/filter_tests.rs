// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! RFC 4515 filters encoded as LDAP BER, including the filters this module sends (the group read,
//! an escaped search-then-bind username, an AD in-chain rule). The standard vectors retain their
//! historical oracle bytes; bare items are rejected by the current grammar.

use super::{encode, PARSE_ERROR};
use crate::escape_filter_value as escape_filter;

fn ber(filter: &str) -> Vec<u8> {
    encode(filter).unwrap_or_else(|e| panic!("{filter}: {e}"))
}

#[test]
fn greater_or_equal_and_approx_encode_their_own_choice() {
    assert_eq!(ber("(a>=2)"), b"\xa5\x06\x04\x01a\x04\x012");
    assert_eq!(ber("(a~=2)"), b"\xa8\x06\x04\x01a\x04\x012");
    assert_eq!(ber("(a<=2)"), b"\xa6\x06\x04\x01a\x04\x012");
}

#[test]
fn standard_filter_vectors_encode_as_ldap_ber() {
    let vectors: [(&str, &[u8]); 16] = [
        ("(a=v)", b"\xa3\x06\x04\x01a\x04\x01v"),
        ("(a<=2)", b"\xa6\x06\x04\x01a\x04\x012"),
        ("(a=*)", b"\x87\x01a"),
        ("(a=*v)", b"\xa4\x08\x04\x01a0\x03\x82\x01v"),
        ("(a=v*)", b"\xa4\x08\x04\x01a0\x03\x80\x01v"),
        ("(a=v*x*y)", b"\xa4\x0e\x04\x01a0\t\x80\x01v\x81\x01x\x82\x01y"),
        ("(a=v\\2ax)", b"\xa3\x08\x04\x01a\x04\x03v*x"),
        ("(2.5.4.3=v)", b"\xa3\x0c\x04\x072.5.4.3\x04\x01v"),
        ("(2.5.4.0=top)", b"\xa3\x0e\x04\x072.5.4.0\x04\x03top"),
        (
            "(&(a=v)(b=x)(!(c=y)))",
            b"\xa0\x1a\xa3\x06\x04\x01a\x04\x01v\xa3\x06\x04\x01b\x04\x01x\xa2\x08\xa3\x06\x04\x01c\x04\x01y",
        ),
        ("(ou:dn:=People)", b"\xa9\x0f\x82\x02ou\x83\x06People\x84\x01\xff"),
        ("(cn:2.5.13.5:=J D)", b"\xa9\x13\x81\x082.5.13.5\x82\x02cn\x83\x03J D"),
        ("(:2.5.13.5:=x)", b"\xa9\x0d\x81\x082.5.13.5\x83\x01x"),
        ("(:dn:2.5.13.5:=x)", b"\xa9\x10\x81\x082.5.13.5\x83\x01x\x84\x01\xff"),
        (
            "(cn:dn:2.5.13.5:=x)",
            b"\xa9\x14\x81\x082.5.13.5\x82\x02cn\x83\x01x\x84\x01\xff",
        ),
        ("(a=\u{107})", b"\xa3\x07\x04\x01a\x04\x02\xc4\x87"),
    ];
    for (filter, bytes) in vectors {
        assert_eq!(ber(filter), bytes, "{filter}");
    }
}

#[test]
fn adjacent_wildcards_encode_empty_substring_any() {
    let vectors: [(&str, &[u8]); 3] = [
        ("(a=f**)", b"\xa4\x0a\x04\x01a\x30\x05\x80\x01f\x81\x00"),
        ("(a=**)", b"\xa4\x07\x04\x01a\x30\x02\x81\x00"),
        (
            "(a=x**y)",
            b"\xa4\x0d\x04\x01a\x30\x08\x80\x01x\x81\x00\x82\x01y",
        ),
    ];
    for (filter, bytes) in vectors {
        assert_eq!(ber(filter), bytes, "{filter}");
    }
}

#[test]
fn malformed_filters_are_refused() {
    for filter in [
        "(&)",
        "(|)",
        "(&(|))",
        "(a=v)garbage",
        "(a=v\\2)",
        "(a=v\\0x)",
        "(2.5.04.0=top)",
        "",
        "()",
        "(a=v",
        "(&(a=v)x)",
        "(!(a=v)(b=w))",
        "(=v)",
        "(-a=v)",
        "(a=v(x)",
    ] {
        assert_eq!(encode(filter), Err(PARSE_ERROR), "{filter:?}");
    }
}

#[test]
fn a_filter_requires_outer_parentheses() {
    for item in [
        "uid=alice",
        "uid=*",
        "uid=al*ce",
        "uid>=alice",
        "uid:dn:=alice",
    ] {
        assert_eq!(encode(item), Err(PARSE_ERROR), "{item:?}");
        assert!(encode(&format!("({item})")).is_ok(), "{item:?}");
    }
}

#[test]
fn the_filters_this_module_sends_encode() {
    assert_eq!(
        ber("(objectClass=*)"),
        [&b"\x87\x0b"[..], &b"objectClass"[..]].concat()
    );

    let mut rule = Vec::new();
    crate::ber::tlv(&mut rule, 0x81, b"1.2.840.113556.1.4.1941");
    crate::ber::tlv(&mut rule, 0x82, b"memberOf");
    crate::ber::tlv(&mut rule, 0x83, b"cn=g,dc=x");
    assert_eq!(
        ber("(memberOf:1.2.840.113556.1.4.1941:=cn=g,dc=x)"),
        crate::ber::element(0xa9, &rule)
    );

    assert_eq!(ber("(cn;lang-en=x)")[..4], [0xa3, 0x0f, 0x04, 0x0a]);
}

/// The search-then-bind username as applied: `escape_filter` neutralises every metacharacter, and
/// the encoded filter carries the hostile bytes back as plain value bytes (an equality, never a
/// substrings or a second filter).
#[test]
fn an_escaped_username_is_one_equality_value() {
    let hostile = "a*)(uid=*))(|(uid=*\\\0";
    let filter = format!("(sAMAccountName={})", escape_filter(hostile));
    let got = ber(&filter);
    let mut want = Vec::new();
    crate::ber::tlv(&mut want, 0x04, b"sAMAccountName");
    crate::ber::tlv(&mut want, 0x04, hostile.as_bytes());
    assert_eq!(got, crate::ber::element(0xa3, &want));
}

#[test]
fn nesting_deeper_than_32_levels_is_refused() {
    let nested = |levels: usize| {
        format!(
            "{}(uid=alice){}",
            "(!".repeat(levels - 1),
            ")".repeat(levels - 1)
        )
    };
    assert!(super::encode(&nested(32)).is_ok(), "32 levels parse");
    assert_eq!(super::encode(&nested(33)), Err(super::PARSE_ERROR));
    let and = format!("{}(uid=alice){}", "(&".repeat(40), ")".repeat(40));
    assert_eq!(super::encode(&and), Err(super::PARSE_ERROR));
    assert_eq!(super::encode(&nested(200_000)), Err(super::PARSE_ERROR));
}

#[test]
fn a_matching_rule_starting_with_dn_is_not_the_dn_flag() {
    let encoded = super::encode("(cn:dnMatch:=value)").expect("valid matching rule");
    let mut content = Vec::new();
    crate::ber::tlv(&mut content, 0x81, b"dnMatch");
    crate::ber::tlv(&mut content, 0x82, b"cn");
    crate::ber::tlv(&mut content, 0x83, b"value");
    assert_eq!(encoded, crate::ber::element(0xa9, &content));
    let no_attr = super::encode("(:dnMatch:=value)").expect("rule without attribute");
    let mut content = Vec::new();
    crate::ber::tlv(&mut content, 0x81, b"dnMatch");
    crate::ber::tlv(&mut content, 0x83, b"value");
    assert_eq!(no_attr, crate::ber::element(0xa9, &content));
}

#[test]
fn a_lone_dn_token_without_an_attribute_names_the_matching_rule() {
    let encoded = ber("(:dn:=example)");
    let (content, tail) = crate::ber::expect(&encoded, 0xa9, "matching rule assertion").unwrap();
    let (rule, content) = crate::ber::expect(content, 0x81, "rule").unwrap();
    let (value, content) = crate::ber::expect(content, 0x83, "value").unwrap();
    assert_eq!((rule, value), (&b"dn"[..], &b"example"[..]));
    assert!(content.is_empty() && tail.is_empty());
}

#[test]
fn a_numeric_oid_has_at_least_two_components() {
    assert_eq!(encode("(1=value)"), Err(PARSE_ERROR));
    assert!(encode("(1.2=value)").is_ok());
}

/// RFC 4515 §3's `dnattrs = COLON "dn"` is an ABNF quoted string, so case-insensitive (RFC 5234
/// §2.3): `:DN:` and `:Dn:` mark dnAttributes exactly as `:dn:` does, never a rule named `DN`.
#[test]
fn the_dn_attributes_marker_is_case_insensitive() {
    for (upper, lower) in [
        ("(ou:DN:=People)", "(ou:dn:=People)"),
        ("(ou:Dn:2.5.13.5:=x)", "(ou:dn:2.5.13.5:=x)"),
        ("(:DN:2.5.13.5:=x)", "(:dn:2.5.13.5:=x)"),
    ] {
        assert_eq!(ber(upper), ber(lower), "{upper}");
    }
    let rule = ber("(cn:DNMatch:=value)");
    assert_eq!(
        rule, b"\xa9\x14\x81\x07DNMatch\x82\x02cn\x83\x05value",
        "a rule whose name begins with DN stays a rule, with no dnAttributes"
    );
}
