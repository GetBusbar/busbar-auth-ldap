// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, every credential login with its SECRET, OPEN, WRITE, READ and CLOSE NEEDs: a direct
//! bind, a search-then-bind, each refusal and outage) was recorded from the image before its port to the typed
//! interface, and the image must answer exactly it. A changed byte fails here with the transcript. The directory is
//! scripted: `Directory` answers each NEED by its op and hands the next canned LDAP message(s) to each READ.

mod golden;

use std::collections::VecDeque;

use busbar_plugin_sdk::auth::{self as aw, tag as atag};
use busbar_plugin_sdk::codec;
use busbar_plugin_sdk::need::{need_status, op};
use busbar_plugin_sdk::records::{tag, Records, Reply, Writer};
use golden::AuthCall;

const DIRECT: &[u8] = br#"{"url":"ldaps://dir.example:636","bind_dn_template":"uid={username},ou=people,dc=example","base_dn":"dc=example"}"#;
const SEARCH: &[u8] = br#"{"url":"ldaps://dir.example","bind_dn_template":"x={username}","base_dn":"dc=example","user_search_filter":"(sAMAccountName={username})","bind_service_dn":"cn=svc,dc=example","bind_service_password":{"$secret":1},"group_attr":"memberOf","role_from":"dn"}"#;
const LEGACY: &[u8] = br#"{"url":"ldap://dir.example","bind_dn_template":"x={username}","base_dn":"dc=example","user_search_filter":"sAMAccountName={username}","bind_service_dn":"cn=svc,dc=example","bind_service_password":"svcpw","timeout_secs":20,"allow_insecure_transport":true,"start_tls":true}"#;
const PLAIN: &[u8] = br#"{"url":"ldap://dir.example:3389","bind_dn_template":"uid={username},dc=example","base_dn":"dc=example","subject_attribute":"entryUUID"}"#;

/// One BER element.
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        n if n < 128 => out.push(n as u8),
        n if n < 256 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(body);
    out
}

fn octet(text: &str) -> Vec<u8> {
    tlv(0x04, text.as_bytes())
}

fn message(id: u8, op: Vec<u8>) -> Vec<u8> {
    tlv(0x30, &[tlv(0x02, &[id]), op].concat())
}

fn result_body(rc: u8) -> Vec<u8> {
    [tlv(0x0a, &[rc]), octet(""), octet("")].concat()
}

fn bind_response(id: u8, rc: u8) -> Vec<u8> {
    message(id, tlv(0x61, &result_body(rc)))
}

fn done(id: u8, rc: u8) -> Vec<u8> {
    message(id, tlv(0x65, &result_body(rc)))
}

fn start_tls_response(id: u8) -> Vec<u8> {
    let name = tlv(0x8a, b"1.3.6.1.4.1.1466.20037");
    message(id, tlv(0x78, &[result_body(0), name].concat()))
}

/// A SearchResultEntry for `dn` with these attributes.
fn entry(id: u8, dn: &str, attrs: &[(&str, &[&str])]) -> Vec<u8> {
    let list: Vec<u8> = attrs
        .iter()
        .flat_map(|(name, values)| {
            let values: Vec<u8> = values.iter().flat_map(|v| octet(v)).collect();
            tlv(0x30, &[octet(name), tlv(0x31, &values)].concat())
        })
        .collect();
    message(id, tlv(0x64, &[octet(dn), tlv(0x30, &list)].concat()))
}

const UUID: &str = "6d6e1a02-0000-4000-8000-000000000001";

fn user_entry(id: u8) -> Vec<u8> {
    [
        entry(
            id,
            "uid=alice,ou=people,dc=example",
            &[
                (
                    "memberOf",
                    &[
                        "CN=Engineers,OU=Groups,DC=example",
                        "cn=ops\\, east,ou=groups,dc=example",
                    ],
                ),
                ("entryUUID", &[UUID]),
            ],
        ),
        done(id, 0),
    ]
    .concat()
}

/// A scripted directory: answers each NEED by its op; each READ takes the next canned chunk, then EOF.
struct Directory {
    secret: &'static str,
    reads: VecDeque<Vec<u8>>,
    open_status: u32,
}

/// One NEED_RES record: op, status, a, b, data0, data1 (raw), as core's need router writes it.
fn res(op: u32, status: u32, a: u64, b: u64, data0: &[u8], data1: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&tag::NEED_RES.to_ne_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&((40 + data0.len() + data1.len()) as u32).to_ne_bytes());
    for word in [op, status] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for word in [a, b] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for len in [data0.len(), data1.len()] {
        out.extend_from_slice(&(len as u32).to_ne_bytes());
    }
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(data0);
    out.extend_from_slice(data1);
    out.resize(out.len().next_multiple_of(8), 0);
    out
}

impl Directory {
    fn new(secret: &'static str, reads: Vec<Vec<u8>>) -> Self {
        Directory {
            secret,
            reads: reads.into(),
            open_status: 0,
        }
    }

    fn answer(&mut self, need: &[u8]) -> Vec<u8> {
        let wanted = Records::new(need)
            .map_while(Result::ok)
            .find(|rec| rec.tag == tag::NEED)
            .map(|rec| u32::from_ne_bytes(rec.body[..4].try_into().expect("an op")));
        match wanted {
            Some(op::SECRET) => res(op::SECRET, 0, 0, 0, self.secret.as_bytes(), &[]),
            Some(op::OPEN) if self.open_status != 0 => {
                res(op::OPEN, self.open_status, 0, 0, &[], &[])
            }
            Some(op::OPEN) => res(op::OPEN, 0, 7, 0, &[], &9u64.to_le_bytes()),
            Some(op::READ) => match self.reads.pop_front() {
                Some(bytes) => res(op::READ, 0, 0, 0, &bytes, &[]),
                None => res(op::READ, 0, 0, 1, &[], &[]),
            },
            Some(other) => res(other, 0, 0, 0, &[], &[]),
            None => Vec::new(),
        }
    }
}

fn login(user: Option<&[u8]>, password: Option<&[u8]>) -> AuthCall<'static> {
    let mut r = Reply::new();
    if let Some(user) = user {
        r.put(atag::L_USERNAME, user).expect("a record");
    }
    if let Some(password) = password {
        r.put(atag::L_PASSWORD, password).expect("a record");
    }
    AuthCall::Login(aw::LOGIN_CREDENTIAL, r.as_bytes().to_vec())
}

fn run(settings: &[u8], calls: &[AuthCall], mut dir: Directory) -> String {
    golden::auth(&busbar_auth_ldap::PLUGIN, settings, calls, move |need| {
        dir.answer(need)
    })
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let alice = || login(Some(b"alice"), Some(b"s3cret"));
    let mut wire = String::new();
    // Direct bind: admitted; wrong password; no memberOf; no immutable id; a refused group read; EOF.
    wire += &run(
        DIRECT,
        &[alice()],
        Directory::new("", vec![bind_response(1, 0), user_entry(2)]),
    );
    wire += &run(
        DIRECT,
        &[alice()],
        Directory::new("", vec![bind_response(1, 49)]),
    );
    wire += &run(
        DIRECT,
        &[alice()],
        Directory::new(
            "",
            vec![
                bind_response(1, 0),
                [
                    entry(
                        2,
                        "uid=alice,ou=people,dc=example",
                        &[("entryUUID", &[UUID])],
                    ),
                    done(2, 0),
                ]
                .concat(),
            ],
        ),
    );
    wire += &run(
        DIRECT,
        &[alice()],
        Directory::new(
            "",
            vec![
                bind_response(1, 0),
                [
                    entry(
                        2,
                        "uid=alice,ou=people,dc=example",
                        &[("memberOf", &["CN=a,DC=x"])],
                    ),
                    done(2, 0),
                ]
                .concat(),
            ],
        ),
    );
    wire += &run(
        DIRECT,
        &[alice()],
        Directory::new("", vec![bind_response(1, 0), done(2, 50)]),
    );
    wire += &run(DIRECT, &[alice()], Directory::new("", vec![]));
    wire += &run(
        DIRECT,
        &[alice()],
        Directory::new("", vec![bind_response(1, 0), vec![0xff, 0xff]]),
    );
    // The unserved Verify carries alice's Basic credential, encoded here from the login above (no encoded credential
    // is committed).
    let basic = format!("Basic {}", codec::base64_encode(b"alice:s3cret"));
    // Refused before any directory step, and a step this plugin does not serve.
    wire += &run(
        DIRECT,
        &[
            login(None, Some(b"x")),
            login(Some(b"alice"), None),
            login(Some(b"alice"), Some(b"")),
            login(Some(b"alice"), Some(b"a\x01b")),
            login(Some(b"al\xffice"), Some(b"x")),
            login(Some(b"al,ice"), Some(b"x")),
            AuthCall::Login(aw::LOGIN_BEGIN, Vec::new()),
            // Verify and refresh are not served: each is refused as unsupported.
            AuthCall::Verify {
                method: "GET",
                path: "/v1/x",
                authority: "api.example",
                headers: &[("authorization", basic.as_bytes())],
                body: b"",
                issued: b"",
                flags: 0,
                now_s: 1_800_000_000,
            },
            AuthCall::Refresh,
        ],
        Directory::new("", vec![]),
    );
    let mut denied = Directory::new("", vec![]);
    denied.open_status = need_status::DENIED;
    wire += &run(DIRECT, &[alice()], denied);
    wire += &run(
        PLAIN,
        &[alice()],
        Directory::new("", vec![bind_response(1, 0), user_entry(2)]),
    );
    // Search-then-bind: service secret, search, user bind, group read, service re-bind, pooled close.
    let found = [entry(2, "uid=alice,ou=people,dc=example", &[]), done(2, 0)].concat();
    wire += &run(
        SEARCH,
        &[alice(), alice()],
        Directory::new(
            "svcpw",
            vec![
                bind_response(1, 0),
                found.clone(),
                bind_response(3, 0),
                user_entry(4),
                bind_response(5, 0),
            ],
        ),
    );
    wire += &run(
        SEARCH,
        &[alice()],
        Directory::new(
            "svcpw",
            vec![bind_response(1, 0), found.clone(), bind_response(3, 49)],
        ),
    );
    wire += &run(
        SEARCH,
        &[alice()],
        Directory::new("svcpw", vec![bind_response(1, 49)]),
    );
    wire += &run(SEARCH, &[alice()], Directory::new("", vec![]));
    wire += &run(
        SEARCH,
        &[alice()],
        Directory::new(
            "svcpw",
            vec![
                bind_response(1, 0),
                [
                    found.clone(),
                    entry(2, "uid=bob,dc=example", &[]),
                    done(2, 0),
                ]
                .concat(),
            ],
        ),
    );
    wire += &run(
        SEARCH,
        &[alice()],
        Directory::new("svcpw", vec![bind_response(1, 0), done(2, 0)]),
    );
    // A 1.5.5 settings bag (literal password, timeout, StartTLS) and its StartTLS upgrade.
    wire += &run(
        LEGACY,
        &[alice()],
        Directory::new(
            "",
            vec![start_tls_response(1), bind_response(2, 0), found.clone()],
        ),
    );
    for refused in [
        br#"{}"#.as_slice(),
        br#"{"url":"http://x","bind_dn_template":"uid={username}","base_dn":"x"}"#,
        br#"{"url":"ldaps://x","bind_dn_template":"nodn","base_dn":"x"}"#,
        br#"{"url":"ldaps://x","bind_dn_template":"uid={username}","base_dn":"x","ca_cert_pem":"pem"}"#,
        br#"{"url":"ldaps://x","bind_dn_template":"uid={username}","base_dn":"x","subject_attribute":"dn"}"#,
        br#"{"url":"ldaps://x","bind_dn_template":"uid={username}","base_dn":"x","group_attr":""}"#,
        br#"[]"#,
    ] {
        wire += &run(refused, &[], Directory::new("", vec![]));
    }
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
