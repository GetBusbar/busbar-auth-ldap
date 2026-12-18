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
use busbar_plugin_sdk::need::{need_status, op, open_flag};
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
    /// Answer every OPEN after the first as the pooled connection handed back (REUSED), as core's pool does.
    pooled: bool,
    opened: bool,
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
            pooled: false,
            opened: false,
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
            Some(op::OPEN) => {
                let flags = if self.pooled && self.opened {
                    open_flag::REUSED
                } else {
                    0
                };
                self.opened = true;
                res(op::OPEN, 0, 7, flags, &[], &9u64.to_le_bytes())
            }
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
    // Search-then-bind: service secret, search, user bind, group read, service re-bind, pooled close, admitted
    // with `role_from: dn` roles; then the pooled connection reused as the service account (no service bind),
    // admitted again. The search reads the same immutable id the post-bind read does, so continuity holds.
    let found = [
        entry(
            2,
            "uid=alice,ou=people,dc=example",
            &[("entryUUID", &[UUID])],
        ),
        done(2, 0),
    ]
    .concat();
    let mut pooled = Directory::new(
        "svcpw",
        vec![
            bind_response(1, 0),
            found.clone(),
            bind_response(3, 0),
            user_entry(4),
            bind_response(5, 0),
            [
                entry(
                    1,
                    "uid=alice,ou=people,dc=example",
                    &[("entryUUID", &[UUID])],
                ),
                done(1, 0),
            ]
            .concat(),
            bind_response(2, 0),
            user_entry(3),
            bind_response(4, 0),
        ],
    );
    pooled.pooled = true;
    let admitted = run(SEARCH, &[alice(), alice()], pooled);
    assert!(
        admitted.contains("\nlogin.0.13 0 ") && admitted.contains("\nlogin.1.11 0 "),
        "the search-then-bind happy path admits both logins:\n{admitted}"
    );
    wire += &admitted;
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
    let ambiguous = run(
        SEARCH,
        &[alice()],
        Directory::new(
            "svcpw",
            vec![
                bind_response(1, 0),
                [
                    entry(
                        2,
                        "uid=alice,ou=people,dc=example",
                        &[("entryUUID", &[UUID])],
                    ),
                    entry(2, "uid=bob,dc=example", &[]),
                    done(2, 0),
                ]
                .concat(),
                bind_response(3, 49),
            ],
        ),
    );
    assert!(
        ambiguous.contains("\nlogin.0.9 1 "),
        "ambiguous search ends in bad credential:\n{ambiguous}"
    );
    wire += &ambiguous;
    let unknown = run(
        SEARCH,
        &[alice()],
        Directory::new(
            "svcpw",
            vec![bind_response(1, 0), done(2, 0), bind_response(3, 49)],
        ),
    );
    assert!(
        unknown.contains("\nlogin.0.9 1 "),
        "unknown user ends in bad credential:\n{unknown}"
    );
    wire += &unknown;
    // A 1.5.5 settings bag (literal password, timeout, StartTLS) and its StartTLS upgrade.
    let legacy = run(
        LEGACY,
        &[alice()],
        Directory::new(
            "",
            vec![
                start_tls_response(1),
                bind_response(2, 0),
                [
                    entry(
                        3,
                        "uid=alice,ou=people,dc=example",
                        &[("entryUUID", &[UUID])],
                    ),
                    done(3, 0),
                ]
                .concat(),
                bind_response(4, 0),
                user_entry(5),
                bind_response(6, 0),
            ],
        ),
    );
    assert!(
        legacy.contains("\nlogin.0.15 0 "),
        "the legacy literal-password StartTLS instance admits:\n{legacy}"
    );
    wire += &legacy;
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

#[test]
fn pooled_starttls_connection_reuse_skips_starttls_and_service_bind() {
    use busbar_plugin_sdk::need::need_flag;

    const STARTTLS_SEARCH: &[u8] = br#"{"url":"ldap://dir.example","bind_dn_template":"x={username}","base_dn":"dc=example","user_search_filter":"(sAMAccountName={username})","bind_service_dn":"cn=svc,dc=example","bind_service_password":{"$secret":1},"start_tls":true}"#;
    let alice = || login(Some(b"alice"), Some(b"s3cret"));

    let mut reads: VecDeque<Vec<u8>> = VecDeque::from([
        // Login 0 (fresh connection): StartTLS, service bind, user search, user bind, group read, service rebind.
        start_tls_response(1),
        bind_response(2, 0),
        [
            entry(
                3,
                "uid=alice,ou=people,dc=example",
                &[("entryUUID", &[UUID])],
            ),
            done(3, 0),
        ]
        .concat(),
        bind_response(4, 0),
        user_entry(5),
        bind_response(6, 0),
        // Login 1 (reused + TLS_DONE): user search (id 1), user bind (id 2), group read (id 3), service rebind (id 4).
        [
            entry(
                1,
                "uid=alice,ou=people,dc=example",
                &[("entryUUID", &[UUID])],
            ),
            done(1, 0),
        ]
        .concat(),
        bind_response(2, 0),
        user_entry(3),
        bind_response(4, 0),
    ]);

    let mut open_count = 0_u32;
    let mut ops_per_login: Vec<Vec<u32>> = Vec::new();
    let mut writes_per_login: Vec<Vec<Vec<u8>>> = Vec::new();
    let mut close_flags: Vec<u32> = Vec::new();

    let transcript = golden::auth(
        &busbar_auth_ldap::PLUGIN,
        STARTTLS_SEARCH,
        &[alice(), alice()],
        |need| {
            let rec = Records::new(need)
                .map_while(Result::ok)
                .find(|r| r.tag == tag::NEED)
                .expect("a NEED record");
            let kind = u32::from_ne_bytes(rec.body[0..4].try_into().expect("op"));
            let flags = u32::from_ne_bytes(rec.body[4..8].try_into().expect("flags"));
            let len0 = u32::from_ne_bytes(rec.body[32..36].try_into().expect("len0")) as usize;
            let arg0 = &rec.body[48..48 + len0];

            if !matches!(kind, op::SECRET | op::OPEN) {
                if let Some(ops) = ops_per_login.last_mut() {
                    ops.push(kind);
                }
            }

            match kind {
                op::SECRET => res(op::SECRET, 0, 0, 0, b"svcpw", &[]),
                op::OPEN => {
                    open_count += 1;
                    ops_per_login.push(vec![op::OPEN]);
                    writes_per_login.push(Vec::new());
                    let open_flags = if open_count == 1 {
                        0
                    } else {
                        open_flag::REUSED | open_flag::TLS_DONE
                    };
                    res(
                        op::OPEN,
                        0,
                        u64::from(open_count + 6),
                        open_flags,
                        &[],
                        &9u64.to_le_bytes(),
                    )
                }
                op::WRITE => {
                    writes_per_login
                        .last_mut()
                        .expect("open before write")
                        .push(arg0.to_vec());
                    res(op::WRITE, 0, 0, 0, &[], &[])
                }
                op::READ => match reads.pop_front() {
                    Some(bytes) => res(op::READ, 0, 0, 0, &bytes, &[]),
                    None => res(op::READ, 0, 0, 1, &[], &[]),
                },
                op::CLOSE => {
                    close_flags.push(flags);
                    res(op::CLOSE, 0, 0, 0, &[], &[])
                }
                other => res(other, 0, 0, 0, &[], &[]),
            }
        },
    );

    assert!(reads.is_empty(), "every scripted LDAP reply was consumed");
    assert_eq!(open_count, 2);
    assert_eq!(ops_per_login.len(), 2);
    assert!(
        ops_per_login[0].contains(&op::STARTTLS),
        "first login upgrades with StartTLS: {:?}",
        ops_per_login[0]
    );
    assert!(
        !ops_per_login[1].contains(&op::STARTTLS),
        "reused TLS_DONE login skips StartTLS: {:?}",
        ops_per_login[1]
    );
    assert_eq!(writes_per_login[0].len(), 6);
    assert_eq!(writes_per_login[1].len(), 4);
    assert_eq!(close_flags.len(), 2);
    assert_ne!(close_flags[0] & need_flag::REUSABLE, 0);
    assert_ne!(close_flags[1] & need_flag::REUSABLE, 0);
    assert!(
        transcript
            .lines()
            .any(|l| l.starts_with("login.0.") && l.contains(" 0 ")),
        "first login admitted:\n{transcript}"
    );
    assert!(
        transcript
            .lines()
            .any(|l| l.starts_with("login.1.") && l.contains(" 0 ")),
        "second login admitted:\n{transcript}"
    );
}
