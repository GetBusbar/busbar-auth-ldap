// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ONE LOGIN'S CONVERSATION over a scripted stream that plays the directory (`futures::executor::block_on`
//! drives the async logic). The bytes that reach the stream are the codec's, each request exactly once;
//! `ldap://` with `start_tls` secures after the extended response; `ldaps://` is the host's from the first byte
//! (the stream is never asked); and the signed differences fail closed as an outage. A pooled connection's bind
//! identity decides whether the service bind is made (IF §6.1) and whether the connection may be handed back.

use std::collections::VecDeque;

use futures::executor::block_on;

use super::{
    any_attribute, read_url, Bound, Op, Over, Security, Stream, MAX_MESSAGES, OP_BYTES_CAP,
};
use crate::notes::Notes;
use crate::{ber, codec, Io, LdapBackend, LdapConfig, LdapModule, Login, SearchScope};
use busbar_plugin_sdk::secure::SecureVec;

/// Where the directory is, as owned text: the stream's target and how it is secured (the form the
/// tests read a URL in).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Endpoint {
    /// `host:port` (`[v6]:port` for an IPv6 literal).
    target: String,
    /// The host alone.
    host: String,
    /// How the stream is secured.
    security: Security,
}

impl Endpoint {
    /// Read a URL as `read_url` does.
    ///
    /// # Errors
    /// As `read_url`.
    fn parse(url: &str, start_tls: bool) -> Result<Self, String> {
        let url = read_url(url, start_tls).map_err(str::to_string)?;
        // `host:port`, `[v6]:port` for an IPv6 literal.
        let target = if url.host.contains(':') {
            format!("[{}]:{}", url.host, url.port)
        } else {
            format!("{}:{}", url.host, url.port)
        };
        Ok(Self {
            target,
            host: url.host.to_string(),
            security: url.security,
        })
    }
}

/// THE DIRECTORY, as a stream: `replies` are handed out in order (one per read, `chunk` bytes at a time when
/// set); once they run out the far end has closed.
#[derive(Default)]
struct Directory {
    replies: VecDeque<Vec<u8>>,
    written: Vec<u8>,
    written_at_first_read: Option<usize>,
    secured: u32,
    chunk: Option<usize>,
    read_max: Vec<u32>,
    secure_error: Option<Io>,
    write_error: Option<Io>,
    eof_with_last_reply: bool,
    read_error: Option<Io>,
}

impl Directory {
    fn new(replies: Vec<Vec<u8>>) -> Self {
        Self {
            replies: replies.into_iter().collect(),
            ..Self::default()
        }
    }
}

impl Stream for Directory {
    async fn write(&mut self, bytes: &[u8]) -> Result<(), Io> {
        if let Some(e) = self.write_error.clone() {
            return Err(e);
        }
        self.written.extend_from_slice(bytes);
        Ok(())
    }

    async fn read(&mut self, buf: &mut SecureVec, max: u32) -> Result<bool, Io> {
        self.written_at_first_read.get_or_insert(self.written.len());
        self.read_max.push(max);
        let Some(mut next) = self.replies.pop_front() else {
            return self.read_error.take().map_or(Ok(true), Err);
        };
        let n = next
            .len()
            .min(max as usize)
            .min(self.chunk.unwrap_or(usize::MAX));
        buf.extend_from_slice(&next[..n]);
        if n < next.len() {
            next.drain(..n);
            self.replies.push_front(next);
        }
        Ok(self.eof_with_last_reply && self.replies.is_empty())
    }

    async fn secure(&mut self) -> Result<(), Io> {
        if let Some(e) = self.secure_error.take() {
            return Err(e);
        }
        self.secured += 1;
        Ok(())
    }
}

fn message(id: i64, op: Vec<u8>) -> Vec<u8> {
    let mut content = Vec::new();
    ber::int(&mut content, ber::INTEGER, id);
    content.extend_from_slice(&op);
    ber::element(ber::SEQUENCE, &content)
}

fn result(rc: i64) -> Vec<u8> {
    let mut r = Vec::new();
    ber::int(&mut r, ber::ENUMERATED, rc);
    ber::tlv(&mut r, ber::OCTET_STRING, b"");
    ber::tlv(&mut r, ber::OCTET_STRING, b"");
    r
}

fn bind_response(id: i64, rc: i64) -> Vec<u8> {
    message(id, ber::element(0x61, &result(rc)))
}

fn done(id: i64, rc: i64) -> Vec<u8> {
    message(id, ber::element(0x65, &result(rc)))
}

fn extended(id: i64, rc: i64) -> Vec<u8> {
    message(id, ber::element(0x78, &result(rc)))
}

fn entry(id: i64, dn: &str, attr: &str, values: &[&str]) -> Vec<u8> {
    let mut vals = Vec::new();
    for v in values {
        ber::tlv(&mut vals, ber::OCTET_STRING, v.as_bytes());
    }
    let mut a = Vec::new();
    ber::tlv(&mut a, ber::OCTET_STRING, attr.as_bytes());
    ber::tlv(&mut a, ber::SET, &vals);
    let mut op = Vec::new();
    ber::tlv(&mut op, ber::OCTET_STRING, dn.as_bytes());
    ber::tlv(&mut op, ber::SEQUENCE, &ber::element(ber::SEQUENCE, &a));
    message(id, ber::element(0x64, &op))
}

const ALICE: &str = "uid=alice,ou=people,dc=corp,dc=example";

/// The BIND message as the wire carries it.
fn bind(id: i32, dn: &str, password: &str) -> Vec<u8> {
    codec::simple_bind(id, dn, &SecureVec::from(password.as_bytes()))
        .expect("encodes bind")
        .as_slice()
        .to_vec()
}

fn module(url: &str, extra: serde_json::Value) -> LdapModule {
    let mut cfg = serde_json::json!({
        "url": url,
        "bind_dn_template": "uid={username},ou=people,dc=corp,dc=example",
        "base_dn": "dc=corp,dc=example",
    });
    if let (Some(c), Some(e)) = (cfg.as_object_mut(), extra.as_object()) {
        c.extend(e.clone());
    }
    let cfg: LdapConfig = serde_json::from_value(cfg).expect("config parses");
    LdapModule::new(cfg).expect("config is valid")
}

/// The search-then-bind module over `url`.
fn search_module(url: &str) -> LdapModule {
    module(
        url,
        serde_json::json!({
            "user_search_filter": "(uid={username})",
            "bind_service_dn": "cn=svc,dc=corp,dc=example",
            "bind_service_password": "svc-pw",
        }),
    )
}

/// What one login came to: its answer, the stream it ran over, and how the connection ended.
struct Run {
    login: Login,
    dir: Directory,
    reusable: bool,
    bound: Bound,
    notes: Notes,
}

/// One login of `alice` with `password` over `dir`, on a connection that arrived `bound`.
fn login_bound(m: &LdapModule, dir: Directory, password: &str, bound: Bound) -> Run {
    let url = m.url();
    let service = match &m.config().bind_service_password {
        Some(crate::ServicePassword::Literal(text)) => text.clone(),
        _ => SecureVec::new(),
    };
    let mut over = Over::new(dir, url.security, false, bound);
    let login = block_on(m.login(
        &mut over,
        Some("alice"),
        Some(&SecureVec::from(password.as_bytes())),
        &service,
    ));
    let (reusable, bound) = (over.reusable(), over.bound);
    let notes = over.take_notes();
    Run {
        login,
        dir: over.into_stream(),
        reusable,
        bound,
        notes,
    }
}

fn login(m: &LdapModule, dir: Directory, password: &str) -> Run {
    login_bound(m, dir, password, Bound::Unknown)
}

fn direct_bytes(group_attr: &str) -> Vec<u8> {
    [
        bind(1, ALICE, "pw"),
        codec::search(
            2,
            ALICE,
            codec::SCOPE_BASE,
            "(objectClass=*)",
            &[group_attr, "entryUUID", "objectGUID", "nsUniqueId"],
        )
        .unwrap(),
        codec::unbind(3),
    ]
    .concat()
}

/// Alice's `entryUUID`.
const UUID: &str = "0b5c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3";

/// Message `id` answering Alice's entry with her `entryUUID` alone.
fn bound_entry(id: i64) -> Vec<u8> {
    entry(id, ALICE, "entryUUID", &[UUID])
}

/// An entry under `dn` with these attributes, each with its values.
fn entry_attrs(id: i64, dn: &str, attrs: &[(&str, &[&str])]) -> Vec<u8> {
    let mut list = Vec::new();
    for (name, values) in attrs {
        let mut vals = Vec::new();
        for v in *values {
            ber::tlv(&mut vals, ber::OCTET_STRING, v.as_bytes());
        }
        let mut a = Vec::new();
        ber::tlv(&mut a, ber::OCTET_STRING, name.as_bytes());
        ber::tlv(&mut a, ber::SET, &vals);
        ber::tlv(&mut list, ber::SEQUENCE, &a);
    }
    let mut op = Vec::new();
    ber::tlv(&mut op, ber::OCTET_STRING, dn.as_bytes());
    ber::tlv(&mut op, ber::SEQUENCE, &list);
    message(id, ber::element(0x64, &op))
}

#[test]
fn a_direct_bind_identifies_with_its_groups() {
    let m = module("ldap://127.0.0.1:3389", serde_json::json!({}));
    let groups = ["cn=Engineers,ou=g,dc=corp", "cn=SRE,ou=g,dc=corp"];
    let dir = Directory::new(vec![
        bind_response(1, 0),
        entry_attrs(
            2,
            ALICE,
            &[("memberOf", &groups[..]), ("entryUUID", &[UUID][..])],
        ),
        done(2, 0),
    ]);
    let run = login(&m, dir, "pw");
    let Login::Identity(p) = run.login else {
        panic!("alice binds: {:?}", run.login);
    };
    assert_eq!(
        p.subject,
        format!("ldap-v2:{LOCAL_NAMESPACE}:entryuuid:{UUID}")
    );
    assert_eq!(p.roles, vec!["Engineers".to_string(), "SRE".to_string()]);
    assert_eq!(run.dir.written, direct_bytes("memberOf"));
    assert_eq!(
        run.dir.secured, 0,
        "plain ldap:// is never secured by the plugin"
    );
    assert!(
        !run.reusable,
        "a direct bind leaves the session bound as the user"
    );
}

#[test]
fn a_reply_split_across_reads_is_read_whole() {
    let m = module("ldap://127.0.0.1", serde_json::json!({}));
    let all = [bind_response(1, 0), bound_entry(2), done(2, 0)].concat();
    let replies: Vec<Vec<u8>> = all.chunks(2).map(<[u8]>::to_vec).collect();
    let run = login(&m, Directory::new(replies), "pw");
    assert!(matches!(run.login, Login::Identity(_)), "{:?}", run.login);
    let mut chunked = Directory::new(vec![all]);
    chunked.chunk = Some(1);
    assert!(matches!(login(&m, chunked, "pw").login, Login::Identity(_)));
}

#[test]
fn two_messages_in_one_read_are_both_read() {
    let m = module("ldap://127.0.0.1", serde_json::json!({}));
    let both = [bind_response(1, 0), bound_entry(2), done(2, 0)].concat();
    let run = login(&m, Directory::new(vec![both]), "pw");
    assert!(matches!(run.login, Login::Identity(_)), "{:?}", run.login);
}

#[test]
fn rc_49_is_a_bad_credential_and_another_code_an_outage() {
    let m = module("ldap://127.0.0.1", serde_json::json!({}));
    let run = login(&m, Directory::new(vec![bind_response(1, 49)]), "wrong");
    assert_eq!(run.login, Login::BadCredential);
    let run = login(&m, Directory::new(vec![bind_response(1, 52)]), "pw");
    assert!(matches!(run.login, Login::Outage(_)), "{:?}", run.login);
}

/// An AD lockout (`rc=49`, `data 775`) is still a bad credential to the user, and the operator's
/// `bind-account-locked` line names the code alone: neither the directory's diagnostic text nor the
/// matched DN nor the bound DN reaches a note. Another subcode (`data 52e`) makes no lockout line.
#[test]
fn an_ad_lockout_is_a_bad_credential_noted_without_the_directorys_text() {
    const MATCHED: &str = "CN=Alice Locked,OU=People,DC=corp,DC=example";
    let bind_response_with = |data: &str| {
        let text = format!(
            "80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, {data}, v4563\0"
        );
        let mut r = Vec::new();
        ber::int(&mut r, ber::ENUMERATED, 49);
        ber::tlv(&mut r, ber::OCTET_STRING, MATCHED.as_bytes());
        ber::tlv(&mut r, ber::OCTET_STRING, text.as_bytes());
        message(1, ber::element(0x61, &r))
    };
    let m = module("ldap://127.0.0.1", serde_json::json!({}));

    let run = login(
        &m,
        Directory::new(vec![bind_response_with("data 775")]),
        "pw",
    );
    assert_eq!(run.login, Login::BadCredential);
    assert_eq!(
        run.notes.count("bind-account-locked"),
        1,
        "{:?}",
        run.notes.lines()
    );
    for leaked in [
        "80090308",
        "LdapErr",
        "DSID-0C09042A",
        "AcceptSecurityContext",
        "data 775",
        "v4563",
        MATCHED,
        ALICE,
    ] {
        assert!(
            !run.notes.contains(leaked),
            "{leaked:?}: {:?}",
            run.notes.lines()
        );
    }

    let run = login(
        &m,
        Directory::new(vec![bind_response_with("data 52e")]),
        "pw",
    );
    assert_eq!(run.login, Login::BadCredential);
    assert!(
        !run.notes.contains("bind-account-locked"),
        "{:?}",
        run.notes.lines()
    );
}

/// A read of the bound entry refused for access (noSuchObject, insufficientAccessRights): both
/// search-then-bind (which must confirm post-bind immutable id continuity) and direct bind refuse
/// the login as a bad credential (never keyed on the DN or an unverified pre-bind subject).
#[test]
fn a_group_read_refused_for_access_refuses_the_login() {
    let s = search_module("ldap://127.0.0.1");
    for rc in [32_i64, 50] {
        let dir = Directory::new(vec![
            bind_response(1, 0),
            bound_entry(2),
            done(2, 0),
            bind_response(3, 0),
            done(4, rc),
            bind_response(5, 0),
        ]);
        let run = login(&s, dir, "pw");
        assert_eq!(run.login, Login::BadCredential, "rc {rc}");
        assert!(
            run.notes
                .contains("the subject cannot be confirmed, so the login is refused"),
            "{:?}",
            run.notes.lines()
        );
        assert!(
            run.notes.contains("subject_attribute=auto"),
            "{:?}",
            run.notes.lines()
        );
        assert!(
            run.notes.contains(&format!("rc={rc}")),
            "{:?}",
            run.notes.lines()
        );
        assert!(
            !run.notes.contains(ALICE),
            "operator log must not echo DN: {:?}",
            run.notes.lines()
        );
    }
    let m = module("ldap://127.0.0.1", serde_json::json!({}));
    for rc in [32_i64, 50] {
        let dir = Directory::new(vec![bind_response(1, 0), done(2, rc)]);
        let run = login(&m, dir, "pw");
        assert_eq!(run.login, Login::BadCredential, "rc {rc}");
        assert!(
            run.notes.contains("subject_attribute=auto"),
            "{:?}",
            run.notes.lines()
        );
        assert!(
            run.notes.contains(&format!("rc={rc}")),
            "{:?}",
            run.notes.lines()
        );
        assert!(
            !run.notes.contains(ALICE),
            "the DN leaked: {:?}",
            run.notes.lines()
        );
        assert_eq!(run.dir.written, direct_bytes("memberOf"), "rc {rc}");
    }
    for rc in [1_i64, 52, 53, 80] {
        let dir = Directory::new(vec![bind_response(1, 0), done(2, rc)]);
        assert!(
            matches!(login(&m, dir, "pw").login, Login::Outage(_)),
            "rc {rc}"
        );
    }
    let m = search_module("ldap://127.0.0.1");
    for rc in [32_i64, 50] {
        let dir = Directory::new(vec![bind_response(1, 0), done(2, rc)]);
        assert!(
            matches!(login(&m, dir, "pw").login, Login::Outage(_)),
            "user search rc {rc}"
        );
    }
}

#[test]
fn ldaps_is_the_hosts_and_the_stream_is_never_asked_to_secure() {
    let m = module("ldaps://ad.corp.example", serde_json::json!({}));
    let dir = Directory::new(vec![bind_response(1, 0), bound_entry(2), done(2, 0)]);
    let run = login(&m, dir, "pw");
    assert!(matches!(run.login, Login::Identity(_)));
    assert_eq!(run.dir.secured, 0);
    assert_eq!(run.dir.written, direct_bytes("memberOf"));
}

#[test]
fn a_start_tls_success_requires_valid_response_fields() {
    let mut over = Over::new(
        Directory::default(),
        Security::StartTls,
        false,
        Bound::Unknown,
    );
    assert_eq!(
        over.check_start_tls_reply(codec::Reply::Extended {
            result: codec::LdapResult::default(),
            valid_start_tls_shape: true,
        }),
        Ok(())
    );
    assert_eq!(
        over.check_start_tls_reply(codec::Reply::Extended {
            result: codec::LdapResult::default(),
            valid_start_tls_shape: false,
        }),
        Err(Io::Failed(
            "malformed reply: invalid StartTLS response fields".into()
        ))
    );
    assert!(over.broken);
}

#[test]
fn start_tls_sends_the_extended_request_then_secures() {
    let m = module(
        "ldap://ad.corp.example",
        serde_json::json!({"start_tls": true}),
    );
    let dir = Directory::new(vec![
        extended(1, 0),
        bind_response(2, 0),
        bound_entry(3),
        done(3, 0),
    ]);
    let run = login(&m, dir, "pw");
    assert!(matches!(run.login, Login::Identity(_)), "{:?}", run.login);
    assert_eq!(run.dir.secured, 1);
    let start_tls = codec::start_tls(1);
    assert_eq!(
        run.dir.written_at_first_read,
        Some(start_tls.len()),
        "the full StartTLS request was written before reading its response"
    );
    let want = [
        start_tls,
        bind(2, ALICE, "pw"),
        codec::search(
            3,
            ALICE,
            codec::SCOPE_BASE,
            "(objectClass=*)",
            &["memberOf", "entryUUID", "objectGUID", "nsUniqueId"],
        )
        .unwrap(),
        codec::unbind(4),
    ]
    .concat();
    assert_eq!(run.dir.written, want);
}

/// A connection the host already upgraded (OPEN answered TLS_DONE) sends no StartTLS request.
#[test]
fn an_already_secured_connection_skips_start_tls() {
    let m = module(
        "ldap://ad.corp.example",
        serde_json::json!({"start_tls": true}),
    );
    let mut over = Over::new(
        Directory::new(vec![bind_response(1, 0), bound_entry(2), done(2, 0)]),
        Security::StartTls,
        true,
        Bound::Unknown,
    );
    let got = block_on(m.login(
        &mut over,
        Some("alice"),
        Some(&SecureVec::from(b"pw".as_slice())),
        &SecureVec::new(),
    ));
    assert!(matches!(got, Login::Identity(_)), "{got:?}");
    let dir = over.into_stream();
    assert_eq!(dir.secured, 0);
    assert_eq!(dir.written, direct_bytes("memberOf"));
}

/// A MITM appends forged bind replies to the plaintext StartTLS success: whatever arrived before the upgrade is
/// never honoured after it (CVE-2011-0411's class), so the login is an outage and no bind is ever sent.
#[test]
fn data_sent_with_the_start_tls_response_is_never_honoured() {
    let m = module(
        "ldap://ad.corp.example",
        serde_json::json!({"start_tls": true}),
    );
    let forged = [
        extended(1, 0),
        bind_response(2, 0),
        entry(3, ALICE, "memberOf", &["cn=admins,dc=corp"]),
        done(3, 0),
    ]
    .concat();
    let run = login(&m, Directory::new(vec![forged]), "pw");
    assert!(matches!(run.login, Login::Outage(_)), "{:?}", run.login);
    assert_eq!(
        run.dir.written,
        codec::start_tls(1),
        "no bind request is sent"
    );
    assert_eq!(run.dir.secured, 0, "never secured");
}

#[test]
fn a_refused_start_tls_never_secures_and_never_binds() {
    let m = module(
        "ldap://ad.corp.example",
        serde_json::json!({"start_tls": true}),
    );
    let run = login(&m, Directory::new(vec![extended(1, 2)]), "pw");
    assert!(matches!(run.login, Login::Outage(_)), "{:?}", run.login);
    assert_eq!(run.dir.secured, 0);
    assert_eq!(run.dir.written, codec::start_tls(1));
}

#[test]
fn a_failed_secure_is_an_outage_and_never_binds() {
    let m = module(
        "ldap://ad.corp.example",
        serde_json::json!({"start_tls": true}),
    );
    let mut dir = Directory::new(vec![extended(1, 0)]);
    dir.secure_error = Some(Io::Failed("handshake failed".to_string()));
    let run = login(&m, dir, "pw");
    assert!(matches!(run.login, Login::Outage(_)), "{:?}", run.login);
    assert_eq!(run.dir.written, codec::start_tls(1));
    assert!(!run.reusable);
}

/// A host step that is refused (core's policy) surfaces whole, so the entry point maps it to the matching
/// refusal or failure; a stream that broke is never handed back.
#[test]
fn a_refused_host_step_surfaces_as_the_step() {
    use busbar_plugin_sdk::need::need::NeedErr;
    let m = module("ldap://127.0.0.1", serde_json::json!({}));
    let mut dir = Directory::new(Vec::new());
    dir.write_error = Some(Io::Need(NeedErr::Denied));
    let run = login(&m, dir, "pw");
    assert_eq!(run.login, Login::Need(NeedErr::Denied));
    assert!(!run.reusable);
    assert!(run.notes.lines().iter().any(|note| {
        note.level == busbar_plugin_sdk::host::level::WARN
            && note.text == "ldap host-step-failed: bind: Denied"
    }));
}

#[test]
fn search_then_bind_speaks_in_1_5_5s_order() {
    let m = search_module("ldap://127.0.0.1");
    let dir = Directory::new(vec![
        bind_response(1, 0),
        entry(2, ALICE, "entryUUID", &[UUID]),
        done(2, 0),
        bind_response(3, 0),
        entries(
            4,
            ALICE,
            &[("memberOf", "cn=admins,dc=corp"), ("entryUUID", UUID)],
        ),
        done(4, 0),
        bind_response(5, 0),
    ]);
    let run = login(&m, dir, "pw");
    let Login::Identity(p) = &run.login else {
        panic!("{:?}", run.login);
    };
    assert_eq!(p.roles, vec!["admins".to_string()]);
    let want = [
        bind(1, "cn=svc,dc=corp,dc=example", "svc-pw"),
        codec::search(
            2,
            "dc=corp,dc=example",
            codec::SCOPE_SUBTREE,
            "(uid=alice)",
            &["entryUUID", "objectGUID", "nsUniqueId"],
        )
        .unwrap(),
        bind(3, ALICE, "pw"),
        codec::search(
            4,
            ALICE,
            codec::SCOPE_BASE,
            "(objectClass=*)",
            &["memberOf", "entryUUID", "objectGUID", "nsUniqueId"],
        )
        .unwrap(),
        // The login ends by binding the service account again, so the pooled connection goes back in a known state.
        bind(5, "cn=svc,dc=corp,dc=example", "svc-pw"),
    ]
    .concat();
    assert_eq!(run.dir.written, want);
    assert!(run.reusable, "bound as the service account, healthy");
    assert_eq!(run.bound, Bound::Service);
}

/// IF §6.1 (b): a pooled connection the plugin holds the entry for, left bound as the service account, skips the
/// service bind. (c): one it does not hold (unknown) binds the service account first.
#[test]
fn a_pooled_connection_bound_as_the_service_skips_the_service_bind() {
    let m = search_module("ldap://127.0.0.1");
    let replies = vec![
        entry(1, ALICE, "entryUUID", &[UUID]),
        done(1, 0),
        bind_response(2, 0),
        entries(
            3,
            ALICE,
            &[("memberOf", "cn=admins,dc=corp"), ("entryUUID", UUID)],
        ),
        done(3, 0),
        bind_response(4, 0),
    ];
    let run = login_bound(&m, Directory::new(replies), "pw", Bound::Service);
    assert!(matches!(run.login, Login::Identity(_)), "{:?}", run.login);
    let want = [
        codec::search(
            1,
            "dc=corp,dc=example",
            codec::SCOPE_SUBTREE,
            "(uid=alice)",
            &["entryUUID", "objectGUID", "nsUniqueId"],
        )
        .unwrap(),
        bind(2, ALICE, "pw"),
        codec::search(
            3,
            ALICE,
            codec::SCOPE_BASE,
            "(objectClass=*)",
            &["memberOf", "entryUUID", "objectGUID", "nsUniqueId"],
        )
        .unwrap(),
        bind(4, "cn=svc,dc=corp,dc=example", "svc-pw"),
    ]
    .concat();
    assert_eq!(run.dir.written, want, "no service bind before the search");
    assert!(run.reusable);
}

#[test]
fn a_service_connection_with_buffered_input_is_never_reusable() {
    let mut over = Over::new(Directory::default(), Security::Plain, false, Bound::Service);
    assert!(over.reusable());

    over.inbound.extend_from_slice(b"pending");
    assert!(!over.reusable());
}

/// IF §6.1 (d): a connection left bound as a user is never handed back, and a failed re-bind as the service
/// account closes it instead.
#[test]
fn a_connection_left_bound_as_a_user_is_never_reusable() {
    let m = search_module("ldap://127.0.0.1");
    let dir = Directory::new(vec![
        bind_response(1, 0),
        entry(2, ALICE, "entryUUID", &[UUID]),
        done(2, 0),
        bind_response(3, 0),
        entries(
            4,
            ALICE,
            &[("memberOf", "cn=admins,dc=corp"), ("entryUUID", UUID)],
        ),
        done(4, 0),
        bind_response(5, 49),
    ]);
    let run = login(&m, dir, "pw");
    assert!(matches!(run.login, Login::Identity(_)), "{:?}", run.login);
    assert!(!run.reusable);
    assert_eq!(run.bound, Bound::Unknown);
    assert!(run.dir.written.ends_with(&codec::unbind(6)));
    assert!(
        run.notes.lines().iter().any(|note| {
            note.level == busbar_plugin_sdk::host::level::DEBUG
                && note.text.contains("service-rebind-failed")
                && note.text.contains("rc=49 (invalidCredentials)")
        }),
        "{:?}",
        run.notes.lines()
    );
}

#[test]
fn a_host_failure_during_service_rebind_keeps_the_login() {
    use busbar_plugin_sdk::need::need::NeedErr;

    let module = search_module("ldaps://directory.example");
    let mut directory = Directory::new(vec![
        entry(1, ALICE, "entryUUID", &[UUID]),
        done(1, 0),
        bind_response(2, 0),
        entry(3, ALICE, "entryUUID", &[UUID]),
        done(3, 0),
    ]);
    directory.read_error = Some(Io::Need(NeedErr::Timeout));
    let run = login_bound(&module, directory, "pw", Bound::Service);
    assert!(matches!(run.login, Login::Identity(_)));
    assert!(!run.reusable);
    assert!(!run.dir.written.ends_with(&codec::unbind(5)));
    assert!(run.notes.lines().iter().any(|note| {
        note.level == busbar_plugin_sdk::host::level::DEBUG
            && note.text == "ldap service-rebind-failed: host step failed: Timeout"
    }));
}

#[test]
fn conclude_skips_unbind_when_service_rebind_breaks_the_stream() {
    let module = search_module("ldaps://directory.example");
    let mut directory = Directory::new(vec![
        entry(1, ALICE, "entryUUID", &[UUID]),
        done(1, 0),
        bind_response(2, 0),
        entry(3, ALICE, "entryUUID", &[UUID]),
        done(3, 0),
    ]);
    directory.read_error = Some(Io::Failed("stream reset".into()));
    let run = login_bound(&module, directory, "pw", Bound::Service);
    assert!(matches!(run.login, Login::Identity(_)));
    assert!(!run.reusable);
    assert!(!run.dir.written.ends_with(&codec::unbind(5)));
    assert!(run.notes.lines().iter().any(|note| {
        note.level == busbar_plugin_sdk::host::level::DEBUG
            && note.text == "ldap service-rebind-failed: directory operation failed"
    }));
}

#[test]
fn receive_wanted_fails_when_stream_reads_zero_bytes_without_eof() {
    let mut over = Over::new(
        Directory::new(vec![Vec::new()]),
        Security::Plain,
        false,
        Bound::Service,
    );
    let mut op = Op::new(1);

    let result = block_on(over.reply(&mut op, &any_attribute));
    assert_eq!(
        result,
        Err(Io::Failed(
            "the directory stream returned zero bytes without EOF".into()
        ))
    );
    assert_eq!(over.stream.read_max.len(), 1);
    assert!(over.broken);
    assert!(!over.reusable());
}

#[test]
fn trailing_bytes_after_start_tls_reply_break_the_connection() {
    let trailing = [extended(1, 0), bind_response(2, 0)].concat();
    let mut over = Over::new(
        Directory::new(vec![trailing]),
        Security::StartTls,
        false,
        Bound::Service,
    );

    let result = block_on(over.connect());
    assert_eq!(
        result,
        Err(Io::Failed(
            "the directory sent data after the StartTLS response, before TLS".into()
        ))
    );
    assert!(over.broken);
    assert!(!over.reusable());
}

/// IF §6.1 (d): a connection is handed back only in step. An operation cut off before its answer (a flood of
/// messages, or the directory's notice that it ends the session) leaves the stream out of step, so the
/// connection is closed, never pooled, though the session is still bound as the service account.
#[test]
fn a_connection_cut_off_mid_operation_is_never_reusable() {
    let m = search_module("ldap://127.0.0.1");
    let flood: Vec<Vec<u8>> = (0..2000).map(|_| done(77, 0)).collect();
    let run = login_bound(&m, Directory::new(flood), "pw", Bound::Service);
    assert!(matches!(run.login, Login::Outage(_)), "{:?}", run.login);
    assert!(
        !run.reusable,
        "the cut-off search's replies are still unread on the stream"
    );

    let run = login_bound(
        &m,
        Directory::new(vec![extended(0, 52)]),
        "pw",
        Bound::Service,
    );
    assert!(matches!(run.login, Login::Outage(_)), "{:?}", run.login);
    assert!(!run.reusable, "the directory ended the session");
}

#[test]
fn a_final_reply_with_eof_completes_the_search_and_retires_the_connection() {
    let response = [entry(1, ALICE, "entryUUID", &[UUID]), done(1, 0)].concat();
    let mut stream = Directory::new(vec![response]);
    stream.eof_with_last_reply = true;
    let mut over = Over::new(stream, Security::Plain, false, Bound::Service);
    assert!(over.reusable());

    let entries = block_on(over.search("dc=example", SearchScope::Base, "(uid=alice)", &[]))
        .expect("complete search reply");

    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].dn, ALICE);
    assert_eq!(over.stream.read_max.len(), 1);
    assert_eq!(over.bound, Bound::Service);
    assert!(!over.reusable(), "EOF retires a service-bound connection");

    // The retired connection is concluded as it stands: no re-bind is written after EOF.
    let written = over.stream.written.len();
    let service = SecureVec::from(b"svc-pw".as_slice());
    block_on(over.conclude(Some(("cn=svc,dc=corp,dc=example", &service)))).expect("concludes");
    assert_eq!(over.stream.written.len(), written);
    assert!(over.take_notes().lines().is_empty());
}

#[test]
fn a_failed_service_rebind_with_eof_retires_without_unbinding() {
    let mut dir = Directory::new(vec![bind_response(1, 49)]);
    dir.eof_with_last_reply = true;
    let mut over = Over::new(dir, Security::Plain, false, Bound::Unknown);
    let service = SecureVec::from(b"svc-pw".as_slice());
    block_on(over.conclude(Some(("cn=svc,dc=corp,dc=example", &service)))).expect("concludes");

    let mut expected_bind = SecureVec::new();
    codec::simple_bind_into(
        &mut expected_bind,
        1,
        "cn=svc,dc=corp,dc=example",
        &service,
        SecureVec::with_capacity,
    )
    .expect("encodes bind");
    assert_eq!(over.stream.written, expected_bind.as_slice());
    assert!(!over.broken);
    assert!(over.eof);
    assert!(!over.reusable());
    assert!(over.take_notes().contains("service-rebind-failed"));
}

/// A pooled service-bound connection whose user search is refused (the session may have lost its
/// authorization) is closed, not pooled again as the service account.
#[test]
fn a_refused_user_search_is_never_pooled_as_the_service_account() {
    let m = search_module("ldap://127.0.0.1");
    for rc in [1_i64, 50] {
        let run = login_bound(&m, Directory::new(vec![done(1, rc)]), "pw", Bound::Service);
        assert!(
            matches!(run.login, Login::Outage(_)),
            "rc {rc}: {:?}",
            run.login
        );
        assert_eq!(run.bound, Bound::Unknown, "rc {rc}");
        assert!(!run.reusable, "rc {rc}");
    }
}

#[test]
fn an_incomplete_final_reply_reports_eof_after_one_read() {
    let mut response = done(1, 0);
    response.truncate(response.len() - 1);
    let mut stream = Directory::new(vec![response]);
    stream.eof_with_last_reply = true;
    let mut over = Over::new(stream, Security::Plain, false, Bound::Service);

    let result = block_on(over.search("dc=example", SearchScope::Base, "(uid=alice)", &[]));
    assert!(
        matches!(result, Err(Io::Failed(text)) if text == "the directory closed the connection")
    );
    assert_eq!(over.stream.read_max.len(), 1);
    assert!(!over.reusable());
}

/// A search keeps at most two entries (the module needs only whether a second exists); the rest are read and
/// dropped, and a user search matching several is still ambiguous: a bad credential.
#[test]
fn a_search_keeps_at_most_two_entries() {
    let many = |n: i64| -> Vec<Vec<u8>> {
        let mut r = vec![bind_response(1, 0)];
        for i in 0..n {
            r.push(entry(2, &format!("uid=u{i},dc=x"), "dn", &[]));
        }
        r.push(done(2, 0));
        r
    };
    let mut over = Over::new(
        Directory::new(many(5)),
        Security::Plain,
        false,
        Bound::Unknown,
    );
    block_on(async {
        over.connect().await.expect("connects");
        over.simple_bind("cn=svc,dc=x", &SecureVec::from(b"pw".as_slice()))
            .await
            .expect("binds");
        let got = over
            .search("dc=x", SearchScope::Subtree, "(uid=alice)", &["dn"])
            .await
            .expect("searches");
        assert_eq!(got.len(), 2, "kept only two of five");
    });

    let many_with_attrs = |n: i64| -> Vec<Vec<u8>> {
        let mut msgs: Vec<Vec<u8>> = (0..n)
            .map(|i| entry_attrs(1, &format!("uid=u{i},dc=x"), &[("cn", &["alice", "bob"])]))
            .collect();
        msgs.push(done(1, 0));
        msgs
    };
    let count_copies = |n: i64| -> u64 {
        let before = crate::counts::copies();
        block_on(async {
            let mut over = Over::new(
                Directory::new(many_with_attrs(n)),
                Security::Plain,
                false,
                Bound::Service,
            );
            let got = over
                .search("dc=x", SearchScope::Subtree, "(uid=alice)", &["cn"])
                .await
                .expect("searches");
            assert_eq!(got.len(), 2);
        });
        crate::counts::copies() - before
    };
    let two_copies = count_copies(2);
    let five_copies = count_copies(5);
    assert!(two_copies > 0);
    assert_eq!(five_copies, two_copies);

    let m = search_module("ldap://127.0.0.1");
    // An ambiguous search is refused after the equivalent user bind (ENUMERATION).
    let mut replies = many(5);
    replies.push(bind_response(3, 49));
    let run = login(&m, Directory::new(replies), "pw");
    assert_eq!(run.login, Login::BadCredential);
    assert!(run.notes.contains("matched at least 2 entries"));
}

/// ENUMERATION (FINISH-g4 condition 8), on the wire: an unknown user and a wrong password are the same answer,
/// the same three operations (service BIND, user SEARCH, one more BIND: every scripted reply is read, and a
/// script with no reply for the third would end the login as an outage), and the connection ends the same way
/// (never pooled), so neither the answer, the directory work nor a later login's reuse tells them apart.
#[test]
fn an_unknown_user_and_a_wrong_password_look_the_same_on_the_wire() {
    let m = search_module("ldap://127.0.0.1");
    let unknown = login(
        &m,
        Directory::new(vec![bind_response(1, 0), done(2, 0), bind_response(3, 49)]),
        "pw",
    );
    let wrong = login(
        &m,
        Directory::new(vec![
            bind_response(1, 0),
            entry(2, ALICE, "entryUUID", &[UUID]),
            done(2, 0),
            bind_response(3, 49),
        ]),
        "pw",
    );
    assert_eq!(wrong.login, Login::BadCredential);
    assert_eq!(unknown.login, wrong.login);
    assert!(
        unknown.dir.replies.is_empty() && wrong.dir.replies.is_empty(),
        "both ran all three operations: {} and {} replies unread",
        unknown.dir.replies.len(),
        wrong.dir.replies.len()
    );
    assert_eq!(unknown.reusable, wrong.reusable);
    assert_eq!(unknown.bound, wrong.bound);
    let pw_bind_tail = |run: &Run| {
        let tail = bind(3, "", "pw");
        // The BIND's password is its last field: both runs end on a BIND carrying the submitted password.
        run.dir.written.ends_with(&tail[tail.len() - 4..])
    };
    assert!(pw_bind_tail(&unknown) && pw_bind_tail(&wrong));
}

/// A SearchResultReference (RFC 4511 §4.5.3) is a referral the module does not chase: it is skipped, never read
/// as an entry, and the search is decided on its entries and its SearchResultDone.
#[test]
fn a_search_reference_is_skipped() {
    let m = search_module("ldap://127.0.0.1");
    let reference = |id: i64, url: &[u8]| message(id, ber::element(0x73, &ber::element(0x04, url)));
    let dir = Directory::new(vec![
        bind_response(1, 0),
        reference(
            2,
            b"ldap://ForestDnsZones.corp.example/DC=ForestDnsZones,DC=corp",
        ),
        entry(2, ALICE, "entryUUID", &[UUID]),
        reference(2, b"ldap://corp.example/CN=Configuration,DC=corp"),
        done(2, 0),
        bind_response(3, 0),
        reference(4, b"ldap://elsewhere/"),
        entries(
            4,
            ALICE,
            &[("memberOf", "cn=admins,dc=corp"), ("entryUUID", UUID)],
        ),
        done(4, 0),
    ]);
    let run = login(&m, dir, "pw");
    let Login::Identity(p) = run.login else {
        panic!("references are skipped: {:?}", run.login);
    };
    assert_eq!(
        p.subject,
        format!("ldap-v2:{LOCAL_NAMESPACE}:entryuuid:{UUID}")
    );
    assert_eq!(p.roles, vec!["admins".to_string()]);
    // One line per search, with its count: never one per reference.
    assert_eq!(
        run.notes.count("reference-skipped"),
        2,
        "{:?}",
        run.notes.lines()
    );
    assert!(run.notes.contains("2 search references skipped"));

    let dir = Directory::new(vec![
        bind_response(1, 0),
        reference(2, b"ldap://elsewhere/"),
        done(2, 0),
        // No entry: refused after the equivalent user bind (ENUMERATION).
        bind_response(3, 49),
    ]);
    assert_eq!(login(&m, dir, "pw").login, Login::BadCredential);
}

#[test]
fn the_signed_differences_fail_closed_as_an_outage() {
    let m = module("ldap://127.0.0.1", serde_json::json!({}));
    let malformed = message(1, ber::element(0x61, &ber::element(0x04, b"")));
    let overrun = message(1, vec![0x61, 0x7f, 0x0a, 0x01, 0x00]);
    let past_cap = [&[0x30, 0x84][..], &(16_u32 * 1024 * 1024).to_be_bytes()[..]].concat();
    // A well-formed reply of the wrong type to the BIND (message 1) is never a bind result, rc 0 or not: it must
    // not authenticate.
    for reply in [malformed, overrun, past_cap, done(1, 0), extended(1, 0)] {
        let run = login(&m, Directory::new(vec![reply.clone()]), "pw");
        assert!(
            matches!(run.login, Login::Outage(_)),
            "{reply:02x?}: {:?}",
            run.login
        );
        assert!(!run.reusable);
    }

    let run = login(&m, Directory::new(Vec::new()), "pw");
    assert!(matches!(run.login, Login::Outage(_)), "a closed stream");

    let run = login(&m, Directory::new(vec![extended(0, 52)]), "pw");
    assert!(
        matches!(run.login, Login::Outage(_)),
        "an unsolicited notice ends the session"
    );
}

#[test]
fn a_hostless_url_is_refused_before_any_dial() {
    for url in [
        "ldap://",
        "ldap:///dc=x",
        "ldaps://:636",
        "ldap://user@:389",
    ] {
        let cfg: LdapConfig = serde_json::from_value(serde_json::json!({
            "url": url,
            "bind_dn_template": "uid={username},ou=people,dc=corp,dc=example",
            "base_dn": "dc=corp,dc=example",
        }))
        .expect("config parses");
        let e = LdapModule::new(cfg).err().expect("refused at boot");
        assert!(e.starts_with("settings.url: "), "{url}: {e}");
    }
    assert_eq!(
        Endpoint::parse("ldapi://%2fvar%2frun", false),
        Err("unknown LDAP URL scheme (expected ldap or ldaps)".to_string())
    );
    assert_eq!(
        Endpoint::parse("ldap://", false),
        Err("the URL names no host".to_string())
    );
}

#[test]
fn an_endpoint_reads_its_target_and_security() {
    for (url, tls, target, host, security) in [
        ("ldap://h", false, "h:389", "h", Security::Plain),
        ("ldap://h:1389", false, "h:1389", "h", Security::Plain),
        ("ldaps://h", false, "h:636", "h", Security::Implicit),
        (
            "ldap://ad.corp:1389",
            false,
            "ad.corp:1389",
            "ad.corp",
            Security::Plain,
        ),
        (
            "LDAPS://ad.corp",
            false,
            "ad.corp:636",
            "ad.corp",
            Security::Implicit,
        ),
        (
            "ldaps://ad.corp",
            true,
            "ad.corp:636",
            "ad.corp",
            Security::Implicit,
        ),
        (
            "ldap://ad.corp/dc=x?uid",
            true,
            "ad.corp:389",
            "ad.corp",
            Security::StartTls,
        ),
        (
            "ldap://[::1]:3389",
            false,
            "[::1]:3389",
            "::1",
            Security::Plain,
        ),
        ("ldap://[::1]", false, "[::1]:389", "::1", Security::Plain),
        (
            "ldap://127.0.0.1:389@evil.example",
            false,
            "evil.example:389",
            "evil.example",
            Security::Plain,
        ),
    ] {
        let e = Endpoint::parse(url, tls).unwrap_or_else(|e| panic!("{url}: {e}"));
        assert_eq!(
            (e.target.as_str(), e.host.as_str(), e.security),
            (target, host, security),
            "{url}"
        );
    }
    assert!(Endpoint::parse("ldap://h:99999", false).is_err());
    assert!(Endpoint::parse("h:389", false).is_err());
}

/// Bytes after a bracketed IPv6 host that are not `:port` are a malformed URL, not the default port.
#[test]
fn a_bracketed_ipv6_host_followed_by_junk_is_refused() {
    assert_eq!(
        Endpoint::parse("ldaps://[fd00::5]3269", false),
        Err("url parse error: invalid port number".to_string())
    );
    assert!(Endpoint::parse("ldaps://[fd00::5]:3269", false).is_ok());
    assert!(Endpoint::parse("ldaps://[fd00::5]", false).is_ok());
}

#[test]
fn a_bracketed_host_must_be_an_ipv6_literal() {
    assert!(Endpoint::parse("ldaps://[2001:db8::7]:3269", false).is_ok());
    for host in ["fe80::1%3", "fe80::1%eth0", "fe80::1%25eth0"] {
        let target = format!("[{host}]:3269");
        let endpoint = Endpoint::parse(&format!("ldaps://{target}"), false).unwrap();
        assert_eq!(endpoint.target, target);
    }
    assert_eq!(
        Endpoint::parse("ldaps://[directory.example]:3269", false),
        Err("url parse error: invalid IPv6 address".to_string())
    );
}

#[test]
fn a_host_cannot_contain_whitespace_or_control_characters() {
    for url in [
        "ldaps:// directory.example:636",
        "ldaps://directory .example",
        "ldaps://directory.example\u{a0}/",
        "ldaps://directory\t.example",
        "ldaps://directory\u{7f}.example",
        "ldaps://[fe80::1%local scope]:636",
    ] {
        assert_eq!(
            super::read_url(url, false),
            Err("url parse error: whitespace or control character in host")
        );
    }
}

#[test]
fn a_directory_read_stops_at_the_message_budget() {
    let stream = Directory::new(vec![done(1, 0), done(1, 0)]);
    let mut over = Over::new(stream, Security::Plain, false, Bound::Service);
    let mut op = Op::new(1);
    op.received = MAX_MESSAGES - 1;

    let last = block_on(over.reply(&mut op, &any_attribute));
    assert!(matches!(last, Ok(codec::Reply::Done(result)) if result.rc == 0));
    assert_eq!(op.received, MAX_MESSAGES);
    assert_eq!(over.stream.replies.len(), 1);

    let refused = block_on(over.reply(&mut op, &any_attribute));
    assert_eq!(
        over.stream.replies.len(),
        1,
        "the next read was left pending"
    );
    assert_eq!(op.received, MAX_MESSAGES);
    assert_eq!(
        refused.unwrap_err(),
        Io::Failed(format!(
            "the directory sent more than {MAX_MESSAGES} messages for one operation"
        ))
    );
}

#[test]
fn an_operation_that_never_ends_its_messages_is_cut_off() {
    let flood = |entries: bool| -> Vec<Vec<u8>> {
        let mut r = vec![bind_response(1, 0)];
        for i in 0..5000 {
            r.push(if entries {
                entry(2, &format!("uid=u{i},dc=x"), "dn", &[])
            } else {
                done(77, 0)
            });
        }
        r.push(done(2, 0));
        r
    };
    for entries in [true, false] {
        let mut over = Over::new(
            Directory::new(flood(entries)),
            Security::Plain,
            false,
            Bound::Unknown,
        );
        block_on(async {
            over.connect().await.expect("connects");
            over.simple_bind("cn=svc,dc=x", &SecureVec::from(b"pw".as_slice()))
                .await
                .expect("binds");
            match over
                .search("dc=x", SearchScope::Subtree, "(uid=alice)", &["dn"])
                .await
            {
                Err(Io::Failed(e)) => assert!(e.contains("messages for one operation"), "{e}"),
                r => panic!("entries={entries}: a flood must be cut off, got {r:?}"),
            }
        });
    }
}

#[test]
fn a_directory_read_uses_only_the_remaining_byte_budget() {
    let response = done(1, 0);
    for remaining in [response.len(), response.len() - 1] {
        let stream = Directory::new(vec![response.clone()]);
        let mut over = Over::new(stream, Security::Plain, false, Bound::Service);
        let mut op = Op::new(1);
        op.read_bytes = OP_BYTES_CAP - remaining;

        let reply = block_on(over.reply(&mut op, &any_attribute));
        assert_eq!(over.stream.read_max, [remaining as u32]);
        assert_eq!(op.read_bytes, OP_BYTES_CAP);
        if remaining == response.len() {
            assert!(matches!(reply, Ok(codec::Reply::Done(result)) if result.rc == 0));
        } else {
            assert_eq!(
                reply.unwrap_err(),
                Io::Failed("the directory sent more than 16 MiB for one operation".into())
            );
        }
    }
}

#[test]
fn an_operation_reads_at_most_16_mib_in_all() {
    let filler = message(77, ber::element(0x79, &vec![0_u8; 64 * 1024]));
    let mut replies = vec![bind_response(1, 0)];
    for _ in 0..300 {
        replies.push(filler.clone());
    }
    replies.push(done(2, 0));
    let mut over = Over::new(
        Directory::new(replies),
        Security::Plain,
        false,
        Bound::Unknown,
    );
    block_on(async {
        over.connect().await.expect("connects");
        over.simple_bind("cn=svc,dc=x", &SecureVec::from(b"pw".as_slice()))
            .await
            .expect("binds");
        match over
            .search("dc=x", SearchScope::Subtree, "(uid=alice)", &["dn"])
            .await
        {
            Err(Io::Failed(e)) => assert!(e.contains("16 MiB"), "{e}"),
            r => panic!("past 16 MiB the operation fails, got {r:?}"),
        }
    });
}

/// The search keeps only the attributes it asked for: a directory may answer `1.1` or one attribute with more,
/// and the others are never copied.
#[test]
fn a_search_keeps_only_the_attributes_it_asked_for() {
    let m = search_module("ldap://127.0.0.1");
    let dir = Directory::new(vec![
        bind_response(1, 0),
        entry_attrs(
            2,
            ALICE,
            &[
                ("description", &["unrequested"; 50][..]),
                ("entryUUID", &[UUID][..]),
            ],
        ),
        done(2, 0),
        bind_response(3, 0),
        entries(
            4,
            ALICE,
            &[
                ("memberOf", "CN=eng,DC=x"),
                ("MEMBEROF;range=0-0", "CN=ops,DC=x"),
                ("entryUUID", UUID),
                ("description", "unrequested"),
            ],
        ),
        done(4, 0),
        bind_response(5, 0),
    ]);
    let run = login(&m, dir, "pw");
    let Login::Identity(p) = run.login else {
        panic!("{:?}", run.login)
    };
    assert_eq!(
        p.roles,
        ["ops", "eng"],
        "the group attribute maps in any case and with options"
    );
}

#[test]
fn a_search_returns_only_requested_attributes() {
    let dir = Directory::new(vec![
        entries(
            1,
            ALICE,
            &[("memberOf", "CN=eng,DC=x"), ("description", "a note")],
        ),
        done(1, 0),
    ]);
    let mut over = Over::new(dir, Security::Plain, false, Bound::Service);
    let found = block_on(over.search(ALICE, SearchScope::Base, "(objectClass=*)", &["memberOf"]))
        .expect("search succeeds");

    assert_eq!(found.len(), 1);
    assert_eq!(
        found[0].attrs,
        std::collections::BTreeMap::from([(
            "memberOf".to_string(),
            vec!["CN=eng,DC=x".to_string()]
        )])
    );
}

fn entries(id: i64, dn: &str, attrs: &[(&str, &str)]) -> Vec<u8> {
    let mut list = Vec::new();
    for (name, value) in attrs {
        let mut a = Vec::new();
        ber::tlv(&mut a, ber::OCTET_STRING, name.as_bytes());
        ber::tlv(
            &mut a,
            ber::SET,
            &ber::element(ber::OCTET_STRING, value.as_bytes()),
        );
        ber::tlv(&mut list, ber::SEQUENCE, &a);
    }
    let mut op = Vec::new();
    ber::tlv(&mut op, ber::OCTET_STRING, dn.as_bytes());
    ber::tlv(&mut op, ber::SEQUENCE, &list);
    message(id, ber::element(0x64, &op))
}

/// Message ids run 1..=i32::MAX and then wrap to 1, never to 0 (an unsolicited notice) or below.
#[test]
fn message_ids_wrap_past_i32_max_to_one() {
    let mut over = Over::new(
        Directory::new(Vec::new()),
        Security::Plain,
        false,
        Bound::Unknown,
    );
    assert_eq!(over.next_id(), 1);
    over.next_id = i32::MAX - 1;
    assert_eq!(over.next_id(), i32::MAX);
    assert_eq!(over.next_id(), 1);
}

/// WASTE-AUTH-SECRETS W6: a login renders its user filter once.
#[test]
fn a_login_builds_its_prologue_once() {
    let m = search_module("ldap://127.0.0.1");
    let dir = Directory::new(vec![
        bind_response(1, 0),
        entry(2, ALICE, "entryUUID", &[UUID]),
        done(2, 0),
        bind_response(3, 0),
        entries(
            4,
            ALICE,
            &[("memberOf", "cn=admins,dc=corp"), ("entryUUID", UUID)],
        ),
        done(4, 0),
        bind_response(5, 0),
    ]);
    let before = crate::counts::filter_renders();
    let run = login(&m, dir, "pw");
    let after = crate::counts::filter_renders();
    assert!(matches!(run.login, Login::Identity(_)), "{:?}", run.login);
    assert_eq!(after - before, 1, "the filter renders once");
}

/// PERF-HOTPATH guard: a login makes the copies it keeps (the decoded entries' text, the roles) and no
/// other. Its BIND messages share one wiped block, a search that singles out no user binds a DN the
/// instance rendered at load, and its notes share one text buffer.
#[test]
fn a_login_copies_only_what_it_keeps() {
    let m = search_module("ldap://127.0.0.1");
    let dir = Directory::new(vec![
        bind_response(1, 0),
        entry(2, ALICE, "entryUUID", &[UUID]),
        done(2, 0),
        bind_response(3, 0),
        entries(
            4,
            ALICE,
            &[("memberOf", "cn=admins,dc=corp"), ("entryUUID", UUID)],
        ),
        done(4, 0),
        bind_response(5, 0),
    ]);
    let before = crate::counts::copies();
    let run = login(&m, dir, "pw");
    let found = crate::counts::copies() - before;
    assert!(matches!(run.login, Login::Identity(_)), "{:?}", run.login);

    let dir = Directory::new(vec![bind_response(1, 0), done(2, 0), bind_response(3, 49)]);
    let before = crate::counts::copies();
    let run = login(&m, dir, "pw");
    let absent = crate::counts::copies() - before;
    assert_eq!(run.login, Login::BadCredential);
    assert!(run.notes.contains("no-match"), "{:?}", run.notes.lines());

    let mut notes = Notes::default();
    let before = crate::counts::copies();
    for line in 0..8 {
        notes.warn("guard", format_args!("line {line} of eight"));
    }
    let noted = crate::counts::copies() - before;
    assert_eq!(notes.lines().len(), 8);

    println!(
        "PERF-HOTPATH login copies: found={found} absent={absent} notes8={noted} total={}",
        found + absent + noted
    );
    // Found: 3 for the user-search entry (DN, entryUUID name & value), 5 for the post-bind entry
    // (DN, memberOf & entryUUID names & values), 1 role, 1 BIND block for 3 binds.
    assert_eq!(found, 10, "a found user's login copies");
    // Absent: 1 BIND block for 2 binds, 1 note buffer; the absent DN is the instance's.
    assert_eq!(absent, 2, "an absent user's login copies");
    assert_eq!(noted, 1, "8 notes' text buffers");
}

/// A search's entries are kept once and read in place (outside the tests an entry cannot be copied at all:
/// it is not `Clone`): a 4096-value group read maps every group to its role.
#[test]
fn a_4096_value_group_read_maps_every_group() {
    let m = module("ldap://127.0.0.1", serde_json::json!({}));
    let groups: Vec<String> = (0..4096).map(|i| format!("cn=g{i},dc=corp")).collect();
    let groups: Vec<&str> = groups.iter().map(String::as_str).collect();
    let dir = Directory::new(vec![
        bind_response(1, 0),
        entry_attrs(
            2,
            ALICE,
            &[("memberOf", &groups[..]), ("entryUUID", &[UUID][..])],
        ),
        done(2, 0),
    ]);
    let run = login(&m, dir, "pw");
    let Login::Identity(p) = run.login else {
        panic!("{:?}", run.login);
    };
    assert_eq!(p.roles.len(), 4096, "every group was mapped to its role");
    assert_eq!(
        (p.roles[0].as_str(), p.roles[4095].as_str()),
        ("g0", "g4095")
    );
    assert!(
        !run.notes.contains("groups-capped"),
        "exactly the cap is not a truncation: {:?}",
        run.notes.lines()
    );
}

#[test]
fn borrowed_target_parts_match_directory_targets_at_port_boundaries() {
    for host in ["directory.test", "127.0.0.1", "::1", "2001:db8::1"] {
        for port in [0, 9, 10, 99, 100, 389, 636, 65535] {
            let url = super::Url {
                host,
                port,
                security: Security::Plain,
            };
            let expected = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            let mut port_bytes = [0; 5];
            let port = url.port_text(&mut port_bytes);
            let parts = url.target_parts(port);
            assert_eq!(parts.concat(), expected);
        }
    }
}

/// base64url (no padding) of `127.0.0.1/dc=corp,dc=example`: the directory namespace of the modules here.
const LOCAL_NAMESPACE: &str = "MTI3LjAuMC4xL2RjPWNvcnAsZGM9ZXhhbXBsZQ";

/// An entry whose one attribute `attr` holds the raw `values` (binary, not necessarily UTF-8).
fn binary_entry(id: i64, dn: &str, attr: &str, values: &[&[u8]]) -> Vec<u8> {
    let mut vals = Vec::new();
    for v in values {
        ber::tlv(&mut vals, ber::OCTET_STRING, v);
    }
    let mut a = Vec::new();
    ber::tlv(&mut a, ber::OCTET_STRING, attr.as_bytes());
    ber::tlv(&mut a, ber::SET, &vals);
    let mut op = Vec::new();
    ber::tlv(&mut op, ber::OCTET_STRING, dn.as_bytes());
    ber::tlv(&mut op, ber::SEQUENCE, &ber::element(ber::SEQUENCE, &a));
    message(id, ber::element(0x64, &op))
}

/// STABLE SUBJECT, on the wire, direct bind: the one base-scope read of the bound entry asks for the group
/// attribute and the subject attribute (`entryUUID` by default), and the subject is keyed on the latter.
#[test]
fn a_direct_bind_reads_the_entry_uuid_in_its_read_of_the_bound_entry() {
    let m = module("ldap://127.0.0.1", serde_json::json!({}));
    let dir = Directory::new(vec![
        bind_response(1, 0),
        entries(
            2,
            ALICE,
            &[
                ("memberOf", "cn=admins,dc=corp"),
                ("entryUUID", "0B5C1D2E-3F40-4A5B-8C6D-7E8F90A1B2C3"),
            ],
        ),
        done(2, 0),
    ]);
    let run = login(&m, dir, "pw");
    let Login::Identity(p) = run.login else {
        panic!("{:?}", run.login);
    };
    assert_eq!(
        p.subject,
        format!("ldap-v2:{LOCAL_NAMESPACE}:entryuuid:0b5c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3")
    );
    assert_eq!(p.roles, vec!["admins".to_string()]);
    let want = [
        bind(1, ALICE, "pw"),
        codec::search(
            2,
            ALICE,
            codec::SCOPE_BASE,
            "(objectClass=*)",
            &["memberOf", "entryUUID", "objectGUID", "nsUniqueId"],
        )
        .unwrap(),
        codec::unbind(3),
    ]
    .concat();
    assert_eq!(run.dir.written, want);
}

/// Active Directory, on the wire: `objectGUID` is 16 raw bytes, read as binary whether or not the bytes happen
/// to be UTF-8 (`ABCDEFGHIJKLMNOP` is), and named in the GUID string form (first three fields little-endian,
/// lowercase). The user search asks for it, so the login makes no extra operation.
#[test]
fn an_object_guid_is_read_as_binary_and_named_as_its_guid_string() {
    let m = module(
        "ldap://127.0.0.1",
        serde_json::json!({
            "user_search_filter": "(uid={username})",
            "bind_service_dn": "cn=svc,dc=corp,dc=example",
            "bind_service_password": "svc-pw",
            "subject_attribute": "objectGUID",
        }),
    );
    let raw: [u8; 16] = [
        0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0xff, 0xfe, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06,
    ];
    for (bytes, guid) in [
        (&raw[..], "12345678-9abc-def0-fffe-010203040506"),
        (
            &b"ABCDEFGHIJKLMNOP"[..],
            "44434241-4645-4847-494a-4b4c4d4e4f50",
        ),
    ] {
        let dir = Directory::new(vec![
            bind_response(1, 0),
            binary_entry(2, ALICE, "objectGUID", &[bytes]),
            done(2, 0),
            bind_response(3, 0),
            raw_entry(
                4,
                ALICE,
                &[
                    ("memberOf", &[&b"cn=admins,dc=corp"[..]]),
                    ("objectGUID", &[bytes]),
                ],
            ),
            done(4, 0),
            bind_response(5, 0),
        ]);
        let run = login(&m, dir, "pw");
        let Login::Identity(p) = run.login else {
            panic!("{guid}: {:?}", run.login);
        };
        assert_eq!(
            p.subject,
            format!("ldap-v2:{LOCAL_NAMESPACE}:objectguid:{guid}")
        );
        let search = codec::search(
            2,
            "dc=corp,dc=example",
            codec::SCOPE_SUBTREE,
            "(uid=alice)",
            &["objectGUID"],
        )
        .unwrap();
        assert!(
            run.dir
                .written
                .windows(search.len())
                .any(|w| w == search.as_slice()),
            "the user search asks for objectGUID"
        );
        assert!(
            run.dir.replies.is_empty(),
            "{guid}: five operations, no more"
        );
    }
}

/// A user search entry without the subject attribute: refused BAD_CREDENTIAL after the same operations a found
/// user costs (never the DN instead), and the operator line names subject_attribute.
#[test]
fn an_entry_without_its_subject_attribute_is_refused_on_the_wire() {
    let m = search_module("ldap://127.0.0.1");
    let dir = Directory::new(vec![
        bind_response(1, 0),
        entry(2, ALICE, "dn", &[]),
        done(2, 0),
        bind_response(3, 0),
        entry(4, ALICE, "memberOf", &["cn=admins,dc=corp"]),
        done(4, 0),
        bind_response(5, 0),
    ]);
    let run = login(&m, dir, "pw");
    assert_eq!(run.login, Login::BadCredential);
    assert!(
        run.notes.contains("subject_attribute=auto"),
        "{:?}",
        run.notes.lines()
    );
}

/// MIGRATOR-AT-BOOT, on the wire: a 1.5.5 Active Directory config (no subject_attribute) signs in after the
/// image bump: `auto` asks the user search for all three ids and keys the subject on the binary objectGUID.
#[test]
fn a_1_5_5_ad_config_signs_in_under_auto() {
    let m = search_module("ldap://127.0.0.1");
    let raw: [u8; 16] = [
        0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 0xff, 0xfe, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06,
    ];
    let dir = Directory::new(vec![
        bind_response(1, 0),
        binary_entry(2, ALICE, "objectGUID", &[&raw[..]]),
        done(2, 0),
        bind_response(3, 0),
        raw_entry(
            4,
            ALICE,
            &[
                ("memberOf", &[&b"cn=admins,dc=corp"[..]]),
                ("objectGUID", &[&raw[..]]),
            ],
        ),
        done(4, 0),
        bind_response(5, 0),
    ]);
    let run = login(&m, dir, "pw");
    let Login::Identity(p) = run.login else {
        panic!("{:?}", run.login);
    };
    assert_eq!(
        p.subject,
        format!("ldap-v2:{LOCAL_NAMESPACE}:objectguid:12345678-9abc-def0-fffe-010203040506")
    );
    let search = codec::search(
        2,
        "dc=corp,dc=example",
        codec::SCOPE_SUBTREE,
        "(uid=alice)",
        &["entryUUID", "objectGUID", "nsUniqueId"],
    )
    .unwrap();
    assert!(run
        .dir
        .written
        .windows(search.len())
        .any(|w| w == search.as_slice()));
}

/// An entry whose attributes hold the raw `values` (not necessarily UTF-8), in the order given.
fn raw_entry(id: i64, dn: &str, attrs: &[(&str, &[&[u8]])]) -> Vec<u8> {
    let mut list = Vec::new();
    for (name, values) in attrs {
        let mut vals = Vec::new();
        for v in *values {
            ber::tlv(&mut vals, ber::OCTET_STRING, v);
        }
        let mut a = Vec::new();
        ber::tlv(&mut a, ber::OCTET_STRING, name.as_bytes());
        ber::tlv(&mut a, ber::SET, &vals);
        ber::tlv(&mut list, ber::SEQUENCE, &a);
    }
    let mut op = Vec::new();
    ber::tlv(&mut op, ber::OCTET_STRING, dn.as_bytes());
    ber::tlv(&mut op, ber::SEQUENCE, &list);
    message(id, ber::element(0x64, &op))
}

/// One search-then-bind login of `alice` under `auto` whose user search returns `attrs`: the replies a found
/// user costs (service bind, user search, user bind, group read, service rebind).
fn auto_login_over(attrs: &[(&str, &[&[u8]])]) -> Run {
    let m = search_module("ldap://127.0.0.1");
    let dir = Directory::new(vec![
        bind_response(1, 0),
        raw_entry(2, ALICE, attrs),
        done(2, 0),
        bind_response(3, 0),
        entry(4, ALICE, "memberOf", &["cn=admins,dc=corp"]),
        done(4, 0),
        bind_response(5, 0),
    ]);
    login(&m, dir, "pw")
}

/// `auto` never passes over the attribute it chose: an `entryUUID` that is ON the entry but whose one value the
/// codec dropped (not UTF-8) is present and unusable, so the login is refused, not keyed on the `nsUniqueId`
/// beside it (FINISH-g4 review 15:30 point 1).
#[test]
fn auto_refuses_a_present_entry_uuid_whose_value_was_dropped() {
    let dropped: &[&[u8]] = &[b"\xff\xfe-not-utf8".as_slice()];
    let unique: &[&[u8]] = &[b"66446001-1dd211b2-80000000-00000001".as_slice()];
    let attrs: &[(&str, &[&[u8]])] = &[("entryUUID", dropped), ("nsUniqueId", unique)];
    // The post-bind read answers the same ids, so only the search's choice can refuse the login.
    let groups: &[&[u8]] = &[b"cn=admins,dc=corp".as_slice()];
    let bound: Vec<(&str, &[&[u8]])> = [("memberOf", groups)]
        .into_iter()
        .chain(attrs.iter().copied())
        .collect();
    let dir = Directory::new(vec![
        bind_response(1, 0),
        raw_entry(2, ALICE, attrs),
        done(2, 0),
        bind_response(3, 0),
        raw_entry(4, ALICE, &bound),
        done(4, 0),
        bind_response(5, 0),
    ]);
    let run = login(&search_module("ldap://127.0.0.1"), dir, "pw");
    assert_eq!(run.login, Login::BadCredential);
    assert!(
        run.notes.contains("subject_attribute=auto"),
        "{:?}",
        run.notes.lines()
    );
    assert!(
        run.notes
            .contains("has no readable value on the user's entry"),
        "{:?}",
        run.notes.lines()
    );
    assert!(run.dir.replies.is_empty(), "five operations, no more");
}

/// A login already refused for its subject (here a reassigned DN) maps no roles: the group values are
/// never read, so the empty one beside them is never warned about.
#[test]
fn a_login_refused_for_its_subject_maps_no_roles() {
    let other = "1f2e3d4c-5b6a-4789-8abc-def012345678";
    let dir = Directory::new(vec![
        bind_response(1, 0),
        bound_entry(2),
        done(2, 0),
        bind_response(3, 0),
        entry_attrs(
            4,
            ALICE,
            &[("memberOf", &[" "][..]), ("entryUUID", &[other][..])],
        ),
        done(4, 0),
        bind_response(5, 0),
    ]);
    let run = login(&search_module("ldap://127.0.0.1"), dir, "pw");
    assert_eq!(run.login, Login::BadCredential);
    assert!(
        run.notes
            .contains("immutable id differed between the user search and the user bind"),
        "{:?}",
        run.notes.lines()
    );
    assert!(
        !run.notes.contains("empty-group-role"),
        "{:?}",
        run.notes.lines()
    );
    assert!(run.dir.replies.is_empty(), "five operations, no more");
}

/// Issue #5: a mixed readable + non-UTF-8 immutable ID attribute must be refused as multi-valued
/// rather than appearing single-valued after the codec drops the unreadable value, while keeping
/// all-invalid diagnostics, ordinary group decoding, and bind sequencing unchanged.
#[test]
fn mixed_readable_and_unreadable_immutable_id_is_refused_as_multivalued_on_the_wire() {
    let direct = module("ldap://127.0.0.1", serde_json::json!({}));

    // 1. Direct bind: single readable UUID + one non-UTF-8 value on the same description.
    let mixed: &[&[u8]] = &[UUID.as_bytes(), b"\xff\xfe".as_slice()];
    let run = login(
        &direct,
        Directory::new(vec![
            bind_response(1, 0),
            raw_entry(2, ALICE, &[("entryUUID", mixed)]),
            done(2, 0),
        ]),
        "pw",
    );
    assert_eq!(run.login, Login::BadCredential);
    assert!(
        run.notes
            .contains("has more than one value on the user's entry"),
        "{:?}",
        run.notes.lines()
    );

    // 2. Direct bind: readable UUID on `entryUUID` + unreadable value on optioned `entryUUID;x-alt`.
    let one_valid: &[&[u8]] = &[UUID.as_bytes()];
    let one_bad: &[&[u8]] = &[b"\xff\xfe".as_slice()];
    let run = login(
        &direct,
        Directory::new(vec![
            bind_response(1, 0),
            raw_entry(
                2,
                ALICE,
                &[("entryUUID", one_valid), ("entryUUID;x-alt", one_bad)],
            ),
            done(2, 0),
        ]),
        "pw",
    );
    assert_eq!(run.login, Login::BadCredential);
    assert!(
        run.notes
            .contains("has more than one value on the user's entry"),
        "{:?}",
        run.notes.lines()
    );

    // 3. All-invalid immutable ID keeps the existing no-readable-value diagnostic.
    let all_bad: &[&[u8]] = &[b"\xff\xfe".as_slice(), b"\x80\x81".as_slice()];
    let run = login(
        &direct,
        Directory::new(vec![
            bind_response(1, 0),
            raw_entry(2, ALICE, &[("entryUUID", all_bad)]),
            done(2, 0),
        ]),
        "pw",
    );
    assert_eq!(run.login, Login::BadCredential);
    assert!(
        run.notes
            .contains("has no readable value on the user's entry"),
        "{:?}",
        run.notes.lines()
    );

    // 4. Ordinary group decoding with mixed readable/unreadable values still succeeds.
    let mixed_groups: &[&[u8]] = &[b"cn=admins,dc=corp".as_slice(), b"\xff\xfe".as_slice()];
    let run = login(
        &direct,
        Directory::new(vec![
            bind_response(1, 0),
            raw_entry(
                2,
                ALICE,
                &[("entryUUID", one_valid), ("memberOf", mixed_groups)],
            ),
            done(2, 0),
        ]),
        "pw",
    );
    let Login::Identity(p) = run.login else {
        panic!(
            "mixed group values must still admit valid single-valued id: {:?}",
            run.login
        );
    };
    assert_eq!(p.roles, ["admins"]);

    // 5. Search-then-bind: mixed immutable ID is refused as multi-valued without altering bind sequencing.
    let run = auto_login_over(&[("entryUUID", mixed)]);
    assert_eq!(run.login, Login::BadCredential);
    assert!(
        run.notes
            .contains("has more than one value on the user's entry"),
        "{:?}",
        run.notes.lines()
    );
    assert!(run.dir.replies.is_empty(), "five operations, no more");
}

/// A text id that is not hex digits and dashes refuses: never keyed on as text, never passed over for the next
/// attribute (FINISH-g4 review 15:30 point 4).
#[test]
fn a_text_id_that_is_not_hex_is_refused_on_the_wire() {
    let not_hex: &[&[u8]] = &[b"0b5c1d2e-3f40-4a5b-8c6d-7e8f90a1b2zz".as_slice()];
    let unique: &[&[u8]] = &[b"66446001-1dd211b2-80000000-00000001".as_slice()];
    let run = auto_login_over(&[("entryUUID", not_hex), ("nsUniqueId", unique)]);
    assert_eq!(run.login, Login::BadCredential);
    assert!(
        run.notes.contains("not an id of hex digits and dashes"),
        "{:?}",
        run.notes.lines()
    );
    assert!(run.dir.replies.is_empty(), "five operations, no more");
}

/// An `objectGUID` that is not 16 raw bytes on the wire (15 or 17) refuses (FINISH-g4 review 15:30 point 4).
#[test]
fn an_object_guid_that_is_not_16_bytes_is_refused_on_the_wire() {
    for raw in [&[0x11_u8; 15][..], &[0x11_u8; 17][..]] {
        let guid: &[&[u8]] = &[raw];
        let run = auto_login_over(&[("objectGUID", guid)]);
        assert_eq!(run.login, Login::BadCredential, "{} bytes", raw.len());
        assert!(
            run.notes.contains("not a 16-byte objectGUID"),
            "{} bytes: {:?}",
            raw.len(),
            run.notes.lines()
        );
        assert!(run.dir.replies.is_empty(), "{} bytes", raw.len());
    }
}

/// The rc1 promise suite's LDAP rows, each asserted whole against one login's conversation:
/// PROM-bfbdd38d93b15aea / PROM-f5fc270f7231f24d (the three signed differences), PROM-c4c48ceb2163a337 (fails
/// closed), PROM-d5eb966f61c04b0e (an overrunning nested length is refused at once), PROM-fc78fa9ab5c68963 (the
/// 16 MiB inbound cap: one just over is refused, one at the cap is read) and PROM-e21f5e8d0373e3d1 (a directory
/// username and password is what admits a developer).
mod rc1_promises {
    use super::*;

    /// Whether `needle` occurs in `hay`.
    fn has(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    /// The outage text a login came to; any other answer fails the test.
    fn outage(run: &Run) -> &str {
        match &run.login {
            Login::Outage(text) => text,
            other => panic!("expected the login to fail closed as an outage, got {other:?}"),
        }
    }

    /// A direct-bind conversation that admits Alice: her bind, her entry, the search's end.
    fn admitting_conversation() -> Vec<u8> {
        [bind_response(1, 0), bound_entry(2), done(2, 0)].concat()
    }

    /// A BindResponse (message 1, rc 0) of exactly `total` bytes: the LDAPResult then an opaque
    /// serverSaslCreds ([7]) padding it out, which the plugin validates but never decodes.
    fn bind_response_of(total: usize) -> Vec<u8> {
        let result_len = result(0).len();
        let message_len = |pad: usize| {
            ber::tlv_len(ber::int_len(1) + ber::tlv_len(result_len + ber::tlv_len(pad)))
        };
        let mut pad = total;
        while message_len(pad) > total {
            pad -= 1;
        }
        assert_eq!(message_len(pad), total, "a message of {total} bytes");
        let mut op = result(0);
        ber::tlv(&mut op, 0x87, &vec![0_u8; pad]);
        let msg = message(1, ber::element(0x61, &op));
        assert_eq!(msg.len(), total);
        msg
    }

    /// PROM-bfbdd38d93b15aea, PROM-f5fc270f7231f24d, PROM-c4c48ceb2163a337: a malformed reply fails closed (an
    /// outage, never an identity, the connection never handed back) and never panics.
    #[test]
    fn promise_ldap_fails_closed_on_a_malformed_reply_without_panicking() {
        let m = module("ldap://127.0.0.1", serde_json::json!({}));
        let malformed: [Vec<u8>; 5] = [
            // A BindResponse whose LDAPResult lacks its code.
            message(1, ber::element(0x61, &ber::element(ber::OCTET_STRING, b""))),
            // Not a SEQUENCE at all.
            vec![0x04, 0x01, 0x00],
            // An indefinite length.
            vec![0x30, 0x80, 0x00, 0x00],
            // A multi-byte tag.
            vec![0x30, 0x03, 0x1f, 0x01, 0x00],
            // A negative message id.
            message(-1, ber::element(0x61, &result(0))),
        ];
        for reply in malformed {
            let mut replies = vec![reply.clone()];
            replies.extend([bound_entry(2), done(2, 0)]);
            let run = login(&m, Directory::new(replies), "pw");
            outage(&run);
            assert!(
                !run.reusable,
                "{reply:02x?}: a broken stream is never pooled"
            );
            assert_eq!(
                run.dir.written,
                bind(1, ALICE, "pw"),
                "{reply:02x?}: nothing is sent after a malformed reply"
            );
        }

        // Every truncation of a conversation that would admit Alice fails closed; only the whole one admits.
        let all = admitting_conversation();
        for n in 0..all.len() {
            let run = login(&m, Directory::new(vec![all[..n].to_vec()]), "pw");
            outage(&run);
        }
        assert!(matches!(
            login(&m, Directory::new(vec![all.clone()]), "pw").login,
            Login::Identity(_)
        ));

        // Any single corrupted byte is an answer, never a panic.
        for at in 0..all.len() {
            for b in [0x00, 0x01, 0x30, 0x7f, 0x80, 0x84, 0x88, 0xff] {
                let mut corrupt = all.clone();
                corrupt[at] = b;
                let _ = login(&m, Directory::new(vec![corrupt]), "pw");
            }
        }
    }

    /// PROM-bfbdd38d93b15aea, PROM-f5fc270f7231f24d, PROM-c4c48ceb2163a337: a hostless URL fails closed. The
    /// plugin's open and check convert the settings and build the module exactly so: each refuses it as an
    /// R_CONFIG text naming `settings.url`, before any directory is dialled, and never panics.
    #[test]
    fn promise_ldap_fails_closed_on_a_hostless_url_without_panicking() {
        for url in [
            "ldap://",
            "ldaps://",
            "ldap:///dc=x",
            "ldaps://:636",
            "ldap://user@:389",
            "ldap://?uid",
        ] {
            let bag = serde_json::to_vec(&serde_json::json!({
                "url": url,
                "bind_dn_template": "uid={username},ou=people,dc=corp,dc=example",
                "base_dn": "dc=corp,dc=example",
            }))
            .expect("a settings bag");
            let opened = crate::migrate::convert(&bag)
                .and_then(crate::migrate::Converted::into_parts)
                .and_then(|(cfg, _, _)| LdapModule::checked(cfg));
            let refused = opened
                .err()
                .unwrap_or_else(|| panic!("{url}: a hostless URL opened"));
            assert!(
                refused.contains("settings.url") && refused.contains("names no host"),
                "{url}: {refused}"
            );
        }
    }

    /// PROM-d5eb966f61c04b0e, PROM-bfbdd38d93b15aea, PROM-f5fc270f7231f24d: a nested length that overruns the
    /// element holding it is refused immediately: the login fails closed on the one read that carried it,
    /// without waiting for the bytes it promises, reading further, or sending anything more.
    #[test]
    fn promise_ldap_parser_refuses_an_overrunning_nested_length_immediately() {
        let m = module("ldap://127.0.0.1", serde_json::json!({}));
        for overrun in [
            // The BindResponse claims 127 bytes inside a message that holds 3.
            message(1, vec![0x61, 0x7f, 0x0a, 0x01, 0x00]),
            // A long-form length far past the message.
            message(
                1,
                vec![0x61, 0x84, 0x7f, 0xff, 0xff, 0xff, 0x0a, 0x01, 0x00],
            ),
            // An LDAPResult field overrunning its BindResponse.
            message(1, ber::element(0x61, &[0x0a, 0x01, 0x00, 0x04, 0x40, 0x41])),
        ] {
            let replies = vec![overrun.clone(), bound_entry(2), done(2, 0)];
            let run = login(&m, Directory::new(replies), "pw");
            let text = outage(&run);
            assert!(
                text.contains("overruns its parent"),
                "{overrun:02x?}: {text}"
            );
            assert_eq!(
                run.dir.read_max.len(),
                1,
                "{overrun:02x?}: one read, no more"
            );
            assert_eq!(
                run.dir.replies.len(),
                2,
                "{overrun:02x?}: the rest was never read"
            );
            assert_eq!(run.dir.written, bind(1, ALICE, "pw"), "{overrun:02x?}");
            assert!(!run.reusable);
        }
    }

    /// PROM-fc78fa9ab5c68963, PROM-bfbdd38d93b15aea, PROM-f5fc270f7231f24d: a reply one byte over 16 MiB is refused
    /// from its header (its body is never read) and the login fails closed.
    #[test]
    fn promise_ldap_caps_inbound_replies_at_16_mib_refusing_one_just_over() {
        let m = module("ldap://127.0.0.1", serde_json::json!({}));
        let content = u32::try_from(ber::INBOUND_CAP - 6 + 1).expect("fits");
        let mut header = vec![0x30, 0x84];
        header.extend_from_slice(&content.to_be_bytes());
        header.extend_from_slice(&[0x02, 0x01, 0x01]);
        let replies = vec![header, vec![0; 64 * 1024], bound_entry(2), done(2, 0)];
        let run = login(&m, Directory::new(replies), "pw");
        let text = outage(&run);
        assert!(text.contains("16 MiB inbound cap"), "{text}");
        assert!(
            text.contains(&(ber::INBOUND_CAP + 1).to_string()),
            "the refusal names the stated size: {text}"
        );
        assert_eq!(run.dir.read_max.len(), 1, "refused from the header's read");
        assert_eq!(run.dir.replies.len(), 3, "the body was never read");
        assert_eq!(run.dir.written, bind(1, ALICE, "pw"));
        assert!(!run.reusable);
    }

    /// PROM-fc78fa9ab5c68963: a reply of exactly 16 MiB is read whole and the login it answers goes on to admit
    /// Alice.
    #[test]
    fn promise_ldap_reads_a_reply_of_exactly_16_mib() {
        let m = module("ldap://127.0.0.1", serde_json::json!({}));
        let at_cap = bind_response_of(ber::INBOUND_CAP);
        // Handed over 16 KiB per read, whatever size the plugin asks for.
        let mut replies: Vec<Vec<u8>> = at_cap.chunks(16 * 1024).map(<[u8]>::to_vec).collect();
        replies.extend([bound_entry(2), done(2, 0)]);
        let run = login(&m, Directory::new(replies), "pw");
        let Login::Identity(p) = run.login else {
            panic!("a 16 MiB reply is within the cap: {:?}", run.login);
        };
        assert_eq!(
            p.subject,
            format!("ldap-v2:{LOCAL_NAMESPACE}:entryuuid:{UUID}")
        );
        assert!(run.dir.replies.is_empty(), "every reply was read");
    }

    /// A large reply is read in two host steps, not one per 16 KiB: the first read (a chunk) carries its header,
    /// and the second asks for exactly the rest of the message the header measured.
    #[test]
    fn a_large_reply_is_read_in_one_read_once_its_header_is_in() {
        let m = module("ldap://127.0.0.1", serde_json::json!({}));
        let total = 1024 * 1024;
        let large = bind_response_of(total);
        let run = login(
            &m,
            Directory::new(vec![large, bound_entry(2), done(2, 0)]),
            "pw",
        );
        assert!(matches!(run.login, Login::Identity(_)), "{:?}", run.login);
        let chunk = 16 * 1024;
        assert_eq!(
            run.dir.read_max[..2],
            [chunk, u32::try_from(total).expect("fits") - chunk],
            "{:?}",
            run.dir.read_max
        );
        assert!(run.dir.replies.is_empty(), "every reply was read");
    }

    /// PROM-e21f5e8d0373e3d1: a directory username and password is what admits a developer. Direct bind and
    /// search-then-bind each bind as the user with exactly the submitted password and answer the user's subject
    /// and groups; the wrong password is refused as a bad credential.
    #[test]
    fn promise_ldap_admits_a_directory_username_and_password_and_refuses_a_wrong_one() {
        let groups = ["cn=Engineers,ou=g,dc=corp"];
        let direct = module("ldap://127.0.0.1", serde_json::json!({}));
        let dir = Directory::new(vec![
            bind_response(1, 0),
            entry_attrs(
                2,
                ALICE,
                &[("memberOf", &groups[..]), ("entryUUID", &[UUID][..])],
            ),
            done(2, 0),
        ]);
        let run = login(&direct, dir, "alice-pw");
        let Login::Identity(p) = run.login else {
            panic!("direct bind admits alice: {:?}", run.login);
        };
        assert_eq!(
            p.subject,
            format!("ldap-v2:{LOCAL_NAMESPACE}:entryuuid:{UUID}")
        );
        assert_eq!(p.roles, ["Engineers"]);
        assert!(has(&run.dir.written, &bind(1, ALICE, "alice-pw")));
        let run = login(&direct, Directory::new(vec![bind_response(1, 49)]), "wrong");
        assert_eq!(run.login, Login::BadCredential);
        assert!(has(&run.dir.written, &bind(1, ALICE, "wrong")));

        let search = search_module("ldap://127.0.0.1");
        let dir = Directory::new(vec![
            bind_response(1, 0),
            bound_entry(2),
            done(2, 0),
            bind_response(3, 0),
            entries(
                4,
                ALICE,
                &[("memberOf", "CN=eng,DC=x"), ("entryUUID", UUID)],
            ),
            done(4, 0),
            bind_response(5, 0),
        ]);
        let run = login(&search, dir, "alice-pw");
        let Login::Identity(p) = run.login else {
            panic!("search-then-bind admits alice: {:?}", run.login);
        };
        assert_eq!(
            p.subject,
            format!("ldap-v2:{LOCAL_NAMESPACE}:entryuuid:{UUID}")
        );
        assert_eq!(p.roles, ["eng"]);
        assert!(has(&run.dir.written, &bind(3, ALICE, "alice-pw")));
        let dir = Directory::new(vec![
            bind_response(1, 0),
            bound_entry(2),
            done(2, 0),
            bind_response(3, 49),
        ]);
        assert_eq!(login(&search, dir, "wrong").login, Login::BadCredential);
    }
}
