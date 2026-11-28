// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin type's own pieces: the pooled-connection identity map (IF §6.1, rules (a)-(e), C-POOL-STATE's
//! auth-ldap arm at unit level), reading the submitted credential off the login input, and the TLS mode each URL
//! scheme states. The whole plugin through the host is `auth-ldap-plugin/tests/suite.rs`.

use busbar_plugin_sdk::auth::{tag as auth_tag, BAD_CREDENTIAL};
use busbar_plugin_sdk::fail::failed::F_UNAVAILABLE;
use busbar_plugin_sdk::need::need_flag;
use busbar_plugin_sdk::records::{tag, Reply, Writer};
use busbar_plugin_sdk::types::Status;

use super::{login_reply, read_submitted, tls_flag, Ldap, Pool, POOL_ENTRIES};
use crate::conversation::Security;
use crate::{migrate, LdapModule, Login, ServicePassword};

#[test]
fn the_service_secret_resolver_borrows_a_legacy_literal() {
    let (cfg, settled, _) = migrate::convert(
        br#"{
            "url":"ldaps://directory.example",
            "bind_dn_template":"uid={username},dc=example",
            "base_dn":"dc=example",
            "user_search_filter":"(uid={username})",
            "bind_service_dn":"cn=service,dc=example",
            "bind_service_password":"fixture password"
        }"#,
    )
    .and_then(migrate::Converted::into_parts)
    .expect("legacy settings convert");
    let ldap = Ldap {
        module: LdapModule::checked(cfg).expect("valid settings"),
        settled,
        pool: Default::default(),
    };
    let Some(ServicePassword::Literal(stored)) = &ldap.module.config().bind_service_password else {
        panic!("a legacy instance holds the literal");
    };
    let Ok(resolved) = futures::executor::block_on(ldap.service_secret()) else {
        panic!("a stored password resolves locally");
    };
    assert!(!stored.is_empty());
    assert!(std::ptr::eq(resolved.as_slice(), stored.as_slice()));
}

#[test]
fn the_pool_gives_an_identity_back_once() {
    let mut pool = Pool::default();
    assert!(!pool.take(1), "(a) a new connection starts unknown");
    pool.put(1);
    assert!(pool.take(1), "(b) REUSED with an id held");
    assert!(!pool.take(1), "the id left the pool with its chain");
}

#[test]
fn the_pool_is_bounded_and_drops_the_lowest_id() {
    let mut pool = Pool::default();
    for id in 1..=(POOL_ENTRIES as u64 + 10) {
        pool.put(id);
    }
    assert!(!pool.take(1), "(c) an evicted id is unknown");
    assert!(!pool.take(10));
    assert!(pool.take(11));
    assert!(pool.take(POOL_ENTRIES as u64 + 10));
}

#[test]
fn putting_an_id_back_twice_holds_it_once_and_evicts_nothing() {
    let mut pool = Pool::default();
    for id in 1..=POOL_ENTRIES as u64 {
        pool.put(id);
    }
    pool.put(7);
    assert!(
        pool.take(1),
        "a full pool keeps every id when one is put back"
    );
    assert!(pool.take(7));
    assert!(!pool.take(7));
}

/// The login input is a record list; only `L_USERNAME` and `L_PASSWORD` are read.
#[test]
fn the_submitted_credential_is_read_off_the_records() {
    let mut input = Reply::new();
    input.put_text(auth_tag::L_USERNAME, "alice").unwrap();
    input.put_text(auth_tag::L_PASSWORD, "pw").unwrap();
    input.put_text(auth_tag::L_RETURN_TO, "/after").unwrap();
    let got = read_submitted(input.as_bytes());
    assert_eq!(got.username.as_deref(), Some("alice"));
    assert_eq!(
        got.password.as_ref().map(|p| p.as_slice()),
        Some(&b"pw"[..])
    );
    assert!(got.unreadable.is_none());

    let none = read_submitted(&[]);
    assert!(none.username.is_none() && none.password.is_none() && none.unreadable.is_none());
}

#[test]
fn an_unreadable_field_is_marked() {
    let mut control = Reply::new();
    control.put_text(auth_tag::L_USERNAME, "alice").unwrap();
    control.put_text(auth_tag::L_PASSWORD, "p\u{7}w").unwrap();
    assert!(read_submitted(control.as_bytes()).unreadable.is_some());

    let mut not_text = Reply::new();
    not_text.put(auth_tag::L_USERNAME, &[0xff, 0xfe]).unwrap();
    assert!(read_submitted(not_text.as_bytes()).unreadable.is_some());

    let mut other = Reply::new();
    other.put_text(tag::TEXT, "ignored").unwrap();
    assert!(read_submitted(other.as_bytes()).unreadable.is_none());
}

#[test]
fn the_host_can_distinguish_bad_credentials_from_a_directory_outage() {
    let refused = login_reply(Login::BadCredential).err().expect("refusal");
    assert_eq!(refused.status(), Status::REFUSED);
    assert_eq!(refused.code(), BAD_CREDENTIAL);

    let outage_text = "the directory closed the connection";
    let unavailable = login_reply(Login::Outage(outage_text.to_string()))
        .err()
        .expect("directory unavailable");
    assert_eq!(unavailable.status(), Status::FAILED);
    assert_eq!(unavailable.code(), F_UNAVAILABLE);
    assert_eq!(unavailable.text(), outage_text);
}

/// TRANSPORT-SECURITY-POLICY §5, auth-ldap row: `ldaps://` is TLS_REQUIRED, `ldap://` with `start_tls` is
/// TLS_INBAND, plain `ldap://` is TLS_NONE.
#[test]
fn each_scheme_states_its_tls_mode() {
    assert_eq!(tls_flag(Security::Implicit), need_flag::TLS_REQUIRED);
    assert_eq!(tls_flag(Security::StartTls), need_flag::TLS_INBAND);
    assert_eq!(tls_flag(Security::Plain), need_flag::TLS_NONE);
}
