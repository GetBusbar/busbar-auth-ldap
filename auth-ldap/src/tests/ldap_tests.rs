// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin type's own pieces: the pooled-connection identity map (IF §6.1, rules (a)-(e), C-POOL-STATE's
//! auth-ldap arm at unit level), reading the submitted credential off the login input, and the TLS mode each URL
//! scheme states. The whole plugin through the host is `auth-ldap-plugin/tests/suite.rs`.

use busbar_plugin_abi::auth::tag as auth_tag;
use busbar_plugin_abi::need::need_flag;
use busbar_plugin_abi::records::{tag, Reply, Writer};

use super::{read_submitted, tls_flag, Pool, POOL_ENTRIES};
use crate::conversation::Security;

#[test]
fn the_pool_gives_an_identity_back_once() {
    let mut pool = Pool::default();
    assert_eq!(pool.take(1), None, "(a) a new connection starts empty");
    pool.put(1, "cn=svc,dc=x".to_string());
    assert_eq!(
        pool.take(1).as_deref(),
        Some("cn=svc,dc=x"),
        "(b) REUSED with an id held"
    );
    assert_eq!(pool.take(1), None, "the entry left the map with its chain");
}

#[test]
fn the_pool_is_bounded_and_drops_the_oldest() {
    let mut pool = Pool::default();
    for id in 1..=(POOL_ENTRIES as u64 + 10) {
        pool.put(id, format!("cn=svc{id},dc=x"));
    }
    assert_eq!(pool.take(1), None, "(c) an evicted id is unknown");
    assert_eq!(pool.take(10), None);
    assert!(pool.take(11).is_some());
    assert!(pool.take(POOL_ENTRIES as u64 + 10).is_some());
}

#[test]
fn putting_an_id_back_replaces_its_entry() {
    let mut pool = Pool::default();
    pool.put(7, "cn=a,dc=x".to_string());
    pool.put(7, "cn=b,dc=x".to_string());
    assert_eq!(pool.take(7).as_deref(), Some("cn=b,dc=x"));
    assert_eq!(pool.take(7), None);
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
        got.password.as_ref().map(|p| p.as_bytes()),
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

/// TRANSPORT-SECURITY-POLICY §5, auth-ldap row: `ldaps://` is TLS_REQUIRED, `ldap://` with `start_tls` is
/// TLS_INBAND, plain `ldap://` is TLS_NONE.
#[test]
fn each_scheme_states_its_tls_mode() {
    assert_eq!(tls_flag(Security::Implicit), need_flag::TLS_REQUIRED);
    assert_eq!(tls_flag(Security::StartTls), need_flag::TLS_INBAND);
    assert_eq!(tls_flag(Security::Plain), need_flag::TLS_NONE);
}
