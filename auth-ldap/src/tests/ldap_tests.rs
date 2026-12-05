// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin type's own pieces: the pooled-connection identity map (IF §6.1, rules (a)-(e), C-POOL-STATE's
//! auth-ldap arm at unit level), reading the submitted credential off the login input, and the TLS mode each URL
//! scheme states. The whole plugin through the host is `testing/conformance/cases.toml`.

use busbar_plugin_sdk::auth::BAD_CREDENTIAL;
use busbar_plugin_sdk::fail::failed::F_UNAVAILABLE;
use busbar_plugin_sdk::need::need_flag;
use busbar_plugin_sdk::typed::auth::LoginRecord;
use busbar_plugin_sdk::types::Status;

use super::{failed_login, service_refusal, submitted, tls_flag, Ldap, Pool, POOL_ENTRIES};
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
    let Ok(resolved) = ldap.service_source() else {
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

/// The login input's records; only the username and the password are read, the last of each wins.
#[test]
fn the_submitted_credential_is_read_off_the_records() {
    let got = submitted(
        [
            LoginRecord::Username(b"alice"),
            LoginRecord::Password(b"old"),
            LoginRecord::Password(b"pw"),
            LoginRecord::ReturnTo(b"/after"),
            LoginRecord::Other,
        ]
        .into_iter(),
    );
    assert_eq!(got.username, Some("alice"));
    assert_eq!(
        got.password.as_ref().map(|p| p.as_slice()),
        Some(&b"pw"[..])
    );
    assert!(got.unreadable.is_none());

    let none = submitted(std::iter::empty());
    assert!(none.username.is_none() && none.password.is_none() && none.unreadable.is_none());
}

/// PERF-HOTPATH guard: the username is read in place off the login input (the login plans while the input is
/// in hand), never copied; the password alone is copied, into a block that is wiped when it drops.
#[test]
fn the_submission_is_read_without_copying_the_username() {
    let username = b"alice";
    let before = crate::counts::copies();
    let got = submitted(
        [
            LoginRecord::Username(username),
            LoginRecord::Password(b"pw"),
        ]
        .into_iter(),
    );
    let copies = crate::counts::copies() - before;
    println!("PERF-HOTPATH submission copies: {copies}");
    assert!(got.username.iter().any(|name| *name == "alice"));
    assert_eq!(copies, 0, "reading the submission copied the username");
    assert_eq!(got.username.unwrap().as_ptr(), username.as_ptr());
}

#[test]
fn an_unreadable_field_is_marked() {
    for records in [
        vec![
            LoginRecord::Username(b"alice"),
            LoginRecord::Password(b"p\x07w"),
        ],
        vec![LoginRecord::Username(&[0xff, 0xfe])],
        vec![LoginRecord::Password(&[0xff, 0xfe])],
        vec![LoginRecord::Malformed],
    ] {
        assert!(submitted(records.into_iter()).unreadable.is_some());
    }
    assert!(submitted([LoginRecord::Other].into_iter())
        .unreadable
        .is_none());
}

#[test]
fn the_host_can_distinguish_bad_credentials_from_a_directory_outage() {
    let refused = failed_login(Login::BadCredential).expect_err("refusal");
    assert_eq!(refused.status(), Status::REFUSED);
    assert_eq!(refused.code(), BAD_CREDENTIAL);

    let outage_text = "the directory closed the connection";
    let unavailable =
        failed_login(Login::Outage(outage_text.to_string())).expect_err("directory unavailable");
    assert_eq!(unavailable.status(), Status::FAILED);
    assert_eq!(unavailable.code(), F_UNAVAILABLE);
    assert_eq!(unavailable.text(), outage_text);
}

/// A resolved service password the directory could never accept (unresolved, not UTF-8, a control character)
/// stops a search-then-bind login before the directory is opened: the login FAILs F_UNAVAILABLE and the failure's
/// text is the one record of why. The refusal is decided host-free, so it writes no log line (conformance
/// `login.0`, "an invalid service password stops before the directory open", observes only_logs).
#[test]
fn an_invalid_service_password_fails_before_the_directory_without_a_log_line() {
    for (password, why) in [
        (&b""[..], "was not resolved"),
        (&[0xff, 0xfe][..], "is not UTF-8"),
        (
            &b"sample service setting\n"[..],
            "contains a control character",
        ),
    ] {
        let refused =
            service_refusal(password).expect_err("an unusable service password is refused");
        assert_eq!(refused.status(), Status::FAILED);
        assert_eq!(refused.code(), F_UNAVAILABLE);
        assert!(refused.text().contains(why), "{why}");
    }
    assert!(service_refusal(b"fixture password").is_ok());
}

/// TRANSPORT-SECURITY-POLICY §5, auth-ldap row: `ldaps://` is TLS_REQUIRED, `ldap://` with `start_tls` is
/// TLS_INBAND, plain `ldap://` is TLS_NONE.
#[test]
fn each_scheme_states_its_tls_mode() {
    assert_eq!(tls_flag(Security::Implicit), need_flag::TLS_REQUIRED);
    assert_eq!(tls_flag(Security::StartTls), need_flag::TLS_INBAND);
    assert_eq!(tls_flag(Security::Plain), need_flag::TLS_NONE);
}

/// The rc1 promise suite's share of PROM-aa6d007e2154b8e1 that this plugin owns: LDAP signs in through Busbar's
/// username and password form (a credential login, not a redirect), and of what that form hands the plugin only
/// the username and the password are read.
mod rc1_promises {
    use super::*;
    use busbar_plugin_sdk::typed::auth::{Auth, Facts, Methods};

    /// PROM-aa6d007e2154b8e1: the plugin declares a login, and that login is the credential form.
    #[test]
    fn promise_ldap_declares_the_username_and_password_form_login() {
        assert_eq!(<Ldap as Auth>::METHODS, Methods::LOGIN);
        assert_eq!(<Ldap as Auth>::FACTS, Facts::LOGIN_CREDENTIAL);
        assert_ne!(<Ldap as Auth>::FACTS, Facts::LOGIN_REDIRECT);
    }

    /// PROM-aa6d007e2154b8e1: of a submission carrying every other login record, the plugin reads the username
    /// and the password alone; the rest neither changes the credential nor marks it unreadable.
    #[test]
    fn promise_ldap_reads_only_the_username_and_password_fields() {
        let got = submitted(
            [
                LoginRecord::ReturnTo(b"/after"),
                LoginRecord::RedirectUri(b"https://evil.example/cb"),
                LoginRecord::StateKey(b"k"),
                LoginRecord::Nonce(b"n"),
                LoginRecord::CallbackQuery(b"code=x"),
                LoginRecord::State(b"s"),
                LoginRecord::Username(b"alice"),
                LoginRecord::Connect(b"c"),
                LoginRecord::Scope(b"admin"),
                LoginRecord::Password(b"pw"),
                LoginRecord::Other,
            ]
            .into_iter(),
        );
        assert_eq!(got.username, Some("alice"));
        assert_eq!(
            got.password.as_ref().map(|p| p.as_slice()),
            Some(&b"pw"[..])
        );
        assert!(got.unreadable.is_none());

        let without = submitted(
            [
                LoginRecord::ReturnTo(b"/after"),
                LoginRecord::State(b"s"),
                LoginRecord::Nonce(b"n"),
                LoginRecord::Other,
            ]
            .into_iter(),
        );
        assert!(without.username.is_none() && without.password.is_none());
        assert!(without.unreadable.is_none());
    }
}
