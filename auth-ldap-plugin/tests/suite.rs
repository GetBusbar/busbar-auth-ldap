// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `ldap` plugin through the SDK's auth suite and `migrate` suite (IF §14), on the safe test host: the
//! generic cases (describe, open, close, the entry guard, zeroize) on the plugin's own `PLUGIN` and, in CI, its
//! release cdylib through admit (`BUSBAR_PLUGIN_CDYLIB`). No `unsafe`, no raw door.
//!
//! LDAP judges no bearer credential (`verify` is not declared; the plugin offers `login` alone, with the
//! credential form), so the auth suite runs no verify cases. The login itself (the bind, the group read, the
//! conversation over the connection Needs, the pooled bind identity) is held by the logic crate's unit tests
//! over scripted streams (`auth-ldap/src/tests/`); a login suite over a scripted connection is
//! `busbar_plugin_test`'s to add (the gap is named in the handoff).
//!
//! These replace the old door tests (`conformance`, `former_names`, `settings_validation`): the former name is
//! the `former_names:` argument of `plugin!`, and the settings conversion is a table of `migrate` rows.

use busbar_auth_ldap::PLUGIN;
use busbar_plugin_abi::fail::failed::F_UNAVAILABLE;
use busbar_plugin_abi::fail::refused::R_CONFIG;
use busbar_plugin_abi::records::core_cfg;
use busbar_plugin_test::suites::harness::Harness;
use busbar_plugin_test::suites::{self, MigrateExpect};
use busbar_plugin_test::{call_cx, FakeNeeds, LoginIn, PortError};
use std::time::Duration;

/// The canonical settings of a direct-bind instance.
const DIRECT: &[u8] = br#"{"url":"ldaps://directory.example:636","bind_dn_template":"uid={username},ou=people,dc=example","base_dn":"dc=example"}"#;

/// The describe, open and close cases of the auth suite, no verify cases.
#[test]
fn the_auth_suite_runs_a_login_only_plugin() {
    suites::auth(&PLUGIN, DIRECT, FakeNeeds::new(), &[]);
}

/// A search-then-bind instance resolves its service password through the secret Need (D_SECRET_PATH).
#[test]
fn the_auth_suite_runs_a_search_then_bind_instance() {
    let mut needs = FakeNeeds::new();
    needs.secret("/bind_service_password", b"svc-secret");
    suites::auth(
        &PLUGIN,
        br#"{"url":"ldap://directory.example:389","start_tls":true,"bind_dn_template":"{username}@example","base_dn":"dc=example","user_search_filter":"(sAMAccountName={username})","bind_service_dn":"cn=svc,dc=example","bind_service_password":{"env":"LDAP_SERVICE_PASSWORD"}}"#,
        needs,
        &[],
    );
}

#[test]
fn invalid_service_password_stops_before_directory_open() {
    const SAMPLE: &str = "sample service setting";
    let mut needs = FakeNeeds::new();
    needs.secret("/bind_service_password", format!("{SAMPLE}\n").as_bytes());
    let harness = Harness::admit(PLUGIN.plugin(), needs).expect("admit LDAP plugin");
    let auth = harness
        .open_auth(
            "test-ldap",
            br#"{"url":"ldaps://directory.example:636","bind_dn_template":"uid={username},dc=example","base_dn":"dc=example","user_search_filter":"(uid={username})","bind_service_dn":"cn=fixture,dc=example","bind_service_password":{"env":"LDAP_SERVICE_PASSWORD"}}"#,
        )
        .expect("open LDAP instance");
    let result = harness.block_on(auth.login(
        call_cx(Duration::from_secs(10)),
        LoginIn::Credential {
            username: "fixture-user",
            password: b"sample login text",
        },
    ));
    assert!(
        harness.seen().is_empty(),
        "the login attempted a directory open"
    );
    assert!(matches!(
        result,
        Err(PortError::Failed { code, text, .. }) if code == F_UNAVAILABLE
            && text.contains("contains a control character")
            && !text.contains(SAMPLE)
    ));
    assert!(harness
        .logs()
        .iter()
        .all(|line| !line.message.contains(SAMPLE)));
}

/// The canonical bag is a fixed point: nothing is handed back.
#[test]
fn the_canonical_settings_are_current_and_nothing_is_handed_back() {
    suites::migrate(
        &PLUGIN,
        DIRECT,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: None,
            core_cfg: &[],
        },
    );
}

/// 1.5.5 `timeout_secs` becomes CORE_CFG(LIMITS) in milliseconds (no `plaintext`, rule 14) and leaves the bag.
#[test]
fn timeout_secs_becomes_the_instance_limit() {
    suites::migrate(
        &PLUGIN,
        br#"{"url":"ldaps://directory.example:636","bind_dn_template":"uid={username},ou=people,dc=example","base_dn":"dc=example","timeout_secs":5}"#,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(DIRECT),
            core_cfg: &[(core_cfg::LIMITS, "", br#"{"timeout_ms":5000}"#)],
        },
    );
}

/// `allow_insecure_transport`, true or false, is dropped (BUSBAR-3417) and maps to no core config at all.
#[test]
fn allow_insecure_transport_is_dropped_and_maps_to_nothing() {
    for value in ["true", "false"] {
        let bag = format!(
            r#"{{"url":"ldaps://directory.example:636","bind_dn_template":"uid={{username}},ou=people,dc=example","base_dn":"dc=example","allow_insecure_transport":{value}}}"#
        );
        suites::migrate(
            &PLUGIN,
            bag.as_bytes(),
            FakeNeeds::new(),
            MigrateExpect::Settled {
                config: Some(DIRECT),
                core_cfg: &[],
            },
        );
    }
}

/// A 1.5.5 literal service password stays in the answered CONFIG and CORE_CFG(LIFT) names its slot: core lifts it
/// to a private secret file and writes the reference; the plugin never writes a file or invents a reference.
#[test]
fn a_literal_service_password_is_named_for_lifting() {
    let search = br#"{"url":"ldaps://directory.example:636","bind_dn_template":"uid={username},ou=people,dc=example","base_dn":"dc=example","user_search_filter":"(uid={username})","bind_service_dn":"cn=svc,dc=example","bind_service_password":"svc-secret"}"#;
    suites::migrate(
        &PLUGIN,
        search,
        FakeNeeds::new(),
        MigrateExpect::Settled {
            config: Some(search),
            core_cfg: &[(core_cfg::LIFT, "", br#""/bind_service_password""#)],
        },
    );
}

/// A bare filter item gains its parentheses; the rest is untouched.
#[test]
fn a_bare_filter_item_gains_parentheses() {
    suites::migrate(
        &PLUGIN,
        br#"{"url":"ldaps://directory.example:636","bind_dn_template":"uid={username},ou=people,dc=example","base_dn":"dc=example","user_search_filter":"uid={username}","bind_service_dn":"cn=svc,dc=example","bind_service_password":{"env":"LDAP_SERVICE_PASSWORD"}}"#,
        {
            let mut needs = FakeNeeds::new();
            needs.secret("/bind_service_password", b"svc-secret");
            needs
        },
        MigrateExpect::Settled {
            config: Some(
                br#"{"url":"ldaps://directory.example:636","bind_dn_template":"uid={username},ou=people,dc=example","base_dn":"dc=example","user_search_filter":"(uid={username})","bind_service_dn":"cn=svc,dc=example","bind_service_password":{"env":"LDAP_SERVICE_PASSWORD"}}"#,
            ),
            core_cfg: &[],
        },
    );
}

/// Settings in no shape this plugin knows are refused `R_CONFIG` (`open` writes nothing).
#[test]
fn settings_in_no_known_shape_are_refused() {
    for bag in [
        &br#"{"url":"ldaps://x","bind_dn_template":"uid={username},dc=x","base_dn":"dc=x","grp_attr":"memberOf"}"#[..],
        br#"{"url":"ldaps://x","bind_dn_template":"uid={username},dc=x","base_dn":"dc=x","ca_cert_pem":"-----BEGIN CERTIFICATE-----"}"#,
        br#"{"url":"https://x","bind_dn_template":"uid={username},dc=x","base_dn":"dc=x"}"#,
        br#"{"url":"ldaps://x","bind_dn_template":"uid=fixed,dc=x","base_dn":"dc=x"}"#,
        br#"{"url":"ldaps://x","bind_dn_template":"uid={username},dc=x","base_dn":"dc=x","timeout_secs":0}"#,
        br#"[1]"#,
        b"null",
    ] {
        suites::migrate(
            &PLUGIN,
            bag,
            FakeNeeds::new(),
            MigrateExpect::Refused(R_CONFIG),
        );
    }
}
