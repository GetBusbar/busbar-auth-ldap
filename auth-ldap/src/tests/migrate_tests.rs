// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings conversion `open` and `check` run on every load path (IF §7.2, round 31): the released 1.5.5
//! shapes become the canonical settings, a current bag is a fixed point, and nothing else is converted. The
//! plugin through the host's `migrate` suite is `testing/conformance/cases.toml`.

use serde_json::{json, Value};

use super::{convert, INSECURE_TRANSPORT_REMOVED};
use crate::ServicePassword;

fn old_settings() -> Value {
    json!({
        "url": "ldaps://directory.example",
        "bind_dn_template": "uid={username},dc=example",
        "base_dn": "dc=example",
        "user_search_filter": "uid={username}",
        "bind_service_dn": "cn=service,dc=example",
        "bind_service_password": "MIGRATION_SECRET_CANARY"
    })
}

fn bag(settings: &Value) -> Vec<u8> {
    serde_json::to_vec(settings).expect("settings serialize")
}

/// The canonical bag a conversion answers, as JSON.
fn canonical(settings: &Value) -> Value {
    let converted = convert(&bag(settings)).expect("converts");
    assert!(converted.changed, "{settings}");
    serde_json::to_value(&converted.cfg).expect("canonical settings serialize")
}

#[test]
fn released_settings_convert_without_disclosing_the_password() {
    let converted = convert(&bag(&old_settings())).expect("converts");
    assert!(converted.changed);
    assert!(converted.lift, "a literal password is named for lifting");
    assert_eq!(converted.timeout_ms, None);
    assert_eq!(converted.report.len(), 2, "{:?}", converted.report);
    assert!(converted.report[0].starts_with("settings.user_search_filter:"));
    assert!(converted.report[1].starts_with("settings.bind_service_password:"));
    assert!(!converted
        .report
        .join("\n")
        .contains("MIGRATION_SECRET_CANARY"));
    // The literal stays in the answered CONFIG until core lifts it; the filter gained its parentheses.
    assert!(
        matches!(
            &converted.cfg.bind_service_password,
            Some(ServicePassword::Literal(text)) if text.as_slice() == b"MIGRATION_SECRET_CANARY"
        ),
        "the literal is kept"
    );
    assert_eq!(
        converted.cfg.user_search_filter.as_deref(),
        Some("(uid={username})")
    );
}

#[test]
fn a_second_conversion_is_a_no_op() {
    let mut once = canonical(&old_settings());
    // The answered CONFIG keeps the literal only until core acts on CORE_CFG(LIFT): core writes it to a secret
    // file and replaces the slot with a reference before the bag is stored or read again (busbar-plugin-abi
    // records.rs `core_cfg::LIFT`), so the next load binds that slot to a handle.
    assert_eq!(
        once["bind_service_password"],
        json!("MIGRATION_SECRET_CANARY")
    );
    once["bind_service_password"] = json!({"$secret": 1});
    let again = convert(&bag(&once)).expect("converts");
    assert!(!again.changed, "the canonical bag is a fixed point");
    assert!(again.report.is_empty(), "{:?}", again.report);
    assert_eq!(again.timeout_ms, None);
    assert!(!again.lift, "a lifted slot is not named again");
}

#[test]
fn timeout_secs_moves_to_core_as_milliseconds() {
    let mut settings = old_settings();
    settings["timeout_secs"] = json!(5);
    let converted = convert(&bag(&settings)).expect("converts");
    assert_eq!(converted.timeout_ms, Some(5_000));
    assert_eq!(converted.cfg.timeout_secs, None, "the key leaves the bag");
    let out = serde_json::to_value(&converted.cfg).unwrap();
    assert!(out.get("timeout_secs").is_none(), "{out}");
    assert!(converted
        .report
        .iter()
        .any(|l| l.starts_with("settings.timeout_secs:") && l.contains("limits.timeout_ms")));
}

/// `allow_insecure_transport` has no 1.6 meaning: true or false, the key is dropped with the BUSBAR-3417 line and
/// maps to nothing (no limit, no `plaintext`, rule 14).
#[test]
fn allow_insecure_transport_is_dropped_with_its_3417_text() {
    for value in [true, false] {
        let mut settings = old_settings();
        settings["allow_insecure_transport"] = json!(value);
        let converted = convert(&bag(&settings)).expect("converts");
        assert!(converted.changed);
        assert_eq!(converted.timeout_ms, None, "it maps to no core config");
        assert!(converted.cfg.allow_insecure_transport.is_none());
        assert!(converted.report.contains(&INSECURE_TRANSPORT_REMOVED));
        let out = serde_json::to_value(&converted.cfg).unwrap();
        assert!(out.get("allow_insecure_transport").is_none(), "{out}");
    }
    assert!(INSECURE_TRANSPORT_REMOVED.starts_with("BUSBAR-3417: "));
    assert!(
        !INSECURE_TRANSPORT_REMOVED.contains("--migrate-config"),
        "the text names no removed command"
    );
}

/// Only a bare item (the old parser's one alternative to a parenthesised filter) is wrapped; a filter that is
/// already RFC 4515, or one that cannot become valid, is left exactly as it is.
#[test]
fn only_valid_bare_items_are_wrapped() {
    let wrapped = |filter: &str| -> Option<String> {
        let mut settings = old_settings();
        settings["user_search_filter"] = json!(filter);
        convert(&bag(&settings))
            .ok()
            .and_then(|c| c.cfg.user_search_filter)
    };
    assert_eq!(
        wrapped("sAMAccountName={username}").as_deref(),
        Some("(sAMAccountName={username})")
    );
    assert_eq!(
        wrapped("(sAMAccountName={username})").as_deref(),
        Some("(sAMAccountName={username})")
    );
    assert_eq!(
        wrapped("(&(objectClass=person)(uid={username}))").as_deref(),
        Some("(&(objectClass=person)(uid={username}))")
    );
    assert_eq!(
        wrapped("uid=a)(b={username}"),
        None,
        "an invalid filter is refused"
    );
}

#[test]
fn unsafe_password_shapes_are_reported_with_a_todo() {
    for password in ["", "line\nbreak"] {
        let mut settings = old_settings();
        settings["bind_service_password"] = json!(password);
        let converted = convert(&bag(&settings)).expect("converts");
        assert!(converted.lift);
        assert!(
            converted
                .report
                .iter()
                .any(|l| l.starts_with("TODO settings.bind_service_password:")),
            "{password:?}: {:?}",
            converted.report
        );
    }
}

#[test]
fn null_filter_and_password_are_unchanged_and_unreported() {
    let settings = json!({
        "url": "ldaps://directory.example",
        "bind_dn_template": "uid={username},dc=example",
        "base_dn": "dc=example",
        "user_search_filter": null,
        "bind_service_password": null
    });
    let converted = convert(&bag(&settings)).expect("converts");
    assert!(!converted.changed);
    assert!(converted.report.is_empty());
    assert!(!converted.lift);
}

/// A password already written as the secret handle core binds is current: nothing to convert, nothing to lift.
#[test]
fn a_bound_secret_handle_is_current() {
    let mut settings = old_settings();
    settings["user_search_filter"] = json!("(uid={username})");
    settings["bind_service_password"] = json!({"$secret": 3});
    let converted = convert(&bag(&settings)).expect("converts");
    assert!(!converted.changed);
    assert!(!converted.lift);
}

/// Settings in no shape this plugin knows are refused, naming the field and never quoting a value.
#[test]
fn settings_in_no_known_shape_are_refused() {
    let refused = |settings: Value| convert(&bag(&settings)).err();
    let mut unknown = old_settings();
    unknown["grp_attr"] = json!("memberOf");
    assert!(refused(unknown).is_some());

    let mut ca = old_settings();
    ca["ca_cert_pem"] = json!("-----BEGIN CERTIFICATE-----");
    let e = refused(ca).expect("a plugin CA is refused");
    assert!(e.contains("settings.ca_cert_pem: BUSBAR-3415"), "{e}");
    assert!(!e.contains("BEGIN CERTIFICATE"), "{e}");

    let mut zero = old_settings();
    zero["timeout_secs"] = json!(0);
    let e = refused(zero).expect("a zero timeout is refused");
    assert!(e.starts_with("settings.timeout_secs: "), "{e}");

    assert!(convert(b"").is_err());
    assert!(convert(b"[1]").is_err());
    assert!(convert(b"null").is_err());
    // A correctly typed positional array is refused too: the settings are an object.
    let positional = br#" ["ldaps://x","uid={username},dc=x","dc=x","memberOf","cn","auto",null,null,null,null,false,null,null]"#;
    let e = convert(positional).expect_err("a positional array is refused");
    assert_eq!(e, "settings: invalid type, expected a JSON object");
}

/// The refusals of retired settings name neither the removed flag nor the removed command.
#[test]
fn retired_setting_refusals_do_not_name_the_removed_flag() {
    let mut ca = old_settings();
    ca["ca_cert_pem"] = json!("x");
    let e = convert(&bag(&ca)).expect_err("refused");
    assert!(!e.contains("--migrate-config"), "{e}");
    assert!(!e.contains("allow_insecure_transport"), "{e}");
}

/// The canonical bag that may carry a 1.5.5 literal password is written straight into a
/// wiped-on-drop block, whole and exactly as the settings read it, however the password's
/// characters must be escaped (a password long enough that its block grows as it is written).
#[test]
fn the_canonical_bag_is_written_into_a_wiped_block() {
    for password in [
        "MIGRATION_SECRET_CANARY".to_string(),
        "\u{1}".repeat(300),
        "\"".repeat(300),
        "é".repeat(300),
    ] {
        let mut settings = old_settings();
        settings["bind_service_password"] = json!(password);
        settings["timeout_secs"] = json!(30);
        let converted = convert(&bag(&settings)).expect("converts");
        assert!(converted.changed);
        let bytes: busbar_plugin_sdk::secure::SecureVec =
            super::canonical_bytes(&converted.cfg).expect("serializes");
        let written: Value = serde_json::from_slice(bytes.as_slice()).expect("canonical JSON");
        assert_eq!(written, serde_json::to_value(&converted.cfg).unwrap());
        assert_eq!(written["bind_service_password"], json!(password));
    }
}
