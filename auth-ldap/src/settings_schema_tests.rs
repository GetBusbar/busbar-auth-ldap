// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The describe-time schema and the settings reader agree on representative settings: every bag the schema
//! accepts the reader takes, and every one it refuses the reader refuses (the one named exception, a retired
//! `ca_cert_pem` value, is the schema's way of letting the reader name BUSBAR-3415).

use crate::{ldap, LdapConfig, LdapModule};
use serde_json::{json, Value};

const SCHEMA: &str = include_str!("../settings.schema.json");

fn validator() -> jsonschema::Validator {
    let schema: Value = serde_json::from_str(SCHEMA).expect("schema JSON");
    jsonschema::validator_for(&schema).expect("valid settings schema")
}

/// What `check` and `open` do with a bag: convert it, then build the logic.
fn reader_accepts(settings: &Value) -> bool {
    let bytes = serde_json::to_vec(settings).expect("settings JSON");
    crate::migrate::convert(&bytes)
        .and_then(|c| LdapModule::new(c.cfg))
        .is_ok()
}

fn agree(cases: &[(Value, bool)]) {
    let validator = validator();
    for (settings, accepted) in cases {
        assert_eq!(
            validator.is_valid(settings),
            *accepted,
            "schema: {settings}"
        );
        assert_eq!(reader_accepts(settings), *accepted, "reader: {settings}");
    }
}

#[test]
fn the_schema_is_the_one_describe_hands_core() {
    let schema: Value = serde_json::from_str(SCHEMA).expect("schema JSON");
    assert_eq!(schema["type"], "object");
    assert_eq!(ldap::SETTINGS_SCHEMA, SCHEMA);
}

#[test]
fn settings_schema_matches_the_settings_reader() {
    let minimal = json!({"url":"ldaps://directory.example","bind_dn_template":"uid={username},dc=example","base_dn":"dc=example"});
    agree(&[
        (minimal.clone(), true),
        (json!({}), false),
        (json!([]), false),
    ]);
    for (key, value, accepted) in [
        ("bind_dn_template", json!("uid=someone"), false),
        ("bind_dn_template", json!("{username}@example"), false),
        ("base_dn", json!(""), true),
        ("group_attr", json!("\u{2003}"), false),
        ("role_from", json!("dn"), true),
        ("role_from", json!("CN"), false),
        ("timeout_secs", json!(0), false),
        ("timeout_secs", json!(1), true),
        ("timeout_secs", json!(120), true),
        ("timeout_secs", json!(121), false),
        ("start_tls", Value::Null, false),
        ("bind_service_password", Value::Null, true),
        ("bind_service_password", json!("secret"), true),
        ("bind_service_password", json!({"$secret": -1}), false),
        ("bind_service_password", json!({"$secret": 0}), true),
        ("bind_service_password", json!({"$secret": 1}), true),
        (
            "bind_service_password",
            json!({"$secret": 4_294_967_295_u64}),
            true,
        ),
        (
            "bind_service_password",
            json!({"$secret": 4_294_967_296_u64}),
            false,
        ),
        ("unknown", Value::Null, false),
        ("url", json!(" "), false),
        ("url", json!(1), false),
        ("group_attr", json!(1), false),
        ("user_search_filter", json!("(uid=fixed)"), false),
        ("ca_cert_pem", json!(1), false),
        ("ca_cert_pem", Value::Null, true),
        ("allow_insecure_transport", json!("yes"), false),
        ("allow_insecure_transport", json!(true), true),
        ("allow_insecure_transport", json!(false), true),
        // An explicit null is absent: direct bind, with no service DN needed.
        ("user_search_filter", Value::Null, true),
        ("bind_service_dn", Value::Null, true),
    ] {
        let mut settings = minimal.clone();
        settings[key] = value;
        agree(&[(settings, accepted)]);
    }
    // Each required key, missing alone, is refused by both.
    for key in ["url", "bind_dn_template", "base_dn"] {
        let mut settings = minimal.clone();
        settings.as_object_mut().unwrap().remove(key);
        agree(&[(settings, false)]);
    }
}

#[test]
fn legacy_null_options_are_treated_as_absent() {
    let validator = validator();
    for key in ["allow_insecure_transport", "timeout_secs"] {
        let mut settings = json!({"url":"ldaps://directory.example","bind_dn_template":"uid={username},dc=example","base_dn":"dc=example"});
        settings[key] = Value::Null;
        assert!(reader_accepts(&settings), "reader rejects {key}: null");
        assert!(validator.is_valid(&settings), "schema rejects {key}: null");
    }
}

#[test]
fn search_then_bind_needs_its_service_account() {
    let mut search = json!({
        "url": "ldaps://directory.example",
        "bind_dn_template": "uid={username},dc=example",
        "base_dn": "dc=example",
        "user_search_filter": "(uid={username})"
    });
    agree(&[(search.clone(), false)]);
    search["bind_service_dn"] = json!("cn=service,dc=example");
    agree(&[(search.clone(), false)]);
    search["bind_service_password"] = json!({"$secret": 2});
    search["bind_dn_template"] = json!("{username}@example");
    agree(&[(search.clone(), true)]);
    // The placeholder alone refuses, the service account present.
    let mut fixed = search.clone();
    fixed["user_search_filter"] = json!("(uid=fixed)");
    agree(&[(fixed, false)]);
    search["bind_service_dn"] = Value::Null;
    agree(&[(search.clone(), false)]);
    search["bind_service_dn"] = json!(" ");
    agree(&[(search, false)]);
}

/// A retired `ca_cert_pem` value is admitted by the schema so the reader can refuse it by name and code.
#[test]
fn a_retired_ca_is_admitted_by_the_schema_and_refused_by_the_reader() {
    let settings = json!({
        "url": "ldaps://directory.example",
        "bind_dn_template": "uid={username},dc=example",
        "base_dn": "dc=example",
        "ca_cert_pem": "-----BEGIN CERTIFICATE-----"
    });
    assert!(validator().is_valid(&settings));
    assert!(!reader_accepts(&settings));
}

#[test]
fn the_schema_defaults_are_the_readers() {
    let cfg: LdapConfig = serde_json::from_value(
        json!({"url":"ldaps://directory.example","bind_dn_template":"uid={username},dc=example","base_dn":"dc=example"}),
    )
    .unwrap();
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    let props = &schema["properties"];
    assert_eq!(props["group_attr"]["default"], cfg.group_attr);
    assert_eq!(props["start_tls"]["default"], cfg.start_tls);
    assert_eq!(props["role_from"]["default"], "cn");
    assert_eq!(cfg.role_from, crate::RoleFrom::Cn);
    assert_eq!(props["bind_service_password"]["writeOnly"], true);
}

/// `subject_attribute` is `auto` (the default) or one of the immutable ids the plugin reads; the schema and the
/// reader agree on it, and on its default.
#[test]
fn subject_attribute_is_one_of_the_immutable_ids() {
    let minimal = json!({"url":"ldaps://directory.example","bind_dn_template":"uid={username},dc=example","base_dn":"dc=example"});
    for (value, accepted) in [
        (json!("auto"), true),
        (json!("entryUUID"), true),
        (json!("objectGUID"), true),
        (json!("nsUniqueId"), true),
        (json!("uid"), false),
        (json!("dn"), false),
        (json!(""), false),
        (json!(1), false),
        (Value::Null, false),
    ] {
        let mut settings = minimal.clone();
        settings["subject_attribute"] = value;
        agree(&[(settings, accepted)]);
    }
    let schema: Value = serde_json::from_str(SCHEMA).unwrap();
    assert_eq!(schema["properties"]["subject_attribute"]["default"], "auto");
}
