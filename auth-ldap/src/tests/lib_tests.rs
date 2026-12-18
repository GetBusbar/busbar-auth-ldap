// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests for the PURE surface of the LDAP plugin: settings parsing and checks, bind-DN templating +
//! injection defense, LDAP filter escaping, the group-DN to role normalization, and the bind logic over a fake
//! directory (async, driven by `futures::executor::block_on`). The codec and the conversation over a stream have
//! their own files (`tests/codec_tests.rs`, `tests/conversation_tests.rs`); the plugin through the host's
//! suites is `testing/conformance/cases.toml`.

use crate::escape_filter_value as escape_filter;
use crate::groups::{first_cn, roles_from_group_dns, validate_username};
use crate::notes::Notes;
use crate::{
    BindError, DirEntry, Identity, Io, LdapBackend, LdapConfig, LdapModule, Login, RoleFrom,
    SearchScope,
};
use busbar_plugin_sdk::secure::SecureVec;
use futures::executor::block_on;
use std::collections::BTreeMap;

/// A fake directory's operational failure, from its text.
impl From<String> for Io {
    fn from(e: String) -> Self {
        Self::Failed(e)
    }
}

impl LdapModule {
    /// The logic from settings, checked as every load checks them ([`crate::check_settings`], which
    /// `migrate::convert` runs before [`LdapModule::checked`]).
    pub(crate) fn new(cfg: LdapConfig) -> Result<Self, String> {
        crate::check_settings(&cfg)?;
        Self::checked(cfg)
    }

    /// The check of a settings blob: everything the blob earns on its own, with no secret in hand.
    pub(crate) fn validate_settings(settings: &[u8]) -> Result<(), String> {
        crate::check_settings(&crate::parse_settings(settings)?)
    }

    /// The bind logic over a fake directory (whose `connect` is the trait's no-op), the service password
    /// resolved from the settings as the plugin resolves a literal.
    pub(crate) fn bind_and_identify_on<B: LdapBackend>(
        &self,
        ldap: &mut B,
        username: &str,
        password: &str,
    ) -> Result<Identity, BindError> {
        let service = match &self.config().bind_service_password {
            Some(crate::ServicePassword::Literal(text)) => text.clone(),
            _ => SecureVec::new(),
        };
        let password = SecureVec::from(password.as_bytes());
        let Some((plan, password)) = self.plan(ldap.note(), Some(username), Some(&password)) else {
            return Err(BindError::InvalidCredentials);
        };
        if matches!(&plan, crate::LoginPlan::Search(_)) {
            crate::validate_service_password(&service)
                .map_err(|why| BindError::Directory(why.to_string()))?;
        }
        block_on(self.identify(ldap, &plan, password, &service))
    }

    /// One submission as the plugin's entry point runs it: the plan (what the plugin refuses on its own, before
    /// any directory step), then the login over `ldap`.
    pub(crate) async fn login<B: LdapBackend>(
        &self,
        ldap: &mut B,
        username: Option<&str>,
        password: Option<&SecureVec>,
        service: &SecureVec,
    ) -> Login {
        let Some((plan, password)) = self.plan(ldap.note(), username, password) else {
            return Login::BadCredential;
        };
        if matches!(&plan, crate::LoginPlan::Search(_)) {
            if let Err(why) = crate::validate_service_password(service) {
                return Login::Outage(why.to_string());
            }
        }
        self.login_over(ldap, &plan, password, service).await
    }
}

/// The settings every test starts from, as `check` and `open` read them.
fn base_cfg() -> LdapConfig {
    serde_json::from_value(serde_json::json!({
        "url": "ldaps://ad.corp.example:636",
        "bind_dn_template": "uid={username},ou=people,dc=corp,dc=example",
        "base_dn": "dc=corp,dc=example"
    }))
    .expect("valid config parses")
}

#[test]
fn config_defaults_apply() {
    let cfg = base_cfg();
    assert_eq!(cfg.group_attr, "memberOf");
    assert_eq!(cfg.role_from, RoleFrom::Cn);
    assert_eq!(cfg.timeout_secs, None);
    assert!(!cfg.start_tls);
}

#[test]
fn config_rejects_unknown_field() {
    let r: Result<LdapConfig, _> = serde_json::from_value(serde_json::json!({
        "url": "ldaps://x", "bind_dn_template": "uid={username},dc=x", "base_dn": "dc=x",
        "grp_attr": "memberOf"
    }));
    assert!(r.is_err(), "unknown field must be rejected");
}

/// A malformed bag is refused in the parser's words only: sonic-rs appends ` at line L column C` and up to
/// eight bytes of the bag either side of the error, which can be the service password (#4).
#[test]
fn a_malformed_bag_is_refused_without_echoing_it() {
    for (bag, words) in [
        (
            r#"{"url":"ldaps://h","bind_service_password":"S3CR3T"x"#,
            "settings: Expected this character to be either a ',' or a '}' while parsing",
        ),
        (
            r#"{"url":"ldaps://h","bind_service_password":"S3CR3T","x":1}"#,
            "settings: unknown field `x`",
        ),
        (
            "{\"url\":\"ldaps://h\",\n\"bind_service_password\":\"S3CR3T\"\n,\"x\":1}",
            "settings: unknown field `x`",
        ),
        (
            r#"{"url":"ldaps://h","bind_service_password":"S3CR3T"#,
            "settings: ",
        ),
    ] {
        let Err(e) = crate::parse_settings(bag.as_bytes()) else {
            panic!("{bag:?} is refused");
        };
        assert!(e.starts_with(words), "{bag:?}: {e:?}");
        assert!(!e.contains("S3CR3T"), "{bag:?}: {e:?}");
        assert!(!e.contains("3T"), "no fragment of the password: {e:?}");
        assert!(!e.contains(" at line "), "{bag:?}: {e:?}");
        assert!(!e.contains(['\n', '\r', '\t']), "one line: {e:?}");
    }
}

#[test]
fn a_wrong_setting_value_is_refused_without_echoing_it() {
    for (key, value, sample, expected) in [
        (
            "role_from",
            serde_json::json!("sample-mode"),
            "sample-mode",
            "`cn` or `dn`",
        ),
        (
            "start_tls",
            serde_json::json!("sample-flag"),
            "sample-flag",
            "invalid type",
        ),
        (
            "timeout_secs",
            serde_json::json!("30"),
            "30",
            "invalid type",
        ),
        (
            "bind_service_password",
            serde_json::json!({"$secret": "sample-number"}),
            "sample-number",
            "invalid type",
        ),
        (
            "bind_service_password",
            serde_json::json!({"$secret": 5_368_709_120_u64}),
            "5368709120",
            "invalid value",
        ),
    ] {
        let mut settings = serde_json::json!({
            "url": "ldaps://directory.example",
            "bind_dn_template": "uid={username},dc=example",
            "base_dn": "dc=example"
        });
        settings[key] = value;
        let error = crate::parse_settings(&serde_json::to_vec(&settings).unwrap()).unwrap_err();
        assert!(!error.contains(sample), "{error}");
        assert!(
            error.starts_with(&format!("settings.{key}: ")),
            "expected key {key} in {error}"
        );
        assert!(error.contains(expected), "{error}");
    }

    let missing = crate::parse_settings(b"{}").unwrap_err();
    assert_eq!(missing, "settings: missing field `url`");
    let array = crate::parse_settings(b"[]").unwrap_err();
    assert_eq!(array, "settings: invalid type, expected a JSON object");
    let positional = br#"  ["ldaps://directory.example","uid={username},dc=example","dc=example"]"#;
    assert_eq!(
        crate::parse_settings(positional).unwrap_err(),
        "settings: invalid type, expected a JSON object"
    );
}

#[test]
fn new_requires_username_placeholder() {
    let mut cfg = base_cfg();
    cfg.bind_dn_template = "uid=fixed,dc=corp,dc=example".to_string();
    assert!(LdapModule::new(cfg).is_err());
}

/// Direct bind: the expanded template is the Base DN of the group read, so a template that can
/// never expand to a DN (an AD UPN, no `=`) would bind every user and then fail every group read.
/// `new()` refuses it at boot; search-then-bind (where the DN comes from the search) still accepts it.
#[test]
fn new_refuses_a_direct_bind_template_that_is_not_a_dn() {
    let mut cfg = base_cfg();
    cfg.bind_dn_template = "{username}@corp.example".to_string();
    assert!(
        LdapModule::new(cfg).is_err(),
        "a direct-bind template with no `=` can never name the entry the groups are read from"
    );

    let mut cfg = search_cfg();
    cfg.bind_dn_template = "{username}@corp.example".to_string();
    assert!(
        LdapModule::new(cfg).is_ok(),
        "search-then-bind takes the DN from the search, so the template is not read as a DN"
    );
}

/// `timeout_secs: 0` expires every connect and operation at once; `new()` refuses it at boot.
#[test]
fn new_refuses_a_zero_timeout() {
    let mut cfg = base_cfg();
    cfg.timeout_secs = Some(0);
    assert!(LdapModule::new(cfg).is_err());
}

/// L7: `timeout_secs` bounds each directory operation, and a login runs several; an unbounded one
/// lets a hung directory pin every in-flight slot. It is capped at 120 seconds, by name.
#[test]
fn new_refuses_a_timeout_past_120_seconds() {
    let mut cfg = base_cfg();
    cfg.timeout_secs = Some(120);
    assert!(LdapModule::new(cfg).is_ok(), "120 is the cap");
    let mut cfg = base_cfg();
    cfg.timeout_secs = Some(121);
    let e = LdapModule::new(cfg).err().expect("121 is refused");
    assert!(e.starts_with("settings.timeout_secs: "), "{e}");
}

/// A blank `group_attr` reads back no groups, so every login would bind no roles; refused at boot.
#[test]
fn new_refuses_an_empty_group_attr() {
    for attr in ["", "  "] {
        let mut cfg = base_cfg();
        cfg.group_attr = attr.to_string();
        assert!(LdapModule::new(cfg).is_err(), "group_attr {attr:?}");
    }
}

/// An empty `base_dn` is a working search base on some directories (the AD Global Catalog on
/// 3268/3269 and OpenLDAP with `olcDefaultSearchBase` serve a subtree search from base ""), so
/// `new()` accepts it in both modes, as 1.5.5 did.
#[test]
fn new_accepts_an_empty_base_dn() {
    let mut cfg = search_cfg();
    cfg.base_dn = String::new();
    assert!(LdapModule::new(cfg).is_ok(), "search-then-bind");
    let mut cfg = base_cfg();
    cfg.base_dn = String::new();
    assert!(LdapModule::new(cfg).is_ok(), "direct bind");
}

#[test]
fn search_then_bind_requires_service_dn() {
    let mut cfg = search_cfg();
    cfg.bind_service_dn = None;
    let e = LdapModule::new(cfg)
        .err()
        .expect("no service DN is refused");
    assert!(e.starts_with("settings.bind_service_dn: "), "{e}");
}

/// A `user_search_filter` without the `{username}` placeholder would look up the same entry for
/// every login; `new()` refuses it.
#[test]
fn new_requires_search_filter_placeholder() {
    let mut cfg = search_cfg();
    cfg.user_search_filter = Some("(objectClass=person)".to_string());
    assert!(LdapModule::new(cfg).is_err());
}

#[test]
fn an_unparseable_search_filter_is_refused_by_name() {
    for bad in [
        "(sAMAccountName={username}".to_string(),
        "sAMAccountName={username})".to_string(),
        "((uid={username}))".to_string(),
        "uid={username}".to_string(),
        format!("{}(uid={{username}}){}", "(!".repeat(40), ")".repeat(40)),
        // `{username}` where an attribute or a matching rule goes parses for a bare-name sample
        // but fails for most real usernames: the boot check's sample carries escapes.
        "({username}=jdoe)".to_string(),
        "(cn:{username}:=jdoe)".to_string(),
    ] {
        let mut cfg = search_cfg();
        cfg.user_search_filter = Some(bad.clone());
        let Err(e) = LdapModule::new(cfg) else {
            panic!("{bad:?} is refused at open");
        };
        assert!(e.contains("settings.user_search_filter: "), "{e}");
        assert!(!e.contains("username}"), "the template is not quoted: {e}");
        let blob = serde_json::json!({
            "url": "ldaps://ad.corp.example:636",
            "bind_dn_template": "uid={username},dc=corp,dc=example",
            "base_dn": "dc=corp,dc=example",
            "user_search_filter": bad,
            "bind_service_dn": "cn=svc,dc=corp,dc=example",
        })
        .to_string();
        let e = LdapModule::validate_settings(blob.as_bytes()).expect_err("refused at validate");
        assert!(e.contains("settings.user_search_filter: "), "{e}");
    }
}

/// `{username}` in an assertion value passes the boot check in every filter shape that takes one.
#[test]
fn a_search_filter_with_the_username_in_value_positions_is_accepted() {
    for good in [
        "(sAMAccountName={username})",
        "(|(uid={username})(mail={username}@corp.example))",
        "(&(objectClass=person)(cn={username}*))",
        "(cn:caseExactMatch:={username})",
        "(!(uid=svc-{username}))",
    ] {
        let mut cfg = search_cfg();
        cfg.user_search_filter = Some(good.to_string());
        assert!(LdapModule::new(cfg).is_ok(), "{good:?} is a valid template");
    }
}

/// With a search filter set, a service DN but NO password would make `simple_bind(dn,
/// "")` an UNAUTHENTICATED bind. `new()` must require the password too.
#[test]
fn search_then_bind_requires_service_password() {
    let mut cfg = base_cfg();
    cfg.user_search_filter = Some("(sAMAccountName={username})".to_string());
    cfg.bind_service_dn = Some("cn=svc,dc=corp,dc=example".to_string());

    assert_eq!(
        crate::check_settings(&cfg).err().as_deref(),
        Some("settings.bind_service_password: is not set")
    );
    cfg.bind_service_dn = None;
    let err = LdapModule::new(cfg)
        .err()
        .expect("both service fields are missing");
    assert_eq!(
        err.lines().collect::<Vec<_>>(),
        [
            "settings.bind_service_dn: is required with user_search_filter (search-then-bind binds as it first)",
            "settings.bind_service_password: is not set",
        ]
    );
}

/// A service DN with an EMPTY-STRING password would be an unauthenticated bind: the login refuses it as a directory
/// failure before any bind (the settings conversion names it for the operator, `migrate_tests`).
#[test]
fn search_then_bind_never_binds_with_an_empty_service_password() {
    let mut cfg = search_cfg();
    cfg.bind_service_password = Some(crate::ServicePassword::Literal(SecureVec::new()));
    let m = LdapModule::new(cfg).unwrap();
    let mut fake = FakeLdap::default();
    let r = m.bind_and_identify_on(&mut fake, "alice", "pw");
    assert!(matches!(r, Err(BindError::Directory(_))), "{r:?}");
    assert!(fake.binds.is_empty(), "no bind went out: {:?}", fake.binds);
}

#[test]
fn search_then_bind_validates_service_password_before_connecting() {
    for (bytes, reason) in [
        (b"sample\ntext".as_slice(), "contains a control character"),
        (b"\xff".as_slice(), "is not UTF-8"),
        (b"".as_slice(), "was not resolved"),
    ] {
        let mut cfg = search_cfg();
        cfg.bind_service_password = Some(crate::ServicePassword::Literal(SecureVec::from(bytes)));
        let module = LdapModule::new(cfg).unwrap();
        let mut backend = FakeLdap {
            connect_err: true,
            ..Default::default()
        };
        let result = module.bind_and_identify_on(&mut backend, "test-user", "test-text");
        assert!(
            matches!(&result, Err(BindError::Directory(message)) if message.contains(reason)),
            "expected a service password validation error ({reason}), got {result:?}"
        );
        // The refusal names the reason, never the service password itself.
        assert!(
            !format!("{result:?}").contains("sample"),
            "the refusal echoed the service password: {result:?}"
        );
        assert_eq!(backend.connects, 0);
        assert!(
            !format!("{result:?}").contains("sample"),
            "the refusal never echoes the service password"
        );
    }
}

/// The service-account password must never appear in a `Debug` dump of the config: `LdapConfig`'s
/// hand-written `Debug` redacts it.
#[test]
fn service_password_redacted_in_debug() {
    let cfg: LdapConfig = serde_json::from_value(serde_json::json!({
        "url": "ldaps://ad.corp.example:636",
        "bind_dn_template": "uid={username},dc=corp,dc=example",
        "base_dn": "dc=corp,dc=example",
        "user_search_filter": "(sAMAccountName={username})",
        "bind_service_dn": "cn=svc,dc=corp,dc=example",
        "bind_service_password": "super-secret-pw"
    }))
    .expect("config with a service password deserializes");
    let dbg = format!("{cfg:?}");
    assert!(
        !dbg.contains("super-secret-pw"),
        "service password must not leak in Debug: {dbg}"
    );
    assert!(dbg.contains("[REDACTED]"), "expected a redaction marker");
}

#[test]
fn bind_dn_templating_substitutes_username() {
    let m = LdapModule::new(base_cfg()).unwrap();
    assert_eq!(
        m.bind_dn_for("alice").unwrap(),
        "uid=alice,ou=people,dc=corp,dc=example"
    );
}

/// PERF-HOTPATH golden: the bind DN, written piece by piece, is the template with the username in each
/// placeholder exactly as `str::replace` wrote it.
#[test]
fn the_bind_dn_is_the_template_replaced() {
    for template in [
        "uid={username},ou=people,dc=corp,dc=example",
        "{username}",
        "{username},dc=x",
        "x={username}",
        "cn={username}+uid={username},dc=x",
        "{username}{username}",
        "{user{username}name}",
        "{username",
        "cn=\u{fc}{username}\u{e9},dc=x",
    ] {
        let mut cfg = base_cfg();
        cfg.bind_dn_template = template.to_string();
        let m = LdapModule::checked(cfg).expect("the module builds");
        for user in ["alice", "a", "j.doe", "\u{fc}-ser", "x y", "{username}"] {
            assert_eq!(
                m.bind_dn_for(user).unwrap(),
                template.replace("{username}", user),
                "{template:?} {user:?}"
            );
        }
    }
}

/// PERF-HOTPATH golden: a role folded char by char (and a capital sigma by `str::to_lowercase` itself) is
/// `str::to_lowercase`'s fold.
#[test]
fn a_folded_value_is_its_to_lowercase() {
    for s in [
        "",
        "abc",
        "CN=Engineers,OU=Groups,DC=corp",
        "CN=\u{dc}n\u{ef}c\u{f6}d\u{e9},DC=x",
        "\u{3a3}",
        "\u{391}\u{3a3}",
        "\u{3a3}\u{391}\u{3a3}",
        "a\u{3a3} b",
        "CN=\u{39f}\u{394}\u{3a5}\u{3a3}\u{3a3}\u{395}\u{3a5}\u{3a3},DC=x",
        "a\u{301}\u{3a3}",
        "\u{130}stanbul",
        "\u{1c5}",
        "\u{1e9e}",
        "\u{2126}",
        "CN=\u{216b}",
        "\u{fb03}",
        "\u{10400}",
    ] {
        assert_eq!(crate::folded(s), s.to_lowercase(), "{s:?}");
    }
}

#[test]
fn bind_dn_rejects_injection_username() {
    let m = LdapModule::new(base_cfg()).unwrap();

    for bad in [
        "alice,dc=corp,dc=example",
        "a=b",
        "x\\,y",
        "semi;colon",
        "with\0nul",
        "plus+sign",
        "quo\"te",
        "less<than",
        "greater>than",
    ] {
        assert!(
            m.bind_dn_for(bad).is_err(),
            "username {bad:?} should be rejected"
        );
    }
}

/// Control characters outside the explicit forbidden set (tab, BEL, DEL, C1) are still refused.
#[test]
fn bind_dn_rejects_other_control_characters() {
    for bad in ["alice\tx", "al\u{7}ice", "alice\u{7f}", "a\u{85}b"] {
        assert!(
            validate_username(bad).is_err(),
            "username {bad:?} should be rejected"
        );
    }
}

/// RFC 4514 §2.4 must-escape positions: a leading or trailing space and a leading '#'. A lenient
/// directory binds `alice` for `alice `, so accepting them would mint a second principal id for
/// one directory entry.
#[test]
fn bind_dn_rejects_rfc4514_must_escape_positions() {
    let m = LdapModule::new(base_cfg()).unwrap();
    for bad in [" alice", "alice ", "#61", " "] {
        assert!(
            m.bind_dn_for(bad).is_err(),
            "username {bad:?} should be rejected"
        );
    }

    for ok in ["alice smith", "a#b"] {
        assert!(
            m.bind_dn_for(ok).is_ok(),
            "username {ok:?} should be allowed"
        );
    }
}

#[test]
fn a_lone_backslash_username_is_refused() {
    for bad in ["\\", "alice\\", "\\alice", "a\\b"] {
        assert!(validate_username(bad).is_err(), "{bad:?} is refused");
    }
    let m = LdapModule::new(base_cfg()).unwrap();
    assert!(m.bind_dn_for("alice\\").is_err());
}

#[test]
fn username_validation_allows_normal_names() {
    for ok in ["alice", "alice.smith", "a_b-c", "user@corp.example"] {
        assert!(validate_username(ok).is_ok(), "{ok} should be allowed");
    }

    assert!(validate_username("bad,name").is_err());
    for (bad, said) in [
        ("bad,name", "characters not allowed in a bind DN"),
        ("bad\0name", "characters not allowed in a bind DN"),
        (" lead", "starts or ends with a space"),
        ("#hash", "starts or ends with a space, or starts with `#`"),
    ] {
        let e = validate_username(bad).expect_err(bad);
        assert!(e.contains(said), "{bad:?}: {e}");
    }
}

#[test]
fn filter_escaping_neutralizes_metachars() {
    assert_eq!(escape_filter("a*b"), "a\\2ab");
    assert_eq!(escape_filter("a(b)c"), "a\\28b\\29c");
    assert_eq!(escape_filter("a\\b"), "a\\5cb");
    assert_eq!(escape_filter("plain"), "plain");
    assert_eq!(escape_filter("a\0b"), "a\\00b");
}

#[test]
fn first_cn_extracts_leading_cn() {
    assert_eq!(
        first_cn("CN=engineers,OU=Groups,DC=corp,DC=example").as_deref(),
        Some("engineers")
    );

    assert_eq!(first_cn("cn=sre,dc=x").as_deref(), Some("sre"));

    assert_eq!(
        first_cn("CN=Smith\\, Alice,OU=People,DC=x").as_deref(),
        Some("Smith, Alice")
    );
    assert_eq!(first_cn("OU=nope,DC=x"), None);
}

/// `\XX` hex-pair DN escapes (RFC 4514) must be resolved, not left literal. Consecutive
/// hex bytes decode together as UTF-8.
/// L3: an RDN with no `=` (malformed, or a lenient directory's) is skipped, not the end of the
/// search, and a multi-valued RDN (`CN=a+UID=b`) is split at its unescaped `+`: the CN is its own
/// AVA's value, in either position; an escaped `\+` stays in the value.
#[test]
fn first_cn_skips_a_bad_rdn_and_splits_a_multi_valued_one() {
    assert_eq!(first_cn("garbage,CN=eng,DC=x"), Some("eng".to_string()));
    assert_eq!(first_cn("CN=eng+UID=e1,OU=g,DC=x"), Some("eng".to_string()));
    assert_eq!(first_cn("UID=e1+CN=eng,OU=g,DC=x"), Some("eng".to_string()));
    assert_eq!(first_cn("CN=a\\+b,DC=x"), Some("a+b".to_string()));
    assert_eq!(first_cn("OU=g+UID=x,DC=x"), None);
    assert_eq!(first_cn("OU=Team,CN=Admins,DC=example"), None);
    assert_eq!(
        roles_from_group_dns(&["OU=Team,CN=Admins,DC=example".to_string()], RoleFrom::Cn),
        vec!["OU=Team,CN=Admins,DC=example".to_string()]
    );
}

#[test]
fn first_cn_unescapes_hex_pairs() {
    assert_eq!(first_cn("CN=\\41,DC=x").as_deref(), Some("A"));

    assert_eq!(first_cn("CN=caf\\C3\\A9,DC=x").as_deref(), Some("café"));

    assert_eq!(
        first_cn("CN=A\\,\\42,DC=x").as_deref(),
        Some("A,B") // `\,` → ',', `\42` → 'B'
    );
}

/// An escaped trailing space is part of the value. Unescaped ASCII spaces at the ends are trimmed.
#[test]
fn first_cn_keeps_an_escaped_trailing_space() {
    assert_eq!(
        first_cn("CN=ops\\ ,OU=Groups,DC=corp").as_deref(),
        Some("ops ")
    );
    assert_eq!(
        roles_from_group_dns(
            &["CN=Admins\\ ,OU=Groups,DC=corp".to_string()],
            RoleFrom::Cn
        ),
        vec!["Admins ".to_string()]
    );
    // An escaped backslash then a real (unescaped) space: the space is trimmed.
    assert_eq!(first_cn("CN=a\\\\ ,DC=x").as_deref(), Some("a\\"));
    assert_eq!(first_cn(r"CN=Ops\20,OU=Groups").as_deref(), Some("Ops "));
    assert_eq!(first_cn("CN=  eng  ,DC=x").as_deref(), Some("eng"));
}

#[test]
fn first_cn_keeps_literal_unicode_whitespace() {
    let literal = first_cn("CN=\u{a0}ops\u{2003},DC=x");
    let hex = first_cn(r"CN=\C2\A0ops\E2\80\83,DC=x");

    assert_eq!(hex.as_deref(), Some("\u{a0}ops\u{2003}"));
    assert_eq!(literal, hex);
}

/// A group DN whose CN is empty falls back to the whole trimmed DN, never silently dropped.
#[test]
fn an_empty_cn_falls_back_to_the_whole_dn() {
    let roles = roles_from_group_dns(&["CN=,OU=Ops,DC=corp".to_string()], RoleFrom::Cn);
    assert_eq!(roles, vec!["CN=,OU=Ops,DC=corp".to_string()]);
}

#[test]
fn roles_cn_mode_maps_and_dedups() {
    let dns = vec![
        "CN=engineers,OU=Groups,DC=corp,DC=example".to_string(),
        "CN=sre,OU=Groups,DC=corp,DC=example".to_string(),
        // Same CN under a different OU path: dedups after CN extraction.
        "CN=engineers,OU=Other,DC=corp,DC=example".to_string(),
    ];
    let roles = roles_from_group_dns(&dns, RoleFrom::Cn);
    assert_eq!(roles, vec!["engineers".to_string(), "sre".to_string()]);
}

/// A blank or CN-less-empty memberOf value yields no role; Dn mode trims and de-duplicates.
#[test]
fn roles_drop_blank_values_and_dn_mode_trims_and_dedups() {
    let blank = vec!["  ".to_string(), String::new()];
    assert!(roles_from_group_dns(&blank, RoleFrom::Cn).is_empty());
    assert!(roles_from_group_dns(&blank, RoleFrom::Dn).is_empty());
    // An empty CN falls back to the whole trimmed value, never an empty role.
    assert_eq!(
        roles_from_group_dns(&["CN=,DC=x".to_string()], RoleFrom::Cn),
        vec!["CN=,DC=x".to_string()]
    );
    assert_eq!(
        roles_from_group_dns(
            &[" CN=A,DC=x ".to_string(), "cn=a,dc=x".to_string()],
            RoleFrom::Dn
        ),
        vec!["cn=a,dc=x".to_string()]
    );
}

/// The default `cn` mode keeps the directory's case, exactly as v1.0.3 (busbar 1.5.5) did. A 1.5.5
/// config keys `role_bindings` by that spelling (`Engineers:` for `CN=Engineers`); folding the case
/// would make every such key miss after an upgrade, and the user would silently hold no role.
#[test]
fn roles_cn_mode_keeps_the_directorys_case() {
    let dns = vec![
        "CN=Engineers,OU=Groups,DC=corp,DC=example".to_string(),
        "CN=SRE,OU=Groups,DC=corp,DC=example".to_string(),
        "cn=Platform-Eng,ou=groups,dc=corp,dc=example".to_string(),
        // No CN RDN: the trimmed value, case kept.
        " OU=Ops,DC=corp,DC=example ".to_string(),
    ];
    let roles = roles_from_group_dns(&dns, RoleFrom::Cn);
    assert_eq!(
        roles,
        vec![
            "Engineers".to_string(),
            "SRE".to_string(),
            "Platform-Eng".to_string(),
            "OU=Ops,DC=corp,DC=example".to_string(),
        ],
        "a CN maps to a role in the directory's own case, as in busbar 1.5.5"
    );
}

#[test]
fn roles_dn_mode_lowercases_full_dn() {
    let dns = vec!["CN=Engineers,OU=Groups,DC=Corp,DC=Example".to_string()];
    let roles = roles_from_group_dns(&dns, RoleFrom::Dn);
    assert_eq!(roles, vec!["cn=engineers,ou=groups,dc=corp,dc=example"]);
}

#[test]
fn roles_empty_when_no_groups() {
    assert!(roles_from_group_dns(&[], RoleFrom::Cn).is_empty());
}

/// LDAP is a `Credential` method: it has no confidential-client `client_secret`. The config type has
/// no such field, and `deny_unknown_fields` rejects one if an operator configures it — the
/// structural "client_secret must be absent" guarantee for a Credential method.
#[test]
fn config_rejects_client_secret() {
    let r: Result<LdapConfig, _> = serde_json::from_value(serde_json::json!({
        "url": "ldaps://x",
        "bind_dn_template": "uid={username},dc=x",
        "base_dn": "dc=x",
        "client_secret": "should-not-exist-for-ldap"
    }));
    assert!(
        r.is_err(),
        "a Credential method must have no client_secret slot"
    );
}

/// A scriptable in-memory [`LdapBackend`] standing in for a live directory, so the post-connect bind
/// logic — result-code handling, ambiguity, group cap, roles, principal id — is unit-testable.
struct FakeLdap {
    connects: usize,
    connect_err: bool,
    /// A bind whose password equals this string returns `reject_rc` (49, invalidCredentials, when
    /// unset); all others 0.
    reject_password: Option<String>,
    /// The result code a `reject_password` bind returns; `None` means 49.
    reject_rc: Option<u32>,
    /// Entries returned by the Subtree (search-then-bind user lookup) search.
    search_entries: Vec<DirEntry>,
    /// Group values returned on the Base (group read) search.
    group_values: Vec<String>,
    /// The attribute name under which `group_values` are returned; `memberOf` by default.
    group_attr: String,
    /// Further attribute descriptions returned on the group read, beside `group_values`.
    extra_attrs: Vec<(String, Vec<String>)>,
    /// Every bind DN attempted, in order.
    binds: Vec<String>,
    /// Every search filter the module actually sent, in order, so the RFC 4515 escaping is tested
    /// AS APPLIED (`the_user_search_filter_is_escaped_as_applied_not_just_in_isolation`).
    filters: Vec<String>,
    /// Every bind attempted as `(dn, password)`, in order.
    ///
    /// The DN alone is not enough to catch the sharpest failure this module could have: on the
    /// search-then-bind path, binding the USER's DN with the SERVICE account's password would
    /// authenticate anyone who merely exists in the directory, and a fake that records only DNs
    /// cannot tell that apart from a correct bind. See
    /// `search_then_bind_authenticates_with_the_submitted_password`.
    bind_pairs: Vec<(String, String)>,
    /// Every search issued, in order, as `(base, scope, attrs)` with scope `"base"` or `"subtree"`,
    /// so a test can assert WHICH entry the group read targets and WHICH attribute it asks for.
    searches: Vec<(String, &'static str, Vec<String>)>,
    /// Set once `unbind` is called.
    unbound: bool,
    /// Inject a TRANSPORT failure (`Err`) from `simple_bind` when the bind DN equals this — models a
    /// connect/TLS/timeout error, distinct from a non-zero result code. Lets each service-bind and
    /// user-bind Directory→Reject branch be exercised independently.
    bind_err_on: Option<String>,
    /// Inject a TRANSPORT failure (`Err`) from the Subtree (search-then-bind user lookup) search.
    subtree_err: bool,
    /// Inject a TRANSPORT failure (`Err`) from the Base (group read) search.
    base_err: bool,
    /// The Base (group read) search answers no entry at all (an ACL hiding the bound user's own
    /// entry).
    base_empty: bool,
    /// The Base (group read) search omits every subject attribute (an ACL hiding the immutable id
    /// from the bound user).
    base_no_subject: bool,
    /// The UNBIND fails (a directory that drops the connection after the group read).
    unbind_err: bool,
    /// The DN the Base (group read) search answers its entry under, as the directory spells it;
    /// unset, the DN the user bound as.
    entry_dn: Option<String>,
    /// The directory holds no subject attribute for anyone: no `entryUUID`, `objectGUID` or `nsUniqueId` is
    /// answered, though asked for. Unset, every entry a search answers carries the asked-for subject
    /// attribute (the [`FAKE_UUID`] family) unless the test gave the entry its own.
    no_subject: bool,
    /// The diagnostic lines the logic noted.
    notes: Notes,
}

impl Default for FakeLdap {
    fn default() -> Self {
        Self {
            connects: 0,
            connect_err: false,
            reject_password: None,
            reject_rc: None,
            search_entries: Vec::new(),
            group_values: Vec::new(),
            group_attr: "memberOf".to_string(),
            extra_attrs: Vec::new(),
            binds: Vec::new(),
            filters: Vec::new(),
            bind_pairs: Vec::new(),
            searches: Vec::new(),
            unbound: false,
            bind_err_on: None,
            subtree_err: false,
            base_err: false,
            base_empty: false,
            base_no_subject: false,
            unbind_err: false,
            entry_dn: None,
            no_subject: false,
            notes: Notes::default(),
        }
    }
}

/// The `entryUUID` every fake entry carries unless a test says otherwise.
const FAKE_UUID: &str = "0b5c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3";

/// The value the fake answers for an asked-for subject attribute: an `objectGUID` as the codec hands it
/// (lowercase hex of the 16 raw bytes), any other as text.
fn fake_subject_value(attr: &str) -> Option<&'static str> {
    match attr {
        "entryUUID" => Some(FAKE_UUID),
        "objectGUID" => Some("00112233445566778899aabbccddeeff"),
        "nsUniqueId" => Some("66446001-1dd211b2-80000000-00000001"),
        _ => None,
    }
}

impl FakeLdap {
    /// `entry` with the first asked-for subject attribute, as a directory answers it, when the test gave it none
    /// of the asked-for ones (a directory holds one kind of id: `auto`, asking for all three, gets the first).
    fn with_subject(&self, entry: &mut DirEntry, attrs: &[&str]) {
        if self.no_subject || entry.dn.is_empty() {
            return;
        }
        let mut asked = attrs
            .iter()
            .copied()
            .filter(|a| fake_subject_value(a).is_some());
        if asked
            .clone()
            .any(|a| entry.attrs.keys().any(|k| k.eq_ignore_ascii_case(a)))
        {
            return;
        }
        if let Some(attr) = asked.next() {
            let value = fake_subject_value(attr).unwrap_or_default();
            entry
                .attrs
                .insert(attr.to_string(), vec![value.to_string()]);
        }
    }
}

impl LdapBackend for FakeLdap {
    async fn connect(&mut self) -> Result<(), Io> {
        self.connects += 1;
        if self.connect_err {
            return Err(Io::Failed("test connection is unavailable".to_string()));
        }
        Ok(())
    }
    async fn simple_bind(&mut self, dn: &str, password: &SecureVec) -> Result<u32, Io> {
        let password =
            String::from_utf8(password.as_slice().to_vec()).expect("a test password is text");
        let password = password.as_str();
        self.binds.push(dn.to_string());
        self.bind_pairs.push((dn.to_string(), password.to_string()));
        if self.bind_err_on.as_deref() == Some(dn) {
            return Err(format!("transport failure binding {dn}").into());
        }
        let rc = if self.reject_password.as_deref() == Some(password) {
            self.reject_rc.unwrap_or(49)
        } else {
            0
        };
        Ok(rc)
    }

    async fn search(
        &mut self,
        base: &str,
        scope: SearchScope,
        filter: &str,
        attrs: &[&str],
    ) -> Result<crate::Found, Io> {
        let attrs_asked = attrs;
        let label = match scope {
            SearchScope::Base => "base",
            SearchScope::Subtree => "subtree",
        };
        self.searches.push((
            base.to_string(),
            label,
            attrs.iter().map(|a| a.to_string()).collect(),
        ));
        match scope {
            SearchScope::Subtree => {
                self.filters.push(filter.to_string());
                if self.subtree_err {
                    return Err("transport failure on user search".to_string().into());
                }
                let mut found = self.search_entries.clone();
                for entry in &mut found {
                    self.with_subject(entry, attrs);
                }
                Ok(found)
            }

            SearchScope::Base => {
                if self.base_err {
                    return Err("transport failure on group read".to_string().into());
                }
                if self.base_empty {
                    return Ok(crate::Found::from([]));
                }
                let mut attrs = BTreeMap::new();
                if !self.group_values.is_empty() {
                    attrs.insert(self.group_attr.clone(), self.group_values.clone());
                }
                for (k, v) in &self.extra_attrs {
                    attrs.insert(k.clone(), v.clone());
                }
                let mut entry = DirEntry {
                    dn: self
                        .entry_dn
                        .clone()
                        .or_else(|| self.binds.last().cloned())
                        .unwrap_or_default(),
                    attrs,
                    ..Default::default()
                };
                if !self.base_no_subject {
                    if self.entry_dn.is_none() && self.search_entries.len() == 1 {
                        for asked in attrs_asked {
                            if fake_subject_value(asked).is_some()
                                && !entry.attrs.keys().any(|k| k.eq_ignore_ascii_case(asked))
                            {
                                for (k, v) in &self.search_entries[0].attrs {
                                    if crate::attribute_type(k).eq_ignore_ascii_case(asked) {
                                        entry.attrs.insert(k.clone(), v.clone());
                                    }
                                }
                            }
                        }
                    }
                    self.with_subject(&mut entry, attrs_asked);
                }
                Ok(crate::Found::from([entry]))
            }
        }
    }

    async fn unbind(&mut self) -> Result<(), Io> {
        self.unbound = true;
        if self.unbind_err {
            return Err(Io::Failed(
                "the directory closed the connection".to_string(),
            ));
        }
        Ok(())
    }

    fn note(&mut self) -> &mut Notes {
        &mut self.notes
    }
}

#[test]
fn a_failed_unbind_is_ignored() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let mut fake = FakeLdap {
        group_values: vec!["CN=engineers,OU=Groups,DC=corp,DC=example".to_string()],
        unbind_err: true,
        ..Default::default()
    };
    let p = m
        .bind_and_identify_on(&mut fake, "alice", "pw")
        .expect("the login stands");
    assert!(fake.unbound, "the unbind was attempted");
    assert_eq!(p.roles, vec!["engineers".to_string()]);
}

/// RED before the trust store: the plugin carried its own CA (`ca_cert_pem`, layered on the public
/// roots, never checked to be a CA or unexpired). It is retired: any value is refused by name with
/// its code, and the CA belongs in `outbound.tls.destinations` (BUSBAR-3415).
#[test]
fn a_plugin_ca_is_refused_and_named_to_the_trust_store() {
    for pem in [include_str!("ca.pem"), "not a certificate"] {
        let mut cfg = base_cfg();
        cfg.ca_cert_pem = Some(pem.to_string());
        let e = LdapModule::new(cfg).err().expect("refused at boot");
        assert!(e.contains("settings.ca_cert_pem: BUSBAR-3415"), "{e}");
        assert!(e.contains("outbound.tls.destinations"), "{e}");
    }
}

fn search_cfg() -> LdapConfig {
    serde_json::from_value(serde_json::json!({
        "url": "ldaps://ad.corp.example:636",
        "bind_dn_template": "uid={username},dc=corp,dc=example",
        "base_dn": "dc=corp,dc=example",
        "user_search_filter": "(sAMAccountName={username})",
        "bind_service_dn": "cn=svc,dc=corp,dc=example",
        "bind_service_password": "svc-secret"
    }))
    .expect("valid search-then-bind config parses")
}

/// A wrong password → non-zero bind rc → `InvalidCredentials`.
#[test]
fn bind_wrong_password_is_invalid_credentials() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let mut fake = FakeLdap {
        reject_password: Some("wrongpw".to_string()),
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "alice", "wrongpw");
    assert!(matches!(r, Err(BindError::InvalidCredentials)));
}

#[test]
fn a_non_49_user_bind_rc_is_an_outage_only_for_a_server_condition() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let bind = |rc: u32| {
        let mut fake = FakeLdap {
            reject_password: Some("pw-secret".to_string()),
            reject_rc: Some(rc),
            ..Default::default()
        };
        m.bind_and_identify_on(&mut fake, "alice", "pw-secret")
    };
    for rc in [51, 52] {
        match bind(rc) {
            Err(BindError::Directory(e)) => {
                assert!(e.contains(&format!("rc={rc}")), "got {e:?}");
                assert!(!e.contains("pw-secret"), "the password leaked: {e:?}");
            }
            r => panic!("rc {rc} should be a Directory failure, got {r:?}"),
        }
    }
    for rc in [48, 50, 53, 32, 19, 34, 999] {
        match bind(rc) {
            Err(BindError::Rejected { rc: got }) => assert_eq!(got, rc),
            r => panic!("rc {rc} should be a Rejected bind, got {r:?}"),
        }
    }
}

/// The outage set is an explicit list of server/session conditions; anything else is not one.
#[test]
fn the_outage_codes_are_the_server_conditions() {
    for rc in [1, 2, 3, 7, 8, 10, 11, 12, 13, 14, 51, 52, 54, 71, 80] {
        assert!(crate::is_outage(rc), "rc {rc} is a server condition");
    }
    for rc in [
        0,
        4,
        5,
        6,
        16,
        19,
        32,
        34,
        48,
        49,
        50,
        53,
        64,
        68,
        88,
        122,
        999,
        u32::MAX,
    ] {
        assert!(!crate::is_outage(rc), "rc {rc} is not an outage");
    }
}

/// A search that matches nothing → `InvalidCredentials`, after the same user bind a wrong password
/// costs (`an_unknown_user_and_a_wrong_password_get_the_same_answer_and_the_same_binds`).
#[test]
fn search_no_match_is_invalid_credentials() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![],
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "ghost", "pw");
    assert!(matches!(r, Err(BindError::InvalidCredentials)));
}

/// A successful search-then-bind returns `Identify` with the CN-mapped roles and a subject keyed on the
/// entry's `entryUUID` (read in the user search), not on the DN.
#[test]
fn successful_bind_identifies_with_roles_and_normalized_id() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![DirEntry {
            dn: "CN=Alice,OU=People,DC=corp,DC=example".to_string(),
            attrs: BTreeMap::new(),
            ..Default::default()
        }],
        group_values: vec![
            "CN=engineers,OU=Groups,DC=corp,DC=example".to_string(),
            "CN=sre,OU=Groups,DC=corp,DC=example".to_string(),
        ],
        ..Default::default()
    };
    let p = m
        .bind_and_identify_on(&mut fake, "Alice", "right-pw")
        .expect("bind should succeed");
    assert_eq!(
        p.subject,
        format!("ldap-v2:{AD_NAMESPACE}:entryuuid:{FAKE_UUID}")
    );
    assert_eq!(p.roles, vec!["engineers".to_string(), "sre".to_string()]);
    assert!(fake.unbound, "connection should be unbound on success");

    assert_eq!(
        fake.searches,
        vec![
            (
                "dc=corp,dc=example".to_string(),
                "subtree",
                vec![
                    "entryUUID".to_string(),
                    "objectGUID".to_string(),
                    "nsUniqueId".to_string()
                ],
            ),
            (
                "CN=Alice,OU=People,DC=corp,DC=example".to_string(),
                "base",
                vec![
                    "memberOf".to_string(),
                    "entryUUID".to_string(),
                    "objectGUID".to_string(),
                    "nsUniqueId".to_string(),
                ],
            ),
        ]
    );
}

/// The group attribute is the CONFIGURED one, both in the request and when reading the entry back:
/// with `group_attr: seeAlso` the values the directory returns under `seeAlso` become the roles.
#[test]
fn a_configured_group_attr_is_requested_and_read() {
    let mut cfg = base_cfg();
    cfg.group_attr = "seeAlso".to_string();
    let m = LdapModule::new(cfg).unwrap();
    let mut fake = FakeLdap {
        group_values: vec!["cn=admins,ou=groups,dc=corp,dc=example".to_string()],
        group_attr: "seeAlso".to_string(),
        ..Default::default()
    };
    let p = m.bind_and_identify_on(&mut fake, "alice", "pw").unwrap();
    assert_eq!(p.roles, vec!["admins".to_string()]);
    assert_eq!(
        fake.searches,
        vec![(
            "uid=alice,ou=people,dc=corp,dc=example".to_string(),
            "base",
            vec![
                "seeAlso".to_string(),
                "entryUUID".to_string(),
                "objectGUID".to_string(),
                "nsUniqueId".to_string()
            ],
        )]
    );
}

/// The group attribute is matched case-insensitively (RFC 4512 §2.5): `group_attr: memberof` reads the
/// values a server returns under `memberOf`, instead of silently yielding no roles.
#[test]
fn the_group_attr_is_matched_case_insensitively() {
    let mut cfg = base_cfg();
    cfg.group_attr = "memberof".to_string();
    let m = LdapModule::new(cfg).unwrap();
    let mut fake = FakeLdap {
        group_values: vec!["cn=admins,ou=groups,dc=corp,dc=example".to_string()],
        ..Default::default()
    };
    let p = m.bind_and_identify_on(&mut fake, "alice", "pw").unwrap();
    assert_eq!(p.roles, vec!["admins".to_string()]);
}

#[test]
fn a_ranged_group_attribute_is_read_and_its_truncation_warned() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let read = |attr: &str| {
        let mut fake = FakeLdap {
            group_values: vec!["CN=engineers,OU=Groups,DC=corp,DC=example".to_string()],
            group_attr: attr.to_string(),
            ..Default::default()
        };
        let p = m
            .bind_and_identify_on(&mut fake, "alice", "pw")
            .expect("binds");
        (p.roles, fake.notes)
    };
    let (roles, cap) = read("memberOf;range=0-1499");
    assert_eq!(roles, vec!["engineers".to_string()]);
    assert!(cap.contains(" range=0-1499"), "{:?}", cap.lines());
    assert!(!cap.contains("range=range="), "{:?}", cap.lines());
    assert!(cap.contains("truncated"), "{:?}", cap.lines());
    let (roles, cap) = read("memberOf;range=0-*");
    assert_eq!(roles, vec!["engineers".to_string()]);
    assert!(!cap.contains("truncated"), "{:?}", cap.lines());
}

/// An entry may carry several descriptions of the group attribute's type (`memberOf` and
/// `memberOf;x-opt`, two spellings). Every one is read, in a fixed order, so the roles never vary
/// from one login to the next, and each ranged description is warned.
#[test]
fn every_description_of_the_group_attribute_is_read_deterministically() {
    let m = LdapModule::new(base_cfg()).unwrap();
    for _ in 0..40 {
        let mut fake = FakeLdap {
            group_values: vec!["CN=a,DC=x".to_string()],
            extra_attrs: vec![
                ("memberOf;x-opt".to_string(), vec!["CN=b,DC=x".to_string()]),
                (
                    "MEMBEROF;range=0-1499".to_string(),
                    vec!["CN=c,DC=x".to_string()],
                ),
            ],
            ..Default::default()
        };
        let p = m
            .bind_and_identify_on(&mut fake, "alice", "pw")
            .expect("binds");
        let cap = &fake.notes;
        assert_eq!(
            p.roles,
            vec!["c".to_string(), "a".to_string(), "b".to_string()],
            "all matching descriptions are read, in description order"
        );
        assert!(cap.contains("truncated"), "{:?}", cap.lines());
        assert!(!cap.contains("no-group-attribute"), "{:?}", cap.lines());
    }
}

/// The attribute description and range the directory supplies are far-end text: a hostile one
/// (newline, ESC) never reaches the range-truncated warn raw.
#[test]
fn a_hostile_group_description_is_escaped_in_the_range_warning() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let mut fake = FakeLdap {
        group_values: vec!["CN=a,DC=x".to_string()],
        group_attr: "memberOf;range=0-1\n<forged line>\u{1b}[2J".to_string(),
        ..Default::default()
    };
    m.bind_and_identify_on(&mut fake, "alice", "pw")
        .expect("binds");
    let text: String = fake.notes.lines().iter().map(|n| n.text.as_str()).collect();
    assert!(text.contains("range-truncated"), "{text:?}");
    assert!(
        !text.contains('\u{1b}') && !text.contains("0-1\n"),
        "the description reached the log raw: {text:?}"
    );
}

/// M5: a user entry that carries no group attribute at all logs in with no roles, and says so at
/// warn (a misnamed `group_attr` is otherwise a silent no-roles login for everyone).
#[test]
fn an_absent_group_attribute_is_warned() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let mut fake = FakeLdap::default();
    let p = m
        .bind_and_identify_on(&mut fake, "alice", "pw")
        .expect("binds");
    let cap = &fake.notes;
    assert!(p.roles.is_empty());
    assert!(cap.contains("no-group-attribute"), "{:?}", cap.lines());
    assert!(cap.contains("group_attr=memberOf"), "{:?}", cap.lines());
    assert!(!cap.contains("alice"), "the DN leaked: {:?}", cap.lines());
}

/// A search matching >1 entry is AMBIGUOUS and must be rejected, not silently bound to
/// the first match.
#[test]
fn ambiguous_search_is_rejected() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![
            DirEntry {
                dn: "CN=Alice1,DC=corp,DC=example".to_string(),
                attrs: BTreeMap::new(),
                ..Default::default()
            },
            DirEntry {
                dn: "CN=Alice2,DC=corp,DC=example".to_string(),
                attrs: BTreeMap::new(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "alice", "pw");
    assert!(
        matches!(r, Err(BindError::InvalidCredentials)),
        "two matches must be rejected as ambiguous"
    );
}

/// Two username casings resolve to the SAME subject (direct-template mode): it is the entry's `entryUUID`,
/// never the typed username.
#[test]
fn username_casing_yields_same_principal_id() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let id_for = |u: &str| {
        let mut fake = FakeLdap::default();
        m.bind_and_identify_on(&mut fake, u, "pw").unwrap().subject
    };
    assert_eq!(id_for("Alice"), id_for("alice"));
    assert_eq!(
        id_for("alice"),
        format!("ldap-v2:{AD_NAMESPACE}:entryuuid:{FAKE_UUID}")
    );
}

/// However the username is typed and however the directory spells the entry's DN, the subject is the same
/// and names neither.
#[test]
fn the_subject_names_neither_the_typed_username_nor_the_dn() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let id_for = |u: &str| {
        let mut fake = FakeLdap {
            entry_dn: Some("UID=John Smith,OU=Staff,DC=corp,DC=example".to_string()),
            ..Default::default()
        };
        m.bind_and_identify_on(&mut fake, u, "pw").unwrap().subject
    };
    for typed in ["John  Smith", "john smith", "JOHN SMITH"] {
        let subject = id_for(typed);
        assert_eq!(
            subject,
            format!("ldap-v2:{AD_NAMESPACE}:entryuuid:{FAKE_UUID}"),
            "{typed:?}"
        );
        assert!(!subject.to_ascii_lowercase().contains("john"), "{subject}");
    }
}

/// A group read that answers no entry refuses both direct bind and search-then-bind: continuity of
/// the bound entry's immutable id cannot be established when the post-bind read returns no entry.
#[test]
fn with_no_group_entry_only_search_then_bind_has_its_subject() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let mut fake = FakeLdap {
        base_empty: true,
        ..Default::default()
    };
    assert!(matches!(
        m.bind_and_identify_on(&mut fake, "John Smith", "pw"),
        Err(BindError::InvalidCredentials)
    ));

    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![DirEntry {
            dn: "CN=John  Smith,OU=People,DC=corp,DC=example".to_string(),
            attrs: BTreeMap::new(),
            ..Default::default()
        }],
        base_empty: true,
        ..Default::default()
    };
    assert!(matches!(
        m.bind_and_identify_on(&mut fake, "jsmith", "pw"),
        Err(BindError::InvalidCredentials)
    ));
}

/// An oversized `memberOf` is capped so a hostile directory cannot exhaust memory.
#[test]
fn group_values_are_capped() {
    let m = LdapModule::new(base_cfg()).unwrap();

    let vals: Vec<String> = (0..5000)
        .map(|i| format!("CN=g{i},DC=corp,DC=example"))
        .collect();
    let mut fake = FakeLdap {
        group_values: vals,
        ..Default::default()
    };
    let p = m.bind_and_identify_on(&mut fake, "alice", "pw").unwrap();
    let cap = &fake.notes;
    assert_eq!(p.roles.len(), 4096, "group values must be capped at 4096");
    assert!(cap.contains("groups-capped"), "{:?}", cap.lines());
    assert!(cap.contains("over the cap 4096"), "{:?}", cap.lines());
    assert!(cap.contains("group_attr=memberOf"), "{:?}", cap.lines());
}

/// The cap is on the user's groups in all, across every description of the group attribute: two
/// descriptions of 3000 values each still map to 4096 roles, and the configured attribute is the
/// one the warn names.
#[test]
fn the_group_cap_spans_every_description_of_the_attribute() {
    let mut cfg = base_cfg();
    cfg.group_attr = "isMemberOf".to_string();
    let m = LdapModule::new(cfg).unwrap();
    let values = |prefix: &str| -> Vec<String> {
        (0..3000)
            .map(|i| format!("CN={prefix}{i},DC=corp,DC=example"))
            .collect()
    };
    let mut fake = FakeLdap {
        group_values: values("a"),
        group_attr: "isMemberOf".to_string(),
        extra_attrs: vec![("isMemberOf;x-opt".to_string(), values("b"))],
        ..Default::default()
    };
    let p = m.bind_and_identify_on(&mut fake, "alice", "pw").unwrap();
    let cap = &fake.notes;
    assert_eq!(p.roles.len(), 4096, "the cap spans both descriptions");
    assert!(cap.contains("at least 6000 values"), "{:?}", cap.lines());
    assert!(cap.contains("group_attr=isMemberOf"), "{:?}", cap.lines());
    assert_eq!(
        cap.count("groups-capped"),
        1,
        "one cap line spans both descriptions: {:?}",
        cap.lines()
    );
}

/// A transport failure on the SERVICE bind is Directory→Reject.
#[test]
fn service_bind_error_rejects() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        bind_err_on: Some("cn=svc,dc=corp,dc=example".to_string()),
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "alice", "pw");
    assert!(matches!(r, Err(BindError::Directory(_))), "got {r:?}");
}

/// A NON-ZERO service-bind result code (rejected service creds) is Directory→Reject.
#[test]
fn service_bind_nonzero_rc_rejects() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        reject_password: Some("svc-secret".to_string()),
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "alice", "pw");
    assert!(matches!(r, Err(BindError::Directory(_))), "got {r:?}");
}

/// A transport failure on the USER SEARCH is Directory→Reject.
#[test]
fn user_search_error_rejects() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        subtree_err: true,
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "alice", "pw");
    assert!(matches!(r, Err(BindError::Directory(_))), "got {r:?}");
}

/// A transport failure on the USER bind (service bind + search succeed first) is Directory→Reject.
#[test]
fn user_bind_error_rejects() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![DirEntry {
            dn: "CN=Alice,DC=corp,DC=example".to_string(),
            attrs: BTreeMap::new(),
            ..Default::default()
        }],
        bind_err_on: Some("CN=Alice,DC=corp,DC=example".to_string()),
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "alice", "pw");
    assert!(matches!(r, Err(BindError::Directory(_))), "got {r:?}");
}

/// A transport failure on the GROUP READ (after a successful user bind) is Directory→Reject.
#[test]
fn group_read_error_rejects() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![DirEntry {
            dn: "CN=Alice,DC=corp,DC=example".to_string(),
            attrs: BTreeMap::new(),
            ..Default::default()
        }],
        base_err: true,
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "alice", "pw");
    assert!(matches!(r, Err(BindError::Directory(_))), "got {r:?}");
}

#[test]
fn group_read_accepts_at_most_one_entry() {
    let empty = Vec::new();
    assert_eq!(crate::group_read_entries(Ok(empty)).unwrap().len(), 0);
    let single = vec![DirEntry::default()];
    assert_eq!(crate::group_read_entries(Ok(single)).unwrap().len(), 1);

    let extra = vec![DirEntry::default(), DirEntry::default()];
    assert!(
        matches!(
            crate::group_read_entries(Ok(extra)),
            Err(BindError::Directory(_))
        ),
        "a base-scope group read with multiple entries is a directory error"
    );
}

/// An EMPTY username in the search path must be rejected — even when an entry would otherwise match
/// — instead of proceeding to a bind. (Without the guard the matching entry below yields `Identify`.)
#[test]
fn search_path_rejects_empty_username() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![DirEntry {
            dn: "CN=Someone,DC=corp,DC=example".to_string(),
            attrs: BTreeMap::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "", "pw");
    assert!(
        matches!(r, Err(BindError::InvalidCredentials)),
        "empty username in the search path must be rejected, got {r:?}"
    );
}

/// A search that resolves to an EMPTY DN must not be bound (an empty DN + password is an anonymous
/// bind on many directories). (Without the guard this binds `("", "pw")` and yields `Identify`.)
#[test]
fn search_path_rejects_empty_resolved_dn() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![DirEntry {
            dn: String::new(),
            attrs: BTreeMap::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "alice", "pw");
    assert!(
        matches!(r, Err(BindError::InvalidCredentials)),
        "an empty resolved DN must be rejected before binding, got {r:?}"
    );
}

/// The DN fold (the subject namespace's `base_dn`) must be Unicode-aware. `to_ascii_lowercase` leaves non-ASCII
/// letters untouched, so two Unicode casings of the same base would mint two distinct namespaces.
/// A Unicode-aware `to_lowercase` collapses them to one canonical form.
#[test]
fn unicode_casings_fold_to_one_dn() {
    assert_eq!(fold("uid=Ä,dc=x"), fold("uid=ä,dc=x"));

    assert_eq!(fold("cn=ÉLODIE,dc=x"), fold("cn=élodie,dc=x"));
}

/// On the search-then-bind path, the USER bind must present the SUBMITTED password.
///
/// The service account binds first, to find the user's entry; if the second bind reused the
/// SERVICE password instead of the end user's, every bind would succeed for anyone who merely exists
/// in the directory: a full authentication bypass with a normal-looking principal.
///
/// Asserts the ORDER and the CREDENTIALS of both binds, so neither "the service bind was skipped"
/// nor "the user bind used the wrong secret" can slip through.
#[test]
fn search_then_bind_authenticates_with_the_submitted_password() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![DirEntry {
            dn: "CN=Alice,OU=People,DC=corp,DC=example".to_string(),
            attrs: BTreeMap::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    m.bind_and_identify_on(&mut fake, "Alice", "alices-own-password")
        .expect("bind should succeed");

    assert_eq!(
        fake.bind_pairs.len(),
        2,
        "search-then-bind is exactly two binds: service, then user: {:?}",
        fake.bind_pairs
    );
    let (svc_dn, svc_pw) = &fake.bind_pairs[0];
    let (user_dn, user_pw) = &fake.bind_pairs[1];

    assert_eq!(svc_dn, "cn=svc,dc=corp,dc=example");
    assert_eq!(
        svc_pw, "svc-secret",
        "the FIRST bind is the service account, with the service password"
    );

    assert_eq!(user_dn, "CN=Alice,OU=People,DC=corp,DC=example");
    assert_eq!(
        user_pw, "alices-own-password",
        "the SECOND bind must present the END USER's submitted password — reusing the service \
         password here authenticates anyone who exists in the directory"
    );
    assert_ne!(
        user_pw, svc_pw,
        "the user bind must not reuse the service credential"
    );
}

/// The RFC 4515 escaping must hold AS APPLIED, not merely as a pure function.
///
/// `escape_filter` had its own unit test, but the fake backend discarded the filter argument, so
/// deleting the `escape_filter` call at the call site left every test in this file green. That is
/// LDAP filter injection: a username like `*)(uid=*` would close the intended filter and open a
/// wildcard, turning "find this one user" into "match everything" — and on a directory where the
/// search then returns a single entry, into binding as somebody else entirely.
///
/// The module's own ambiguity guard limits the damage (more than one match is rejected), which is
/// exactly why this needs its own test: the guard would mask the injection rather than reveal it.
/// Every `{username}` of the template takes the escaped username, and what surrounds them is the template's.
#[test]
fn every_placeholder_of_the_filter_takes_the_escaped_username() {
    let mut cfg = search_cfg();
    cfg.user_search_filter = Some("(|(uid={username})(mail={username}@corp.example))".to_string());
    let m = LdapModule::new(cfg).unwrap();
    for (username, want) in [
        ("alice", "(|(uid=alice)(mail=alice@corp.example))"),
        (
            "a*)(b\\",
            "(|(uid=a\\2a\\29\\28b\\5c)(mail=a\\2a\\29\\28b\\5c@corp.example))",
        ),
    ] {
        let mut fake = FakeLdap::default();
        let _ = m.bind_and_identify_on(&mut fake, username, "pw");
        assert_eq!(fake.filters, [want], "{username}");
    }
}

#[test]
fn the_user_search_filter_is_escaped_as_applied_not_just_in_isolation() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![DirEntry {
            dn: "CN=Alice,OU=People,DC=corp,DC=example".to_string(),
            attrs: BTreeMap::new(),
            ..Default::default()
        }],
        ..Default::default()
    };

    let hostile = r"*)(uid=*))(|(x=\ ";
    let _ = m.bind_and_identify_on(&mut fake, hostile, "pw");

    let sent = fake
        .filters
        .first()
        .expect("the module must have issued a user search");
    assert!(
        !sent.contains("*)(uid=*"),
        "the injection payload reached the directory verbatim -- the filter is not escaped at the \
         call site: {sent}"
    );
    for esc in ["\\2a", "\\28", "\\29", "\\5c"] {
        assert!(
            sent.contains(esc),
            "expected the {esc} escape in the applied filter: {sent}"
        );
    }
}

/// The plan refuses absent credentials and an empty (anonymous-bind) password without ever reaching the
/// directory: no connection step, no bind. Each refusal leaves its line in the notes.
#[test]
fn login_refuses_missing_or_empty_credentials_before_the_directory() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let login = |u: Option<&str>, p: Option<&str>| {
        let mut fake = FakeLdap::default();
        let password = p.map(|p| SecureVec::from(p.as_bytes()));
        let got = block_on(m.login(&mut fake, u, password.as_ref(), &SecureVec::new()));
        (got, fake)
    };
    let (got, fake) = login(None, None);
    assert_eq!(got, Login::BadCredential);
    assert!(
        fake.notes.contains("missing-field"),
        "{:?}",
        fake.notes.lines()
    );
    let (got, fake) = login(Some("alice"), None);
    assert_eq!(got, Login::BadCredential);
    assert!(
        fake.notes.contains("missing-field"),
        "{:?}",
        fake.notes.lines()
    );
    let (got, fake) = login(Some("alice"), Some(""));
    assert_eq!(got, Login::BadCredential);
    assert!(
        fake.notes.contains("empty-password"),
        "{:?}",
        fake.notes.lines()
    );
    assert_eq!(fake.connects, 0, "the directory was never opened");
    assert!(fake.binds.is_empty(), "no bind went out");
}

/// A bind the directory answers with a server condition is an outage (the entry point answers FAILED), a
/// refused credential is a bad credential, and the refusal names its reason in the notes.
#[test]
fn login_over_maps_what_the_directory_said() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let run = |fake: &mut FakeLdap| {
        block_on(m.login(
            fake,
            Some("alice"),
            Some(&SecureVec::from(b"pw".as_slice())),
            &SecureVec::new(),
        ))
    };
    let mut wrong = FakeLdap {
        reject_password: Some("pw".to_string()),
        ..Default::default()
    };
    assert_eq!(run(&mut wrong), Login::BadCredential);
    assert!(
        wrong.notes.contains("invalid-credentials"),
        "{:?}",
        wrong.notes.lines()
    );

    let mut busy = FakeLdap {
        reject_password: Some("pw".to_string()),
        reject_rc: Some(51),
        ..Default::default()
    };
    assert!(matches!(run(&mut busy), Login::Outage(text) if text.contains("rc=51")));
    assert!(
        busy.notes.contains("directory-error"),
        "{:?}",
        busy.notes.lines()
    );

    let mut odd = FakeLdap {
        reject_password: Some("pw".to_string()),
        reject_rc: Some(53),
        ..Default::default()
    };
    assert_eq!(run(&mut odd), Login::BadCredential);
    assert!(
        odd.notes.contains("bind-refused"),
        "{:?}",
        odd.notes.lines()
    );

    let mut fine = FakeLdap {
        group_values: vec!["CN=engineers,OU=Groups,DC=corp,DC=example".to_string()],
        ..Default::default()
    };
    assert_eq!(
        run(&mut fine),
        Login::Identity(Identity {
            subject: format!("ldap-v2:{AD_NAMESPACE}:entryuuid:{FAKE_UUID}"),
            roles: vec!["engineers".to_string()],
        })
    );
}

/// The search-then-bind refusals each leave their line: no match, ambiguous, an empty DN.
#[test]
fn search_refusals_are_noted() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let entry = |dn: &str| DirEntry {
        dn: dn.to_string(),
        attrs: BTreeMap::new(),
        ..Default::default()
    };
    for (entries, line) in [
        (vec![], "no-match"),
        (vec![entry("CN=A,DC=x"), entry("CN=B,DC=x")], "ambiguous"),
        (vec![entry("")], "empty-dn"),
    ] {
        let mut fake = FakeLdap {
            search_entries: entries,
            ..Default::default()
        };
        let r = m.bind_and_identify_on(&mut fake, "alice", "pw");
        assert!(
            matches!(r, Err(BindError::InvalidCredentials)),
            "{line}: {r:?}"
        );
        assert!(
            fake.notes.contains(line),
            "{line}: {:?}",
            fake.notes.lines()
        );
    }
}

/// What one search-then-bind login did at a fake directory: its answer and how many of each operation it sent.
fn search_login(fake: &mut FakeLdap, username: &str, password: &str) -> (Login, usize, usize) {
    let m = LdapModule::new(search_cfg()).unwrap();
    let login = block_on(m.login(
        fake,
        Some(username),
        Some(&SecureVec::from(password.as_bytes())),
        &SecureVec::from(b"svc-secret".as_slice()),
    ));
    (login, fake.binds.len(), fake.searches.len())
}

/// ENUMERATION (FINISH-g4 condition 8): in search-then-bind an unknown user and a wrong password get the SAME
/// answer from the SAME directory work. Before, a user the search did not find was refused straight after the
/// search (one bind), while a wrong password cost a second, user bind: the bind count told an attacker which
/// usernames exist. Asserted on the fake directory's call counts: the bind count is equal; the directory's own
/// latency is not claimed.
#[test]
fn an_unknown_user_and_a_wrong_password_get_the_same_answer_and_the_same_binds() {
    let mut unknown = FakeLdap {
        search_entries: vec![],
        ..Default::default()
    };
    let mut wrong = FakeLdap {
        search_entries: vec![DirEntry {
            dn: "CN=Alice,OU=People,DC=corp,DC=example".to_string(),
            attrs: BTreeMap::new(),
            ..Default::default()
        }],
        reject_password: Some("not-alices-password".to_string()),
        ..Default::default()
    };
    let unknown_run = search_login(&mut unknown, "ghost", "not-alices-password");
    let wrong_run = search_login(&mut wrong, "alice", "not-alices-password");
    assert_eq!(unknown_run.0, Login::BadCredential);
    assert_eq!(
        unknown_run, wrong_run,
        "(answer, binds, searches): an unknown user must not be told apart from a wrong password"
    );
    assert_eq!(wrong_run.1, 2, "service bind, then the user bind");
    assert_eq!(unknown.connects, wrong.connects);
    assert_eq!(unknown.unbound, wrong.unbound);
}

/// ENUMERATION under outage: when the directory is busy (51) or unavailable (52), the equivalent bind an
/// unknown user costs reports the outage exactly as a real user's bind does. Refusing the unknown user
/// `BAD_CREDENTIAL` there while the real user gets `F_UNAVAILABLE` would tell an attacker probing during load
/// which usernames exist.
#[test]
fn an_unknown_user_and_a_real_user_get_the_same_outage() {
    for rc in [51, 52] {
        let mut unknown = FakeLdap {
            search_entries: vec![],
            reject_password: Some("typed-password".to_string()),
            reject_rc: Some(rc),
            ..Default::default()
        };
        let mut real = FakeLdap {
            search_entries: vec![bare_entry("CN=Alice,OU=People,DC=corp,DC=example")],
            reject_password: Some("typed-password".to_string()),
            reject_rc: Some(rc),
            ..Default::default()
        };
        let unknown_run = search_login(&mut unknown, "ghost", "typed-password");
        let real_run = search_login(&mut real, "alice", "typed-password");
        assert!(
            matches!(&unknown_run.0, Login::Outage(text) if text.contains(&format!("rc={rc}"))),
            "rc={rc}: {:?}",
            unknown_run.0
        );
        assert_eq!(
            unknown_run, real_run,
            "rc={rc}: (answer, binds, searches) must not tell an unknown user from a real one"
        );
        assert_eq!(real_run.1, 2, "rc={rc}: service bind, then the user bind");
        assert_eq!(unknown.connects, real.connects, "rc={rc}");
        assert_eq!(unknown.unbound, real.unbound, "rc={rc}");
    }
}

/// The equivalent bind an unknown user costs presents the SUBMITTED password (the same message size as a real
/// user bind) to a DN that is neither the service account (a failed bind there could lock it out) nor any
/// entry the search found, and its answer is ignored: even a directory that accepts it yields no identity.
/// The same holds for the other search refusals (ambiguous, an empty DN).
#[test]
fn a_user_the_search_did_not_single_out_costs_one_ignored_bind() {
    let entry = |dn: &str| DirEntry {
        dn: dn.to_string(),
        attrs: BTreeMap::new(),
        ..Default::default()
    };
    for (entries, line) in [
        (vec![], "no-match"),
        (vec![entry("CN=A,DC=x"), entry("CN=B,DC=x")], "ambiguous"),
        (vec![entry("")], "empty-dn"),
    ] {
        // `reject_password` unset: this fake accepts every bind, the equivalent one included.
        let mut fake = FakeLdap {
            search_entries: entries,
            ..Default::default()
        };
        let (login, binds, searches) = search_login(&mut fake, "ghost", "typed-password");
        assert_eq!(login, Login::BadCredential, "{line}");
        assert_eq!((binds, searches), (2, 1), "{line}: {:?}", fake.bind_pairs);
        let (dn, password) = &fake.bind_pairs[1];
        assert_eq!(password, "typed-password", "{line}");
        assert_ne!(dn, "cn=svc,dc=corp,dc=example", "{line}");
        assert!(
            !["CN=A,DC=x", "CN=B,DC=x", ""].contains(&dn.as_str()),
            "{line}: bound a found entry {dn:?}"
        );
        assert!(!fake.unbound, "{line}: refused before the conclusion");
    }
}

/// Direct bind: an unknown user (the directory answers noSuchObject, or invalidCredentials as most do) and a
/// wrong password are one bind each and the same answer.
#[test]
fn direct_bind_unknown_user_and_wrong_password_get_the_same_answer() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let run = |rc: u32| {
        let mut fake = FakeLdap {
            reject_password: Some("pw".to_string()),
            reject_rc: Some(rc),
            ..Default::default()
        };
        let login = block_on(m.login(
            &mut fake,
            Some("someone"),
            Some(&SecureVec::from(b"pw".as_slice())),
            &SecureVec::new(),
        ));
        (login, fake.binds.len(), fake.searches.len())
    };
    let wrong = run(49);
    assert_eq!(wrong, (Login::BadCredential, 1, 0));
    assert_eq!(run(32), wrong, "noSuchObject answers as invalidCredentials");
}

/// A group read the bound user's ACL hides answers no entry: it is noted at warn and refused
/// because post-bind immutable-id continuity cannot be established.
#[test]
fn a_group_read_with_no_entry_is_noted() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![bare_entry("CN=Alice,OU=People,DC=corp,DC=example")],
        base_empty: true,
        ..Default::default()
    };
    assert!(matches!(
        m.bind_and_identify_on(&mut fake, "alice", "pw"),
        Err(BindError::InvalidCredentials)
    ));
    assert!(fake.notes.contains("no-entry"), "{:?}", fake.notes.lines());
    assert!(
        fake.notes
            .contains("the subject cannot be confirmed, so the login is refused"),
        "{:?}",
        fake.notes.lines()
    );
    assert!(
        fake.notes.contains("no-subject"),
        "{:?}",
        fake.notes.lines()
    );
}

/// Search-mode login verifies immutable-id continuity across the bind: if the DN was reassigned
/// between the user search and the user bind, or if an ACL hides the immutable id on the post-bind
/// base read, the login is refused instead of issuing the pre-bind account's subject.
#[test]
fn search_mode_refuses_reassigned_dn_or_hidden_post_bind_id() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let alice = "CN=Alice,OU=People,DC=corp,DC=example";
    let pre_uuid = "11111111-2222-4333-8444-555555555555";
    let post_uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

    // DN reassigned to a different entry between search and bind.
    let mut reassigned = FakeLdap {
        search_entries: vec![entry_with(alice, "entryUUID", &[pre_uuid])],
        extra_attrs: vec![("entryUUID".to_string(), vec![post_uuid.to_string()])],
        ..Default::default()
    };
    assert!(matches!(
        m.bind_and_identify_on(&mut reassigned, "alice", "pw"),
        Err(BindError::InvalidCredentials)
    ));
    assert!(
        reassigned.notes.contains("no-subject"),
        "{:?}",
        reassigned.notes.lines()
    );

    // ACL hides the immutable id from the bound user on the post-bind read.
    let mut hidden = FakeLdap {
        search_entries: vec![entry_with(alice, "entryUUID", &[pre_uuid])],
        base_no_subject: true,
        ..Default::default()
    };
    assert!(matches!(
        m.bind_and_identify_on(&mut hidden, "alice", "pw"),
        Err(BindError::InvalidCredentials)
    ));
    assert!(
        hidden.notes.contains("no-subject"),
        "{:?}",
        hidden.notes.lines()
    );

    // Same immutable id (case-insensitively) establishes continuity and succeeds.
    let mut same = FakeLdap {
        search_entries: vec![entry_with(alice, "entryUUID", &[pre_uuid])],
        extra_attrs: vec![("entryUUID".to_string(), vec![pre_uuid.to_ascii_uppercase()])],
        ..Default::default()
    };
    let p = m
        .bind_and_identify_on(&mut same, "alice", "pw")
        .expect("matching post-bind immutable id succeeds");
    assert_eq!(
        p.subject,
        format!("ldap-v2:{AD_NAMESPACE}:entryuuid:{pre_uuid}")
    );
}

/// A search-then-bind connection a pool handed back already bound as the service account skips the service bind
/// (IF §6.1 (b)); the fake says so through `bound_as_service`.
#[test]
fn a_pooled_connection_bound_as_the_service_skips_the_service_bind() {
    struct Pooled(FakeLdap);
    impl LdapBackend for Pooled {
        async fn connect(&mut self) -> Result<(), Io> {
            self.0.connect().await
        }
        async fn simple_bind(&mut self, dn: &str, password: &SecureVec) -> Result<u32, Io> {
            self.0.simple_bind(dn, password).await
        }
        async fn search(
            &mut self,
            base: &str,
            scope: SearchScope,
            filter: &str,
            attrs: &[&str],
        ) -> Result<crate::Found, Io> {
            self.0.search(base, scope, filter, attrs).await
        }
        async fn unbind(&mut self) -> Result<(), Io> {
            self.0.unbind().await
        }
        fn bound_as_service(&self) -> bool {
            true
        }
        fn note(&mut self) -> &mut Notes {
            self.0.note()
        }
    }
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut pooled = Pooled(FakeLdap {
        search_entries: vec![DirEntry {
            dn: "CN=Alice,OU=People,DC=corp,DC=example".to_string(),
            attrs: BTreeMap::new(),
            ..Default::default()
        }],
        ..Default::default()
    });
    m.bind_and_identify_on(&mut pooled, "Alice", "alices-pw")
        .expect("binds");
    assert_eq!(
        pooled.0.bind_pairs,
        vec![(
            "CN=Alice,OU=People,DC=corp,DC=example".to_string(),
            "alices-pw".to_string()
        )],
        "only the user bind went out"
    );

    let mut fresh = FakeLdap {
        search_entries: vec![DirEntry {
            dn: "CN=Alice,OU=People,DC=corp,DC=example".to_string(),
            attrs: BTreeMap::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    m.bind_and_identify_on(&mut fresh, "Alice", "alices-pw")
        .expect("binds");
    assert_eq!(
        fresh.bind_pairs.len(),
        2,
        "a fresh connection binds the service first"
    );
}

#[test]
fn unknown_url_schemes_do_not_echo_settings_values() {
    let mut cfg = base_cfg();
    cfg.url = "hunter2://ad.corp.example".into();
    let refusal = LdapModule::new(cfg).err().expect("invalid scheme");
    assert!(refusal.contains("settings.url:"));
    assert!(!refusal.contains("hunter2"), "{refusal}");
}

#[test]
fn distinct_invalid_group_name_bytes_do_not_merge_into_one_role() {
    let roles = crate::groups::roles_from_group_dns(
        &[r"CN=ops\FF,OU=Groups".into(), r"CN=ops\FE,OU=Groups".into()],
        RoleFrom::Cn,
    );
    assert_eq!(roles, [r"CN=ops\FF,OU=Groups", r"CN=ops\FE,OU=Groups"]);
}

/// A CN whose hex escapes stop partway through a character (at the end of the value, or before
/// literal text or a single-character escape) is not decoded: the whole DN is the role, so two
/// such groups never merge into the CN text before the escape.
#[test]
fn a_cn_with_an_unfinished_hex_escape_run_falls_back_to_the_whole_dn() {
    for dn in [
        r"CN=ops\C3,OU=Groups",
        r"CN=ops\C3x,OU=Groups",
        r"CN=ops\C3\,,OU=Groups",
        r"CN=ops\E2\82,OU=Groups",
    ] {
        assert_eq!(first_cn(dn), None, "{dn}");
    }
    let roles = roles_from_group_dns(
        &[r"CN=ops\C3,OU=Groups".into(), r"CN=ops\C4,OU=Groups".into()],
        RoleFrom::Cn,
    );
    assert_eq!(roles, [r"CN=ops\C3,OU=Groups", r"CN=ops\C4,OU=Groups"]);
}

/// De-duplication past the first 64 roles (the repeat bitmap's later words, up to the last
/// mapped slot) keeps the first of each role, in order.
#[test]
fn roles_are_deduplicated_across_the_whole_bitmap() {
    let mut dns: Vec<String> = (0..4200).map(|i| format!("CN=g{i},DC=x")).collect();
    // Repeats in later words of the bitmap, and at the last slot the mapping reads.
    for at in [64, 65, 127, 128, 1000, 4000] {
        dns.insert(at, format!("CN=g{},DC=x", at % 50));
    }
    dns.truncate(crate::MAX_GROUP_VALUES + 1);
    dns[crate::MAX_GROUP_VALUES] = "CN=g7,DC=x".into();
    let roles = roles_from_group_dns(&dns, RoleFrom::Cn);
    let mut expected: Vec<String> = Vec::new();
    for dn in &dns {
        let role = first_cn(dn).expect("a CN");
        if !expected.contains(&role) {
            expected.push(role);
        }
    }
    assert_eq!(roles, expected);
    assert_eq!(roles.len(), crate::MAX_GROUP_VALUES + 1 - 7);
}

/// A user search that answers an entry whose DN is only spaces is refused as an empty DN: no
/// bind is sent with a blank name.
#[test]
fn a_user_search_entry_with_a_blank_dn_is_refused() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![DirEntry {
            dn: "   ".to_string(),
            attrs: BTreeMap::new(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "alice", "pw");
    assert!(matches!(r, Err(BindError::InvalidCredentials)), "{r:?}");
    assert!(fake.notes.contains("empty-dn"), "{:?}", fake.notes.lines());
    assert!(
        fake.binds.iter().all(|dn| !dn.trim().is_empty()),
        "no bind with a blank name: {:?}",
        fake.binds
    );
}

/// Group values that map to an empty role are said once per mapping, with how many were omitted,
/// never one line per value (up to the 4096-value cap per login).
#[test]
fn many_empty_group_roles_warn_once() {
    let mut notes = Notes::default();
    let values = std::iter::repeat_n(" ", 50).chain(["CN=ops,OU=Groups"]);
    let mut roles = Vec::new();
    crate::groups::roles_of(values, RoleFrom::Cn, &mut roles, &mut notes);
    assert_eq!(roles, ["ops"]);
    assert_eq!(notes.count("empty-group-role"), 1, "{:?}", notes.lines());
    assert!(notes.contains("50 group values"), "{:?}", notes.lines());
}

#[test]
fn a_group_value_mapping_to_an_empty_role_is_named() {
    let mut notes = Notes::default();
    let mut roles = Vec::new();
    crate::groups::roles_of(["   "].into_iter(), RoleFrom::Cn, &mut roles, &mut notes);
    assert!(roles.is_empty());
    assert_eq!(notes.count("empty-group-role"), 1, "{:?}", notes.lines());
}

#[test]
fn hardening_invalid_username_never_connects() {
    for (cfg, names) in [
        (
            base_cfg(),
            vec!["", "alice,admin", " alice", "alice\0", "alice\n"],
        ),
        (search_cfg(), vec!["", "alice\0", "alice\n", "alice\u{85}"]),
    ] {
        let module = LdapModule::new(cfg).unwrap();
        for name in names {
            let mut ldap = FakeLdap::default();
            assert!(matches!(
                module.bind_and_identify_on(&mut ldap, name, "pw"),
                Err(BindError::InvalidCredentials)
            ));
            assert_eq!(ldap.connects, 0);
            assert!(ldap.binds.is_empty());
        }
    }
}

#[test]
fn hardening_service_bind_reason_is_safe_and_named() {
    for rc in [49, 52, 999] {
        let module = LdapModule::new(search_cfg()).unwrap();
        let mut ldap = FakeLdap {
            reject_password: Some("svc-secret".into()),
            reject_rc: Some(rc),
            ..Default::default()
        };
        let Err(BindError::Directory(error)) =
            module.bind_and_identify_on(&mut ldap, "alice", "user-secret")
        else {
            panic!("expected service outage")
        };
        assert!(error.contains(&format!("rc={rc}")));
        assert!(error.contains(crate::codec::rc_name(rc)));
        assert!(!error.contains("svc-secret"));
        assert!(!error.contains("user-secret"));
        assert!(!error.contains("cn=svc"));
    }
}

/// A `url` the dialer cannot read earns its own refusal line only.
#[test]
fn an_unreadable_url_is_refused_once() {
    for url in [
        "https://ad.corp.example",
        "ldap://ad.corp.example:99999",
        "ldap://localhost:x",
        "ldap://ad.corp.example:0",
        "ldaps://[::1]:0",
    ] {
        let mut cfg = base_cfg();
        cfg.url = url.to_string();
        let e = LdapModule::new(cfg)
            .err()
            .expect("an unreadable url is refused");
        assert_eq!(e.lines().count(), 1, "{url}: {e}");
        assert!(e.starts_with("settings.url: is not an ldap"), "{url}: {e}");
    }
}

/// A URL's userinfo is cut at its LAST `@` within the authority (a password may hold an unencoded
/// `@`), and an `@` past the authority is not userinfo.
#[test]
fn shown_url_cuts_userinfo_at_its_last_at() {
    assert_eq!(
        crate::shown_url("ldap://svc:pa@ss@ad.corp.example:389/dc=x"),
        "ldap://***@ad.corp.example:389/dc=x"
    );
    assert_eq!(
        crate::shown_url("ldaps://ad.corp.example/cn=a@b"),
        "ldaps://ad.corp.example/cn=a@b"
    );
    assert_eq!(crate::shown_url("svc:p@w@host"), "***@host");
}

/// The DN fold built without a folded copy is the one `to_lowercase` + collapse built, for
/// ASCII DNs and for the non-ASCII ones that keep the Unicode-aware fold (final sigma included).
#[test]
fn the_dn_fold_is_the_folded_copy_one() {
    fn folded_copy(user_dn: &str) -> String {
        let mut id = String::from("ldap:");
        let mut space = false;
        for c in user_dn.trim().to_lowercase().chars() {
            if c == ' ' {
                if !space {
                    id.push(' ');
                }
                space = true;
            } else {
                id.push(c);
                space = false;
            }
        }
        id
    }
    for dn in [
        "",
        "   ",
        "UID=Alice,OU=People,DC=Corp",
        "  CN=John   Smith ,  OU=x  ",
        "cn=a\tb,dc=x",
        "CN=ΟΔΥΣΣΕΥΣ,DC=x",
        "CN=ΣΑΣ Σ,DC=x",
        "CN=Ünïcödé  Ñame,DC=İstanbul",
        "CN=\u{3000}wide\u{3000},DC=x",
    ] {
        assert_eq!(fold(dn), folded_copy(dn), "{dn:?}");
    }
}

/// Roles de-duplicated without copying each into the set keep exactly what the copying set kept,
/// first occurrences in order.
#[test]
fn roles_are_deduplicated_as_the_copying_set_did() {
    fn copying(group_dns: &[String], mode: RoleFrom) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for dn in group_dns {
            let role = match mode {
                RoleFrom::Cn => match crate::groups::first_cn(dn) {
                    Some(cn) if !cn.is_empty() => cn,
                    _ => dn.trim().to_string(),
                },
                RoleFrom::Dn => dn.trim().to_lowercase(),
            };
            if !role.is_empty() && seen.insert(role.clone()) {
                out.push(role);
            }
        }
        out
    }
    let pool = [
        "CN=eng,OU=G,DC=x",
        "cn=eng,OU=Other,DC=x",
        "CN=Eng,OU=G,DC=x",
        "CN=ops,DC=x",
        "  ",
        "OU=no-cn,DC=x",
        r"CN=a\,b,DC=x",
        r"CN=a\2Cb,DC=x",
        r"CN=\C3\A9t\C3\A9,DC=x",
        "CN=été,DC=x",
        r"CN=\FF,DC=x",
        "CN=,DC=x",
    ];
    // Every sequence of up to four picks from the pool, repeats included.
    let n = pool.len();
    for len in 0..=4_u32 {
        for code in 0..n.pow(len) {
            let mut c = code;
            let dns: Vec<String> = (0..len)
                .map(|_| {
                    let s = pool[c % n].to_string();
                    c /= n;
                    s
                })
                .collect();
            for mode in [RoleFrom::Cn, RoleFrom::Dn] {
                assert_eq!(
                    roles_from_group_dns(&dns, mode),
                    copying(&dns, mode),
                    "{dns:?} {mode:?}"
                );
            }
        }
    }
}

/// base64url (no padding) of `ad.corp.example/dc=corp,dc=example`: the directory namespace of [`base_cfg`] and
/// [`search_cfg`] (the URL's host, then the normalised `base_dn`).
const AD_NAMESPACE: &str = "YWQuY29ycC5leGFtcGxlL2RjPWNvcnAsZGM9ZXhhbXBsZQ";

/// A search entry under `dn` with the one attribute `attr` holding `values`.
fn entry_with(dn: &str, attr: &str, values: &[&str]) -> DirEntry {
    DirEntry {
        dn: dn.to_string(),
        attrs: BTreeMap::from([(
            attr.to_string(),
            values.iter().map(|s| s.to_string()).collect(),
        )]),
        ..Default::default()
    }
}

/// A search entry under `dn` with no attribute.
fn bare_entry(dn: &str) -> DirEntry {
    DirEntry {
        dn: dn.to_string(),
        attrs: BTreeMap::new(),
        ..Default::default()
    }
}

/// The settings `base` holds, with `subject_attribute` set.
fn with_subject_attribute(base: serde_json::Value, attribute: &str) -> LdapConfig {
    let mut cfg = base;
    cfg["subject_attribute"] = serde_json::json!(attribute);
    serde_json::from_value(cfg).expect("a subject_attribute config parses")
}

fn search_json() -> serde_json::Value {
    serde_json::json!({
        "url": "ldaps://ad.corp.example:636",
        "bind_dn_template": "uid={username},dc=corp,dc=example",
        "base_dn": "dc=corp,dc=example",
        "user_search_filter": "(sAMAccountName={username})",
        "bind_service_dn": "cn=svc,dc=corp,dc=example",
        "bind_service_password": "svc-secret"
    })
}

/// STABLE SUBJECT (designer 2 point 11): the subject is `ldap-v2:<b64url(directory)>:<immutable id>`, keyed on
/// the entry's `entryUUID` (RFC 4530, lowercased), never on its DN: a DN changes on a rename or a move, and a
/// deleted user's DN can be handed to someone else, who would inherit the old person's bindings.
#[test]
fn the_subject_is_ldap_v2_keyed_on_the_entry_uuid() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let mut fake = FakeLdap {
        extra_attrs: vec![(
            "entryUUID".to_string(),
            vec!["5B1D6E7A-0C2F-4E8B-9A3D-1F2E3D4C5B6A".to_string()],
        )],
        group_values: vec!["CN=sre,OU=Groups,DC=corp,DC=example".to_string()],
        ..Default::default()
    };
    let p = m
        .bind_and_identify_on(&mut fake, "alice", "pw")
        .expect("alice binds");
    assert_eq!(
        p.subject,
        format!("ldap-v2:{AD_NAMESPACE}:entryuuid:5b1d6e7a-0c2f-4e8b-9a3d-1f2e3d4c5b6a")
    );
    assert!(!p.subject.contains("alice"), "{}", p.subject);
    assert_eq!(p.roles, vec!["sre".to_string()]);
}

/// Direct bind does no search to resolve the user, so the subject attribute is read off the bound user's own
/// entry, in the one base-scope read of it a login already makes after the bind: no extra directory operation.
#[test]
fn direct_bind_reads_the_subject_attribute_from_the_bound_entry() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let mut fake = FakeLdap::default();
    let p = m
        .bind_and_identify_on(&mut fake, "alice", "pw")
        .expect("alice binds");
    assert_eq!(
        p.subject,
        format!("ldap-v2:{AD_NAMESPACE}:entryuuid:{FAKE_UUID}")
    );
    assert_eq!(fake.binds.len(), 1);
    assert_eq!(fake.searches.len(), 1, "{:?}", fake.searches);
    let (base, scope, attrs) = &fake.searches[0];
    assert_eq!(
        (base.as_str(), *scope),
        ("uid=alice,ou=people,dc=corp,dc=example", "base")
    );
    assert!(attrs.iter().any(|a| a == "entryUUID"), "{attrs:?}");
}

/// Search-then-bind reads the subject attribute in the same search that resolves the user (the service
/// account's view of the entry), so the login makes no extra directory operation for it.
#[test]
fn search_then_bind_reads_the_subject_attribute_in_the_user_search() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![entry_with(
            "CN=Alice,OU=People,DC=corp,DC=example",
            "entryUUID",
            &["9f0e8d7c-6b5a-4938-a271-605f4e3d2c1b"],
        )],
        ..Default::default()
    };
    let p = m
        .bind_and_identify_on(&mut fake, "alice", "pw")
        .expect("alice binds");
    assert_eq!(
        p.subject,
        format!("ldap-v2:{AD_NAMESPACE}:entryuuid:9f0e8d7c-6b5a-4938-a271-605f4e3d2c1b")
    );
    assert_eq!(fake.searches.len(), 2, "{:?}", fake.searches);
    assert_eq!(
        fake.searches[0],
        (
            "dc=corp,dc=example".to_string(),
            "subtree",
            vec![
                "entryUUID".to_string(),
                "objectGUID".to_string(),
                "nsUniqueId".to_string()
            ]
        )
    );
}

/// A rename or a move (same `entryUUID`, new DN) keeps the subject; a DN handed to a different person (same
/// DN, another `entryUUID`) does not inherit it.
#[test]
fn a_rename_keeps_the_subject_and_a_reused_dn_does_not_inherit_it() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let subject = |dn: &str, uuid: &str| {
        let mut fake = FakeLdap {
            search_entries: vec![entry_with(dn, "entryUUID", &[uuid])],
            ..Default::default()
        };
        m.bind_and_identify_on(&mut fake, "alice", "pw")
            .expect("alice binds")
            .subject
    };
    let first = "1d2c3b4a-5f6e-4d7c-8b9a-0a1b2c3d4e5f";
    let before = subject("CN=Alice Smith,OU=People,DC=corp,DC=example", first);
    let renamed = subject("CN=Alice Jones,OU=Staff,DC=corp,DC=example", first);
    assert_eq!(before, renamed, "a rename and a move keep the subject");
    let reused = subject(
        "CN=Alice Smith,OU=People,DC=corp,DC=example",
        "6e5d4c3b-2a19-4807-b6f5-e4d3c2b1a090",
    );
    assert_ne!(before, reused, "a reused DN is a different person");

    // Direct bind: the directory's spelling of the entry's DN changes, the entryUUID does not.
    let m = LdapModule::new(base_cfg()).unwrap();
    let direct = |dn: &str| {
        let mut fake = FakeLdap {
            entry_dn: Some(dn.to_string()),
            ..Default::default()
        };
        m.bind_and_identify_on(&mut fake, "alice", "pw")
            .expect("alice binds")
            .subject
    };
    assert_eq!(
        direct("uid=alice,ou=people,dc=corp,dc=example"),
        direct("uid=alice,ou=former-staff,dc=corp,dc=example")
    );
}

/// A user whose entry has no subject attribute (absent, empty, or more than one value) is REFUSED, never
/// identified by the DN instead, and the operator log names `subject_attribute`.
#[test]
fn a_missing_or_empty_subject_attribute_refuses_the_login() {
    let run = |m: &LdapModule, fake: &mut FakeLdap| {
        let login = block_on(m.login(
            fake,
            Some("alice"),
            Some(&SecureVec::from(b"pw".as_slice())),
            &SecureVec::from(b"svc-secret".as_slice()),
        ));
        assert_eq!(login, Login::BadCredential);
        assert!(
            fake.notes.contains("subject_attribute=auto"),
            "{:?}",
            fake.notes.lines()
        );
    };

    let direct = LdapModule::new(base_cfg()).unwrap();
    run(
        &direct,
        &mut FakeLdap {
            no_subject: true,
            group_values: vec!["CN=sre,DC=x".to_string()],
            ..Default::default()
        },
    );
    // A group read the ACL hides answers no entry: no subject either.
    run(
        &direct,
        &mut FakeLdap {
            base_empty: true,
            ..Default::default()
        },
    );

    let search = LdapModule::new(search_cfg()).unwrap();
    let alice = "CN=Alice,OU=People,DC=corp,DC=example";
    let cases: [&[&str]; 4] = [
        &[],
        &[""],
        &["  "],
        &[FAKE_UUID, "6e5d4c3b-2a19-4807-b6f5-e4d3c2b1a090"],
    ];
    for values in cases {
        let mut fake = FakeLdap {
            search_entries: vec![entry_with(alice, "entryUUID", values)],
            ..Default::default()
        };
        run(&search, &mut fake);
    }
    let mut fake = FakeLdap {
        search_entries: vec![bare_entry(alice)],
        no_subject: true,
        ..Default::default()
    };
    run(&search, &mut fake);
}

/// Active Directory: `objectGUID` is binary (16 bytes). The codec hands it as the lowercase hex of its raw
/// bytes; the subject names it in the standard GUID string form, lowercased, as `Get-ADUser` prints it (the
/// first three fields little-endian): `00112233445566778899aabbccddeeff` is
/// `33221100-5544-7766-8899-aabbccddeeff`. `nsUniqueId` (389-ds) is text, lowercased.
#[test]
fn an_ad_object_guid_is_the_guid_string_form() {
    let m = LdapModule::new(with_subject_attribute(search_json(), "objectGUID")).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![bare_entry("CN=Alice,OU=People,DC=corp,DC=example")],
        ..Default::default()
    };
    let p = m
        .bind_and_identify_on(&mut fake, "alice", "pw")
        .expect("alice binds");
    assert_eq!(
        p.subject,
        format!("ldap-v2:{AD_NAMESPACE}:objectguid:33221100-5544-7766-8899-aabbccddeeff")
    );
    assert_eq!(fake.searches[0].2, vec!["objectGUID".to_string()]);

    // Not 16 bytes: refused, not read as text.
    let mut fake = FakeLdap {
        search_entries: vec![entry_with(
            "CN=Alice,OU=People,DC=corp,DC=example",
            "objectGUID",
            &["0011"],
        )],
        ..Default::default()
    };
    assert!(matches!(
        m.bind_and_identify_on(&mut fake, "alice", "pw"),
        Err(BindError::InvalidCredentials)
    ));

    let m = LdapModule::new(with_subject_attribute(search_json(), "nsUniqueId")).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![entry_with(
            "CN=Alice,OU=People,DC=corp,DC=example",
            "nsUniqueId",
            &["66446001-1DD211B2-80000000-00000001"],
        )],
        ..Default::default()
    };
    let p = m
        .bind_and_identify_on(&mut fake, "alice", "pw")
        .expect("alice binds");
    assert_eq!(
        p.subject,
        format!("ldap-v2:{AD_NAMESPACE}:nsuniqueid:66446001-1dd211b2-80000000-00000001")
    );
}

/// `subject_attribute` names one of the operational attributes the plugin knows how to read as an immutable
/// id; anything else (a mutable attribute like `uid`, or the DN) is refused at boot by name.
#[test]
fn subject_attribute_is_one_of_the_immutable_ids() {
    for good in ["auto", "entryUUID", "objectGUID", "nsUniqueId"] {
        assert!(
            LdapModule::new(with_subject_attribute(search_json(), good)).is_ok(),
            "{good}"
        );
    }
    for bad in ["uid", "dn", "", "entryuuid", "cn"] {
        let mut cfg = search_json();
        cfg["subject_attribute"] = serde_json::json!(bad);
        let e =
            LdapModule::validate_settings(&serde_json::to_vec(&cfg).unwrap()).expect_err("refused");
        assert!(e.contains("settings.subject_attribute: "), "{bad:?}: {e}");
    }
}

/// ENUMERATION stays equal with the subject read: it costs no directory operation of its own (it rides the user
/// search, or direct bind's read of the bound entry), so an unknown user and a wrong password still cost the
/// same binds and searches, for every subject attribute, and a successful login the same operations as before.
#[test]
fn the_subject_read_adds_no_directory_operation() {
    for attribute in ["entryUUID", "objectGUID"] {
        let m = LdapModule::new(with_subject_attribute(search_json(), attribute)).unwrap();
        let run = |fake: &mut FakeLdap, username: &str, password: &str| {
            let login = block_on(m.login(
                fake,
                Some(username),
                Some(&SecureVec::from(password.as_bytes())),
                &SecureVec::from(b"svc-secret".as_slice()),
            ));
            (login, fake.binds.len(), fake.searches.len())
        };
        let mut unknown = FakeLdap::default();
        let mut wrong = FakeLdap {
            search_entries: vec![bare_entry("CN=Alice,OU=People,DC=corp,DC=example")],
            reject_password: Some("bad".to_string()),
            ..Default::default()
        };
        let unknown_run = run(&mut unknown, "ghost", "bad");
        let wrong_run = run(&mut wrong, "alice", "bad");
        assert_eq!(unknown_run, (Login::BadCredential, 2, 1), "{attribute}");
        assert_eq!(unknown_run, wrong_run, "{attribute}");
        assert_eq!(unknown.searches[0].2, wrong.searches[0].2, "{attribute}");

        let mut good = FakeLdap {
            search_entries: vec![bare_entry("CN=Alice,OU=People,DC=corp,DC=example")],
            ..Default::default()
        };
        let (login, binds, searches) = run(&mut good, "alice", "pw");
        assert!(
            matches!(login, Login::Identity(_)),
            "{attribute}: {login:?}"
        );
        // Service bind, user search, user bind, group read (this fake concludes by unbinding).
        assert_eq!((binds, searches), (2, 2), "{attribute}");
    }
}

/// `dn` as [`crate::fold_dn_into`] folds it, after an `ldap:` marker (so an empty fold still shows).
fn fold(dn: &str) -> String {
    let mut out = String::from("ldap:");
    crate::fold_dn_into(&mut out, dn);
    out
}

/// The subject namespace is the URL's host and the `base_dn`, folded: a casing of either, surrounding
/// spaces, the length of a run of spaces, the port and the transport (`ldaps://`, `start_tls`) change no
/// subject; another host or base does, and so does a space added after a `,` (not folded, as the README says).
#[test]
fn the_subject_namespace_is_the_host_and_the_base() {
    let prefix = |url: &str, base: &str, start_tls: bool| {
        let cfg: LdapConfig = serde_json::from_value(serde_json::json!({
            "url": url,
            "bind_dn_template": "uid={username},dc=corp,dc=example",
            "base_dn": base,
            "start_tls": start_tls,
        }))
        .unwrap();
        LdapModule::new(cfg).unwrap().subject_prefix
    };
    let canonical = prefix("ldaps://ad.corp.example:636", "dc=corp,dc=example", false);
    assert_eq!(canonical, format!("ldap-v2:{AD_NAMESPACE}:"));
    assert_eq!(
        prefix("ldap://AD.Corp.Example:389", " DC=Corp,DC=Example ", true),
        canonical
    );
    assert_ne!(
        prefix("ldaps://other.corp.example", "dc=corp,dc=example", false),
        canonical
    );
    assert_ne!(
        prefix("ldaps://ad.corp.example", "dc=other,dc=example", false),
        canonical
    );
    let spaced = prefix("ldaps://ad.corp.example", "dc=corp, dc=example", false);
    assert_ne!(spaced, canonical, "a space after a `,` is not folded");
    assert_eq!(
        prefix("ldaps://ad.corp.example", "dc=corp,   dc=example", false),
        spaced,
        "a run of spaces folds to one"
    );
}

/// MIGRATOR-AT-BOOT: the default `subject_attribute` is `auto`, so an image bump needs no new setting. `auto`
/// asks for `entryUUID`, `objectGUID` and `nsUniqueId` in the one operation that resolves the user and keys the
/// subject on the first present, in that fixed order. The subject names which one (`<tag>:<id>`), so ids of two
/// attributes can never collide, and an explicit setting names the same subject `auto` chose.
#[test]
fn auto_reads_every_id_in_one_operation_and_takes_the_first_present() {
    let cfg = base_cfg();
    assert_eq!(cfg.subject_attribute, "auto", "the default");
    let m = LdapModule::new(search_cfg()).unwrap();
    let subject_of = |m: &LdapModule, attrs: &[(&str, &str)]| {
        let mut entry = bare_entry("CN=Alice,OU=People,DC=corp,DC=example");
        for (k, v) in attrs {
            entry.attrs.insert(k.to_string(), vec![v.to_string()]);
        }
        let mut fake = FakeLdap {
            search_entries: vec![entry],
            no_subject: true,
            ..Default::default()
        };
        let p = m
            .bind_and_identify_on(&mut fake, "alice", "pw")
            .expect("alice binds");
        assert_eq!(
            fake.searches.len(),
            2,
            "no extra operation: {:?}",
            fake.searches
        );
        assert_eq!(fake.searches[0].1, "subtree");
        (p.subject, fake.searches[0].2.clone())
    };

    // Active Directory: only objectGUID (the codec's hex of its 16 bytes).
    let (ad, asked) = subject_of(&m, &[("objectGUID", "00112233445566778899aabbccddeeff")]);
    assert_eq!(
        ad,
        format!("ldap-v2:{AD_NAMESPACE}:objectguid:33221100-5544-7766-8899-aabbccddeeff")
    );
    assert_eq!(asked, ["entryUUID", "objectGUID", "nsUniqueId"]);
    // OpenLDAP: entryUUID.
    let (openldap, _) = subject_of(&m, &[("entryUUID", FAKE_UUID)]);
    assert_eq!(
        openldap,
        format!("ldap-v2:{AD_NAMESPACE}:entryuuid:{FAKE_UUID}")
    );
    // 389-ds with its entryUUID plugin: entryUUID comes first; without it, nsUniqueId.
    let (both, _) = subject_of(
        &m,
        &[
            ("nsUniqueId", "66446001-1dd211b2-80000000-00000001"),
            ("entryUUID", FAKE_UUID),
        ],
    );
    assert_eq!(both, openldap);
    let (ds, _) = subject_of(&m, &[("nsUniqueId", "66446001-1DD211B2-80000000-00000001")]);
    assert_eq!(
        ds,
        format!("ldap-v2:{AD_NAMESPACE}:nsuniqueid:66446001-1dd211b2-80000000-00000001")
    );

    // An explicit setting names the same subject auto chose, asking for its attribute alone.
    let explicit = LdapModule::new(with_subject_attribute(search_json(), "objectGUID")).unwrap();
    let (pinned, asked) = subject_of(
        &explicit,
        &[("objectGUID", "00112233445566778899aabbccddeeff")],
    );
    assert_eq!(pinned, ad);
    assert_eq!(asked, ["objectGUID"]);
    // None present: refused, naming subject_attribute.
    let mut fake = FakeLdap {
        search_entries: vec![bare_entry("CN=Alice,OU=People,DC=corp,DC=example")],
        no_subject: true,
        ..Default::default()
    };
    assert!(matches!(
        m.bind_and_identify_on(&mut fake, "alice", "pw"),
        Err(BindError::InvalidCredentials)
    ));
    assert!(
        fake.notes.contains("subject_attribute=auto"),
        "{:?}",
        fake.notes.lines()
    );
}

/// `auto` in direct bind: the read of the bound entry asks for the groups and all three ids at once.
#[test]
fn auto_direct_bind_asks_for_every_id_beside_the_groups() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let mut fake = FakeLdap {
        no_subject: true,
        extra_attrs: vec![(
            "objectGUID".to_string(),
            vec!["00112233445566778899aabbccddeeff".to_string()],
        )],
        ..Default::default()
    };
    let p = m
        .bind_and_identify_on(&mut fake, "alice", "pw")
        .expect("alice binds");
    assert_eq!(
        p.subject,
        format!("ldap-v2:{AD_NAMESPACE}:objectguid:33221100-5544-7766-8899-aabbccddeeff")
    );
    assert_eq!(fake.searches.len(), 1);
    assert_eq!(
        fake.searches[0].2,
        ["memberOf", "entryUUID", "objectGUID", "nsUniqueId"]
    );
}

#[test]
fn sonic_rs_buffered_number_deserialization_handles_secret_slots() {
    use serde::Deserialize;

    let value: sonic_rs::Value = sonic_rs::from_str(
        r#"{
            "url": "ldaps://ad.corp.example:636",
            "bind_dn_template": "uid={username},ou=people,dc=corp,dc=example",
            "base_dn": "dc=corp,dc=example",
            "bind_service_password": {"$secret": 42}
        }"#,
    )
    .expect("sonic_rs::Value parses");
    let cfg: LdapConfig = sonic_rs::from_value(&value).expect("LdapConfig from sonic_rs::Value");
    assert!(matches!(
        cfg.bind_service_password,
        Some(crate::ServicePassword::Handle(crate::SecretSlot { n: 42 }))
    ));

    let num_map = serde::de::value::MapDeserializer::<_, serde::de::value::Error>::new(
        [(sonic_rs::NUMBER_TOKEN, "42")].into_iter(),
    );
    let handle_map = serde::de::value::MapDeserializer::<_, serde::de::value::Error>::new(
        [("$secret", num_map)].into_iter(),
    );
    let parsed = crate::ServicePassword::deserialize(handle_map).expect("buffered number slot");
    assert!(matches!(
        parsed,
        crate::ServicePassword::Handle(crate::SecretSlot { n: 42 })
    ));

    let mut raw_number_de = sonic_rs::Deserializer::from_str("42").use_rawnumber();
    let err =
        crate::ServicePassword::deserialize(&mut raw_number_de).expect_err("bare number refused");
    assert!(err.to_string().contains("invalid type"), "{err}");

    let bare_num_map = serde::de::value::MapDeserializer::<_, serde::de::value::Error>::new(
        [(sonic_rs::NUMBER_TOKEN, "42")].into_iter(),
    );
    let err = crate::ServicePassword::deserialize(bare_num_map)
        .expect_err("buffered bare number refused");
    assert!(err.to_string().contains("invalid type"), "{err}");

    let overflow_num_map = serde::de::value::MapDeserializer::<_, serde::de::value::Error>::new(
        [(sonic_rs::NUMBER_TOKEN, "5368709120")].into_iter(),
    );
    let overflow_handle = serde::de::value::MapDeserializer::<_, serde::de::value::Error>::new(
        [("$secret", overflow_num_map)].into_iter(),
    );
    assert!(crate::ServicePassword::deserialize(overflow_handle).is_err());

    let extra_num_map = serde::de::value::MapDeserializer::<_, serde::de::value::Error>::new(
        [(sonic_rs::NUMBER_TOKEN, "42"), ("extra", "1")].into_iter(),
    );
    let extra_handle = serde::de::value::MapDeserializer::<_, serde::de::value::Error>::new(
        [("$secret", extra_num_map)].into_iter(),
    );
    assert!(crate::ServicePassword::deserialize(extra_handle).is_err());

    let spoofed_key = sonic_rs::NUMBER_TOKEN.to_string();
    let spoofed_num_map = serde::de::value::MapDeserializer::<_, serde::de::value::Error>::new(
        [(spoofed_key.as_str(), "42")].into_iter(),
    );
    let spoofed_handle = serde::de::value::MapDeserializer::<_, serde::de::value::Error>::new(
        [("$secret", spoofed_num_map)].into_iter(),
    );
    assert!(crate::ServicePassword::deserialize(spoofed_handle).is_err());
}
