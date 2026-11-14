// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Unit tests for the PURE surface of the LDAP module: config parsing, bind-DN templating +
//! injection defense, LDAP filter escaping, the group-DN → role normalization, and the bind logic
//! over a fake directory. The codec and the conversation over a stream have their own files
//! (`tests/codec_tests.rs`, `tests/conversation_tests.rs`); the live BIND is the plugin's e2e.

use crate::groups::{escape_filter, first_cn, roles_from_group_dns, validate_username};
use crate::{
    principal_id, BindError, DirEntry, Io, LdapBackend, LdapConfig, LdapModule, Login, RoleFrom,
    SearchScope,
};
use busbar_contract::abi::sdk::cred::{Cred, SealedWrite};
use foldhash::{HashMap, HashMapExt};

impl LdapModule {
    /// The module from a settings blob with no lent secret.
    pub(crate) fn from_settings(settings: &[u8]) -> Result<Self, String> {
        Self::from_settings_with(settings, &[])
    }

    /// The bind logic over a fake directory (whose `connect` is the trait's no-op).
    pub(crate) fn bind_and_identify_on<B: LdapBackend>(
        &self,
        ldap: &mut B,
        username: &str,
        password: &str,
    ) -> Result<busbar_contract::auth::Principal, BindError> {
        self.bind_and_identify(ldap, username, &cred(password))
    }

    /// [`LdapModule::login_over`] with the submitted password as text, held as the door holds it.
    pub(crate) fn login_text<W: crate::conversation::Wire>(
        &self,
        conv: &mut crate::conversation::Conversation,
        wire: &mut W,
        username: Option<&str>,
        password: Option<&str>,
        now_ns: Option<u64>,
    ) -> std::task::Poll<Login> {
        let password = password.map(cred);
        self.login_over(conv, wire, username, password.as_ref(), now_ns)
    }
}

/// A credential holding `text`, as the door holds a submitted password.
pub(crate) fn cred(text: &str) -> Cred {
    busbar_contract::abi::sdk::test_support::chip::cred(text)
}

/// The text a credential carries, read back off the chip's BIND message as the wire takes it.
pub(crate) fn cred_text(c: &Cred) -> String {
    let mut w = SealedWrite::message(crate::codec::simple_bind(1, "", c));
    let mut bytes = Vec::new();
    let sent: std::task::Poll<Result<(), ()>> =
        busbar_contract::abi::sdk::test_support::chip::drive_sealed(&mut w, |b| {
            bytes.extend_from_slice(b);
            std::task::Poll::Ready(Ok(b.len()))
        });
    assert!(sent.is_ready(), "the BIND is written whole");

    let at = bytes
        .windows(3)
        .position(|w| w == [0x04, 0x00, 0x80])
        .expect("a simple BIND")
        + 3;
    let (len, from) = match bytes[at] {
        n if n < 0x80 => (usize::from(n), at + 1),
        0x81 => (usize::from(bytes[at + 1]), at + 2),
        _ => (
            usize::from(bytes[at + 1]) << 8 | usize::from(bytes[at + 2]),
            at + 3,
        ),
    };
    String::from_utf8(bytes[from..from + len].to_vec()).expect("a test password is text")
}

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
    assert_eq!(cfg.timeout_secs, 10);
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
    cfg.timeout_secs = 0;
    assert!(LdapModule::new(cfg).is_err());
}

/// L7: `timeout_secs` bounds each directory operation, and a login runs several; an unbounded one
/// lets a hung directory pin every in-flight slot. It is capped at 120 seconds, by name.
#[test]
fn new_refuses_a_timeout_past_120_seconds() {
    let mut cfg = base_cfg();
    cfg.timeout_secs = 120;
    assert!(LdapModule::new(cfg).is_ok(), "120 is the cap");
    let mut cfg = base_cfg();
    cfg.timeout_secs = 121;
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

    assert!(
        LdapModule::new(cfg).is_err(),
        "search-then-bind without a service password must be rejected"
    );
}

/// A service DN with an EMPTY-STRING password still yields `simple_bind(dn, "")`, which is an
/// unauthenticated bind. Checking `is_none()` alone is not enough: `new()` must also reject a
/// present-but-empty service password.
#[test]
fn search_then_bind_rejects_empty_service_password() {
    let mut cfg = base_cfg();
    cfg.user_search_filter = Some("(sAMAccountName={username})".to_string());
    cfg.bind_service_dn = Some("cn=svc,dc=corp,dc=example".to_string());
    cfg.bind_service_password = Some(serde_json::from_value(serde_json::json!("")).unwrap());
    assert!(
        LdapModule::new(cfg).is_err(),
        "an empty-string service password is an unauthenticated bind and must be rejected"
    );
}

/// A plaintext `ldap://` URL to a NON-loopback host with no STARTTLS sends the
/// service and end-user credentials in cleartext. `new()` must reject it by default...
#[test]
fn insecure_ldap_nonloopback_rejected() {
    let mut cfg = base_cfg();
    cfg.url = "ldap://ad.corp.example:389".to_string();
    assert!(
        LdapModule::new(cfg).is_err(),
        "plaintext ldap:// to a non-loopback host must be rejected by default"
    );
}

/// RED before the trust store: `allow_insecure_transport: true` let every bind password cross in
/// clear. It is retired: refused with its code, whatever the URL (BUSBAR-3146).
#[test]
fn insecure_transport_is_refused_whatever_the_url() {
    for url in ["ldap://ad.corp.example:389", "ldaps://ad.corp.example:636"] {
        let mut cfg = base_cfg();
        cfg.url = url.to_string();
        cfg.allow_insecure_transport = true;
        let e = LdapModule::new(cfg).err().expect("refused");
        assert!(
            e.contains("settings.allow_insecure_transport: BUSBAR-3146"),
            "{url}: {e}"
        );
    }
}

/// STARTTLS over `ldap://` is encrypted, so the plaintext guard must not fire.
#[test]
fn ldap_with_starttls_allowed() {
    let mut cfg = base_cfg();
    cfg.url = "ldap://ad.corp.example:389".to_string();
    cfg.start_tls = true;
    assert!(LdapModule::new(cfg).is_ok(), "STARTTLS must not be blocked");
}

/// Implicit LDAPS is encrypted — never blocked.
#[test]
fn ldaps_is_allowed() {
    let mut cfg = base_cfg();
    cfg.url = "ldaps://ad.corp.example:636".to_string();
    assert!(LdapModule::new(cfg).is_ok(), "ldaps:// must not be blocked");
}

/// A loopback host stays on the box — plaintext to it is not exposed on the network.
#[test]
fn loopback_ldap_allowed() {
    for host in ["127.0.0.1", "localhost", "[::1]"] {
        let mut cfg = base_cfg();
        cfg.url = format!("ldap://{host}:389");
        assert!(
            LdapModule::new(cfg).is_ok(),
            "plaintext ldap:// to loopback host {host} must be allowed"
        );
    }
}

/// Hosts that only LOOK like loopback are remote: the guard is an exact match, not a prefix match.
/// Matching is case-insensitive, as documented.
#[test]
fn loopback_lookalike_hosts_are_treated_as_remote() {
    for host in [
        "localhost.evil.example",
        "127.0.0.1.evil.example",
        "127.0.0.2",
        "0.0.0.0",
        "localhost6",
    ] {
        let mut cfg = base_cfg();
        cfg.url = format!("ldap://{host}:389");
        assert!(
            LdapModule::new(cfg).is_err(),
            "plaintext ldap:// to {host} must be refused"
        );
    }
    let mut cfg = base_cfg();
    cfg.url = "ldap://LOCALHOST/".to_string();
    assert!(
        LdapModule::new(cfg).is_ok(),
        "loopback matches case-insensitively"
    );
}

/// A userinfo component must not let a loopback-looking prefix bypass the plaintext guard.
/// `ldap://127.0.0.1:389@evil.com` dials `evil.com` in cleartext (the userinfo is `127.0.0.1:389`),
/// so the host is `evil.com` and the config must be REJECTED — not read as loopback.
#[test]
fn userinfo_loopback_prefix_is_treated_as_remote() {
    let mut cfg = base_cfg();
    cfg.url = "ldap://127.0.0.1:389@evil.com".to_string();
    assert!(
        LdapModule::new(cfg).is_err(),
        "a loopback-looking userinfo prefix must not bypass the plaintext-transport guard"
    );
}

/// The guard must end the authority where the dialer does ('/', '?' or '#'): otherwise
/// `ldap://evil.example?x@127.0.0.1` reads as loopback while the dial lands on `evil.example`.
#[test]
fn query_or_fragment_cannot_hide_a_remote_host_behind_a_loopback_userinfo() {
    for url in [
        "ldap://evil.example?x@127.0.0.1",
        "ldap://evil.example#@localhost",
        "ldap://evil.example/p?x@127.0.0.1",
        "ldap://evil.example:389?@[::1]",
    ] {
        assert!(crate::is_insecure_transport(url, false), "{url}");
        let mut cfg = base_cfg();
        cfg.url = url.to_string();
        assert!(
            LdapModule::new(cfg).is_err(),
            "{url} must be refused"
        );
    }
}

/// The guard's host is the host the dialer dials, for every URL shape.
#[test]
fn the_guards_host_is_the_dialers_host() {
    for url in [
        "ldap://evil.example?x@127.0.0.1",
        "ldap://evil.example#@localhost",
        "ldap://127.0.0.1:389@evil.com",
        "ldap://user:pw@dir.example:1389/dc=x?sub",
        "ldap://[::1]:389/",
        "ldap://[::1]?a@b",
        "ldaps://ad.corp.example",
        "ldap://localhost/",
        "ldap://a@b@c.example#f",
    ] {
        let dialed = crate::conversation::Endpoint::parse(url, false)
            .unwrap_or_else(|e| panic!("{url}: {e}"))
            .host;
        let loopback = ["127.0.0.1", "::1", "localhost"].contains(&dialed.as_str());
        let ldaps = url.starts_with("ldaps://");
        assert_eq!(
            crate::is_insecure_transport(url, false),
            !ldaps && !loopback,
            "{url} dials {dialed}"
        );
    }
}

/// The `ldaps://` scheme check must not panic on a URL whose multi-byte UTF-8 char straddles
/// byte index 8 (a byte-boundary slice would panic; a plugin must never crash the host on any config).
#[test]
fn insecure_transport_check_does_not_panic_on_multibyte_url() {
    let mut cfg = base_cfg();
    cfg.url = "ldap://é.example:389".to_string();

    assert!(
        LdapModule::new(cfg).is_err(),
        "a plaintext ldap:// to a non-loopback multibyte host must reject without panicking"
    );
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
fn bind_passwords_are_secure_required_and_plaintext_never_binds() {
    let pw = cred("pw");
    let ldaps = LdapModule::new(search_cfg()).unwrap();
    assert!(ldaps.guarded(&pw).secure_required(), "ldaps://");
    let svc = ldaps.cfg.bind_service_password.as_ref().expect("set");
    assert!(ldaps.guarded(svc).secure_required(), "the service password");

    let mut cfg = base_cfg();
    cfg.url = "ldap://ad.corp.example:389".to_string();
    cfg.start_tls = true;
    assert!(
        LdapModule::new(cfg).unwrap().guarded(&pw).secure_required(),
        "start_tls"
    );

    let mut plain = base_cfg();
    plain.url = "ldap://ad.corp.example:389".to_string();
    let e = LdapModule::new(plain.clone())
        .err()
        .expect("plaintext to a remote host never opens");
    assert!(e.starts_with("settings.url: "), "{e}");
    let blob = serde_json::json!({
        "url": plain.url,
        "bind_dn_template": plain.bind_dn_template,
        "base_dn": plain.base_dn,
    })
    .to_string();
    assert!(LdapModule::validate_settings(blob.as_bytes()).is_err());

    plain.allow_insecure_transport = true;
    assert!(
        LdapModule::new(plain).is_err(),
        "no opt-out sends a password unsecured"
    );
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

/// RFC 4514: an escaped trailing space is part of the value; only unescaped whitespace is trimmed.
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

/// A wire the test never expects to be touched.
struct Untouched;

impl crate::conversation::Wire for Untouched {
    fn establish(&mut self, _: &str) -> std::task::Poll<Result<(), String>> {
        panic!("a refused credential never reaches the wire")
    }
    fn secure(&mut self) -> std::task::Poll<Result<(), String>> {
        panic!("a refused credential never reaches the wire")
    }
    fn write(&mut self, _: &[u8]) -> std::task::Poll<Result<usize, String>> {
        panic!("a refused credential never reaches the wire")
    }
    fn read(&mut self, _: &mut [u8]) -> std::task::Poll<Result<usize, String>> {
        panic!("a refused credential never reaches the wire")
    }
    fn write_sealed(&mut self, _: &mut SealedWrite) -> std::task::Poll<Result<(), String>> {
        panic!("a refused credential never reaches the wire")
    }
}

/// `login_over` refuses absent credentials and an empty (anonymous-bind) password without ever
/// reaching the wire. The happy path (real bind -> Identity) is the conversation's tests and e2e.
#[test]
fn login_refuses_missing_or_empty_credentials() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let login = |u: Option<&str>, p: Option<&str>| {
        let mut conv = crate::conversation::Conversation::new();
        m.login_text(&mut conv, &mut Untouched, u, p, None)
    };
    use std::task::Poll::Ready;
    assert_eq!(login(None, None), Ready(Login::BadCredential));
    assert_eq!(login(Some("alice"), None), Ready(Login::BadCredential));
    assert_eq!(login(Some("alice"), Some("")), Ready(Login::BadCredential));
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
#[derive(Default)]
struct FakeLdap {
    connects: usize,
    /// A bind whose password equals this string returns `reject_rc` (49, invalidCredentials, when
    /// unset); all others 0.
    reject_password: Option<String>,
    /// The result code a `reject_password` bind returns; `None` means 49.
    reject_rc: Option<u32>,
    /// Entries returned by the Subtree (search-then-bind user lookup) search.
    search_entries: Vec<DirEntry>,
    /// Group values returned on the Base (group read) search.
    group_values: Vec<String>,
    /// The attribute name under which `group_values` are returned.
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
    /// The UNBIND fails (a directory that drops the connection after the group read).
    unbind_err: bool,
    /// The DN the Base (group read) search answers its entry under, as the directory spells it;
    /// unset, the DN the user bound as.
    entry_dn: Option<String>,
}

impl LdapBackend for FakeLdap {
    fn connect(&mut self) -> Result<(), Io> {
        self.connects += 1;
        Ok(())
    }
    fn simple_bind(&mut self, dn: &str, password: &Cred) -> Result<u32, Io> {
        let password = cred_text(password);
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

    fn search(
        &mut self,
        base: &str,
        scope: SearchScope,
        filter: &str,
        attrs: &[&str],
    ) -> Result<crate::Found, Io> {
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
                Ok(self.search_entries.clone().into())
            }

            SearchScope::Base => {
                if self.base_err {
                    return Err("transport failure on group read".to_string().into());
                }
                if self.base_empty {
                    return Ok(crate::Found::from([]));
                }
                let mut attrs = HashMap::new();
                if !self.group_values.is_empty() {
                    attrs.insert(self.group_attr.clone(), self.group_values.clone());
                }
                for (k, v) in &self.extra_attrs {
                    attrs.insert(k.clone(), v.clone());
                }
                Ok(crate::Found::from([DirEntry {
                    dn: self
                        .entry_dn
                        .clone()
                        .or_else(|| self.binds.last().cloned())
                        .unwrap_or_default(),
                    attrs,
                }]))
            }
        }
    }

    fn unbind(&mut self) -> Result<(), Io> {
        self.unbound = true;
        if self.unbind_err {
            return Err(Io::Failed(
                "the directory closed the connection".to_string(),
            ));
        }
        Ok(())
    }
}

#[test]
fn a_failed_unbind_is_ignored() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let mut fake = FakeLdap {
        group_values: vec!["CN=engineers,OU=Groups,DC=corp,DC=example".to_string()],
        group_attr: "memberOf".to_string(),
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
/// its code, and the CA belongs in `advanced.tls.destinations` (BUSBAR-3415).
#[test]
fn a_plugin_ca_is_refused_and_named_to_the_trust_store() {
    for pem in [include_str!("ca.pem"), "not a certificate"] {
        let mut cfg = base_cfg();
        cfg.ca_cert_pem = Some(pem.to_string());
        let e = LdapModule::new(cfg).err().expect("refused at boot");
        assert!(e.contains("settings.ca_cert_pem: BUSBAR-3415"), "{e}");
        assert!(e.contains("advanced.tls.destinations"), "{e}");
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
        group_attr: "memberOf".to_string(),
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
            group_attr: "memberOf".to_string(),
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

/// A search that matches nothing → `InvalidCredentials`, without ever
/// attempting the user bind.
#[test]
fn search_no_match_is_invalid_credentials() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![],
        group_attr: "memberOf".to_string(),
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "ghost", "pw");
    assert!(matches!(r, Err(BindError::InvalidCredentials)));
}

/// A successful search-then-bind returns `Identify`
/// with the CN-mapped roles and a principal id keyed on the resolved DN, lowercased.
#[test]
fn successful_bind_identifies_with_roles_and_normalized_id() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![DirEntry {
            dn: "CN=Alice,OU=People,DC=corp,DC=example".to_string(),
            attrs: HashMap::new(),
        }],
        group_values: vec![
            "CN=engineers,OU=Groups,DC=corp,DC=example".to_string(),
            "CN=sre,OU=Groups,DC=corp,DC=example".to_string(),
        ],
        group_attr: "memberOf".to_string(),
        ..Default::default()
    };
    let p = m
        .bind_and_identify_on(&mut fake, "Alice", "right-pw")
        .expect("bind should succeed");
    assert_eq!(p.id, "ldap:cn=alice,ou=people,dc=corp,dc=example");
    assert_eq!(p.roles, vec!["engineers".to_string(), "sre".to_string()]);
    assert!(fake.unbound, "connection should be unbound on success");

    assert_eq!(
        fake.searches,
        vec![
            (
                "dc=corp,dc=example".to_string(),
                "subtree",
                vec!["1.1".to_string()],
            ),
            (
                "CN=Alice,OU=People,DC=corp,DC=example".to_string(),
                "base",
                vec!["memberOf".to_string()],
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
            vec!["seeAlso".to_string()],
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
        group_attr: "memberOf".to_string(),
        ..Default::default()
    };
    let p = m.bind_and_identify_on(&mut fake, "alice", "pw").unwrap();
    assert_eq!(p.roles, vec!["admins".to_string()]);
}

#[test]
fn a_ranged_group_attribute_is_read_and_its_truncation_warned() {
    use crate::diagnostics::Diagnostics;
    let m = LdapModule::new(base_cfg()).unwrap();
    let read = |attr: &str| {
        let mut fake = FakeLdap {
            group_values: vec!["CN=engineers,OU=Groups,DC=corp,DC=example".to_string()],
            group_attr: attr.to_string(),
            ..Default::default()
        };
        let cap = Diagnostics::default();
        let p = tracing::subscriber::with_default(cap.subscriber(), || {
            m.bind_and_identify_on(&mut fake, "alice", "pw")
        })
        .expect("binds");
        (p.roles, cap)
    };
    let (roles, cap) = read("memberOf;range=0-1499");
    assert_eq!(roles, vec!["engineers".to_string()]);
    assert!(cap.contains(" range=0-1499"), "{:?}", cap.messages());
    assert!(!cap.contains("range=range="), "{:?}", cap.messages());
    assert!(cap.contains("truncated"), "{:?}", cap.messages());
    let (roles, cap) = read("memberOf;range=0-*");
    assert_eq!(roles, vec!["engineers".to_string()]);
    assert!(!cap.contains("truncated"), "{:?}", cap.messages());
}

/// An entry may carry several descriptions of the group attribute's type (`memberOf` and
/// `memberOf;x-opt`, two spellings). Every one is read, in a fixed order, so the roles never vary
/// from one login to the next, and each ranged description is warned.
#[test]
fn every_description_of_the_group_attribute_is_read_deterministically() {
    use crate::diagnostics::Diagnostics;
    let m = LdapModule::new(base_cfg()).unwrap();
    for _ in 0..40 {
        let mut fake = FakeLdap {
            group_values: vec!["CN=a,DC=x".to_string()],
            group_attr: "memberOf".to_string(),
            extra_attrs: vec![
                ("memberOf;x-opt".to_string(), vec!["CN=b,DC=x".to_string()]),
                (
                    "MEMBEROF;range=0-1499".to_string(),
                    vec!["CN=c,DC=x".to_string()],
                ),
            ],
            ..Default::default()
        };
        let cap = Diagnostics::default();
        let p = tracing::subscriber::with_default(cap.subscriber(), || {
            m.bind_and_identify_on(&mut fake, "alice", "pw")
        })
        .expect("binds");
        assert_eq!(
            p.roles,
            vec!["c".to_string(), "a".to_string(), "b".to_string()],
            "all matching descriptions are read, in description order"
        );
        assert!(cap.contains("truncated"), "{:?}", cap.messages());
        assert!(
            !cap.contains("group attribute is absent"),
            "{:?}",
            cap.messages()
        );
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
    let text = logged_text(|| {
        m.bind_and_identify_on(&mut fake, "alice", "pw")
            .expect("binds");
    });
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
    use crate::diagnostics::Diagnostics;
    let m = LdapModule::new(base_cfg()).unwrap();
    let mut fake = FakeLdap::default();
    let cap = Diagnostics::default();
    let p = tracing::subscriber::with_default(cap.subscriber(), || {
        m.bind_and_identify_on(&mut fake, "alice", "pw")
    })
    .expect("binds");
    assert!(p.roles.is_empty());
    assert!(
        cap.contains("group attribute is absent"),
        "{:?}",
        cap.messages()
    );
    assert!(cap.contains("group_attr=memberOf"), "{:?}", cap.messages());
    assert!(
        !cap.contains("alice"),
        "the DN leaked: {:?}",
        cap.messages()
    );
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
                attrs: HashMap::new(),
            },
            DirEntry {
                dn: "CN=Alice2,DC=corp,DC=example".to_string(),
                attrs: HashMap::new(),
            },
        ],
        group_attr: "memberOf".to_string(),
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "alice", "pw");
    assert!(
        matches!(r, Err(BindError::InvalidCredentials)),
        "two matches must be rejected as ambiguous"
    );
}

/// Two username casings resolve to the SAME principal id (direct-template mode).
#[test]
fn username_casing_yields_same_principal_id() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let id_for = |u: &str| {
        let mut fake = FakeLdap {
            group_attr: "memberOf".to_string(),
            ..Default::default()
        };
        m.bind_and_identify_on(&mut fake, u, "pw").unwrap().id
    };
    assert_eq!(id_for("Alice"), id_for("alice"));
    assert_eq!(
        id_for("alice"),
        "ldap:uid=alice,ou=people,dc=corp,dc=example"
    );

    assert_eq!(
        principal_id("uid=Alice,DC=X"),
        principal_id("uid=alice,dc=x")
    );
}

#[test]
fn the_principal_is_the_dn_the_directory_returns() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let id_for = |u: &str| {
        let mut fake = FakeLdap {
            entry_dn: Some("UID=John Smith,OU=Staff,DC=corp,DC=example".to_string()),
            ..Default::default()
        };
        m.bind_and_identify_on(&mut fake, u, "pw").unwrap().id
    };
    // The returned DN names another OU than the template (`ou=people`), so an id built from the
    // typed spelling cannot pass for it.
    for typed in ["John  Smith", "john smith", "JOHN SMITH"] {
        assert_eq!(
            id_for(typed),
            "ldap:uid=john smith,ou=staff,dc=corp,dc=example",
            "{typed:?}"
        );
    }
}

#[test]
fn with_no_entry_the_principal_is_the_bound_dn_normalised() {
    let m = LdapModule::new(base_cfg()).unwrap();
    let id_for = |u: &str| {
        let mut fake = FakeLdap {
            base_empty: true,
            ..Default::default()
        };
        m.bind_and_identify_on(&mut fake, u, "pw").unwrap().id
    };
    assert_eq!(id_for("John  Smith"), id_for("John Smith"));
    assert_eq!(
        id_for("John   Smith"),
        "ldap:uid=john smith,ou=people,dc=corp,dc=example"
    );

    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![DirEntry {
            dn: "CN=John  Smith,OU=People,DC=corp,DC=example".to_string(),
            attrs: HashMap::new(),
        }],
        base_empty: true,
        ..Default::default()
    };
    let p = m.bind_and_identify_on(&mut fake, "jsmith", "pw").unwrap();
    assert_eq!(p.id, "ldap:cn=john smith,ou=people,dc=corp,dc=example");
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
        group_attr: "memberOf".to_string(),
        ..Default::default()
    };
    let cap = crate::diagnostics::Diagnostics::default();
    let p = tracing::subscriber::with_default(cap.subscriber(), || {
        m.bind_and_identify_on(&mut fake, "alice", "pw")
    })
    .unwrap();
    assert_eq!(p.roles.len(), 4096, "group values must be capped at 4096");
    assert!(
        cap.contains("reason=\"groups-capped\""),
        "{:?}",
        cap.messages()
    );
    assert!(cap.contains("cap=4096"), "{:?}", cap.messages());
    assert!(cap.contains("group_attr=memberOf"), "{:?}", cap.messages());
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
    let cap = crate::diagnostics::Diagnostics::default();
    let p = tracing::subscriber::with_default(cap.subscriber(), || {
        m.bind_and_identify_on(&mut fake, "alice", "pw")
    })
    .unwrap();
    assert_eq!(p.roles.len(), 4096, "the cap spans both descriptions");
    assert!(cap.contains("count_at_least=6000"), "{:?}", cap.messages());
    assert!(
        cap.contains("group_attr=isMemberOf"),
        "{:?}",
        cap.messages()
    );
    assert_eq!(
        cap.count("groups-capped"),
        1,
        "one cap line spans both descriptions: {:?}",
        cap.messages()
    );
}

/// A transport failure on the SERVICE bind is Directory→Reject.
#[test]
fn service_bind_error_rejects() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        bind_err_on: Some("cn=svc,dc=corp,dc=example".to_string()),
        group_attr: "memberOf".to_string(),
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
        group_attr: "memberOf".to_string(),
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
        group_attr: "memberOf".to_string(),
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
            attrs: HashMap::new(),
        }],
        bind_err_on: Some("CN=Alice,DC=corp,DC=example".to_string()),
        group_attr: "memberOf".to_string(),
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
            attrs: HashMap::new(),
        }],
        base_err: true,
        group_attr: "memberOf".to_string(),
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "alice", "pw");
    assert!(matches!(r, Err(BindError::Directory(_))), "got {r:?}");
}

/// An EMPTY username in the search path must be rejected — even when an entry would otherwise match
/// — instead of proceeding to a bind. (Without the guard the matching entry below yields `Identify`.)
#[test]
fn search_path_rejects_empty_username() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![DirEntry {
            dn: "CN=Someone,DC=corp,DC=example".to_string(),
            attrs: HashMap::new(),
        }],
        group_attr: "memberOf".to_string(),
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
            attrs: HashMap::new(),
        }],
        group_attr: "memberOf".to_string(),
        ..Default::default()
    };
    let r = m.bind_and_identify_on(&mut fake, "alice", "pw");
    assert!(
        matches!(r, Err(BindError::InvalidCredentials)),
        "an empty resolved DN must be rejected before binding, got {r:?}"
    );
}

/// `principal_id` must be Unicode-aware. `to_ascii_lowercase` leaves non-ASCII
/// letters untouched, so two Unicode casings of the same name mint two distinct `ldap:` principals.
/// A Unicode-aware `to_lowercase` collapses them to one canonical id.
#[test]
fn unicode_username_casing_yields_same_principal_id() {
    assert_eq!(principal_id("uid=Ä,dc=x"), principal_id("uid=ä,dc=x"));

    assert_eq!(
        principal_id("cn=ÉLODIE,dc=x"),
        principal_id("cn=élodie,dc=x")
    );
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
            attrs: HashMap::new(),
        }],
        group_attr: "memberOf".to_string(),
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
#[test]
fn the_user_search_filter_is_escaped_as_applied_not_just_in_isolation() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let mut fake = FakeLdap {
        search_entries: vec![DirEntry {
            dn: "CN=Alice,OU=People,DC=corp,DC=example".to_string(),
            attrs: HashMap::new(),
        }],
        group_attr: "memberOf".to_string(),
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

const CANARY: &str = "CANARYa6d215";

/// A config whose URL carries a userinfo password.
fn userinfo_cfg(url: &str, allow_insecure: bool) -> LdapConfig {
    serde_json::from_value(serde_json::json!({
        "url": url,
        "bind_dn_template": "uid={username},ou=people,dc=corp,dc=example",
        "base_dn": "dc=corp,dc=example",
        "allow_insecure_transport": allow_insecure
    }))
    .expect("valid config parses")
}

/// Every message and field logged while `f` runs.
pub(crate) fn logged_text(f: impl FnOnce()) -> String {
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Metadata, Subscriber};
    struct Capture(Arc<Mutex<String>>);
    struct Text(String);
    impl Visit for Text {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!(" {}={value:?}", field.name()));
        }
    }
    impl Subscriber for Capture {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event(&self, event: &Event<'_>) {
            let mut t = Text(String::new());
            event.record(&mut t);
            self.0.lock().unwrap().push_str(&format!("{}\n", t.0));
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }
    let text = Arc::new(Mutex::new(String::new()));
    crate::diagnostics::arm();
    tracing::subscriber::with_default(Capture(Arc::clone(&text)), f);
    let t = text.lock().unwrap().clone();
    t
}

/// A directory that cannot be reached: `connect` fails, nothing else is ever asked.
struct Unreachable;

impl LdapBackend for Unreachable {
    fn connect(&mut self) -> Result<(), Io> {
        Err(Io::Failed("connection refused".to_string()))
    }
    fn simple_bind(&mut self, _: &str, _: &Cred) -> Result<u32, Io> {
        unreachable!("no bind without a connection")
    }
    fn search(&mut self, _: &str, _: SearchScope, _: &str, _: &[&str]) -> Result<crate::Found, Io> {
        unreachable!("no search without a connection")
    }
    fn unbind(&mut self) -> Result<(), Io> {
        Ok(())
    }
}

/// The plaintext-transport refusal never carries the URL's userinfo.
#[test]
fn the_plaintext_refusal_never_quotes_the_url_password() {
    let url = format!("ldap://svc:{CANARY}@ad.corp.example:389");
    let Err(e) = LdapModule::new(userinfo_cfg(&url, false)) else {
        panic!("plaintext is refused");
    };
    assert!(!e.contains(CANARY), "the refusal carried the password: {e}");
    assert!(e.starts_with("settings.url: "), "the key is named: {e}");
}

/// The retired `allow_insecure_transport` refusal never carries the URL's userinfo.
#[test]
fn the_insecure_transport_refusal_never_carries_the_url_password() {
    let url = format!("ldap://svc:{CANARY}@ad.corp.example:389");
    let e = LdapModule::new(userinfo_cfg(&url, true))
        .err()
        .expect("refused");
    assert!(e.contains("allow_insecure_transport"), "{e}");
    assert!(!e.contains(CANARY), "the refusal carried the password: {e}");
}

/// A failed connect's logged directory failure never carries the URL's userinfo.
#[test]
fn a_connect_failure_never_carries_the_url_password() {
    let url = format!("ldaps://svc:{CANARY}@ad.corp.example:636");
    let Ok(m) = LdapModule::new(userinfo_cfg(&url, false)) else {
        panic!("ldaps opens");
    };
    match m.bind_and_identify_on(&mut Unreachable, "alice", "pw") {
        Err(BindError::Directory(e)) => {
            assert!(!e.contains(CANARY), "the failure carried the password: {e}");
            assert!(e.starts_with("connect "), "1.5.5's prefix is kept: {e}");
        }
        r => panic!("a failed connect is a directory failure, got {r:?}"),
    }
}

/// A.3: `LdapConfig` derives `Debug`, and printed the URL with its userinfo.
#[test]
fn debug_of_the_config_never_prints_the_url_password() {
    let url = format!("ldaps://svc:{CANARY}@ad.corp.example:636");
    let cfg = userinfo_cfg(&url, false);
    for text in [format!("{cfg:?}"), format!("{cfg:#?}")] {
        assert!(!text.contains(CANARY), "Debug carried the password: {text}");
        assert!(text.contains("ad.corp.example"), "{text}");
    }
}

mod logging {
    use super::*;
    use crate::diagnostics::Diagnostics;

    /// Run `f` under a DEBUG-and-above capture: what it answered, and the capture.
    fn captured<T>(f: impl FnOnce() -> T) -> (T, Diagnostics) {
        let cap = Diagnostics::capturing_debug();
        let got = tracing::subscriber::with_default(cap.subscriber(), f);
        (got, cap)
    }

    fn entry(dn: &str) -> DirEntry {
        DirEntry {
            dn: dn.to_string(),
            attrs: HashMap::new(),
        }
    }

    #[test]
    fn an_empty_search_base_is_logged_at_open() {
        let mut cfg = search_cfg();
        cfg.base_dn = "  ".to_string();
        let (m, cap) = captured(|| LdapModule::new(cfg));
        assert!(m.is_ok());
        assert!(cap.contains("root DSE"), "{:?}", cap.messages());
        assert!(cap.contains("module=\"ldap\""), "{:?}", cap.messages());
        let (_, cap) = captured(|| LdapModule::new(search_cfg()));
        assert!(!cap.contains("root DSE"), "{:?}", cap.messages());
        let mut cfg = base_cfg();
        cfg.base_dn = String::new();
        let (_, cap) = captured(|| LdapModule::new(cfg));
        assert!(!cap.contains("root DSE"), "{:?}", cap.messages());
    }

    /// A search that matches nothing is a refused credential, and says so (never the password).
    #[test]
    fn no_search_match_is_logged() {
        let m = LdapModule::new(search_cfg()).unwrap();
        let mut fake = FakeLdap::default();
        let (r, cap) = captured(|| m.bind_and_identify_on(&mut fake, "ghost", "pw-s3cret"));
        assert!(matches!(r, Err(BindError::InvalidCredentials)), "{r:?}");
        assert!(cap.contains("no search match"), "{:?}", cap.messages());
        assert!(cap.contains("module=\"ldap\""), "{:?}", cap.messages());
        assert!(!cap.contains("pw-s3cret"), "{:?}", cap.messages());
        assert!(!cap.contains("ghost"), "{:?}", cap.messages());
    }

    #[test]
    fn a_group_read_with_no_entry_is_logged_at_warn() {
        let m = LdapModule::new(base_cfg()).unwrap();
        let mut fake = FakeLdap {
            group_attr: "memberOf".to_string(),
            base_empty: true,
            ..Default::default()
        };
        let cap = Diagnostics::default();
        let r = tracing::subscriber::with_default(cap.subscriber(), || {
            m.bind_and_identify_on(&mut fake, "alice", "pw-s3cret")
        });
        let p = r.expect("the bind identifies");
        assert!(p.roles.is_empty());
        assert!(
            cap.contains("group read returned no entry"),
            "{:?}",
            cap.messages()
        );
        assert!(cap.contains("module=\"ldap\""), "{:?}", cap.messages());
        assert!(
            !cap.contains("alice"),
            "the DN leaked: {:?}",
            cap.messages()
        );
    }

    /// An ambiguous user search is a refusal: logged once at info, nothing at warn.
    #[test]
    fn an_ambiguous_search_is_logged_at_info() {
        let m = LdapModule::new(search_cfg()).unwrap();
        let fake = || FakeLdap {
            search_entries: vec![entry("uid=a,dc=x"), entry("uid=b,dc=x")],
            ..Default::default()
        };
        let (r, cap) = captured(|| m.bind_and_identify_on(&mut fake(), "alice", "pw-s3cret"));
        assert!(matches!(r, Err(BindError::InvalidCredentials)), "{r:?}");
        assert_eq!(cap.count("ambiguous"), 1, "{:?}", cap.messages());
        let warn = Diagnostics::default();
        tracing::subscriber::with_default(warn.subscriber(), || {
            m.bind_and_identify_on(&mut fake(), "alice", "pw-s3cret")
        })
        .ok();
        assert!(warn.messages().is_empty(), "{:?}", warn.messages());
    }

    /// A search that resolves to an empty DN is refused before any bind, and says so.
    #[test]
    fn an_empty_dn_is_logged() {
        let m = LdapModule::new(search_cfg()).unwrap();
        let mut fake = FakeLdap {
            search_entries: vec![entry("")],
            ..Default::default()
        };
        let (r, cap) = captured(|| m.bind_and_identify_on(&mut fake, "alice", "pw-s3cret"));
        assert!(matches!(r, Err(BindError::InvalidCredentials)), "{r:?}");
        assert!(cap.contains("empty DN"), "{:?}", cap.messages());
        assert!(!cap.contains("pw-s3cret"), "{:?}", cap.messages());
    }

    /// An empty username on the search path, and a username the DN template refuses, are each
    /// explained (and the username itself is not logged).
    #[test]
    fn a_refused_username_is_logged() {
        let m = LdapModule::new(search_cfg()).unwrap();
        let (r, cap) = captured(|| m.bind_and_identify_on(&mut FakeLdap::default(), "", "pw"));
        assert!(matches!(r, Err(BindError::InvalidCredentials)), "{r:?}");
        assert!(cap.contains("empty username"), "{:?}", cap.messages());

        let m = LdapModule::new(base_cfg()).unwrap();
        let (r, cap) =
            captured(|| m.bind_and_identify_on(&mut FakeLdap::default(), "admin,dc=evil", "pw"));
        assert!(matches!(r, Err(BindError::InvalidCredentials)), "{r:?}");
        assert!(
            cap.contains("not allowed in a bind DN"),
            "{:?}",
            cap.messages()
        );
        assert!(!cap.contains("admin,dc=evil"), "{:?}", cap.messages());
    }

    /// A missing field and an empty password are refused before the wire, each explained.
    #[test]
    fn a_missing_or_empty_credential_is_logged() {
        let m = LdapModule::new(base_cfg()).unwrap();
        let login = |u: Option<&str>, p: Option<&str>| {
            let mut conv = crate::conversation::Conversation::new();
            m.login_text(&mut conv, &mut Untouched, u, p, Some(0))
        };
        let (r, cap) = captured(|| login(Some("alice"), None));
        assert_eq!(r, std::task::Poll::Ready(Login::BadCredential));
        assert!(cap.contains("not submitted"), "{:?}", cap.messages());
        let (r, cap) = captured(|| login(Some("alice"), Some("")));
        assert_eq!(r, std::task::Poll::Ready(Login::BadCredential));
        assert!(cap.contains("empty password"), "{:?}", cap.messages());
    }

    /// A wrong password (rc 49) is an end-user decline, explained at info.
    #[test]
    fn a_wrong_password_is_logged() {
        let m = LdapModule::new(base_cfg()).unwrap();
        let mut fake = FakeLdap {
            reject_password: Some("wr0ng-pw".to_string()),
            ..Default::default()
        };
        let (r, cap) = captured(|| m.bind_and_identify_on(&mut fake, "alice", "wr0ng-pw"));
        assert!(matches!(r, Err(BindError::InvalidCredentials)), "{r:?}");
        assert!(cap.contains("invalidCredentials"), "{:?}", cap.messages());
        assert!(!cap.contains("wr0ng-pw"), "{:?}", cap.messages());
    }

    /// No host clock: the login refuses an untimed directory call (an outage, explained at warn)
    /// rather than bind with no deadline; nothing reaches the wire.
    #[test]
    fn no_host_clock_is_an_outage() {
        let m = LdapModule::new(base_cfg()).unwrap();
        let cap = Diagnostics::default();
        let got = tracing::subscriber::with_default(cap.subscriber(), || {
            let mut conv = crate::conversation::Conversation::new();
            m.login_text(&mut conv, &mut Untouched, Some("alice"), Some("pw"), None)
        });
        assert_eq!(got, std::task::Poll::Ready(Login::Outage));
        assert!(
            cap.contains("no host clock: refusing an untimed directory call"),
            "{:?}",
            cap.messages()
        );
    }
}

/// The service password is the chip's credential, holding exactly the configured text.
#[test]
fn the_service_password_is_held_by_the_chip() {
    let m = LdapModule::new(search_cfg()).unwrap();
    let pw = m.cfg.bind_service_password.as_ref().expect("set");
    assert_eq!(cred_text(pw), "svc-secret");
}

#[test]
fn a_padded_ldaps_url_still_requires_a_secure_password_write() {
    let mut cfg = base_cfg();
    cfg.url = "  ldaps://ad.corp.example:636  ".into();
    let module = LdapModule::new(cfg).unwrap();
    assert!(module.guarded(&cred("pw")).secure_required());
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

#[test]
fn a_group_value_mapping_to_an_empty_role_is_named() {
    let cap = crate::diagnostics::Diagnostics::default();
    let roles = tracing::subscriber::with_default(cap.subscriber(), || {
        crate::groups::roles_from_group_dns(&["   ".into()], RoleFrom::Cn)
    });
    assert!(roles.is_empty());
    assert_eq!(cap.count("empty-group-role"), 1, "{:?}", cap.messages());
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

#[test]
fn hardening_resolved_service_password_controls_refused() {
    let settings = br#"{"url":"ldaps://x","bind_dn_template":"uid={username},dc=x","base_dn":"dc=x","user_search_filter":"(uid={username})","bind_service_dn":"cn=svc"}"#;
    for password in [
        "secret\0tail",
        "secret\ttail",
        "secret\ntail",
        "secret\u{7f}tail",
        "secret\u{85}tail",
    ] {
        let error = LdapModule::from_settings_with(settings, &[password.as_bytes()])
            .err()
            .expect("refused");
        assert_eq!(
            error,
            "secrets: `bind_service_password` contains a control character"
        );
        assert!(!error.contains(password));
    }
    assert!(LdapModule::from_settings_with(settings, &[" päss密碼 🔐 ".as_bytes()]).is_ok());
}

/// A `url` the dialer cannot read earns its own refusal line only: it names no plaintext
/// connection, so the plaintext-transport line (which would claim one) is not added to it.
#[test]
fn an_unreadable_url_is_refused_once_not_as_plaintext() {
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

/// Group values that map to an empty role are said once per mapping, with how many were omitted,
/// never one line per value (up to the 4096-value cap per login).
#[test]
fn many_empty_group_roles_warn_once() {
    let cap = crate::diagnostics::Diagnostics::default();
    let values: Vec<String> = vec![" ".into(); 50];
    let roles = tracing::subscriber::with_default(cap.subscriber(), || {
        crate::groups::roles_from_group_dns(
            &[values, vec!["CN=ops,OU=Groups".into()]].concat(),
            RoleFrom::Cn,
        )
    });
    assert_eq!(roles, ["ops"]);
    assert_eq!(cap.count("empty-group-role"), 1, "{:?}", cap.messages());
    assert!(cap.contains("omitted=50"), "{:?}", cap.messages());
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

/// The dial is handed `timeout_secs` in milliseconds.
#[test]
fn the_dial_timeout_is_timeout_secs_in_milliseconds() {
    for (secs, ms) in [(1, 1_000), (10, 10_000), (120, 120_000)] {
        let mut cfg = base_cfg();
        cfg.timeout_secs = secs;
        assert_eq!(
            LdapModule::new(cfg).unwrap().dial_timeout_ms(),
            ms,
            "{secs}"
        );
    }
}

/// The principal id built without a folded copy is the one `to_lowercase` + collapse built, for
/// ASCII DNs and for the non-ASCII ones that keep the Unicode-aware fold (final sigma included).
#[test]
fn the_principal_id_is_the_folded_copy_one() {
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
        assert_eq!(super::principal_id(dn), folded_copy(dn), "{dn:?}");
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
