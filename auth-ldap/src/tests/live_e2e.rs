// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plugin-SIDE live end-to-end for the AD/LDAP login plugin — the mirror of `auth-oidc-plugin`'s
//! `tests/e2e.rs`, testing THIS plugin's OWN token-exchange direction (the GET credential-FORM flow:
//! chooser → form → POST creds → the plugin BINDs over the host connector's stream → key).
//!
//! LDAP is a `Credential` method: there is no held-token/redirect path, so the faithful test is a REAL
//! busbar boot driving the real form POST, with the plugin binding against a READY-MADE OpenLDAP
//! container (never a hand-rolled directory), provided by CI as a service container and addressed via
//! `BUSBAR_TEST_LDAP_URL` (mirrors the store plugins' `BUSBAR_TEST_POSTGRES_URL`). The container
//! auto-creates the base suffix + admin from its own env; this test seeds the test user/group over
//! LDAP itself (`ldap3`, a dev-only client; the plugin speaks its own sans-IO codec) — the CI-service equivalent of feeding
//! busbar/scripts/fixtures/auth-ldap/seed.ldif, kept in-test so the plugin's CI is self-contained.
//!
//! GATING: `BUSBAR_TEST_LDAP_URL` unset ⇒ SKIP loudly (local, no docker) — never a silent pass.
//! Under CI (`CI` set) the plugin-ci `service: openldap` arm sets it and the tests RUN; an unset URL
//! under CI FAILS, so a broken service arm cannot turn the only real-directory gate vacuous.

use crate::Login;

#[path = "../../../auth-ldap-plugin/tests/support/artifact.rs"]
mod artifact;
use artifact::plugin_path;

const BASE_DN: &str = "dc=example,dc=org";
const ADMIN_DN: &str = "cn=admin,dc=example,dc=org";
const ADMIN_PW: &str = "adminpassword";
const ALICE_DN: &str = "uid=alice,ou=people,dc=example,dc=org";
const ALICE_PW: &str = "alicepassword";
/// A user in no group: she binds, but no role is mapped, so no role binding grants her a key.
const BOB_DN: &str = "uid=bob,ou=people,dc=example,dc=org";
const BOB_PW: &str = "bobpassword";

fn ldap_url() -> Option<String> {
    match std::env::var("BUSBAR_TEST_LDAP_URL") {
        Ok(u) if !u.trim().is_empty() => Some(u.trim().to_string()),
        _ => None,
    }
}

/// The live directory's URL, or `None` to skip (loudly) outside CI. Under CI an unset URL panics,
/// like [`plugin_path`]'s unbuilt-cdylib guard: the service arm is supposed to provide it.
fn live_ldap_url() -> Option<String> {
    let url = ldap_url();
    if url.is_none() {
        if std::env::var_os("CI").is_some() {
            panic!(
                "BUSBAR_TEST_LDAP_URL is unset under CI: the plugin-ci `service: openldap` arm must \
                 provide the OpenLDAP service container"
            );
        }
        eprintln!(
            "skip: BUSBAR_TEST_LDAP_URL unset — ldap live e2e needs the OpenLDAP service container \
             (set by the plugin-ci `service: openldap` arm). Skipping (local, no docker)."
        );
    }
    url
}

/// Seed the test directory over LDAP (idempotent): ou=people, ou=groups, uid=alice (bindable
/// userPassword + a `seeAlso` group-DN the plugin reads as membership), and cn=admins with alice as a
/// member — the in-test equivalent of scripts/fixtures/auth-ldap/seed.ldif. Uses `seeAlso` (a
/// standard DN-syntax attribute seeded directly on the user) so the group→role mapping is deterministic
/// on any OpenLDAP WITHOUT the operational `memberOf` overlay; the plugin's `group_attr` points at it.
fn seed_directory(url: &str) {
    use ldap3::{LdapConn, Scope, SearchEntry};

    let mut ldap = None;
    for _ in 0..60 {
        if let Ok(mut c) = LdapConn::new(url) {
            if c.simple_bind(ADMIN_DN, ADMIN_PW)
                .is_ok_and(|r| r.success().is_ok())
            {
                ldap = Some(c);
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(1000));
    }
    let mut ldap =
        ldap.expect("OpenLDAP admin bind never succeeded (check LDAP_ADMIN_PASSWORD / base)");

    ldap.search(BASE_DN, Scope::Base, "(objectClass=*)", vec!["dn"])
        .and_then(|r| r.success())
        .unwrap_or_else(|e| {
            panic!("base suffix {BASE_DN} must exist (set LDAP_DOMAIN=example.org): {e}")
        });

    let add =
        |ldap: &mut LdapConn, dn: &str, attrs: Vec<(&str, std::collections::HashSet<&str>)>| {
            match ldap.add(dn, attrs).and_then(|r| r.success()) {
                Ok(_) => {}

                Err(ldap3::LdapError::LdapResult { result }) if result.rc == 68 => {}
                Err(e) => panic!("seed add {dn} failed: {e}"),
            }
        };
    add(
        &mut ldap,
        "ou=people,dc=example,dc=org",
        vec![
            ("objectClass", ["organizationalUnit"].into()),
            ("ou", ["people"].into()),
        ],
    );
    add(
        &mut ldap,
        "ou=groups,dc=example,dc=org",
        vec![
            ("objectClass", ["organizationalUnit"].into()),
            ("ou", ["groups"].into()),
        ],
    );
    add(
        &mut ldap,
        ALICE_DN,
        vec![
            ("objectClass", ["inetOrgPerson"].into()),
            ("uid", ["alice"].into()),
            ("cn", ["Alice Example"].into()),
            ("sn", ["Example"].into()),
            ("userPassword", [ALICE_PW].into()),
            ("seeAlso", ["cn=admins,ou=groups,dc=example,dc=org"].into()),
        ],
    );
    add(
        &mut ldap,
        BOB_DN,
        vec![
            ("objectClass", ["inetOrgPerson"].into()),
            ("uid", ["bob"].into()),
            ("cn", ["Bob Example"].into()),
            ("sn", ["Example"].into()),
            ("userPassword", [BOB_PW].into()),
        ],
    );
    add(
        &mut ldap,
        "cn=admins,ou=groups,dc=example,dc=org",
        vec![
            ("objectClass", ["groupOfNames"].into()),
            ("cn", ["admins"].into()),
            ("member", [ALICE_DN].into()),
        ],
    );

    let (entries, _) = ldap
        .search(ALICE_DN, Scope::Base, "(objectClass=*)", vec!["seeAlso"])
        .and_then(|r| r.success())
        .expect("read alice back");
    let e = SearchEntry::construct(entries.into_iter().next().expect("alice present"));
    assert!(
        e.attrs
            .get("seeAlso")
            .is_some_and(|v| v.iter().any(|s| s.starts_with("cn=admins"))),
        "alice must carry the seeAlso group DN the plugin maps to role 'admins'"
    );
    let _ = ldap.unbind();
}

/// THE TEST'S OWN STREAM to the live directory: a plaintext TCP socket in this test only (the
/// shipped plugin opens none; its stream is the host connector's). Every call answers at once.
struct TestStream(Option<std::net::TcpStream>);

impl crate::conversation::Wire for TestStream {
    fn establish(&mut self, target: &str) -> std::task::Poll<Result<(), String>> {
        let s = std::net::TcpStream::connect(target).map_err(|e| e.to_string());
        std::task::Poll::Ready(s.and_then(|s| {
            s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .map_err(|e| e.to_string())?;
            self.0 = Some(s);
            Ok(())
        }))
    }
    fn secure(&mut self) -> std::task::Poll<Result<(), String>> {
        std::task::Poll::Ready(Err("the test stream is plaintext".into()))
    }
    fn write(&mut self, bytes: &[u8]) -> std::task::Poll<Result<usize, String>> {
        use std::io::Write as _;
        let s = self.0.as_mut().expect("established");
        std::task::Poll::Ready(s.write(bytes).map_err(|e| e.to_string()))
    }
    fn read(&mut self, buf: &mut [u8]) -> std::task::Poll<Result<usize, String>> {
        use std::io::Read as _;
        let s = self.0.as_mut().expect("established");
        std::task::Poll::Ready(s.read(buf).map_err(|e| e.to_string()))
    }
    fn write_sealed(
        &mut self,
        w: &mut busbar_contract::abi::sdk::cred::SealedWrite,
    ) -> std::task::Poll<Result<(), String>> {
        busbar_contract::abi::sdk::test_support::chip::drive_sealed(w, |b| self.write(b))
    }
}

/// Run one credential login on the library module directly (no busbar boot): the module's codec
/// over the test's own stream, on a clock (a login with none refuses to run untimed; the stream
/// never pends, so the deadline is never reached).
fn live_login(settings: serde_json::Value, username: &str, password: &str) -> Login {
    let cfg: crate::LdapConfig =
        serde_json::from_value(settings).expect("live ldap settings parse");
    let module = crate::LdapModule::new(cfg).expect("live ldap settings are valid");
    let mut conv = crate::conversation::Conversation::new();
    let mut stream = TestStream(None);
    match module.login_over(
        &mut conv,
        &mut stream,
        Some(username),
        Some(&busbar_contract::abi::sdk::test_support::chip::cred(
            password,
        )),
        Some(0),
    ) {
        std::task::Poll::Ready(login) => login,
        std::task::Poll::Pending => panic!("the test stream never pends"),
    }
}

/// The module's codec against the live directory, in BOTH directory shapes: direct bind and
/// search-then-bind (service bind, Subtree user lookup under base_dn, re-bind as the found DN). Each
/// must Identify alice with the canonical principal id and exactly the role her `seeAlso` group maps
/// to (`admins`), and must Reject a wrong password.
#[test]
fn ldap_module_binds_live_in_both_modes_and_maps_the_group() {
    let Some(url) = live_ldap_url() else {
        return;
    };
    seed_directory(&url);

    let direct = serde_json::json!({
        "url": url,
        "bind_dn_template": "uid={username},ou=people,dc=example,dc=org",
        "base_dn": BASE_DN,
        "group_attr": "seeAlso",
    });
    let search = serde_json::json!({
        "url": url,
        "bind_dn_template": "uid={username},ou=people,dc=example,dc=org",
        "base_dn": BASE_DN,
        "group_attr": "seeAlso",
        "user_search_filter": "(uid={username})",
        "bind_service_dn": ADMIN_DN,
        "bind_service_password": ADMIN_PW,
    });
    for (mode, settings) in [("direct bind", direct), ("search-then-bind", search)] {
        let principal = match live_login(settings.clone(), "alice", ALICE_PW) {
            Login::Identity(p) => p,
            other => panic!("{mode}: alice with her password must Identify, got {other:?}"),
        };
        assert_eq!(principal.id, format!("ldap:{ALICE_DN}"), "{mode}");
        assert_eq!(
            principal.roles,
            vec!["admins".to_string()],
            "{mode}: alice's seeAlso group must map to the role 'admins'"
        );
        assert_eq!(
            live_login(settings, "alice", "wrong-password"),
            Login::BadCredential,
            "{mode}: a wrong password must be rejected"
        );
    }
}

#[path = "../../tests/support/subject.rs"]
mod subject;
use subject::build_real_binaries;

/// Pack the plugin cdylib into a real archive via core's `busbar-plugin-pack` (alias `ldap`).
fn pack_plugin(pack_bin: &std::path::Path, so: &std::path::Path, out: &std::path::Path) {
    let status = std::process::Command::new(pack_bin)
        .args([
            "pack",
            "--lib",
            so.to_str().unwrap(),
            "--name",
            "busbar-auth-ldap",
            "--alias",
            "ldap",
            "--kind",
            "auth",
            "--version",
            env!("CARGO_PKG_VERSION"),
            "--publisher",
            "busbar",
            "--description",
            "ldap plugin-side load test",
            "--license",
            "Apache-2.0",
            "--out",
            out.to_str().unwrap(),
            "--allow-unsigned",
        ])
        .env_remove("BUSBAR_SIGN_KEY")
        .status()
        .expect("run busbar-plugin-pack");
    assert!(status.success(), "packing the plugin must succeed");
}

/// The test's scratch directory, removed when it drops.
struct Scratch(std::path::PathBuf);

impl std::ops::Deref for Scratch {
    type Target = std::path::Path;
    fn deref(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// THE plugin-side admission proof: core's own `busbar --list-plugins` (the published `BUSBAR_BIN`)
/// admits this plugin's real archive from a plugins directory holding nothing else, under a minimal
/// configuration: ready, `kind: auth`, with the name and alias this plugin states.
///
/// This is core's store-free admission: `--validate` and a full boot also require a store plugin (core's
/// published binary links none), and a plugin relies only on core, so they are not used here. The
/// full-boot login flows (bind, key issue, LDAPS) belong to the QA integration suite
/// (GetBusbar/busbar #217).
#[test]
fn ldap_plugin_is_admitted_by_core() {
    let so_path = plugin_path();
    let (busbar_bin, pack_bin) = build_real_binaries();
    let work = Scratch(std::env::temp_dir().join(format!(
        "busbar-ldap-admit-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )));
    std::fs::create_dir(&work.0).expect("exclusively create the fixture directory");
    let plugins_dir = work.join("plugins");
    std::fs::create_dir_all(&plugins_dir).unwrap();
    pack_plugin(
        &pack_bin,
        &so_path,
        &plugins_dir.join("busbar-auth-ldap.tar.gz"),
    );
    // core reads the providers catalog beside the config; an empty one is a valid catalog.
    std::fs::write(work.join("providers.yaml"), "{}\n").unwrap();
    let config = work.join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "store: {{ module: memory }}\nplugins:\n  enabled: true\n  dir: {}\n  trust:\n    allow_unsigned: true\n",
            plugins_dir.display()
        ),
    )
    .unwrap();

    let output = std::process::Command::new(&busbar_bin)
        .arg("--list-plugins")
        .env("BUSBAR_CONFIG", &config)
        .env("BUSBAR_STATE_FILE", "")
        .output()
        .expect("run busbar --list-plugins");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "busbar --list-plugins: {said}");
    let row = said
        .lines()
        .find(|line| line.contains("busbar-auth-ldap.tar.gz"))
        .unwrap_or_else(|| panic!("the archive is listed: {said}"));
    let columns: Vec<&str> = row.split_whitespace().collect();
    assert!(
        columns.contains(&"busbar-auth-ldap")
            && columns.contains(&"ldap")
            && columns.contains(&"auth"),
        "core reads the plugin's name, alias and kind: {row}"
    );
    assert!(
        columns.contains(&"ready"),
        "core admits the plugin (status ready): {row}"
    );
}
