// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **AD/LDAP auth plugin** for busbar (a MIN-3 `kind: auth` plugin).
//!
//! LDAP is a DIRECT CREDENTIAL flow: the plugin speaks the directory's own wire protocol, as a
//! sans-IO codec over a connection the HOST owns (no plugin opens a socket, dials, binds or does
//! TLS; a directory wire protocol is plugin logic over the host's connection Needs, IF §6):
//!
//! 1. A user types a username and password on the hosted login page (the page asks for a form because the
//!    plugin declares `FB_LOGIN_CREDENTIAL`, IF §8.3).
//! 2. Core calls `login` (`LOGIN_CREDENTIAL`, step 3) with `L_USERNAME` and `L_PASSWORD` ([`ldap`]).
//! 3. The plugin OPENs a connection to the directory (the host secures it for `ldaps://` or after the
//!    StartTLS extended operation), and performs a **BIND** with the user's DN and password over it
//!    ([`codec`], [`conversation`]).
//! 4. On a successful bind it reads the user's group memberships (the `group_attr` attribute, `memberOf` by
//!    default) and answers `ID_SUBJECT` (`ldap-v2:<directory>:<tag>:<immutable id>`, keyed on `subject_attribute`,
//!    `auto` by default, never the DN) and one `ID_GROUP` per role, the group names, which the
//!    operator's `auth.role_bindings.<provider name>` maps to policy.
//!
//! What core owns, so the plugin does not: every timeout (`limits.timeout_ms`), the transport policy (a
//! plaintext directory is refused before a byte is sent, TRANSPORT-SECURITY-POLICY; the plugin only STATES
//! its endpoint in `check`), the sessions and the login state.
//!
//! LDAP is a credential-form method: `verify` is not served (LDAP judges no bearer credential on the request
//! auth chain), so the plugin declares `login` alone. It has no confidential-client `client_secret`: its settings
//! structurally have no such field and `deny_unknown_fields` rejects one.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]
#![deny(missing_docs)]

use core::fmt;
use serde::{de, Deserialize, Serialize};
use std::future::Future;

// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod ber;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod codec;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod conversation;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod filter;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod groups;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod ldap;
// The cold sibling of the marked modules.
pub(crate) mod cold;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod login;
pub(crate) mod migrate;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub(crate) mod notes;
use busbar_plugin_sdk::secure::SecureVec;
pub(crate) use cold::error_text;
pub(crate) use login::{attribute_type, is_binary_attribute, validate_service_password};
#[cfg(test)]
pub(crate) use login::{folded, group_read_entries, is_outage};

/// Test-only counter for the per-login work WASTE-AUTH-SECRETS W6 bounds: filter renders, on this
/// thread.
#[cfg(test)]
pub(crate) mod counts {
    use std::cell::Cell;

    thread_local! {
        static FILTER_RENDERS: Cell<u64> = const { Cell::new(0) };
        static COPIES: Cell<u64> = const { Cell::new(0) };
    }

    /// How many filters this thread has rendered.
    pub(crate) fn filter_renders() -> u64 {
        FILTER_RENDERS.with(Cell::get)
    }

    pub(crate) fn filter_render() {
        FILTER_RENDERS.with(|c| c.set(c.get() + 1));
    }

    /// How many heap copies and buffers the login path has made on this thread (PERF-HOTPATH): an owned
    /// copy of directory or submitted text, a BIND message block, a note's text buffer, an absent-user DN.
    pub(crate) fn copies() -> u64 {
        COPIES.with(Cell::get)
    }

    pub(crate) fn copy() {
        COPIES.with(|c| c.set(c.get() + 1));
    }

    /// One owned copy of `s` the login keeps, counted when it holds any text.
    pub(crate) fn copied(s: &str) {
        if !s.is_empty() {
            copy();
        }
    }
}

pub use ldap::Ldap;

busbar_plugin_sdk::typed_plugin!(Auth, Ldap, former_names: "ldap,busbar-auth-ldap-plugin");

#[cfg(test)]
#[path = "tests/lib_tests.rs"]
mod tests;

#[cfg(test)]
mod settings_schema_tests;

/// The maximum number of group values (`group_attr`, summed across its descriptions) read off a
/// user entry. A hostile or misconfigured directory could list an unbounded number of groups;
/// collection is capped here to bound memory. 4096 is far above any real-world group membership;
/// the plugin notes it when it truncates.
const MAX_GROUP_VALUES: usize = 4096;

/// `url` with any userinfo cut to `***`, safe for a refusal, a log line or `Debug`. The authority ends where the dialer ends it (`/`, `?` or `#`) and its
/// userinfo is everything up to its LAST `@`, as [`conversation::read_url`] reads it. A URL
/// with no userinfo is unchanged.
pub(crate) fn shown_url(url: &str) -> String {
    let (scheme, rest) = match url.split_once("://") {
        Some((scheme, rest)) => (Some(scheme), rest),
        None => (None, url),
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let Some(at) = rest[..end].rfind('@') else {
        return url.to_string();
    };
    match scheme {
        Some(scheme) => format!("{scheme}://***{}", &rest[at..]),
        None => format!("***{}", &rest[at..]),
    }
}

/// How a group DN read from the directory becomes a role string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub(crate) enum RoleFrom {
    /// Use the first `CN=` RDN value of the group DN (e.g. `CN=engineers,OU=...` → `engineers`).
    /// The natural, human-facing form to key `role_bindings` on.
    #[default]
    Cn,
    /// Use the full, lowercased group DN verbatim as the role string (exact but noisy to bind on).
    Dn,
}

/// A secret position of the bound settings: `{"$secret": n}` (IF §12.7), the handle core wrote for the
/// operator's reference. The plugin never sees the reference behind it; `need::secret` resolves it.
/// It is read by [`ServicePassword`]'s own `Deserialize` (one key, `$secret`, a `u32`; nothing else).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct SecretSlot {
    /// The handle's number.
    #[serde(rename = "$secret")]
    pub(crate) n: u32,
}

/// The service account's password as the settings carry it. Written untagged (the handle object or the
/// string); read by the hand-written `Deserialize` below, not serde's untagged buffering: with sonic-rs's
/// `arbitrary_precision` a buffered number is a one-entry `NUMBER_TOKEN` map no `u32` reads.
#[derive(Serialize)]
#[serde(untagged)]
pub(crate) enum ServicePassword {
    /// The handle core bound (the 1.6 shape, and what an unstamped boot's `bind_any` makes of a 1.5.5 reference).
    Handle(SecretSlot),
    /// A 1.5.5 literal (a string where a reference belongs). `open` converts it: CONFIG keeps the string and
    /// CORE_CFG(LIFT) names its slot, so core lifts it to a secret file (IF §12.10 item 3); this load still serves
    /// with it. It is a password, so the instance holds it in a block that is wiped when it drops.
    Literal(#[serde(serialize_with = "literal_text")] SecureVec),
}

/// A literal password as the JSON string it was read from.
fn literal_text<S: serde::Serializer>(
    literal: &SecureVec,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let text = std::str::from_utf8(literal).map_err(serde::ser::Error::custom)?;
    serializer.serialize_str(text)
}

impl fmt::Debug for ServicePassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// The one key of a secret handle.
const SECRET_KEY: &str = "$secret";

impl<'de> Deserialize<'de> for ServicePassword {
    fn deserialize<D: de::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(PasswordVisitor)
    }
}

/// A string is a 1.5.5 literal; an object is the handle `{"$secret": n}` and nothing more.
struct PasswordVisitor;

impl<'de> de::Visitor<'de> for PasswordVisitor {
    type Value = ServicePassword;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a secret handle {\"$secret\": n} or a literal password string")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(ServicePassword::Literal(SecureVec::from(v.as_bytes())))
    }

    // The parser's own String is adopted, not copied: no unwiped copy of the password is left behind.
    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(ServicePassword::Literal(SecureVec::from(v.into_bytes())))
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        if map.next_key_seed(HandleKey)?.is_none() {
            return Err(de::Error::missing_field(SECRET_KEY));
        }
        let n = map.next_value_seed(SlotNumber)?;
        if map.next_key_seed(HandleKey)?.is_some() {
            return Err(de::Error::duplicate_field(SECRET_KEY));
        }
        Ok(ServicePassword::Handle(SecretSlot { n }))
    }
}

/// A handle object's key: `$secret`, refusing any other (the handle is `deny_unknown_fields`). A number
/// handed over as sonic-rs's raw-number map (its key is `NUMBER_TOKEN`) is refused as a number.
struct HandleKey;

impl<'de> de::DeserializeSeed<'de> for HandleKey {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_identifier(self)
    }
}

impl de::Visitor<'_> for HandleKey {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the key `$secret`")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<(), E> {
        if v == SECRET_KEY {
            Ok(())
        } else if sonic_rs::is_number_token(v) {
            Err(E::invalid_type(
                de::Unexpected::Other("number"),
                &PasswordVisitor,
            ))
        } else {
            Err(E::unknown_field(v, &[SECRET_KEY]))
        }
    }
}

/// The handle's number: a JSON integer that fits a `u32`, whether the deserializer hands it as an integer or (sonic-rs
/// `arbitrary_precision`, behind any serde buffering) as the one-entry map `{NUMBER_TOKEN: "<lexeme>"}`.
struct SlotNumber;

impl<'de> de::DeserializeSeed<'de> for SlotNumber {
    type Value = u32;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<u32, D::Error> {
        deserializer.deserialize_u32(self)
    }
}

impl<'de> de::Visitor<'de> for SlotNumber {
    type Value = u32;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a secret handle number (an integer from 0 to 4294967295)")
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<u32, E> {
        u32::try_from(v).map_err(|_| E::invalid_value(de::Unexpected::Unsigned(v), &self))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<u32, E> {
        u32::try_from(v).map_err(|_| E::invalid_value(de::Unexpected::Signed(v), &self))
    }

    fn visit_map<A: de::MapAccess<'de>>(self, mut map: A) -> Result<u32, A::Error> {
        if map.next_key_seed(NumberToken)? != Some(true) {
            return Err(de::Error::invalid_type(de::Unexpected::Map, &self));
        }
        let lexeme: String = map.next_value()?;
        let n = lexeme
            .parse::<u32>()
            .map_err(|_| de::Error::invalid_value(de::Unexpected::Str(&lexeme), &self))?;
        if map.next_key::<de::IgnoredAny>()?.is_some() {
            return Err(de::Error::invalid_type(de::Unexpected::Map, &self));
        }
        Ok(n)
    }
}

/// Whether a map key is sonic-rs's own `NUMBER_TOKEN` (the static itself, not a document's key spelled the same).
struct NumberToken;

impl<'de> de::DeserializeSeed<'de> for NumberToken {
    type Value = bool;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<bool, D::Error> {
        deserializer.deserialize_str(self)
    }
}

impl de::Visitor<'_> for NumberToken {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a map key")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<bool, E> {
        Ok(sonic_rs::is_number_token(v))
    }
}

/// The plugin's settings: every shape `check` and `open` accept (IF §7.2: `config` may be any older shape the
/// plugin supports). The CANONICAL shape has none of the three legacy keys; [`migrate::convert`] removes them.
/// Every directory knob (URL, DN templates, group attribute) is a plugin setting core never needs to understand.
/// Its `Debug` prints the URL with any userinfo cut ([`shown_url`]) and the service password redacted. It can be
/// neither copied nor compared: it may hold a 1.5.5 literal password.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LdapConfig {
    /// The directory URL: `ldaps://ad.corp.example:636` (LDAPS) or `ldap://ad.corp.example:389`
    /// (plaintext, or STARTTLS when `start_tls` is set).
    #[serde(deserialize_with = "de_url")]
    pub url: String,

    /// Template that turns a username into the BIND DN. `{username}` is substituted with the
    /// (validated) username. It must be a DN (contain `=`); `check_settings` refuses any other
    /// template in direct-bind mode. Example: `uid={username},ou=people,dc=corp,dc=example`. An
    /// Active Directory UPN login (`{username}@corp.example`) goes through `user_search_filter`.
    ///
    /// Mutually exclusive in effect with `user_search_filter`: if a search filter is set, the plugin does
    /// search-then-bind (bind as `bind_service_dn`, find the user, bind as the found DN) instead.
    #[serde(deserialize_with = "de_bind_dn_template")]
    pub bind_dn_template: String,

    /// The search base of the search-then-bind user lookup (used with `user_search_filter`; the
    /// group read itself is a base-scope read of the user's own DN). e.g. `dc=corp,dc=example`.
    #[serde(deserialize_with = "de_base_dn")]
    pub base_dn: String,

    /// The attribute on the user entry that lists group memberships. Default `memberOf` (AD and most
    /// directories). Each value is a group DN.
    #[serde(
        default = "default_group_attr",
        skip_serializing_if = "is_default_group_attr",
        deserialize_with = "de_group_attr"
    )]
    pub group_attr: String,

    /// How a group DN becomes a role string. Default [`RoleFrom::Cn`].
    #[serde(
        default,
        skip_serializing_if = "is_role_from_cn",
        deserialize_with = "de_role_from"
    )]
    pub role_from: RoleFrom,

    /// Which operational attribute holds the user's IMMUTABLE id, the key of the subject
    /// (`ldap-v2:<directory>:<tag>:<id>`, the tag naming the attribute): `auto` (the default) reads
    /// `entryUUID`, `objectGUID` and `nsUniqueId` in one operation and keys on the first present in that order;
    /// an explicit `entryUUID` (RFC 4530), `objectGUID` (Active Directory; binary, named as its GUID string) or
    /// `nsUniqueId` (389-ds) reads that one alone. Never the DN: a rename or a move changes it, and a deleted
    /// user's DN can be reused by someone else. A user whose entry answers none is refused.
    #[serde(
        default = "default_subject_attribute",
        skip_serializing_if = "is_default_subject_attribute",
        deserialize_with = "de_subject_attribute"
    )]
    pub subject_attribute: String,

    /// Optional search-then-bind: an LDAP filter to locate the user entry BEFORE binding, e.g.
    /// `(sAMAccountName={username})`. When set, `bind_service_dn`/`bind_service_password` are used to
    /// bind for the search. When absent, the plugin binds directly with `bind_dn_template`.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "de_user_search_filter"
    )]
    pub user_search_filter: Option<String>,

    /// Service-account DN for search-then-bind (only used when `user_search_filter` is set).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "de_bind_service_dn"
    )]
    pub bind_service_dn: Option<String>,

    /// Service-account password: a secret position (D_SECRET_PATH `/bind_service_password`). Resolved by
    /// `need::secret` per search-then-bind login; it reaches the wire only inside the BIND message.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "de_bind_service_password"
    )]
    pub bind_service_password: Option<ServicePassword>,

    /// RETIRED: a private directory CA belongs in busbar's trust store
    /// (`outbound.tls.destinations: [{match: <directory host>, trust_anchors: [...]}]`), which
    /// verifies every LDAPS and STARTTLS connection. A value here is refused (BUSBAR-3415).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "de_ca_cert_pem"
    )]
    pub ca_cert_pem: Option<String>,

    /// Use STARTTLS over an `ldap://` connection instead of implicit LDAPS.
    #[serde(
        default,
        skip_serializing_if = "is_false",
        deserialize_with = "de_start_tls"
    )]
    pub start_tls: bool,

    /// 1.5.5 only. Retired: busbar decides transport security for every plugin (core refuses a plaintext
    /// endpoint it was not told to accept, TRANSPORT-SECURITY-POLICY). `open` drops the key with
    /// BUSBAR-3417 and maps it to nothing (no limit, no `plaintext`).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "de_allow_insecure_transport"
    )]
    pub allow_insecure_transport: Option<bool>,

    /// 1.5.5 only: how long each directory operation may wait, in seconds. A deadline is core's
    /// (`limits.timeout_ms`): `open` moves it there as CORE_CFG(LIMITS) and drops the key.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "de_timeout_secs"
    )]
    pub timeout_secs: Option<u64>,
}

/// The default `group_attr`.
const DEFAULT_GROUP_ATTR: &str = "memberOf";

fn default_group_attr() -> String {
    String::from(DEFAULT_GROUP_ATTR)
}

// The canonical bag the conversion answers (`Open::settled` CONFIG) holds what the operator's bag held, less the
// legacy keys: a defaulted setting is not written back into it.
fn is_default_group_attr(attr: &str) -> bool {
    attr == DEFAULT_GROUP_ATTR
}

/// The default `subject_attribute`: read every id [`SUBJECT_IDS`] names and key on the first present, so a
/// 1.5.5 instance of any directory signs in after the image bump with no new setting (MIGRATOR-AT-BOOT).
const AUTO: &str = "auto";

/// Active Directory's immutable id: 16 raw bytes, not text ([`is_binary_attribute`]).
const OBJECT_GUID: &str = "objectGUID";

/// How many ids [`SUBJECT_IDS`] names.
const SUBJECT_ID_COUNT: usize = 3;

/// The ids a subject may be keyed on, in the order `auto` prefers them: operational attributes a directory
/// assigns once and never changes. `entryUUID` first (RFC 4530: OpenLDAP, 389-ds with its plugin, most
/// servers), then `objectGUID` (Active Directory), then `nsUniqueId` (every 389-ds entry).
static SUBJECT_IDS: [&str; SUBJECT_ID_COUNT] = ["entryUUID", OBJECT_GUID, "nsUniqueId"];

fn default_subject_attribute() -> String {
    String::from(AUTO)
}

fn is_default_subject_attribute(attr: &str) -> bool {
    attr == AUTO
}

/// The ids a `subject_attribute` setting reads, in preference order: all of them for `auto`, else the one
/// named ([`check_settings`] refused any other value).
fn subject_ids(setting: &str) -> &'static [&'static str] {
    match SUBJECT_IDS.iter().position(|id| *id == setting) {
        Some(at) => &SUBJECT_IDS[at..=at],
        None => &SUBJECT_IDS,
    }
}

fn is_role_from_cn(role_from: &RoleFrom) -> bool {
    *role_from == RoleFrom::Cn
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// The longest 1.5.5 `timeout_secs` may be, in seconds.
pub(crate) const MAX_TIMEOUT_SECS: u64 = 120;

impl fmt::Debug for LdapConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LdapConfig")
            .field("url", &shown_url(&self.url))
            .field("bind_dn_template", &self.bind_dn_template)
            .field("base_dn", &self.base_dn)
            .field("group_attr", &self.group_attr)
            .field("role_from", &self.role_from)
            .field("subject_attribute", &self.subject_attribute)
            .field("user_search_filter", &self.user_search_filter)
            .field("bind_service_dn", &self.bind_service_dn)
            .field(
                "bind_service_password",
                &self.bind_service_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("ca_cert_pem", &self.ca_cert_pem.is_some())
            .field("start_tls", &self.start_tls)
            .field("allow_insecure_transport", &self.allow_insecure_transport)
            .field("timeout_secs", &self.timeout_secs)
            .finish()
    }
}

/// The LDAP login logic: a login-only method (it authenticates a form POST, it does not verify opaque
/// bearer tokens on the request auth chain); the work is [`LdapModule::plan`] then [`LdapModule::login_over`].
pub(crate) struct LdapModule {
    cfg: LdapConfig,
    /// Where the directory is, read off `cfg.url` once: its host, its port and how it is secured.
    host: String,
    port: u16,
    security: conversation::Security,
    /// `ldap-v2:<b64url(directory)>:`, the prefix of every subject the instance answers ([`subject_prefix`]).
    subject_prefix: String,
    /// The DN a search that singles out no user binds ([`absent_user_dn`]), rendered once here for every login.
    absent_dn: String,
    /// The ids `subject_attribute` reads ([`subject_ids`]), in preference order, read once.
    subject_ids: &'static [&'static str],
}

impl LdapModule {
    /// Build the logic from settings [`check_settings`] has passed (`migrate::convert` runs it on every
    /// load). Read the directory's address once for every login of the instance.
    pub(crate) fn checked(cfg: LdapConfig) -> Result<Self, String> {
        let url = conversation::read_url(&cfg.url, cfg.start_tls)
            .map_err(|why| error_text(&format_args!("settings.url: {why}")))?;
        #[cfg(test)]
        counts::copied(url.host);
        let (host, port, security) = (String::from(url.host), url.port, url.security);
        let subject_prefix = subject_prefix(&host, &cfg.base_dn);
        let absent_dn = absent_user_dn(&cfg.base_dn);
        let subject_ids = subject_ids(&cfg.subject_attribute);
        Ok(Self {
            cfg,
            host,
            port,
            security,
            subject_prefix,
            absent_dn,
            subject_ids,
        })
    }

    /// The settings the module runs on.
    pub(crate) fn config(&self) -> &LdapConfig {
        &self.cfg
    }

    /// Where the directory is.
    pub(crate) fn url(&self) -> conversation::Url<'_> {
        conversation::Url {
            host: &self.host,
            port: self.port,
            security: self.security,
        }
    }
}

/// Semantic checks on parsed settings, with no resolved secret in hand. Each refusal has an
/// instance-relative line (`settings.<key>: <reason>`, joined by `\n`), with values omitted.
/// `migrate::convert` runs them on every load after deserialization.
pub(crate) fn check_settings(cfg: &LdapConfig) -> Result<(), String> {
    let mut lines: Vec<String> = Vec::new();
    let mut refuse = |key: &str, why: &str| lines.push(format!("settings.{key}: {why}"));
    if cfg.url.trim().is_empty() {
        refuse("url", "must not be empty");
    } else if let Err(e) = conversation::read_url(&cfg.url, cfg.start_tls) {
        refuse(
            "url",
            &format!("is not an ldap:// or ldaps:// URL the dialer can read: {e}"),
        );
    }

    if cfg.ca_cert_pem.is_some() {
        refuse(
            "ca_cert_pem",
            "BUSBAR-3415: retired: list the directory's CA in busbar's trust store \
             (outbound.tls.destinations: [{match: <the directory host>, trust_anchors: [...]}])",
        );
    }
    if !cfg.bind_dn_template.contains("{username}") {
        refuse(
            "bind_dn_template",
            "must contain the `{username}` placeholder",
        );
    } else if cfg.user_search_filter.is_none() && !cfg.bind_dn_template.contains('=') {
        refuse(
            "bind_dn_template",
            "is not a DN: in direct-bind mode the expanded template is the entry the groups are \
             read from, so it must be a DN such as `uid={username},ou=people,dc=corp,dc=example`; \
             for an AD UPN login set user_search_filter (e.g. \
             `(userPrincipalName={username}@corp.example)`) with bind_service_dn and \
             bind_service_password",
        );
    }

    if let Some(secs) = cfg.timeout_secs {
        if secs == 0 {
            refuse("timeout_secs", "must be at least 1");
        } else if secs > MAX_TIMEOUT_SECS {
            // Each operation of a login waits up to this long, and a login runs several: unbounded,
            // a hung directory pins every in-flight login slot for as long as it is set to.
            refuse(
                "timeout_secs",
                &format!("must be at most {MAX_TIMEOUT_SECS}"),
            );
        }
    }

    if cfg.group_attr.trim().is_empty() {
        refuse("group_attr", "must not be empty");
    }
    if cfg.subject_attribute != AUTO && !SUBJECT_IDS.contains(&cfg.subject_attribute.as_str()) {
        refuse(
            "subject_attribute",
            "must be `auto` (the default: the first of entryUUID, objectGUID, nsUniqueId the entry has), \
             `entryUUID`, `objectGUID` (Active Directory) or `nsUniqueId` (389-ds): an id the directory never \
             changes or reuses",
        );
    }
    if let Some(f) = &cfg.user_search_filter {
        if !f.contains("{username}") {
            refuse(
                "user_search_filter",
                "must contain the `{username}` placeholder",
            );
        } else if !filter_parses(&f.replace("{username}", &escape_filter_value(SAMPLE_USERNAME))) {
            refuse(
                "user_search_filter",
                &format!(
                    "is not an RFC 4515 search filter (or nests deeper than {} levels)",
                    filter::MAX_DEPTH
                ),
            );
        }
        if cfg
            .bind_service_dn
            .as_deref()
            .is_none_or(|d| d.trim().is_empty())
        {
            refuse(
                "bind_service_dn",
                "is required with user_search_filter (search-then-bind binds as it first)",
            );
        }
        if cfg.bind_service_password.is_none() {
            refuse("bind_service_password", "is not set");
        }
        // A 1.5.5 literal password is not judged here: `migrate::convert` names it for CORE_CFG(LIFT) and reports
        // an empty or control-character one with a TODO, and core lifts it to a secret file like any literal. Its
        // value is then judged where a handle's is, at login: an empty service password never binds
        // (`bind_and_identify_on` refuses it as a directory failure before any bind goes out).
    }

    if lines.is_empty() {
        Ok(())
    } else {
        Err(lines.join("\n"))
    }
}

/// The username `user_search_filter` is checked with at boot. Its escapes (`\2a`, `\28`, `\29`,
/// `\5c`) parse only where a filter takes an assertion VALUE, so a template that puts
/// `{username}` where an attribute or a matching rule goes is refused here, not on the first
/// login whose username is not a bare attribute name.
const SAMPLE_USERNAME: &str = "user*()\\";

thread_local! {
    static SETTING_KEY: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

struct ClearSettingKey;

impl Drop for ClearSettingKey {
    fn drop(&mut self) {
        SETTING_KEY.with(|k| k.set(None));
    }
}

fn de_field<'de, T: Deserialize<'de>, D: de::Deserializer<'de>>(
    key: &'static str,
    deserializer: D,
) -> Result<T, D::Error> {
    SETTING_KEY.with(|k| k.set(Some(key)));
    let value = T::deserialize(deserializer)?;
    SETTING_KEY.with(|k| k.set(None));
    Ok(value)
}

macro_rules! de_setting {
    ($fn_name:ident, $key:literal, $ty:ty) => {
        fn $fn_name<'de, D: de::Deserializer<'de>>(deserializer: D) -> Result<$ty, D::Error> {
            de_field($key, deserializer)
        }
    };
}

de_setting!(de_url, "url", String);
de_setting!(de_bind_dn_template, "bind_dn_template", String);
de_setting!(de_base_dn, "base_dn", String);
de_setting!(de_group_attr, "group_attr", String);
de_setting!(de_role_from, "role_from", RoleFrom);
de_setting!(de_subject_attribute, "subject_attribute", String);
de_setting!(de_user_search_filter, "user_search_filter", Option<String>);
de_setting!(de_bind_service_dn, "bind_service_dn", Option<String>);
de_setting!(
    de_bind_service_password,
    "bind_service_password",
    Option<ServicePassword>
);
de_setting!(de_ca_cert_pem, "ca_cert_pem", Option<String>);
de_setting!(de_start_tls, "start_tls", bool);
de_setting!(
    de_allow_insecure_transport,
    "allow_insecure_transport",
    Option<bool>
);
de_setting!(de_timeout_secs, "timeout_secs", Option<u64>);

fn setting_error(e: &sonic_rs::Error, key: Option<&str>) -> String {
    let words = json_words(e);
    match key {
        Some(key)
            if matches!(
                words.as_str(),
                "invalid type" | "invalid value" | "unknown variant, expected `cn` or `dn`"
            ) =>
        {
            format!("settings.{key}: {words}")
        }
        _ => format!("settings: {words}"),
    }
}

/// The settings blob as an [`LdapConfig`]. A refusal is one line naming the problem, never a value.
pub(crate) fn parse_settings(settings: &[u8]) -> Result<LdapConfig, String> {
    let trimmed = settings.trim_ascii_start();
    if trimmed.is_empty() {
        return Err("settings: none provided; requires url, bind_dn_template, base_dn".to_string());
    }
    // Serde also reads a struct from a positional array (fields in declaration order); the schema
    // admits only an object.
    if trimmed.starts_with(b"[") {
        return Err("settings: invalid type, expected a JSON object".to_string());
    }
    SETTING_KEY.with(|k| k.set(None));
    let _clear = ClearSettingKey;
    match sonic_rs::from_slice::<LdapConfig>(settings) {
        Ok(cfg) => Ok(cfg),
        Err(e) => {
            let key = SETTING_KEY.with(std::cell::Cell::take);
            Err(setting_error(&e, key))
        }
    }
}

/// The settings parser's or migration serializer's diagnostic, safe to return to the host. Serde can
/// include the actual value in type, value, and variant errors. The parser's input fragment can also
/// contain the value of a nearby field, including `bind_service_password` (busbar-auth-ldap#4).
pub(crate) fn json_words(e: &sonic_rs::Error) -> String {
    let text = e.to_string();
    for (prefix, diagnostic) in [
        ("invalid type: ", "invalid type"),
        ("invalid value: ", "invalid value"),
        // RoleFrom is the settings' only enum.
        ("unknown variant ", "unknown variant, expected `cn` or `dn`"),
    ] {
        if text.starts_with(prefix) {
            return diagnostic.to_string();
        }
    }
    let words = if e.line() == 0 {
        text.as_str()
    } else {
        let position = format!(" at line {} column {}", e.line(), e.column());
        text.match_indices(&position)
            .map(|(at, _)| at)
            .find(|&at| {
                let rest = &text[at + position.len()..];
                rest.is_empty() || rest.starts_with("\n\n\t")
            })
            .map_or(text.as_str(), |at| &text[..at])
    };
    words
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// What one credential submission came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Login {
    /// The directory bound the user: who.
    Identity(Identity),
    /// No usable credential, or the directory refused it.
    BadCredential,
    /// The directory could not answer (connect, TLS, timeout, or a user-bind result code naming a server or
    /// session condition, as the README's Limitations list them): its text.
    Outage(String),
    /// A host step refused or failed (denied by core's transport policy, unavailable, timed out): the step's
    /// error, which the entry point maps to the matching refusal or failure.
    Need(busbar_plugin_sdk::typed::NeedErr),
}

/// A verified identity: the subject core records and the roles (group names) mapped from the user's group DNs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Identity {
    /// `ldap-v2:<base64url(directory)>:<tag>:<immutable id>` ([`subject_prefix`], [`immutable_id_into`]).
    pub(crate) subject: String,
    /// The roles, in the directory's order, de-duplicated.
    pub(crate) roles: Vec<String>,
}

/// The attribute list that asks for no attributes (RFC 4511 §4.5.1.8): a search for it keeps none
/// ([`conversation`] reads every reply by what was asked).
const NO_ATTRIBUTES: &str = "1.1";

/// LDAP result code 49, invalidCredentials (RFC 4511 §4.1.9).
const LDAP_INVALID_CREDENTIALS: u32 = 49;
/// LDAP result code 32, noSuchObject (RFC 4511 §4.1.9).
const LDAP_NO_SUCH_OBJECT: u32 = 32;
/// LDAP result code 50, insufficientAccessRights (RFC 4511 §4.1.9).
const LDAP_INSUFFICIENT_ACCESS: u32 = 50;

/// Why a bind attempt did not yield an identity.
#[derive(Debug)]
pub(crate) enum BindError {
    /// The credential is refused: the directory answered LDAP result 49, the user search matched
    /// no entry, several, or one with an empty DN, or the username is one the plugin never sends.
    InvalidCredentials,
    /// The user bind answered a non-zero result code other than 49 that is not a server/session
    /// condition ([`is_outage`]): the credential is refused, and the code is noted.
    Rejected {
        /// The bind's LDAP result code.
        rc: u32,
    },
    /// An operational failure talking to the directory (connect/TLS/timeout/protocol) — NOT a
    /// statement about the credential's validity.
    Directory(String),
    /// A host step (OPEN, WRITE, READ, STARTTLS) was refused or failed: core's refusal (the transport policy)
    /// or the step's error, kept whole so the entry point maps it (IF §6.3).
    Need {
        operation: &'static str,
        error: busbar_plugin_sdk::typed::NeedErr,
    },
}

/// A directory operation that did not answer: it failed (with its text), or a host step failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Io {
    /// An operational failure, with its text.
    Failed(String),
    /// A host step was refused or failed.
    Need(busbar_plugin_sdk::typed::NeedErr),
    /// A search the directory answered with a non-zero SearchResultDone: its result code alone. The
    /// directory's matched DN and diagnostic text are far-end strings that could echo the search filter
    /// (which contains the username), so they are never kept, as the bind path drops them.
    Refused(u32),
}

/// Scope of an [`LdapBackend::search`] — the two the plugin uses.
#[derive(Clone, Copy)]
pub(crate) enum SearchScope {
    /// The entry named by `base` itself (used for the group read).
    Base,
    /// The whole subtree under `base` (used for the search-then-bind user lookup).
    Subtree,
}

/// A directory entry as a search answers it: its DN and its attributes. A text value that is not UTF-8
/// is left out of its attribute's values (and noted); a binary attribute's values
/// ([`is_binary_attribute`]) are the lowercase hex of their bytes. The codec decodes it (keeping only
/// the attributes the search asked for) and the plugin reads it in place: outside the tests an entry
/// cannot be copied (WASTE-AUTH-SECRETS W6).
#[derive(Debug, Default, PartialEq, Eq)]
#[cfg_attr(test, derive(Clone))]
pub(crate) struct Entry {
    /// The entry's DN.
    pub dn: String,
    /// Its attributes, by the server's spelling of their names, in the order of those names.
    pub attrs: std::collections::BTreeMap<String, Vec<String>>,
    /// Per wanted attribute, how many non-UTF-8 text values the codec dropped.
    pub dropped: std::collections::BTreeMap<String, usize>,
}

/// A directory entry reduced to what the plugin reads: its DN and requested attributes.
pub(crate) use self::Entry as DirEntry;

/// Whether `filter` is an RFC 4515 search filter this plugin can encode.
pub(crate) fn filter_parses(filter: &str) -> bool {
    filter::encode_into(filter, &mut Vec::new()).is_ok()
}

/// `value` escaped for a search filter ([`groups::escape_into`]), in a String of its own.
pub(crate) fn escape_filter_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    groups::escape_into(&mut out, value);
    out
}

/// A search's entries, handed over once: the plugin reads them in place, so nothing copies a
/// (possibly 4096-value) group entry.
pub(crate) type Found = Vec<DirEntry>;

/// What one accepted submission does at the directory, built once before any directory step
/// ([`LdapModule::plan`]).
pub(crate) enum LoginPlan {
    /// Direct bind: bind as this DN, the template's answer.
    Direct(String),
    /// Search-then-bind: find the user with this rendered filter, then bind as the entry found.
    Search(String),
}

/// The minimal LDAP operations [`LdapModule::identify`] needs, abstracted behind a trait
/// so the post-connect bind logic (result-code handling, ambiguity, group cap, roles, principal id)
/// is UNIT-TESTABLE against a fake in-memory directory. The production impl
/// ([`conversation::Over`]) speaks the codec over the host's connection; tests drive a fake.
pub(crate) trait LdapBackend: Send {
    /// Secure the connection (the in-band StartTLS step; the connection is already open).
    fn connect(&mut self) -> impl Future<Output = Result<(), Io>> + Send {
        async { Ok(()) }
    }

    /// Bind with the given DN + password. `Ok(rc)` is the LDAP result code (0 = success, e.g. 49 =
    /// invalidCredentials); `Err` is an operational/transport failure (connect/TLS/timeout), NOT a
    /// statement about the credential's validity.
    fn simple_bind(
        &mut self,
        dn: &str,
        password: &SecureVec,
    ) -> impl Future<Output = Result<u32, Io>> + Send;

    /// Run a search and return the matched entries. `Err` is an operational failure (which includes a
    /// non-success result code).
    fn search(
        &mut self,
        base: &str,
        scope: SearchScope,
        filter: &str,
        attrs: &[&str],
    ) -> impl Future<Output = Result<Found, Io>> + Send;

    /// Best-effort unbind: a failure is ignored.
    fn unbind(&mut self) -> impl Future<Output = Result<(), Io>> + Send;

    /// The service account is bound now (a successful service bind): the session's identity a pooled
    /// connection is handed back with (IF §6.1 rule (d)).
    fn serving(&mut self) {}

    /// Whether the session is already bound as the service account (a pooled connection left so): the
    /// service bind is skipped (IF §6.1 rule (b), auth-ldap C-POOL-STATE (d)).
    fn bound_as_service(&self) -> bool {
        false
    }

    /// The login is over: unbind, or (search-then-bind, `service` = the service account's DN and password) re-bind
    /// as the service account so the connection goes back to the pool in a known state.
    fn conclude(
        &mut self,
        service: Option<(&str, &SecureVec)>,
    ) -> impl Future<Output = Result<(), Io>> + Send {
        let _ = service;
        self.unbind()
    }

    /// The login's diagnostic lines.
    fn note(&mut self) -> &mut notes::Notes;
}

/// `dn` normalised for case-ignore matching (RFC 4518 §2), appended to `out`: trimmed, case folded
/// (Unicode-aware, as `to_lowercase` folds) and every run of spaces collapsed to one. (RFC 4518's NFKC
/// step needs a Unicode normalisation table this crate does not carry.)
fn fold_dn_into(out: &mut String, dn: &str) {
    let dn = dn.trim();
    let mut space = false;
    let mut push = |c: char| {
        if c == ' ' {
            if !space {
                out.push(' ');
            }
            space = true;
        } else {
            out.push(c);
            space = false;
        }
    };
    if dn.is_ascii() {
        // ASCII folds byte by byte exactly as `to_lowercase` does: no folded copy first.
        dn.bytes()
            .for_each(|b| push(char::from(b.to_ascii_lowercase())));
    } else {
        dn.to_lowercase().chars().for_each(push);
    }
}

/// The prefix of every subject an instance answers: `ldap-v2:` + base64url (no padding) of the directory's
/// identity + `:`. The directory's identity is the URL's host (lowercased) and the `base_dn` (normalised as
/// [`fold_dn_into`] does), `<host>/<base_dn>`: the port and the transport (`ldaps://`, `start_tls`) are not part
/// of it, so securing the connection differently re-keys no one; pointing the instance at another host or base
/// does.
fn subject_prefix(host: &str, base_dn: &str) -> String {
    const PREFIX: &str = "ldap-v2:";
    let mut directory = String::with_capacity(host.len() + 1 + base_dn.len());
    fold_dn_into(&mut directory, host);
    directory.push('/');
    fold_dn_into(&mut directory, base_dn);
    let mut prefix = String::with_capacity(PREFIX.len() + directory.len().div_ceil(3) * 4 + 1);
    prefix.push_str(PREFIX);
    busbar_plugin_sdk::codec::push_base64url(&mut prefix, directory.as_bytes());
    prefix.push(':');
    prefix
}

/// The RDN of the entry a search-then-bind login binds when its search found no single user.
const ABSENT_USER_RDN: &str = "cn=busbar-ldap-no-such-user";

/// The DN that equivalent bind names: under `base_dn`, so the directory does the same DN lookup a real user
/// bind costs, and never the service account (a failed bind there could lock it out) nor a found entry.
fn absent_user_dn(base_dn: &str) -> String {
    #[cfg(test)]
    counts::copy();
    let base = base_dn.trim();
    let mut dn = String::with_capacity(ABSENT_USER_RDN.len() + 1 + base.len());
    dn.push_str(ABSENT_USER_RDN);
    if !base.is_empty() {
        dn.push(',');
        dn.push_str(base);
    }
    dn
}
