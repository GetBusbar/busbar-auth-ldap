// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE LOGIN PATH: one credential submission, planned before any directory step ([`LdapModule::plan`]), then
//! run over the directory ([`LdapModule::login_over`], [`LdapModule::identify`]): the service bind, the user
//! search, the user bind, the group read and the identity it answers. Everything a login runs per call lives
//! here or in the modules it calls, under the request-path marker; the settings, their checks and what an
//! instance derives from them at load stay in the crate root.

use super::*;

pub(crate) fn validate_service_password(password: &[u8]) -> Result<(), &'static str> {
    if password.is_empty() {
        return Err("service bind: the service account's password was not resolved");
    }
    let text = std::str::from_utf8(password)
        .map_err(|_| "service bind: the service account's password is not UTF-8")?;
    if text.chars().any(char::is_control) {
        return Err("service bind: the service account's password contains a control character");
    }
    Ok(())
}

/// Whether the attribute description `description` names a binary attribute (`objectGUID`, options ignored):
/// the codec hands each of its values as the lowercase hex of the raw bytes, never as text, whether or not the
/// bytes happen to be UTF-8.
pub(crate) fn is_binary_attribute(description: &str) -> bool {
    attribute_type(description).eq_ignore_ascii_case(OBJECT_GUID)
}

impl LdapModule {
    /// Expand `bind_dn_template` with a validated username into `dn`, the plan's own (empty) text. Returns
    /// `Err`, writing nothing, if the username contains characters that would break out of a DN component
    /// (LDAP injection defense).
    pub(crate) fn bind_dn_into(&self, username: &str, dn: &mut String) -> Result<(), &'static str> {
        let safe = groups::validate_username(username)?;
        // The template with the username written into each placeholder, as `str::replace` writes it.
        let template = self.cfg.bind_dn_template.as_str();
        dn.reserve_exact(template.len() + safe.len());
        let mut parts = template.split("{username}");
        dn.push_str(parts.next().unwrap_or_default());
        for part in parts {
            dn.push_str(safe);
            dn.push_str(part);
        }
        Ok(())
    }

    /// [`Self::bind_dn_into`] into a DN of its own (the tests' form).
    #[cfg(test)]
    pub(crate) fn bind_dn_for(&self, username: &str) -> Result<String, &'static str> {
        let mut dn = String::new();
        self.bind_dn_into(username, &mut dn).map(|()| dn)
    }
}

impl LdapModule {
    /// One credential submission before any directory step: the `username` and `password` the form declared,
    /// absent when not submitted. An absent field, an empty password (an anonymous bind "succeeds" on many
    /// directories) or a username the plugin never sends is refused here (`None`, noted), so no connection is
    /// opened and no secret resolved for it. Otherwise the login's plan, built once (WASTE-AUTH-SECRETS W6),
    /// and its password.
    pub(crate) fn plan<'a>(
        &self,
        notes: &mut notes::Notes,
        username: Option<&str>,
        password: Option<&'a SecureVec>,
    ) -> Option<(LoginPlan, &'a SecureVec)> {
        let (Some(username), Some(password)) = (username, password) else {
            notes.info(
                "missing-field",
                format_args!("login refused: the username or password field was not submitted"),
            );
            return None;
        };
        if password.is_empty() {
            notes.info(
                "empty-password",
                format_args!(
                    "login refused: empty password (an anonymous bind is never attempted)"
                ),
            );
            return None;
        }
        let plan = if let Some(filter_tpl) = &self.cfg.user_search_filter {
            if username.is_empty() || username.chars().any(char::is_control) {
                notes.info(
                    "bad-username",
                    format_args!("login refused: empty username or control character"),
                );
                return None;
            }
            #[cfg(test)]
            counts::filter_render();
            // The template with the username escaped into each placeholder, written once into the plan's
            // own text: no escaped copy of the username is made apart.
            let mut plan =
                LoginPlan::Search(String::with_capacity(filter_tpl.len() + username.len()));
            let filter = plan.text_mut();
            let mut parts = filter_tpl.split("{username}");
            filter.push_str(parts.next().unwrap_or_default());
            for part in parts {
                groups::escape_into(filter, username);
                filter.push_str(part);
            }
            plan
        } else {
            let mut plan = LoginPlan::Direct(String::new());
            match self.bind_dn_into(username, plan.text_mut()) {
                Ok(()) => plan,
                Err(reason) => {
                    notes.info(
                        "bad-username",
                        format_args!(
                            "login refused: the DN template refused the username: {reason}"
                        ),
                    );
                    return None;
                }
            }
        };
        Some((plan, password))
    }

    /// One planned login over `ldap`. The directory is already open ([`conversation::Stream`]). The caller
    /// validated `service` for search-then-bind before opening it. A host step that answers later parks the
    /// chain and resumes here.
    pub(crate) async fn login_over<B: LdapBackend>(
        &self,
        ldap: &mut B,
        plan: &LoginPlan,
        password: &SecureVec,
        service: &SecureVec,
    ) -> Login {
        match self.identify(ldap, plan, password, service).await {
            Ok(identity) => Login::Identity(identity),
            Err(BindError::InvalidCredentials) => Login::BadCredential,
            Err(BindError::Rejected { rc }) => {
                ldap.note().info(
                    "bind-refused",
                    format_args!(
                        "rc={rc} ({}): the directory refused the user bind (not invalidCredentials); \
                         answered as a bad credential",
                        codec::rc_name(rc)
                    ),
                );
                Login::BadCredential
            }
            Err(BindError::Directory(e)) => {
                ldap.note().warn(
                    "directory-error",
                    format_args!("bind/search failed (not a credential rejection): {e}"),
                );
                Login::Outage(e)
            }
            Err(BindError::Need { operation, error }) => {
                ldap.note()
                    .warn("host-step-failed", format_args!("{operation}: {error:?}"));
                Login::Need(error)
            }
        }
    }
}

/// An attribute description's TYPE: what precedes its first `;option` (RFC 4512 §2.5).
pub(crate) fn attribute_type(description: &str) -> &str {
    description.split(';').next().unwrap_or(description)
}

/// The `range=<low>-<high>` option of an attribute description, when it is a PARTIAL range (its
/// high bound is not `*`): the directory returned only some of the attribute's values.
fn partial_range(description: &str) -> Option<&str> {
    description.split(';').skip(1).find(|option| {
        option.len() > 6
            && option.as_bytes()[..6].eq_ignore_ascii_case(b"range=")
            && option.rsplit_once('-').is_some_and(|(_, high)| high != "*")
    })
}

/// Is a (non-49) user-bind result code a SERVER or SESSION condition, one
/// that fails the bind for every user alike (an outage), rather than a refusal of this one bind?
/// An explicit list (RFC 4511 §4.1.9 names); every code not on it (48 inappropriateAuthentication,
/// 50 insufficientAccessRights, 53 unwillingToPerform, 32 noSuchObject, 19 constraintViolation,
/// 34 invalidDNSyntax, a code RFC 4511 does not name, ...) refuses the credential.
pub(crate) const fn is_outage(rc: u32) -> bool {
    matches!(
        rc,
        1 // operationsError
            | 2 // protocolError
            | 3 // timeLimitExceeded
            | 7 // authMethodNotSupported
            | 8 // strongerAuthRequired
            | 10 // referral
            | 11 // adminLimitExceeded
            | 12 // unavailableCriticalExtension
            | 13 // confidentialityRequired
            | 14 // saslBindInProgress
            | 51 // busy
            | 52 // unavailable
            | 54 // loopDetect
            | 71 // affectsMultipleDSAs
            | 80 // other
    )
}

/// `<ctx>: <text>` for a failed operation; a directory-refused search is its result code and name.
fn at(operation: &'static str) -> impl FnOnce(Io) -> BindError {
    move |e| cold::operation_error(e, operation, &operation)
}

pub(crate) fn group_read_entries(read: Result<Found, Io>) -> Result<Found, BindError> {
    let entries = read.map_err(at("group read"))?;
    if entries.len() > 1 {
        return Err(cold::multiple_entries());
    }
    Ok(entries)
}

/// `s` folded to lower case exactly as `str::to_lowercase` folds it, as a role of its own (the tests' form of
/// [`Identity::push_folded`]).
#[cfg(test)]
pub(crate) fn folded(s: &str) -> String {
    let mut identity = Identity {
        subject: String::new(),
        roles: Vec::new(),
    };
    identity.push_folded(s);
    identity.roles.pop().unwrap_or_default()
}

impl LoginPlan {
    /// The plan's own text: the bind DN (direct bind) or the rendered search filter (search-then-bind).
    pub(crate) fn text_mut(&mut self) -> &mut String {
        match self {
            Self::Direct(text) | Self::Search(text) => text,
        }
    }
}

/// The longest text id (`entryUUID`, `nsUniqueId`) read: both are 35 or 36 characters.
const MAX_ID_LEN: usize = 64;

/// The order the 16 bytes of an `objectGUID` are named in its GUID string: the first three fields are
/// little-endian on the wire (the Windows `GUID` layout), the last two are bytes in order.
const GUID_ORDER: [usize; 16] = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15];

/// The values of `attribute` on `entry`, across its descriptions (matched by type, case-insensitively, options
/// ignored), in the order of their names.
fn values_of<'a>(entry: &'a DirEntry, attribute: &'a str) -> impl Iterator<Item = &'a String> + 'a {
    entry
        .attrs
        .iter()
        .filter(move |(description, _)| attribute_type(description).eq_ignore_ascii_case(attribute))
        .flat_map(|(_, values)| values)
}

/// Whether the codec dropped any non-UTF-8 value for `attribute` on `entry`, across its descriptions
/// (matched by type, case-insensitively, options ignored).
fn has_dropped(entry: &DirEntry, attribute: &str) -> bool {
    entry.dropped.iter().any(|(description, &n)| {
        n > 0 && attribute_type(description).eq_ignore_ascii_case(attribute)
    })
}

/// The user's IMMUTABLE id as the subject names it, appended to `out`: `<tag>:<id>`. The attribute is the first
/// of `ids` ([`subject_ids`], in preference order) that is ON the entry, its descriptions matched by type,
/// case-insensitively, options ignored. Presence is the description, not a kept value: an attribute whose values
/// the codec dropped (a value that is not UTF-8; [`codec`] keeps the description) is present and unusable. The
/// tag is its name lowercased (`entryuuid`, `objectguid`, `nsuniqueid`), so ids of two attributes never collide
/// and `auto` names the subject an explicit setting would. A text id (`entryUUID`, `nsUniqueId`) is trimmed and lowercased, and must be hex digits and dashes; an
/// `objectGUID` (the codec's lowercase hex of its 16 raw bytes, [`is_binary_attribute`]) is named in the
/// standard GUID string form, lowercased, as `Get-ADUser` prints it: `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
/// The chosen attribute is never passed over for the next: a malformed, empty or multi-valued one refuses.
/// Why there is none, otherwise: the login is then refused, never keyed on the DN.
fn immutable_id_into(out: &mut String, entry: &DirEntry, ids: &[&str]) -> Result<(), &'static str> {
    let Some(attribute) = ids.iter().copied().find(|id| {
        entry
            .attrs
            .keys()
            .any(|description| attribute_type(description).eq_ignore_ascii_case(id))
    }) else {
        return Err("absent from the user's entry (or hidden from the reader by an ACL)");
    };
    let mut values = values_of(entry, attribute);
    let Some(value) = values.next() else {
        return Err(
            "has no readable value on the user's entry (a value that is not UTF-8 is dropped)",
        );
    };
    if values.next().is_some() || has_dropped(entry, attribute) {
        return Err("has more than one value on the user's entry");
    }
    let value = value.trim();
    if value.is_empty() {
        return Err("is empty on the user's entry");
    }
    let tag = |out: &mut String| {
        attribute
            .bytes()
            .for_each(|b| out.push(char::from(b.to_ascii_lowercase())));
        out.push(':');
    };
    if is_binary_attribute(attribute) {
        let hex = value.as_bytes();
        if hex.len() != 32 || !hex.iter().all(u8::is_ascii_hexdigit) {
            return Err("is not a 16-byte objectGUID on the user's entry");
        }
        tag(out);
        for (i, &byte) in GUID_ORDER.iter().enumerate() {
            if matches!(i, 4 | 6 | 8 | 10) {
                out.push('-');
            }
            for &digit in &hex[2 * byte..2 * byte + 2] {
                out.push(char::from(digit.to_ascii_lowercase()));
            }
        }
        return Ok(());
    }
    if value.len() > MAX_ID_LEN || !value.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
        return Err("is not an id of hex digits and dashes on the user's entry");
    }
    tag(out);
    value
        .bytes()
        .for_each(|b| out.push(char::from(b.to_ascii_lowercase())));
    Ok(())
}

impl LdapModule {
    /// The login under its `plan`: secure the connection, BIND (as the service account first in
    /// search-then-bind), read the user's groups, conclude, and build an [`Identity`]. Generic over
    /// [`LdapBackend`] so the reject paths are unit-testable: a non-zero user-bind result code, an empty or
    /// AMBIGUOUS (>1 match) search, and an over-long group list are all refused or capped here.
    pub(crate) async fn identify<B: LdapBackend>(
        &self,
        ldap: &mut B,
        plan: &LoginPlan,
        password: &SecureVec,
        service: &SecureVec,
    ) -> Result<Identity, BindError> {
        ldap.connect().await.map_err(|e| {
            cold::operation_error(
                e,
                "connect",
                &format_args!("connect {}", shown_url(&self.cfg.url)),
            )
        })?;

        let found_user: Found;
        // The search did not single out a user: the login is refused, after the same user bind a wrong
        // password costs (ENUMERATION: same answer, same directory work).
        let mut absent = false;
        // The subject: the instance's prefix, then the user's immutable id once it is read (in the user search,
        // or direct bind's read of the bound entry). Until then, why there is none.
        let attribute = self.cfg.subject_attribute.as_str();
        let ids = self.subject_ids;
        // The identity the login answers is built in place: the subject in its own field, the roles in theirs.
        // Search-then-bind appends the post-bind id beside the searched one to compare them.
        let ids_held = 1 + usize::from(matches!(plan, LoginPlan::Search(_)));
        let mut identity = Identity {
            subject: String::with_capacity(self.subject_prefix.len() + 48 * ids_held),
            roles: Vec::new(),
        };
        identity.subject.push_str(&self.subject_prefix);
        let mut id: Result<(), &'static str> =
            Err("absent: the read of the user's entry answered no entry");
        let service_dn = self.cfg.bind_service_dn.as_deref().unwrap_or("");
        let user_dn: &str = match plan {
            LoginPlan::Direct(dn) => dn,
            LoginPlan::Search(filter) => {
                // A pooled connection left bound as this service account skips the bind (IF §6.1 (b)).
                if !ldap.bound_as_service() {
                    let rc = ldap
                        .simple_bind(service_dn, service)
                        .await
                        .map_err(at("service bind"))?;
                    if rc != 0 {
                        return Err(cold::bind_rejected("service bind", rc));
                    }
                    ldap.serving();
                }
                // The search that resolves the user also reads its immutable id: no operation of its own, so
                // an unknown user still costs exactly what a wrong password does.
                found_user = ldap
                    .search(&self.cfg.base_dn, SearchScope::Subtree, filter, ids)
                    .await
                    .map_err(at("user search"))?;
                let entries = &*found_user;

                match entries {
                    [entry] if !entry.dn.trim().is_empty() => {
                        id = immutable_id_into(&mut identity.subject, entry, ids);
                        &entry.dn
                    }
                    _ => {
                        if entries.len() > 1 {
                            ldap.note().info(
                                "ambiguous",
                                format_args!(
                                    "login refused: user_search_filter matched at least {} entries (ambiguous)",
                                    entries.len()
                                ),
                            );
                        } else if entries.is_empty() {
                            ldap.note().info(
                                "no-match",
                                format_args!("login refused: no search match for the username"),
                            );
                        } else {
                            ldap.note().info(
                                "empty-dn",
                                format_args!(
                                    "login refused: the search matched an entry with an empty DN"
                                ),
                            );
                        }
                        absent = true;
                        &self.absent_dn
                    }
                }
            }
        };

        let rc = ldap
            .simple_bind(user_dn, password)
            .await
            .map_err(at("bind"))?;
        if absent {
            // Whatever the directory said to the equivalent bind, no user was found: refused, unless the
            // directory could not answer, which a real user bind would have reported the same way.
            if rc != 0 && is_outage(rc) {
                return Err(cold::bind_rejected("user bind", rc));
            }
            return Err(BindError::InvalidCredentials);
        }
        if rc == LDAP_INVALID_CREDENTIALS {
            ldap.note().info(
                "invalid-credentials",
                format_args!(
                    "login refused: the directory rejected the credential (rc={rc} {})",
                    codec::rc_name(rc)
                ),
            );
            return Err(BindError::InvalidCredentials);
        }
        if rc != 0 && is_outage(rc) {
            return Err(cold::bind_rejected("user bind", rc));
        }
        if rc != 0 {
            return Err(BindError::Rejected { rc });
        }

        // Always ask for the immutable id(s) beside the groups on the post-bind base read:
        // direct bind resolves the subject here, and search-then-bind verifies continuity against
        // the pre-bind id so a reassigned DN cannot authenticate as the previous account.
        let direct = matches!(plan, LoginPlan::Direct(_));
        let mut asked = [self.cfg.group_attr.as_str(); 1 + SUBJECT_ID_COUNT];
        asked[1..=ids.len()].copy_from_slice(ids);
        let mut refused = None;
        let entries = match ldap
            .search(
                user_dn,
                SearchScope::Base,
                "(objectClass=*)",
                &asked[..=ids.len()],
            )
            .await
        {
            Err(Io::Refused(rc)) if rc == LDAP_NO_SUCH_OBJECT || rc == LDAP_INSUFFICIENT_ACCESS => {
                refused = Some(rc);
                Found::new()
            }
            read => group_read_entries(read)?,
        };

        // The login is over: hand the connection back as the service account (search-then-bind) or
        // unbind it (direct bind). A failure here is ignored: the directory has answered all the login needs.
        let service_for_pool =
            matches!(plan, LoginPlan::Search(_)).then_some((service_dn, service));
        let _ = ldap.conclude(service_for_pool).await;

        if let Some(rc) = refused {
            ldap.note().warn(
                "group-read-refused",
                format_args!(
                    "rc={rc} ({}) group_attr={}: the group read was refused for the bound user (an \
                     ACL may hide the entry); the subject cannot be confirmed, so the login is refused",
                    codec::rc_name(rc),
                    self.cfg.group_attr
                ),
            );
        }

        if entries.is_empty() && refused.is_none() {
            ldap.note().warn(
                "no-entry",
                format_args!(
                    "group_attr={}: the group read returned no entry for the bound user (an ACL \
                     may hide it); the subject cannot be confirmed, so the login is refused",
                    self.cfg.group_attr
                ),
            );
        }
        if let Some(entry) = entries.first() {
            if direct {
                id = immutable_id_into(&mut identity.subject, entry, ids);
            } else if id.is_ok() {
                let prefix_len = self.subject_prefix.len();
                let pre_len = identity.subject.len();
                match immutable_id_into(&mut identity.subject, entry, ids) {
                    Ok(()) => {
                        let matched =
                            identity.subject[prefix_len..pre_len] == identity.subject[pre_len..];
                        identity.subject.truncate(pre_len);
                        if !matched {
                            id = Err(
                                "immutable id differed between the user search and the user bind (the DN may have been reassigned or the visible attributes changed)",
                            );
                        }
                    }
                    Err(why) => {
                        identity.subject.truncate(pre_len);
                        id = Err(why);
                    }
                }
            }

            // The group attribute's descriptions (the directory may split it by `;range=`), in the order of
            // their names (the order the entry keeps them in): the roles of one entry come out the same
            // however the directory ordered its reply. Their values are read in place, never gathered.
            let want = attribute_type(&self.cfg.group_attr);
            let attributes = || {
                entry.attrs.iter().filter(|(description, _)| {
                    attribute_type(description).eq_ignore_ascii_case(want)
                })
            };
            // One line per login, naming the first partial range and how many there were: a
            // reply may split the attribute into as many descriptions as its budget holds.
            let (mut found, mut count, mut partial) = (false, 0_usize, 0_usize);
            let mut first_partial = None;
            for (description, values) in attributes() {
                found = true;
                count += values.len();
                if let Some(range) = partial_range(description) {
                    partial += 1;
                    first_partial
                        .get_or_insert_with(|| (description.as_str(), &range["range=".len()..]));
                }
            }
            if !found {
                ldap.note().warn(
                    "no-group-attribute",
                    format_args!(
                        "group_attr={}: absent from the bound user's entry; the login carries no roles",
                        self.cfg.group_attr
                    ),
                );
            }
            if count > MAX_GROUP_VALUES {
                ldap.note().warn(
                    "groups-capped",
                    format_args!(
                        "group_attr={}: at least {count} values, over the cap {MAX_GROUP_VALUES}; \
                         truncating group values",
                        self.cfg.group_attr
                    ),
                );
            }
            if let Some((partial_attr, range)) = first_partial {
                ldap.note().warn(
                    "range-truncated",
                    format_args!(
                        "attribute {} range={} ({partial} partial): truncated by the \
                         directory's MaxValRange; only the returned values are mapped to roles",
                        codec::shown(partial_attr),
                        codec::shown(range)
                    ),
                );
            }
            // Each group value becomes its role string (its own allocation) once; a login already
            // refused for its subject maps none.
            if id.is_ok() {
                identity.roles.reserve(count.min(MAX_GROUP_VALUES));
                identity.map_roles(
                    attributes()
                        .flat_map(|(_, values)| values)
                        .map(String::as_str)
                        .take(MAX_GROUP_VALUES),
                    self.cfg.role_from,
                    ldap.note(),
                );
            }
        } else if !direct && id.is_ok() {
            id = Err(
                "absent: the post-bind read of the user's entry answered no entry (an ACL may hide it)",
            );
        }

        // No immutable id, no identity: the DN is never the subject (a rename changes it, and a deleted user's
        // DN can be reused by someone else). Refused as a bad credential, after the same directory work.
        if let Err(why) = id {
            ldap.note().warn(
                "no-subject",
                format_args!(
                    "subject_attribute={attribute}: {why}; the login is refused (the DN is never the \
                     subject; set subject_attribute to the directory's immutable id: entryUUID, \
                     objectGUID for Active Directory, or nsUniqueId)"
                ),
            );
            return Err(BindError::InvalidCredentials);
        }
        Ok(identity)
    }
}
