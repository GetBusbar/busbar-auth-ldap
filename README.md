<!-- SPDX-License-Identifier: Apache-2.0 -->
# busbar-auth-ldap

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-auth-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

The first-party `kind: auth` plugin for [Busbar](https://getbusbar.com) that authenticates a username and
password against an AD/LDAP directory: a real LDAP/LDAPS **BIND** is the credential check, the user's groups
are read off the bound entry, and each group DN becomes a role that `auth.role_bindings` maps to policy.
Canonical name `busbar-auth-ldap`, config alias `ldap`. It is **not** linked into the default Busbar 1.6.0
binary: it ships as a signed plugin tarball that you install into `plugins.dir`.

| kind | alias | crates | busbar | license |
|---|---|---|---|---|
| `auth` | `ldap` | `busbar-auth-ldap` (logic), `busbar-auth-ldap-plugin` (cdylib) | 1.6.0 (SDK `=1.6.0-rc.2`, git tag in `.busbar-ref`) | Apache-2.0 |

The plugin implements the auth kind's credential-login capability only. Busbar serves it as the hosted
sign-in form at `/auth/token`. LDAP is a direct credential flow (no redirect, no token exchange): the plugin
speaks the directory's wire protocol itself, as a sans-IO codec over a byte stream the host connector owns.
**The plugin opens no socket and does no TLS.**

## Installation & enabling (Busbar 1.6.0)

Drop the signed `busbar-auth-ldap-1.6.0-<arch>-<os>.tar.gz` into the plugin directory and enable plugin
loading:

```yaml
plugins:
  enabled: true
  dir: plugins
```

First-party release tarballs are published as `busbar` and sealed: each carries the release manifest and a
keys document that Busbar's embedded public roots verify, so they load with no trust configuration. To confirm
the plugin is found, verified and its settings are valid:

```sh
busbar --list-plugins
busbar --validate
```

See [docs/plugins.md](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) for plugin loading and
[docs/verify.md](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md) for verifying release artifacts.

## Configuration

Configure an entry under `identity-providers:` with `module: ldap` and its `settings`. Add a `browser_login`
block (`{}` is enough) to serve a hosted username and password form at `/auth/token`: Busbar forwards only
those two fields to the plugin's `login` step. It needs top-level `public_url` (absolute `https`, or `http` on
a loopback host) and `auth.signing_key`; see `browser_login` in
[docs/configuration.md](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md). The host or the
client can also call the `login` step directly with a username and password. The issued key authenticates
through `keys` in `auth.chain`, which needs `auth.signing_key` (BUSBAR-3115) and an application `store:`
(issued keys are kept there), plus an admin credential that can mint a key: the `admin-tokens` operator
provider (its plugin installed beside this one) with `settings: { sha256: ... }` named in `auth.admin_auth`, or
a provider with `max_admin_scope: full`. Without any of these, `--validate` and boot refuse the config. A
bound `group` must exist under `groups:`. The example uses the ephemeral in-RAM `memory` store; name a durable
store plugin in production:

```yaml
public_url: "https://busbar.corp.example"   # required by browser_login

store: { module: memory }                   # required by `keys` in auth.chain

identity-providers:
  admin-tokens: { module: admin-tokens, settings: { sha256: "${ADMIN_TOKEN_SHA256}" } }   # mints keys
  corp-ldap:                 # the NAME is the instance; `module:` is the plugin behind it
    module: ldap
    private_reach: ["tcp://ad.corp.example:636"]   # a directory on a private address: its exact host:port
    browser_login: {}
    settings:
      url: "ldaps://ad.corp.example:636"
      bind_dn_template: "cn={username},cn=users,dc=corp,dc=example"
      base_dn: "dc=corp,dc=example"
      user_search_filter: "(userPrincipalName={username}@corp.example)"
      bind_service_dn: "cn=busbar-svc,cn=users,dc=corp,dc=example"
      bind_service_password: { env: LDAP_BIND_PASSWORD }   # a secret reference, never a literal
      subject_attribute: objectGUID                        # Active Directory: see "The subject"
      role_from: cn

auth:
  chain: [keys]
  admin_auth: [admin-tokens]
  signing_key: { env: BUSBAR_SIGNING_KEY }  # a secret reference; `busbar --generate-signing-key` makes one
  role_bindings:
    corp-ldap:               # keyed by the provider name
      engineers: { group: engineering }

groups:
  engineering: {}            # every bound group must be defined here
```

A directory on a private, loopback or cluster address (the usual case) is reached only through the
instance's `private_reach`, which lists each server's exact `tcp://host:port` (core's key beside `module`,
never in `settings`); without it the connection is refused with BUSBAR-5051.

### Settings

`settings` is parsed with `deny_unknown_fields`: an unknown key is refused.

| Setting | Type | Required | Default | Notes |
|---|---|---|---|---|
| `url` | string | yes | — | `ldaps://host:636` (implicit TLS), or `ldap://host:389` for plaintext/STARTTLS. Must not be empty and must name a host. |
| `bind_dn_template` | string | yes | — | Turns a username into the bind DN. Must contain `{username}`; validated at boot. In direct-bind mode (no `user_search_filter`) it must be a DN (contain `=`). |
| `base_dn` | string | yes | — | Search base for the search-then-bind user lookup. May be empty for a directory that serves a search from base `""` (the AD Global Catalog, OpenLDAP with `olcDefaultSearchBase`). Also part of the subject's directory identity (see [The subject](#the-subject)). The group read is a base read of the bound user's own entry. |
| `group_attr` | string | no | `memberOf` | The attribute on the user entry listing group memberships; each value is a group DN. Must not be empty. Name it as the directory returns it (`memberOf`, not its OID): the reply is matched by name, case-insensitively, options ignored. |
| `role_from` | `cn` \| `dn` | no | `cn` | How a group DN becomes a role string: `cn` inspects the leaf (first) RDN containing an `=` attribute-value pair and takes its `CN=` value in the directory's own case (if that leaf RDN has no `CN=`, has an empty one, or has `\XX` escapes that do not decode as UTF-8, the full trimmed DN is used); `dn` uses the full DN, trimmed and lowercased. `role_bindings` keys must match that spelling exactly. |
| `subject_attribute` | string | no | `auto` | Which operational attribute holds the user's immutable id. `auto`, `entryUUID`, `objectGUID` or `nsUniqueId`; any other value is refused at boot. See [The subject](#the-subject). |
| `user_search_filter` | string | no | — | Enables search-then-bind. Must contain `{username}` in an assertion value and parse as a parenthesised RFC 4515 filter nested at most 32 levels deep (checked at boot), e.g. `(uid={username})`. |
| `bind_service_dn` | string | with `user_search_filter` | — | Service-account DN used for the search-then-bind lookup. Must not be empty. |
| `bind_service_password` | secret reference | with `user_search_filter` | — | Service-account password, e.g. `{ env: LDAP_BIND_PASSWORD }`. Resolved per search-then-bind login and wiped when the login ends; see [Security](#security). |
| `start_tls` | bool | no | `false` | Use STARTTLS over an `ldap://` connection instead of implicit LDAPS. |
| `ca_cert_pem` | — | — | — | **Retired.** A value is refused (BUSBAR-3415): list the directory's CA in Busbar's trust store (`outbound.tls.destinations: [{match: <directory host>, trust_anchors: [...]}]`), which verifies LDAPS and STARTTLS connections unless the instance explicitly accepts `unverified_tls`. |
| `allow_insecure_transport` | — | — | — | **Legacy (pre-1.6).** Dropped when the plugin opens (BUSBAR-3417): Busbar decides transport security for every plugin. |
| `timeout_secs` | integer | — | — | **Legacy (pre-1.6).** Moved when the plugin opens to the instance's `limits.timeout_ms`: a deadline is core's. Must be at least 1 and at most 120 when present. |

There is no `client_secret`: a credential method is not a confidential OAuth client, so the settings have no
such field and `deny_unknown_fields` rejects one. The JSON Schema the plugin hands core is
[`auth-ldap/settings.schema.json`](auth-ldap/settings.schema.json).

At `validate` and at boot, settings that fail to deserialize report the first error with a `settings:` or
`settings.<key>:` prefix. For parsed settings, semantic checks report one instance-relative `settings.<key>:` line per problem.
Busbar prints those lines under the instance, for example
`identity-providers.corp-ldap.settings.timeout_secs: must be at least 1`. Diagnostics omit supplied values.

### Transport security

Transport security is core's. `check` states the one endpoint the settings name: `ldaps://` is
`TLS_REQUIRED`, `ldap://` with `start_tls: true` is `TLS_INBAND`, and plain `ldap://` is `TLS_NONE`, which
core refuses unless the operator accepts it on the instance (the plugin has no loopback rule and no override
of its own). A plain `ldap://` directory, on any host, loopback included, is refused at boot (BUSBAR-3160,
the message names the line to add) until the instance block carries the acceptance, which is for a test or
lab directory only:

```yaml
identity-providers:
  corp-ldap:
    module: ldap
    insecure_transport: { accept: plaintext, reason: "lab directory, no TLS" }
    private_reach: ["tcp://ldap.lab.example:389"]
    settings:
      url: "ldap://ldap.lab.example:389"
      bind_dn_template: "uid={username},ou=people,dc=lab,dc=example"
      base_dn: "dc=lab,dc=example"
```

Busbar logs and audits that acceptance at every boot (BUSBAR-3162). It is an instance key, not a plugin
setting: a `settings.insecure_transport` (or the legacy `settings.allow_insecure_transport`) does not admit a
plaintext directory.

## Behavior

### The login flow

1. A client submits a username and password to the host (directly or through the hosted sign-in form at
   `/auth/token` when `browser_login` is configured). The plugin declares `FB_LOGIN_CREDENTIAL`, the
   credential-form shape of login; core owns the host side.
2. Core calls `login` (`LOGIN_CREDENTIAL`, step 3) with `L_USERNAME` and `L_PASSWORD`; the password is held in
   a block that is zeroed on drop and wiped when the login ends.
3. The plugin OPENs a connection to the directory (egress class `operator-infrastructure`), secured by the
   host for `ldaps://` or after the StartTLS extended operation for `start_tls`, and BINDs with the user's DN
   and password over it. That bind *is* the credential check. A step the host answers later parks the chain
   and resumes it where it stopped; nothing is sent twice.
4. On a successful bind it reads the user's group memberships (`group_attr`, `memberOf` by default) and
   answers the identity: subject `ldap-v2:<directory>:<tag>:<immutable id>` (never the DN, see
   [The subject](#the-subject)) and one group per mapped role. A user with no immutable id is refused. A
   wrong credential is REFUSED `BAD_CREDENTIAL`; a directory that cannot answer (connect, TLS, timeout) is
   FAILED, which core renders as an outage and may retry. Every deadline is core's (`limits.timeout_ms`); the
   plugin has no timer.

Because LDAP is a login method rather than a bearer verifier on the request auth chain, the plugin declares
the login capability alone (`CAP_LOGIN`): the host never calls `verify`, which answers REFUSED.

### Directory shapes

- **Direct bind** — `bind_dn_template` turns the username into a DN
  (`uid={username},ou=people,dc=corp,dc=example`) and the plugin binds as that DN, then reads the groups off
  that same entry. The template must expand to a DN: one with no `=` (an AD UPN such as
  `{username}@corp.example`) is refused at boot.
- **Search-then-bind** — set `bind_service_dn`, `bind_service_password` and `user_search_filter` (e.g.
  `(sAMAccountName={username})`, or `(userPrincipalName={username}@corp.example)` for AD UPN logins, where
  users type the bare name) and the plugin binds as `bind_service_dn` (skipped when the pooled connection is
  already bound as the service account), locates the user entry, then re-binds as the DN it found. This is
  the mode for Active Directory. After a successful user bind and entry read, the connection is re-bound as
  the service account so it returns to the pool in a known state; if that re-bind fails the connection is
  unbound and not reused. A refused user bind returns before any service re-bind.

A crafted username cannot inject DN components or filter syntax: on the DN template path a username carrying
a DN special character (`,` `=` `+` `<` `>` `;` `\` `"`, or a control character), a leading or trailing
space, or a leading `#` is rejected before connecting, and on the search filter path the username is
RFC 4515-escaped.

A search-then-bind login answers an unknown username exactly as a wrong password: the same `BAD_CREDENTIAL`
refusal after the same directory work (service bind when needed, user search, one user bind). When the
search finds no single entry, the plugin binds `cn=busbar-ldap-no-such-user,<base_dn>` (just
`cn=busbar-ldap-no-such-user` when `base_dn` is empty or whitespace) with the submitted password and ignores any non-outage result, so neither the answer, the number of binds nor the connection's
reuse tells which usernames exist. An outage code on that bind (the codes listed under
[Outages and result codes](#outages-and-result-codes)) is reported as an outage, exactly as a real user
bind's would be. A direct-bind login is one bind either way.

### The subject

A login's subject is `ldap-v2:<directory>:<tag>:<id>`. `<directory>` is the base64url (no padding) of
`<host>/<base_dn>`: the URL's host, lowercased, and `base_dn`, trimmed, lowercased and with runs of spaces
collapsed. The port and the transport are not part of it, so moving from `ldap://` with `start_tls` to
`ldaps://` re-keys no one; pointing the instance at another host name or base does, and every user then signs
in as a new subject. `<id>` is the user's immutable id and `<tag>` names the attribute it came from (its name
lowercased), so ids of two attributes can never collide and `auto` names exactly the subject an explicit
setting would:

| Attribute | `<tag>` | Directory | Canonical `<id>` |
|---|---|---|---|
| `entryUUID` | `entryuuid` | OpenLDAP, 389-ds with its entryUUID plugin, most RFC 4530 servers | the UUID string, lowercased: `0b5c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3` |
| `objectGUID` | `objectguid` | Active Directory, AD LDS | the GUID string as `Get-ADUser` prints it, lowercased: the first three fields little-endian, so raw bytes `00112233445566778899aabbccddeeff` are `33221100-5544-7766-8899-aabbccddeeff` |
| `nsUniqueId` | `nsuniqueid` | 389-ds, Red Hat Directory Server | the value lowercased: `66446001-1dd211b2-80000000-00000001` |

`subject_attribute` defaults to `auto`: the plugin asks for all three attributes in one operation and keys the
subject on the first that is on the user's entry, in the table's order. An attribute is on the entry when the
directory returned it, even if none of its values could be read (a value that is not UTF-8 is dropped): such
an attribute is chosen and refuses, and the next one is not tried. An explicit `entryUUID`, `objectGUID` or
`nsUniqueId` asks for that attribute alone; pin one if a directory may gain a preferred attribute later
(389-ds enabling its entryUUID plugin would move `auto` from `nsuniqueid` to `entryuuid`, re-keying its
users).

**Active Directory: set `subject_attribute: objectGUID`.** `auto` prefers `entryUUID`, and Active Directory
does not assign one, but a schema-extended AD can define an `entryUUID` attribute that is an ordinary,
possibly user-writable attribute rather than a directory-assigned id. Under `auto`, a user who could write
their own `entryUUID` would choose their own subject. Pinning `objectGUID` keys every AD user on the id the
directory assigns.

**What the directory part names, by design.** `<directory>` is the host and `base_dn` only, without the port.
So two directories served from one host under the same `base_dn` (on two ports, for example) are one identity
space: if they hold copied ids (a replica, a restored backup), the same id on both is the same subject. Give
such directories distinct host names or bases if they must stay apart. Editing `base_dn` changes
`<directory>` and re-keys every user, except for its casing, its leading or trailing spaces and the length
of a run of spaces, which are folded. Adding or removing a space (`dc=corp, dc=example` for
`dc=corp,dc=example`, around a `,`, `+` or `=`) is not folded and re-keys every user. In direct bind `base_dn`
is used for nothing else, so such an edit changes no login's outcome, yet every user then signs in as a new
subject.

The DN is never the subject. A DN changes when a user is renamed or moved, which would hand the same person a
new identity, and a deleted user's DN can be given to a different person, who would then inherit the old
person's key bindings, budgets and roles. An operational id is assigned once by the directory and never
reused.

The id is read in directory operations the login already makes. In both modes, the read of the bound user's
own entry after the bind asks for it beside `group_attr`. In direct bind that read is where the id comes
from. In search-then-bind the user search also asks for it (with the service account's view of the entry),
and the post-bind read (with the user's view) must answer the same id: if it differs (the DN was reassigned
between search and bind) or cannot be confirmed, the login is refused. So the enumeration property above is
unchanged. The login is refused `BAD_CREDENTIAL`, with a `no-subject` warn line naming `subject_attribute`,
if no asked-for attribute is on the user's entry, or if the chosen one is empty, multi-valued, malformed (an
`objectGUID` that is not 16 bytes, or a text id that, once trimmed, is longer than 64 bytes or not made of
hex digits and dashes) or
has no readable value. The next attribute is never
tried instead, and the plugin never falls back to the DN.

**Active Directory.** `objectGUID` is binary: the plugin always reads it as its 16 raw bytes, never as text.
The user must be able to read it on their own entry (and, in search-then-bind, so must the service account),
which default AD permissions allow. **OpenLDAP** answers `entryUUID` when asked for it by name (an operational attribute is
never returned for `*`). **389-ds** answers `entryUUID` where its plugin is enabled and `nsUniqueId` on every
entry. A directory ignores the attributes it does not know (RFC 4511 §4.5.1.8), so `auto` costs nothing extra.

### Group-to-role mapping

- **Group DNs are normalized by the plugin, not the engine.** LDAP and AD groups are DNs
  (`CN=engineers,OU=Groups,DC=corp,DC=example`), which make hostile `role_bindings` keys: commas and `=` are
  awkward in YAML, LDAP compares case-insensitively while the map does not, and the OU path is
  deployment-specific. `role_from` picks the shape; `cn` is the default for that reason. `cn` keys a role on
  the group's CN alone, so two groups with the same CN in different OUs (`CN=admins,OU=Eng,...` and
  `CN=admins,OU=Sales,...`) map to ONE role: in a directory with same-named groups across OUs, use
  `role_from: dn`. A multi-valued leaf RDN (`CN=admins+UID=g1`) yields its CN value, and an RDN with no `=` is
  skipped. The CN parser decodes backslash escapes but leaves the RFC 4514 `#`-prefixed BER hexstring form as
  text. Roles are de-duplicated and ordered by matching attribute description, sorted by name, then by value
  order within each description, so how the directory ordered its attributes does not change the result.
- **Up to 4096 group values per user entry**, combined across matching attribute descriptions. The plugin
  logs when it truncates.
- **Group values are read as text.** A directory value that is not UTF-8 is dropped on its own (the
  attribute keeps its other values) with a `warn` naming the attribute and how many values went; a user entry
  that carries no group attribute at all logs in with no roles and a `warn`. The one exception is
  `objectGUID`: its values are always decoded as the lowercase hex of their raw bytes, even when `group_attr`
  names it.
- **Ranged retrieval is not paged.** Active Directory returns a multi-valued attribute past its `MaxValRange`
  (1500 by default) as a ranged description (`memberOf;range=0-1499`). The group attribute is matched on its
  type, ignoring options, so those values are mapped to roles, and the plugin logs a `warn` that the list is
  truncated: a user in more groups than the range gets fewer roles, never more. The rest of the range
  (`;range=1500-*`) is not requested.

### Outages and result codes

A directory outage answers its own verdict (`FAILED / F_UNAVAILABLE`, distinct from a bad credential), and
the plugin logs the operational detail (never the credential) at `warn`. A user-bind result code is an outage
only when it names a server or session condition that fails every user alike (1, 2, 3, 7, 8, 10, 11, 12, 13,
14, 51 busy, 52 unavailable, 54, 71, 80), or the transport failed. Result 49 (invalidCredentials) is a bad
credential, logged at `info`; every other non-zero code (48, 50, 53 unwillingToPerform, 32, 19, an unnamed
code, ...) is the same bad credential as a wrong password, logged once at `info` with the directory's real
result code and name (never the password, never the DN).

A post-bind read that answers no entry for the bound user, or answers result 32 (noSuchObject) or 50
(insufficientAccessRights) — an ACL hiding the user's own entry — logs a `warn` (`no-entry`, or
`group-read-refused` naming the code). In both modes the login is then refused `BAD_CREDENTIAL` with a
`no-subject` line: in direct bind that read is the only place the id comes from, and in search-then-bind it
is where the id the search found is confirmed. Grant users read access to their own entry's
`subject_attribute` and `group_attr`. Any other failed post-bind read is an outage, as is a successful
base-scope read that returns multiple entries.

### Limits

- One operation reads at most 1024 directory messages and 16 MiB in all, and decodes at most 4 MiB of DNs,
  names and values into memory. An inbound message past 16 MiB is refused from its header. Exceeding any limit
  is an outage.
- The BER reader supports one-octet tags and definite lengths with at most eight length octets in long form.
  A malformed reply is an outage (never a panic), and a nested BER length that overruns its parent fails at
  once instead of waiting for bytes that never come.
- The decoder retains up to 4097 values per attribute description, enough to detect truncation at the
  4096-value mapping limit.
- Unsupported optional reply controls are checked for BER structure and otherwise ignored. Search referrals
  are not chased.

### Diagnostics

The plugin returns an identity for a successful login and reports bad credentials and directory outages. It
also forwards host refusals, such as a connection denied by transport policy, which core renders as a
declined login. Login notes use the format `ldap <reason>: <text>`.

| reason | level | when |
|---|---|---|
| `missing-field`, `invalid-field`, `empty-password`, `bad-username` | info | the submission is refused before or without a bind |
| `no-match`, `ambiguous`, `empty-dn` | info | the search-then-bind user search found no single entry |
| `invalid-credentials`, `bind-refused` | info | the directory refused the user bind (49, or another non-outage code) |
| `bind-account-locked` | info | an AD bind answered result 49 with AD's account-lockout diagnostic (see below) |
| `connect-failed` | warn | the host could not open the directory connection |
| `directory-error` | warn | the directory exchange failed with an outage |
| `host-step-failed` | warn | a host step failed during secret resolution or directory I/O |
| `service-rebind-failed` | debug | the connection could not be restored to the service account for reuse |
| `no-subject` | warn | the user's entry did not answer `subject_attribute` (absent, empty, multi-valued or malformed), or in search-then-bind the post-bind id is missing or differs from the searched one: the login is refused |
| `no-entry`, `group-read-refused` | warn | the post-bind read of the user's entry answered no entry or was refused (32/50); followed by `no-subject`, and the login is refused |
| `no-group-attribute`, `range-truncated`, `groups-capped`, `over-cap`, `not-utf8-values`, `empty-group-role` | warn | the login stands with fewer (or no) roles |
| `close-failed` | debug | the host returned an error while releasing the directory connection |
| `reference-skipped` | debug | a search referral was ignored; referrals are not chased |

`range-truncated` and `empty-group-role` are logged at most once per login, counting the partial descriptions
(`partial`) and the omitted values (`omitted`). `groups-capped` reports a lower bound on the number of values
across the entry's matching attributes. `over-cap` counts values skipped past the per-attribute decoding
limit. One operation logs at most 64 `not-utf8-values` and `over-cap` lines; past that the values are still
dropped the same way, unlogged, and the login is unchanged.

Service-bind rejection diagnostics include the numeric LDAP result and its static name, never the password,
DN or server-supplied diagnostic text. A BindResponse additionally emits an info note with reason
`bind-account-locked`, the result code and `ad_data=775` only when all of these hold: the result is 49
(invalidCredentials); the diagnostic starts with AD's `80090308: LdapErr:` prefix; one of its comma-separated
fields is `comment: AcceptSecurityContext error`; and it has exactly one `data …` field, which is `data 775`
(matched case-insensitively). One trailing NUL, which AD appends, is accepted. The bind's raw diagnostic and
matched DN are never logged, and the user-facing response does not reveal account-lockout status. Any other
control character, invalid UTF-8, a missing prefix or comment, duplicate data fields and other data values
(`data 7750`, `data 52e`) do not produce this classification.

## Upgrading from earlier releases

See the [Busbar 1.6 migration guide](https://getbusbar.com/docs/migration-1-6/) for the engine-wide changes.
This plugin converts its own legacy settings when it opens, on every load path (boot, reload, admin install),
and hands the canonical settings, plus the core config its older settings held, back through `Open::settled`:

- a bare filter such as `uid={username}` becomes `(uid={username})` (the runtime requires RFC 4515);
- `timeout_secs` becomes the instance's `limits.timeout_ms`;
- `allow_insecure_transport`, true or false, is dropped (BUSBAR-3417) and maps to nothing;
- a literal `bind_service_password` stays in the answered settings and is named for lifting (`CORE_CFG`
  LIFT): core writes it to a private secret file and puts the reference in its place.

Unrecognized shapes are refused (`R_CONFIG`) with a line naming the field; empty or control-containing
passwords are reported with a `TODO` and require a directory credential update. Report lines never include
setting values or passwords, and conversion opens no directory connection.

**The subject changed.** Earlier releases answered `ldap:<dn>`; 1.6.0 answers
`ldap-v2:<directory>:<tag>:<immutable id>` keyed on `subject_attribute` (`auto` by default, which needs no new
setting on AD, OpenLDAP or 389-ds). Legacy `ldap:<dn>` subjects are not carried over: a self-serve mint looks
a key up by its exact subject, and an `ldap-v2` subject never equals an `ldap:` one, so a user's first 1.6
sign-in mints a new key, and a person who now holds a reused DN inherits nothing. The old key and its usage
stay in the Store under their old id (revoke it once its user has moved). Carrying a user's old key over is
an operator decision made with core's cold principal transition, which maps `ldap:<dn>` to `ldap-v2:...` on
evidence that the DN was that person's (a directory export of DN and `entryUUID`/`objectGUID` from before the
upgrade).

**A user who cannot read their own entry is refused in 1.6.0.** Previously such a login signed in with no
roles; in 1.6.0 the post-bind read of the user's entry is where the immutable id comes from (direct bind) or
is confirmed against the user search (search-then-bind), so in both modes the login is refused (see
[Outages and result codes](#outages-and-result-codes)).

**Stricter input checks.** The credential form rejects passwords containing Unicode control characters
(including NUL, tab, CR/LF and DEL) before capturing them or opening a directory connection. Before opening a
connection for search-then-bind, the plugin checks that the resolved service-account password is nonempty
UTF-8 without control characters; an unusable password reports a login outage. Invalid direct-bind usernames
and empty or control-containing search usernames are rejected before connecting. Ordinary Unicode passwords,
spaces and punctuation are unchanged, and search-mode usernames containing printable LDAP syntax continue to
be escaped and accepted.

## Security

- **Fail closed.** Malformed replies, overrun lengths, oversized messages and exceeded operation budgets are
  outages, never a partial identity. A user with no readable immutable id is refused; the DN is never used as
  a fallback subject.
- **No socket, no TLS in the plugin.** Every connection is the host's, judged against Busbar's transport
  policy and `private_reach` before a byte is sent. Plaintext `ldap://` is refused unless the instance
  explicitly accepts it, and that acceptance is logged and audited at every boot. CA trust lives in Busbar's
  trust store, not in plugin settings.
- **Credential handling.** The service-account password is a secret reference: the plugin declares the secret
  path `/bind_service_password`, core binds a handle there, and the plugin resolves it on each
  search-then-bind login. The resolved service password, the submitted user password, any legacy literal and
  the BIND message that carries a password are all held in zeroed-on-drop buffers. Settings `Debug` output
  redacts the password and cuts any userinfo from the URL; parse diagnostics never echo values.
- **No `unsafe`.** Both crates are `#![forbid(unsafe_code)]`.
- **Signed distribution.** Release tarballs are sealed: Busbar's embedded public roots verify the keys
  document in the release seal, which in turn covers each tarball's manifest; see
  [docs/verify.md](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md) and
  [docs/plugins.md](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md).

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Building from source

This repo is a two-crate Cargo workspace: `auth-ldap/` (the `busbar-auth-ldap` library: the LDAP BIND,
group-read and role-mapping logic and its `PLUGIN` header) and `auth-ldap-plugin/` (the
`busbar-auth-ldap-plugin` cdylib, which only exports that header as the `busbar_plugin` symbol behind the
`dropped-in` feature). A custom Busbar build can instead link the library crate and register
`busbar_auth_ldap::PLUGIN` as a compiled-in row.

LDAP work is done by the plugin's own sans-IO codec (`ber.rs`, `filter.rs`, `codec.rs`; the BIND, which
carries a password, is built into a zeroed-on-drop block), driven over the host's connection steps by
`conversation.rs`. The plugin carries no LDAP client, socket or TLS crate. Its only Busbar dependency is
`busbar-plugin-sdk` (`=1.6.0-rc.2`), taken from the Busbar git tag named in `.busbar-ref`; `Cargo.lock` records
the commit that tag resolved to, and `rust-toolchain.toml` pins the toolchain.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --release --locked -p busbar-auth-ldap-plugin --lib --features dropped-in
cargo test --release --workspace --locked
# conformance (data: testing/conformance/cases.toml), against the built image:
busbar-plugin-conformance --image target/release/libbusbar_auth_ldap_plugin.so --kind auth \
  --cases testing/conformance/cases.toml --out target/conformance/kind
```

### Pack and sign

A custom build of the cdylib is packed and signed like any other Busbar plugin, under your own publisher
name; see [docs/plugins.md](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#signing-and-packaging):

```sh
BUSBAR_SIGN_KEY='<64-hex signing seed>' busbar-plugin-pack pack \
    --lib target/release/libbusbar_auth_ldap_plugin.so \
    --name busbar-auth-ldap --alias ldap --kind auth \
    --version 1.6.0 --publisher 'your-publisher' \
    --out busbar-auth-ldap-1.6.0-x86_64-linux.tar.gz
```

A directly signed manifest verifies against that publisher's key in `plugins.trust.publishers`, whose entry
must also list the plugin's exact name (`busbar-auth-ldap`) under `plugins:`, not against Busbar's
embedded roots, which sign only the keys document of a release seal. First-party `busbar` tarballs are packed
unsigned and then sealed by the release pipeline (`busbar-plugin-pack release-manifest`, `envelope` and
`seal`); `pack --publisher busbar` alone does not produce a loadable first-party artifact. `--version` is the
crates' version (`version` in `auth-ldap/Cargo.toml`, which the plugin's header states as its version). For
local development without a signing key, `busbar-plugin-pack pack --allow-unsigned` produces a tarball Busbar
loads only under `plugins.trust.allow_untrusted: true`, and only with an unknown publisher name: an unsigned
artifact claiming `busbar` or a configured publisher is refused even then.

## Tests

`cargo test` runs the library crate's unit tests (`auth-ldap/src/tests/`) and the plugin crate's wire golden
test (`auth-ldap-plugin/tests/`). The library tests cover config parsing and `deny_unknown_fields`
(including `client_secret` being rejected), the settings schema, bind-DN templating and LDAP-injection
rejection, RFC 4515 filter escaping, BER and codec decoding, group-DN to role mapping, the bind logic over a
fake directory, the conversation over a scripted stream (BIND, search, StartTLS, the fail-closed outage cases
and the pooled connection's bind identity) and the legacy settings conversion. Image-level kind conformance
cases (auth, open, migrate, login) are data in
[`testing/conformance/cases.toml`](testing/conformance/cases.toml), run by `busbar-plugin-conformance`
against the built image. End-to-end OpenLDAP login flows through a booted Busbar (form flow, LDAPS with a
private CA) are tested in Busbar's own suite.

## Contributing & license

See [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Licensed under
[Apache-2.0](LICENSE); see also [NOTICE](NOTICE).
