<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-auth-ldap

The AD/LDAP auth plugin implements the auth ABI's credential-login capability. Busbar serves its credential login as the hosted sign-in form at /auth/token.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `auth` | `ldap` | `busbar-auth-ldap-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

<!-- SPDX-License-Identifier: Apache-2.0 -->

[![Coverage](https://codecov.io/gh/GetBusbar/busbar-auth-ldap/branch/dev/graph/badge.svg)](https://codecov.io/gh/GetBusbar/busbar-auth-ldap)

The first-party, signed `kind: auth` plugin for
[busbar](https://getbusbar.com) that authenticates a username and
password against an AD/LDAP directory: a real LDAP/LDAPS **BIND** as the
credential check, a group read off the bound user, and a group-DN → role
mapping that hands busbar a `Principal` it can bind to virtual keys and
roles.

It is a `cdylib` exporting the one `busbar_plugin` symbol of a busbar 1.6.0 plugin (`export!`, over the
auth kind's `Auth` trait and the `Open` trait of
[`busbar-plugin-sdk`](https://github.com/GetBusbar/busbar/src/branch/main/crates/busbar-plugin-sdk)),
loaded in-process by busbar, or linked into a busbar build as a compiled-in row through the same
header. It declares `login` alone, with the credential form (`FB_LOGIN_CREDENTIAL`), and states its
one endpoint through `check` (TRANSPORT-SECURITY-POLICY).

It takes the credential-form shape of login: no redirect and no token
exchange; LDAP is a direct credential flow where the
plugin speaks the directory's wire protocol itself, as a sans-IO codec
over a byte stream the host connector owns. The plugin opens no socket
and does no TLS.

## Config

Configure an entry under `identity-providers:` with `module: ldap` and its `settings`.
Add a `browser_login` block (`{}` is enough) to serve a hosted username and password form at `/auth/token`:
busbar forwards only those two fields to the plugin's `login` step. It needs top-level `public_url`
(absolute `https`, or `http` on a loopback host) and `auth.signing_key`; see `browser_login` in
[docs/configuration.md](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md). The host or the
client can also call the `login` step directly with a username and password. The issued key authenticates through
`keys` in `auth.chain`:

```yaml
identity-providers:
  corp-ldap:                 # the NAME is the instance; `module:` is the plugin behind it
    module: ldap
    private_reach: ["tcp://ad.corp.example:636"]   # a directory on a private address: its exact host:port
    settings:
      url: "ldaps://ad.corp.example:636"
      bind_dn_template: "cn={username},cn=users,dc=corp,dc=example"
      base_dn: "dc=corp,dc=example"
      user_search_filter: "(userPrincipalName={username}@corp.example)"
      bind_service_dn: "cn=busbar-svc,cn=users,dc=corp,dc=example"
      bind_service_password: { env: LDAP_BIND_PASSWORD }   # a secret reference, never a literal
      role_from: cn

auth:
  chain: [keys]
```

A directory on a private, loopback or cluster address (the usual case) is reached only through the instance's
`private_reach`, which lists each server's exact `tcp://host:port` (core's key beside `module`, never in
`settings`); without it the bind is refused with BUSBAR-5051.

Group-to-role mapping is keyed by that same provider name:

```yaml
auth:
  role_bindings:
    corp-ldap:
      engineers: { group: engineering }
```

| Setting | Required | Default | Notes |
|---|---|---|---|
| `url` | yes | — | `ldaps://host:636` (implicit TLS), or `ldap://host:389` for plaintext/STARTTLS. |
| `bind_dn_template` | yes | — | Turns a username into the bind DN. Must contain `{username}`; validated at boot. In direct-bind mode it must expand to a DN (contain `=`). |
| `base_dn` | yes | — | Search base for the search-then-bind user lookup. May be empty for a directory that serves a search from base `""` (the AD Global Catalog, OpenLDAP with `olcDefaultSearchBase`). (The group read is a base read of the bound user's own entry.) |
| `group_attr` | no | `memberOf` | The attribute on the user entry listing group memberships. Each value is a group DN. Must not be empty. Name it as the directory returns it (`memberOf`, not its OID): the reply is matched by name, case-insensitively, options ignored. |
| `role_from` | no | `cn` | How a group DN becomes a role string: `cn` takes the value of the first `CN=` RDN in the directory's own case (a value with no `CN=` RDN, an empty one, or one whose `\XX` escapes do not decode as UTF-8 is used whole, trimmed); `dn` uses the full DN, trimmed and lowercased. `role_bindings` keys must match that spelling exactly. |
| `subject_attribute` | no | `auto` | Which operational attribute holds the user's immutable id, the key of the login's subject (see [The subject](#the-subject)). `auto` reads `entryUUID`, `objectGUID` and `nsUniqueId` and keys on the first present; `entryUUID` (RFC 4530), `objectGUID` (Active Directory) or `nsUniqueId` (389-ds) pins one. A user whose entry answers none is refused. |
| `user_search_filter` | no | — | Enables search-then-bind. Must contain `{username}` in an assertion value and parse as a parenthesised RFC 4515 filter nested at most 32 levels deep (checked at boot). For example, use `(uid={username})`. |
| `bind_service_dn` | with `user_search_filter` | — | Service-account DN used for the search-then-bind lookup. |
| `bind_service_password` | with `user_search_filter` | — | Service-account password, a secret reference (`{ env: LDAP_BIND_PASSWORD }`). Resolved through the secret Need per search-then-bind login and wiped when the login ends; see [Limitations](#limitations). |
| `ca_cert_pem` | no | — | **Retired.** A value is refused (BUSBAR-3415): list the directory's CA in busbar's trust store (`advanced.tls.destinations`), which verifies every LDAPS and STARTTLS connection. |
| `start_tls` | no | `false` | Use STARTTLS over an `ldap://` connection instead of implicit LDAPS. |
| `allow_insecure_transport` | no | — | **1.5.5 only.** Dropped when the plugin opens (BUSBAR-3417): busbar decides transport security for every plugin. |
| `timeout_secs` | no | — | **1.5.5 only.** Moved when the plugin opens to the instance's `limits.timeout_ms`: a deadline is core's. Must be at least 1 and at most 120 when present. |

At `validate` and at boot, settings that fail to deserialize report the first
error with a `settings:` prefix. For parsed settings, semantic checks report one
instance-relative `settings.<key>:` line per problem. Busbar prints those lines
under the instance, for example `identity-providers.corp-ldap.settings.timeout_secs:
must be at least 1`. Diagnostics omit supplied values. The semantic checks refuse
an empty `url` or one without a host.

Transport security is core's. `check` states the one endpoint the settings name: `ldaps://` is TLS_REQUIRED,
`ldap://` with `start_tls: true` is TLS_INBAND, and plain `ldap://` is TLS_NONE, which core refuses unless the
operator accepts it on the instance (the plugin has no loopback rule and no override of its own). A plain
`ldap://` directory, on any host, loopback included, is refused at boot (BUSBAR-3160, the message names the
line to add) until the instance block carries the acceptance, which is for a test or lab directory only:

```yaml
identity-providers:
  corp-ldap:
    module: ldap
    insecure_transport: { accept: plaintext, reason: "lab directory, no TLS" }
    private_reach: ["tcp://ldap.lab.example:389"]
    settings:
      url: ldap://ldap.lab.example:389
```

Busbar logs and audits that acceptance at every boot (BUSBAR-3162). It is an instance key, not a plugin
setting: a `settings.insecure_transport` (or the 1.5.5 `settings.allow_insecure_transport`) does not admit a
plaintext directory.

A search-then-bind login answers an unknown username exactly as a wrong password: the same BAD_CREDENTIAL
refusal after the same directory work (service bind, user search, one user bind). When the search finds no
single entry, the plugin binds `cn=busbar-ldap-no-such-user,<base_dn>` with the submitted password and ignores
the result, so neither the answer, the number of binds nor the connection's reuse tells which usernames exist.
A direct-bind login is one bind either way.

### The subject

A login's subject is `ldap-v2:<directory>:<tag>:<id>`. `<directory>` is the base64url (no padding) of
`<host>/<base_dn>`: the URL's host, lowercased, and `base_dn`, trimmed, lowercased and with runs of spaces
collapsed. The port and the transport are not part of it, so moving from `ldap://` with `start_tls` to
`ldaps://` re-keys no one; pointing the instance at another host name or base does, and every user then
signs in as a new subject. `<id>` is the user's immutable id and `<tag>` names the attribute it came from (its
name lowercased), so ids of two attributes can never collide and `auto` names exactly the subject an explicit
setting would:

| Attribute | `<tag>` | Directory | Canonical `<id>` |
|---|---|---|---|
| `entryUUID` | `entryuuid` | OpenLDAP, 389-ds with its entryUUID plugin, most RFC 4530 servers | the UUID string, lowercased: `0b5c1d2e-3f40-4a5b-8c6d-7e8f90a1b2c3` |
| `objectGUID` | `objectguid` | Active Directory, AD LDS | the GUID string as `Get-ADUser` prints it, lowercased: the first three fields little-endian, so raw bytes `00112233445566778899aabbccddeeff` are `33221100-5544-7766-8899-aabbccddeeff` |
| `nsUniqueId` | `nsuniqueid` | 389-ds, Red Hat Directory Server | the value lowercased: `66446001-1dd211b2-80000000-00000001` |

`subject_attribute` defaults to `auto`: the plugin asks for all three attributes in one operation and keys
the subject on the first that is on the user's entry, in the table's order. An attribute is on the entry when
the directory returned it, even if none of its values could be read (a value that is not UTF-8 is dropped):
such an attribute is chosen and refuses, and the next one is not tried. A 1.5.5 instance of any of these
directories therefore signs in after the upgrade with no new setting. An explicit `entryUUID`, `objectGUID` or
`nsUniqueId` asks for that attribute alone; pin one if a directory may gain a preferred attribute later
(389-ds enabling its entryUUID plugin would move `auto` from `nsuniqueid` to `entryuuid`, re-keying its users).

**Active Directory: set `subject_attribute: objectGUID`.** `auto` prefers `entryUUID`, and Active Directory
does not assign one, but a schema-extended AD can define an `entryUUID` attribute that is an ordinary,
possibly user-writable attribute rather than a directory-assigned id. Under `auto`, a user who could write
their own `entryUUID` would choose their own subject. Pinning `objectGUID` keys every AD user on the id the
directory assigns.

**What the directory part names, by design.** `<directory>` is the host and `base_dn` only, without the port.
So two directories served from one host under the same `base_dn` (on two ports, for example) are one identity
space: if they hold copied ids (a replica, a restored backup), the same id on both is the same subject. Give
such directories distinct host names or bases if they must stay apart. Editing `base_dn` (other than its
casing and spacing, which are folded) changes `<directory>` and re-keys every user. In direct bind `base_dn`
is used for nothing else, so such an edit changes no login's outcome, yet every user then signs in as a new
subject.

The DN is never the subject. A DN changes when a user is renamed or moved, which would hand the same person a
new identity, and a deleted user's DN can be given to a different person, who would then inherit the old
person's key bindings, budgets and roles. An operational id is assigned once by the directory and never
reused.

The id is read in a directory operation the login already makes: in search-then-bind, the user search asks
for it (with the service account's view of the entry); in direct bind, the read of the bound user's own entry
after the bind asks for it beside `group_attr`. So the enumeration property above is unchanged: an unknown
user and a wrong password still cost the same operations. The login is refused BAD_CREDENTIAL, with a
`no-subject` warn line naming `subject_attribute`, if no asked-for attribute is on the user's entry, or if the
chosen one is empty, multi-valued, malformed (an `objectGUID` that is not 16 bytes, a text id that is not hex
digits and dashes) or has no readable value (every value was not UTF-8). The next attribute is never tried
instead, and the plugin never falls back to the DN.

**Active Directory.** `objectGUID` is binary: the plugin always reads it as its 16 raw bytes, never as text.
The service account (search-then-bind) or the user (direct bind) must be able to read it, which default AD
permissions allow. **OpenLDAP** answers `entryUUID` when asked for it by name (an operational attribute is
never returned for `*`). **389-ds** answers `entryUUID` where its plugin is enabled and `nsUniqueId` on every
entry. A directory ignores the attributes it does not know (RFC 4511 §4.5.1.8), so `auto` costs nothing extra.

Subjects from 1.5.5 (`ldap:<dn>`) are not carried over. The upgrade keeps a 1.5.5 self-serve key with that
subject and no provider; a self-serve mint looks a key up by its exact subject, and an `ldap-v2` subject never
equals an `ldap:` one, so no 1.6 login adopts it: a user's first 1.6 sign-in mints a new key, and a person who
now holds a reused DN inherits nothing. The old key and its usage stay in the Store under their old id (revoke
it once its user has moved). Carrying a user's old key over is an operator decision: core's cold principal
transition (`docs/operations/principal-transition.md` in busbar) maps `ldap:<dn>` to `ldap-v2:...` on evidence
that the DN was that person's (a directory export of DN and `entryUUID`/`objectGUID` from before the upgrade).

### Verdicts

The plugin returns an identity for a successful login and reports bad
credentials and directory outages. It also forwards host refusals, such
as a connection denied by transport policy, which core renders as a
declined login. Login notes use the format `ldap <reason>: <text>`.

| reason | level | when |
|---|---|---|
| `missing-field`, `invalid-field`, `empty-password`, `bad-username` | info | the submission is refused before or without a bind |
| `no-match`, `ambiguous`, `empty-dn` | info | the search-then-bind user search found no single entry |
| `invalid-credentials`, `bind-refused` | info | the directory refused the user bind (49, or another non-outage code) |
| `bind-account-locked` | info | an AD bind failure reports the exact `data 775` account-lockout marker |
| `connect-failed` | warn | the host could not open the directory connection |
| `directory-error` | warn | the directory exchange failed with an outage |
| `host-step-failed` | warn | a host step failed during secret resolution or directory I/O |
| `service-rebind-failed` | debug | the connection could not be restored to the service account for reuse |
| `no-subject` | warn | the user's entry did not answer `subject_attribute` (absent, empty, multi-valued or malformed): the login is refused |
| `no-entry`, `group-read-refused`, `no-group-attribute`, `range-truncated`, `groups-capped`, `over-cap`, `not-utf8-values`, `empty-group-role` | warn | the login stands with fewer (or no) roles |
| `close-failed` | debug | the host returned an error while releasing the directory connection |
| `reference-skipped` | debug | a search referral was ignored; referrals are not chased |

`range-truncated` and `empty-group-role` are logged at most once per login,
counting the partial descriptions (`partial`) and the omitted values
(`omitted`). `groups-capped` reports a lower bound on the number of values
across the entry's matching attributes. The decoder retains up to 4097 values
per attribute description, enough to detect truncation at the 4096-value
mapping limit. `over-cap` counts values skipped past the per-attribute
decoding limit. One operation logs at most 64
`not-utf8-values` and `over-cap` lines; past that the values are still
dropped the same way, unlogged, and the login is unchanged.

### Limitations

- **Configure the service-account password as a secret reference.** For
  `bind_service_password: { env: LDAP_BIND_PASSWORD }`, the plugin declares
  the secret path `/bind_service_password` and core supplies a handle at
  that path in the bound settings. The plugin resolves the handle through
  the secret Need on each search-then-bind login. For a legacy 1.5.5
  literal, `Open::settled` returns the literal in CONFIG with a
  `CORE_CFG(LIFT)` record naming the path. Core writes the literal to a
  private secret file and replaces it with a reference. For that load the
  instance can use the literal from a zeroed-on-drop buffer. The plugin
  also holds the resolved service password and submitted user password in
  zeroed-on-drop buffers. Core decides whether the requested connection
  can carry a BIND in clear (TRANSPORT-SECURITY-POLICY).
- **Fail-closed differences from 1.5.5 (owner-signed, 2026-09-28).** A
  malformed reply is an outage and a URL that names no host is refused at boot, instead of a
  panic; a nested BER length that overruns its parent fails at once
  instead of waiting for bytes that never come; an inbound message past
  16 MiB is refused from its header. The BER reader supports one-octet
  tags and definite lengths with at most eight length octets in long form.
- **A directory outage answers its own verdict** (`FAILED / F_UNAVAILABLE`,
  distinct from a bad credential), and the plugin logs the operational
  detail (never the credential) at `warn`. A user-bind result code is an
  outage only when it names a server or session condition that fails
  every user alike (1, 2, 3, 7, 8, 10, 11, 12, 13, 14, 51 busy,
  52 unavailable, 54, 71, 80), or the transport failed. Result 49
  (invalidCredentials) is a bad credential, logged at `info`; every other
  non-zero code (48, 50, 53 unwillingToPerform, 32, 19, an unnamed code,
  ...) is the same bad credential as a wrong password (busbar 1.5.5
  answered every failed user bind, outages included, as a bad
  credential), logged once at `info` with the directory's real result
  code and name (never the password, never the DN). Every other refusal
  (a missing field, an empty password, no search match, an ambiguous
  search, an empty DN, a username the DN template refuses) is logged once
  at `info` with its reason. A group read that answers no entry for the
  bound user, or answers result 32 (noSuchObject) or 50
  (insufficientAccessRights) — an ACL hiding the user's own entry — logs a
  `warn` naming the code. In search-then-bind the login stands, with no
  roles (its id came from the user search). In direct bind the login is
  refused BAD_CREDENTIAL with a `no-subject` line: that read is the only
  place the id comes from, and with no id there is no subject (see
  [Differences from 1.5.5](#differences-from-155)). Any other
  failed group read is an outage, as is a successful base-scope group read
  that returns multiple entries. One operation reads at most 1024 directory
  messages and 16 MiB in all, and decodes at most 4 MiB of DNs, names and
  values into memory. Exceeding any limit is an outage. Core enforces the
  deadline through the connection Needs using the instance's `limits.timeout_ms`.
  Unsupported optional reply controls are checked for BER structure and
  otherwise ignored.
- **Group DNs are normalized by the plugin, not the engine.** LDAP and
  AD groups are DNs (`CN=engineers,OU=Groups,DC=corp,DC=example`), which
  make hostile `role_bindings` keys: commas and `=` are awkward in YAML,
  LDAP compares case-insensitively while the map does not, and the OU
  path is deployment-specific. `role_from` picks the shape;
  `cn` is the default for that reason. `cn` keys a role on the group's CN
  alone, so two groups with the same CN in different OUs
  (`CN=admins,OU=Eng,...` and `CN=admins,OU=Sales,...`) map to ONE role:
  in a directory with same-named groups across OUs, use `role_from: dn`.
  A multi-valued RDN (`CN=admins+UID=g1`) yields its CN value, and an RDN
  with no `=` is skipped. The CN parser decodes backslash escapes but
  leaves the RFC 4514 `#`-prefixed BER hexstring form as text.
- **Group mapping uses up to 4096 values per user entry**, combined across
  matching attribute descriptions. The plugin logs when it truncates.
- **Only text values are read.** A directory value that is not UTF-8 is
  dropped on its own (the attribute keeps its other values) with a `warn`
  naming the attribute and how many values went; a user entry that
  carries no group attribute at all logs in with no roles and a `warn`.
- **Ranged retrieval is not paged.** Active Directory returns a
  multi-valued attribute past its `MaxValRange` (1500 by default) as a
  ranged description (`memberOf;range=0-1499`). The group attribute is
  matched on its type, ignoring options, so those values are mapped to
  roles, and the plugin logs a `warn` that the list is truncated: a user
  in more groups than the range gets fewer roles, never more. The rest of
  the range (`;range=1500-*`) is not requested.

## Differences from 1.5.5

The plugin converts its own settings when it opens, on every load path (boot, reload, admin install), and
hands the canonical settings and the core config its older settings held back through `Open::settled`:

- a bare filter such as `uid={username}` becomes `(uid={username})` (the runtime requires RFC 4515);
- `timeout_secs` becomes the instance's `limits.timeout_ms`;
- `allow_insecure_transport`, true or false, is dropped (BUSBAR-3417) and maps to nothing;
- a literal `bind_service_password` stays in the answered settings and is named for lifting (CORE_CFG LIFT):
  core writes it to a private secret file and the reference in its place.

Unrecognized shapes are refused (R_CONFIG) with a line naming the field; empty or control-containing
passwords are reported with a `TODO` and require a directory credential update. Report lines never include
setting values or passwords, and conversion opens no directory connection.

The subject changed: 1.5.5 answered `ldap:<dn>`, 1.6.0 answers `ldap-v2:<directory>:<tag>:<immutable id>` keyed on
`subject_attribute` (`auto` by default, which needs no new setting on AD, OpenLDAP or 389-ds). See [The subject](#the-subject).

A direct-bind user who cannot read their own entry is refused in 1.6.0. In 1.5.5 a direct-bind login whose
read of the bound user's entry answered result 32 (noSuchObject), result 50 (insufficientAccessRights) or no
entry signed in with no roles. In 1.6.0 that read is where the user's immutable id comes from, so the login
has no id and no subject and is refused BAD_CREDENTIAL with a `no-subject` warn line. Grant users read access
to their own entry's `subject_attribute` (and `group_attr`), or use search-then-bind, where the service
account's search reads the id. A search-then-bind login whose group read is refused still signs in, with no
roles, as before.

The credential form rejects passwords containing Unicode control characters
(including NUL, tab, CR/LF and DEL) before capturing them or opening a directory
connection. Before opening a connection for search-then-bind, the plugin checks
that the resolved service-account password is nonempty UTF-8 without Unicode
control characters. An unusable password reports a login outage.
Ordinary Unicode passwords, spaces and punctuation are unchanged. This prevents
credential truncation or interpretation differences in downstream directory systems.

Invalid direct-bind usernames and empty or control-containing search usernames
are rejected before connecting, avoiding unnecessary directory work. Search-mode
usernames containing printable LDAP syntax continue to be escaped and accepted.
Service-bind rejection diagnostics include the numeric LDAP result and its static
name, never the password, DN or server-supplied diagnostic text.
AD BindResponse diagnostics with the exact `data 775` marker additionally emit
an info note with reason `bind-account-locked`, the result code and `ad_data=775`.
The bind's raw diagnostic and matched DN are never logged. Invalid UTF-8, control characters,
ambiguous data fields, and other diagnostic markers do not produce this classification.
User and service bind verdicts remain unchanged; the user-facing response does not
reveal account-lockout status.

## Build

Needs a Rust toolchain ([rustup](https://rustup.rs)); `rust-toolchain.toml` pins
the version CI uses. busbar is a pinned git dependency (see
[Dependencies](#dependencies) below).

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --release --locked -p busbar-auth-ldap-plugin --lib --features dropped-in
cargo test --release --workspace --locked
# conformance (data: testing/conformance/cases.toml), against the built image:
busbar-plugin-conformance --image target/release/libbusbar_auth_ldap_plugin.so --kind auth \
  --cases testing/conformance/cases.toml --out target/conformance/kind
```

### Dependencies

`busbar-auth-ldap` (`auth-ldap/`) is a same-repo crate; `auth-ldap-plugin`
depends on it as a normal workspace path dependency (`../auth-ldap`).

Both crates use `busbar-plugin-sdk` for the plugin interface and export
macros; the logic crate also takes its `codec` feature. It is the only busbar
dependency and there is no busbar dev-dependency: kind conformance is data
(`testing/conformance/cases.toml`) run by `busbar-plugin-conformance` against the
built image. The workspace pins the SDK git dependency to the busbar commit in
`.busbar-ref`.
The OpenLDAP login flows through a booted core (form flow, LDAPS with a private CA) are
tested in core's QA suite (`dist/default/tests/auth_ldap_login_flow.rs`,
GetBusbar/busbar#217), not here.

### Pack and sign

Once built, the cdylib is packed and signed like any other busbar plugin
— see
[`docs/plugins.md`](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md#signing-and-packaging)
in busbar for the full reference. In short:

```sh
BUSBAR_SIGN_KEY=<signing key> busbar-plugin-pack pack \
    --lib target/release/libbusbar_auth_ldap_plugin.so \
    --name busbar-auth-ldap --alias ldap --kind auth \
    --version 1.6.0 --publisher busbar \
    \
    --out busbar-auth-ldap-1.6.0-x86_64-linux.tar.gz
```

`--version` is the crates' version (`version` in `auth-ldap/Cargo.toml`,
which the plugin's header states as its version): pack with the
same one.

For local development without a signing key, `busbar-plugin-pack pack
--allow-unsigned` produces a tarball busbar loads only under
`plugins.trust.allow_untrusted: true`. Drop the resulting tarball into
busbar's configured `plugins.dir`.

## Tests

The test command above runs the library crate's unit tests (`auth-ldap/src/tests/`) and the plugin crate's. The
library tests cover config parsing and `deny_unknown_fields` (including `client_secret` being rejected),
bind-DN templating and LDAP-injection rejection, RFC 4515 filter escaping, group-DN to role mapping, the
bind logic over a fake directory, the conversation over a scripted stream (BIND, search, StartTLS, the
fail-closed outage cases and the pooled bind identity of IF §6.1), and the settings conversion. The plugin
image-level cases (auth, open, migrate, login, the R131 scan) are data in `testing/conformance/cases.toml`, run in CI by
`busbar-plugin-conformance` against the built image; no test holds `unsafe`.

## Design

### The login flow

1. A client submits a username and password to the host (directly or through the hosted sign-in form at
   `/auth/token` when `browser_login` is configured).
   The plugin declares `FB_LOGIN_CREDENTIAL`, the credential-form shape of login rather than a redirect
   flow; core owns the host side.
2. Core calls `login` (`LOGIN_CREDENTIAL`, step 3) with `L_USERNAME` and `L_PASSWORD`; the password is held in
   a block that is zeroed on drop and wiped when the login ends.
3. The plugin OPENs a connection to the directory (egress class `operator-infrastructure`), secured by the
   host for `ldaps://` or after the StartTLS extended operation for `start_tls`, and BINDs with
   the user's DN and password over it. That bind *is* the credential
   check, no token, no redirect. A step the host answers later parks the chain and
   resumes it where it stopped; nothing is sent twice.
4. On a successful bind it reads the user's group memberships
   (`memberOf` by default) and answers the identity: subject
   `ldap-v2:<directory>:<tag>:<immutable id>` (the `subject_attribute` value, read in the user search or, in
   direct bind, beside the groups; never the DN, see [The subject](#the-subject)) and groups set from the
   mapped group names. A user with no immutable id is refused. A wrong credential is REFUSED BAD_CREDENTIAL; a
   directory that cannot answer (connect, TLS, timeout) is FAILED, which core renders as an outage and may
   retry. Every deadline is core's (`limits.timeout_ms`); the plugin has no timer.

Because LDAP is a login method rather than a bearer verifier on the
request auth chain, its tail states the login family alone (`CAP_LOGIN`):
the host never calls `verify`, which answers REFUSED.

There is no `client_secret`: a credential method is not a confidential
OAuth client, so `LdapConfig` has no such field and
`deny_unknown_fields` rejects one if it is configured.

### Crates and codec

This repo is a same-repo, 2-crate Cargo workspace:
`auth-ldap/` (the `busbar-auth-ldap` library: the real LDAP BIND, group-read and role-mapping logic, and its
`PLUGIN` header) and `auth-ldap-plugin/` (the `busbar-auth-ldap-plugin` cdylib, which only exports that header
with `export!`). A custom build links the library crate and registers `busbar_auth_ldap::PLUGIN` as a
compiled-in row.

LDAP work is done by the plugin's own sans-IO codec (`ber.rs`,
`filter.rs`, `codec.rs`: the requests 1.5.5's `ldap3` client wrote, byte
for byte, and the replies read fail-closed; the BIND, which carries a
password, is built into a zeroed-on-drop block, held to the same bytes), driven over the host's connection
Steps by `conversation.rs`. The plugin carries no LDAP client, socket or TLS crate.

Two directory shapes are supported:

- **Direct bind** — `bind_dn_template` turns the username into a DN
  (`uid={username},ou=people,dc=corp,dc=example`) and the plugin binds as
  that DN, then reads the groups off that same entry. The template must
  expand to a DN: one with no `=` (an AD UPN such as
  `{username}@corp.example`) is refused at boot.
- **Search-then-bind** — set `bind_service_dn`, `bind_service_password`, and
  `user_search_filter` (e.g.
  `(sAMAccountName={username})`, or
  `(userPrincipalName={username}@corp.example)` for AD UPN logins, where
  users type the bare name as they did with 1.5.5's UPN template) and the
  plugin first binds as `bind_service_dn`, locates the user entry, then
  re-binds as the DN it found. This is the mode for Active Directory.

A crafted username cannot inject DN components or filter syntax: on the
DN template path a username carrying a DN special character (`,` `=` `+`
`<` `>` `;` `\` `"`, or a control character), a leading or trailing space,
or a leading `#` is rejected, and on the
search filter path the username is RFC 4515-escaped.

## License

Licensed **Apache-2.0** ([LICENSE](LICENSE)). Contributions welcome.
Security issues go through private disclosure, not public issues.
