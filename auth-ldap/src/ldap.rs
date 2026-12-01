// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin type: [`Ldap`] implements `Open` (settings conversion, `check`, `describe`) and the auth kind's
//! `login` (IF §7, §8.3). One instance is one directory; one `login` call is one credential submission over
//! one host connection (OPEN, the directory's own protocol over WRITE and READ, CLOSE).
//!
//! What the host owns, so this file does not: the connection (OPEN judged against the transport policy,
//! secured for `ldaps://` and by the one STARTTLS step for `start_tls`), every deadline (`limits.timeout_ms`),
//! the session and the login state. What the plugin owns: the LDAP bytes ([`crate::codec`]), the bind and the
//! group read ([`crate::LdapModule`]) and the bind identity of each pooled connection (IF §6.1, round 19).

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::{Mutex, PoisonError};

use busbar_plugin_sdk::host::{level, HostExt};
use busbar_plugin_sdk::need::need_flag;
use busbar_plugin_sdk::typed::auth::{
    Answer, Auth, Deny, Facts, Input, Later, Login as LoginOut, LoginIn, LoginRecord, Methods, Step,
};
use busbar_plugin_sdk::typed::conn::{self, Conn, Tls};
use busbar_plugin_sdk::typed::{
    egress, endpoint_purpose, failed, refused, Ctx, Describe, Endpoints, Fail, Full, Plugin,
    SecretHandle, Settled, TrustHandle,
};

use crate::conversation::{Bound, Over, Security, Stream};
use crate::notes::Notes;
use crate::{
    migrate, validate_service_password, Identity, Io, LdapModule, Login, LoginPlan, ServicePassword,
};
use busbar_plugin_sdk::secure::SecureVec;

/// The settings schema `describe` hands core (IF §7.2: it covers every shape `check` accepts, the 1.5.5 ones
/// included).
pub(crate) const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// The most pooled connections this instance remembers as bound as its service account (IF §6.1: 64 is the
/// template default). Core never reports a connection's retirement, hence the bound: the lowest id goes first
/// (core mints an id when it dials and never reuses one).
const POOL_ENTRIES: usize = 64;

/// The pooled connections this instance handed back bound as its service account, by pooled-conn id (IF §6.1,
/// rules (a)-(e)). A pooled connection is held by one chain at a time, so a login takes its id out on OPEN and
/// puts it back just before CLOSE(REUSABLE). The identity itself is not kept: it is always this instance's
/// `bind_service_dn`.
#[derive(Default)]
struct Pool(BTreeSet<u64>);

impl Pool {
    /// Whether connection `id` was handed back bound as the service account. It is forgotten.
    fn take(&mut self, id: u64) -> bool {
        self.0.remove(&id)
    }

    /// Connection `id` goes back bound as the service account.
    fn put(&mut self, id: u64) {
        if self.0.len() >= POOL_ENTRIES && !self.0.contains(&id) {
            self.0.pop_first();
        }
        self.0.insert(id);
    }
}

/// One LDAP directory as an auth instance.
pub struct Ldap {
    module: LdapModule,
    /// What `Open::settled` answers when the settings handed in were an older shape.
    settled: migrate::Settlement,
    pool: Mutex<Pool>,
}

/// A refusal of the settings: R_CONFIG with the text naming the field.
fn config_refusal(text: String) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// The credential a login submitted: the username lent from the login input, the password in wiping
/// custody.
struct Submitted<'a> {
    username: Option<&'a str>,

    password: Option<SecureVec>,
    /// A field was present but not text.
    unreadable: Option<&'static str>,
}

/// The credential a login submitted, from the records it came in (a repeated field: the last wins).
fn submitted<'a>(records: impl Iterator<Item = LoginRecord<'a>>) -> Submitted<'a> {
    let mut submitted = Submitted {
        username: None,
        password: None,
        unreadable: None,
    };
    for rec in records {
        match rec {
            LoginRecord::Username(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) => submitted.username = Some(text),

                Err(_) => submitted.unreadable = Some("the username field is not UTF-8"),
            },
            LoginRecord::Password(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) if text.chars().any(char::is_control) => {
                    submitted.unreadable = Some("the password field contains a control character");
                }
                Ok(_) => submitted.password = Some(SecureVec::from(bytes)),
                Err(_) => submitted.unreadable = Some("the password field is not UTF-8"),
            },
            LoginRecord::Malformed => {
                submitted.unreadable = Some("the login input is not a record list");
                break;
            }
            _ => {}
        }
    }
    submitted
}

/// One host connection as the conversation's byte stream.
struct HostStream<'a> {
    cx: Ctx<'static>,
    conn: Conn,
    /// The directory's host name: the SNI of the StartTLS step (exactly the OPEN's, IF §6.1).
    sni: &'a str,
}

impl Stream for HostStream<'_> {
    async fn write(&mut self, bytes: &[u8]) -> Result<(), Io> {
        self.cx.write(&self.conn, bytes).await.map_err(Io::Need)
    }

    async fn read(&mut self, buf: &mut SecureVec, max: u32) -> Result<bool, Io> {
        self.cx
            .read_into(&self.conn, max, buf)
            .await
            .map_err(Io::Need)
    }

    async fn secure(&mut self) -> Result<(), Io> {
        let tls = Tls::Required {
            sni: self.sni,
            alpn: &[],
            trust: TrustHandle::NONE,
        };
        self.cx.starttls(&self.conn, tls).await.map_err(Io::Need)
    }
}

/// The TLS mode `check` states and the OPEN asks for, as the URL's scheme and `start_tls` give it
/// (TRANSPORT-SECURITY-POLICY §5, auth-ldap row): `ldaps://` is TLS_REQUIRED, `ldap://` with `start_tls` is
/// TLS_INBAND, plain `ldap://` is TLS_NONE.
const fn tls_flag(security: Security) -> u32 {
    match security {
        Security::Implicit => need_flag::TLS_REQUIRED,
        Security::StartTls => need_flag::TLS_INBAND,
        Security::Plain => need_flag::TLS_NONE,
    }
}

impl Ldap {
    /// The service account's password, resolved for one search-then-bind login.
    /// The service password when no host step reads it (none, or a 1.5.5 literal borrowed as it is stored), else
    /// the number of the secret handle that holds it.
    fn service_source(&self) -> Result<Cow<'_, SecureVec>, u32> {
        match &self.module.config().bind_service_password {
            None => Ok(Cow::Owned(SecureVec::new())),
            Some(ServicePassword::Literal(text)) => Ok(Cow::Borrowed(text)),
            Some(ServicePassword::Handle(slot)) => Err(slot.n),
        }
    }

    fn pool(&self) -> std::sync::MutexGuard<'_, Pool> {
        self.pool.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One credential submission: what the plugin refuses on its own, then OPEN, the conversation, CLOSE.
    async fn credential<'w>(
        &self,
        cx: Ctx<'static>,
        input: Input<LoginIn<'_>>,
        out: LoginOut<'w, Later>,
    ) -> Result<Answer<'w>, Fail> {
        let h = cx.services();

        let mut notes = Notes::default();
        // The login plans while its input is in hand: the username is read in place off it and never
        // copied, and only the plan and the password leave.
        let planned = input.read(|i| {
            let submitted = submitted(i.records());
            // A submission the plugin refuses itself costs no secret step and no directory connection.
            let plan = if let Some(why) = submitted.unreadable {
                notes.info("invalid-field", format_args!("login refused: {why}"));
                None
            } else {
                self.module
                    .plan(&mut notes, submitted.username, submitted.password.as_ref())
                    .map(|(plan, _)| plan)
            };
            plan.zip(submitted.password)
        });
        let Some((plan, password)) = planned else {
            notes.flush(h);
            return Err(Deny::BadCredential.into());
        };
        let service = match &plan {
            LoginPlan::Search(_) => {
                let service = match self.service_source() {
                    Ok(stored) => Ok(stored),
                    Err(handle) => cx.need(SecretHandle(handle)).await.map(Cow::Owned),
                }
                .map_err(|error| {
                    notes.warn(
                        "host-step-failed",
                        format_args!("service secret: {error:?}"),
                    );
                    notes.flush(h);
                    Fail::from(error)
                })?;
                if let Err(refused) = service_refusal(&service) {
                    notes.flush(h);
                    return Err(refused);
                }
                service
            }
            LoginPlan::Direct(_) => Cow::Owned(SecureVec::new()),
        };

        let url = self.module.url();
        let sni = url.host;
        let tls = match url.security {
            Security::Plain => Tls::None,
            Security::Implicit => Tls::Required {
                sni,
                alpn: &[],
                trust: TrustHandle::NONE,
            },
            Security::StartTls => Tls::Inband {
                sni,
                alpn: &[],
                trust: TrustHandle::NONE,
                cert: None,
            },
        };
        let mut port_bytes = [0; 5];
        let port = url.port_text(&mut port_bytes);
        let target = url.target_parts(port);
        let opened = cx
            .need(conn::OpenParts {
                dest: &target,
                tls,
                egress: egress::OPERATOR_INFRASTRUCTURE,
            })
            .await;

        let opened = match opened {
            Ok(opened) => opened,
            Err(e) => {
                notes.warn(
                    "connect-failed",
                    format_args!("the host did not open the directory connection: {e:?}"),
                );
                notes.flush(h);
                return Err(Fail::from(e));
            }
        };

        // IF §6.1 (b)/(c): a reused connection whose id the plugin holds is bound as the service account, as it
        // was put back; one it does not hold is unknown (the next bind resets it).
        let bound = if opened.reused && self.pool().take(opened.pooled) {
            Bound::Service
        } else {
            Bound::Unknown
        };
        let stream = HostStream {
            cx,
            conn: opened.conn,
            sni,
        };
        let mut over = Over::new(stream, url.security, opened.tls_done, bound);

        let login = self
            .module
            .login_over(&mut over, &plan, &password, &service)
            .await;

        // IF §6.1 (d): hand the connection back only bound as the service account, healthy: the state
        // CLOSE(REUSABLE) asserts and the plugin remembers.
        let reusable = over.reusable();
        if reusable {
            self.pool().put(opened.pooled);
        }
        notes.absorb(over.take_notes());
        if let Err(e) = cx.close(over.into_stream().conn, reusable).await {
            notes.debug(
                "close-failed",
                format_args!("closing the directory connection: {e:?}"),
            );
        }
        notes.flush(h);

        let identity = failed_login(login)?;
        let mut id = out.allow(&identity.subject)?;
        for role in &identity.roles {
            id.group(role)?;
        }
        Ok(id.done())
    }
}

/// A resolved service password the directory could never accept stops a search-then-bind login before OPEN: the
/// login FAILs F_UNAVAILABLE and the failure carries why. That failure is the one record of it (core renders it), so
/// the plugin writes no line of its own (conformance `login.0` observes only_logs).
fn service_refusal(service: &[u8]) -> Result<(), Fail> {
    validate_service_password(service)
        .map_err(|why| Fail::failed_because(failed::F_UNAVAILABLE, why))
}

/// The identity a login admitted, or the refusal or failure it came to.
fn failed_login(login: Login) -> Result<Identity, Fail> {
    match login {
        Login::Identity(identity) => Ok(identity),
        Login::BadCredential => Err(Deny::BadCredential.into()),
        Login::Outage(text) => Err(Fail::failed_because(failed::F_UNAVAILABLE, text)),
        Login::Need(e) => Err(Fail::from(e)),
    }
}

impl Plugin for Ldap {
    const SCHEMA: &'static str = SETTINGS_SCHEMA;

    fn open(cx: Ctx<'static>, bag: &[u8]) -> Result<Self, Fail> {
        let (cfg, settled, report) = migrate::convert(bag)
            .and_then(migrate::Converted::into_parts)
            .map_err(config_refusal)?;
        for line in &report {
            cx.services().log(level::WARN, line);
        }
        Ok(Self {
            module: LdapModule::checked(cfg).map_err(config_refusal)?,
            settled,
            pool: Mutex::default(),
        })
    }

    fn settled(&self, out: &mut Settled<'_, '_>) -> Result<(), Full> {
        self.settled.write(out)
    }

    fn check(_cx: Ctx<'static>, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let converted = migrate::convert(config).map_err(config_refusal)?;
        let module = LdapModule::checked(converted.cfg).map_err(config_refusal)?;
        let url = module.url();
        let mut port_bytes = [0; 5];
        let port = url.port_text(&mut port_bytes);
        let target = url.target_parts(port);
        ends.open_parts(
            &target,
            tls_flag(url.security),
            egress::OPERATOR_INFRASTRUCTURE,
        );
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        // INTERFACE-MOVE row 17: the directory the operator names is the host core dials for this instance.
        d.secret_path(migrate::PASSWORD_SLOT)
            .endpoint_path(endpoint_purpose::FETCH, "/url");
    }
}

impl Auth for Ldap {
    const METHODS: Methods = Methods::LOGIN;
    const FACTS: Facts = Facts::LOGIN_CREDENTIAL;

    /// The credential form's submission (`Step::Credential`): BIND as the user (after finding the entry
    /// with the service account in search-then-bind), read the groups, answer the subject and one group
    /// per role. A rejected credential is REFUSED BAD_CREDENTIAL; a directory that could not answer is FAILED
    /// (core renders the outage and decides the retry); a refusal of the connection is core's policy.
    async fn login<'w>(
        &self,
        cx: Ctx<'static>,
        step: Step,
        input: Input<LoginIn<'_>>,
        out: LoginOut<'w, Later>,
    ) -> Result<Answer<'w>, Fail> {
        if step != Step::Credential {
            return Err(Fail::unsupported());
        }
        self.credential(cx, input, out).await
    }
}

#[cfg(test)]
#[path = "tests/ldap_tests.rs"]
mod tests;
