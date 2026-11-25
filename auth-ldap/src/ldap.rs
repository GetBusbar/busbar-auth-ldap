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

use busbar_plugin_abi::auth::{self, tag as auth_tag};
use busbar_plugin_abi::fail::{failed, refused, Fail};
use busbar_plugin_abi::host::{level, Host, HostExt};
use busbar_plugin_abi::need::need::{self, Conn, NeedErr, Tls};
use busbar_plugin_abi::need::{egress, need_flag, ChainBytes, SecretHandle, TrustHandle};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{endpoint_purpose, tag, Full, Out, Records, Reply, Writer};
use busbar_plugin_abi::Auth;

use crate::conversation::{Bound, Over, Security, Stream};
use crate::notes::Notes;
use crate::{
    migrate, validate_service_password, Io, LdapModule, Login, LoginPlan, ServicePassword,
};
use busbar_plugin_abi::secure::SecureVec;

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
    settled: migrate::Settled,
    pool: Mutex<Pool>,
}

/// A refusal of the settings: R_CONFIG with the text naming the field.
fn config_refusal(text: String) -> Fail {
    Fail::refused_because(refused::R_CONFIG, text)
}

/// The credential a login submitted.
struct Submitted {
    username: Option<String>,
    password: Option<SecureVec>,
    /// A field was present but not text.
    unreadable: Option<&'static str>,
}

/// Reads the login input's `L_USERNAME` and `L_PASSWORD`; every other record is ignored.
fn read_submitted(bytes: &[u8]) -> Submitted {
    let mut submitted = Submitted {
        username: None,
        password: None,
        unreadable: None,
    };
    for rec in Records::new(bytes) {
        let Ok(rec) = rec else {
            submitted.unreadable = Some("the login input is not a record list");
            break;
        };
        match rec.tag {
            auth_tag::L_USERNAME => match rec.text() {
                Ok(text) => submitted.username = Some(crate::owned(text)),
                Err(_) => submitted.unreadable = Some("the username field is not UTF-8"),
            },
            auth_tag::L_PASSWORD => match rec.text() {
                Ok(text) if text.chars().any(char::is_control) => {
                    submitted.unreadable = Some("the password field contains a control character");
                }
                Ok(text) => submitted.password = Some(SecureVec::from(text.as_bytes())),
                Err(_) => submitted.unreadable = Some("the password field is not UTF-8"),
            },
            _ => {}
        }
    }
    submitted
}

/// One host connection as the conversation's byte stream.
struct HostStream<'a> {
    conn: Conn,
    /// The directory's host name: the SNI of the StartTLS step (exactly the OPEN's, IF §6.1).
    sni: &'a str,
}

impl Stream for HostStream<'_> {
    async fn write(&mut self, bytes: &[u8]) -> Result<(), Io> {
        need::write(&self.conn, bytes).await.map_err(Io::Need)
    }

    async fn read(&mut self, buf: &mut SecureVec, max: u32) -> Result<bool, Io> {
        need::read_into(&self.conn, max, buf)
            .await
            .map_err(Io::Need)
    }

    async fn secure(&mut self) -> Result<(), Io> {
        let tls = Tls::Required {
            sni: self.sni,
            alpn: &[],
            trust: TrustHandle::NONE,
        };
        need::starttls(&self.conn, tls).await.map_err(Io::Need)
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
    async fn service_secret(&self) -> Result<Cow<'_, SecureVec>, NeedErr> {
        match &self.module.config().bind_service_password {
            None => Ok(Cow::Owned(SecureVec::new())),
            Some(ServicePassword::Literal(text)) => Ok(Cow::Borrowed(text)),
            Some(ServicePassword::Handle(slot)) => {
                need::secret(SecretHandle(slot.n)).await.map(Cow::Owned)
            }
        }
    }

    fn pool(&self) -> std::sync::MutexGuard<'_, Pool> {
        self.pool.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One credential submission: what the plugin refuses on its own, then OPEN, the conversation, CLOSE.
    async fn credential(&self, h: &'static Host, input: ChainBytes) -> Result<Reply, Fail> {
        let submitted = input.with(read_submitted);
        let mut notes = Notes::default();
        // A submission the plugin refuses itself costs no secret step and no directory connection.
        let plan = if let Some(why) = submitted.unreadable {
            notes.info("invalid-field", format_args!("login refused: {why}"));
            None
        } else {
            self.module.plan(
                &mut notes,
                submitted.username.as_deref(),
                submitted.password.as_ref(),
            )
        };
        let Some((plan, password)) = plan else {
            notes.flush(h);
            return Err(Fail::refused(auth::BAD_CREDENTIAL));
        };
        let service = match &plan {
            LoginPlan::Search(_) => {
                let service = self.service_secret().await.map_err(|error| {
                    notes.warn(
                        "host-step-failed",
                        format_args!("service secret: {error:?}"),
                    );
                    notes.flush(h);
                    Fail::from(error)
                })?;
                if let Err(why) = validate_service_password(&service) {
                    notes.warn("directory-error", format_args!("{why}"));
                    notes.flush(h);
                    return Err(Fail::failed_because(failed::F_UNAVAILABLE, why));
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
        let opened = need::open_parts(&target, tls, egress::OPERATOR_INFRASTRUCTURE).await;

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
            conn: opened.conn,
            sni,
        };
        let mut over = Over::new(stream, url.security, opened.tls_done, bound);

        let login = self
            .module
            .login_over(&mut over, &plan, password, &service)
            .await;

        // IF §6.1 (d): hand the connection back only bound as the service account, healthy: the state
        // CLOSE(REUSABLE) asserts and the plugin remembers.
        let reusable = over.reusable();
        if reusable {
            self.pool().put(opened.pooled);
        }
        notes.absorb(over.take_notes());
        if let Err(e) = need::close(over.into_stream().conn, reusable).await {
            notes.debug(
                "close-failed",
                format_args!("closing the directory connection: {e:?}"),
            );
        }
        notes.flush(h);

        login_reply(login)
    }
}

fn login_reply(login: Login) -> Result<Reply, Fail> {
    match login {
        Login::Identity(identity) => {
            let mut reply = Reply::new();
            reply.put_text(tag::ID_SUBJECT, &identity.subject)?;
            for role in &identity.roles {
                reply.put_text(tag::ID_GROUP, role)?;
            }
            Ok(reply)
        }
        Login::BadCredential => Err(Fail::refused(auth::BAD_CREDENTIAL)),
        Login::Outage(text) => Err(Fail::failed_because(failed::F_UNAVAILABLE, text)),
        Login::Need(e) => Err(Fail::from(e)),
    }
}

impl Open for Ldap {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let (cfg, settled, report) = config
            .with(|bag| migrate::convert(bag).and_then(migrate::Converted::into_parts))
            .map_err(config_refusal)?;
        for line in &report {
            h.log(level::WARN, line);
        }
        Ok(Self {
            module: LdapModule::checked(cfg).map_err(config_refusal)?,
            settled,
            pool: Mutex::default(),
        })
    }

    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        self.settled.write(w)
    }

    fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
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
        d.methods(auth::M_LOGIN)
            .facts(auth::FB_LOGIN_CREDENTIAL)
            .schema(SETTINGS_SCHEMA)
            .secret_path(migrate::PASSWORD_SLOT)
            // INTERFACE-MOVE row 17: the directory the operator names is the host core dials for this instance.
            .endpoint_path(endpoint_purpose::FETCH, "/url");
    }
}

impl Auth for Ldap {
    /// The credential form's submission (`LOGIN_CREDENTIAL`, step 3): BIND as the user (after finding the entry
    /// with the service account in search-then-bind), read the groups, answer `ID_SUBJECT` and one `ID_GROUP`
    /// per role. A rejected credential is REFUSED BAD_CREDENTIAL; a directory that could not answer is FAILED
    /// (core renders the outage and decides the retry); a refusal of the connection is core's policy.
    async fn login(&self, h: &'static Host, step: u32, input: ChainBytes) -> Result<Reply, Fail> {
        if step != auth::LOGIN_CREDENTIAL {
            return Err(Fail::unsupported());
        }
        self.credential(h, input).await
    }
}

#[cfg(test)]
#[path = "tests/ldap_tests.rs"]
mod tests;
