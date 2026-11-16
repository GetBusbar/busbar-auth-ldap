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

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use busbar_plugin_abi::auth::{self, tag as auth_tag};
use busbar_plugin_abi::fail::{failed, refused, Fail};
use busbar_plugin_abi::host::{level, Host, HostExt};
use busbar_plugin_abi::need::need::{self, Conn, Tls};
use busbar_plugin_abi::need::{egress, need_flag, ChainBytes, SecretHandle, TrustHandle};
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{tag, Full, Out, Records, Reply, Writer};
use busbar_plugin_abi::Auth;

use crate::conversation::{self, Bound, Over, Security, Stream};
use crate::notes::Notes;
use crate::secret::Secret;
use crate::{migrate, Io, LdapModule, Login, ServicePassword};

/// The settings schema `describe` hands core (IF §7.2: it covers every shape `check` accepts, the 1.5.5 ones
/// included).
pub(crate) const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// The most pooled connections whose bind identity this instance remembers (IF §6.1: 64 is the template
/// default). The oldest entry goes first.
const POOL_ENTRIES: usize = 64;

/// The bind identity of each pooled connection this instance has handed back, by pooled-conn id (IF §6.1,
/// rules (a)-(e)). A pooled connection is held by one chain at a time, so a login takes its entry out on OPEN and
/// puts it back just before CLOSE(REUSABLE).
#[derive(Default)]
struct Pool {
    entries: BTreeMap<u64, PoolEntry>,
    oldest: Option<u64>,
    newest: Option<u64>,
}

struct PoolEntry {
    dn: String,
    previous: Option<u64>,
    next: Option<u64>,
}

impl Pool {
    /// Takes the identity kept for connection `id`, if the plugin holds one.
    fn take(&mut self, id: u64) -> Option<String> {
        let entry = self.entries.remove(&id)?;
        if let Some(previous) = entry.previous {
            if let Some(held) = self.entries.get_mut(&previous) {
                held.next = entry.next;
            }
        } else {
            self.oldest = entry.next;
        }
        if let Some(next) = entry.next {
            if let Some(held) = self.entries.get_mut(&next) {
                held.previous = entry.previous;
            }
        } else {
            self.newest = entry.previous;
        }
        Some(entry.dn)
    }

    /// Keeps `dn` as connection `id`'s bind identity, dropping the oldest entry at the bound.
    fn put(&mut self, id: u64, dn: String) {
        self.take(id);
        if self.entries.len() >= POOL_ENTRIES {
            if let Some(oldest) = self.oldest {
                self.take(oldest);
            }
        }
        if let Some(newest) = self.newest {
            if let Some(held) = self.entries.get_mut(&newest) {
                held.next = Some(id);
            }
        } else {
            self.oldest = Some(id);
        }
        self.entries.insert(
            id,
            PoolEntry {
                dn,
                previous: self.newest,
                next: None,
            },
        );
        self.newest = Some(id);
    }
}

/// One LDAP directory as an auth instance.
pub struct Ldap {
    module: LdapModule,
    /// Immutable directory dial target, encoded once when the instance opens.
    target: String,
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
    password: Option<Secret>,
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
                Ok(text) => submitted.password = Some(Secret::copied(text.as_bytes())),
                Err(_) => submitted.unreadable = Some("the password field is not UTF-8"),
            },
            _ => {}
        }
    }
    submitted
}

/// One host connection as the conversation's byte stream.
struct HostStream {
    conn: Conn,
    /// The directory's host name: the SNI of the StartTLS step (exactly the OPEN's, IF §6.1).
    sni: String,
}

impl HostStream {
    /// The connection, to be closed.
    fn into_conn(self) -> Conn {
        self.conn
    }
}

impl Stream for HostStream {
    async fn write(&mut self, bytes: &[u8]) -> Result<(), Io> {
        need::write(&self.conn, bytes).await.map_err(Io::Need)
    }

    async fn read(&mut self, buf: &mut Vec<u8>, max: u32) -> Result<bool, Io> {
        need::read_into(&self.conn, max, buf)
            .await
            .map_err(Io::Need)
    }

    async fn secure(&mut self) -> Result<(), Io> {
        let tls = Tls::Required {
            sni: &self.sni,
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
    async fn service_secret(&self) -> Result<Secret, Fail> {
        match &self.module.config().bind_service_password {
            None => Ok(Secret::empty()),
            Some(ServicePassword::Literal(text)) => Ok(Secret::copied(text.as_bytes())),
            Some(ServicePassword::Handle(slot)) => {
                let value = need::secret(SecretHandle(slot.n)).await?;
                Ok(Secret::copied(&value))
            }
        }
    }

    fn pool(&self) -> std::sync::MutexGuard<'_, Pool> {
        self.pool.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// One credential submission: OPEN, the conversation, CLOSE.
    async fn credential(&self, h: &'static Host, input: ChainBytes) -> Result<Reply, Fail> {
        let submitted = input.with(read_submitted);
        let mut notes = Notes::default();
        if let Some(why) = submitted.unreadable {
            notes.info("invalid-field", format_args!("login refused: {why}"));
            notes.flush(h);
            return Err(Fail::refused(auth::BAD_CREDENTIAL));
        }
        let cfg = self.module.config();
        let url = conversation::read_url(&cfg.url, cfg.start_tls)
            .map_err(|why| Fail::failed_because(failed::F_INTERNAL, why))?;
        let search = cfg.user_search_filter.is_some();
        let service = if search && submitted.password.is_some() {
            self.service_secret().await?
        } else {
            Secret::empty()
        };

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
        let opened = need::open(&self.target, tls, egress::OPERATOR_INFRASTRUCTURE).await;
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

        // IF §6.1 (b)/(c): a reused connection whose entry the plugin holds is bound as the identity it put
        // back; one it does not hold is unknown (the next bind resets it).
        let bound = if opened.reused {
            self.pool()
                .take(opened.pooled)
                .map_or(Bound::Unknown, Bound::Service)
        } else {
            Bound::Unknown
        };
        let stream = HostStream {
            conn: opened.conn,
            sni: crate::owned(sni),
        };
        let mut over = Over::new(stream, url.security, opened.tls_done, bound);

        let login = self
            .module
            .login_over(
                &mut over,
                submitted.username.as_deref(),
                submitted.password.as_ref(),
                &service,
            )
            .await;

        // IF §6.1 (d): hand the connection back only bound as the service account, healthy; the identity the
        // plugin stores is the one CLOSE(REUSABLE) asserts.
        let reusable = over.reusable();
        if let (true, Bound::Service(dn)) = (reusable, over.bound()) {
            self.pool().put(opened.pooled, dn.clone());
        }
        notes.absorb(over.take_notes());
        let conn = over.into_stream().into_conn();
        if let Err(e) = need::close(conn, reusable).await {
            notes.debug(
                "close-failed",
                format_args!("closing the directory connection: {e:?}"),
            );
        }
        notes.flush(h);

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
}

impl Open for Ldap {
    async fn open(h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        // The bag may hold a 1.5.5 literal password until core lifts it: held wiped.
        let bag = Secret::new(config.to_vec());
        let (cfg, settled, report) = migrate::convert(bag.as_bytes())
            .and_then(migrate::Converted::into_parts)
            .map_err(config_refusal)?;
        drop(bag);
        for line in &report {
            h.log(level::WARN, line);
        }
        let module = LdapModule::new(cfg).map_err(config_refusal)?;
        let cfg = module.config();
        let url = conversation::read_url(&cfg.url, cfg.start_tls).map_err(|why| {
            config_refusal(crate::error_text(&format_args!("settings.url: {why}")))
        })?;
        let mut target = String::new();
        url.write_target(&mut target);
        Ok(Self {
            module,
            target,
            settled,
            pool: Mutex::default(),
        })
    }

    fn settled(&self, w: &mut Out<'_>) -> Result<(), Full> {
        self.settled.write(w)
    }

    fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        let converted = migrate::convert(config).map_err(config_refusal)?;
        let cfg = converted.cfg;
        let url = conversation::read_url(&cfg.url, cfg.start_tls).map_err(|why| {
            config_refusal(crate::error_text(&format_args!("settings.url: {why}")))
        })?;
        let mut target = String::new();
        url.write_target(&mut target);
        let flag = tls_flag(url.security);
        LdapModule::new(cfg).map_err(config_refusal)?;
        ends.open(&target, flag, egress::OPERATOR_INFRASTRUCTURE);
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(auth::M_LOGIN)
            .facts(auth::FB_LOGIN_CREDENTIAL)
            .schema(SETTINGS_SCHEMA)
            .secret_path(migrate::PASSWORD_SLOT);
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
