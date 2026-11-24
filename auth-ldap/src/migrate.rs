// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's own settings conversion (IF §7.2, §12.10 items 2-3 and 5, round 31): `open` and `check` call
//! [`convert`] on every load path (boot, reload, admin install), keyed on the settings' own shape (current =
//! nothing to convert, nothing returned). There is no `migrate` method, slot or entry: `open` converts what it
//! is handed, serves, and answers the canonical settings and the core config its older settings held through
//! `Open::settled` ([`Converted::into_parts`]). Runtime parsing stays strict ([`crate::parse_settings`],
//! `deny_unknown_fields`); only the three released 1.5.5 shapes below are converted, and nothing else is.
//!
//! - `timeout_secs` (seconds) is core's now (`limits.timeout_ms`): the key leaves the bag and
//!   CORE_CFG(LIMITS, "", `{"timeout_ms": n}`) carries it (no `plaintext`, rule 14).
//! - `allow_insecure_transport`, true or false, has no 1.6 meaning: the key is dropped and maps to nothing, so
//!   busbar alone decides transport security (BUSBAR-3417, TRANSPORT-SECURITY-POLICY §5).
//! - `bind_service_password` as a literal string (1.5.5 held the password itself) stays in the answered CONFIG
//!   and CORE_CFG(LIFT, "", `"/bind_service_password"`) names its slot: core lifts it to a private secret file
//!   and writes the reference (IF §12.10 item 3); the plugin never writes a file and never invents a reference.
//! - `user_search_filter` written as a bare item (no outer parentheses) gains them: the runtime requires RFC 4515.

use busbar_plugin_abi::records::{core_cfg, settled, Full, Out};

use crate::{
    check_settings, escape_filter_value, filter_parses, json_words, parse_settings,
    validate_service_password, LdapConfig, ServicePassword, SAMPLE_USERNAME,
};
use busbar_plugin_abi::secure::SecureVec;

/// The slot of `bind_service_password` in the answered CONFIG (RFC 6901), the D_SECRET_PATH this plugin declares.
pub(crate) const PASSWORD_SLOT: &str = "/bind_service_password";

/// The BUSBAR-3417 line: the key is no longer read.
pub(crate) const INSECURE_TRANSPORT_REMOVED: &str =
    "BUSBAR-3417: settings.allow_insecure_transport is no longer read; busbar decides transport \
     security for every plugin. If this directory cannot offer verified TLS, add insecure_transport \
     to this instance (busbar's boot error prints the line)";

/// What converting one settings bag produced.
#[derive(Debug)]
pub(crate) struct Converted {
    /// The canonical settings: no legacy key, the filter parenthesised.
    pub(crate) cfg: LdapConfig,
    /// The canonical bag differs from the one handed in: `Open::settled` answers it as CONFIG.
    pub(crate) changed: bool,
    /// The 1.5.5 `timeout_secs`, in milliseconds: CORE_CFG(LIMITS).
    pub(crate) timeout_ms: Option<u64>,
    /// The settings held a literal service password: CORE_CFG(LIFT) names its slot.
    pub(crate) lift: bool,
    /// One line per conversion, for the operator (written to the host log by `open`).
    pub(crate) report: Vec<&'static str>,
}

/// Converts `bag` (any shape this plugin supports) to the canonical one, validating it as it goes.
///
/// # Errors
/// Deserialization errors start with `settings: `. Semantic errors have one
/// `settings.<key>: <reason>` line per refusal. Both report R_CONFIG.
pub(crate) fn convert(bag: &[u8]) -> Result<Converted, String> {
    let mut cfg = parse_settings(bag)?;
    let mut report = Vec::new();
    let mut changed = false;

    if let Some(template) = cfg.user_search_filter.as_mut() {
        if template.contains("{username}") {
            let sample = template.replace("{username}", &escape_filter_value(SAMPLE_USERNAME));
            // Already current syntax: retain spelling and make reruns a no-op. A bare item (never an AND, OR
            // or NOT) was the old parser's only alternative to a parenthesised filter; the strict parser
            // validates the equivalent wrapped item, the hostile sample ensuring the placeholder is an
            // assertion value.
            if !filter_parses(&sample)
                && !template.starts_with(['(', '&', '|', '!'])
                && filter_parses(&format!("({sample})"))
            {
                *template = format!("({template})");
                changed = true;
                report.push(
                    "settings.user_search_filter: added outer parentheses to the released bare-item \
                     syntax; the runtime requires RFC 4515 filters",
                );
            }
        }
    }

    // The runtime's own checks, on the bag as it stands (a refusal names its field and never quotes a value).
    check_settings(&cfg)?;

    let timeout_ms = cfg
        .timeout_secs
        .take()
        .map(|secs| secs.saturating_mul(1000));
    if timeout_ms.is_some() {
        changed = true;
        report.push(
            "settings.timeout_secs: moved to this instance's limits.timeout_ms (a deadline is core's)",
        );
    }
    if cfg.allow_insecure_transport.take().is_some() {
        changed = true;
        report.push(INSECURE_TRANSPORT_REMOVED);
    }

    let mut lift = false;
    if let Some(ServicePassword::Literal(password)) = &cfg.bind_service_password {
        (changed, lift) = (true, true);
        // The host lifts it to a private secret file and replaces the slot with a reference before the
        // bag is printed or written; the value is never reported.
        report.push(
            "settings.bind_service_password: a literal password was named for secure externalization \
             (the host replaces it with a secret reference)",
        );
        if validate_service_password(password).is_err() {
            report.push(
                "TODO settings.bind_service_password: current LDAP authentication requires a \
                 non-empty password without control characters; update the directory credential \
                 and its secret before boot",
            );
        }
    }
    Ok(Converted {
        cfg,
        changed,
        timeout_ms,
        lift,
        report,
    })
}

impl Converted {
    /// Splits the conversion into the settings the instance runs on, what `Open::settled` answers, and the report.
    pub(crate) fn into_parts(self) -> Result<(LdapConfig, Settled, Vec<&'static str>), String> {
        let bag = if self.changed {
            Some(canonical_bytes(&self.cfg)?)
        } else {
            None
        };
        let settled = Settled {
            bag,
            timeout_ms: self.timeout_ms,
            lift: self.lift,
        };
        Ok((self.cfg, settled, self.report))
    }
}

/// The canonical settings as JSON, streamed straight into a wiped-on-drop block: the bag may carry
/// a 1.5.5 literal password, and a plain `Vec` that regrew as it was written would free a block
/// holding a copy of it unwiped. A [`SecureVec`] wipes each block it outgrows.
pub(crate) fn canonical_bytes(cfg: &LdapConfig) -> Result<SecureVec, String> {
    let mut bytes = SecureVec::new();
    sonic_rs::to_writer_io(&mut bytes, cfg).map_err(|e| format!("settings: {}", json_words(&e)))?;
    Ok(bytes)
}

/// What `Open::settled` answers: the canonical CONFIG (held wiped: it may carry a 1.5.5 literal password until
/// core lifts it) and the core config the older settings held. Nothing when the bag was already canonical.
pub(crate) struct Settled {
    bag: Option<SecureVec>,
    timeout_ms: Option<u64>,
    lift: bool,
}

impl Settled {
    /// The records `Open::settled` writes after INSTANCE (IF §7.2): CONFIG, then CORE_CFG(LIMITS), then CORE_CFG(LIFT).
    pub(crate) fn write(&self, w: &mut Out<'_>) -> Result<(), Full> {
        let Some(bag) = &self.bag else {
            return Ok(());
        };
        settled::config(w, bag.as_slice())?;
        if let Some(ms) = self.timeout_ms {
            settled::core_cfg(
                w,
                core_cfg::LIMITS,
                "",
                format!("{{\"timeout_ms\":{ms}}}").as_bytes(),
            )?;
        }
        if self.lift {
            settled::core_cfg(
                w,
                core_cfg::LIFT,
                "",
                format!("\"{PASSWORD_SLOT}\"").as_bytes(),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "tests/migrate_tests.rs"]
mod tests;
