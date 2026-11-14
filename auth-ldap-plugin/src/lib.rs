// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **AD/LDAP auth module as a droppable busbar plugin**: the logic crate re-exported whole, and
//! its door (`busbar_auth_ldap::door`, a `plugin_door!` over the auth kind's table) exported
//! as this image's ONE symbol, `busbar_plugin_door` (`export_door!`) behind the `dropped-in` feature. A build that
//! links the module names `busbar_auth_ldap::compiled_in::door` from the logic crate, which exports
//! nothing.
//!
//! This crate is `deny`, not `forbid`: the export macro's `#[unsafe(no_mangle)]` is the one
//! reviewed exemption (a `forbid` cannot be lifted for it). No other `unsafe` exists here.

#![deny(unsafe_code)]
#![deny(missing_docs)]

pub use busbar_auth_ldap::{door, MACRO_DOOR};

/// The exported door, behind `dropped-in` (the cdylib build only): the macro's `#[no_mangle]` symbol is
/// the one exemption.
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
#[cfg(feature = "dropped-in")]
#[expect(
    unsafe_code,
    reason = "boot: the export macro's #[unsafe(no_mangle)] symbol is the one reviewed unsafe exemption of this crate"
)]
mod exported {
    busbar_contract::export_door!(busbar_auth_ldap::door);
}
