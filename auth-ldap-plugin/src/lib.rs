// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **AD/LDAP auth plugin as a droppable busbar plugin**: the logic crate's header
//! ([`busbar_auth_ldap::PLUGIN`]) exported as this image's ONE symbol, `busbar_plugin` (`export!`, whose one
//! `#[unsafe(no_mangle)]` attribute is the only `unsafe` token a plugin crate carries, so this crate cannot
//! `forbid(unsafe_code)`), behind the `dropped-in` feature. A build that links the plugin registers
//! `busbar_auth_ldap::PLUGIN` from the logic crate, which holds no `unsafe` and exports nothing.

#![deny(missing_docs)]

pub use busbar_auth_ldap::PLUGIN;

/// The exported symbol, behind `dropped-in` (the cdylib build only).
#[cfg(feature = "dropped-in")]
mod exported {
    busbar_plugin_sdk::export!(busbar_auth_ldap::PLUGIN);
}
