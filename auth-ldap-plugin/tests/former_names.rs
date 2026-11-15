// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A config written for 1.5.5 names this plugin by its 1.5.5 module name. The loader's matcher must
//! resolve that name to this door, beside its alias and its identity.

use busbar_auth_ldap_plugin::{door, MACRO_DOOR};
use busbar_contract::abi::mechanism::KindCode;
use busbar_plugin_loader::boot::{select, Candidate, Uses};

/// The module name 1.5.5 shipped this plugin under (MIGRATE-ON-BOOT §A5, "Former names").
const FORMER_MODULE: &str = "busbar-auth-ldap-plugin";

#[test]
fn a_config_naming_the_1_5_5_module_resolves_through_the_loader_matcher() {
    assert!(
        MACRO_DOOR.former_names().contains(&FORMER_MODULE),
        "the door declares its 1.5.5 module name {FORMER_MODULE}"
    );
    let candidate = Candidate::linked(door)
        .expect("the linked door reads")
        .answering(MACRO_DOOR.former_names());
    let uses = Uses {
        modules: vec![(
            KindCode::Auth,
            "login".to_string(),
            FORMER_MODULE.to_string(),
        )],
        ..Uses::default()
    };
    let picked = select(&uses, &[candidate]);
    assert_eq!(picked.len(), 1, "a 1.5.5 module name selects this plugin");
    assert_eq!(picked[0].instance, "login");
}
