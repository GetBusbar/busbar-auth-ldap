// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! An `ldaps://` BIND the chip refuses (the host reports the stream not secure) closes the stream
//! exactly once: the chip's own close, never a second release of the same handle.
//!
//! Driven through the SDK safe test host (`busbar_plugin_test`): the LDAP door is loaded and opened
//! by `Host::auth`, the login is the typed `AuthCalls::complete_login`, and the host's stream is a
//! scripted `DeclaredConns` that records what the door asks of it.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_contract::abi::mechanism::rendering::ReadNeed;
use busbar_contract::auth::{CompleteLogin, LoginOutcome};
use busbar_contract::auth_calls::{AuthCalls, LoginCallback};
use busbar_contract::conn::{
    ConnError, ConnId, ConnSlab, Conns, DeclaredConns, InstanceId, NeedId, OpenDesc, Piece, Ticket,
};
use busbar_contract::transport::ConnFacts;
use busbar_contract::Secret;
use busbar_plugin_test::{ConnTable, Host, Image, Reading, Services};

/// What the door asked of the host's stream.
#[derive(Default)]
struct Asked {
    /// Every connection opened, in order.
    opened: Vec<ConnId>,
    /// Every connection closed, in order.
    closed: Vec<ConnId>,
    /// Every byte offered to a stream (none may be: the BIND carries the password).
    written: Vec<u8>,
}

/// The host's streams: opened at once, never secured (the FACTS carry no peer certificate), every
/// request recorded.
struct Insecure {
    streams: ConnSlab<()>,
    asked: Mutex<Asked>,
}

impl Insecure {
    fn new() -> Self {
        Self {
            streams: ConnSlab::default(),
            asked: Mutex::new(Asked::default()),
        }
    }
}

impl Conns for Insecure {
    fn open(&self, owner: InstanceId, need: NeedId, _: &OpenDesc<'_>) -> Result<ConnId, ConnError> {
        let conn = self.streams.insert(owner, need, ())?;
        self.asked.lock().unwrap().opened.push(conn);
        Ok(conn)
    }

    fn write(
        &self,
        caller: InstanceId,
        conn: ConnId,
        bytes: &[u8],
        _: bool,
        _: bool,
    ) -> Result<usize, ConnError> {
        self.streams.get(caller, conn)?;
        self.asked.lock().unwrap().written.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn read(
        &self,
        caller: InstanceId,
        conn: ConnId,
        _: Ticket,
        _: &mut [u8],
    ) -> Result<Piece, ConnError> {
        self.streams.get(caller, conn)?;
        Err(ConnError::Refused)
    }

    fn wait(&self, caller: InstanceId, set: &[ConnId], _: Ticket) -> Result<usize, ConnError> {
        for conn in set {
            self.streams.get(caller, *conn)?;
        }
        Err(ConnError::Pending)
    }

    /// The host's FACTS for the stream: answered, and NOT secure.
    fn facts(&self, caller: InstanceId, conn: ConnId) -> Result<ConnFacts, ConnError> {
        self.streams.get(caller, conn)?;
        Ok(ConnFacts::default())
    }

    fn close(&self, caller: InstanceId, conn: ConnId) -> Result<(), ConnError> {
        self.streams.remove(caller, conn)?;
        self.asked.lock().unwrap().closed.push(conn);
        Ok(())
    }
}

impl DeclaredConns for Insecure {
    fn open_request(
        &self,
        caller: InstanceId,
        need: NeedId,
        desc: &OpenDesc<'_>,
        require_secure: bool,
        _dial_timeout_ms: u64,
    ) -> Result<ConnId, ConnError> {
        self.open_with_security(caller, need, desc, require_secure)
    }

    fn declare(
        &self,
        owner: InstanceId,
        need: NeedId,
        _: &ReadNeed,
        _: Option<&str>,
        _: Option<&str>,
    ) -> Result<(), ConnError> {
        self.streams.declare(owner, need);
        Ok(())
    }

    fn declared(&self, owner: InstanceId, need: NeedId) -> Option<Result<(), ConnError>> {
        self.streams.check_need(owner, need).ok().map(|()| Ok(()))
    }

    fn forget(&self, owner: InstanceId) {
        self.streams.forget(owner);
    }

    fn landed(&self, caller: InstanceId, conn: ConnId, _: Ticket) -> Result<(), ConnError> {
        self.streams.get(caller, conn)?;
        Ok(())
    }

    /// The host takes the upgrade; the stream's FACTS still state no peer certificate.
    fn upgrade_secure(
        &self,
        caller: InstanceId,
        conn: ConnId,
        _: Option<&str>,
        _: Option<&str>,
        _: bool,
        _: Ticket,
    ) -> Result<(), ConnError> {
        self.streams.get(caller, conn)?;
        Ok(())
    }

    fn serves_scheme(&self, scheme: &str) -> bool {
        scheme == "tcp"
    }
}

#[test]
fn a_bind_refused_for_an_insecure_stream_closes_it_once() {
    let carrier = Arc::new(Insecure::new());
    let host = Host::new(busbar_contract::services::test_caller_binding())
        .services(Arc::new(Services::new().on_now(|| Reading {
            wall_ns: 0,
            mono_ns: 0,
        })))
        .conns(ConnTable::Host(
            busbar_contract::conn::admissions::AdmissionAuthority::issue(
                &busbar_contract::caps::KernelSeal::acquire_for_kernel(),
                carrier.clone(),
                Default::default(),
            ),
        ));
    assert!(
        host.dispatcher()
            .lend_seal(busbar_contract::plugin::TestKernelSeal),
        "the dispatcher takes the test kernel seal"
    );
    let settings = br#"{"url":"ldaps://ad.corp.example","bind_dn_template":"uid={username},dc=x","base_dn":"dc=x"}"#;
    let door = match host.auth(
        Image::linked(busbar_auth_ldap::door),
        "ldap-insecure-bind",
        settings,
    ) {
        Ok(door) => door,
        Err(refused) => panic!("the actual LDAP door opens: {refused:?}"),
    };
    let mut login = door.complete_login(LoginCallback {
        login: CompleteLogin {
            submitted: vec![
                ("username".to_string(), Secret::new("alice".to_string())),
                ("password".to_string(), Secret::new("pw".to_string())),
            ],
            ..CompleteLogin::default()
        },
        ..LoginCallback::default()
    });
    // About ten seconds of 10 ms polls.
    let outcome = (0..1000)
        .find_map(|_| {
            let settled = login.settled();
            if settled.is_none() {
                std::thread::sleep(Duration::from_millis(10));
            }
            settled
        })
        .expect("complete_login never answered");
    drop(login);
    drop(door);
    assert!(
        matches!(outcome, LoginOutcome::Outage { .. }),
        "an insecure ldaps:// stream is an outage: {outcome:?}"
    );
    let asked = carrier.asked.lock().unwrap();
    assert!(
        asked.written.is_empty(),
        "no byte of the BIND reached the insecure stream"
    );
    assert_eq!(asked.opened.len(), 1, "one stream was opened");
    assert_eq!(
        asked.closed, asked.opened,
        "the stream the chip refused to bind on is closed once"
    );
}
