// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The wire golden recorder for an auth image (test code; the engine's busbar-plugin-test `golden::auth`, which this
//! repository does not link): drives the linked image through its real entries, the crossings core makes, and
//! records every answer byte for byte, one line per crossing: `<label> <status> <hex>`. Equal transcripts are
//! identical wire bytes. NEEDs are answered by the caller (`answer` builds one NEED_RES block); each step is
//! recorded. Host crypto is a deterministic stand-in (see `Fixed`): a transcript never depends on keys or
//! randomness, and a test can build the digest a setting must hold by hand.

#![allow(dead_code)]

use std::fmt::Write as _;

use busbar_plugin_sdk::auth as aw;
use busbar_plugin_sdk::ffi::header::OPEN_DRY_RUN;
use busbar_plugin_sdk::ffi::host::{ChainBufs, OpenAnswer, OutLease, Resumed, Started};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::LinkedPlugin;
use busbar_plugin_sdk::host::{alg, Host};
use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
use busbar_plugin_sdk::records::tag;
use busbar_plugin_sdk::types::{Bytes, Call, Pair, Slice, Status, Str};

/// Deterministic host crypto: a digest or MAC of N bytes is `key ‖ data` cut or zero-padded to N (SHA-256 of
/// "tok" is `746f6b` then 29 zero bytes); a signature verifies when it equals the message; random bytes are 0x5a;
/// a signature is the message.
struct Fixed;

fn fixed(len: usize, parts: &[&[u8]]) -> Vec<u8> {
    let mut out: Vec<u8> = parts.concat();
    out.resize(len, 0);
    out
}

fn out_len(alg_id: u32) -> Option<usize> {
    match alg_id {
        alg::SHA256 | alg::HMAC_SHA256 | alg::PBKDF2_HMAC_SHA256 => Some(32),
        alg::SHA384 | alg::HMAC_SHA384 => Some(48),
        alg::SHA512 | alg::HMAC_SHA512 => Some(64),
        alg::SHA1 | alg::HMAC_SHA1 => Some(20),
        alg::MD5 => Some(16),
        _ => None,
    }
}

impl HostCrypto for Fixed {
    fn crypto(r: &Req<'_>) -> CryptoOut {
        match out_len(r.alg) {
            Some(n) => {
                let bytes = fixed(n, &[r.key, r.data]);
                CryptoOut::written(n, |o| {
                    o.copy_from_slice(&bytes);
                    Ok(())
                })
            }
            None if (alg::VERIFY_RS256..alg::SIGN_RS256).contains(&r.alg) => {
                CryptoOut::written(0, |_| if r.aux == r.data { Ok(()) } else { Err(1) })
            }
            None => CryptoOut::written(r.data.len(), |o| {
                o.copy_from_slice(r.data);
                Ok(())
            }),
        }
    }
    fn random(out: &mut [u8]) -> Result<(), u32> {
        out.fill(0x5a);
        Ok(())
    }
    fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
        let mut all = vec![key];
        all.extend_from_slice(parts);
        let mut out = [0; 32];
        out.copy_from_slice(&fixed(32, &all));
        Ok(out)
    }
    fn digest_stream(_: u32) -> Result<Box<dyn StreamDigest>, u32> {
        Err(1)
    }
}

static HOST: Host = host::<Fixed>();

/// The answer block every crossing writes into (16 MiB, the reply cap).
const MAX_OUT: usize = 16 << 20;

/// One crossing, recorded as a line. Returns its answer bytes.
fn cross(log: &mut String, label: &str, f: impl FnOnce(&mut OutLease) -> Status) -> Vec<u8> {
    let mut lease = OutLease::new(vec![0; MAX_OUT], MAX_OUT).expect("an out lease");
    let status = f(&mut lease);
    let bytes = lease.with_answer(<[u8]>::to_vec);
    let _ = write!(log, "{label} {} ", status.0);
    for b in &bytes {
        let _ = write!(log, "{b:02x}");
    }
    log.push('\n');
    bytes
}
/// One crossing of an auth transcript.
pub enum AuthCall<'a> {
    /// The sync `verify` over an `AuthReq` view: method, path, authority, headers, body, issued, flags, now_s.
    Verify {
        method: &'a str,
        path: &'a str,
        authority: &'a str,
        headers: &'a [(&'a str, &'a [u8])],
        body: &'a [u8],
        issued: &'a [u8],
        flags: u32,
        now_s: u64,
    },
    /// An async method over its request records, as core encodes them.
    VerifyIo(Vec<u8>),
    Login(u32, Vec<u8>),
    Outbound(Vec<u8>),
    Frame(Vec<u8>),
    Serve(Vec<u8>),
    Refresh,
}

/// An auth image's transcript: describe; check, then open, with `settings`; then each of `calls`, answering each
/// NEED step of an async one (and of an open that asks NEEDs) with `answer(need records)`.
pub fn auth(
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    calls: &[AuthCall<'_>],
    mut answer: impl FnMut(&[u8]) -> Vec<u8>,
) -> String {
    let mut log = String::new();
    let image = Admitted::linked(plugin).expect("a linked image");
    cross(&mut log, "describe", |lease| image.describe(&HOST, lease));
    let open = |label: &str, flags, log: &mut String, answer: &mut dyn FnMut(&[u8]) -> Vec<u8>| {
        let (mut inst, mut chain) = (None, None);
        let mut need = cross(log, label, |lease| {
            match image.open::<aw::Marker>(&HOST, settings.to_vec(), flags, lease) {
                OpenAnswer::Done(status, opened) => {
                    inst = opened;
                    status
                }
                OpenAnswer::Chain(c) => {
                    chain = Some(c);
                    Status::NEED
                }
            }
        });
        for step in 1..=16 {
            let Some(c) = chain.as_mut() else { break };
            let results = answer(&need);
            let mut done = false;
            need = cross(log, &format!("{label}.{step}"), |lease| {
                match c.resume(results, lease) {
                    Resumed::Need => Status::NEED,
                    Resumed::Done(status, opened) => {
                        done = true;
                        inst = opened;
                        status
                    }
                }
            });
            if done {
                chain = None;
            }
        }
        inst
    };
    open("check", OPEN_DRY_RUN, &mut log, &mut answer);
    let inst = open("open", 0, &mut log, &mut answer);
    let Some(inst) = inst else { return log };
    for (n, call) in calls.iter().enumerate() {
        let (label, slot, request, step) = match call {
            AuthCall::Verify {
                method,
                path,
                authority,
                headers,
                body,
                issued,
                flags,
                now_s,
            } => {
                let pairs: Vec<Pair<'_>> = headers
                    .iter()
                    .map(|(name, value)| Pair {
                        name: Str::new(name),
                        value: Bytes::new(value),
                    })
                    .collect();
                let req = aw::AuthReq {
                    flags: *flags,
                    _r: 0,
                    method: Str::new(method),
                    path: Str::new(path),
                    query: Str::new(""),
                    authority: Str::new(authority),
                    headers: Slice::new(&pairs),
                    peer: Str::new("192.0.2.7"),
                    tls_peer_cert: Bytes::new(b""),
                    body: Bytes::new(body),
                    issued: Bytes::new(issued),
                    now_s: *now_s,
                };
                cross(&mut log, &format!("verify.{n}"), |lease| {
                    aw::pack::verify(0, &req, |c| inst.call(aw::slot::verify, c, lease))
                });
                continue;
            }
            AuthCall::VerifyIo(r) => ("verify_io", aw::slot::verify_io, r.clone(), 0),
            AuthCall::Login(step, r) => ("login", aw::slot::login, r.clone(), *step),
            AuthCall::Outbound(r) => ("outbound", aw::slot::outbound, r.clone(), 0),
            AuthCall::Frame(r) => ("frame", aw::slot::frame, r.clone(), 0),
            AuthCall::Serve(r) => ("serve", aw::slot::serve, r.clone(), 0),
            AuthCall::Refresh => ("refresh", aw::slot::refresh, Vec::new(), 0),
        };
        let mut bufs = ChainBufs::new();
        let at = bufs.push(request);
        let mut chain = None;
        let mut need = cross(&mut log, &format!("{label}.{n}"), |lease| {
            let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| match call {
                AuthCall::Login(..) => aw::pack::login(0, step, b.get(at), |c| f(c)),
                AuthCall::Outbound(_) => aw::pack::outbound(0, b.get(at), |c| f(c)),
                AuthCall::Frame(_) => aw::pack::frame(0, b.get(at), |c| f(c)),
                AuthCall::Serve(_) => aw::pack::serve(0, b.get(at), |c| f(c)),
                AuthCall::VerifyIo(_) => aw::pack::verify_io(0, b.get(at), |c| f(c)),
                _ => aw::pack::refresh(0, |c| f(c)),
            };
            match inst.start(slot, bufs, pack, lease) {
                Started::Done(status) => status,
                Started::Need(c) => {
                    chain = Some(c);
                    Status::NEED
                }
            }
        });
        for i in 1..=16 {
            let Some(c) = chain.as_mut() else { break };
            let results = answer(&need);
            let mut done = false;
            need = cross(&mut log, &format!("{label}.{n}.{i}"), |lease| {
                match c.resume(results, lease) {
                    Resumed::Need => Status::NEED,
                    Resumed::Done(status, _) => {
                        done = true;
                        status
                    }
                }
            });
            if done {
                chain = None;
            }
        }
    }
    log
}

/// One NEED_RES record as core's need router writes it: `op`, `status`, `a`, data0, then data1's header pairs (a
/// non-OK answer carries only its status). Every field native-endian, the record padded to 8.
pub fn need_res(op: u32, status: u32, a: u64, data0: &[u8], pairs1: &[(&str, &[u8])]) -> Vec<u8> {
    let ok = status == 0;
    let mut data1 = Vec::new();
    for (name, value) in pairs1.iter().filter(|_| ok) {
        let body = 8 + name.len() + value.len();
        data1.extend_from_slice(&tag::PAIR.to_ne_bytes());
        data1.extend_from_slice(&[0, 0]);
        data1.extend_from_slice(&(body as u32).to_ne_bytes());
        data1.extend_from_slice(&(name.len() as u32).to_ne_bytes());
        data1.extend_from_slice(&[0; 4]);
        data1.extend_from_slice(name.as_bytes());
        data1.extend_from_slice(value);
        data1.resize(data1.len().next_multiple_of(8), 0);
    }
    let (a, data0) = if ok { (a, data0) } else { (0, &[][..]) };
    let mut out = Vec::new();
    out.extend_from_slice(&tag::NEED_RES.to_ne_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&((40 + data0.len() + data1.len()) as u32).to_ne_bytes());
    for word in [op, status] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for word in [a, 0] {
        out.extend_from_slice(&word.to_ne_bytes());
    }
    for len in [data0.len(), data1.len()] {
        out.extend_from_slice(&(len as u32).to_ne_bytes());
    }
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(data0);
    out.extend_from_slice(&data1);
    out.resize(out.len().next_multiple_of(8), 0);
    out
}
