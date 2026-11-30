// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The wire golden recorder for an auth image (test code; the engine's busbar-plugin-test `golden::auth`, which this
//! repository does not link): drives the linked image through its real entries, the crossings core makes, and
//! records every answer byte for byte, one line per crossing: `<label> <status> <hex>`. Equal transcripts are
//! identical wire bytes. NEEDs are answered by the caller (`answer` builds one NEED_RES block); each step is
//! recorded. Host crypto is a deterministic stand-in (see `Fixed`): a transcript never depends on keys or
//! randomness, and a test can build the digest a setting must hold by hand.

use std::fmt::Write as _;

use busbar_plugin_sdk::auth as aw;
use busbar_plugin_sdk::ffi::header::OPEN_DRY_RUN;
use busbar_plugin_sdk::ffi::host::{ChainBufs, OpenAnswer, OutLease, Resumed, Started};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::LinkedPlugin;
use busbar_plugin_sdk::host::{alg, Host};
use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
use busbar_plugin_sdk::types::{Call, Status};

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
    for b in &recorded(label, &bytes) {
        let _ = write!(log, "{b:02x}");
    }
    log.push('\n');
    bytes
}

/// The answer as recorded. An `open` answer's INSTANCE record body is the boxed instance's heap address (a per-run
/// handle), so it is written as a fixed zero placeholder; the records are parsed and every other byte is kept.
fn recorded(label: &str, answer: &[u8]) -> Vec<u8> {
    let mut bytes = answer.to_vec();
    if label != "open" && !label.starts_with("open.") {
        return bytes;
    }
    let mut at = 0;
    while let Some((rec_tag, len)) = record_head(&bytes, at) {
        let body = at + 8;
        if rec_tag == busbar_plugin_sdk::records::tag::INSTANCE && len == 8 {
            if let Some(inst) = bytes.get_mut(body..body + 8) {
                inst.fill(0);
            }
        }
        at = body + len.next_multiple_of(8);
    }
    bytes
}

/// The record head at `at` (tag u16, reserved u16, body length u32; native-endian): its tag and body length.
fn record_head(bytes: &[u8], at: usize) -> Option<(u16, usize)> {
    let rec_tag = u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
    let len = u32::from_ne_bytes(bytes.get(at + 4..at + 8)?.try_into().ok()?);
    Some((rec_tag, usize::try_from(len).ok()?))
}
/// One crossing of an auth transcript.
pub enum AuthCall {
    /// The async `login` at a step, over its request records, as core encodes them.
    Login(u32, Vec<u8>),
}

/// An auth image's transcript: describe; check, then open, with `settings`; then each of `calls`, answering each
/// NEED step of an async one (and of an open that asks NEEDs) with `answer(need records)`.
pub fn auth(
    plugin: &'static LinkedPlugin,
    settings: &[u8],
    calls: &[AuthCall],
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
        let AuthCall::Login(step, request) = call;
        let (label, slot) = ("login", aw::slot::login);
        let mut bufs = ChainBufs::new();
        let at = bufs.push(request.clone());
        let mut chain = None;
        let mut need = cross(&mut log, &format!("{label}.{n}"), |lease| {
            let pack = |b: &ChainBufs, f: &mut dyn FnMut(&Call<'_>) -> Status| {
                aw::pack::login(0, *step, b.get(at), |c| f(c))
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
