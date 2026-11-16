// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The secret bytes one login holds: the user's password, the service account's password and the BIND
//! message that carries one of them. Wiped when the holder drops, never printed.
//!
//! Core owns the transport policy (a plaintext directory is refused by core before a byte is sent, TRANSPORT-
//! SECURITY-POLICY), so a password needs no secure-connection flag of its own: it is plain bytes held in a block
//! that is zeroed on drop, handed to the connection Need as it is, and never given a `Debug`, `Display` or `Clone`.

use zeroize::Zeroize;

/// Bytes that are wiped when dropped.
pub(crate) struct Secret(Vec<u8>);

impl Secret {
    /// Holds `bytes` as they are (no copy).
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// An empty holder (no password).
    pub(crate) fn empty() -> Self {
        Self(Vec::new())
    }

    /// A holder of a copy of `bytes`.
    pub(crate) fn copied(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }

    /// How many bytes are held.
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// Nothing is held.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The held bytes, for the one place that writes them to the connection.
    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The held text, when it is UTF-8.
    pub(crate) fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    /// The block a message is built into (reserve its whole size first: a regrowth would leave an unwiped copy).
    pub(crate) fn buffer(&mut self) -> &mut Vec<u8> {
        &mut self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}
