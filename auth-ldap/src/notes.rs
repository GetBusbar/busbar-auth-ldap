// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The diagnostic lines one login produces. A plugin has no log sink of its own: it hands each line to the host
//! (`HostExt::log`), which attributes and scrubs it (IF §12.16). The logic collects its lines here, in the order
//! they happened, and the entry points write them out when the login ends, so the logic stays host-free and its
//! tests read the lines directly.

use core::fmt::Arguments;

use busbar_plugin_abi::host::{level, HostExt};

/// One collected line: the host's log level and the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Note {
    pub(crate) level: u32,
    pub(crate) text: String,
}

/// The lines of one login, in order, and the buffer its group mapping unescapes a CN into.
#[derive(Debug, Default)]
pub(crate) struct Notes {
    lines: Vec<Note>,
    /// The login's one CN buffer, cleared per group value and kept for the next.
    cn: String,
}

/// The most lines one login keeps: a hostile directory cannot grow the list without bound.
const MAX_NOTES: usize = 256;

impl Notes {
    /// A line `ldap <reason>: <text>` at `level`.
    fn put(&mut self, level: u32, reason: &str, text: Arguments<'_>) {
        if self.lines.len() < MAX_NOTES {
            self.lines.push(Note {
                level,
                text: format!("ldap {reason}: {text}"),
            });
        }
    }

    pub(crate) fn warn(&mut self, reason: &str, text: Arguments<'_>) {
        self.put(level::WARN, reason, text);
    }

    pub(crate) fn info(&mut self, reason: &str, text: Arguments<'_>) {
        self.put(level::INFO, reason, text);
    }

    pub(crate) fn debug(&mut self, reason: &str, text: Arguments<'_>) {
        self.put(level::DEBUG, reason, text);
    }

    /// The login's CN buffer: the group mapping unescapes CNs into it ([`crate::groups::roles_of`]).
    pub(crate) fn cn_buffer(&mut self) -> &mut String {
        &mut self.cn
    }

    /// Appends another login stage's lines, within the same bound.
    pub(crate) fn absorb(&mut self, other: Notes) {
        if self.lines.is_empty() {
            self.lines = other.lines;
        } else {
            self.lines
                .extend(other.lines.into_iter().take(MAX_NOTES - self.lines.len()));
        }
    }

    /// The collected lines.
    #[cfg(test)]
    pub(crate) fn lines(&self) -> &[Note] {
        &self.lines
    }

    /// Whether any line contains `text` (the tests' question).
    #[cfg(test)]
    pub(crate) fn contains(&self, text: &str) -> bool {
        self.lines.iter().any(|n| n.text.contains(text))
    }

    /// How many lines contain `text` (the tests' question).
    #[cfg(test)]
    pub(crate) fn count(&self, text: &str) -> usize {
        self.lines.iter().filter(|n| n.text.contains(text)).count()
    }

    /// Writes every line to the host and empties the list.
    pub(crate) fn flush(&mut self, host: &impl HostExt) {
        for note in self.lines.drain(..) {
            host.log(note.level, &note.text);
        }
    }
}
