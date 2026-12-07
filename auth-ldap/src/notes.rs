// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The diagnostic lines one login produces. A plugin has no log sink of its own: it hands each line to the host
//! (`HostExt::log`), which attributes and scrubs it (IF §12.16). The logic collects its lines here, in the order
//! they happened, and the entry points write them out when the login ends, so the logic stays host-free and its
//! tests read the lines directly. The lines of one login share one text buffer.

use core::fmt::{Arguments, Write as _};

use busbar_plugin_sdk::host::{level, HostExt};

/// One collected line: the host's log level and the text (the tests' view of a line).
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Note {
    pub(crate) level: u32,
    pub(crate) text: String,
}

/// One line's place in the shared text: its level, and where it ends (it starts where the one before ends).
#[derive(Debug, Clone, Copy)]
struct Line {
    level: u32,
    end: usize,
}

/// The lines of one login, in order, and the buffer its group mapping unescapes a CN into.
#[derive(Debug, Default)]
pub(crate) struct Notes {
    /// Every line's text, back to back: the login's one text buffer.
    text: String,
    lines: Vec<Line>,
    /// The login's one CN buffer, cleared per group value and kept for the next.
    cn: String,
}

/// The most lines one login keeps: a hostile directory cannot grow the list without bound.
const MAX_NOTES: usize = 256;

/// What the login's text buffer is reserved to when its first line is written: room for the handful of lines a
/// login makes.
const TEXT_BLOCK: usize = 1024;

impl Notes {
    /// A line `ldap <reason>: <text>` at `level`.
    fn put(&mut self, level: u32, reason: &str, text: Arguments<'_>) {
        if self.lines.len() < MAX_NOTES {
            if self.text.capacity() == 0 {
                #[cfg(test)]
                crate::counts::copy();
                self.text.reserve(TEXT_BLOCK);
            }
            // Writing into a String cannot fail.
            let _ = write!(self.text, "ldap {reason}: {text}");
            self.lines.push(Line {
                level,
                end: self.text.len(),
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

    /// The login's CN buffer: the group mapping unescapes each CN into it ([`crate::Identity::map_roles`]).
    pub(crate) fn cn_buffer(&mut self) -> &mut String {
        &mut self.cn
    }

    /// Appends another login stage's lines, within the same bound.
    pub(crate) fn absorb(&mut self, other: Notes) {
        if other.lines.is_empty() {
            return;
        }
        if self.lines.is_empty() {
            // Nothing written here yet: the other stage's text buffer becomes this one.
            self.text = other.text;
            self.lines = other.lines;
            return;
        }
        let mut start = 0;
        for line in other.lines {
            if self.lines.len() >= MAX_NOTES {
                break;
            }
            self.text.push_str(&other.text[start..line.end]);
            self.lines.push(Line {
                level: line.level,
                end: self.text.len(),
            });
            start = line.end;
        }
    }

    /// The text of each collected line, in order (the tests' view).
    #[cfg(test)]
    fn texts(&self) -> impl Iterator<Item = &str> {
        let mut start = 0;
        self.lines.iter().map(move |line| {
            let text = &self.text[start..line.end];
            start = line.end;
            text
        })
    }

    /// The collected lines.
    #[cfg(test)]
    pub(crate) fn lines(&self) -> Vec<Note> {
        self.lines
            .iter()
            .zip(self.texts())
            .map(|(line, text)| Note {
                level: line.level,
                text: String::from(text),
            })
            .collect()
    }

    /// Whether any line contains `text` (the tests' question).
    #[cfg(test)]
    pub(crate) fn contains(&self, text: &str) -> bool {
        self.texts().any(|line| line.contains(text))
    }

    /// How many lines contain `text` (the tests' question).
    #[cfg(test)]
    pub(crate) fn count(&self, text: &str) -> usize {
        self.texts().filter(|line| line.contains(text)).count()
    }

    /// Writes every line to the host and empties the list.
    pub(crate) fn flush(&mut self, host: &impl HostExt) {
        let mut start = 0;
        for line in self.lines.drain(..) {
            host.log(line.level, &self.text[start..line.end]);
            start = line.end;
        }
        self.text.clear();
    }
}
