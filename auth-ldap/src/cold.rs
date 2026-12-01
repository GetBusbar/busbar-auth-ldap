// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The login path's cold code, outside the request-path marker: the text of a failure, built only once an
//! operation has already failed, and the one case fold std alone can make. Every fn is out of line
//! (`#[cold]`) and loops over nothing; the request path ([`crate::login`], [`crate::conversation`]) calls in.

use core::fmt;

use crate::{codec, BindError, Io};

/// The words of a failure as the owned text an [`Io::Failed`] or a wire error carries: built once, when an
/// operation has already failed, written straight into the one String it is carried in.
#[cold]
pub(crate) fn error_text(failure: &(impl fmt::Display + ?Sized)) -> String {
    use std::fmt::Write as _;
    let mut text = String::new();
    // Writing into a String cannot fail.
    let _ = write!(text, "{failure}");
    text
}

/// `<ctx>: <text>` for a failed operation; a directory-refused search is its result code and name.
#[cold]
pub(crate) fn operation_error(e: Io, operation: &'static str, ctx: &dyn fmt::Display) -> BindError {
    match e {
        Io::Need(error) => BindError::Need { operation, error },
        Io::Failed(e) => BindError::Directory(error_text(&format_args!("{ctx}: {e}"))),
        Io::Refused(rc) => BindError::Directory(error_text(&format_args!(
            "{ctx}: rc={rc} ({})",
            codec::rc_name(rc)
        ))),
    }
}

/// A bind (`service bind`, `user bind`) the directory answered with a failing result code.
#[cold]
pub(crate) fn bind_rejected(bind: &str, rc: u32) -> BindError {
    BindError::Directory(error_text(&format_args!(
        "{bind} rejected (rc={rc} {})",
        codec::rc_name(rc)
    )))
}

/// A base-scope group read that answered more than the one entry it names.
#[cold]
pub(crate) fn multiple_entries() -> BindError {
    BindError::Directory(error_text(
        "group read: base-scope search returned multiple entries",
    ))
}

/// `s` lowered by `str::to_lowercase`, for text holding a capital sigma: its final-sigma rule reads the
/// letters around it by Unicode tables std alone carries.
#[cold]
pub(crate) fn sigma_folded(s: &str) -> String {
    s.to_lowercase()
}
