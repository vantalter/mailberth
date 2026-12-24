//! Entry points for coverage-guided fuzzing of untrusted client input.
//! Built only with the `fuzzing` feature. Each function must never panic.
use super::{codec, submission};
use crate::storage::Submission;

/// One SMTP command line, as read from a client.
pub fn command(line: &[u8]) {
    let _ = codec::parse(line, true);
    let _ = codec::parse(line, false);
}

/// The base64 response to AUTH PLAIN.
pub fn auth_plain(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = submission::decode_plain(text);
    }
}

/// A From header value checked against the authorized sender.
pub fn author(data: &[u8]) {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = submission::author(text);
    }
}

/// The header block of a submitted message, before rewriting.
pub fn headers(raw: &[u8]) {
    let mut sub = Submission {
        session: (1, 1),
        from: "a@one.test".into(),
        authors: vec![],
        header_id: String::new(),
        remote: vec!["remote@elsewhere.test".into()],
        eight_bit: false,
    };
    let _ = submission::headers(
        &mut sub,
        raw,
        "mail.example.test",
        "<fuzz@one.test>",
        "Thu, 24 Dec 2026 00:00:00 +0000",
    );
}
