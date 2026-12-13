use super::{Error, Result};
use crate::storage::imap::Folder;
use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use imap_codec::imap_types::mailbox::{ListMailbox, Mailbox};
use std::collections::BTreeMap;

pub(super) fn encode(name: &str) -> String {
    let mut result = String::new();
    let mut wide = Vec::new();
    let flush = |result: &mut String, wide: &mut Vec<u8>| {
        if !wide.is_empty() {
            result.push('&');
            result.push_str(&STANDARD_NO_PAD.encode(&*wide).replace('/', ","));
            result.push('-');
            wide.clear();
        }
    };
    for c in name.chars() {
        if (' '..='~').contains(&c) {
            flush(&mut result, &mut wide);
            result.push(c);
            if c == '&' {
                result.push('-');
            }
        } else {
            for w in c.encode_utf16(&mut [0; 2]) {
                wide.extend_from_slice(&w.to_be_bytes());
            }
        }
    }
    flush(&mut result, &mut wide);
    result
}
fn decode(bytes: &[u8]) -> Result<String> {
    let bad = || Error::Invalid("mailbox encoding");
    if bytes.len() > 1024 || !bytes.iter().all(|b| matches!(b, 32..=126)) {
        return Err(bad());
    }
    let original = std::str::from_utf8(bytes).map_err(|_| bad())?;
    let mut s = original;
    let mut out = String::new();
    while let Some((direct, rest)) = s.split_once('&') {
        out.push_str(direct);
        let (body, end) = rest.split_once('-').ok_or_else(bad)?;
        if body.is_empty() {
            out.push('&');
        } else {
            let bytes = STANDARD_NO_PAD
                .decode(body.replace(',', "/"))
                .map_err(|_| bad())?;
            if bytes.len() % 2 != 0 {
                return Err(bad());
            }
            let words = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|v| u16::from_be_bytes([v[0], v[1]]))
                .collect::<Vec<_>>();
            out.push_str(&String::from_utf16(&words).map_err(|_| bad())?);
        }
        s = end;
    }
    out.push_str(s);
    if out.chars().any(char::is_control) || encode(&out) != original {
        return Err(bad());
    }
    if out.eq_ignore_ascii_case("inbox") {
        out = "INBOX".into();
    }
    Ok(out)
}
fn raw(m: &Mailbox<'_>) -> Result<String> {
    match m {
        Mailbox::Inbox => Ok("INBOX".into()),
        Mailbox::Other(v) => decode(v.as_ref()),
    }
}
pub(super) fn name(m: &Mailbox<'_>) -> Result<String> {
    let n = raw(m)?;
    let n = n.strip_suffix('/').unwrap_or(&n);
    if n.len() > 255
        || n.split('/').count() > 16
        || n.split('/').any(|p| matches!(p, "" | "." | ".."))
    {
        return Err(Error::Invalid("mailbox"));
    }
    Ok(n.into())
}
pub(super) fn quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

// Dynamic programming keeps repeated LIST wildcards polynomial.
fn matches(pattern: &str, name: &str) -> bool {
    let text = name.chars().collect::<Vec<_>>();
    let mut ok = vec![false; text.len() + 1];
    ok[0] = true;
    for p in pattern.chars() {
        if p == '*' || p == '%' {
            for (i, c) in text.iter().enumerate() {
                ok[i + 1] |= ok[i] && (p == '*' || *c != '/');
            }
        } else {
            for i in (0..text.len()).rev() {
                ok[i + 1] = ok[i] && text[i] == p;
            }
            ok[0] = false;
        }
    }
    ok[text.len()]
}
pub(super) fn list(
    folders: Vec<Folder>,
    reference: &Mailbox<'_>,
    wild: &ListMailbox<'_>,
    sub: bool,
) -> Result<String> {
    let reference = raw(reference)?;
    let pattern = decode(match wild {
        ListMailbox::Token(v) => v.as_ref(),
        ListMailbox::String(v) => v.as_ref(),
    })?;
    let kind = if sub { "LSUB" } else { "LIST" };
    if pattern.is_empty() {
        return Ok(format!("* {kind} (\\Noselect) \"/\" \"\"\r\n"));
    }
    let base = reference
        .rsplit_once('/')
        .map(|(base, _)| format!("{base}/"))
        .unwrap_or_default();
    let pattern = format!("{base}{pattern}");
    if pattern.len() > 256 {
        return Err(Error::Invalid("LIST pattern"));
    }
    let mut names = BTreeMap::new();
    for f in folders {
        if if sub { !f.subscribed } else { !f.exists } {
            continue;
        }
        if !sub || pattern.ends_with('%') {
            for (index, _) in f.name.match_indices('/') {
                names
                    .entry(f.name[..index].to_owned())
                    .or_insert("\\Noselect".to_string());
            }
        }
        names.insert(
            f.name,
            if !f.exists {
                "\\Noselect".into()
            } else if sub {
                String::new()
            } else {
                f.special.unwrap_or_default()
            },
        );
    }
    let mut result = String::new();
    for (n, attr) in names {
        if matches(&pattern, &n) {
            result.push_str(&format!(
                "* {kind} ({attr}) \"/\" {}\r\n",
                quote(&encode(&n))
            ));
            if result.len() > 1024 * 1024 {
                return Err(Error::Busy);
            }
        }
    }
    Ok(result)
}

#[test]
fn unicode_and_patterns() {
    assert_eq!(encode("台北&"), "&U,BTFw-&-");
    for text in ["台北", "日本語/🎯", "foo & bar"] {
        assert_eq!(decode(encode(text).as_bytes()).unwrap(), text);
    }
    for bad in ["&", "&AA-", "&AGE-", "&AAo-", "&2AA-"] {
        assert!(decode(bad.as_bytes()).is_err());
    }
    assert!(!matches("%", "a/b"));
    assert!(matches("*%/b", "a/b"));
}
