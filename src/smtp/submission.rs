use super::{
    Server, codec,
    session::{Channel, reply},
};
use crate::{Error, Result, config::address, storage::Submission};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{
    collections::HashMap,
    io,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Default)]
pub(super) struct Throttle {
    failures: Mutex<HashMap<String, (Instant, u32)>>,
    hashing: Arc<tokio::sync::Mutex<()>>,
}
type Secret = Zeroizing<String>;

// A client network may wait up to about 17 minutes between guesses. An account
// waits at most 32 seconds, so guessing from many networks cannot lock its
// owner out for long.
const MAX_DOUBLINGS: [u32; 2] = [12, 7];
const FORGET: Duration = Duration::from_secs(3600);
fn backoff(failures: u32, max_doublings: u32) -> Duration {
    Duration::from_millis(250 << failures.min(max_doublings))
}
async fn challenge(io: &mut Channel, question: &str) -> io::Result<Secret> {
    reply(io, question).await?;
    let mut raw = Zeroizing::new(Vec::new());
    codec::line(io, &mut raw, 2048, 60).await?;
    Ok(Zeroizing::new(
        String::from_utf8_lossy(&raw[..raw.len() - 2]).into_owned(),
    ))
}
fn decode(raw: &str) -> Option<Secret> {
    Some(Zeroizing::new(
        String::from_utf8(STANDARD.decode(raw).ok()?).ok()?,
    ))
}
/// RFC 4616 PLAIN without an authorization identity.
pub(super) fn plain(value: &str) -> Option<(Secret, Secret)> {
    let mut parts = value.split('\0');
    if let (Some(""), Some(user), Some(password), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    {
        return Some((Zeroizing::new(user.into()), Zeroizing::new(password.into())));
    }
    None
}
#[cfg(feature = "fuzzing")]
pub(super) fn decode_plain(raw: &str) -> Option<(Secret, Secret)> {
    plain(&decode(raw)?)
}
async fn credentials(io: &mut Channel, arg: &str) -> io::Result<Option<(Secret, Secret)>> {
    let (mechanism, data) = arg.split_once(' ').unwrap_or((arg, ""));
    let prompt = if mechanism.eq_ignore_ascii_case("PLAIN") {
        "334 "
    } else {
        "334 VXNlcm5hbWU6"
    };
    let raw = if data.is_empty() {
        challenge(io, prompt).await?
    } else {
        Zeroizing::new(data.into())
    };
    let Some(value) = decode(&raw) else {
        return Ok(None);
    };
    if mechanism.eq_ignore_ascii_case("PLAIN") {
        return Ok(plain(&value));
    } else if let Some(password) = decode(&challenge(io, "334 UGFzc3dvcmQ6").await?) {
        return Ok(Some((value, password)));
    }
    Ok(None)
}

pub(super) async fn authenticate(
    server: &Server,
    io: &mut Channel,
    peer: IpAddr,
    arg: &str,
    session: &mut Option<(i64, i64)>,
) -> io::Result<&'static str> {
    let method = arg.split(' ').next().unwrap_or("");
    if !method.eq_ignore_ascii_case("plain") && !method.eq_ignore_ascii_case("login") {
        return Ok("504 5.5.4 Unsupported mechanism");
    }
    let Some((user, secret)) = credentials(io, arg).await? else {
        return Ok("501 5.5.2 Invalid authentication response");
    };
    match verify(server, peer, user, secret).await {
        Ok(Some(auth)) => {
            *session = Some(auth);
            Ok("235 2.7.0 Authenticated")
        }
        Ok(None) => Ok("535 5.7.8 Authentication failed"),
        Err(_) => Ok("454 4.7.0 Authentication temporarily unavailable"),
    }
}

pub(crate) async fn verify(
    server: &Server,
    peer: IpAddr,
    user: Secret,
    secret: Secret,
) -> Result<Option<(i64, i64)>> {
    let keys = [
        super::network(peer).to_string(),
        address(&user).unwrap_or_default(),
    ];

    {
        let Ok(mut failures) = server.auth.failures.lock() else {
            return Err(Error::Busy);
        };
        failures.retain(|_, (last, _)| last.elapsed() < FORGET);
        if keys.iter().zip(MAX_DOUBLINGS).any(|(k, cap)| {
            failures
                .get(k)
                .is_some_and(|(when, n)| when.elapsed() < backoff(*n, cap))
        }) {
            return Err(Error::Busy);
        }
    }
    let Ok(permit) = server.auth.hashing.clone().try_lock_owned() else {
        return Err(Error::Busy);
    };
    let check = server.writer.run(move |s| {
        let _guard = permit;
        s.authenticate(&user, &secret)
    });
    match tokio::time::timeout(Duration::from_secs(10), check).await {
        Ok(Ok(Some(auth))) => {
            if let Ok(mut f) = server.auth.failures.lock() {
                f.remove(&keys[1]);
            }
            Ok(Some(auth))
        }
        Ok(Ok(None)) => {
            if let Ok(mut f) = server.auth.failures.lock() {
                for key in keys {
                    if f.len() >= 4096 {
                        f.retain(|_, (last, _)| last.elapsed() < Duration::from_secs(30));
                    }
                    if f.len() < 4096 || f.contains_key(&key) {
                        let entry = f.entry(key).or_insert((Instant::now(), 0));
                        *entry = (Instant::now(), entry.1.saturating_add(1));
                    }
                }
            }
            Ok(None)
        }
        _ => Err(Error::Busy),
    }
}

// Require the parser and a conservative single-mailbox grammar to agree.
// A forgiving MIME parser alone may ignore a second malformed address.
pub(super) fn author(value: &str) -> Result<String> {
    let mailbox = if let Some((display, addr)) = value.split_once('<') {
        let name = display.trim();
        let valid = if name.starts_with('"') {
            name.len() >= 2 && name.ends_with('"') && !name[1..name.len() - 1].contains(['"', '\\'])
        } else {
            !name.contains(['@', ',', '"', ';', ':', '(', ')', '>', '[', ']', '\\'])
        };
        if !valid {
            return Err(Error::Auth);
        }
        addr.strip_suffix('>').ok_or(Error::Auth)?
    } else {
        value
    };
    let canonical = address(mailbox).map_err(|_| Error::Auth)?;
    let field = format!("From: {value}\r\n\r\n");
    let message = mail_parser::MessageParser::default()
        .parse_headers(&field)
        .ok_or(Error::Auth)?;
    let list = message.from().ok_or(Error::Auth)?;
    if list.mailboxes().count() != 1 || list.first().and_then(|v| v.address()) != Some(mailbox) {
        return Err(Error::Auth);
    }
    Ok(canonical)
}

fn valid_id(value: &str) -> bool {
    let Some((left, right)) = value
        .strip_prefix('<')
        .and_then(|v| v.strip_suffix('>'))
        .and_then(|v| v.split_once('@'))
    else {
        return false;
    };
    value.len() <= 512
        && [left, right].iter().all(|s| {
            s.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
            })
        })
}

pub(super) fn headers(
    sub: &mut Submission,
    raw: &[u8],
    host: &str,
    id: &str,
    date: &str,
) -> Result<Vec<u8>> {
    if !raw.is_ascii()
        || raw
            .iter()
            .any(|b| !matches!(*b, b'\t' | b'\r' | b'\n' | 32..=126))
    {
        return Err(Error::Auth);
    }
    let text = std::str::from_utf8(raw).map_err(|_| Error::Auth)?;
    let mut lines = text.split_inclusive("\r\n").peekable();
    let mut result = Vec::new();
    let (mut from, mut sender, mut dated) = (false, false, false);
    while let Some(line) = lines.next() {
        if line == "\r\n" {
            break;
        }
        let (name, value) = line.split_once(':').ok_or(Error::Auth)?;
        let mut field = String::from(line);
        let mut unfolded = value.trim_end_matches("\r\n").to_owned();
        while let Some(cont) = lines.next_if(|l| l.starts_with([' ', '\t'])) {
            field.push_str(cont);
            unfolded.push_str(cont.trim_end_matches("\r\n"));
        }
        let value = unfolded.trim();
        match name.to_ascii_lowercase().as_str() {
            "bcc" | "return-path" | "authentication-results" => continue,
            "from" if !from => {
                from = true;
                sub.authors.push(author(value)?);
            }
            "sender" if !sender => {
                sender = true;
                sub.authors.push(author(value)?);
            }
            "date" if !dated && chrono::DateTime::parse_from_rfc2822(value).is_ok() => dated = true,
            "message-id" if sub.header_id.is_empty() && valid_id(value) => {
                sub.header_id = value.into()
            }
            "from" | "sender" | "date" | "message-id" => return Err(Error::Auth),
            n if n.starts_with("resent-") => return Err(Error::Auth),
            _ => {}
        }
        result.extend_from_slice(field.as_bytes());
    }
    if !from {
        return Err(Error::Auth);
    }
    if !dated {
        result.extend_from_slice(format!("Date: {date}\r\n").as_bytes());
    }
    if sub.header_id.is_empty() {
        sub.header_id = format!("<{id}@{host}>");
        result.extend_from_slice(format!("Message-ID: {}\r\n", sub.header_id).as_bytes());
    }
    result.extend_from_slice(b"\r\n");
    Ok(result)
}

#[test]
fn fuzz_smoke_submission_and_envelopes() {
    crate::corpus::cases(
        &[
            b"EHLO a.test\r\n",
            b"MAIL FROM:<a@one.test> SIZE=22\r\n",
            b"RCPT TO:<recipient@other.test>\r\n",
            b"AUTH PLAIN AHVzZXIAcGFzcw==\r\n",
            b"DATA\r\n",
            b"From: A <a@one.test>\r\nBcc: hidden@one.test\r\n\tmore\r\n\r\n",
            b"AHVzZXIAcGFzcw==",
        ],
        |raw| {
            for ext in [true, false] {
                if let Ok(
                    codec::Command::Recipient(path) | codec::Command::Mail { from: path, .. },
                ) = codec::parse(raw, ext)
                {
                    assert!(!path.contains(['\r', '\n', '\0']));
                }
            }
            if let Ok(s) = std::str::from_utf8(raw) {
                let _ = decode(s);
                let _ = author(s);
            }
            let mut ctx = Submission {
                session: (1, 1),
                from: "a@one.test".into(),
                authors: vec![],
                header_id: String::new(),
                remote: vec![],
                eight_bit: false,
            };
            if let Ok(h) = headers(
                &mut ctx,
                raw,
                "mail.test",
                "abc",
                "Wed, 1 Jan 2025 12:00:00 +0000",
            ) {
                assert!(h.ends_with(b"\r\n\r\n"));
                assert!(!ctx.authors.is_empty());
            }
        },
    );
}

#[tokio::test]
async fn saturated_auth_rejects_burst_without_queueing_hashes() {
    let lab = super::tests::Lab::new();
    let gate = lab.server.auth.hashing.lock().await;
    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..48 {
        let server = lab.server.clone();
        requests.spawn(async move {
            verify(
                &server,
                "192.0.2.1".parse().unwrap(),
                Zeroizing::new("a@one.test".into()),
                Zeroizing::new("synthetic".into()),
            )
            .await
        });
    }
    while let Some(result) = requests.join_next().await {
        assert!(matches!(result.unwrap(), Err(Error::Busy)));
    }
    drop(gate);
    assert!(lab.server.auth.failures.lock().unwrap().is_empty());
}

#[cfg(test)]
#[test]
fn backoff_caps_differ_for_networks_and_accounts() {
    assert_eq!(backoff(0, MAX_DOUBLINGS[0]), Duration::from_millis(250));
    assert_eq!(
        backoff(40, MAX_DOUBLINGS[0]),
        Duration::from_millis(1_024_000)
    );
    assert_eq!(backoff(40, MAX_DOUBLINGS[1]), Duration::from_secs(32));
    assert!(FORGET > backoff(u32::MAX, MAX_DOUBLINGS[0]));
}
