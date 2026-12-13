use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt},
    time::timeout,
};

pub(super) const SYNTAX: &str = "501 5.5.2 Invalid syntax";
pub(super) const PARAM: &str = "555 5.5.4 Unsupported parameter";

pub(super) enum Command {
    Greeting {
        host: String,
        extended: bool,
    },
    Mail {
        from: String,
        size: Option<u64>,
        eight_bit: bool,
    },
    Recipient(String),
    Data,
    Reset,
    StartTls,
    Quit,
    Noop,
    Verify,
}

/// Reuse a small buffer, even when a peer never sends LF.
pub(crate) async fn line(
    reader: &mut (impl AsyncBufRead + Unpin),
    out: &mut Vec<u8>,
    max: usize,
    seconds: u64,
) -> io::Result<()> {
    out.clear();
    timeout(Duration::from_secs(seconds), async {
        loop {
            let bytes = reader.fill_buf().await?;
            if bytes.is_empty() {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let end = bytes.iter().position(|&c| c == b'\n');
            let n = end.map_or(bytes.len(), |i| i + 1);
            if out.len() + n > max {
                return Err(io::ErrorKind::InvalidData.into());
            }
            out.extend_from_slice(&bytes[..n]);
            reader.consume(n);
            if end.is_some() {
                let Some(content) = out.strip_suffix(b"\r\n") else {
                    return Err(io::ErrorKind::InvalidData.into());
                };
                if content.contains(&b'\r') || content.contains(&0) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                return Ok(());
            }
        }
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

fn valid_host(host: &str) -> bool {
    if let Some(literal) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        return literal.parse::<Ipv4Addr>().is_ok()
            || (literal
                .get(..5)
                .is_some_and(|s| s.eq_ignore_ascii_case("IPv6:"))
                && literal[5..].parse::<Ipv6Addr>().is_ok());
    }
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn path(raw: &str, mail: bool) -> Result<String, &'static str> {
    if raw.len() > 254 {
        return Err(SYNTAX);
    }
    if mail && raw.is_empty() {
        return Ok(String::new());
    }
    if !mail && raw.eq_ignore_ascii_case("postmaster") {
        return Ok(raw.into());
    }
    let (local, domain) = raw.rsplit_once('@').ok_or(SYNTAX)?;
    if !valid_host(domain) || local.is_empty() || local.len() > 64 || local.ends_with('.') {
        return Err(SYNTAX);
    }
    // Let the protocol parser handle quoted locals and escapes. Validate
    // address literals separately, as they are outside the crate's atom syntax.
    let verb = if mail { "MAIL FROM" } else { "RCPT TO" };
    let text = format!("{verb}:<{raw}>\r\n");
    if !domain.starts_with('[') {
        let parsed = smtp_proto::Request::parse(&mut text.as_bytes().iter()).map_err(|_| SYNTAX)?;
        if !matches!(
            parsed,
            smtp_proto::Request::Mail { .. } | smtp_proto::Request::Rcpt { .. }
        ) {
            return Err(SYNTAX);
        }
    }
    if local.starts_with('"') {
        if local.len() < 2 || !local.ends_with('"') {
            return Err(SYNTAX);
        }
        let mut bytes = local[1..local.len() - 1].bytes();
        while let Some(c) = bytes.next() {
            if c == b'"' || (c == b'\\' && bytes.next().is_none()) {
                return Err(SYNTAX);
            }
        }
    } else if local.starts_with('.')
        || local.contains("..")
        || local
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !b".!#$%&'*+-/=?^_`{|}~".contains(&b))
    {
        return Err(SYNTAX);
    }
    Ok(raw.to_owned())
}

fn envelope(arg: &str, mail: bool, extended: bool) -> Result<Command, &'static str> {
    let prefix = if mail { "FROM:<" } else { "TO:<" };
    if !arg
        .get(..prefix.len())
        .is_some_and(|a| a.eq_ignore_ascii_case(prefix))
    {
        return Err(SYNTAX);
    }
    let (raw, tail) = arg[prefix.len()..].rsplit_once('>').ok_or(SYNTAX)?;
    let address = path(raw, mail)?;
    if !mail {
        return if tail.is_empty() {
            Ok(Command::Recipient(address))
        } else {
            Err(PARAM)
        };
    }
    let (mut size, mut body) = (None, None);
    if !tail.is_empty() {
        if !extended {
            return Err(PARAM);
        }
        for token in tail.strip_prefix(' ').ok_or(SYNTAX)?.split(' ') {
            let (key, value) = token.split_once('=').ok_or(PARAM)?;
            if key.eq_ignore_ascii_case("SIZE") && size.is_none() {
                if value.len() > 20 || !value.bytes().all(|c| c.is_ascii_digit()) {
                    return Err(SYNTAX);
                }
                size = Some(value.parse().map_err(|_| SYNTAX)?);
            } else if key.eq_ignore_ascii_case("BODY") && body.is_none() {
                body = Some(match value.to_ascii_uppercase().as_str() {
                    "7BIT" => false,
                    "8BITMIME" => true,
                    _ => return Err(PARAM),
                });
            } else {
                return Err(PARAM);
            }
        }
    }
    Ok(Command::Mail {
        from: address,
        size,
        eight_bit: body.unwrap_or(false),
    })
}

pub(super) fn parse(line: &[u8], extended: bool) -> Result<Command, &'static str> {
    let raw = line.strip_suffix(b"\r\n").ok_or(SYNTAX)?;
    if !raw.iter().all(|b| matches!(b, 32..=126)) {
        return Err(SYNTAX);
    }
    let text = std::str::from_utf8(raw).map_err(|_| SYNTAX)?;
    let (verb, arg) = text.split_once(' ').unwrap_or((text, ""));
    let verb = verb.to_ascii_uppercase();
    if line.len() > 512 && (verb != "MAIL" || !extended) {
        return Err(SYNTAX);
    }
    match verb.as_str() {
        "EHLO" | "HELO" if valid_host(arg) => Ok(Command::Greeting {
            host: arg.into(),
            extended: verb == "EHLO",
        }),
        "MAIL" => envelope(arg, true, extended),
        "RCPT" => envelope(arg, false, extended),
        "VRFY" | "EXPN" if !arg.is_empty() => Ok(Command::Verify),
        "NOOP" => Ok(Command::Noop),
        "DATA" if text.len() == 4 => Ok(Command::Data),
        "QUIT" if text.len() == 4 => Ok(Command::Quit),
        "RSET" if text.len() == 4 => Ok(Command::Reset),
        "STARTTLS" if text.len() == 8 => Ok(Command::StartTls),
        "DATA" | "QUIT" | "RSET" | "STARTTLS" | "VRFY" | "EXPN" | "EHLO" | "HELO" => Err(SYNTAX),
        _ => Err("500 5.5.1 Command unrecognized"),
    }
}
