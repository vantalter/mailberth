use super::{
    Server,
    auth::Trace,
    codec,
    session::{Channel, reply},
};
use crate::{
    CHUNK_BYTES, Error, Result,
    config::{Limits, domain},
};
use mail_auth::stream::MessageStream;
use std::{
    fs::File,
    io::{self, Read, Seek},
    time::Duration,
};
use tokio::{
    io::{AsyncWriteExt, BufWriter},
    task::spawn_blocking,
    time::timeout,
};

const INVALID: &str = "554 5.6.0 Invalid message framing";
const TOO_LARGE: &str = "552 5.3.4 Message exceeds local limits";
const TEMP: &str = "451 4.3.0 Temporary storage failure";
const DISK: &str = "452 4.3.1 Insufficient storage";

struct Staged {
    headers: Vec<u8>,
    body: File,
}

async fn read_data(
    io: &mut Channel,
    file: File,
    limits: &Limits,
    eight_bit: bool,
) -> std::result::Result<Staged, &'static str> {
    let mut body = BufWriter::with_capacity(CHUNK_BYTES, tokio::fs::File::from_std(file));
    let mut line = Vec::with_capacity(1001);
    let mut headers = Vec::new();
    let mut in_headers = true;
    let (mut size, mut fields, mut signatures) = (0u64, 0, 0);
    loop {
        codec::line(io, &mut line, 1001, 180)
            .await
            .map_err(|err| match err.kind() {
                io::ErrorKind::TimedOut => "421 4.4.2 DATA timeout",
                _ => INVALID,
            })?;
        if line == b".\r\n" {
            break;
        }
        let bytes = line.strip_prefix(b".").unwrap_or(&line);
        if bytes.len() > 1000 || (!eight_bit && !bytes.is_ascii()) {
            return Err(INVALID);
        }
        size += bytes.len() as u64;
        if size > limits.max_message_bytes {
            return Err(TOO_LARGE);
        }
        if in_headers {
            if headers.len() + bytes.len() > limits.max_header_bytes {
                return Err(TOO_LARGE);
            }
            if bytes == b"\r\n" {
                in_headers = false;
            } else if matches!(bytes[0], b' ' | b'\t') {
                if fields == 0 {
                    return Err(INVALID);
                }
            } else {
                let colon = bytes.iter().position(|&c| c == b':').ok_or(INVALID)?;
                let name = &bytes[..colon];
                if name.is_empty() || !name.iter().all(|c| matches!(c, 33..=126)) {
                    return Err(INVALID);
                }
                fields += 1;
                if name.eq_ignore_ascii_case(b"dkim-signature") {
                    signatures += 1;
                }
                if fields > 1000 || signatures > 8 {
                    return Err(TOO_LARGE);
                }
            }
            headers.extend_from_slice(bytes);
        } else {
            body.write_all(bytes).await.map_err(|_| TEMP)?;
        }
    }
    if size == 0 {
        return Err(INVALID);
    }
    body.flush().await.map_err(|_| TEMP)?;
    Ok(Staged {
        headers,
        body: body.into_inner().into_std().await,
    })
}

// Trust only locally generated results. Retain clearly foreign authserv-ids,
// and discard ambiguous syntax (including comments) with the entire fold.
fn append_sanitized(prefix: &mut Vec<u8>, headers: &[u8], host: &str) {
    let mut skip = false;
    for line in headers.split_inclusive(|&b| b == b'\n') {
        if !matches!(line[0], b' ' | b'\t') {
            skip = false;
            if let Some(colon) = line.iter().position(|&c| c == b':')
                && line[..colon].eq_ignore_ascii_case(b"authentication-results")
            {
                let foreign = std::str::from_utf8(&line[colon + 1..])
                    .ok()
                    .and_then(|s| s.split_once(';'))
                    .and_then(|(id, _)| domain(id.trim()).ok())
                    .is_some_and(|id| id != host);
                skip = !foreign;
            }
        }
        if !skip {
            prefix.extend_from_slice(line);
        }
    }
}

fn prepare(mut stage: Staged, server: &Server, trace: Trace) -> Result<(Vec<u8>, File, String)> {
    let mut stream = MessageStream::new();
    stream.write(&stage.headers);
    // A header-only message may omit the blank line. Never let the
    // streaming parser treat a body as an unbounded header continuation.
    if stage.headers.ends_with(b"\r\n\r\n") {
        stage.body.rewind()?;
        let mut buf = vec![0; CHUNK_BYTES];
        loop {
            let n = stage.body.read(&mut buf)?;
            if n == 0 {
                break;
            }
            stream.write(&buf[..n]);
        }
    }
    let host = &server.hostname;
    let results = tokio::runtime::Handle::current().block_on(trace.results(
        host,
        server.verifier.as_ref(),
        stream,
        &mail_auth::NoCache,
    ));
    let mut random = [0; 16];
    getrandom::fill(&mut random).map_err(|_| Error::Busy)?;
    let id = format!("{:032x}", u128::from_be_bytes(random));
    let ip = match trace.peer {
        std::net::IpAddr::V4(ip) => format!("[{ip}]"),
        std::net::IpAddr::V6(ip) => format!("[IPv6:{ip}]"),
    };
    let date = chrono::Utc::now().to_rfc2822();
    let mut prefix = format!(
        "Received: from {} ({ip})\r\n\tby {host} with {} id {id};\r\n\t{date}\r\n{results}",
        trace.helo, trace.protocol
    )
    .into_bytes();
    if prefix.len() > 8192 {
        return Err(Error::Integrity);
    }
    append_sanitized(&mut prefix, &stage.headers, host);
    Ok((prefix, stage.body, id))
}

/// False means framing was abandoned, so no remaining input may be parsed.
pub(super) async fn deliver(
    io: &mut Channel,
    server: &std::sync::Arc<Server>,
    trace: Trace,
    recipients: Vec<String>,
    eight_bit: bool,
    mut submission: Option<crate::storage::Submission>,
) -> io::Result<bool> {
    let Ok(permit) = server.heavy.clone().try_acquire_owned() else {
        reply(io, "452 4.3.2 Too many active messages").await?;
        return Ok(true);
    };
    use std::sync::atomic::Ordering::Relaxed;
    struct Operation<'a>(&'a std::sync::atomic::AtomicUsize);
    impl Drop for Operation<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Relaxed);
        }
    }
    let metrics = &server.writer.1;
    metrics.active.fetch_add(1, Relaxed);
    let _active = Operation(&metrics.active);
    let inbound = submission.is_none();
    let cfg = server.config.clone();
    let file = spawn_blocking(move || -> Result<File> {
        cfg.space(cfg.limits.max_message_bytes)?;
        Ok(tempfile::tempfile_in(cfg.server.data_dir)?)
    })
    .await;
    let Ok(Ok(file)) = file else {
        reply(io, DISK).await?;
        return Ok(true);
    };
    reply(io, "354 End data with <CRLF>.<CRLF>").await?;
    let stage = match timeout(
        Duration::from_secs(600),
        read_data(io, file, &server.config.limits, eight_bit),
    )
    .await
    {
        Ok(Ok(stage)) => stage,
        other => {
            let code = match other {
                Ok(Err(msg)) => msg,
                _ => "421 4.4.2 DATA timeout",
            };
            if inbound {
                let counter = if code.starts_with('5') {
                    &metrics.rejected
                } else {
                    &metrics.deferred
                };
                counter.fetch_add(1, Relaxed);
            }
            reply(io, code).await?;
            return Ok(false);
        }
    };
    let service = server.clone();
    let prepared = spawn_blocking(move || -> Result<_> {
        let (prefix, body, id) = if let Some(sub) = submission.as_mut() {
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).map_err(|_| Error::Busy)?;
            let id = format!("{:032x}", u128::from_be_bytes(random));
            let date = chrono::Utc::now().to_rfc2822();
            let host = &service.hostname;
            let mut prefix =
                format!("Received: by {host} with ESMTPSA id {id};\r\n\t{date}\r\n").into_bytes();
            prefix.extend(super::submission::headers(
                sub,
                &stage.headers,
                host,
                &id,
                &date,
            )?);
            (prefix, stage.body, id)
        } else {
            prepare(stage, &service, trace)?
        };
        Ok((prefix, body, id, submission))
    })
    .await;
    let (prefix, body, id, submission) = match prepared {
        Ok(Ok(v)) => v,
        Ok(Err(Error::Auth)) => {
            reply(io, "554 5.6.0 Invalid submission headers").await?;
            return Ok(true);
        }
        _ => {
            reply(io, TEMP).await?;
            return Ok(true);
        }
    };
    let result = server
        .writer
        .run(move |store| {
            let _permit = permit;
            store.accept_staged(recipients, prefix, body, submission)
        })
        .await;
    if inbound {
        let counter = if result.is_ok() {
            &metrics.accepted
        } else {
            &metrics.deferred
        };
        counter.fetch_add(1, Relaxed);
    }
    match result {
        Ok(_) => reply(io, &format!("250 2.0.0 Accepted id {id}")).await?,
        Err(Error::Auth) => reply(io, "554 5.7.1 Sender denied").await?,
        Err(Error::Busy) => reply(io, "451 4.3.2 Submission temporarily unavailable").await?,
        Err(Error::Quota) => reply(io, "452 4.2.2 Mailbox quota exceeded").await?,
        Err(Error::Space) => reply(io, DISK).await?,
        Err(_) => reply(io, TEMP).await?,
    }
    Ok(true)
}

#[tokio::test]
async fn fuzz_smoke_data_framing() {
    let cfg: crate::config::Config =
        toml::from_str(include_str!("../../config/example.toml")).unwrap();
    let mut inputs = Vec::new();
    crate::corpus::cases(
        &[
            b"Subject: a\r\n\r\n..body\r\n.\r\n",
            b"X: ok\r\n folded\r\n\r\n.\r\n",
            b"X: bad\n.\n",
            b"X: a\r\n\r\n\0\r\n.\r\n",
        ],
        |v| inputs.push(v.to_vec()),
    );
    for raw in inputs {
        let (client, mut peer) = tokio::io::duplex(raw.len() + 1);
        peer.write_all(&raw).await.unwrap();
        drop(peer);
        let mut io: Channel = tokio::io::BufReader::new(Box::new(client));
        if let Ok(stage) =
            read_data(&mut io, tempfile::tempfile().unwrap(), &cfg.limits, true).await
        {
            assert!(raw.windows(5).any(|w| w == b"\r\n.\r\n"));
            assert!(stage.headers.len() <= cfg.limits.max_header_bytes);
        }
    }
}
