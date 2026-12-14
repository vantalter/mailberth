use super::{Job, Profile, Writer};
use crate::{
    Error, Result,
    smtp::{
        codec,
        session::{Channel, Wire},
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncWriteExt, BufReader};
use zeroize::Zeroizing;

struct Reply {
    code: u16,
    enhanced: Option<String>,
    starttls: bool,
    plain: bool,
    login: bool,
    eight_bit: bool,
}
async fn read(io: &mut Channel) -> Result<Reply> {
    let mut line = Vec::new();
    let mut r = Reply {
        code: 0,
        enhanced: None,
        starttls: false,
        plain: false,
        login: false,
        eight_bit: false,
    };
    for i in 0..64 {
        codec::line(io, &mut line, 512, 60).await?;
        let bytes = &line[..line.len() - 2];
        if bytes.len() < 3
            || !bytes[..3].iter().all(u8::is_ascii_digit)
            || !matches!(bytes.get(3), None | Some(b'-' | b' '))
        {
            return Err(Error::Busy);
        }
        let code = std::str::from_utf8(&bytes[..3])
            .ok()
            .and_then(|v| v.parse::<u16>().ok())
            .ok_or(Error::Busy)?;
        if !(200..600).contains(&code) || (i > 0 && r.code != code) {
            return Err(Error::Busy);
        }
        r.code = code;
        let text = String::from_utf8_lossy(bytes.get(4..).unwrap_or_default()).to_ascii_uppercase();
        let mut words = text.split_ascii_whitespace();
        match words.next() {
            Some("AUTH") if i > 0 => {
                for mechanism in words {
                    r.login |= mechanism == "LOGIN";
                    r.plain |= mechanism == "PLAIN";
                }
            }
            Some("STARTTLS") if i > 0 => r.starttls = true,
            Some("8BITMIME") if i > 0 => r.eight_bit = true,
            Some(v) if i == 0 => {
                let parts = v.split('.').collect::<Vec<_>>();
                if parts.len() == 3
                    && parts[0] == (code / 100).to_string()
                    && parts.iter().all(|s| {
                        (1..=3).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
                    })
                {
                    r.enhanced = Some(v.into());
                }
            }
            _ => {}
        }
        if bytes.get(3) != Some(&b'-') {
            return Ok(r);
        }
    }
    Err(Error::Busy)
}

async fn command(io: &mut Channel, line: &str) -> Result<Reply> {
    io.get_mut().write_all(line.as_bytes()).await?;
    io.get_mut().write_all(b"\r\n").await?;
    io.get_mut().flush().await?;
    read(io).await
}
async fn secure(io: Channel, p: &Profile) -> Result<Channel> {
    if !io.buffer().is_empty() {
        return Err(Error::Invalid("buffered cleartext"));
    }
    let name = ServerName::try_from(p.host.clone()).map_err(|_| Error::Invalid("relay name"))?;
    let tls = p
        .connector
        .connect(name, io.into_inner())
        .await
        .map_err(|e| match e.kind() {
            // rustls reports certificate, name and protocol-alert failures as
            // InvalidData; anything else is a transient transport failure.
            std::io::ErrorKind::InvalidData => Error::Invalid("relay TLS"),
            kind => Error::Io(kind),
        })?;
    Ok(BufReader::new(Box::new(tls)))
}

async fn authenticate(io: &mut Channel, p: &Profile, caps: &Reply) -> Result<()> {
    let reply = if caps.plain {
        let data = Zeroizing::new(format!("\0{}\0{}", p.user.as_str(), p.password.as_str()));
        let encoded = Zeroizing::new(STANDARD.encode(data.as_bytes()));
        let initial = Zeroizing::new(format!("AUTH PLAIN {}", encoded.as_str()));
        let r = if initial.len() <= 510 {
            command(io, &initial).await?
        } else {
            command(io, "AUTH PLAIN").await?
        };
        if r.code == 334 {
            command(io, &encoded).await?
        } else {
            r
        }
    } else if caps.login {
        if command(io, "AUTH LOGIN").await?.code != 334 {
            return Err(Error::Auth);
        }
        if command(io, &Zeroizing::new(STANDARD.encode(p.user.as_bytes())))
            .await?
            .code
            != 334
        {
            return Err(Error::Auth);
        }
        command(io, &Zeroizing::new(STANDARD.encode(p.password.as_bytes()))).await?
    } else {
        return Err(Error::Auth);
    };
    match reply.code {
        235 => Ok(()),
        400..=499 => Err(Error::Busy),
        _ => Err(Error::Auth),
    }
}

async fn record(
    writer: &Writer,
    job: &Job,
    id: Option<i64>,
    phase: &'static str,
    r: Reply,
) -> Result<()> {
    if !matches!(r.code / 100, 2 | 4 | 5) {
        return Err(Error::Busy);
    }
    let token = job.token.clone();
    writer
        .run(move |s| s.outcome(&token, id, phase, Some(r.code), r.enhanced.as_deref(), None))
        .await
}

// Dot transparency crosses chunk boundaries. Only the fenced caller writes
// the terminating dot, after length and digest match the committed payload.
async fn payload(io: &mut Channel, job: &Job, writer: &Writer) -> Result<()> {
    let mut digest = Sha256::new();
    let mut sent = 0;
    let mut index = 0;
    let mut start = true;
    let mut wire = Vec::with_capacity(crate::CHUNK_BYTES * 2);
    while sent < job.length {
        let id = job.message;
        let bytes = writer.run(move |s| s.chunk(id, index)).await?;
        if bytes.is_empty() {
            return Err(Error::Integrity);
        }
        index += 1;
        digest.update(&bytes);
        sent += bytes.len() as i64;
        wire.clear();
        for b in bytes {
            if start && b == b'.' {
                wire.push(b'.');
            }
            wire.push(b);
            start = b == b'\n';
        }
        io.get_mut().write_all(&wire).await?;
    }
    if sent != job.length || !start || digest.finalize().as_slice() != job.hash {
        return Err(Error::Integrity);
    }
    io.get_mut().flush().await?;
    Ok(())
}

pub(super) async fn send(
    socket: impl Wire + 'static,
    p: &Profile,
    hostname: &str,
    delivery: Option<(&Job, &Writer)>,
) -> Result<()> {
    let mut io: Channel = BufReader::new(Box::new(socket));
    if p.implicit {
        io = secure(io, p).await?;
    }
    if read(&mut io).await?.code != 220 {
        return Err(Error::Busy);
    }
    let ehlo = format!("EHLO {hostname}");
    let mut caps = command(&mut io, &ehlo).await?;
    if caps.code != 250 {
        return Err(Error::Busy);
    }
    if !p.implicit {
        if !caps.starttls {
            return Err(Error::Invalid("missing relay STARTTLS"));
        }
        match command(&mut io, "STARTTLS").await?.code {
            220 => {}
            // RFC 3207: 454 means TLS is temporarily unavailable; retry later.
            400..=499 => return Err(Error::Busy),
            _ => return Err(Error::Invalid("missing relay STARTTLS")),
        }
        io = secure(io, p).await?;
        caps = command(&mut io, &ehlo).await?;
        if caps.code != 250 {
            return Err(Error::Busy);
        }
    }
    authenticate(&mut io, p, &caps).await?;
    let Some((job, writer)) = delivery else {
        return Ok(());
    };
    if job.eight_bit && !caps.eight_bit {
        return Err(Error::Busy);
    }
    let body = if job.eight_bit { " BODY=8BITMIME" } else { "" };
    let mail = command(&mut io, &format!("MAIL FROM:<{}>{body}", job.from)).await?;
    if mail.code / 100 != 2 {
        return record(writer, job, None, "mail", mail).await;
    }
    let mut accepted = 0;
    for (id, address) in &job.recipients {
        let r = command(&mut io, &format!("RCPT TO:<{address}>")).await?;
        let closed = r.code == 421;
        if r.code / 100 == 2 {
            accepted += 1;
        }
        record(writer, job, Some(*id), "rcpt", r).await?;
        if closed {
            return Err(Error::Busy);
        }
    }
    if accepted == 0 {
        return Ok(());
    }
    let r = command(&mut io, "DATA").await?;
    if r.code != 354 {
        if r.code < 400 {
            return Err(Error::Busy);
        }
        return record(writer, job, None, "data", r).await;
    }
    payload(&mut io, job, writer).await?;
    let token = job.token.clone();
    writer.run(move |s| s.barrier(&token, accepted)).await?;
    let result = command(&mut io, ".").await?;
    record(writer, job, None, "final", result).await
}

#[tokio::test]
async fn fuzz_smoke_relay_replies() {
    let mut inputs = Vec::new();
    crate::corpus::cases(
        &[
            b"250-greeting\r\n250 AUTH PLAIN LOGIN\r\n",
            b"451 4.3.1 busy\r\n",
            b"550 5.1.1 rejected\r\n",
            b"250-unknown\r\n500 other\r\n",
        ],
        |s| inputs.push(s.to_vec()),
    );
    for raw in inputs {
        let (client, mut peer) = tokio::io::duplex(raw.len() + 1);
        peer.write_all(&raw).await.unwrap();
        drop(peer);
        let mut io: Channel = BufReader::new(Box::new(client));
        if let Ok(r) = read(&mut io).await {
            assert!((200..600).contains(&r.code));
            if let Some(code) = r.enhanced {
                assert!(code.bytes().all(|b| b == b'.' || b.is_ascii_digit()));
            }
        }
    }
}
