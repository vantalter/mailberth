use super::{
    Server,
    auth::Trace,
    codec::{self, Command},
    data,
};
use crate::config::address;
use std::{io, net::IpAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    time::timeout,
};

pub(super) trait Wire: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Wire for T {}
pub(super) type Channel = BufReader<Box<dyn Wire>>;

const ORDER: &str = "503 5.5.1 Bad command sequence";
const OK: &str = "250 2.0.0 OK";

pub(super) async fn reply(io: &mut Channel, text: &str) -> io::Result<()> {
    timeout(Duration::from_secs(60), async {
        io.get_mut()
            .write_all(format!("{text}\r\n").as_bytes())
            .await?;
        io.get_mut().flush().await
    })
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
}

struct Envelope {
    from: String,
    eight_bit: bool,
    recipients: Vec<String>,
}

async fn recipient(server: &Server, env: &mut Envelope, raw: String) -> &'static str {
    if env.recipients.len() >= server.config.limits.max_recipients_per_message {
        return "452 4.5.3 Too many recipients";
    }
    let raw = if raw.eq_ignore_ascii_case("postmaster") {
        format!("postmaster@{}", server.hostname)
    } else {
        raw
    };
    let Ok(addr) = address(&raw) else {
        return "550 5.1.1 Unsupported local address";
    };
    let lookup = addr.clone();
    match server.writer.run(move |s| s.recipient(&lookup)).await {
        Ok(true) => {
            env.recipients.push(addr);
            "250 2.1.5 Recipient OK"
        }
        Ok(false) => "550 5.1.1 Unknown recipient",
        Err(crate::Error::Missing) => "550 5.7.1 Relaying denied",
        Err(_) => "451 4.3.0 Recipient lookup unavailable",
    }
}

pub(super) async fn serve(
    server: &Arc<Server>,
    peer: IpAddr,
    socket: impl Wire + 'static,
) -> io::Result<()> {
    let mut io: Channel = BufReader::new(Box::new(socket));
    let host = &server.hostname;
    let mut tls = false;
    let mut helo = None::<String>;
    let mut extended = false;
    let mut envelope = None::<Envelope>;
    let mut line = Vec::with_capacity(552);
    let mut errors = 0;
    reply(&mut io, &format!("220 {host} ESMTP minimaild")).await?;
    for _ in 0..1000 {
        if errors >= 20 {
            break;
        }
        // MAIL permits 26 additional octets for SIZE and 14 for BODY.
        match codec::line(&mut io, &mut line, 552, 300).await {
            Ok(()) => (),
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                return reply(&mut io, "421 4.4.2 Idle timeout").await;
            }
            Err(_) => return reply(&mut io, "500 5.5.2 Invalid command framing").await,
        }
        // Check sequencing before ESMTP parameter eligibility.
        let mail_out_of_order = (helo.is_none() || envelope.is_some())
            && line
                .get(..5)
                .is_some_and(|s| s.eq_ignore_ascii_case(b"MAIL "));
        let parsed = if mail_out_of_order {
            Err(ORDER)
        } else {
            codec::parse(&line, extended)
        };
        let response = match parsed {
            Err(reason) => reason,
            Ok(Command::Greeting {
                host: client,
                extended: ehlo,
            }) => {
                helo = Some(client);
                envelope = None;
                extended = ehlo;
                if ehlo {
                    let tls_option = if !tls && server.tls.is_some() {
                        "250-STARTTLS\r\n"
                    } else {
                        ""
                    };
                    let limit = server.config.limits.max_message_bytes;
                    reply(
                        &mut io,
                        &format!("250-{host}\r\n250-SIZE {limit}\r\n{tls_option}250 8BITMIME"),
                    )
                    .await?;
                } else {
                    reply(&mut io, &format!("250 {host}")).await?;
                }
                continue;
            }
            Ok(Command::StartTls) => {
                if !extended || envelope.is_some() || tls {
                    ORDER
                } else if let Some(acceptor) = &server.tls {
                    if !io.buffer().is_empty() {
                        return reply(&mut io, "554 5.5.1 Pipelined STARTTLS rejected").await;
                    }
                    reply(&mut io, "220 2.0.0 Ready to start TLS").await?;
                    let socket = timeout(Duration::from_secs(30), acceptor.accept(io.into_inner()))
                        .await
                        .map_err(|_| io::ErrorKind::TimedOut)??;
                    io = BufReader::new(Box::new(socket));
                    tls = true;
                    helo = None;
                    extended = false;
                    envelope = None;
                    continue;
                } else {
                    "502 5.5.1 STARTTLS unavailable"
                }
            }
            Ok(Command::Mail {
                from,
                size,
                eight_bit,
            }) => {
                if size.is_some_and(|n| n > server.config.limits.max_message_bytes) {
                    "552 5.3.4 Message too large"
                } else {
                    envelope = Some(Envelope {
                        from,
                        eight_bit,
                        recipients: Vec::new(),
                    });
                    "250 2.1.0 Sender OK"
                }
            }
            Ok(Command::Recipient(raw)) => match &mut envelope {
                Some(env) => recipient(server, env, raw).await,
                None => ORDER,
            },
            Ok(Command::Data) => {
                if envelope.as_ref().is_none_or(|e| e.recipients.is_empty()) {
                    ORDER
                } else if let (Some(env), Some(client)) = (envelope.take(), &helo) {
                    let protocol = match (tls, extended) {
                        (true, true) => "ESMTPS",
                        (_, true) => "ESMTP",
                        _ => "SMTP",
                    };
                    let trace = Trace {
                        peer,
                        helo: client.clone(),
                        from: env.from,
                        protocol,
                    };
                    if !data::deliver(&mut io, server, trace, env.recipients, env.eight_bit).await?
                    {
                        return Ok(());
                    }
                    continue;
                } else {
                    ORDER
                }
            }
            Ok(Command::Reset) => {
                envelope = None;
                OK
            }
            Ok(Command::Noop) => OK,
            Ok(Command::Verify) => "252 2.5.0 Cannot verify user",
            Ok(Command::Quit) => return reply(&mut io, "221 2.0.0 Bye").await,
        };
        if response.starts_with(['4', '5']) {
            errors += 1;
        }
        reply(&mut io, response).await?;
    }
    reply(&mut io, "421 4.7.0 Session limit reached").await
}
