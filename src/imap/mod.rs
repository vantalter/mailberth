//! Experimental IMAP4rev1 server. Transport is always implicit TLS.
mod mime;
mod names;
mod search;
mod view;

use crate::{
    CHUNK_BYTES, Error, Result,
    smtp::{Server, codec, session::Wire, submission},
    storage::{
        Writer,
        imap::{Auth, Flags, FolderOp, Snapshot},
    },
};
use base64::{Engine, engine::general_purpose::STANDARD};
use imap_codec::{
    CommandCodec,
    decode::{CommandDecodeError, Decoder},
    imap_types::{
        auth::AuthMechanism,
        command::CommandBody as Cmd,
        core::{LiteralMode, Tag},
        flag::{StoreResponse, StoreType},
        sequence::SequenceSet,
        status::StatusDataItemName as Status,
    },
};
use names::name;
use std::{io, net::IpAddr, sync::atomic::Ordering, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf},
    time::timeout,
};
use view::{ids, parse_flags};
use zeroize::Zeroizing;

type Input = BufReader<ReadHalf<Box<dyn Wire>>>;
type Output = WriteHalf<Box<dyn Wire>>;
const TIMEOUT: u64 = 1800;
const CAP: &str = "IMAP4rev1 IDLE UIDPLUS MOVE UNSELECT NAMESPACE";
const LIMIT: &str = "* BYE Session limit reached\r\n";

pub(crate) async fn serve(
    server: &Server,
    peer: IpAddr,
    socket: impl Wire + 'static,
) -> Result<()> {
    let tls = server.writer.1.tls.acceptor().ok_or(Error::Auth)?;
    let stream = timeout(Duration::from_secs(30), tls.accept(socket))
        .await
        .map_err(|_| Error::Busy)??;
    let (read, write) = tokio::io::split(Box::new(stream) as Box<dyn Wire>);
    let mut input = BufReader::new(read);
    let mut session = Session {
        peer,
        server,
        out: write,
        auth: None,
        selected: None,
        readonly: false,
        failures: 0,
    };
    session
        .send(&format!(
            "* OK [CAPABILITY {CAP} AUTH=PLAIN] minimaild experimental IMAP\r\n"
        ))
        .await?;
    loop {
        if session.failures >= 10 {
            return session.send(LIMIT).await;
        }
        if *server.writer.1.stopping.borrow() {
            return session.send("* BYE Service stopping\r\n").await;
        }
        match session.command(&mut input).await {
            Ok(true) => continue,
            Ok(false) => return Ok(()),
            Err(_) => {
                let _ = session.send("* BYE Session closed, reconnect\r\n").await;
                return Ok(());
            }
        }
    }
}

fn destination_error(e: Error) -> Error {
    if matches!(e, Error::Missing) {
        Error::TryCreate
    } else {
        e
    }
}

struct Session<'a> {
    peer: IpAddr,
    server: &'a Server,
    out: Output,
    auth: Option<Auth>,
    selected: Option<Snapshot>,
    readonly: bool,
    failures: usize,
}
impl Session<'_> {
    fn writer(&self) -> Writer {
        self.server.writer.clone()
    }
    fn view(&self) -> Result<&Snapshot> {
        self.selected
            .as_ref()
            .ok_or(Error::Invalid("select mailbox"))
    }
    async fn bytes(&mut self, bytes: &[u8]) -> Result<()> {
        timeout(Duration::from_secs(120), async {
            self.out.write_all(bytes).await?;
            self.out.flush().await
        })
        .await
        .map_err(|_| Error::Io(io::ErrorKind::TimedOut))??;
        Ok(())
    }
    async fn send(&mut self, value: &str) -> Result<()> {
        self.bytes(value.as_bytes()).await
    }
    async fn finish(&mut self, tag: &str, result: Result<String>) -> Result<()> {
        let status = match result {
            Ok(s) => format!("OK {s}"),
            Err(Error::Invalid(_)) => {
                self.failures += 1;
                "BAD Invalid command or state".into()
            }
            Err(Error::Auth) => return Err(Error::Auth),
            Err(Error::Io(e)) => return Err(Error::Io(e)),
            Err(Error::Charset) => "NO [BADCHARSET (US-ASCII UTF-8)] Unsupported charset".into(),
            Err(Error::TryCreate) => "NO [TRYCREATE] Create destination mailbox first".into(),
            Err(Error::Missing) => "NO Mailbox or message unavailable".into(),
            Err(Error::Conflict) => "NO Operation not permitted".into(),
            Err(Error::Quota) => "NO [OVERQUOTA] Limit exceeded".into(),
            Err(_) => "NO Temporary failure or resource limit".into(),
        };
        self.send(&format!("{tag} {status}\r\n")).await
    }
    async fn command(&mut self, input: &mut Input) -> Result<bool> {
        let mut raw = Zeroizing::new(Vec::new());
        let mut line = Zeroizing::new(Vec::new());
        let max = self.server.config.limits.max_imap_command_bytes;
        let parser = CommandCodec::default();
        let mut stop = self.server.writer.1.stopping.subscribe();
        for _ in 0..=16 {
            tokio::select! {
                biased;
                _ = crate::smtp::wait_for_stop(&mut stop) => {
                    self.send("* BYE Service stopping\r\n").await?;
                    return Ok(false);
                }
                v = codec::line(
                    input, &mut line, max - raw.len(),
                    if self.auth.is_some() { TIMEOUT } else { 120 },
                ) => v?
            }
            raw.extend_from_slice(&line);
            let (tag, rest) =
                raw.split_at(raw.iter().position(|b| *b == b' ').unwrap_or(raw.len()));
            let Ok(tag) = std::str::from_utf8(tag) else {
                return Err(Error::Invalid("tag"));
            };
            if tag.len() > 128 || Tag::try_from(tag).is_err() {
                self.failures += 1;
                self.send("* BAD Invalid tag\r\n").await?;
                return Ok(true);
            }
            if rest.eq_ignore_ascii_case(b" NAMESPACE\r\n") {
                if self.auth.is_none() {
                    self.finish(tag, Err(Error::Invalid("login"))).await?;
                } else {
                    self.validate().await?;
                    self.send("* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n").await?;
                    self.finish(tag, Ok("NAMESPACE".into())).await?;
                }
                return Ok(true);
            }
            if rest
                .get(..13)
                .is_some_and(|v| v.eq_ignore_ascii_case(b" UID EXPUNGE "))
            {
                let set = std::str::from_utf8(&rest[13..rest.len() - 2])
                    .ok()
                    .and_then(|s| SequenceSet::try_from(s).ok());
                let result = match set {
                    Some(set) => self.expunge(Some(set)).await,
                    None => Err(Error::Invalid("set")),
                };
                self.finish(tag, result).await?;
                return Ok(true);
            }
            match parser.decode(&raw) {
                Ok(([], cmd)) => {
                    if matches!(cmd.body, Cmd::Logout) {
                        self.send(&format!("* BYE Logging out\r\n{tag} OK LOGOUT\r\n"))
                            .await?;
                        return Ok(false);
                    }
                    let result = self.execute(input, cmd.body).await;
                    self.finish(tag, result).await?;
                    return Ok(true);
                }
                Err(CommandDecodeError::LiteralFound {
                    length,
                    mode: LiteralMode::Sync,
                    ..
                }) => {
                    let n = length as usize;
                    // Probe only the syntax prefix. APPEND bodies bypass the
                    // command buffer and stream to an anonymous staging file.
                    let pos = raw
                        .iter()
                        .rposition(|&c| c == b'{')
                        .ok_or(Error::Invalid("literal"))?;
                    let mut stub = Zeroizing::new(raw[..pos].to_vec());
                    stub.extend_from_slice(b"{1}\r\nx\r\n");
                    if let Ok(([], cmd)) = parser.decode(&stub)
                        && let Cmd::Append {
                            mailbox,
                            flags,
                            date,
                            ..
                        } = cmd.body
                    {
                        let result = self
                            .append(
                                input,
                                n,
                                name(&mailbox),
                                parse_flags(&flags),
                                date.map(|d| *d.as_ref()),
                            )
                            .await;
                        self.finish(tag, result).await?;
                        return Ok(true);
                    }
                    if raw.len() + n + 2 > max {
                        self.finish(tag, Err(Error::Quota)).await?;
                        return Ok(true);
                    }
                    self.send("+ Ready\r\n").await?;
                    let start = raw.len();
                    raw.resize(start + n, 0);
                    timeout(
                        Duration::from_secs(120),
                        input.read_exact(&mut raw[start..]),
                    )
                    .await
                    .map_err(|_| Error::Io(io::ErrorKind::TimedOut))??;
                }
                _ => {
                    self.finish(tag, Err(Error::Invalid("syntax"))).await?;
                    return Ok(!raw.ends_with(b"+}\r\n"));
                }
            }
        }
        Err(Error::Invalid("literal limit"))
    }

    async fn append(
        &mut self,
        input: &mut Input,
        size: usize,
        mailbox: Result<String>,
        flags: Result<Flags>,
        date: Option<chrono::DateTime<chrono::FixedOffset>>,
    ) -> Result<String> {
        let auth = self.auth.ok_or(Error::Invalid("login"))?;
        let name = mailbox?;
        let flags = flags?;
        let permit = self
            .server
            .heavy
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Busy)?;
        let k = self
            .writer()
            .run(move |s| {
                s.append_check(auth, &name, size as i64)
                    .map_err(destination_error)
            })
            .await?;
        let mut file =
            tokio::fs::File::from_std(tempfile::tempfile_in(&self.server.config.server.data_dir)?);
        self.send("+ Ready for message\r\n").await?;
        let mut buf = vec![0u8; CHUNK_BYTES];
        let mut remaining = size;
        let mut nul = false;
        timeout(Duration::from_secs(600), async {
            while remaining > 0 {
                let n = remaining.min(buf.len());
                input.read_exact(&mut buf[..n]).await?;
                nul |= buf[..n].contains(&0);
                file.write_all(&buf[..n]).await?;
                remaining -= n;
            }
            input.read_exact(&mut buf[..2]).await?;
            if &buf[..2] != b"\r\n" {
                return Err(io::ErrorKind::InvalidData.into());
            }
            file.flush().await
        })
        .await
        .map_err(|_| Error::Io(io::ErrorKind::TimedOut))??;
        if nul {
            return Err(Error::Invalid("NUL in message"));
        }
        let file = file.into_std().await;
        let uid = self
            .writer()
            .run(move |s| {
                let _permit = permit;
                s.append_imap(auth, k, file, date, flags)
            })
            .await?;
        self.refresh().await.map_err(|_| Error::Auth)?;
        Ok(format!("[APPENDUID {} {uid}] APPEND", k.validity))
    }

    async fn validate(&mut self) -> Result<()> {
        if let Some(a) = self.auth {
            self.writer().refresh(move |s| s.guard_imap(a)).await?;
        }
        Ok(())
    }
    async fn refresh(&mut self) -> Result<()> {
        let Some(old) = self.selected.as_ref() else {
            return self.validate().await;
        };
        let auth = self.auth.ok_or(Error::Auth)?;
        let (key, version, claim) = (old.key, old.version, !self.readonly);
        if let Some(snapshot) = self
            .writer()
            .refresh(move |s| s.snapshot(auth, key, claim, Some(version)))
            .await?
        {
            let output = view::reconcile(self.selected.as_mut().ok_or(Error::Auth)?, snapshot);
            self.send(&output).await?;
        }
        Ok(())
    }
    // Keep the client sequence numbers intact until an EXPUNGE is legal.
    // Flag deltas on surviving UIDs can still be reported immediately.
    async fn refresh_flags(&mut self) -> Result<()> {
        let Some(previous) = &self.selected else {
            return Ok(());
        };
        let auth = self.auth.ok_or(Error::Auth)?;
        let key = previous.key;
        let version = previous.version;
        let Some(current) = self
            .writer()
            .refresh(move |s| s.snapshot(auth, key, false, Some(version)))
            .await?
        else {
            return Ok(());
        };
        let previous = self.selected.as_mut().ok_or(Error::Auth)?;
        let mut output = String::new();
        for row in current.entries.iter() {
            if let Ok(i) = previous.entries.binary_search_by_key(&row.uid, |e| e.uid)
                && previous.entries[i].flags != row.flags
            {
                previous.entries[i].flags.clone_from(&row.flags);
                output.push_str(&format!(
                    "* {} FETCH (UID {} {})\r\n",
                    i + 1,
                    row.uid,
                    view::flags(&previous.entries[i])
                ));
            }
        }
        if current.next == previous.next && current.entries.len() == previous.entries.len() {
            previous.version = current.version;
        }
        if !output.is_empty() {
            self.send(&output).await?;
        }
        Ok(())
    }
    async fn idle(&mut self, input: &mut Input) -> Result<String> {
        let mut events = self.writer().subscribe();
        events.borrow_and_update();
        let mut stop = self.server.writer.1.stopping.subscribe();
        self.send("+ idling\r\n").await?;
        let mut line = Vec::new();
        {
            let done = codec::line(input, &mut line, 16, TIMEOUT);
            tokio::pin!(done);
            loop {
                // A failed snapshot after the continuation must end the
                // connection. DONE can never be parsed as a new command.
                self.refresh().await.map_err(|_| Error::Auth)?;
                tokio::select! {
                    biased;
                    _ = crate::smtp::wait_for_stop(&mut stop) => return Err(Error::Auth),
                    value=&mut done=>{value?;break;}
                    value=events.changed()=>{value.map_err(|_|Error::Auth)?;}
                }
            }
        }
        if !line.eq_ignore_ascii_case(b"DONE\r\n") {
            return Err(Error::Invalid("DONE"));
        }
        Ok("IDLE".into())
    }
    async fn login(&mut self, user: &[u8], password: &[u8]) -> Result<String> {
        let secret = |b: &[u8]| {
            std::str::from_utf8(b)
                .map(|s| Zeroizing::new(s.to_owned()))
                .map_err(|_| Error::Invalid("UTF-8"))
        };
        if user.len() > 254 || password.len() > 1024 {
            return Err(Error::Invalid("credentials"));
        }
        match submission::verify(self.server, self.peer, secret(user)?, secret(password)?).await {
            Ok(Some(auth)) => {
                self.auth = Some(auth);
                Ok(format!("[CAPABILITY {CAP}] Authenticated"))
            }
            _ => {
                self.failures += 1;
                self.server
                    .writer
                    .1
                    .auth_failures
                    .fetch_add(1, Ordering::Relaxed);
                Err(Error::Conflict)
            }
        }
    }
    async fn expunge(&mut self, set: Option<SequenceSet>) -> Result<String> {
        let k = self.view()?.key;
        if self.readonly {
            return Err(Error::Conflict);
        }
        let auth = self.auth.ok_or(Error::Auth)?;
        let filter = set
            .map(|s| ids(self.view()?, &s, true).map(|v| v.into_iter().collect()))
            .transpose()?;
        self.writer()
            .run(move |s| s.expunge_imap(auth, k, filter))
            .await?;
        self.refresh().await?;
        Ok("EXPUNGE".into())
    }
    async fn execute(&mut self, input: &mut Input, cmd: Cmd<'_>) -> Result<String> {
        self.validate().await?;
        if matches!(
            cmd,
            Cmd::Fetch { .. } | Cmd::Store { .. } | Cmd::Search { .. }
        ) {
            self.refresh_flags().await?;
        }
        let label = cmd.name().to_owned();
        let readonly = matches!(cmd, Cmd::Examine { .. });
        let subscribed = matches!(cmd, Cmd::Lsub { .. });
        let moving = matches!(cmd, Cmd::Move { .. });
        let closing = matches!(cmd, Cmd::Close);
        let writer = self.writer();
        let auth = self.auth;
        match cmd {
            Cmd::Capability => {
                let auth = if auth.is_none() { " AUTH=PLAIN" } else { "" };
                self.send(&format!("* CAPABILITY {CAP}{auth}\r\n")).await?;
            }
            Cmd::Noop => self.refresh().await?,
            Cmd::Login { username, password } if auth.is_none() => {
                return self
                    .login(username.as_ref(), password.declassify().as_ref())
                    .await;
            }
            Cmd::Authenticate {
                mechanism: AuthMechanism::Plain,
                initial_response: None,
            } if auth.is_none() => {
                self.send("+ \r\n").await?;
                let mut line = Zeroizing::new(Vec::new());
                codec::line(input, &mut line, 2048, 60).await?;
                let data = Zeroizing::new(
                    STANDARD
                        .decode(&line[..line.len() - 2])
                        .map_err(|_| Error::Invalid("authentication cancelled"))?,
                );
                let mut parts = data.split(|b| *b == 0);
                if let (Some([]), Some(user), Some(pass), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                {
                    return self.login(user, pass).await;
                }
                return Err(Error::Invalid("SASL"));
            }
            _ if auth.is_none() => return Err(Error::Invalid("login required")),
            Cmd::Idle => return self.idle(input).await,
            other => {
                let auth = auth.ok_or(Error::Auth)?;
                match other {
                    Cmd::Select { mailbox } | Cmd::Examine { mailbox } => {
                        self.selected = None;
                        let n = name(&mailbox)?;
                        let snapshot = writer
                            .run(move |s| s.select_imap(auth, &n, !readonly))
                            .await?;
                        let response = view::opened(&snapshot, readonly);
                        self.readonly = readonly;
                        self.selected = Some(snapshot);
                        self.send(&response).await?;
                        return Ok(format!(
                            "[{}] {label}",
                            if readonly { "READ-ONLY" } else { "READ-WRITE" }
                        ));
                    }
                    Cmd::Create { .. }
                    | Cmd::Delete { .. }
                    | Cmd::Rename { .. }
                    | Cmd::Subscribe { .. }
                    | Cmd::Unsubscribe { .. } => {
                        let (n, op) = match other {
                            Cmd::Create { mailbox } => (name(&mailbox)?, FolderOp::Create),
                            Cmd::Delete { mailbox } => (name(&mailbox)?, FolderOp::Delete),
                            Cmd::Rename { from, to } => {
                                (name(&from)?, FolderOp::Rename(name(&to)?))
                            }
                            Cmd::Subscribe { mailbox } => {
                                (name(&mailbox)?, FolderOp::Subscribe(true))
                            }
                            Cmd::Unsubscribe { mailbox } => {
                                (name(&mailbox)?, FolderOp::Subscribe(false))
                            }
                            _ => unreachable!(),
                        };
                        writer.run(move |s| s.folder_op(auth, n, op)).await?;
                    }
                    Cmd::List {
                        reference,
                        mailbox_wildcard,
                    }
                    | Cmd::Lsub {
                        reference,
                        mailbox_wildcard,
                    } => {
                        let folders = writer.run(move |s| s.folders(auth)).await?;
                        self.send(&names::list(
                            folders,
                            &reference,
                            &mailbox_wildcard,
                            subscribed,
                        )?)
                        .await?;
                    }
                    Cmd::Status {
                        mailbox,
                        item_names,
                    } => {
                        let n = name(&mailbox)?;
                        let wire = names::quote(&names::encode(&n));
                        let snap = writer.run(move |s| s.select_imap(auth, &n, false)).await?;
                        let mut data = Vec::new();
                        for item in item_names.iter() {
                            let (field, value) = match item {
                                Status::Messages => ("MESSAGES", snap.entries.len() as i64),
                                Status::UidNext => ("UIDNEXT", snap.next),
                                Status::UidValidity => ("UIDVALIDITY", snap.key.validity),
                                Status::Recent => ("RECENT", view::recent(&snap) as i64),
                                Status::Unseen => (
                                    "UNSEEN",
                                    snap.entries
                                        .iter()
                                        .filter(|e| e.flags.bits & 1 == 0)
                                        .count() as i64,
                                ),
                                _ => return Err(Error::Invalid("STATUS item")),
                            };
                            data.push(format!("{field} {value}"));
                        }
                        self.send(&format!("* STATUS {wire} ({})\r\n", data.join(" ")))
                            .await?;
                    }
                    Cmd::Check => {
                        self.view()?;
                        self.refresh().await?;
                    }
                    Cmd::Close | Cmd::Unselect => {
                        let k = self.view()?.key;
                        if closing && !self.readonly {
                            writer.run(move |s| s.expunge_imap(auth, k, None)).await?;
                        }
                        self.selected = None;
                    }
                    Cmd::Expunge => return self.expunge(None).await,
                    Cmd::Store {
                        sequence_set,
                        kind,
                        response,
                        flags,
                        uid,
                    } => {
                        if self.readonly {
                            return Err(Error::Conflict);
                        }
                        let k = self.view()?.key;
                        let targets = ids(self.view()?, &sequence_set, uid)?;
                        let flags = parse_flags(&flags)?;
                        let op = match kind {
                            StoreType::Add => 1,
                            StoreType::Remove => -1,
                            StoreType::Replace => 0,
                        };
                        let rows = writer
                            .run(move |s| s.flags_imap(auth, k, targets, flags, op))
                            .await?;
                        for (id, flags) in rows {
                            let entries = &mut self.selected.as_mut().ok_or(Error::Auth)?.entries;
                            let i = entries
                                .binary_search_by_key(&id, |e| e.uid)
                                .map_err(|_| Error::Integrity)?;
                            entries[i].flags = flags;
                            if response == StoreResponse::Answer {
                                let flags = view::flags(&entries[i]);
                                self.send(&format!("* {} FETCH (UID {id} {flags})\r\n", i + 1))
                                    .await?;
                            }
                        }
                    }
                    Cmd::Copy {
                        sequence_set,
                        mailbox,
                        uid,
                    }
                    | Cmd::Move {
                        sequence_set,
                        mailbox,
                        uid,
                    } => {
                        if moving && self.readonly {
                            return Err(Error::Conflict);
                        }
                        let k = self.view()?.key;
                        let to = name(&mailbox)?;
                        let targets = ids(self.view()?, &sequence_set, uid)?;
                        let (valid, map) = writer
                            .run(move |s| {
                                s.transfer_imap(auth, k, to, targets, moving)
                                    .map_err(destination_error)
                            })
                            .await?;
                        if !map.is_empty() {
                            let a = map
                                .iter()
                                .map(|v| v.0.to_string())
                                .collect::<Vec<_>>()
                                .join(",");
                            let b = map
                                .iter()
                                .map(|v| v.1.to_string())
                                .collect::<Vec<_>>()
                                .join(",");
                            let code = format!("[COPYUID {valid} {a} {b}]");
                            if moving {
                                self.send(&format!("* OK {code} MOVE\r\n")).await?;
                            }
                            self.refresh().await.map_err(|_| Error::Auth)?;
                            if !moving {
                                return Ok(format!("{code} {label}"));
                            }
                        }
                    }
                    Cmd::Fetch {
                        sequence_set,
                        macro_or_item_names,
                        uid,
                    } => self.fetch(sequence_set, macro_or_item_names, uid).await?,
                    Cmd::Search {
                        criteria,
                        charset,
                        uid,
                    } => self.search(criteria, charset, uid).await?,
                    _ => return Err(Error::Invalid("unsupported")),
                }
            }
        }
        Ok(label)
    }
}

#[cfg(test)]
mod tests;
