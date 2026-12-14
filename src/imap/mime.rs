//! Structured metadata uses parsed fields. BODY sections use original octets.
use super::{Error, Flags, Result, Session, names::quote, view};
use imap_codec::imap_types::{
    core::{AString, NonEmptyVec},
    fetch::{MacroOrMessageDataItemNames as Items, MessageDataItemName as Item, Part, Section},
    sequence::SequenceSet,
};
use mail_parser::{AddressList, ContentType, MessageParser, MessagePart};
use std::borrow::Cow;

// Bound metadata expansion on pathological imported messages. Raw FETCH
// remains available even if semantic processing exceeds the local budget.
pub(super) fn inspect(raw: &[u8], header_limit: usize) -> Result<()> {
    let mut head = 0;
    let mut fields = 0;
    let mut top = true;
    let mut in_header = true;
    for line in raw.split_inclusive(|c| *c == b'\n') {
        if line == b"\r\n" || line == b"\n" {
            in_header = false;
            top = false;
            continue;
        }
        if top {
            head += line.len();
            if head > header_limit {
                return Err(Error::Busy);
            }
        }
        // Only header blocks count as fields: the top-level header and the
        // block after each potential MIME boundary. Body text such as log
        // lines or CSV must not exhaust the budget.
        if line.starts_with(b"--") {
            in_header = true;
            continue;
        }
        if in_header && line.iter().take(128).any(|c| *c == b':') {
            fields += 1;
            if fields > 32768 {
                return Err(Error::Busy);
            }
        }
    }
    Ok(())
}

pub(super) fn parser() -> MessageParser {
    MessageParser::new()
        .max_depth(16)
        .max_parts(512)
        .max_encoded_nesting(4)
}

fn string(value: &str) -> String {
    if value.bytes().all(|b| matches!(b, 32..=126)) {
        quote(value)
    } else {
        let safe = value.replace('\0', "?");
        format!("{{{}}}\r\n{safe}", safe.len())
    }
}
fn optional(s: Option<&str>) -> String {
    s.map(string).unwrap_or_else(|| "NIL".into())
}
fn raw_header(part: MessagePart<'_>, name: &str) -> String {
    part.headers()
        .get(name)
        .map(|h| {
            let raw = String::from_utf8_lossy(h.raw_value());
            string(&raw.trim().replace(['\r', '\n'], ""))
        })
        .unwrap_or_else(|| "NIL".into())
}
fn addresses(list: Option<AddressList<'_>>) -> String {
    let mut out = String::new();
    if let Some(list) = list {
        for mailbox in list.mailboxes() {
            let Some((local, domain)) = mailbox.address().and_then(|v| v.rsplit_once('@')) else {
                continue;
            };
            out.push_str(&format!(
                "({} NIL {} {})",
                optional(mailbox.name()),
                string(local),
                string(domain)
            ));
        }
    }
    if out.is_empty() {
        "NIL".into()
    } else {
        format!("({out})")
    }
}
fn envelope(part: Option<MessagePart<'_>>) -> String {
    let Some(p) = part else {
        return "(NIL NIL NIL NIL NIL NIL NIL NIL NIL NIL)".into();
    };
    let h = p.headers();
    format!(
        "({} {} {} {} {} {} {} {} {} {})",
        raw_header(p, "date"),
        raw_header(p, "subject"),
        addresses(h.from()),
        addresses(h.sender().or_else(|| h.from())),
        addresses(h.reply_to().or_else(|| h.from())),
        addresses(h.to()),
        addresses(h.cc()),
        addresses(h.bcc()),
        raw_header(p, "in-reply-to"),
        raw_header(p, "message-id")
    )
}

fn params(kind: Option<ContentType<'_>>) -> String {
    let mut out = Vec::new();
    if let Some(c) = kind {
        for (name, val) in c.attributes() {
            out.push(format!(
                "{} {}",
                string(&name.to_ascii_uppercase()),
                string(val)
            ));
        }
    }
    if out.is_empty() {
        "NIL".into()
    } else {
        format!("({})", out.join(" "))
    }
}
fn lines(raw: &[u8]) -> usize {
    raw.iter().filter(|&&b| b == b'\n').count()
}
fn structure(part: Option<MessagePart<'_>>, extended: bool, len: usize) -> String {
    let Some(p) = part else {
        return format!("(\"APPLICATION\" \"OCTET-STREAM\" NIL NIL NIL \"8BIT\" {len})");
    };
    let kind = p.content_type();
    // An untyped part the parser treats as an encapsulated message (a
    // multipart/digest child) defaults to message/rfc822 (RFC 2046 5.1.5).
    let digest = kind.is_none() && p.nested().is_some();
    let ty = kind
        .map(|c| c.ctype())
        .unwrap_or(if digest { "message" } else { "text" })
        .to_ascii_uppercase();
    let subtype = string(
        &kind
            .and_then(|c| c.subtype())
            .unwrap_or(if digest { "rfc822" } else { "plain" })
            .to_ascii_uppercase(),
    );
    let mut out = String::from("(");
    if p.is_multipart() && p.children().len() > 0 {
        for child in p.children() {
            out.push_str(&structure(Some(child), extended, child.raw().len()));
        }
        out.push_str(&format!(" {subtype}"));
        if extended {
            out.push_str(&format!(" {}", params(kind)));
        }
    } else {
        if ty == "MULTIPART" || (ty == "MESSAGE" && subtype == "\"RFC822\"" && p.nested().is_none())
        {
            return structure(None, extended, p.raw_body().len());
        }
        let encoding = p
            .content_transfer_encoding()
            .unwrap_or("7bit")
            .to_ascii_uppercase();
        out.push_str(&format!(
            "{} {subtype} {} {} {} {} {}",
            string(&ty),
            params(kind),
            raw_header(p, "content-id"),
            optional(p.content_description()),
            string(&encoding),
            p.raw_body().len()
        ));
        if ty == "TEXT" {
            out.push_str(&format!(" {}", lines(p.raw_body())));
        } else if ty == "MESSAGE"
            && subtype == "\"RFC822\""
            && let Some(nested) = p.nested()
        {
            let root = Some(nested.root_part());
            out.push_str(&format!(
                " {} {} {}",
                envelope(root),
                structure(root, extended, nested.raw().len()),
                lines(nested.raw())
            ));
        }
        if extended {
            out.push_str(&format!(" {}", raw_header(p, "content-md5")));
        }
    }
    if extended {
        let disp = p
            .content_disposition()
            .map(|c| {
                format!(
                    "({} {})",
                    string(&c.ctype().to_ascii_uppercase()),
                    params(Some(c))
                )
            })
            .unwrap_or_else(|| "NIL".into());
        out.push_str(&format!(
            " {disp} {} {}",
            raw_header(p, "content-language"),
            optional(p.content_location())
        ));
    }
    out.push(')');
    out
}

fn part_at<'a>(mut root: MessagePart<'a>, path: &Part) -> Option<MessagePart<'a>> {
    for (depth, n) in path.0.as_ref().iter().enumerate() {
        if depth > 0
            && let Some(m) = root.nested()
        {
            root = m.root_part();
        } else if depth > 0 && !root.is_multipart() {
            return None;
        }
        let idx = n.get() as usize - 1;
        if root.is_multipart() {
            root = root.children().nth(idx)?;
        } else if idx != 0 {
            return None;
        }
    }
    Some(root)
}
fn path_text(path: &Part) -> String {
    path.0
        .as_ref()
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join(".")
}
fn filter_headers(raw: &[u8], fields: &NonEmptyVec<AString<'_>>, invert: bool) -> Vec<u8> {
    let mut out = Vec::new();
    let mut keep = false;
    for line in raw.split_inclusive(|b| *b == b'\n') {
        if line == b"\r\n" || line == b"\n" {
            break;
        }
        if !matches!(line.first(), Some(b' ' | b'\t')) {
            let name = line.split(|b| *b == b':').next().unwrap_or_default();
            keep = fields
                .as_ref()
                .iter()
                .any(|v| v.as_ref().eq_ignore_ascii_case(name))
                != invert;
        }
        if keep {
            out.extend_from_slice(line);
        }
    }
    if !out.is_empty() && !out.ends_with(b"\n") {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}
type SectionBytes<'a> = (String, Option<Cow<'a, [u8]>>);
fn section<'a>(
    root: Option<MessagePart<'a>>,
    raw: &'a [u8],
    section: Option<&Section<'_>>,
) -> SectionBytes<'a> {
    let Some(s) = section else {
        return (String::new(), Some(Cow::Borrowed(raw)));
    };
    let (path, suffix) = match s {
        Section::Part(p) => (Some(p), ""),
        Section::Mime(p) => (Some(p), "MIME"),
        Section::Header(p) => (p.as_ref(), "HEADER"),
        Section::Text(p) => (p.as_ref(), "TEXT"),
        Section::HeaderFields(p, _) => (p.as_ref(), "HEADER.FIELDS"),
        Section::HeaderFieldsNot(p, _) => (p.as_ref(), "HEADER.FIELDS.NOT"),
    };
    let mut label = path.map(path_text).unwrap_or_default();
    if !label.is_empty() && !suffix.is_empty() {
        label.push('.');
    }
    label.push_str(suffix);
    if let Section::HeaderFields(_, fields) | Section::HeaderFieldsNot(_, fields) = s {
        let list = fields
            .as_ref()
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_ref()).into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        label.push_str(&format!(" ({list})"));
    }
    let mut part = root;
    if let Some(path) = path {
        part = part.and_then(|p| part_at(p, path));
        if !matches!(s, Section::Part(_) | Section::Mime(_)) {
            part = part.and_then(|p| p.nested().map(|m| m.root_part()));
        }
        if part.is_none() {
            return (label, None);
        }
    }
    let header = part.map(|p| p.raw_headers()).unwrap_or_default();
    let bytes = match s {
        Section::HeaderFields(_, fields) | Section::HeaderFieldsNot(_, fields) => Cow::Owned(
            filter_headers(header, fields, matches!(s, Section::HeaderFieldsNot(..))),
        ),
        Section::Header(_) | Section::Mime(_) => Cow::Borrowed(header),
        _ => Cow::Borrowed(part.map(|p| p.raw_body()).unwrap_or(raw)),
    };
    (label, Some(bytes))
}

fn validate(items: &[Item<'_>]) -> Result<()> {
    if items.is_empty() || items.len() > 32 {
        return Err(Error::Invalid("FETCH count"));
    }
    for item in items {
        if let Item::BodyExt {
            section: Some(Section::HeaderFields(_, fields) | Section::HeaderFieldsNot(_, fields)),
            ..
        } = item
            && (fields.as_ref().len() > 64
                || fields.as_ref().iter().any(|v| {
                    v.as_ref().is_empty()
                        || !v
                            .as_ref()
                            .iter()
                            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(b))
                }))
        {
            return Err(Error::Invalid("header fields"));
        }
    }
    Ok(())
}

impl Session<'_> {
    pub(super) async fn fetch(
        &mut self,
        set: SequenceSet,
        requested: Items<'_>,
        uid: bool,
    ) -> Result<()> {
        let mut items = match &requested {
            Items::Macro(v) => v.expand(),
            Items::MessageDataItemNames(v) => v.clone(),
        };
        validate(&items)?;
        if uid && !items.contains(&Item::Uid) {
            items.push(Item::Uid);
        }
        let mark = !self.readonly
            && items.iter().any(|i| {
                matches!(
                    i,
                    Item::Rfc822 | Item::Rfc822Text | Item::BodyExt { peek: false, .. }
                )
            });
        let load = items.iter().any(|i| {
            !matches!(
                i,
                Item::Flags | Item::InternalDate | Item::Rfc822Size | Item::Uid
            )
        });
        let parse = items.iter().any(|i| {
            matches!(
                i,
                Item::Body
                    | Item::BodyStructure
                    | Item::Envelope
                    | Item::Rfc822Header
                    | Item::Rfc822Text
                    | Item::BodyExt {
                        section: Some(_),
                        ..
                    }
            )
        });
        let auth = self.auth.ok_or(Error::Auth)?;
        let k = self.view()?.key;
        let targets = view::ids(self.view()?, &set, uid)?;
        let _permit = if load {
            Some(
                self.server
                    .heavy
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| Error::Busy)?,
            )
        } else {
            None
        };
        for id in targets {
            let entries = &self.view()?.entries;
            let i = entries
                .binary_search_by_key(&id, |r| r.uid)
                .map_err(|_| Error::Integrity)?;
            let mut row = entries[i].clone();
            let raw = if load {
                // Expunged by another session but still in this view:
                // omit it instead of failing the whole command (RFC 2180 4.1).
                match self.writer().run(move |s| s.imap_bytes(auth, k, id)).await {
                    Err(Error::Missing) => continue,
                    r => r?,
                }
            } else {
                Vec::new()
            };
            if parse {
                inspect(&raw, self.server.config.limits.max_header_bytes)?;
            }
            let message = if parse { parser().parse(&raw) } else { None };
            let root = message.as_ref().map(|m| m.root_part());
            let mut changed = false;
            if mark {
                let result = self
                    .writer()
                    .run(move |s| {
                        s.flags_imap(
                            auth,
                            k,
                            vec![id],
                            Flags {
                                bits: 1,
                                words: String::new(),
                            },
                            1,
                        )
                    })
                    .await?;
                let Some((_, flags)) = result.into_iter().next() else {
                    continue;
                };
                changed = flags != row.flags;
                row.flags = flags.clone();
                self.selected.as_mut().ok_or(Error::Auth)?.entries[i].flags = flags;
            }
            let mut fields = items.clone();
            if changed && !fields.contains(&Item::Flags) {
                fields.push(Item::Flags);
            }
            self.send(&format!("* {} FETCH (", i + 1)).await?;
            for (index, item) in fields.iter().enumerate() {
                if index != 0 {
                    self.send(" ").await?;
                }
                let text = match item {
                    Item::Uid => format!("UID {id}"),
                    Item::Flags => view::flags(&row),
                    Item::InternalDate => {
                        let date = row.internal_date()?;
                        format!("INTERNALDATE \"{}\"", date.format("%d-%b-%Y %H:%M:%S %z"))
                    }
                    Item::Rfc822Size => format!("RFC822.SIZE {}", row.size),
                    Item::Envelope => format!("ENVELOPE {}", envelope(root)),
                    Item::Body | Item::BodyStructure => {
                        let ext = matches!(item, Item::BodyStructure);
                        format!(
                            "{} {}",
                            if ext { "BODYSTRUCTURE" } else { "BODY" },
                            structure(root, ext, raw.len())
                        )
                    }
                    _ => {
                        let (label, bytes, partial) = match item {
                            Item::Rfc822 => {
                                ("RFC822".into(), Some(Cow::Borrowed(raw.as_slice())), None)
                            }
                            Item::Rfc822Header => (
                                "RFC822.HEADER".into(),
                                Some(Cow::Borrowed(
                                    root.map(|p| p.raw_headers()).unwrap_or_default(),
                                )),
                                None,
                            ),
                            Item::Rfc822Text => (
                                "RFC822.TEXT".into(),
                                Some(Cow::Borrowed(root.map(|p| p.raw_body()).unwrap_or(&raw))),
                                None,
                            ),
                            Item::BodyExt {
                                section: spec,
                                partial,
                                ..
                            } => {
                                let (label, data) = section(root, &raw, spec.as_ref());
                                (format!("BODY[{label}]"), data, *partial)
                            }
                            _ => unreachable!(),
                        };
                        if let Some(data) = bytes {
                            let (offset, bytes) = if let Some((start, len)) = partial {
                                let tail = data.get(start as usize..).unwrap_or_default();
                                (
                                    format!("<{start}>"),
                                    &tail[..tail.len().min(len.get() as usize)],
                                )
                            } else {
                                (String::new(), data.as_ref())
                            };
                            self.send(&format!("{label}{offset} {{{}}}\r\n", bytes.len()))
                                .await?;
                            self.bytes(bytes).await?;
                        } else {
                            self.send(&format!("{label} NIL")).await?;
                        }
                        continue;
                    }
                };
                self.send(&text).await?;
            }
            self.send(")\r\n").await?;
        }
        Ok(())
    }
}

#[test]
fn fuzz_smoke_imap_literals_sections_and_mime() {
    use imap_codec::{CommandCodec, decode::Decoder, imap_types::command::CommandBody};
    let codec = CommandCodec::default();
    crate::corpus::cases(&[
        b"a UID FETCH 1:*,9,3:1 (BODY.PEEK[1.MIME] FLAGS)\r\n",
        b"a APPEND INBOX {6}\r\nbody\r\n\r\n",b"a LIST \"\" \"A/%\"\r\n",
        b"a SEARCH OR (NOT (SEEN)) (UID 1:*)\r\n",b"a LOGIN {1}\r\na {3}\r\nabc\r\n",
        b"From: user@local.test\r\nContent-Type: multipart/mixed; boundary=part\r\n\r\n--part\r\nContent-Type: message/rfc822\r\n\r\nSubject: hi\r\n\r\ntext\r\n--part--\r\n",
        b"Subject: =?UTF-8?B?Q2Fmw6k=?=\r\nContent-Transfer-Encoding: base64\r\n\r\neA==\r\n"
    ],|raw|{
        if let Ok((remaining,cmd))=codec.decode(raw){
            assert!(remaining.len()<raw.len());
            if let CommandBody::Fetch{sequence_set,..}=cmd.body{
                for n in 1..=8{let _=view::contains(&sequence_set,n,8);}
            }
        }
        if let Some(message)=parser().parse(raw){
            let root=Some(message.root_part());
            let _=structure(root,true,raw.len());
            let _=envelope(root);
            assert_eq!(section(root,raw,None).1.unwrap().as_ref(),raw);
            for part in message.parts(){let _=(part.raw_headers(),part.raw_body());}
        }
    });
    let nested = format!("a SEARCH {}SEEN{}\r\n", "(".repeat(1000), ")".repeat(1000));
    assert!(codec.decode(nested.as_bytes()).is_err());
}
