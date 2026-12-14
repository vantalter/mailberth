use super::{Error, Result, Session, mime, view};
use crate::storage::imap::Entry;
use chrono::NaiveDate;
use imap_codec::imap_types::{
    core::{AString, Charset},
    search::SearchKey as Key,
};
use mail_parser::Message;

fn text<'a>(s: &'a AString<'_>) -> Result<&'a str> {
    std::str::from_utf8(s.as_ref()).map_err(|_| Error::Invalid("search string"))
}
fn scan(key: &Key<'_>, cost: &mut usize) -> bool {
    use Key::*;
    *cost += 1;
    match key {
        And(list) => list
            .as_ref()
            .iter()
            .fold(false, |raw, k| scan(k, cost) | raw),
        Not(k) => scan(k, cost),
        Or(a, b) => scan(a, cost) | scan(b, cost),
        Uid(set) | SequenceSet(set) => {
            *cost += set.0.as_ref().len();
            false
        }
        Header(..) | From(_) | To(_) | Cc(_) | Bcc(_) | Subject(_) | Body(_) | Text(_)
        | SentOn(_) | SentSince(_) | SentBefore(_) => true,
        _ => false,
    }
}
struct Candidate<'a> {
    entry: &'a Entry,
    seq: u32,
    count: u32,
    last: u32,
    raw: &'a [u8],
    message: Option<Message<'a>>,
}
impl Candidate<'_> {
    fn header(&self, name: &str, needle: &str) -> bool {
        let needle = needle.to_lowercase();
        self.message.as_ref().is_some_and(|m| {
            m.headers().iter().any(|h| {
                h.raw_name().eq_ignore_ascii_case(name)
                    && (needle.is_empty()
                        || String::from_utf8_lossy(h.raw_value())
                            .replace("\r\n", "")
                            .to_lowercase()
                            .contains(&needle)
                        || h.value()
                            .as_text()
                            .is_some_and(|v| v.to_lowercase().contains(&needle)))
            })
        })
    }
    fn content(&self, needle: &str, all: bool) -> bool {
        let needle = needle.to_lowercase();
        let bytes = if all {
            self.raw
        } else {
            self.message
                .as_ref()
                .map(|m| m.root_part().raw_body())
                .unwrap_or(self.raw)
        };
        String::from_utf8_lossy(bytes)
            .to_lowercase()
            .contains(&needle)
            || self.message.as_ref().is_some_and(|m| {
                (all && m
                    .subject()
                    .is_some_and(|s| s.to_lowercase().contains(&needle)))
                    || m.parts().any(|p| {
                        p.is_text() && p.text().is_some_and(|v| v.to_lowercase().contains(&needle))
                    })
            })
    }
    fn test(&self, key: &Key<'_>) -> Result<bool> {
        use Key::*;
        let row = self.entry;
        let bits = row.flags.bits;
        let has = |word: &str| {
            row.flags
                .words
                .split_whitespace()
                .any(|w| w.eq_ignore_ascii_case(word))
        };
        let date = || row.internal_date().map(|dt| dt.date_naive());
        let sent = || {
            self.message
                .as_ref()
                .and_then(|m| m.date())
                .and_then(|d| NaiveDate::from_ymd_opt(d.year.into(), d.month.into(), d.day.into()))
        };
        Ok(match key {
            All => true,
            And(parts) => {
                for k in parts.as_ref() {
                    if !self.test(k)? {
                        return Ok(false);
                    }
                }
                true
            }
            Not(k) => !self.test(k)?,
            Or(a, b) => self.test(a)? || self.test(b)?,
            SequenceSet(s) => view::contains(s, self.seq, self.count),
            Uid(s) => view::contains(s, row.uid, self.last),
            Seen => bits & 1 != 0,
            Unseen => bits & 1 == 0,
            Answered => bits & 2 != 0,
            Unanswered => bits & 2 == 0,
            Flagged => bits & 4 != 0,
            Unflagged => bits & 4 == 0,
            Deleted => bits & 8 != 0,
            Undeleted => bits & 8 == 0,
            Draft => bits & 16 != 0,
            Undraft => bits & 16 == 0,
            Recent => row.recent,
            Old => !row.recent,
            New => row.recent && bits & 1 == 0,
            Keyword(a) => has(a.as_ref()),
            Unkeyword(a) => !has(a.as_ref()),
            Larger(n) => row.size > i64::from(*n),
            Smaller(n) => row.size < i64::from(*n),
            Before(d) => date()? < *d.as_ref(),
            On(d) => date()? == *d.as_ref(),
            Since(d) => date()? >= *d.as_ref(),
            SentBefore(d) => sent().is_some_and(|v| v < *d.as_ref()),
            SentOn(d) => sent().is_some_and(|v| v == *d.as_ref()),
            SentSince(d) => sent().is_some_and(|v| v >= *d.as_ref()),
            From(q) => self.header("from", text(q)?),
            To(q) => self.header("to", text(q)?),
            Cc(q) => self.header("cc", text(q)?),
            Bcc(q) => self.header("bcc", text(q)?),
            Subject(q) => self.header("subject", text(q)?),
            Header(field, q) => self.header(text(field)?, text(q)?),
            Body(q) => self.content(text(q)?, false),
            Text(q) => self.content(text(q)?, true),
        })
    }
}

impl Session<'_> {
    pub(super) async fn search(
        &mut self,
        criteria: Key<'_>,
        charset: Option<Charset<'_>>,
        uid: bool,
    ) -> Result<()> {
        if charset.is_some_and(|c| {
            !["UTF-8", "US-ASCII"]
                .iter()
                .any(|s| s.eq_ignore_ascii_case(c.as_ref()))
        }) {
            return Err(Error::Charset);
        }
        let auth = self.auth.ok_or(Error::Auth)?;
        let writer = self.writer();
        let snap = self.view()?;
        let k = snap.key;
        let count = snap.entries.len() as u32;
        let last = snap.entries.last().map_or(0, |e| e.uid);
        let mut cost = 0;
        let scan = scan(&criteria, &mut cost);
        if cost > 512
            || (scan
                && snap
                    .entries
                    .iter()
                    .map(|e| e.size)
                    .sum::<i64>()
                    .saturating_mul(cost as i64)
                    > 256 * 1024 * 1024)
        {
            return Err(Error::Busy);
        }
        let _permit = self
            .server
            .heavy
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Busy)?;
        let mut result = String::from("* SEARCH");
        for (i, entry) in snap.entries.iter().enumerate() {
            let id = entry.uid;
            let seq = i as u32 + 1;
            let raw = if scan {
                // Expunged by another session: treat as a non-match.
                match writer.run(move |s| s.imap_bytes(auth, k, id)).await {
                    Err(Error::Missing) => continue,
                    r => r?,
                }
            } else {
                Vec::new()
            };
            if scan {
                mime::inspect(&raw, self.server.config.limits.max_header_bytes)?;
            }
            let message = if scan {
                mime::parser().parse(&raw)
            } else {
                None
            };
            let candidate = Candidate {
                entry,
                seq,
                count,
                last,
                raw: &raw,
                message,
            };
            if candidate.test(&criteria)? {
                result.push(' ');
                result.push_str(&if uid { id } else { seq }.to_string());
            }
        }
        result.push_str("\r\n");
        self.send(&result).await
    }
}
