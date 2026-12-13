use super::{Error, Result};
use crate::storage::imap::{Entry, FLAGS, Flags, Snapshot};
use imap_codec::imap_types::{
    flag::Flag,
    sequence::{SeqOrUid, Sequence, SequenceSet},
};
use std::collections::BTreeSet;
use std::fmt::Write;

pub(super) fn parse_flags(flags: &[Flag<'_>]) -> Result<Flags> {
    let mut result = Flags::default();
    for flag in flags {
        let name = flag.to_string();
        if let Some(bit) = FLAGS.iter().position(|&s| s.eq_ignore_ascii_case(&name)) {
            result.bits |= 1 << bit;
        } else if let Flag::Keyword(word) = flag {
            result.update(
                &Flags {
                    bits: 0,
                    words: word.as_ref().to_ascii_lowercase(),
                },
                1,
            )?;
        } else {
            return Err(Error::Invalid("unsupported flag"));
        }
    }
    Ok(result)
}
pub(super) fn flags(row: &Entry) -> String {
    let mut words = Vec::new();
    for (bit, word) in FLAGS.iter().enumerate() {
        if row.flags.bits & (1 << bit) != 0 {
            words.push(*word);
        }
    }
    if row.recent {
        words.push("\\Recent");
    }
    words.extend(row.flags.words.split_whitespace());
    format!("FLAGS ({})", words.join(" "))
}
pub(super) fn contains(set: &SequenceSet, n: u32, last: u32) -> bool {
    let expand = |v: &SeqOrUid| match v {
        SeqOrUid::Value(num) => num.get(),
        SeqOrUid::Asterisk => last,
    };
    set.0.as_ref().iter().any(|s| match s {
        Sequence::Single(v) => expand(v) == n,
        Sequence::Range(a, b) => {
            let (a, b) = (expand(a), expand(b));
            (a.min(b)..=a.max(b)).contains(&n)
        }
    })
}
pub(super) fn ids(view: &Snapshot, set: &SequenceSet, uid: bool) -> Result<Vec<u32>> {
    let count = view.entries.len() as u32;
    if set.0.as_ref().len() > 512 {
        return Err(Error::Busy);
    }
    if !uid {
        let valid = |v: &SeqOrUid| match v {
            SeqOrUid::Value(n) => n.get() <= count,
            SeqOrUid::Asterisk => count > 0,
        };
        if set.0.as_ref().iter().any(|s| match s {
            Sequence::Single(v) => !valid(v),
            Sequence::Range(a, b) => !valid(a) || !valid(b),
        }) {
            return Err(Error::Invalid("sequence range"));
        }
    }
    let last = if uid {
        view.entries.last().map_or(0, |e| e.uid)
    } else {
        count
    };
    Ok(view
        .entries
        .iter()
        .enumerate()
        .filter_map(|(i, e)| {
            contains(set, if uid { e.uid } else { i as u32 + 1 }, last).then_some(e.uid)
        })
        .collect())
}
pub(super) fn recent(view: &Snapshot) -> usize {
    view.entries.iter().filter(|e| e.recent).count()
}
pub(super) fn opened(view: &Snapshot, readonly: bool) -> String {
    let words = view
        .entries
        .iter()
        .flat_map(|r| r.flags.words.split_whitespace())
        .collect::<BTreeSet<_>>();
    let all = FLAGS
        .iter()
        .copied()
        .chain(words)
        .collect::<Vec<_>>()
        .join(" ");
    let perm = if readonly {
        String::new()
    } else {
        format!("{all} \\*")
    };
    let mut out = format!(
        "* FLAGS ({all})\r\n* OK [PERMANENTFLAGS ({perm})] Flags\r\n* {} EXISTS\r\n* {} RECENT\r\n* OK [UIDVALIDITY {}] Incarnation\r\n* OK [UIDNEXT {}] Next UID\r\n",
        view.entries.len(),
        recent(view),
        view.key.validity,
        view.next
    );
    if let Some(index) = view.entries.iter().position(|e| e.flags.bits & 1 == 0) {
        let _ = write!(out, "* OK [UNSEEN {}] First unseen\r\n", index + 1);
    }
    out
}

// UIDs increase monotonically. Reconcile removals against the old client
// view before announcing newly appended rows or changes at new positions.
pub(super) fn reconcile(old: &mut Snapshot, mut new: Snapshot) -> String {
    let mut output = String::new();
    let mut changes = String::new();
    let mut i = 0;
    for row in &old.entries {
        if let Some(current) = new.entries.get_mut(i)
            && current.uid == row.uid
        {
            current.recent = row.recent;
            if current.flags != row.flags {
                let _ = write!(
                    changes,
                    "* {} FETCH (UID {} {})\r\n",
                    i + 1,
                    row.uid,
                    flags(current)
                );
            }
            i += 1;
        } else {
            let _ = write!(output, "* {} EXPUNGE\r\n", i + 1);
        }
    }
    if i < new.entries.len() {
        let _ = write!(output, "* {} EXISTS\r\n", new.entries.len());
    }
    if recent(old) != recent(&new) {
        let _ = write!(output, "* {} RECENT\r\n", recent(&new));
    }
    output.push_str(&changes);
    *old = new;
    output
}
