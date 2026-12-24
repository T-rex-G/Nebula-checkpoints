//! A DNS question to the deployment's one resolver, and its answer read
//! strictly.
//!
//! The question goes over TCP, so an answer cannot be forged from off the
//! path as a UDP one can, and is never cut short. Nothing else is consulted:
//! no hosts file, search list or system resolver, each of which could give a
//! name another meaning here than it has in the public DNS.
//!
//! The answer is untrusted: its length is bounded before it is read, a
//! compressed name may only point backwards, and a message that is not the
//! answer to this question is a failure, never "no such record".

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use nv_authority::public_read::Failure;
use ring::rand::{SecureRandom, SystemRandom};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// The longest answer that is read.
const MAX_MESSAGE_BYTES: usize = 16 * 1024;

/// The most records of an answer that are read.
const MAX_RECORDS: u16 = 64;

/// The most aliases followed inside one answer.
const MAX_ALIASES: usize = 8;

/// The longest name, as its labels and their lengths are sent.
const MAX_NAME_BYTES: usize = 255;

const INTERNET: u16 = 1;
const ALIAS: u16 = 5;

/// The records that are asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    A,
    Aaaa,
    Txt,
}

impl Kind {
    const fn code(self) -> u16 {
        match self {
            Self::A => 1,
            Self::Txt => 16,
            Self::Aaaa => 28,
        }
    }
}

/// Whether a record may stand at another name that this one is an alias of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Aliases {
    /// It must stand at the name itself. A challenge is read this way:
    /// whoever answers for the alias's target is not the name's owner.
    Refused,
    /// It may stand where the answer's own aliases lead.
    Followed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Record {
    Address(IpAddr),
    /// One TXT record, its strings joined.
    Text(Vec<u8>),
}

/// The records of `kind` at `name`, as `resolver` answers; empty when the name
/// has none, or does not exist.
pub(crate) async fn ask(
    resolver: SocketAddr,
    name: &str,
    kind: Kind,
    aliases: Aliases,
) -> Result<Vec<Record>, Failure> {
    let mut drawn = [0u8; 2];
    SystemRandom::new()
        .fill(&mut drawn)
        .map_err(|_| Failure::Dns)?;
    let id = u16::from_be_bytes(drawn);
    let question = question(id, name, kind).ok_or(Failure::Dns)?;
    let message = exchange(resolver, &question)
        .await
        .map_err(|_| Failure::Dns)?;
    answers(&message, id, name, kind, aliases).ok_or(Failure::Dns)
}

async fn exchange(resolver: SocketAddr, question: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(resolver).await?;
    let length = u16::try_from(question.len()).map_err(std::io::Error::other)?;
    stream
        .write_all(&[&length.to_be_bytes()[..], question].concat())
        .await?;
    let length = usize::from(stream.read_u16().await?);
    if length > MAX_MESSAGE_BYTES {
        return Err(std::io::Error::other("an answer over the bound"));
    }
    let mut message = vec![0; length];
    stream.read_exact(&mut message).await?;
    Ok(message)
}

type Labels = Vec<Vec<u8>>;

/// The labels of `name`, or `None` when it cannot be sent as a DNS name.
fn labels(name: &str) -> Option<Labels> {
    let labels: Labels = name
        .split('.')
        .map(|label| label.as_bytes().to_ascii_lowercase())
        .collect();
    let sent = labels.iter().fold(1usize, |sum, label| {
        sum.saturating_add(label.len()).saturating_add(1)
    });
    (sent <= MAX_NAME_BYTES && labels.iter().all(|label| (1..=63).contains(&label.len())))
        .then_some(labels)
}

fn question(id: u16, name: &str, kind: Kind) -> Option<Vec<u8>> {
    // One question, recursion desired.
    let mut message = Vec::with_capacity(MAX_NAME_BYTES);
    for part in [id, 0x0100, 1, 0, 0, 0] {
        message.extend(part.to_be_bytes());
    }
    for label in labels(name)? {
        message.push(u8::try_from(label.len()).ok()?);
        message.extend(label);
    }
    message.push(0);
    message.extend(kind.code().to_be_bytes());
    message.extend(INTERNET.to_be_bytes());
    Some(message)
}

/// The name at `start` of `message`, lowercase, and where what follows it is.
/// A pointer leads strictly before the part of the name it ends, so following
/// them ends too.
fn name_at(message: &[u8], start: usize) -> Option<(Labels, usize)> {
    let (mut labels, mut sent) = (Labels::new(), 1usize);
    let (mut at, mut part, mut after) = (start, start, None);
    loop {
        let length = *message.get(at)?;
        let next = at.checked_add(1)?;
        match length >> 6 {
            0 if length == 0 => return Some((labels, after.unwrap_or(next))),
            0 => {
                let end = next.checked_add(usize::from(length))?;
                labels.push(message.get(next..end)?.to_ascii_lowercase());
                sent = sent.checked_add(usize::from(length))?.checked_add(1)?;
                if sent > MAX_NAME_BYTES {
                    return None;
                }
                at = end;
            }
            3 => {
                let to = usize::from(u16::from_be_bytes([length & 0x3f, *message.get(next)?]));
                if to >= part {
                    return None;
                }
                after = after.or(next.checked_add(1));
                (at, part) = (to, to);
            }
            _ => return None,
        }
    }
}

/// One record of an answer.
struct Found<'a> {
    owner: Labels,
    kind: u16,
    data: &'a [u8],
    /// Where `data` starts, for a name in it.
    at: usize,
}

fn number_at(message: &[u8], at: usize) -> Option<(u16, usize)> {
    let end = at.checked_add(2)?;
    let bytes = message.get(at..end)?.try_into().ok()?;
    Some((u16::from_be_bytes(bytes), end))
}

fn record_at(message: &[u8], at: usize) -> Option<(Found<'_>, usize)> {
    let (owner, at) = name_at(message, at)?;
    let (kind, at) = number_at(message, at)?;
    let (class, at) = number_at(message, at)?;
    // Four bytes of how long it may be kept: nothing is kept here.
    let (length, at) = number_at(message, at.checked_add(4)?)?;
    let end = at.checked_add(usize::from(length))?;
    let data = message.get(at..end)?;
    let kind = if class == INTERNET { kind } else { 0 };
    let found = Found {
        owner,
        kind,
        data,
        at,
    };
    Some((found, end))
}

fn read(kind: Kind, data: &[u8]) -> Option<Record> {
    Some(match kind {
        Kind::A => Record::Address(Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?).into()),
        Kind::Aaaa => Record::Address(Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).into()),
        Kind::Txt => {
            let (mut text, mut rest) = (Vec::with_capacity(data.len()), data);
            while let Some((length, after)) = rest.split_first() {
                let (string, after) = after.split_at_checked(usize::from(*length))?;
                text.extend(string);
                rest = after;
            }
            (!data.is_empty()).then_some(Record::Text(text))?
        }
    })
}

/// What `message` answers to the question `id` for `kind` at `name`: `None`
/// when it is not that question's answer, is malformed, or says the resolver
/// could not answer.
fn answers(
    message: &[u8],
    id: u16,
    name: &str,
    kind: Kind,
    aliases: Aliases,
) -> Option<Vec<Record>> {
    let (seen, at) = number_at(message, 0)?;
    let (flags, at) = number_at(message, at)?;
    let (questions, at) = number_at(message, at)?;
    let (count, at) = number_at(message, at)?;
    // An answer, to a standard query, not cut short.
    if seen != id || flags & 0xfa00 != 0x8000 || questions != 1 || count > MAX_RECORDS {
        return None;
    }
    let mut owner = labels(name)?;
    // Past the counts of the two sections that are not read.
    let (asked, at) = name_at(message, at.checked_add(4)?)?;
    let (asked_kind, at) = number_at(message, at)?;
    let (asked_class, mut at) = number_at(message, at)?;
    if asked != owner || asked_kind != kind.code() || asked_class != INTERNET {
        return None;
    }
    match flags & 0x000f {
        0 => {}
        // The name does not exist.
        3 => return Some(Vec::new()),
        _ => return None,
    }
    let mut records = Vec::new();
    for _ in 0..count {
        let (record, after) = record_at(message, at)?;
        records.push(record);
        at = after;
    }
    for _ in 0..=MAX_ALIASES {
        let found = records
            .iter()
            .filter(|record| record.kind == kind.code() && record.owner == owner)
            .map(|record| read(kind, record.data))
            .collect::<Option<Vec<_>>>()?;
        if !found.is_empty() {
            return Some(found);
        }
        let alias = records
            .iter()
            .find(|record| record.kind == ALIAS && record.owner == owner);
        match alias {
            Some(alias) if aliases == Aliases::Followed => {
                owner = name_at(message, alias.at)?.0;
            }
            _ => return Some(Vec::new()),
        }
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    /// A record as a lab's resolver answers it.
    #[derive(Debug, Clone)]
    pub(crate) enum Entry {
        A([u8; 4]),
        Aaaa([u16; 8]),
        Txt(Vec<&'static str>),
        Alias(&'static str),
    }

    fn sent(name: &str) -> Vec<u8> {
        let mut bytes: Vec<u8> = labels(name)
            .unwrap_or_default()
            .into_iter()
            .flat_map(|label| {
                let length = u8::try_from(label.len()).unwrap_or_default();
                std::iter::once(length).chain(label)
            })
            .collect();
        bytes.push(0);
        bytes
    }

    fn data(entry: &Entry) -> (u16, Vec<u8>) {
        match entry {
            Entry::A(bytes) => (1, bytes.to_vec()),
            Entry::Aaaa(parts) => (
                28,
                parts.iter().flat_map(|part| part.to_be_bytes()).collect(),
            ),
            Entry::Alias(name) => (5, sent(name)),
            Entry::Txt(strings) => (
                16,
                strings
                    .iter()
                    .flat_map(|text| {
                        std::iter::once(u8::try_from(text.len()).unwrap_or_default())
                            .chain(text.bytes())
                    })
                    .collect(),
            ),
        }
    }

    /// The answer to `question`, with `flags` and `records`.
    pub(crate) fn answer(question: &[u8], flags: u16, records: &[(&str, Entry)]) -> Vec<u8> {
        let mut message = question.get(..2).unwrap_or_default().to_vec();
        message.extend(flags.to_be_bytes());
        message.extend(1u16.to_be_bytes());
        message.extend(
            u16::try_from(records.len())
                .unwrap_or_default()
                .to_be_bytes(),
        );
        message.extend([0; 4]);
        message.extend(question.get(12..).unwrap_or_default());
        for (owner, entry) in records {
            let (kind, data) = data(entry);
            message.extend(sent(owner));
            message.extend(kind.to_be_bytes());
            message.extend(INTERNET.to_be_bytes());
            message.extend([0, 0, 0, 60]);
            message.extend(u16::try_from(data.len()).unwrap_or_default().to_be_bytes());
            message.extend(data);
        }
        message
    }

    /// The name and the kind a question asks for, as a lab's resolver reads it.
    pub(crate) fn asked(question: &[u8]) -> Option<(String, u16)> {
        let (labels, at) = name_at(question, 12)?;
        let (kind, _) = number_at(question, at)?;
        let name = labels
            .iter()
            .map(|label| String::from_utf8_lossy(label).into_owned())
            .collect::<Vec<_>>()
            .join(".");
        Some((name, kind))
    }

    const HOST: &str = "www.shop.com";
    const GOOD: u16 = 0x8180;

    fn answered(
        kind: Kind,
        aliases: Aliases,
        flags: u16,
        records: &[(&str, Entry)],
    ) -> Option<Vec<Record>> {
        let question = question(7, HOST, kind)?;
        answers(&answer(&question, flags, records), 7, HOST, kind, aliases)
    }

    fn text(value: &str) -> Record {
        Record::Text(value.as_bytes().to_vec())
    }

    #[test]
    fn a_question_is_asked_as_the_standard_writes_it() {
        assert_eq!(
            question(0x1234, "a.Bc", Kind::Txt),
            Some(
                b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x02bc\x00\x00\x10\x00\x01"
                    .to_vec()
            )
        );
        let long = format!("{}.com", "a".repeat(64));
        let many = vec!["abcdefg"; 32].join(".");
        for refused in ["", ".", "a..b", "a.", long.as_str(), many.as_str()] {
            assert_eq!(question(1, refused, Kind::A), None, "{refused}");
        }
    }

    #[test]
    fn records_are_read_at_the_name_that_was_asked() {
        let got = answered(
            Kind::Txt,
            Aliases::Refused,
            GOOD,
            &[
                (HOST, Entry::Txt(vec!["one ", "record"])),
                ("other.shop.com", Entry::Txt(vec!["another name's"])),
                ("WWW.Shop.com", Entry::Txt(vec!["two"])),
                (HOST, Entry::A([1, 1, 1, 1])),
            ],
        );
        assert_eq!(got, Some(vec![text("one record"), text("two")]));
        let addressed = |kind, entry| answered(kind, Aliases::Followed, GOOD, &[(HOST, entry)]);
        assert_eq!(
            addressed(Kind::A, Entry::A([1, 2, 3, 4])),
            Some(vec![Record::Address(IpAddr::from([1, 2, 3, 4]))])
        );
        let six = [0x2606, 0x4700, 0, 0, 0, 0, 0, 1];
        assert_eq!(
            addressed(Kind::Aaaa, Entry::Aaaa(six)),
            Some(vec![Record::Address(IpAddr::from(six))])
        );
        for flags in [GOOD, 0x8183] {
            let none = answered(Kind::A, Aliases::Followed, flags, &[]);
            assert_eq!(none, Some(Vec::new()), "no record, or no such name");
        }
    }

    /// A wildcard alias would let whoever answers for its target prove a name
    /// they do not control.
    #[test]
    fn a_challenge_is_never_read_through_an_alias() {
        let aliased = [
            (HOST, Entry::Alias("proof.elsewhere.com")),
            ("proof.elsewhere.com", Entry::Txt(vec!["nv1=token"])),
        ];
        let read = |aliases| answered(Kind::Txt, aliases, GOOD, &aliased);
        assert_eq!(read(Aliases::Refused), Some(Vec::new()));
        assert_eq!(read(Aliases::Followed), Some(vec![text("nv1=token")]));
    }

    #[test]
    fn aliases_are_followed_a_few_and_never_round() {
        let names = [
            "a.com", "b.com", "c.com", "d.com", "e.com", "f.com", "g.com", "h.com", "i.com",
        ];
        let chain = |length: usize| {
            let mut records = Vec::new();
            let mut owner = HOST;
            for name in names.iter().take(length) {
                records.push((owner, Entry::Alias(name)));
                owner = name;
            }
            records.push((owner, Entry::A([1, 1, 1, 1])));
            answered(Kind::A, Aliases::Followed, GOOD, &records)
        };
        assert!(chain(8).is_some_and(|found| found.len() == 1));
        assert_eq!(chain(9), None, "one too many");
        let round = [(HOST, Entry::Alias("a.com")), ("a.com", Entry::Alias(HOST))];
        assert_eq!(answered(Kind::A, Aliases::Followed, GOOD, &round), None);
        let nowhere = [(HOST, Entry::Alias("a.com"))];
        assert_eq!(
            answered(Kind::A, Aliases::Followed, GOOD, &nowhere),
            Some(Vec::new()),
            "an alias that leads nowhere has no record"
        );
    }

    #[test]
    fn an_answer_to_another_question_is_a_failure_and_not_an_absence() {
        // A question; another kind of query; cut short; the resolver failed,
        // refused, or could not read the question.
        for flags in [0x0180, 0x8980, 0x8380, 0x8182, 0x8185, 0x8181] {
            let got = answered(Kind::Txt, Aliases::Refused, flags, &[]);
            assert_eq!(got, None, "{flags:x}");
        }
        let asked = question(7, HOST, Kind::Txt).unwrap_or_default();
        let good = answer(&asked, GOOD, &[(HOST, Entry::Txt(vec!["x"]))]);
        let read =
            |message: &[u8], id, name, kind| answers(message, id, name, kind, Aliases::Refused);
        assert!(read(&good, 7, HOST, Kind::Txt).is_some());
        assert_eq!(read(&good, 8, HOST, Kind::Txt), None, "another id");
        assert_eq!(read(&good, 7, "www.shop.org", Kind::Txt), None);
        assert_eq!(read(&good, 7, HOST, Kind::A), None, "another kind");
        for end in 0..good.len() {
            let part = good.get(..end).unwrap_or_default();
            assert_eq!(read(part, 7, HOST, Kind::Txt), None, "cut at {end}");
        }
        let empty = answer(&asked, GOOD, &[(HOST, Entry::Txt(Vec::new()))]);
        assert_eq!(
            read(&empty, 7, HOST, Kind::Txt),
            None,
            "a record of no string"
        );
    }

    #[test]
    fn a_compressed_name_points_backwards_only() {
        let message = b"\x03www\x04shop\x03com\x00\x04mail\xc0\x04\xc0\x16\xc0\x19";
        let shop = |first: &str| labels(&format!("{first}.shop.com"));
        assert_eq!(name_at(message, 0), shop("www").map(|name| (name, 14)));
        assert_eq!(name_at(message, 14), shop("mail").map(|name| (name, 21)));
        assert_eq!(name_at(message, 21), None, "at itself, or after it");
        assert_eq!(name_at(message, 23), None);
        assert_eq!(name_at(b"\x01a\xc0\x00", 0), None, "round and round");
        assert_eq!(name_at(b"\x40a", 0), None, "a label type not in use");
    }

    proptest! {
        /// No message, however made, is read past its end or for ever.
        #[test]
        fn any_message_is_read_or_refused(bytes in proptest::collection::vec(any::<u8>(), 0..600)) {
            for kind in [Kind::A, Kind::Aaaa, Kind::Txt] {
                let mut message = question(7, HOST, kind).unwrap_or_default();
                if let Some(flags) = message.get_mut(2..4) {
                    flags.copy_from_slice(&GOOD.to_be_bytes());
                }
                if let Some(count) = message.get_mut(6..8) {
                    count.copy_from_slice(&3u16.to_be_bytes());
                }
                message.extend(&bytes);
                let _ = answers(&message, 7, HOST, kind, Aliases::Followed);
                let _ = answers(&bytes, 7, HOST, kind, Aliases::Followed);
            }
        }
    }
}
