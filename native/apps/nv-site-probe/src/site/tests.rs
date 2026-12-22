//! Reads of a lab's sites: a resolver and HTTPS servers this test starts on
//! `127.0.0.1`, certificates it makes with `openssl`, and public addresses
//! that lead only to them. An address with no server here is a refused
//! connection on loopback, so nothing can leave the machine.

use super::*;

use std::collections::BTreeMap;
use std::error::Error;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use nv_authority::public_read::Certificate;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use crate::dns::tests::{Entry, answer, asked};

pub(crate) type Failed = Box<dyn Error + Send + Sync>;
pub(crate) type Outcome = Result<(), Failed>;

pub(crate) const HOST: &str = "www.shop.com";
const PUBLIC: [u8; 4] = [93, 184, 216, 34];
const ID: &str = "0f5c2a40-1a0b-4c2e-8f3d-0c5b6a7e8f01";
const FINE: u16 = 0x8180;

/// Where public addresses lead here, and which were dialled.
#[derive(Debug, Default)]
pub(crate) struct Lab {
    at: BTreeMap<IpAddr, u16>,
    dialled: Mutex<Vec<SocketAddr>>,
}

impl Lab {
    pub(crate) fn instead(&self, asked: SocketAddr) -> SocketAddr {
        if let Ok(mut dialled) = self.dialled.lock() {
            dialled.push(asked);
        }
        // Port 1 of loopback: nothing listens there.
        let port = self.at.get(&asked.ip()).copied().unwrap_or(1);
        SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)
    }

    fn dialled(&self) -> Vec<SocketAddr> {
        self.dialled
            .lock()
            .map_or_else(|_| Vec::new(), |dialled| dialled.clone())
    }
}

/// The certificates of a lab: its own authority, a site's, and three that are
/// each wrong in one way.
pub(crate) struct Papers {
    home: PathBuf,
}

impl Drop for Papers {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

const AUTHORITY: &str = "[ca]
default_ca=lab
[lab]
database=index.txt
new_certs_dir=.
rand_serial=yes
default_md=sha256
unique_subject=no
policy=any
copy_extensions=copy
[any]
commonName=supplied
organizationName=optional
[req]
distinguished_name=dn
[dn]
";

impl Papers {
    pub(crate) fn made() -> Result<Self, Failed> {
        static MADE: AtomicUsize = AtomicUsize::new(0);
        let nth = MADE.fetch_add(1, Ordering::Relaxed);
        let home = std::env::temp_dir().join(format!("nv-site-probe-{}-{nth}", std::process::id()));
        std::fs::create_dir_all(&home)?;
        let papers = Self { home };
        std::fs::write(papers.home.join("index.txt"), "")?;
        std::fs::write(papers.home.join("ca.conf"), AUTHORITY)?;
        for (name, subject) in [("lab", "/CN=Lab CA/O=Lab"), ("other", "/CN=Another CA")] {
            papers.key(name)?;
            papers.openssl(
                &format!("req -x509 -new -key {name}.key -days 30 -out {name}.pem -subj"),
                &[subject],
            )?;
        }
        papers.key("site")?;
        let (begins, ends) = ("20260101000000Z", "20360101000000Z");
        for (paper, authority, name, begins, ends) in [
            ("good", "lab", HOST, begins, ends),
            ("expired", "lab", HOST, "20250101000000Z", "20250201000000Z"),
            ("another", "lab", "www.other.com", begins, ends),
            ("untrusted", "other", HOST, begins, ends),
        ] {
            let subject = format!("/CN={name}/O=Shop");
            let names = format!("subjectAltName=DNS:{name},DNS:Second.{name}");
            papers.openssl(
                "req -new -config ca.conf -key site.key -out site.csr -subj",
                &[&subject, "-addext", &names],
            )?;
            papers.openssl(&format!(
                "ca -batch -notext -config ca.conf -in site.csr -cert {authority}.pem -keyfile {authority}.key -startdate {begins} -enddate {ends} -out {paper}.pem"
            ), &[])?;
        }
        Ok(papers)
    }

    /// Runs `openssl` with the words of `line`, then `more` as they are.
    fn openssl(&self, line: &str, more: &[&str]) -> Outcome {
        let made = Command::new("openssl")
            .current_dir(&self.home)
            .args(line.split(' '))
            .args(more)
            .output()?;
        if made.status.success() {
            Ok(())
        } else {
            let said = String::from_utf8_lossy(&made.stderr).into_owned();
            Err(format!("openssl {line}: {said}").into())
        }
    }

    fn key(&self, name: &str) -> Outcome {
        self.openssl(
            &format!("ecparam -name prime256v1 -genkey -noout -out {name}.key"),
            &[],
        )
    }

    fn read(&self, name: &str) -> Result<Vec<u8>, std::io::Error> {
        std::fs::read(self.home.join(name))
    }

    pub(crate) fn roots(&self) -> Result<RootCertStore, Failed> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from_pem_slice(&self.read("lab.pem")?)?)?;
        Ok(roots)
    }

    /// A reader that trusts this lab's authority alone.
    pub(crate) fn reader(&self, resolver: SocketAddr) -> Result<Reader, Failed> {
        Ok(Reader::new(resolver, self.roots()?).ok_or("no reader")?)
    }

    fn presenting(&self, paper: &str) -> Result<TlsAcceptor, Failed> {
        let shown = CertificateDer::from_pem_slice(&self.read(&format!("{paper}.pem"))?)?;
        let key = PrivateKeyDer::from_pem_slice(&self.read("site.key")?)?;
        let config = rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![shown], key)?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }
}

/// What a lab's site does with a request.
#[derive(Clone)]
pub(crate) enum Serves {
    /// These bytes, then the end.
    Bytes(Vec<u8>),
    /// A head that never ends, a line at a time.
    Endless,
    /// Nothing, for ever.
    Nothing,
}

/// The requests a site was sent, as it was sent them.
pub(crate) type Heard = Arc<Mutex<Vec<String>>>;

pub(crate) fn heard(by: &Heard) -> Vec<String> {
    by.lock().map_or_else(|_| Vec::new(), |heard| heard.clone())
}

/// One visitor of a lab's site: what it asks is kept, and answered as told.
async fn attend(acceptor: TlsAcceptor, stream: TcpStream, serves: Serves, hears: Heard) {
    let Ok(mut stream) = acceptor.accept(stream).await else {
        return;
    };
    let mut request = Vec::new();
    let mut part = [0u8; 1024];
    while !request.ends_with(b"\r\n\r\n") {
        match stream.read(&mut part).await {
            Ok(read) if read > 0 => request.extend(part.get(..read).unwrap_or_default()),
            _ => break,
        }
    }
    if request.is_empty() {
        return;
    }
    if let Ok(mut heard) = hears.lock() {
        heard.push(String::from_utf8_lossy(&request).into_owned());
    }
    match serves {
        Serves::Bytes(bytes) => {
            let _ = stream.write_all(&bytes).await;
            let _ = stream.shutdown().await;
        }
        Serves::Endless => {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n").await;
            let line = format!("x-pad: {}\r\n", "a".repeat(1000));
            while stream.write_all(line.as_bytes()).await.is_ok() {}
        }
        Serves::Nothing => std::future::pending().await,
    }
}

/// A site on a port of `127.0.0.1` that presents `paper`, and what it hears.
async fn serve(papers: &Papers, paper: &str, serves: Serves) -> Result<(u16, Heard), Failed> {
    let acceptor = papers.presenting(paper)?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let heard = Heard::default();
    let kept = Arc::clone(&heard);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, serves) = (acceptor.clone(), serves.clone());
            tokio::spawn(attend(acceptor, stream, serves, Arc::clone(&kept)));
        }
    });
    Ok((port, heard))
}

/// What a resolver answers: its flags, and the records with their owners.
type Answered = (u16, Vec<(&'static str, Entry)>);
type Zone = Box<dyn Fn(&str, u16, usize) -> Answered + Send + Sync>;

/// A resolver that answers from `zone`: given the name, the record's type and
/// how many questions came before. Gives its address and that count.
pub(crate) async fn resolver(zone: Zone) -> Result<(SocketAddr, Arc<AtomicUsize>), Failed> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let at = listener.local_addr()?;
    let questions = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&questions);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let length = stream.read_u16().await.unwrap_or_default();
            let mut question = vec![0; usize::from(length)];
            if stream.read_exact(&mut question).await.is_err() {
                continue;
            }
            let Some((name, kind)) = asked(&question) else {
                continue;
            };
            let before = counted.fetch_add(1, Ordering::SeqCst);
            let (flags, records) = zone(&name, kind, before);
            let message = answer(&question, flags, &records);
            let length = u16::try_from(message.len()).unwrap_or_default();
            let _ = stream
                .write_all(&[&length.to_be_bytes()[..], &message].concat())
                .await;
        }
    });
    Ok((at, questions))
}

/// A zone in which `HOST` has `addresses` and nothing else.
pub(crate) fn addressed(addresses: &'static [Entry]) -> Zone {
    Box::new(move |name, kind, _| {
        let records = addresses
            .iter()
            .filter(|entry| matches!((entry, kind), (Entry::A(_), 1) | (Entry::Aaaa(_), 28)))
            .map(|entry| (HOST, entry.clone()))
            .collect();
        (FINE, if name == HOST { records } else { Vec::new() })
    })
}

const AT_PUBLIC: &[Entry] = &[Entry::A(PUBLIC)];

/// A reader whose sites are one site at `PUBLIC`, and what that site hears.
pub(crate) async fn one_site(
    papers: &Papers,
    paper: &str,
    serves: Serves,
) -> Result<(Reader, Heard), Failed> {
    let (port, heard) = serve(papers, paper, serves).await?;
    let (at, _) = resolver(addressed(AT_PUBLIC)).await?;
    let mut reader = papers.reader(at)?;
    reader.lab.at.insert(IpAddr::from(PUBLIC), port);
    Ok((reader, heard))
}

pub(crate) fn ask(read: Read) -> Ask {
    Ask {
        host: HOST.to_owned(),
        read,
    }
}

fn file() -> Ask {
    ask(Read::FileChallenge(ID.to_owned()))
}

fn page(status: &str, headers: &str, body: &str) -> Serves {
    let length = body.len();
    let sent = format!("HTTP/1.1 {status}\r\n{headers}content-length: {length}\r\n\r\n{body}");
    Serves::Bytes(sent.into_bytes())
}

#[tokio::test]
async fn a_page_is_its_status_and_security_headers() -> Outcome {
    let papers = Papers::made()?;
    let sent = "Set-Cookie: session=secret\r\nServer: shop/1.0\r\nStrict-Transport-Security: max-age=1\r\nContent-Security-Policy: a\r\nContent-Security-Policy: b\r\n";
    let (reader, heard_by) = one_site(&papers, "good", page("200 OK", sent, "<html>")).await?;
    let pair = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    assert_eq!(
        reader.read(&ask(Read::Page)).await,
        Ok(Reply::Page {
            status: 200,
            headers: vec![
                pair("strict-transport-security", "max-age=1"),
                pair("content-security-policy", "a"),
                pair("content-security-policy", "b"),
            ],
            body: None,
        })
    );
    assert_eq!(
        heard(&heard_by),
        [format!(
            "GET / HTTP/1.1\r\nhost: {HOST}\r\nuser-agent: {AGENT}\r\naccept: */*\r\nconnection: close\r\n\r\n"
        )],
        "one request, that carries nothing of ours but the agent's name"
    );
    let public = SocketAddr::new(IpAddr::from(PUBLIC), 443);
    assert_eq!(reader.lab.dialled(), [public]);
    Ok(())
}

#[tokio::test]
async fn a_challenges_file_is_read_whole_or_not_at_all() -> Outcome {
    let papers = Papers::made()?;
    let long = "a".repeat(MAX_FILE_BYTES.saturating_add(1));
    for (serves, status, body) in [
        (page("200 OK", "", "the token"), 200, Some("the token")),
        (page("200 OK", "", &long), 200, None),
        (page("404 Not Found", "", "nothing here"), 404, None),
    ] {
        let (reader, heard_by) = one_site(&papers, "good", serves).await?;
        assert_eq!(
            reader.read(&file()).await,
            Ok(Reply::Page {
                status,
                headers: Vec::new(),
                body: body.map(|text| text.as_bytes().to_vec()),
            })
        );
        let asked = format!("GET {WELL_KNOWN_PATH}{ID} HTTP/1.1\r\n");
        assert!(
            heard(&heard_by)
                .first()
                .is_some_and(|request| request.starts_with(&asked))
        );
    }
    Ok(())
}

#[tokio::test]
async fn a_redirect_is_an_answer_and_never_a_direction() -> Outcome {
    let papers = Papers::made()?;
    for to in [
        "http://169.254.169.254/",
        "https://elsewhere.com/",
        "/other",
    ] {
        let redirect = page("302 Found", &format!("Location: {to}\r\n"), "");
        let (reader, heard_by) = one_site(&papers, "good", redirect).await?;
        let got = reader.read(&file()).await;
        assert!(
            matches!(
                got,
                Ok(Reply::Page {
                    status: 302,
                    body: None,
                    ..
                })
            ),
            "{got:?}"
        );
        assert_eq!(heard(&heard_by).len(), 1, "{to}");
        assert_eq!(reader.lab.dialled().len(), 1, "{to}");
    }
    Ok(())
}

const PRIVATE: &[Entry] = &[Entry::A(PUBLIC), Entry::A([10, 0, 0, 5])];
const METADATA: &[Entry] = &[Entry::A([169, 254, 169, 254])];
const LOOPBACK: &[Entry] = &[Entry::A([127, 0, 0, 1])];
const SIX: &[Entry] = &[Entry::A(PUBLIC), Entry::Aaaa([0, 0, 0, 0, 0, 0, 0, 1])];
const MAPPED: &[Entry] = &[Entry::Aaaa([0, 0, 0, 0, 0, 0xffff, 0x7f00, 1])];
const TRANSLATED: &[Entry] = &[Entry::Aaaa([0x64, 0xff9b, 0, 0, 0, 0, 0xa9fe, 0xa9fe])];

/// One address of the name that is not public, in either family, and nothing
/// is connected to: not that one, nor the public ones beside it.
#[tokio::test]
async fn a_name_that_leads_inside_is_never_connected_to() -> Outcome {
    let papers = Papers::made()?;
    for zone in [PRIVATE, METADATA, LOOPBACK, SIX, MAPPED, TRANSLATED] {
        let (at, _) = resolver(addressed(zone)).await?;
        let reader = papers.reader(at)?;
        for ask in [ask(Read::Page), ask(Read::Certificate), file()] {
            let got = reader.read(&ask).await;
            assert_eq!(got, Err(Failure::RefusedAddress), "{zone:?}");
        }
        assert_eq!(reader.lab.dialled(), [], "{zone:?}");
    }
    Ok(())
}

/// A resolver that gives a public address first and a private one from then
/// on: the name is asked once for each family, and the connection goes to the
/// address that was judged.
#[tokio::test]
async fn a_name_that_changes_its_answer_is_asked_once() -> Outcome {
    let papers = Papers::made()?;
    let (port, _) = serve(&papers, "good", page("200 OK", "", "")).await?;
    let (at, questions) = resolver(Box::new(|_, kind, before| {
        let address = if before < 2 { PUBLIC } else { [127, 0, 0, 1] };
        let records = match kind {
            1 => vec![(HOST, Entry::A(address))],
            _ => Vec::new(),
        };
        (FINE, records)
    }))
    .await?;
    let mut reader = papers.reader(at)?;
    reader.lab.at.insert(IpAddr::from(PUBLIC), port);
    let page = ask(Read::Page);
    assert!(reader.read(&page).await.is_ok());
    assert_eq!(questions.load(Ordering::SeqCst), 2);
    let public = SocketAddr::new(IpAddr::from(PUBLIC), 443);
    assert_eq!(reader.lab.dialled(), [public]);
    assert_eq!(reader.read(&page).await, Err(Failure::RefusedAddress));
    assert_eq!(reader.lab.dialled(), [public]);
    Ok(())
}

/// A resolver that could not answer is a failure, never a name without a
/// record; and a family that fails refuses the address the other gave.
#[tokio::test]
async fn what_the_resolver_cannot_say_is_not_an_absence() -> Outcome {
    let papers = Papers::made()?;
    let one_family: Zone = Box::new(|_, kind, _| match kind {
        1 => (FINE, vec![(HOST, Entry::A(PUBLIC))]),
        _ => (0x8182, Vec::new()),
    });
    let only = |flags| -> Zone { Box::new(move |_, _, _| (flags, Vec::new())) };
    for (zone, read, failure) in [
        (only(0x8182), Read::DnsChallenge, Failure::Dns),
        (only(0x8185), Read::Page, Failure::Dns),
        (only(FINE), Read::Page, Failure::NoAddress),
        (one_family, Read::Page, Failure::Dns),
    ] {
        let (at, _) = resolver(zone).await?;
        let reader = papers.reader(at)?;
        assert_eq!(reader.read(&ask(read)).await, Err(failure));
        assert_eq!(reader.lab.dialled(), []);
    }
    let nobody = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let got = papers.reader(nobody)?.read(&ask(Read::Spf)).await;
    assert_eq!(got, Err(Failure::Dns), "no resolver");
    Ok(())
}

#[tokio::test]
async fn records_are_read_at_their_own_names() -> Outcome {
    const CHALLENGE: &str = "_nebulavisory-challenge.www.shop.com";
    const DMARC: &str = "_dmarc.www.shop.com";
    let papers = Papers::made()?;
    let (at, _) = resolver(Box::new(|name, _, _| {
        let records = match name {
            CHALLENGE => vec![(CHALLENGE, Entry::Txt(vec!["nv1=", "token"]))],
            HOST => vec![(HOST, Entry::Txt(vec!["v=spf1 -all"]))],
            // A policy kept by whoever sends the mail, as many are.
            DMARC => vec![
                (DMARC, Entry::Alias("policy.mail.com")),
                ("policy.mail.com", Entry::Txt(vec!["v=DMARC1; p=none"])),
            ],
            _ => Vec::new(),
        };
        (FINE, records)
    }))
    .await?;
    let reader = papers.reader(at)?;
    for (read, text) in [
        (Read::DnsChallenge, "nv1=token"),
        (Read::Spf, "v=spf1 -all"),
        (Read::Dmarc, "v=DMARC1; p=none"),
    ] {
        let expected = Reply::Records(vec![text.as_bytes().to_vec()]);
        assert_eq!(reader.read(&ask(read)).await, Ok(expected));
    }
    let another = Ask {
        host: "other.com".to_owned(),
        read: Read::Spf,
    };
    assert_eq!(reader.read(&another).await, Ok(Reply::Absent));
    assert_eq!(
        reader.lab.dialled(),
        [],
        "a record needs no connection to the site"
    );
    Ok(())
}

/// A site that cannot prove its name is sent no request; what its certificate
/// says is read all the same, and that read sends none either.
#[tokio::test]
async fn a_certificate_is_judged_before_a_request_and_read_without_one() -> Outcome {
    let papers = Papers::made()?;
    let lab = "CN=Lab CA, O=Lab";
    let life = ("2026-01-01T00:00:00Z", "2036-01-01T00:00:00Z");
    let past = ("2025-01-01T00:00:00Z", "2025-02-01T00:00:00Z");
    for (paper, trusted, name, issuer, (begins, ends)) in [
        ("good", true, HOST, lab, life),
        ("expired", false, HOST, lab, past),
        ("another", false, "www.other.com", lab, life),
        ("untrusted", false, HOST, "CN=Another CA", life),
    ] {
        let (reader, heard_by) = one_site(&papers, paper, page("200 OK", "", "")).await?;
        assert_eq!(
            reader.read(&ask(Read::Certificate)).await,
            Ok(Reply::Certificate(Certificate {
                subject: Some(format!("CN={name}, O=Shop")),
                issuer: Some(issuer.to_owned()),
                not_before: Some(begins.to_owned()),
                not_after: Some(ends.to_owned()),
                names: vec![name.to_owned(), format!("second.{name}")],
            })),
            "{paper}"
        );
        assert_eq!(heard(&heard_by).len(), 0, "{paper}: it sends no request");
        let got = reader.read(&ask(Read::Page)).await;
        assert_eq!(got.is_ok(), trusted, "{paper}: {got:?}");
        assert_eq!(heard(&heard_by).len(), usize::from(trusted), "{paper}");
        if !trusted {
            assert_eq!(got, Err(Failure::Tls), "{paper}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn an_answer_out_of_bounds_is_none() -> Outcome {
    let papers = Papers::made()?;
    let many = "x: y\r\n".repeat(MAX_HEADERS);
    let wide = format!("x: {}\r\n", "a".repeat(MAX_HEAD_BYTES));
    for serves in [
        page("200 OK", &many, ""),
        page("200 OK", &wide, ""),
        Serves::Bytes(b"SSH-2.0-OpenSSH_9.6\r\n".to_vec()),
        Serves::Bytes(Vec::new()),
        Serves::Endless,
    ] {
        let (reader, _) = one_site(&papers, "good", serves).await?;
        assert_eq!(reader.read(&ask(Read::Page)).await, Err(Failure::Http));
    }
    // A server that speaks no TLS, and an address where nothing listens.
    let plain = TcpListener::bind("127.0.0.1:0").await?;
    let port = plain.local_addr()?.port();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = plain.accept().await {
            let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
        }
    });
    let (at, _) = resolver(addressed(AT_PUBLIC)).await?;
    let mut reader = papers.reader(at)?;
    assert_eq!(reader.read(&ask(Read::Page)).await, Err(Failure::Connect));
    reader.lab.at.insert(IpAddr::from(PUBLIC), port);
    for read in [Read::Page, Read::Certificate] {
        assert_eq!(reader.read(&ask(read)).await, Err(Failure::Tls));
    }
    Ok(())
}
