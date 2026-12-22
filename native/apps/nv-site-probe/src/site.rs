//! One read of one site, and every step it is held to.
//!
//! A host's name is resolved once, both families, and every address it has is
//! judged before any is used (`nv_authority::address`); the connection then
//! goes to the address that was judged, so no second look at the name exists
//! for it to answer otherwise. Port 443 only. TLS is verified in full against
//! the platform's roots for the site's own name before a request is sent, and
//! the certificate read, which accepts what it is shown, sends none.
//!
//! One `GET` on a connection of its own: no redirect is followed, no cookie or
//! credential sent, no connection kept. Of the answer, the status and the six
//! security headers go back, and the body of a challenge's file only.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::body::Bytes;
use http_body_util::{BodyExt, Empty, Limited};
use hyper::client::conn::http1;
use hyper::header::{ACCEPT, CONNECTION, HOST, USER_AGENT};
use hyper::{HeaderMap, Request};
use hyper_util::rt::TokioIo;
use nv_authority::address;
use nv_authority::public_read::{Ask, Failure, MAX_FILE_BYTES, Read, Reply};
use nv_authority::site::{CHALLENGE_LABEL, SECURITY_HEADERS, WELL_KNOWN_PATH};
use rustls::client::danger::ServerCertVerifier;
use rustls::client::{Resumption, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::certificate::Keeping;
use crate::dns::{self, Aliases, Kind, Record};

const HTTPS: u16 = 443;

/// The most headers an answer may have, and the most bytes they may hold.
const MAX_HEADERS: usize = 64;
const MAX_HEAD_BYTES: usize = 16 * 1024;

const AGENT: &str = "Nebulavisory-Site-Probe/1.0";

/// What reads sites: the resolver it asks and the roots it trusts.
#[derive(Debug)]
pub(crate) struct Reader {
    resolver: SocketAddr,
    standard: Arc<WebPkiServerVerifier>,
    requests: Arc<ClientConfig>,
    /// Where a test's sites answer, in place of their public addresses. A
    /// build that is not a test has no such field, so no setting reaches one.
    #[cfg(test)]
    pub(crate) lab: tests::Lab,
}

impl Reader {
    /// `None` when `roots` holds no certificate a site could be verified by.
    pub(crate) fn new(resolver: SocketAddr, roots: RootCertStore) -> Option<Self> {
        let standard = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .ok()?;
        let requests = configured(Arc::clone(&standard))?;
        Some(Self {
            resolver,
            standard,
            requests: Arc::new(requests),
            #[cfg(test)]
            lab: tests::Lab::default(),
        })
    }

    pub(crate) async fn read(&self, ask: &Ask) -> Result<Reply, Failure> {
        let host = ask.host.as_str();
        match &ask.read {
            Read::DnsChallenge => {
                self.records(&format!("{CHALLENGE_LABEL}.{host}"), Aliases::Refused)
                    .await
            }
            Read::Spf => self.records(host, Aliases::Followed).await,
            Read::Dmarc => {
                self.records(&format!("_dmarc.{host}"), Aliases::Followed)
                    .await
            }
            Read::FileChallenge(id) => {
                self.get(host, &format!("{WELL_KNOWN_PATH}{id}"), true)
                    .await
            }
            Read::Page => self.get(host, "/", false).await,
            Read::Certificate => self.certificate(host).await,
        }
    }

    async fn records(&self, name: &str, aliases: Aliases) -> Result<Reply, Failure> {
        let records: Vec<Vec<u8>> = dns::ask(self.resolver, name, Kind::Txt, aliases)
            .await?
            .into_iter()
            .filter_map(|record| match record {
                Record::Text(text) => Some(text),
                Record::Address(_) => None,
            })
            .collect();
        Ok(if records.is_empty() {
            Reply::Absent
        } else {
            Reply::Records(records)
        })
    }

    /// The one address of `host` to connect to: both families must answer, and
    /// every address must be public.
    async fn address(&self, host: &str) -> Result<IpAddr, Failure> {
        let (four, six) = tokio::join!(
            dns::ask(self.resolver, host, Kind::A, Aliases::Followed),
            dns::ask(self.resolver, host, Kind::Aaaa, Aliases::Followed)
        );
        let addresses: Vec<IpAddr> = four?
            .into_iter()
            .chain(six?)
            .filter_map(|record| match record {
                Record::Address(address) => Some(address),
                Record::Text(_) => None,
            })
            .collect();
        if addresses.is_empty() {
            return Err(Failure::NoAddress);
        }
        address::choose(&addresses).ok_or(Failure::RefusedAddress)
    }

    async fn dial(&self, address: IpAddr) -> Result<TcpStream, Failure> {
        let at = SocketAddr::new(address, HTTPS);
        #[cfg(test)]
        let at = self.lab.instead(at);
        TcpStream::connect(at).await.map_err(|_| Failure::Connect)
    }

    async fn connect(
        &self,
        host: &str,
        tls: Arc<ClientConfig>,
    ) -> Result<TlsStream<TcpStream>, Failure> {
        let name = ServerName::try_from(host.to_owned()).map_err(|_| Failure::Tls)?;
        let stream = self.dial(self.address(host).await?).await?;
        TlsConnector::from(tls)
            .connect(name, stream)
            .await
            .map_err(|_| Failure::Tls)
    }

    async fn get(&self, host: &str, path: &str, file: bool) -> Result<Reply, Failure> {
        let stream = self.connect(host, Arc::clone(&self.requests)).await?;
        let (mut sender, connection) = http1::Builder::new()
            .max_headers(MAX_HEADERS)
            .max_header_size(MAX_HEAD_BYTES)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| Failure::Http)?;
        let _connection = Driven(tokio::spawn(async move {
            // What it ends with is told by the answer, or by there being none.
            let _ = connection.await;
        }));
        let request = Request::get(path)
            .header(HOST, host)
            .header(USER_AGENT, AGENT)
            .header(ACCEPT, "*/*")
            .header(CONNECTION, "close")
            .body(Empty::<Bytes>::new())
            .map_err(|_| Failure::Http)?;
        let answer = sender
            .send_request(request)
            .await
            .map_err(|_| Failure::Http)?;
        let (parts, body) = answer.into_parts();
        let body = if file && parts.status == 200 {
            Limited::new(body, MAX_FILE_BYTES)
                .collect()
                .await
                .ok()
                .map(|read| read.to_bytes().to_vec())
        } else {
            None
        };
        Ok(Reply::Page {
            status: parts.status.as_u16(),
            headers: kept(&parts.headers),
            body,
        })
    }

    async fn certificate(&self, host: &str) -> Result<Reply, Failure> {
        let keeping = Arc::new(Keeping::new(Arc::clone(&self.standard)));
        let shown: Arc<dyn ServerCertVerifier> = Arc::<Keeping>::clone(&keeping);
        let looking = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|_| Failure::Tls)?
            .dangerous()
            .with_custom_certificate_verifier(shown)
            .with_no_client_auth();
        // Dropped once shown: no request follows on this connection.
        drop(self.connect(host, Arc::new(looking)).await?);
        keeping.take().map(Reply::Certificate).ok_or(Failure::Tls)
    }
}

/// The workspace's one TLS stack. shortcut: ring has no post-quantum key
/// exchange, as in `nv_github`; revisit there and here together.
fn provider() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    let ring = rustls::crypto::ring::default_provider();
    Arc::new(ring)
}

/// The client that sends requests: the standard verifier, HTTP/1.1, and no
/// session kept from one site to the next.
fn configured(standard: Arc<WebPkiServerVerifier>) -> Option<ClientConfig> {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .ok()?
        .with_webpki_verifier(standard)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.resumption = Resumption::disabled();
    Some(config)
}

/// The security headers as sent, each time one was sent, and no other header.
fn kept(headers: &HeaderMap) -> Vec<(String, String)> {
    SECURITY_HEADERS
        .into_iter()
        .flat_map(|name| {
            headers.get_all(name).iter().map(move |value| {
                let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
                (name.to_owned(), value)
            })
        })
        .collect()
}

/// A connection's own task, ended with the read it served.
struct Driven(tokio::task::JoinHandle<()>);

impl Drop for Driven {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
pub(crate) mod tests;
