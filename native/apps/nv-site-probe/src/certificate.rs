//! What a certificate says, whatever is wrong with it.
//!
//! An expired certificate, or one for another name, is what an owner needs to
//! hear of, and a verifier that refuses it would only say that nothing could
//! be read. So this one keeps what the certificate says and lets the handshake
//! go on, which still proves that the server holds the certificate's key.
//! Nothing is sent afterwards: the connection is closed with no request made
//! ([`crate::site`]), and the client that does make requests is built with the
//! standard verifier and cannot be given this one.
//!
//! The dates are the standard verifier's own reading: asked about a time
//! before every certificate and one after, it answers with the two dates it
//! refused them by.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_authority::clock::rfc3339_text;
use nv_authority::public_read::Certificate;
use nv_authority::session::Instant;
use nv_authority::site::covers;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};
use webpki::EndEntityCert;

/// The most names kept: more than the plane keeps, so it sees that some were left out.
const MAX_NAMES: usize = 100;

/// A time after any certificate's end: the first moment of the year 10000. A
/// certificate with no end of its own says the last of 9999 (RFC 5280).
const LATEST: Duration = Duration::from_hours(70_389_528);

/// At most [`MAX_NAMES`] of `names`, in lower case, those that cover `target`
/// before any other: whether the certificate is the site's own is judged from
/// what is kept.
fn kept<'a>(names: impl Iterator<Item = &'a str>, target: &str) -> Vec<String> {
    let (covering, others): (Vec<&str>, Vec<&str>) = names.partition(|name| covers(name, target));
    let all = covering.into_iter().chain(others);
    all.take(MAX_NAMES).map(str::to_ascii_lowercase).collect()
}

/// Keeps what the certificate presented says, and lets the handshake go on.
#[derive(Debug)]
pub(crate) struct Keeping {
    standard: Arc<WebPkiServerVerifier>,
    kept: Mutex<Option<Certificate>>,
}

impl Keeping {
    pub(crate) fn new(standard: Arc<WebPkiServerVerifier>) -> Self {
        Self {
            standard,
            kept: Mutex::new(None),
        }
    }

    /// What was presented, once.
    pub(crate) fn take(&self) -> Option<Certificate> {
        self.kept.lock().ok()?.take()
    }
}

fn written(time: UnixTime) -> Option<String> {
    let micros = i64::try_from(time.as_secs()).ok()?.checked_mul(1_000_000)?;
    rfc3339_text(Instant::from_micros(micros))
}

impl ServerCertVerifier for Keeping {
    fn verify_server_cert(
        &self,
        presented: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let judged = |at: Duration| {
            let at = UnixTime::since_unix_epoch(at);
            self.standard
                .verify_server_cert(presented, intermediates, name, &[], at)
        };
        let not_before = match judged(Duration::ZERO) {
            Err(Error::InvalidCertificate(CertificateError::NotValidYetContext {
                not_before,
                ..
            })) => written(not_before),
            _ => None,
        };
        let not_after = match judged(LATEST) {
            Err(Error::InvalidCertificate(CertificateError::ExpiredContext {
                not_after, ..
            })) => written(not_after),
            _ => None,
        };
        let read = EndEntityCert::try_from(presented)
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let certificate = Certificate {
            subject: distinguished(read.subject()),
            issuer: distinguished(read.issuer()),
            not_before,
            not_after,
            names: kept(read.valid_dns_names(), &name.to_str()),
        };
        if let Ok(mut kept) = self.kept.lock() {
            *kept = Some(certificate);
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        presented: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.standard
            .verify_tls12_signature(message, presented, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        presented: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.standard
            .verify_tls13_signature(message, presented, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.standard.supported_verify_schemes()
    }
}

/// The DER element at the start of `bytes`: its tag, its content, and what follows.
fn element(bytes: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (tag, rest) = bytes.split_first()?;
    let (length, rest) = rest.split_first()?;
    let (length, rest) = match length {
        0..=0x7f => (usize::from(*length), rest),
        0x81 => {
            let (length, rest) = rest.split_first()?;
            (usize::from(*length), rest)
        }
        0x82 => {
            let (length, rest) = rest.split_first_chunk::<2>()?;
            (usize::from(u16::from_be_bytes(*length)), rest)
        }
        _ => return None,
    };
    let (content, rest) = rest.split_at_checked(length)?;
    Some((*tag, content, rest))
}

/// The common name and the organisation of a distinguished name (the content
/// of its DER sequence), as `CN=…, O=…`. Any other part, and any text that is
/// not UTF-8 or ASCII, is left out; `None` when neither is there.
fn distinguished(content: &[u8]) -> Option<String> {
    const SET: u8 = 0x31;
    const SEQUENCE: u8 = 0x30;
    const COMMON_NAME: [u8; 3] = [0x55, 0x04, 0x03];
    const ORGANISATION: [u8; 3] = [0x55, 0x04, 0x0a];
    let (mut common, mut organisation) = (None, None);
    let mut rest = content;
    while let Some((SET, mut set, after)) = element(rest) {
        rest = after;
        while let Some((SEQUENCE, pair, after)) = element(set) {
            set = after;
            let (_, kind, value) = element(pair)?;
            let (tag, value, _) = element(value)?;
            // UTF8String, PrintableString, IA5String.
            let text = matches!(tag, 0x0c | 0x13 | 0x16)
                .then(|| std::str::from_utf8(value).ok())
                .flatten();
            if kind == COMMON_NAME {
                common = common.or(text);
            } else if kind == ORGANISATION {
                organisation = organisation.or(text);
            }
        }
    }
    let said: Vec<String> = [("CN", common), ("O", organisation)]
        .into_iter()
        .filter_map(|(label, text)| text.map(|text| format!("{label}={text}")))
        .collect();
    (!said.is_empty()).then(|| said.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn wrap(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut bytes = vec![tag, u8::try_from(content.len()).unwrap_or_default()];
        bytes.extend(content);
        bytes
    }

    fn part(oid: [u8; 3], tag: u8, text: &str) -> Vec<u8> {
        let pair = [wrap(0x06, &oid), wrap(tag, text.as_bytes())].concat();
        wrap(0x31, &wrap(0x30, &pair))
    }

    #[test]
    fn the_sites_own_name_is_kept_however_late_it_stands() {
        let others: Vec<String> = (0..150).map(|n| format!("SHOP{n}.example.net")).collect();
        let all = others
            .iter()
            .map(String::as_str)
            .chain(["*.example.com", "www.example.com"]);
        let names = kept(all, "www.example.com");
        assert_eq!(names.len(), MAX_NAMES);
        assert_eq!(
            names.get(..3),
            Some(
                &[
                    "*.example.com".to_owned(),
                    "www.example.com".to_owned(),
                    "shop0.example.net".to_owned(),
                ][..]
            )
        );
    }

    #[test]
    fn a_time_after_the_last_a_certificate_can_say_is_read_as_later() {
        // 99991231235959Z, which RFC 5280 gives a certificate with no end.
        assert_eq!(LATEST.as_secs(), 253_402_300_799 + 1);
    }

    #[test]
    fn a_name_is_its_common_name_and_organisation() {
        let country = part([0x55, 0x04, 0x06], 0x13, "US");
        let organisation = part([0x55, 0x04, 0x0a], 0x0c, "Let's Encrypt");
        let common = part([0x55, 0x04, 0x03], 0x13, "R11");
        let all = [country.clone(), organisation.clone(), common.clone()].concat();
        assert_eq!(
            distinguished(&all).as_deref(),
            Some("CN=R11, O=Let's Encrypt")
        );
        assert_eq!(distinguished(&common).as_deref(), Some("CN=R11"));
        assert_eq!(
            distinguished(&organisation).as_deref(),
            Some("O=Let's Encrypt")
        );
        assert_eq!(distinguished(&country), None);
        assert_eq!(distinguished(&[]), None);
        let wide = part([0x55, 0x04, 0x03], 0x1e, "\0R\0X");
        assert_eq!(
            distinguished(&wide),
            None,
            "text of another alphabet is left out"
        );
    }

    proptest! {
        #[test]
        fn any_bytes_are_read_or_left(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
            let _ = distinguished(&bytes);
            let _ = distinguished(&wrap(0x31, &wrap(0x30, bytes.get(..100).unwrap_or(&bytes))));
        }
    }
}
