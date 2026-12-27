//! The adapter's small encodings: the app's RS256 token, webhook signatures,
//! one-time values and PKCE, RFC 3339 instants, and the key file's PEM.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use sha2::{Digest, Sha256};

/// Lowercase hex of SHA-256.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// The same of everything a reader gives, which is never held at once.
///
/// # Errors
///
/// What reading fails with.
pub fn sha256_hex_of(mut from: impl std::io::Read) -> std::io::Result<String> {
    let (mut digest, mut buffer) = (Sha256::new(), vec![0_u8; 64 << 10]);
    loop {
        let read = from.read(&mut buffer)?;
        match buffer.get(..read) {
            Some(part) if !part.is_empty() => digest.update(part),
            _ => return Ok(hex(&digest.finalize())),
        }
    }
}

/// Git's object id of a blob: SHA-1 over `blob <length>\0` and its bytes,
/// lowercase hex. The id a tree names a blob by, so bytes said to be that
/// blob can be checked against it. SHA-1 here names an object, as git does;
/// it signs and protects nothing.
#[must_use]
pub fn git_blob_id(bytes: &[u8]) -> String {
    let mut context = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    context.update(format!("blob {}\0", bytes.len()).as_bytes());
    context.update(bytes);
    hex(context.finish().as_ref())
}

/// A JSON object's field, or `null`: never a panic.
pub(crate) fn field<'a>(value: &'a serde_json::Value, key: &str) -> &'a serde_json::Value {
    value.get(key).unwrap_or(&serde_json::Value::Null)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(
        String::with_capacity(bytes.len().saturating_mul(2)),
        |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        },
    )
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| {
            text.get(at..at.saturating_add(2))
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        })
        .collect()
}

/// A fresh value from the system's secure random source: `bytes` of entropy,
/// base64url without padding; `None` when the source fails.
#[must_use]
pub fn random_value(bytes: usize) -> Option<String> {
    let mut buffer = vec![0u8; bytes];
    SystemRandom::new().fill(&mut buffer).ok()?;
    Some(URL_SAFE_NO_PAD.encode(buffer))
}

/// The PKCE challenge (S256) of a verifier.
#[must_use]
pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Whether `signature` (the `X-Hub-Signature-256` header) is the HMAC-SHA256
/// of `body` under `secret`, compared in constant time. Checked on the raw
/// bytes, before anything parses them.
#[must_use]
pub fn webhook_signature_holds(secret: &[u8], body: &[u8], signature: &str) -> bool {
    let Some(digest) = signature.strip_prefix("sha256=").and_then(unhex) else {
        return false;
    };
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret) else {
        return false;
    };
    mac.update(body);
    mac.verify_slice(&digest).is_ok()
}

/// The HMAC-SHA256 of `message` under `secret`, in lowercase hexadecimal. A
/// key of any length is taken, so there is always one.
#[must_use]
pub fn keyed_hex(secret: &[u8], message: &[u8]) -> String {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret) else {
        return String::new();
    };
    mac.update(message);
    hex(&mac.finalize().into_bytes())
}

/// The signature GitHub would send for `body` (simulator and tests).
#[must_use]
pub fn webhook_signature(secret: &[u8], body: &[u8]) -> String {
    format!("sha256={}", keyed_hex(secret, body))
}

/// The DER inside a PEM document labelled `RSA PRIVATE KEY` (PKCS#1, as
/// GitHub issues app keys) or `PRIVATE KEY` (PKCS#8), and whether it was PKCS#1.
#[must_use]
pub fn pem_private_key(text: &str) -> Option<(Vec<u8>, bool)> {
    let mut label = None;
    let mut body = String::new();
    for line in text.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            label = rest.strip_suffix("-----").map(str::to_owned);
        } else if line.starts_with("-----END ") {
            break;
        } else if label.is_some() {
            body.push_str(line);
        }
    }
    let pkcs1 = match label.as_deref() {
        Some("RSA PRIVATE KEY") => true,
        Some("PRIVATE KEY") => false,
        _ => return None,
    };
    STANDARD.decode(body).ok().map(|der| (der, pkcs1))
}

/// The app's signing key. It never leaves this crate's memory: no accessor
/// returns it and its `Debug` says nothing of it.
pub struct AppKey(RsaKeyPair);

impl std::fmt::Debug for AppKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AppKey([redacted])")
    }
}

impl AppKey {
    /// The key a PEM document holds, or `None` when ring refuses it.
    #[must_use]
    pub fn from_pem(text: &str) -> Option<Self> {
        let (der, pkcs1) = pem_private_key(text)?;
        let pair = if pkcs1 {
            RsaKeyPair::from_der(&der).ok()?
        } else {
            RsaKeyPair::from_pkcs8(&der).ok()?
        };
        Some(Self(pair))
    }

    /// The public key, DER (`RSAPublicKey`), for a verifier such as the simulator.
    #[must_use]
    pub fn public_der(&self) -> Vec<u8> {
        use ring::signature::KeyPair;
        self.0.public_key().as_ref().to_vec()
    }

    /// The app's token: RS256, issued a minute in the past for clock drift,
    /// ending nine minutes after now (GitHub allows ten).
    #[must_use]
    pub fn app_token(&self, issuer: &str, now_seconds: i64) -> Option<String> {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = serde_json::json!({ "iat": now_seconds.saturating_sub(60), "exp": now_seconds.saturating_add(540), "iss": issuer });
        let claims = URL_SAFE_NO_PAD.encode(claims.to_string());
        let input = format!("{header}.{claims}");
        let mut signature = vec![0u8; self.0.public().modulus_len()];
        self.0
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input.as_bytes(),
                &mut signature,
            )
            .ok()?;
        Some(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

/// Whether `token` is an RS256 token signed by `public_der` for `issuer`, live
/// at `now_seconds` and living at most ten minutes: the simulator's check, as
/// GitHub documents its own.
#[must_use]
pub fn app_token_holds(token: &str, public_der: &[u8], issuer: &str, now_seconds: i64) -> bool {
    let mut parts = token.split('.');
    let (Some(header), Some(claims), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Ok(signature) = URL_SAFE_NO_PAD.decode(signature) else {
        return false;
    };
    let key = ring::signature::UnparsedPublicKey::new(
        &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        public_der,
    );
    if key
        .verify(format!("{header}.{claims}").as_bytes(), &signature)
        .is_err()
    {
        return false;
    }
    let decoded = |part: &str| {
        URL_SAFE_NO_PAD
            .decode(part)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
    };
    let (Some(header), Some(claims)) = (decoded(header), decoded(claims)) else {
        return false;
    };
    let iat = field(&claims, "iat").as_i64().unwrap_or(i64::MAX);
    let exp = field(&claims, "exp").as_i64().unwrap_or(i64::MIN);
    field(&header, "alg") == "RS256"
        && field(&claims, "iss") == issuer
        && iat <= now_seconds.saturating_add(60)
        && now_seconds < exp
        && exp.saturating_sub(iat) <= 600
}

/// Days since 1970-01-01 of a civil date (Howard Hinnant's algorithm), checked.
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    let shifted = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = shifted.checked_div_euclid(400)?;
    let year_of_era = shifted.checked_sub(era.checked_mul(400)?)?;
    let month_index = month.checked_add(9)?.checked_rem(12)?;
    let day_of_year = month_index
        .checked_mul(153)?
        .checked_add(2)?
        .checked_div(5)?
        .checked_add(day)?
        .checked_sub(1)?;
    let day_of_era = year_of_era
        .checked_mul(365)?
        .checked_add(year_of_era.checked_div(4)?)?
        .checked_sub(year_of_era.checked_div(100)?)?
        .checked_add(day_of_year)?;
    era.checked_mul(146_097)?
        .checked_add(day_of_era)?
        .checked_sub(719_468)
}

/// Microseconds since the epoch of an RFC 3339 instant in UTC
/// (`2026-12-16T10:00:00Z`, a fraction allowed), or `None`.
#[must_use]
pub fn rfc3339_micros(text: &str) -> Option<i64> {
    let number = |from: usize, to: usize| -> Option<i64> {
        let part = text.get(from..to)?;
        if part.bytes().all(|b| b.is_ascii_digit()) {
            part.parse().ok()
        } else {
            None
        }
    };
    let at = |index: usize| text.as_bytes().get(index).copied();
    let shaped = text.len() >= 20
        && at(4) == Some(b'-')
        && at(7) == Some(b'-')
        && at(10) == Some(b'T')
        && at(13) == Some(b':')
        && at(16) == Some(b':')
        && text.ends_with('Z');
    if !shaped {
        return None;
    }
    let (year, month, day) = (number(0, 4)?, number(5, 7)?, number(8, 10)?);
    let (hour, minute, second) = (number(11, 13)?, number(14, 16)?, number(17, 19)?);
    let rest = text.get(19..text.len().checked_sub(1)?)?;
    let micros = match rest.strip_prefix('.') {
        Some(fraction)
            if (1..=9).contains(&fraction.len())
                && fraction.bytes().all(|b| b.is_ascii_digit()) =>
        {
            format!("{fraction:0<6}").get(..6)?.parse::<i64>().ok()?
        }
        None if rest.is_empty() => 0,
        _ => return None,
    };
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let seconds = days_from_civil(year, month, day)?
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?;
    seconds.checked_mul(1_000_000)?.checked_add(micros)
}

/// The RFC 3339 text of an instant in microseconds, to the second (simulator).
#[must_use]
pub fn rfc3339_text(micros: i64) -> Option<String> {
    let seconds = micros.checked_div_euclid(1_000_000)?;
    let days = seconds.checked_div_euclid(86_400)?;
    let rest = seconds.checked_rem_euclid(86_400)?;
    let shifted = days.checked_add(719_468)?;
    let era = shifted.checked_div_euclid(146_097)?;
    let day_of_era = shifted.checked_sub(era.checked_mul(146_097)?)?;
    let year_of_era = day_of_era
        .checked_sub(day_of_era.checked_div(1_460)?)?
        .checked_add(day_of_era.checked_div(36_524)?)?
        .checked_sub(day_of_era.checked_div(146_096)?)?
        .checked_div(365)?;
    let day_of_year = day_of_era.checked_sub(
        year_of_era
            .checked_mul(365)?
            .checked_add(year_of_era.checked_div(4)?)?
            .checked_sub(year_of_era.checked_div(100)?)?,
    )?;
    let shifted_month = day_of_year
        .checked_mul(5)?
        .checked_add(2)?
        .checked_div(153)?;
    let day = day_of_year
        .checked_sub(
            shifted_month
                .checked_mul(153)?
                .checked_add(2)?
                .checked_div(5)?,
        )?
        .checked_add(1)?;
    let month = if shifted_month < 10 {
        shifted_month.checked_add(3)?
    } else {
        shifted_month.checked_sub(9)?
    };
    let year = year_of_era
        .checked_add(era.checked_mul(400)?)?
        .checked_add(i64::from(month <= 2))?;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest.checked_div(3_600)?,
        rest.checked_rem(3_600)?.checked_div(60)?,
        rest.checked_rem(60)?
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        git_blob_id, keyed_hex, pkce_challenge, rfc3339_micros, rfc3339_text, sha256_hex,
        webhook_signature, webhook_signature_holds,
    };

    #[test]
    fn a_keyed_digest_is_hmac_sha256() {
        // RFC 4231, test case 2.
        assert_eq!(
            keyed_hex(b"Jefe", b"what do ya want for nothing?"),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn a_blobs_id_is_gits() {
        // `git hash-object --stdin` over the same bytes.
        assert_eq!(git_blob_id(b""), "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391");
        assert_eq!(
            git_blob_id(b"hello world\n"),
            "3b18e512dba79e4c8300dd08aeb37f8e728b8dad"
        );
    }

    #[test]
    fn webhook_signatures_follow_githubs_example() {
        // docs.github.com, "Validating webhook deliveries": its secret, payload and signature.
        let secret = b"It's a Secret to Everybody";
        let expected = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17";
        assert_eq!(webhook_signature(secret, b"Hello, World!"), expected);
        assert!(webhook_signature_holds(secret, b"Hello, World!", expected));
        assert!(!webhook_signature_holds(secret, b"Hello, World?", expected));
        assert!(!webhook_signature_holds(
            b"another",
            b"Hello, World!",
            expected
        ));
        assert!(!webhook_signature_holds(
            secret,
            b"Hello, World!",
            &expected[7..]
        ));
        assert!(!webhook_signature_holds(
            secret,
            b"Hello, World!",
            "sha256=zz"
        ));
        assert!(!webhook_signature_holds(
            secret,
            b"Hello, World!",
            "sha1=757107ea"
        ));
    }

    #[test]
    fn instants_and_challenges() {
        assert_eq!(rfc3339_micros("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            rfc3339_micros("2016-07-11T22:14:10Z"),
            Some(1_468_275_250_000_000)
        );
        assert_eq!(
            rfc3339_micros("2016-07-11T22:14:10.5Z"),
            Some(1_468_275_250_500_000)
        );
        for bad in [
            "",
            "2016-07-11 22:14:10Z",
            "2016-07-11T22:14:10+01:00",
            "2016-13-11T22:14:10Z",
            "2016-07-11T22:14:10.Z",
        ] {
            assert_eq!(rfc3339_micros(bad), None, "{bad}");
        }
        for micros in [
            0,
            951_782_400_000_000,
            1_468_275_250_000_000,
            1_800_000_000_000_000,
        ] {
            assert_eq!(
                rfc3339_text(micros).as_deref().and_then(rfc3339_micros),
                Some(micros)
            );
        }
        // RFC 7636, appendix B.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
