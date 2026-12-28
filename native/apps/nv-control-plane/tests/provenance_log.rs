//! What the plane writes when it takes the operator's file of trusted builders
//! (`src/provenance.rs`).
//!
//! A program of its own, with one test, as `request_log.rs` is.

use std::path::Path;
use std::sync::{Arc, Mutex};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use nv_control_plane::provenance::{Seen, look};
use nv_github::codec;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{Value, json};
use tracing::instrument::WithSubscriber;

#[path = "../../../crates/nv-authority-pg/tests/common/mod.rs"]
mod common;

use common::scanned::{World, fail};
use common::{Failure, Outcome, unique};

/// Where the log lines go.
#[derive(Clone, Default)]
struct Written(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Written {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut held) = self.0.lock() {
            held.extend_from_slice(bytes);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What a look at this file writes.
async fn written(world: &World, file: &Path, seen: &mut Seen) -> String {
    let written = Written::default();
    let to = written.clone();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_writer(move || to.clone())
        .finish();
    look(&world.store, file, seen)
        .with_subscriber(subscriber)
        .await;
    let held = written.0.lock().map_or_default(|held| held.clone());
    String::from_utf8_lossy(&held).into_owned()
}

/// A builder that the operator names, and the id of the key.
fn builder() -> Result<(Value, String), Failure> {
    let made = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).map_err(fail)?;
    let made = Ed25519KeyPair::from_pkcs8(made.as_ref()).map_err(fail)?;
    let before: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
    let key = [before, made.public_key().as_ref()].concat();
    let text = STANDARD.encode(&key);
    let named = json!({
        "name": "Release builder",
        "key": format!("-----BEGIN PUBLIC KEY-----\n{text}\n-----END PUBLIC KEY-----\n"),
        "repositories": [701],
        "from": "2026-01-01T00:00:00Z",
        "until": "2036-01-01T00:00:00Z",
    });
    Ok((named, codec::sha256_hex(&key)))
}

/// A key that was taken back stays so, and an operator whose file says otherwise
/// has to read that somewhere: whose it is, by the key's id. So has one whose
/// file another plane does not have.
#[tokio::test]
async fn an_operator_can_read_that_a_file_was_not_taken_as_it_says() -> Outcome {
    let world = World::new().await?;
    let (good, key) = builder()?;
    let mut stolen = good.clone();
    let since = json!({ "since": "2026-12-01T00:00:00Z", "why": "Stolen" });
    stolen
        .as_object_mut()
        .ok_or("a builder")?
        .insert("revoked".to_owned(), since);
    let place = std::env::temp_dir().join(format!("nv-trust-log-{}.json", unique()));
    let elsewhere = place.with_extension("other");
    for (file, signer) in [(&place, &stolen), (&elsewhere, &good)] {
        let trust = json!({ "schema": "nebulavisory.provenance-trust/1", "signers": [signer] });
        std::fs::write(file, trust.to_string())?;
    }
    let (mut ours, mut other) = (Seen::default(), Seen::default());
    let (stays, another) = (
        "a key that was taken back stays so",
        "another file of trusted builders was in force",
    );

    let first = written(&world, &place, &mut ours).await;
    assert!(first.contains("was taken"), "{first}");
    assert!(
        !first.contains(stays) && !first.contains(another),
        "{first}"
    );
    // The file of before, on another machine.
    let old = written(&world, &elsewhere, &mut other).await;
    assert!(old.contains(stays) && old.contains(&key), "{old}");
    // Ours is taken again, and says that another was there; and then there is nothing to say.
    let again = written(&world, &place, &mut ours).await;
    assert!(again.contains(another) && !again.contains(stays), "{again}");
    assert_eq!(written(&world, &place, &mut ours).await, "");
    for file in [place, elsewhere] {
        std::fs::remove_file(file)?;
    }
    world.end().await
}
