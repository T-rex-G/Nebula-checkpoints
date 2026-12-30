//! Deterministic authority decisions over typed facts (Genesis NX-3, ADR-111).
//!
//! The crate decides; it never reads. A caller gathers the facts in one
//! database snapshot, read with the database's own clock
//! (`nv-authority-pg`), and hands them in: the answer depends on those facts
//! alone, so the same facts always give the same answer. Anything missing,
//! unknown or malformed is a refusal, never an admission.
//!
//! Three questions are kept apart, each answered only when the one before it
//! admitted:
//!
//! - authentication ([`session`]): does the browser's value open a live
//!   session of an active principal in its current epoch?
//! - membership ([`workspace`]): is that principal a member of the workspace
//!   its session names, and in what role?
//! - asset authority ([`asset`]): may that principal act on a given asset,
//!   for a given purpose, now? Nothing grants it yet: no asset is connected
//!   before NX-4, so every asset question is refused.
//!
//! A site, a domain or host a workspace registers without any provider
//! ([`site`]), meets its own checks: its canonical name, the challenge that
//! proves control of it, and the passive monitoring its owner authorised.
//! What this deployment may read of a public one is an operator's to approve
//! ([`public_read`]), and only at a public [`address`].
//!
//! What a check came to is decided once, and whether it still stands is asked
//! again whenever something it rested on may have changed ([`assurance`]). One
//! of those is whose word it is: a key that signed it speaks for a time that an
//! operator names, and may be taken back ([`provenance`]).
//!
//! A decision that admits carries a [`workspace::Stamp`] of the facts it
//! rested on, and [`workspace::recheck`] holds a later step (a queued action,
//! a publication) to those same facts read again.
//!
//! This crate reaches no database driver, async runtime, network or HTTP
//! crate: `ci/native-dependency-policy.js` holds that edge on what Cargo
//! resolves, in the native CI job, and `test/native-dependency-policy.test.js`
//! holds the policy to the weakenings it must refuse.

pub mod address;
pub mod asset;
pub mod assurance;
pub mod clock;
pub mod connection;
pub mod provenance;
pub mod public_read;
pub mod session;
pub mod site;
pub mod workspace;
