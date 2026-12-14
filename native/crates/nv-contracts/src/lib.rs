//! Versioned wire contracts for native Nebulavisory services.
//!
//! Every type and rule here is ported from `packages/contracts/src` and keeps
//! that module's behaviour. The TypeScript modules remain the reference until a
//! differential comparison (native/differential/) shows the port gives
//! the same answer on the same input; where JavaScript semantics cannot be
//! reproduced (a lone UTF-16 surrogate), the difference is named in the item's
//! documentation and in the differential report rather than hidden.
//!
//! The crate is pure: no I/O, no clock, no randomness. A caller that needs a
//! fresh support reference hands one in.

pub mod envelope;
pub mod ids;
pub mod text;
pub mod workspace;

/// The native contract surface's own version, sent with every native answer.
pub const NATIVE_CONTRACT_VERSION: u32 = 1;
