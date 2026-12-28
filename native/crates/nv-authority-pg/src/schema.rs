//! Whether the database is the one this build was made for.
//!
//! The migration runner (`apps/api/src/platform/persistence/migrations.ts`)
//! holds one advisory lock, exclusively, for as long as it applies, and
//! records each file it applied with its checksum. A transaction here takes
//! that lock shared, so it and a migration never run at once, and then holds
//! the whole record, in order, to one of the two this build was made with: a
//! newer or an older schema, a file missing from the middle, a file changed
//! since and a record that is half of each are refused.

use crate::StoreError;

/// The schema this build reads and writes: the newest file in `db/migrations`
/// when it was built. Any other newest migration, older or newer, is refused,
/// as the server's own verification refuses one it does not know.
pub const SCHEMA: &str = "063_owner_read_policy";

/// The two records that make this schema (ADR-126): every numbered file up to
/// [`SCHEMA`], as a database that 001 began has them, and the baseline with
/// the files after it, as one made new since has. Each is the SHA-256 of its
/// `id:checksum` lines in order, a checksum being the SHA-256 the runner
/// records. `tests/scan_races.rs` works both out from `db/migrations` again.
pub const SCHEMA_DIGESTS: [&str; 2] = [
    "ffd53eadfec4341ddb2b2d4d7a95e9172576b2ce6ef74ae47b425456652f6f76",
    "85459e67a3018ccf272b9e124e7cda8bfd0aee04873788bda7f48bd11fb1c41e",
];

/// The lock the migration runner holds while it applies migrations
/// (`ADVISORY_LOCK_ID` in `migrations.ts`).
const MIGRATION_LOCK: i64 = 562_935_221;

/// What a transaction does when a migration is running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gate {
    /// Refuses at once.
    Refuse,
    /// Waits for it to end, up to the store's bound on a lock.
    Wait,
}

/// Why the schema is not this build's to work on, if it is not. The runner
/// holds its lock exclusively, so this transaction's shared hold is refused,
/// or waits, while a migration runs, and holds the next one off until this
/// transaction ends. The record is read by a later statement than the lock,
/// so what a migration that has just ended committed is in it.
pub(crate) async fn problem(
    connection: &mut sqlx::PgConnection,
    gate: Gate,
) -> Result<Option<StoreError>, sqlx::Error> {
    let free = match gate {
        Gate::Refuse => {
            sqlx::query_scalar("SELECT pg_try_advisory_xact_lock_shared($1)")
                .bind(MIGRATION_LOCK)
                .fetch_one(&mut *connection)
                .await?
        }
        Gate::Wait => {
            sqlx::query("SELECT pg_advisory_xact_lock_shared($1)")
                .bind(MIGRATION_LOCK)
                .execute(&mut *connection)
                .await?;
            true
        }
    };
    if !free {
        return Ok(Some(StoreError::Migrating));
    }
    let (newest, digest): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT max(migration_id COLLATE \"C\"),
                encode(sha256(convert_to(string_agg(migration_id || ':' || checksum, E'\\n' ORDER BY migration_id COLLATE \"C\"), 'UTF8')), 'hex')
           FROM nv_schema_migrations",
    )
    .fetch_one(&mut *connection)
    .await?;
    Ok(if newest.as_deref() != Some(SCHEMA) {
        Some(StoreError::Schema(newest))
    } else if !digest.is_some_and(|digest| SCHEMA_DIGESTS.contains(&digest.as_str())) {
        Some(StoreError::SchemaRecord)
    } else {
        None
    })
}
