//! Whose signature counts on a record of a build (NX-9, ADR-127, migration 061).
//!
//! The plane hands in the signers that its operator's file names ([`Trust`]),
//! whole. For which repositories a key may speak says something of whoever has
//! them. So the signers are read by the service's own work alone, by row
//! security, and what is judged by them is judged for one repository.
//!
//! What a signature is worth is decided where it is used
//! (`nv_authority::provenance`): when it is received, by the signers as they
//! are then ([`AssetStore::trusted`]), and again with each review of the
//! repository, by those there are now ([`weigh`]). The signature is never
//! changed. What it is worth stands beside it.

use std::collections::HashMap;

use nv_authority::provenance::{Term, Worth};
use serde_json::{Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::StoreError;
use crate::advisories::LOOKED_MINUTES;
use crate::assets::{AssetStore, Outcome, Refused, Scope};

/// A signature that counts.
pub(crate) const TRUSTED: &str = "trusted";
/// Whether the record of the row `o` has one.
pub(crate) const COUNTS: &str = "EXISTS (SELECT 1 FROM nv_assurance_signature_standings s WHERE s.record_id = o.record_id AND s.standing = 'trusted')";
/// Whether the row `o` is heard as what somebody stated: nobody signed its
/// record, or somebody did whose key the file only names no more. What a key
/// that is taken back signed may be a thief's, and is nobody's word; and a thief
/// who signs somebody else's record too takes nothing from it.
pub(crate) const STATED: &str = "(NOT o.signed OR EXISTS (SELECT 1 FROM nv_assurance_signature_standings s WHERE s.record_id = o.record_id AND s.standing = 'unlisted'))";

/// Whether what the record `record` says that it saw is anybody's word: nobody
/// signed it, or somebody did whose key is not taken back.
pub(crate) fn heeded(record: &str) -> String {
    format!(
        "({record}.envelope IS NULL OR EXISTS (SELECT 1 FROM nv_assurance_signature_standings s WHERE s.record_id = {record}.record_id AND s.standing <> 'revoked'))"
    )
}

/// The signature that is told of a record: one that counts where there is any,
/// and one by a key that is taken back only where there is no other; and of
/// those the one that was received first.
pub(crate) fn signature_of(record: &str) -> String {
    format!(
        "SELECT g.signer, g.key_id, g.received_at, s.standing, s.since, s.revoked_since, s.revoked_why
           FROM nv_assurance_signatures g JOIN nv_assurance_signature_standings s USING (record_id, key_id)
          WHERE g.record_id = {record} ORDER BY s.standing <> 'trusted', s.standing = 'revoked', g.received_at, g.key_id LIMIT 1"
    )
}

/// Whether nobody has read the operator's file for minutes, or ever: no
/// signature counts then, whatever is kept of it.
pub(crate) fn unsaid() -> String {
    format!(
        "COALESCE((SELECT q.read_at < now() - {LOOKED_MINUTES} * interval '1 minute' FROM nv_provenance_trust q), true)"
    )
}

/// When a key may speak, as the columns of the signer `k`, in microseconds.
const TERM: &str = "(extract(epoch FROM k.valid_from) * 1000000)::int8 AS valid_from, (extract(epoch FROM k.valid_until) * 1000000)::int8 AS valid_until,
                (extract(epoch FROM k.revoked_since) * 1000000)::int8 AS revoked_since, k.revoked_why";

/// One key that an operator trusts, and for what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signer {
    /// The SHA-256 of the key.
    pub key_id: String,
    /// What people call whoever signs with it.
    pub name: String,
    /// The public key, as DER (`SubjectPublicKeyInfo`).
    pub key: Vec<u8>,
    pub term: Term,
    /// Why it is taken back, where it is.
    pub revoked_why: Option<String>,
}

/// The most keys of one repository: every signature that is handed in for it is
/// tried with each of those.
pub const KEYS_PER_REPOSITORY: i64 = 20;

/// A signer with the repositories that it may speak for, by GitHub's ids.
type Named = (Signer, Vec<i64>);

/// The operator's file as it was read, whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trust {
    /// The SHA-256 of the file.
    pub digest: String,
    pub signers: Vec<Named>,
}

/// What became of a file that was handed in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Took {
    /// Whether another was the last one that was taken, or none was.
    pub new: bool,
    /// The keys that it calls good, or good for longer, and that are taken back
    /// all the same: an earlier file took them back.
    pub stay_taken_back: Vec<String>,
}

/// By what a record of one repository is judged as it is received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trusted {
    /// Which state of the file this is: what is judged by it is kept only while it is the one.
    pub seq: i64,
    /// When the service received what it judges by this, by the database's
    /// clock, in microseconds since the epoch.
    pub at: i64,
    /// GitHub's id of the repository.
    pub repository: i64,
    /// Every key that is named for it, those too that may not speak any more.
    pub signers: Vec<Signer>,
}

/// A signature that counted when it was received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub key_id: String,
    pub signer: String,
    /// As it came, in base64.
    pub sig: String,
}

/// By what a signed record is taken: the envelope as it came, and those of its
/// signatures that count, with what they were judged by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub envelope: String,
    pub seq: i64,
    pub received_at: i64,
    pub signatures: Vec<Signature>,
}

impl AssetStore {
    /// Has these be the signers that are trusted, in the place of all before
    /// them but the keys that were taken back, where another file was the last
    /// one; and says what that came to.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`]; those before them stay then.
    pub async fn take_trust(&self, trust: Trust) -> Result<Took, StoreError> {
        self.transact(Scope::System, move |c| {
            Box::pin(async move { Ok(Ok(take(c, trust).await?)) })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// Keeps that the file of signers was looked at and holds nothing new, or
    /// why it could not be read. The signers that were last taken stay.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn trust_checked(&self, problem: Option<&'static str>) -> Result<(), StoreError> {
        self.transact(Scope::System, move |c| {
            Box::pin(async move { Ok(Ok(checked(c, problem).await?)) })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// By what a record of this repository is judged now. None where no signer
    /// was ever named, or nobody has read the file for minutes.
    ///
    /// # Errors
    ///
    /// [`Refused::Unknown`] for a repository this workspace does not hold,
    /// [`Refused::NotOwner`], and any [`StoreError`].
    pub async fn trusted(
        &self,
        principal: &str,
        workspace: &str,
        asset: &str,
    ) -> Outcome<Option<Trusted>> {
        let (w, a) = (workspace.to_owned(), asset.to_owned());
        let scope = Scope::Owner {
            principal,
            workspace,
        };
        let repository = self.snapshot(scope, move |c| {
            Box::pin(async move {
                let id: Option<i64> = sqlx::query_scalar(
                    "SELECT provider_repository_id FROM nv_asset_repositories WHERE workspace_id = $1::uuid AND asset_id = $2::uuid",
                )
                .bind(w)
                .bind(a)
                .fetch_optional(&mut *c)
                .await?;
                Ok(id.ok_or(Refused::Unknown))
            })
        });
        let repository = match repository.await? {
            Ok(repository) => repository,
            Err(refused) => return Ok(Err(refused)),
        };
        self.snapshot(Scope::System, move |c| {
            Box::pin(async move { Ok(Ok(trusted_for(c, repository).await?)) })
        })
        .await
    }
}

/// The time of the signer `k` in this row ([`TERM`]); none where no signer is.
fn term_of(row: &PgRow) -> Result<Option<Term>, sqlx::Error> {
    let [from, until, revoked_since]: [Option<i64>; 3] = [
        row.try_get("valid_from")?,
        row.try_get("valid_until")?,
        row.try_get("revoked_since")?,
    ];
    Ok(from.zip(until).map(|(from, until)| Term {
        from,
        until,
        revoked_since,
    }))
}

fn signer_of(row: &PgRow) -> Result<Signer, sqlx::Error> {
    Ok(Signer {
        key_id: row.try_get("key_id")?,
        name: row.try_get("name")?,
        key: row.try_get("key")?,
        term: term_of(row)?.ok_or_else(|| sqlx::Error::Decode("a signer's time".into()))?,
        revoked_why: row.try_get("revoked_why")?,
    })
}

async fn trusted_for(
    c: &mut sqlx::PgConnection,
    repository: i64,
) -> Result<Option<Trusted>, sqlx::Error> {
    let state: Option<(i64, i64)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT seq, (extract(epoch FROM clock_timestamp()) * 1000000)::int8 FROM nv_provenance_trust WHERE seq > 0 AND NOT {}",
        unsaid()
    )))
    .fetch_optional(&mut *c)
    .await?;
    let Some((seq, at)) = state else {
        return Ok(None);
    };
    // No more than are tried. A key that is taken back stays here when the file names it no more, and is tried last: by none
    // of those does anything count.
    let signers = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT k.key_id, k.name, k.key, {TERM} FROM nv_provenance_signers k WHERE $1 = ANY(k.repositories)
          ORDER BY k.revoked_since DESC NULLS FIRST, k.key_id LIMIT $2"
    )))
    .bind(repository)
    .bind(KEYS_PER_REPOSITORY)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(signer_of)
    .collect::<Result<_, sqlx::Error>>()?;
    Ok(Some(Trusted {
        seq,
        at,
        repository,
        signers,
    }))
}

async fn checked(c: &mut sqlx::PgConnection, problem: Option<&str>) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nv_provenance_trust AS q (trust, checked_at, problem, read_at) VALUES (true, clock_timestamp(), $1, CASE WHEN $1 IS NULL THEN clock_timestamp() END)
         ON CONFLICT (trust) DO UPDATE SET checked_at = EXCLUDED.checked_at, problem = EXCLUDED.problem, read_at = COALESCE(EXCLUDED.read_at, q.read_at)",
    )
    .bind(problem)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Whom to trust by a file, where these were trusted before it, each once and in
/// the order of their keys; and which keys it calls good that are taken back.
///
/// A key that was taken back stays so, from the earliest moment that any file
/// gave, also where this one names it no more. A file of before may come after
/// the one that took the key back: from another plane, or with a restored disk.
/// It would else give a thief the key again. But one that this file does not
/// name speaks at no time, and what it signed before counts no more: its time is
/// over as it begins, until a file names it again with another.
fn after(before: &[Named], file: Vec<Named>) -> (Vec<Named>, Vec<String>) {
    let gone = before
        .iter()
        .filter(|one| one.0.term.revoked_since.is_some());
    let mut gone: HashMap<&str, &Named> = gone.map(|one| (one.0.key_id.as_str(), one)).collect();
    let (mut now, mut stay) = (file, Vec::new());
    for (one, repositories) in &mut now {
        repositories.sort_unstable();
        let since = one.term.revoked_since;
        let was = gone.remove(one.key_id.as_str()).map(|(was, _)| was);
        let is_later = |was: &&Signer| since.is_none() || since > was.term.revoked_since;
        if let Some(was) = was.filter(is_later) {
            one.term.revoked_since = was.term.revoked_since;
            one.revoked_why.clone_from(&was.revoked_why);
            stay.push(one.key_id.clone());
        }
    }
    for (mut one, repositories) in gone.into_values().cloned() {
        one.term.until = one.term.from.saturating_add(1);
        now.push((one, repositories));
    }
    now.sort_unstable_by(|a, b| a.0.key_id.cmp(&b.0.key_id));
    (now, stay)
}

/// The repositories of which any signer is another by these than by those. One
/// that is the same, and is given a repository more or less, is another for that
/// one alone: else a workspace would see its results asked about again when
/// somebody else's repository is given to the builder that they share.
fn others(before: &[Named], now: &[Named]) -> Vec<i64> {
    let of = |all: &[Named], than: &[Named]| -> Vec<i64> {
        let than: HashMap<&str, &Named> = than
            .iter()
            .map(|one| (one.0.key_id.as_str(), one))
            .collect();
        let others = all.iter().flat_map(|(signer, repositories)| {
            let same = than.get(signer.key_id.as_str());
            let same = same.filter(|(other, _)| other == signer);
            let had = same.map_or(&[][..], |(_, repositories)| repositories);
            repositories.iter().filter(|one| !had.contains(one))
        });
        others.copied().collect()
    };
    [of(before, now), of(now, before)].concat()
}

async fn take(c: &mut sqlx::PgConnection, trust: Trust) -> Result<Took, sqlx::Error> {
    // Its row is held from here on, so two planes take one after the other, and no review goes on meanwhile.
    checked(c, None).await?;
    let same = "SELECT COALESCE(digest = $1, false) FROM nv_provenance_trust";
    let same = sqlx::query_scalar(same).bind(&trust.digest);
    if same.fetch_one(&mut *c).await? {
        return Ok(Took::default());
    }
    let before = "SELECT k.key_id, k.name, k.key, k.repositories, {TERM} FROM nv_provenance_signers k ORDER BY k.key_id";
    let before = sqlx::query(sqlx::AssertSqlSafe(before.replace("{TERM}", TERM)));
    let before = before.fetch_all(&mut *c).await?;
    let named = |row: &PgRow| Ok((signer_of(row)?, row.try_get("repositories")?));
    let before = before
        .iter()
        .map(named)
        .collect::<Result<Vec<Named>, sqlx::Error>>()?;
    let (now, stay_taken_back) = after(&before, trust.signers);
    sqlx::query(
        "UPDATE nv_provenance_trust SET seq = CASE WHEN $2 OR seq = 0 THEN seq + 1 ELSE seq END, digest = $1, taken_at = clock_timestamp()",
    )
    .bind(&trust.digest)
    .bind(now != before)
    .execute(&mut *c)
    .await?;
    let took = Took {
        new: true,
        stay_taken_back,
    };
    if now == before {
        return Ok(took);
    }
    // What was signed for a repository is asked about again where its own signers are others, or where a key signed for it
    // that is taken back now, and nowhere else: two planes with two files would else have everything asked again at each
    // look of either.
    let was = |one: &Signer| before.iter().any(|(was, _)| was == one);
    let taken_back = now.iter().map(|(one, _)| one);
    let taken_back = taken_back.filter(|one| one.term.revoked_since.is_some() && !was(one));
    sqlx::query(
        "UPDATE nv_assurance_reviews v SET facts = '' FROM nv_asset_repositories r
          WHERE r.asset_id = v.asset_id AND EXISTS (SELECT 1 FROM nv_assurance_signatures g WHERE g.asset_id = r.asset_id
                                                       AND (r.provider_repository_id = ANY($1) OR g.key_id = ANY($2)))",
    )
    .bind(others(&before, &now))
    .bind(taken_back.map(|one| one.key_id.as_str()).collect::<Vec<_>>())
    .execute(&mut *c)
    .await?;
    sqlx::query("DELETE FROM nv_provenance_signers")
        .execute(&mut *c)
        .await?;
    for (one, repositories) in &now {
        sqlx::query(
            "INSERT INTO nv_provenance_signers(key_id, name, key, repositories, valid_from, valid_until, revoked_since, revoked_why)
             VALUES ($1, $2, $3, $4, timestamptz 'epoch' + $5::int8 * interval '1 microsecond', timestamptz 'epoch' + $6::int8 * interval '1 microsecond',
                     timestamptz 'epoch' + $7::int8 * interval '1 microsecond', $8)",
        )
        .bind(&one.key_id)
        .bind(&one.name)
        .bind(&one.key)
        .bind(repositories)
        .bind(one.term.from)
        .bind(one.term.until)
        .bind(one.term.revoked_since)
        .bind(&one.revoked_why)
        .execute(&mut *c)
        .await?;
    }
    Ok(took)
}

/// Keeps these signatures of a record, each as one that counts, and says
/// whether any of them is new. One by a key that signed the record before is
/// the one that is there.
pub(crate) async fn keep(
    c: &mut sqlx::PgConnection,
    [workspace, asset, record]: [&str; 3],
    signed: &Signed,
) -> Result<bool, sqlx::Error> {
    let of = |field: fn(&Signature) -> &str| signed.signatures.iter().map(field).collect();
    let [keys, signers, sigs]: [Vec<&str>; 3] = [
        of(|one| &one.key_id),
        of(|one| &one.signer),
        of(|one| &one.sig),
    ];
    let kept = sqlx::query(
        "WITH made AS (
           INSERT INTO nv_assurance_signatures(record_id, key_id, workspace_id, asset_id, signer, sig, received_at)
           SELECT $1::uuid, n.key_id, $2::uuid, $3::uuid, n.signer, n.sig, timestamptz 'epoch' + $7::int8 * interval '1 microsecond'
             FROM unnest($4::text[], $5::text[], $6::text[]) AS n(key_id, signer, sig) ON CONFLICT DO NOTHING RETURNING *)
         INSERT INTO nv_assurance_signature_standings(record_id, key_id, workspace_id, standing, since)
         SELECT record_id, key_id, workspace_id, 'trusted', received_at FROM made",
    )
    .bind(record)
    .bind(workspace)
    .bind(asset)
    .bind(keys)
    .bind(signers)
    .bind(sigs)
    .bind(signed.received_at)
    .execute(&mut *c)
    .await?;
    Ok(kept.rows_affected() > 0)
}

/// What a signature is worth, as it is kept: `unlisted` where the file names
/// its key no more, or not for this repository and that time.
const fn standing(worth: Option<Worth>) -> &'static str {
    match worth {
        Some(Worth::Counts) => TRUSTED,
        Some(Worth::TakenBack) => "revoked",
        Some(Worth::OutOfTerm) | None => "unlisted",
    }
}

/// Looks again at what every signature on the records of a repository is
/// worth, by the signers as they are now, and writes what is another. A key
/// counts for the repositories that the file names it for; one that is taken
/// back is that for each that it ever signed for.
pub(crate) async fn weigh(c: &mut sqlx::PgConnection, asset: &str) -> Result<(), sqlx::Error> {
    let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT g.record_id::text AS record_id, g.key_id, s.standing, {TERM}, COALESCE(r.provider_repository_id = ANY(k.repositories), false) AS named,
                (extract(epoch FROM g.received_at) * 1000000)::int8 AS received_at, (extract(epoch FROM p.observed_at) * 1000000)::int8 AS observed_at
           FROM nv_assurance_signatures g JOIN nv_assurance_signature_standings s USING (record_id, key_id) JOIN nv_assurance_records p USING (record_id)
           JOIN nv_asset_repositories r ON r.asset_id = g.asset_id
           LEFT JOIN nv_provenance_signers k ON k.key_id = g.key_id
          WHERE g.asset_id = $1::uuid"
    )))
    .bind(asset)
    .fetch_all(&mut *c)
    .await?;
    let mut changed: Vec<Value> = Vec::new();
    for row in &rows {
        let term = term_of(row)?;
        let (received_at, observed_at) = (row.try_get("received_at")?, row.try_get("observed_at")?);
        let (worth, named): (_, bool) = (
            term.map(|term| term.of(received_at, observed_at)),
            row.try_get("named")?,
        );
        let now = standing(worth.filter(|worth| named || *worth == Worth::TakenBack));
        let revoked = term.filter(|_| now == "revoked");
        // Of one that is taken back since when, and why, may be another by now.
        if revoked.is_some() || row.try_get::<&str, _>("standing")? != now {
            let (record, key): (&str, &str) = (row.try_get("record_id")?, row.try_get("key_id")?);
            let why: Option<&str> = row.try_get("revoked_why")?;
            changed.push(json!({
                "record_id": record, "key_id": key, "standing": now, "revoked_since": revoked.and_then(|term| term.revoked_since),
                "revoked_why": why.filter(|_| revoked.is_some()),
            }));
        }
    }
    if changed.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE nv_assurance_signature_standings s
            SET standing = n.standing, revoked_since = timestamptz 'epoch' + n.revoked_since * interval '1 microsecond', revoked_why = n.revoked_why,
                since = CASE WHEN s.standing = n.standing THEN s.since ELSE clock_timestamp() END
           FROM jsonb_to_recordset($1::jsonb) AS n(record_id uuid, key_id text, standing text, revoked_since int8, revoked_why text)
          WHERE s.record_id = n.record_id AND s.key_id = n.key_id",
    )
    .bind(Value::from(changed).to_string())
    .execute(&mut *c)
    .await?;
    Ok(())
}
