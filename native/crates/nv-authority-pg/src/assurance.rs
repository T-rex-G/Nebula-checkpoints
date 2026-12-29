//! What was claimed of a repository, on what evidence, and whether it still
//! stands (NX-7, ADR-127, migration 058).
//!
//! Evidence comes from two places: a scan of this service, which makes two
//! claims of its commit as soon as it has succeeded, and a record its owner
//! hands in ([`Record`]). Neither is ever changed. Whether a claim stands is
//! decided from the facts of one moment (`nv_authority::assurance`): the
//! advisories the feed holds, the newest version seen of each part it rests
//! on, the branch, the rules in force, a policy taken back, its age, and the
//! access to the repository. It is asked again when one of those is another
//! than it was, and never otherwise; asking twice changes nothing. What
//! changed is added to the claim's own history, with every reason. Until it
//! was asked again, however long that takes, nobody is told that it stands.
//!
//! What a scan claims of its inventory is written once as well, and compared
//! with every feed that is taken. That the feed covers all of its packages is
//! no part of what it came to, but one of the things it rests on: so it is not
//! known to hold while one is left out, and holds by a feed that covers them
//! all, with no other scan.
//!
//! The order in which things came does not matter: the newest claim of a key
//! is the one that is asked about, by when it was observed, and one that
//! arrives late takes the place of none that is newer. Of two observed at one
//! moment the one that failed is asked about.
//!
//! A record may be signed (NX-9, `provenance`). What nobody signed can only make
//! worse what a signature that counts claims: it takes its place where it was
//! observed later and says worse, and in no other case, whichever came first.
//! Whoever may hand in a record could else hide a signed failure under a pass
//! that is only stated, and an old signed pass would hide a failure that its
//! owner saw since. It goes by the signatures that count now. So where a key is
//! taken back, what another one signed before has its place again.

use std::collections::{HashMap, HashSet};

use nv_authority::assurance::{
    Because, Claim, Need, Now, Outcome as Came, Source, State, Why, differs, stand,
};
use nv_manifests::advisory::{self, Answer};
use nv_manifests::name_key;
use serde::Serialize;
use serde_json::{Map, Value, json};
use sqlx::Row;
use sqlx::postgres::PgRow;

use crate::StoreError;
use crate::advisories::{
    JUDGED_AT_ONCE, LISTED, LOOKED_MINUTES, OLD_DAYS, Standing, everybodys, later_than_its_copy,
};
use crate::assets::{AssetStore, Outcome, Refused, Scope, audit};
pub use crate::assurance_record::{LONGEST, Record};
use crate::assurance_view::read;
use crate::findings::{fit, size};
use crate::provenance::{self, COUNTS, STATED, Signed, TRUSTED};
use crate::told::{self, Known as Heard};

/// How long what a scan claims is fresh.
const FRESH_DAYS: i64 = 30;
/// A day in microseconds.
const DAY: i64 = 86_400_000_000;
/// The most records of one kind that a repository ever keeps, those that came
/// signed and those that did not: none is taken away for another, and what
/// nobody signed uses up no room of what somebody did.
pub const RECORDS_PER_ASSET: i64 = 250;
/// The most different checks that its records of one kind may claim. Asking
/// about all of both again fits the time one transaction has, and with twice as
/// many it does not: nor does it with twice as many records.
pub const CHECKS_PER_ASSET: i64 = 100;
/// The most claims that one review reads: the newest of each check, and as many
/// of those that it took the place of as fit. The rest are for the next one.
const MOST_ASKED: i64 = 1000;
/// Whether the workspace may read the repository `r` now: it is selected, for
/// long enough, by a connection that is neither suspended nor to be proven again.
pub(crate) const ACCESS: &str = "EXISTS (SELECT 1 FROM nv_asset_grants g JOIN nv_asset_connections c ON c.connection_id = r.connection_id AND c.workspace_id = r.workspace_id
                 WHERE g.workspace_id = r.workspace_id AND g.asset_id = r.asset_id AND g.state = 'verified' AND g.expires_at > now() AND c.state = 'verified')";
/// How far ahead of the clock a record may say that it was observed.
const AHEAD_MINUTES: i64 = 5;
/// After how many minutes without a word of the plane that says the rules in
/// force another says them instead. It tries once a minute: so it has them
/// before they count as unsaid ([`LOOKED_MINUTES`]), and no claim falls in
/// between for want of a plane that is there.
const TAKEN_OVER_MINUTES: i64 = 3;
/// The most reasons that are kept of one claim, the gravest.
pub(crate) const MOST_REASONS: usize = 40;
/// The most matches of a scan's packages with an advisory that are asked about.
const MOST_MATCHES: i64 = 50;
/// The engine whose rules this deployment pins.
const OWN_ENGINE: &str = "uranus";

/// How good this outcome is, the worst first.
fn good(outcome: &str) -> String {
    format!("CASE {outcome} WHEN 'fail' THEN 0 WHEN 'unknown' THEN 1 ELSE 2 END")
}

/// The first of the claims `o` of this check that such a one is of: the newest
/// observed, and of one moment the one that says the worst, whichever came first.
fn first([asset, key]: [&str; 2], such: &str) -> String {
    let good = good("o.outcome");
    format!(
        "SELECT o.claim_id, o.observed_at, {good} AS good FROM nv_assurance_claims o LEFT JOIN nv_assurance_records p ON p.record_id = o.record_id
          WHERE o.asset_id = {asset} AND o.key = {key}{such} ORDER BY o.observed_at DESC, good, COALESCE(p.digest, o.scan_id::text) LIMIT 1"
    )
}

/// The first of them with a signature that counts, as `vouched`.
fn vouched(check: [&str; 2]) -> String {
    let such = format!(" AND o.signed AND {COUNTS}");
    format!("LATERAL ({}) vouched", first(check, &such))
}

/// Whether what nobody signed, observed `at` such a moment and with this
/// `outcome`, takes the place of the `vouched` claim of its check: where it is
/// later and says worse. All that is said of the two goes by this.
fn worse(at: &str, outcome: &str) -> String {
    format!(
        "({at} > vouched.observed_at AND {} < vouched.good)",
        good(outcome)
    )
}

/// The claim of each check of these repositories that is asked about, as
/// `newest` with its repository and key: the first with a signature that counts,
/// or the first that is only [`STATED`] of those that are [`worse`]; and where
/// there is no signature that counts, the first of all. But a pass whose
/// signature does not count takes the place of no failure, and nothing by a key
/// that is taken back does, a failure neither: a thief, who chooses the word,
/// would else hide one for good. It is found in the index,
/// check after check, so that however many it took the place of are never
/// visited.
pub(crate) fn newest_claims(assets: &str) -> String {
    let check = ["each.asset_id", "each.key"];
    let stated = format!(" AND {STATED} AND {}", worse("o.observed_at", "o.outcome"));
    let id = |such: &str, and: &str| {
        let first = first(check, such);
        format!("(SELECT one.claim_id FROM ({first}) one{and})")
    };
    let heard = format!(
        " AND (o.outcome = 'fail' OR NOT o.signed OR (o.outcome = 'unknown' AND {STATED}))"
    );
    // A failure that is somebody's word comes before one by a key that is taken back: that one may be a thief's, and would
    // else hide it behind a part that has another version since, or behind a term of a day.
    let ours = id(&format!("{heard} AND {STATED}"), " WHERE one.good = 0");
    let failed = id(&heard, " WHERE one.good = 0");
    let (vouched, worse, any) = (vouched(check), id(&stated, ""), id("", ""));
    format!(
        "WITH RECURSIVE each AS (
           SELECT one.asset_id, first.key FROM {assets} AS one(asset_id) CROSS JOIN LATERAL (
             SELECT o.key FROM nv_assurance_claims o WHERE o.asset_id = one.asset_id ORDER BY o.key LIMIT 1) first
           UNION ALL
           SELECT each.asset_id, next.key FROM each CROSS JOIN LATERAL (
             SELECT o.key FROM nv_assurance_claims o WHERE o.asset_id = each.asset_id AND o.key > each.key ORDER BY o.key LIMIT 1) next),
         newest AS MATERIALIZED (SELECT each.asset_id, each.key, COALESCE({worse}, vouched.claim_id, {ours}, {failed}, {any}) AS claim_id FROM each LEFT JOIN {vouched} ON true) "
    )
}

/// What a scan claims: that nothing grave is in the code, that it found nothing
/// grave about a package, and that no advisory of the feed names what it lists.
const CODE: &str = "scan.code";
pub(crate) const PACKAGES: &str = "scan.packages";
pub(crate) const DEPENDENCIES: &str = "scan.dependencies";

/// What became of a record that was handed in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Taken {
    pub record_id: String,
    /// Whether it had been taken before, and is as it was: the same document is
    /// one record, and so is one text however often it is signed.
    pub again: bool,
}

/// What a review changed: how many results that stood do no more, how many
/// checks stand again as passed that did not stand, and of how many checks
/// something else is said now, those two among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reviewed {
    pub recalled: usize,
    pub restored: usize,
    pub changed: usize,
    /// Whether more is left than one review reads: it is still to be asked about.
    pub more: bool,
}

/// One part of a build, at the version it was seen at.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Part {
    pub layer: String,
    pub kind: String,
    pub name: String,
    /// Its name as any spelling of it has it: what makes it one part.
    pub part: String,
    /// None: nobody observed it, and `found_in` says why.
    pub version: Option<String>,
    pub found_in: String,
    /// Whether an advisory of its kind would be heard of here.
    pub watched: bool,
    /// When the record that says so was observed.
    pub observed_at: String,
    /// Whether that record has a signature that counts.
    pub signed: bool,
}

/// What a claim's evidence is: a scan of this service, or a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    pub scan_id: Option<String>,
    pub record: Option<RecordView>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordView {
    pub record_id: String,
    pub name: String,
    pub digest: String,
    pub artifact: Option<String>,
    pub policy_id: String,
    pub policy_version: i32,
    pub submitted_at: String,
    /// Whether the reader handed it in.
    pub by_you: bool,
    /// Whether a scan of this service was of the commit that it names, in this
    /// repository. What was checked there stays its author's word.
    pub revision_scanned: bool,
    /// Whose signature it was taken by. None: nobody signed it.
    pub signature: Option<SignatureView>,
}

/// The signature that a record was taken by, and what it is worth now. It says
/// who the author is, and not that what the record says is so.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureView {
    /// The signer's name, as it was when this was received.
    pub signer: String,
    pub key_id: String,
    pub received_at: String,
    /// `trusted`, and then it counts; `revoked` or `unlisted` (061); or
    /// `unsaid`, where nobody has read the file of signers for minutes.
    pub standing: String,
    pub since: String,
    /// Since when the key is taken back, and why.
    pub revoked_since: Option<String>,
    pub revoked_why: Option<String>,
}

/// One change of whether a claim stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Change {
    pub seq: i32,
    pub at: String,
    pub state: String,
    pub because: Value,
    pub replaced_by: Option<String>,
}

/// A claim, as it was made and as it stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaimView {
    pub claim_id: String,
    pub key: String,
    pub title: String,
    pub scope: String,
    /// What it came to: `pass`, `fail` or `unknown`. It never changes.
    pub outcome: String,
    pub revision: String,
    pub engine: String,
    pub engine_version: Option<String>,
    pub engine_digest: Option<String>,
    pub observed_at: String,
    pub fresh_until: String,
    pub evidence: Evidence,
    /// None where more than one repository was asked for.
    pub rests_on: Vec<Part>,
    /// `current`, `stale`, `requalifying`, `unknown` or `replaced`; none before it was first asked about, while
    /// what it stood on is another than when it was last asked about, and, of the dependencies, while their pass
    /// is still to be compared with the feed that came last.
    pub state: Option<String>,
    pub since: Option<String>,
    /// Every reason, the gravest first.
    pub because: Value,
    pub replaced_by: Option<String>,
    /// The latest first; none where only the claims that stand were asked for.
    pub changes: Vec<Change>,
}

/// A repository and what was claimed of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(clippy::struct_excessive_bools)] // each is a fact of its own, as the page says it
pub struct Assured {
    pub asset_id: String,
    pub full_name: String,
    /// Whether the workspace may still read it.
    pub access: bool,
    /// Whether it is selected and still listed, as every figure counts it.
    pub counted: bool,
    /// Whether its claims were asked about with everything as it is now. Where
    /// they were not, none is said to stand: its state is none until it is
    /// asked about again.
    pub asked: bool,
    pub reviewed_at: Option<String>,
    /// Whether the packages of its latest scan are still to be compared with
    /// the feed that came last, for however long. Where they never were, it
    /// has no claim that says so.
    pub uncompared: bool,
    pub claims: Vec<ClaimView>,
    /// Whether a record says what a build of it was made of.
    pub recorded: bool,
    /// The newest version seen of each part, whichever record saw it, and the parts nobody saw. None where more
    /// than one repository was asked for.
    pub parts: Vec<Part>,
    /// Whether more was claimed of it than is told here, and whether it has more parts.
    pub truncated: bool,
    pub parts_truncated: bool,
}

/// What an advisory that a reason names says of itself, as the feed has it now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Named {
    pub id: String,
    pub aliases: Vec<String>,
    pub severity: Option<String>,
    pub summary: String,
    pub withdrawn: bool,
}

/// What a workspace may rely on, and what not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Assurance {
    pub feed: Option<Standing>,
    pub assets: Vec<Assured>,
    /// The advisories the reasons name.
    pub advisories: Vec<Named>,
    /// Whether there are more repositories than are told of here.
    pub truncated: bool,
    /// Whether one of them is in the figures of the workspace: those come
    /// first, so where none is, all that is counted is told of.
    #[serde(skip)]
    pub counted_truncated: bool,
}

impl Assurance {
    /// The answer cut to about `limit` bytes: whole repositories, the first
    /// ones, and whether there are more. The first is there however large it
    /// is, with as many of its claims as fit.
    #[must_use]
    pub fn within(mut self, limit: usize) -> Self {
        let mut assets = std::mem::take(&mut self.assets);
        let room = limit.saturating_sub(size(&self));
        if let Some(first) = assets.first_mut() {
            let mut claims = std::mem::take(&mut first.claims);
            // What is around them, and the marks of the list that it stands in.
            let around = size(first).saturating_add(8);
            first.truncated |= fit(&mut claims, room.saturating_sub(around));
            first.claims = claims;
        }
        self.truncated |= fit(&mut assets, room);
        Self { assets, ..self }
    }
}

/// Of which repositories [`facts`] tells: every one, or those that `$1` names.
/// Each of these is looked up for itself. One statement for both, with a
/// condition that holds for all where nothing is named, went through the
/// repositories of everybody for an answer to one owner.
const OF_ALL: &str = "nv_asset_repositories r";
pub(crate) const OF_THESE: &str =
    "unnest($1::uuid[]) AS one(asset_id) JOIN nv_asset_repositories r ON r.asset_id = one.asset_id";

/// Every fact outside the claims of a repository that can change what is said
/// of them, as columns and as one text; and whether its claims were asked about
/// with these facts, and none has aged since.
pub(crate) fn facts(of: &str) -> String {
    format!(
        "SELECT r.asset_id::text AS asset_id, r.workspace_id::text AS workspace_id, held.access, r.head_sha, r.head_branch, now.told, now.renamed, latest.scan_id::text AS scan_id, listed.scan_id::text AS listed_id, live.scan_id IS NOT NULL AS checking,
                e.engine_version, e.ruleset_digest, rules.unsaid, aged.old AND judged.waits_since IS NULL AS old, f.unread, f.seq IS NOT NULL AS fed, mark.judged, (extract(epoch FROM judged.waits_since) * 1000000)::int8 AS waits_since,
                late.behind, judged.waits_since IS NOT NULL AND NOT late.behind AS awaited, judged.waits_since IS NOT NULL AS uncompared,
                (extract(epoch FROM clock_timestamp()) * 1000000)::int8 AS at, signers.unsaid AS signers_unsaid,
                v.asset_id IS NOT NULL AND v.facts = said.facts AND COALESCE(v.aged_at >= clock_timestamp(), true) AS asked, v.reviewed_at, said.facts
           FROM {of}
           LEFT JOIN nv_assurance_reviews v ON v.asset_id = r.asset_id
          CROSS JOIN LATERAL (SELECT {ACCESS} AS access) held
           LEFT JOIN LATERAL (SELECT s.scan_id FROM nv_code_scans s
                               WHERE s.workspace_id = r.workspace_id AND s.asset_id = r.asset_id AND s.state = 'succeeded'
                               ORDER BY s.finished_at DESC, s.scan_id LIMIT 1) latest ON true
           LEFT JOIN LATERAL (SELECT l.scan_id, s.finished_at FROM ({LISTED}) l JOIN nv_code_scans s ON s.scan_id = l.scan_id) listed ON true
           LEFT JOIN LATERAL (SELECT s.scan_id FROM nv_code_scans s WHERE s.asset_id = r.asset_id AND s.state IN ('queued', 'running') LIMIT 1) live ON true
           LEFT JOIN nv_asset_advisory_judgements j ON j.asset_id = r.asset_id
           LEFT JOIN nv_assurance_rules e ON true
          -- A plane that runs says each minute which rules are in force. Where none has for minutes, those said last are no word of now.
          CROSS JOIN LATERAL (SELECT COALESCE(e.said_at < now() - {LOOKED_MINUTES} * interval '1 minute', true) AS unsaid) rules
          -- A feed says nothing of now where no plane found its file as it should be for minutes. One look that failed, or one plane
          -- of two that has no file, is no silence yet.
           LEFT JOIN LATERAL (SELECT seq, taken_at, source IS NOT NULL AS says,
                                     COALESCE(read_at < now() - {LOOKED_MINUTES} * interval '1 minute', true) AS unread FROM nv_advisory_feed WHERE seq > 0) f ON true
          -- How old it is counts by what this inventory was judged by, for as long as no later feed waits to judge it. The feed's own
          -- date is of the oldest copy that it was made from for anybody. What a record rests on ages by its own sources
          -- (`Rests::known_to`).
          CROSS JOIN LATERAL (SELECT COALESCE(j.as_of < now() - {OLD_DAYS} * interval '1 day', false) AS old) aged
          -- The latest inventory is asked about within seconds of the feed that changed. Where it has not been for minutes, nobody
          -- does, and what was said of its dependencies is not known to hold. The wait is of the judgement that is there: a feed
          -- that changes again meanwhile does not begin it anew.
          CROSS JOIN LATERAL (SELECT concat_ws(' ', j.scan_id, j.seq) AS judged) mark
          CROSS JOIN LATERAL (SELECT CASE WHEN f.seq IS NOT NULL AND listed.scan_id IS NOT NULL AND (j.scan_id, j.seq) IS DISTINCT FROM (listed.scan_id, f.seq)
                                          THEN LEAST(greatest(f.taken_at, listed.finished_at), CASE WHEN v.judged = mark.judged THEN v.waits_since END) END AS waits_since) judged
          CROSS JOIN LATERAL (SELECT COALESCE(judged.waits_since < now() - {LOOKED_MINUTES} * interval '1 minute', false) AS behind) late
          CROSS JOIN LATERAL (SELECT count(*) AS n FROM nv_assurance_records p WHERE p.asset_id = r.asset_id) records
          CROSS JOIN LATERAL (SELECT count(*) AS n FROM nv_assurance_revocations x WHERE x.workspace_id = r.workspace_id) revoked
          -- What a signature is worth goes by the operator's file of signers. A file in which the signers of a repository are others has it
          -- asked again (`provenance::take`), and here it is told whether anybody reads that file. A repository without any signature
          -- hears nothing of it.
          CROSS JOIN LATERAL (SELECT {} AS unsaid) signers
          CROSS JOIN LATERAL (SELECT count(*) AS n FROM nv_assurance_signatures g WHERE g.asset_id = r.asset_id) signatures
          -- Where the branch is: as GitHub last said, whoever asked and whatever became of the scan, as of when it was asked.
          -- A push that was received since and names another commit leaves that open, however many came, in whatever order, and
          -- whatever became of the watch it came for. So does another default branch than the one that was asked about.
          CROSS JOIN LATERAL (SELECT (SELECT t.after_sha FROM nv_asset_events t
                                       WHERE t.asset_id = r.asset_id AND t.received_at > r.head_checked_at AND t.branch = r.default_branch AND t.after_sha <> r.head_sha
                                       ORDER BY t.received_at DESC LIMIT 1) AS told,
                                     CASE WHEN r.head_branch <> r.default_branch THEN r.default_branch END AS renamed) now
          -- What the feed covers changes with its number alone. Whether it says so at all is told as well, and how much of the
          -- inventory it leaves out: a claim that was last asked about before that was of this workspace alone (060), or by a plane
          -- from before it mattered, is asked about once more. So does the word `waivers` have every claim asked about once by a
          -- plane that knows of results from before a scan listed what the repository waives (ADR-130).
          CROSS JOIN LATERAL (SELECT concat_ws(' ', 'access', held.access, 'scan', latest.scan_id, 'live', live.scan_id, 'head', r.head_sha, 'told', now.told, 'renamed', now.renamed,
                                               'rules', e.engine_version, e.ruleset_digest, rules.unsaid, 'waivers', 'feed', f.seq, aged.old, f.unread, 'covers', f.says,
                                               'judged', mark.judged, late.behind, 'uncovered', cardinality(j.uncovered),
                                               'records', records.n, 'revoked', revoked.n,
                                               CASE WHEN signatures.n > 0 THEN concat_ws(' ', 'signed', signatures.n, signers.unsaid) END) AS facts) said
          WHERE latest.scan_id IS NOT NULL OR records.n > 0",
        provenance::unsaid()
    )
}

/// A claim that is still asked about, and what was last said of it.
#[allow(clippy::struct_excessive_bools)] // each is a fact of its own
struct Asked {
    id: String,
    key: String,
    came: Came,
    scan: Option<String>,
    /// Whether the scan's inventory is known not to be whole.
    unseen: bool,
    /// Whether it is whole and lists nothing: no advisory could name any of it.
    bare: bool,
    /// How many packages the inventory that was judged last lists, where it
    /// lists any, and how many of them the feed covers: none where that does
    /// not say.
    listed: Option<i32>,
    covered: Option<i32>,
    revision: String,
    /// The version of this service's engine and the digest of its rules, where that made it.
    engine: [Option<String>; 2],
    /// Whether its scan is from before what a repository waives was listed.
    waiver_blind: bool,
    fresh_until: i64,
    policy: Option<String>,
    revoked: bool,
    /// By whose signature it was taken, and what that is worth.
    by: Option<(String, String)>,
    /// The newest claim of its key, itself where none took its place.
    head: String,
    state: Option<String>,
    because: Value,
    seq: i32,
}

impl Asked {
    /// Whether the feed covers less than all of the packages it is about, or
    /// does not say.
    fn left_out(&self) -> bool {
        let all = |covered| self.listed == Some(covered);
        self.key == DEPENDENCIES && self.listed.is_some() && !self.covered.is_some_and(all)
    }

    /// Whether what is kept of its signature says that it counts.
    fn counts(&self) -> bool {
        self.by.as_ref().is_some_and(|(_, of)| of == TRUSTED)
    }

    /// Why its signature does not count, where it was taken by one that does
    /// not: what is kept of it says so, or no signature does, since it is
    /// `unsaid` who is trusted.
    fn uncounted(&self, unsaid: bool) -> Option<&str> {
        let (_, standing) = self.by.as_ref()?;
        if self.counts() {
            unsaid.then_some("unsaid")
        } else {
            Some(standing)
        }
    }
}

/// One thing a claim rests on, with what names it now.
struct Rests {
    layer: String,
    kind: String,
    name: String,
    version: Option<String>,
    /// Whether that version is only where a declared range starts.
    ranged: bool,
    /// Where the record found it, or why it was not observed.
    found_in: Option<String>,
    since: Option<String>,
    watched: bool,
    /// Whether the feed says that it covers the package.
    covered: bool,
    /// Up to when the feed knows of it, in microseconds; none where that is not known, or is the whole inventory's.
    known_to: Option<i64>,
    /// The advisories that name that version: each one's id, whether it does for certain, and the version it was fixed in.
    named: Vec<(String, bool, Option<String>)>,
}

impl Rests {
    /// From when on what the feed knows of it is too old for anything to pass by it.
    fn old_from(&self) -> Option<i64> {
        self.known_to
            .map(|at| at.saturating_add(OLD_DAYS.saturating_mul(DAY)))
    }
}

/// What is said of a claim now.
struct Said {
    state: &'static str,
    because: Value,
    replaced_by: Option<String>,
}

impl AssetStore {
    /// Says which rules this deployment holds its own scans to: the engine's
    /// version, and the digest of its rules, or none where this `plane` takes a
    /// scan by any. The plane that `starts` last is the one that says it. It
    /// goes on saying it for as long as it runs; where it has not for
    /// [`TAKEN_OVER_MINUTES`] it is gone, and another that runs says it instead.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn rules_in_force(
        &self,
        plane: &str,
        starts: bool,
        engine_version: &str,
        ruleset_digest: Option<&str>,
    ) -> Result<(), StoreError> {
        let owned = (
            plane.to_owned(),
            engine_version.to_owned(),
            ruleset_digest.map(str::to_owned),
        );
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let (plane, version, digest) = owned;
                sqlx::query(
                    "INSERT INTO nv_assurance_rules AS r (engine_version, ruleset_digest, said_by) VALUES ($1, $2, $3)
                     ON CONFLICT (rules) DO UPDATE
                        SET engine_version = EXCLUDED.engine_version, ruleset_digest = EXCLUDED.ruleset_digest, said_by = EXCLUDED.said_by, said_at = EXCLUDED.said_at
                      WHERE $4 OR r.said_by = EXCLUDED.said_by OR r.said_at < clock_timestamp() - $5 * interval '1 minute'",
                )
                .bind(version)
                .bind(digest)
                .bind(plane)
                .bind(starts)
                .bind(TAKEN_OVER_MINUTES)
                .execute(&mut *c)
                .await?;
                Ok(Ok(()))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// Takes a record the owner of a repository hands in. The same document
    /// again is the same record, and changes nothing.
    ///
    /// # Errors
    ///
    /// [`Refused::Unknown`] for a repository this workspace does not hold,
    /// [`Refused::RecordAhead`] for one observed in the future,
    /// [`Refused::ClaimedSigned`] for a check that a signature which counts
    /// claims there, [`Refused::RecordsFull`], [`Refused::ChecksFull`],
    /// [`Refused::NotOwner`], and any [`StoreError`].
    pub async fn take_record(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        record: Record,
        correlation: &str,
    ) -> Outcome<Taken> {
        let who = [workspace, principal, asset_id, correlation].map(str::to_owned);
        self.transact(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| Box::pin(async move { take(c, who, &record, None).await }),
        )
        .await
    }

    /// The same of one whose author signed it, by those of its signatures that
    /// count. One text is one record however often it comes, and where another
    /// key signed it since, that signature is added to it.
    ///
    /// # Errors
    ///
    /// As [`Self::take_record`], and [`Refused::TrustChanged`] where other
    /// signers are trusted by now than those it was judged by.
    pub async fn take_signed(
        &self,
        principal: &str,
        workspace: &str,
        asset_id: &str,
        record: Record,
        signed: Signed,
        correlation: &str,
    ) -> Outcome<Taken> {
        let who = [workspace, principal, asset_id, correlation].map(str::to_owned);
        self.transact(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| Box::pin(async move { take(c, who, &record, Some(&signed)).await }),
        )
        .await
    }

    /// Takes a policy back, in one version, for the whole workspace. Again, it
    /// is taken back already: false.
    ///
    /// # Errors
    ///
    /// [`Refused::Unknown`] where no record of the workspace was made under
    /// it, [`Refused::NotOwner`], and any [`StoreError`].
    pub async fn revoke_qualification_policy(
        &self,
        principal: &str,
        workspace: &str,
        (policy, version): (&str, i32),
        reason: &str,
        correlation: &str,
    ) -> Outcome<bool> {
        let owned = (
            workspace.to_owned(),
            principal.to_owned(),
            policy.to_owned(),
            reason.to_owned(),
            correlation.to_owned(),
        );
        self.transact(Scope::Owner { principal, workspace }, move |c| {
            Box::pin(async move {
                let (w, p, policy, reason, k) = owned;
                let used: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM nv_assurance_records WHERE workspace_id = $1::uuid AND policy_id = $2 AND policy_version = $3)",
                )
                .bind(&w)
                .bind(&policy)
                .bind(version)
                .fetch_one(&mut *c)
                .await?;
                if !used {
                    return Ok(Err(Refused::Unknown));
                }
                let done = sqlx::query(
                    "INSERT INTO nv_assurance_revocations(workspace_id, policy_id, policy_version, reason, revoked_by)
                     VALUES ($1::uuid, $2, $3, $4, $5::uuid) ON CONFLICT DO NOTHING",
                )
                .bind(&w)
                .bind(&policy)
                .bind(version)
                .bind(&reason)
                .bind(&p)
                .execute(&mut *c)
                .await?
                .rows_affected()
                    > 0;
                if done {
                    audit(c, Some(&w), "assurance", "record", "policy_revoked", &k, Some(&p), None, None).await?;
                }
                Ok(Ok(done))
            })
        })
        .await
    }

    /// The repositories whose claims are to be asked about again, but those of
    /// `aside`: one of each workspace in turn, so that none waits for all of
    /// another's, and of one workspace the one longest without first.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`].
    pub async fn to_review(
        &self,
        aside: Vec<String>,
        limit: i64,
    ) -> Result<Vec<String>, StoreError> {
        self.snapshot(Scope::System, move |c| {
            Box::pin(async move {
                let due = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "SELECT asset_id FROM (
                       SELECT asset_id, reviewed_at, row_number() OVER (PARTITION BY workspace_id ORDER BY reviewed_at NULLS FIRST, asset_id) AS turn
                         FROM ({}) due WHERE NOT asked AND asset_id <> ALL($1::text[])) each
                      ORDER BY turn, reviewed_at NULLS FIRST, asset_id LIMIT $2",
                    facts(OF_ALL)
                )))
                .bind(aside)
                .bind(limit)
                .fetch_all(&mut *c)
                .await?;
                Ok(Ok(due.iter().map(|row| row.try_get("asset_id")).collect::<Result<_, _>>()?))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// Asks again about what was claimed of a repository, where any fact is
    /// another than when it was last asked, or a claim has aged since.
    ///
    /// # Errors
    ///
    /// Any [`StoreError`]; nothing of the review is kept then.
    pub async fn review(
        &self,
        asset: &str,
        correlation: &str,
    ) -> Result<Option<Reviewed>, StoreError> {
        let owned = (asset.to_owned(), correlation.to_owned());
        self.transact(Scope::System, move |c| {
            Box::pin(async move {
                let (asset, correlation) = owned;
                Ok(Ok(review_one(c, &asset, &correlation).await?))
            })
        })
        .await?
        .map_err(|_| StoreError::Unavailable)
    }

    /// What the workspace may rely on: of each repository the newest claim of
    /// each key, or, of the one `asset` names, every claim that is kept, with
    /// all that became of it.
    ///
    /// # Errors
    ///
    /// [`Refused::Unknown`] for a repository this workspace does not hold,
    /// [`Refused::NotOwner`], and any [`StoreError`].
    pub async fn assurance(
        &self,
        principal: &str,
        workspace: &str,
        asset: Option<&str>,
    ) -> Outcome<Assurance> {
        let owned = (
            workspace.to_owned(),
            principal.to_owned(),
            asset.map(str::to_owned),
        );
        self.snapshot(
            Scope::Owner {
                principal,
                workspace,
            },
            move |c| {
                Box::pin(async move {
                    let (w, p, a) = owned;
                    read(c, [&w, &p], a.as_deref()).await
                })
            },
        )
        .await
    }
}

/// One review or one new record of a repository at a time.
async fn hold(c: &mut sqlx::PgConnection, asset: &str) -> Result<(), sqlx::Error> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext('nv.assurance-review'), hashtext($1))")
        .bind(asset)
        .execute(&mut *c)
        .await?;
    Ok(())
}

/// Takes a record that its workspace's owner hands in, by its signatures or by
/// nobody's, if it may be.
async fn take(
    c: &mut sqlx::PgConnection,
    who: [String; 4],
    record: &Record,
    signed: Option<&Signed>,
) -> Result<Result<Taken, Refused>, sqlx::Error> {
    let [workspace, principal, asset, correlation] = who.each_ref().map(String::as_str);
    hold(c, asset).await?;
    let room = sqlx::query(sqlx::AssertSqlSafe(format!(
        "SELECT (SELECT record_id::text FROM nv_assurance_records WHERE asset_id = r.asset_id AND digest = $3) AS before,
                -- What nobody signed uses up no room of what somebody did: each kind has its own.
                (SELECT count(*) FROM nv_assurance_records WHERE asset_id = r.asset_id AND (envelope IS NOT NULL) = its.signed) >= $4 AS full,
                (SELECT count(*) FROM (SELECT key FROM nv_assurance_claims WHERE asset_id = r.asset_id AND record_id IS NOT NULL AND signed = its.signed
                                        UNION SELECT unnest($7::text[])) claimed) > $8 AS checks,
                its.at > clock_timestamp() + $6 * interval '1 minute' AS ahead,
                EXISTS (SELECT 1 FROM unnest($7::text[], $10::text[]) AS n(key, outcome) CROSS JOIN {} WHERE NOT {}) AS signed,
                COALESCE((SELECT q.seq <> $9 FROM nv_provenance_trust q), false) AS changed
           FROM nv_asset_repositories r CROSS JOIN (SELECT timestamptz 'epoch' + $5::int8 * interval '1 microsecond' AS at, $9::int8 IS NOT NULL AS signed) its
          WHERE r.workspace_id = $1::uuid AND r.asset_id = $2::uuid",
        vouched(["r.asset_id", "n.key"]),
        worse("its.at", "n.outcome")
    )))
    .bind(workspace)
    .bind(asset)
    .bind(&record.digest)
    .bind(RECORDS_PER_ASSET)
    .bind(record.observed_at)
    .bind(AHEAD_MINUTES)
    .bind(record.claims.iter().map(|one| one.key.clone()).collect::<Vec<_>>())
    .bind(CHECKS_PER_ASSET)
    .bind(signed.map(|one| one.seq))
    .bind(record.claims.iter().map(|one| one.outcome.clone()).collect::<Vec<_>>())
    .fetch_optional(&mut *c)
    .await?;
    let Some(room) = room else {
        return Ok(Err(Refused::Unknown));
    };
    if room.try_get("changed")? {
        return Ok(Err(Refused::TrustChanged));
    }
    let known: Option<String> = room.try_get("before")?;
    if known.is_none() {
        for (column, refused) in [
            ("full", Refused::RecordsFull),
            ("ahead", Refused::RecordAhead),
            ("checks", Refused::ChecksFull),
        ] {
            if room.try_get(column)? {
                return Ok(Err(refused));
            }
        }
        if signed.is_none() && room.try_get("signed")? {
            return Ok(Err(Refused::ClaimedSigned));
        }
    }
    let new = known.is_none();
    let record_id = match known {
        Some(record_id) => record_id,
        None => keep(c, [workspace, principal, asset], record, signed).await?,
    };
    let vouched = match signed {
        Some(signed) => provenance::keep(c, [workspace, asset, &record_id], signed).await?,
        None => false,
    };
    if new || vouched {
        let reason = if vouched {
            "record_signed"
        } else {
            "record_taken"
        };
        let (by, of) = (Some(principal), Some(asset));
        let to = Some(workspace);
        audit(
            c,
            to,
            "assurance",
            "record",
            reason,
            correlation,
            by,
            None,
            of,
        )
        .await?;
    }
    Ok(Ok(Taken {
        record_id,
        again: !new && !vouched,
    }))
}

/// Keeps a record with its parts, its claims, and what each rests on.
async fn keep(
    c: &mut sqlx::PgConnection,
    [workspace, principal, asset]: [&str; 3],
    record: &Record,
    signed: Option<&Signed>,
) -> Result<String, sqlx::Error> {
    let id: String = sqlx::query_scalar(
        "INSERT INTO nv_assurance_records(record_id, workspace_id, asset_id, digest, name, revision, artifact, policy_id, policy_version, observed_at, submitted_by, document, envelope)
         VALUES (gen_random_uuid(), $1::uuid, $2::uuid, $3, $4, $5, $6, $7, $8, timestamptz 'epoch' + $9::int8 * interval '1 microsecond', $10::uuid, $11, $12) RETURNING record_id::text",
    )
    .bind(workspace)
    .bind(asset)
    .bind(&record.digest)
    .bind(&record.name)
    .bind(&record.revision)
    .bind(&record.artifact)
    .bind(&record.policy.id)
    .bind(record.policy.version)
    .bind(record.observed_at)
    .bind(principal)
    .bind(&record.text)
    .bind(signed.map(|one| one.envelope.as_str()))
    .fetch_one(&mut *c)
    .await?;
    // The document's own lists: what is kept in rows is what was read of it.
    sqlx::query(
        "INSERT INTO nv_assurance_components(record_id, workspace_id, asset_id, layer, kind, name, version, found_in)
         SELECT p.record_id, p.workspace_id, p.asset_id, o.layer, o.kind, o.name, o.version, o.\"foundIn\"
           FROM nv_assurance_records p, jsonb_to_recordset(p.document::jsonb -> 'components') AS o(layer text, kind text, name text, version text, \"foundIn\" text)
          WHERE p.record_id = $1::uuid",
    )
    .bind(&id)
    .execute(&mut *c)
    .await?;
    sqlx::query(
        "WITH stated AS (
           SELECT p.*, o.key, o.title, o.scope, o.outcome, o.engine, o.\"freshDays\" AS fresh_days, o.\"restsOn\" AS rests_on
             FROM nv_assurance_records p, jsonb_to_recordset(p.document::jsonb -> 'claims')
                  AS o(key text, title text, scope text, outcome text, engine jsonb, \"freshDays\" integer, \"restsOn\" jsonb)
            WHERE p.record_id = $1::uuid),
         made AS (
           INSERT INTO nv_assurance_claims(claim_id, workspace_id, asset_id, key, title, scope, outcome, record_id, revision, engine, engine_version, engine_digest,
                                           observed_at, fresh_until, signed)
           SELECT gen_random_uuid(), workspace_id, asset_id, key, title, scope, outcome, record_id, revision, engine ->> 'name', engine ->> 'version', engine ->> 'digest',
                  observed_at, observed_at + fresh_days * interval '1 day', envelope IS NOT NULL
             FROM stated RETURNING claim_id, key)
         INSERT INTO nv_assurance_needs(claim_id, workspace_id, record_id, layer, kind, name)
         SELECT made.claim_id, stated.workspace_id, stated.record_id, n.layer, n.kind, n.name
           FROM stated JOIN made USING (key), jsonb_to_recordset(stated.rests_on) AS n(layer text, kind text, name text)",
    )
    .bind(&id)
    .execute(&mut *c)
    .await?;
    Ok(id)
}

/// What the latest scan claims, once: of its code, of its packages as it found
/// them itself, and of its inventory where the feed was asked about that.
async fn claim_scan(c: &mut sqlx::PgConnection, scan: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nv_assurance_claims(claim_id, workspace_id, asset_id, key, title, scope, outcome, scan_id, revision, engine, engine_version, engine_digest,
                                         observed_at, fresh_until)
         SELECT gen_random_uuid(), s.workspace_id, s.asset_id, said.key, said.title, said.scope, said.outcome, s.scan_id, s.commit_sha, s.engine, s.engine_version, s.ruleset_digest,
                s.finished_at, s.finished_at + $2 * interval '1 day'
           FROM nv_code_scans s
          CROSS JOIN LATERAL (SELECT COALESCE(s.coverage -> 'complete' = 'true'::jsonb AND s.coverage -> 'treeTruncated' = 'false'::jsonb, false) AS whole,
                                     COALESCE(s.coverage -> 'inventoryComplete' = 'true'::jsonb, false) AS listed,
                                     COALESCE(s.coverage -> 'limits' ? 'dependency_advisories_not_checked', false) AS unasked) read
          -- What is found of a dependency or its licence is in no code of this commit, and is told apart.
          CROSS JOIN LATERAL (SELECT COALESCE(bool_or(n.category NOT IN ('dependencies', 'licences')), false) AS in_code,
                                     COALESCE(bool_or(n.category IN ('dependencies', 'licences')), false) AS of_packages
                                FROM nv_code_scan_findings n WHERE n.scan_id = s.scan_id AND n.severity IN ('critical', 'serious')) grave
          CROSS JOIN LATERAL (
            SELECT $3 AS key, 'No critical or serious finding in the code' AS title,
                   CASE WHEN read.whole THEN 'Every file of the commit that the engine reads.' ELSE 'Part of the commit: its scan says what was left out.' END AS scope,
                   CASE WHEN grave.in_code THEN 'fail' WHEN read.whole THEN 'pass' ELSE 'unknown' END AS outcome
            UNION ALL
            SELECT $5, 'No critical or serious finding about its packages',
                   CASE WHEN read.whole AND read.listed THEN 'What the scan itself found of its packages and their licences.' ELSE 'Part of its packages: the scan says what was left out.' END
                     || CASE WHEN read.unasked THEN ' It asked nobody which advisories name them.' ELSE ' An advisory published since is no part of it.' END,
                   CASE WHEN grave.of_packages THEN 'fail' WHEN read.whole AND read.listed THEN 'pass' ELSE 'unknown' END
            UNION ALL
            SELECT $4, 'No advisory of the feed names a version in its inventory',
                   'The ' || j.components || ' packages of its inventory' || CASE WHEN j.whole THEN '' ELSE ', which is not whole' END
                     || '. A range that names no version to begin from is in no inventory.',
                   -- How many of them the feed covers is asked each time that the claim is: what is left out now, a later feed may hold.
                   CASE WHEN named.certain THEN 'fail' WHEN named.possible OR NOT j.whole THEN 'unknown' ELSE 'pass' END
              FROM nv_asset_advisory_judgements j
             CROSS JOIN LATERAL (SELECT COALESCE(bool_or(o.state = 'affected'), false) AS certain, COALESCE(bool_or(o.state = 'possible'), false) AS possible
                                   FROM nv_asset_advisories o WHERE o.asset_id = j.asset_id AND o.ended_at IS NULL) named
             WHERE j.asset_id = s.asset_id AND j.scan_id = s.scan_id) said
          WHERE s.scan_id = $1::uuid AND s.state = 'succeeded'
         ON CONFLICT (scan_id, key) DO NOTHING",
    )
    .bind(scan)
    .bind(FRESH_DAYS)
    .bind(CODE)
    .bind(DEPENDENCIES)
    .bind(PACKAGES)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// The claims of an asset that are asked about: the [`newest_claims`],
/// then those that none has taken the place of so far, first those that
/// something was said of, as many as one review reads; and whether there are
/// more. Which is the newest goes by the signatures that count now, so those are
/// weighed before.
async fn asked(c: &mut sqlx::PgConnection, asset: &str) -> Result<(Vec<Asked>, bool), sqlx::Error> {
    provenance::weigh(c, asset).await?;
    let mut claims = sqlx::query(sqlx::AssertSqlSafe(format!(
        "{}SELECT one.*, signature.signer, signature.standing,
                one.scan_id IS NOT NULL AND NOT EXISTS (SELECT 1 FROM nv_code_scans s WHERE s.scan_id = one.scan_id::uuid AND s.coverage ->> 'waived' = 'listed') AS waiver_blind FROM (
         SELECT o.claim_id::text AS id, o.key, o.outcome, o.scan_id::text AS scan_id, o.revision, o.record_id, o.signed, o.observed_at,
                CASE WHEN o.engine = $2 THEN o.engine_version END AS engine_version, CASE WHEN o.engine = $2 THEN o.engine_digest END AS engine_digest,
                (extract(epoch FROM o.fresh_until) * 1000000)::int8 AS fresh_until, p.policy_id || ' ' || p.policy_version AS policy,
                EXISTS (SELECT 1 FROM nv_assurance_revocations x
                         WHERE x.workspace_id = p.workspace_id AND x.policy_id = p.policy_id AND x.policy_version = p.policy_version) AS revoked,
                newest.claim_id::text AS head, t.state, t.because::text AS because, COALESCE(t.seq, 0) AS seq,
                j.whole IS FALSE AS unseen, COALESCE(j.whole AND j.components = 0, false) AS bare,
                NULLIF(last.components, 0) AS listed, last.components - cardinality(last.uncovered) AS covered
           FROM nv_assurance_claims o LEFT JOIN newest ON newest.key = o.key
           LEFT JOIN nv_asset_advisory_judgements last ON last.asset_id = o.asset_id
           LEFT JOIN nv_asset_advisory_judgements j ON j.asset_id = o.asset_id AND j.scan_id = o.scan_id
           LEFT JOIN nv_assurance_records p ON p.record_id = o.record_id
           LEFT JOIN nv_assurance_standings t ON t.claim_id = o.claim_id
          -- One that another took the place of is asked about no more, unless it is the first again: its signature counts again, or that of the other does not.
          WHERE o.asset_id = $1::uuid AND (t.state IS DISTINCT FROM 'replaced' OR o.claim_id = newest.claim_id)
          ORDER BY o.claim_id <> newest.claim_id, t.state IS NULL, o.key, o.observed_at DESC, o.claim_id LIMIT $3) one
           LEFT JOIN LATERAL ({}) signature ON one.signed
          ORDER BY one.id <> one.head, one.state IS NULL, one.key, one.observed_at DESC, one.id",
        newest_claims("unnest(ARRAY[$1::uuid])"),
        provenance::signature_of("one.record_id")
    )))
    .bind(asset)
    .bind(OWN_ENGINE)
    .bind(MOST_ASKED.saturating_add(1))
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(|row| {
        let (outcome, because): (String, Option<String>) = (row.try_get("outcome")?, row.try_get("because")?);
        let (signer, standing): (Option<String>, Option<String>) = (row.try_get("signer")?, row.try_get("standing")?);
        Ok(Asked {
            id: row.try_get("id")?,
            key: row.try_get("key")?,
            came: Came::from_code(&outcome).ok_or_else(|| sqlx::Error::Decode("an outcome".into()))?,
            scan: row.try_get("scan_id")?,
            unseen: row.try_get("unseen")?,
            bare: row.try_get("bare")?,
            listed: row.try_get("listed")?,
            covered: row.try_get("covered")?,
            revision: row.try_get("revision")?,
            engine: [row.try_get("engine_version")?, row.try_get("engine_digest")?],
            waiver_blind: row.try_get("waiver_blind")?,
            fresh_until: row.try_get("fresh_until")?,
            policy: row.try_get("policy")?,
            revoked: row.try_get("revoked")?,
            by: signer.zip(standing),
            head: row.try_get("head")?,
            state: row.try_get("state")?,
            because: because.and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_else(|| json!([])),
            seq: row.try_get("seq")?,
        })
    })
    .collect::<Result<Vec<_>, sqlx::Error>>()?;
    let most = usize::try_from(MOST_ASKED).unwrap_or(usize::MAX);
    let more = claims.len() > most;
    claims.truncate(most);
    Ok((claims, more))
}

/// The version a part has since, of those it was seen at when it was seen last:
/// another than the claim's where there is one, and else the claim's own.
fn since(kind: &str, version: Option<&str>, last: Vec<String>) -> Option<String> {
    // Of a package, with or without the `v` that some write before it, as an advisory reads it.
    let spelt = |version: &str| {
        let bare = version.strip_prefix('v').filter(|_| advisory::covers(kind));
        bare.unwrap_or(version).to_owned()
    };
    let Some(version) = version else {
        return last.into_iter().next();
    };
    let own = spelt(version);
    let other = last.into_iter().find(|seen| spelt(seen) != own);
    Some(other.unwrap_or_else(|| version.to_owned()))
}

/// What the claims of records rest on: each part with the claim that rests on it.
async fn rested(
    c: &mut sqlx::PgConnection,
    asset: &str,
    claims: &[&Asked],
) -> Result<Vec<(String, Rests)>, sqlx::Error> {
    let ids: Vec<&str> = claims.iter().map(|one| one.id.as_str()).collect();
    let counting = claims.iter().filter(|one| one.counts());
    let counting: HashMap<&str, Came> = counting.map(|one| (one.id.as_str(), one.came)).collect();
    // The versions of a part where it was seen last: by any record that is anybody's word, and by one whose signature
    // counts. A pass that a signature claims is in doubt where either is another: what nobody signed can put it in doubt,
    // and cannot take back what a signature put in doubt. What failed, or could not be said, is by what somebody signed
    // alone: a doubt would else hide it. And what a key that is taken back says that it saw is heard in none of this.
    //
    // All parts are looked up at once. A lookup for each was done again for each claim that rests on it, since a planner
    // joins those two first. It takes three columns that are joined for next to no rows, and then goes through all records
    // for each row: so which parts are asked about is a condition, and a component is found by its record alone. And parts
    // are sorted by their bytes, which takes half as long as by a language.
    let by_bytes = |of: &str| {
        ["part", "kind", "layer"]
            .map(|one| format!("{of}.{one} COLLATE \"C\""))
            .join(", ")
    };
    let (part, sought) = (by_bytes("o"), by_bytes("n"));
    let heeded = provenance::heeded("o");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH n AS MATERIALIZED (
           SELECT n.claim_id, n.layer, n.kind, n.name, o.part, o.version, o.found_in FROM unnest($2::uuid[]) AS one(claim_id)
             JOIN nv_assurance_needs n USING (claim_id) JOIN nv_assurance_components o USING (record_id, layer, kind, name)),
         kept AS MATERIALIZED (SELECT o.record_id, o.observed_at, $3 AND {COUNTS} AS counts FROM nv_assurance_records o WHERE o.asset_id = $1::uuid AND {heeded}),
         seen(part, kind, layer, last, signed) AS MATERIALIZED (
           SELECT o.part, o.kind, o.layer, array_agg(DISTINCT o.version ORDER BY o.version) FILTER (WHERE o.observed_at = o.newest),
                  array_agg(DISTINCT o.version ORDER BY o.version) FILTER (WHERE o.counts AND o.observed_at = o.vouched)
             FROM (SELECT {part}, o.version, p.observed_at, p.counts, max(p.observed_at) OVER one, max(p.observed_at) FILTER (WHERE p.counts) OVER one
                     FROM nv_assurance_components o JOIN kept p USING (record_id)
                    WHERE o.version IS NOT NULL AND (o.layer, o.kind, o.part) IN (SELECT n.layer, n.kind, n.part FROM n)
                   WINDOW one AS (PARTITION BY {part})) o(part, kind, layer, version, observed_at, counts, newest, vouched)
            WHERE o.observed_at = o.newest OR o.counts AND o.observed_at = o.vouched GROUP BY o.part, o.kind, o.layer)
         SELECT n.claim_id::text AS claim_id, n.layer, n.kind, n.name, n.version, n.found_in, COALESCE(seen.last, '{{}}') AS last, COALESCE(seen.signed, '{{}}') AS signed
           FROM n LEFT JOIN seen ON (seen.part, seen.kind, seen.layer) = ({sought}) ORDER BY n.claim_id, n.layer, n.kind, n.name"
    )))
    .bind(asset)
    .bind(ids)
    .bind(!counting.is_empty())
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(|row| {
        let (id, kind): (String, String) = (row.try_get("claim_id")?, row.try_get("kind")?);
        let version: Option<String> = row.try_get("version")?;
        let [mut last, signed]: [Vec<String>; 2] = [row.try_get("last")?, row.try_get("signed")?];
        match counting.get(id.as_str()) {
            None => {}
            Some(Came::Pass) => last.extend(signed),
            Some(_) => last = signed,
        }
        Ok((
            id,
            Rests {
                layer: row.try_get("layer")?,
                watched: advisory::covers(&kind),
                name: row.try_get("name")?,
                found_in: row.try_get("found_in")?,
                since: since(&kind, version.as_deref(), last),
                kind,
                version,
                ranged: false,
                covered: false,
                known_to: None,
                named: Vec::new(),
            },
        ))
    })
    .collect()
}

/// An advisory that was among the reasons of a claim when it was last asked
/// about: which part it named, and whose word it was.
struct Before<'a> {
    claim: &'a str,
    part: [Option<&'a str>; 4],
    advisory: &'a str,
    certain: bool,
    fixed: Option<&'a str>,
    source: Option<String>,
    /// Whether what is kept of it now is everybody's to know, since its file
    /// does not say where it is from.
    everybodys: bool,
    /// Whether its text is later than its source's copy ([`later_than_its_copy`]).
    later: bool,
}

/// The advisories among the reasons that these claims have.
async fn before<'a>(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    claims: &[&'a Asked],
) -> Result<Vec<Before<'a>>, sqlx::Error> {
    let of = |claim: &&'a Asked| {
        let claim: &'a Asked = claim;
        let reasons = claim.because.as_array().into_iter().flatten();
        reasons.filter_map(move |one| {
            let text = |key: &str| one.get(key).and_then(Value::as_str);
            Some(Before {
                claim: &claim.id,
                part: ["layer", "kind", "name", "then"].map(text),
                advisory: text("advisory")?,
                certain: text("why") == Some(Why::AdvisoryAffects.code()),
                fixed: text("fixed"),
                source: None,
                everybodys: false,
                later: false,
            })
        })
    };
    let mut before: Vec<Before<'a>> = claims.iter().flat_map(of).collect();
    if before.is_empty() {
        return Ok(before);
    }
    let of = before.iter().map(|one| {
        let [_, kind, ..] = one.part;
        (one.advisory, kind.unwrap_or_default())
    });
    let (ids, kinds): (Vec<&str>, Vec<&str>) = of.unzip();
    let told: Vec<(String, String, Option<String>, bool, bool)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT DISTINCT a.advisory_id, b.kind, a.source, {}, {}
           FROM unnest($2::text[], $3::text[]) AS b(advisory_id, kind) JOIN nv_workspace_advisories a ON a.workspace_id = $1::uuid AND a.advisory_id = b.advisory_id",
        everybodys(),
        later_than_its_copy("b.kind")
    )))
    .bind(workspace)
    .bind(ids)
    .bind(kinds)
    .fetch_all(&mut *c)
    .await?;
    let told = told.iter();
    let told: HashMap<(&str, &str), _> = told
        .map(|(id, kind, source, everybodys, later)| {
            ((id.as_str(), kind.as_str()), (source, everybodys, later))
        })
        .collect();
    for one in &mut before {
        let [_, kind, ..] = one.part;
        let of = told.get(&(one.advisory, kind.unwrap_or_default()));
        if let Some((source, everybodys, later)) = of {
            one.source.clone_from(source);
            (one.everybodys, one.later) = (**everybodys, **later);
        }
    }
    Ok(before)
}

/// What the claims of records rest on, by claim, and what names each now; and
/// the advisories by which it does.
async fn needs(
    c: &mut sqlx::PgConnection,
    [workspace, asset]: [&str; 2],
    claims: &[&Asked],
) -> Result<(HashMap<String, Vec<Rests>>, Vec<Heard>), sqlx::Error> {
    let mut rests = rested(c, asset, claims).await?;
    let watched = |one: &&(String, Rests)| one.1.watched && one.1.version.is_some();
    let keys: HashSet<(String, String)> = rests
        .iter()
        .filter(watched)
        .map(|(_, one)| (one.kind.clone(), name_key(&one.kind, &one.name)))
        .collect();
    let packages: HashSet<(&str, &str)> = keys
        .iter()
        .map(|(kind, name)| (kind.as_str(), name.as_str()))
        .collect();
    // A feed is heard of what it covers for this workspace, and of nothing else.
    let hears = told::hears(c, workspace, &packages).await?;
    let known = told::naming(c, workspace, &packages, &hears).await?;
    let before = before(c, workspace, claims).await?;
    let mut by_part: HashMap<(&str, [Option<&str>; 4]), Vec<&Before<'_>>> = HashMap::new();
    for one in &before {
        by_part.entry((one.claim, one.part)).or_default().push(one);
    }
    let by_package = told::by_package(&known);
    for (n, (claim, one)) in rests.iter_mut().enumerate() {
        if n % JUDGED_AT_ONCE == 0 {
            tokio::task::yield_now().await;
        }
        let Some(version) = one.version.as_deref().filter(|_| one.watched) else {
            continue;
        };
        let key = name_key(&one.kind, &one.name);
        let package = (one.kind.as_str(), key.as_str());
        one.covered = hears.covers(package);
        one.known_to = hears.known_to(package);
        let naming = by_package.get(&package).map_or(&[][..], Vec::as_slice);
        let stated = advisory::Stated::read(&one.kind, &one.name, version, true);
        let of = |by: &&Heard| match by.advisory.judge(&stated) {
            Answer::NotAffected => None,
            Answer::Affected { fixed } => Some((by.advisory.id.clone(), true, fixed)),
            Answer::MayBe(_) => Some((by.advisory.id.clone(), false, None)),
        };
        let now = naming.iter().filter(|by| by.stands()).filter_map(of);
        // What was said of this very part stands where the feed says nothing of it here, and that is no answer.
        let part = [&*one.layer, &*one.kind, &*one.name, version].map(Some);
        let was_named = by_part.get(&(claim.as_str(), part));
        let unsaid = |was: &&&Before<'_>| {
            let said = naming.iter().any(|by| by.advisory.id == was.advisory);
            let heard_out = !was.later && hears.heard_out(package, was.source.as_deref());
            !said && !was.everybodys && !heard_out
        };
        let stands = was_named.into_iter().flatten().filter(unsaid).map(|was| {
            let fixed = was.fixed.map(str::to_owned);
            (was.advisory.to_owned(), was.certain, fixed)
        });
        let mut named: Vec<_> = now.chain(stands).collect();
        named.sort_by(|a, b| a.0.cmp(&b.0));
        one.named = named;
    }
    let mut by_claim: HashMap<String, Vec<Rests>> = HashMap::new();
    for (claim, one) in rests {
        by_claim.entry(claim).or_default().push(one);
    }
    Ok((by_claim, known))
}

/// What the feed names of the asset's own inventory now, as its last judgement
/// has it (057): what the claim of its dependencies rests on.
async fn matches(c: &mut sqlx::PgConnection, asset: &str) -> Result<Vec<Rests>, sqlx::Error> {
    sqlx::query(
        "SELECT ecosystem, name, version, source, advisory_id, state = 'affected' AS certain, fixed FROM nv_asset_advisories
          WHERE asset_id = $1::uuid AND ended_at IS NULL ORDER BY state, advisory_id, ecosystem, name, version LIMIT $2",
    )
    .bind(asset)
    .bind(MOST_MATCHES)
    .fetch_all(&mut *c)
    .await?
    .iter()
    .map(|row| {
        let source: String = row.try_get("source")?;
        Ok(Rests {
            // A lockfile says what was resolved. What is installed or deployed nobody saw, and it is not said.
            layer: if source == "lock" { "resolved" } else { "declared" }.to_owned(),
            kind: row.try_get("ecosystem")?,
            name: row.try_get("name")?,
            version: row.try_get("version")?,
            ranged: source == "range",
            found_in: None,
            since: None,
            watched: true,
            // These are the ones that it names. What it leaves out is counted for the claim as a whole, and so is its age.
            covered: true,
            known_to: None,
            named: vec![(row.try_get("advisory_id")?, row.try_get("certain")?, row.try_get("fixed")?)],
        })
    })
    .collect()
}

/// A reason as it is kept: what it is, what it is about, and what was there
/// before and is now. Names, versions and the record's own word on what it did
/// not see: what an advisory says of itself is read beside it.
fn told(one: Because, claim: &Asked, rests: &[Rests], now: &Now<'_>) -> Value {
    let mut told = Map::new();
    let mut put = |key: &str, value: Option<Value>| {
        if let Some(value) = value {
            told.insert(key.to_owned(), value);
        }
    };
    put("why", Some(one.why.code().into()));
    if let Some(about) = one.need.and_then(|place| rests.get(place)) {
        for (key, value) in [
            ("layer", &about.layer),
            ("kind", &about.kind),
            ("name", &about.name),
        ] {
            put(key, Some(value.as_str().into()));
        }
        put("then", about.version.clone().map(Value::from));
        put("ranged", about.ranged.then(|| true.into()));
        if one.why == Why::ComponentChanged {
            put("now", about.since.clone().map(Value::from));
        }
        if one.why == Why::NotObserved {
            put("foundIn", about.found_in.clone().map(Value::from));
        }
        if let Some((advisory, _, fixed)) = one.named.and_then(|nth| about.named.get(nth)) {
            put("advisory", Some(advisory.as_str().into()));
            put("fixed", fixed.clone().map(Value::from));
        }
    }
    match one.why {
        Why::RevisionMoved => {
            put("then", Some(claim.revision.as_str().into()));
            put("now", now.head.map(Value::from));
        }
        Why::EngineChanged => {
            // The version where that is another, and else the digest of its rules.
            let was = claim.engine.each_ref().map(Option::as_deref);
            let (then, now) = was
                .into_iter()
                .zip(now.engine)
                .find(|(then, now)| differs(*then, *now))
                .unwrap_or_default();
            put("then", then.map(Value::from));
            put("now", now.map(Value::from));
        }
        Why::PushTold => {
            put("then", Some(claim.revision.as_str().into()));
            put("now", now.told.map(Value::from));
        }
        Why::BranchChanged => {
            put("then", now.renamed.map(|[then, _]| then.into()));
            put("now", now.renamed.map(|[_, now]| now.into()));
        }
        Why::PolicyRevoked => put("then", claim.policy.clone().map(Value::from)),
        // Who signed it, and what became of that: `now.uncounted` says that the claim's does not count.
        Why::SignatureUncounted => {
            let signer = claim.by.as_ref().map(|(signer, _)| signer.as_str());
            put("then", signer.map(Value::from));
            put("now", claim.uncounted(true).map(Value::from));
        }
        // Of an inventory: how many, of how many. Where the feed does not say which it covers there is no first number.
        Why::NotCovered if one.need.is_none() => {
            put("covered", claim.covered.map(Value::from));
            put("of", claim.listed.map(Value::from));
        }
        _ => {}
    }
    Value::Object(told)
}

/// How the latest inventory stands to the feed that came last.
struct Waits {
    /// The two were not compared for minutes.
    behind: bool,
    /// They are still to be compared, and are within those minutes.
    awaited: bool,
    /// What it was judged by is older than a feed may be that anything passes by.
    old: bool,
    /// The scan that inventory is of.
    listed: Option<String>,
}

impl Waits {
    /// Whether the claim is of an inventory with nothing in it, which is the
    /// latest one: of that no feed would say anything, and it waits for none.
    fn needs_none(&self, claim: &Asked) -> bool {
        claim.bare && claim.scan == self.listed
    }

    /// Whether what is `said` of the newest claim of the dependencies is the
    /// word of a feed, or of an inventory, that another has followed: until
    /// those two are compared it is not told as what is so. What failed, and
    /// stands, is.
    fn withholds(&self, claim: &Asked, said: &Said) -> bool {
        if !self.awaited || claim.key != DEPENDENCIES {
            return false;
        }
        if said.state == State::Current.code() {
            return claim.came == Came::Pass && !self.needs_none(claim);
        }
        // That none names it any more, and what is left out, are so by the feed before alone.
        let words = [Why::AdvisoryGone, Why::NotCovered].map(Why::code);
        let before = |one: &Value| {
            let why = one.get("why").and_then(Value::as_str);
            why.is_some_and(|why| words.contains(&why))
        };
        let because = said.because.as_array();
        claim.scan != self.listed || because.is_some_and(|all| all.iter().all(before))
    }
}

/// What may be said of the newest claim of a key.
fn say(claim: &Asked, rests: &[Rests], now: &Now<'_>, waits: &Waits) -> Said {
    let certain: Vec<Vec<bool>> = rests
        .iter()
        .map(|one| one.named.iter().map(|(_, certain, _)| *certain).collect())
        .collect();
    let read: Vec<Need<'_>> = rests
        .iter()
        .zip(&certain)
        .map(|(one, named)| Need {
            version: one.version.as_deref(),
            since: one.since.as_deref(),
            watched: one.watched,
            covered: one.covered,
            named,
        })
        .collect();
    let of_scan = claim.scan.is_some();
    let made = Claim {
        outcome: claim.came,
        of_advisories: claim.key == DEPENDENCIES,
        unseen: claim.unseen,
        left_out: claim.left_out(),
        needs: &read,
        engine: claim.engine.each_ref().map(Option::as_deref),
        waiver_blind: claim.waiver_blind,
        revision: of_scan.then_some(claim.revision.as_str()),
        fresh_until: claim.fresh_until,
    };
    // A claim ages by the sources of what it rests on, and by no other that the feed has: those are of what others use.
    let old = if made.of_advisories {
        waits.old
    } else {
        let mut from = rests.iter().filter_map(Rests::old_from);
        from.any(|at| at < now.at)
    };
    let source = match now.source {
        _ if made.of_advisories && waits.needs_none(claim) => Source::Current,
        Source::Current if old => Source::Old,
        Source::Current if made.of_advisories && waits.behind => Source::Unread,
        source => source,
    };
    let now = Now {
        revoked: claim.revoked,
        uncounted: claim.uncounted(now.uncounted).is_some(),
        checking: now.checking && of_scan,
        source,
        ..now.clone()
    };
    let (state, because) = stand(&made, &now);
    let because: Vec<Value> = because
        .into_iter()
        .take(MOST_REASONS)
        .map(|one| told(one, claim, rests, &now))
        .collect();
    Said {
        state: state.code(),
        because: because.into(),
        replaced_by: None,
    }
}

async fn review_one(
    c: &mut sqlx::PgConnection,
    asset: &str,
    correlation: &str,
) -> Result<Option<Reviewed>, sqlx::Error> {
    // One feed for the whole of it, as a judgement has it: else a text that was read of the one before would be told
    // after a judgement by the one that came since, as the word of that.
    sqlx::query("SELECT 1 FROM nv_advisory_feed FOR SHARE")
        .execute(&mut *c)
        .await?;
    // And one file of signers: another that is taken meanwhile waits, and has this repository asked again after it.
    sqlx::query("SELECT 1 FROM nv_provenance_trust FOR SHARE")
        .execute(&mut *c)
        .await?;
    hold(c, asset).await?;
    // The facts first: what commits while this goes on makes the next review due.
    let row = sqlx::query(sqlx::AssertSqlSafe(facts(OF_THESE)))
        .bind([asset])
        .fetch_optional(&mut *c)
        .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    if row.try_get("asked")? {
        return Ok(None);
    }
    let workspace: String = row.try_get("workspace_id")?;
    if let Some(scan) = row.try_get::<Option<String>, _>("scan_id")? {
        claim_scan(c, &scan).await?;
    }
    let (fed, unread): (bool, Option<bool>) = (row.try_get("fed")?, row.try_get("unread")?);
    let [tip, pushed, read_at, renamed, version, digest]: [Option<String>; 6] = [
        row.try_get("head_sha")?,
        row.try_get("told")?,
        row.try_get("head_branch")?,
        row.try_get("renamed")?,
        row.try_get("engine_version")?,
        row.try_get("ruleset_digest")?,
    ];
    let now = Now {
        at: row.try_get("at")?,
        access: row.try_get("access")?,
        engine: [version.as_deref(), digest.as_deref()],
        unsaid: row.try_get("unsaid")?,
        head: tip.as_deref(),
        told: pushed.as_deref(),
        renamed: read_at
            .as_deref()
            .zip(renamed.as_deref())
            .map(<[&str; 2]>::from),
        revoked: false,
        // Of any signature, whosever it is.
        uncounted: row.try_get("signers_unsaid")?,
        // Whether it is too old is of what each claim rests on (`say`).
        source: match (fed, unread) {
            (false, _) => Source::Missing,
            (true, Some(true)) => Source::Unread,
            (true, _) => Source::Current,
        },
        checking: row.try_get("checking")?,
    };

    let (claims, more) = asked(c, asset).await?;
    let heads: Vec<&Asked> = claims.iter().filter(|one| one.head == one.id).collect();
    let of_records = heads.iter().filter(|one| one.scan.is_none());
    let of_records: Vec<&Asked> = of_records.copied().collect();
    let (mut rests, known) = needs(c, [&workspace, asset], &of_records).await?;
    if let Some(one) = heads.iter().find(|one| one.key == DEPENDENCIES) {
        rests.insert(one.id.clone(), matches(c, asset).await?);
    }

    let waits = Waits {
        behind: row.try_get("behind")?,
        awaited: row.try_get("awaited")?,
        old: row.try_get("old")?,
        listed: row.try_get("listed_id")?,
    };
    let decided = decide(&claims, &rests, &now, &waits);
    keep_told(c, [&workspace, asset], &known, &decided.written).await?;
    write(c, [asset, &workspace], decided.written).await?;
    if decided.asks_again {
        look_again(c, asset).await?;
    }
    let reviewed = Reviewed {
        more,
        ..decided.reviewed
    };
    if !more {
        let ages = rests.values().flatten().filter_map(Rests::old_from);
        let ages = ages.filter(|at| *at >= now.at).min();
        keep_facts(c, [asset, &workspace], &row, (decided.withheld, ages)).await?;
    }
    tell(c, [asset, &workspace, correlation], reviewed).await?;
    Ok(Some(reviewed))
}

/// Keeps for the workspace what it is told of the advisories that the reasons
/// name which are to be written, and which claims each put in doubt.
async fn keep_told(
    c: &mut sqlx::PgConnection,
    of: [&str; 2],
    known: &[Heard],
    written: &[Value],
) -> Result<(), sqlx::Error> {
    let doubts = |one: &'_ Value| -> Vec<(String, String)> {
        let claim = one.get("id").and_then(Value::as_str).unwrap_or_default();
        let because = one.get("because").unwrap_or(&Value::Null);
        let ids = told::advisories_in(because);
        ids.map(|id| (claim.to_owned(), id.to_owned())).collect()
    };
    let doubts: Vec<(String, String)> = written.iter().flat_map(doubts).collect();
    let named: HashSet<&str> = doubts.iter().map(|(_, id)| id.as_str()).collect();
    let anew = |one: &Heard| named.contains(one.advisory.id.as_str());
    told::tell(c, of[0], known, anew).await?;
    let doubts: Vec<(&str, &str)> = doubts.iter().map(|(claim, id)| (&**claim, &**id)).collect();
    told::doubt(c, of, &doubts).await
}

/// What asking about every claim of a repository came to.
struct Decided {
    /// The claims of which something else is said now, as they are written.
    written: Vec<Value>,
    reviewed: Reviewed,
    /// Whether a scan's claim fell by rules that are no longer in force.
    asks_again: bool,
    /// Whether nothing is said of the dependencies until their latest
    /// inventory is compared with the feed that came last ([`Waits`]).
    withheld: bool,
}

/// What is said of a check: how it stands, why, and what it came to.
#[derive(PartialEq)]
struct Stance {
    state: String,
    because: Value,
    came: Came,
}

impl Stance {
    fn stands(&self) -> bool {
        self.state == State::Current.code()
    }
}

/// What it comes to that the checks were said to stand so before, and do so
/// now. One of which nothing was said before is no change.
fn compared(before: &HashMap<&str, Stance>, after: &HashMap<&str, Stance>) -> Reviewed {
    let mut reviewed = Reviewed {
        recalled: 0,
        restored: 0,
        changed: 0,
        more: false,
    };
    let both = after
        .iter()
        .filter_map(|(key, now)| Some((before.get(key)?, now)));
    for (was, now) in both {
        let recalled = was.stands() && !now.stands();
        // One that was checked again and failed does not hold again.
        let restored = !was.stands() && now.stands() && now.came == Came::Pass;
        // That it is being checked again is told of the scan itself.
        let checked = now.state == State::Requalifying.code();
        let changed = recalled || (was != now && !checked);
        for (count, so) in [
            (&mut reviewed.recalled, recalled),
            (&mut reviewed.restored, restored),
            (&mut reviewed.changed, changed),
        ] {
            *count = count.saturating_add(usize::from(so));
        }
    }
    reviewed
}

/// Decides about every claim from what each rests on and what is so now.
fn decide(
    claims: &[Asked],
    rests: &HashMap<String, Vec<Rests>>,
    now: &Now<'_>,
    waits: &Waits,
) -> Decided {
    // How each check last stood, and stands now: a claim that takes the place of another speaks for it.
    let (mut before, mut after) = (HashMap::new(), HashMap::new());
    let (mut written, mut asks_again) = (Vec::new(), false);
    // Nothing is written of the dependencies while their newest claim is withheld: neither what is said of it nor, as
    // the newest claim of each check comes first, what it took the place of. Whoever reads is told that all of them
    // are being asked about (assurance_view).
    let mut withheld = false;
    for claim in claims {
        if withheld && claim.key == DEPENDENCIES {
            continue;
        }
        let standing = |state: &str, because: &Value| Stance {
            state: state.to_owned(),
            because: because.clone(),
            came: claim.came,
        };
        let said = if claim.head == claim.id {
            let on = rests.get(&claim.id).map_or(&[][..], Vec::as_slice);
            let said = say(claim, on, now, waits);
            if waits.withholds(claim, &said) {
                withheld = true;
                continue;
            }
            after.insert(claim.key.as_str(), standing(said.state, &said.because));
            said
        } else {
            Said {
                state: "replaced",
                because: claim.because.clone(),
                replaced_by: Some(claim.head.clone()),
            }
        };
        if let Some(state) = claim.state.as_deref() {
            before.insert(claim.key.as_str(), standing(state, &claim.because));
        }
        if claim.state.as_deref() == Some(said.state) && claim.because == said.because {
            continue;
        }
        let other_rules = said.because.as_array().is_some_and(|because| {
            because.iter().any(|one| {
                one.get("why").and_then(Value::as_str) == Some(Why::EngineChanged.code())
            })
        });
        asks_again |= claim.scan.is_some() && other_rules && said.state == State::Stale.code();
        written.push(json!({
            "id": claim.id, "seq": claim.seq.saturating_add(1), "state": said.state, "because": said.because, "by": said.replaced_by,
        }));
    }
    Decided {
        written,
        reviewed: compared(&before, &after),
        asks_again,
        withheld,
    }
}

/// Adds each change to its claim's history, and has it be the claim's standing.
async fn write(
    c: &mut sqlx::PgConnection,
    [asset, workspace]: [&str; 2],
    changed: Vec<Value>,
) -> Result<(), sqlx::Error> {
    if changed.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "WITH said AS (SELECT * FROM jsonb_to_recordset($1::jsonb) AS s(id uuid, seq integer, state text, because jsonb, by uuid)),
         added AS (
           INSERT INTO nv_assurance_changes(claim_id, seq, workspace_id, asset_id, state, because, replaced_by)
           SELECT id, seq, $2::uuid, $3::uuid, state, because, by FROM said RETURNING claim_id, seq, at)
         INSERT INTO nv_assurance_standings(claim_id, workspace_id, asset_id, state, because, replaced_by, seq, since)
         SELECT said.id, $2::uuid, $3::uuid, said.state, said.because, said.by, said.seq, added.at FROM said JOIN added ON added.claim_id = said.id
         ON CONFLICT (claim_id) DO UPDATE
            SET since = CASE WHEN nv_assurance_standings.state = EXCLUDED.state THEN nv_assurance_standings.since ELSE EXCLUDED.since END,
                state = EXCLUDED.state, because = EXCLUDED.because, replaced_by = EXCLUDED.replaced_by, seq = EXCLUDED.seq",
    )
    .bind(Value::from(changed).to_string())
    .bind(workspace)
    .bind(asset)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Has the repository looked at now, where its owner approved automatic scans
/// and has them on: its commit was read under other rules than are in force,
/// and is then scanned again, within every bound a look has (ADR-123), the
/// pause after the last one among them.
async fn look_again(c: &mut sqlx::PgConnection, asset: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE nv_asset_watches SET next_look_at = GREATEST(not_before, LEAST(next_look_at, clock_timestamp()))
          WHERE asset_id = $1::uuid AND ended_at IS NULL AND paused_at IS NULL",
    )
    .bind(asset)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Keeps what the claims were asked with, and whether one was `withheld`:
/// nothing is asked again until that is another, or the first of them has aged,
/// itself or by what the feed knows of what it rests on (`ages`).
async fn keep_facts(
    c: &mut sqlx::PgConnection,
    [asset, workspace]: [&str; 2],
    facts: &PgRow,
    (withheld, ages): (bool, Option<i64>),
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO nv_assurance_reviews(asset_id, workspace_id, facts, aged_at, judged, waits_since, reviewed_at, withheld)
         SELECT $1::uuid, $2::uuid, $3, LEAST(timestamptz 'epoch' + $8::int8 * interval '1 microsecond',
                                        (SELECT min(o.fresh_until) FROM nv_assurance_claims o JOIN nv_assurance_standings t USING (claim_id)
                                          WHERE o.asset_id = $1::uuid AND t.state <> 'replaced' AND o.fresh_until >= timestamptz 'epoch' + $4::int8 * interval '1 microsecond')),
                $5, timestamptz 'epoch' + $6::int8 * interval '1 microsecond', clock_timestamp(), $7
         ON CONFLICT (asset_id) DO UPDATE
            SET facts = EXCLUDED.facts, aged_at = EXCLUDED.aged_at, judged = EXCLUDED.judged, waits_since = EXCLUDED.waits_since, reviewed_at = EXCLUDED.reviewed_at,
                withheld = EXCLUDED.withheld",
    )
    .bind(asset)
    .bind(workspace)
    .bind(facts.try_get::<String, _>("facts")?)
    .bind(facts.try_get::<i64, _>("at")?)
    .bind(facts.try_get::<String, _>("judged")?)
    .bind(facts.try_get::<Option<i64>, _>("waits_since")?)
    .bind(withheld)
    .bind(ages)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// Says in the workspace's activity what a review changed, if it did.
async fn tell(
    c: &mut sqlx::PgConnection,
    [asset, workspace, correlation]: [&str; 3],
    reviewed: Reviewed,
) -> Result<(), sqlx::Error> {
    if reviewed.changed == 0 {
        return Ok(());
    }
    let count = |n: usize| i32::try_from(n).unwrap_or(i32::MAX);
    sqlx::query(
        "INSERT INTO nv_asset_audit(audit_id, workspace_id, at, stage, decision, reason, correlation_id, asset_id, claims_recalled, claims_restored, claims_changed)
         VALUES (gen_random_uuid(), $1::uuid, clock_timestamp(), 'assurance', 'record', 'claims_changed', $2, $3::uuid, $4, $5, $6)",
    )
    .bind(workspace)
    .bind(correlation)
    .bind(asset)
    .bind(count(reviewed.recalled))
    .bind(count(reviewed.restored))
    .bind(count(reviewed.changed))
    .execute(&mut *c)
    .await?;
    Ok(())
}
