//! What the feed of advisories may say to one workspace, and what that one was
//! told (NX-9, ADR-125).
//!
//! A feed is made for the packages that somebody here names. So what is in it,
//! and what it covers, says something of whoever named that. It speaks to a
//! workspace only of what that one had in the list that the feed was made for,
//! or of an ecosystem that it has whole. A file that does not say where it is
//! from is an operator's word to everybody, and covers nothing.
//!
//! What was told is kept with the workspace ([`tell`]), and an owner's read
//! goes there and never to the feed: row security has the feed's own tables be
//! the service's alone (060).

use std::collections::{HashMap, HashSet};

use nv_manifests::advisory::Advisory;
use serde_json::{Value, json};
use sqlx::Row;

/// How many records are held in memory at once while they are read.
const RECORDS_AT_ONCE: usize = 100;

/// Of which packages the feed as it is now speaks to a workspace, which
/// sources have something of each in it, and of when their copies are.
pub(crate) struct Hears {
    /// Whether the feed says where it is from and what it covers.
    says: bool,
    /// By ecosystem and key of the name, the sources that have it, and whether
    /// with every advisory that they had of it.
    by: HashMap<String, HashMap<String, Vec<(String, bool)>>>,
    /// By source and ecosystem, up to when the copy is known to have all that
    /// there was, in microseconds.
    dates: HashMap<(String, String), i64>,
    /// The date of a feed that does not say where it is from: there is no other.
    dated: Option<i64>,
    /// The advisories that were lost since this workspace was told of them.
    lost: HashSet<String>,
}

/// An advisory that was lost: its id, whose it is, and which packages it was
/// about for the workspace, each as `ecosystem/name`.
type Lost = (String, String, Vec<String>);

impl Hears {
    /// Has what was lost be no answer here. What the feed has of one is an
    /// earlier text than the workspace was told, or nothing. So it is not heard
    /// of one, what stands by it goes on, and what it is about is not covered.
    fn go_on_without(&mut self, all: Vec<Lost>) {
        for (id, source, about) in all {
            for (ecosystem, name) in about.iter().filter_map(|one| one.split_once('/')) {
                let names = self.by.get_mut(ecosystem);
                let of = names.and_then(|names| names.get_mut(name));
                for (_, complete) in of.into_iter().flatten().filter(|(by, _)| *by == source) {
                    *complete = false;
                }
            }
            self.lost.insert(id);
        }
    }

    fn sources(&self, (ecosystem, name): (&str, &str)) -> Option<&Vec<(String, bool)>> {
        self.by.get(ecosystem)?.get(name)
    }

    /// Whether the feed says what it covers at all.
    pub(crate) const fn says(&self) -> bool {
        self.says
    }

    /// Whether the feed may say something of this package here.
    fn speaks(&self, package: (&str, &str)) -> bool {
        self.sources(package).is_some()
    }

    /// Whether it has every advisory that a source had of the package.
    pub(crate) fn covers(&self, package: (&str, &str)) -> bool {
        let mut of = self.sources(package).into_iter().flatten();
        of.any(|(_, complete)| *complete)
    }

    /// Whether it is an answer that the feed has nothing of this source about
    /// the package any more: only where that source covers it.
    pub(crate) fn heard_out(&self, package: (&str, &str), source: Option<&str>) -> bool {
        let mut of = self.sources(package).into_iter().flatten();
        of.any(|(by, complete)| *complete && Some(by.as_str()) == source)
    }

    /// Up to when the feed knows what there is of the package, by the latest of
    /// the sources that cover it; none where it does not cover it.
    pub(crate) fn known_to(&self, (ecosystem, name): (&str, &str)) -> Option<i64> {
        if !self.says {
            return self.dated;
        }
        let of = self.sources((ecosystem, name))?.iter();
        of.filter(|(_, complete)| *complete)
            .filter_map(|(by, _)| self.dates.get(&(by.clone(), ecosystem.to_owned())))
            .max()
            .copied()
    }

    /// The sources that have something of what was asked about, each with the
    /// ecosystem that it has it of. No other is told of: that the feed has one
    /// says what somebody else uses.
    pub(crate) fn told_by(&self) -> (Vec<&str>, Vec<&str>) {
        let of = self.by.iter().flat_map(|(ecosystem, names)| {
            let by = names.values().flatten();
            by.map(move |(source, _)| (source.as_str(), ecosystem.as_str()))
        });
        let each: HashSet<(&str, &str)> = of.collect();
        each.into_iter().unzip()
    }
}

/// What the feed was made from: of each source and ecosystem, up to when its
/// copy is known to have all that there was; and the date of a feed that does
/// not say.
type Dates = (HashMap<(String, String), i64>, Option<i64>);

async fn dates(c: &mut sqlx::PgConnection) -> Result<Dates, sqlx::Error> {
    let rows: Vec<(Option<String>, Option<String>, Option<i64>)> = sqlx::query_as(
        "SELECT s.source, s.ecosystem, (extract(epoch FROM CASE WHEN f.source IS NULL THEN f.as_of ELSE s.as_of END) * 1000000)::int8
           FROM nv_advisory_feed f LEFT JOIN nv_advisory_snapshots s ON f.source IS NOT NULL AND s.seq = f.seq WHERE f.seq > 0",
    )
    .fetch_all(&mut *c)
    .await?;
    let (mut copies, mut own) = (HashMap::new(), None);
    for row in rows {
        match row {
            (Some(source), Some(ecosystem), Some(at)) => {
                copies.insert((source, ecosystem), at);
            }
            (_, _, at) => own = at,
        }
    }
    Ok((copies, own))
}

/// Which advisories the source's copy lost since this workspace was told of
/// them, be it that the feed has only an earlier text of one.
///
/// Nobody else is told that they were lost. An earlier feed had each of them
/// since somebody here named a package of it: a workspace that was not told of
/// one and names that package now would learn that from it.
async fn lost(c: &mut sqlx::PgConnection, workspace: &str) -> Result<Vec<Lost>, sqlx::Error> {
    sqlx::query_as(
        "SELECT w.advisory_id, w.source, w.about
           FROM nv_advisory_feed f JOIN nv_advisory_feed_history h USING (seq)
          CROSS JOIN LATERAL jsonb_array_elements(h.snapshots) AS s(one)
          CROSS JOIN LATERAL jsonb_array_elements_text(s.one -> 'lost') AS l(id)
           JOIN nv_workspace_advisories w ON w.workspace_id = $1::uuid AND w.advisory_id = l.id AND w.source = s.one ->> 'source'
          WHERE NOT EXISTS (SELECT 1 FROM nv_advisories a WHERE a.advisory_id = w.advisory_id AND a.modified >= w.modified)",
    )
    .bind(workspace)
    .fetch_all(&mut *c)
    .await
}

/// What the feed as it is now may say to the workspace of these packages, each
/// an ecosystem and the key of a name in it.
pub(crate) async fn hears(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    packages: &HashSet<(&str, &str)>,
) -> Result<Hears, sqlx::Error> {
    let (ecosystems, names): (Vec<&str>, Vec<&str>) = packages.iter().copied().unzip();
    // Of what is not whole a package is in the feed for this workspace while its own turn had room. That another
    // workspace has it at an earlier turn is no part of the answer. What covers a package is looked up by its name, one
    // at a time (`OFFSET 0`): joined as a whole, each was compared with every package that anybody has.
    let rows = sqlx::query(
        "WITH f AS MATERIALIZED (SELECT source IS NOT NULL AS says, list_id, cut FROM nv_advisory_feed WHERE seq > 0),
         mine AS MATERIALIZED (
           SELECT l.ecosystem, n.name, n.turn FROM f JOIN nv_advisory_list_names l ON l.list_id = f.list_id AND l.workspace_id = $1::uuid AND l.ecosystem = ANY($2::text[])
            CROSS JOIN LATERAL unnest(l.names, l.turns) AS n(name, turn))
         SELECT f.says, heard.ecosystem, heard.name, heard.source, heard.complete
           FROM f LEFT JOIN (
             SELECT w.ecosystem, w.name, k.source, bool_or(k.complete) AS complete
               FROM unnest($2::text[], $3::text[]) AS w(ecosystem, name) CROSS JOIN f LEFT JOIN mine m USING (ecosystem, name)
              CROSS JOIN LATERAL (SELECT k.name, k.source, k.complete, k.shares FROM nv_advisory_coverage k
                                   WHERE k.ecosystem = w.ecosystem AND k.name IN (w.name, '*') OFFSET 0) k
              WHERE k.name = '*' OR m.turn + k.shares < COALESCE(f.cut, 2147483647)
              GROUP BY w.ecosystem, w.name, k.source) heard ON true",
    )
    .bind(workspace)
    .bind(ecosystems)
    .bind(names)
    .fetch_all(&mut *c)
    .await?;
    let (copies, own) = dates(c).await?;
    let mut hears = Hears {
        says: false,
        by: HashMap::new(),
        dates: copies,
        dated: own,
        lost: HashSet::new(),
    };
    for row in &rows {
        hears.says = row.try_get("says")?;
        let package: (Option<String>, Option<String>) =
            (row.try_get("ecosystem")?, row.try_get("name")?);
        if let (Some(ecosystem), Some(name)) = package {
            let of = hears.by.entry(ecosystem).or_default();
            let by = (row.try_get("source")?, row.try_get("complete")?);
            of.entry(name).or_default().push(by);
        }
    }
    hears.go_on_without(lost(c, workspace).await?);
    Ok(hears)
}

/// An advisory of the feed as it is now, as far as it may be told to a
/// workspace: of what it names, only the packages that were asked about.
pub(crate) struct Known {
    pub advisory: Advisory,
    /// The digest of its text.
    pub revision: String,
    /// Whose word it is; none of a file that did not say.
    pub source: Option<String>,
}

impl Known {
    /// Whether it still stands: its database has not taken it back.
    pub(crate) const fn stands(&self) -> bool {
        self.advisory.withdrawn.is_none()
    }

    /// Whether it goes by this id or CVE.
    pub(crate) fn goes_by(&self, name: &str) -> bool {
        self.advisory.id == name || self.advisory.aliases.iter().any(|one| one == name)
    }

    /// Whether it names this package.
    pub(crate) fn names(&self, (ecosystem, name): (&str, &str)) -> bool {
        let mut all = self.advisory.affected.iter();
        all.any(|one| one.ecosystem == ecosystem && one.name == name)
    }

    /// What is kept of it with a workspace. `anew` has it told where nothing of
    /// it was before.
    fn row(&self, anew: bool) -> Value {
        let one = &self.advisory;
        let about: HashSet<String> = one
            .affected
            .iter()
            .map(|of| format!("{}/{}", of.ecosystem, of.name))
            .collect();
        json!({
            "advisory_id": one.id, "revision": self.revision, "modified": one.modified, "withdrawn": one.withdrawn, "severity": one.severity,
            "summary": one.summary, "aliases": one.aliases, "source": self.source, "about": about, "anew": anew,
        })
    }
}

/// The advisories of the feed that name one of these packages, each an
/// ecosystem and the key of a name in it, as far as the workspace that
/// [`Hears`] is of may be told; those too that were withdrawn.
pub(crate) async fn naming(
    c: &mut sqlx::PgConnection,
    packages: &HashSet<(&str, &str)>,
    hears: &Hears,
) -> Result<Vec<Known>, sqlx::Error> {
    let (ecosystems, names): (Vec<&str>, Vec<&str>) = packages.iter().copied().unzip();
    let spoken: Vec<bool> = packages.iter().map(|one| hears.speaks(*one)).collect();
    // Which they are is asked once, for all of the packages. That goes through every package that they name, and asked
    // again for each part it had a repository of thousands never judged in time.
    let found: Vec<(String, Vec<String>, Vec<String>)> = sqlx::query_as(
        "SELECT a.advisory_id, array_agg(p.ecosystem), array_agg(p.name)
           FROM unnest($1::text[], $2::text[], $3::bool[]) AS w(ecosystem, name, heard) JOIN nv_advisory_packages p USING (ecosystem, name)
           JOIN nv_advisories a ON a.advisory_id = p.advisory_id AND (a.source IS NULL OR w.heard)
          GROUP BY a.advisory_id",
    )
    .bind(&ecosystems)
    .bind(&names)
    .bind(&spoken)
    .fetch_all(&mut *c)
    .await?;
    let still = found.iter().filter(|(id, ..)| !hears.lost.contains(id));
    let still: HashMap<&str, HashSet<(&str, &str)>> = still
        .map(|(id, of, names)| {
            let of = of.iter().map(String::as_str);
            let of = of.zip(names.iter().map(String::as_str));
            (id.as_str(), of.collect())
        })
        .collect();
    let mut ids: Vec<&str> = still.keys().copied().collect();
    ids.sort_unstable();
    let mut known = Vec::with_capacity(ids.len());
    // A part at a time: a record is far larger than what is read of it.
    for part in ids.chunks(RECORDS_AT_ONCE) {
        let rows = sqlx::query(
            "SELECT advisory_id, record, revision, source FROM nv_advisories WHERE advisory_id = ANY($1::text[]) ORDER BY advisory_id",
        )
        .bind(part)
        .fetch_all(&mut *c)
        .await?;
        for row in &rows {
            // It was read before it was kept. One this build cannot read has the
            // judgement fail: what stood stays, and is said to be of before.
            let record: String = row.try_get("record")?;
            let mut advisory = serde_json::from_str(&record)
                .ok()
                .and_then(|record: Value| Advisory::read(&record))
                .ok_or_else(|| sqlx::Error::Decode("an advisory".into()))?;
            let of = still.get(row.try_get::<&str, _>("advisory_id")?);
            advisory.affected.retain(|one| {
                of.is_some_and(|of| of.contains(&(one.ecosystem, one.name.as_str())))
            });
            known.push(Known {
                advisory,
                revision: row.try_get("revision")?,
                source: row.try_get("source")?,
            });
        }
    }
    Ok(known)
}

/// Those of `known` that name each package, by its ecosystem and the key of its name.
pub(crate) fn by_package(known: &[Known]) -> HashMap<(&str, &str), Vec<&Known>> {
    let mut named: HashMap<(&str, &str), Vec<&Known>> = HashMap::new();
    for one in known {
        let packages: HashSet<_> = one
            .advisory
            .affected
            .iter()
            .map(|affected| (affected.ecosystem, affected.name.as_str()))
            .collect();
        for package in packages {
            named.entry(package).or_default().push(one);
        }
    }
    named
}

/// Keeps for a workspace what it is told of these advisories by the feed as it
/// is now: of those that `anew` says are to be told, and of any that it was
/// told of before. A text that is another takes the place of the one before,
/// which is kept with when it was told.
pub(crate) async fn tell(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    known: &[Known],
    anew: impl Fn(&Known) -> bool,
) -> Result<(), sqlx::Error> {
    if known.is_empty() {
        return Ok(());
    }
    let said: Vec<Value> = known.iter().map(|one| one.row(anew(one))).collect();
    let said = Value::from(said).to_string();
    // The text that was told until now goes first, by a statement of its own: one that changes a row cannot hold it as
    // well. Two planes may judge two repositories of one workspace at once, and both take these rows in one order.
    sqlx::query(
        "WITH said AS MATERIALIZED (SELECT * FROM jsonb_to_recordset($2::jsonb) AS s(advisory_id text, revision text)),
         held AS MATERIALIZED (
           SELECT w.* FROM nv_workspace_advisories w WHERE w.workspace_id = $1::uuid AND w.advisory_id IN (SELECT s.advisory_id FROM said s)
            ORDER BY w.advisory_id FOR UPDATE)
         INSERT INTO nv_workspace_advisory_texts(workspace_id, advisory_id, since, until, revision, modified, withdrawn, severity, summary, aliases)
         SELECT h.workspace_id, h.advisory_id, h.since, GREATEST(h.since, h.known_since, clock_timestamp()), h.revision, h.modified, h.withdrawn, h.severity,
                h.summary, h.aliases
           FROM held h JOIN said s USING (advisory_id) WHERE h.revision <> s.revision",
    )
    .bind(workspace)
    .bind(&said)
    .execute(&mut *c)
    .await?;
    // The date is that of the source's own copies, of the ecosystems that it is told about here. Where another source
    // states an earlier text of it, the later one stands, and that is not the word of the feed as it is now.
    sqlx::query(
        "WITH at AS MATERIALIZED (SELECT clock_timestamp() AS at),
         said AS MATERIALIZED (
           SELECT * FROM jsonb_to_recordset($2::jsonb) AS s(advisory_id text, revision text, modified timestamptz, withdrawn timestamptz, severity text,
                                                            summary text, aliases text[], source text, about text[], anew boolean))
         INSERT INTO nv_workspace_advisories AS w (workspace_id, advisory_id, revision, modified, withdrawn, severity, summary, aliases, source, about,
                                                   told_seq, told_as_of, known_since, since)
         SELECT $1::uuid, s.advisory_id, s.revision, s.modified, s.withdrawn, s.severity, s.summary, s.aliases, s.source, s.about,
                CASE WHEN s.source IS NULL OR EXISTS (SELECT 1 FROM nv_advisory_snapshots n WHERE n.source = s.source AND n.seq = f.seq) THEN f.seq ELSE 0 END,
                (SELECT min(n.as_of) FROM nv_advisory_snapshots n
                  WHERE n.source = s.source AND n.ecosystem IN (SELECT split_part(one, '/', 1) FROM unnest(s.about) AS one)), at.at, at.at
           FROM said s CROSS JOIN nv_advisory_feed f CROSS JOIN at
          WHERE s.anew OR EXISTS (SELECT 1 FROM nv_workspace_advisories h WHERE h.workspace_id = $1::uuid AND h.advisory_id = s.advisory_id)
          ORDER BY s.advisory_id
         ON CONFLICT (workspace_id, advisory_id) DO UPDATE
            SET since = CASE WHEN w.revision IS NOT DISTINCT FROM EXCLUDED.revision THEN w.since
                             ELSE COALESCE((SELECT max(t.until) FROM nv_workspace_advisory_texts t WHERE t.workspace_id = w.workspace_id AND t.advisory_id = w.advisory_id),
                                           GREATEST(w.known_since, EXCLUDED.since)) END,
                revision = EXCLUDED.revision, modified = EXCLUDED.modified, withdrawn = EXCLUDED.withdrawn, severity = EXCLUDED.severity,
                summary = EXCLUDED.summary, aliases = EXCLUDED.aliases, source = EXCLUDED.source,
                about = ARRAY(SELECT DISTINCT one FROM unnest(w.about || EXCLUDED.about) AS one ORDER BY one),
                told_seq = EXCLUDED.told_seq, told_as_of = EXCLUDED.told_as_of",
    )
    .bind(workspace)
    .bind(said)
    .execute(&mut *c)
    .await?;
    Ok(())
}

/// The ids of the advisories that these reasons of a claim name.
pub(crate) fn advisories_in(because: &Value) -> impl Iterator<Item = &str> {
    because
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|one| one.get("advisory").and_then(Value::as_str))
}

/// Keeps which claims these advisories were among the reasons of, each a claim
/// and the id of an advisory that the workspace was told of.
pub(crate) async fn doubt(
    c: &mut sqlx::PgConnection,
    [workspace, asset]: [&str; 2],
    doubts: &[(&str, &str)],
) -> Result<(), sqlx::Error> {
    if doubts.is_empty() {
        return Ok(());
    }
    let (claims, advisories): (Vec<&str>, Vec<&str>) = doubts.iter().copied().unzip();
    sqlx::query(
        "INSERT INTO nv_assurance_doubts(workspace_id, advisory_id, claim_id, asset_id)
         SELECT DISTINCT $1::uuid, d.advisory_id, d.claim_id, $2::uuid FROM unnest($3::uuid[], $4::text[]) AS d(claim_id, advisory_id)
             ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(asset)
    .bind(claims)
    .bind(advisories)
    .execute(&mut *c)
    .await?;
    Ok(())
}
