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

use std::collections::{BTreeMap, HashMap, HashSet};

use nv_manifests::advisory::Advisory;
use serde_json::{Value, json};
use sqlx::Row;

use crate::advisories::{EVERY, ahead, everybodys};

/// How many records are held in memory at once while they are read.
const RECORDS_AT_ONCE: usize = 100;

/// Of which packages the feed as it is now speaks to a workspace, which
/// sources have something of each in it, and of when their copies are.
pub(crate) struct Hears {
    /// Whether the feed says where it is from and what it covers.
    says: bool,
    by: Has,
    /// By source and ecosystem, up to when the copy is known to have all that
    /// there was, in microseconds.
    dates: HashMap<(String, String), i64>,
    /// The date of a feed that does not say where it is from: there is no other.
    dated: Option<i64>,
    /// The advisories of which the source's copies do not have what this
    /// workspace was told.
    lost: HashSet<String>,
}

/// An advisory of which its source has an earlier text than the workspace was
/// told: as [`Lost`], and the ecosystems and names of what that text names.
type Back = (String, String, Vec<String>, Vec<String>, Vec<String>);

/// By ecosystem and key of the name, the sources that have the package, and
/// whether with every advisory that they had of it.
type Has = HashMap<String, HashMap<String, Vec<(String, bool)>>>;

fn sources_of<'a>(has: &'a Has, (of, name): (&str, &str)) -> Option<&'a Vec<(String, bool)>> {
    has.get(of)?.get(name)
}

/// An advisory that was lost: its id, whose it is, and which packages it was
/// about for the workspace, each as `ecosystem/name`.
type Lost = (String, String, Vec<String>);

impl Hears {
    /// Has what was lost be no answer here. What the feed has of one is an
    /// earlier text than the workspace was told, or nothing. So it is not heard
    /// of one, what stands by it goes on, and what it is about is not covered.
    fn go_on_without(&mut self, all: impl IntoIterator<Item = Lost>) {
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

    fn sources(&self, package: (&str, &str)) -> Option<&Vec<(String, bool)>> {
        sources_of(&self.by, package)
    }

    /// Whether the feed says what it covers at all.
    pub(crate) const fn says(&self) -> bool {
        self.says
    }

    /// Whose texts of the feed may say something of this package here: the
    /// sources that have it, with a space between them. A text of another source
    /// that names it as well is there for somebody else's sake.
    fn spoken_by(&self, package: (&str, &str)) -> String {
        let of = self.sources(package).into_iter().flatten();
        let of: Vec<&str> = of.map(|(by, _)| by.as_str()).collect();
        of.join(" ")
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

    /// The same of an advisory whose text the source changed at that microsecond:
    /// a copy that is of before it may not have known it.
    fn is_over(&self, package: (&str, &str), source: Option<&str>, at: Option<i64>) -> bool {
        let of = source.map(|source| (source.to_owned(), package.0.to_owned()));
        let copy = of.and_then(|of| self.dates.get(&of).copied());
        copy.is_some_and(|copy| Some(copy) >= at) && self.heard_out(package, source)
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

/// Which advisories the source's copies do not have as this workspace was told
/// them, though the source's own list has them: they have nothing of one, or
/// only an earlier text, whatever that names. And those of which the source has
/// gone back to an earlier text, whatever its list says.
///
/// What the copies lack is anybody's to know, for the list is public, and none
/// of it says who here was told of what. An earlier text is in the feed since
/// somebody here has a package that it names: so it is seen only where it names
/// one that the feed speaks to this workspace of, whatever is asked now. So
/// this rests on that and on what the workspace was told, and on nothing that a
/// feed had before: that one had an advisory since somebody here named a
/// package of it.
async fn lost(c: &mut sqlx::PgConnection, workspace: &str) -> Result<Vec<Lost>, sqlx::Error> {
    // A text that was dated ahead of the clock is no later one than what there is. Of one that was told before 060 only
    // the id may be known: then whichever source lost it may be the one that it was of.
    let (everybodys, ahead) = (everybodys(), ahead("a.modified"));
    let mut lost: Vec<Lost> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT a.advisory_id, l.source, a.about
           FROM nv_workspace_advisories a JOIN nv_advisory_lacks l ON l.advisory_id = a.advisory_id AND (l.source = a.source OR a.modified IS NULL)
          WHERE a.workspace_id = $1::uuid
            AND (l.has >= date_trunc('second', a.modified) OR (l.has IS NOT NULL AND {ahead})) IS NOT TRUE AND NOT {everybodys}"
    )))
    .bind(workspace)
    .fetch_all(&mut *c)
    .await?;
    let back: Vec<Back> =
        sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT a.advisory_id, a.source, a.about, array_agg(n.ecosystem), array_agg(n.name)
               FROM nv_workspace_advisories a JOIN nv_advisories t ON t.advisory_id = a.advisory_id AND t.of_source = a.source AND t.modified < a.modified
               JOIN nv_advisory_packages n ON n.advisory_id = t.advisory_id AND n.of_source = t.of_source
              WHERE a.workspace_id = $1::uuid AND NOT {ahead} AND NOT {everybodys}
              GROUP BY a.advisory_id, a.source, a.about"
        )))
        .bind(workspace)
        .fetch_all(&mut *c)
        .await?;
    if back.is_empty() {
        return Ok(lost);
    }
    let named = |of: &'_ [String], names: &'_ [String]| -> Vec<(String, String)> {
        of.iter().cloned().zip(names.iter().cloned()).collect()
    };
    let all: Vec<_> = back
        .iter()
        .map(|(.., of, names)| named(of, names))
        .collect();
    let packages = all.iter().flatten();
    let packages = packages.map(|(of, name)| (of.as_str(), name.as_str()));
    let (_, has) = heard(c, workspace, &packages.collect()).await?;
    for ((id, source, about, ..), names) in back.into_iter().zip(&all) {
        let mut of = names
            .iter()
            .filter_map(|(of, name)| sources_of(&has, (of, name)));
        if of.any(|by| by.iter().any(|(by, _)| *by == source)) {
            lost.push((id, source, about));
        }
    }
    Ok(lost)
}

/// Where the packages of a workspace stand in the list that the feed as it is
/// now was made for, and from where on that had no room.
struct Place {
    /// Whether the feed says where it is from.
    says: bool,
    cut: Option<i32>,
    /// The turn of each package, by its ecosystem and the key of its name.
    turns: HashMap<String, HashMap<String, i32>>,
}

/// A part of a [`Place`]: the feed's own, and an ecosystem with the names and
/// the turns that the workspace has of it.
type PlaceRow = (
    bool,
    Option<i32>,
    Option<String>,
    Option<Vec<String>>,
    Option<Vec<i32>>,
);

impl Place {
    /// The names of these ecosystems are read whole and looked up here. A
    /// planner that was to join them with what is asked about took them for two,
    /// and compared each of thousands with each of thousands: nothing of a large
    /// workspace was judged in time.
    async fn of(
        c: &mut sqlx::PgConnection,
        workspace: &str,
        ecosystems: &[&str],
    ) -> Result<Self, sqlx::Error> {
        let rows: Vec<PlaceRow> = sqlx::query_as(
            "SELECT f.source IS NOT NULL, f.cut, l.ecosystem, l.names, l.turns
               FROM nv_advisory_feed f LEFT JOIN nv_advisory_list_names l ON l.list_id = f.list_id AND l.workspace_id = $1::uuid AND l.ecosystem = ANY($2::text[])
              WHERE f.seq > 0",
        )
        .bind(workspace)
        .bind(ecosystems)
        .fetch_all(&mut *c)
        .await?;
        let mut place = Self {
            says: false,
            cut: None,
            turns: HashMap::new(),
        };
        for (says, cut, ecosystem, names, turns) in rows {
            (place.says, place.cut) = (says, cut);
            if let (Some(ecosystem), Some(names), Some(turns)) = (ecosystem, names, turns) {
                let turns = names.into_iter().zip(turns).collect();
                place.turns.insert(ecosystem, turns);
            }
        }
        Ok(place)
    }

    fn turn(&self, (ecosystem, name): (&str, &str)) -> Option<i32> {
        self.turns.get(ecosystem)?.get(name).copied()
    }

    /// Whether the feed has a place for a package at its turn here, of which it
    /// takes so much. That another workspace has it at an earlier turn is no
    /// part of the answer.
    fn holds(&self, turn: i32, shares: i32) -> bool {
        let at = turn.saturating_add(shares);
        self.cut.is_none_or(|cut| at < cut)
    }
}

/// What covers a package: its ecosystem and name, [`EVERY`] for all of them; the
/// source; whether with every advisory that it had of it; and how much of a
/// feed it takes.
type CoverRow = (String, String, String, bool, i32);

/// What the feed as it is now has of these packages for the workspace: of one
/// while its own turn there had room, and of all of an ecosystem that a source
/// has whole. And whether the feed says where it is from.
async fn heard(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    packages: &HashSet<(&str, &str)>,
) -> Result<(bool, Has), sqlx::Error> {
    let of: HashSet<&str> = packages.iter().map(|(ecosystem, _)| *ecosystem).collect();
    let of: Vec<&str> = of.into_iter().collect();
    let place = Place::of(c, workspace, &of).await?;
    let listed = packages.iter().copied();
    let listed = listed.filter(|one| place.turn(*one).is_some());
    let whole = of.into_iter().map(|ecosystem| (ecosystem, EVERY));
    let sought: HashSet<(&str, &str)> = listed.chain(whole).collect();
    let (ecosystems, names): (Vec<&str>, Vec<&str>) = sought.into_iter().unzip();
    // Each is looked up by its name, one at a time (`OFFSET 0`): joined as a whole, each was compared with every package
    // that anybody has.
    let rows: Vec<CoverRow> = sqlx::query_as(
        "SELECT k.ecosystem, k.name, k.source, k.complete, k.shares
           FROM unnest($1::text[], $2::text[]) AS w(ecosystem, name)
          CROSS JOIN LATERAL (SELECT k.* FROM nv_advisory_coverage k WHERE k.ecosystem = w.ecosystem AND k.name = w.name OFFSET 0) k",
    )
    .bind(ecosystems)
    .bind(names)
    .fetch_all(&mut *c)
    .await?;
    let mut covers: HashMap<(&str, &str), Vec<&CoverRow>> = HashMap::new();
    for row in &rows {
        covers.entry((&*row.0, &*row.1)).or_default().push(row);
    }
    let mut has = Has::new();
    for package in packages {
        let (ecosystem, name) = *package;
        let turn = place.turn(*package);
        let own = covers.get(package).into_iter().flatten();
        let own = own.filter(|(.., shares)| turn.is_some_and(|turn| place.holds(turn, *shares)));
        let whole = covers.get(&(ecosystem, EVERY)).into_iter().flatten();
        for (_, _, source, complete, _) in own.chain(whole) {
            let of = has.entry(ecosystem.to_owned()).or_default();
            let of = of.entry(name.to_owned()).or_default();
            match of.iter_mut().find(|(by, _)| by == source) {
                Some((_, all)) => *all = *all || *complete,
                None => of.push((source.clone(), *complete)),
            }
        }
    }
    Ok((place.says, has))
}

/// What the feed as it is now may say to the workspace of these packages, each
/// an ecosystem and the key of a name in it.
pub(crate) async fn hears(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    packages: &HashSet<(&str, &str)>,
) -> Result<Hears, sqlx::Error> {
    let (says, by) = heard(c, workspace, packages).await?;
    let (copies, own) = dates(c).await?;
    let mut hears = Hears {
        says,
        by,
        dates: copies,
        dated: own,
        lost: HashSet::new(),
    };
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

/// A text that names something that was asked about: the advisory's id; whose
/// text it is, `""` where a file did not say; the ecosystems and names of what
/// it names of that; and, where the workspace was told a later text of the
/// advisory, that one's source and microsecond.
type Naming = (
    String,
    String,
    Vec<String>,
    Vec<String>,
    Option<String>,
    Option<i64>,
);

/// The advisories of the feed that name one of these packages, each an
/// ecosystem and the key of a name in it, as far as the workspace that
/// [`Hears`] is of may be told; those too that were withdrawn.
///
/// Where there are two texts of one, by a source and by a file that did not
/// say, the later speaks; one that is dated ahead of the clock only where there
/// is no other. One that is earlier than what the workspace was told is no word
/// that this was corrected. From elsewhere it is heard of each package once the
/// source of the later one, which covers that package, says nothing of it any
/// more.
pub(crate) async fn naming(
    c: &mut sqlx::PgConnection,
    workspace: &str,
    packages: &HashSet<(&str, &str)>,
    hears: &Hears,
) -> Result<Vec<Known>, sqlx::Error> {
    let (ecosystems, names): (Vec<&str>, Vec<&str>) = packages.iter().copied().unzip();
    let spoken: Vec<String> = packages.iter().map(|one| hears.spoken_by(*one)).collect();
    // Which they are is asked once, for all of the packages. That goes through every package that they name, and asked
    // again for each part it had a repository of thousands never judged in time.
    let (told_ahead, own_ahead, its_ahead) = (
        ahead("t.modified"),
        ahead("o.modified"),
        ahead("f.modified"),
    );
    let found: Vec<Naming> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "WITH found AS MATERIALIZED (
           SELECT a.advisory_id, a.of_source, a.modified, array_agg(p.ecosystem) AS ecosystems, array_agg(p.name) AS names
             FROM unnest($1::text[], $2::text[], $3::text[]) AS w(ecosystem, name, heard) JOIN nv_advisory_packages p USING (ecosystem, name)
             JOIN nv_advisories a ON a.advisory_id = p.advisory_id AND a.of_source = p.of_source AND (a.of_source = '' OR a.of_source = ANY(string_to_array(w.heard, ' ')))
            GROUP BY a.advisory_id, a.of_source, a.modified)
         SELECT DISTINCT ON (f.advisory_id) f.advisory_id, f.of_source, f.ecosystems, f.names, t.source, (extract(epoch FROM t.modified) * 1000000)::int8
           FROM found f LEFT JOIN nv_workspace_advisories t ON t.workspace_id = $4::uuid AND t.advisory_id = f.advisory_id
                 AND t.modified > f.modified AND NOT {told_ahead}
          WHERE NOT EXISTS (SELECT 1 FROM nv_advisories o WHERE o.advisory_id = f.advisory_id AND o.of_source = '' AND o.modified > f.modified AND NOT {own_ahead})
          ORDER BY f.advisory_id, {its_ahead}, f.modified DESC, f.of_source DESC"
    )))
    .bind(&ecosystems)
    .bind(&names)
    .bind(&spoken)
    .bind(workspace)
    .fetch_all(&mut *c)
    .await?;
    let still = found.iter().filter(|(id, ..)| !hears.lost.contains(id));
    let still: BTreeMap<(&str, &str), HashSet<(&str, &str)>> = still
        .map(|(id, by, of, names, told_by, told_at)| {
            let of = of.iter().map(String::as_str);
            let of = of.zip(names.iter().map(String::as_str));
            let of = of.filter(|package| {
                told_at.is_none() || hears.is_over(*package, told_by.as_deref(), *told_at)
            });
            ((&**id, &**by), of.collect())
        })
        .filter(|(_, of): &(_, HashSet<_>)| !of.is_empty())
        .collect();
    let ids: Vec<(&str, &str)> = still.keys().copied().collect();
    let mut known = Vec::with_capacity(ids.len());
    // A part at a time: a record is far larger than what is read of it.
    for part in ids.chunks(RECORDS_AT_ONCE) {
        let (ids, by): (Vec<&str>, Vec<&str>) = part.iter().copied().unzip();
        let rows = sqlx::query(
            "SELECT a.advisory_id, a.of_source, a.record, a.revision, a.source, COALESCE(a.withdrawn > clock_timestamp(), false) AS stands_yet
               FROM unnest($1::text[], $2::text[]) AS s(advisory_id, of_source) JOIN nv_advisories a USING (advisory_id, of_source) ORDER BY a.advisory_id",
        )
        .bind(ids)
        .bind(by)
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
            if row.try_get("stands_yet")? {
                // It is to be withdrawn, and was not yet.
                advisory.withdrawn = None;
            }
            let of = (row.try_get("advisory_id")?, row.try_get("of_source")?);
            let of = still.get(&of);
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
