//! An asset's dependencies, for its owner (NX-6, ADR-114 §2, §4, §6).
//!
//! `GET .../assets/{asset}/dependencies`: the latest succeeded scan's
//! inventory with each component's lookup statuses, the advisories OSV named
//! for it, and the provenance and freshness of every lookup.
//! `GET .../dependencies/sbom`: the same stored data as a `CycloneDX` 1.7 BOM,
//! labelled with the scan, its commit and how complete it is. SPDX is not
//! offered: the store holds no licence it has read, and an SPDX document
//! without one would claim less than it seems to.
//! `POST` and `DELETE .../dependencies/consent`: the owner names the sources
//! the asset's package identifiers may be disclosed to, or withdraws; each is
//! audited. Nothing here asks a third party anything.

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use nv_authority::session::is_lower_uuid;
use nv_authority_pg::assets::Refused;
use nv_authority_pg::dependencies::{Component, Dependencies, InventoryScan, SOURCES};
use serde_json::{Value, json};

use crate::assets::{Assets, caller, finish, refuse, refused, unavailable};
use crate::mint_correlation_id;
use crate::scans::{PREFIX, STANDING_BYTES};

const CYCLONEDX: &str = "application/vnd.cyclonedx+json; version=1.7";
/// The limits under which an inventory may lack what a manifest or lockfile
/// names. A scan says that it does only as a gap in its check of advisories,
/// so where no such check was made it says nothing of it.
const IN_DOUBT: [&str; 2] = [
    "dependency_advisories_incomplete",
    "dependency_advisories_not_checked",
];

async fn read(
    assets: &Assets,
    headers: &HeaderMap,
    asset_id: &str,
    correlation: &str,
) -> Result<Dependencies, Response> {
    let who = caller(assets, headers, correlation).await?;
    if !is_lower_uuid(asset_id) {
        return Err(refused(Refused::Unknown, correlation));
    }
    match assets
        .store
        .dependencies(
            &who.principal,
            &who.workspace,
            asset_id,
            crate::lookups::quotas(),
        )
        .await
    {
        Ok(Ok(dependencies)) => Ok(dependencies),
        Ok(Err(refusal)) => Err(refused(refusal, correlation)),
        Err(_) => Err(unavailable(correlation)),
    }
}

async fn dependencies(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    match read(&assets, &headers, &asset_id, &correlation).await {
        Ok(dependencies) => finish(
            Json(dependencies.within(STANDING_BYTES)).into_response(),
            &correlation,
        ),
        Err(response) => response,
    }
}

async fn sbom(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    let dependencies = match read(&assets, &headers, &asset_id, &correlation).await {
        Ok(dependencies) => dependencies,
        Err(response) => return response,
    };
    let Some(bom) = cyclonedx(&dependencies) else {
        return refuse(
            StatusCode::NOT_FOUND,
            "SBOM_UNAVAILABLE",
            "No succeeded scan of this asset holds a component inventory.",
            &correlation,
        );
    };
    let mut response = Json(bom).into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(CYCLONEDX));
    finish(response, &correlation)
}

/// The sources a consent names, in 044's order, or why the body is refused.
fn sources_of(body: &[u8]) -> Result<(Vec<String>, bool), &'static str> {
    let document: Value = serde_json::from_slice(body).map_err(|_| "The consent is malformed.")?;
    let named = document
        .get("sources")
        .and_then(Value::as_array)
        .ok_or("Name the sources as a list.")?;
    let registry = document
        .get("registry")
        .and_then(Value::as_bool)
        .ok_or("Say whether the registries may be asked.")?;
    let mut sources = Vec::new();
    for source in named {
        let source = source
            .as_str()
            .filter(|source| SOURCES.contains(source))
            .ok_or("Name only osv, deps_dev, epss or kev.")?;
        if sources.iter().any(|seen| seen == source) {
            return Err("Name each source once.");
        }
        sources.push(source.to_owned());
    }
    if sources.is_empty() && !registry {
        return Err("Name a source, or withdraw consent.");
    }
    sources.sort_by_key(|source| SOURCES.iter().position(|known| known == source));
    Ok((sources, registry))
}

/// Records the consent `body` names, or its withdrawal without one. Who is
/// asking is decided before what they ask is read.
async fn record(
    assets: &Assets,
    headers: &HeaderMap,
    asset_id: &str,
    body: Option<&[u8]>,
    correlation: &str,
) -> Result<Value, Response> {
    let who = caller(assets, headers, correlation).await?;
    if !is_lower_uuid(asset_id) {
        return Err(refused(Refused::Unknown, correlation));
    }
    let consent = match body.map(sources_of).transpose() {
        Ok(named) => named.unwrap_or_default(),
        Err(message) => {
            return Err(refuse(
                StatusCode::BAD_REQUEST,
                "DEPENDENCY_CONSENT_INVALID",
                message,
                correlation,
            ));
        }
    };
    match assets
        .store
        .consent_dependencies(
            &who.principal,
            &who.workspace,
            asset_id,
            consent,
            correlation,
        )
        .await
    {
        Ok(Ok(consent)) => Ok(json!({ "consent": consent })),
        Ok(Err(refusal)) => Err(refused(refusal, correlation)),
        Err(_) => Err(unavailable(correlation)),
    }
}

async fn consent(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
    body: Bytes,
) -> Response {
    let correlation = mint_correlation_id();
    match record(&assets, &headers, &asset_id, Some(&body), &correlation).await {
        Ok(body) => finish(
            (StatusCode::CREATED, Json(body)).into_response(),
            &correlation,
        ),
        Err(response) => response,
    }
}

async fn withdraw(
    State(assets): State<Assets>,
    headers: HeaderMap,
    Path(asset_id): Path<String>,
) -> Response {
    let correlation = mint_correlation_id();
    match record(&assets, &headers, &asset_id, None, &correlation).await {
        Ok(body) => finish(Json(body).into_response(), &correlation),
        Err(response) => response,
    }
}

fn property(name: &str, value: &impl ToString) -> Value {
    json!({ "name": format!("nebulavisory:{name}"), "value": value.to_string() })
}

/// How whole the list is, in `CycloneDX`'s words. "complete" says that no more
/// is known to be, and so asks for a repository read in full, for a scan that
/// had no doubt of its inventory, and for a lockfile behind each package: what
/// a manifest alone names brings others, and nobody listed those.
fn aggregate(scan: &InventoryScan, components: &[Component]) -> &'static str {
    let doubts = |limit: &String| IN_DOUBT.contains(&limit.as_str());
    let whole = scan.coverage_complete
        && !scan.coverage_limits.iter().any(doubts)
        && components.iter().all(|c| c.source == "lock");
    match (scan.kept < scan.listed, whole) {
        (true, _) => "incomplete",
        (false, true) => "complete",
        (false, false) => "unknown",
    }
}

fn reference(c: &Component) -> String {
    format!("component-{}", c.ordinal)
}

/// A package as the BOM has it. Where a manifest declares only a range, the
/// lowest version that it accepts is told as that and not as the package's
/// version, which nobody saw.
fn described(c: &Component) -> Value {
    let ranged = c.source == "range";
    let mut own = vec![
        property("ecosystem", &c.ecosystem),
        property("source", &c.source),
        property("direct", &c.direct),
        property("declared_in", &c.path),
        property("advisory_status", &c.advisory.status),
        property("advisory_complete", &c.advisory.complete),
        property("licence_status", &c.licence.status),
        property("registry_status", &c.registry.status),
    ];
    let mut purl = c.purl.as_deref();
    if ranged {
        own.push(property("lowest_accepted_version", &c.version));
        purl = purl.map(|url| url.rsplit_once('@').map_or(url, |(name, _)| name));
    }
    let mut one = json!({
        "type": "library",
        "bom-ref": reference(c),
        "name": c.name,
        "scope": if c.dev { "optional" } else { "required" },
        "properties": own,
    });
    if let Some(map) = one.as_object_mut() {
        if !ranged {
            map.insert("version".to_owned(), json!(c.version));
        }
        if let Some(purl) = purl {
            map.insert("purl".to_owned(), json!(purl));
        }
    }
    one
}

/// The stored inventory as a `CycloneDX` 1.7 BOM, or `None` without one.
/// Deterministic for a scan: its lookups are fixed once it succeeded, so the
/// scan's id serves as the BOM's serial number. Under that number the first
/// version was one of 1.5, so this is the second.
///
/// The store knows which packages the repository asks for itself, and not what
/// each of them needs: the graph has that one step, and the rest is said to be
/// unknown.
#[must_use]
pub fn cyclonedx(d: &Dependencies) -> Option<Value> {
    let scan = d.scan.as_ref().filter(|scan| scan.inventory)?;
    let mut properties = vec![
        property("scan_id", &scan.scan_id),
        property("commit_sha", &scan.commit_sha),
        property("scan_finished_at", &scan.finished_at),
        property("coverage_complete", &scan.coverage_complete),
        property("components_listed", &scan.listed),
        property("components_kept", &scan.kept),
    ];
    properties.extend(
        scan.coverage_limits
            .iter()
            .map(|limit| property("coverage_limit", &limit)),
    );
    let mut counted: Vec<_> = d.coverage.iter().collect();
    counted.sort();
    properties.extend(
        counted
            .into_iter()
            .map(|(status, n)| property(&format!("advisory_{status}"), &n)),
    );
    let mut affected: std::collections::BTreeMap<&str, Vec<Value>> =
        std::collections::BTreeMap::new();
    for c in &d.components {
        let hit = if c.source == "range" {
            json!({ "ref": reference(c), "versions": [{ "version": c.version }] })
        } else {
            json!({ "ref": reference(c) })
        };
        for id in &c.advisories {
            affected.entry(id).or_default().push(hit.clone());
        }
    }
    let components: Vec<Value> = d.components.iter().map(described).collect();
    let direct: Vec<String> = d
        .components
        .iter()
        .filter(|c| c.direct)
        .map(reference)
        .collect();
    let every: Vec<String> = d.components.iter().map(reference).collect();
    let vulnerabilities: Vec<Value> = affected
        .into_iter()
        .map(|(id, affects)| {
            json!({
                "bom-ref": format!("advisory-{id}"),
                "id": id,
                "source": { "name": "OSV", "url": format!("https://osv.dev/vulnerability/{id}") },
                "affects": affects,
            })
        })
        .collect();
    Some(json!({
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": format!("urn:uuid:{}", scan.scan_id),
        "version": 2,
        "metadata": {
            "timestamp": scan.published_at.as_deref().unwrap_or(&scan.finished_at),
            // Read from manifests and lockfiles: nothing was built or installed to make it.
            "lifecycles": [{ "phase": "pre-build" }],
            "tools": { "components": [{ "type": "application", "name": "Nebulavisory control plane", "version": env!("CARGO_PKG_VERSION") }] },
            "component": { "type": "application", "bom-ref": "asset", "name": d.full_name, "version": scan.commit_sha },
            "properties": properties,
        },
        "components": components,
        "dependencies": [{ "ref": "asset", "dependsOn": direct }],
        "compositions": [
            { "aggregate": aggregate(scan, &d.components), "assemblies": ["asset"], "dependencies": ["asset"] },
            { "aggregate": "unknown", "dependencies": every },
        ],
        "vulnerabilities": vulnerabilities,
    }))
}

pub fn routes(assets: Assets) -> Router {
    Router::new()
        .route(
            &format!("{PREFIX}/assets/{{asset_id}}/dependencies"),
            get(dependencies),
        )
        .route(
            &format!("{PREFIX}/assets/{{asset_id}}/dependencies/sbom"),
            get(sbom),
        )
        .route(
            &format!("{PREFIX}/assets/{{asset_id}}/dependencies/consent"),
            axum::routing::post(consent)
                .delete(withdraw)
                .layer(DefaultBodyLimit::max(1024)),
        )
        .with_state(assets)
}

#[cfg(test)]
mod tests {
    use super::{aggregate, cyclonedx, sources_of};
    use nv_authority_pg::dependencies::{Check, Component, Dependencies, InventoryScan};
    use serde_json::Value;

    fn check(status: &'static str, complete: bool) -> Check {
        Check {
            status,
            lookup_id: None,
            complete,
        }
    }

    fn component(ordinal: i32, name: &str, version: &str, dev: bool) -> Component {
        Component {
            ordinal,
            ecosystem: "npm".to_owned(),
            name: name.to_owned(),
            version: version.to_owned(),
            purl: (!dev).then(|| format!("pkg:npm/{name}@{version}")),
            source: "lock".to_owned(),
            direct: !dev,
            dev,
            path: "package-lock.json".to_owned(),
            advisory: check("checked", !dev),
            advisories: if dev {
                Vec::new()
            } else {
                vec!["GHSA-35jh-r3h4-6jhm".to_owned()]
            },
            licence: check("not_asked", false),
            registry: check("not_asked", false),
        }
    }

    fn scan(listed: i64, kept: i64) -> InventoryScan {
        InventoryScan {
            scan_id: "0b8f5e2a-7c1d-4e3f-9a6b-5c4d3e2f1a0b".to_owned(),
            commit_sha: "1111111111111111111111111111111111111111".to_owned(),
            finished_at: "2026-12-21T04:00:00Z".to_owned(),
            coverage_complete: true,
            coverage_limits: Vec::new(),
            inventory: true,
            listed,
            kept,
            published_at: Some("2026-12-21T03:59:58Z".to_owned()),
        }
    }

    /// The BOM the web is handed for an inventory of three, held to the fixture
    /// that `test/standards-documents.test.js` holds to the official schema.
    #[test]
    fn a_bom_is_labelled_with_its_scan_and_names_what_osv_named() -> Result<(), serde_json::Error> {
        let mut dependencies = Dependencies {
            asset_id: "6f1c2d3e-4b5a-4c6d-8e7f-0a1b2c3d4e5f".to_owned(),
            full_name: "octo/alpha".to_owned(),
            consent: None,
            scan: Some(scan(4, 3)),
            components: vec![
                component(0, "lodash", "4.17.20", false),
                component(1, "minimist", "1.2.5", true),
                Component {
                    source: "range".to_owned(),
                    path: "package.json".to_owned(),
                    advisories: vec!["GHSA-rv95-896h-c2vc".to_owned()],
                    ..component(2, "express", "4.17.1", false)
                },
            ],
            coverage: [("checked", 3), ("incomplete", 1)].into_iter().collect(),
            lookups: Vec::new(),
            known: None,
        };
        let expected: Value = serde_json::from_str(include_str!(
            "../../../../test/fixtures/sbom/cyclonedx-1.7.json"
        ))?;
        let actual = cyclonedx(&dependencies).unwrap_or_default();
        assert_eq!(
            actual,
            expected,
            "{}",
            serde_json::to_string_pretty(&actual)?
        );
        if let Some(scan) = dependencies.scan.as_mut() {
            scan.inventory = false;
        }
        assert_eq!(cyclonedx(&dependencies), None, "no inventory, no BOM");
        Ok(())
    }

    /// Nothing that the scan or the inventory says may leave room for more.
    #[test]
    fn a_list_is_called_complete_only_where_no_more_is_known_to_be() {
        let told = |source: &str, coverage_complete: bool, limit: Option<&str>| {
            let scan = InventoryScan {
                coverage_complete,
                coverage_limits: limit.into_iter().map(str::to_owned).collect(),
                ..scan(2, 2)
            };
            let second = Component {
                source: source.to_owned(),
                ..component(1, "express", "4.17.1", false)
            };
            aggregate(&scan, &[component(0, "lodash", "4.17.20", false), second])
        };
        for limit in [None, Some("dependency_licences_not_checked")] {
            assert_eq!(told("lock", true, limit), "complete", "{limit:?}");
        }
        for (source, whole, limit) in [
            ("pin", true, None),
            ("range", true, None),
            ("lock", false, Some("skipped_oversize")),
            ("lock", true, Some("dependency_advisories_not_checked")),
            ("lock", true, Some("dependency_advisories_incomplete")),
        ] {
            assert_eq!(told(source, whole, limit), "unknown", "{source} {limit:?}");
        }
        assert_eq!(aggregate(&scan(3, 2), &[]), "incomplete", "more was listed");
    }

    #[test]
    fn a_consent_names_known_sources_once() {
        assert_eq!(
            sources_of(br#"{"sources":["kev","osv"],"registry":false}"#),
            Ok((vec!["osv".to_owned(), "kev".to_owned()], false))
        );
        assert_eq!(
            sources_of(br#"{"sources":[],"registry":true}"#),
            Ok((Vec::new(), true))
        );
        for refused in [
            &br#"{"sources":["osv","osv"],"registry":false}"#[..],
            br#"{"sources":["npm"],"registry":false}"#,
            br#"{"sources":[],"registry":false}"#,
            br#"{"sources":["osv"]}"#,
            br#"{"sources":"osv","registry":false}"#,
            b"nope",
        ] {
            assert!(sources_of(refused).is_err());
        }
    }
}
