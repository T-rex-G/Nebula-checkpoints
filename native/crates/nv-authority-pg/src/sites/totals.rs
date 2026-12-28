//! What a workspace's sites come to together (NX-9): added up from what is told
//! of each in the same answer, so that no page has to and the two cannot differ.
//! Nothing of a site is ever added to what is read of a repository.

use serde::Serialize;

use super::SiteView;
use crate::site_findings::Severity;

/// How many findings of a severity the checks show that are current.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Shown {
    pub severity: Severity,
    pub count: i64,
}

/// The sites that are not removed, each once as `proven`, `pending` or `ended`,
/// and the checks that a policy allows of those that are proven now, each once
/// as current, old or never made.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Totals {
    pub sites: i64,
    pub proven: i64,
    pub pending: i64,
    /// Proven once, with the proof past its days.
    pub ended: i64,
    pub checks_allowed: i64,
    pub checks_current: i64,
    /// Those with an answer that is not of now, of which nothing is counted.
    pub checks_old: i64,
    /// Those that never had an answer, which is no clean one.
    pub checks_never: i64,
    /// Of the checks that are current, high first; a severity without any is not here.
    pub findings: Vec<Shown>,
}

fn count(of: &mut i64) {
    *of = of.saturating_add(1);
}

impl Totals {
    #[must_use]
    pub fn of(sites: &[SiteView]) -> Self {
        let mut told = Self::default();
        let mut shown = [Severity::High, Severity::Medium, Severity::Low]
            .map(|severity| Shown { severity, count: 0 });
        for site in sites {
            count(&mut told.sites);
            match site.state.as_str() {
                "verified" => count(&mut told.proven),
                "expired" => count(&mut told.ended),
                _ => count(&mut told.pending),
            }
            let policy = site.policy.as_ref().filter(|policy| !policy.expired);
            let proven = policy.filter(|_| site.state == "verified");
            for class in proven.iter().flat_map(|policy| &policy.classes) {
                count(&mut told.checks_allowed);
                let current = |check: &super::CheckView| check.class == *class && check.current;
                if !site.checks.iter().any(current) {
                    let seen = site.observations.iter().any(|one| one.class == *class);
                    count(if seen {
                        &mut told.checks_old
                    } else {
                        &mut told.checks_never
                    });
                    continue;
                }
                count(&mut told.checks_current);
                for finding in site.findings.iter().filter(|one| one.class == class) {
                    if let Some(of) = shown.iter_mut().find(|of| of.severity == finding.severity) {
                        count(&mut of.count);
                    }
                }
            }
        }
        told.findings = shown.into_iter().filter(|of| of.count > 0).collect();
        told
    }
}
