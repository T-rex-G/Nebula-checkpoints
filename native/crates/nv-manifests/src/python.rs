//! `PyPI`: requirements files, pyproject.toml, Pipfile and their lockfiles.

use serde_json::Value;

use crate::{Declared, inline_version, locked, part, pattern, toml_pairs};

const PYPI: &str = "pypi";
/// A requirement (PEP 508): its name, any extras, then what it asks for before a marker.
const REQUIREMENT: &str = r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*([^;]*)";

/// `requirements.txt`, or `requirements` and a word after `-`, `_` or `.`.
pub(crate) fn is_requirements(base: &str) -> bool {
    let base = base.to_ascii_lowercase();
    base.strip_prefix("requirements")
        .and_then(|rest| rest.strip_suffix(".txt"))
        .is_some_and(|word| {
            word.is_empty() || (word.len() > 1 && word.starts_with(['-', '_', '.']))
        })
}

pub(crate) fn requirements(text: &str, found: &mut Declared) -> Option<()> {
    let requirement = pattern(REQUIREMENT)?;
    for raw in text.split('\n') {
        let line = raw.split('#').next().unwrap_or_default().trim();
        // An option, a repository, an address or a folder.
        if line.starts_with(['-', '.', '/'])
            || ["git+", "http:", "https:"]
                .iter()
                .any(|start| line.starts_with(start))
            || line.contains("@ ")
        {
            continue;
        }
        if let Some(one) = requirement.captures(line) {
            found.asked_for(PYPI, part(&one, 1), part(&one, 3));
        }
    }
    Some(())
}

pub(crate) fn poetry_lock(text: &str, found: &mut Declared) -> Option<()> {
    for package in locked(text)? {
        found.installed(PYPI, package.name, package.version);
    }
    Some(())
}

pub(crate) fn pipfile_lock(text: &str, found: &mut Declared) -> Option<()> {
    let lock: Value = serde_json::from_str(text).ok()?;
    let pinned = pattern(r"^==\s*([^\s,;]+)$")?;
    for section in ["default", "develop"] {
        for (name, entry) in lock
            .get(section)
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            let version = entry
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if let Some(one) = pinned.captures(version) {
                found.installed(PYPI, name, part(&one, 1));
            }
        }
    }
    Some(())
}

pub(crate) fn pipfile(text: &str, found: &mut Declared) -> Option<()> {
    for pair in toml_pairs(text)? {
        if matches!(pair.table.as_str(), "packages" | "dev-packages")
            && let Some(spec) = inline_version(&pair.value)
        {
            found.asked_for(PYPI, &pair.key, &spec);
        }
    }
    Some(())
}

pub(crate) fn pyproject(text: &str, found: &mut Declared) -> Option<()> {
    let requirement = pattern(REQUIREMENT)?;
    let item = pattern(r#"['"]([^'"]+)['"]"#)?;
    let poetry =
        pattern(r"^tool\.poetry\.(dependencies|dev-dependencies|group\.[\w-]+\.dependencies)$")?;
    for pair in toml_pairs(text)? {
        // PEP 621, its extras, and PEP 735's groups: lists of requirements.
        if (pair.table == "project" && pair.key == "dependencies")
            || pair.table == "project.optional-dependencies"
            || pair.table.starts_with("dependency-groups")
        {
            for listed in item.captures_iter(&pair.value) {
                if let Some(one) = requirement.captures(part(&listed, 1)) {
                    found.asked_for(PYPI, part(&one, 1), part(&one, 3));
                }
            }
        } else if poetry.is_match(&pair.table)
            && !pair.key.eq_ignore_ascii_case("python")
            && let Some(spec) = inline_version(&pair.value)
        {
            found.asked_for(PYPI, &pair.key, &spec);
        }
    }
    Some(())
}
