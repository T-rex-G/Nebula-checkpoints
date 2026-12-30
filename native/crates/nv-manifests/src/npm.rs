//! npm, yarn and pnpm.

use serde_json::Value;

use crate::{Declared, part, pattern};

const NPM: &str = "npm";

pub(crate) fn package_json(text: &str, found: &mut Declared) -> Option<()> {
    let manifest: Value = serde_json::from_str(text).ok()?;
    let source = pattern(r"^(git\+|git:|github:|gitlab:|bitbucket:|https?:)")?;
    let shorthand = pattern(r"^[\w.-]+/[\w.-]+(#.*)?$")?;
    let local = pattern(r"^(file:|link:|workspace:|portal:|npm:)")?;
    let alias = pattern(r"^npm:(@?[^@\s]+)@([^@]+)$")?;
    for section in [
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
    ] {
        let Some(declared) = manifest.get(section).and_then(Value::as_object) else {
            continue;
        };
        for (name, spec) in declared {
            let spec = spec.as_str().unwrap_or_default().trim();
            // Under a name of the project's own, the package that is there.
            let (name, spec) = alias
                .captures(spec)
                .map_or((name.as_str(), spec), |one| (part(&one, 1), part(&one, 2)));
            // Another registry's package, a repository's or a folder's: not one of npm's by this name.
            if source.is_match(spec) || shorthand.is_match(spec) || local.is_match(spec) {
                continue;
            }
            found.asked_for(NPM, name, spec);
        }
    }
    Some(())
}

pub(crate) fn package_lock(text: &str, found: &mut Declared) -> Option<()> {
    let lock: Value = serde_json::from_str(text).ok()?;
    if let Some(packages) = lock.get("packages").and_then(Value::as_object) {
        for (key, entry) in packages {
            let linked = entry
                .get("link")
                .is_some_and(|link| link.as_bool() == Some(true));
            let (Some(version), false) = (entry.get("version").and_then(Value::as_str), linked)
            else {
                continue;
            };
            // A workspace's own package is a local project, not one installed.
            let Some((_, folder)) = key.rsplit_once("node_modules/") else {
                continue;
            };
            let name = entry
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| !name.is_empty());
            found.installed(NPM, name.unwrap_or(folder), version);
        }
        return Some(());
    }
    let elsewhere = pattern(r"^(file|link|git|github|https?):")?;
    // Lockfile 1 nests what each package installed for itself; serde_json bounds how deep.
    let mut nested: Vec<&Value> = lock.get("dependencies").into_iter().collect();
    while let Some(dependencies) = nested.pop() {
        for (name, entry) in dependencies.as_object().into_iter().flatten() {
            let Some(version) = entry.get("version").and_then(Value::as_str) else {
                continue;
            };
            if !elsewhere.is_match(version) {
                found.installed(NPM, name, version);
                nested.extend(entry.get("dependencies"));
            }
        }
    }
    Some(())
}

pub(crate) fn yarn_lock(text: &str, found: &mut Declared) -> Option<()> {
    let header = pattern(r#"^"?((?:@[^@/\s"]+/)?[^@\s",]+)@.*:\s*$"#)?;
    let version = pattern(r#"^\s{2}version:?\s+"?([^"\s]+)"?\s*$"#)?;
    let mut name: Option<&str> = None;
    for line in text.split('\n') {
        if !line.starts_with([' ', '\t', '\r']) {
            name = header.captures(line).map(|one| part(&one, 1));
        } else if let (Some(name), Some(one)) = (name, version.captures(line)) {
            // A workspace's own package.
            if part(&one, 1) != "0.0.0-use.local" {
                found.installed(NPM, name, part(&one, 1));
            }
        }
    }
    Some(())
}

pub(crate) fn pnpm_lock(text: &str, found: &mut Declared) -> Option<()> {
    let entry = pattern(
        r#"^ {2}['"]?/?((?:@[^@/\s'"]+/)?[^@/\s'"(]+)[@/](\d[^:('"\s]*)(?:\([^:]*\))?['"]?:\s*$"#,
    )?;
    let section = pattern(r"^\S")?;
    let mut packages = false;
    for line in text.split('\n') {
        if section.is_match(line) {
            packages = line.trim_end() == "packages:";
        } else if let (true, Some(one)) = (packages, entry.captures(line)) {
            // Before lockfile 6 the peers that it was resolved with follow a "_", which no version has.
            let version = part(&one, 2).split('_').next().unwrap_or_default();
            found.installed(NPM, part(&one, 1), version);
        }
    }
    Some(())
}
