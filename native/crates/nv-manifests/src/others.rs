//! Go, Maven and Gradle, Composer, Bundler, Cargo and `NuGet`.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::{Declared, inline_version, locked, part, pattern, toml_pairs};

/// The longest value of a POM that is followed, and the most of an `MSBuild`
/// element read for its version: what a hostile file can make this cost.
const LONGEST_VALUE: usize = 512;
const LONGEST_ELEMENT: usize = 4096;

/// go.mod: every module the build selects. A replacement by another module's
/// version is followed; one by a local path is not a published version.
pub(crate) fn go_mod(text: &str, found: &mut Declared) -> Option<()> {
    let opener = pattern(r"^(require|replace)\s*\(\s*$")?;
    let require = pattern(r"^\s*([^\s()]+)\s+(v[^\s]+)")?;
    let replace = pattern(r"^\s*([^\s=]+)(?:\s+v\S+)?\s*=>\s*(\S+)(?:\s+(v\S+))?")?;
    let mut entries: Vec<(&str, &str)> = Vec::new();
    let mut replaced: BTreeMap<&str, Option<(&str, &str)>> = BTreeMap::new();
    let mut block = "";
    for raw in text.split('\n') {
        let line = raw.split("//").next().unwrap_or_default();
        let trimmed = raw.trim();
        let (kind, rest) = if block.is_empty() {
            if let Some(one) = opener.captures(trimmed) {
                block = part(&one, 1);
                continue;
            }
            let line = line.trim();
            line.split_once([' ', '\t']).unwrap_or((line, ""))
        } else if trimmed.starts_with(')') {
            block = "";
            continue;
        } else {
            (block, line)
        };
        if kind == "require"
            && let Some(one) = require.captures(rest)
        {
            entries.push((part(&one, 1), part(&one, 2)));
        }
        if kind == "replace"
            && let Some(one) = replace.captures(rest)
        {
            let to =
                Some((part(&one, 2), part(&one, 3))).filter(|(_, version)| !version.is_empty());
            replaced.insert(part(&one, 1), to);
        }
    }
    for (name, version) in entries {
        if let Some((name, version)) = replaced.get(name).copied().unwrap_or(Some((name, version)))
        {
            let version = version.strip_suffix("+incompatible").unwrap_or(version);
            found.installed("go", name, version);
        }
    }
    Some(())
}

/// The text of the first `<name>` in `block` that holds nothing but text.
fn tag<'t>(block: &'t str, name: &str) -> Option<&'t str> {
    let end = format!("/{name}>");
    block.split(&format!("<{name}>")).skip(1).find_map(|rest| {
        let (value, after) = rest.split_once('<')?;
        after.starts_with(&end).then(|| value.trim())
    })
}

/// What stands before each `open`, and between it and the next `close`, and the rest after the last.
fn cut<'t>(text: &'t str, open: &str, close: &str) -> (Vec<(&'t str, &'t str)>, &'t str) {
    let (mut pieces, mut rest) = (Vec::new(), text);
    while let Some((before, after)) = rest.split_once(open)
        && let Some((block, after)) = after.split_once(close)
    {
        pieces.push((before, block));
        rest = after;
    }
    (pieces, rest)
}

/// `text` without each `open`, its `close` and what stands between them.
fn without(text: &str, open: &str, close: &str) -> String {
    let (pieces, rest) = cut(text, open, close);
    let mut kept: Vec<&str> = pieces.into_iter().map(|(before, _)| before).collect();
    kept.push(rest);
    kept.join(" ")
}

/// What stands between each `open` and its `close`.
fn blocks<'t>(text: &'t str, open: &str, close: &str) -> Vec<&'t str> {
    let (pieces, _) = cut(text, open, close);
    pieces.into_iter().map(|(_, block)| block).collect()
}

/// pom.xml: the dependencies a project declares, their versions resolved from
/// its own properties and dependency management. Build plugins are tooling.
pub(crate) fn pom(text: &str, found: &mut Declared) -> Option<()> {
    let text = without(text, "<!--", "-->");
    let property = pattern(r"<([\w.-]+)>\s*([^<]*?)\s*</([\w.-]+)>")?;
    let reference = pattern(r"\$\{([^}]+)\}")?;
    let mut properties: BTreeMap<String, String> = BTreeMap::new();
    if let Some(block) = blocks(&text, "<properties>", "</properties>").first() {
        for one in property.captures_iter(block) {
            if part(&one, 1) == part(&one, 3) && part(&one, 2).len() <= LONGEST_VALUE {
                properties.insert(part(&one, 1).to_owned(), part(&one, 2).to_owned());
            }
        }
    }
    let own = [
        "parent",
        "dependencies",
        "dependencyManagement",
        "build",
        "profiles",
        "properties",
        "modules",
        "reporting",
    ]
    .iter()
    .fold(text.clone(), |text, name| {
        without(&text, &format!("<{name}>"), &format!("</{name}>"))
    });
    if let Some(version) = tag(&own, "version") {
        properties.insert("project.version".to_owned(), version.to_owned());
    }
    let resolve = |value: Option<&str>| -> Option<String> {
        let mut resolved = value?.to_owned();
        for _ in 0..4 {
            // Properties made of properties grow with each pass: past any name or version, they are neither.
            if resolved.len() > LONGEST_VALUE || !reference.is_match(&resolved) {
                break;
            }
            resolved = reference
                .replace_all(&resolved, |one: &regex::Captures<'_>| {
                    properties
                        .get(part(one, 1))
                        .map_or_else(|| part(one, 0).to_owned(), Clone::clone)
                })
                .into_owned();
        }
        (!resolved.is_empty() && !resolved.contains("${")).then_some(resolved)
    };
    let mut managed: BTreeMap<String, String> = BTreeMap::new();
    for management in blocks(&text, "<dependencyManagement>", "</dependencyManagement>") {
        for block in blocks(management, "<dependency>", "</dependency>") {
            if let (Some(group), Some(artifact), Some(version)) = (
                tag(block, "groupId"),
                tag(block, "artifactId"),
                resolve(tag(block, "version")),
            ) {
                managed.insert(format!("{group}:{artifact}"), version);
            }
        }
    }
    let text = without(&text, "<dependencyManagement>", "</dependencyManagement>");
    let text = without(&text, "<build>", "</build>");
    for block in blocks(&text, "<dependency>", "</dependency>") {
        if let (Some(group), Some(artifact)) = (
            resolve(tag(block, "groupId")),
            resolve(tag(block, "artifactId")),
        ) {
            let name = format!("{group}:{artifact}");
            let version = resolve(tag(block, "version")).or_else(|| managed.get(&name).cloned());
            found.asked_for("maven", &name, &version.unwrap_or_default());
        }
    }
    Some(())
}

/// build.gradle: string coordinates with a literal version.
pub(crate) fn gradle(text: &str, found: &mut Declared) -> Option<()> {
    let coordinates = pattern(
        r#"^\s*[A-Za-z]+\s*\(?\s*(?:platform\s*\(\s*)?['"]([\w.-]+):([\w.-]+):([^'"$@\s]+)['"]"#,
    )?;
    for line in text.split('\n') {
        if let Some(one) = coordinates.captures(line) {
            let name = format!("{}:{}", part(&one, 1), part(&one, 2));
            found.asked_for("maven", &name, part(&one, 3));
        }
    }
    Some(())
}

pub(crate) fn gradle_lock(text: &str, found: &mut Declared) -> Option<()> {
    let locked = pattern(r"^([\w.-]+):([\w.-]+):([^=\s]+)=")?;
    for line in text.split('\n') {
        if let Some(one) = locked.captures(line.trim()) {
            let name = format!("{}:{}", part(&one, 1), part(&one, 2));
            found.installed("maven", &name, part(&one, 3));
        }
    }
    Some(())
}

pub(crate) fn composer_json(text: &str, found: &mut Declared) -> Option<()> {
    let manifest: Value = serde_json::from_str(text).ok()?;
    for section in ["require", "require-dev"] {
        for (name, spec) in manifest
            .get(section)
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            // php, its extensions and Composer's own APIs name no vendor.
            if name.contains('/') {
                found.asked_for("packagist", name, spec.as_str().unwrap_or_default());
            }
        }
    }
    Some(())
}

pub(crate) fn composer_lock(text: &str, found: &mut Declared) -> Option<()> {
    let lock: Value = serde_json::from_str(text).ok()?;
    for section in ["packages", "packages-dev"] {
        for item in lock
            .get(section)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let (Some(name), Some(version)) = (
                item.get("name").and_then(Value::as_str),
                item.get("version").and_then(Value::as_str),
            ) {
                let bare = version
                    .strip_prefix('v')
                    .filter(|rest| rest.starts_with(|c: char| c.is_ascii_digit()));
                found.installed("packagist", name, bare.unwrap_or(version));
            }
        }
    }
    Some(())
}

pub(crate) fn gemfile(text: &str, found: &mut Declared) -> Option<()> {
    let gem = pattern(r#"^\s*gem\s+['"]([\w.-]+)['"]\s*(?:,\s*['"]([^'"]+)['"])?"#)?;
    for raw in text.split('\n') {
        let line = raw.split('#').next().unwrap_or_default();
        if let Some(one) = gem.captures(line) {
            found.asked_for("rubygems", part(&one, 1), part(&one, 2));
        }
    }
    Some(())
}

/// Gemfile.lock: gems under `GEM`. A platform suffix is not part of the version.
pub(crate) fn gemfile_lock(text: &str, found: &mut Declared) -> Option<()> {
    let spec = pattern(r"^ {4}([\w.-]+) \(([^)]+)\)\s*$")?;
    let platform = pattern(
        r"-(x86|x64|i[3-6]86|arm|aarch64|universal|java|jruby|mingw|mswin|darwin|linux|musl|freebsd|solaris)[\w.-]*$",
    )?;
    let mut gems = false;
    for line in text.split('\n') {
        if line.starts_with([' ', '\t', '\r']) || line.is_empty() {
            if let (true, Some(one)) = (gems, spec.captures(line)) {
                found.installed(
                    "rubygems",
                    part(&one, 1),
                    &platform.replace(part(&one, 2), ""),
                );
            }
        } else {
            gems = line.trim() == "GEM";
        }
    }
    Some(())
}

pub(crate) fn cargo_toml(text: &str, found: &mut Declared) -> Option<()> {
    let table = pattern(r"(^|\.)(dependencies|dev-dependencies|build-dependencies)$")?;
    let renamed = pattern(r#"(?:^|[^\w])package\s*=\s*['"]([\w-]+)['"]"#)?;
    for pair in toml_pairs(text)? {
        if table.is_match(&pair.table)
            && let Some(spec) = inline_version(&pair.value)
        {
            let name = renamed
                .captures(&pair.value)
                .map_or(pair.key, |one| part(&one, 1).to_owned());
            found.asked_for("cargo", &name, &spec);
        }
    }
    Some(())
}

/// Cargo.lock: every crate with a source; the project's own have none.
pub(crate) fn cargo_lock(text: &str, found: &mut Declared) -> Option<()> {
    for package in locked(text)?.iter().filter(|package| package.source) {
        found.installed("cargo", package.name, package.version);
    }
    Some(())
}

/// A project's package references, and, of one from before them, the packages folder it points into.
pub(crate) fn msbuild(text: &str, found: &mut Declared) -> Option<()> {
    let text = without(text, "<!--", "-->");
    let reference = pattern(r"<Package(?:Reference|Version)\s+([^>]*)>")?;
    let name = pattern(r#"(?:^|[^\w])(?:Include|Update)\s*=\s*"([^"]+)""#)?;
    let version = pattern(r#"(?:^|[^\w])Version\s*=\s*"([^"]+)""#)?;
    let folder = pattern(r"[pP]ackages[\\/]([^\\/<]+?)\.(\d+(?:\.\d+){1,3}(?:-[\w.]+)?)[\\/]")?;
    for one in reference.captures_iter(&text) {
        let attributes = part(&one, 1);
        let Some(named) = name.captures(attributes) else {
            continue;
        };
        let after = one
            .get(0)
            .and_then(|whole| text.get(whole.end()..))
            .filter(|_| !attributes.ends_with('/'));
        let stated = version
            .captures(attributes)
            .map(|found| part(&found, 1))
            .or_else(|| {
                let after = after?.get(..after?.floor_char_boundary(LONGEST_ELEMENT))?;
                tag(after.split("</Package").next()?, "Version")
            });
        found.asked_for("nuget", part(&named, 1), stated.unwrap_or_default());
    }
    for hint in blocks(&text, "<HintPath>", "</HintPath>") {
        if let Some(one) = folder.captures(hint) {
            found.installed("nuget", part(&one, 1), part(&one, 2));
        }
    }
    Some(())
}

pub(crate) fn packages_config(text: &str, found: &mut Declared) -> Option<()> {
    let package = pattern(r"<package\s+([^>]*)>")?;
    let id = pattern(r#"(?:^|[^\w])id\s*=\s*"([^"]+)""#)?;
    let version = pattern(r#"(?:^|[^\w])version\s*=\s*"([^"]+)""#)?;
    for one in package.captures_iter(text) {
        let attributes = part(&one, 1);
        if let (Some(name), Some(version)) = (id.captures(attributes), version.captures(attributes))
        {
            found.asked_for("nuget", part(&name, 1), part(&version, 1));
        }
    }
    Some(())
}

pub(crate) fn nuget_lock(text: &str, found: &mut Declared) -> Option<()> {
    let lock: Value = serde_json::from_str(text).ok()?;
    for framework in lock.get("dependencies")?.as_object()?.values() {
        for (name, item) in framework.as_object().into_iter().flatten() {
            let project = item.get("type").and_then(Value::as_str) == Some("Project");
            if let (Some(version), false) = (item.get("resolved").and_then(Value::as_str), project)
            {
                found.installed("nuget", name, version);
            }
        }
    }
    Some(())
}
