//! The package names and versions a repository's manifests and lockfiles state
//! (ADR-114 §3): what a dependency lookup may name.
//!
//! The worker that reads a repository is not trusted to say what it depends
//! on, so the plane reads the same files itself, as it releases them, and a
//! question about any other package is not asked. Each format is read as the
//! Uranus engine reads it (`domain/dependencies.ts`, `domain/ecosystems.ts`),
//! or more loosely, never by running anything: `test/native-manifests.test.js`
//! and `tests/golden.rs` hold every version the engine would ask about to be
//! one this crate finds. What is not recognised is left out, so a question
//! about it is not asked and reads as not checked.

pub mod advisory;
mod npm;
mod others;
mod python;
mod versions;

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

pub use versions::{exact, floor};

/// The most names, and the most versions, kept of one file.
pub const MOST: usize = 20_000;
/// The longest name and version a lookup may carry, as the plane's grammar has it.
const LONGEST_NAME: usize = 256;
const LONGEST_VERSION: usize = 128;

/// What one file states.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Declared {
    /// `ecosystem/name`, as the file spells the name, and for `PyPI` its canonical spelling as well.
    pub names: BTreeSet<String>,
    /// [`version_key`] of each version installed, pinned, or the lowest a range accepts.
    pub versions: BTreeSet<String>,
}

impl Declared {
    /// A package named, whatever its version.
    fn name(&mut self, ecosystem: &str, name: &str) {
        if self.names.len() < MOST && plain(name, LONGEST_NAME) {
            self.names.insert(format!("{ecosystem}/{name}"));
            // PyPI and deps.dev are asked by the canonical name (PEP 503).
            if ecosystem == "pypi" {
                self.names
                    .insert(format!("{ecosystem}/{}", name_key(ecosystem, name)));
            }
        }
    }

    /// A package at a version the file states.
    fn installed(&mut self, ecosystem: &str, name: &str, version: &str) {
        self.name(ecosystem, name);
        if self.versions.len() < MOST
            && plain(name, LONGEST_NAME)
            && plain(version, LONGEST_VERSION)
        {
            self.versions.insert(version_key(ecosystem, name, version));
        }
    }

    /// A package asked for by a range: at the version it pins and at the
    /// lowest it accepts, the engine reading a pin beside a comment as a range.
    fn asked_for(&mut self, ecosystem: &str, name: &str, spec: &str) {
        self.name(ecosystem, name);
        for version in [exact(spec, ecosystem), floor(spec, ecosystem)]
            .iter()
            .flatten()
        {
            self.installed(ecosystem, name, version);
        }
    }
}

/// Printable ASCII without spaces, and not a path's own segment.
fn plain(text: &str, longest: usize) -> bool {
    (1..=longest).contains(&text.len())
        && text.bytes().all(|b| (b'!'..=b'~').contains(&b))
        && !matches!(text, "." | "..")
}

/// A name as every spelling of it reads: PEP 503 for `PyPI`, no letter case elsewhere.
#[must_use]
pub fn name_key(ecosystem: &str, name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if ecosystem != "pypi" {
        return lower;
    }
    let mut key = String::with_capacity(lower.len());
    for c in lower.chars() {
        let separator = matches!(c, '-' | '_' | '.');
        if !(separator && key.ends_with('-')) {
            key.push(if separator { '-' } else { c });
        }
    }
    key
}

/// `ecosystem/name@version` for any spelling of the name; a Go version with or without its `v`.
#[must_use]
pub fn version_key(ecosystem: &str, name: &str, version: &str) -> String {
    let version = if ecosystem == "go" {
        version.strip_prefix('v').unwrap_or(version)
    } else {
        version
    };
    format!("{ecosystem}/{}@{version}", name_key(ecosystem, name))
}

/// What the file at `path` states, by its base name; `None` for a file that is no manifest or lockfile.
#[must_use]
pub fn declared(path: &str, text: &str) -> Option<Declared> {
    let read = reader(path)?;
    let mut found = Declared::default();
    // A file that cannot be read as what its name says states nothing.
    let _ = read(text, &mut found);
    Some(found)
}

/// What the file at `path` is read as, by its base name: that name, or one for
/// all of a kind that a project names as it likes ("app.csproj" and
/// "lib.fsproj", "requirements-dev.txt"). One text states the same under every
/// name of a format. `None` for a file that is no manifest or lockfile.
#[must_use]
pub fn format(path: &str) -> Option<&str> {
    reader(path)?;
    let base = path.rsplit('/').next().unwrap_or(path);
    Some(if is_project(base) {
        "*proj"
    } else if python::is_requirements(base) {
        "requirements"
    } else {
        base
    })
}

/// Whether a file is one of `MSBuild`'s, by the end of its name.
fn is_project(base: &str) -> bool {
    [".csproj", ".fsproj", ".vbproj"]
        .iter()
        .any(|end| base.ends_with(end))
}

type Reader = fn(&str, &mut Declared) -> Option<()>;

fn reader(path: &str) -> Option<Reader> {
    let base = path.rsplit('/').next().unwrap_or(path);
    Some(match base {
        "package.json" => npm::package_json,
        "package-lock.json" | "npm-shrinkwrap.json" => npm::package_lock,
        "yarn.lock" => npm::yarn_lock,
        "pnpm-lock.yaml" => npm::pnpm_lock,
        "poetry.lock" => python::poetry_lock,
        "Pipfile.lock" => python::pipfile_lock,
        "Pipfile" => python::pipfile,
        "pyproject.toml" => python::pyproject,
        "go.mod" => others::go_mod,
        "pom.xml" => others::pom,
        "build.gradle" | "build.gradle.kts" => others::gradle,
        "gradle.lockfile" => others::gradle_lock,
        "composer.json" => others::composer_json,
        "composer.lock" => others::composer_lock,
        "Gemfile" | "gems.rb" => others::gemfile,
        "Gemfile.lock" | "gems.locked" => others::gemfile_lock,
        "Cargo.toml" => others::cargo_toml,
        "Cargo.lock" => others::cargo_lock,
        "packages.config" => others::packages_config,
        "packages.lock.json" => others::nuget_lock,
        "Directory.Packages.props" => others::msbuild,
        _ if is_project(base) => others::msbuild,
        _ if python::is_requirements(base) => python::requirements,
        _ => return None,
    })
}

/// JavaScript's white space.
const SPACE: &str = r" \t\r\n\x0B\x0C\u{A0}\u{1680}\u{2000}-\u{200A}\u{2028}\u{2029}\u{202F}\u{205F}\u{3000}\u{FEFF}";

/// A pattern as the engine writes it, its classes spelled out: this workspace
/// builds `regex` without Unicode's tables.
fn pattern(source: &str) -> Option<Regex> {
    Regex::new(
        &source
            .replace(r"\s", &format!("[{SPACE}]"))
            .replace(r"\S", &format!("[^{SPACE}]"))
            .replace(r"\w", "[0-9A-Za-z_]")
            .replace(r"\d", "[0-9]"),
    )
    .ok()
}

/// A capture's text, empty when it took no part.
fn part<'t>(found: &regex::Captures<'t>, at: usize) -> &'t str {
    found.get(at).map_or("", |one| one.as_str())
}

/// One `[[package]]` of a TOML lockfile, poetry's or Cargo's.
#[derive(Default)]
struct Locked<'t> {
    name: &'t str,
    version: &'t str,
    source: bool,
}

fn locked(text: &str) -> Option<Vec<Locked<'_>>> {
    let pair = pattern(r#"^(name|version|source)\s*=\s*"([^"]*)""#)?;
    let array = pattern(r"^dependencies\s*=\s*\[")?;
    let ended = pattern(r"\]\s*$")?;
    let mut packages: Vec<Locked<'_>> = Vec::new();
    // Whether the lines read are the last package's own: not another table's, nor an array's.
    let (mut own, mut listing) = (false, false);
    for line in text.split('\n') {
        if listing {
            listing = !ended.is_match(line);
        } else if line.trim_end() == "[[package]]" {
            packages.push(Locked::default());
            own = true;
        } else if line.starts_with('[') {
            own = false;
        } else if own && array.is_match(line) {
            listing = !ended.is_match(line);
        } else if let (true, Some(one), Some(package)) =
            (own, pair.captures(line), packages.last_mut())
        {
            match part(&one, 1) {
                "name" => package.name = part(&one, 2),
                "version" => package.version = part(&one, 2),
                _ => package.source = true,
            }
        }
    }
    Some(packages)
}

/// One `key = value` of a TOML file, with the table it sits in: an array may run over several lines.
struct Pair {
    table: String,
    key: String,
    value: String,
}

fn toml_pairs(text: &str) -> Option<Vec<Pair>> {
    let comment = pattern(r"(^|\s)#.*$")?;
    let header = pattern(r"^\[\[?([^\]]+)\]\]?$")?;
    let dots = pattern(r"\s*\.\s*")?;
    let pair = pattern(r#"^("[^"]+"|'[^']+'|[\w.-]+)\s*=\s*(.*)$"#)?;
    let ended = pattern(r"\]\s*,?\s*$")?;
    let mut out = Vec::new();
    let mut table = String::new();
    let mut lines = text.split('\n');
    while let Some(raw) = lines.next() {
        let line = comment.replace(raw, "");
        let line = line.trim();
        if let Some(found) = header.captures(line) {
            table = dots.replace_all(part(&found, 1).trim(), ".").into_owned();
            continue;
        }
        let Some(found) = pair.captures(line) else {
            continue;
        };
        let mut value = part(&found, 2).to_owned();
        // Only the line just added is looked at: an array that never ends is read once, not once per line.
        let mut open = value.starts_with('[') && !ended.is_match(&value);
        while open {
            let Some(next) = lines.next() else { break };
            let next = comment.replace(next, "");
            open = !ended.is_match(&next);
            value.push(' ');
            value.push_str(next.trim());
        }
        out.push(Pair {
            table: table.clone(),
            key: unquote(part(&found, 1)).to_owned(),
            value: value.trim().to_owned(),
        });
    }
    Some(out)
}

fn unquote(text: &str) -> &str {
    let text = text.trim();
    let text = text.strip_prefix(['\'', '"']).unwrap_or(text);
    text.strip_suffix(['\'', '"']).unwrap_or(text)
}

/// The version a TOML value states: a string, or an inline table's `version`.
fn inline_version(value: &str) -> Option<String> {
    static VERSION: LazyLock<Option<Regex>> =
        LazyLock::new(|| pattern(r#"(?:^|[^\w])version\s*=\s*['"]([^'"]+)['"]"#));
    if value.starts_with(['\'', '"']) {
        return Some(unquote(value).to_owned());
    }
    VERSION
        .as_ref()?
        .captures(value)
        .map(|found| part(&found, 1).to_owned())
}

#[cfg(test)]
mod tests;
