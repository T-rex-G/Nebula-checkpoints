//! What a declared range pins, and the lowest version it accepts, as the engine's `exactVersion` and `rangeFloor` read them.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::{part, pattern};

/// Each ecosystem's form, compiled once: a file states thousands of versions.
type Forms = LazyLock<BTreeMap<&'static str, Regex>>;

fn forms(sources: &[(&'static str, &str)]) -> BTreeMap<&'static str, Regex> {
    sources
        .iter()
        .filter_map(|(ecosystem, source)| Some((*ecosystem, pattern(source)?)))
        .collect()
}

/// What "exact" looks like differs: a bare version is exact in npm, Maven,
/// `NuGet`, Bundler and Composer, but a caret range in Cargo; `PyPI` needs
/// `==`; a Go requirement is always exact.
static EXACT: Forms = LazyLock::new(|| {
    forms(&[
        ("npm", r"^=?v?(\d+\.\d+\.\d+(?:-[\w.]+)?)$"),
        ("pypi", r"^===?\s*([\w.!+-]+)$"),
        ("cargo", r"^=\s*(\d[\w.+-]*)$"),
        ("rubygems", r"^=?\s*(\d[\w.]*)$"),
        ("packagist", r"^=?\s*v?(\d+(?:\.\d+)+(?:-[\w.]+)?)$"),
        ("maven", r"^\[?\s*v?(\d[\w.+-]*?)\s*\]?$"),
        ("nuget", r"^\[?\s*v?(\d[\w.+-]*?)\s*\]?$"),
        ("go", r"^(v?\d[\w.+-]*)$"),
    ])
});

const CARET: &str = r"^(?:\^|~|>=|=)?\s*v?(\d+(?:\.(?:\d+|[xX*]))?(?:\.(?:\d+|[xX*]))?)";
static FLOOR: Forms = LazyLock::new(|| {
    forms(&[
        ("npm", CARET),
        ("cargo", CARET),
        ("packagist", CARET),
        ("poetry", CARET),
        ("pypi", r"^(?:>=|~=|==)\s*(\d+(?:\.\d+)*)"),
        ("rubygems", r"^(?:~>|>=|=)\s*(\d+(?:\.\d+)*)"),
    ])
});

/// The version `spec` pins exactly.
#[must_use]
pub fn exact(spec: &str, ecosystem: &str) -> Option<String> {
    EXACT
        .get(ecosystem)?
        .captures(spec.trim())
        .map(|found| part(&found, 1).to_owned())
}

/// The lowest version a range accepts, or `None` when it has no floor.
#[must_use]
pub fn floor(spec: &str, ecosystem: &str) -> Option<String> {
    let first = spec.trim().split(',').next()?.trim();
    if first.is_empty()
        || first.contains("||")
        || first.starts_with(['<', '*', 'x', 'X'])
        || matches!(first, "latest" | "next")
    {
        return None;
    }
    // Poetry's carets and tildes, which no requirements file has.
    let poetry = ecosystem == "pypi"
        && first.starts_with(['^', '~'])
        && first.as_bytes().get(1) != Some(&b'=');
    let found = FLOOR
        .get(if poetry { "poetry" } else { ecosystem })?
        .captures(first)?;
    let mut parts: Vec<&str> = part(&found, 1)
        .split('.')
        .map(|one| {
            if matches!(one, "x" | "X" | "*") {
                "0"
            } else {
                one
            }
        })
        .collect();
    while parts.len() < 3 {
        parts.push("0");
    }
    Some(parts.join("."))
}
