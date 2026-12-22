//! Each format on a small file of its own; the engine's reading of the same
//! files and many more is held by `tests/golden.rs`.

use super::{declared, exact, floor, is_manifest, name_key, version_key};

/// The versions `text` states as a file at `path`, sorted.
fn versions(path: &str, text: &str) -> Vec<String> {
    declared(path, text).map_or_default(|found| found.versions.into_iter().collect())
}

fn names(path: &str, text: &str) -> Vec<String> {
    declared(path, text).map_or_default(|found| found.names.into_iter().collect())
}

#[test]
fn a_file_is_read_by_its_base_name_alone() {
    for path in [
        "package.json",
        "a/b/yarn.lock",
        "requirements.txt",
        "requirements-dev.txt",
        "src/App.csproj",
        "Directory.Packages.props",
        "gems.locked",
    ] {
        assert!(is_manifest(path), "{path}");
    }
    for path in [
        "a.js",
        "package.json.bak",
        "package.json/a.txt",
        "requirementsx.txt",
        "requirements-.txt",
        "Cargo.lock.orig",
        "",
    ] {
        assert!(!is_manifest(path), "{path}");
        assert_eq!(declared(path, "lodash==4.17.20"), None, "{path}");
    }
}

#[test]
fn package_json_states_pins_and_floors_and_leaves_out_other_sources() {
    let text = r#"{ "dependencies": { "lodash": "4.17.20", "Express": "^4.17", "any": "*", "fork": "github:a/b", "local": "file:../x",
      "alias": "npm:real@1.0.0", "short": "a/b" }, "devDependencies": { "@types/node": "~20.1.2" }, "scripts": { "x": "9.9.9" } }"#;
    assert_eq!(
        versions("package.json", text),
        [
            "npm/@types/node@20.1.2",
            "npm/express@4.17.0",
            "npm/lodash@4.17.20"
        ]
    );
    assert_eq!(
        names("package.json", text),
        ["npm/@types/node", "npm/Express", "npm/any", "npm/lodash"],
        "as the file spells them, one with no version included"
    );
}

#[test]
fn a_package_lock_of_either_form_states_what_was_installed() {
    let map = r#"{ "lockfileVersion": 3, "packages": { "": { "name": "app", "version": "1.0.0" }, "packages/own": { "version": "2.0.0" },
      "node_modules/own": { "resolved": "packages/own", "link": true, "version": "2.0.0" },
      "node_modules/lodash": { "version": "4.17.20" }, "node_modules/a/node_modules/@s/b": { "version": "1.2.3" },
      "node_modules/alias": { "name": "real", "version": "3.0.0" }, "node_modules/..": { "version": "1.0.0" },
      "node_modules/na\u00efve": { "version": "1.0.0" }, "node_modules/spaced": { "version": "1.0.0 beta" } } }"#;
    assert_eq!(
        versions("package-lock.json", map),
        ["npm/@s/b@1.2.3", "npm/lodash@4.17.20", "npm/real@3.0.0"],
        "no local package, no path's own segment, and nothing outside the grammar"
    );
    let tree = r#"{ "dependencies": { "a": { "version": "1.0.0", "dependencies": { "b": { "version": "2.0.0" } } }, "c": { "version": "git+ssh://x" }, "d": { "version": "https://x/y.tgz" } } }"#;
    let read = versions("npm-shrinkwrap.json", tree);
    assert!(read.contains(&"npm/a@1.0.0".to_owned()) && read.contains(&"npm/b@2.0.0".to_owned()));
    assert!(!read.iter().any(|one| one.contains("npm/d@")));
}

#[test]
fn yarn_and_pnpm_locks_state_what_was_installed() {
    let yarn = "# yarn lockfile v1\n\n\"@s/a@^1.0.0\", \"@s/a@^1.1.0\":\n  version \"1.1.0\"\n  dependencies:\n    b \"^2.0.0\"\n\nb@^2.0.0:\n  version \"2.0.1\"\n\n\"own@workspace:.\":\n  version: 0.0.0-use.local\n";
    assert_eq!(
        versions("yarn.lock", yarn),
        ["npm/@s/a@1.1.0", "npm/b@2.0.1"]
    );
    let pnpm = "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      a:\n        version: 1.0.0\n\npackages:\n\n  '@s/a@1.0.0':\n    resolution: {integrity: x}\n\n  /b/2.0.0(react@18.0.0):\n    dev: true\n\nsnapshots:\n\n  c@3.0.0:\n    dependencies:\n      d: 1.0.0\n";
    assert_eq!(
        versions("pnpm-lock.yaml", pnpm),
        ["npm/@s/a@1.0.0", "npm/b@2.0.0"]
    );
}

#[test]
fn python_files_state_their_requirements() {
    let requirements = "# one\nPyYAML==5.3  # pinned\nrequests[socks]>=2.20,<3 ; python_version > '3'\n-r other.txt\ngit+https://x/y\nlocal @ file:///x\nbare\n";
    assert_eq!(
        versions("requirements.txt", requirements),
        [
            "pypi/pyyaml@5.3",
            "pypi/pyyaml@5.3.0",
            "pypi/requests@2.20.0"
        ],
        "a pin as written and as a range's floor: one version, two spellings"
    );
    assert_eq!(
        names("requirements.txt", requirements),
        ["pypi/PyYAML", "pypi/bare", "pypi/pyyaml", "pypi/requests"]
    );
    let poetry = "[[package]]\nname = \"flask\"\nversion = \"1.0\"\n\n[package.dependencies]\nname = \"9\"\nversion = \"9\"\n\n[[package]]\nname = \"Zope.Interface\"\nversion = \"5.0\"\n\n[metadata]\nversion = \"7\"\n";
    assert_eq!(
        versions("poetry.lock", poetry),
        ["pypi/flask@1.0", "pypi/zope-interface@5.0"]
    );
    assert_eq!(
        versions(
            "Pipfile.lock",
            r#"{ "default": { "a": { "version": "==1.2" } }, "develop": { "b": { "version": "*" } } }"#
        ),
        ["pypi/a@1.2"]
    );
    assert_eq!(
        versions(
            "Pipfile",
            "[packages]\na = \"==1.2\"\nb = { version = \">=2\" }\n[requires]\nc = \"3\"\n"
        ),
        ["pypi/a@1.2", "pypi/a@1.2.0", "pypi/b@2.0.0"]
    );
    let pyproject = "[project]\nname = \"x\"\ndependencies = [\n  \"requests>=2.20\", # note\n  \"django==3.2.0 ; x\",\n]\n[tool.poetry.dependencies]\npython = \"^3.9\"\nflask = \"^1.0\"\n[tool.other]\nz = \"9\"\n";
    assert_eq!(
        versions("pyproject.toml", pyproject),
        [
            "pypi/django@3.2.0",
            "pypi/flask@1.0.0",
            "pypi/requests@2.20.0"
        ]
    );
}

#[test]
fn go_cargo_and_bundler_files_state_what_they_select() {
    let go = "module x\n\nrequire (\n\ta.com/b v1.6.0\n\ta.com/old v1.0.0 // indirect\n\ta.com/local v1.0.0\n)\nrequire a.com/c v0.9.1+incompatible\nreplace a.com/old => a.com/new v1.2.0\nreplace a.com/local => ../x\n";
    assert_eq!(
        versions("go.mod", go),
        ["go/a.com/b@1.6.0", "go/a.com/c@0.9.1", "go/a.com/new@1.2.0"]
    );
    let toml = "[package]\nversion = \"0.1.0\"\n[dependencies]\nserde = \"1.0\"\nlocal = { path = \"../x\" }\nr = { package = \"real-name\", version = \"=2.1.0\" }\n";
    assert_eq!(
        versions("Cargo.toml", toml),
        ["cargo/real-name@2.1.0", "cargo/serde@1.0.0"]
    );
    let lock = "[[package]]\nname = \"own\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.1\"\nsource = \"registry+x\"\n";
    assert_eq!(versions("Cargo.lock", lock), ["cargo/serde@1.0.1"]);
    assert_eq!(
        versions(
            "Gemfile",
            "gem 'rails', '~> 6.1'\n  gem \"rake\"\n# gem 'x', '1'\n"
        ),
        ["rubygems/rails@6.1.0"]
    );
    let gems = "GEM\n  specs:\n    nokogiri (1.10.0-x86_64-linux)\n      racc (~> 1.4)\n    racc (1.4.16)\n\nDEPENDENCIES\n    fake (9.9)\n";
    assert_eq!(
        versions("Gemfile.lock", gems),
        ["rubygems/nokogiri@1.10.0", "rubygems/racc@1.4.16"]
    );
}

#[test]
fn maven_composer_and_nuget_files_state_what_they_name() {
    let pom = "<project><version>3.1.0</version><properties><v>2.14.1</v></properties><dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>m</artifactId><version>${v}</version></dependency></dependencies></dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>m</artifactId></dependency><dependency><groupId>g</groupId><artifactId>own</artifactId><version>${project.version}</version></dependency><dependency><groupId>g</groupId><artifactId>unknown</artifactId><version>${absent}</version></dependency><!-- <dependency><groupId>no</groupId><artifactId>no</artifactId><version>1</version></dependency> --></dependencies><build><dependency><groupId>p</groupId><artifactId>p</artifactId><version>1</version></dependency></build></project>";
    assert_eq!(
        versions("pom.xml", pom),
        ["maven/g:m@2.14.1", "maven/g:own@3.1.0"]
    );
    assert_eq!(
        versions(
            "build.gradle.kts",
            "  implementation(\"g:a:5.3.0\")\n  kapt(\"g:$x:1\")\n"
        ),
        ["maven/g:a@5.3.0"]
    );
    assert_eq!(
        versions(
            "gradle.lockfile",
            "# c\ng:a:5.3.0=compileClasspath\nempty=\n"
        ),
        ["maven/g:a@5.3.0"]
    );
    assert_eq!(
        versions(
            "composer.json",
            r#"{ "require": { "php": ">=7.4", "g/g": "^6.3" } }"#
        ),
        ["packagist/g/g@6.3.0"]
    );
    assert_eq!(
        versions(
            "composer.lock",
            r#"{ "packages": [{ "name": "g/p", "version": "v1.4.2" }], "packages-dev": [{ "name": "u/t", "version": "dev-main" }] }"#
        ),
        ["packagist/g/p@1.4.2", "packagist/u/t@dev-main"]
    );
    let project = "<PackageReference Include=\"N.Json\" Version=\"12.0.1\" /><PackageReference Include=\"S\"><Version>2.10.0</Version></PackageReference><HintPath>..\\packages\\Old.4.5.11\\lib\\Old.dll</HintPath>";
    assert_eq!(
        versions("App.csproj", project),
        ["nuget/n.json@12.0.1", "nuget/old@4.5.11", "nuget/s@2.10.0"]
    );
    assert_eq!(
        versions(
            "packages.config",
            "<packages><package id=\"jQuery\" version=\"1.8.0\" /></packages>"
        ),
        ["nuget/jquery@1.8.0"]
    );
    assert_eq!(
        versions(
            "packages.lock.json",
            r#"{ "dependencies": { "net6.0": { "S": { "type": "Direct", "resolved": "2.10.0" }, "L": { "type": "Project", "resolved": "1" } } } }"#
        ),
        ["nuget/s@2.10.0"]
    );
}

#[test]
fn a_file_that_is_not_what_its_name_says_states_nothing() {
    for path in [
        "package.json",
        "package-lock.json",
        "Pipfile.lock",
        "composer.lock",
        "packages.lock.json",
        "pom.xml",
        "yarn.lock",
        "Cargo.lock",
    ] {
        for text in [
            "",
            "{",
            "null",
            "[]",
            "\u{0}\u{1}",
            "secret source text\nof a file\n",
        ] {
            let found = declared(path, text).unwrap_or_default();
            assert!(
                found.names.is_empty() && found.versions.is_empty(),
                "{path} {text:?}"
            );
        }
    }
    // As deep as a hostile file nests, it is refused, not followed.
    let deep = format!("{}{}", r#"{"dependencies":{"a":"#.repeat(5_000), "1");
    assert_eq!(versions("package-lock.json", &deep), Vec::<String>::new());
}

#[test]
fn a_hostile_file_costs_no_more_than_its_size() {
    const MIB: usize = 1024 * 1024;
    let filled = |start: &str, unit: &str| -> String {
        let mut text = start.to_owned();
        while text.len() < MIB {
            text.push_str(unit);
        }
        text
    };
    // Each would take minutes, or gigabytes, if a line or an element were read once for every other.
    let nested = filled("<project><properties><a>${b}</a><b>", "${a}${b}")
        + "</b></properties><dependencies><dependency><groupId>${a}</groupId><artifactId>${b}</artifactId></dependency>";
    let began = std::time::Instant::now();
    for (path, text) in [
        (
            "pyproject.toml",
            filled("[project]\ndependencies = [\n", "\"a\",\n"),
        ),
        ("pom.xml", nested),
        ("pom.xml", filled("", "<dependency><groupId>${a}")),
        ("App.csproj", filled("", "<PackageReference Include=\"a\">")),
        ("App.csproj", filled("", "<PackageReference ")),
        ("yarn.lock", filled("", "\"@a/")),
        ("Gemfile.lock", filled("GEM\n    a (", "1-x86")),
        ("package.json", filled("", "[")),
    ] {
        let _ = declared(path, &text);
    }
    assert!(
        began.elapsed() < std::time::Duration::from_secs(30),
        "{:?}",
        began.elapsed()
    );
}

#[test]
fn versions_and_names_have_one_key_whatever_their_spelling() {
    assert_eq!(name_key("pypi", "Zope._-Interface"), "zope-interface");
    assert_eq!(name_key("npm", "Lodash.Get"), "lodash.get");
    assert_eq!(
        version_key("go", "a.com/b", "v1.2.3"),
        version_key("go", "a.com/b", "1.2.3")
    );
    assert_ne!(
        version_key("npm", "a", "v1.2.3"),
        version_key("npm", "a", "1.2.3")
    );
    for (ecosystem, spec, lowest) in [
        ("cargo", "1.2", Some("1.2.0")),
        ("packagist", "~1.2", Some("1.2.0")),
        ("rubygems", "~> 6.1.0", Some("6.1.0")),
        ("pypi", "^1.0", Some("1.0.0")),
        ("npm", "1.x || 2.x", None),
        ("npm", "<2", None),
        ("maven", "[1.0,2.0)", None),
    ] {
        assert_eq!(
            floor(spec, ecosystem).as_deref(),
            lowest,
            "{ecosystem} {spec}"
        );
    }
    assert_eq!(
        exact("1.2", "cargo"),
        None,
        "a bare Cargo version is a range"
    );
    assert_eq!(exact("[1.0]", "nuget").as_deref(), Some("1.0"));
}
