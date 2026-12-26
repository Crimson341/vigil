//! Lockfile resolution.
//!
//! Software Composition Analysis needs the *resolved installed version* of each
//! dependency, not the `package.json` range (`^1.2.3`), so version-range matching
//! against an advisory can be exact. This module parses the four common npm
//! lockfile formats into a deduped `Vec<ResolvedDep>`.
//!
//! Parsing functions are pure (they take `&str`) so they are unit-testable
//! offline; [`resolve_lockfile`] is the IO entry point that picks the
//! highest-priority lockfile present in a directory.
//!
//! Priority: `pnpm-lock.yaml` > `package-lock.json` > `yarn.lock` > `bun.lock`.
//! `bun.lockb` (the legacy binary format) is intentionally unsupported: it cannot
//! be parsed without bun itself, and modern bun emits the text `bun.lock`.

use std::collections::HashSet;
use std::path::Path;

use serde::Deserialize;

/// A single resolved dependency from a lockfile: an exact `name@version` plus
/// whether it is dev-only (used to support `--prod-only`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResolvedDep {
    /// The npm package name (scope preserved, e.g. `@scope/pkg`).
    pub name: String,
    /// The exact resolved version (e.g. `1.2.3`, `1.2.3-beta.1`).
    pub version: String,
    /// Whether the package is resolved only through the dev dependency tree.
    /// Best-effort: not every lockfile format records this, in which case it is
    /// `false` (treated as production, the conservative choice for a security scan).
    pub dev: bool,
}

/// Which lockfile format a directory's resolution came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockfileKind {
    /// `pnpm-lock.yaml`
    Pnpm,
    /// `package-lock.json`
    Npm,
    /// `yarn.lock`
    Yarn,
    /// `bun.lock`
    Bun,
}

impl LockfileKind {
    /// The on-disk filename for this lockfile kind.
    #[must_use]
    pub const fn filename(self) -> &'static str {
        match self {
            Self::Pnpm => "pnpm-lock.yaml",
            Self::Npm => "package-lock.json",
            Self::Yarn => "yarn.lock",
            Self::Bun => "bun.lock",
        }
    }

    /// Human-readable label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        self.filename()
    }
}

/// The outcome of resolving a directory's lockfile.
#[derive(Debug, Clone)]
pub struct LockfileResolution {
    /// The lockfile that was parsed.
    pub kind: LockfileKind,
    /// The deduped resolved dependencies.
    pub deps: Vec<ResolvedDep>,
    /// The raw lockfile text, for building the dependency graph.
    pub content: String,
}

/// Resolve the highest-priority lockfile present in `dir`.
///
/// Returns `Ok(None)` when no supported lockfile is found, or none of those
/// present lists any registry package.
///
/// # Errors
///
/// Returns a message when a lockfile exists but cannot be read or parsed. That is
/// deliberately not a silent fallback to a less exact source: a corrupt lockfile
/// must not turn into a clean-looking scan.
pub fn resolve_lockfile(dir: &Path) -> Result<Option<LockfileResolution>, String> {
    for kind in [
        LockfileKind::Pnpm,
        LockfileKind::Npm,
        LockfileKind::Yarn,
        LockfileKind::Bun,
    ] {
        let path = dir.join(kind.filename());
        let content = match std::fs::read_to_string(&path) {
            Ok(content) => content,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(format!("could not read {}: {err}", kind.filename())),
        };
        let deps = match kind {
            LockfileKind::Pnpm => parse_pnpm_lock(&content),
            LockfileKind::Npm => parse_npm_lock(&content),
            LockfileKind::Yarn => parse_yarn_lock(&content),
            LockfileKind::Bun => parse_bun_lock(&content),
        }
        .map_err(|err| format!("could not parse {}: {err}", kind.filename()))?;
        if !deps.is_empty() {
            return Ok(Some(LockfileResolution {
                kind,
                deps,
                content,
            }));
        }
    }
    Ok(None)
}

/// The registry name behind a dependency entry, following npm aliases:
/// `"old-lodash": "npm:lodash@4.17.15"` installs `lodash`, and advisories are
/// published against `lodash`. Any other spec keeps the declared name.
#[must_use]
pub fn real_name<'a>(name: &'a str, spec: &'a str) -> &'a str {
    // Yarn Berry prefixes every range with `npm:`, so only `npm:<name>@<range>`
    // (an `@` past the first character) is an alias.
    spec.strip_prefix("npm:")
        .and_then(|target| target.rfind('@').filter(|&at| at > 0).map(|at| &target[..at]))
        .unwrap_or(name)
}

/// Dedupe a list of resolved deps by `(name, version)`, preserving the first
/// occurrence's `dev` flag but downgrading to production if ANY occurrence is a
/// production dep (a package present in both trees is a production dependency).
#[must_use]
fn dedupe(mut deps: Vec<ResolvedDep>) -> Vec<ResolvedDep> {
    deps.sort_by(|a, b| a.name.cmp(&b.name).then(a.version.cmp(&b.version)));
    let mut out: Vec<ResolvedDep> = Vec::with_capacity(deps.len());
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for dep in deps {
        let key = (dep.name.clone(), dep.version.clone());
        if seen.insert(key) {
            out.push(dep);
        } else if !dep.dev
            && let Some(existing) = out
                .iter_mut()
                .find(|d| d.name == dep.name && d.version == dep.version)
        {
            existing.dev = false;
        }
    }
    out
}

/// Split a lockfile descriptor key such as `@scope/pkg@1.2.3` or `lodash@4.17.21`
/// into `(name, version)`. The version is truncated at the first `(` (pnpm peer
/// suffix). Returns `None` for non-registry specifiers (`file:`, `link:`,
/// `workspace:`, `git`, URLs) whose "version" is not a semver string.
#[must_use]
pub fn split_name_version(raw: &str) -> Option<(String, String)> {
    let key = raw.trim().trim_start_matches('/');
    if key.is_empty() {
        return None;
    }
    let version_at = if let Some(rest) = key.strip_prefix('@') {
        let slash = rest.find('/')?;
        rest[slash..].find('@').map(|i| slash + i + 1)
    } else {
        key.find('@')
    }?;
    let name = &key[..version_at];
    let mut version = &key[version_at + 1..];
    if let Some(paren) = version.find('(') {
        version = &version[..paren];
    }
    if name.is_empty() || version.is_empty() {
        return None;
    }
    if version.contains(':') || version.contains('/') {
        return None;
    }
    Some((name.to_string(), version.to_string()))
}

/// The YAML documents in a `pnpm-lock.yaml`. Newer pnpm versions can write two:
/// first the tooling (pnpm itself and `configDependencies`), then the project.
///
/// # Errors
///
/// Returns a message when the content is not YAML mappings.
pub fn pnpm_documents(content: &str) -> Result<Vec<serde_yaml_ng::Value>, String> {
    let documents = serde_yaml_ng::Deserializer::from_str(content)
        .map(serde_yaml_ng::Value::deserialize)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if documents.is_empty() || !documents.iter().all(serde_yaml_ng::Value::is_mapping) {
        return Err("expected a YAML mapping".to_string());
    }
    Ok(documents)
}

/// Parse `pnpm-lock.yaml`. Resolved versions live in the `packages:` (v6) or
/// `snapshots:` (v9) section keys.
///
/// # Errors
///
/// Returns a message when the content is not a pnpm lockfile.
pub fn parse_pnpm_lock(content: &str) -> Result<Vec<ResolvedDep>, String> {
    let mut deps = Vec::new();
    for document in &pnpm_documents(content)? {
        for section in ["packages", "snapshots"] {
            let Some(map) = document
                .get(section)
                .and_then(serde_yaml_ng::Value::as_mapping)
            else {
                continue;
            };
            for key in map.keys().filter_map(serde_yaml_ng::Value::as_str) {
                if let Some((name, version)) = split_name_version(key) {
                    deps.push(ResolvedDep {
                        name,
                        version,
                        dev: false,
                    });
                }
            }
        }
    }
    Ok(dedupe(deps))
}

/// Parse `package-lock.json` (lockfileVersion 2/3). The `packages` object keys
/// are `node_modules/<name>` paths; each value carries a `version` and an
/// optional `dev` flag. Aliased installs carry the registry package in `name`.
///
/// # Errors
///
/// Returns a message when the content is not valid JSON.
pub fn parse_npm_lock(content: &str) -> Result<Vec<ResolvedDep>, String> {
    let value: serde_json::Value = serde_json::from_str(content).map_err(|e| e.to_string())?;
    let mut deps = Vec::new();
    if let Some(packages) = value.get("packages").and_then(serde_json::Value::as_object) {
        for (path, entry) in packages {
            let Some(name) = npm_entry_name(path, entry) else {
                continue;
            };
            let Some(version) = entry.get("version").and_then(serde_json::Value::as_str) else {
                continue;
            };
            let dev = entry
                .get("dev")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            deps.push(ResolvedDep {
                name,
                version: version.to_string(),
                dev,
            });
        }
    }
    if deps.is_empty()
        && let Some(map) = value
            .get("dependencies")
            .and_then(serde_json::Value::as_object)
    {
        collect_npm_v1_dependencies(map, &mut deps);
    }
    Ok(dedupe(deps))
}

/// Extract the package name from a `package-lock.json` v2/v3 path key such as
/// `node_modules/@scope/pkg/node_modules/dep` — the name is the segment after
/// the LAST `node_modules/`.
#[must_use]
fn name_from_npm_path(path: &str) -> Option<String> {
    if !path.contains("node_modules/") {
        return None;
    }
    let tail = path.rsplit("node_modules/").next()?;
    let trimmed = tail.trim_matches('/');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

/// The registry name of a v2/v3 `packages` entry: its explicit `name` (written
/// for aliased installs), else the name in its `node_modules/` path.
#[must_use]
pub fn npm_entry_name(path: &str, entry: &serde_json::Value) -> Option<String> {
    let installed_as = name_from_npm_path(path)?;
    Some(
        entry
            .get("name")
            .and_then(serde_json::Value::as_str)
            .map_or(installed_as, String::from),
    )
}

/// Recursively collect deps from a lockfileVersion-1 `dependencies` tree.
fn collect_npm_v1_dependencies(
    map: &serde_json::Map<String, serde_json::Value>,
    deps: &mut Vec<ResolvedDep>,
) {
    for (name, entry) in map {
        if let Some(version) = entry.get("version").and_then(serde_json::Value::as_str) {
            let dev = entry
                .get("dev")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            // v1 records an alias inside the version: `npm:lodash@4.17.15`.
            let (name, version) = version
                .strip_prefix("npm:")
                .and_then(split_name_version)
                .unwrap_or_else(|| (name.clone(), version.to_string()));
            deps.push(ResolvedDep { name, version, dev });
        }
        if let Some(nested) = entry
            .get("dependencies")
            .and_then(serde_json::Value::as_object)
        {
            collect_npm_v1_dependencies(nested, deps);
        }
    }
}

/// Parse `yarn.lock`, both classic (v1) and Berry (v2+).
///
/// # Errors
///
/// Returns a message when the content is not a valid yarn lockfile.
pub fn parse_yarn_lock(content: &str) -> Result<Vec<ResolvedDep>, String> {
    let lockfile = yarn_lock_parser::parse_str(content).map_err(|e| e.to_string())?;
    let deps = lockfile
        .entries
        .iter()
        .filter(|entry| !is_local_yarn_entry(entry))
        .map(|entry| ResolvedDep {
            name: yarn_entry_name(entry).to_string(),
            version: entry.version.to_string(),
            dev: false,
        })
        .collect();
    Ok(dedupe(deps))
}

/// Whether a yarn entry is the project's own code (a workspace or a path on
/// disk). Those are not registry packages, so they are never sent to OSV.
#[must_use]
fn is_local_yarn_entry(entry: &yarn_lock_parser::Entry<'_>) -> bool {
    entry.descriptors.iter().any(|(_, range)| {
        ["workspace:", "link:", "portal:", "file:"]
            .iter()
            .any(|protocol| range.starts_with(protocol))
    })
}

/// The registry name of a yarn entry, following aliases.
#[must_use]
pub fn yarn_entry_name<'a>(entry: &yarn_lock_parser::Entry<'a>) -> &'a str {
    entry
        .descriptors
        .first()
        .map_or(entry.name, |&(name, range)| real_name(name, range))
}

/// Parse the modern text `bun.lock` (JSONC). The `packages` object maps a key to
/// an array whose first element is the `name@version` descriptor.
///
/// # Errors
///
/// Returns a message when the content is not valid JSONC.
pub fn parse_bun_lock(content: &str) -> Result<Vec<ResolvedDep>, String> {
    let value: serde_json::Value =
        jsonc_parser::parse_to_serde_value(content, &jsonc_parser::ParseOptions::default())
            .map_err(|e| e.to_string())?
            .ok_or("the file is empty")?;
    let mut deps = Vec::new();
    if let Some(packages) = value.get("packages").and_then(serde_json::Value::as_object) {
        for entry in packages.values() {
            let descriptor = match entry {
                serde_json::Value::Array(arr) => arr.first().and_then(serde_json::Value::as_str),
                serde_json::Value::String(s) => Some(s.as_str()),
                _ => None,
            };
            if let Some((name, version)) = descriptor.and_then(split_name_version) {
                deps.push(ResolvedDep {
                    name,
                    version,
                    dev: false,
                });
            }
        }
    }
    Ok(dedupe(deps))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_unscoped() {
        assert_eq!(
            split_name_version("lodash@4.17.21"),
            Some(("lodash".into(), "4.17.21".into()))
        );
    }

    #[test]
    fn split_scoped() {
        assert_eq!(
            split_name_version("@scope/pkg@1.2.3"),
            Some(("@scope/pkg".into(), "1.2.3".into()))
        );
    }

    #[test]
    fn split_strips_pnpm_peer_suffix() {
        assert_eq!(
            split_name_version("react-dom@18.2.0(react@18.2.0)"),
            Some(("react-dom".into(), "18.2.0".into()))
        );
    }

    #[test]
    fn split_rejects_non_registry() {
        assert_eq!(split_name_version("foo@file:../foo"), None);
        assert_eq!(split_name_version("foo@workspace:*"), None);
        assert_eq!(split_name_version("foo@github:user/repo"), None);
    }

    #[test]
    fn pnpm_lock_v9_snapshots() {
        let content = "\
lockfileVersion: '9.0'
packages:
  lodash@4.17.20:
    resolution: {integrity: sha512-x}
  '@scope/pkg@1.2.3':
    resolution: {integrity: sha512-y}
snapshots:
  react-dom@18.2.0(react@18.2.0):
    dependencies:
      react: 18.2.0
";
        let deps = parse_pnpm_lock(content).unwrap();
        assert!(deps.contains(&ResolvedDep {
            name: "lodash".into(),
            version: "4.17.20".into(),
            dev: false
        }));
        assert!(deps.contains(&ResolvedDep {
            name: "@scope/pkg".into(),
            version: "1.2.3".into(),
            dev: false
        }));
        assert!(deps.contains(&ResolvedDep {
            name: "react-dom".into(),
            version: "18.2.0".into(),
            dev: false
        }));
    }

    #[test]
    fn pnpm_lock_with_a_tooling_document() {
        let content = "\
---
lockfileVersion: '9.0'
packages:
  pnpm@12.29.0:
    resolution: {integrity: sha512-x}
---
lockfileVersion: '9.0'
packages:
  lodash@4.17.20:
    resolution: {integrity: sha512-x}
";
        let names: Vec<String> = parse_pnpm_lock(content)
            .unwrap()
            .into_iter()
            .map(|dep| dep.name)
            .collect();
        assert_eq!(names, ["lodash", "pnpm"]);
    }

    #[test]
    fn npm_lock_v3_packages() {
        let content = r#"{
  "lockfileVersion": 3,
  "packages": {
    "": { "name": "root", "version": "1.0.0" },
    "node_modules/lodash": { "version": "4.17.20" },
    "node_modules/@scope/pkg": { "version": "1.2.3", "dev": true },
    "node_modules/a/node_modules/b": { "version": "2.0.0" }
  }
}"#;
        let deps = parse_npm_lock(content).unwrap();
        assert!(deps.contains(&ResolvedDep {
            name: "lodash".into(),
            version: "4.17.20".into(),
            dev: false
        }));
        assert!(deps.contains(&ResolvedDep {
            name: "@scope/pkg".into(),
            version: "1.2.3".into(),
            dev: true
        }));
        assert!(deps.contains(&ResolvedDep {
            name: "b".into(),
            version: "2.0.0".into(),
            dev: false
        }));
        assert!(!deps.iter().any(|d| d.name == "root"));
    }

    #[test]
    fn yarn_lock_classic() {
        let content = "\
# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


lodash@^4.17.0:
  version \"4.17.20\"
  resolved \"https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz\"

\"@scope/pkg@^1.0.0\", \"@scope/pkg@^1.2.0\":
  version \"1.2.3\"
";
        let deps = parse_yarn_lock(content).unwrap();
        assert!(deps.contains(&ResolvedDep {
            name: "lodash".into(),
            version: "4.17.20".into(),
            dev: false
        }));
        assert!(deps.contains(&ResolvedDep {
            name: "@scope/pkg".into(),
            version: "1.2.3".into(),
            dev: false
        }));
    }

    #[test]
    fn yarn_lock_berry() {
        let content = "\
# This file is generated by running \"yarn install\" inside your project.
# Manual changes might be lost - proceed with caution!

__metadata:
  version: 8
  cacheKey: 10c0

\"lodash@npm:^4.17.0\":
  version: 4.17.20
  resolution: \"lodash@npm:4.17.20\"
  languageName: node
  linkType: hard

\"my-app@workspace:.\":
  version: 0.0.0-use.local
  resolution: \"my-app@workspace:.\"
  languageName: unknown
  linkType: soft
";
        let deps = parse_yarn_lock(content).unwrap();
        assert!(deps.contains(&ResolvedDep {
            name: "lodash".into(),
            version: "4.17.20".into(),
            dev: false
        }));
    }

    #[test]
    fn yarn_berry_skips_own_workspaces() {
        let content = "\
# This file is generated by running \"yarn install\" inside your project.
# Manual changes might be lost - proceed with caution!

__metadata:
  version: 8

\"my-app@workspace:.\":
  version: 0.0.0-use.local
  resolution: \"my-app@workspace:.\"
  languageName: unknown
  linkType: soft
";
        assert!(parse_yarn_lock(content).unwrap().is_empty());
    }

    #[test]
    fn aliases_resolve_to_the_registry_name() {
        assert_eq!(real_name("old", "npm:lodash@4.17.15"), "lodash");
        assert_eq!(real_name("old", "npm:@scope/pkg@^1"), "@scope/pkg");
        assert_eq!(real_name("lodash", "npm:^4.17.0"), "lodash");
        assert_eq!(real_name("lodash", "^4.17.0"), "lodash");

        let lodash = ResolvedDep {
            name: "lodash".into(),
            version: "4.17.15".into(),
            dev: false,
        };
        let v3 = r#"{"packages": {"node_modules/old": {"name": "lodash", "version": "4.17.15"}}}"#;
        let v1 = r#"{"dependencies": {"old": {"version": "npm:lodash@4.17.15"}}}"#;
        assert_eq!(parse_npm_lock(v3).unwrap(), vec![lodash.clone()]);
        assert_eq!(parse_npm_lock(v1).unwrap(), vec![lodash]);
    }

    #[test]
    fn bun_lock_text() {
        let content = r#"{
  "lockfileVersion": 1,
  "packages": {
    "lodash": ["lodash@4.17.20", "", {}, "sha512-x"],
    "@scope/pkg": ["@scope/pkg@1.2.3", {}, "sha512-y"]
  }
}"#;
        let deps = parse_bun_lock(content).unwrap();
        assert!(deps.contains(&ResolvedDep {
            name: "lodash".into(),
            version: "4.17.20".into(),
            dev: false
        }));
        assert!(deps.contains(&ResolvedDep {
            name: "@scope/pkg".into(),
            version: "1.2.3".into(),
            dev: false
        }));
    }

    #[test]
    fn dedupe_prefers_production() {
        let deduped = dedupe(vec![
            ResolvedDep {
                name: "a".into(),
                version: "1.0.0".into(),
                dev: true,
            },
            ResolvedDep {
                name: "a".into(),
                version: "1.0.0".into(),
                dev: false,
            },
        ]);
        assert_eq!(deduped.len(), 1);
        assert!(!deduped[0].dev);
    }

    #[test]
    fn garbage_is_an_error() {
        assert!(parse_pnpm_lock("<<<<<<< HEAD").is_err());
        assert!(parse_npm_lock("{ broken").is_err());
        assert!(parse_bun_lock("{ broken").is_err());
        assert!(parse_yarn_lock("not a lockfile").is_err());
    }

    #[test]
    fn corrupt_lockfile_is_not_skipped() {
        let dir = tempfile::tempdir().unwrap();
        assert!(resolve_lockfile(dir.path()).unwrap().is_none());
        std::fs::write(dir.path().join("package-lock.json"), "{ broken").unwrap();
        let err = resolve_lockfile(dir.path()).unwrap_err();
        assert!(err.contains("package-lock.json"), "{err}");
    }
}
