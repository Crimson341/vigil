//! Dependency-graph extraction and "why is this here?" path-finding.
//!
//! A flat list of vulnerable packages isn't actionable when the package is
//! transitive — you can't `npm upgrade lodash` if you never depended on lodash
//! directly. This module reconstructs the parent→child dependency graph from the
//! lockfile (at the package-name level) and finds the shortest chain from a
//! direct dependency to a vulnerable one: `vite › esbuild › vulnerable-pkg`.
//!
//! The graph is name-level (not name@version), which is uniform across lockfile
//! formats and actionable in the overwhelming majority of cases. When two
//! versions of the same package are installed via different parents, the path is
//! one valid chain to that package name, not necessarily the one carrying the
//! exact vulnerable version — a deliberate v0.2 simplification.

use std::collections::{BTreeSet, HashMap, HashSet};

use petgraph::algo::astar;
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::{Dfs, Reversed};

use crate::lockfile::{
    LockfileKind, npm_entry_name, pnpm_documents, real_name, split_name_version, yarn_entry_name,
};

/// Parent → child package-name pairs. Ordered, so that equally short paths are
/// always reported the same way from one run to the next.
type Edges = BTreeSet<(String, String)>;

/// A name-level dependency graph: parent package → child packages.
#[derive(Debug, Default)]
pub struct DepGraph {
    graph: DiGraph<String, ()>,
    nodes: HashMap<String, NodeIndex>,
}

impl DepGraph {
    /// Build the graph from raw lockfile content for the given format. Returns an
    /// empty graph (path-finding then yields `None`) when the format's graph
    /// cannot be recovered, so callers degrade gracefully.
    #[must_use]
    pub fn from_lockfile(content: &str, kind: LockfileKind) -> Self {
        let edges = match kind {
            LockfileKind::Pnpm => pnpm_edges(content),
            LockfileKind::Npm => npm_edges(content),
            LockfileKind::Yarn => yarn_edges(content),
            LockfileKind::Bun => bun_edges(content),
        };
        let mut out = Self::default();
        for (parent, child) in edges.unwrap_or_default() {
            let parent = out.node(parent);
            let child = out.node(child);
            out.graph.add_edge(parent, child, ());
        }
        out
    }

    fn node(&mut self, name: String) -> NodeIndex {
        *self
            .nodes
            .entry(name)
            .or_insert_with_key(|name| self.graph.add_node(name.clone()))
    }

    /// Shortest chain of package names from any `root` (a direct dependency) to
    /// `target`, inclusive of both ends. `None` if unreachable. A `target` that
    /// is itself a root returns `[target]`.
    #[must_use]
    pub fn path_to(&self, roots: &HashSet<String>, target: &str) -> Option<Vec<String>> {
        if roots.contains(target) {
            return Some(vec![target.to_string()]);
        }
        // Walk up from the target until the nearest root.
        let (_, chain) = astar(
            Reversed(&self.graph),
            *self.nodes.get(target)?,
            |node| roots.contains(&self.graph[node]),
            |_| 1u32,
            |_| 0,
        )?;
        Some(
            chain
                .into_iter()
                .rev()
                .map(|node| self.graph[node].clone())
                .collect(),
        )
    }

    /// Every package name reachable from `roots`, including the roots.
    #[must_use]
    pub fn reachable(&self, roots: &HashSet<String>) -> HashSet<String> {
        let mut found = roots.clone();
        let mut dfs = Dfs::empty(&self.graph);
        for root in roots.iter().filter_map(|name| self.nodes.get(name)) {
            dfs.move_to(*root);
            while let Some(node) = dfs.next(&self.graph) {
                found.insert(self.graph[node].clone());
            }
        }
        found
    }
}

/// Add a parent→child edge.
fn add(edges: &mut Edges, parent: &str, child: &str) {
    if parent.is_empty() || child.is_empty() || parent == child {
        return;
    }
    edges.insert((parent.to_string(), child.to_string()));
}

/// pnpm: `snapshots` / `packages` keys carry the parent; each entry's
/// `dependencies` / `optionalDependencies` maps name children. An aliased child's
/// value is the full `name@version` key instead of a bare version.
#[must_use]
fn pnpm_edges(content: &str) -> Option<Edges> {
    let documents = pnpm_documents(content).ok()?;
    let mut edges = Edges::new();
    for section in documents
        .iter()
        .flat_map(|doc| [doc.get("snapshots"), doc.get("packages")])
    {
        let Some(map) = section.and_then(serde_yaml_ng::Value::as_mapping) else {
            continue;
        };
        for (key, entry) in map {
            let Some((parent, _)) = key.as_str().and_then(split_name_version) else {
                continue;
            };
            for dep_section in ["dependencies", "optionalDependencies"] {
                let Some(deps) = entry
                    .get(dep_section)
                    .and_then(serde_yaml_ng::Value::as_mapping)
                else {
                    continue;
                };
                for (child, resolved) in deps {
                    let Some(child) = child.as_str() else {
                        continue;
                    };
                    let alias = resolved
                        .as_str()
                        .and_then(|r| r.split('(').next())
                        .and_then(split_name_version);
                    add(
                        &mut edges,
                        &parent,
                        alias.as_ref().map_or(child, |(name, _)| name),
                    );
                }
            }
        }
    }
    Some(edges)
}

/// Add an edge for each entry of `entry[section]`, a JSON `name → spec` map.
fn add_json_deps(edges: &mut Edges, parent: &str, entry: &serde_json::Value, section: &str) {
    if let Some(deps) = entry.get(section).and_then(serde_json::Value::as_object) {
        for (child, spec) in deps {
            add(
                edges,
                parent,
                real_name(child, spec.as_str().unwrap_or_default()),
            );
        }
    }
}

/// npm v2/v3: `packages` keys are `node_modules/<name>` paths; each entry's
/// `dependencies` / `optionalDependencies` maps name children.
#[must_use]
fn npm_edges(content: &str) -> Option<Edges> {
    let value: serde_json::Value = serde_json::from_str(content).ok()?;
    let mut edges = Edges::new();
    for (path, entry) in value.get("packages")?.as_object()? {
        // The root and workspace members are the project itself, not parents.
        let Some(parent) = npm_entry_name(path, entry) else {
            continue;
        };
        for section in ["dependencies", "optionalDependencies"] {
            add_json_deps(&mut edges, &parent, entry, section);
        }
    }
    Some(edges)
}

/// yarn.lock: each entry lists its own dependencies.
#[must_use]
fn yarn_edges(content: &str) -> Option<Edges> {
    let lockfile = yarn_lock_parser::parse_str(content).ok()?;
    let mut edges = Edges::new();
    for entry in &lockfile.entries {
        let parent = yarn_entry_name(entry);
        for (child, spec) in entry.dependencies.iter().chain(&entry.optional_dependencies) {
            add(&mut edges, parent, real_name(child, spec));
        }
    }
    Some(edges)
}

/// bun.lock: each `packages` entry is an array whose first element is the
/// `name@version` descriptor; the object element maps children by section.
#[must_use]
fn bun_edges(content: &str) -> Option<Edges> {
    let value: serde_json::Value =
        jsonc_parser::parse_to_serde_value(content, &jsonc_parser::ParseOptions::default())
            .ok()??;
    let mut edges = Edges::new();
    for entry in value.get("packages")?.as_object()?.values() {
        let Some((parent, _)) = entry
            .get(0)
            .and_then(serde_json::Value::as_str)
            .and_then(split_name_version)
        else {
            continue;
        };
        for info in entry.as_array().into_iter().flatten() {
            for section in ["dependencies", "optionalDependencies"] {
                add_json_deps(&mut edges, &parent, info, section);
            }
            // bun installs a package's peers for it, except the optional ones.
            let mut peers = info.clone();
            for optional in info["optionalPeers"].as_array().into_iter().flatten() {
                if let (Some(map), Some(name)) =
                    (peers["peerDependencies"].as_object_mut(), optional.as_str())
                {
                    map.remove(name);
                }
            }
            add_json_deps(&mut edges, &parent, &peers, "peerDependencies");
        }
    }
    Some(edges)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roots(names: &[&str]) -> HashSet<String> {
        names.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn pnpm_path_finds_transitive_chain() {
        let content = "\
lockfileVersion: '9.0'
snapshots:
  vite@5.0.0:
    dependencies:
      esbuild: 0.19.0
  esbuild@0.19.0:
    dependencies:
      nanoid: 3.0.0
  nanoid@3.0.0: {}
";
        let g = DepGraph::from_lockfile(content, LockfileKind::Pnpm);
        let path = g.path_to(&roots(&["vite"]), "nanoid").unwrap();
        assert_eq!(path, vec!["vite", "esbuild", "nanoid"]);
    }

    #[test]
    fn direct_dep_path_is_itself() {
        let content = "\
lockfileVersion: '9.0'
snapshots:
  vite@5.0.0:
    dependencies:
      esbuild: 0.19.0
";
        let g = DepGraph::from_lockfile(content, LockfileKind::Pnpm);
        assert_eq!(g.path_to(&roots(&["vite"]), "vite").unwrap(), vec!["vite"]);
    }

    #[test]
    fn npm_path_finds_transitive_chain() {
        let content = r#"{
  "packages": {
    "": { "dependencies": { "vite": "^5" } },
    "node_modules/vite": { "version": "5.0.0", "dependencies": { "esbuild": "^0.19" } },
    "node_modules/esbuild": { "version": "0.19.0", "dependencies": { "nanoid": "^3" } },
    "node_modules/nanoid": { "version": "3.0.0" }
  }
}"#;
        let g = DepGraph::from_lockfile(content, LockfileKind::Npm);
        let path = g.path_to(&roots(&["vite"]), "nanoid").unwrap();
        assert_eq!(path, vec!["vite", "esbuild", "nanoid"]);
    }

    #[test]
    fn yarn_path_finds_transitive_chain() {
        let content = "\
# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


vite@^5.0.0:
  version \"5.0.0\"
  dependencies:
    esbuild \"^0.19.0\"

esbuild@^0.19.0:
  version \"0.19.0\"
  dependencies:
    nanoid \"^3.0.0\"

nanoid@^3.0.0:
  version \"3.0.0\"
";
        let g = DepGraph::from_lockfile(content, LockfileKind::Yarn);
        let path = g.path_to(&roots(&["vite"]), "nanoid").unwrap();
        assert_eq!(path, vec!["vite", "esbuild", "nanoid"]);
    }

    #[test]
    fn reachable_follows_aliases_and_nested_bun_keys() {
        let content = r#"{
  "packages": {
    "a": ["a@1.0.0", "", { "dependencies": { "old": "npm:lodash@4.17.15" } }, "sha512-x"],
    "old": ["lodash@4.17.15", "", {}, "sha512-x"],
    "a/b": ["b@2.0.0", "", {
      "dependencies": { "c": "^1" },
      "peerDependencies": { "peer": "*", "optional-peer": "*" },
      "optionalPeers": ["optional-peer"]
    }, "sha512-x"]
  }
}"#;
        let g = DepGraph::from_lockfile(content, LockfileKind::Bun);
        assert_eq!(g.reachable(&roots(&["a"])), roots(&["a", "lodash"]));
        assert_eq!(g.reachable(&roots(&["b"])), roots(&["b", "c", "peer"]));
    }

    #[test]
    fn unreachable_returns_none() {
        let content = "\
lockfileVersion: '9.0'
snapshots:
  vite@5.0.0: {}
";
        let g = DepGraph::from_lockfile(content, LockfileKind::Pnpm);
        assert!(g.path_to(&roots(&["vite"]), "ghost").is_none());
    }
}
