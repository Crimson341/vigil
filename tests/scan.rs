//! End-to-end tests: the real binary, against a mock OSV server.
//!
//! The fixtures are one project locked by each package manager. It has an alias
//! (`old-lodash` → `lodash`), nested duplicate versions, and a dev-only subtree.
//! They end in `.txt` so that dependency scanners don't flag this repository for
//! the deliberately old packages in them.

use std::path::Path;

use assert_cmd::Command;
use httpmock::prelude::*;
use serde_json::{Value, json};
use tempfile::TempDir;

const LOCKFILES: [(&str, &str); 5] = [
    ("package-lock.json.txt", "package-lock.json"),
    ("pnpm-lock.yaml.txt", "pnpm-lock.yaml"),
    ("yarn-classic.lock.txt", "yarn.lock"),
    ("yarn-berry.lock.txt", "yarn.lock"),
    ("bun.lock.txt", "bun.lock"),
];

fn project(fixture: &str, lockfile: &str) -> TempDir {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(
        fixtures.join("package.json.txt"),
        dir.path().join("package.json"),
    )
    .unwrap();
    std::fs::copy(fixtures.join(fixture), dir.path().join(lockfile)).unwrap();
    dir
}

/// An OSV server that knows the advisories in `known`: (package, version, record).
fn osv(known: Vec<(&'static str, &'static str, Value)>) -> MockServer {
    let server = MockServer::start();
    for (_, _, record) in &known {
        let record = record.clone();
        server.mock(|when, then| {
            when.method(GET)
                .path(format!("/v1/vulns/{}", record["id"].as_str().unwrap()));
            then.status(200).json_body(record);
        });
    }
    server.mock(|when, then| {
        when.method(POST).path("/v1/querybatch");
        then.respond_with(move |req: &HttpMockRequest| {
            let body: Value = serde_json::from_slice(req.body_ref()).unwrap();
            let results: Vec<Value> = body["queries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|query| {
                    let ids: Vec<Value> = known
                        .iter()
                        .filter(|(name, version, _)| {
                            query["package"]["name"] == *name && query["version"] == *version
                        })
                        .map(|(_, _, record)| json!({ "id": record["id"] }))
                        .collect();
                    if ids.is_empty() {
                        json!({})
                    } else {
                        json!({ "vulns": ids })
                    }
                })
                .collect();
            HttpMockResponse::builder()
                .status(200)
                .body(json!({ "results": results }).to_string())
                .build()
        });
    });
    server
}

fn vigil(dir: &TempDir, server: &MockServer, args: &[&str]) -> (i32, String) {
    let output = Command::cargo_bin("vigil")
        .unwrap()
        .env("VIGIL_OSV_API_URL", server.base_url())
        .env("NO_PROXY", "127.0.0.1")
        .env("no_proxy", "127.0.0.1")
        .arg("--path")
        .arg(dir.path())
        .args(args)
        .output()
        .unwrap();
    (
        output.status.code().unwrap(),
        String::from_utf8(output.stdout).unwrap(),
    )
}

fn scan_json(dir: &TempDir, server: &MockServer, args: &[&str]) -> Value {
    let (_, stdout) = vigil(dir, server, &[&["--format", "json"], args].concat());
    serde_json::from_str(&stdout).unwrap()
}

#[test]
fn every_lockfile_finds_the_same_problems() {
    for (fixture, lockfile) in LOCKFILES {
        let server = osv(vec![
            // An aliased production dependency, scored only by a CVSS vector.
            (
                "lodash",
                "4.17.15",
                json!({ "id": "GHSA-lodash", "severity": [{
                    "type": "CVSS_V3",
                    "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"
                }]}),
            ),
            // Only handlebars, a dev dependency, pulls this in.
            ("optimist", "0.6.1", json!({ "id": "MAL-2024-1" })),
        ]);
        let dir = project(fixture, lockfile);

        let all = scan_json(&dir, &server, &[]);
        assert_eq!(all["query_errors"], 0, "{fixture}");
        let findings = all["advisory_findings"].as_array().unwrap();
        assert_eq!(findings.len(), 2, "{fixture}: {all}");
        assert_eq!(findings[0]["osv_id"], "MAL-2024-1", "{fixture}");
        assert_eq!(findings[0]["severity"], "critical", "{fixture}");
        assert_eq!(findings[0]["dev"], true, "{fixture}");
        assert_eq!(
            findings[0]["path"],
            json!(["handlebars", "optimist"]),
            "{fixture}"
        );
        assert_eq!(findings[1]["package"], "lodash", "{fixture}");
        assert_eq!(findings[1]["severity"], "high", "{fixture}");
        assert_eq!(findings[1]["direct"], true, "{fixture}");
        assert_eq!(findings[1]["dev"], false, "{fixture}");

        let prod = scan_json(&dir, &server, &["--prod-only"]);
        let findings = prod["advisory_findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{fixture}: {prod}");
        assert_eq!(findings[0]["package"], "lodash", "{fixture}");
    }
}

#[test]
fn prod_only_keeps_a_dev_dependency_that_production_also_needs() {
    // `mkdirp` needs `minimist`; listing it under devDependencies changes nothing.
    for (fixture, lockfile) in LOCKFILES {
        let server = osv(vec![(
            "minimist",
            "0.0.8",
            json!({ "id": "GHSA-minimist" }),
        )]);
        let dir = project(fixture, lockfile);
        let manifest = dir.path().join("package.json");
        let mut package: Value =
            serde_json::from_slice(&std::fs::read(&manifest).unwrap()).unwrap();
        let range = package["dependencies"]
            .as_object_mut()
            .unwrap()
            .remove("minimist")
            .unwrap();
        package["devDependencies"]["minimist"] = range;
        std::fs::write(&manifest, package.to_string()).unwrap();

        let prod = scan_json(&dir, &server, &["--prod-only"]);
        assert_eq!(
            prod["advisory_findings"][0]["osv_id"], "GHSA-minimist",
            "{fixture}: {prod}"
        );
    }
}

#[test]
fn gate_fails_on_malicious_packages() {
    let server = osv(vec![("optimist", "0.6.1", json!({ "id": "MAL-2024-1" }))]);
    let dir = project("pnpm-lock.yaml.txt", "pnpm-lock.yaml");
    let (code, stdout) = vigil(&dir, &server, &["--fail-on", "critical"]);
    assert_eq!(code, 1);
    assert!(stdout.contains("malicious package: remove it"), "{stdout}");
}

#[test]
fn gate_does_not_pass_when_an_advisory_could_not_be_fetched() {
    let server = MockServer::start();
    server.mock(|when, then| {
        when.method(POST).path("/v1/querybatch");
        then.respond_with(|req: &HttpMockRequest| {
            let body: Value = serde_json::from_slice(req.body_ref()).unwrap();
            let count = body["queries"].as_array().unwrap().len();
            let mut results = vec![json!({}); count];
            results[0] = json!({ "vulns": [{ "id": "GHSA-gone" }] });
            HttpMockResponse::builder()
                .status(200)
                .body(json!({ "results": results }).to_string())
                .build()
        });
    });
    let missing = server.mock(|when, then| {
        when.method(GET).path("/v1/vulns/GHSA-gone");
        then.status(503);
    });
    let dir = project("package-lock.json.txt", "package-lock.json");
    let (code, _) = vigil(&dir, &server, &["--fail-on", "high"]);
    assert_eq!(code, 7);
    assert_eq!(missing.calls(), 4, "one request and three retries");
    assert_eq!(vigil(&dir, &server, &[]).0, 0);
}

#[test]
fn follows_result_pages_and_reuses_the_cache() {
    let server = MockServer::start();
    let first = server.mock(|when, then| {
        when.method(POST)
            .path("/v1/querybatch")
            .body_excludes("page_token");
        then.status(200).json_body(json!({ "results": [
            { "vulns": [{ "id": "GHSA-1" }], "next_page_token": "more" }, {}
        ]}));
    });
    let second = server.mock(|when, then| {
        when.method(POST)
            .path("/v1/querybatch")
            .json_body(json!({ "queries": [{
                "version": "1.0.0",
                "package": { "ecosystem": "npm", "name": "a" },
                "page_token": "more"
            }]}));
        then.status(200)
            .json_body(json!({ "results": [{ "vulns": [{ "id": "GHSA-2" }] }] }));
    });
    for id in ["GHSA-1", "GHSA-2"] {
        server.mock(|when, then| {
            when.method(GET).path(format!("/v1/vulns/{id}"));
            then.status(200).json_body(json!({ "id": id }));
        });
    }
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("package-lock.json"),
        json!({ "lockfileVersion": 3, "packages": {
            "node_modules/a": { "version": "1.0.0" },
            "node_modules/b": { "version": "1.0.0" }
        }})
        .to_string(),
    )
    .unwrap();

    for _ in 0..2 {
        let out = scan_json(&dir, &server, &[]);
        assert_eq!(out["advisory_findings"].as_array().unwrap().len(), 2);
    }
    assert_eq!((first.calls(), second.calls()), (1, 1));
}

#[test]
fn corrupt_lockfile_is_a_setup_error() {
    let server = osv(vec![]);
    let dir = project("package-lock.json.txt", "package-lock.json");
    std::fs::write(dir.path().join("pnpm-lock.yaml"), "<<<<<<< HEAD\n").unwrap();
    let (code, stdout) = vigil(&dir, &server, &["--format", "json"]);
    assert_eq!(code, 2);
    assert!(stdout.contains("pnpm-lock.yaml"), "{stdout}");
}
