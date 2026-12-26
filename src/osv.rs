//! OSV.dev client, response model, on-disk cache, and severity/fix-version
//! derivation.
//!
//! OSV.dev (<https://osv.dev>) aggregates the GitHub Advisory Database, the npm
//! advisory feed, and many ecosystem sources behind one open API with no key.
//! We use the `querybatch` endpoint, which performs the affected version-range
//! matching **server-side**: a `{package, version}` query returns only the
//! advisories that actually affect that installed version. This keeps the client
//! honest (no local semver-range reimplementation for the match decision) and
//! lets the on-disk cache key on `(name, version)`. A batch answer carries only
//! advisory ids, so each distinct advisory is then fetched once from `vulns/{id}`.
//!
//! `semver` is used only to choose the *lowest fix version above the installed
//! one* for the upgrade hint — never for the match decision itself.

use backon::{BlockingRetryable, ExponentialBuilder};
use rayon::prelude::*;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::lockfile::ResolvedDep;

/// Default OSV API base. Overridable via `VIGIL_OSV_API_URL` for staging/tests.
const DEFAULT_OSV_API_URL: &str = "https://api.osv.dev";

/// The most queries OSV accepts in one `querybatch` request.
const MAX_BATCH: usize = 1000;

/// Requests in flight at once. They wait on the network, not the CPU, so this is
/// independent of the core count.
const MAX_CONCURRENT_REQUESTS: usize = 16;

/// Id prefix of the OpenSSF malicious-packages records that OSV serves.
const MALICIOUS_ID_PREFIX: &str = "MAL-";

/// Whether an advisory id marks a malicious package (as opposed to a vulnerable
/// one). There is no version to upgrade to: the package itself is the problem.
#[must_use]
pub fn is_malicious(osv_id: &str) -> bool {
    osv_id.starts_with(MALICIOUS_ID_PREFIX)
}

/// A normalized advisory severity tier, derived from the OSV record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AdvisorySeverity {
    /// Severity could not be determined from the record.
    Unknown,
    /// CVSS < 4.0 / GHSA "LOW".
    Low,
    /// CVSS 4.0–6.9 / GHSA "MODERATE".
    Medium,
    /// CVSS 7.0–8.9 / GHSA "HIGH".
    High,
    /// CVSS ≥ 9.0 / GHSA "CRITICAL".
    Critical,
}

impl AdvisorySeverity {
    /// Lowercase label for human/CI output.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parse a GHSA-style label (`LOW`/`MODERATE`/`HIGH`/`CRITICAL`).
    #[must_use]
    fn from_ghsa_label(s: &str) -> Self {
        match s.to_ascii_uppercase().as_str() {
            "LOW" => Self::Low,
            "MODERATE" | "MEDIUM" => Self::Medium,
            "HIGH" => Self::High,
            "CRITICAL" => Self::Critical,
            _ => Self::Unknown,
        }
    }

    /// Map a numeric CVSS base score to a tier.
    #[must_use]
    fn from_cvss_score(score: f64) -> Self {
        if score >= 9.0 {
            Self::Critical
        } else if score >= 7.0 {
            Self::High
        } else if score >= 4.0 {
            Self::Medium
        } else if score > 0.0 {
            Self::Low
        } else {
            Self::Unknown
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct OsvSeverityEntry {
    #[serde(default)]
    score: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct OsvEvent {
    #[serde(default)]
    fixed: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct OsvRange {
    #[serde(default)]
    events: Vec<OsvEvent>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct OsvAffected {
    #[serde(default)]
    package: Option<OsvPackage>,
    #[serde(default)]
    ranges: Vec<OsvRange>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct OsvPackage {
    #[serde(default)]
    name: Option<String>,
}

/// A single OSV vulnerability record (subset of the schema vigil consumes).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OsvVuln {
    /// Primary OSV id (often a `GHSA-…` id for npm).
    pub id: String,
    /// One-line summary, when present.
    #[serde(default)]
    pub summary: Option<String>,
    /// Cross-ids: CVE-… and other database ids.
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    severity: Vec<OsvSeverityEntry>,
    #[serde(default)]
    affected: Vec<OsvAffected>,
    #[serde(default)]
    database_specific: serde_json::Value,
}

impl OsvVuln {
    /// The advisory's severity tier. A malicious package is always `Critical` (its
    /// record carries no score). Otherwise prefers the GHSA
    /// `database_specific.severity` label, then the highest CVSS score; `Unknown`
    /// when the record has neither.
    #[must_use]
    pub fn severity(&self) -> AdvisorySeverity {
        if is_malicious(&self.id) {
            return AdvisorySeverity::Critical;
        }
        if let Some(label) = self
            .database_specific
            .get("severity")
            .and_then(serde_json::Value::as_str)
        {
            let tier = AdvisorySeverity::from_ghsa_label(label);
            if tier != AdvisorySeverity::Unknown {
                return tier;
            }
        }
        self.severity
            .iter()
            .filter_map(|entry| entry.score.as_deref().and_then(parse_cvss_score))
            .map(AdvisorySeverity::from_cvss_score)
            .max()
            .unwrap_or(AdvisorySeverity::Unknown)
    }

    /// CVE ids cross-referenced by this advisory.
    #[must_use]
    pub fn cve_ids(&self) -> Vec<String> {
        self.aliases
            .iter()
            .filter(|a| a.starts_with("CVE-"))
            .cloned()
            .collect()
    }

    /// The lowest fix version strictly greater than `installed` for `name`,
    /// across this advisory's affected ranges. `None` when no fix is published or
    /// versions are unparseable as semver (the advisory is still reported).
    #[must_use]
    pub fn fixed_version(&self, name: &str, installed: &str) -> Option<String> {
        let installed_sv = semver::Version::parse(installed).ok();
        let mut best: Option<(Option<semver::Version>, String)> = None;
        for affected in &self.affected {
            let matches_name = affected
                .package
                .as_ref()
                .and_then(|p| p.name.as_deref())
                .is_none_or(|n| n == name);
            if !matches_name {
                continue;
            }
            for range in &affected.ranges {
                for event in &range.events {
                    let Some(fixed) = event.fixed.as_deref() else {
                        continue;
                    };
                    let fixed_sv = semver::Version::parse(fixed).ok();
                    if let (Some(inst), Some(fx)) = (installed_sv.as_ref(), fixed_sv.as_ref())
                        && fx <= inst
                    {
                        continue;
                    }
                    let is_lower = match (&best, &fixed_sv) {
                        (None, _) | (Some((None, _)), Some(_)) => true,
                        (Some((Some(best_sv), _)), Some(fx)) => fx < best_sv,
                        _ => false,
                    };
                    if is_lower {
                        best = Some((fixed_sv, fixed.to_string()));
                    }
                }
            }
        }
        best.map(|(_, s)| s)
    }
}

/// The numeric score of a CVSS entry: a v2, v3 or v4 vector (what OSV publishes),
/// or a plain number.
#[must_use]
fn parse_cvss_score(score: &str) -> Option<f64> {
    let score = score.trim();
    score
        .parse()
        .ok()
        .or_else(|| cvss::Cvss::from_str(score).ok().map(|vector| vector.score()))
}

/// Errors from an OSV lookup.
#[derive(Debug, Clone)]
pub enum OsvError {
    /// The request could not be completed (offline, DNS, TLS, timeout, non-2xx).
    Network(String),
    /// The response body could not be decoded as an OSV query result.
    Decode(String),
}

impl std::fmt::Display for OsvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Network(m) => write!(f, "OSV request failed: {m}"),
            Self::Decode(m) => write!(f, "OSV response decode failed: {m}"),
        }
    }
}

impl std::error::Error for OsvError {}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct CacheRecord {
    fetched_unix: u64,
    vulns: Vec<OsvVuln>,
}

/// One package to look up in a `querybatch` request.
#[derive(Debug, Clone, Serialize)]
struct BatchQuery<'a> {
    version: &'a str,
    package: BatchPackage<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    page_token: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct BatchPackage<'a> {
    ecosystem: &'static str,
    name: &'a str,
}

#[derive(Debug, Deserialize)]
struct BatchResponse {
    results: Vec<BatchResult>,
}

#[derive(Debug, Default, Deserialize)]
struct BatchResult {
    #[serde(default)]
    vulns: Vec<VulnId>,
    #[serde(default)]
    next_page_token: Option<String>,
}

#[derive(Debug, Deserialize)]
struct VulnId {
    id: String,
}

/// OSV client with an on-disk cache. Construct once per run and reuse the agent.
pub struct OsvClient {
    pool: rayon::ThreadPool,
    agent: ureq::Agent,
    api_url: String,
    cache_dir: PathBuf,
    max_age: Duration,
    use_cache: bool,
}

impl OsvClient {
    /// Build a client. `cache_dir` is typically `<root>/.vigil/osv`.
    ///
    /// # Panics
    ///
    /// Panics when the operating system refuses to start the request threads.
    #[must_use]
    pub fn new(cache_dir: PathBuf, max_age: Duration, use_cache: bool) -> Self {
        let api_url = std::env::var("VIGIL_OSV_API_URL").map_or_else(
            |_| DEFAULT_OSV_API_URL.to_string(),
            |u| u.trim_end_matches('/').to_string(),
        );
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(5)))
            .timeout_global(Some(Duration::from_secs(20)))
            .build()
            .into();
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(MAX_CONCURRENT_REQUESTS)
            .build()
            .expect("could not start the request threads");
        Self {
            pool,
            agent,
            api_url,
            cache_dir,
            max_age,
            use_cache,
        }
    }

    /// Look up the advisories affecting each of `deps` in the npm ecosystem. The
    /// results are in the order of `deps`; a package whose lookup failed carries
    /// the error, so callers can tell "clean" from "not checked".
    #[must_use]
    pub fn query_npm(&self, deps: &[ResolvedDep]) -> Vec<Result<Vec<OsvVuln>, OsvError>> {
        self.pool.install(|| {
            let cached: Vec<Option<Vec<OsvVuln>>> = deps
                .par_iter()
                .map(|dep| {
                    self.use_cache
                        .then(|| self.read_cache(&dep.name, &dep.version))
                        .flatten()
                })
                .collect();
            let missing: Vec<&ResolvedDep> = deps
                .iter()
                .zip(&cached)
                .filter_map(|(dep, hit)| hit.is_none().then_some(dep))
                .collect();
            let mut fetched = self.fetch_npm(&missing).into_iter();
            cached
                .into_iter()
                .map(|hit| {
                    hit.map_or_else(|| fetched.next().expect("one result per miss"), Ok)
                })
                .collect()
        })
    }

    /// Fetch and cache the advisories for `deps`, one result per dep.
    fn fetch_npm(&self, deps: &[&ResolvedDep]) -> Vec<Result<Vec<OsvVuln>, OsvError>> {
        let ids: Vec<Result<Vec<String>, OsvError>> = deps
            .par_chunks(MAX_BATCH)
            .flat_map(|chunk| match self.fetch_ids(chunk) {
                Ok(ids) => ids.into_iter().map(Ok).collect(),
                Err(err) => vec![Err(err); chunk.len()],
            })
            .collect();
        let distinct: BTreeSet<&String> = ids.iter().flatten().flatten().collect();
        let vulns: HashMap<&String, Result<OsvVuln, OsvError>> = distinct
            .into_par_iter()
            .map(|id| {
                let url = format!("{}/v1/vulns/{id}", self.api_url);
                (id, retry(|| self.agent.get(&url).call()))
            })
            .collect();
        deps.par_iter()
            .zip(&ids)
            .map(|(dep, ids)| {
                let found = ids
                    .as_ref()
                    .map_err(Clone::clone)?
                    .iter()
                    .map(|id| vulns[id].clone())
                    .collect::<Result<Vec<_>, _>>()?;
                self.write_cache(&dep.name, &dep.version, &found);
                Ok(found)
            })
            .collect()
    }

    /// The advisory ids affecting each of `deps` (at most [`MAX_BATCH`]).
    fn fetch_ids(&self, deps: &[&ResolvedDep]) -> Result<Vec<Vec<String>>, OsvError> {
        let url = format!("{}/v1/querybatch", self.api_url);
        let mut ids = vec![Vec::new(); deps.len()];
        // Which dep each pending query belongs to; later pages repeat only the
        // deps that have more results.
        let mut pending: Vec<(usize, Option<String>)> =
            (0..deps.len()).map(|idx| (idx, None)).collect();
        while !pending.is_empty() {
            let queries: Vec<BatchQuery<'_>> = pending
                .iter()
                .map(|(idx, page_token)| BatchQuery {
                    version: &deps[*idx].version,
                    package: BatchPackage {
                        ecosystem: "npm",
                        name: &deps[*idx].name,
                    },
                    page_token: page_token.clone(),
                })
                .collect();
            let body = serde_json::json!({ "queries": queries });
            let response: BatchResponse = retry(|| self.agent.post(&url).send_json(&body))?;
            if response.results.len() != pending.len() {
                return Err(OsvError::Decode(format!(
                    "asked about {} packages, got {} results",
                    pending.len(),
                    response.results.len()
                )));
            }
            pending = pending
                .into_iter()
                .zip(response.results)
                .filter_map(|((idx, _), result)| {
                    ids[idx].extend(result.vulns.into_iter().map(|vuln| vuln.id));
                    result
                        .next_page_token
                        .filter(|token| !token.is_empty())
                        .map(|token| (idx, Some(token)))
                })
                .collect();
        }
        Ok(ids)
    }

    fn cache_path(&self, name: &str, version: &str) -> PathBuf {
        let safe = name.replace(['/', '\\'], "__");
        self.cache_dir.join(format!("{safe}@{version}.json"))
    }

    fn read_cache(&self, name: &str, version: &str) -> Option<Vec<OsvVuln>> {
        let path = self.cache_path(name, version);
        let content = std::fs::read_to_string(&path).ok()?;
        let record: CacheRecord = serde_json::from_str(&content).ok()?;
        let now = now_unix();
        if now.saturating_sub(record.fetched_unix) <= self.max_age.as_secs() {
            Some(record.vulns)
        } else {
            None
        }
    }

    fn write_cache(&self, name: &str, version: &str, vulns: &[OsvVuln]) {
        let _ = std::fs::create_dir_all(&self.cache_dir);
        let record = CacheRecord {
            fetched_unix: now_unix(),
            vulns: vulns.to_vec(),
        };
        if let Ok(json) = serde_json::to_string(&record) {
            let _ = std::fs::write(self.cache_path(name, version), json);
        }
    }
}

/// Send a request and decode its JSON body, retrying failures that may pass: one
/// batch covers up to [`MAX_BATCH`] packages, so a blip must not lose it.
fn retry<T: DeserializeOwned>(
    send: impl Fn() -> Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<T, OsvError> {
    let mut response = send
        .retry(
            ExponentialBuilder::default()
                .with_min_delay(Duration::from_millis(250))
                .with_max_times(3)
                .with_jitter(),
        )
        .when(is_transient)
        .call()
        .map_err(|e| OsvError::Network(e.to_string()))?;
    response
        .body_mut()
        .read_json()
        .map_err(|e| OsvError::Decode(e.to_string()))
}

/// Whether a failed request is worth sending again.
#[must_use]
fn is_transient(err: &ureq::Error) -> bool {
    match err {
        ureq::Error::StatusCode(code) => *code == 429 || *code >= 500,
        ureq::Error::Io(_) | ureq::Error::Timeout(_) => true,
        _ => false,
    }
}

#[must_use]
fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Default cache directory under a project root (`<root>/.vigil/osv`).
#[must_use]
pub fn default_cache_dir(root: &Path) -> PathBuf {
    root.join(".vigil").join("osv")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vuln_from(json: serde_json::Value) -> OsvVuln {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn severity_prefers_ghsa_label() {
        let v = vuln_from(serde_json::json!({
            "id": "GHSA-x",
            "database_specific": { "severity": "HIGH" }
        }));
        assert_eq!(v.severity(), AdvisorySeverity::High);
    }

    #[test]
    fn severity_falls_back_to_numeric_cvss() {
        let v = vuln_from(serde_json::json!({
            "id": "GHSA-x",
            "severity": [{ "type": "CVSS_V3", "score": "9.8" }]
        }));
        assert_eq!(v.severity(), AdvisorySeverity::Critical);
    }

    #[test]
    fn severity_is_scored_from_cvss_vectors() {
        for (vector, expected) in [
            (
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                AdvisorySeverity::Critical, // 9.8
            ),
            (
                "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                AdvisorySeverity::High, // 7.5
            ),
            (
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                AdvisorySeverity::Critical, // 9.3
            ),
            ("CVSS:9.9/garbage", AdvisorySeverity::Unknown),
        ] {
            let v = vuln_from(serde_json::json!({
                "id": "GHSA-x",
                "severity": [{ "type": "CVSS_V3", "score": vector }]
            }));
            assert_eq!(v.severity(), expected, "{vector}");
        }
    }

    #[test]
    fn malicious_packages_are_critical() {
        let v = vuln_from(serde_json::json!({ "id": "MAL-2024-1234" }));
        assert_eq!(v.severity(), AdvisorySeverity::Critical);
    }

    #[test]
    fn cve_ids_filters_aliases() {
        let v = vuln_from(serde_json::json!({
            "id": "GHSA-x",
            "aliases": ["CVE-2021-1234", "GHSA-yyyy"]
        }));
        assert_eq!(v.cve_ids(), vec!["CVE-2021-1234"]);
    }

    #[test]
    fn fixed_version_picks_lowest_above_installed() {
        let v = vuln_from(serde_json::json!({
            "id": "GHSA-x",
            "affected": [{
                "package": { "ecosystem": "npm", "name": "lodash" },
                "ranges": [{
                    "type": "SEMVER",
                    "events": [{ "introduced": "0" }, { "fixed": "4.17.21" }]
                }]
            }]
        }));
        assert_eq!(
            v.fixed_version("lodash", "4.17.20"),
            Some("4.17.21".to_string())
        );
    }

    #[test]
    fn fixed_version_ignores_fixes_at_or_below_installed() {
        let v = vuln_from(serde_json::json!({
            "id": "GHSA-x",
            "affected": [{
                "package": { "name": "lodash" },
                "ranges": [{ "events": [{ "fixed": "4.17.10" }, { "fixed": "4.17.21" }] }]
            }]
        }));
        assert_eq!(
            v.fixed_version("lodash", "4.17.15"),
            Some("4.17.21".to_string())
        );
    }

    #[test]
    fn fixed_version_none_when_no_fix() {
        let v = vuln_from(serde_json::json!({
            "id": "GHSA-x",
            "affected": [{ "package": { "name": "lodash" }, "ranges": [] }]
        }));
        assert_eq!(v.fixed_version("lodash", "4.17.20"), None);
    }

    #[test]
    fn cache_path_escapes_scope() {
        let client = OsvClient::new(PathBuf::from("/tmp/c"), Duration::ZERO, true);
        let p = client.cache_path("@scope/pkg", "1.2.3");
        assert!(p.to_string_lossy().ends_with("@scope__pkg@1.2.3.json"));
    }
}
