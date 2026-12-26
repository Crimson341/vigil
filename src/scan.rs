//! Scan orchestration: discover → resolve → query (parallel) → render.

use std::hash::Hasher;
use std::path::{Path, PathBuf};

use colored::Colorize;
use serde::Serialize;

use crate::graph::DepGraph;
use crate::lockfile::{self, LockfileKind, ResolvedDep, real_name};
use crate::osv::{self, AdvisorySeverity, OsvClient};
use crate::pkg;

/// Exit code reserved for network failures.
pub const NETWORK_EXIT_CODE: i32 = 7;

/// Output format for the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum OutputFormat {
    /// Colored, human-readable report.
    Human,
    /// Machine-readable JSON envelope.
    Json,
    /// SARIF 2.1.0 (for the GitHub Security tab and other code-scanning UIs).
    Sarif,
}

/// One vulnerable dependency: a verified match between an installed version and
/// a published advisory.
#[derive(Debug, Clone, Serialize)]
pub struct AdvisoryFinding {
    pub package: String,
    pub version: String,
    pub severity: AdvisorySeverity,
    pub osv_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cve_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed_version: Option<String>,
    pub advisory_url: String,
    pub direct: bool,
    pub dev: bool,
    /// For a transitive dependency, the chain of package names from a direct
    /// dependency to this one (`vite › esbuild › this`). `None` for direct deps
    /// or when the chain could not be reconstructed from the lockfile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<Vec<String>>,
}

/// The `--format json` envelope.
#[derive(Debug, Clone, Serialize)]
pub struct ScanOutput {
    pub schema_version: &'static str,
    pub advisory_findings: Vec<AdvisoryFinding>,
    pub packages_scanned: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lockfile: Option<String>,
    pub used_range_fallback: bool,
    pub query_errors: usize,
    /// How many findings were muted by an active `.vigilignore` rule.
    pub suppressed: usize,
}

/// Scan options resolved from the CLI.
pub struct Options {
    pub root: PathBuf,
    pub format: OutputFormat,
    pub prod_only: bool,
    pub fail_on: Option<AdvisorySeverity>,
    pub refresh: bool,
    pub max_age_secs: u64,
    pub quiet: bool,
    pub sarif_file: Option<PathBuf>,
    /// Ignore `.vigilignore` entirely (report everything).
    pub no_ignore: bool,
}

/// Run the scan. Returns the process exit code.
#[must_use]
pub fn run(opts: &Options) -> i32 {
    let declared = collect_declared(&opts.root);

    let (mut deps, lockfile_kind, graph) = match lockfile::resolve_lockfile(&opts.root) {
        Ok(Some(res)) => {
            let graph = DepGraph::from_lockfile(&res.content, res.kind);
            (res.deps, Some(res.kind), graph)
        }
        Ok(None) => (range_fallback_deps(&declared), None, DepGraph::default()),
        Err(message) => return fail(&message, 2, opts.format),
    };

    if deps.is_empty() {
        return fail(
            "no resolvable dependencies found (no lockfile and no parseable package.json ranges)",
            2,
            opts.format,
        );
    }

    annotate_dev(&mut deps, &declared, lockfile_kind, &graph);
    if opts.prod_only {
        deps.retain(|d| !d.dev);
    }
    deps.sort_by(|a, b| a.name.cmp(&b.name).then(a.version.cmp(&b.version)));
    deps.dedup();
    let packages_scanned = deps.len();

    let client = OsvClient::new(
        osv::default_cache_dir(&opts.root),
        std::time::Duration::from_secs(opts.max_age_secs),
        !opts.refresh,
    );
    let mut query_errors = 0;
    let mut findings: Vec<AdvisoryFinding> = Vec::new();
    for (dep, result) in deps.iter().zip(client.query_npm(&deps)) {
        match result {
            Ok(vulns) => findings.extend(
                vulns
                    .iter()
                    .map(|vuln| build_finding(vuln, dep, &declared.direct)),
            ),
            Err(err) => {
                // Usually one cause repeated for every package: say it once.
                if query_errors == 0 && !opts.quiet {
                    eprintln!("{} {err}", "warning:".yellow());
                }
                query_errors += 1;
            }
        }
    }

    if query_errors > 0 && query_errors == packages_scanned && findings.is_empty() {
        return fail(
            "could not reach OSV.dev for any package (offline with a cold cache). \
             Run once online to warm the cache under .vigil/osv, or retry when connected.",
            NETWORK_EXIT_CODE,
            opts.format,
        );
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(a.package.cmp(&b.package))
            .then(a.version.cmp(&b.version))
            .then(a.osv_id.cmp(&b.osv_id))
    });
    findings.dedup_by(|a, b| a.package == b.package && a.version == b.version && a.osv_id == b.osv_id);

    // Reconstruct the "why is this here" path for each transitive finding.
    for finding in findings.iter_mut().filter(|f| !f.direct) {
        finding.path = graph.path_to(&declared.direct, &finding.package);
    }

    // Apply `.vigilignore` suppressions (unless disabled).
    let (findings, suppressed, stale) = if opts.no_ignore {
        (findings, 0, Vec::new())
    } else {
        let ignores = crate::ignore::IgnoreSet::load(&opts.root);
        let ev = ignores.apply(findings, crate::ignore::today());
        (ev.kept, ev.suppressed, ev.stale)
    };

    let output = ScanOutput {
        schema_version: "1",
        advisory_findings: findings,
        packages_scanned,
        lockfile: lockfile_kind.map(|kind| kind.label().to_string()),
        used_range_fallback: lockfile_kind.is_none(),
        query_errors,
        suppressed,
    };

    if let Some(path) = &opts.sarif_file
        && let Err(err) = std::fs::write(path, render_sarif(&output))
    {
        return fail(
            &format!("failed to write SARIF to {}: {err}", path.display()),
            2,
            opts.format,
        );
    }
    match opts.format {
        OutputFormat::Json => println!("{}", render_json(&output)),
        OutputFormat::Sarif => println!("{}", render_sarif(&output)),
        OutputFormat::Human => print_human(&output, &stale, opts.quiet),
    }

    exit_code(&output, opts.fail_on)
}

/// Declared dependency context collected from root + workspace `package.json`.
struct Declared {
    direct: std::collections::HashSet<String>,
    prod: std::collections::HashSet<String>,
    dev: std::collections::HashSet<String>,
    ranges: Vec<(String, String, bool)>,
}

fn collect_declared(root: &Path) -> Declared {
    use std::collections::HashSet;
    let mut direct = HashSet::new();
    let mut prod = HashSet::new();
    let mut dev = HashSet::new();
    let mut ranges = Vec::new();

    let mut manifests = vec![root.to_path_buf()];
    manifests.extend(pkg::discover_workspace_dirs(root));

    for dir in manifests {
        let Some(pkg) = pkg::PackageJson::load(&dir.join("package.json")) else {
            continue;
        };
        for (map, is_dev) in [
            (pkg.dependencies.as_ref(), false),
            (pkg.optional_dependencies.as_ref(), false),
            (pkg.peer_dependencies.as_ref(), false),
            (pkg.dev_dependencies.as_ref(), true),
        ] {
            let Some(map) = map else { continue };
            for (alias, range) in map {
                let name = real_name(alias, range).to_string();
                direct.insert(name.clone());
                if is_dev {
                    dev.insert(name.clone());
                } else {
                    prod.insert(name.clone());
                }
                ranges.push((name, range.clone(), is_dev));
            }
        }
    }

    Declared {
        direct,
        prod,
        dev,
        ranges,
    }
}

/// Mark the packages that only the dev dependencies need.
///
/// npm records this in its lockfile, and the range fallback knows it from the
/// manifest. The other lockfiles don't, so there a package is dev-only when the
/// dependency graph reaches it from a dev dependency and from no production one.
/// Anything the graph can't place stays production, so it is never skipped.
fn annotate_dev(
    deps: &mut [ResolvedDep],
    declared: &Declared,
    kind: Option<LockfileKind>,
    graph: &DepGraph,
) {
    if matches!(kind, None | Some(LockfileKind::Npm)) {
        return;
    }
    let prod = graph.reachable(&declared.prod);
    let dev = graph.reachable(&declared.dev);
    for dep in deps.iter_mut() {
        dep.dev = dev.contains(&dep.name) && !prod.contains(&dep.name);
    }
}

fn range_fallback_deps(declared: &Declared) -> Vec<ResolvedDep> {
    let mut deps = Vec::new();
    for (name, range, dev) in &declared.ranges {
        if let Some(version) = coerce_range_to_version(range) {
            deps.push(ResolvedDep {
                name: name.clone(),
                version,
                dev: *dev,
            });
        }
    }
    deps
}

/// Coerce a `package.json` range (`^1.2.3`, `~1.2.3`, `>=1.2.3`, `1.2.3`) into a
/// concrete version for the no-lockfile fallback.
#[must_use]
fn coerce_range_to_version(range: &str) -> Option<String> {
    let trimmed = range.trim();
    if trimmed.contains(':') || trimmed.contains('/') {
        return None;
    }
    let token = trimmed
        .split([' ', '|'])
        .next()
        .unwrap_or(trimmed)
        .trim_start_matches(['^', '~', '>', '<', '=', 'v', ' ']);
    if token.is_empty() {
        return None;
    }
    semver::Version::parse(token).ok().map(|v| v.to_string())
}

fn build_finding(
    vuln: &osv::OsvVuln,
    dep: &ResolvedDep,
    direct_names: &std::collections::HashSet<String>,
) -> AdvisoryFinding {
    AdvisoryFinding {
        package: dep.name.clone(),
        version: dep.version.clone(),
        severity: vuln.severity(),
        osv_id: vuln.id.clone(),
        cve_ids: vuln.cve_ids(),
        summary: vuln.summary.clone(),
        fixed_version: vuln.fixed_version(&dep.name, &dep.version),
        advisory_url: format!("https://osv.dev/vulnerability/{}", vuln.id),
        direct: direct_names.contains(&dep.name),
        dev: dep.dev,
        path: None,
    }
}

/// `0` without a gate. With one: `1` when a finding meets it, and otherwise
/// [`NETWORK_EXIT_CODE`] if any package went unchecked, because a gate can't pass
/// what it didn't look at.
#[must_use]
fn exit_code(output: &ScanOutput, fail_on: Option<AdvisorySeverity>) -> i32 {
    let Some(threshold) = fail_on else { return 0 };
    if output
        .advisory_findings
        .iter()
        .any(|f| f.severity >= threshold)
    {
        1
    } else if output.query_errors > 0 {
        NETWORK_EXIT_CODE
    } else {
        0
    }
}

/// Print an error (JSON or plain) and return the exit code.
fn fail(message: &str, code: i32, format: OutputFormat) -> i32 {
    if format == OutputFormat::Json {
        let err = serde_json::json!({ "error": true, "message": message, "exit_code": code });
        println!("{err}");
    } else {
        eprintln!("{} {message}", "error:".red().bold());
    }
    code
}

#[must_use]
fn render_json(output: &ScanOutput) -> String {
    serde_json::to_string_pretty(output).unwrap_or_else(|_| "{}".to_string())
}

#[must_use]
fn sarif_level(severity: AdvisorySeverity) -> &'static str {
    match severity {
        AdvisorySeverity::Critical | AdvisorySeverity::High => "error",
        AdvisorySeverity::Medium => "warning",
        AdvisorySeverity::Low | AdvisorySeverity::Unknown => "note",
    }
}

/// The score GitHub code scanning reads to label an alert critical/high/medium/low
/// (without it, every alert shows only as an error or a warning). This is the
/// floor of the tier, so the label always agrees with vigil's own.
#[must_use]
fn security_severity(severity: AdvisorySeverity) -> Option<&'static str> {
    match severity {
        AdvisorySeverity::Critical => Some("9.0"),
        AdvisorySeverity::High => Some("7.0"),
        AdvisorySeverity::Medium => Some("4.0"),
        AdvisorySeverity::Low => Some("0.1"),
        AdvisorySeverity::Unknown => None,
    }
}

/// What to do about a finding.
#[must_use]
fn remedy(finding: &AdvisoryFinding) -> String {
    if osv::is_malicious(&finding.osv_id) {
        return "malicious package: remove it".to_string();
    }
    finding
        .fixed_version
        .as_deref()
        .map_or_else(|| "no published fix".to_string(), |v| format!("upgrade to {v}"))
}

#[must_use]
fn fnv_hex(input: &str) -> String {
    let mut hasher = fnv::FnvHasher::default();
    hasher.write(input.as_bytes());
    format!("{:016x}", hasher.finish())
}

#[must_use]
fn render_sarif(output: &ScanOutput) -> String {
    use std::collections::HashSet;
    let mut rules: Vec<serde_json::Value> = Vec::new();
    let mut seen_rules: HashSet<String> = HashSet::new();
    for finding in &output.advisory_findings {
        if !seen_rules.insert(finding.osv_id.clone()) {
            continue;
        }
        let mut tags: Vec<String> = vec!["security".to_string(), "dependency".to_string()];
        tags.extend(
            finding
                .cve_ids
                .iter()
                .map(|cve| format!("external/cve/{}", cve.to_lowercase())),
        );
        tags.push(format!("external/osv/{}", finding.osv_id.to_lowercase()));
        let mut properties = serde_json::json!({ "tags": tags });
        if let Some(score) = security_severity(finding.severity) {
            properties["security-severity"] = score.into();
        }
        rules.push(serde_json::json!({
            "id": finding.osv_id,
            "shortDescription": {
                "text": finding.summary.clone().unwrap_or_else(|| {
                    format!("Known vulnerability in {}", finding.package)
                })
            },
            "helpUri": finding.advisory_url,
            "properties": properties,
            "defaultConfiguration": { "level": sarif_level(finding.severity) }
        }));
    }

    let results: Vec<serde_json::Value> = output
        .advisory_findings
        .iter()
        .map(|finding| {
            let message = format!(
                "{}@{} is affected by {} ({}): {}",
                finding.package, finding.version, finding.osv_id, finding.severity.label(),
                remedy(finding),
            );
            let fp = fnv_hex(&format!(
                "{}@{}:{}",
                finding.package, finding.version, finding.osv_id
            ));
            serde_json::json!({
                "ruleId": finding.osv_id,
                "level": sarif_level(finding.severity),
                "message": { "text": message },
                "locations": [{
                    "physicalLocation": { "artifactLocation": { "uri": "package.json" } }
                }],
                "partialFingerprints": { "vigil/v1": fp }
            })
        })
        .collect();

    let sarif = serde_json::json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "vigil",
                "informationUri": "https://github.com/Crimson341/vigil",
                "rules": rules
            }},
            "results": results
        }]
    });
    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
}

#[must_use]
fn color_severity(severity: AdvisorySeverity) -> colored::ColoredString {
    match severity {
        AdvisorySeverity::Critical => "critical".bright_red().bold(),
        AdvisorySeverity::High => "high".red().bold(),
        AdvisorySeverity::Medium => "medium".yellow(),
        AdvisorySeverity::Low => "low".cyan(),
        AdvisorySeverity::Unknown => "unknown".dimmed(),
    }
}

fn print_human(output: &ScanOutput, stale: &[String], quiet: bool) {
    let lockfile = output
        .lockfile
        .as_deref()
        .unwrap_or("package.json ranges (no lockfile)");

    if output.advisory_findings.is_empty() {
        println!(
            "{} No known vulnerabilities in {} package(s) ({}).",
            "✓".green().bold(),
            output.packages_scanned,
            lockfile,
        );
    } else {
        let affected: std::collections::HashSet<_> = output
            .advisory_findings
            .iter()
            .map(|f| (&f.package, &f.version))
            .collect();
        let counts: Vec<String> = [
            AdvisorySeverity::Critical,
            AdvisorySeverity::High,
            AdvisorySeverity::Medium,
            AdvisorySeverity::Low,
            AdvisorySeverity::Unknown,
        ]
        .into_iter()
        .filter_map(|tier| {
            let count = output
                .advisory_findings
                .iter()
                .filter(|f| f.severity == tier)
                .count();
            (count > 0).then(|| format!("{count} {}", tier.label()))
        })
        .collect();
        println!(
            "{} {} known vulnerabilit{} in {} of {} package(s) ({}):",
            "!".red().bold(),
            output.advisory_findings.len(),
            if output.advisory_findings.len() == 1 { "y" } else { "ies" },
            affected.len(),
            output.packages_scanned,
            lockfile,
        );
        println!("  {}\n", counts.join(" · "));
        for f in &output.advisory_findings {
            let scope = if f.direct { "direct" } else { "transitive" };
            let dev = if f.dev { ", dev" } else { "" };
            println!(
                "  [{}] {}@{} ({scope}{dev})",
                color_severity(f.severity),
                f.package.bold(),
                f.version,
            );
            if let Some(path) = &f.path
                && path.len() > 1
            {
                println!("      via {}", path.join(" › ").dimmed());
            }
            if let Some(summary) = &f.summary {
                println!("      {summary}");
            }
            let ids = if f.cve_ids.is_empty() {
                f.osv_id.clone()
            } else {
                format!("{} ({})", f.osv_id, f.cve_ids.join(", "))
            };
            println!("      {ids}");
            let fix = format!("fix: {}", remedy(f));
            println!(
                "      {}",
                if osv::is_malicious(&f.osv_id) {
                    fix.bright_red().bold()
                } else if f.fixed_version.is_some() {
                    fix.green()
                } else {
                    fix.dimmed()
                }
            );
            println!("      {}", f.advisory_url.dimmed());
            println!();
        }
    }

    if output.suppressed > 0 {
        println!(
            "{}",
            format!(
                "  ({} finding(s) muted by .vigilignore)",
                output.suppressed
            )
            .dimmed()
        );
    }

    if quiet {
        return;
    }
    for note in stale {
        eprintln!("{} {note}", "stale:".yellow());
    }
    if output.used_range_fallback {
        eprintln!(
            "{} No lockfile found; versions were coerced from package.json ranges. \
             A clean result is NOT a verified clean tree — commit a lockfile for exact matching.",
            "note:".yellow(),
        );
    }
    if output.query_errors > 0 {
        eprintln!(
            "{} {} package(s) could not be queried against OSV. \
             Those packages were NOT checked.",
            "note:".yellow(),
            output.query_errors,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(severity: AdvisorySeverity, pkg: &str) -> AdvisoryFinding {
        AdvisoryFinding {
            package: pkg.to_string(),
            version: "1.0.0".to_string(),
            severity,
            osv_id: "GHSA-xxxx".to_string(),
            cve_ids: vec!["CVE-2021-1234".to_string()],
            summary: Some("Prototype pollution".to_string()),
            fixed_version: Some("1.0.1".to_string()),
            advisory_url: "https://osv.dev/vulnerability/GHSA-xxxx".to_string(),
            direct: true,
            dev: false,
            path: None,
        }
    }

    fn output_with(findings: Vec<AdvisoryFinding>) -> ScanOutput {
        ScanOutput {
            schema_version: "1",
            advisory_findings: findings,
            packages_scanned: 10,
            lockfile: Some("pnpm-lock.yaml".to_string()),
            used_range_fallback: false,
            query_errors: 0,
            suppressed: 0,
        }
    }

    #[test]
    fn coerce_range_strips_operators() {
        assert_eq!(coerce_range_to_version("^1.2.3"), Some("1.2.3".to_string()));
        assert_eq!(coerce_range_to_version(">=1.2.3"), Some("1.2.3".to_string()));
        assert_eq!(coerce_range_to_version("1.2.3"), Some("1.2.3".to_string()));
    }

    #[test]
    fn coerce_range_rejects_non_concrete() {
        assert_eq!(coerce_range_to_version("*"), None);
        assert_eq!(coerce_range_to_version("workspace:*"), None);
    }

    #[test]
    fn exit_code_fails_only_at_threshold() {
        let out = output_with(vec![finding(AdvisorySeverity::Medium, "a")]);
        assert_eq!(exit_code(&out, Some(AdvisorySeverity::High)), 0);
        assert_eq!(exit_code(&out, Some(AdvisorySeverity::Medium)), 1);
    }

    #[test]
    fn exit_code_gate_does_not_pass_unchecked_packages() {
        let mut out = output_with(vec![finding(AdvisorySeverity::Medium, "a")]);
        out.query_errors = 1;
        assert_eq!(exit_code(&out, None), 0);
        assert_eq!(exit_code(&out, Some(AdvisorySeverity::Medium)), 1);
        assert_eq!(
            exit_code(&out, Some(AdvisorySeverity::High)),
            NETWORK_EXIT_CODE
        );
    }

    #[test]
    fn exit_code_advisory_is_success() {
        let out = output_with(vec![finding(AdvisorySeverity::Critical, "a")]);
        assert_eq!(exit_code(&out, None), 0);
    }

    #[test]
    fn sarif_level_maps_severity() {
        assert_eq!(sarif_level(AdvisorySeverity::Critical), "error");
        assert_eq!(sarif_level(AdvisorySeverity::Medium), "warning");
        assert_eq!(sarif_level(AdvisorySeverity::Low), "note");
    }

    #[test]
    fn sarif_carries_cve_tag_and_fingerprint() {
        let out = output_with(vec![finding(AdvisorySeverity::High, "lodash")]);
        let sarif = render_sarif(&out);
        assert!(sarif.contains("external/cve/cve-2021-1234"));
        assert!(sarif.contains("vigil/v1"));
        assert!(sarif.contains("\"security-severity\": \"7.0\""));
        assert!(sarif.contains("\"level\": \"error\""));
    }

    #[test]
    fn json_carries_schema_and_findings() {
        let out = output_with(vec![finding(AdvisorySeverity::High, "lodash")]);
        let json = render_json(&out);
        assert!(json.contains("\"schema_version\": \"1\""));
        assert!(json.contains("\"package\": \"lodash\""));
        assert!(json.contains("\"fixed_version\": \"1.0.1\""));
    }
}
