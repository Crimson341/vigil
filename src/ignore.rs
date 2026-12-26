//! Suppressions via a `.vigilignore` file.
//!
//! A single unfixable transitive advisory would otherwise block every CI run, so
//! teams need a way to mute a finding — with a reason, and ideally an expiry so
//! the suppression is revisited rather than forgotten. `.vigilignore` is a
//! gitignore-style line list:
//!
//! ```text
//! # one matcher per line: an OSV id, a CVE id, or a bare package name
//! GHSA-xxxx-yyyy-zzzz                      # free-text reason after a hash
//! CVE-2021-23337   until=2026-12-31        # expires; re-surfaces after this date
//! lodash                                   # mute every advisory for a package
//! ```
//!
//! An expired suppression stops muting (the finding returns) and is reported as
//! stale, as is an active suppression that matched nothing (a dead ignore worth
//! removing).

use std::path::Path;

use jiff::civil::Date;

use crate::scan::AdvisoryFinding;

/// One parsed `.vigilignore` entry.
#[derive(Debug, Clone)]
pub struct IgnoreRule {
    /// What to match: an OSV id, a CVE id, or a package name.
    pub matcher: String,
    /// Optional human reason (text after `#`).
    pub reason: Option<String>,
    /// When the rule stops muting.
    pub until: Expiry,
}

/// The `until=` part of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expiry {
    /// No `until=` was given.
    Never,
    /// Mutes up to and including this day.
    On(Date),
    /// `until=` was not a real `YYYY-MM-DD` date. The rule does not mute: a typo
    /// must not turn a temporary suppression into a permanent one.
    Invalid(String),
}

impl IgnoreRule {
    fn is_active(&self, today: Date) -> bool {
        match &self.until {
            Expiry::Never => true,
            Expiry::On(date) => today <= *date,
            Expiry::Invalid(_) => false,
        }
    }

    fn matches(&self, f: &AdvisoryFinding) -> bool {
        self.matcher == f.osv_id
            || self.matcher == f.package
            || f.cve_ids.iter().any(|c| c == &self.matcher)
    }
}

/// A loaded set of suppression rules.
#[derive(Debug, Default)]
pub struct IgnoreSet {
    rules: Vec<IgnoreRule>,
}

/// The result of applying suppressions to a finding set.
pub struct Evaluation {
    /// Findings that survived (not suppressed).
    pub kept: Vec<AdvisoryFinding>,
    /// How many findings were muted by an active rule.
    pub suppressed: usize,
    /// Stale-suppression warnings (expired, or matched nothing).
    pub stale: Vec<String>,
}

impl IgnoreSet {
    /// Load `.vigilignore` from `root`. Missing file → empty set.
    #[must_use]
    pub fn load(root: &Path) -> Self {
        let Ok(content) = std::fs::read_to_string(root.join(".vigilignore")) else {
            return Self::default();
        };
        let rules = content.lines().filter_map(parse_line).collect();
        Self { rules }
    }

    /// Apply suppressions. `today` is a parameter so expiry is testable.
    #[must_use]
    pub fn apply(&self, findings: Vec<AdvisoryFinding>, today: Date) -> Evaluation {
        let mut kept = Vec::new();
        let mut suppressed = 0usize;
        let mut matched = vec![false; self.rules.len()];

        for finding in findings {
            let active_hit = self.rules.iter().enumerate().find(|(_, r)| {
                r.matches(&finding) && r.is_active(today)
            });
            if let Some((idx, _)) = active_hit {
                matched[idx] = true;
                suppressed += 1;
            } else {
                // Record an expired-rule hit so we can flag it as stale.
                if let Some((idx, _)) = self
                    .rules
                    .iter()
                    .enumerate()
                    .find(|(_, r)| r.matches(&finding))
                {
                    matched[idx] = true;
                }
                kept.push(finding);
            }
        }

        let mut stale = Vec::new();
        for (idx, rule) in self.rules.iter().enumerate() {
            let reason = rule
                .reason
                .as_deref()
                .map(|r| format!(" ({r})"))
                .unwrap_or_default();
            match &rule.until {
                Expiry::Invalid(raw) => stale.push(format!(
                    "ignore for '{}'{reason} has an invalid date 'until={raw}' (expected \
                     YYYY-MM-DD) — it does not suppress anything",
                    rule.matcher,
                )),
                Expiry::On(date) if !rule.is_active(today) => stale.push(format!(
                    "ignore for '{}'{reason} expired on {date} — it no longer suppresses",
                    rule.matcher,
                )),
                _ if !matched[idx] => stale.push(format!(
                    "ignore for '{}'{reason} matched nothing — safe to remove",
                    rule.matcher,
                )),
                _ => {}
            }
        }

        Evaluation {
            kept,
            suppressed,
            stale,
        }
    }
}

/// Parse one `.vigilignore` line into a rule. `None` for blank/comment lines.
#[must_use]
fn parse_line(line: &str) -> Option<IgnoreRule> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    // Split off a trailing `# reason`.
    let (directive, reason) = match line.split_once('#') {
        Some((d, r)) => (d.trim(), Some(r.trim().to_string())),
        None => (line, None),
    };
    let mut tokens = directive.split_whitespace();
    let matcher = tokens.next()?.to_string();
    let until = tokens
        .filter_map(|tok| tok.strip_prefix("until="))
        .next_back()
        .map_or(Expiry::Never, |raw| {
            raw.parse()
                .map_or_else(|_| Expiry::Invalid(raw.to_string()), Expiry::On)
        });
    Some(IgnoreRule {
        matcher,
        reason: reason.filter(|r| !r.is_empty()),
        until,
    })
}

/// Today's date in UTC.
#[must_use]
pub fn today() -> Date {
    jiff::tz::TimeZone::UTC
        .to_datetime(jiff::Timestamp::now())
        .date()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::osv::AdvisorySeverity;

    fn finding(osv: &str, pkg: &str, cves: &[&str]) -> AdvisoryFinding {
        AdvisoryFinding {
            package: pkg.to_string(),
            version: "1.0.0".to_string(),
            severity: AdvisorySeverity::High,
            osv_id: osv.to_string(),
            cve_ids: cves.iter().map(|s| (*s).to_string()).collect(),
            summary: None,
            fixed_version: None,
            advisory_url: String::new(),
            direct: true,
            dev: false,
            path: None,
        }
    }

    #[test]
    fn parse_line_with_reason_and_expiry() {
        let r = parse_line("CVE-2021-23337  until=2026-12-31  # no fix yet").unwrap();
        assert_eq!(r.matcher, "CVE-2021-23337");
        assert_eq!(r.reason.as_deref(), Some("no fix yet"));
        assert_eq!(r.until, Expiry::On(jiff::civil::date(2026, 12, 31)));
    }

    #[test]
    fn comment_and_blank_lines_skipped() {
        assert!(parse_line("   ").is_none());
        assert!(parse_line("# just a comment").is_none());
    }

    #[test]
    fn suppresses_by_osv_cve_and_package() {
        let rules = IgnoreSet {
            rules: vec![
                parse_line("GHSA-aaaa").unwrap(),
                parse_line("CVE-2021-1").unwrap(),
                parse_line("lodash").unwrap(),
            ],
        };
        let findings = vec![
            finding("GHSA-aaaa", "x", &[]),
            finding("GHSA-bbbb", "y", &["CVE-2021-1"]),
            finding("GHSA-cccc", "lodash", &[]),
            finding("GHSA-dddd", "kept", &[]),
        ];
        let ev = rules.apply(findings, today());
        assert_eq!(ev.suppressed, 3);
        assert_eq!(ev.kept.len(), 1);
        assert_eq!(ev.kept[0].package, "kept");
    }

    #[test]
    fn expired_rule_does_not_suppress_and_is_stale() {
        let rules = IgnoreSet {
            rules: vec![parse_line("GHSA-aaaa until=2000-01-01").unwrap()],
        };
        let ev = rules.apply(vec![finding("GHSA-aaaa", "x", &[])], today());
        assert_eq!(ev.suppressed, 0);
        assert_eq!(ev.kept.len(), 1);
        assert!(ev.stale.iter().any(|s| s.contains("expired")));
    }

    #[test]
    fn rule_still_applies_on_its_last_day() {
        let rules = IgnoreSet {
            rules: vec![parse_line("GHSA-aaaa until=2026-12-31").unwrap()],
        };
        let on = |day| rules.apply(vec![finding("GHSA-aaaa", "x", &[])], day).suppressed;
        assert_eq!(on(jiff::civil::date(2026, 12, 31)), 1);
        assert_eq!(on(jiff::civil::date(2027, 1, 1)), 0);
    }

    #[test]
    fn mistyped_expiry_does_not_suppress_forever() {
        for typo in ["2026-13-01", "2026-02-30", "31/12/2026", "soon"] {
            let rules = IgnoreSet {
                rules: vec![parse_line(&format!("GHSA-aaaa until={typo}")).unwrap()],
            };
            let ev = rules.apply(vec![finding("GHSA-aaaa", "x", &[])], today());
            assert_eq!(ev.suppressed, 0, "{typo}");
            assert!(ev.stale[0].contains("invalid date"), "{typo}");
        }
    }

    #[test]
    fn unused_rule_is_reported_stale() {
        let rules = IgnoreSet {
            rules: vec![parse_line("GHSA-nope").unwrap()],
        };
        let ev = rules.apply(vec![finding("GHSA-aaaa", "x", &[])], today());
        assert!(ev.stale.iter().any(|s| s.contains("matched nothing")));
    }
}
