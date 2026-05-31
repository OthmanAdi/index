// @agent-context: TRUST verdict types. The serde rename strings here are a frontend
// contract — the TypeScript union literals in src/lib/types must byte-match them.

use serde::{Deserialize, Serialize};

/// Current detector ruleset version. Bump when detection logic changes; surfaced to
/// the UI so a team lead can see how fresh the ruleset is.
///
/// v3: dangerous-shell severity is context-aware. command-substitution / eval /
/// rm -rf in a bundled helper script (non-hook) now emit Warn (YELLOW) instead of
/// High (RED); they stay High in hook (pre-trust) context. The eval rule is now a
/// word-boundary regex so "retrieval"/"evaluation" no longer match.
pub const DETECTOR_VERSION: u32 = 3;

/// Overall verdict for one artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum VerdictLevel {
    /// Scanned, nothing found.
    Green,
    /// Scanned, low-severity findings (Warn).
    Yellow,
    /// Scanned, high/critical findings.
    Red,
    /// Not scanned (binary, too large, unreadable).
    NotScanned,
}

/// Severity of a single finding. Ordered: Info < Warn < High < Critical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Info,
    Warn,
    High,
    Critical,
}

/// What kind of issue a finding represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingCategory {
    HiddenUnicode,
    Secret,
    DangerousShell,
    BroadToolGrant,
    PreTrustRce,
    KnownMalicious,
    InvalidUtf8,
}

/// A single detected issue.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    /// Stable rule id, e.g. "unicode.hidden.202E".
    pub id: String,
    pub severity: Severity,
    pub category: FindingCategory,
    pub message: String,
    /// Byte offsets [start, end) into the scanned content, when known.
    #[serde(default)]
    pub span: Option<(usize, usize)>,
    /// Backend-emitted and already redacted. The frontend never re-slices content.
    #[serde(default)]
    pub snippet: Option<String>,
}

/// The verdict for one artifact: a level plus the findings that produced it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SecurityVerdict {
    pub level: VerdictLevel,
    pub findings: Vec<Finding>,
    pub detector_version: u32,
    /// Unix seconds the scan ran.
    #[serde(default)]
    pub scanned_at: Option<u64>,
}

impl SecurityVerdict {
    /// Roll a set of findings up into a single level.
    /// Any Critical/High -> Red; else any Warn -> Yellow; else Green.
    pub fn from_findings(findings: Vec<Finding>) -> Self {
        let level = if findings
            .iter()
            .any(|f| matches!(f.severity, Severity::Critical | Severity::High))
        {
            VerdictLevel::Red
        } else if findings.iter().any(|f| f.severity == Severity::Warn) {
            VerdictLevel::Yellow
        } else {
            VerdictLevel::Green
        };
        SecurityVerdict {
            level,
            findings,
            detector_version: DETECTOR_VERSION,
            scanned_at: None,
        }
    }

    /// A "not scanned" verdict for content we deliberately skipped.
    pub fn not_scanned() -> Self {
        SecurityVerdict {
            level: VerdictLevel::NotScanned,
            findings: Vec::new(),
            detector_version: DETECTOR_VERSION,
            scanned_at: None,
        }
    }
}

/// Aggregate verdict counts across a whole scan.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustCounts {
    pub red: u32,
    pub yellow: u32,
    pub green: u32,
    pub not_scanned: u32,
}

/// The scan-wide report shown in the trust summary.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustReport {
    pub counts: TrustCounts,
    pub artifacts_scanned: u32,
    pub artifacts_skipped: u32,
    pub artifacts_errored: u32,
    pub agents_scanned: u32,
    pub detector_version: u32,
    #[serde(default)]
    pub scanned_at: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serde_strings_are_pinned() {
        assert_eq!(
            serde_json::to_string(&FindingCategory::HiddenUnicode).unwrap(),
            "\"hidden-unicode\""
        );
        assert_eq!(
            serde_json::to_string(&FindingCategory::BroadToolGrant).unwrap(),
            "\"broad-tool-grant\""
        );
        assert_eq!(
            serde_json::to_string(&FindingCategory::PreTrustRce).unwrap(),
            "\"pre-trust-rce\""
        );
        assert_eq!(
            serde_json::to_string(&VerdictLevel::NotScanned).unwrap(),
            "\"not-scanned\""
        );
        assert_eq!(serde_json::to_string(&Severity::High).unwrap(), "\"high\"");
    }

    #[test]
    fn rollup_prefers_highest_severity() {
        let red = SecurityVerdict::from_findings(vec![
            Finding {
                id: "a".into(),
                severity: Severity::Warn,
                category: FindingCategory::Secret,
                message: "x".into(),
                span: None,
                snippet: None,
            },
            Finding {
                id: "b".into(),
                severity: Severity::Critical,
                category: FindingCategory::InvalidUtf8,
                message: "y".into(),
                span: None,
                snippet: None,
            },
        ]);
        assert_eq!(red.level, VerdictLevel::Red);

        let yellow = SecurityVerdict::from_findings(vec![Finding {
            id: "c".into(),
            severity: Severity::Warn,
            category: FindingCategory::BroadToolGrant,
            message: "z".into(),
            span: None,
            snippet: None,
        }]);
        assert_eq!(yellow.level, VerdictLevel::Yellow);

        assert_eq!(
            SecurityVerdict::from_findings(vec![]).level,
            VerdictLevel::Green
        );
    }
}
