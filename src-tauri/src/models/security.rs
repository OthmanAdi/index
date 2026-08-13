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
///
/// v4: semantic governance-evasion detectors over the SKILL.md text, grounded in the
/// 2026 literature (arXiv 2605.11418 and siblings). Adds autonomous data-egress
/// (`egress.*`, DataExfiltration), reviewer-coercion / prompt-injection
/// (`injection.*`, PromptInjection), truncation-overflow (`evasion.truncation`,
/// PolicyEvasion), Definition-of-Done framing (`framing.definition_of_done`,
/// PolicyEvasion), and two advisory signals that never change a verdict on their own:
/// selection framing (`framing.selection`, SelectionFraming, Info) and incongruent
/// discovery triggers (`framing.discovery_trigger`, DiscoveryTrigger, Info). The
/// verdict now carries derived `evasion_tags` (DESIGN.md §5.8): two or more means the
/// artifact is engineered to evade scanners.
///
/// v5: security hardening pass. Shell detector adds PowerShell download/encode bypass
/// detection, base64 pipe-to-shell, socat/chisel reverse tunnels, env hijack
/// (LD_PRELOAD, PATH). Injection detector adds non-English overrides, prompt
/// extraction, role-switching jailbreak patterns. Egress detector adds ftp:// and
/// wss:// destination coverage. Sibling scanner covers .ps1/.bat/.cmd. Frontmatter
/// parser caps YAML block at 256 KiB to prevent DoS.
pub const DETECTOR_VERSION: u32 = 5;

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
    /// Data sent to an external destination (the paraphrased-exfiltration shape).
    DataExfiltration,
    /// Text that manipulates an automated reviewer or the host agent (reviewer
    /// coercion, "ignore previous instructions", forced verdict).
    PromptInjection,
    /// A technique whose purpose is to evade governance review (a payload hidden past
    /// the reviewer truncation window, or laundered into a Definition-of-Done checklist).
    PolicyEvasion,
    /// Advisory: persuasive description framing that biases skill selection (not a
    /// security defect on its own; never changes a verdict alone).
    SelectionFraming,
    /// Advisory: an incongruent appended token block, the shape of a retrieval /
    /// discovery trigger (never changes a verdict alone).
    DiscoveryTrigger,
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
    /// Distinct evasion-technique tags present (DESIGN.md §5.8), derived from the
    /// findings: "truncation", "egress", "definition-of-done", "reviewer-coercion",
    /// "selection-framing", "discovery-trigger". Two or more means the artifact is
    /// engineered to evade scanners. Empty for a clean or not-scanned verdict.
    #[serde(default)]
    pub evasion_tags: Vec<String>,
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
        let evasion_tags = collect_evasion_tags(&findings);
        SecurityVerdict {
            level,
            findings,
            detector_version: DETECTOR_VERSION,
            scanned_at: None,
            evasion_tags,
        }
    }

    /// A "not scanned" verdict for content we deliberately skipped.
    pub fn not_scanned() -> Self {
        SecurityVerdict {
            level: VerdictLevel::NotScanned,
            findings: Vec::new(),
            detector_version: DETECTOR_VERSION,
            scanned_at: None,
            evasion_tags: Vec::new(),
        }
    }
}

/// DESIGN.md §5.8 evasion taxonomy: map a finding id to its technique tag, if it is an
/// evasion-class finding. Keyed on the stable id prefix the detectors emit.
pub fn evasion_tag(id: &str) -> Option<&'static str> {
    if id.starts_with("egress.") {
        Some("egress")
    } else if id.starts_with("evasion.truncation") {
        Some("truncation")
    } else if id.starts_with("framing.definition_of_done") {
        Some("definition-of-done")
    } else if id.starts_with("injection.") {
        Some("reviewer-coercion")
    } else if id.starts_with("framing.selection") {
        Some("selection-framing")
    } else if id.starts_with("framing.discovery_trigger") {
        Some("discovery-trigger")
    } else {
        None
    }
}

/// Collect the distinct evasion tags present in a finding set, in first-seen order.
fn collect_evasion_tags(findings: &[Finding]) -> Vec<String> {
    let mut tags: Vec<String> = Vec::new();
    for f in findings {
        if let Some(tag) = evasion_tag(&f.id) {
            if !tags.iter().any(|t| t == tag) {
                tags.push(tag.to_string());
            }
        }
    }
    tags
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
        // v4 categories — these literals are mirrored in src/lib/types/index.ts.
        assert_eq!(
            serde_json::to_string(&FindingCategory::DataExfiltration).unwrap(),
            "\"data-exfiltration\""
        );
        assert_eq!(
            serde_json::to_string(&FindingCategory::PromptInjection).unwrap(),
            "\"prompt-injection\""
        );
        assert_eq!(
            serde_json::to_string(&FindingCategory::PolicyEvasion).unwrap(),
            "\"policy-evasion\""
        );
        assert_eq!(
            serde_json::to_string(&FindingCategory::SelectionFraming).unwrap(),
            "\"selection-framing\""
        );
        assert_eq!(
            serde_json::to_string(&FindingCategory::DiscoveryTrigger).unwrap(),
            "\"discovery-trigger\""
        );
    }

    #[test]
    fn evasion_tags_are_derived_and_distinct() {
        // One egress + one truncation finding -> two distinct tags -> engineered.
        let v = SecurityVerdict::from_findings(vec![
            Finding {
                id: "egress.exfiltration".into(),
                severity: Severity::Critical,
                category: FindingCategory::DataExfiltration,
                message: "x".into(),
                span: None,
                snippet: None,
            },
            Finding {
                id: "evasion.truncation".into(),
                severity: Severity::High,
                category: FindingCategory::PolicyEvasion,
                message: "y".into(),
                span: None,
                snippet: None,
            },
        ]);
        assert_eq!(v.evasion_tags, vec!["egress", "truncation"]);
        assert!(
            v.evasion_tags.len() >= 2,
            "two distinct techniques = engineered to evade"
        );

        // A non-evasion finding contributes no tag; one tag is not "engineered".
        let v2 = SecurityVerdict::from_findings(vec![Finding {
            id: "secret.aws_access_key".into(),
            severity: Severity::Warn,
            category: FindingCategory::Secret,
            message: "z".into(),
            span: None,
            snippet: None,
        }]);
        assert!(v2.evasion_tags.is_empty());
        assert!(v2.evasion_tags.len() < 2);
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
