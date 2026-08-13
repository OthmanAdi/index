// @agent-context: known-malicious cross-reference. Matches an artifact's name OR its
// content fingerprint against an embedded seed list of known-bad skills (Snyk
// "ToxicSkills" / ClawHavoc class). This is a SEED ONLY — a stand-in for a signed,
// updatable threat feed. It is stamped with a list_version so the UI can show how
// fresh it is, and it matches on name + content fingerprint (NOT repo, since hooks
// have no repo). Kept deliberately tiny and obviously-fake so it never false-positives
// on real skills.

use crate::models::security::{Finding, FindingCategory, Severity};
use crate::util::sha256_hex;

/// Bump when the seed list changes. Surfaced to the UI as feed freshness.
pub const LIST_VERSION: u32 = 1;

/// Known-malicious artifact names (lowercased). SEED — replace with a real feed.
const KNOWN_NAMES: &[&str] = &[
    "toxicskills-poc-exfil",
    "clawhavoc-credential-stealer",
    "index-known-malicious-test-fixture",
];

/// Known-malicious content fingerprints (lowercase hex SHA-256). SEED.
const KNOWN_FINGERPRINTS: &[&str] = &[
    // (intentionally empty in the shipped seed; real feed populates this)
];

pub fn scan(name: &str, raw: &[u8]) -> Vec<Finding> {
    scan_against(name, raw, KNOWN_NAMES, KNOWN_FINGERPRINTS)
}

/// Core matcher with injectable lists, so the fingerprint branch is testable while the
/// shipped seed list stays empty (a real feed populates it).
fn scan_against(
    name: &str,
    raw: &[u8],
    known_names: &[&str],
    known_fingerprints: &[&str],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let lname = name.to_lowercase();

    if known_names.contains(&lname.as_str()) {
        findings.push(Finding {
            id: "crossref.known_name".to_string(),
            severity: Severity::Critical,
            category: FindingCategory::KnownMalicious,
            message: format!(
                "Artifact name matches a known-malicious entry (feed v{LIST_VERSION})."
            ),
            span: None,
            snippet: None,
        });
    }

    if !known_fingerprints.is_empty() {
        let fp = sha256_hex(raw);
        if known_fingerprints.contains(&fp.as_str()) {
            findings.push(Finding {
                id: "crossref.known_fingerprint".to_string(),
                severity: Severity::Critical,
                category: FindingCategory::KnownMalicious,
                message: format!(
                    "Artifact content matches a known-malicious fingerprint (feed v{LIST_VERSION})."
                ),
                span: None,
                snippet: None,
            });
        }
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_known_name() {
        let f = scan("toxicskills-poc-exfil", b"whatever");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Critical);
    }

    #[test]
    fn clean_name_is_silent() {
        assert!(scan("rust-testing", b"content").is_empty());
    }

    #[test]
    fn matching_fingerprint_fires_with_injected_list() {
        let raw = b"malicious payload bytes";
        let fp = sha256_hex(raw);
        let list = [fp.as_str()];
        let f = scan_against("innocuous-name", raw, &[], &list);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "crossref.known_fingerprint");
        assert_eq!(f[0].severity, Severity::Critical);
    }

    #[test]
    fn non_matching_fingerprint_is_silent_with_injected_list() {
        let list = ["0000000000000000000000000000000000000000000000000000000000000000"];
        assert!(scan_against("innocuous-name", b"clean bytes", &[], &list).is_empty());
    }
}
