// @agent-context: the TRUST pillar entry point. scan_artifact() runs every detector
// over RAW bytes (never a lossy decode — bidi/zero-width bytes must survive) and rolls
// the findings up into one SecurityVerdict.
//
// Detectors:
//   unicode  — hidden bidi / zero-width / invisible-tag chars (the "Rules File Backdoor")
//   secrets  — leaked credentials in config/skill text
//   shell    — dangerous shell in hook commands + over-broad tool grants
//   crossref — name/fingerprint match against a known-malicious seed list

pub mod crossref;
pub mod secrets;
pub mod shell;
pub mod unicode;

use crate::models::security::{Finding, FindingCategory, Severity, SecurityVerdict};
use crate::util::now_unix;

/// Run all detectors over one artifact's raw bytes (+ any shell-bearing strings
/// such as hook commands / allowed-tools) and produce a stamped verdict.
pub fn scan_artifact(raw: &[u8], name: &str, shell_strings: &[String], is_hook: bool) -> SecurityVerdict {
    let mut findings: Vec<Finding> = Vec::new();

    match std::str::from_utf8(raw) {
        Ok(text) => {
            findings.extend(unicode::scan(text));
            findings.extend(secrets::scan(text));
        }
        Err(_) => {
            // Cannot be safely inspected as text — surface it loudly rather than drop it.
            findings.push(Finding {
                id: "utf8.invalid".to_string(),
                severity: Severity::Critical,
                category: FindingCategory::InvalidUtf8,
                message: "File is not valid UTF-8 and cannot be safely inspected.".to_string(),
                span: None,
                snippet: None,
            });
            let lossy = String::from_utf8_lossy(raw);
            findings.extend(secrets::scan(&lossy));
        }
    }

    // Hook command strings run at load / pre-trust time, so they get the stricter
    // CVE-2025-59536 escalation; generic tool-grant strings use the base ruleset.
    if is_hook {
        findings.extend(shell::scan_hooks(shell_strings));
    } else {
        findings.extend(shell::scan(shell_strings));
    }
    findings.extend(crossref::scan(name, raw));

    let mut verdict = SecurityVerdict::from_findings(findings);
    verdict.scanned_at = Some(now_unix());
    verdict
}
