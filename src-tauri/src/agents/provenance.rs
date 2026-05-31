// @agent-context: provenance detector. Given an artifact's path, its parsed metadata,
// and the security findings already produced by the TRUST detectors, derive a
// Provenance record. Pure and side-effect-free: it only reads what it is handed, never
// touches the filesystem. The marketplace heuristic recognizes the Claude plugin cache
// layout (".../plugins/cache/<marketplace>/...") and lifts the <marketplace> segment.
// cross_ref_hits counts KnownMalicious findings so the UI can flag installed-from-bad-feed
// artifacts without re-running the cross-reference detector.

use std::path::Path;

use crate::models::artifact::ArtifactMetadata;
use crate::models::provenance::Provenance;
use crate::models::security::{Finding, FindingCategory};

/// Path segment that precedes a marketplace name in the Claude plugin cache layout.
const PLUGIN_CACHE_ANCHOR: &str = "cache";
const PLUGINS_DIR: &str = "plugins";

/// Build a Provenance record from a path, its metadata, and prior security findings.
pub fn detect(path: &Path, metadata: &ArtifactMetadata, findings: &[Finding]) -> Provenance {
    let marketplace = marketplace_from_path(path);

    let cross_ref_hits = findings
        .iter()
        .filter(|f| matches!(f.category, FindingCategory::KnownMalicious))
        .count() as u32;

    Provenance {
        repository_url: metadata.repository_url.clone(),
        marketplace,
        author: metadata.author.clone(),
        signed: false,
        cross_ref_hits,
    }
}

/// Lift the `<marketplace>` segment out of a `.../plugins/cache/<marketplace>/...` path.
/// Returns None when the path does not match the Claude plugin cache layout.
fn marketplace_from_path(path: &Path) -> Option<String> {
    let segments: Vec<String> = path
        .components()
        .filter_map(|c| c.as_os_str().to_str().map(|s| s.to_string()))
        .collect();

    // Find a "plugins" segment immediately followed by "cache", then take the next.
    for i in 0..segments.len() {
        if segments[i] == PLUGINS_DIR
            && segments.get(i + 1).map(|s| s.as_str()) == Some(PLUGIN_CACHE_ANCHOR)
        {
            if let Some(mkt) = segments.get(i + 2) {
                if !mkt.trim().is_empty() {
                    return Some(mkt.clone());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::security::{Finding, FindingCategory, Severity};

    fn meta() -> ArtifactMetadata {
        let mut m = ArtifactMetadata::default();
        m.author = Some("ada".to_string());
        m.repository_url = Some("https://github.com/ada/skills".to_string());
        m
    }

    fn malicious_finding() -> Finding {
        Finding {
            id: "crossref.known_name".to_string(),
            severity: Severity::Critical,
            category: FindingCategory::KnownMalicious,
            message: "known bad".to_string(),
            span: None,
            snippet: None,
        }
    }

    #[test]
    fn plugin_cache_path_yields_marketplace() {
        let path = Path::new(
            "/home/ada/.claude/plugins/cache/acme-market/some-skill/SKILL.md",
        );
        let p = detect(path, &meta(), &[]);
        assert_eq!(p.marketplace.as_deref(), Some("acme-market"));
        assert_eq!(p.author.as_deref(), Some("ada"));
        assert_eq!(
            p.repository_url.as_deref(),
            Some("https://github.com/ada/skills")
        );
        assert!(!p.signed);
        assert_eq!(p.cross_ref_hits, 0);
    }

    #[test]
    fn non_cache_path_has_no_marketplace() {
        let path = Path::new("/home/ada/.claude/skills/some-skill/SKILL.md");
        let p = detect(path, &ArtifactMetadata::default(), &[]);
        assert_eq!(p.marketplace, None);
    }

    #[test]
    fn known_malicious_finding_bumps_cross_ref_hits() {
        let path = Path::new("/home/ada/.claude/skills/x/SKILL.md");
        let findings = vec![malicious_finding(), malicious_finding()];
        let p = detect(path, &ArtifactMetadata::default(), &findings);
        assert_eq!(p.cross_ref_hits, 2);
    }

    #[test]
    fn non_malicious_findings_do_not_count() {
        let path = Path::new("/home/ada/.claude/skills/x/SKILL.md");
        let finding = Finding {
            id: "secrets.aws".to_string(),
            severity: Severity::High,
            category: FindingCategory::Secret,
            message: "secret".to_string(),
            span: None,
            snippet: None,
        };
        let p = detect(path, &ArtifactMetadata::default(), &[finding]);
        assert_eq!(p.cross_ref_hits, 0);
    }
}
