// @agent-context: the filesystem scanner. For every agent in the registry it globs the
// configured paths, reads RAW bytes (lossless — the security path must see real bytes),
// parses metadata, runs the TRUST detectors, and stamps a SecurityVerdict on each
// artifact. Claude settings.json files are expanded into per-hook artifacts. Results
// are deduped by absolute path and rolled into an aggregate TrustReport.

use std::collections::HashMap;
use std::path::Path;

use crate::agents::provenance;
use crate::agents::registry::{registry, GlobSpec};
use crate::detection::{sibling, trust};
use crate::models::artifact::{Artifact, ArtifactMetadata, ArtifactType, Scope};
use crate::models::scan::ScanOutcome;
use crate::models::security::{SecurityVerdict, TrustCounts, TrustReport, VerdictLevel};
use crate::parsers::{claude_hooks, frontmatter};
use crate::util::{now_unix, sha256_hex};

/// Files larger than this are recorded as skipped rather than scanned.
const MAX_FILE_BYTES: usize = 2_000_000;

pub fn scan_all() -> Result<ScanOutcome, String> {
    let home = dirs::home_dir().ok_or_else(|| "could not resolve home directory".to_string())?;
    let home = home.to_string_lossy().to_string();

    let mut by_path: HashMap<String, Artifact> = HashMap::new();
    let mut hook_artifacts: Vec<Artifact> = Vec::new();
    let mut skipped = 0u32;
    let mut errored = 0u32;
    let mut agents_seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    for spec in registry() {
        for glob_spec in &spec.globs {
            let pattern = glob_spec
                .pattern
                .replace("$HOME", &home)
                .replace('\\', "/");

            let entries = match glob::glob(&pattern) {
                Ok(e) => e,
                Err(_) => continue,
            };

            for entry in entries {
                let path = match entry {
                    Ok(p) => p,
                    Err(_) => {
                        errored += 1;
                        continue;
                    }
                };
                if !path.is_file() {
                    continue;
                }
                let key = path.to_string_lossy().to_string();

                let raw = match std::fs::read(&path) {
                    Ok(r) => r,
                    Err(_) => {
                        errored += 1;
                        continue;
                    }
                };
                if raw.len() > MAX_FILE_BYTES {
                    // Surface an oversized file as a visible NotScanned row rather than
                    // dropping it silently — a 2MB+ laced file must not vanish.
                    if is_settings_file(&path) {
                        skipped += 1;
                    } else if !by_path.contains_key(&key) {
                        agents_seen.insert(spec.id.to_string());
                        by_path.insert(key, oversized_artifact(&path, glob_spec, spec.id, spec.name));
                    }
                    continue;
                }

                agents_seen.insert(spec.id.to_string());

                if is_settings_file(&path) {
                    let hooks = claude_hooks::parse(&path, &raw, spec.id, spec.name);
                    hook_artifacts.extend(hooks);
                    continue;
                }

                if by_path.contains_key(&key) {
                    continue;
                }
                let artifact = build_artifact(&path, &raw, glob_spec, spec.id, spec.name);
                by_path.insert(key, artifact);
            }
        }
    }

    let mut artifacts: Vec<Artifact> = by_path.into_values().collect();
    artifacts.extend(hook_artifacts);
    artifacts.sort_by(|a, b| {
        a.agent_name
            .cmp(&b.agent_name)
            .then_with(|| type_order(&a.artifact_type).cmp(&type_order(&b.artifact_type)))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    let report = build_report(&artifacts, agents_seen.len() as u32, skipped, errored);
    Ok(ScanOutcome { artifacts, report })
}

fn is_settings_file(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|f| f.to_str()),
        Some("settings.json") | Some("settings.local.json")
    )
}

fn build_artifact(
    path: &Path,
    raw: &[u8],
    glob_spec: &GlobSpec,
    agent_id: &str,
    agent_name: &str,
) -> Artifact {
    let lossy = String::from_utf8_lossy(raw);
    let doc = frontmatter::parse(&lossy);

    let name = doc
        .str("name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| derive_name(path, &glob_spec.artifact_type));

    let description = doc
        .str("description")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| frontmatter::first_line(&doc.body));

    let mut metadata = ArtifactMetadata::default();
    metadata.version = doc.str("version");
    metadata.author = doc.str("author");
    metadata.tags = doc.str_or_seq("tags");
    metadata.allowed_tools = doc.str("allowed-tools").or_else(|| doc.str("allowedTools"));

    let mut shell_strings: Vec<String> = Vec::new();
    if let Some(tools) = &metadata.allowed_tools {
        shell_strings.push(tools.clone());
    }

    let mut verdict = trust::scan_artifact(raw, &name, &shell_strings, false);

    // Bundled-payload scan: a SKILL.md's sibling scripts/reference files can carry the
    // real payload, so fold their findings into the parent skill's verdict.
    if matches!(glob_spec.artifact_type, ArtifactType::Skill) {
        let siblings = sibling::scan_siblings(path);
        if !siblings.is_empty() {
            let stamped = verdict.scanned_at;
            let mut all = std::mem::take(&mut verdict.findings);
            all.extend(siblings);
            verdict = SecurityVerdict::from_findings(all);
            verdict.scanned_at = stamped;
        }
    }

    let provenance = provenance::detect(path, &metadata, &verdict.findings);

    let id = format!(
        "{}:{}",
        agent_id,
        &sha256_hex(path.to_string_lossy().as_bytes())[..12]
    );

    Artifact {
        id,
        name,
        description,
        artifact_type: glob_spec.artifact_type.clone(),
        agent_id: agent_id.to_string(),
        agent_name: agent_name.to_string(),
        file_path: path.to_string_lossy().to_string(),
        scope: Scope::Global,
        metadata,
        security: Some(verdict),
        provenance: Some(provenance),
    }
}

/// A minimal NotScanned artifact for a file we deliberately skipped (e.g. oversized),
/// so it stays visible in the list instead of silently vanishing.
fn oversized_artifact(
    path: &Path,
    glob_spec: &GlobSpec,
    agent_id: &str,
    agent_name: &str,
) -> Artifact {
    let id = format!(
        "{}:{}",
        agent_id,
        &sha256_hex(path.to_string_lossy().as_bytes())[..12]
    );
    Artifact {
        id,
        name: derive_name(path, &glob_spec.artifact_type),
        description: "Skipped — file exceeds the scan size cap.".to_string(),
        artifact_type: glob_spec.artifact_type.clone(),
        agent_id: agent_id.to_string(),
        agent_name: agent_name.to_string(),
        file_path: path.to_string_lossy().to_string(),
        scope: Scope::Global,
        metadata: ArtifactMetadata::default(),
        security: Some(SecurityVerdict::not_scanned()),
        provenance: None,
    }
}

/// SKILL.md -> the skill's directory name; everything else -> the file stem.
fn derive_name(path: &Path, artifact_type: &ArtifactType) -> String {
    if matches!(artifact_type, ArtifactType::Skill) {
        if let Some(parent) = path.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()) {
            return parent.to_string();
        }
    }
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string()
}

fn type_order(t: &ArtifactType) -> u8 {
    match t {
        ArtifactType::Skill => 0,
        ArtifactType::Command => 1,
        ArtifactType::Hook => 2,
        ArtifactType::Rule => 3,
        ArtifactType::Mcp => 4,
        ArtifactType::Config => 5,
        ArtifactType::Other => 6,
    }
}

fn build_report(artifacts: &[Artifact], agents: u32, skipped: u32, errored: u32) -> TrustReport {
    let mut counts = TrustCounts::default();
    for a in artifacts {
        match a.security.as_ref().map(|v| v.level) {
            Some(VerdictLevel::Red) => counts.red += 1,
            Some(VerdictLevel::Yellow) => counts.yellow += 1,
            Some(VerdictLevel::Green) => counts.green += 1,
            _ => counts.not_scanned += 1,
        }
    }
    TrustReport {
        counts,
        artifacts_scanned: artifacts.len() as u32,
        artifacts_skipped: skipped,
        artifacts_errored: errored,
        agents_scanned: agents,
        detector_version: crate::models::security::DETECTOR_VERSION,
        scanned_at: Some(now_unix()),
    }
}

#[cfg(test)]
mod boot_smoke {
    use super::*;

    // @agent-context: real-filesystem boot smoke test. The unit suite runs on hand-built
    // fixtures and never touches the machine; this drives the exact integrated path the app
    // runs on launch (registry walk -> sibling scan -> provenance -> detectors -> report) over
    // the real home directory, so a boot-path panic or hard error surfaces here in CI/dev
    // instead of in front of a user on first run. Non-hermetic by design, hence `#[ignore]`.
    // Run it explicitly:
    //   cargo test --lib boot_smoke -- --ignored --nocapture
    #[test]
    #[ignore]
    fn scan_all_runs_over_real_home() {
        let outcome = scan_all().expect("scan_all must not error on the real machine");
        let r = &outcome.report;

        // The aggregate report must be internally consistent with the artifact list.
        assert_eq!(
            outcome.artifacts.len() as u32,
            r.artifacts_scanned,
            "report.artifacts_scanned must equal the number of artifacts returned"
        );
        let bucketed = r.counts.red + r.counts.yellow + r.counts.green + r.counts.not_scanned;
        assert_eq!(
            bucketed, r.artifacts_scanned,
            "every artifact must land in exactly one verdict bucket"
        );

        // TRUST never ships a blank row: every artifact carries a verdict.
        for a in &outcome.artifacts {
            assert!(
                a.security.is_some(),
                "artifact {} ({}) has no security verdict",
                a.id,
                a.file_path
            );
        }

        eprintln!(
            "boot scan ok: {} artifacts / {} agents (red {}, warn {}, clean {}, unscanned {}), skipped {}, errored {}, ruleset v{}",
            r.artifacts_scanned,
            r.agents_scanned,
            r.counts.red,
            r.counts.yellow,
            r.counts.green,
            r.counts.not_scanned,
            r.artifacts_skipped,
            r.artifacts_errored,
            r.detector_version,
        );
    }
}
