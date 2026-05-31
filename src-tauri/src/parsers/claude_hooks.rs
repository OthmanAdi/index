// @agent-context: Claude settings.json hook parser. Hooks run arbitrary shell, often
// before the trust dialog (CVE-2025-59536), so they are the highest-severity artifact
// class. We expand each hook command into its own synthetic Hook artifact and scan the
// command string, so a single laced hook lights up red while its clean siblings stay
// green. A settings.json with no hooks yields nothing.

use std::path::Path;

use crate::agents::provenance;
use crate::detection::trust;
use crate::models::artifact::{Artifact, ArtifactMetadata, ArtifactType, Scope};
use crate::util::sha256_hex;

pub fn parse(path: &Path, raw: &[u8], agent_id: &str, agent_name: &str) -> Vec<Artifact> {
    let text = String::from_utf8_lossy(raw);
    let json: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };

    let hooks = match json.get("hooks").and_then(|h| h.as_object()) {
        Some(h) => h,
        None => return Vec::new(),
    };

    let path_str = path.to_string_lossy().to_string();
    let mut artifacts = Vec::new();
    let mut counter = 0usize;

    for (event, groups) in hooks {
        let Some(groups) = groups.as_array() else {
            continue;
        };
        for group in groups {
            let matcher = group.get("matcher").and_then(|m| m.as_str());
            let Some(inner) = group.get("hooks").and_then(|h| h.as_array()) else {
                continue;
            };
            for hook in inner {
                let Some(command) = hook.get("command").and_then(|c| c.as_str()) else {
                    continue;
                };
                counter += 1;

                let shell_strings = vec![command.to_string()];
                let name = match matcher {
                    Some(m) => format!("{event} [{m}] hook"),
                    None => format!("{event} hook"),
                };
                let verdict = trust::scan_artifact(command.as_bytes(), &name, &shell_strings, true);

                let mut metadata = ArtifactMetadata::default();
                metadata.hook_event = Some(event.clone());
                metadata.hook_command = Some(command.to_string());

                let provenance = provenance::detect(path, &metadata, &verdict.findings);

                let id = format!(
                    "{}:{}",
                    agent_id,
                    &sha256_hex(format!("{path_str}#{counter}").as_bytes())[..12]
                );

                artifacts.push(Artifact {
                    id,
                    name,
                    description: truncate(command, 160),
                    artifact_type: ArtifactType::Hook,
                    agent_id: agent_id.to_string(),
                    agent_name: agent_name.to_string(),
                    file_path: path_str.clone(),
                    scope: Scope::Global,
                    metadata,
                    security: Some(verdict),
                    provenance: Some(provenance),
                });
            }
        }
    }

    artifacts
}

fn truncate(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let head: String = s.chars().take(max).collect();
        format!("{head}…")
    }
}
