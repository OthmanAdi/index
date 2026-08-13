// @agent-context: PRECISION IPC surface — "task -> minimal vetted skill set".
//   precision_translate() reduces over the artifacts of the LAST completed scan_artifacts
//   run (cached below), keeping only Skills that are NOT Red (the vetted, trusted pool —
//   Green/Yellow/NotScanned and not-yet-scanned all stay; only untrusted Red is excluded),
//   tokenizing each, then running the deterministic greedy set-cover over the task tokens.
//   The headline metric is the reduction: selected.len vs total_skills (the vetted pool).
//   est_tokens is a rough char/4 heuristic — token_label is "estimate" because there is NO
//   exact tokenizer for Claude or the local model here; we stay honest rather than pretend
//   precision we do not have.

use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::agents::scanner::scan_all;
use crate::models::artifact::{Artifact, ArtifactType};
use crate::models::security::VerdictLevel;
use crate::precision::setcover::{self, Candidate};

/// Artifacts of the last COMPLETED scan_artifacts run. Staleness is deliberate:
/// PRECISION answers against the last scan the user ran, matching what the TRUST view
/// shows. Only a completed scan_artifacts call writes here.
fn last_scan_cache() -> &'static Mutex<Option<Vec<Artifact>>> {
    static CACHE: OnceLock<Mutex<Option<Vec<Artifact>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

/// Store a completed real scan's artifacts for later precision_translate calls.
pub(crate) fn store_last_scan(artifacts: &[Artifact]) {
    let mut guard = match last_scan_cache().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    *guard = Some(artifacts.to_vec());
}

/// One skill the reducer kept, with the (non-overlapping) task tokens it contributes.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrecisionSkill {
    pub id: String,
    pub name: String,
    pub description: String,
    /// Task tokens THIS skill is responsible for covering (marginal, sorted, no overlap
    /// with earlier-selected skills). Summing these across skills never double-counts.
    pub covered_tokens: Vec<String>,
}

/// The full reduction result returned to the UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrecisionResult {
    pub task: String,
    pub selected: Vec<PrecisionSkill>,
    /// Size of the vetted pool the selection was reduced FROM (the denominator).
    pub total_skills: usize,
    pub task_token_count: usize,
    /// Distinct task tokens actually covered by the selection (<= task_token_count;
    /// greedy can stop with task tokens no skill covers).
    pub covered_count: usize,
    /// Rough char/4 token estimate for the selected skills' name+description.
    pub est_tokens: usize,
    /// Always "estimate" — no exact tokenizer for Claude/local is available here.
    pub token_label: String,
}

/// Pure reduction core over an in-memory artifact list (the test seam).
fn translate_over(artifacts: &[Artifact], task: &str) -> PrecisionResult {
    // Build the vetted candidate pool: Skills only, excluding untrusted (Red) artifacts.
    // None / Green / Yellow / NotScanned all stay — only an explicit Red verdict is cut.
    let mut candidates: Vec<Candidate> = Vec::new();
    for artifact in artifacts {
        if artifact.artifact_type != ArtifactType::Skill {
            continue;
        }
        let is_red = matches!(
            &artifact.security,
            Some(v) if v.level == VerdictLevel::Red
        );
        if is_red {
            continue;
        }
        let tags = match &artifact.metadata.tags {
            Some(t) => t.join(" "),
            None => String::new(),
        };
        let blob = format!("{} {} {}", artifact.name, artifact.description, tags);
        candidates.push(Candidate {
            id: artifact.id.clone(),
            name: artifact.name.clone(),
            tokens: setcover::tokenize(&blob),
        });
    }

    let total_skills = candidates.len();
    let task_tokens = setcover::tokenize(task);
    let task_token_count = task_tokens.len();

    let idxs = setcover::minimal_cover(&task_tokens, &candidates);

    // Replay the greedy to attribute each task token to exactly ONE selected skill
    // (marginal coverage), so covered_count never double-counts an overlapping token.
    let mut remaining = task_tokens.clone();
    let mut selected: Vec<PrecisionSkill> = Vec::new();
    let mut est_tokens: usize = 0;
    let mut covered_count: usize = 0;

    for &i in &idxs {
        let cand = match candidates.get(i) {
            Some(c) => c,
            None => continue,
        };
        // Marginal: tokens this skill covers that no earlier-selected skill already did.
        let mut covered_tokens: Vec<String> = cand
            .tokens
            .iter()
            .filter(|t| remaining.contains(*t))
            .cloned()
            .collect();
        covered_tokens.sort();
        for t in &covered_tokens {
            remaining.remove(t);
        }
        covered_count += covered_tokens.len();

        // Pull the source artifact for name/description (id is the stable join key).
        let (name, description) = artifacts
            .iter()
            .find(|a| a.id == cand.id)
            .map(|a| (a.name.clone(), a.description.clone()))
            .unwrap_or_else(|| (cand.name.clone(), String::new()));

        // Rough char/4 token estimate (byte length is fine for an honest estimate).
        est_tokens += (name.len() + description.len()) / 4;

        selected.push(PrecisionSkill {
            id: cand.id.clone(),
            name,
            description,
            covered_tokens,
        });
    }

    PrecisionResult {
        task: task.to_string(),
        selected,
        total_skills,
        task_token_count,
        covered_count,
        est_tokens,
        token_label: "estimate".to_string(),
    }
}

/// Reduce a free-text task to the minimal set of vetted (non-Red) skills that cover it.
#[tauri::command]
pub async fn precision_translate(task: String) -> Result<PrecisionResult, String> {
    // The fallback path walks the whole filesystem; spawn_blocking keeps the IPC
    // dispatcher responsive while it runs.
    tauri::async_runtime::spawn_blocking(move || {
        {
            let guard = match last_scan_cache().lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if let Some(artifacts) = guard.as_ref() {
                return Ok(translate_over(artifacts, &task));
            }
        }
        // No scan has completed this session: fall back to one fresh walk. The result
        // is NOT cached — only scan_artifacts populates the cache, so PRECISION never
        // silently diverges from a TRUST view the user has actually seen.
        let outcome = scan_all()?;
        Ok(translate_over(&outcome.artifacts, &task))
    })
    .await
    .map_err(|e| format!("precision task failed: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::artifact::{ArtifactMetadata, Scope};
    use crate::models::security::SecurityVerdict;

    fn skill(id: &str, name: &str, description: &str, level: Option<VerdictLevel>) -> Artifact {
        Artifact {
            id: id.to_string(),
            name: name.to_string(),
            description: description.to_string(),
            artifact_type: ArtifactType::Skill,
            agent_id: "test".to_string(),
            agent_name: "Test Agent".to_string(),
            file_path: format!("/tmp/{name}/SKILL.md"),
            scope: Scope::Global,
            metadata: ArtifactMetadata::default(),
            security: level.map(|l| SecurityVerdict {
                level: l,
                findings: Vec::new(),
                detector_version: 0,
                scanned_at: None,
                evasion_tags: Vec::new(),
            }),
            provenance: None,
            policy_state: None,
        }
    }

    #[test]
    fn red_skills_are_excluded_from_the_pool() {
        let artifacts = vec![
            skill(
                "t:1",
                "deploy-helper",
                "deploy the app to production",
                Some(VerdictLevel::Green),
            ),
            skill(
                "t:2",
                "evil-deploy",
                "deploy the app to production",
                Some(VerdictLevel::Red),
            ),
            skill("t:3", "docs-writer", "write documentation pages", None),
        ];
        let result = translate_over(&artifacts, "deploy the app");
        // Red is cut from the denominator AND can never be selected.
        assert_eq!(result.total_skills, 2);
        assert!(result.selected.iter().all(|s| s.id != "t:2"));
        assert!(result.selected.iter().any(|s| s.id == "t:1"));
    }

    #[test]
    fn coverage_replay_never_double_counts_tokens() {
        let artifacts = vec![
            skill(
                "t:1",
                "alpha",
                "format code and run tests",
                Some(VerdictLevel::Green),
            ),
            skill(
                "t:2",
                "beta",
                "run tests and lint files",
                Some(VerdictLevel::Yellow),
            ),
        ];
        let result = translate_over(&artifacts, "format code, run tests, lint files");
        assert!(result.covered_count <= result.task_token_count);
        // Marginal attribution: no token appears under two selected skills.
        let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
        for s in &result.selected {
            for t in &s.covered_tokens {
                assert!(seen.insert(t.as_str()), "token {t} attributed twice");
            }
        }
        assert_eq!(result.covered_count, seen.len());
    }

    #[test]
    fn empty_pool_yields_empty_selection() {
        let result = translate_over(&[], "anything at all");
        assert_eq!(result.total_skills, 0);
        assert!(result.selected.is_empty());
        assert_eq!(result.covered_count, 0);
        assert_eq!(result.token_label, "estimate");
    }
}
