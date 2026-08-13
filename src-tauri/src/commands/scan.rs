// @agent-context: the scan IPC command. Runs the full filesystem scan + TRUST pass
// and returns the artifacts plus the aggregate report. The walk runs inside
// tauri::async_runtime::spawn_blocking so a huge workspace never blocks IPC dispatch;
// invoke() on the frontend is transparent to the async signature.

use serde::Serialize;

use super::govern;
use crate::agents::registry::registry;
use crate::agents::scanner;
use crate::models::policy;
use crate::models::scan::ScanOutcome;

/// Normal Scan response. `artifacts` and `report` remain at their existing top-level
/// wire locations; `discovery` is the coverage evidence from that exact traversal.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanArtifactsSnapshot {
    #[serde(flatten)]
    pub outcome: ScanOutcome,
    pub discovery: scanner::DiscoveryReport,
}

#[tauri::command]
pub async fn scan_artifacts() -> Result<ScanArtifactsSnapshot, String> {
    tauri::async_runtime::spawn_blocking(|| {
        let mut scanned = scanner::scan_all_with_discovery()?;
        // GOVERN: stamp each artifact's policy_state from the local team policy + vetted set.
        // Policy persistence is security state. Once initialized, deletion, corruption,
        // or an integrity mismatch aborts the scan instead of silently substituting the
        // permissive `Off` default and reporting artifacts as Allowed.
        // The state read can recover or migrate legacy GOVERN data and append
        // audit evidence, so it shares GOVERN_MUTATION_LOCK with every other
        // stateful GOVERN path.  Release it before the expensive traversal
        // result is evaluated.
        let (team_policy, vetted) = require_policy_for_scan(govern::load_policy_state_for_scan())?;
        // O(1) allow/deny membership for the per-artifact loop, built once per scan.
        let index = policy::PolicyIndex::build(&team_policy);
        for artifact in &mut scanned.outcome.artifacts {
            artifact.policy_state = Some(policy::evaluate(
                artifact.security.as_ref(),
                &artifact.id,
                &team_policy,
                &index,
                &vetted,
            ));
        }
        // The completed machine scan feeds the PRECISION cache so translate answers
        // against exactly what the UI shows.
        super::precision::store_last_scan(&scanned.outcome.artifacts);
        Ok(ScanArtifactsSnapshot {
            outcome: scanned.outcome,
            discovery: scanned.discovery,
        })
    })
    .await
    .map_err(|e| format!("scan task failed: {e}"))?
}

fn require_policy_for_scan(
    loaded: Result<(policy::TeamPolicy, std::collections::HashSet<String>), String>,
) -> Result<(policy::TeamPolicy, std::collections::HashSet<String>), String> {
    loaded.map_err(|error| format!("scan blocked because policy state is unavailable: {error}"))
}

/// Explain every global/project discovery root and installation probe without changing
/// the existing artifact-scan contract.
#[tauri::command]
pub async fn scan_discovery_report() -> Result<scanner::DiscoveryReport, String> {
    tauri::async_runtime::spawn_blocking(scanner::discovery_report)
        .await
        .map_err(|error| format!("discovery report task failed: {error}"))?
}

/// Lightweight agent roster (id + display name + brand color) for the UI, so the
/// frontend renders agent chips from the backend registry instead of a hardcoded map.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentInfo {
    pub id: String,
    pub name: String,
    pub color: String,
}

#[tauri::command]
pub fn list_agents() -> Vec<AgentInfo> {
    registry()
        .iter()
        .map(|s| AgentInfo {
            id: s.id.to_string(),
            name: s.name.to_string(),
            color: s.color.to_string(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_integrity_error_never_falls_back_to_off() {
        let error = require_policy_for_scan(Err("integrity mismatch".to_string()))
            .expect_err("policy failure must abort scan");
        assert!(error.contains("scan blocked"));
        assert!(error.contains("integrity mismatch"));
    }
}
