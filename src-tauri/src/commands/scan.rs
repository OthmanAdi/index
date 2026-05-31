// @agent-context: the scan IPC command. Runs the full filesystem scan + TRUST pass
// and returns the artifacts plus the aggregate report. Sync is fine for v1 (a typical
// machine has hundreds, not millions, of artifacts).

use serde::Serialize;

use crate::agents::registry::registry;
use crate::agents::scanner;
use crate::models::scan::ScanOutcome;

#[tauri::command]
pub fn scan_artifacts() -> Result<ScanOutcome, String> {
    // Free edition: the scan runs the full TRUST pass and returns the artifacts plus
    // the aggregate report. No policy stamping (Govern is an INDEX Pro pillar).
    scanner::scan_all()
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
