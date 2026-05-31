// @agent-context: the result of one full scan — the artifacts plus the aggregate
// trust report. Returned wholesale by the scan_artifacts IPC command.

use serde::{Deserialize, Serialize};

use super::artifact::Artifact;
use super::security::TrustReport;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanOutcome {
    pub artifacts: Vec<Artifact>,
    pub report: TrustReport,
}
