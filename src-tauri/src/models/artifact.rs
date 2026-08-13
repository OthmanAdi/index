// @agent-context: the universal artifact model. One shape for every agent's skills,
// commands, hooks, rules, and config entries. The frontend only ever sees this shape —
// never an agent-specific format. The TRUST verdict rides along on `security`.

use serde::{Deserialize, Serialize};

use super::policy::PolicyState;
use super::provenance::Provenance;
use super::security::SecurityVerdict;

/// Broad artifact classes INDEX scans across agents.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactType {
    Skill,
    Command,
    Hook,
    Rule,
    Mcp,
    Config,
    Other,
}

/// Where an artifact lives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    /// User-level (~/.{agent}/...), available everywhere.
    Global,
    /// Project-level (.{agent}/... inside a repo).
    Project,
}

/// Frontmatter / config metadata, normalized across formats. All optional because
/// different agents expose different fields.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactMetadata {
    pub version: Option<String>,
    pub author: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    /// Tool restrictions (e.g. Claude `allowed-tools`). Security-relevant.
    pub allowed_tools: Option<String>,
    /// Hook event name for hook artifacts (e.g. PreToolUse).
    pub hook_event: Option<String>,
    /// The command a hook runs — the security-relevant payload.
    pub hook_command: Option<String>,
    /// Detected source repository, if any (P1 provenance).
    pub repository_url: Option<String>,
}

/// The universal artifact record returned to the UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Artifact {
    /// Stable id: "{agentId}:{pathHash12}".
    pub id: String,
    pub name: String,
    pub description: String,
    pub artifact_type: ArtifactType,
    /// Agent slug (e.g. "claude-code").
    pub agent_id: String,
    /// Human display name (e.g. "Claude Code").
    pub agent_name: String,
    pub file_path: String,
    pub scope: Scope,
    #[serde(default)]
    pub metadata: ArtifactMetadata,
    /// Static security verdict, stamped during the scan. None = not scanned.
    #[serde(default)]
    pub security: Option<SecurityVerdict>,
    /// Where this artifact came from (repo, marketplace, author). None until detected.
    #[serde(default)]
    pub provenance: Option<Provenance>,
    /// Team-policy decision for this artifact. None until the policy engine runs.
    #[serde(default)]
    pub policy_state: Option<PolicyState>,
}
