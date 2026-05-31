// @agent-context: artifact provenance. Captures where an artifact came from (repo,
// marketplace), who wrote it, whether it is signed, and how many known-malicious
// cross-reference hits it carries. This is the "where did this come from" half of the
// TRUST story — the SecurityVerdict is the "is it safe" half. Signing is not wired yet,
// so `signed` is always false today; the field exists so the frontend contract is stable.

use serde::{Deserialize, Serialize};

/// Provenance facts for a single artifact, normalized across agents.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    /// Source repository URL, if known (mirrors ArtifactMetadata.repository_url).
    pub repository_url: Option<String>,
    /// Marketplace slug the artifact was installed from (e.g. a Claude plugin cache name).
    pub marketplace: Option<String>,
    /// Declared author, if any (mirrors ArtifactMetadata.author).
    pub author: Option<String>,
    /// Whether the artifact is cryptographically signed. No signing yet -> always false.
    pub signed: bool,
    /// Count of known-malicious cross-reference findings stamped on this artifact.
    pub cross_ref_hits: u32,
}
