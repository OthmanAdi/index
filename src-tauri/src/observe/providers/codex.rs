use std::path::Path;

use super::HistoryProvider;
use crate::observe::model::SessionClass;

#[derive(Debug, Clone, Copy)]
pub struct CodexProvider;

impl HistoryProvider for CodexProvider {
    fn classify(&self, source_root: &Path, candidate: &Path) -> SessionClass {
        classify_codex(source_root, candidate)
    }
}

pub fn classify_codex(source_root: &Path, candidate: &Path) -> SessionClass {
    if candidate.strip_prefix(source_root).is_ok() {
        // Codex rollouts are first-class task sessions. Agent relationships, when
        // present, are records inside a rollout rather than separate transcript files.
        SessionClass::Parent
    } else {
        SessionClass::Orphan
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollout_below_resolved_root_is_a_parent_session() {
        let root = Path::new("/home/ada/.codex/sessions");
        assert_eq!(
            classify_codex(root, &root.join("2026/07/29/rollout-a.jsonl")),
            SessionClass::Parent
        );
        assert_eq!(
            classify_codex(root, Path::new("/tmp/not-a-codex-rollout.jsonl")),
            SessionClass::Orphan
        );
    }
}
