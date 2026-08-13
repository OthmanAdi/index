use std::path::{Component, Path};

use super::HistoryProvider;
use crate::observe::model::SessionClass;

#[derive(Debug, Clone, Copy)]
pub struct ClaudeProvider;

impl HistoryProvider for ClaudeProvider {
    fn classify(&self, source_root: &Path, candidate: &Path) -> SessionClass {
        classify_claude(source_root, candidate)
    }
}

pub fn classify_claude(source_root: &Path, candidate: &Path) -> SessionClass {
    let Ok(relative) = candidate.strip_prefix(source_root) else {
        return SessionClass::Orphan;
    };
    let components: Vec<String> = relative
        .components()
        .filter_map(|component| match component {
            Component::Normal(value) => Some(value.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect();

    // Canonical parent shape: projects/<encoded-project>/<session-uuid>.jsonl.
    if components.len() == 2 {
        return SessionClass::Parent;
    }

    let Some(subagents_at) = components.iter().position(|part| part == "subagents") else {
        return SessionClass::Orphan;
    };
    if components
        .iter()
        .skip(subagents_at + 1)
        .any(|part| part == "workflows")
    {
        SessionClass::Workflow
    } else {
        SessionClass::Child
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_parent_subagent_workflow_and_orphan_shapes() {
        let root = Path::new("/home/ada/.claude/projects");
        assert_eq!(
            classify_claude(root, &root.join("encoded-project/session.jsonl")),
            SessionClass::Parent
        );
        assert_eq!(
            classify_claude(
                root,
                &root.join("encoded-project/session/subagents/agent-a.jsonl")
            ),
            SessionClass::Child
        );
        assert_eq!(
            classify_claude(
                root,
                &root.join("encoded-project/session/subagents/workflows/wf-1/agent-a.jsonl")
            ),
            SessionClass::Workflow
        );
        assert_eq!(
            classify_claude(root, &root.join("encoded-project/unexpected/deep.jsonl")),
            SessionClass::Orphan
        );
        assert_eq!(
            classify_claude(root, Path::new("/elsewhere/session.jsonl")),
            SessionClass::Orphan
        );
    }
}
