//! Provider-specific candidate classification.
//!
//! The interface is deliberately filesystem-only. It has no HTTP client, update check,
//! upload callback, or model-download seam.

mod claude;
mod codex;

pub use claude::ClaudeProvider;
pub use codex::CodexProvider;

use std::path::Path;

use super::model::{ProviderId, SessionClass};

pub trait HistoryProvider: Send + Sync {
    fn classify(&self, source_root: &Path, candidate: &Path) -> SessionClass;
}

#[derive(Debug, Clone, Copy)]
struct ConservativeParentProvider;

impl HistoryProvider for ConservativeParentProvider {
    fn classify(&self, source_root: &Path, candidate: &Path) -> SessionClass {
        if candidate.strip_prefix(source_root).is_ok() {
            SessionClass::Parent
        } else {
            SessionClass::Orphan
        }
    }
}

pub fn implemented_provider(provider_id: ProviderId) -> Option<Box<dyn HistoryProvider>> {
    match provider_id {
        ProviderId::Claude => Some(Box::new(ClaudeProvider)),
        ProviderId::Codex => Some(Box::new(CodexProvider)),
        ProviderId::Gemini
        | ProviderId::VsCode
        | ProviderId::Copilot
        | ProviderId::OpenCode
        | ProviderId::Cline
        | ProviderId::Roo
        | ProviderId::Kilo
        | ProviderId::Continue => Some(Box::new(ConservativeParentProvider)),
        ProviderId::Cursor => None,
    }
}
