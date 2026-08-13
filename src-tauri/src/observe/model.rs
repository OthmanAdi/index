//! Stable data contract for local coding-agent history discovery.
//!
//! This module intentionally models paths and coverage, not message contents. Source
//! logs are read-only truth; consumers may derive disposable indexes from a frozen
//! manifest without copying transcript text into long-lived state.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderId {
    Claude,
    Codex,
    Gemini,
    VsCode,
    Cursor,
    Copilot,
    OpenCode,
    Cline,
    Roo,
    Kilo,
    Continue,
}

impl ProviderId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Gemini => "gemini",
            Self::VsCode => "vscode",
            Self::Cursor => "cursor",
            Self::Copilot => "copilot",
            Self::OpenCode => "opencode",
            Self::Cline => "cline",
            Self::Roo => "roo",
            Self::Kilo => "kilo",
            Self::Continue => "continue",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HostPlatform {
    Windows,
    MacOs,
    Linux,
}

impl HostPlatform {
    pub const fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HistoryFormat {
    JsonLines,
    Json,
    Sqlite,
    DirectoryTree,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RootOrigin {
    Default,
    EnvironmentOverride,
    IsolatedProof,
    Explicit,
    HistoryDerived,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SourceSupport {
    Implemented,
    DetectedUnsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SessionClass {
    Parent,
    Child,
    Workflow,
    Orphan,
    Unclassified,
}

impl SessionClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Parent => "parent",
            Self::Child => "child",
            Self::Workflow => "workflow",
            Self::Orphan => "orphan",
            Self::Unclassified => "unclassified",
        }
    }

    /// Workflow runs are child runs for the logical-run coverage invariant.
    pub const fn is_child(self) -> bool {
        matches!(self, Self::Child | Self::Workflow)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceCapabilities {
    /// The provider format contains an explicit, provider-native skill attribution.
    pub confirmed_skill_events: bool,
    /// Exact canonical skill paths or command references can be correlated.
    pub correlated_paths: bool,
    /// Working directories can be derived for project-root discovery.
    pub working_directories: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceDescriptor {
    pub provider_id: ProviderId,
    pub display_name: String,
    /// Version of the parser contract, not the upstream application version.
    pub parser_version: Option<u32>,
    pub support: SourceSupport,
    pub capabilities: EvidenceCapabilities,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum CandidateMatcher {
    Extension(String),
    FileName(String),
    /// The declared root itself is the only accepted candidate.
    ExactRootFile,
    /// Gemini CLI sessions only: `<project>/chats/session-*.json`.
    GeminiSession,
    /// Copilot CLI sessions only: `<session-id>/events.jsonl`.
    CopilotEvents,
    /// VS Code workspace chats below `workspaceStorage/<id>/chatSessions`.
    VsCodeWorkspaceChat,
    /// VS Code empty-window chats below `globalStorage/emptyWindowChatSessions`.
    VsCodeEmptyWindowChat,
    /// A legacy Cline-family task bundle is represented by its exact history anchor.
    LegacyTaskBundle,
    /// Continue CLI session JSON, excluding its aggregate index.
    ContinueSession,
}

impl CandidateMatcher {
    pub fn matches(&self, root: &std::path::Path, path: &std::path::Path) -> bool {
        use std::path::Component;

        let relative = path.strip_prefix(root).unwrap_or(path);
        let components: Vec<String> = relative
            .components()
            .filter_map(|component| match component {
                Component::Normal(value) => Some(value.to_string_lossy().to_ascii_lowercase()),
                _ => None,
            })
            .collect();
        let file_name = path
            .file_name()
            .and_then(|value| value.to_str())
            .map(str::to_ascii_lowercase);

        match self {
            Self::Extension(extension) => path
                .extension()
                .and_then(|value| value.to_str())
                .is_some_and(|value| value.eq_ignore_ascii_case(extension)),
            Self::FileName(name) => path
                .file_name()
                .and_then(|value| value.to_str())
                .is_some_and(|value| value.eq_ignore_ascii_case(name)),
            Self::ExactRootFile => path == root,
            Self::GeminiSession => {
                components.len() == 3
                    && components[1] == "chats"
                    && file_name
                        .is_some_and(|name| name.starts_with("session-") && name.ends_with(".json"))
            }
            Self::CopilotEvents => {
                components.len() == 2 && file_name.as_deref() == Some("events.jsonl")
            }
            Self::VsCodeWorkspaceChat => {
                components.len() == 4
                    && components[0] == "workspacestorage"
                    && components[2] == "chatsessions"
                    && file_name
                        .is_some_and(|name| name.ends_with(".json") || name.ends_with(".jsonl"))
            }
            Self::VsCodeEmptyWindowChat => {
                components.len() == 3
                    && components[0] == "globalstorage"
                    && components[1] == "emptywindowchatsessions"
                    && file_name
                        .is_some_and(|name| name.ends_with(".json") || name.ends_with(".jsonl"))
            }
            Self::LegacyTaskBundle => {
                components.len() == 2
                    && file_name.as_deref() == Some("api_conversation_history.json")
            }
            Self::ContinueSession => {
                components.len() == 1
                    && file_name.is_some_and(|name| {
                        name.ends_with(".json")
                            && name != "sessions.json"
                            && name != "sessions.index.json"
                            && name != "index.json"
                    })
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceRoot {
    pub source_id: String,
    pub path: PathBuf,
    pub origin: RootOrigin,
    pub platform: HostPlatform,
    pub format: HistoryFormat,
    pub matcher: CandidateMatcher,
    pub recursive: bool,
    pub exists: bool,
    pub readable: bool,
    /// Always true. Included so an IPC client can display the privacy boundary.
    pub local_only: bool,
    /// Always true. Discovery and parsing must never mutate source logs.
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryCandidate {
    pub provider_id: ProviderId,
    pub source_id: String,
    pub path: PathBuf,
    pub format: HistoryFormat,
    pub class: SessionClass,
    pub readable: bool,
}

impl HistoryCandidate {
    /// Stable index identity. The manifest is already normalized and sorted, so this
    /// key is suitable for incremental consumers without reading message content.
    pub fn stable_key(&self) -> String {
        format!(
            "{}\u{1f}{}\u{1f}{}",
            self.provider_id.as_str(),
            self.source_id,
            self.path.to_string_lossy().replace('\\', "/")
        )
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryCounts {
    pub files_discovered: usize,
    pub files_readable: usize,
    pub files_unreadable: usize,
    pub parent_sessions: usize,
    /// Includes ordinary subagents and workflow subagents.
    pub child_runs: usize,
    /// Informational subset of `child_runs`.
    pub workflow_runs: usize,
    pub orphan_runs: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum DiscoveryDiagnosticKind {
    RootUnreadable,
    WalkFailed,
    EntryUnreadable,
    SymlinkRejected,
    EscapedRoot,
    CandidateChanged,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveryDiagnostic {
    pub source_id: String,
    pub path: PathBuf,
    pub kind: DiscoveryDiagnosticKind,
    /// Bounded, local diagnostic. It must never contain transcript content.
    pub detail: String,
}

impl DiscoveryCounts {
    pub fn from_candidates(candidates: &[HistoryCandidate]) -> Self {
        let mut counts = Self {
            files_discovered: candidates.len(),
            ..Self::default()
        };
        for candidate in candidates {
            if candidate.readable {
                counts.files_readable += 1;
            } else {
                counts.files_unreadable += 1;
            }
            if candidate.class.is_child() {
                counts.child_runs += 1;
            }
            match candidate.class {
                SessionClass::Parent => counts.parent_sessions += 1,
                SessionClass::Workflow => {
                    counts.workflow_runs += 1;
                }
                SessionClass::Orphan => counts.orphan_runs += 1,
                SessionClass::Child | SessionClass::Unclassified => {}
            }
        }
        counts
    }

    #[cfg(test)]
    pub const fn logical_runs(&self) -> usize {
        self.parent_sessions + self.child_runs + self.orphan_runs
    }
}

/// Parser/index processing counts over one frozen manifest. Keeping these separate from
/// `DiscoveryCounts` prevents a readable file from being reported as scanned.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessingCounts {
    pub files_scanned: usize,
    pub files_unreadable: usize,
    pub files_changed: usize,
    pub files_unsupported: usize,
    pub records_seen: usize,
    pub records_parsed: usize,
    pub records_unsupported: usize,
    pub records_changed: usize,
    pub records_failed: usize,
}

impl ProcessingCounts {
    pub const fn files_accounted_for(&self) -> usize {
        self.files_scanned + self.files_unreadable + self.files_changed + self.files_unsupported
    }

    #[cfg(test)]
    pub const fn covers_manifest(&self, discovery: &DiscoveryCounts) -> bool {
        self.files_accounted_for() == discovery.files_discovered
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FrozenCandidateManifest {
    pub provider_id: ProviderId,
    /// Deterministic SHA-256 over stable candidate keys. No timestamps are included.
    pub manifest_id: String,
    /// False when any existing root could not be fully and safely enumerated. Consumers
    /// must never prune derived rows from an incomplete manifest.
    pub complete: bool,
    pub candidates: Vec<HistoryCandidate>,
    pub counts: DiscoveryCounts,
    pub diagnostics: Vec<DiscoveryDiagnostic>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceSnapshot {
    pub source: SourceDescriptor,
    pub roots: Vec<SourceRoot>,
    pub manifest: FrozenCandidateManifest,
    /// Filled by the parser/index stage. `None` means discovery completed but no claim
    /// about scanned files or parsed records is available yet.
    pub processing: Option<ProcessingCounts>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn candidate(class: SessionClass, readable: bool) -> HistoryCandidate {
        HistoryCandidate {
            provider_id: ProviderId::Claude,
            source_id: "claude-projects".to_string(),
            path: PathBuf::from(format!("{}.jsonl", class.as_str())),
            format: HistoryFormat::JsonLines,
            class,
            readable,
        }
    }

    #[test]
    fn workflow_is_counted_once_as_a_child_and_as_an_informational_subset() {
        let counts = DiscoveryCounts::from_candidates(&[
            candidate(SessionClass::Parent, true),
            candidate(SessionClass::Child, true),
            candidate(SessionClass::Workflow, true),
            candidate(SessionClass::Orphan, false),
        ]);

        assert_eq!(counts.files_discovered, 4);
        assert_eq!(counts.files_readable, 3);
        assert_eq!(counts.files_unreadable, 1);
        assert_eq!(counts.parent_sessions, 1);
        assert_eq!(counts.child_runs, 2);
        assert_eq!(counts.workflow_runs, 1);
        assert_eq!(counts.orphan_runs, 1);
        assert_eq!(counts.logical_runs(), 4);
    }

    #[test]
    fn unclassified_files_never_leak_into_logical_run_counts() {
        const UNSUPPORTED_DEVICE_FILES: usize = 2_472;
        let candidates =
            vec![candidate(SessionClass::Unclassified, true); UNSUPPORTED_DEVICE_FILES];

        let counts = DiscoveryCounts::from_candidates(&candidates);

        assert_eq!(counts.files_discovered, UNSUPPORTED_DEVICE_FILES);
        assert_eq!(counts.files_readable, UNSUPPORTED_DEVICE_FILES);
        assert_eq!(counts.files_unreadable, 0);
        assert_eq!(counts.parent_sessions, 0);
        assert_eq!(counts.child_runs, 0);
        assert_eq!(counts.workflow_runs, 0);
        assert_eq!(counts.orphan_runs, 0);
        assert_eq!(counts.logical_runs(), 0);
    }

    #[test]
    fn stable_key_normalizes_windows_separators() {
        let mut value = candidate(SessionClass::Parent, true);
        value.path = PathBuf::from(r"C:\Users\Ada\.claude\projects\a.jsonl");
        assert_eq!(
            value.stable_key(),
            "claude\u{1f}claude-projects\u{1f}C:/Users/Ada/.claude/projects/a.jsonl"
        );
    }

    #[test]
    fn exact_matchers_reject_nearby_unrelated_files() {
        let gemini = PathBuf::from("/home/ada/.gemini/tmp");
        assert!(CandidateMatcher::GeminiSession
            .matches(&gemini, &gemini.join("project/chats/session-1.json")));
        assert!(!CandidateMatcher::GeminiSession
            .matches(&gemini, &gemini.join("project/checkpoints/session-1.json")));

        let copilot = PathBuf::from("/home/ada/.copilot/session-state");
        assert!(CandidateMatcher::CopilotEvents
            .matches(&copilot, &copilot.join("session-1/events.jsonl")));
        assert!(!CandidateMatcher::CopilotEvents
            .matches(&copilot, &copilot.join("session-1/workspace.yaml")));

        let tasks = PathBuf::from("/home/ada/.cline/data/tasks");
        assert!(CandidateMatcher::LegacyTaskBundle
            .matches(&tasks, &tasks.join("123/api_conversation_history.json")));
        assert!(!CandidateMatcher::LegacyTaskBundle
            .matches(&tasks, &tasks.join("123/ui_messages.json")));

        let sessions = PathBuf::from("/home/ada/.continue/sessions");
        assert!(
            CandidateMatcher::ContinueSession.matches(&sessions, &sessions.join("session-a.json"))
        );
        assert!(
            !CandidateMatcher::ContinueSession.matches(&sessions, &sessions.join("sessions.json"))
        );
    }

    #[test]
    fn processing_coverage_does_not_treat_readability_as_scanning() {
        let discovery = DiscoveryCounts {
            files_discovered: 4,
            files_readable: 3,
            files_unreadable: 1,
            ..DiscoveryCounts::default()
        };
        let processing = ProcessingCounts {
            files_scanned: 2,
            files_unreadable: 1,
            files_changed: 1,
            ..ProcessingCounts::default()
        };
        assert!(processing.covers_manifest(&discovery));
        assert_ne!(processing.files_scanned, discovery.files_readable);
    }
}
