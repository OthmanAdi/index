//! Platform-aware source-root registry.
//!
//! Path resolution is driven by an injectable environment snapshot. Tests therefore
//! exercise Windows and macOS semantics without mutating process-global environment
//! variables or depending on the host running the test.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

use super::model::{
    CandidateMatcher, EvidenceCapabilities, HistoryFormat, HostPlatform, ProviderId, RootOrigin,
    SourceDescriptor, SourceRoot, SourceSupport,
};
use crate::proof_mode::HermeticLayout;

#[derive(Debug, Clone)]
pub struct PathEnvironment {
    pub platform: HostPlatform,
    pub home: PathBuf,
    pub roaming_app_data: Option<PathBuf>,
    #[allow(dead_code)] // Retained in the injectable platform snapshot for future host stores.
    pub local_app_data: Option<PathBuf>,
    variables: BTreeMap<String, OsString>,
    roo_custom_storage_paths: Vec<PathBuf>,
    hermetic_root: Option<PathBuf>,
}

impl PathEnvironment {
    pub fn detect() -> Result<Self, String> {
        if let Some(layout) = HermeticLayout::detect()? {
            return Ok(Self::hermetic(
                HostPlatform::current(),
                layout.root,
                layout.home,
            ));
        }
        let home =
            dirs::home_dir().ok_or_else(|| "could not determine home directory".to_string())?;
        let mut variables = BTreeMap::new();
        for name in [
            "CLAUDE_CONFIG_DIR",
            "CODEX_HOME",
            "GEMINI_CLI_HOME",
            "COPILOT_HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "OPENCODE_DB",
            "KILO_DB",
            "CONTINUE_GLOBAL_DIR",
            "CLINE_DIR",
            "CLINE_DATA_DIR",
            "CLINE_DB_DATA_DIR",
            "CLINE_SESSION_DATA_DIR",
            "VSCODE_APPDATA",
            "VSCODE_PORTABLE",
        ] {
            if let Some(value) = non_empty_env(name) {
                variables.insert(name.to_string(), value);
            }
        }
        let mut environment = Self {
            platform: HostPlatform::current(),
            home,
            roaming_app_data: non_empty_env("APPDATA").map(PathBuf::from),
            local_app_data: non_empty_env("LOCALAPPDATA").map(PathBuf::from),
            variables,
            roo_custom_storage_paths: Vec::new(),
            hermetic_root: None,
        };
        environment.roo_custom_storage_paths = environment
            .vscode_user_roots()
            .into_iter()
            .filter_map(|(_, root, _)| {
                roo_custom_storage_from_settings(&root.join("settings.json"), environment.platform)
            })
            .collect();
        Ok(environment)
    }

    fn hermetic(platform: HostPlatform, root: PathBuf, home: PathBuf) -> Self {
        let root = std::fs::canonicalize(&root).unwrap_or(root);
        let home = std::fs::canonicalize(&home).unwrap_or(home);
        let mut environment = Self {
            platform,
            home,
            roaming_app_data: None,
            local_app_data: None,
            variables: BTreeMap::new(),
            roo_custom_storage_paths: Vec::new(),
            hermetic_root: Some(root),
        };
        environment.roo_custom_storage_paths = environment
            .vscode_user_roots()
            .into_iter()
            .filter_map(|(_, root, _)| {
                roo_custom_storage_from_settings(&root.join("settings.json"), environment.platform)
            })
            .filter_map(|path| environment.admit_custom_storage_path(path))
            .collect();
        environment
    }

    #[cfg(test)]
    pub fn fixture(platform: HostPlatform, home: impl Into<PathBuf>) -> Self {
        Self {
            platform,
            home: home.into(),
            roaming_app_data: None,
            local_app_data: None,
            variables: BTreeMap::new(),
            roo_custom_storage_paths: Vec::new(),
            hermetic_root: None,
        }
    }

    #[cfg(test)]
    pub fn hermetic_fixture(
        platform: HostPlatform,
        root: impl Into<PathBuf>,
        home: impl Into<PathBuf>,
    ) -> Self {
        Self::hermetic(platform, root.into(), home.into())
    }

    #[cfg(test)]
    pub fn with_roaming_app_data(mut self, path: impl Into<PathBuf>) -> Self {
        self.roaming_app_data = Some(path.into());
        self
    }

    #[cfg(test)]
    pub fn with_local_app_data(mut self, path: impl Into<PathBuf>) -> Self {
        self.local_app_data = Some(path.into());
        self
    }

    #[cfg(test)]
    pub fn with_path_variable(mut self, name: &str, path: impl Into<OsString>) -> Self {
        self.variables.insert(name.to_string(), path.into());
        self
    }

    #[cfg(test)]
    pub fn with_roo_custom_storage(mut self, path: impl Into<PathBuf>) -> Self {
        if let Some(path) = self.admit_custom_storage_path(path.into()) {
            self.roo_custom_storage_paths.push(path);
        }
        self
    }

    pub fn path_variable(&self, name: &str) -> Option<PathBuf> {
        if self.hermetic_root.is_some() {
            return None;
        }
        self.variables
            .get(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }

    pub fn application_support(&self) -> PathBuf {
        if self.hermetic_root.is_some() {
            return match self.platform {
                HostPlatform::Windows => self.home.join("AppData").join("Roaming"),
                HostPlatform::MacOs => self.home.join("Library").join("Application Support"),
                HostPlatform::Linux => self.home.join(".config"),
            };
        }
        match self.platform {
            HostPlatform::Windows => self
                .roaming_app_data
                .clone()
                .unwrap_or_else(|| self.home.join("AppData").join("Roaming")),
            HostPlatform::MacOs => self.home.join("Library").join("Application Support"),
            HostPlatform::Linux => self
                .path_variable("XDG_CONFIG_HOME")
                .unwrap_or_else(|| self.home.join(".config")),
        }
    }

    #[allow(dead_code)]
    pub fn data_home(&self) -> PathBuf {
        match self.platform {
            HostPlatform::Windows => self
                .local_app_data
                .clone()
                .or_else(|| self.roaming_app_data.clone())
                .unwrap_or_else(|| self.home.join("AppData").join("Local")),
            HostPlatform::MacOs => self.application_support(),
            HostPlatform::Linux => self
                .path_variable("XDG_DATA_HOME")
                .unwrap_or_else(|| self.home.join(".local").join("share")),
        }
    }

    fn vscode_user_roots(&self) -> Vec<(String, PathBuf, RootOrigin)> {
        let (app_data, origin) = self
            .path_variable("VSCODE_APPDATA")
            .map(|path| (path, RootOrigin::EnvironmentOverride))
            .unwrap_or_else(|| (self.application_support(), self.default_origin()));
        let mut roots = vec![
            (
                "vscode-stable".to_string(),
                app_data.join("Code").join("User"),
                origin,
            ),
            (
                "vscode-insiders".to_string(),
                app_data.join("Code - Insiders").join("User"),
                origin,
            ),
        ];
        if let Some(portable) = self.path_variable("VSCODE_PORTABLE") {
            roots.push((
                "vscode-portable".to_string(),
                portable.join("user-data").join("User"),
                RootOrigin::EnvironmentOverride,
            ));
        }
        if self.hermetic_root.is_none() {
            roots.retain(|(_, path, _)| automatic_root_is_local(self.platform, path));
        }
        roots
    }

    pub fn hermetic_root(&self) -> Option<&Path> {
        self.hermetic_root.as_deref()
    }

    fn default_origin(&self) -> RootOrigin {
        if self.hermetic_root.is_some() {
            RootOrigin::IsolatedProof
        } else {
            RootOrigin::Default
        }
    }

    fn admit_custom_storage_path(&self, path: PathBuf) -> Option<PathBuf> {
        let Some(root) = &self.hermetic_root else {
            return Some(path);
        };
        if path.components().any(|component| {
            matches!(
                component,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        }) {
            return None;
        }
        let metadata = std::fs::symlink_metadata(&path).ok()?;
        if !metadata.is_dir() || custom_path_is_link_like(&metadata) {
            return None;
        }
        let canonical = std::fs::canonicalize(path).ok()?;
        (canonical != *root && canonical.starts_with(root)).then_some(canonical)
    }
}

fn custom_path_is_link_like(metadata: &std::fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    if metadata.file_attributes() & 0x0400 != 0 {
        return true;
    }
    false
}

fn non_empty_env(name: &str) -> Option<OsString> {
    std::env::var_os(name).filter(|value| !value.is_empty())
}

fn roo_custom_storage_from_settings(path: &Path, platform: HostPlatform) -> Option<PathBuf> {
    const MAX_SETTINGS_BYTES: u64 = 2 * 1024 * 1024;
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.is_file()
        || custom_path_is_link_like(&metadata)
        || metadata.len() > MAX_SETTINGS_BYTES
    {
        return None;
    }
    let bytes = std::fs::read(path).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value
        .get("roo-cline.customStoragePath")
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .filter(|path| path.is_absolute() && automatic_root_is_local(platform, path))
}

fn automatic_root_is_local(platform: HostPlatform, path: &Path) -> bool {
    if platform != HostPlatform::Windows {
        return true;
    }

    let normalized = normalize_for_ordering(path);
    let bytes = normalized.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
}

#[derive(Debug, Clone)]
pub struct HistorySourceSpec {
    pub descriptor: SourceDescriptor,
    pub roots: Vec<SourceRoot>,
}

fn root(
    source_id: &str,
    path: PathBuf,
    origin: RootOrigin,
    platform: HostPlatform,
    format: HistoryFormat,
    matcher: CandidateMatcher,
    recursive: bool,
) -> SourceRoot {
    SourceRoot {
        source_id: source_id.to_string(),
        path,
        origin,
        platform,
        format,
        matcher,
        recursive,
        exists: false,
        readable: false,
        local_only: true,
        read_only: true,
    }
}

fn descriptor(
    provider_id: ProviderId,
    display_name: &str,
    parser_version: Option<u32>,
    support: SourceSupport,
    capabilities: EvidenceCapabilities,
) -> SourceDescriptor {
    SourceDescriptor {
        provider_id,
        display_name: display_name.to_string(),
        parser_version,
        support,
        capabilities,
    }
}

pub fn declared_sources(environment: &PathEnvironment) -> Vec<HistorySourceSpec> {
    let jsonl = CandidateMatcher::Extension("jsonl".to_string());
    let default_origin = environment.default_origin();

    let (claude_config, claude_origin) = environment
        .path_variable("CLAUDE_CONFIG_DIR")
        .map(|path| (path, RootOrigin::EnvironmentOverride))
        .unwrap_or_else(|| (environment.home.join(".claude"), default_origin));
    let (codex_home, codex_origin) = environment
        .path_variable("CODEX_HOME")
        .map(|path| (path, RootOrigin::EnvironmentOverride))
        .unwrap_or_else(|| (environment.home.join(".codex"), default_origin));
    let (gemini_home, gemini_origin) = environment
        .path_variable("GEMINI_CLI_HOME")
        .map(|path| (path.join(".gemini"), RootOrigin::EnvironmentOverride))
        .unwrap_or_else(|| (environment.home.join(".gemini"), default_origin));
    let (copilot_home, copilot_origin) = environment
        .path_variable("COPILOT_HOME")
        .map(|path| (path, RootOrigin::EnvironmentOverride))
        .unwrap_or_else(|| (environment.home.join(".copilot"), default_origin));

    let app_support = environment.application_support();
    let vscode_users = environment.vscode_user_roots();

    let data_home = environment
        .path_variable("XDG_DATA_HOME")
        .unwrap_or_else(|| environment.home.join(".local").join("share"));
    let opencode_data = data_home.join("opencode");
    let opencode_db = match environment.path_variable("OPENCODE_DB") {
        Some(path) if path.as_os_str() == ":memory:" => None,
        Some(path) if path.is_absolute() => Some((path, RootOrigin::EnvironmentOverride)),
        Some(path) => Some((opencode_data.join(path), RootOrigin::EnvironmentOverride)),
        None => Some((opencode_data.join("opencode.db"), default_origin)),
    };
    let kilo_db = environment
        .path_variable("KILO_DB")
        .filter(|path| {
            path.is_absolute()
                && !path
                    .file_name()
                    .and_then(|value| value.to_str())
                    .is_some_and(|name| name.eq_ignore_ascii_case("session-export.db"))
        })
        .map(|path| (path, RootOrigin::EnvironmentOverride));

    let cline_base = environment
        .path_variable("CLINE_DIR")
        .unwrap_or_else(|| environment.home.join(".cline"));
    let cline_data = environment
        .path_variable("CLINE_DATA_DIR")
        .unwrap_or_else(|| cline_base.join("data"));
    let continue_global = environment
        .path_variable("CONTINUE_GLOBAL_DIR")
        .map(|path| (path, RootOrigin::EnvironmentOverride))
        .unwrap_or_else(|| (environment.home.join(".continue"), default_origin));

    let mut sources = vec![
        HistorySourceSpec {
            descriptor: descriptor(
                ProviderId::Claude,
                "Claude Code",
                Some(1),
                SourceSupport::Implemented,
                EvidenceCapabilities {
                    confirmed_skill_events: true,
                    correlated_paths: true,
                    working_directories: true,
                },
            ),
            roots: vec![root(
                "claude-projects",
                claude_config.join("projects"),
                claude_origin,
                environment.platform,
                HistoryFormat::JsonLines,
                jsonl.clone(),
                true,
            )],
        },
        HistorySourceSpec {
            descriptor: descriptor(
                ProviderId::Codex,
                "Codex",
                Some(1),
                SourceSupport::Implemented,
                EvidenceCapabilities {
                    confirmed_skill_events: false,
                    correlated_paths: true,
                    working_directories: true,
                },
            ),
            roots: vec![
                root(
                    "codex-sessions",
                    codex_home.join("sessions"),
                    codex_origin,
                    environment.platform,
                    HistoryFormat::JsonLines,
                    jsonl.clone(),
                    true,
                ),
                root(
                    "codex-archived-sessions",
                    codex_home.join("archived_sessions"),
                    codex_origin,
                    environment.platform,
                    HistoryFormat::JsonLines,
                    jsonl.clone(),
                    true,
                ),
            ],
        },
        HistorySourceSpec {
            descriptor: descriptor(
                ProviderId::Gemini,
                "Gemini CLI",
                Some(1),
                SourceSupport::Implemented,
                EvidenceCapabilities {
                    confirmed_skill_events: false,
                    correlated_paths: false,
                    working_directories: true,
                },
            ),
            roots: vec![root(
                "gemini-cli-chats",
                gemini_home.join("tmp"),
                gemini_origin,
                environment.platform,
                HistoryFormat::Json,
                CandidateMatcher::GeminiSession,
                true,
            )],
        },
        HistorySourceSpec {
            descriptor: descriptor(
                ProviderId::Gemini,
                "Gemini Antigravity",
                None,
                SourceSupport::DetectedUnsupported,
                EvidenceCapabilities {
                    confirmed_skill_events: false,
                    correlated_paths: false,
                    working_directories: false,
                },
            ),
            roots: vec![root(
                "gemini-antigravity-protobuf",
                gemini_home.join("antigravity").join("conversations"),
                gemini_origin,
                environment.platform,
                HistoryFormat::DirectoryTree,
                CandidateMatcher::Extension("pb".to_string()),
                true,
            )],
        },
        HistorySourceSpec {
            descriptor: descriptor(
                ProviderId::VsCode,
                "VS Code chat host",
                Some(1),
                SourceSupport::Implemented,
                EvidenceCapabilities {
                    confirmed_skill_events: false,
                    correlated_paths: false,
                    working_directories: false,
                },
            ),
            roots: vscode_users
                .iter()
                .flat_map(|(id, path, origin)| {
                    [
                        root(
                            &format!("{id}-workspace-chat"),
                            path.clone(),
                            *origin,
                            environment.platform,
                            HistoryFormat::Json,
                            CandidateMatcher::VsCodeWorkspaceChat,
                            true,
                        ),
                        root(
                            &format!("{id}-empty-window-chat"),
                            path.clone(),
                            *origin,
                            environment.platform,
                            HistoryFormat::Json,
                            CandidateMatcher::VsCodeEmptyWindowChat,
                            true,
                        ),
                    ]
                })
                .collect(),
        },
        HistorySourceSpec {
            descriptor: descriptor(
                ProviderId::Cursor,
                "Cursor",
                None,
                SourceSupport::DetectedUnsupported,
                EvidenceCapabilities {
                    confirmed_skill_events: false,
                    correlated_paths: false,
                    working_directories: false,
                },
            ),
            roots: vec![
                root(
                    "cursor-state",
                    app_support
                        .join("Cursor")
                        .join("User")
                        .join("globalStorage")
                        .join("state.vscdb"),
                    default_origin,
                    environment.platform,
                    HistoryFormat::Sqlite,
                    CandidateMatcher::FileName("state.vscdb".to_string()),
                    false,
                ),
                root(
                    "cursor-project-transcripts",
                    environment.home.join(".cursor").join("projects"),
                    default_origin,
                    environment.platform,
                    HistoryFormat::DirectoryTree,
                    CandidateMatcher::Extension("jsonl".to_string()),
                    true,
                ),
            ],
        },
        HistorySourceSpec {
            descriptor: descriptor(
                ProviderId::Copilot,
                "GitHub Copilot CLI",
                Some(1),
                SourceSupport::Implemented,
                EvidenceCapabilities {
                    confirmed_skill_events: false,
                    correlated_paths: false,
                    working_directories: false,
                },
            ),
            roots: vec![root(
                "copilot-session-state",
                copilot_home.join("session-state"),
                copilot_origin,
                environment.platform,
                HistoryFormat::JsonLines,
                CandidateMatcher::CopilotEvents,
                true,
            )],
        },
        HistorySourceSpec {
            descriptor: descriptor(
                ProviderId::OpenCode,
                "OpenCode",
                Some(1),
                SourceSupport::Implemented,
                EvidenceCapabilities {
                    confirmed_skill_events: false,
                    correlated_paths: false,
                    working_directories: false,
                },
            ),
            roots: opencode_db
                .into_iter()
                .map(|(path, origin)| {
                    root(
                        "opencode-sqlite",
                        path,
                        origin,
                        environment.platform,
                        HistoryFormat::Sqlite,
                        CandidateMatcher::ExactRootFile,
                        false,
                    )
                })
                .collect(),
        },
        HistorySourceSpec {
            descriptor: descriptor(
                ProviderId::Cline,
                "Cline",
                Some(1),
                SourceSupport::Implemented,
                EvidenceCapabilities {
                    confirmed_skill_events: false,
                    correlated_paths: false,
                    working_directories: false,
                },
            ),
            roots: std::iter::once(root(
                "cline-standalone-tasks",
                cline_data.join("tasks"),
                default_origin,
                environment.platform,
                HistoryFormat::DirectoryTree,
                CandidateMatcher::LegacyTaskBundle,
                true,
            ))
            .chain(vscode_users.iter().map(|(id, path, origin)| {
                root(
                    &format!("{id}-cline-tasks"),
                    path.join("globalStorage")
                        .join("saoudrizwan.claude-dev")
                        .join("tasks"),
                    *origin,
                    environment.platform,
                    HistoryFormat::DirectoryTree,
                    CandidateMatcher::LegacyTaskBundle,
                    true,
                )
            }))
            .collect(),
        },
        HistorySourceSpec {
            descriptor: descriptor(
                ProviderId::Roo,
                "Roo Code",
                Some(1),
                SourceSupport::Implemented,
                EvidenceCapabilities {
                    confirmed_skill_events: false,
                    correlated_paths: false,
                    working_directories: false,
                },
            ),
            roots: vscode_users
                .iter()
                .map(|(id, path, origin)| {
                    root(
                        &format!("{id}-roo-tasks"),
                        path.join("globalStorage")
                            .join("rooveterinaryinc.roo-cline")
                            .join("tasks"),
                        *origin,
                        environment.platform,
                        HistoryFormat::DirectoryTree,
                        CandidateMatcher::LegacyTaskBundle,
                        true,
                    )
                })
                .chain(std::iter::once(root(
                    "roo-cli-tasks",
                    environment
                        .home
                        .join(".vscode-mock")
                        .join("global-storage")
                        .join("tasks"),
                    default_origin,
                    environment.platform,
                    HistoryFormat::DirectoryTree,
                    CandidateMatcher::LegacyTaskBundle,
                    true,
                )))
                .chain(environment.roo_custom_storage_paths.iter().enumerate().map(
                    |(index, path)| {
                        root(
                            &format!("roo-custom-storage-{index}"),
                            path.join("tasks"),
                            RootOrigin::Explicit,
                            environment.platform,
                            HistoryFormat::DirectoryTree,
                            CandidateMatcher::LegacyTaskBundle,
                            true,
                        )
                    },
                ))
                .collect(),
        },
    ];

    let mut kilo_roots = Vec::new();
    if let Some((path, origin)) = kilo_db {
        kilo_roots.push(root(
            "kilo-sqlite-override",
            path,
            origin,
            environment.platform,
            HistoryFormat::Sqlite,
            CandidateMatcher::ExactRootFile,
            false,
        ));
    } else {
        for name in ["kilo.db", "kilo-dev.db", "kilo-nightly.db"] {
            kilo_roots.push(root(
                &format!("kilo-sqlite-{name}"),
                data_home.join("kilo").join(name),
                default_origin,
                environment.platform,
                HistoryFormat::Sqlite,
                CandidateMatcher::FileName(name.to_string()),
                false,
            ));
        }
    }
    kilo_roots.extend(vscode_users.iter().map(|(id, path, origin)| {
        root(
            &format!("{id}-kilo-tasks"),
            path.join("globalStorage")
                .join("kilocode.kilo-code")
                .join("tasks"),
            *origin,
            environment.platform,
            HistoryFormat::DirectoryTree,
            CandidateMatcher::LegacyTaskBundle,
            true,
        )
    }));
    sources.push(HistorySourceSpec {
        descriptor: descriptor(
            ProviderId::Kilo,
            "Kilo Code",
            Some(1),
            SourceSupport::Implemented,
            EvidenceCapabilities {
                confirmed_skill_events: false,
                correlated_paths: false,
                working_directories: false,
            },
        ),
        roots: kilo_roots,
    });
    sources.push(HistorySourceSpec {
        descriptor: descriptor(
            ProviderId::Continue,
            "Continue CLI",
            Some(1),
            SourceSupport::Implemented,
            EvidenceCapabilities {
                confirmed_skill_events: false,
                correlated_paths: false,
                working_directories: false,
            },
        ),
        roots: vec![root(
            "continue-cli-sessions",
            continue_global.0.join("sessions"),
            continue_global.1,
            environment.platform,
            HistoryFormat::Json,
            CandidateMatcher::ContinueSession,
            false,
        )],
    });
    for source in &mut sources {
        if let Some(boundary) = environment.hermetic_root() {
            source
                .roots
                .retain(|root| root.path.starts_with(boundary) && root.path != boundary);
        } else {
            source
                .roots
                .retain(|root| automatic_root_is_local(environment.platform, &root.path));
        }
    }
    sources
}

#[cfg(test)]
pub fn source_for(
    provider_id: ProviderId,
    environment: &PathEnvironment,
) -> Option<HistorySourceSpec> {
    declared_sources(environment)
        .into_iter()
        .find(|source| source.descriptor.provider_id == provider_id)
}

pub fn normalize_for_ordering(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

pub fn normalize_for_identity(path: &Path, platform: HostPlatform) -> String {
    let normalized = normalize_for_ordering(path);
    if platform == HostPlatform::Windows {
        normalized.to_lowercase()
    } else {
        normalized
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root_path(source: &HistorySourceSpec, source_id: &str) -> PathBuf {
        source
            .roots
            .iter()
            .find(|root| root.source_id == source_id)
            .unwrap_or_else(|| panic!("missing source root: {source_id}"))
            .path
            .clone()
    }

    #[test]
    fn overrides_win_before_defaults_without_touching_process_environment() {
        let environment = PathEnvironment::fixture(HostPlatform::Windows, r"C:\Users\Ada")
            .with_path_variable("CLAUDE_CONFIG_DIR", r"D:\ClaudeConfig")
            .with_path_variable("CODEX_HOME", r"E:\CodexHome");

        let claude = source_for(ProviderId::Claude, &environment).expect("claude source");
        let codex = source_for(ProviderId::Codex, &environment).expect("codex source");
        assert_eq!(
            claude.roots[0].path,
            PathBuf::from(r"D:\ClaudeConfig").join("projects")
        );
        assert_eq!(claude.roots[0].origin, RootOrigin::EnvironmentOverride);
        assert_eq!(
            codex.roots[0].path,
            PathBuf::from(r"E:\CodexHome").join("sessions")
        );
        assert_eq!(codex.roots[0].origin, RootOrigin::EnvironmentOverride);
    }

    #[test]
    fn macos_application_support_roots_are_resolved_from_home() {
        let environment = PathEnvironment::fixture(HostPlatform::MacOs, "/Users/ada");
        let cursor = source_for(ProviderId::Cursor, &environment).expect("cursor source");
        assert_eq!(
            cursor.roots[0].path,
            PathBuf::from(
                "/Users/ada/Library/Application Support/Cursor/User/globalStorage/state.vscdb"
            )
        );
        let cline = source_for(ProviderId::Cline, &environment).expect("cline source");
        assert_eq!(
            root_path(&cline, "vscode-stable-cline-tasks"),
            PathBuf::from(
                "/Users/ada/Library/Application Support/Code/User/globalStorage/saoudrizwan.claude-dev/tasks"
            )
        );
        assert_eq!(
            root_path(&cursor, "cursor-project-transcripts"),
            PathBuf::from("/Users/ada/.cursor/projects")
        );
        assert_eq!(
            root_path(&cline, "cline-standalone-tasks"),
            PathBuf::from("/Users/ada/.cline/data/tasks")
        );
        let opencode = source_for(ProviderId::OpenCode, &environment).expect("opencode source");
        assert_eq!(
            root_path(&opencode, "opencode-sqlite"),
            PathBuf::from("/Users/ada/.local/share/opencode/opencode.db")
        );
        let gemini = declared_sources(&environment)
            .into_iter()
            .find(|source| source.descriptor.display_name == "Gemini Antigravity")
            .expect("antigravity source");
        assert_eq!(
            root_path(&gemini, "gemini-antigravity-protobuf"),
            PathBuf::from("/Users/ada/.gemini/antigravity/conversations")
        );
    }

    #[test]
    fn windows_fallback_roots_remain_additive_to_platform_roots() {
        let environment = PathEnvironment::fixture(HostPlatform::Windows, r"C:\Users\Ada")
            .with_roaming_app_data(r"C:\Users\Ada\AppData\Roaming")
            .with_local_app_data(r"C:\Users\Ada\AppData\Local");

        let opencode = source_for(ProviderId::OpenCode, &environment).expect("opencode source");
        assert_eq!(
            root_path(&opencode, "opencode-sqlite"),
            PathBuf::from(r"C:\Users\Ada\.local\share\opencode\opencode.db")
        );

        let cline = source_for(ProviderId::Cline, &environment).expect("cline source");
        assert_eq!(
            root_path(&cline, "cline-standalone-tasks"),
            PathBuf::from(r"C:\Users\Ada\.cline\data\tasks")
        );

        let cursor = source_for(ProviderId::Cursor, &environment).expect("cursor source");
        assert_eq!(
            root_path(&cursor, "cursor-project-transcripts"),
            PathBuf::from(r"C:\Users\Ada\.cursor\projects")
        );

        let gemini = declared_sources(&environment)
            .into_iter()
            .find(|source| source.descriptor.display_name == "Gemini Antigravity")
            .expect("antigravity source");
        assert_eq!(
            root_path(&gemini, "gemini-antigravity-protobuf"),
            PathBuf::from(r"C:\Users\Ada\.gemini\antigravity\conversations")
        );
    }

    #[test]
    fn all_declared_roots_are_explicitly_local_and_read_only() {
        let environment = PathEnvironment::fixture(HostPlatform::Linux, "/home/ada");
        let sources = declared_sources(&environment);
        assert_eq!(sources.len(), 12);
        assert!(sources
            .iter()
            .flat_map(|source| &source.roots)
            .all(|root| root.local_only && root.read_only));
        assert_eq!(
            sources
                .iter()
                .filter(|source| source.descriptor.support == SourceSupport::Implemented)
                .count(),
            10
        );
    }

    #[test]
    fn confirmed_skill_evidence_is_not_inferred_from_generic_tool_records() {
        let environment = PathEnvironment::fixture(HostPlatform::Linux, "/home/ada");
        let claude = source_for(ProviderId::Claude, &environment).expect("claude source");
        let codex = source_for(ProviderId::Codex, &environment).expect("codex source");
        assert!(claude.descriptor.capabilities.confirmed_skill_events);
        assert!(!codex.descriptor.capabilities.confirmed_skill_events);
    }

    #[test]
    fn provider_overrides_are_exact_and_do_not_fall_back_to_broad_roots() {
        let environment = PathEnvironment::fixture(HostPlatform::Windows, r"C:\Users\Ada")
            .with_roaming_app_data(r"C:\Users\Ada\AppData\Roaming")
            .with_path_variable("GEMINI_CLI_HOME", r"D:\GeminiHome")
            .with_path_variable("COPILOT_HOME", r"E:\Copilot")
            .with_path_variable("XDG_DATA_HOME", r"F:\AgentData")
            .with_path_variable("OPENCODE_DB", "custom.db")
            .with_path_variable("KILO_DB", r"G:\Kilo\custom-kilo.db")
            .with_path_variable("CONTINUE_GLOBAL_DIR", r"H:\Continue")
            .with_path_variable("VSCODE_APPDATA", r"I:\CodeAppData")
            .with_path_variable("VSCODE_PORTABLE", r"J:\CodePortable");

        let gemini = source_for(ProviderId::Gemini, &environment).unwrap();
        assert_eq!(
            root_path(&gemini, "gemini-cli-chats"),
            PathBuf::from(r"D:\GeminiHome\.gemini\tmp")
        );
        let copilot = source_for(ProviderId::Copilot, &environment).unwrap();
        assert_eq!(
            root_path(&copilot, "copilot-session-state"),
            PathBuf::from(r"E:\Copilot\session-state")
        );
        let opencode = source_for(ProviderId::OpenCode, &environment).unwrap();
        assert_eq!(
            root_path(&opencode, "opencode-sqlite"),
            PathBuf::from(r"F:\AgentData\opencode\custom.db")
        );
        assert_eq!(opencode.roots[0].matcher, CandidateMatcher::ExactRootFile);
        let kilo = source_for(ProviderId::Kilo, &environment).unwrap();
        assert_eq!(
            root_path(&kilo, "kilo-sqlite-override"),
            PathBuf::from(r"G:\Kilo\custom-kilo.db")
        );
        let continue_cli = source_for(ProviderId::Continue, &environment).unwrap();
        assert_eq!(
            root_path(&continue_cli, "continue-cli-sessions"),
            PathBuf::from(r"H:\Continue\sessions")
        );
        let vscode = source_for(ProviderId::VsCode, &environment).unwrap();
        assert_eq!(
            root_path(&vscode, "vscode-stable-workspace-chat"),
            PathBuf::from(r"I:\CodeAppData\Code\User")
        );
        assert_eq!(
            root_path(&vscode, "vscode-portable-empty-window-chat"),
            PathBuf::from(r"J:\CodePortable\user-data\User")
        );
    }

    #[test]
    fn hermetic_environment_ignores_hostile_profile_and_provider_paths() {
        let root = std::env::temp_dir().join("index-observe-hermetic-root");
        let home = root.join("home");
        let environment = PathEnvironment::hermetic_fixture(HostPlatform::Windows, &root, &home)
            .with_roaming_app_data(r"C:\Users\operator\AppData\Roaming")
            .with_local_app_data(r"C:\Users\operator\AppData\Local")
            .with_path_variable("CLAUDE_CONFIG_DIR", r"C:\Users\operator\.claude")
            .with_path_variable("CODEX_HOME", r"C:\Users\operator\.codex")
            .with_path_variable("GEMINI_CLI_HOME", r"D:\ambient\gemini")
            .with_path_variable("COPILOT_HOME", r"D:\ambient\copilot")
            .with_path_variable("XDG_DATA_HOME", r"D:\ambient\data")
            .with_path_variable("VSCODE_APPDATA", r"D:\ambient\vscode");

        let roots = declared_sources(&environment)
            .into_iter()
            .flat_map(|source| source.roots)
            .collect::<Vec<_>>();
        assert!(!roots.is_empty());
        assert!(roots
            .iter()
            .all(|candidate| candidate.path.starts_with(&home)));
        assert!(roots
            .iter()
            .all(|candidate| candidate.origin != RootOrigin::EnvironmentOverride));
        assert!(roots.iter().all(|candidate| {
            !candidate
                .path
                .to_string_lossy()
                .to_ascii_lowercase()
                .contains("operator")
        }));
    }

    #[test]
    fn hermetic_roo_custom_storage_rejects_parent_traversal_and_accepts_existing_local_dir() {
        let base = std::env::temp_dir().join(format!(
            "index-observe-roo-proof-{}-{}",
            std::process::id(),
            crate::util::now_unix()
        ));
        let root = base.join("proof");
        let home = root.join("home");
        let vscode_user = home
            .join("AppData")
            .join("Roaming")
            .join("Code")
            .join("User");
        let allowed = home.join("roo-local");
        let ambient = base.join("ambient");
        std::fs::create_dir_all(&vscode_user).unwrap();
        std::fs::create_dir_all(allowed.join("tasks")).unwrap();
        std::fs::create_dir_all(&ambient).unwrap();

        let escaped = home.join("..").join("..").join("ambient");
        std::fs::write(
            vscode_user.join("settings.json"),
            serde_json::json!({ "roo-cline.customStoragePath": escaped }).to_string(),
        )
        .unwrap();
        let rejected = PathEnvironment::hermetic_fixture(HostPlatform::Windows, &root, &home);
        let rejected_roo = source_for(ProviderId::Roo, &rejected).unwrap();
        assert!(rejected_roo
            .roots
            .iter()
            .all(|candidate| !candidate.source_id.starts_with("roo-custom-storage-")));

        std::fs::write(
            vscode_user.join("settings.json"),
            serde_json::json!({ "roo-cline.customStoragePath": allowed }).to_string(),
        )
        .unwrap();
        let configured = roo_custom_storage_from_settings(
            &vscode_user.join("settings.json"),
            HostPlatform::Windows,
        )
        .expect("valid local Roo setting");
        assert_eq!(configured, allowed);
        let accepted = PathEnvironment::hermetic_fixture(HostPlatform::Windows, &root, &home);
        assert_eq!(
            accepted.roo_custom_storage_paths,
            vec![std::fs::canonicalize(home.join("roo-local")).unwrap()]
        );
        let accepted_roo = source_for(ProviderId::Roo, &accepted).unwrap();
        let custom = accepted_roo
            .roots
            .iter()
            .find(|candidate| candidate.source_id == "roo-custom-storage-0")
            .expect("canonical local custom storage");
        assert_eq!(
            custom.path,
            std::fs::canonicalize(home.join("roo-local"))
                .unwrap()
                .join("tasks")
        );
        assert!(!custom
            .path
            .starts_with(std::fs::canonicalize(ambient).unwrap()));
        std::fs::remove_dir_all(base).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn hermetic_roo_custom_storage_rejects_linked_escape_when_links_are_available() {
        use std::os::windows::fs::symlink_dir;

        let base = std::env::temp_dir().join(format!(
            "index-observe-roo-link-proof-{}-{}",
            std::process::id(),
            crate::util::now_unix()
        ));
        let root = base.join("proof");
        let home = root.join("home");
        let ambient = base.join("ambient");
        let link = home.join("linked-storage");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&ambient).unwrap();
        match symlink_dir(&ambient, &link) {
            Ok(()) => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::PermissionDenied
                    || error.raw_os_error() == Some(1314) =>
            {
                std::fs::remove_dir_all(base).unwrap();
                return;
            }
            Err(error) => panic!("create linked escape: {error}"),
        }

        let environment = PathEnvironment::hermetic_fixture(HostPlatform::Windows, &root, &home)
            .with_roo_custom_storage(&link);
        let roo = source_for(ProviderId::Roo, &environment).unwrap();
        assert!(roo
            .roots
            .iter()
            .all(|candidate| !candidate.source_id.starts_with("roo-custom-storage-")));
        std::fs::remove_dir(&link).unwrap();
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn memory_databases_and_kilo_exports_are_explicitly_unscannable() {
        let memory = PathEnvironment::fixture(HostPlatform::Linux, "/home/ada")
            .with_path_variable("OPENCODE_DB", ":memory:");
        assert!(source_for(ProviderId::OpenCode, &memory)
            .unwrap()
            .roots
            .is_empty());

        let export = PathEnvironment::fixture(HostPlatform::Windows, r"C:\Users\Ada")
            .with_path_variable("KILO_DB", r"C:\Kilo\session-export.db");
        let kilo = source_for(ProviderId::Kilo, &export).unwrap();
        assert!(kilo
            .roots
            .iter()
            .all(|root| root.path.file_name().unwrap() != "session-export.db"));
    }

    #[test]
    fn macos_and_linux_vscode_hosts_include_stable_and_insiders() {
        for (platform, home, support) in [
            (
                HostPlatform::MacOs,
                "/Users/ada",
                "Library/Application Support",
            ),
            (HostPlatform::Linux, "/home/ada", ".config"),
        ] {
            let environment = PathEnvironment::fixture(platform, home);
            let vscode = source_for(ProviderId::VsCode, &environment).unwrap();
            let normalized: Vec<_> = vscode
                .roots
                .iter()
                .map(|root| normalize_for_ordering(&root.path))
                .collect();
            assert!(normalized.iter().any(|path| path.contains("Code/User")));
            assert!(normalized
                .iter()
                .any(|path| path.contains("Code - Insiders/User")));
            assert!(normalized.iter().all(|path| path.contains(support)));
        }
    }

    #[test]
    fn roo_custom_storage_comes_from_the_real_vscode_setting_shape() {
        let root = std::env::temp_dir().join(format!(
            "index-roo-settings-{}-{}",
            std::process::id(),
            crate::util::now_unix()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let settings = root.join("settings.json");
        let custom = root.join("roo-custom");
        std::fs::write(
            &settings,
            format!(
                r#"{{"roo-cline.customStoragePath":"{}","other":"ignored"}}"#,
                custom.to_string_lossy().replace('\\', "\\\\")
            ),
        )
        .unwrap();
        assert_eq!(
            roo_custom_storage_from_settings(&settings, HostPlatform::Windows),
            Some(custom.clone())
        );

        let environment = PathEnvironment::fixture(HostPlatform::Windows, r"C:\Users\Ada")
            .with_roo_custom_storage(custom.clone());
        let roo = source_for(ProviderId::Roo, &environment).unwrap();
        assert_eq!(
            root_path(&roo, "roo-custom-storage-0"),
            custom.join("tasks")
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn windows_network_and_device_namespace_roots_are_rejected() {
        for rejected in [
            r"\\server\share\AgentData",
            r"\\?\UNC\server\share\AgentData",
            r"\\?\C:\AgentData",
            r"\\.\C:\AgentData",
            r"\Device\HarddiskVolume1\AgentData",
        ] {
            assert!(
                !automatic_root_is_local(HostPlatform::Windows, Path::new(rejected)),
                "{rejected} must not be eligible for automatic history scanning"
            );

            let environment = PathEnvironment::fixture(HostPlatform::Windows, rejected)
                .with_roaming_app_data(rejected)
                .with_local_app_data(rejected)
                .with_path_variable("CLAUDE_CONFIG_DIR", rejected)
                .with_path_variable("CODEX_HOME", rejected)
                .with_path_variable("GEMINI_CLI_HOME", rejected)
                .with_path_variable("COPILOT_HOME", rejected)
                .with_path_variable("XDG_DATA_HOME", rejected)
                .with_path_variable("OPENCODE_DB", rejected)
                .with_path_variable("KILO_DB", format!(r"{rejected}\kilo.db"))
                .with_path_variable("CONTINUE_GLOBAL_DIR", rejected)
                .with_path_variable("CLINE_DIR", rejected)
                .with_path_variable("CLINE_DATA_DIR", rejected)
                .with_path_variable("VSCODE_APPDATA", rejected)
                .with_path_variable("VSCODE_PORTABLE", rejected)
                .with_roo_custom_storage(rejected);

            assert!(
                declared_sources(&environment)
                    .iter()
                    .all(|source| source.roots.is_empty()),
                "{rejected} leaked into the declared source registry"
            );
        }
    }

    #[test]
    fn windows_explicit_local_drive_paths_remain_eligible() {
        for allowed in [r"C:\AgentData", r"z:\agent-data"] {
            assert!(automatic_root_is_local(
                HostPlatform::Windows,
                Path::new(allowed)
            ));
        }
    }
}
