//! INDEX-owned state path resolution.
//!
//! `INDEX_STATE_ROOT` is an explicit state-only boundary for packaged smoke tests and
//! other disposable runs. When present, every durable state file and the derived
//! Observe cache live directly under that exact root. Invalid overrides are errors;
//! callers must never fall back to the real platform directories.
//! `INDEX_HERMETIC_ROOT` is stronger: its validated `state` child owns these paths and
//! ambient state overrides are ignored for the entire native-proof process.

use std::ffi::OsStr;
use std::path::{Component, PathBuf};
use std::sync::OnceLock;

use crate::proof_mode::HermeticLayout;

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

pub(crate) const STATE_ROOT_ENV: &str = "INDEX_STATE_ROOT";
static RESOLVED: OnceLock<Result<StatePaths, String>> = OnceLock::new();
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StatePaths {
    durable_root: Option<PathBuf>,
    observe_root: Option<PathBuf>,
    /// Canonical startup identity of the hermetic state directory. Ordinary desktop
    /// state keeps its existing behavior; native-proof state is revalidated before
    /// every path handoff so a post-start junction/reparse swap fails closed.
    hermetic_state: Option<PathBuf>,
}

impl StatePaths {
    pub(crate) fn durable_file(&self, name: &str) -> Result<PathBuf, String> {
        self.revalidate_hermetic_state()?;
        self.durable_root
            .as_ref()
            .map(|root| root.join(name))
            .ok_or_else(|| "could not resolve OS config directory".to_string())
    }

    #[allow(dead_code)]
    pub(crate) fn optional_durable_file(&self, name: &str) -> Option<PathBuf> {
        self.revalidate_hermetic_state().ok()?;
        self.durable_root.as_ref().map(|root| root.join(name))
    }

    pub(crate) fn observe_file(&self, name: &str) -> Result<PathBuf, String> {
        self.revalidate_hermetic_state()?;
        self.observe_root
            .as_ref()
            .map(|root| root.join(name))
            .ok_or_else(|| "cannot resolve local application data directory".to_string())
    }

    /// Revalidate the cached native-proof state boundary immediately before state I/O.
    /// The startup proof layout is intentionally cached, but its filesystem spelling
    /// must still name the same ordinary canonical directory at every access.
    pub(crate) fn revalidate_hermetic_state(&self) -> Result<(), String> {
        let Some(expected) = &self.hermetic_state else {
            return Ok(());
        };
        let metadata = std::fs::symlink_metadata(expected).map_err(|error| {
            format!("INDEX_HERMETIC_ROOT/state changed after startup and is unavailable: {error}")
        })?;
        if !metadata.is_dir() || path_is_link_like(&metadata) {
            return Err(
                "INDEX_HERMETIC_ROOT/state changed after startup and is no longer an ordinary directory"
                    .to_string(),
            );
        }
        let canonical = std::fs::canonicalize(expected).map_err(|error| {
            format!(
                "INDEX_HERMETIC_ROOT/state changed after startup and cannot be canonicalized: {error}"
            )
        })?;
        if canonical != *expected {
            return Err(
                "INDEX_HERMETIC_ROOT/state changed after startup and resolves outside its validated boundary"
                    .to_string(),
            );
        }
        Ok(())
    }
}

fn path_is_link_like(metadata: &std::fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return true;
    }
    false
}

pub(crate) fn resolve() -> Result<StatePaths, String> {
    cached_resolve(&RESOLVED, || {
        let hermetic = HermeticLayout::detect()?;
        let override_root = std::env::var_os(STATE_ROOT_ENV);
        resolve_with_hermetic(
            hermetic.as_ref(),
            override_root.as_deref(),
            dirs::config_dir(),
            dirs::data_local_dir(),
        )
    })
}

fn resolve_with_hermetic(
    hermetic: Option<&HermeticLayout>,
    override_root: Option<&OsStr>,
    config_dir: Option<PathBuf>,
    local_data_dir: Option<PathBuf>,
) -> Result<StatePaths, String> {
    if let Some(layout) = hermetic {
        return Ok(paths_from_hermetic(layout));
    }
    resolve_from(override_root, config_dir, local_data_dir)
}

pub(crate) fn paths_from_hermetic(layout: &HermeticLayout) -> StatePaths {
    StatePaths {
        durable_root: Some(layout.state.clone()),
        observe_root: Some(layout.state.clone()),
        hermetic_state: Some(layout.state.clone()),
    }
}

pub(crate) fn initialize() -> Result<(), String> {
    resolve().map(|_| ())
}

fn cached_resolve(
    cache: &OnceLock<Result<StatePaths, String>>,
    resolve_now: impl FnOnce() -> Result<StatePaths, String>,
) -> Result<StatePaths, String> {
    cache.get_or_init(resolve_now).clone()
}

fn resolve_from(
    override_root: Option<&OsStr>,
    config_dir: Option<PathBuf>,
    local_data_dir: Option<PathBuf>,
) -> Result<StatePaths, String> {
    if let Some(raw) = override_root {
        let root = validate_override(raw)?;
        return Ok(StatePaths {
            durable_root: Some(root.clone()),
            observe_root: Some(root),
            hermetic_state: None,
        });
    }

    let observe_root = local_data_dir
        .or_else(|| config_dir.clone())
        .map(|path| path.join("index"));
    let durable_root = config_dir.map(|path| path.join("index"));
    Ok(StatePaths {
        durable_root,
        observe_root,
        hermetic_state: None,
    })
}

fn validate_override(raw: &OsStr) -> Result<PathBuf, String> {
    if raw.is_empty() {
        return Err(format!("{STATE_ROOT_ENV} must not be empty"));
    }

    let rendered = raw.to_string_lossy();
    if rendered.starts_with(r"\\") || rendered.starts_with("//") {
        return Err(format!(
            "{STATE_ROOT_ENV} must be a local path; UNC and network paths are not allowed"
        ));
    }
    if rendered
        .split(['/', '\\'])
        .any(|segment| matches!(segment, "." | ".."))
    {
        return Err(format!(
            "{STATE_ROOT_ENV} must not contain lexical . or .. components"
        ));
    }

    let root = PathBuf::from(raw);
    if !root.is_absolute() {
        return Err(format!("{STATE_ROOT_ENV} must be an absolute path"));
    }
    if !root
        .components()
        .any(|component| matches!(component, Component::Normal(_)))
    {
        return Err(format!(
            "{STATE_ROOT_ENV} must identify a directory below the filesystem root"
        ));
    }
    let metadata = match std::fs::symlink_metadata(&root) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(format!(
                "could not inspect {STATE_ROOT_ENV} target {}: {error}",
                root.display()
            ));
        }
    };
    if metadata.as_ref().is_some_and(|value| value.is_file()) {
        return Err(format!(
            "{STATE_ROOT_ENV} must identify a directory, but the path is an existing file"
        ));
    }
    if metadata
        .as_ref()
        .is_some_and(|value| value.file_type().is_symlink())
    {
        return Err(format!(
            "{STATE_ROOT_ENV} must identify the exact directory, not a symbolic link"
        ));
    }
    #[cfg(windows)]
    if metadata
        .as_ref()
        .is_some_and(|value| value.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    {
        return Err(format!(
            "{STATE_ROOT_ENV} must identify the exact directory, not a Windows reparse point"
        ));
    }
    if metadata.as_ref().is_some_and(|value| !value.is_dir()) {
        return Err(format!(
            "{STATE_ROOT_ENV} must identify a directory, not an existing special file"
        ));
    }
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::model::HostPlatform;
    use crate::observe::registry::{declared_sources, PathEnvironment};

    #[cfg(windows)]
    fn absolute_fixture(label: &str) -> PathBuf {
        PathBuf::from(format!(r"C:\index-state-tests\{label}"))
    }

    #[cfg(not(windows))]
    fn absolute_fixture(label: &str) -> PathBuf {
        PathBuf::from(format!("/tmp/index-state-tests/{label}"))
    }

    fn resolve_fixture(root: Option<&OsStr>) -> Result<StatePaths, String> {
        resolve_from(
            root,
            Some(absolute_fixture("default-config")),
            Some(absolute_fixture("default-local")),
        )
    }

    fn existing_hermetic_fixture(tag: &str) -> (PathBuf, HermeticLayout) {
        let root = std::env::temp_dir().join(format!(
            "index-state-hermetic-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ));
        for child in ["home", "cwd", "state"] {
            std::fs::create_dir_all(root.join(child)).expect("create hermetic fixture child");
        }
        let canonical_root = std::fs::canonicalize(&root).expect("canonical hermetic fixture");
        let layout = HermeticLayout {
            root: canonical_root.clone(),
            home: std::fs::canonicalize(canonical_root.join("home")).unwrap(),
            cwd: std::fs::canonicalize(canonical_root.join("cwd")).unwrap(),
            state: std::fs::canonicalize(canonical_root.join("state")).unwrap(),
        };
        (root, layout)
    }

    #[test]
    fn hermetic_layout_ignores_state_root_override() {
        let (fixture_root, layout) = existing_hermetic_fixture("override-precedence");
        let ambient_override = absolute_fixture("ambient-state-override");

        let paths = resolve_with_hermetic(
            Some(&layout),
            Some(ambient_override.as_os_str()),
            Some(absolute_fixture("default-config")),
            Some(absolute_fixture("default-local")),
        )
        .expect("hermetic paths must take precedence");

        assert_eq!(
            paths.durable_file("config.json").unwrap(),
            layout.state.join("config.json")
        );
        assert_eq!(
            paths.observe_file("observe-history-v1.json").unwrap(),
            layout.state.join("observe-history-v1.json")
        );
        assert!(!paths
            .durable_file("config.json")
            .unwrap()
            .starts_with(ambient_override));
        std::fs::remove_dir_all(fixture_root).expect("remove hermetic fixture");
    }

    #[test]
    fn accepted_override_co_locates_every_owned_state_file() {
        let root = absolute_fixture("isolated-does-not-need-to-exist");
        let paths = resolve_fixture(Some(root.as_os_str())).expect("valid override");

        let config = paths.durable_file("config.json").unwrap();
        let policy = paths.durable_file("policy.json").unwrap();
        let vetted = paths.durable_file("vetted.json").unwrap();
        let audit = paths.durable_file("audit.jsonl").unwrap();
        let observe = paths.observe_file("observe-history-v1.json").unwrap();
        let policy_transaction = policy.with_extension("transaction.json");
        let vetted_anchor = vetted.with_extension("initialized");
        let vetted_transaction = vetted.with_extension("transaction.json");
        let audit_anchor = audit.with_extension("initialized");
        let audit_transaction = audit.with_extension("transaction.json");

        let all_owned_paths = [
            config.clone(),
            config.with_extension("json.tmp"),
            policy.clone(),
            policy_transaction.clone(),
            policy_transaction.with_extension("json.tmp"),
            policy.with_extension("json.tmp"),
            vetted.clone(),
            vetted_anchor.clone(),
            vetted_anchor.with_extension("initialized.tmp"),
            vetted_transaction.clone(),
            vetted_transaction.with_extension("json.tmp"),
            vetted.with_extension("json.tmp"),
            audit.clone(),
            audit.with_extension("jsonl.tmp"),
            audit_anchor.clone(),
            audit_anchor.with_extension("initialized.tmp"),
            audit_transaction.clone(),
            audit_transaction.with_extension("json.tmp"),
            observe.clone(),
            PathBuf::from(format!("{}.bak", observe.display())),
            PathBuf::from(format!("{}.tmp.42", observe.display())),
        ];
        for path in all_owned_paths {
            assert_eq!(path.parent(), Some(root.as_path()), "{}", path.display());
        }
    }

    #[test]
    fn hermetic_layout_uses_only_its_state_child() {
        let (fixture_root, layout) = existing_hermetic_fixture("state-child");
        let paths = paths_from_hermetic(&layout);
        for path in [
            paths.durable_file("policy.json").unwrap(),
            paths.durable_file("audit.jsonl").unwrap(),
            paths.observe_file("observe-history-v1.json").unwrap(),
        ] {
            assert_eq!(path.parent(), Some(layout.state.as_path()));
            assert!(path.starts_with(&layout.root));
        }
        std::fs::remove_dir_all(fixture_root).expect("remove hermetic fixture");
    }

    #[test]
    fn cached_snapshot_ignores_later_environment_resolution_changes() {
        let cache = OnceLock::new();
        let first_root = absolute_fixture("first-process-snapshot");
        let later_root = absolute_fixture("later-env-change");
        let first = cached_resolve(&cache, || {
            resolve_from(Some(first_root.as_os_str()), None, None)
        })
        .expect("first resolution");
        let later = cached_resolve(&cache, || {
            resolve_from(Some(later_root.as_os_str()), None, None)
        })
        .expect("cached resolution");

        assert_eq!(
            first.durable_file("policy.json").unwrap(),
            first_root.join("policy.json")
        );
        assert_eq!(later, first);
        assert_ne!(
            later.durable_file("policy.json").unwrap(),
            later_root.join("policy.json")
        );
    }

    #[test]
    fn absent_override_preserves_existing_default_roots_exactly() {
        let config_dir = absolute_fixture("roaming-config");
        let local_dir = absolute_fixture("local-data");
        let paths = resolve_from(None, Some(config_dir.clone()), Some(local_dir.clone())).unwrap();

        assert_eq!(
            paths.durable_file("config.json").unwrap(),
            config_dir.join("index").join("config.json")
        );
        assert_eq!(
            paths.observe_file("observe-history-v1.json").unwrap(),
            local_dir.join("index").join("observe-history-v1.json")
        );

        let fallback = resolve_from(None, Some(config_dir.clone()), None).unwrap();
        assert_eq!(
            fallback.observe_file("observe-history-v1.json").unwrap(),
            config_dir.join("index").join("observe-history-v1.json")
        );
    }

    #[test]
    fn invalid_overrides_error_without_resolving_a_default_path() {
        let mut dot = absolute_fixture("dot");
        dot.push(".");
        let mut parent = absolute_fixture("parent");
        parent.push("..");

        let mut invalid = vec![
            OsStr::new(""),
            OsStr::new("relative/state"),
            OsStr::new(r"\\server\share\index-state"),
            OsStr::new("//server/share/index-state"),
            dot.as_os_str(),
            parent.as_os_str(),
        ];
        #[cfg(windows)]
        invalid.push(OsStr::new(r"C:\"));
        #[cfg(not(windows))]
        invalid.push(OsStr::new("/"));

        for raw in invalid {
            let error = resolve_fixture(Some(raw)).expect_err("override must be rejected");
            assert!(error.contains(STATE_ROOT_ENV), "{error}");
        }
    }

    #[test]
    fn existing_file_override_is_rejected_but_nonexistent_directory_is_accepted() {
        let file = std::env::temp_dir().join(format!(
            "index-state-root-existing-file-{}",
            std::process::id()
        ));
        std::fs::write(&file, b"not a directory").expect("create fixture");
        let error = resolve_from(Some(file.as_os_str()), None, None)
            .expect_err("existing file must be rejected");
        assert!(error.contains("existing file"), "{error}");
        std::fs::remove_file(&file).expect("remove fixture");

        let nonexistent = file.with_extension("missing-directory");
        assert!(!nonexistent.exists());
        let paths =
            resolve_from(Some(nonexistent.as_os_str()), None, None).expect("first-run root");
        assert_eq!(
            paths.durable_file("config.json").unwrap(),
            nonexistent.join("config.json")
        );
    }

    #[cfg(windows)]
    #[test]
    fn existing_directory_symlink_or_reparse_root_is_rejected_when_creation_is_permitted() {
        use std::os::windows::fs::symlink_dir;

        let base = std::env::temp_dir().join(format!(
            "index-state-root-reparse-test-{}",
            std::process::id()
        ));
        let target = base.join("target");
        let link = base.join("link");
        std::fs::create_dir_all(&target).expect("create target");
        match symlink_dir(&target, &link) {
            Ok(()) => {}
            Err(error)
                if error.kind() == std::io::ErrorKind::PermissionDenied
                    || error.raw_os_error() == Some(1314) =>
            {
                let _ = std::fs::remove_dir_all(&base);
                return;
            }
            Err(error) => panic!("create directory symlink fixture: {error}"),
        }

        let error =
            resolve_from(Some(link.as_os_str()), None, None).expect_err("reparse root must fail");
        assert!(
            error.contains("symbolic link") || error.contains("reparse point"),
            "{error}"
        );
        std::fs::remove_dir(&link).expect("remove link only");
        std::fs::remove_dir_all(&base).expect("remove fixture");
    }

    #[cfg(windows)]
    #[test]
    fn cached_hermetic_state_rejects_post_start_junction_swap_before_any_state_handoff() {
        use std::process::Command;

        let base = std::env::temp_dir().join(format!(
            "index-hermetic-state-swap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ));
        let root = base.join("proof");
        let state = root.join("state");
        let parked_state = root.join("state-before-swap");
        let ambient = base.join("ambient");
        for directory in [&state, &ambient] {
            std::fs::create_dir_all(directory).expect("create swap fixture directory");
        }
        let canonical_root = std::fs::canonicalize(&root).expect("canonical proof root");
        let canonical_state = std::fs::canonicalize(&state).expect("canonical proof state");
        let layout = HermeticLayout {
            root: canonical_root.clone(),
            home: canonical_root.join("home"),
            cwd: canonical_root.join("cwd"),
            state: canonical_state,
        };
        let paths = paths_from_hermetic(&layout);
        let ambient_policy = ambient.join("policy.json");
        let ambient_observe = ambient.join("observe-history-v1.json");
        std::fs::write(&ambient_policy, b"ambient-policy-must-not-be-read")
            .expect("seed ambient policy");

        std::fs::rename(&state, &parked_state).expect("park validated state directory");
        let junction = Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&state)
            .arg(&ambient)
            .output()
            .expect("invoke junction creation");
        assert!(
            junction.status.success(),
            "junction creation failed: {}",
            String::from_utf8_lossy(&junction.stderr)
        );

        let policy_error = paths
            .durable_file("policy.json")
            .expect_err("post-start state junction must block durable state");
        let observe_error = paths
            .observe_file("observe-history-v1.json")
            .expect_err("post-start state junction must block Observe cache");
        assert!(
            policy_error.contains("changed after startup"),
            "{policy_error}"
        );
        assert!(
            observe_error.contains("changed after startup"),
            "{observe_error}"
        );
        assert_eq!(
            std::fs::read(&ambient_policy).expect("ambient policy remains readable to test"),
            b"ambient-policy-must-not-be-read"
        );
        assert!(
            !ambient_observe.exists(),
            "guarded Observe path resolution must not create ambient cache state"
        );

        std::fs::remove_dir(&state).expect("remove junction only");
        std::fs::rename(&parked_state, &state).expect("restore state directory");
        std::fs::remove_dir_all(&base).expect("remove swap fixture");
    }

    #[test]
    fn state_override_does_not_change_source_history_discovery_roots() {
        let environment =
            PathEnvironment::fixture(HostPlatform::Windows, PathBuf::from(r"C:\Users\fixture"))
                .with_roaming_app_data(PathBuf::from(r"C:\Users\fixture\AppData\Roaming"))
                .with_local_app_data(PathBuf::from(r"C:\Users\fixture\AppData\Local"))
                .with_path_variable("CLAUDE_CONFIG_DIR", r"C:\history\claude")
                .with_path_variable("CODEX_HOME", r"C:\history\codex");
        let roots = || {
            declared_sources(&environment)
                .into_iter()
                .flat_map(|source| source.roots.into_iter().map(|root| root.path))
                .collect::<Vec<_>>()
        };
        let before = roots();

        let isolated = absolute_fixture("isolation-only");
        resolve_fixture(Some(isolated.as_os_str())).expect("valid state override");

        assert_eq!(roots(), before);
        assert!(before
            .iter()
            .any(|path| path.starts_with(PathBuf::from(r"C:\history\claude"))));
        assert!(before
            .iter()
            .any(|path| path.starts_with(PathBuf::from(r"C:\history\codex"))));
    }
}
