// @agent-context: runtime path resolution and bounded project-root discovery.
// The location catalog lives in registry.rs; this module resolves it without a
// broad disk crawl. Project roots come from an explicit override, a project-like
// current directory, and cwd metadata in a bounded set of known agent histories.

use std::collections::{BTreeSet, HashMap};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{BufRead, BufReader, Read};
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

use crate::agents::registry::{AgentSpec, BaseDir, GlobSpec, HistorySpec, RootSpec};
use crate::proof_mode::HermeticLayout;

// These are corruption/OOM guards, not product sampling limits. Current-device
// source roots are fully covered (Claude 3,707; Codex 1,562); project discovery
// must not quietly depend on whichever 96 transcripts happen to be newest.
const MAX_HISTORY_CANDIDATES: usize = 100_000;
const MAX_HISTORY_FILES_PER_PROVIDER: usize = 100_000;
const MAX_HISTORY_BYTES: u64 = 256 * 1024;
const MAX_HISTORY_LINES: usize = 128;
const MAX_HISTORY_ERRORS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    Windows,
    MacOs,
    Linux,
}

impl Platform {
    fn current() -> Self {
        if cfg!(target_os = "windows") {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuntimeEnvironment {
    pub platform: Platform,
    pub home: PathBuf,
    pub current_dir: PathBuf,
    vars: HashMap<String, String>,
    hermetic_root: Option<PathBuf>,
}

impl RuntimeEnvironment {
    pub fn current() -> Result<Self, String> {
        let proof = HermeticLayout::detect()?;
        let (home, current_dir, vars, hermetic_root) = match proof {
            Some(layout) => (layout.home, layout.cwd, HashMap::new(), Some(layout.root)),
            None => (
                dirs::home_dir().ok_or_else(|| "could not determine home directory".to_string())?,
                std::env::current_dir()
                    .map_err(|e| format!("could not determine current directory: {e}"))?,
                std::env::vars().collect(),
                None,
            ),
        };
        Ok(Self {
            platform: Platform::current(),
            home,
            current_dir,
            vars,
            hermetic_root,
        })
    }

    #[cfg(test)]
    pub(super) fn fixture(
        platform: Platform,
        home: impl Into<PathBuf>,
        current_dir: impl Into<PathBuf>,
        vars: &[(&str, &str)],
    ) -> Self {
        Self {
            platform,
            home: home.into(),
            current_dir: current_dir.into(),
            vars: vars
                .iter()
                .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
                .collect(),
            hermetic_root: None,
        }
    }

    #[cfg(test)]
    pub(super) fn hermetic_fixture(
        platform: Platform,
        root: impl Into<PathBuf>,
        home: impl Into<PathBuf>,
        current_dir: impl Into<PathBuf>,
    ) -> Self {
        let root = root.into();
        let home = home.into();
        let current_dir = current_dir.into();
        Self {
            platform,
            home: std::fs::canonicalize(&home).unwrap_or(home),
            current_dir: std::fs::canonicalize(&current_dir).unwrap_or(current_dir),
            vars: HashMap::new(),
            hermetic_root: Some(std::fs::canonicalize(&root).unwrap_or(root)),
        }
    }

    pub fn hermetic_root(&self) -> Option<&Path> {
        self.hermetic_root.as_deref()
    }

    fn var(&self, name: &str) -> Option<&str> {
        self.vars
            .get(name)
            .map(String::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
    }

    pub fn base_origin(&self, base: BaseDir) -> &'static str {
        if self.hermetic_root.is_some() {
            return "isolated-proof";
        }
        match base {
            BaseDir::Project => "project",
            BaseDir::Absolute(_) => "absolute",
            BaseDir::ConfigHome if self.var("XDG_CONFIG_HOME").is_some() => "environment-override",
            BaseDir::AppData if self.var("APPDATA").is_some() => "environment-override",
            BaseDir::FlatpakConfigHome => "environment-override",
            BaseDir::EnvOrHome { variable, .. } if self.var(variable).is_some() => {
                "environment-override"
            }
            _ => "default",
        }
    }

    pub fn project_root_origin(&self, root: &Path) -> &'static str {
        if self.hermetic_root.is_some() {
            return "isolated-proof";
        }
        let root_key = path_key(root, self.platform);
        if self
            .var("INDEX_PROJECT_ROOTS")
            .into_iter()
            .flat_map(|value| {
                let separator = if self.platform == Platform::Windows {
                    ';'
                } else {
                    ':'
                };
                value.split(separator)
            })
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .filter(|value| self.allows_explicit_project_root(Path::new(value)))
            .any(|value| path_key(Path::new(value), self.platform) == root_key)
        {
            return "explicit";
        }
        if self
            .current_dir
            .ancestors()
            .take(16)
            .any(|path| path_key(path, self.platform) == root_key)
        {
            return "active-project";
        }
        "history-derived"
    }

    pub fn resolve_base(&self, base: BaseDir, project_root: Option<&Path>) -> Option<PathBuf> {
        if self.hermetic_root.is_some() {
            return self.resolve_hermetic_base(base, project_root);
        }
        match base {
            BaseDir::Home => Some(self.home.clone()),
            // The pinned upstream registry uses xdgConfig with ~/.config fallback
            // on every platform. Do not silently substitute APPDATA here.
            BaseDir::ConfigHome => Some(
                self.var("XDG_CONFIG_HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.home.join(".config")),
            ),
            BaseDir::AppData => Some(self.var("APPDATA").map(PathBuf::from).unwrap_or_else(|| {
                match self.platform {
                    Platform::Windows => self.home.join("AppData").join("Roaming"),
                    Platform::MacOs => self.home.join("Library").join("Application Support"),
                    Platform::Linux => self
                        .var("XDG_CONFIG_HOME")
                        .map(PathBuf::from)
                        .unwrap_or_else(|| self.home.join(".config")),
                }
            })),
            BaseDir::FlatpakConfigHome => self.var("FLATPAK_XDG_CONFIG_HOME").map(PathBuf::from),
            BaseDir::EnvOrHome { variable, fallback } => Some(
                self.var(variable)
                    .map(PathBuf::from)
                    .unwrap_or_else(|| self.home.join(fallback)),
            ),
            BaseDir::Project => project_root.map(Path::to_path_buf),
            BaseDir::Absolute(root) => Some(PathBuf::from(root)),
        }
    }

    fn resolve_hermetic_base(&self, base: BaseDir, project_root: Option<&Path>) -> Option<PathBuf> {
        match base {
            BaseDir::Home => Some(self.home.clone()),
            BaseDir::ConfigHome | BaseDir::FlatpakConfigHome => Some(self.home.join(".config")),
            BaseDir::AppData => Some(match self.platform {
                Platform::Windows => self.home.join("AppData").join("Roaming"),
                Platform::MacOs => self.home.join("Library").join("Application Support"),
                Platform::Linux => self.home.join(".config"),
            }),
            BaseDir::EnvOrHome { fallback, .. } => Some(self.home.join(fallback)),
            BaseDir::Project => project_root.map(Path::to_path_buf),
            // Absolute registry locations describe the host OS, not the fixture.
            BaseDir::Absolute(_) => None,
        }
    }

    pub fn resolve_root(&self, spec: &RootSpec, project_root: Option<&Path>) -> Option<PathBuf> {
        self.resolve_base(spec.base, project_root)
            .map(|base| base.join(spec.path))
    }

    pub fn resolve_glob(&self, spec: &GlobSpec, project_root: Option<&Path>) -> Option<String> {
        let base = self.resolve_base(spec.base, project_root)?;
        let escaped = glob::Pattern::escape(&slash_path(&base));
        Some(if spec.pattern.is_empty() {
            escaped
        } else {
            format!("{escaped}/{}", spec.pattern.trim_start_matches(['/', '\\']))
        })
    }

    pub fn resolve_allowed_root(
        &self,
        spec: &GlobSpec,
        project_root: Option<&Path>,
    ) -> Option<PathBuf> {
        let base = self.resolve_base(spec.base, project_root)?;
        let mut literal = PathBuf::new();
        for segment in spec.pattern.split(['/', '\\']) {
            if segment
                .chars()
                .any(|character| matches!(character, '*' | '?' | '[' | '{'))
            {
                break;
            }
            if !segment.is_empty() {
                literal.push(segment);
            }
        }
        Some(base.join(literal))
    }

    fn resolve_history_glob(&self, spec: &HistorySpec) -> Option<String> {
        let base = self.resolve_base(spec.base, None)?;
        let escaped = glob::Pattern::escape(&slash_path(&base));
        Some(format!(
            "{escaped}/{}",
            spec.pattern.trim_start_matches(['/', '\\'])
        ))
    }

    fn resolve_history_allowed_root(&self, spec: &HistorySpec) -> Option<PathBuf> {
        let base = self.resolve_base(spec.base, None)?;
        let mut literal = PathBuf::new();
        for segment in spec.pattern.split(['/', '\\']) {
            if segment
                .chars()
                .any(|character| matches!(character, '*' | '?' | '[' | '{'))
            {
                break;
            }
            if !segment.is_empty() {
                literal.push(segment);
            }
        }
        Some(base.join(literal))
    }

    fn allows_explicit_project_root(&self, root: &Path) -> bool {
        self.allows_discovery_path(root)
    }

    fn allows_discovery_path(&self, path: &Path) -> bool {
        self.hermetic_root
            .as_ref()
            .is_none_or(|root| path_is_within(path, root, self.platform))
    }
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn discover_project_roots(env: &RuntimeEnvironment, registry: &[AgentSpec]) -> Vec<PathBuf> {
    discover_project_roots_with_status(env, registry).0
}

pub fn discover_project_roots_with_status(
    env: &RuntimeEnvironment,
    registry: &[AgentSpec],
) -> (Vec<PathBuf>, bool, Vec<String>) {
    let mut roots = BTreeSet::<String>::new();
    let mut paths = Vec::<PathBuf>::new();
    let mut complete = true;
    let mut history_errors = Vec::new();

    if let Some(explicit) = env.var("INDEX_PROJECT_ROOTS") {
        let separator = if env.platform == Platform::Windows {
            ';'
        } else {
            ':'
        };
        for raw in explicit
            .split(separator)
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            if !env.allows_explicit_project_root(Path::new(raw)) {
                continue;
            }
            // An explicit root is an operator assertion, not an opportunistic hint.
            // Keep it in the bounded discovery evidence even when it cannot be
            // inspected, so the caller can surface a partial report instead of
            // silently presenting the configured project as empty.
            insert_explicit_project_root(env, PathBuf::from(raw), &mut roots, &mut paths);
        }
    }

    if looks_like_project_root(&env.current_dir) {
        insert_project_and_ancestors(env, env.current_dir.clone(), &mut roots, &mut paths);
    }

    let mut seen_history_patterns = BTreeSet::new();
    for agent in registry {
        for history in &agent.history_roots {
            let (Some(pattern), Some(allowed_root)) = (
                env.resolve_history_glob(history),
                env.resolve_history_allowed_root(history),
            ) else {
                continue;
            };
            if !seen_history_patterns.insert(pattern.clone()) {
                continue;
            }
            let (history_files, history_complete) =
                newest_history_files(env, &pattern, &allowed_root);
            if !history_complete {
                complete = false;
                push_history_error(&mut history_errors);
            }
            for path in history_files {
                include_history_project_root(
                    env,
                    &path,
                    &mut roots,
                    &mut paths,
                    &mut complete,
                    &mut history_errors,
                );
            }
        }
    }

    paths.sort_by_key(|path| path_key(path, env.platform));
    (paths, complete, history_errors)
}

fn path_is_within(path: &Path, root: &Path, platform: Platform) -> bool {
    let candidate_key = path_key(path, platform);
    let root_key = path_key(root, platform);
    candidate_key == root_key
        || candidate_key
            .strip_prefix(&format!("{root_key}/"))
            .is_some()
}

fn push_history_error(errors: &mut Vec<String>) {
    if errors.len() < MAX_HISTORY_ERRORS {
        errors.push("A configured history source could not be read.".to_string());
    }
}

fn include_history_project_root(
    env: &RuntimeEnvironment,
    path: &Path,
    keys: &mut BTreeSet<String>,
    paths: &mut Vec<PathBuf>,
    complete: &mut bool,
    errors: &mut Vec<String>,
) {
    match cwd_from_history(env, path) {
        Ok(Some(cwd)) if cwd.is_dir() => insert_project_and_ancestors(env, cwd, keys, paths),
        Ok(Some(_)) => {
            *complete = false;
            push_history_error(errors);
        }
        Ok(None) => {}
        Err(()) => {
            *complete = false;
            push_history_error(errors);
        }
    }
}

fn insert_project_and_ancestors(
    env: &RuntimeEnvironment,
    project: PathBuf,
    keys: &mut BTreeSet<String>,
    paths: &mut Vec<PathBuf>,
) {
    if !project.is_dir() || !env.allows_discovery_path(&project) {
        return;
    }
    let home_key = path_key(&env.home, env.platform);
    if path_key(&project, env.platform) == home_key {
        return;
    }
    insert_existing_dir(env, project.clone(), keys, paths);

    for ancestor in project.ancestors().skip(1).take(16) {
        if path_key(ancestor, env.platform) == home_key {
            break;
        }
        if looks_like_project_root(ancestor) {
            insert_existing_dir(env, ancestor.to_path_buf(), keys, paths);
        }
    }
}

fn insert_existing_dir(
    env: &RuntimeEnvironment,
    path: PathBuf,
    keys: &mut BTreeSet<String>,
    paths: &mut Vec<PathBuf>,
) {
    if !path.is_dir() {
        return;
    }
    let canonical = std::fs::canonicalize(&path).unwrap_or(path);
    if !env.allows_discovery_path(&canonical) {
        return;
    }
    if keys.insert(path_key(&canonical, env.platform)) {
        paths.push(canonical);
    }
}

fn insert_explicit_project_root(
    env: &RuntimeEnvironment,
    path: PathBuf,
    keys: &mut BTreeSet<String>,
    paths: &mut Vec<PathBuf>,
) {
    let canonical = std::fs::canonicalize(&path).unwrap_or(path);
    if !env.allows_discovery_path(&canonical) {
        return;
    }
    if keys.insert(path_key(&canonical, env.platform)) {
        paths.push(canonical);
    }
}

fn looks_like_project_root(path: &Path) -> bool {
    [
        ".git",
        ".agents",
        ".claude",
        ".codex",
        ".cursor",
        "AGENTS.md",
        "CLAUDE.md",
        "GEMINI.md",
        "package.json",
        "Cargo.toml",
        "pyproject.toml",
    ]
    .iter()
    .any(|marker| path.join(marker).exists())
}

fn newest_history_files(
    env: &RuntimeEnvironment,
    pattern: &str,
    allowed_root: &Path,
) -> (Vec<PathBuf>, bool) {
    if let Some(hermetic_root) = env.hermetic_root() {
        let collected =
            match hermetic_glob_files(pattern, allowed_root, hermetic_root, env.platform) {
                Ok(collected) => collected,
                Err(()) => return (Vec::new(), false),
            };
        let mut candidates = Vec::new();
        let mut complete = collected.complete;
        for (index, entry) in collected.paths.into_iter().enumerate() {
            if index >= MAX_HISTORY_CANDIDATES {
                complete = false;
                break;
            }
            let Ok(metadata) = std::fs::symlink_metadata(&entry) else {
                complete = false;
                continue;
            };
            if metadata_is_reparse(&metadata) || !metadata.is_file() {
                complete = false;
                continue;
            }
            candidates.push((metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH), entry));
        }
        candidates.sort_by(|(a_time, a_path), (b_time, b_path)| {
            b_time
                .cmp(a_time)
                .then_with(|| slash_path(a_path).cmp(&slash_path(b_path)))
        });
        return (
            candidates
                .into_iter()
                .take(MAX_HISTORY_FILES_PER_PROVIDER)
                .map(|(_, path)| path)
                .collect(),
            complete,
        );
    }

    let Ok(entries) = glob::glob(pattern) else {
        return (Vec::new(), false);
    };
    let mut candidates = Vec::new();
    let mut complete = true;
    for (index, entry) in entries.enumerate() {
        if index >= MAX_HISTORY_CANDIDATES {
            complete = false;
            break;
        }
        let Ok(entry) = entry else {
            complete = false;
            continue;
        };
        let Ok(metadata) = entry.metadata() else {
            complete = false;
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        candidates.push((metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH), entry));
    }
    candidates.sort_by(|(a_time, a_path), (b_time, b_path)| {
        b_time
            .cmp(a_time)
            .then_with(|| slash_path(a_path).cmp(&slash_path(b_path)))
    });
    let paths = candidates
        .into_iter()
        .take(MAX_HISTORY_FILES_PER_PROVIDER)
        .map(|(_, path)| path)
        .collect();
    (paths, complete)
}

fn cwd_from_history(env: &RuntimeEnvironment, path: &Path) -> Result<Option<PathBuf>, ()> {
    let file = if let Some(hermetic_root) = env.hermetic_root() {
        open_plain_file(path, hermetic_root, env.platform)?
    } else {
        File::open(path).map_err(|_| ())?
    };
    let mut reader = BufReader::new(file.take(MAX_HISTORY_BYTES));
    let mut line = String::new();
    for _ in 0..MAX_HISTORY_LINES {
        line.clear();
        if reader.read_line(&mut line).map_err(|_| ())? == 0 {
            break;
        }
        let Ok(value) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        if let Some(cwd) = extract_cwd(&value) {
            return Ok(Some(PathBuf::from(cwd)));
        }
    }
    Ok(None)
}

pub(super) struct HermeticGlob {
    pub paths: Vec<PathBuf>,
    pub rejected: u32,
    pub complete: bool,
}

pub(super) enum HermeticPathState {
    Missing,
    Plain(Metadata),
    Rejected,
}

pub(super) fn hermetic_path_state(
    path: &Path,
    hermetic_root: &Path,
    platform: Platform,
) -> Result<HermeticPathState, ()> {
    match std::fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HermeticPathState::Missing);
        }
        Err(_) => return Err(()),
        Ok(_) => {}
    }
    let canonical_boundary = std::fs::canonicalize(hermetic_root).map_err(|_| ())?;
    Ok(
        match validated_plain_path(path, &canonical_boundary, platform)? {
            Some((_, metadata)) => HermeticPathState::Plain(metadata),
            None => HermeticPathState::Rejected,
        },
    )
}

/// Match files below a proof root without letting the glob crate enumerate a
/// junction first. Every directory is checked with `symlink_metadata` before
/// `read_dir`, and only canonical paths contained by the proof root are queued.
pub(super) fn hermetic_glob_files(
    pattern: &str,
    allowed_root: &Path,
    hermetic_root: &Path,
    platform: Platform,
) -> Result<HermeticGlob, ()> {
    let matcher = glob::Pattern::new(pattern).map_err(|_| ())?;
    let canonical_boundary = std::fs::canonicalize(hermetic_root).map_err(|_| ())?;
    match std::fs::symlink_metadata(allowed_root) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(HermeticGlob {
                paths: Vec::new(),
                rejected: 0,
                complete: true,
            });
        }
        Err(_) => return Err(()),
    }
    let options = glob::MatchOptions {
        case_sensitive: platform != Platform::Windows,
        require_literal_separator: true,
        require_literal_leading_dot: false,
    };
    let Some((canonical_start, start_metadata)) =
        validated_plain_path(allowed_root, &canonical_boundary, platform)?
    else {
        return Ok(HermeticGlob {
            paths: Vec::new(),
            rejected: 1,
            complete: false,
        });
    };

    if start_metadata.is_file() {
        return Ok(HermeticGlob {
            paths: matcher
                .matches_with(&slash_path(&canonical_start), options)
                .then_some(canonical_start)
                .into_iter()
                .collect(),
            rejected: 0,
            complete: true,
        });
    }
    if !start_metadata.is_dir() {
        return Ok(HermeticGlob {
            paths: Vec::new(),
            rejected: 1,
            complete: false,
        });
    }

    let mut paths = Vec::new();
    let mut stack = vec![canonical_start];
    let mut rejected = 0u32;
    let mut complete = true;
    while let Some(dir) = stack.pop() {
        let Some((canonical_dir, metadata)) =
            validated_plain_path(&dir, &canonical_boundary, platform)?
        else {
            rejected = rejected.saturating_add(1);
            complete = false;
            continue;
        };
        if !metadata.is_dir() {
            rejected = rejected.saturating_add(1);
            complete = false;
            continue;
        }
        let entries = match std::fs::read_dir(&canonical_dir) {
            Ok(entries) => entries,
            Err(_) => {
                complete = false;
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(_) => {
                    complete = false;
                    continue;
                }
            };
            let candidate = entry.path();
            let metadata = match std::fs::symlink_metadata(&candidate) {
                Ok(metadata) => metadata,
                Err(_) => {
                    complete = false;
                    continue;
                }
            };
            if metadata_is_reparse(&metadata) {
                rejected = rejected.saturating_add(1);
                complete = false;
                continue;
            }
            if metadata.is_dir() {
                stack.push(candidate);
                continue;
            }
            if !metadata.is_file() {
                continue;
            }
            let Some((canonical, canonical_metadata)) =
                validated_plain_path(&candidate, &canonical_boundary, platform)?
            else {
                rejected = rejected.saturating_add(1);
                complete = false;
                continue;
            };
            // Windows canonical paths use the extended `\\?\` spelling, while the
            // declared pattern is rooted at the ordinary drive path. Match the
            // normalized display spelling only; all traversal and containment
            // decisions above remain on canonical paths.
            if canonical_metadata.is_file()
                && matcher.matches_with(&slash_path(&canonical), options)
            {
                paths.push(canonical);
            }
        }
    }
    paths.sort_by_key(|path| path_key(path, platform));
    Ok(HermeticGlob {
        paths,
        rejected,
        complete,
    })
}

fn open_plain_file(path: &Path, hermetic_root: &Path, platform: Platform) -> Result<File, ()> {
    let canonical_boundary = std::fs::canonicalize(hermetic_root).map_err(|_| ())?;
    let Some((canonical, path_metadata)) =
        validated_plain_path(path, &canonical_boundary, platform)?
    else {
        return Err(());
    };
    if !path_metadata.is_file() {
        return Err(());
    }

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(&canonical).map_err(|_| ())?;
    let handle_metadata = file.metadata().map_err(|_| ())?;
    if metadata_is_reparse(&handle_metadata)
        || !handle_metadata.is_file()
        || !same_file_identity(&path_metadata, &handle_metadata)
    {
        return Err(());
    }
    let Some((after_open, after_metadata)) =
        validated_plain_path(&canonical, &canonical_boundary, platform)?
    else {
        return Err(());
    };
    if path_key(&after_open, platform) != path_key(&canonical, platform)
        || !same_file_identity(&handle_metadata, &after_metadata)
    {
        return Err(());
    }
    Ok(file)
}

fn validated_plain_path(
    candidate: &Path,
    canonical_boundary: &Path,
    platform: Platform,
) -> Result<Option<(PathBuf, Metadata)>, ()> {
    let metadata = match std::fs::symlink_metadata(candidate) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    if metadata_is_reparse(&metadata)
        || !plain_ancestor_chain(candidate, canonical_boundary, platform)?
    {
        return Ok(None);
    }
    let canonical = std::fs::canonicalize(candidate).map_err(|_| ())?;
    if !path_is_within(&canonical, canonical_boundary, platform) {
        return Ok(None);
    }
    let canonical_metadata = std::fs::symlink_metadata(&canonical).map_err(|_| ())?;
    if metadata_is_reparse(&canonical_metadata) {
        return Ok(None);
    }
    Ok(Some((canonical, canonical_metadata)))
}

fn plain_ancestor_chain(candidate: &Path, boundary: &Path, platform: Platform) -> Result<bool, ()> {
    let boundary_key = lexical_path_key(boundary, platform);
    let mut cursor = Some(candidate);
    while let Some(path) = cursor {
        let metadata = std::fs::symlink_metadata(path).map_err(|_| ())?;
        if metadata_is_reparse(&metadata) {
            return Ok(false);
        }
        if lexical_path_key(path, platform) == boundary_key {
            return Ok(true);
        }
        cursor = path.parent();
    }
    Ok(false)
}

fn lexical_path_key(path: &Path, platform: Platform) -> String {
    let mut key = slash_path(&lexical_normalize(path));
    if let Some(stripped) = key.strip_prefix("//?/") {
        key = stripped.to_string();
    }
    while key.ends_with('/') && key.len() > 1 {
        key.pop();
    }
    if platform == Platform::Windows {
        key.make_ascii_lowercase();
    }
    key
}

#[cfg(windows)]
fn metadata_is_reparse(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn metadata_is_reparse(metadata: &Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(unix)]
fn same_file_identity(left: &Metadata, right: &Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(windows)]
fn same_file_identity(left: &Metadata, right: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    left.file_attributes() == right.file_attributes()
        && left.creation_time() == right.creation_time()
        && left.last_write_time() == right.last_write_time()
        && left.file_size() == right.file_size()
}

#[cfg(not(any(unix, windows)))]
fn same_file_identity(left: &Metadata, right: &Metadata) -> bool {
    left.len() == right.len()
        && left.modified().ok() == right.modified().ok()
        && left.created().ok() == right.created().ok()
}

fn extract_cwd(value: &serde_json::Value) -> Option<&str> {
    [
        "/cwd",
        "/payload/cwd",
        "/session_meta/payload/cwd",
        "/projectPath",
        "/project_path",
    ]
    .iter()
    .find_map(|pointer| value.pointer(pointer).and_then(serde_json::Value::as_str))
    .map(str::trim)
    .filter(|cwd| !cwd.is_empty())
}

pub fn path_key(path: &Path, platform: Platform) -> String {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| lexical_normalize(path));
    let mut key = slash_path(&canonical);
    if let Some(stripped) = key.strip_prefix("//?/") {
        key = stripped.to_string();
    }
    while key.ends_with('/') && key.len() > 1 {
        key.pop();
    }
    if platform == Platform::Windows {
        key.make_ascii_lowercase();
    }
    key
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn slash_path(path: &Path) -> String {
    let normalized = path.to_string_lossy().replace('\\', "/");
    if let Some(network_path) = normalized.strip_prefix("//?/UNC/") {
        format!("//{network_path}")
    } else if let Some(drive_path) = normalized.strip_prefix("//?/") {
        drive_path.to_string()
    } else {
        normalized
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::registry::{Attribution, LocationScope};
    use crate::models::artifact::ArtifactType;

    #[test]
    fn hermetic_layout_ignores_hostile_provider_roots_and_absolute_registry_bases() {
        let root = std::env::temp_dir().join("index-hermetic-root");
        let home = root.join("home");
        let cwd = root.join("cwd");
        let mut env = RuntimeEnvironment::hermetic_fixture(Platform::Windows, &root, &home, &cwd);
        for (name, value) in [
            ("CODEX_HOME", r"C:\real-user\codex"),
            ("APPDATA", r"C:\real-user\AppData\Roaming"),
            ("XDG_CONFIG_HOME", r"C:\real-user\config"),
        ] {
            env.vars.insert(name.to_string(), value.to_string());
        }

        assert_eq!(
            env.resolve_base(
                BaseDir::EnvOrHome {
                    variable: "CODEX_HOME",
                    fallback: ".codex",
                },
                None,
            ),
            Some(home.join(".codex")),
        );
        assert_eq!(
            env.resolve_base(BaseDir::AppData, None),
            Some(home.join("AppData").join("Roaming")),
        );
        assert_eq!(
            env.resolve_base(BaseDir::ConfigHome, None),
            Some(home.join(".config")),
        );
        assert_eq!(
            env.resolve_base(BaseDir::Absolute("/etc/codex"), None),
            None
        );
        assert_eq!(env.base_origin(BaseDir::Home), "isolated-proof");
        assert!(!env.allows_explicit_project_root(Path::new(r"C:\real-user\project")));
        assert!(env.allows_explicit_project_root(&home.join("fixture-project")));
    }

    #[test]
    fn hermetic_layout_rejects_explicit_project_roots_outside_the_fixture() {
        let fixture_root = std::env::temp_dir().join("index-hermetic-fixture-root");
        let fixture_home = fixture_root.join("home");
        let fixture_cwd = fixture_root.join("cwd");
        let external = std::env::temp_dir().join("index-hermetic-external-project");
        std::fs::create_dir_all(&external).expect("external fixture");
        let external_text = external.to_string_lossy().to_string();
        let mut env = RuntimeEnvironment::hermetic_fixture(
            Platform::Windows,
            &fixture_root,
            &fixture_home,
            &fixture_cwd,
        );
        env.vars
            .insert("INDEX_PROJECT_ROOTS".to_string(), external_text);

        let roots = discover_project_roots(&env, &[]);
        let _ = std::fs::remove_dir_all(&external);

        assert!(roots.is_empty());
    }

    #[test]
    fn windows_resolves_overrides_and_appdata() {
        let env = RuntimeEnvironment::fixture(
            Platform::Windows,
            r"C:\Users\Ada",
            r"C:\work",
            &[
                ("CODEX_HOME", r"D:\Codex"),
                ("APPDATA", r"C:\Users\Ada\AppData\Roaming"),
            ],
        );
        let codex = RootSpec::env_or_home("CODEX_HOME", ".codex", "skills");
        assert_eq!(
            slash_path(&env.resolve_root(&codex, None).unwrap()),
            "D:/Codex/skills"
        );
        let zed = RootSpec::new(BaseDir::AppData, "Zed");
        assert_eq!(
            slash_path(&env.resolve_root(&zed, None).unwrap()),
            "C:/Users/Ada/AppData/Roaming/Zed"
        );
    }

    #[test]
    fn macos_uses_application_support_for_appdata_and_xdg_for_config() {
        let env =
            RuntimeEnvironment::fixture(Platform::MacOs, "/Users/ada", "/Users/ada/work", &[]);
        assert_eq!(
            slash_path(
                &env.resolve_root(&RootSpec::new(BaseDir::AppData, "Zed"), None)
                    .unwrap()
            ),
            "/Users/ada/Library/Application Support/Zed"
        );
        assert_eq!(
            slash_path(
                &env.resolve_root(&RootSpec::new(BaseDir::ConfigHome, "opencode"), None)
                    .unwrap()
            ),
            "/Users/ada/.config/opencode"
        );
    }

    #[test]
    fn project_glob_resolves_only_with_a_project_root() {
        let env = RuntimeEnvironment::fixture(Platform::Linux, "/home/ada", "/tmp", &[]);
        let spec = GlobSpec::new(
            BaseDir::Project,
            ".agents/skills/**/SKILL.md",
            ArtifactType::Skill,
            LocationScope::Project,
            Attribution::Shared,
        );
        assert!(env.resolve_glob(&spec, None).is_none());
        assert_eq!(
            env.resolve_glob(&spec, Some(Path::new("/work/repo")))
                .unwrap(),
            "/work/repo/.agents/skills/**/SKILL.md"
        );
        assert_eq!(
            slash_path(
                &env.resolve_allowed_root(&spec, Some(Path::new("/work/repo")))
                    .unwrap()
            ),
            "/work/repo/.agents/skills"
        );
    }

    #[test]
    fn active_project_includes_marker_bearing_workspace_ancestor() {
        let root = std::env::temp_dir().join(format!("index-project-roots-{}", std::process::id()));
        let home = root.join("home");
        let workspace = home.join("Documents");
        let project = workspace.join("repo");
        std::fs::create_dir_all(workspace.join(".agents").join("skills")).unwrap();
        std::fs::create_dir_all(project.join(".git")).unwrap();
        let env = RuntimeEnvironment {
            platform: Platform::Windows,
            home,
            current_dir: project.clone(),
            vars: HashMap::new(),
            hermetic_root: None,
        };

        let roots = discover_project_roots(&env, &[]);

        assert!(roots.iter().any(|candidate| {
            path_key(candidate, Platform::Windows) == path_key(&project, Platform::Windows)
        }));
        assert!(roots.iter().any(|candidate| {
            path_key(candidate, Platform::Windows) == path_key(&workspace, Platform::Windows)
        }));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn derived_home_directory_is_not_project_scoped() {
        let root = std::env::temp_dir().join(format!("index-project-home-{}", std::process::id()));
        let home = root.join("home");
        std::fs::create_dir_all(home.join(".git")).unwrap();
        let env = RuntimeEnvironment {
            platform: Platform::Windows,
            home: home.clone(),
            current_dir: home,
            vars: HashMap::new(),
            hermetic_root: None,
        };

        let roots = discover_project_roots(&env, &[]);
        let _ = std::fs::remove_dir_all(&root);

        assert!(
            roots.is_empty(),
            "the user home is a global scope, not a project"
        );
    }

    #[test]
    fn explicit_project_root_is_retained_when_the_path_cannot_be_inspected() {
        let home =
            std::env::temp_dir().join(format!("index-project-explicit-{}", std::process::id()));
        let inaccessible = home.join("configured-but-unavailable");
        let inaccessible_text = inaccessible.to_string_lossy().to_string();
        let env = RuntimeEnvironment::fixture(
            Platform::Windows,
            &home,
            &home,
            &[("INDEX_PROJECT_ROOTS", &inaccessible_text)],
        );

        let roots = discover_project_roots(&env, &[]);

        assert_eq!(roots, vec![inaccessible]);
    }

    #[test]
    fn unreadable_history_file_marks_discovery_partial_with_a_safe_diagnostic() {
        let root =
            std::env::temp_dir().join(format!("index-history-read-failure-{}", std::process::id()));
        let missing_history = root.join("unavailable.jsonl");
        let env = RuntimeEnvironment::fixture(Platform::Windows, &root, &root, &[]);
        let mut keys = BTreeSet::new();
        let mut paths = Vec::new();
        let mut complete = true;
        let mut errors = Vec::new();

        include_history_project_root(
            &env,
            &missing_history,
            &mut keys,
            &mut paths,
            &mut complete,
            &mut errors,
        );

        assert!(!complete);
        assert!(paths.is_empty());
        assert_eq!(errors, ["A configured history source could not be read."]);
        assert!(!errors[0].contains("index-history-read-failure"));
    }

    #[test]
    fn non_directory_history_cwd_marks_discovery_partial_with_a_safe_diagnostic() {
        let root = std::env::temp_dir().join(format!(
            "index-history-cwd-not-directory-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).expect("fixture root");
        let cwd_file = root.join("not-a-project.txt");
        let history = root.join("history.jsonl");
        std::fs::write(&cwd_file, "fixture").expect("cwd file");
        std::fs::write(&history, serde_json::json!({ "cwd": cwd_file }).to_string())
            .expect("history fixture");
        let env = RuntimeEnvironment::fixture(Platform::Windows, &root, &root, &[]);
        let mut keys = BTreeSet::new();
        let mut paths = Vec::new();
        let mut complete = true;
        let mut errors = Vec::new();

        include_history_project_root(
            &env,
            &history,
            &mut keys,
            &mut paths,
            &mut complete,
            &mut errors,
        );
        let _ = std::fs::remove_dir_all(&root);

        assert!(!complete);
        assert!(paths.is_empty());
        assert_eq!(errors, ["A configured history source could not be read."]);
    }

    #[test]
    fn history_enumeration_failure_is_reported_as_partial_with_a_safe_diagnostic() {
        let root = std::env::temp_dir().join(format!(
            "index-history-enumeration-failure-{}",
            std::process::id()
        ));
        let env = RuntimeEnvironment::fixture(Platform::Windows, &root, &root, &[]);
        let specs = [AgentSpec {
            id: "fixture",
            name: "Fixture",
            color: "#000000",
            globs: Vec::new(),
            install_probes: Vec::new(),
            history_roots: vec![HistorySpec {
                base: BaseDir::Home,
                pattern: "[",
            }],
        }];

        let (_, complete, errors) = discover_project_roots_with_status(&env, &specs);

        assert!(!complete);
        assert_eq!(errors, ["A configured history source could not be read."]);
    }

    #[test]
    fn path_keys_follow_platform_case_semantics() {
        let upper = Path::new("C:/Users/Ada/Project/SKILL.md");
        let lower = Path::new("c:/users/ada/project/skill.md");
        assert_eq!(
            path_key(upper, Platform::Windows),
            path_key(lower, Platform::Windows)
        );
        assert_ne!(
            path_key(Path::new("/Users/Ada/SKILL.md"), Platform::MacOs),
            path_key(Path::new("/users/ada/skill.md"), Platform::MacOs)
        );
    }

    #[test]
    fn windows_verbatim_prefix_is_removed_before_globbing() {
        assert_eq!(
            slash_path(Path::new(r"\\?\C:\Users\Ada\Documents")),
            "C:/Users/Ada/Documents"
        );
        assert_eq!(
            slash_path(Path::new(r"\\?\UNC\server\share\repo")),
            "//server/share/repo"
        );
    }
}
