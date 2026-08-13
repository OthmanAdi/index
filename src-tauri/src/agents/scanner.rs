// @agent-context: the filesystem scanner. For every agent in the registry it globs the
// configured paths (each distinct pattern walked once per run), reads RAW bytes
// (lossless — the security path must see real bytes), parses metadata, runs the TRUST
// detectors, and stamps a SecurityVerdict on each artifact. Symlinked leaves are
// rejected (stat-before-read, size cap from metadata). Claude settings.json files are
// expanded into per-hook artifacts. Results are deduped by absolute path and rolled
// into an aggregate TrustReport.

use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{Metadata, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::agents::provenance;
use crate::agents::registry::{
    registry, AgentSpec, Attribution, GlobSpec, LocationScope, LOCATION_REGISTRY_VERSION,
    UPSTREAM_SKILLS_COMMIT,
};
use crate::detection::{sibling, trust};
use crate::models::artifact::{Artifact, ArtifactMetadata, ArtifactType, Scope};
use crate::models::scan::ScanOutcome;
use crate::models::security::{SecurityVerdict, TrustCounts, TrustReport, VerdictLevel};
use crate::parsers::{claude_hooks, frontmatter};
use crate::util::{now_unix, sha256_hex};

/// Files larger than this are recorded as skipped rather than scanned.
const MAX_FILE_BYTES: usize = 2_000_000;

#[path = "project_roots.rs"]
mod project_roots;

use project_roots::{discover_project_roots_with_status, path_key, RuntimeEnvironment};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)] // production seam; IPC wiring is intentionally separate
pub struct ProjectRootProbe {
    pub path: String,
    pub origin: String,
    pub exists: bool,
    pub readable: bool,
    pub errors: Vec<String>,
    pub complete: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)] // production seam; IPC wiring is intentionally separate
pub struct InstallProbeEvidence {
    pub agent_id: String,
    pub agent_name: String,
    pub path: String,
    pub origin: String,
    pub exists: bool,
    pub readable: bool,
    pub errors: Vec<String>,
    pub complete: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)] // production seam; IPC wiring is intentionally separate
pub struct RootProbe {
    pub agent_id: String,
    pub agent_name: String,
    pub pattern: String,
    pub root: String,
    pub origin: String,
    pub scope: Scope,
    pub shared: bool,
    pub installed: bool,
    pub exists: bool,
    pub readable: bool,
    pub files_found: u32,
    pub rejected: u32,
    pub errors: Vec<String>,
    pub complete: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)] // production seam; IPC wiring is intentionally separate
pub struct DiscoveryReport {
    pub registry_version: u32,
    pub upstream_commit: String,
    /// Native acceptance evidence. When active, every reported discovery path is
    /// derived from this one canonical root.
    pub isolation_active: bool,
    pub history_errors: Vec<String>,
    pub project_roots: Vec<ProjectRootProbe>,
    pub install_probes: Vec<InstallProbeEvidence>,
    pub roots: Vec<RootProbe>,
    pub complete: bool,
}

/// One scan traversal produces both TRUST artifacts and its filesystem coverage evidence.
/// Keeping them together prevents the UI from immediately walking the same locations again.
#[derive(Debug, Clone)]
pub struct ScanWithDiscovery {
    pub outcome: ScanOutcome,
    pub discovery: DiscoveryReport,
}

/// Produces a read-only, serializable explanation of every discovery decision.
/// This compatibility entry point performs a fresh scan traversal and returns only its
/// coverage evidence. Normal scan IPC uses `scan_all_with_discovery` directly.
pub fn discovery_report() -> Result<DiscoveryReport, String> {
    scan_all_with_discovery().map(|snapshot| snapshot.discovery)
}

#[allow(dead_code)]
fn discovery_report_for_env(env: &RuntimeEnvironment, specs: &[AgentSpec]) -> DiscoveryReport {
    let (project_roots, history_complete, history_errors) =
        discover_project_roots_with_status(env, specs);
    let project_root_probes = project_root_probes(env, &project_roots);

    let mut install_probes = Vec::new();
    let mut installed_agents = HashSet::new();
    for spec in specs {
        for probe in &spec.install_probes {
            let Some(path) = env.resolve_root(probe, None) else {
                continue;
            };
            let state = probe_path_state_for_env(env, &path);
            let mut errors = Vec::new();
            if state.inaccessible {
                push_probe_error(&mut errors, String::new());
            } else if state.exists && !state.readable {
                push_probe_unreadable(&mut errors);
            }
            let exists = state.exists;
            let readable = state.readable;
            if exists {
                installed_agents.insert(spec.id);
            }
            install_probes.push(InstallProbeEvidence {
                agent_id: spec.id.to_string(),
                agent_name: spec.name.to_string(),
                path: path.to_string_lossy().to_string(),
                origin: env.base_origin(probe.base).to_string(),
                exists,
                readable,
                complete: errors.is_empty(),
                errors,
            });
        }
    }
    install_probes.sort_by(|left, right| {
        left.agent_id
            .cmp(&right.agent_id)
            .then_with(|| left.path.cmp(&right.path))
    });
    dedupe_install_probes(&mut install_probes, env.platform);

    let mut targets = resolved_targets(env, specs, &project_roots);
    targets.sort_by(|left, right| {
        left.pattern
            .cmp(&right.pattern)
            .then_with(|| left.spec.id.cmp(right.spec.id))
            .then_with(|| {
                type_order(&left.glob_spec.artifact_type)
                    .cmp(&type_order(&right.glob_spec.artifact_type))
            })
    });
    let mut roots = Vec::new();
    let mut seen = HashSet::new();
    for target in targets {
        let (agent_id, agent_name) = artifact_owner(target.spec, target.glob_spec);
        let dedupe_key = format!(
            "{agent_id}\0{}\0{}\0{}",
            target.pattern,
            type_order(&target.glob_spec.artifact_type),
            target.origin
        );
        if !seen.insert(dedupe_key) {
            continue;
        }
        roots.push(probe_target(
            env,
            target,
            agent_id,
            agent_name,
            &installed_agents,
        ));
    }
    let complete = discovery_is_complete(
        history_complete,
        &project_root_probes,
        &install_probes,
        &roots,
    );
    DiscoveryReport {
        registry_version: LOCATION_REGISTRY_VERSION,
        upstream_commit: UPSTREAM_SKILLS_COMMIT.to_string(),
        isolation_active: env.hermetic_root().is_some(),
        history_errors,
        project_roots: project_root_probes,
        install_probes,
        roots,
        complete,
    }
}

/// Compatibility wrapper for internal callers that only need the TRUST outcome.
pub fn scan_all() -> Result<ScanOutcome, String> {
    scan_all_with_discovery().map(|snapshot| snapshot.outcome)
}

/// Run one filesystem traversal and retain the discovery evidence observed during it.
pub fn scan_all_with_discovery() -> Result<ScanWithDiscovery, String> {
    let env = RuntimeEnvironment::current()?;
    scan_all_for_env(&env, registry())
}

fn scan_all_for_env(
    env: &RuntimeEnvironment,
    specs: &[AgentSpec],
) -> Result<ScanWithDiscovery, String> {
    let scan_start = std::time::Instant::now();
    let (project_roots, history_complete, history_errors) =
        discover_project_roots_with_status(env, specs);
    let mut discovery = DiscoveryEvidence::new(env, specs, &project_roots, history_errors);

    let mut by_path: HashMap<String, Artifact> = HashMap::new();
    let mut hook_artifacts: Vec<Artifact> = Vec::new();
    let mut skipped = 0u32;
    let mut errored = 0u32;
    let mut agents_seen = discovery.installed_agents.clone();
    let mut walked_patterns: HashSet<String> = HashSet::new();
    let mut parsed_settings: HashSet<String> = HashSet::new();

    let mut targets = resolved_targets(env, specs, &project_roots);
    targets.sort_by(|a, b| {
        a.pattern
            .cmp(&b.pattern)
            .then_with(|| a.spec.id.cmp(b.spec.id))
            .then_with(|| {
                type_order(&a.glob_spec.artifact_type).cmp(&type_order(&b.glob_spec.artifact_type))
            })
    });

    for target in targets {
        if !walked_patterns.insert(target.pattern.clone()) {
            continue;
        }
        let discovery_index = discovery.register_target(env, &target);
        let ResolvedTarget {
            spec,
            glob_spec,
            pattern,
            allowed_root,
            ..
        } = target;

        let collected = match collect_target_paths(env, &pattern, &allowed_root) {
            Ok(collected) => collected,
            Err(error) => {
                errored += 1;
                discovery.error(discovery_index, error);
                continue;
            }
        };
        discovery.reject_many(discovery_index, collected.rejected);
        for error in collected.errors {
            errored += 1;
            discovery.error(discovery_index, error);
        }
        let paths = collected.paths;
        if paths.is_empty() {
            continue;
        }
        let canonical_root = match std::fs::canonicalize(&allowed_root) {
            Ok(root) => root,
            Err(error) => {
                errored += paths.len() as u32;
                let _ = error;
                discovery.error(
                    discovery_index,
                    "discovery root could not be resolved".to_string(),
                );
                continue;
            }
        };

        let (agent_id, agent_name) = artifact_owner(spec, glob_spec);
        for path in paths {
            let guarded = match guarded_read(&path, &canonical_root, env.platform) {
                Ok(result) => result,
                Err(error) => {
                    errored += 1;
                    discovery.error(discovery_index, error);
                    continue;
                }
            };
            let (path, raw) = match guarded {
                GuardedRead::Bytes { path, raw } => {
                    discovery.file_found(discovery_index);
                    (path, raw)
                }
                GuardedRead::Oversized { path } => {
                    discovery.file_found(discovery_index);
                    let key = path_key(&path, env.platform);
                    if is_settings_file(&path) {
                        skipped += 1;
                    } else if let Entry::Vacant(slot) = by_path.entry(key) {
                        agents_seen.insert(agent_id.to_string());
                        slot.insert(oversized_artifact(&path, glob_spec, agent_id, agent_name));
                    }
                    continue;
                }
                GuardedRead::Rejected => {
                    skipped += 1;
                    discovery.rejected(discovery_index);
                    continue;
                }
            };
            let key = path_key(&path, env.platform);

            agents_seen.insert(agent_id.to_string());

            if is_settings_file(&path) {
                if !parsed_settings.insert(key) {
                    continue;
                }
                let mut hooks = claude_hooks::parse(&path, &raw, agent_id, agent_name);
                let scope = artifact_scope(glob_spec);
                for hook in &mut hooks {
                    hook.scope = scope.clone();
                }
                hook_artifacts.extend(hooks);
                continue;
            }

            if by_path.contains_key(&key) {
                continue;
            }
            let artifact = build_artifact(&path, &raw, glob_spec, agent_id, agent_name);
            by_path.insert(key, artifact);
        }
    }

    let mut artifacts: Vec<Artifact> = by_path.into_values().collect();
    artifacts.extend(hook_artifacts);
    artifacts.sort_by(|a, b| {
        a.agent_name
            .cmp(&b.agent_name)
            .then_with(|| type_order(&a.artifact_type).cmp(&type_order(&b.artifact_type)))
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
            .then_with(|| a.file_path.cmp(&b.file_path))
    });

    let report = build_report(&artifacts, agents_seen.len() as u32, skipped, errored);
    let elapsed = scan_start.elapsed();
    eprintln!(
        "[INDEX] scan_all: {} artifacts, {} discovered agents/surfaces, {} project roots, {} skipped, {} errored, {:.0}ms (location registry v{}, upstream {})",
        report.artifacts_scanned,
        report.agents_scanned,
        project_roots.len(),
        skipped,
        errored,
        elapsed.as_secs_f64() * 1000.0,
        LOCATION_REGISTRY_VERSION,
        &UPSTREAM_SKILLS_COMMIT[..12],
    );
    Ok(ScanWithDiscovery {
        outcome: ScanOutcome { artifacts, report },
        discovery: discovery.finish(history_complete),
    })
}

struct DiscoveryEvidence {
    isolation_active: bool,
    history_errors: Vec<String>,
    project_roots: Vec<ProjectRootProbe>,
    install_probes: Vec<InstallProbeEvidence>,
    roots: Vec<RootProbe>,
    installed_agents: BTreeSet<String>,
}

impl DiscoveryEvidence {
    fn new(
        env: &RuntimeEnvironment,
        specs: &[AgentSpec],
        project_roots: &[PathBuf],
        history_errors: Vec<String>,
    ) -> Self {
        let project_roots = project_root_probes(env, project_roots);
        let mut install_probes = Vec::new();
        let mut installed_agents = BTreeSet::new();
        for spec in specs {
            for probe in &spec.install_probes {
                let Some(path) = env.resolve_root(probe, None) else {
                    continue;
                };
                let state = probe_path_state_for_env(env, &path);
                let mut errors = Vec::new();
                if state.inaccessible {
                    push_probe_error(&mut errors, String::new());
                } else if state.exists && !state.readable {
                    push_probe_unreadable(&mut errors);
                }
                let exists = state.exists;
                let readable = state.readable;
                if exists {
                    installed_agents.insert(spec.id.to_string());
                }
                install_probes.push(InstallProbeEvidence {
                    agent_id: spec.id.to_string(),
                    agent_name: spec.name.to_string(),
                    path: path.to_string_lossy().to_string(),
                    origin: env.base_origin(probe.base).to_string(),
                    exists,
                    readable,
                    complete: errors.is_empty(),
                    errors,
                });
            }
        }
        install_probes.sort_by(|left, right| {
            left.agent_id
                .cmp(&right.agent_id)
                .then_with(|| left.path.cmp(&right.path))
        });
        dedupe_install_probes(&mut install_probes, env.platform);
        Self {
            isolation_active: env.hermetic_root().is_some(),
            history_errors,
            project_roots,
            install_probes,
            roots: Vec::new(),
            installed_agents,
        }
    }

    fn register_target(&mut self, env: &RuntimeEnvironment, target: &ResolvedTarget<'_>) -> usize {
        let (agent_id, agent_name) = artifact_owner(target.spec, target.glob_spec);
        let state = probe_path_state_for_env(env, &target.allowed_root);
        let exists = state.exists;
        let readable = state.readable;
        self.roots.push(RootProbe {
            agent_id: agent_id.to_string(),
            agent_name: agent_name.to_string(),
            pattern: target.pattern.clone(),
            root: target.allowed_root.to_string_lossy().to_string(),
            origin: target.origin.clone(),
            scope: artifact_scope(target.glob_spec),
            shared: target.glob_spec.attribution == Attribution::Shared,
            installed: if target.glob_spec.attribution == Attribution::Shared {
                exists
            } else {
                self.installed_agents.contains(target.spec.id)
            },
            exists,
            readable,
            files_found: 0,
            rejected: 0,
            errors: Vec::new(),
            complete: true,
        });
        let index = self.roots.len() - 1;
        if state.inaccessible {
            self.error(index, String::new());
        } else if exists && !readable {
            self.unreadable(index);
        }
        index
    }

    fn file_found(&mut self, index: usize) {
        self.roots[index].files_found = self.roots[index].files_found.saturating_add(1);
    }

    fn rejected(&mut self, index: usize) {
        self.roots[index].rejected = self.roots[index].rejected.saturating_add(1);
    }

    fn reject_many(&mut self, index: usize, count: u32) {
        self.roots[index].rejected = self.roots[index].rejected.saturating_add(count);
    }

    fn error(&mut self, index: usize, error: String) {
        push_probe_error(&mut self.roots[index].errors, error);
        self.roots[index].complete = false;
    }

    fn unreadable(&mut self, index: usize) {
        push_probe_unreadable(&mut self.roots[index].errors);
        self.roots[index].complete = false;
    }

    fn finish(self, history_complete: bool) -> DiscoveryReport {
        let complete = discovery_is_complete(
            history_complete,
            &self.project_roots,
            &self.install_probes,
            &self.roots,
        );
        DiscoveryReport {
            registry_version: LOCATION_REGISTRY_VERSION,
            upstream_commit: UPSTREAM_SKILLS_COMMIT.to_string(),
            isolation_active: self.isolation_active,
            history_errors: self.history_errors,
            project_roots: self.project_roots,
            install_probes: self.install_probes,
            roots: self.roots,
            complete,
        }
    }
}

/// Collapse installation probes that resolve to the same semantic location for
/// one agent. Different registry bases can legitimately converge at runtime
/// (for example ConfigHome, AppData, and FlatpakConfigHome on Linux). Keeping
/// only one row prevents duplicate UI identities while retaining conservative
/// partial-evidence state if equivalent probes ever disagree during a scan.
fn dedupe_install_probes(
    probes: &mut Vec<InstallProbeEvidence>,
    platform: project_roots::Platform,
) {
    let mut deduped: Vec<InstallProbeEvidence> = Vec::with_capacity(probes.len());
    let mut positions: HashMap<(String, String), usize> = HashMap::new();

    for probe in probes.drain(..) {
        let key = (
            probe.agent_id.clone(),
            path_key(Path::new(&probe.path), platform),
        );
        if let Some(index) = positions.get(&key).copied() {
            let retained = &mut deduped[index];
            retained.exists |= probe.exists;
            retained.readable |= probe.readable;
            retained.complete &= probe.complete;
            for error in probe.errors {
                if !retained.errors.contains(&error) {
                    retained.errors.push(error);
                }
            }
        } else {
            positions.insert(key, deduped.len());
            deduped.push(probe);
        }
    }

    *probes = deduped;
}

fn discovery_is_complete(
    history_complete: bool,
    project_roots: &[ProjectRootProbe],
    install_probes: &[InstallProbeEvidence],
    roots: &[RootProbe],
) -> bool {
    history_complete
        && project_roots.iter().all(|root| root.complete)
        && install_probes.iter().all(|probe| probe.complete)
        && roots.iter().all(|root| root.complete)
}

fn project_root_probes(env: &RuntimeEnvironment, roots: &[PathBuf]) -> Vec<ProjectRootProbe> {
    roots
        .iter()
        .map(|root| {
            let state = probe_path_state_for_env(env, root);
            let exists = state.exists;
            let readable = state.readable;
            let mut errors = Vec::new();
            let origin = env.project_root_origin(root).to_string();
            if !exists || state.inaccessible {
                errors.push("Configured project root could not be accessed.".to_string());
            } else if !state.is_directory {
                errors.push("Configured project root is not a directory.".to_string());
            } else if exists && !readable {
                push_probe_unreadable(&mut errors);
            }
            ProjectRootProbe {
                path: root.to_string_lossy().to_string(),
                origin,
                exists,
                readable,
                complete: errors.is_empty(),
                errors,
            }
        })
        .collect()
}

struct ResolvedTarget<'a> {
    spec: &'a AgentSpec,
    glob_spec: &'a GlobSpec,
    pattern: String,
    allowed_root: PathBuf,
    origin: String,
}

struct TargetPaths {
    paths: Vec<PathBuf>,
    rejected: u32,
    errors: Vec<String>,
}

fn collect_target_paths(
    env: &RuntimeEnvironment,
    pattern: &str,
    allowed_root: &Path,
) -> Result<TargetPaths, String> {
    if let Some(boundary) = env.hermetic_root() {
        let collected =
            project_roots::hermetic_glob_files(pattern, allowed_root, boundary, env.platform)
                .map_err(|()| "hermetic discovery path validation failed".to_string())?;
        return Ok(TargetPaths {
            paths: collected.paths,
            rejected: collected.rejected,
            errors: (!collected.complete)
                .then(|| "hermetic discovery rejected a link or unreadable path".to_string())
                .into_iter()
                .collect(),
        });
    }

    let entries = glob::glob(pattern).map_err(|error| error.to_string())?;
    let mut paths = Vec::new();
    let mut errors = Vec::new();
    for entry in entries {
        match entry {
            Ok(path) => paths.push(path),
            Err(error) => errors.push(error.to_string()),
        }
    }
    paths.sort_by_key(|path| path_key(path, env.platform));
    Ok(TargetPaths {
        paths,
        rejected: 0,
        errors,
    })
}

fn resolved_targets<'a>(
    env: &RuntimeEnvironment,
    specs: &'a [AgentSpec],
    project_roots: &[PathBuf],
) -> Vec<ResolvedTarget<'a>> {
    let mut targets = Vec::new();
    for spec in specs {
        for glob_spec in &spec.globs {
            if glob_spec.scope == LocationScope::Project {
                for project_root in project_roots {
                    if let (Some(pattern), Some(allowed_root)) = (
                        env.resolve_glob(glob_spec, Some(project_root)),
                        env.resolve_allowed_root(glob_spec, Some(project_root)),
                    ) {
                        targets.push(ResolvedTarget {
                            spec,
                            glob_spec,
                            pattern,
                            allowed_root,
                            origin: env.project_root_origin(project_root).to_string(),
                        });
                    }
                }
            } else if let (Some(pattern), Some(allowed_root)) = (
                env.resolve_glob(glob_spec, None),
                env.resolve_allowed_root(glob_spec, None),
            ) {
                targets.push(ResolvedTarget {
                    spec,
                    glob_spec,
                    pattern,
                    allowed_root,
                    origin: env.base_origin(glob_spec.base).to_string(),
                });
            }
        }
    }
    targets
}

#[allow(dead_code)]
fn probe_target(
    env: &RuntimeEnvironment,
    target: ResolvedTarget<'_>,
    agent_id: &str,
    agent_name: &str,
    installed_agents: &HashSet<&str>,
) -> RootProbe {
    let state = probe_path_state_for_env(env, &target.allowed_root);
    let exists = state.exists;
    let readable = state.readable;
    let mut files_found = 0u32;
    let mut rejected = 0u32;
    let mut errors = Vec::new();

    if state.inaccessible {
        push_probe_error(&mut errors, String::new());
    } else if exists && !readable {
        push_probe_unreadable(&mut errors);
    }

    if exists {
        match collect_target_paths(env, &target.pattern, &target.allowed_root) {
            Ok(collected) => {
                rejected = rejected.saturating_add(collected.rejected);
                for error in collected.errors {
                    push_probe_error(&mut errors, error);
                }
                if !collected.paths.is_empty() {
                    match std::fs::canonicalize(&target.allowed_root) {
                        Ok(canonical_root) => {
                            for path in collected.paths {
                                match canonical_contained_file(&path, &canonical_root, env.platform)
                                {
                                    Ok(Some(_)) => files_found = files_found.saturating_add(1),
                                    Ok(None) => rejected = rejected.saturating_add(1),
                                    Err(error) => push_probe_error(&mut errors, error),
                                }
                            }
                        }
                        Err(_error) => push_probe_error(
                            &mut errors,
                            "discovery root could not be resolved".to_string(),
                        ),
                    }
                }
            }
            Err(error) => push_probe_error(&mut errors, error),
        }
    }

    RootProbe {
        agent_id: agent_id.to_string(),
        agent_name: agent_name.to_string(),
        pattern: target.pattern,
        root: target.allowed_root.to_string_lossy().to_string(),
        origin: target.origin,
        scope: artifact_scope(target.glob_spec),
        shared: target.glob_spec.attribution == Attribution::Shared,
        installed: if target.glob_spec.attribution == Attribution::Shared {
            exists
        } else {
            installed_agents.contains(target.spec.id)
        },
        exists,
        readable,
        files_found,
        rejected,
        complete: errors.is_empty(),
        errors,
    }
}

#[allow(dead_code)]
fn push_probe_error(errors: &mut Vec<String>, _error: String) {
    const MAX_REPORTED_ERRORS: usize = 16;
    if errors.len() < MAX_REPORTED_ERRORS {
        errors.push("Filesystem traversal failed for this location.".to_string());
    }
}

fn push_probe_unreadable(errors: &mut Vec<String>) {
    const MAX_REPORTED_ERRORS: usize = 16;
    if errors.len() < MAX_REPORTED_ERRORS {
        errors.push("Configured root is not readable.".to_string());
    }
}

#[allow(dead_code)]
fn path_is_readable(path: &Path) -> bool {
    if path.is_dir() {
        std::fs::read_dir(path).is_ok()
    } else {
        OpenOptions::new().read(true).open(path).is_ok()
    }
}

#[derive(Debug, Clone, Copy)]
struct PathProbeState {
    exists: bool,
    readable: bool,
    is_directory: bool,
    inaccessible: bool,
}

/// `Path::exists` intentionally maps access failures to false. Discovery needs to
/// distinguish that ordinary absent state from a configured location it could not
/// inspect, otherwise an ACL failure is incorrectly reported as complete.
fn probe_path_state(path: &Path) -> PathProbeState {
    match std::fs::metadata(path) {
        Ok(metadata) => PathProbeState {
            exists: true,
            readable: path_is_readable(path),
            is_directory: metadata.is_dir(),
            inaccessible: false,
        },
        Err(error) if !metadata_error_is_inaccessible(&error) => PathProbeState {
            exists: false,
            readable: false,
            is_directory: false,
            inaccessible: false,
        },
        Err(_) => PathProbeState {
            exists: false,
            readable: false,
            is_directory: false,
            inaccessible: true,
        },
    }
}

fn metadata_error_is_inaccessible(error: &std::io::Error) -> bool {
    error.kind() != std::io::ErrorKind::NotFound
}

fn probe_path_state_for_env(env: &RuntimeEnvironment, path: &Path) -> PathProbeState {
    let Some(boundary) = env.hermetic_root() else {
        return probe_path_state(path);
    };
    match project_roots::hermetic_path_state(path, boundary, env.platform) {
        Ok(project_roots::HermeticPathState::Missing) => PathProbeState {
            exists: false,
            readable: false,
            is_directory: false,
            inaccessible: false,
        },
        Ok(project_roots::HermeticPathState::Plain(metadata)) => PathProbeState {
            exists: true,
            // The safe walker performs the actual read_dir/open and turns an
            // access failure into incomplete discovery evidence. Do not probe
            // readability by enumerating a path before reparse validation.
            readable: true,
            is_directory: metadata.is_dir(),
            inaccessible: false,
        },
        Ok(project_roots::HermeticPathState::Rejected) | Err(()) => PathProbeState {
            exists: true,
            readable: false,
            is_directory: false,
            inaccessible: true,
        },
    }
}

fn canonical_contained_file(
    candidate: &Path,
    canonical_root: &Path,
    platform: project_roots::Platform,
) -> Result<Option<(PathBuf, std::fs::Metadata)>, String> {
    let original = std::fs::symlink_metadata(candidate)
        .map_err(|error| format!("stat candidate {}: {error}", candidate.display()))?;
    if metadata_is_reparse(&original) || !path_chain_is_plain(candidate, canonical_root, platform)?
    {
        return Ok(None);
    }
    let canonical = std::fs::canonicalize(candidate)
        .map_err(|error| format!("canonicalize candidate {}: {error}", candidate.display()))?;
    if !path_is_within(&canonical, canonical_root, platform) {
        return Ok(None);
    }
    let metadata = std::fs::symlink_metadata(&canonical)
        .map_err(|error| format!("re-stat candidate {}: {error}", canonical.display()))?;
    if metadata_is_reparse(&metadata) || !metadata.is_file() {
        return Ok(None);
    }
    Ok(Some((canonical, metadata)))
}

fn path_chain_is_plain(
    candidate: &Path,
    canonical_root: &Path,
    platform: project_roots::Platform,
) -> Result<bool, String> {
    let root_key = path_key(canonical_root, platform);
    if path_key(candidate, platform) == root_key {
        return Ok(true);
    }
    let mut cursor = candidate.parent();
    while let Some(path) = cursor {
        let metadata = std::fs::symlink_metadata(path)
            .map_err(|error| format!("stat candidate ancestor {}: {error}", path.display()))?;
        if metadata_is_reparse(&metadata) {
            return Ok(false);
        }
        if path_key(path, platform) == root_key {
            return Ok(true);
        }
        cursor = path.parent();
    }
    Ok(false)
}

enum GuardedRead {
    Bytes { path: PathBuf, raw: Vec<u8> },
    Oversized { path: PathBuf },
    Rejected,
}

fn guarded_read(
    candidate: &Path,
    canonical_root: &Path,
    platform: project_roots::Platform,
) -> Result<GuardedRead, String> {
    guarded_read_with_hook(candidate, canonical_root, platform, || {})
}

fn guarded_read_with_hook<F>(
    candidate: &Path,
    canonical_root: &Path,
    platform: project_roots::Platform,
    after_open: F,
) -> Result<GuardedRead, String>
where
    F: FnOnce(),
{
    let Some((canonical, path_metadata_before)) =
        canonical_contained_file(candidate, canonical_root, platform)?
    else {
        return Ok(GuardedRead::Rejected);
    };
    if path_metadata_before.len() > MAX_FILE_BYTES as u64 {
        return Ok(GuardedRead::Oversized { path: canonical });
    }

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Open the named object itself. A reparse-point leaf is then rejected
        // below instead of being transparently followed.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options
        .open(&canonical)
        .map_err(|error| format!("open candidate {}: {error}", canonical.display()))?;
    let handle_metadata_before = file
        .metadata()
        .map_err(|error| format!("stat open candidate {}: {error}", canonical.display()))?;
    if metadata_is_reparse(&handle_metadata_before)
        || !handle_metadata_before.is_file()
        || !same_file_identity(&path_metadata_before, &handle_metadata_before)
    {
        return Ok(GuardedRead::Rejected);
    }

    after_open();

    let Some((path_after_open, path_metadata_after_open)) =
        canonical_contained_file(&canonical, canonical_root, platform)?
    else {
        return Ok(GuardedRead::Rejected);
    };
    if path_key(&path_after_open, platform) != path_key(&canonical, platform)
        || !same_file_identity(&handle_metadata_before, &path_metadata_after_open)
    {
        return Ok(GuardedRead::Rejected);
    }

    let mut raw = Vec::new();
    let mut limited = file.take((MAX_FILE_BYTES + 1) as u64);
    limited
        .read_to_end(&mut raw)
        .map_err(|error| format!("read candidate {}: {error}", canonical.display()))?;
    let handle_metadata_after = limited
        .get_ref()
        .metadata()
        .map_err(|error| format!("re-stat open candidate {}: {error}", canonical.display()))?;
    if !same_file_identity(&handle_metadata_before, &handle_metadata_after) {
        return Ok(GuardedRead::Rejected);
    }

    let Some((path_after_read, path_metadata_after_read)) =
        canonical_contained_file(&canonical, canonical_root, platform)?
    else {
        return Ok(GuardedRead::Rejected);
    };
    if path_key(&path_after_read, platform) != path_key(&canonical, platform)
        || !same_file_identity(&handle_metadata_before, &path_metadata_after_read)
    {
        return Ok(GuardedRead::Rejected);
    }
    if raw.len() > MAX_FILE_BYTES {
        return Ok(GuardedRead::Oversized { path: canonical });
    }
    Ok(GuardedRead::Bytes {
        path: canonical,
        raw,
    })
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

fn path_is_within(candidate: &Path, root: &Path, platform: project_roots::Platform) -> bool {
    let candidate = path_key(candidate, platform);
    let root = path_key(root, platform);
    candidate == root
        || candidate
            .strip_prefix(&root)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

fn artifact_owner<'a>(spec: &'a AgentSpec, glob_spec: &GlobSpec) -> (&'a str, &'a str) {
    if glob_spec.attribution == Attribution::Shared {
        ("universal", "Shared agent skills")
    } else {
        (spec.id, spec.name)
    }
}

fn artifact_scope(glob_spec: &GlobSpec) -> Scope {
    match glob_spec.scope {
        LocationScope::Global => Scope::Global,
        LocationScope::Project => Scope::Project,
    }
}

fn is_settings_file(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|f| f.to_str()),
        Some("settings.json") | Some("settings.local.json")
    )
}

fn build_artifact(
    path: &Path,
    raw: &[u8],
    glob_spec: &GlobSpec,
    agent_id: &str,
    agent_name: &str,
) -> Artifact {
    let lossy = String::from_utf8_lossy(raw);
    let doc = frontmatter::parse(&lossy);

    let name = doc
        .str("name")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| derive_name(path, &glob_spec.artifact_type));

    let description = doc
        .str("description")
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| frontmatter::first_line(&doc.body));

    let metadata = ArtifactMetadata {
        version: doc.str("version"),
        author: doc.str("author"),
        tags: doc.str_or_seq("tags"),
        allowed_tools: doc.str("allowed-tools").or_else(|| doc.str("allowedTools")),
        ..ArtifactMetadata::default()
    };

    let mut shell_strings: Vec<String> = Vec::new();
    if let Some(tools) = &metadata.allowed_tools {
        shell_strings.push(tools.clone());
    }

    let mut verdict = trust::scan_artifact(raw, &name, &shell_strings, false);

    // Bundled-payload scan: a SKILL.md's sibling scripts/reference files can carry the
    // real payload, so fold their findings into the parent skill's verdict.
    if matches!(glob_spec.artifact_type, ArtifactType::Skill) {
        let siblings = sibling::scan_siblings(path);
        if !siblings.is_empty() {
            let stamped = verdict.scanned_at;
            let mut all = std::mem::take(&mut verdict.findings);
            all.extend(siblings);
            verdict = SecurityVerdict::from_findings(all);
            verdict.scanned_at = stamped;
        }
    }

    let provenance = provenance::detect(path, &metadata, &verdict.findings);

    let id = format!(
        "{}:{}",
        agent_id,
        &sha256_hex(path.to_string_lossy().as_bytes())[..12]
    );

    Artifact {
        id,
        name,
        description,
        artifact_type: glob_spec.artifact_type.clone(),
        agent_id: agent_id.to_string(),
        agent_name: agent_name.to_string(),
        file_path: path.to_string_lossy().to_string(),
        scope: artifact_scope(glob_spec),
        metadata,
        security: Some(verdict),
        provenance: Some(provenance),
        policy_state: None,
    }
}

/// A minimal NotScanned artifact for a file we deliberately skipped (e.g. oversized),
/// so it stays visible in the list instead of silently vanishing.
fn oversized_artifact(
    path: &Path,
    glob_spec: &GlobSpec,
    agent_id: &str,
    agent_name: &str,
) -> Artifact {
    let id = format!(
        "{}:{}",
        agent_id,
        &sha256_hex(path.to_string_lossy().as_bytes())[..12]
    );
    Artifact {
        id,
        name: derive_name(path, &glob_spec.artifact_type),
        description: "Skipped — file exceeds the scan size cap.".to_string(),
        artifact_type: glob_spec.artifact_type.clone(),
        agent_id: agent_id.to_string(),
        agent_name: agent_name.to_string(),
        file_path: path.to_string_lossy().to_string(),
        scope: artifact_scope(glob_spec),
        metadata: ArtifactMetadata::default(),
        security: Some(SecurityVerdict::not_scanned()),
        provenance: None,
        policy_state: None,
    }
}

/// SKILL.md -> the skill's directory name; everything else -> the file stem.
fn derive_name(path: &Path, artifact_type: &ArtifactType) -> String {
    if matches!(artifact_type, ArtifactType::Skill) {
        if let Some(parent) = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
        {
            return parent.to_string();
        }
    }
    path.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string()
}

fn type_order(t: &ArtifactType) -> u8 {
    match t {
        ArtifactType::Skill => 0,
        ArtifactType::Command => 1,
        ArtifactType::Hook => 2,
        ArtifactType::Rule => 3,
        ArtifactType::Mcp => 4,
        ArtifactType::Config => 5,
        ArtifactType::Other => 6,
    }
}

fn build_report(artifacts: &[Artifact], agents: u32, skipped: u32, errored: u32) -> TrustReport {
    let mut counts = TrustCounts::default();
    for a in artifacts {
        match a.security.as_ref().map(|v| v.level) {
            Some(VerdictLevel::Red) => counts.red += 1,
            Some(VerdictLevel::Yellow) => counts.yellow += 1,
            Some(VerdictLevel::Green) => counts.green += 1,
            _ => counts.not_scanned += 1,
        }
    }
    TrustReport {
        counts,
        artifacts_scanned: artifacts.len() as u32,
        artifacts_skipped: skipped,
        artifacts_errored: errored,
        agents_scanned: agents,
        detector_version: crate::models::security::DETECTOR_VERSION,
        scanned_at: Some(now_unix()),
    }
}

#[cfg(test)]
mod boot_smoke {
    use super::*;

    // @agent-context: real-filesystem boot smoke test. The unit suite runs on hand-built
    // fixtures and never touches the machine; this drives the exact integrated path the app
    // runs on launch (registry walk -> sibling scan -> provenance -> detectors -> report) over
    // the real home directory, so a boot-path panic or hard error surfaces here in CI/dev
    // instead of in front of a user on first run. Non-hermetic by design, hence `#[ignore]`.
    // Run it explicitly:
    //   cargo test --lib boot_smoke -- --ignored --nocapture
    #[test]
    #[ignore]
    fn scan_all_runs_over_real_home() {
        let outcome = scan_all().expect("scan_all must not error on the real machine");
        let r = &outcome.report;

        // The aggregate report must be internally consistent with the artifact list.
        assert_eq!(
            outcome.artifacts.len() as u32,
            r.artifacts_scanned,
            "report.artifacts_scanned must equal the number of artifacts returned"
        );
        let bucketed = r.counts.red + r.counts.yellow + r.counts.green + r.counts.not_scanned;
        assert_eq!(
            bucketed, r.artifacts_scanned,
            "every artifact must land in exactly one verdict bucket"
        );

        // TRUST never ships a blank row: every artifact carries a verdict.
        for a in &outcome.artifacts {
            assert!(
                a.security.is_some(),
                "artifact {} ({}) has no security verdict",
                a.id,
                a.file_path
            );
        }
        let project_scoped = outcome
            .artifacts
            .iter()
            .filter(|artifact| artifact.scope == Scope::Project)
            .count();
        let shared = outcome
            .artifacts
            .iter()
            .filter(|artifact| artifact.agent_id == "universal")
            .count();
        let mut shared_project_roots = std::collections::BTreeMap::<String, usize>::new();
        for artifact in outcome
            .artifacts
            .iter()
            .filter(|artifact| artifact.scope == Scope::Project && artifact.agent_id == "universal")
        {
            let normalized = artifact.file_path.replace('\\', "/");
            if let Some((root, _)) = normalized.split_once("/.agents/skills/") {
                *shared_project_roots.entry(root.to_string()).or_default() += 1;
            }
        }

        eprintln!(
            "boot scan ok: {} artifacts / {} agents (red {}, warn {}, clean {}, unscanned {}), {} project-scoped, {} shared, skipped {}, errored {}, ruleset v{}",
            r.artifacts_scanned,
            r.agents_scanned,
            r.counts.red,
            r.counts.yellow,
            r.counts.green,
            r.counts.not_scanned,
            project_scoped,
            shared,
            r.artifacts_skipped,
            r.artifacts_errored,
            r.detector_version,
        );
        eprintln!("shared project roots: {shared_project_roots:?}");
    }
}

#[cfg(test)]
mod hermetic_tests {
    use super::*;

    fn fixture_dir(tag: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("index-scanner-test-{tag}-{nanos}"));
        let _ = std::fs::create_dir_all(&dir);
        dir
    }

    fn spec() -> GlobSpec {
        GlobSpec::new(
            crate::agents::registry::BaseDir::Home,
            "unused",
            ArtifactType::Skill,
            LocationScope::Global,
            Attribution::Agent,
        )
    }

    #[test]
    fn scan_discovery_evidence_matches_standalone_fixture_report() {
        let home = fixture_dir("scan-discovery-parity");
        let skill = home.join("skills").join("demo").join("SKILL.md");
        std::fs::create_dir_all(skill.parent().expect("fixture parent")).expect("fixture dirs");
        std::fs::write(&skill, "---\nname: Demo\n---\nFixture skill").expect("fixture skill");
        let specs = [AgentSpec {
            id: "fixture",
            name: "Fixture",
            color: "#000000",
            globs: vec![GlobSpec::new(
                crate::agents::registry::BaseDir::Home,
                "skills/**/SKILL.md",
                ArtifactType::Skill,
                LocationScope::Global,
                Attribution::Agent,
            )],
            install_probes: vec![crate::agents::registry::RootSpec::new(
                crate::agents::registry::BaseDir::Home,
                "skills",
            )],
            history_roots: Vec::new(),
        }];
        let env = RuntimeEnvironment::fixture(project_roots::Platform::Windows, &home, &home, &[]);

        let scan = scan_all_for_env(&env, &specs).expect("fixture scan");
        let standalone = discovery_report_for_env(&env, &specs);

        assert_eq!(scan.discovery.roots.len(), 1);
        assert_eq!(scan.discovery.roots[0].files_found, 1);
        assert_eq!(
            serde_json::to_value(&scan.discovery).expect("scan report json"),
            serde_json::to_value(&standalone).expect("standalone report json")
        );
        let _ = std::fs::remove_dir_all(home);
    }

    #[test]
    fn hermetic_discovery_receipt_contains_only_the_canonical_proof_tree() {
        let root = fixture_dir("hermetic-receipt");
        let home = root.join("home");
        let cwd = root.join("cwd");
        std::fs::create_dir_all(home.join("skills").join("demo")).unwrap();
        std::fs::create_dir_all(cwd.join(".git")).unwrap();
        std::fs::write(
            home.join("skills").join("demo").join("SKILL.md"),
            "---\nname: Demo\n---\nFixture skill",
        )
        .unwrap();
        let specs = [AgentSpec {
            id: "fixture",
            name: "Fixture",
            color: "#000000",
            globs: vec![GlobSpec::new(
                crate::agents::registry::BaseDir::Home,
                "skills/**/SKILL.md",
                ArtifactType::Skill,
                LocationScope::Global,
                Attribution::Agent,
            )],
            install_probes: vec![crate::agents::registry::RootSpec::new(
                crate::agents::registry::BaseDir::Home,
                "skills",
            )],
            history_roots: Vec::new(),
        }];
        let env = RuntimeEnvironment::hermetic_fixture(
            project_roots::Platform::Windows,
            &root,
            &home,
            &cwd,
        );
        let canonical_root = std::fs::canonicalize(&root).unwrap();

        let report = scan_all_for_env(&env, &specs).unwrap().discovery;
        assert!(report.isolation_active);
        assert!(
            report
                .project_roots
                .iter()
                .all(|probe| Path::new(&probe.path).starts_with(&canonical_root)),
            "project roots escaped proof boundary: {:?}",
            report
                .project_roots
                .iter()
                .map(|probe| &probe.path)
                .collect::<Vec<_>>()
        );
        assert!(report
            .install_probes
            .iter()
            .all(|probe| Path::new(&probe.path).starts_with(&canonical_root)));
        assert!(report
            .roots
            .iter()
            .all(|probe| Path::new(&probe.root).starts_with(&canonical_root)));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn hermetic_windows_fixture_finds_all_skills_after_canonicalization() {
        let root = fixture_dir("hermetic-windows-canonical-glob");
        let home = root.join("home");
        let cwd = root.join("cwd");
        let first_skill = home.join("skills").join("alpha").join("SKILL.md");
        std::fs::create_dir_all(cwd.join(".git")).unwrap();
        for name in ["alpha", "bravo", "charlie", "delta"] {
            let skill = home.join("skills").join(name).join("SKILL.md");
            std::fs::create_dir_all(skill.parent().unwrap()).unwrap();
            std::fs::write(skill, format!("---\nname: {name}\n---\nFixture skill")).unwrap();
        }
        let specs = [AgentSpec {
            id: "fixture",
            name: "Fixture",
            color: "#000000",
            globs: vec![GlobSpec::new(
                crate::agents::registry::BaseDir::Home,
                "skills/**/SKILL.md",
                ArtifactType::Skill,
                LocationScope::Global,
                Attribution::Agent,
            )],
            install_probes: vec![crate::agents::registry::RootSpec::new(
                crate::agents::registry::BaseDir::Home,
                "skills",
            )],
            history_roots: Vec::new(),
        }];
        let env = RuntimeEnvironment::hermetic_fixture(
            project_roots::Platform::Windows,
            &root,
            &home,
            &cwd,
        );
        let canonical_root = std::fs::canonicalize(&root).unwrap();
        #[cfg(windows)]
        assert!(
            std::fs::canonicalize(&first_skill)
                .unwrap()
                .to_string_lossy()
                .starts_with(r"\\?\"),
            "Windows fixture must exercise the canonical extended-path spelling"
        );

        let scan = scan_all_for_env(&env, &specs).expect("hermetic fixture scan");
        assert_eq!(scan.outcome.artifacts.len(), 4);
        assert_eq!(scan.discovery.roots.len(), 1);
        assert_eq!(scan.discovery.roots[0].files_found, 4);
        assert!(scan.discovery.isolation_active);
        assert!(scan
            .outcome
            .artifacts
            .iter()
            .all(|artifact| Path::new(&artifact.file_path).starts_with(&canonical_root)));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn equivalent_install_probes_collapse_in_both_discovery_paths() {
        let root = fixture_dir("equivalent-install-probes");
        let home = root.join("home");
        let cwd = root.join("cwd");
        let zed = home.join(".config").join("zed");
        std::fs::create_dir_all(&zed).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();

        let specs = [AgentSpec {
            id: "zed-fixture",
            name: "Zed fixture",
            color: "#000000",
            globs: Vec::new(),
            install_probes: vec![
                crate::agents::registry::RootSpec::new(
                    crate::agents::registry::BaseDir::ConfigHome,
                    "zed",
                ),
                crate::agents::registry::RootSpec::new(
                    crate::agents::registry::BaseDir::AppData,
                    "zed",
                ),
                crate::agents::registry::RootSpec::new(
                    crate::agents::registry::BaseDir::FlatpakConfigHome,
                    "zed",
                ),
            ],
            history_roots: Vec::new(),
        }];
        let env = RuntimeEnvironment::hermetic_fixture(
            project_roots::Platform::Linux,
            &root,
            &home,
            &cwd,
        );
        let expected_path = path_key(&zed, project_roots::Platform::Linux);

        let standalone = discovery_report_for_env(&env, &specs);
        let integrated = scan_all_for_env(&env, &specs).unwrap().discovery;
        for report in [&standalone, &integrated] {
            assert_eq!(report.install_probes.len(), 1);
            let probe = &report.install_probes[0];
            assert_eq!(probe.agent_id, "zed-fixture");
            assert_eq!(
                path_key(Path::new(&probe.path), project_roots::Platform::Linux),
                expected_path
            );
            assert!(probe.exists);
            assert!(probe.readable);
            assert!(probe.complete);
        }

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn derive_name_uses_directory_for_skill_md() {
        let p = Path::new("/home/u/.claude/skills/my-skill/SKILL.md");
        assert_eq!(derive_name(p, &ArtifactType::Skill), "my-skill");
    }

    #[test]
    fn derive_name_uses_stem_for_non_skill() {
        let p = Path::new("/home/u/.claude/commands/deploy.md");
        assert_eq!(derive_name(p, &ArtifactType::Command), "deploy");
    }

    #[test]
    fn type_order_ranks_skill_first_config_late() {
        assert!(type_order(&ArtifactType::Skill) < type_order(&ArtifactType::Command));
        assert!(type_order(&ArtifactType::Command) < type_order(&ArtifactType::Hook));
        assert!(type_order(&ArtifactType::Hook) < type_order(&ArtifactType::Config));
        assert!(type_order(&ArtifactType::Config) < type_order(&ArtifactType::Other));
    }

    #[test]
    fn is_settings_file_matches_both_variants_only() {
        assert!(is_settings_file(Path::new("/a/settings.json")));
        assert!(is_settings_file(Path::new("/a/settings.local.json")));
        assert!(!is_settings_file(Path::new("/a/config.json")));
        assert!(!is_settings_file(Path::new("/a/SKILL.md")));
    }

    #[test]
    fn build_artifact_reads_frontmatter_and_verdicts_green_on_benign() {
        let dir = fixture_dir("benign");
        let skill_dir = dir.join("tidy-notes");
        let _ = std::fs::create_dir_all(&skill_dir);
        let path = skill_dir.join("SKILL.md");
        let body = b"---\nname: tidy-notes\ndescription: Formats notes.\n---\nA harmless note formatter.\n";
        std::fs::write(&path, body).unwrap();

        let a = build_artifact(&path, body, &spec(), "claude-code", "Claude Code");
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(a.name, "tidy-notes");
        assert_eq!(a.description, "Formats notes.");
        assert_eq!(a.agent_id, "claude-code");
        assert!(
            a.id.starts_with("claude-code:"),
            "id carries the agent segment: {}",
            a.id
        );
        assert_eq!(
            a.id.len(),
            "claude-code:".len() + 12,
            "id hash segment is 12 hex chars"
        );
        assert_eq!(a.scope, Scope::Global);
        let v = a
            .security
            .expect("every scanned artifact carries a verdict");
        assert_eq!(
            v.level,
            VerdictLevel::Green,
            "benign fixture must verdict Green, findings: {:?}",
            v.findings
        );
    }

    #[test]
    fn project_artifact_retains_project_scope() {
        let dir = fixture_dir("project-scope");
        let skill_dir = dir.join(".agents").join("skills").join("project-skill");
        let _ = std::fs::create_dir_all(&skill_dir);
        let path = skill_dir.join("SKILL.md");
        let body = b"---\nname: project-skill\ndescription: local\n---\nbody\n";
        std::fs::write(&path, body).unwrap();
        let project_spec = GlobSpec::new(
            crate::agents::registry::BaseDir::Project,
            ".agents/skills/**/SKILL.md",
            ArtifactType::Skill,
            LocationScope::Project,
            Attribution::Shared,
        );

        let artifact = build_artifact(
            &path,
            body,
            &project_spec,
            "universal",
            "Shared agent skills",
        );
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(artifact.scope, Scope::Project);
        assert_eq!(artifact.agent_id, "universal");
    }

    #[test]
    fn shared_glob_owner_is_not_the_declaring_agent() {
        let agent = registry()
            .iter()
            .find(|agent| agent.id == "codex")
            .expect("codex registry entry");
        let shared = agent
            .globs
            .iter()
            .find(|glob| glob.attribution == Attribution::Shared)
            .expect("codex project compatibility root");
        assert_eq!(
            artifact_owner(agent, shared),
            ("universal", "Shared agent skills")
        );
    }

    #[test]
    fn symlinked_directory_cannot_escape_declared_root() {
        let dir = fixture_dir("symlink-directory-escape");
        let allowed = dir.join("allowed").join("skills");
        let outside = dir.join("outside").join("payload");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("SKILL.md"), b"# escaped payload").unwrap();
        let link = allowed.join("linked");

        #[cfg(target_os = "windows")]
        if let Err(error) = std::os::windows::fs::symlink_dir(&outside, &link) {
            eprintln!(
                "symlink-directory regression skipped without Windows symlink privilege: {error}"
            );
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, &link).unwrap();

        let canonical_root = std::fs::canonicalize(&allowed).unwrap();
        let platform = if cfg!(target_os = "windows") {
            project_roots::Platform::Windows
        } else if cfg!(target_os = "macos") {
            project_roots::Platform::MacOs
        } else {
            project_roots::Platform::Linux
        };
        let result = canonical_contained_file(&link.join("SKILL.md"), &canonical_root, platform)
            .expect("candidate validation must not error");
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            result.is_none(),
            "a regular leaf reached through an escaping directory symlink must be rejected"
        );
    }

    #[cfg(windows)]
    #[test]
    fn hermetic_trust_scan_rejects_interior_junction_before_glob() {
        use std::process::Command;

        let root = fixture_dir("trust-interior-junction");
        let home = root.join("home");
        let cwd = root.join("cwd");
        let allowed = home.join("skills");
        let outside = root.parent().expect("fixture parent").join(format!(
            "{}-ambient",
            root.file_name().unwrap().to_string_lossy()
        ));
        let junction = allowed.join("linked-ambient");
        std::fs::create_dir_all(&allowed).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("SKILL.md"), b"# ambient operator skill").unwrap();
        let output = Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&outside)
            .output()
            .expect("invoke mklink junction fixture");
        assert!(
            output.status.success(),
            "mklink /J failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let specs = [AgentSpec {
            id: "fixture",
            name: "Fixture",
            color: "#000000",
            globs: vec![GlobSpec::new(
                crate::agents::registry::BaseDir::Home,
                "skills/**/SKILL.md",
                ArtifactType::Skill,
                LocationScope::Global,
                Attribution::Agent,
            )],
            install_probes: Vec::new(),
            history_roots: Vec::new(),
        }];
        let env = RuntimeEnvironment::hermetic_fixture(
            project_roots::Platform::Windows,
            &root,
            &home,
            &cwd,
        );
        let scan = scan_all_for_env(&env, &specs).unwrap();
        assert!(scan.outcome.artifacts.is_empty());
        assert_eq!(scan.discovery.roots[0].files_found, 0);
        assert_eq!(scan.discovery.roots[0].rejected, 1);
        assert!(!scan.discovery.roots[0].complete);
        assert!(scan
            .outcome
            .artifacts
            .iter()
            .all(|artifact| !artifact.file_path.contains("ambient")));

        // PRECISION's empty-cache fallback calls the same `scan_all` scanner
        // entry point; the standalone discovery path must use the same safe walk.
        let report = discovery_report_for_env(&env, &specs);
        assert_eq!(report.roots[0].files_found, 0);
        assert_eq!(report.roots[0].rejected, 1);
        assert!(!report.roots[0].complete);

        std::fs::remove_dir(&junction).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn hermetic_history_junctions_are_rejected_before_glob_or_file_open() {
        use std::process::Command;

        let root = fixture_dir("history-provider-junctions");
        let home = root.join("home");
        let cwd = root.join("cwd");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&cwd).unwrap();

        let ambient_claude = root.parent().unwrap().join(format!(
            "{}-ambient-claude",
            root.file_name().unwrap().to_string_lossy()
        ));
        let ambient_codex = root.parent().unwrap().join(format!(
            "{}-ambient-codex",
            root.file_name().unwrap().to_string_lossy()
        ));
        let ambient_project = root.parent().unwrap().join(format!(
            "{}-ambient-project",
            root.file_name().unwrap().to_string_lossy()
        ));
        std::fs::create_dir_all(ambient_claude.join("projects")).unwrap();
        std::fs::create_dir_all(ambient_codex.join("sessions")).unwrap();
        std::fs::create_dir_all(ambient_project.join(".git")).unwrap();
        let history_line = serde_json::json!({ "cwd": ambient_project }).to_string();
        std::fs::write(
            ambient_claude.join("projects").join("session.jsonl"),
            &history_line,
        )
        .unwrap();
        std::fs::write(
            ambient_codex.join("sessions").join("session.jsonl"),
            &history_line,
        )
        .unwrap();

        let claude_link = home.join(".claude");
        let codex_link = home.join(".codex");
        for (link, target) in [
            (&claude_link, &ambient_claude),
            (&codex_link, &ambient_codex),
        ] {
            let output = Command::new("cmd")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(link)
                .arg(target)
                .output()
                .expect("invoke mklink history junction fixture");
            assert!(
                output.status.success(),
                "mklink /J failed: stdout={} stderr={}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let specs = [
            AgentSpec {
                id: "claude-fixture",
                name: "Claude fixture",
                color: "#000000",
                globs: Vec::new(),
                install_probes: Vec::new(),
                history_roots: vec![crate::agents::registry::HistorySpec {
                    base: crate::agents::registry::BaseDir::EnvOrHome {
                        variable: "CLAUDE_CONFIG_DIR",
                        fallback: ".claude",
                    },
                    pattern: "projects/**/*.jsonl",
                }],
            },
            AgentSpec {
                id: "codex-fixture",
                name: "Codex fixture",
                color: "#000000",
                globs: Vec::new(),
                install_probes: Vec::new(),
                history_roots: vec![crate::agents::registry::HistorySpec {
                    base: crate::agents::registry::BaseDir::EnvOrHome {
                        variable: "CODEX_HOME",
                        fallback: ".codex",
                    },
                    pattern: "sessions/**/*.jsonl",
                }],
            },
        ];
        let env = RuntimeEnvironment::hermetic_fixture(
            project_roots::Platform::Windows,
            &root,
            &home,
            &cwd,
        );

        let scan = scan_all_for_env(&env, &specs).unwrap();
        assert!(scan.outcome.artifacts.is_empty());
        assert!(!scan.discovery.complete);
        assert_eq!(scan.discovery.history_errors.len(), 2);
        assert!(scan.discovery.project_roots.iter().all(|probe| {
            !probe.path.contains("ambient-project") && Path::new(&probe.path).starts_with(&root)
        }));
        let report = discovery_report_for_env(&env, &specs);
        assert!(!report.complete);
        assert_eq!(report.history_errors.len(), 2);
        assert!(report.project_roots.iter().all(|probe| {
            !probe.path.contains("ambient-project") && Path::new(&probe.path).starts_with(&root)
        }));

        std::fs::remove_dir(&claude_link).unwrap();
        std::fs::remove_dir(&codex_link).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::remove_dir_all(&ambient_claude).unwrap();
        std::fs::remove_dir_all(&ambient_codex).unwrap();
        std::fs::remove_dir_all(&ambient_project).unwrap();
    }

    #[test]
    fn containment_check_rejects_similar_prefixes() {
        assert!(!path_is_within(
            Path::new("C:/safe-root-other/SKILL.md"),
            Path::new("C:/safe-root"),
            project_roots::Platform::Windows,
        ));
        assert!(path_is_within(
            Path::new("C:/safe-root/skill/SKILL.md"),
            Path::new("C:/safe-root"),
            project_roots::Platform::Windows,
        ));
    }

    #[test]
    fn exact_file_pattern_accepts_its_declared_file_root() {
        let dir = fixture_dir("exact-file-root");
        let candidate = dir.join("settings.json");
        std::fs::write(&candidate, b"{}").unwrap();
        let canonical_root = std::fs::canonicalize(&candidate).unwrap();
        let platform = if cfg!(target_os = "windows") {
            project_roots::Platform::Windows
        } else if cfg!(target_os = "macos") {
            project_roots::Platform::MacOs
        } else {
            project_roots::Platform::Linux
        };

        let result = guarded_read(&candidate, &canonical_root, platform);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(matches!(
            result,
            Ok(GuardedRead::Bytes { ref raw, .. }) if raw == b"{}"
        ));
    }

    #[test]
    fn discovery_report_explains_install_and_project_evidence() {
        let dir = fixture_dir("discovery-report");
        let home = dir.join("home");
        let project = dir.join("project");
        std::fs::create_dir_all(home.join(".codex").join("skills")).unwrap();
        std::fs::create_dir_all(project.join(".git")).unwrap();
        let skill = project.join(".agents").join("skills").join("local-skill");
        std::fs::create_dir_all(&skill).unwrap();
        std::fs::write(skill.join("SKILL.md"), b"# local").unwrap();
        let platform = if cfg!(target_os = "windows") {
            project_roots::Platform::Windows
        } else if cfg!(target_os = "macos") {
            project_roots::Platform::MacOs
        } else {
            project_roots::Platform::Linux
        };
        let env = RuntimeEnvironment::fixture(platform, &home, &project, &[]);

        let report = discovery_report_for_env(&env, registry());
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(report.registry_version, LOCATION_REGISTRY_VERSION);
        assert_eq!(report.upstream_commit, UPSTREAM_SKILLS_COMMIT);
        assert!(report.complete);
        assert!(report.install_probes.iter().any(|probe| {
            probe.agent_id == "codex" && probe.exists && probe.readable && probe.origin == "default"
        }));
        assert!(report.roots.iter().any(|probe| {
            probe.agent_id == "universal"
                && probe.scope == Scope::Project
                && probe.shared
                && probe.files_found == 1
                && probe.complete
        }));
    }

    #[test]
    fn discovery_diagnostics_are_bounded_and_never_repeat_absolute_paths() {
        let mut errors = Vec::new();
        push_probe_error(
            &mut errors,
            "open candidate C:\\private\\agent-data\\SKILL.md: access denied".to_string(),
        );
        assert_eq!(errors, ["Filesystem traversal failed for this location."]);
        assert!(!errors[0].contains("private"));
        assert!(!errors[0].contains(":\\"));
    }

    #[test]
    fn inaccessible_metadata_is_not_collapsed_into_an_absent_path() {
        assert!(!metadata_error_is_inaccessible(&std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "fixture absent",
        )));
        assert!(metadata_error_is_inaccessible(&std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "fixture denied",
        )));
    }

    #[test]
    fn unreadable_project_and_install_probes_make_discovery_partial() {
        let complete_project = ProjectRootProbe {
            path: "C:/fixture/project".to_string(),
            origin: "explicit".to_string(),
            exists: true,
            readable: true,
            errors: Vec::new(),
            complete: true,
        };
        let complete_install = InstallProbeEvidence {
            agent_id: "fixture".to_string(),
            agent_name: "Fixture".to_string(),
            path: "C:/fixture/home/.fixture".to_string(),
            origin: "environment-override".to_string(),
            exists: true,
            readable: true,
            errors: Vec::new(),
            complete: true,
        };
        assert!(discovery_is_complete(
            true,
            std::slice::from_ref(&complete_project),
            std::slice::from_ref(&complete_install),
            &[],
        ));

        let unreadable_project = ProjectRootProbe {
            readable: false,
            complete: false,
            errors: vec!["Configured root is not readable.".to_string()],
            ..complete_project
        };
        assert!(!discovery_is_complete(
            true,
            &[unreadable_project],
            std::slice::from_ref(&complete_install),
            &[],
        ));

        let unreadable_install = InstallProbeEvidence {
            readable: false,
            complete: false,
            errors: vec!["Configured root is not readable.".to_string()],
            ..complete_install
        };
        assert!(!discovery_is_complete(
            true,
            &[],
            &[unreadable_install],
            &[]
        ));
    }

    #[test]
    fn unavailable_explicit_project_root_is_visible_as_partial_evidence() {
        let home = fixture_dir("unavailable-explicit-project");
        let unavailable = home.join("configured-but-unavailable");
        let unavailable_text = unavailable.to_string_lossy().to_string();
        let env = RuntimeEnvironment::fixture(
            project_roots::Platform::Windows,
            &home,
            &home,
            &[("INDEX_PROJECT_ROOTS", &unavailable_text)],
        );

        let report = discovery_report_for_env(&env, &[]);

        assert!(!report.complete);
        assert_eq!(report.project_roots.len(), 1);
        let probe = &report.project_roots[0];
        assert_eq!(probe.path, unavailable_text);
        assert_eq!(probe.origin, "explicit");
        assert!(!probe.exists);
        assert!(!probe.readable);
        assert!(!probe.complete);
        assert_eq!(
            probe.errors,
            ["Configured project root could not be accessed."]
        );
    }

    #[test]
    fn current_project_root_deleted_after_discovery_is_partial_evidence() {
        let home = fixture_dir("current-project-root-race");
        let project = home.join("project");
        std::fs::create_dir_all(project.join(".git")).expect("project fixture");
        let env =
            RuntimeEnvironment::fixture(project_roots::Platform::Windows, &home, &project, &[]);

        let roots = project_roots::discover_project_roots(&env, &[]);
        assert_eq!(roots.len(), 1);
        assert_eq!(env.project_root_origin(&roots[0]), "active-project");
        std::fs::remove_dir_all(&project).expect("delete project after discovery");
        let probes = project_root_probes(&env, &roots);
        let _ = std::fs::remove_dir_all(&home);

        assert_eq!(probes.len(), 1);
        assert!(!probes[0].exists);
        assert!(!probes[0].complete);
        assert_eq!(
            probes[0].errors,
            ["Configured project root could not be accessed."]
        );
        assert!(!discovery_is_complete(true, &probes, &[], &[]));
    }

    #[test]
    fn history_project_root_deleted_after_discovery_is_partial_evidence() {
        let home = fixture_dir("history-project-root-race");
        let project = home.join("project");
        let history_dir = home.join("history");
        std::fs::create_dir_all(project.join(".git")).expect("project fixture");
        std::fs::create_dir_all(&history_dir).expect("history fixture");
        std::fs::write(
            history_dir.join("session.jsonl"),
            serde_json::json!({ "cwd": project }).to_string(),
        )
        .expect("history entry");
        let specs = [AgentSpec {
            id: "fixture",
            name: "Fixture",
            color: "#000000",
            globs: Vec::new(),
            install_probes: Vec::new(),
            history_roots: vec![crate::agents::registry::HistorySpec {
                base: crate::agents::registry::BaseDir::Home,
                pattern: "history/*.jsonl",
            }],
        }];
        let env = RuntimeEnvironment::fixture(project_roots::Platform::Windows, &home, &home, &[]);

        let roots = project_roots::discover_project_roots(&env, &specs);
        assert_eq!(roots.len(), 1);
        std::fs::remove_dir_all(&project).expect("delete history project after discovery");
        let probes = project_root_probes(&env, &roots);
        let _ = std::fs::remove_dir_all(&home);

        assert_eq!(probes.len(), 1);
        assert_eq!(probes[0].origin, "history-derived");
        assert!(!probes[0].exists);
        assert!(!probes[0].complete);
        assert_eq!(
            probes[0].errors,
            ["Configured project root could not be accessed."]
        );
        assert!(!discovery_is_complete(true, &probes, &[], &[]));
    }

    #[test]
    fn explicit_regular_file_is_visible_as_partial_project_root_evidence() {
        let home = fixture_dir("explicit-project-file");
        let configured_file = home.join("not-a-directory.txt");
        std::fs::write(&configured_file, "fixture").expect("configured file fixture");
        let configured_text = configured_file.to_string_lossy().to_string();
        let env = RuntimeEnvironment::fixture(
            project_roots::Platform::Windows,
            &home,
            &home,
            &[("INDEX_PROJECT_ROOTS", &configured_text)],
        );

        let report = discovery_report_for_env(&env, &[]);

        assert!(!report.complete);
        assert_eq!(report.project_roots.len(), 1);
        let probe = &report.project_roots[0];
        assert!(probe.path.ends_with("not-a-directory.txt"));
        assert_eq!(probe.origin, "explicit");
        assert!(probe.exists);
        assert!(probe.readable);
        assert!(!probe.complete);
        assert_eq!(
            probe.errors,
            ["Configured project root is not a directory."]
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_explicit_project_root_is_preserved_as_partial_evidence() {
        use std::os::unix::fs::PermissionsExt;

        let home = fixture_dir("unreadable-explicit-project");
        let project = home.join("locked-project");
        std::fs::create_dir_all(project.join(".git")).expect("project fixture");
        std::fs::set_permissions(&project, std::fs::Permissions::from_mode(0o000))
            .expect("remove project read permission");
        let project_text = project.to_string_lossy().to_string();
        let specs = [AgentSpec {
            id: "fixture",
            name: "Fixture",
            color: "#000000",
            globs: vec![GlobSpec::new(
                crate::agents::registry::BaseDir::Project,
                ".agents/skills/**/SKILL.md",
                ArtifactType::Skill,
                LocationScope::Project,
                Attribution::Shared,
            )],
            install_probes: Vec::new(),
            history_roots: Vec::new(),
        }];
        let env = RuntimeEnvironment::fixture(
            project_roots::Platform::Linux,
            &home,
            &home,
            &[("INDEX_PROJECT_ROOTS", &project_text)],
        );
        let report = discovery_report_for_env(&env, &specs);

        std::fs::set_permissions(&project, std::fs::Permissions::from_mode(0o700))
            .expect("restore project permission");
        let _ = std::fs::remove_dir_all(&home);

        assert!(!report.complete);
        let project_probe = report
            .project_roots
            .iter()
            .find(|probe| probe.path == project_text)
            .expect("explicit project root must remain visible");
        assert!(project_probe.exists);
        assert!(!project_probe.readable);
        assert!(!project_probe.complete);
        assert!(project_probe
            .errors
            .contains(&"Configured root is not readable.".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_existing_root_marks_discovery_incomplete() {
        use std::os::unix::fs::PermissionsExt;

        let home = fixture_dir("unreadable-discovery-root");
        let locked = home.join("locked");
        std::fs::create_dir_all(&locked).expect("locked fixture");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
            .expect("remove read permission");
        let specs = [AgentSpec {
            id: "fixture",
            name: "Fixture",
            color: "#000000",
            globs: vec![GlobSpec::new(
                crate::agents::registry::BaseDir::Home,
                "locked/**/SKILL.md",
                ArtifactType::Skill,
                LocationScope::Global,
                Attribution::Agent,
            )],
            install_probes: Vec::new(),
            history_roots: Vec::new(),
        }];
        let env = RuntimeEnvironment::fixture(project_roots::Platform::Linux, &home, &home, &[]);
        let report = discovery_report_for_env(&env, &specs);

        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
            .expect("restore permission");
        let _ = std::fs::remove_dir_all(&home);

        assert!(!report.complete);
        assert_eq!(report.roots.len(), 1);
        assert!(!report.roots[0].readable);
        assert!(!report.roots[0].complete);
        assert!(report.roots[0]
            .errors
            .contains(&"Configured root is not readable.".to_string()));
    }

    #[test]
    fn guarded_read_rejects_path_replaced_after_open() {
        let dir = fixture_dir("path-swap");
        let allowed = dir.join("allowed");
        std::fs::create_dir_all(&allowed).unwrap();
        let candidate = allowed.join("SKILL.md");
        let replacement = allowed.join("replacement.md");
        let opened_copy = allowed.join("opened-copy.md");
        std::fs::write(&candidate, b"# trusted").unwrap();
        std::fs::write(
            &replacement,
            b"# replacement payload with deliberately different identity",
        )
        .unwrap();
        let canonical_root = std::fs::canonicalize(&allowed).unwrap();
        let platform = if cfg!(target_os = "windows") {
            project_roots::Platform::Windows
        } else if cfg!(target_os = "macos") {
            project_roots::Platform::MacOs
        } else {
            project_roots::Platform::Linux
        };

        let result = guarded_read_with_hook(&candidate, &canonical_root, platform, || {
            std::fs::rename(&candidate, &opened_copy).unwrap();
            std::fs::rename(&replacement, &candidate).unwrap();
        });
        let _ = std::fs::remove_dir_all(&dir);

        assert!(
            matches!(result, Ok(GuardedRead::Rejected) | Err(_)),
            "a pathname replaced after the file handle opens must fail closed"
        );
    }

    #[test]
    fn build_report_buckets_every_artifact_exactly_once() {
        let dir = fixture_dir("report");
        let skill_dir = dir.join("clean-skill");
        let _ = std::fs::create_dir_all(&skill_dir);
        let path = skill_dir.join("SKILL.md");
        let body = b"---\nname: clean-skill\ndescription: ok\n---\nbody\n";
        std::fs::write(&path, body).unwrap();

        let green = build_artifact(&path, body, &spec(), "codex", "Codex");
        let unscanned = oversized_artifact(&path, &spec(), "codex", "Codex");
        let _ = std::fs::remove_dir_all(&dir);

        let artifacts = vec![green, unscanned];
        let r = build_report(&artifacts, 1, 3, 2);
        assert_eq!(r.artifacts_scanned, 2);
        assert_eq!(r.counts.green, 1);
        assert_eq!(r.counts.not_scanned, 1);
        assert_eq!(r.counts.red + r.counts.yellow, 0);
        assert_eq!(
            r.counts.red + r.counts.yellow + r.counts.green + r.counts.not_scanned,
            r.artifacts_scanned,
            "every artifact lands in exactly one bucket"
        );
        assert_eq!(r.agents_scanned, 1);
        assert_eq!(r.artifacts_skipped, 3);
        assert_eq!(r.artifacts_errored, 2);
        assert_eq!(
            r.detector_version,
            crate::models::security::DETECTOR_VERSION
        );
    }

    #[test]
    fn oversized_artifact_is_visible_not_scanned() {
        let a = oversized_artifact(
            Path::new("/x/big-skill/SKILL.md"),
            &spec(),
            "cursor",
            "Cursor",
        );
        assert_eq!(a.name, "big-skill");
        let v = a.security.expect("oversized rows still carry a verdict");
        assert_eq!(v.level, VerdictLevel::NotScanned);
        assert!(a.description.contains("size cap"));
    }
}
