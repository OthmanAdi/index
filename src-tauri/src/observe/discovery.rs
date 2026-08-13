//! Deterministic, injectable, read-only discovery over declared local roots.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};

#[cfg(windows)]
use std::os::windows::fs::MetadataExt;

use sha2::{Digest, Sha256};

use super::model::{
    DiscoveryCounts, DiscoveryDiagnostic, DiscoveryDiagnosticKind, FrozenCandidateManifest,
    HistoryCandidate, HostPlatform, ProviderId, SessionClass, SourceSnapshot,
};
use super::providers::implemented_provider;
use super::registry::{normalize_for_identity, normalize_for_ordering, HistorySourceSpec};

const MAX_DISCOVERY_DIAGNOSTICS: usize = 128;
const MAX_DIAGNOSTIC_DETAIL_BYTES: usize = 240;

#[derive(Debug)]
pub struct FileWalk {
    pub files: Vec<PathBuf>,
    pub issues: Vec<FileWalkIssue>,
}

#[derive(Debug)]
pub struct FileWalkIssue {
    pub path: PathBuf,
    pub kind: DiscoveryDiagnosticKind,
    pub detail: String,
}

pub trait LocalHistoryFs {
    /// Return file paths below a directory or the file itself. Implementations must not
    /// follow directory symlinks or leave the supplied root.
    fn list_files(&self, root: &Path, recursive: bool) -> io::Result<FileWalk>;
    fn exists(&self, path: &Path) -> bool;
    fn can_read_root(&self, path: &Path) -> bool;
    fn can_read_file(&self, path: &Path) -> bool;
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf>;
    fn is_regular_file_without_symlink(&self, path: &Path) -> io::Result<bool>;
    fn has_link_like_ancestor(&self, boundary: &Path, path: &Path) -> io::Result<bool> {
        let _ = (boundary, path);
        Ok(false)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct RealLocalHistoryFs;

impl LocalHistoryFs for RealLocalHistoryFs {
    fn list_files(&self, root: &Path, recursive: bool) -> io::Result<FileWalk> {
        let metadata = fs::symlink_metadata(root)?;
        if metadata_is_link_like(&metadata) {
            return Ok(FileWalk {
                files: Vec::new(),
                issues: vec![FileWalkIssue {
                    path: root.to_path_buf(),
                    kind: DiscoveryDiagnosticKind::SymlinkRejected,
                    detail: "source root is a symbolic link".to_string(),
                }],
            });
        }
        if metadata.is_file() {
            return Ok(FileWalk {
                files: vec![root.to_path_buf()],
                issues: Vec::new(),
            });
        }
        if !metadata.is_dir() {
            return Ok(FileWalk {
                files: Vec::new(),
                issues: Vec::new(),
            });
        }

        let canonical_root = fs::canonicalize(root).map(clean_windows_verbatim_prefix)?;
        let mut pending = vec![root.to_path_buf()];
        let mut files = Vec::new();
        let mut issues = Vec::new();
        while let Some(directory) = pending.pop() {
            let entries = match fs::read_dir(&directory) {
                Ok(entries) => entries,
                Err(error) => {
                    issues.push(FileWalkIssue {
                        path: directory,
                        kind: DiscoveryDiagnosticKind::WalkFailed,
                        detail: error.to_string(),
                    });
                    continue;
                }
            };
            let mut entries: Vec<_> = entries
                .filter_map(|entry| match entry {
                    Ok(entry) => Some(entry),
                    Err(error) => {
                        issues.push(FileWalkIssue {
                            path: directory.clone(),
                            kind: DiscoveryDiagnosticKind::EntryUnreadable,
                            detail: error.to_string(),
                        });
                        None
                    }
                })
                .collect();
            entries.sort_by_key(|entry| normalize_for_ordering(&entry.path()));
            for entry in entries {
                let path = entry.path();
                let metadata = match fs::symlink_metadata(&path) {
                    Ok(metadata) => metadata,
                    Err(error) => {
                        issues.push(FileWalkIssue {
                            path,
                            kind: DiscoveryDiagnosticKind::EntryUnreadable,
                            detail: error.to_string(),
                        });
                        continue;
                    }
                };
                if metadata_is_link_like(&metadata) {
                    // A contained link/junction aliases a physical entry that the
                    // canonical root walk reaches independently. Skip that alias without
                    // making coverage partial. Anything escaping the root remains a
                    // visible fail-closed diagnostic.
                    match fs::canonicalize(&path).map(clean_windows_verbatim_prefix) {
                        Ok(target)
                            if path_is_within(
                                &target,
                                &canonical_root,
                                HostPlatform::current(),
                            ) => {}
                        Ok(_) => issues.push(FileWalkIssue {
                            path,
                            kind: DiscoveryDiagnosticKind::SymlinkRejected,
                            detail: "symbolic link outside source root was not followed"
                                .to_string(),
                        }),
                        Err(error) => issues.push(FileWalkIssue {
                            path,
                            kind: DiscoveryDiagnosticKind::SymlinkRejected,
                            detail: error.to_string(),
                        }),
                    }
                    continue;
                }
                if metadata.is_file() {
                    files.push(path);
                } else if recursive && metadata.is_dir() {
                    pending.push(path);
                }
            }
        }
        files.sort_by_key(|path| normalize_for_ordering(path));
        Ok(FileWalk { files, issues })
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn can_read_root(&self, path: &Path) -> bool {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata_is_link_like(&metadata) => false,
            Ok(metadata) if metadata.is_file() => File::open(path).is_ok(),
            Ok(metadata) if metadata.is_dir() => fs::read_dir(path).is_ok(),
            _ => false,
        }
    }

    fn can_read_file(&self, path: &Path) -> bool {
        File::open(path).is_ok()
    }

    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        fs::canonicalize(path).map(clean_windows_verbatim_prefix)
    }

    fn is_regular_file_without_symlink(&self, path: &Path) -> io::Result<bool> {
        let metadata = fs::symlink_metadata(path)?;
        Ok(metadata.is_file() && !metadata_is_link_like(&metadata))
    }

    fn has_link_like_ancestor(&self, boundary: &Path, path: &Path) -> io::Result<bool> {
        let boundary = clean_windows_verbatim_prefix(boundary.to_path_buf());
        let path = clean_windows_verbatim_prefix(path.to_path_buf());
        let relative = path.strip_prefix(&boundary).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "declared source root is outside the hermetic boundary",
            )
        })?;
        let mut current = boundary;
        for component in relative.components() {
            current.push(component.as_os_str());
            let metadata = match fs::symlink_metadata(&current) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(error),
            };
            if metadata_is_link_like(&metadata) {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn metadata_is_link_like(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    if metadata.file_attributes() & 0x0400 != 0 {
        return true;
    }
    false
}

fn clean_windows_verbatim_prefix(path: PathBuf) -> PathBuf {
    let value = path.to_string_lossy();
    if let Some(rest) = value.strip_prefix("\\\\?\\UNC\\") {
        return PathBuf::from(format!("\\\\{rest}"));
    }
    value
        .strip_prefix("\\\\?\\")
        .map(PathBuf::from)
        .unwrap_or(path)
}

#[cfg(test)]
pub fn discover_source(spec: HistorySourceSpec, filesystem: &dyn LocalHistoryFs) -> SourceSnapshot {
    discover_source_bounded(spec, filesystem, None)
}

fn discover_source_bounded(
    mut spec: HistorySourceSpec,
    filesystem: &dyn LocalHistoryFs,
    hermetic_boundary: Option<&Path>,
) -> SourceSnapshot {
    let provider_id = spec.descriptor.provider_id;
    let provider = (spec.descriptor.support == super::model::SourceSupport::Implemented)
        .then(|| implemented_provider(spec.descriptor.provider_id))
        .flatten();
    let mut by_key: BTreeMap<String, HistoryCandidate> = BTreeMap::new();
    let mut diagnostics = Vec::new();
    let mut complete = true;

    // Root order is stable in the registry. Candidate order is independently frozen
    // below, so a filesystem's enumeration order can never change the manifest.
    for root in &mut spec.roots {
        root.exists = filesystem.exists(&root.path);
        if let Some(boundary) = hermetic_boundary {
            let rejected = if !path_is_within(&root.path, boundary, root.platform) {
                Some((
                    DiscoveryDiagnosticKind::EscapedRoot,
                    "declared source root is outside the hermetic boundary".to_string(),
                ))
            } else {
                match filesystem.has_link_like_ancestor(boundary, &root.path) {
                    Ok(true) => Some((
                        DiscoveryDiagnosticKind::SymlinkRejected,
                        "declared source root has a link or reparse-point ancestor".to_string(),
                    )),
                    Err(error) => Some((
                        DiscoveryDiagnosticKind::WalkFailed,
                        format!("could not validate hermetic source ancestry: {error}"),
                    )),
                    Ok(false) if root.exists => match (
                        filesystem.canonicalize(boundary),
                        filesystem.canonicalize(&root.path),
                    ) {
                        (Ok(canonical_boundary), Ok(canonical_root))
                            if path_is_within(
                                &canonical_root,
                                &canonical_boundary,
                                root.platform,
                            ) =>
                        {
                            None
                        }
                        (Ok(_), Ok(_)) => Some((
                            DiscoveryDiagnosticKind::EscapedRoot,
                            "canonical source root escaped the hermetic boundary".to_string(),
                        )),
                        (Err(error), _) | (_, Err(error)) => Some((
                            DiscoveryDiagnosticKind::WalkFailed,
                            format!("could not canonicalize hermetic source root: {error}"),
                        )),
                    },
                    Ok(false) => None,
                }
            };
            if let Some((kind, detail)) = rejected {
                complete = false;
                push_diagnostic(&mut diagnostics, &root.source_id, &root.path, kind, &detail);
                continue;
            }
        }
        root.readable = root.exists && filesystem.can_read_root(&root.path);
        if !root.exists {
            continue;
        }
        if !root.readable {
            complete = false;
            push_diagnostic(
                &mut diagnostics,
                &root.source_id,
                &root.path,
                DiscoveryDiagnosticKind::RootUnreadable,
                "source root exists but cannot be read",
            );
            continue;
        }
        let classification_root = match filesystem.canonicalize(&root.path) {
            Ok(path) => path,
            Err(error) => {
                complete = false;
                push_diagnostic(
                    &mut diagnostics,
                    &root.source_id,
                    &root.path,
                    DiscoveryDiagnosticKind::WalkFailed,
                    &error.to_string(),
                );
                continue;
            }
        };
        let walk = match filesystem.list_files(&root.path, root.recursive) {
            Ok(walk) => walk,
            Err(error) => {
                complete = false;
                push_diagnostic(
                    &mut diagnostics,
                    &root.source_id,
                    &root.path,
                    DiscoveryDiagnosticKind::WalkFailed,
                    &error.to_string(),
                );
                continue;
            }
        };
        if !walk.issues.is_empty() {
            complete = false;
            for issue in walk.issues {
                push_diagnostic(
                    &mut diagnostics,
                    &root.source_id,
                    &issue.path,
                    issue.kind,
                    &issue.detail,
                );
            }
        }
        for path in walk.files {
            if !root.matcher.matches(&root.path, &path) {
                continue;
            }
            match filesystem.is_regular_file_without_symlink(&path) {
                Ok(true) => {}
                Ok(false) => {
                    complete = false;
                    push_diagnostic(
                        &mut diagnostics,
                        &root.source_id,
                        &path,
                        DiscoveryDiagnosticKind::SymlinkRejected,
                        "candidate is not a regular non-symlink file",
                    );
                    continue;
                }
                Err(error) => {
                    complete = false;
                    push_diagnostic(
                        &mut diagnostics,
                        &root.source_id,
                        &path,
                        DiscoveryDiagnosticKind::CandidateChanged,
                        &error.to_string(),
                    );
                    continue;
                }
            }
            let path = match filesystem.canonicalize(&path) {
                Ok(path) => path,
                Err(error) => {
                    complete = false;
                    push_diagnostic(
                        &mut diagnostics,
                        &root.source_id,
                        &path,
                        DiscoveryDiagnosticKind::CandidateChanged,
                        &error.to_string(),
                    );
                    continue;
                }
            };
            if !path_is_within(&path, &classification_root, root.platform) {
                complete = false;
                push_diagnostic(
                    &mut diagnostics,
                    &root.source_id,
                    &path,
                    DiscoveryDiagnosticKind::EscapedRoot,
                    "canonical candidate escaped the declared source root",
                );
                continue;
            }
            match filesystem.is_regular_file_without_symlink(&path) {
                Ok(true) => {}
                Ok(false) => {
                    complete = false;
                    push_diagnostic(
                        &mut diagnostics,
                        &root.source_id,
                        &path,
                        DiscoveryDiagnosticKind::CandidateChanged,
                        "candidate changed during discovery",
                    );
                    continue;
                }
                Err(error) => {
                    complete = false;
                    push_diagnostic(
                        &mut diagnostics,
                        &root.source_id,
                        &path,
                        DiscoveryDiagnosticKind::CandidateChanged,
                        &error.to_string(),
                    );
                    continue;
                }
            }
            let class = provider
                .as_deref()
                .map(|provider| provider.classify(&classification_root, &path))
                .unwrap_or(SessionClass::Unclassified);
            let readable = filesystem.can_read_file(&path);
            let candidate = HistoryCandidate {
                provider_id: spec.descriptor.provider_id,
                source_id: root.source_id.clone(),
                path,
                format: root.format,
                class,
                // A missing parser is unsupported, not unreadable. Readability describes
                // local file access only.
                readable,
            };
            let key = format!(
                "{}\u{1f}{}\u{1f}{}",
                candidate.provider_id.as_str(),
                candidate.source_id,
                normalize_for_identity(&candidate.path, root.platform)
            );
            by_key.entry(key).or_insert(candidate);
        }
    }

    let candidates: Vec<HistoryCandidate> = by_key.into_values().collect();
    let counts = DiscoveryCounts::from_candidates(&candidates);
    let manifest_id = manifest_id(
        spec.descriptor.provider_id,
        complete,
        &candidates,
        &diagnostics,
    );

    SourceSnapshot {
        source: spec.descriptor,
        roots: spec.roots,
        manifest: FrozenCandidateManifest {
            provider_id,
            manifest_id,
            complete,
            candidates,
            counts,
            diagnostics,
        },
        processing: None,
    }
}

fn path_is_within(candidate: &Path, root: &Path, platform: HostPlatform) -> bool {
    let candidate = normalize_for_identity(candidate, platform);
    let root = normalize_for_identity(root, platform);
    candidate == root
        || candidate
            .strip_prefix(&root)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn push_diagnostic(
    diagnostics: &mut Vec<DiscoveryDiagnostic>,
    source_id: &str,
    path: &Path,
    kind: DiscoveryDiagnosticKind,
    detail: &str,
) {
    if diagnostics.len() >= MAX_DISCOVERY_DIAGNOSTICS {
        return;
    }
    let mut detail = detail.to_string();
    if detail.len() > MAX_DIAGNOSTIC_DETAIL_BYTES {
        let mut boundary = MAX_DIAGNOSTIC_DETAIL_BYTES;
        while !detail.is_char_boundary(boundary) {
            boundary -= 1;
        }
        detail.truncate(boundary);
    }
    diagnostics.push(DiscoveryDiagnostic {
        source_id: source_id.to_string(),
        path: path.to_path_buf(),
        kind,
        detail,
    });
}

fn manifest_id(
    provider_id: ProviderId,
    complete: bool,
    candidates: &[HistoryCandidate],
    diagnostics: &[DiscoveryDiagnostic],
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(provider_id.as_str().as_bytes());
    hasher.update([u8::from(complete)]);
    hasher.update([0]);
    for candidate in candidates {
        hasher.update(candidate.stable_key().as_bytes());
        hasher.update([u8::from(candidate.readable)]);
        hasher.update([0]);
    }
    for diagnostic in diagnostics {
        hasher.update(diagnostic.source_id.as_bytes());
        hasher.update(normalize_for_ordering(&diagnostic.path).as_bytes());
        hasher.update(format!("{:?}", diagnostic.kind).as_bytes());
        hasher.update(diagnostic.detail.as_bytes());
        hasher.update([0]);
    }
    format!("{:x}", hasher.finalize())
}

#[cfg(test)]
pub fn discover_all(
    specs: Vec<HistorySourceSpec>,
    filesystem: &dyn LocalHistoryFs,
) -> Vec<SourceSnapshot> {
    let mut snapshots: Vec<_> = specs
        .into_iter()
        .map(|spec| discover_source(spec, filesystem))
        .collect();
    snapshots.sort_by_key(|snapshot| snapshot.source.provider_id);
    snapshots
}

pub fn discover_all_bounded(
    specs: Vec<HistorySourceSpec>,
    filesystem: &dyn LocalHistoryFs,
    hermetic_boundary: Option<&Path>,
) -> Vec<SourceSnapshot> {
    let mut snapshots: Vec<_> = specs
        .into_iter()
        .map(|spec| discover_source_bounded(spec, filesystem, hermetic_boundary))
        .collect();
    snapshots.sort_by_key(|snapshot| snapshot.source.provider_id);
    snapshots
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    use crate::observe::model::{
        CandidateMatcher, EvidenceCapabilities, HistoryFormat, HostPlatform, RootOrigin,
        SourceDescriptor, SourceRoot, SourceSupport,
    };

    #[derive(Default)]
    struct FakeFs {
        roots: BTreeSet<PathBuf>,
        files: BTreeMap<PathBuf, Vec<PathBuf>>,
        unreadable: BTreeSet<PathBuf>,
        walk_errors: BTreeSet<PathBuf>,
        unsafe_files: BTreeSet<PathBuf>,
        canonical: BTreeMap<PathBuf, PathBuf>,
    }

    impl LocalHistoryFs for FakeFs {
        fn list_files(&self, root: &Path, _recursive: bool) -> io::Result<FileWalk> {
            if self.walk_errors.contains(root) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "fixture walk denied",
                ));
            }
            Ok(FileWalk {
                files: self.files.get(root).cloned().unwrap_or_default(),
                issues: Vec::new(),
            })
        }

        fn exists(&self, path: &Path) -> bool {
            self.roots.contains(path) || self.files.values().flatten().any(|file| file == path)
        }

        fn can_read_root(&self, path: &Path) -> bool {
            self.roots.contains(path) && !self.unreadable.contains(path)
        }

        fn can_read_file(&self, path: &Path) -> bool {
            !self.unreadable.contains(path)
        }

        fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
            Ok(self
                .canonical
                .get(path)
                .cloned()
                .unwrap_or_else(|| path.to_path_buf()))
        }

        fn is_regular_file_without_symlink(&self, path: &Path) -> io::Result<bool> {
            Ok(!self.unsafe_files.contains(path))
        }
    }

    fn claude_spec(root: &Path) -> HistorySourceSpec {
        HistorySourceSpec {
            descriptor: SourceDescriptor {
                provider_id: ProviderId::Claude,
                display_name: "Claude Code".to_string(),
                parser_version: Some(1),
                support: SourceSupport::Implemented,
                capabilities: EvidenceCapabilities {
                    confirmed_skill_events: true,
                    correlated_paths: true,
                    working_directories: true,
                },
            },
            roots: vec![SourceRoot {
                source_id: "claude-projects".to_string(),
                path: root.to_path_buf(),
                origin: RootOrigin::Explicit,
                platform: HostPlatform::Linux,
                format: HistoryFormat::JsonLines,
                matcher: CandidateMatcher::Extension("jsonl".to_string()),
                recursive: true,
                exists: false,
                readable: false,
                local_only: true,
                read_only: true,
            }],
        }
    }

    #[test]
    fn freezes_unsorted_candidates_and_reports_honest_class_arithmetic() {
        let root = PathBuf::from("/fixture/.claude/projects");
        let parent = root.join("project/parent.jsonl");
        let child = root.join("project/parent/subagents/agent-b.jsonl");
        let workflow = root.join("project/parent/subagents/workflows/wf-1/agent-a.jsonl");
        let orphan = root.join("project/unexpected/orphan.jsonl");
        let mut filesystem = FakeFs::default();
        filesystem.roots.insert(root.clone());
        filesystem.files.insert(
            root.clone(),
            vec![
                workflow.clone(),
                orphan.clone(),
                child.clone(),
                parent.clone(),
            ],
        );
        filesystem.unreadable.insert(orphan.clone());

        let first = discover_source(claude_spec(&root), &filesystem);
        let second = discover_source(claude_spec(&root), &filesystem);
        assert_eq!(first.manifest, second.manifest);
        let paths: Vec<_> = first
            .manifest
            .candidates
            .iter()
            .map(|candidate| candidate.path.clone())
            .collect();
        let mut sorted = paths.clone();
        sorted.sort_by_key(|path| normalize_for_ordering(path));
        assert_eq!(paths, sorted);
        assert_eq!(first.manifest.counts.files_discovered, 4);
        assert_eq!(first.manifest.counts.files_readable, 3);
        assert_eq!(first.manifest.counts.files_unreadable, 1);
        assert_eq!(first.manifest.counts.parent_sessions, 1);
        assert_eq!(first.manifest.counts.child_runs, 2);
        assert_eq!(first.manifest.counts.workflow_runs, 1);
        assert_eq!(first.manifest.counts.orphan_runs, 1);
        assert_eq!(first.manifest.counts.logical_runs(), 4);
        assert!(first.manifest.complete);
        assert!(first.manifest.diagnostics.is_empty());
    }

    #[test]
    fn unsupported_source_still_surfaces_detected_candidates() {
        let root = PathBuf::from("/fixture/gemini");
        let mut spec = claude_spec(&root);
        spec.descriptor.provider_id = ProviderId::Gemini;
        spec.descriptor.support = SourceSupport::DetectedUnsupported;
        spec.roots[0].matcher = CandidateMatcher::Extension("json".to_string());
        let chat = root.join("project/chats/session.json");
        let mut filesystem = FakeFs::default();
        filesystem.roots.insert(root.clone());
        filesystem.files.insert(root, vec![chat]);

        let snapshot = discover_source(spec, &filesystem);
        assert_eq!(snapshot.manifest.counts.files_discovered, 1);
        assert_eq!(snapshot.manifest.counts.files_readable, 1);
        assert_eq!(snapshot.source.support, SourceSupport::DetectedUnsupported);
        assert_eq!(
            snapshot.manifest.candidates[0].class,
            SessionClass::Unclassified
        );
        assert_eq!(snapshot.manifest.counts.parent_sessions, 0);
        assert_eq!(snapshot.manifest.counts.child_runs, 0);
        assert_eq!(snapshot.manifest.counts.workflow_runs, 0);
        assert_eq!(snapshot.manifest.counts.orphan_runs, 0);
        assert_eq!(snapshot.manifest.counts.logical_runs(), 0);
    }

    #[test]
    fn walk_error_marks_manifest_incomplete_and_surfaces_a_diagnostic() {
        let root = PathBuf::from("/fixture/.claude/projects");
        let mut filesystem = FakeFs::default();
        filesystem.roots.insert(root.clone());
        filesystem.walk_errors.insert(root.clone());

        let snapshot = discover_source(claude_spec(&root), &filesystem);
        assert!(!snapshot.manifest.complete);
        assert!(snapshot.manifest.candidates.is_empty());
        assert_eq!(snapshot.manifest.diagnostics.len(), 1);
        assert_eq!(
            snapshot.manifest.diagnostics[0].kind,
            DiscoveryDiagnosticKind::WalkFailed
        );
    }

    #[test]
    fn canonical_candidate_outside_root_is_rejected_and_blocks_pruning() {
        let root = PathBuf::from("/fixture/.claude/projects");
        let apparent = root.join("project/session.jsonl");
        let escaped = PathBuf::from("/outside/private.jsonl");
        let mut filesystem = FakeFs::default();
        filesystem.roots.insert(root.clone());
        filesystem
            .files
            .insert(root.clone(), vec![apparent.clone()]);
        filesystem.canonical.insert(apparent, escaped);

        let snapshot = discover_source(claude_spec(&root), &filesystem);
        assert!(!snapshot.manifest.complete);
        assert!(snapshot.manifest.candidates.is_empty());
        assert_eq!(
            snapshot.manifest.diagnostics[0].kind,
            DiscoveryDiagnosticKind::EscapedRoot
        );
    }

    #[cfg(windows)]
    #[test]
    fn hermetic_boundary_rejects_junction_ancestor_before_ambient_walk() {
        use std::process::Command;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "index-observe-junction-proof-{}-{nonce}",
            std::process::id()
        ));
        let proof = base.join("proof");
        let home = proof.join("home");
        let ambient = base.join("ambient-codex");
        let ambient_sessions = ambient.join("sessions");
        let junction = home.join(".codex");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&ambient_sessions).unwrap();
        std::fs::write(
            ambient_sessions.join("operator-profile.jsonl"),
            b"ambient profile must not be inventoried\n",
        )
        .unwrap();

        let output = Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&ambient)
            .output()
            .expect("invoke mklink junction fixture");
        assert!(
            output.status.success(),
            "mklink /J failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let canonical_proof = std::fs::canonicalize(&proof).unwrap();
        let declared_root = canonical_proof.join("home").join(".codex").join("sessions");
        let mut spec = claude_spec(&declared_root);
        spec.roots[0].platform = HostPlatform::Windows;
        let snapshot =
            discover_source_bounded(spec, &RealLocalHistoryFs, Some(canonical_proof.as_path()));

        assert!(!snapshot.manifest.complete);
        assert!(snapshot.manifest.candidates.is_empty());
        assert!(snapshot.manifest.diagnostics.iter().any(|diagnostic| {
            diagnostic.kind == DiscoveryDiagnosticKind::SymlinkRejected
                && diagnostic.detail.contains("reparse-point ancestor")
        }));

        std::fs::remove_dir(&junction).unwrap();
        std::fs::remove_dir_all(base).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn hermetic_walk_rejects_interior_junction_before_ambient_inventory() {
        use std::process::Command;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "index-observe-interior-junction-{}-{nonce}",
            std::process::id()
        ));
        let proof = base.join("proof");
        let declared_root = proof.join("home").join(".claude").join("projects");
        let ambient = base.join("ambient-projects");
        let junction = declared_root.join("linked-ambient");
        std::fs::create_dir_all(&declared_root).unwrap();
        std::fs::create_dir_all(&ambient).unwrap();
        std::fs::write(
            ambient.join("operator-profile.jsonl"),
            b"ambient profile must not be inventoried\n",
        )
        .unwrap();
        let output = Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&ambient)
            .output()
            .expect("invoke mklink junction fixture");
        assert!(
            output.status.success(),
            "mklink /J failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let canonical_proof = std::fs::canonicalize(&proof).unwrap();
        let canonical_declared = canonical_proof
            .join("home")
            .join(".claude")
            .join("projects");
        let mut spec = claude_spec(&canonical_declared);
        spec.roots[0].platform = HostPlatform::Windows;
        let snapshot =
            discover_source_bounded(spec, &RealLocalHistoryFs, Some(canonical_proof.as_path()));
        assert!(!snapshot.manifest.complete);
        assert!(snapshot.manifest.candidates.is_empty());
        assert!(snapshot
            .manifest
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.kind == DiscoveryDiagnosticKind::SymlinkRejected));

        std::fs::remove_dir(&junction).unwrap();
        std::fs::remove_dir_all(base).unwrap();
    }

    /// Manual release receipt. It is ignored in routine CI because it inventories the
    /// developer's real local histories, but it exercises the same injected contract.
    #[test]
    #[ignore = "reads real local history paths; run explicitly for release evidence"]
    fn live_local_inventory_is_arithmetically_consistent() {
        let environment = crate::observe::registry::PathEnvironment::detect()
            .expect("resolve local path environment");
        let snapshots = discover_all(
            crate::observe::registry::declared_sources(&environment),
            &RealLocalHistoryFs,
        );
        for snapshot in snapshots {
            let counts = &snapshot.manifest.counts;
            if snapshot.source.support == SourceSupport::Implemented {
                assert!(
                    snapshot.manifest.complete,
                    "{} manifest incomplete: {:?}",
                    snapshot.source.provider_id.as_str(),
                    snapshot.manifest.diagnostics
                );
            }
            assert_eq!(
                counts.files_discovered,
                counts.files_readable + counts.files_unreadable
            );
            let classified_candidates = snapshot
                .manifest
                .candidates
                .iter()
                .filter(|candidate| candidate.class != SessionClass::Unclassified)
                .count();
            assert_eq!(counts.logical_runs(), classified_candidates);
            eprintln!(
                "{} complete={} discovered={} readable={} unreadable={} parent={} child={} workflow={} orphan={} diagnostics={}",
                snapshot.source.provider_id.as_str(),
                snapshot.manifest.complete,
                counts.files_discovered,
                counts.files_readable,
                counts.files_unreadable,
                counts.parent_sessions,
                counts.child_runs,
                counts.workflow_runs,
                counts.orphan_runs,
                snapshot.manifest.diagnostics.len(),
            );
        }
    }
}
