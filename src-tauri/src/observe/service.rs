// @agent-context: Recoverable persistence and incremental reconciliation for the local
// OBSERVE history index. This module never opens a transcript and has no network API.
// Providers parse read-only source files, then submit metadata-only IndexedTranscript
// values. Failed or partial scans preserve the previous usable cache.

use super::index::{source_key, IndexedTranscript, LocalHistoryIndex, ParsedCandidate};
use super::model::FrozenCandidateManifest;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

static INDEX_WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadOrigin {
    Primary,
    Backup,
    Fresh,
    /// Existing cache data was unreadable or schema-incompatible. It is safe to rebuild
    /// because source transcripts remain authoritative.
    Discarded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedIndex {
    pub index: LocalHistoryIndex,
    pub origin: LoadOrigin,
}

/// One provider/source reconciliation. Construction requires the frozen discovery
/// manifest so callers cannot independently assert completeness.
#[derive(Debug, Clone)]
pub struct IndexBatch {
    provider: String,
    source_id: String,
    discovered_paths: Vec<PathBuf>,
    parsed: Vec<ParsedCandidate>,
    failed_paths: Vec<PathBuf>,
    manifest_complete: bool,
}

impl IndexBatch {
    pub fn from_manifest(
        manifest: &FrozenCandidateManifest,
        source_id: impl Into<String>,
        parsed: Vec<ParsedCandidate>,
        failed_paths: Vec<PathBuf>,
    ) -> Self {
        let source_id = source_id.into();
        Self {
            provider: manifest.provider_id.as_str().to_string(),
            discovered_paths: manifest
                .candidates
                .iter()
                .filter(|candidate| candidate.source_id == source_id)
                .map(|candidate| candidate.path.clone())
                .collect(),
            source_id,
            parsed,
            failed_paths,
            // Discovery diagnostics represent an incomplete traversal today. Keep the
            // extra empty-diagnostics check as a fail-closed compatibility fence if a
            // malformed/future caller ever supplies contradictory fields.
            manifest_complete: manifest.complete && manifest.diagnostics.is_empty(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyReport {
    pub inserted_files: u64,
    pub updated_files: u64,
    pub unchanged_files: u64,
    pub removed_files: u64,
    /// Failures for an already-indexed path retain the prior aggregate.
    pub failures_preserved: u64,
    /// Failures for a never-indexed path remain visible to the provider coverage result,
    /// but do not create a false cache entry.
    pub failures_unindexed: u64,
}

#[derive(Debug, Clone)]
pub struct HistoryIndexStore {
    path: PathBuf,
    state_boundary: Option<crate::state_paths::StatePaths>,
}

impl HistoryIndexStore {
    #[cfg(test)]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            state_boundary: None,
        }
    }

    /// Platform-local cache path. Unlike policy and audit state, this disposable derived
    /// index should not roam between devices.
    pub fn local_default() -> Result<Self, String> {
        let state_boundary = crate::state_paths::resolve()?;
        let path = state_boundary.observe_file("observe-history-v1.json")?;
        Ok(Self {
            path,
            state_boundary: Some(state_boundary),
        })
    }

    #[cfg(test)]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> LoadedIndex {
        if self.revalidate_state_boundary().is_err() {
            return LoadedIndex {
                index: LocalHistoryIndex::default(),
                origin: LoadOrigin::Discarded,
            };
        }
        match read_valid_index(&self.path) {
            Ok(index) => LoadedIndex {
                index,
                origin: LoadOrigin::Primary,
            },
            Err(primary) => {
                let backup = backup_path(&self.path);
                match read_valid_index(&backup) {
                    Ok(index) => LoadedIndex {
                        index,
                        origin: LoadOrigin::Backup,
                    },
                    Err(_) => {
                        let existed = self.path.exists() || backup.exists();
                        LoadedIndex {
                            index: LocalHistoryIndex::default(),
                            origin: if existed || primary != ReadFailure::Missing {
                                LoadOrigin::Discarded
                            } else {
                                LoadOrigin::Fresh
                            },
                        }
                    }
                }
            }
        }
    }

    /// Apply successful parser outputs and persist one recoverable snapshot.
    ///
    /// A process-global lock serializes INDEX writers even when callers construct
    /// multiple store values. The desktop single-instance plugin supplies the outer
    /// cross-process fence.
    pub fn apply(&self, batch: IndexBatch) -> Result<ApplyReport, String> {
        validate_scope(&batch.provider, &batch.source_id)?;
        let lock = INDEX_WRITE_LOCK.get_or_init(|| Mutex::new(()));
        let _guard = lock
            .lock()
            .map_err(|_| "history index write lock is poisoned".to_string())?;

        self.revalidate_state_boundary()?;

        let mut loaded = self.load().index;
        let report = reconcile(&mut loaded, batch)?;
        loaded.updated_unix_ms = now_unix_ms();
        self.revalidate_state_boundary()?;
        write_recoverable(&self.path, &loaded)?;
        Ok(report)
    }

    /// Remove the disposable derived index. Source transcripts are untouched.
    #[allow(dead_code)] // Reserved for the local "rebuild index" command.
    pub fn discard(&self) -> Result<(), String> {
        let lock = INDEX_WRITE_LOCK.get_or_init(|| Mutex::new(()));
        let _guard = lock
            .lock()
            .map_err(|_| "history index write lock is poisoned".to_string())?;
        self.revalidate_state_boundary()?;
        for path in [
            self.path.clone(),
            backup_path(&self.path),
            temporary_path(&self.path),
        ] {
            if path.exists() {
                std::fs::remove_file(&path)
                    .map_err(|e| format!("remove history index {}: {e}", path.display()))?;
            }
        }
        Ok(())
    }

    fn revalidate_state_boundary(&self) -> Result<(), String> {
        self.state_boundary.as_ref().map_or(
            Ok(()),
            crate::state_paths::StatePaths::revalidate_hermetic_state,
        )
    }
}

fn reconcile(index: &mut LocalHistoryIndex, batch: IndexBatch) -> Result<ApplyReport, String> {
    let mut report = ApplyReport::default();
    let discovered: BTreeSet<String> = batch
        .discovered_paths
        .iter()
        .map(|path| source_key(&batch.provider, &batch.source_id, path))
        .collect();
    let mut resolved = BTreeSet::new();

    if batch.manifest_complete {
        let stale_sources: BTreeSet<String> = index
            .entries
            .iter()
            .filter(|(_, entry)| {
                entry.provider == batch.provider
                    && entry.source_id == batch.source_id
                    && !discovered.contains(&entry.source_key())
            })
            .map(|(_, entry)| entry.source_key())
            .collect();
        report.removed_files = stale_sources.len() as u64;
        index
            .entries
            .retain(|_, entry| !stale_sources.contains(&entry.source_key()));
    }

    for parsed_source in batch.parsed {
        parsed_source.validate()?;
        if parsed_source.provider != batch.provider || parsed_source.source_id != batch.source_id {
            return Err("parsed source falls outside the reconciliation scope".into());
        }
        let physical_key = parsed_source.source_key();
        if !discovered.contains(&physical_key) {
            return Err("parsed source is absent from the frozen candidate manifest".into());
        }
        if !resolved.insert(physical_key.clone()) {
            return Err("candidate manifest contains duplicate parser outcomes".into());
        }

        let existing: std::collections::BTreeMap<String, IndexedTranscript> = index
            .entries
            .iter()
            .filter(|(_, entry)| entry.source_key() == physical_key)
            .map(|(key, entry)| (key.clone(), entry.clone()))
            .collect();
        let replacement: std::collections::BTreeMap<String, IndexedTranscript> = parsed_source
            .transcripts
            .into_iter()
            .map(|entry| (entry.key(), entry))
            .collect();

        if existing == replacement {
            report.unchanged_files += 1;
            continue;
        }
        index
            .entries
            .retain(|_, entry| entry.source_key() != physical_key);
        for (key, entry) in replacement {
            index.entries.insert(key, entry);
        }
        if existing.is_empty() {
            report.inserted_files += 1;
        } else {
            report.updated_files += 1;
        }
    }

    for path in batch.failed_paths {
        let key = source_key(&batch.provider, &batch.source_id, &path);
        if !discovered.contains(&key) {
            return Err("failed transcript is absent from the frozen candidate manifest".into());
        }
        if !resolved.insert(key.clone()) {
            return Err("candidate manifest contains duplicate parser outcomes".into());
        }
        if index
            .entries
            .values()
            .any(|entry| entry.source_key() == key)
        {
            report.failures_preserved += 1;
        } else {
            report.failures_unindexed += 1;
        }
    }

    index.validate()?;
    Ok(report)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadFailure {
    Missing,
    Io,
    Invalid,
}

fn read_valid_index(path: &Path) -> Result<LocalHistoryIndex, ReadFailure> {
    if !path.exists() {
        return Err(ReadFailure::Missing);
    }
    let mut file = File::open(path).map_err(|_| ReadFailure::Io)?;
    let byte_len = file.metadata().map_err(|_| ReadFailure::Io)?.len();
    // Derived aggregates should remain small. Refuse pathological/corrupt cache files;
    // source logs can always rebuild them.
    if byte_len > 256 * 1024 * 1024 {
        return Err(ReadFailure::Invalid);
    }
    let mut bytes = Vec::with_capacity(byte_len as usize);
    file.read_to_end(&mut bytes).map_err(|_| ReadFailure::Io)?;
    let mut index: LocalHistoryIndex =
        serde_json::from_slice(&bytes).map_err(|_| ReadFailure::Invalid)?;
    if index.schema_version == 1 {
        // v1 was keyed by physical file. Re-key the same metadata-only rows by the
        // logical session ID without touching source histories. If a malformed legacy
        // cache collides, fail closed and rebuild from source.
        let mut migrated = std::collections::BTreeMap::new();
        for entry in index.entries.into_values() {
            let key = entry.key();
            if migrated.insert(key, entry).is_some() {
                return Err(ReadFailure::Invalid);
            }
        }
        index.entries = migrated;
        index.schema_version = super::index::HISTORY_INDEX_SCHEMA_VERSION;
    }
    index.validate().map_err(|_| ReadFailure::Invalid)?;
    Ok(index)
}

fn write_recoverable(path: &Path, index: &LocalHistoryIndex) -> Result<(), String> {
    index.validate()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create history index directory {}: {e}", parent.display()))?;
    }

    let tmp = temporary_path(path);
    if tmp.exists() {
        std::fs::remove_file(&tmp)
            .map_err(|e| format!("remove stale history index temp {}: {e}", tmp.display()))?;
    }
    let bytes =
        serde_json::to_vec(index).map_err(|e| format!("serialize local history index: {e}"))?;
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp)
        .map_err(|e| format!("create history index temp {}: {e}", tmp.display()))?;
    file.write_all(&bytes)
        .and_then(|_| file.flush())
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("sync history index temp {}: {e}", tmp.display()))?;
    drop(file);

    let backup = backup_path(path);
    if path.exists() {
        if read_valid_index(path).is_ok() {
            if backup.exists() {
                std::fs::remove_file(&backup).map_err(|e| {
                    format!("replace history index backup {}: {e}", backup.display())
                })?;
            }
            std::fs::rename(path, &backup).map_err(|e| {
                format!(
                    "stage history index backup {} -> {}: {e}",
                    path.display(),
                    backup.display()
                )
            })?;
        } else {
            // Never replace a valid recovery copy with a corrupt primary.
            std::fs::remove_file(path)
                .map_err(|e| format!("remove corrupt history index {}: {e}", path.display()))?;
        }
    }

    if let Err(error) = std::fs::rename(&tmp, path) {
        // Best-effort restoration. Even if this fails, load() can recover the retained
        // backup on the next run.
        if backup.exists() && !path.exists() {
            let _ = std::fs::copy(&backup, path);
        }
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("publish history index {}: {error}", path.display()));
    }
    sync_parent(path);
    Ok(())
}

fn validate_scope(provider: &str, source_id: &str) -> Result<(), String> {
    for (label, value) in [("provider", provider), ("source id", source_id)] {
        if value.trim().is_empty() || value.contains('\0') {
            return Err(format!("history index {label} is empty or invalid"));
        }
    }
    Ok(())
}

fn backup_path(path: &Path) -> PathBuf {
    append_suffix(path, ".bak")
}

fn temporary_path(path: &Path) -> PathBuf {
    append_suffix(path, &format!(".tmp.{}", std::process::id()))
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(i64::MAX as u128) as i64
}

#[cfg(unix)]
fn sync_parent(path: &Path) {
    if let Some(parent) = path.parent() {
        if let Ok(dir) = File::open(parent) {
            let _ = dir.sync_all();
        }
    }
}

#[cfg(not(unix))]
fn sync_parent(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::index::{RecordCounts, SourceStamp};
    use crate::observe::model::{
        DiscoveryCounts, DiscoveryDiagnostic, DiscoveryDiagnosticKind, HistoryCandidate,
        HistoryFormat, ProviderId, SessionClass,
    };
    use std::collections::BTreeMap;

    fn test_dir(tag: &str) -> PathBuf {
        let unique = format!(
            "index-history-store-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        std::env::temp_dir().join(unique)
    }

    fn parsed(path: &Path, hash_char: char, byte_len: u64) -> ParsedCandidate {
        let stamp = SourceStamp {
            byte_len,
            modified_unix_nanos: byte_len as u128,
        };
        let content_sha256 = hash_char.to_string().repeat(64);
        let transcript = IndexedTranscript {
            provider: "claude".into(),
            source_id: "claude-projects".into(),
            path: path.to_string_lossy().into_owned(),
            session_id: "session".into(),
            parent_session_id: None,
            session_class: "parent".into(),
            parser_version: "claude-jsonl-v1".into(),
            stamp,
            content_sha256: content_sha256.clone(),
            records: RecordCounts {
                seen: 1,
                parsed: 1,
                unsupported: 0,
                failed: 0,
            },
            confirmed_skill_uses: BTreeMap::from([("skill-a".into(), 1)]),
            unnamed_confirmed_skill_uses: 0,
            correlated_skill_uses: BTreeMap::new(),
            first_event_unix_ms: None,
            last_event_unix_ms: None,
        };
        ParsedCandidate {
            provider: "claude".into(),
            source_id: "claude-projects".into(),
            path: path.to_path_buf(),
            parser_version: "claude-jsonl-v1".into(),
            stamp,
            content_sha256,
            records: transcript.records,
            transcripts: vec![transcript],
        }
    }

    fn batch(paths: &[&Path], parsed: Vec<ParsedCandidate>, complete: bool) -> IndexBatch {
        let candidates: Vec<HistoryCandidate> = paths
            .iter()
            .map(|path| HistoryCandidate {
                provider_id: ProviderId::Claude,
                source_id: "claude-projects".into(),
                path: path.to_path_buf(),
                format: HistoryFormat::JsonLines,
                class: SessionClass::Parent,
                readable: true,
            })
            .collect();
        let counts = DiscoveryCounts::from_candidates(&candidates);
        let diagnostics = if complete {
            Vec::new()
        } else {
            vec![DiscoveryDiagnostic {
                source_id: "claude-projects".into(),
                path: paths
                    .first()
                    .map(|path| path.to_path_buf())
                    .unwrap_or_else(std::env::temp_dir),
                kind: DiscoveryDiagnosticKind::WalkFailed,
                detail: "fixture traversal incomplete".into(),
            }]
        };
        let manifest = FrozenCandidateManifest {
            provider_id: ProviderId::Claude,
            manifest_id: "fixture-manifest".into(),
            complete,
            candidates,
            counts,
            diagnostics,
        };
        IndexBatch::from_manifest(&manifest, "claude-projects", parsed, Vec::new())
    }

    #[cfg(windows)]
    #[test]
    fn guarded_local_store_rejects_post_start_state_junction_without_ambient_cache_io() {
        use crate::proof_mode::HermeticLayout;
        use std::process::Command;

        let base = test_dir("hermetic-state-junction-swap");
        let root = base.join("proof");
        let state = root.join("state");
        let parked_state = root.join("state-before-swap");
        let ambient = base.join("ambient");
        for directory in [&state, &ambient] {
            std::fs::create_dir_all(directory).expect("create state swap fixture directory");
        }
        let canonical_root = std::fs::canonicalize(&root).expect("canonical proof root");
        let canonical_state = std::fs::canonicalize(&state).expect("canonical proof state");
        let layout = HermeticLayout {
            root: canonical_root.clone(),
            home: canonical_root.join("home"),
            cwd: canonical_root.join("cwd"),
            state: canonical_state.clone(),
        };
        let ambient_cache = ambient.join("observe-history-v1.json");
        let ambient_bytes = serde_json::to_vec(&LocalHistoryIndex::default()).unwrap();
        std::fs::write(&ambient_cache, &ambient_bytes).expect("seed valid ambient cache");
        let store = HistoryIndexStore {
            path: canonical_state.join("observe-history-v1.json"),
            state_boundary: Some(crate::state_paths::paths_from_hermetic(&layout)),
        };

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

        let loaded = store.load();
        assert_eq!(loaded.origin, LoadOrigin::Discarded);
        assert!(loaded.index.entries.is_empty());
        let apply_error = store
            .apply(batch(&[], Vec::new(), true))
            .expect_err("junction swap must block Observe writes");
        assert!(
            apply_error.contains("changed after startup"),
            "{apply_error}"
        );
        let discard_error = store
            .discard()
            .expect_err("junction swap must block ambient cache deletion");
        assert!(
            discard_error.contains("changed after startup"),
            "{discard_error}"
        );
        assert_eq!(
            std::fs::read(&ambient_cache).expect("ambient cache remains untouched"),
            ambient_bytes
        );
        assert!(!backup_path(&ambient_cache).exists());
        assert!(!temporary_path(&ambient_cache).exists());

        std::fs::remove_dir(&state).expect("remove junction only");
        std::fs::rename(&parked_state, &state).expect("restore state directory");
        std::fs::remove_dir_all(&base).expect("remove swap fixture");
    }

    #[test]
    fn incremental_update_replaces_only_changed_file() {
        let dir = test_dir("incremental");
        let store = HistoryIndexStore::new(dir.join("observe-index.json"));
        let a = dir.join("a.jsonl");
        let b = dir.join("b.jsonl");

        let first = store
            .apply(batch(
                &[&a, &b],
                vec![parsed(&a, 'a', 1), parsed(&b, 'b', 1)],
                true,
            ))
            .expect("first apply");
        assert_eq!(first.inserted_files, 2);

        let second = store
            .apply(batch(
                &[&a, &b],
                vec![parsed(&a, 'a', 1), parsed(&b, 'c', 2)],
                true,
            ))
            .expect("second apply");
        assert_eq!(second.unchanged_files, 1);
        assert_eq!(second.updated_files, 1);
        assert_eq!(store.load().index.entries.len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn incomplete_manifest_and_parse_failure_preserve_prior_rows() {
        let dir = test_dir("partial");
        let store = HistoryIndexStore::new(dir.join("observe-index.json"));
        let a = dir.join("a.jsonl");
        let b = dir.join("b.jsonl");
        store
            .apply(batch(
                &[&a, &b],
                vec![parsed(&a, 'a', 1), parsed(&b, 'b', 1)],
                true,
            ))
            .expect("seed");

        let mut partial = batch(&[&a], Vec::new(), false);
        partial.failed_paths.push(a.clone());
        let report = store.apply(partial).expect("partial apply");
        assert_eq!(report.failures_preserved, 1);
        assert_eq!(report.removed_files, 0);
        assert_eq!(store.load().index.entries.len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn complete_manifest_prunes_only_its_source_scope() {
        let dir = test_dir("prune");
        let store = HistoryIndexStore::new(dir.join("observe-index.json"));
        let a = dir.join("a.jsonl");
        let b = dir.join("b.jsonl");
        store
            .apply(batch(
                &[&a, &b],
                vec![parsed(&a, 'a', 1), parsed(&b, 'b', 1)],
                true,
            ))
            .expect("seed");

        let report = store
            .apply(batch(&[&a], vec![parsed(&a, 'a', 1)], true))
            .expect("prune");
        assert_eq!(report.removed_files, 1);
        assert_eq!(store.load().index.entries.len(), 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn corrupt_primary_recovers_last_valid_backup() {
        let dir = test_dir("recover");
        let store = HistoryIndexStore::new(dir.join("observe-index.json"));
        let a = dir.join("a.jsonl");
        store
            .apply(batch(&[&a], vec![parsed(&a, 'a', 1)], true))
            .expect("seed");
        store
            .apply(batch(&[&a], vec![parsed(&a, 'b', 2)], true))
            .expect("create backup");
        std::fs::write(store.path(), b"{broken").expect("corrupt primary");

        let loaded = store.load();
        assert_eq!(loaded.origin, LoadOrigin::Backup);
        assert_eq!(loaded.index.entries.len(), 1);
        assert_eq!(
            loaded.index.entries.values().next().unwrap().content_sha256,
            "a".repeat(64)
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn one_physical_source_can_replace_many_logical_rows_with_zero_rows() {
        let dir = test_dir("multi-logical");
        let store = HistoryIndexStore::new(dir.join("observe-index.json"));
        let database = dir.join("container.db");
        let mut many = parsed(&database, 'a', 10);
        let mut child = many.transcripts[0].clone();
        child.session_id = "child".into();
        child.parent_session_id = Some("session".into());
        child.session_class = "child".into();
        many.transcripts.push(child);

        let first = store
            .apply(batch(&[&database], vec![many.clone()], true))
            .expect("insert container rows");
        assert_eq!(first.inserted_files, 1);
        assert_eq!(store.load().index.entries.len(), 2);

        many.transcripts.clear();
        many.content_sha256 = "b".repeat(64);
        let second = store
            .apply(batch(&[&database], vec![many], true))
            .expect("replace container with zero rows");
        assert_eq!(second.updated_files, 1);
        assert!(store.load().index.entries.is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn schema_v1_cache_migrates_metadata_rows_without_source_access() {
        let dir = test_dir("legacy-schema");
        std::fs::create_dir_all(&dir).expect("create legacy directory");
        let path = dir.join("observe-index.json");
        let source = dir.join("legacy.jsonl");
        let entry = parsed(&source, 'a', 1).transcripts.remove(0);
        let old_key = source_key(&entry.provider, &entry.source_id, &source);
        let mut wire = serde_json::to_value(LocalHistoryIndex {
            schema_version: 1,
            updated_unix_ms: 7,
            entries: std::collections::BTreeMap::from([(old_key, entry)]),
        })
        .expect("serialize legacy cache");
        let entries = wire
            .get_mut("entries")
            .and_then(serde_json::Value::as_object_mut)
            .unwrap();
        for value in entries.values_mut() {
            let object = value.as_object_mut().unwrap();
            object.remove("parentSessionId");
            object.remove("unnamedConfirmedSkillUses");
        }
        std::fs::write(&path, serde_json::to_vec(&wire).unwrap()).expect("write legacy cache");

        let loaded = HistoryIndexStore::new(path).load();
        assert_eq!(loaded.origin, LoadOrigin::Primary);
        assert_eq!(
            loaded.index.schema_version,
            super::super::index::HISTORY_INDEX_SCHEMA_VERSION
        );
        assert_eq!(loaded.index.entries.len(), 1);
        assert!(loaded
            .index
            .entries
            .values()
            .next()
            .unwrap()
            .parent_session_id
            .is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn discard_removes_only_derived_index_files() {
        let dir = test_dir("discard");
        let store = HistoryIndexStore::new(dir.join("observe-index.json"));
        let source = dir.join("source.jsonl");
        std::fs::create_dir_all(&dir).expect("create dir");
        std::fs::write(&source, b"source truth").expect("write source");
        store
            .apply(batch(&[&source], vec![parsed(&source, 'a', 12)], true))
            .expect("seed");

        store.discard().expect("discard derived index");
        assert!(!store.path().exists());
        assert!(source.exists(), "source transcript must remain untouched");
        let _ = std::fs::remove_dir_all(dir);
    }
}
