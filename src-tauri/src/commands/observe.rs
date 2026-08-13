// @agent-context: OBSERVE IPC integration. The v2 command freezes platform-aware local
// manifests, streams every Claude/Codex candidate on a blocking worker, incrementally
// updates a metadata-only local index, and returns explicit coverage. Unsupported
// providers remain visible. No network client exists in this path.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::observe::discovery::{discover_all_bounded, RealLocalHistoryFs};
use crate::observe::index::{source_key, IndexedTranscript, ParsedCandidate, RecordCounts};
use crate::observe::model::{
    DiscoveryCounts, DiscoveryDiagnostic, DiscoveryDiagnosticKind, EvidenceCapabilities,
    FrozenCandidateManifest, HistoryFormat, ProcessingCounts, ProviderId, RootOrigin,
    SourceSupport,
};
use crate::observe::reader::{self, TranscriptReadError};
use crate::observe::registry::{declared_sources, PathEnvironment};
use crate::observe::service::{HistoryIndexStore, IndexBatch};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FiredSkill {
    pub name: String,
    pub count: u64,
}

/// One-release compatibility contract. `dead_weight` remains empty because a name missing
/// from partial Claude evidence does not prove non-use.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ObserveResult {
    pub fired: Vec<FiredSkill>,
    pub dead_weight: Vec<String>,
    /// Transcript files read, not logical sessions.
    pub sessions_scanned: usize,
    pub total_fires: u64,
    pub claude_only: bool,
    pub claude_detected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryLogicalRunCounts {
    pub parent_sessions: usize,
    /// Includes ordinary subagents and workflow subagents.
    pub child_runs: usize,
    /// Informational subset of `child_runs`.
    pub workflow_runs: usize,
    pub orphan_runs: usize,
}

impl HistoryLogicalRunCounts {
    fn from_discovery(counts: &DiscoveryCounts) -> Self {
        Self {
            parent_sessions: counts.parent_sessions,
            child_runs: counts.child_runs,
            workflow_runs: counts.workflow_runs,
            orphan_runs: counts.orphan_runs,
        }
    }

    #[cfg(test)]
    const fn logical_runs(&self) -> usize {
        self.parent_sessions + self.child_runs + self.orphan_runs
    }
}

/// Wire-safe discovery counts. File accounting is always numeric. Logical-run
/// classification is present only when INDEX implements that provider's classifier,
/// so an unsupported provider can never be mistaken for a known zero-run provider.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryDiscoveryCoverage {
    pub files_discovered: usize,
    pub files_readable: usize,
    pub files_unreadable: usize,
    pub logical_runs: Option<HistoryLogicalRunCounts>,
}

impl HistoryDiscoveryCoverage {
    fn from_discovery(
        counts: &DiscoveryCounts,
        logical_counts: Option<&HistoryLogicalRunCounts>,
        support: SourceSupport,
    ) -> Self {
        Self {
            files_discovered: counts.files_discovered,
            files_readable: counts.files_readable,
            files_unreadable: counts.files_unreadable,
            logical_runs: matches!(support, SourceSupport::Implemented).then(|| {
                logical_counts.cloned().unwrap_or_else(|| {
                    HistoryLogicalRunCounts::from_discovery(&DiscoveryCounts::default())
                })
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryRootCoverage {
    pub source_id: String,
    pub path: PathBuf,
    pub origin: RootOrigin,
    pub format: HistoryFormat,
    pub exists: bool,
    pub readable: bool,
    pub local_only: bool,
    pub read_only: bool,
    pub discovery: HistoryDiscoveryCoverage,
    pub processing: ProcessingCounts,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryManifestCoverage {
    pub manifest_id: String,
    pub complete: bool,
    pub counts: HistoryDiscoveryCoverage,
    pub diagnostics: Vec<DiscoveryDiagnostic>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistorySourceCoverage {
    /// Display label consumed by the current Observe UI.
    pub provider: String,
    pub provider_id: ProviderId,
    pub support: SourceSupport,
    pub evidence_capabilities: EvidenceCapabilities,
    pub roots: Vec<HistoryRootCoverage>,
    pub manifest: HistoryManifestCoverage,
    pub processing: ProcessingCounts,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryTimeRange {
    pub start: Option<i64>,
    pub end: Option<i64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ObserveHistoryResult {
    pub isolation_active: bool,
    pub sources: Vec<HistorySourceCoverage>,
    pub fired: Vec<FiredSkill>,
    pub total_fires: u64,
    pub source_detected: bool,
    pub coverage_complete: bool,
    pub record_coverage_complete: bool,
    pub explicit_signal_coverage: bool,
    pub confidence: String,
    pub count_semantics: String,
    pub processing: ProcessingCounts,
    pub time_range: HistoryTimeRange,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FileDisposition {
    Scanned,
    Unreadable,
    Changed,
    Unsupported,
}

/// Full local history scan. The frontend still passes installed names for wire
/// compatibility; v2 deliberately does not infer "unused" from a display-name join.
#[tauri::command]
pub async fn observe_history_stats(
    scanned_skill_names: Vec<String>,
) -> Result<ObserveHistoryResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let _ = scanned_skill_names;
        let environment = PathEnvironment::detect()
            .map_err(|error| format!("cannot resolve local history paths: {error}"))?;
        let store = HistoryIndexStore::local_default()?;
        run_history_scan(&environment, &store)
    })
    .await
    .map_err(|error| format!("observe history task failed: {error}"))?
}

fn run_history_scan(
    environment: &PathEnvironment,
    store: &HistoryIndexStore,
) -> Result<ObserveHistoryResult, String> {
    let mut snapshots = discover_all_bounded(
        declared_sources(environment),
        &RealLocalHistoryFs,
        environment.hermetic_root(),
    );
    let mut index = store.load().index;
    let mut disposition_by_key = BTreeMap::new();
    let mut accepted_keys = BTreeSet::new();
    let mut parsed_sources_by_key = BTreeMap::<String, ParsedCandidate>::new();

    for snapshot in &mut snapshots {
        let provider = snapshot.source.provider_id.as_str().to_string();
        let parser_version = snapshot
            .source
            .parser_version
            .map(|version| version.to_string());
        let mut processing = ProcessingCounts::default();
        let source_ids: BTreeSet<_> = snapshot
            .roots
            .iter()
            .map(|root| root.source_id.clone())
            .collect();

        for source_id in source_ids {
            let candidates: Vec<_> = snapshot
                .manifest
                .candidates
                .iter()
                .filter(|candidate| candidate.source_id == source_id)
                .cloned()
                .collect();
            let mut parsed = Vec::new();
            let mut failed_paths = Vec::new();
            let declared_root = snapshot
                .roots
                .iter()
                .find(|root| root.source_id == source_id)
                .map(|root| root.path.clone());

            for candidate in candidates {
                let key = source_key(&provider, &candidate.source_id, &candidate.path);
                if !candidate.readable {
                    processing.files_unreadable += 1;
                    disposition_by_key.insert(key, FileDisposition::Unreadable);
                    mark_runtime_failure(
                        &mut snapshot.manifest,
                        &candidate,
                        DiscoveryDiagnosticKind::EntryUnreadable,
                        "history candidate was not readable at discovery",
                    );
                    failed_paths.push(candidate.path);
                    continue;
                }
                let Some(parser_version) = parser_version.as_deref() else {
                    processing.files_unsupported += 1;
                    disposition_by_key.insert(key, FileDisposition::Unsupported);
                    continue;
                };
                let Some(declared_root) = declared_root.as_deref() else {
                    processing.files_unreadable += 1;
                    disposition_by_key.insert(key, FileDisposition::Unreadable);
                    mark_runtime_failure(
                        &mut snapshot.manifest,
                        &candidate,
                        DiscoveryDiagnosticKind::WalkFailed,
                        "candidate source root was missing from the frozen snapshot",
                    );
                    failed_paths.push(candidate.path);
                    continue;
                };

                match reader::parse_candidate_guarded(&candidate, declared_root, parser_version) {
                    Ok(transcript) => {
                        processing.files_scanned += 1;
                        accepted_keys.insert(key.clone());
                        disposition_by_key.insert(key, FileDisposition::Scanned);
                        parsed_sources_by_key.insert(transcript.source_key(), transcript.clone());
                        parsed.push(transcript);
                    }
                    Err(TranscriptReadError::Changed) => {
                        processing.files_changed += 1;
                        processing.records_changed += 1;
                        disposition_by_key.insert(key, FileDisposition::Changed);
                        mark_runtime_failure(
                            &mut snapshot.manifest,
                            &candidate,
                            DiscoveryDiagnosticKind::CandidateChanged,
                            "history candidate changed during its guarded read",
                        );
                        failed_paths.push(candidate.path);
                    }
                    Err(TranscriptReadError::Rejected(detail)) => {
                        processing.files_changed += 1;
                        processing.records_changed += 1;
                        disposition_by_key.insert(key, FileDisposition::Changed);
                        mark_runtime_failure(
                            &mut snapshot.manifest,
                            &candidate,
                            DiscoveryDiagnosticKind::CandidateChanged,
                            &detail,
                        );
                        failed_paths.push(candidate.path);
                    }
                    Err(TranscriptReadError::Io(detail)) => {
                        processing.files_unreadable += 1;
                        disposition_by_key.insert(key, FileDisposition::Unreadable);
                        mark_runtime_failure(
                            &mut snapshot.manifest,
                            &candidate,
                            DiscoveryDiagnosticKind::EntryUnreadable,
                            &detail,
                        );
                        failed_paths.push(candidate.path);
                    }
                }
            }

            if parser_version.is_some() {
                resolve_local_parent_classes(&mut parsed);
                store.apply(IndexBatch::from_manifest(
                    &snapshot.manifest,
                    source_id,
                    parsed,
                    failed_paths,
                ))?;
                index = store.load().index;
            }
        }
        snapshot.processing = Some(processing);
    }

    let mut entries_by_key: BTreeMap<String, Vec<IndexedTranscript>> = BTreeMap::new();
    for entry in index.entries.values() {
        let key = entry.source_key();
        if accepted_keys.contains(&key) {
            entries_by_key.entry(key).or_default().push(entry.clone());
        }
    }

    let mut fired_counts = BTreeMap::new();
    let mut aggregate_processing = ProcessingCounts::default();
    let mut range_start = None;
    let mut range_end = None;
    let mut sources = Vec::with_capacity(snapshots.len());

    for snapshot in snapshots {
        let mut processing = snapshot.processing.unwrap_or_default();
        let provider = snapshot.source.provider_id.as_str();
        let support = snapshot.source.support;
        let snapshot_entries =
            deduplicated_entries(snapshot.manifest.candidates.iter().flat_map(|candidate| {
                let key = source_key(provider, &candidate.source_id, &candidate.path);
                entries_by_key.get(&key).into_iter().flatten()
            }));
        for candidate in &snapshot.manifest.candidates {
            let key = source_key(provider, &candidate.source_id, &candidate.path);
            if disposition_by_key.get(&key) != Some(&FileDisposition::Scanned) {
                continue;
            }
            if let Some(source) = parsed_sources_by_key.get(&key) {
                add_record_counts(&mut processing, source.records);
            }
        }
        for entry in snapshot_entries.values() {
            for (skill, count) in &entry.confirmed_skill_uses {
                let total = fired_counts.entry(skill.clone()).or_insert(0_u64);
                *total = total.saturating_add(*count);
            }
            range_start = earliest(range_start, entry.first_event_unix_ms);
            range_end = latest(range_end, entry.last_event_unix_ms);
        }

        let roots = snapshot
            .roots
            .iter()
            .map(|root| {
                let candidates: Vec<_> = snapshot
                    .manifest
                    .candidates
                    .iter()
                    .filter(|candidate| candidate.source_id == root.source_id)
                    .collect();
                let discovery_counts = DiscoveryCounts::from_candidates(
                    &candidates.iter().copied().cloned().collect::<Vec<_>>(),
                );
                let root_entries = deduplicated_entries(candidates.iter().flat_map(|candidate| {
                    let key = source_key(provider, &candidate.source_id, &candidate.path);
                    entries_by_key.get(&key).into_iter().flatten()
                }));
                let logical_counts = logical_run_counts(root_entries.values().copied());
                let discovery = HistoryDiscoveryCoverage::from_discovery(
                    &discovery_counts,
                    Some(&logical_counts),
                    support,
                );
                let mut root_processing = ProcessingCounts::default();
                for candidate in candidates {
                    let key = source_key(provider, &candidate.source_id, &candidate.path);
                    match disposition_by_key.get(&key) {
                        Some(FileDisposition::Scanned) => {
                            root_processing.files_scanned += 1;
                            if let Some(source) = parsed_sources_by_key.get(&key) {
                                add_record_counts(&mut root_processing, source.records);
                            }
                        }
                        Some(FileDisposition::Unreadable) => root_processing.files_unreadable += 1,
                        Some(FileDisposition::Changed) => {
                            root_processing.files_changed += 1;
                            root_processing.records_changed += 1;
                        }
                        Some(FileDisposition::Unsupported) => {
                            root_processing.files_unsupported += 1;
                        }
                        None => {}
                    }
                }
                HistoryRootCoverage {
                    source_id: root.source_id.clone(),
                    path: root.path.clone(),
                    origin: root.origin,
                    format: root.format,
                    exists: root.exists,
                    readable: root.readable,
                    local_only: root.local_only,
                    read_only: root.read_only,
                    discovery,
                    processing: root_processing,
                }
            })
            .collect();

        add_processing(&mut aggregate_processing, &processing);
        sources.push(HistorySourceCoverage {
            provider: snapshot.source.display_name,
            provider_id: snapshot.source.provider_id,
            support: snapshot.source.support,
            evidence_capabilities: snapshot.source.capabilities,
            roots,
            manifest: HistoryManifestCoverage {
                manifest_id: snapshot.manifest.manifest_id,
                complete: snapshot.manifest.complete,
                counts: HistoryDiscoveryCoverage::from_discovery(
                    &snapshot.manifest.counts,
                    Some(&logical_run_counts(snapshot_entries.values().copied())),
                    support,
                ),
                diagnostics: snapshot.manifest.diagnostics,
            },
            processing,
        });

        debug_assert_eq!(
            provider,
            sources
                .last()
                .expect("source was just appended")
                .provider_id
                .as_str()
        );
    }

    let source_detected = sources.iter().any(source_is_detected);
    let (coverage_complete, record_coverage_complete) = coverage_status(&sources);
    let explicit_signal_coverage = source_detected
        && coverage_complete
        && sources
            .iter()
            .filter(|source| source.roots.iter().any(|root| root.exists))
            .all(|source| source.evidence_capabilities.confirmed_skill_events);
    let confidence = if explicit_signal_coverage {
        "Complete file and explicit-signal coverage"
    } else if coverage_complete {
        "Complete file coverage; explicit-signal coverage is partial"
    } else {
        "Partial"
    }
    .to_string();
    let fired: Vec<_> = fired_counts
        .into_iter()
        .map(|(name, count)| FiredSkill { name, count })
        .collect();
    let total_fires = fired.iter().map(|skill| skill.count).sum();

    Ok(ObserveHistoryResult {
        isolation_active: environment.hermetic_root().is_some(),
        sources,
        fired,
        total_fires,
        source_detected,
        coverage_complete,
        record_coverage_complete,
        explicit_signal_coverage,
        confidence,
        count_semantics: "File accounting is numeric for every detected provider. Logical-run counts are grouped and present only for providers with an implemented classifier. Mixed totals are known supported-provider subtotals plus an explicit unknown-provider remainder; no unused-skill verdict is inferred.".to_string(),
        processing: aggregate_processing,
        time_range: HistoryTimeRange {
            start: range_start,
            end: range_end,
        },
    })
}

fn resolve_local_parent_classes(parsed: &mut [ParsedCandidate]) {
    let ids: BTreeSet<String> = parsed
        .iter()
        .flat_map(|source| source.transcripts.iter())
        .map(|entry| entry.session_id.clone())
        .collect();
    for entry in parsed
        .iter_mut()
        .flat_map(|source| source.transcripts.iter_mut())
    {
        let parent_resolves = entry
            .parent_session_id
            .as_ref()
            .is_some_and(|parent| parent != &entry.session_id && ids.contains(parent));
        if parent_resolves && entry.session_class != "workflow" {
            entry.session_class = "child".to_string();
        } else if !matches!(entry.session_class.as_str(), "child" | "workflow") {
            entry.session_class = "parent".to_string();
        }
    }
}

fn deduplicated_entries<'a>(
    entries: impl Iterator<Item = &'a IndexedTranscript>,
) -> BTreeMap<String, &'a IndexedTranscript> {
    let mut logical: BTreeMap<String, &'a IndexedTranscript> = BTreeMap::new();
    for entry in entries {
        let key = format!("{}\u{0}{}", entry.provider, entry.session_id);
        match logical.get(&key) {
            Some(existing)
                if (existing.source_id.as_str(), existing.path.as_str())
                    <= (entry.source_id.as_str(), entry.path.as_str()) => {}
            _ => {
                logical.insert(key, entry);
            }
        }
    }
    logical
}

fn logical_run_counts<'a>(
    entries: impl Iterator<Item = &'a IndexedTranscript>,
) -> HistoryLogicalRunCounts {
    let mut counts = HistoryLogicalRunCounts {
        parent_sessions: 0,
        child_runs: 0,
        workflow_runs: 0,
        orphan_runs: 0,
    };
    for entry in entries {
        match entry.session_class.as_str() {
            "parent" => counts.parent_sessions += 1,
            "child" => counts.child_runs += 1,
            "workflow" => {
                counts.child_runs += 1;
                counts.workflow_runs += 1;
            }
            "orphan" => counts.orphan_runs += 1,
            _ => {}
        }
    }
    counts
}

fn mark_runtime_failure(
    manifest: &mut FrozenCandidateManifest,
    candidate: &crate::observe::model::HistoryCandidate,
    kind: DiscoveryDiagnosticKind,
    detail: &str,
) {
    const MAX_RUNTIME_DIAGNOSTICS: usize = 128;
    const MAX_DETAIL_BYTES: usize = 240;

    manifest.complete = false;
    if manifest.diagnostics.len() >= MAX_RUNTIME_DIAGNOSTICS {
        return;
    }
    let mut bounded = detail.to_string();
    if bounded.len() > MAX_DETAIL_BYTES {
        let mut boundary = MAX_DETAIL_BYTES;
        while !bounded.is_char_boundary(boundary) {
            boundary -= 1;
        }
        bounded.truncate(boundary);
    }
    manifest.diagnostics.push(DiscoveryDiagnostic {
        source_id: candidate.source_id.clone(),
        path: candidate.path.clone(),
        kind,
        detail: bounded,
    });
}

fn source_is_detected(source: &HistorySourceCoverage) -> bool {
    source.manifest.counts.files_discovered > 0 || source.roots.iter().any(|root| root.exists)
}

/// Record coverage is arithmetic over providers with implemented parsers. Detected
/// unsupported providers remain visible without corrupting that arithmetic, while the
/// global coverage flag stays false until every detected provider can be parsed.
fn coverage_status(sources: &[HistorySourceCoverage]) -> (bool, bool) {
    let implemented_sources: Vec<_> = sources
        .iter()
        .filter(|source| source_is_detected(source) && source.support == SourceSupport::Implemented)
        .collect();
    let implemented_source_detected = !implemented_sources.is_empty();
    let implemented_file_coverage_complete = implemented_source_detected
        && implemented_sources.iter().all(|source| {
            source.manifest.complete
                && source.processing.files_accounted_for()
                    == source.manifest.counts.files_discovered
                && source.processing.files_unreadable == 0
                && source.processing.files_changed == 0
                && source.processing.files_unsupported == 0
        });
    let record_coverage_complete = implemented_file_coverage_complete
        && implemented_sources.iter().all(|source| {
            source.processing.records_failed == 0
                && source.processing.records_changed == 0
                && source
                    .processing
                    .records_parsed
                    .saturating_add(source.processing.records_unsupported)
                    .saturating_add(source.processing.records_failed)
                    == source.processing.records_seen
        });
    let detected_unsupported_source = sources.iter().any(|source| {
        source_is_detected(source) && source.support == SourceSupport::DetectedUnsupported
    });
    (
        record_coverage_complete && !detected_unsupported_source,
        record_coverage_complete,
    )
}

fn add_record_counts(processing: &mut ProcessingCounts, records: RecordCounts) {
    processing.records_seen = processing
        .records_seen
        .saturating_add(records.seen as usize);
    processing.records_parsed = processing
        .records_parsed
        .saturating_add(records.parsed as usize);
    processing.records_unsupported = processing
        .records_unsupported
        .saturating_add(records.unsupported as usize);
    processing.records_failed = processing
        .records_failed
        .saturating_add(records.failed as usize);
}

fn add_processing(total: &mut ProcessingCounts, source: &ProcessingCounts) {
    total.files_scanned = total.files_scanned.saturating_add(source.files_scanned);
    total.files_unreadable = total
        .files_unreadable
        .saturating_add(source.files_unreadable);
    total.files_changed = total.files_changed.saturating_add(source.files_changed);
    total.files_unsupported = total
        .files_unsupported
        .saturating_add(source.files_unsupported);
    total.records_seen = total.records_seen.saturating_add(source.records_seen);
    total.records_parsed = total.records_parsed.saturating_add(source.records_parsed);
    total.records_unsupported = total
        .records_unsupported
        .saturating_add(source.records_unsupported);
    total.records_changed = total.records_changed.saturating_add(source.records_changed);
    total.records_failed = total.records_failed.saturating_add(source.records_failed);
}

fn earliest(current: Option<i64>, candidate: Option<i64>) -> Option<i64> {
    match (current, candidate) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (None, value) | (value, None) => value,
    }
}

fn latest(current: Option<i64>, candidate: Option<i64>) -> Option<i64> {
    match (current, candidate) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (None, value) | (value, None) => value,
    }
}

#[tauri::command]
pub async fn observe_skill_stats(
    scanned_skill_names: Vec<String>,
) -> Result<ObserveResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let _ = scanned_skill_names;
        let environment = PathEnvironment::detect()
            .map_err(|error| format!("cannot resolve local history paths: {error}"))?;
        run_compatibility_scan(&environment)
    })
    .await
    .map_err(|error| format!("observe compatibility task failed: {error}"))?
}

fn run_compatibility_scan(environment: &PathEnvironment) -> Result<ObserveResult, String> {
    let claude_source = declared_sources(environment)
        .into_iter()
        .find(|source| source.descriptor.provider_id == ProviderId::Claude)
        .ok_or_else(|| "Claude history source is not declared".to_string())?;
    let claude_root = claude_source
        .roots
        .first()
        .map(|root| root.path.clone())
        .ok_or_else(|| "Claude history root is not declared".to_string())?;

    if environment.hermetic_root().is_some() {
        let mut snapshots = discover_all_bounded(
            vec![claude_source],
            &RealLocalHistoryFs,
            environment.hermetic_root(),
        );
        let Some(snapshot) = snapshots
            .pop()
            .filter(|snapshot| snapshot.manifest.complete)
        else {
            return Ok(ObserveResult {
                total_fires: 0,
                fired: Vec::new(),
                dead_weight: Vec::new(),
                sessions_scanned: 0,
                claude_only: true,
                claude_detected: false,
            });
        };
        let sessions_scanned = snapshot.manifest.candidates.len();
        let mut counts = BTreeMap::<String, u64>::new();
        for candidate in &snapshot.manifest.candidates {
            let parsed = match reader::parse_candidate_guarded(candidate, &claude_root, "1") {
                Ok(parsed) => parsed,
                Err(_) => {
                    return Ok(ObserveResult {
                        total_fires: 0,
                        fired: Vec::new(),
                        dead_weight: Vec::new(),
                        sessions_scanned: 0,
                        claude_only: true,
                        claude_detected: false,
                    });
                }
            };
            for transcript in parsed.transcripts {
                for (skill, amount) in transcript.confirmed_skill_uses {
                    let count = counts.entry(skill).or_default();
                    *count = count.saturating_add(amount);
                }
            }
        }
        let mut fired: Vec<_> = counts
            .into_iter()
            .map(|(name, count)| FiredSkill { name, count })
            .collect();
        fired.sort_by(|left, right| {
            right
                .count
                .cmp(&left.count)
                .then_with(|| left.name.cmp(&right.name))
        });
        return Ok(ObserveResult {
            total_fires: fired.iter().map(|skill| skill.count).sum(),
            fired,
            dead_weight: Vec::new(),
            sessions_scanned,
            claude_only: true,
            claude_detected: !snapshot.roots.is_empty()
                && snapshot.roots.iter().any(|root| root.exists),
        });
    }

    let counts = reader::skill_fire_counts_in(&claude_root);
    let mut fired: Vec<_> = counts
        .into_iter()
        .map(|(name, count)| FiredSkill {
            name,
            count: u64::from(count),
        })
        .collect();
    fired.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.name.cmp(&right.name))
    });
    Ok(ObserveResult {
        total_fires: fired.iter().map(|skill| skill.count).sum(),
        fired,
        dead_weight: Vec::new(),
        sessions_scanned: reader::sessions_scanned_in(&claude_root),
        claude_only: true,
        claude_detected: claude_root.exists(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::File;
    use std::io::Write;

    fn fixture(tag: &str) -> (PathBuf, PathEnvironment, HistoryIndexStore) {
        let root = std::env::temp_dir().join(format!(
            "index_observe_integration_{tag}_{}_{}",
            std::process::id(),
            crate::util::now_unix()
        ));
        let environment = PathEnvironment::fixture(
            crate::observe::model::HostPlatform::Linux,
            root.join("home"),
        )
        .with_local_app_data(root.join("local"))
        .with_roaming_app_data(root.join("roaming"));
        let store = HistoryIndexStore::new(root.join("index").join("observe.json"));
        (root, environment, store)
    }

    fn write_jsonl(path: &std::path::Path, lines: &[&str]) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut output = File::create(path).unwrap();
        for line in lines {
            writeln!(output, "{line}").unwrap();
        }
    }

    #[cfg(windows)]
    #[test]
    fn compatibility_stats_reject_ambient_claude_junction() {
        use std::process::Command;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "index-observe-compat-junction-{}-{nonce}",
            std::process::id()
        ));
        let proof = base.join("proof");
        let home = proof.join("home");
        let ambient_claude = base.join("ambient-claude");
        let junction = home.join(".claude");
        std::fs::create_dir_all(&home).unwrap();
        write_jsonl(
            &ambient_claude.join("projects/project/operator.jsonl"),
            &[
                r#"{"sessionId":"ambient","message":{"content":[{"type":"tool_use","name":"Skill","input":{"skill":"ambient-secret"}}]}}"#,
            ],
        );
        let output = Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&ambient_claude)
            .output()
            .expect("invoke mklink junction fixture");
        assert!(
            output.status.success(),
            "mklink /J failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let environment = PathEnvironment::hermetic_fixture(
            crate::observe::model::HostPlatform::Windows,
            &proof,
            &home,
        );
        let result = run_compatibility_scan(&environment).unwrap();
        assert_eq!(result.sessions_scanned, 0);
        assert_eq!(result.total_fires, 0);
        assert!(result.fired.is_empty());
        assert!(!result.claude_detected);

        std::fs::remove_dir(&junction).unwrap();
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn compatibility_stats_use_bounded_candidates_in_hermetic_mode() {
        let (root, _, _) = fixture("compatibility-bounded");
        let home = root.join("home");
        write_jsonl(
            &home.join(".claude/projects/project/session.jsonl"),
            &[
                r#"{"sessionId":"bounded","message":{"content":[{"type":"tool_use","name":"Skill","input":{"skill":"bounded-skill"}}]}}"#,
            ],
        );
        let environment = PathEnvironment::hermetic_fixture(
            crate::observe::model::HostPlatform::Windows,
            &root,
            &home,
        );

        let result = run_compatibility_scan(&environment).unwrap();
        assert_eq!(result.sessions_scanned, 1);
        assert_eq!(result.total_fires, 1);
        assert_eq!(result.fired[0].name, "bounded-skill");
        assert!(result.claude_detected);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn v2_indexes_claude_and_codex_without_false_unused_or_codex_skill_claims() {
        let (root, environment, store) = fixture("providers");
        write_jsonl(
            &root.join("home/.claude/projects/project/session.jsonl"),
            &[
                r#"{"sessionId":"claude-1","message":{"content":[{"type":"tool_use","name":"Skill","input":{"skill":"trusted-skill"}}]}}"#,
            ],
        );
        write_jsonl(
            &root.join("home/.codex/sessions/2026/01/01/rollout.jsonl"),
            &[
                r#"{"type":"session_meta","payload":{"id":"codex-1","base_instructions":{"text":"trusted-skill"}}}"#,
            ],
        );

        let result = run_history_scan(&environment, &store).unwrap();
        assert!(result.source_detected);
        assert_eq!(result.total_fires, 1, "{result:#?}");
        assert_eq!(result.fired[0].name, "trusted-skill");
        assert_eq!(result.processing.files_scanned, 2);
        assert_eq!(result.processing.records_parsed, 2);
        assert!(!result.explicit_signal_coverage);
        assert!(result.record_coverage_complete);
        let claude = result
            .sources
            .iter()
            .find(|source| source.provider_id == ProviderId::Claude)
            .unwrap();
        let codex = result
            .sources
            .iter()
            .find(|source| source.provider_id == ProviderId::Codex)
            .unwrap();
        let claude_runs = claude.manifest.counts.logical_runs.as_ref().unwrap();
        let codex_runs = codex.manifest.counts.logical_runs.as_ref().unwrap();
        assert_eq!(claude_runs.parent_sessions, 1);
        assert_eq!(claude_runs.logical_runs(), 1);
        assert_eq!(codex_runs.parent_sessions, 1);
        assert_eq!(codex_runs.logical_runs(), 1);

        let second = run_history_scan(&environment, &store).unwrap();
        assert_eq!(second.processing.files_scanned, 2);
        assert_eq!(second.total_fires, 1);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn claude_parent_and_subagent_remain_two_distinct_logical_runs() {
        let (root, environment, store) = fixture("claude-subagent");
        write_jsonl(
            &root.join("home/.claude/projects/project/session.jsonl"),
            &[r#"{"sessionId":"claude-parent","message":{"content":[]}}"#],
        );
        write_jsonl(
            &root.join("home/.claude/projects/project/session/subagents/agent-child.jsonl"),
            &[r#"{"sessionId":"claude-parent","message":{"content":[]}}"#],
        );

        let result = run_history_scan(&environment, &store).unwrap();
        let runs = result
            .sources
            .iter()
            .find(|source| source.provider_id == ProviderId::Claude)
            .and_then(|source| source.manifest.counts.logical_runs.as_ref())
            .unwrap();

        assert_eq!(result.processing.files_scanned, 2);
        assert_eq!(runs.parent_sessions, 1);
        assert_eq!(runs.child_runs, 1);
        assert_eq!(runs.logical_runs(), 2);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn unsupported_detected_provider_is_explicit_and_prevents_complete_coverage() {
        let (root, environment, store) = fixture("unsupported");
        write_jsonl(
            &root.join("home/.gemini/antigravity/conversations/conversation.pb"),
            &["protobuf-fixture"],
        );

        let result = run_history_scan(&environment, &store).unwrap();
        let gemini = result
            .sources
            .iter()
            .find(|source| {
                source.provider_id == ProviderId::Gemini
                    && source.support == SourceSupport::DetectedUnsupported
            })
            .unwrap();
        assert_eq!(gemini.support, SourceSupport::DetectedUnsupported);
        assert_eq!(gemini.manifest.counts.files_discovered, 1);
        assert_eq!(gemini.manifest.counts.files_readable, 1);
        assert_eq!(gemini.manifest.counts.logical_runs, None);
        assert_eq!(gemini.processing.files_unsupported, 1);
        assert_eq!(result.processing.files_unsupported, 1);
        assert!(!result.coverage_complete);
        let wire = serde_json::to_value(gemini).unwrap();
        assert_eq!(
            wire["manifest"]["counts"]["logicalRuns"],
            serde_json::Value::Null
        );
        assert_eq!(
            wire["roots"][0]["discovery"]["logicalRuns"],
            serde_json::Value::Null
        );
        assert!(wire["manifest"]["counts"].get("parentSessions").is_none());
        assert_eq!(wire["manifest"]["counts"]["filesDiscovered"], 1);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn implemented_provider_serializes_genuine_zero_run_counts() {
        let discovery = HistoryDiscoveryCoverage::from_discovery(
            &DiscoveryCounts::default(),
            Some(&HistoryLogicalRunCounts::from_discovery(
                &DiscoveryCounts::default(),
            )),
            SourceSupport::Implemented,
        );
        let runs = discovery.logical_runs.as_ref().unwrap();
        assert_eq!(runs.logical_runs(), 0);

        let wire = serde_json::to_value(discovery).unwrap();
        assert_eq!(wire["logicalRuns"]["parentSessions"], 0);
        assert_eq!(wire["logicalRuns"]["childRuns"], 0);
        assert_eq!(wire["logicalRuns"]["workflowRuns"], 0);
        assert_eq!(wire["logicalRuns"]["orphanRuns"], 0);
    }

    #[test]
    fn duplicate_gemini_files_count_as_two_files_and_one_logical_session() {
        let (root, environment, store) = fixture("gemini-dedup");
        for name in ["session-a.json", "session-b.json"] {
            write_jsonl(
                &root.join("home/.gemini/tmp/project/chats").join(name),
                &[r#"{"sessionId":"same-session","startTime":1000,"messages":[]}"#],
            );
        }

        let result = run_history_scan(&environment, &store).unwrap();
        let gemini = result
            .sources
            .iter()
            .find(|source| {
                source.provider_id == ProviderId::Gemini
                    && source.support == SourceSupport::Implemented
            })
            .unwrap();
        assert_eq!(gemini.manifest.counts.files_discovered, 2);
        assert_eq!(gemini.processing.files_scanned, 2);
        let runs = gemini.manifest.counts.logical_runs.as_ref().unwrap();
        assert_eq!(runs.parent_sessions, 1);
        assert_eq!(runs.logical_runs(), 1);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn copilot_unmatched_parent_identifier_remains_a_conservative_parent() {
        let (root, environment, store) = fixture("copilot-unmatched-parent");
        write_jsonl(
            &root.join("home/.copilot/session-state/child/events.jsonl"),
            &[r#"{"timestamp":1000,"data":{"sessionId":"child","parentAgentTaskId":"not-local"}}"#],
        );

        let result = run_history_scan(&environment, &store).unwrap();
        let copilot = result
            .sources
            .iter()
            .find(|source| source.provider_id == ProviderId::Copilot)
            .unwrap();
        let runs = copilot.manifest.counts.logical_runs.as_ref().unwrap();
        assert_eq!(runs.parent_sessions, 1);
        assert_eq!(runs.child_runs, 0);
        assert_eq!(runs.orphan_runs, 0);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn copilot_parent_identifier_resolves_only_inside_the_frozen_source() {
        let (root, environment, store) = fixture("copilot-resolved-parent");
        write_jsonl(
            &root.join("home/.copilot/session-state/parent/events.jsonl"),
            &[r#"{"timestamp":1000,"data":{"sessionId":"parent"}}"#],
        );
        write_jsonl(
            &root.join("home/.copilot/session-state/child/events.jsonl"),
            &[r#"{"timestamp":2000,"data":{"sessionId":"child","parentAgentTaskId":"parent"}}"#],
        );

        let result = run_history_scan(&environment, &store).unwrap();
        let copilot = result
            .sources
            .iter()
            .find(|source| source.provider_id == ProviderId::Copilot)
            .unwrap();
        let runs = copilot.manifest.counts.logical_runs.as_ref().unwrap();
        assert_eq!(runs.parent_sessions, 1);
        assert_eq!(runs.child_runs, 1);
        assert_eq!(runs.logical_runs(), 2);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn vscode_chat_is_reported_as_mixed_agent_host_not_copilot() {
        let (root, environment, store) = fixture("vscode-host");
        write_jsonl(
            &root.join(
                "home/.config/Code/User/workspaceStorage/workspace/chatSessions/session.jsonl",
            ),
            &[
                r#"{"kind":0,"v":{"sessionId":"host-session","creationDate":1000,"requests":[{"agent":"copilot"}]}}"#,
            ],
        );

        let result = run_history_scan(&environment, &store).unwrap();
        let vscode = result
            .sources
            .iter()
            .find(|source| source.provider_id == ProviderId::VsCode)
            .unwrap();
        assert_eq!(vscode.provider, "VS Code chat host");
        assert_eq!(
            vscode
                .manifest
                .counts
                .logical_runs
                .as_ref()
                .unwrap()
                .parent_sessions,
            1
        );
        let copilot = result
            .sources
            .iter()
            .find(|source| source.provider_id == ProviderId::Copilot)
            .unwrap();
        assert_eq!(copilot.manifest.counts.files_discovered, 0);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn sqlite_file_accounting_is_independent_from_logical_session_arithmetic() {
        let (root, environment, store) = fixture("sqlite-arithmetic");
        let path = root.join("home/.local/share/opencode/opencode.db");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        {
            let connection = rusqlite::Connection::open(&path).unwrap();
            connection
                .execute_batch(
                    "CREATE TABLE session (
                        id TEXT PRIMARY KEY,
                        parent_id TEXT,
                        time_created INTEGER,
                        time_updated INTEGER,
                        body TEXT
                    );
                    INSERT INTO session VALUES
                        ('parent', NULL, 1, 2, 'private'),
                        ('child', 'parent', 2, 3, 'private');",
                )
                .unwrap();
        }

        let result = run_history_scan(&environment, &store).unwrap();
        let opencode = result
            .sources
            .iter()
            .find(|source| source.provider_id == ProviderId::OpenCode)
            .unwrap();
        assert_eq!(opencode.manifest.counts.files_discovered, 1);
        assert_eq!(opencode.processing.files_scanned, 1);
        let runs = opencode.manifest.counts.logical_runs.as_ref().unwrap();
        assert_eq!(runs.parent_sessions, 1);
        assert_eq!(runs.child_runs, 1);
        assert_eq!(runs.logical_runs(), 2);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn changed_codex_file_is_accounted_for_but_never_complete() {
        let source = HistorySourceCoverage {
            provider: "Codex".to_string(),
            provider_id: ProviderId::Codex,
            support: SourceSupport::Implemented,
            evidence_capabilities: EvidenceCapabilities {
                confirmed_skill_events: false,
                correlated_paths: false,
                working_directories: true,
            },
            roots: Vec::new(),
            manifest: HistoryManifestCoverage {
                manifest_id: "changed-codex".to_string(),
                complete: true,
                counts: HistoryDiscoveryCoverage::from_discovery(
                    &DiscoveryCounts {
                        files_discovered: 1,
                        files_readable: 1,
                        ..DiscoveryCounts::default()
                    },
                    Some(&HistoryLogicalRunCounts::from_discovery(
                        &DiscoveryCounts::default(),
                    )),
                    SourceSupport::Implemented,
                ),
                diagnostics: Vec::new(),
            },
            processing: ProcessingCounts {
                files_changed: 1,
                records_changed: 1,
                ..ProcessingCounts::default()
            },
        };

        assert_eq!(
            source.processing.files_accounted_for(),
            source.manifest.counts.files_discovered
        );
        assert_eq!(coverage_status(&[source]), (false, false));
    }

    #[test]
    #[ignore = "reads and hashes every real local history candidate; run for release evidence"]
    fn live_device_history_scan_is_fully_accounted_for() {
        let environment = PathEnvironment::detect().expect("local history environment");
        let cache_root = std::env::temp_dir().join(format!(
            "index_observe_live_{}_{}",
            std::process::id(),
            crate::util::now_unix()
        ));
        let store = HistoryIndexStore::new(cache_root.join("observe.json"));
        let started = std::time::Instant::now();
        let result = run_history_scan(&environment, &store).expect("live history scan");
        let elapsed_ms = started.elapsed().as_millis();

        for source in &result.sources {
            let existing_roots = source.roots.iter().filter(|root| root.exists).count();
            let logical = source
                .manifest
                .counts
                .logical_runs
                .as_ref()
                .map(|runs| {
                    format!(
                        "parents={} children={} workflows={} orphans={}",
                        runs.parent_sessions, runs.child_runs, runs.workflow_runs, runs.orphan_runs
                    )
                })
                .unwrap_or_else(|| "logical=unknown".to_string());
            eprintln!(
                "{}: roots={}/{} discovered={} scanned={} unreadable={} changed={} unsupported={} records={} {}",
                source.provider,
                existing_roots,
                source.roots.len(),
                source.manifest.counts.files_discovered,
                source.processing.files_scanned,
                source.processing.files_unreadable,
                source.processing.files_changed,
                source.processing.files_unsupported,
                source.processing.records_parsed,
                logical,
            );
            assert_eq!(
                source.processing.files_accounted_for(),
                source.manifest.counts.files_discovered,
                "{} manifest accounting",
                source.provider
            );
        }
        eprintln!(
            "totals: scanned={} unreadable={} changed={} unsupported={} records={} fires={} complete={} explicit={} elapsed_ms={}",
            result.processing.files_scanned,
            result.processing.files_unreadable,
            result.processing.files_changed,
            result.processing.files_unsupported,
            result.processing.records_parsed,
            result.total_fires,
            result.coverage_complete,
            result.explicit_signal_coverage,
            elapsed_ms,
        );
        let _ = std::fs::remove_dir_all(cache_root);
    }
}
