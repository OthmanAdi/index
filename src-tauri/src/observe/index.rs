// @agent-context: Disposable OBSERVE history index data model. Source transcripts remain
// the read-only source of truth. This file stores only file identity, parser provenance,
// bounded parse counters, and confirmed/correlated skill-use aggregates. It deliberately
// has no field capable of retaining prompts, responses, tool payloads, or message bodies.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Bump when the on-disk JSON shape changes incompatibly. An incompatible cache is
/// discarded and rebuilt from local source logs.
pub const HISTORY_INDEX_SCHEMA_VERSION: u32 = 2;

/// Cheap metadata used to decide whether a transcript needs parsing again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceStamp {
    pub byte_len: u64,
    pub modified_unix_nanos: u128,
}

/// Parse accounting for one transcript. These counters contain no transcript content.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecordCounts {
    pub seen: u64,
    pub parsed: u64,
    pub unsupported: u64,
    pub failed: u64,
}

impl RecordCounts {
    pub fn is_consistent(self) -> bool {
        self.parsed
            .saturating_add(self.unsupported)
            .saturating_add(self.failed)
            <= self.seen
    }
}

/// A successful parser result for one frozen-manifest candidate.
///
/// Strings at this storage boundary keep the index independent from the provider registry
/// enums. Callers should pass stable enum wire values, not display labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IndexedTranscript {
    pub provider: String,
    pub source_id: String,
    /// Absolute local source path. The source is never modified by this module.
    pub path: String,
    pub session_id: String,
    /// Provider-native parent identifier. It is metadata only and establishes a child
    /// relationship only when the same frozen scan contains the referenced session.
    #[serde(default)]
    pub parent_session_id: Option<String>,
    /// Stable wire value such as `parent`, `subagent`, `workflow`, or `orphan`.
    pub session_class: String,
    pub parser_version: String,
    pub stamp: SourceStamp,
    /// SHA-256 of the bytes successfully parsed. This prevents a same-size rewrite from
    /// being mistaken for the old parser result after the next parse.
    pub content_sha256: String,
    pub records: RecordCounts,
    /// Confirmed provider-native skill invocations, keyed by canonical skill identity.
    pub confirmed_skill_uses: BTreeMap<String, u64>,
    /// Explicit provider-native skill events whose format intentionally omits a name.
    /// This is never converted into a fabricated skill identity.
    #[serde(default)]
    pub unnamed_confirmed_skill_uses: u64,
    /// Exact path/command correlations that are weaker than provider-native attribution.
    pub correlated_skill_uses: BTreeMap<String, u64>,
    pub first_event_unix_ms: Option<i64>,
    pub last_event_unix_ms: Option<i64>,
}

impl IndexedTranscript {
    pub fn key(&self) -> String {
        entry_key(
            &self.provider,
            &self.source_id,
            Path::new(&self.path),
            &self.session_id,
        )
    }

    pub fn source_key(&self) -> String {
        source_key(&self.provider, &self.source_id, Path::new(&self.path))
    }

    pub fn validate(&self) -> Result<(), String> {
        require_component("provider", &self.provider)?;
        require_component("source id", &self.source_id)?;
        require_component("path", &self.path)?;
        require_component("session id", &self.session_id)?;
        if let Some(parent) = &self.parent_session_id {
            require_component("parent session id", parent)?;
            if parent == &self.session_id {
                return Err("history session cannot be its own parent".into());
            }
        }
        require_component("session class", &self.session_class)?;
        require_component("parser version", &self.parser_version)?;

        let path = Path::new(&self.path);
        if !path.is_absolute() {
            return Err(format!(
                "history index path must be absolute: {}",
                self.path
            ));
        }
        if !is_sha256(&self.content_sha256) {
            return Err(
                "history index content fingerprint must be 64 hexadecimal characters".into(),
            );
        }
        if !self.records.is_consistent() {
            return Err("history record counters exceed records seen".into());
        }
        if let (Some(first), Some(last)) = (self.first_event_unix_ms, self.last_event_unix_ms) {
            if first > last {
                return Err("history event time range is reversed".into());
            }
        }
        validate_counts("confirmed", &self.confirmed_skill_uses)?;
        validate_counts("correlated", &self.correlated_skill_uses)?;
        Ok(())
    }
}

/// Versioned on-disk payload. BTreeMap makes serialization deterministic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalHistoryIndex {
    pub schema_version: u32,
    pub updated_unix_ms: i64,
    pub entries: BTreeMap<String, IndexedTranscript>,
}

impl Default for LocalHistoryIndex {
    fn default() -> Self {
        Self {
            schema_version: HISTORY_INDEX_SCHEMA_VERSION,
            updated_unix_ms: 0,
            entries: BTreeMap::new(),
        }
    }
}

impl LocalHistoryIndex {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != HISTORY_INDEX_SCHEMA_VERSION {
            return Err(format!(
                "unsupported history index schema {}; expected {}",
                self.schema_version, HISTORY_INDEX_SCHEMA_VERSION
            ));
        }
        for (key, entry) in &self.entries {
            entry.validate()?;
            if key != &entry.key() {
                return Err(format!("history index key does not match entry: {key}"));
            }
        }
        Ok(())
    }

    /// Reuse requires both stable metadata and a freshly computed content fingerprint.
    /// Length and mtime are only a fast change detector: callers must hash a
    /// metadata-stable source because those values can be preserved across a rewrite.
    #[allow(dead_code)] // Kept for compatible callers that perform a pre-parse fingerprint check.
    pub fn expected_content_sha256_if_metadata_stable(
        &self,
        provider: &str,
        source_id: &str,
        path: &Path,
        parser_version: &str,
        stamp: SourceStamp,
    ) -> Option<&str> {
        let key = source_key(provider, source_id, path);
        self.entries.values().find_map(|entry| {
            (entry.source_key() == key
                && entry.parser_version == parser_version
                && entry.stamp == stamp)
                .then_some(entry.content_sha256.as_str())
        })
    }

    #[allow(dead_code)] // Parsing is currently required to obtain a guarded current fingerprint.
    pub fn needs_parse(
        &self,
        provider: &str,
        source_id: &str,
        path: &Path,
        parser_version: &str,
        stamp: SourceStamp,
        current_content_sha256: &str,
    ) -> bool {
        self.expected_content_sha256_if_metadata_stable(
            provider,
            source_id,
            path,
            parser_version,
            stamp,
        )
        .is_none_or(|expected| {
            !is_sha256(current_content_sha256)
                || !expected.eq_ignore_ascii_case(current_content_sha256)
        })
    }
}

/// Stable identity for one candidate. Only Windows folds path case because Windows paths
/// are case-insensitive in INDEX's supported desktop configuration.
pub fn source_key(provider: &str, source_id: &str, path: &Path) -> String {
    let mut normalized = path.to_string_lossy().replace('\\', "/");
    while normalized.len() > 1 && normalized.ends_with('/') {
        normalized.pop();
    }
    #[cfg(target_os = "windows")]
    {
        normalized = normalized.to_lowercase();
    }
    format!("{provider}\u{0}{source_id}\u{0}{normalized}")
}

/// Stable identity for one logical transcript emitted by a physical candidate.
pub fn entry_key(provider: &str, source_id: &str, path: &Path, session_id: &str) -> String {
    format!(
        "{}\u{0}{}",
        source_key(provider, source_id, path),
        session_id
    )
}

/// Ephemeral result for one guarded physical source. Source-level accounting is kept
/// separate from the zero-to-many logical transcripts it emitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedCandidate {
    pub provider: String,
    pub source_id: String,
    pub path: PathBuf,
    pub parser_version: String,
    pub stamp: SourceStamp,
    pub content_sha256: String,
    pub records: RecordCounts,
    pub transcripts: Vec<IndexedTranscript>,
}

impl ParsedCandidate {
    pub fn source_key(&self) -> String {
        source_key(&self.provider, &self.source_id, &self.path)
    }

    pub fn validate(&self) -> Result<(), String> {
        require_component("provider", &self.provider)?;
        require_component("source id", &self.source_id)?;
        require_component("parser version", &self.parser_version)?;
        if !self.path.is_absolute() {
            return Err("parsed history source path must be absolute".into());
        }
        if !is_sha256(&self.content_sha256) || !self.records.is_consistent() {
            return Err("parsed history source metadata is invalid".into());
        }
        let mut logical_ids = std::collections::BTreeSet::new();
        for entry in &self.transcripts {
            entry.validate()?;
            if entry.provider != self.provider
                || entry.source_id != self.source_id
                || Path::new(&entry.path) != self.path
                || entry.parser_version != self.parser_version
                || entry.stamp != self.stamp
                || entry.content_sha256 != self.content_sha256
            {
                return Err("logical transcript falls outside its physical source".into());
            }
            if !logical_ids.insert(entry.session_id.clone()) {
                return Err("physical source emitted a duplicate logical session".into());
            }
        }
        Ok(())
    }
}

fn require_component(label: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() || value.contains('\0') {
        Err(format!("history index {label} is empty or invalid"))
    } else {
        Ok(())
    }
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_counts(label: &str, counts: &BTreeMap<String, u64>) -> Result<(), String> {
    for (name, count) in counts {
        if name.trim().is_empty() || name.contains('\0') || *count == 0 {
            return Err(format!("invalid {label} skill-use aggregate"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn absolute_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(name)
    }

    fn entry(path: &Path, parser_version: &str, byte_len: u64) -> IndexedTranscript {
        IndexedTranscript {
            provider: "claude".into(),
            source_id: "claude-projects".into(),
            path: path.to_string_lossy().into_owned(),
            session_id: "session-1".into(),
            parent_session_id: None,
            session_class: "parent".into(),
            parser_version: parser_version.into(),
            stamp: SourceStamp {
                byte_len,
                modified_unix_nanos: 7,
            },
            content_sha256: "a".repeat(64),
            records: RecordCounts {
                seen: 4,
                parsed: 3,
                unsupported: 1,
                failed: 0,
            },
            confirmed_skill_uses: BTreeMap::from([("skill-a".into(), 2)]),
            unnamed_confirmed_skill_uses: 0,
            correlated_skill_uses: BTreeMap::new(),
            first_event_unix_ms: Some(10),
            last_event_unix_ms: Some(20),
        }
    }

    #[test]
    fn parser_or_source_change_requires_reparse() {
        let path = absolute_path("history-index-needs-parse.jsonl");
        let item = entry(&path, "claude-jsonl-v1", 20);
        let mut index = LocalHistoryIndex::default();
        index.entries.insert(item.key(), item.clone());

        assert!(!index.needs_parse(
            "claude",
            "claude-projects",
            &path,
            "claude-jsonl-v1",
            item.stamp,
            &item.content_sha256
        ));
        assert!(index.needs_parse(
            "claude",
            "claude-projects",
            &path,
            "claude-jsonl-v2",
            item.stamp,
            &item.content_sha256
        ));
        assert!(index.needs_parse(
            "claude",
            "claude-projects",
            &path,
            "claude-jsonl-v1",
            SourceStamp {
                byte_len: 21,
                ..item.stamp
            },
            &item.content_sha256
        ));
    }

    #[test]
    fn same_size_same_mtime_rewrite_cannot_reuse_stale_evidence() {
        let path = absolute_path("history-index-same-stamp-rewrite.jsonl");
        let item = entry(&path, "claude-jsonl-v1", 20);
        let mut index = LocalHistoryIndex::default();
        index.entries.insert(item.key(), item.clone());

        assert!(
            index.needs_parse(
                "claude",
                "claude-projects",
                &path,
                "claude-jsonl-v1",
                item.stamp,
                &"b".repeat(64),
            ),
            "a current content hash mismatch must force a reparse even when size and mtime match"
        );
        assert!(
            index.needs_parse(
                "claude",
                "claude-projects",
                &path,
                "claude-jsonl-v1",
                item.stamp,
                "",
            ),
            "missing fingerprint proof must fail closed"
        );
    }

    #[test]
    fn validation_rejects_content_or_counter_inconsistency() {
        let path = absolute_path("history-index-invalid.jsonl");
        let mut item = entry(&path, "v1", 10);
        item.content_sha256 = "not-a-hash".into();
        assert!(item.validate().is_err());

        item.content_sha256 = "b".repeat(64);
        item.records.parsed = 5;
        assert!(item.validate().is_err());
    }
}
