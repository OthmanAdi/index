// @agent-context: Streaming, local-only OBSERVE JSONL readers. Every candidate in a
// frozen manifest is visited without a file-count ceiling. Source logs are opened
// read-only; only bounded counters, fingerprints, and explicit provider-native skill
// events are returned to the disposable local index.

use std::collections::{BTreeMap, HashMap};
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use sha2::{Digest, Sha256};

use super::index::{IndexedTranscript, ParsedCandidate, RecordCounts, SourceStamp};
use super::model::{HistoryCandidate, HistoryFormat, ProviderId, SessionClass};

/// A single JSONL record may be large, but it must never grow this process without
/// bound. Oversized records are drained and fingerprinted in fixed-size chunks.
const MAX_RECORD_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranscriptReadError {
    Changed,
    Rejected(String),
    Io(String),
}

impl std::fmt::Display for TranscriptReadError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Changed => formatter.write_str("history source changed while being read"),
            Self::Rejected(message) => write!(formatter, "history source rejected: {message}"),
            Self::Io(message) => formatter.write_str(message),
        }
    }
}

fn source_stamp_from_metadata(metadata: &Metadata) -> Result<SourceStamp, String> {
    let modified = metadata
        .modified()
        .map_err(|error| format!("read history modification time: {error}"))?
        .duration_since(UNIX_EPOCH)
        .map_err(|error| format!("history modification time predates Unix epoch: {error}"))?;
    Ok(SourceStamp {
        byte_len: metadata.len(),
        modified_unix_nanos: modified.as_nanos(),
    })
}

/// Parse and fingerprint one frozen candidate from a single guarded file handle. The
/// declared root, the pathname, and the open handle are checked before and after streaming
/// so a post-discovery symlink, junction, rename, or replacement cannot escape the source
/// boundary or enter mixed-version evidence into the derived index.
pub fn parse_candidate_guarded(
    candidate: &HistoryCandidate,
    declared_root: &Path,
    parser_version: &str,
) -> Result<ParsedCandidate, TranscriptReadError> {
    if !matches!(
        candidate.provider_id,
        ProviderId::Claude | ProviderId::Codex
    ) {
        return parse_metadata_candidate_guarded(candidate, declared_root, parser_version);
    }
    parse_candidate_guarded_with_hook(candidate, declared_root, parser_version, || {})
}

fn parse_candidate_guarded_with_hook<F>(
    candidate: &HistoryCandidate,
    declared_root: &Path,
    parser_version: &str,
    after_open: F,
) -> Result<ParsedCandidate, TranscriptReadError>
where
    F: FnOnce(),
{
    let canonical_root = canonical_plain_root(declared_root)?;
    let (canonical_path, path_metadata_before) =
        canonical_contained_file(&candidate.path, declared_root, &canonical_root)?;

    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = options.open(&canonical_path).map_err(|error| {
        TranscriptReadError::Io(format!(
            "open history source {}: {error}",
            canonical_path.display()
        ))
    })?;
    let handle_metadata_before = file.metadata().map_err(|error| {
        TranscriptReadError::Io(format!(
            "stat open history source {}: {error}",
            canonical_path.display()
        ))
    })?;
    if metadata_is_reparse(&handle_metadata_before)
        || !handle_metadata_before.is_file()
        || !same_file_identity(&path_metadata_before, &handle_metadata_before)
    {
        return Err(TranscriptReadError::Rejected(
            "opened handle does not match the discovered regular file".to_string(),
        ));
    }
    let source_stamp =
        source_stamp_from_metadata(&handle_metadata_before).map_err(TranscriptReadError::Io)?;

    after_open();
    verify_path_still_names_handle(
        &candidate.path,
        declared_root,
        &canonical_root,
        &canonical_path,
        &handle_metadata_before,
    )?;

    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut records = RecordCounts::default();
    let mut confirmed_skill_uses = BTreeMap::new();
    let physical_session_id = candidate
        .path
        .file_stem()
        .and_then(|value| value.to_str())
        .unwrap_or("unknown-session")
        .to_string();
    let claude_run_id =
        if candidate.provider_id == ProviderId::Claude && candidate.class != SessionClass::Parent {
            let relative = candidate
                .path
                .strip_prefix(declared_root)
                .unwrap_or(&candidate.path);
            let normalized = relative.to_string_lossy().replace('\\', "/");
            Some(format!(
                "claude-run-{:x}",
                Sha256::digest(normalized.as_bytes())
            ))
        } else {
            None
        };
    let mut session_id = physical_session_id.clone();
    let mut parent_session_id = None;
    let mut session_id_confirmed = false;

    while let Some(record) = read_bounded_record(&mut reader, &mut hasher).map_err(|error| {
        TranscriptReadError::Io(format!(
            "read history source {}: {error}",
            candidate.path.display()
        ))
    })? {
        if record.bytes.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        records.seen = records.seen.saturating_add(1);
        if record.oversized {
            records.failed = records.failed.saturating_add(1);
            continue;
        }
        let value: serde_json::Value = match serde_json::from_slice(&record.bytes) {
            Ok(value) => value,
            Err(_) => {
                records.failed = records.failed.saturating_add(1);
                continue;
            }
        };
        records.parsed = records.parsed.saturating_add(1);

        if !session_id_confirmed {
            if let Some(id) = session_id_from_value(candidate.provider_id, &value) {
                if candidate.provider_id == ProviderId::Claude
                    && candidate.class != SessionClass::Parent
                {
                    if candidate.class.is_child() {
                        parent_session_id = Some(id.clone());
                    }
                    session_id = claude_run_id
                        .clone()
                        .unwrap_or_else(|| format!("{id}:{physical_session_id}"));
                } else {
                    session_id = id;
                }
                session_id_confirmed = true;
            }
        }
        if candidate.provider_id == ProviderId::Claude {
            for skill in claude_skill_events(&value) {
                let count = confirmed_skill_uses.entry(skill).or_insert(0_u64);
                *count = count.saturating_add(1);
            }
        }
    }

    let handle_metadata_after = reader.get_ref().metadata().map_err(|error| {
        TranscriptReadError::Io(format!(
            "re-stat open history source {}: {error}",
            canonical_path.display()
        ))
    })?;
    if !same_file_identity(&handle_metadata_before, &handle_metadata_after)
        || source_stamp_from_metadata(&handle_metadata_after).map_err(TranscriptReadError::Io)?
            != source_stamp
    {
        return Err(TranscriptReadError::Changed);
    }
    verify_path_still_names_handle(
        &candidate.path,
        declared_root,
        &canonical_root,
        &canonical_path,
        &handle_metadata_before,
    )?;

    let content_sha256 = format!("{:x}", hasher.finalize());
    let transcript = IndexedTranscript {
        provider: candidate.provider_id.as_str().to_string(),
        source_id: candidate.source_id.clone(),
        path: candidate.path.to_string_lossy().into_owned(),
        session_id,
        parent_session_id,
        session_class: candidate.class.as_str().to_string(),
        parser_version: parser_version.to_string(),
        stamp: source_stamp,
        content_sha256: content_sha256.clone(),
        records,
        confirmed_skill_uses,
        unnamed_confirmed_skill_uses: 0,
        correlated_skill_uses: BTreeMap::new(),
        // Timestamp parsing is deliberately not guessed. The index contract keeps these
        // optional until each provider adapter has a fixture-backed timestamp parser.
        first_event_unix_ms: None,
        last_event_unix_ms: None,
    };
    Ok(ParsedCandidate {
        provider: candidate.provider_id.as_str().to_string(),
        source_id: candidate.source_id.clone(),
        path: candidate.path.clone(),
        parser_version: parser_version.to_string(),
        stamp: source_stamp,
        content_sha256,
        records,
        transcripts: vec![transcript],
    })
}

const MAX_DOCUMENT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_BUNDLE_FILES: usize = 3;
const SQLITE_SESSION_QUERY: &str =
    "SELECT id, parent_id, time_created, time_updated FROM session ORDER BY id";

#[derive(Debug)]
struct GuardedContent {
    bytes: Vec<u8>,
    stamp: SourceStamp,
    content_sha256: String,
}

fn parse_metadata_candidate_guarded(
    candidate: &HistoryCandidate,
    declared_root: &Path,
    parser_version: &str,
) -> Result<ParsedCandidate, TranscriptReadError> {
    match (candidate.provider_id, candidate.format) {
        (ProviderId::OpenCode | ProviderId::Kilo, HistoryFormat::Sqlite) => {
            parse_sqlite_candidate_guarded(candidate, declared_root, parser_version)
        }
        (ProviderId::Cline | ProviderId::Roo | ProviderId::Kilo, _) => {
            parse_legacy_bundle_guarded(candidate, declared_root, parser_version)
        }
        _ => {
            let content = read_guarded_document(candidate, declared_root, MAX_DOCUMENT_BYTES)?;
            let (records, sessions) = match candidate.provider_id {
                ProviderId::Gemini => parse_gemini_document(candidate, &content.bytes),
                ProviderId::Copilot => parse_copilot_events(candidate, &content.bytes),
                ProviderId::VsCode => parse_vscode_chat(candidate, &content.bytes),
                ProviderId::Continue => parse_continue_session(candidate, &content.bytes),
                _ => Err("no metadata-only parser is registered for this source".to_string()),
            }
            .map_err(TranscriptReadError::Rejected)?;
            Ok(parsed_candidate_from_sessions(
                candidate,
                parser_version,
                content.stamp,
                content.content_sha256,
                records,
                sessions,
            ))
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionMetadata {
    id: String,
    parent_id: Option<String>,
    class: SessionClass,
    first_ms: Option<i64>,
    last_ms: Option<i64>,
}

fn parsed_candidate_from_sessions(
    candidate: &HistoryCandidate,
    parser_version: &str,
    stamp: SourceStamp,
    content_sha256: String,
    records: RecordCounts,
    mut sessions: Vec<SessionMetadata>,
) -> ParsedCandidate {
    sessions.sort_by(|left, right| left.id.cmp(&right.id));
    sessions.dedup_by(|right, left| right == left);
    let transcripts = sessions
        .into_iter()
        .map(|session| IndexedTranscript {
            provider: candidate.provider_id.as_str().to_string(),
            source_id: candidate.source_id.clone(),
            path: candidate.path.to_string_lossy().into_owned(),
            session_id: session.id,
            parent_session_id: session.parent_id,
            session_class: session.class.as_str().to_string(),
            parser_version: parser_version.to_string(),
            stamp,
            content_sha256: content_sha256.clone(),
            // Physical-source counters are carried by ParsedCandidate and are not
            // repeated across every logical row emitted by a container.
            records: RecordCounts::default(),
            confirmed_skill_uses: BTreeMap::new(),
            unnamed_confirmed_skill_uses: 0,
            correlated_skill_uses: BTreeMap::new(),
            first_event_unix_ms: session.first_ms,
            last_event_unix_ms: session.last_ms,
        })
        .collect();
    ParsedCandidate {
        provider: candidate.provider_id.as_str().to_string(),
        source_id: candidate.source_id.clone(),
        path: candidate.path.clone(),
        parser_version: parser_version.to_string(),
        stamp,
        content_sha256,
        records,
        transcripts,
    }
}

fn read_guarded_document(
    candidate: &HistoryCandidate,
    declared_root: &Path,
    max_bytes: u64,
) -> Result<GuardedContent, TranscriptReadError> {
    let canonical_root = canonical_plain_root(declared_root)?;
    let (canonical_path, path_metadata_before) =
        canonical_contained_file(&candidate.path, declared_root, &canonical_root)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut file = options
        .open(&canonical_path)
        .map_err(|error| TranscriptReadError::Io(format!("open history source: {error}")))?;
    let before = file
        .metadata()
        .map_err(|error| TranscriptReadError::Io(format!("stat history source: {error}")))?;
    if metadata_is_reparse(&before)
        || !before.is_file()
        || !same_file_identity(&path_metadata_before, &before)
    {
        return Err(TranscriptReadError::Rejected(
            "opened handle does not match the discovered regular file".to_string(),
        ));
    }
    let stamp = source_stamp_from_metadata(&before).map_err(TranscriptReadError::Io)?;
    if stamp.byte_len > max_bytes {
        return Err(TranscriptReadError::Rejected(format!(
            "history document exceeds the bounded {} byte parser limit",
            max_bytes
        )));
    }
    verify_path_still_names_handle(
        &candidate.path,
        declared_root,
        &canonical_root,
        &canonical_path,
        &before,
    )?;
    let mut bytes = Vec::with_capacity(stamp.byte_len as usize);
    file.read_to_end(&mut bytes)
        .map_err(|error| TranscriptReadError::Io(format!("read history source: {error}")))?;
    let after = file
        .metadata()
        .map_err(|error| TranscriptReadError::Io(format!("re-stat history source: {error}")))?;
    if !same_file_identity(&before, &after)
        || source_stamp_from_metadata(&after).map_err(TranscriptReadError::Io)? != stamp
    {
        return Err(TranscriptReadError::Changed);
    }
    verify_path_still_names_handle(
        &candidate.path,
        declared_root,
        &canonical_root,
        &canonical_path,
        &before,
    )?;
    Ok(GuardedContent {
        content_sha256: format!("{:x}", Sha256::digest(&bytes)),
        bytes,
        stamp,
    })
}

fn read_guarded_hash(
    candidate: &HistoryCandidate,
    declared_root: &Path,
) -> Result<(SourceStamp, String), TranscriptReadError> {
    let canonical_root = canonical_plain_root(declared_root)?;
    let (canonical_path, path_metadata_before) =
        canonical_contained_file(&candidate.path, declared_root, &canonical_root)?;
    let mut file = File::open(&canonical_path)
        .map_err(|error| TranscriptReadError::Io(format!("open bundle member: {error}")))?;
    let before = file
        .metadata()
        .map_err(|error| TranscriptReadError::Io(format!("stat bundle member: {error}")))?;
    if !same_file_identity(&path_metadata_before, &before) || metadata_is_reparse(&before) {
        return Err(TranscriptReadError::Rejected(
            "bundle member changed before its guarded read".to_string(),
        ));
    }
    let stamp = source_stamp_from_metadata(&before).map_err(TranscriptReadError::Io)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|error| TranscriptReadError::Io(format!("read bundle member: {error}")))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    let after = file
        .metadata()
        .map_err(|error| TranscriptReadError::Io(format!("re-stat bundle member: {error}")))?;
    if !same_file_identity(&before, &after)
        || source_stamp_from_metadata(&after).map_err(TranscriptReadError::Io)? != stamp
    {
        return Err(TranscriptReadError::Changed);
    }
    verify_path_still_names_handle(
        &candidate.path,
        declared_root,
        &canonical_root,
        &canonical_path,
        &before,
    )?;
    Ok((stamp, format!("{:x}", hasher.finalize())))
}

fn parse_gemini_document(
    candidate: &HistoryCandidate,
    bytes: &[u8],
) -> Result<(RecordCounts, Vec<SessionMetadata>), String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| "malformed Gemini session JSON")?;
    let id = string_at(&value, &["sessionId"])
        .or_else(|| string_at(&value, &["session_id"]))
        .or_else(|| candidate.path.file_stem()?.to_str().map(str::to_string))
        .ok_or_else(|| "Gemini session has no stable identity".to_string())?;
    let start = timestamp_at(&value, &["startTime"]);
    let end = timestamp_at(&value, &["lastUpdated"]).or(start);
    Ok((
        RecordCounts {
            seen: 1,
            parsed: 1,
            ..RecordCounts::default()
        },
        vec![SessionMetadata {
            id,
            parent_id: None,
            class: SessionClass::Parent,
            first_ms: start,
            last_ms: end,
        }],
    ))
}

fn parse_copilot_events(
    candidate: &HistoryCandidate,
    bytes: &[u8],
) -> Result<(RecordCounts, Vec<SessionMetadata>), String> {
    let mut records = RecordCounts::default();
    let mut session_id = candidate
        .path
        .parent()
        .and_then(Path::file_name)
        .and_then(|value| value.to_str())
        .map(str::to_string)
        .ok_or_else(|| "Copilot session directory has no stable identity".to_string())?;
    let mut parent_id = None;
    let mut first = None;
    let mut last = None;
    let lines: Vec<&[u8]> = bytes.split_inclusive(|byte| *byte == b'\n').collect();
    for (index, line) in lines.iter().enumerate() {
        let payload = line.strip_suffix(b"\n").unwrap_or(line);
        let payload = payload.strip_suffix(b"\r").unwrap_or(payload);
        if payload.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let parsed: serde_json::Value = match serde_json::from_slice(payload) {
            Ok(value) => value,
            Err(_) if index + 1 == lines.len() && !bytes.ends_with(b"\n") => continue,
            Err(_) => {
                records.seen = records.seen.saturating_add(1);
                records.failed = records.failed.saturating_add(1);
                continue;
            }
        };
        records.seen = records.seen.saturating_add(1);
        records.parsed = records.parsed.saturating_add(1);
        if let Some(value) = string_at(&parsed, &["data", "sessionId"]) {
            session_id = value;
        }
        parent_id = parent_id
            .or_else(|| string_at(&parsed, &["data", "parentAgentTaskId"]))
            .or_else(|| string_at(&parsed, &["parentAgentTaskId"]));
        let timestamp = timestamp_at(&parsed, &["timestamp"])
            .or_else(|| timestamp_at(&parsed, &["data", "startTime"]));
        first = earliest_ms(first, timestamp);
        last = latest_ms(last, timestamp);
    }
    Ok((
        records,
        vec![SessionMetadata {
            id: session_id,
            parent_id,
            class: SessionClass::Parent,
            first_ms: first,
            last_ms: last,
        }],
    ))
}

fn parse_vscode_chat(
    candidate: &HistoryCandidate,
    bytes: &[u8],
) -> Result<(RecordCounts, Vec<SessionMetadata>), String> {
    let value = if candidate
        .path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("jsonl"))
    {
        bytes
            .split(|byte| *byte == b'\n')
            .filter(|line| !line.iter().all(u8::is_ascii_whitespace))
            .filter_map(|line| serde_json::from_slice::<serde_json::Value>(line).ok())
            .find(|value| string_at(value, &["v", "sessionId"]).is_some())
            .ok_or_else(|| "VS Code chat JSONL has no session metadata".to_string())?
    } else {
        serde_json::from_slice(bytes).map_err(|_| "malformed VS Code chat JSON")?
    };
    let id = string_at(&value, &["sessionId"])
        .or_else(|| string_at(&value, &["v", "sessionId"]))
        .or_else(|| candidate.path.file_stem()?.to_str().map(str::to_string))
        .ok_or_else(|| "VS Code chat has no stable identity".to_string())?;
    let created = timestamp_at(&value, &["creationDate"])
        .or_else(|| timestamp_at(&value, &["v", "creationDate"]));
    let updated = timestamp_at(&value, &["lastMessageDate"])
        .or_else(|| timestamp_at(&value, &["v", "lastMessageDate"]))
        .or(created);
    Ok((
        RecordCounts {
            seen: 1,
            parsed: 1,
            ..RecordCounts::default()
        },
        vec![SessionMetadata {
            id,
            parent_id: None,
            class: SessionClass::Parent,
            first_ms: created,
            last_ms: updated,
        }],
    ))
}

fn parse_continue_session(
    candidate: &HistoryCandidate,
    bytes: &[u8],
) -> Result<(RecordCounts, Vec<SessionMetadata>), String> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| "malformed Continue session JSON")?;
    let id = string_at(&value, &["sessionId"])
        .or_else(|| string_at(&value, &["id"]))
        .or_else(|| candidate.path.file_stem()?.to_str().map(str::to_string))
        .ok_or_else(|| "Continue session has no stable identity".to_string())?;
    let created =
        timestamp_at(&value, &["dateCreated"]).or_else(|| timestamp_at(&value, &["createdAt"]));
    Ok((
        RecordCounts {
            seen: 1,
            parsed: 1,
            ..RecordCounts::default()
        },
        vec![SessionMetadata {
            id,
            parent_id: None,
            class: SessionClass::Parent,
            first_ms: created,
            last_ms: created,
        }],
    ))
}

fn parse_legacy_bundle_guarded(
    candidate: &HistoryCandidate,
    declared_root: &Path,
    parser_version: &str,
) -> Result<ParsedCandidate, TranscriptReadError> {
    let directory = candidate.path.parent().ok_or_else(|| {
        TranscriptReadError::Rejected("task bundle has no containing directory".to_string())
    })?;
    let session_id = directory
        .file_name()
        .and_then(|value| value.to_str())
        .filter(|value| !value.trim().is_empty())
        .map(str::to_string)
        .ok_or_else(|| {
            TranscriptReadError::Rejected("task bundle has no stable identity".to_string())
        })?;
    let manifest_before = bundle_member_manifest(directory)?;
    let members: Vec<_> = manifest_before
        .iter()
        .map(|(name, _)| (name.as_str(), directory.join(name)))
        .collect();
    if members.len() > MAX_BUNDLE_FILES
        || members
            .iter()
            .all(|(name, _)| *name != "api_conversation_history.json")
    {
        return Err(TranscriptReadError::Rejected(
            "task bundle does not match the bounded sibling contract".to_string(),
        ));
    }

    let mut digest = Sha256::new();
    let mut total_len = 0_u64;
    let mut newest = 0_u128;
    let mut records = RecordCounts::default();
    let mut parent_id = None;
    for (name, path) in members {
        let member = HistoryCandidate {
            path: path.clone(),
            ..candidate.clone()
        };
        let (stamp, hash, metadata_value) = if name == "task_metadata.json" {
            let metadata = read_guarded_document(&member, declared_root, 1024 * 1024)?;
            let value = serde_json::from_slice::<serde_json::Value>(&metadata.bytes).ok();
            (metadata.stamp, metadata.content_sha256, value)
        } else {
            let (stamp, hash) = read_guarded_hash(&member, declared_root)?;
            (stamp, hash, None)
        };
        digest.update(name.as_bytes());
        digest.update(hash.as_bytes());
        total_len = total_len.saturating_add(stamp.byte_len);
        newest = newest.max(stamp.modified_unix_nanos);
        records.seen = records.seen.saturating_add(1);
        if name == "task_metadata.json" {
            if let Some(value) = metadata_value {
                parent_id = string_at(&value, &["history_item", "parentTaskId"])
                    .or_else(|| string_at(&value, &["parentTaskId"]))
                    .or_else(|| string_at(&value, &["history_item", "rootTaskId"]));
                if parent_id.as_deref() == Some(session_id.as_str()) {
                    parent_id = None;
                }
                records.parsed = records.parsed.saturating_add(1);
            } else {
                records.failed = records.failed.saturating_add(1);
            }
        } else {
            // The payload-bearing files are verified and fingerprinted without parsing
            // or retaining their messages.
            records.unsupported = records.unsupported.saturating_add(1);
        }
    }
    if bundle_member_manifest(directory)? != manifest_before {
        return Err(TranscriptReadError::Changed);
    }
    let stamp = SourceStamp {
        byte_len: total_len,
        modified_unix_nanos: newest,
    };
    Ok(parsed_candidate_from_sessions(
        candidate,
        parser_version,
        stamp,
        format!("{:x}", digest.finalize()),
        records,
        vec![SessionMetadata {
            id: session_id,
            parent_id,
            class: SessionClass::Parent,
            first_ms: None,
            last_ms: None,
        }],
    ))
}

fn bundle_member_manifest(
    directory: &Path,
) -> Result<Vec<(String, SourceStamp)>, TranscriptReadError> {
    let mut manifest = Vec::new();
    for name in [
        "api_conversation_history.json",
        "task_metadata.json",
        "ui_messages.json",
    ] {
        let path = directory.join(name);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata_is_reparse(&metadata) || !metadata.is_file() => {
                return Err(TranscriptReadError::Rejected(
                    "task bundle sibling is not a plain regular file".to_string(),
                ));
            }
            Ok(metadata) => manifest.push((
                name.to_string(),
                source_stamp_from_metadata(&metadata).map_err(TranscriptReadError::Io)?,
            )),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(TranscriptReadError::Io(format!(
                    "inspect task bundle sibling: {error}"
                )));
            }
        }
    }
    Ok(manifest)
}

fn parse_sqlite_candidate_guarded(
    candidate: &HistoryCandidate,
    declared_root: &Path,
    parser_version: &str,
) -> Result<ParsedCandidate, TranscriptReadError> {
    use rusqlite::{Connection, OpenFlags, TransactionBehavior};
    use std::time::Duration;

    let canonical_root = canonical_plain_root(declared_root)?;
    let (canonical_path, before) =
        canonical_contained_file(&candidate.path, declared_root, &canonical_root)?;
    let stamp = source_stamp_from_metadata(&before).map_err(TranscriptReadError::Io)?;
    let wal_before = sqlite_sidecar_stamp(&canonical_path, "-wal")?;

    let mut connection = Connection::open_with_flags(
        &canonical_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|error| {
        TranscriptReadError::Io(format!("open read-only history database: {error}"))
    })?;
    connection
        .busy_timeout(Duration::from_millis(250))
        .map_err(|error| TranscriptReadError::Io(format!("set SQLite busy timeout: {error}")))?;
    connection
        .pragma_update(None, "query_only", "ON")
        .map_err(|error| {
            TranscriptReadError::Rejected(format!("enable SQLite query-only: {error}"))
        })?;
    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Deferred)
        .map_err(|error| TranscriptReadError::Io(format!("start read-only snapshot: {error}")))?;
    let user_version: i64 = transaction
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|error| {
            TranscriptReadError::Rejected(format!("read SQLite schema version: {error}"))
        })?;
    let schema_version: i64 = transaction
        .pragma_query_value(None, "schema_version", |row| row.get(0))
        .map_err(|error| {
            TranscriptReadError::Rejected(format!("read SQLite schema identity: {error}"))
        })?;
    let columns = sqlite_session_columns(&transaction)?;
    for required in ["id", "parent_id", "time_created", "time_updated"] {
        if !columns.iter().any(|column| column == required) {
            return Err(TranscriptReadError::Rejected(format!(
                "unsupported SQLite session schema: missing {required}"
            )));
        }
    }

    let mut statement = transaction.prepare(SQLITE_SESSION_QUERY).map_err(|error| {
        TranscriptReadError::Rejected(format!("prepare metadata-only session query: {error}"))
    })?;
    let mut rows = statement
        .query([])
        .map_err(|error| TranscriptReadError::Io(format!("query session metadata: {error}")))?;
    let mut raw = BTreeMap::<String, (Option<String>, Option<i64>, Option<i64>)>::new();
    let mut records = RecordCounts::default();
    while let Some(row) = rows
        .next()
        .map_err(|error| TranscriptReadError::Io(format!("read session metadata row: {error}")))?
    {
        records.seen = records.seen.saturating_add(1);
        let id: String = row.get(0).map_err(|_| {
            TranscriptReadError::Rejected("SQLite session id is not text".to_string())
        })?;
        if id.trim().is_empty() {
            records.failed = records.failed.saturating_add(1);
            continue;
        }
        let tuple = (
            row.get::<_, Option<String>>(1).unwrap_or(None),
            row.get::<_, Option<i64>>(2).unwrap_or(None),
            row.get::<_, Option<i64>>(3).unwrap_or(None),
        );
        if let Some(existing) = raw.insert(id, tuple.clone()) {
            if existing != tuple {
                return Err(TranscriptReadError::Rejected(
                    "SQLite session identity has conflicting metadata".to_string(),
                ));
            }
        } else {
            records.parsed = records.parsed.saturating_add(1);
        }
    }
    drop(rows);
    drop(statement);
    transaction
        .commit()
        .map_err(|error| TranscriptReadError::Io(format!("finish read-only snapshot: {error}")))?;
    drop(connection);

    let after = std::fs::symlink_metadata(&canonical_path)
        .map_err(|error| TranscriptReadError::Io(format!("re-stat history database: {error}")))?;
    if !same_file_identity(&before, &after)
        || source_stamp_from_metadata(&after).map_err(TranscriptReadError::Io)? != stamp
        || sqlite_sidecar_stamp(&canonical_path, "-wal")? != wal_before
    {
        return Err(TranscriptReadError::Changed);
    }
    verify_path_still_names_handle(
        &candidate.path,
        declared_root,
        &canonical_root,
        &canonical_path,
        &before,
    )?;

    let ids: std::collections::BTreeSet<String> = raw.keys().cloned().collect();
    let mut digest = Sha256::new();
    digest.update(user_version.to_le_bytes());
    digest.update(schema_version.to_le_bytes());
    for column in &columns {
        digest.update(column.as_bytes());
        digest.update([0]);
    }
    let sessions = raw
        .into_iter()
        .map(|(id, (mut parent_id, created, updated))| {
            if parent_id.as_deref() == Some(id.as_str()) {
                parent_id = None;
            }
            digest.update(id.as_bytes());
            digest.update([0]);
            if let Some(parent) = &parent_id {
                digest.update(parent.as_bytes());
            }
            digest.update(created.unwrap_or_default().to_le_bytes());
            digest.update(updated.unwrap_or_default().to_le_bytes());
            let class = if parent_id
                .as_ref()
                .is_some_and(|parent| ids.contains(parent))
            {
                SessionClass::Child
            } else {
                SessionClass::Parent
            };
            SessionMetadata {
                id,
                parent_id,
                class,
                first_ms: created,
                last_ms: updated.or(created),
            }
        })
        .collect();
    Ok(parsed_candidate_from_sessions(
        candidate,
        parser_version,
        stamp,
        format!("{:x}", digest.finalize()),
        records,
        sessions,
    ))
}

fn sqlite_session_columns(
    transaction: &rusqlite::Transaction<'_>,
) -> Result<Vec<String>, TranscriptReadError> {
    let mut statement = transaction
        .prepare("PRAGMA table_info('session')")
        .map_err(|error| {
            TranscriptReadError::Rejected(format!("inspect SQLite schema: {error}"))
        })?;
    let columns = statement
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|error| TranscriptReadError::Rejected(format!("read SQLite schema: {error}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| TranscriptReadError::Rejected(format!("decode SQLite schema: {error}")))?;
    Ok(columns)
}

fn sqlite_sidecar_stamp(
    database: &Path,
    suffix: &str,
) -> Result<Option<SourceStamp>, TranscriptReadError> {
    let path = PathBuf::from(format!("{}{}", database.to_string_lossy(), suffix));
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if metadata_is_reparse(&metadata) => Err(TranscriptReadError::Rejected(
            "SQLite sidecar is a reparse point".to_string(),
        )),
        Ok(metadata) if metadata.is_file() => source_stamp_from_metadata(&metadata)
            .map(Some)
            .map_err(TranscriptReadError::Io),
        Ok(_) => Err(TranscriptReadError::Rejected(
            "SQLite sidecar is not a regular file".to_string(),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(TranscriptReadError::Io(format!(
            "stat SQLite sidecar: {error}"
        ))),
    }
}

fn string_at(value: &serde_json::Value, path: &[&str]) -> Option<String> {
    let mut cursor = value;
    for key in path {
        cursor = cursor.get(*key)?;
    }
    cursor
        .as_str()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string)
}

fn timestamp_at(value: &serde_json::Value, path: &[&str]) -> Option<i64> {
    let mut cursor = value;
    for key in path {
        cursor = cursor.get(*key)?;
    }
    if let Some(number) = cursor.as_i64() {
        return Some(if number.unsigned_abs() < 10_000_000_000 {
            number.saturating_mul(1000)
        } else {
            number
        });
    }
    let raw = cursor.as_str()?;
    time::OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339)
        .ok()
        .and_then(|value| i64::try_from(value.unix_timestamp_nanos() / 1_000_000).ok())
}

fn earliest_ms(left: Option<i64>, right: Option<i64>) -> Option<i64> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (None, value) | (value, None) => value,
    }
}

fn latest_ms(left: Option<i64>, right: Option<i64>) -> Option<i64> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.max(right)),
        (None, value) | (value, None) => value,
    }
}

fn canonical_plain_root(declared_root: &Path) -> Result<PathBuf, TranscriptReadError> {
    let metadata = std::fs::symlink_metadata(declared_root).map_err(|error| {
        TranscriptReadError::Io(format!(
            "stat history root {}: {error}",
            declared_root.display()
        ))
    })?;
    if metadata_is_reparse(&metadata) || !(metadata.is_dir() || metadata.is_file()) {
        return Err(TranscriptReadError::Rejected(
            "declared history root is a reparse point or unsupported object".to_string(),
        ));
    }
    std::fs::canonicalize(declared_root)
        .map(clean_windows_verbatim_prefix)
        .map_err(|error| {
            TranscriptReadError::Io(format!(
                "canonicalize history root {}: {error}",
                declared_root.display()
            ))
        })
}

fn canonical_contained_file(
    candidate: &Path,
    declared_root: &Path,
    canonical_root: &Path,
) -> Result<(PathBuf, Metadata), TranscriptReadError> {
    let original = std::fs::symlink_metadata(candidate).map_err(|error| {
        TranscriptReadError::Io(format!(
            "stat history source {}: {error}",
            candidate.display()
        ))
    })?;
    if metadata_is_reparse(&original) || !original.is_file() {
        return Err(TranscriptReadError::Rejected(
            "history candidate is a reparse point or not a regular file".to_string(),
        ));
    }
    if !path_chain_is_plain(candidate, declared_root, canonical_root)? {
        return Err(TranscriptReadError::Rejected(
            "history candidate has a reparse-point ancestor".to_string(),
        ));
    }

    let canonical = std::fs::canonicalize(candidate)
        .map(clean_windows_verbatim_prefix)
        .map_err(|error| {
            TranscriptReadError::Io(format!(
                "canonicalize history source {}: {error}",
                candidate.display()
            ))
        })?;
    if !path_is_within(&canonical, canonical_root) {
        return Err(TranscriptReadError::Rejected(
            "history candidate escaped its declared source root".to_string(),
        ));
    }
    let metadata = std::fs::symlink_metadata(&canonical).map_err(|error| {
        TranscriptReadError::Io(format!(
            "re-stat history source {}: {error}",
            canonical.display()
        ))
    })?;
    if metadata_is_reparse(&metadata) || !metadata.is_file() {
        return Err(TranscriptReadError::Rejected(
            "canonical history candidate is a reparse point or not a regular file".to_string(),
        ));
    }
    Ok((canonical, metadata))
}

fn verify_path_still_names_handle(
    candidate: &Path,
    declared_root: &Path,
    canonical_root: &Path,
    expected_canonical_path: &Path,
    handle_metadata: &Metadata,
) -> Result<(), TranscriptReadError> {
    let (path, path_metadata) = canonical_contained_file(candidate, declared_root, canonical_root)?;
    if path_key(&path) != path_key(expected_canonical_path)
        || !same_file_identity(handle_metadata, &path_metadata)
    {
        return Err(TranscriptReadError::Changed);
    }
    Ok(())
}

fn path_chain_is_plain(
    candidate: &Path,
    declared_root: &Path,
    canonical_root: &Path,
) -> Result<bool, TranscriptReadError> {
    let declared_root_key = path_key(declared_root);
    let canonical_root_key = path_key(canonical_root);
    let candidate_key = path_key(candidate);
    if candidate_key == declared_root_key || candidate_key == canonical_root_key {
        return Ok(true);
    }
    let mut cursor = candidate.parent();
    while let Some(path) = cursor {
        let metadata = std::fs::symlink_metadata(path).map_err(|error| {
            TranscriptReadError::Io(format!(
                "stat history source ancestor {}: {error}",
                path.display()
            ))
        })?;
        if metadata_is_reparse(&metadata) {
            return Ok(false);
        }
        let key = path_key(path);
        if key == declared_root_key || key == canonical_root_key {
            return Ok(true);
        }
        cursor = path.parent();
    }
    Ok(false)
}

fn path_is_within(candidate: &Path, root: &Path) -> bool {
    let candidate = path_key(candidate);
    let root = path_key(root);
    candidate == root
        || candidate
            .strip_prefix(&root)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

fn path_key(path: &Path) -> String {
    let value = path.to_string_lossy().replace('\\', "/");
    #[cfg(windows)]
    {
        value.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        value
    }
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

struct BoundedRecord {
    bytes: Vec<u8>,
    oversized: bool,
}

fn read_bounded_record(
    reader: &mut BufReader<File>,
    hasher: &mut Sha256,
) -> io::Result<Option<BoundedRecord>> {
    let mut bytes = Vec::new();
    let read = reader
        .by_ref()
        .take((MAX_RECORD_BYTES + 2) as u64)
        .read_until(b'\n', &mut bytes)?;
    if read == 0 {
        return Ok(None);
    }
    hasher.update(&bytes);

    let mut oversized = record_payload_len(&bytes) > MAX_RECORD_BYTES;
    if bytes.len() > MAX_RECORD_BYTES && !bytes.ends_with(b"\n") {
        oversized = true;
        let mut chunk = Vec::with_capacity(64 * 1024);
        loop {
            chunk.clear();
            let read = reader
                .by_ref()
                .take(64 * 1024)
                .read_until(b'\n', &mut chunk)?;
            if read == 0 {
                break;
            }
            hasher.update(&chunk);
            if chunk.ends_with(b"\n") {
                break;
            }
        }
    }

    while matches!(bytes.last(), Some(b'\n' | b'\r')) {
        bytes.pop();
    }
    Ok(Some(BoundedRecord { bytes, oversized }))
}

fn record_payload_len(bytes: &[u8]) -> usize {
    bytes
        .len()
        .saturating_sub(usize::from(bytes.ends_with(b"\n")))
        .saturating_sub(usize::from(bytes.ends_with(b"\r\n")))
}

fn session_id_from_value(provider: ProviderId, value: &serde_json::Value) -> Option<String> {
    let candidates = match provider {
        ProviderId::Claude => [
            value.get("sessionId"),
            value.get("session_id"),
            value.get("sessionID"),
        ],
        ProviderId::Codex => [
            value.get("payload").and_then(|payload| payload.get("id")),
            value
                .get("payload")
                .and_then(|payload| payload.get("session_id")),
            value.get("session_id"),
        ],
        _ => [None, None, None],
    };
    candidates
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .map(str::trim)
        .find(|value| !value.is_empty())
        .map(str::to_string)
}

fn claude_skill_events(value: &serde_json::Value) -> Vec<String> {
    let Some(items) = value
        .get("message")
        .and_then(|message| message.get("content"))
        .or_else(|| value.get("content"))
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };

    items
        .iter()
        .filter(|item| item.get("type").and_then(serde_json::Value::as_str) == Some("tool_use"))
        .filter(|item| item.get("name").and_then(serde_json::Value::as_str) == Some("Skill"))
        .filter_map(|item| {
            item.get("input")
                .and_then(|input| input.get("skill"))
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|skill| !skill.is_empty())
                .map(str::to_string)
        })
        .collect()
}

/// Compatibility collector for one release. It is deterministic and uncapped.
fn collect_jsonl(root: &Path) -> Vec<PathBuf> {
    if !root.exists() {
        return Vec::new();
    }
    let base = root.to_string_lossy().replace('\\', "/");
    let pattern = format!("{}/**/*.jsonl", base.trim_end_matches('/'));
    let mut paths: Vec<_> = match glob::glob(&pattern) {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .filter(|path| path.is_file())
            .collect(),
        Err(_) => Vec::new(),
    };
    paths.sort_by_key(|path| path.to_string_lossy().replace('\\', "/"));
    paths
}

pub fn skill_fire_counts_in(root: &Path) -> HashMap<String, u32> {
    let mut counts = HashMap::new();
    for path in collect_jsonl(root) {
        let candidate = HistoryCandidate {
            provider_id: ProviderId::Claude,
            source_id: "legacy-claude-projects".to_string(),
            path: path.clone(),
            format: super::model::HistoryFormat::JsonLines,
            class: super::model::SessionClass::Orphan,
            readable: true,
        };
        let Ok(parsed) = parse_candidate_guarded(&candidate, root, "1") else {
            continue;
        };
        for transcript in parsed.transcripts {
            for (skill, amount) in transcript.confirmed_skill_uses {
                let count = counts.entry(skill).or_insert(0_u32);
                *count = count.saturating_add(u32::try_from(amount).unwrap_or(u32::MAX));
            }
        }
    }
    counts
}

pub fn sessions_scanned_in(root: &Path) -> usize {
    collect_jsonl(root).len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::observe::model::{HistoryFormat, SessionClass};
    use std::io::Write;

    fn test_dir(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "index_observe_reader_{tag}_{}_{}",
            std::process::id(),
            crate::util::now_unix()
        ));
        std::fs::create_dir_all(root.join("project")).expect("create fixture directory");
        root
    }

    fn write_lines(root: &Path, file: &str, lines: &[&str]) -> PathBuf {
        let path = root.join("project").join(file);
        let mut output = File::create(&path).expect("create fixture");
        for line in lines {
            writeln!(output, "{line}").expect("write fixture");
        }
        path
    }

    fn write_raw(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("create fixture parent");
        }
        std::fs::write(path, bytes).expect("write fixture");
    }

    fn metadata_candidate(
        provider_id: ProviderId,
        source_id: &str,
        path: PathBuf,
        format: HistoryFormat,
    ) -> HistoryCandidate {
        HistoryCandidate {
            provider_id,
            source_id: source_id.to_string(),
            path,
            format,
            class: SessionClass::Parent,
            readable: true,
        }
    }

    #[test]
    fn compatibility_reader_is_uncapped_and_counts_native_skill_events() {
        let root = test_dir("uncapped");
        let event = r#"{"sessionId":"session","message":{"content":[{"type":"tool_use","name":"Skill","input":{"skill":"anti-slop"}}]}}"#;
        for index in 0..805 {
            write_lines(&root, &format!("{index:04}.jsonl"), &[event]);
        }

        assert_eq!(sessions_scanned_in(&root), 805);
        assert_eq!(skill_fire_counts_in(&root).get("anti-slop"), Some(&805));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn parser_counts_malformed_and_oversized_records_without_losing_following_data() {
        let root = test_dir("bounded");
        let oversized = format!(
            r#"{{"message":{{"content":[{{"type":"tool_use","name":"Skill","input":{{"skill":"hidden","args":"{}"}}}}]}}}}"#,
            "x".repeat(MAX_RECORD_BYTES)
        );
        let valid = r#"{"sessionId":"s-1","message":{"content":[{"type":"tool_use","name":"Skill","input":{"skill":"survivor"}},{"type":"tool_use","name":"Bash","input":{"command":"pwd"}}]}}"#;
        let path = write_lines(&root, "session.jsonl", &[&oversized, "not-json", valid]);
        let candidate = HistoryCandidate {
            provider_id: ProviderId::Claude,
            source_id: "fixture".to_string(),
            path: path.clone(),
            format: HistoryFormat::JsonLines,
            class: SessionClass::Parent,
            readable: true,
        };
        let parsed = parse_candidate_guarded(&candidate, &root, "1").unwrap();

        assert_eq!(parsed.transcripts[0].session_id, "s-1");
        assert_eq!(parsed.records.seen, 3);
        assert_eq!(parsed.records.parsed, 1);
        assert_eq!(parsed.records.failed, 2);
        assert_eq!(
            parsed.transcripts[0].confirmed_skill_uses.get("survivor"),
            Some(&1)
        );
        assert!(!parsed.transcripts[0]
            .confirmed_skill_uses
            .contains_key("hidden"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn codex_is_structurally_parsed_without_inventing_skill_fires() {
        let root = test_dir("codex");
        let line = r#"{"type":"session_meta","payload":{"id":"codex-session","base_instructions":{"text":"Use skill anti-slop"}}}"#;
        let path = write_lines(&root, "rollout.jsonl", &[line]);
        let candidate = HistoryCandidate {
            provider_id: ProviderId::Codex,
            source_id: "fixture".to_string(),
            path: path.clone(),
            format: HistoryFormat::JsonLines,
            class: SessionClass::Parent,
            readable: true,
        };
        let parsed = parse_candidate_guarded(&candidate, &root, "1").unwrap();

        assert_eq!(parsed.transcripts[0].session_id, "codex-session");
        assert_eq!(parsed.records.parsed, 1);
        assert!(parsed.transcripts[0].confirmed_skill_uses.is_empty());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn claude_subagent_keeps_a_distinct_identity_and_links_to_its_parent() {
        let root = test_dir("claude-child");
        let path = root.join("project/session/subagents/agent-a.jsonl");
        write_raw(
            &path,
            br#"{"sessionId":"parent-session","message":{"content":[]}}"#,
        );
        let candidate = HistoryCandidate {
            provider_id: ProviderId::Claude,
            source_id: "fixture".to_string(),
            path,
            format: HistoryFormat::JsonLines,
            class: SessionClass::Child,
            readable: true,
        };
        let parsed = parse_candidate_guarded(&candidate, &root, "1").unwrap();
        let transcript = &parsed.transcripts[0];

        assert!(transcript.session_id.starts_with("claude-run-"));
        assert_ne!(transcript.session_id, "parent-session");
        assert_eq!(
            transcript.parent_session_id.as_deref(),
            Some("parent-session")
        );
        assert_eq!(transcript.session_class, "child");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn guarded_reader_rejects_candidate_replaced_after_open() {
        let root = test_dir("path-swap");
        let path = write_lines(
            &root,
            "session.jsonl",
            &[r#"{"sessionId":"original","message":{"content":[]}}"#],
        );
        let replacement = write_lines(
            &root,
            "replacement.jsonl",
            &[r#"{"sessionId":"replacement-with-different-identity","message":{"content":[]}}"#],
        );
        let displaced = root.join("project").join("displaced.jsonl");
        let candidate = HistoryCandidate {
            provider_id: ProviderId::Claude,
            source_id: "fixture".to_string(),
            path: path.clone(),
            format: HistoryFormat::JsonLines,
            class: SessionClass::Parent,
            readable: true,
        };

        let result = parse_candidate_guarded_with_hook(&candidate, &root, "1", || {
            std::fs::rename(&path, &displaced).expect("move open original");
            std::fs::rename(&replacement, &path).expect("replace candidate path");
        });

        assert!(matches!(
            result,
            Err(TranscriptReadError::Changed | TranscriptReadError::Rejected(_))
        ));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn gemini_whole_json_keeps_only_identity_and_timestamps() {
        let root = test_dir("gemini");
        let path = root.join("project/chats/session-a.json");
        write_raw(
            &path,
            br#"{"sessionId":"gemini-1","projectHash":"p","startTime":"2026-07-29T10:00:00Z","lastUpdated":"2026-07-29T10:01:00Z","messages":[{"content":"privacy-canary"}]}"#,
        );
        let candidate = metadata_candidate(
            ProviderId::Gemini,
            "gemini-cli-chats",
            path,
            HistoryFormat::Json,
        );
        let parsed = parse_candidate_guarded(&candidate, &root, "1").expect("parse Gemini");

        assert_eq!(parsed.transcripts.len(), 1);
        assert_eq!(parsed.transcripts[0].session_id, "gemini-1");
        assert_eq!(parsed.transcripts[0].session_class, "parent");
        assert!(parsed.transcripts[0].first_event_unix_ms.is_some());
        assert!(parsed.transcripts[0].confirmed_skill_uses.is_empty());
        let stored = serde_json::to_string(&parsed.transcripts).unwrap();
        assert!(!stored.contains("privacy-canary"));
        assert!(!stored.contains("messages"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn copilot_cli_ignores_incomplete_tail_and_keeps_authoritative_parent_metadata() {
        let root = test_dir("copilot");
        let path = root.join("project/session-a/events.jsonl");
        write_raw(
            &path,
            br#"{"type":"session.start","timestamp":"2026-07-29T10:00:00Z","data":{"sessionId":"child","parentAgentTaskId":"missing-parent","content":"privacy-canary"}}
{"type":"tool","data":{"name":"skill","payload":"must-not-persist"}}
{"incomplete":"#,
        );
        let candidate = metadata_candidate(
            ProviderId::Copilot,
            "copilot-session-state",
            path,
            HistoryFormat::JsonLines,
        );
        let parsed = parse_candidate_guarded(&candidate, &root, "1").expect("parse Copilot");

        assert_eq!(parsed.records.seen, 2);
        assert_eq!(parsed.records.failed, 0);
        assert_eq!(parsed.transcripts[0].session_id, "child");
        assert_eq!(
            parsed.transcripts[0].parent_session_id.as_deref(),
            Some("missing-parent")
        );
        assert_eq!(parsed.transcripts[0].session_class, "parent");
        assert!(parsed.transcripts[0].confirmed_skill_uses.is_empty());
        let stored = serde_json::to_string(&parsed.transcripts).unwrap();
        assert!(!stored.contains("privacy-canary"));
        assert!(!stored.contains("must-not-persist"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn vscode_workspace_and_empty_window_formats_are_host_attributed() {
        let root = test_dir("vscode");
        let workspace = root.join("project/workspace.jsonl");
        let empty = root.join("project/empty.json");
        write_raw(
            &workspace,
            br#"{"kind":0,"v":{"sessionId":"workspace-1","creationDate":1000,"requests":[{"agent":"copilot","prompt":"privacy-canary"}]}}
"#,
        );
        write_raw(
            &empty,
            br#"{"sessionId":"empty-1","creationDate":2000,"lastMessageDate":3000,"requests":[{"agent":"other"}]}"#,
        );
        for (path, expected) in [(workspace, "workspace-1"), (empty, "empty-1")] {
            let candidate =
                metadata_candidate(ProviderId::VsCode, "vscode-host", path, HistoryFormat::Json);
            let parsed = parse_candidate_guarded(&candidate, &root, "1").expect("parse VS Code");
            assert_eq!(parsed.provider, "vscode");
            assert_eq!(parsed.transcripts[0].session_id, expected);
            assert!(parsed.transcripts[0].confirmed_skill_uses.is_empty());
            assert!(!serde_json::to_string(&parsed.transcripts)
                .unwrap()
                .contains("privacy-canary"));
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn sqlite_adapter_emits_multiple_logical_sessions_without_reading_body_columns() {
        let root = test_dir("sqlite");
        let path = root.join("project/opencode.db");
        {
            let connection = rusqlite::Connection::open(&path).expect("create sqlite fixture");
            connection
                .execute_batch(
                    "CREATE TABLE session (
                        id TEXT PRIMARY KEY,
                        parent_id TEXT,
                        time_created INTEGER,
                        time_updated INTEGER,
                        title TEXT,
                        body TEXT
                    );
                    INSERT INTO session VALUES
                        ('parent', NULL, 1000, 2000, 'private-title', 'privacy-canary'),
                        ('child', 'parent', 1500, 2500, 'private-title-2', 'privacy-canary-2');",
                )
                .expect("seed sqlite fixture");
        }
        let candidate = metadata_candidate(
            ProviderId::OpenCode,
            "opencode-sqlite",
            path,
            HistoryFormat::Sqlite,
        );
        let parsed = parse_candidate_guarded(&candidate, &root, "1").expect("parse sqlite");

        assert_eq!(parsed.records.seen, 2);
        assert_eq!(parsed.transcripts.len(), 2);
        assert_eq!(
            parsed
                .transcripts
                .iter()
                .find(|entry| entry.session_id == "parent")
                .unwrap()
                .session_class,
            "parent"
        );
        assert_eq!(
            parsed
                .transcripts
                .iter()
                .find(|entry| entry.session_id == "child")
                .unwrap()
                .session_class,
            "child"
        );
        let stored = serde_json::to_string(&parsed.transcripts).unwrap();
        assert!(!stored.contains("private-title"));
        assert!(!stored.contains("privacy-canary"));
        for forbidden in ["title", "body", "prompt", "message", "part", "auth"] {
            assert!(!SQLITE_SESSION_QUERY.contains(forbidden));
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn cline_roo_and_kilo_legacy_bundles_use_only_exact_siblings() {
        for provider in [ProviderId::Cline, ProviderId::Roo, ProviderId::Kilo] {
            let root = test_dir(provider.as_str());
            let task = root.join("project/123");
            let anchor = task.join("api_conversation_history.json");
            write_raw(&anchor, br#"[{"message":"privacy-canary"}]"#);
            write_raw(&task.join("ui_messages.json"), br#"[{"text":"private"}]"#);
            write_raw(
                &task.join("task_metadata.json"),
                br#"{"history_item":{"parentTaskId":"unresolved-parent"},"title":"private"}"#,
            );
            write_raw(&task.join("unrelated-secret.json"), b"must-not-be-opened");
            let candidate = metadata_candidate(
                provider,
                "legacy-tasks",
                anchor,
                HistoryFormat::DirectoryTree,
            );
            let parsed = parse_candidate_guarded(&candidate, &root, "1").expect("parse bundle");
            assert_eq!(parsed.transcripts[0].session_id, "123");
            assert_eq!(parsed.transcripts[0].session_class, "parent");
            assert_eq!(
                parsed.transcripts[0].parent_session_id.as_deref(),
                Some("unresolved-parent")
            );
            let stored = serde_json::to_string(&parsed.transcripts).unwrap();
            assert!(!stored.contains("privacy-canary"));
            assert!(!stored.contains("private"));
            assert!(!stored.contains("must-not-be-opened"));
            let _ = std::fs::remove_dir_all(root);
        }
    }

    #[test]
    fn continue_session_json_excludes_payload_and_has_no_skill_claim() {
        let root = test_dir("continue");
        let path = root.join("project/session-a.json");
        write_raw(
            &path,
            br#"{"sessionId":"continue-1","dateCreated":"2026-07-29T12:00:00Z","history":[{"message":"privacy-canary","tool":"skill"}]}"#,
        );
        let candidate = metadata_candidate(
            ProviderId::Continue,
            "continue-cli-sessions",
            path,
            HistoryFormat::Json,
        );
        let parsed = parse_candidate_guarded(&candidate, &root, "1").expect("parse Continue");
        assert_eq!(parsed.transcripts[0].session_id, "continue-1");
        assert!(parsed.transcripts[0].confirmed_skill_uses.is_empty());
        assert!(!serde_json::to_string(&parsed.transcripts)
            .unwrap()
            .contains("privacy-canary"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn oversized_whole_document_fails_before_allocation_or_index_mutation() {
        let root = test_dir("oversized-document");
        let path = root.join("project/session.json");
        let file = File::create(&path).expect("create oversized fixture");
        file.set_len(MAX_DOCUMENT_BYTES + 1)
            .expect("size oversized fixture");
        let candidate = metadata_candidate(
            ProviderId::Gemini,
            "gemini-cli-chats",
            path,
            HistoryFormat::Json,
        );
        assert!(matches!(
            parse_candidate_guarded(&candidate, &root, "1"),
            Err(TranscriptReadError::Rejected(message)) if message.contains("bounded")
        ));
        let _ = std::fs::remove_dir_all(root);
    }
}
