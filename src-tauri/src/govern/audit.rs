// @agent-context: tamper-evident audit log. An append-only sha256 hash chain persisted as
// JSONL at <config_dir>/index/audit.jsonl — one AuditRecord per line. Each record's `hash`
// covers its own fields plus the previous record's `hash` (the genesis prev_hash is 64 zeros),
// so editing, reordering, or deleting any line breaks `verify_chain` at the first bad link.
//
// Appends are serialized behind one process-wide Mutex and replay the anchored chain
// before each write. Govern mutations are rare; full replay prevents a same-length
// external rewrite from slipping past a file-length-only cache.
//
// File paths are INJECTABLE: every disk fn has a private `*_at(&Path)` core and a public
// wrapper that resolves the default path. Tests drive the core with a temp dir and never
// touch the real config dir. No unwrap/expect outside #[cfg(test)] — errors are String / usize.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use serde::{Deserialize, Serialize};

use crate::util::{now_unix, sha256_hex};

/// The genesis prev_hash: 64 hex zeros, used as the predecessor of the first record.
const GENESIS_PREV_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const ANCHOR_VERSION: u8 = 1;
const TRANSACTION_VERSION: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerification {
    pub initialized: bool,
    pub length: usize,
    pub broken_at: Option<usize>,
    pub detail: String,
}

/// A single verified view of the local ledger. Broken ledgers deliberately expose no
/// records: callers receive the integrity status but cannot mistake partial data for a
/// permissive, usable history.
#[derive(Debug, Clone)]
pub struct AuditLedgerSnapshot {
    pub records: Vec<AuditRecord>,
    pub verification: AuditVerification,
}

#[derive(Debug)]
struct AuditReadError {
    broken_at: usize,
    message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LedgerAnchor {
    version: u8,
    count: u64,
    tip_hash: String,
}

/// A single-record write-ahead transaction. The journal is written and synced before
/// JSONL changes. Recovery accepts only the exact pre-image or post-image described
/// here, never a merely valid-looking chain with an unexpected tip.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AuditTransaction {
    version: u8,
    before_ledger_exists: bool,
    before_anchor: Option<LedgerAnchor>,
    before_count: u64,
    before_tip_hash: String,
    before_length: u64,
    before_sha256: String,
    after: LedgerAnchor,
    record_line: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum AppendFault {
    JournalSynced,
    LedgerPrefixSynced,
    RecordSynced,
    AnchorCommitted,
    JournalCleaned,
}

/// One entry in the audit hash chain.
///
/// `prev_hash` links to the predecessor's `hash`; `hash` is the sha256 of this record's
/// canonical serialization (see `compute_hash`). Both are lowercase hex strings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditRecord {
    /// Zero-based position in the chain (also the count of records that preceded it).
    pub seq: u64,
    /// Unix seconds the record was appended.
    pub ts: u64,
    /// Who performed the action (user id, team id, or "system").
    pub actor: String,
    /// What happened, e.g. "artifact.trust", "policy.update".
    pub action: String,
    /// The artifact this action concerned, when applicable.
    #[serde(default)]
    pub artifact_id: Option<String>,
    /// Free-form context (already redacted by the caller).
    #[serde(default)]
    pub detail: Option<String>,
    /// The `hash` of the previous record, or `GENESIS_PREV_HASH` for the first.
    pub prev_hash: String,
    /// sha256 over `seq|ts|actor|action|{artifact_id:?}|{detail:?}|prev_hash`.
    pub hash: String,
}

/// Canonical hash for a record given its identifying fields and the predecessor hash.
///
/// The format string IS the contract: `verify_chain` recomputes hashes the exact same way,
/// so any change here must stay in lockstep with the chain-replay logic (it does, because
/// both call this single fn). `{artifact_id:?}` / `{detail:?}` render `None`/`Some("x")`
/// so absence vs an empty string stay distinguishable.
fn compute_hash(
    seq: u64,
    ts: u64,
    actor: &str,
    action: &str,
    artifact_id: &Option<String>,
    detail: &Option<String>,
    prev_hash: &str,
) -> String {
    let canonical = format!("{seq}|{ts}|{actor}|{action}|{artifact_id:?}|{detail:?}|{prev_hash}");
    sha256_hex(canonical.as_bytes())
}

/// Default on-disk location: `<config_dir>/index/audit.jsonl`.
///
/// Returns an error string (never panics) if no config dir can be resolved.
fn default_path() -> Result<PathBuf, String> {
    crate::state_paths::resolve()?.durable_file("audit.jsonl")
}

/// Read every record from `path`, in file order.
///
/// Missing file => empty vec. Every nonempty line must be a valid record. Silently
/// skipping malformed lines would make a damaged ledger look shorter but healthy.
fn read_all_at(path: &Path) -> Result<Vec<AuditRecord>, AuditReadError> {
    let contents = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(AuditReadError {
                broken_at: 0,
                message: format!("failed to read audit ledger: {e}"),
            });
        }
    };
    parse_records(&contents)
}

fn parse_records(contents: &str) -> Result<Vec<AuditRecord>, AuditReadError> {
    let mut records = Vec::new();
    for (physical_index, line) in contents.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let record = serde_json::from_str::<AuditRecord>(line).map_err(|e| AuditReadError {
            broken_at: records.len(),
            message: format!("malformed nonempty audit line {}: {e}", physical_index + 1),
        })?;
        records.push(record);
    }
    Ok(records)
}

fn marker_path(path: &Path) -> PathBuf {
    path.with_extension("initialized")
}

fn transaction_path(path: &Path) -> PathBuf {
    path.with_extension("transaction.json")
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn validate_anchor_shape(anchor: &LedgerAnchor) -> Result<(), String> {
    if anchor.version != ANCHOR_VERSION || !valid_hash(&anchor.tip_hash) {
        return Err("audit anchor has an unsupported format".to_string());
    }
    if anchor.count == 0 && anchor.tip_hash != GENESIS_PREV_HASH {
        return Err("audit anchor has an invalid genesis tip".to_string());
    }
    Ok(())
}

fn read_anchor(path: &Path) -> Result<Option<LedgerAnchor>, String> {
    let marker = marker_path(path);
    match std::fs::read(&marker) {
        Ok(contents) => {
            let anchor = serde_json::from_slice::<LedgerAnchor>(&contents)
                .map_err(|e| format!("audit initialization anchor is malformed: {e}"))?;
            if anchor.version != ANCHOR_VERSION {
                return Err("unsupported audit initialization anchor version".to_string());
            }
            validate_anchor_shape(&anchor)?;
            Ok(Some(anchor))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("failed to read audit initialization marker: {e}")),
    }
}

fn write_durable_json(path: &Path, bytes: &[u8], label: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|_| format!("unable to prepare local audit {label} storage"))?;
    }
    let tmp = path.with_extension(format!(
        "{}.tmp",
        path.extension()
            .and_then(|ext| ext.to_str())
            .unwrap_or("data")
    ));
    let mut file =
        File::create(&tmp).map_err(|_| format!("unable to create local audit {label}"))?;
    file.write_all(bytes)
        .and_then(|_| file.sync_data())
        .map_err(|_| format!("unable to persist local audit {label}"))?;
    drop(file);
    std::fs::rename(&tmp, path).map_err(|_| {
        let _ = std::fs::remove_file(&tmp);
        format!("unable to commit local audit {label}")
    })
}

fn write_anchor_value(path: &Path, anchor: &LedgerAnchor) -> Result<(), String> {
    validate_anchor_shape(anchor)?;
    let marker = marker_path(path);
    let bytes = serde_json::to_vec_pretty(anchor)
        .map_err(|_| "unable to serialize local audit anchor".to_string())?;
    write_durable_json(&marker, &bytes, "anchor")
}

fn read_transaction(path: &Path) -> Result<Option<AuditTransaction>, String> {
    let journal = transaction_path(path);
    let contents = match std::fs::read(&journal) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("unable to read audit recovery journal".to_string()),
    };
    let transaction = serde_json::from_slice::<AuditTransaction>(&contents)
        .map_err(|_| "audit recovery journal is malformed".to_string())?;
    if transaction.version != TRANSACTION_VERSION {
        return Err("audit recovery journal has an unsupported version".to_string());
    }
    if let Some(before) = &transaction.before_anchor {
        validate_anchor_shape(before)?;
        if before.count != transaction.before_count
            || before.tip_hash != transaction.before_tip_hash
        {
            return Err("audit recovery journal has an invalid predecessor anchor".to_string());
        }
    }
    if !valid_hash(&transaction.before_tip_hash) || !valid_hash(&transaction.before_sha256) {
        return Err("audit recovery journal has an unsupported format".to_string());
    }
    if !transaction.before_ledger_exists
        && (transaction.before_anchor.is_some()
            || transaction.before_count != 0
            || transaction.before_tip_hash != GENESIS_PREV_HASH
            || transaction.before_length != 0
            || transaction.before_sha256 != sha256_hex(&[]))
    {
        return Err("audit recovery journal has an invalid empty pre-image".to_string());
    }
    validate_anchor_shape(&transaction.after)?;
    if transaction.after.count != transaction.before_count + 1 {
        return Err("audit recovery journal has an invalid transition".to_string());
    }
    let line = transaction
        .record_line
        .strip_suffix('\n')
        .filter(|line| !line.contains('\n'))
        .ok_or_else(|| "audit recovery journal has an invalid record image".to_string())?;
    let record = serde_json::from_str::<AuditRecord>(line)
        .map_err(|_| "audit recovery journal has an invalid record image".to_string())?;
    if record.seq != transaction.before_count
        || record.prev_hash != transaction.before_tip_hash
        || record.hash != transaction.after.tip_hash
        || compute_hash(
            record.seq,
            record.ts,
            &record.actor,
            &record.action,
            &record.artifact_id,
            &record.detail,
            &record.prev_hash,
        ) != record.hash
    {
        return Err("audit recovery journal record does not match its transition".to_string());
    }
    Ok(Some(transaction))
}

fn write_transaction(path: &Path, transaction: &AuditTransaction) -> Result<(), String> {
    let bytes = serde_json::to_vec(transaction)
        .map_err(|_| "unable to serialize audit recovery journal".to_string())?;
    write_durable_json(&transaction_path(path), &bytes, "recovery journal")
}

fn remove_transaction(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(transaction_path(path)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err("unable to finalize audit recovery journal".to_string()),
    }
}

fn expected_tip(records: &[AuditRecord]) -> String {
    records
        .last()
        .map(|record| record.hash.clone())
        .unwrap_or_else(|| GENESIS_PREV_HASH.to_string())
}

fn validate_anchor(anchor: &LedgerAnchor, records: &[AuditRecord]) -> Result<(), String> {
    validate_anchor_shape(anchor)?;
    if anchor.count != records.len() as u64 || anchor.tip_hash != expected_tip(records) {
        return Err(format!(
            "audit ledger does not match its local anchor (expected {} records ending {}, found {} records ending {})",
            anchor.count,
            anchor.tip_hash,
            records.len(),
            expected_tip(records)
        ));
    }
    Ok(())
}

fn read_ledger_bytes(path: &Path) -> Result<Vec<u8>, String> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err("unable to read local audit ledger".to_string()),
    }
}

fn write_ledger_image(path: &Path, bytes: &[u8]) -> Result<(), String> {
    write_durable_json(path, bytes, "ledger image")
}

/// Resolve an interrupted append while holding AUDIT_APPEND_LOCK. A journal can only
/// name one predecessor and one successor, so recovery cannot silently adopt an
/// unexpected valid chain as a successful append.
fn recover_pending_at(path: &Path) -> Result<(), String> {
    let Some(transaction) = read_transaction(path)? else {
        return Ok(());
    };
    let bytes = read_ledger_bytes(path)?;
    let anchor = read_anchor(path)?;
    let before_matches = bytes.len() as u64 == transaction.before_length
        && sha256_hex(&bytes) == transaction.before_sha256
        && anchor.as_ref() == transaction.before_anchor.as_ref();
    if before_matches {
        return remove_transaction(path);
    }

    let before_length = usize::try_from(transaction.before_length)
        .map_err(|_| "audit recovery journal has an invalid pre-image length".to_string())?;
    let record_bytes = transaction.record_line.as_bytes();
    let is_intended_prefix = bytes.len() >= before_length
        && sha256_hex(&bytes[..before_length]) == transaction.before_sha256
        && bytes.len() - before_length <= record_bytes.len()
        && bytes[before_length..] == record_bytes[..bytes.len() - before_length];
    if is_intended_prefix && anchor.as_ref() == transaction.before_anchor.as_ref() {
        let mut completed = bytes[..before_length].to_vec();
        completed.extend_from_slice(record_bytes);
        write_ledger_image(path, &completed)?;
        if anchor.as_ref() != Some(&transaction.after) {
            write_anchor_value(path, &transaction.after)?;
        }
        return remove_transaction(path);
    }

    if bytes.len() == before_length + record_bytes.len()
        && is_intended_prefix
        && anchor.as_ref() == Some(&transaction.after)
    {
        return remove_transaction(path);
    }

    Err("audit recovery journal does not match the local ledger state".to_string())
}

fn append_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn lock_appends() -> MutexGuard<'static, ()> {
    match append_lock().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn with_append_lock<T>(read: impl FnOnce() -> T) -> T {
    let _guard = lock_appends();
    read()
}

/// Append one record to the chain at `path`, returning the record that was written.
///
/// `prev_hash` = the last record's `hash` (or genesis if empty); `seq` = current count;
/// `ts` = `now_unix()`. Creates parent dirs and the file as needed. Every append strictly
/// replays the ledger and checks its count/tip anchor before adding a record.
fn append_at(
    path: &Path,
    actor: &str,
    action: &str,
    artifact_id: Option<String>,
    detail: Option<String>,
) -> Result<AuditRecord, String> {
    append_at_inner(path, actor, action, artifact_id, detail, None)
}

fn append_at_inner(
    path: &Path,
    actor: &str,
    action: &str,
    artifact_id: Option<String>,
    detail: Option<String>,
    fault: Option<AppendFault>,
) -> Result<AuditRecord, String> {
    let _guard = lock_appends();

    recover_pending_at(path)?;

    let before_bytes = read_ledger_bytes(path)?;
    let ledger_exists = path.exists();
    let anchor = read_anchor(path)?;
    if anchor.is_some() && !ledger_exists {
        return Err(
            "audit ledger was previously initialized but its data file is missing".to_string(),
        );
    }

    let before_text = std::str::from_utf8(&before_bytes)
        .map_err(|_| "audit ledger is not valid UTF-8".to_string())?;
    let existing = parse_records(before_text).map_err(|e| e.message)?;
    if let Err(index) = verify_records(&existing) {
        return Err(format!("audit ledger is broken at record {index}"));
    }
    if !existing.is_empty() && !before_bytes.ends_with(b"\n") {
        return Err("audit ledger has an unterminated final JSONL record".to_string());
    }
    if let Some(anchor) = &anchor {
        validate_anchor(anchor, &existing)?;
    }
    let seq = existing.len() as u64;
    let prev_hash = expected_tip(&existing);
    let ts = now_unix();
    let hash = compute_hash(seq, ts, actor, action, &artifact_id, &detail, &prev_hash);

    let record = AuditRecord {
        seq,
        ts,
        actor: actor.to_string(),
        action: action.to_string(),
        artifact_id,
        detail,
        prev_hash: prev_hash.clone(),
        hash,
    };

    let after = LedgerAnchor {
        version: ANCHOR_VERSION,
        count: seq + 1,
        tip_hash: record.hash.clone(),
    };
    let line = serde_json::to_string(&record)
        .map_err(|_| "unable to serialize audit record".to_string())?;
    let record_line = format!("{line}\n");
    write_transaction(
        path,
        &AuditTransaction {
            version: TRANSACTION_VERSION,
            before_ledger_exists: ledger_exists,
            before_anchor: anchor,
            before_count: seq,
            before_tip_hash: prev_hash,
            before_length: before_bytes.len() as u64,
            before_sha256: sha256_hex(&before_bytes),
            after: after.clone(),
            record_line: record_line.clone(),
        },
    )?;
    if fault == Some(AppendFault::JournalSynced) {
        return Err("injected audit transaction interruption after journal sync".to_string());
    }

    if fault == Some(AppendFault::LedgerPrefixSynced) {
        let prefix_len = (record_line.len() / 2).max(1);
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|_| "unable to inject partial audit record".to_string())?;
        file.write_all(&record_line.as_bytes()[..prefix_len])
            .and_then(|_| file.sync_data())
            .map_err(|_| "unable to inject partial audit record".to_string())?;
        return Err("injected audit transaction interruption after record prefix sync".to_string());
    }
    let mut image = before_bytes;
    image.extend_from_slice(record_line.as_bytes());
    write_ledger_image(path, &image)?;
    if fault == Some(AppendFault::RecordSynced) {
        return Err("injected audit transaction interruption after record sync".to_string());
    }
    write_anchor_value(path, &after)?;
    if fault == Some(AppendFault::AnchorCommitted) {
        return Err("injected audit transaction interruption after anchor commit".to_string());
    }
    remove_transaction(path)?;
    if fault == Some(AppendFault::JournalCleaned) {
        return Err("injected audit transaction interruption after journal cleanup".to_string());
    }

    Ok(record)
}

/// Replay a slice of records and confirm the chain is intact.
///
/// For each record: (a) recompute its hash the SAME way `append` did and require it equals
/// the stored `hash`, and (b) require its `prev_hash` equals the previous record's stored
/// `hash` (genesis for index 0). Returns `Err(index)` at the FIRST broken link, `Ok(())`
/// if every link holds (vacuously Ok for an empty slice).
pub fn verify_records(records: &[AuditRecord]) -> Result<(), usize> {
    let mut expected_prev = GENESIS_PREV_HASH.to_string();
    for (index, record) in records.iter().enumerate() {
        if record.seq != index as u64 {
            return Err(index);
        }
        if record.prev_hash != expected_prev {
            return Err(index);
        }
        let recomputed = compute_hash(
            record.seq,
            record.ts,
            &record.actor,
            &record.action,
            &record.artifact_id,
            &record.detail,
            &record.prev_hash,
        );
        if recomputed != record.hash {
            return Err(index);
        }
        expected_prev = record.hash.clone();
    }
    Ok(())
}

// ---- Public API (default-path wrappers) -------------------------------------------------

/// Append one event to the audit log at the default path.
pub fn append(
    actor: &str,
    action: &str,
    artifact_id: Option<String>,
    detail: Option<String>,
) -> Result<AuditRecord, String> {
    let path = default_path()?;
    append_at(&path, actor, action, artifact_id, detail)
}

#[cfg(test)]
fn verify_chain_at(path: &Path) -> AuditVerification {
    audit_snapshot_at(path).verification
}

fn audit_snapshot_at(path: &Path) -> AuditLedgerSnapshot {
    let local_boundary = "Integrity covers the local ledger and count/tip anchor on this device; a same-admin attacker can replace or delete both.";
    if let Err(message) = recover_pending_at(path) {
        return broken_snapshot(
            path.exists() || marker_path(path).exists() || transaction_path(path).exists(),
            0,
            0,
            format!("Audit recovery is blocked: {message}. {local_boundary}"),
        );
    }
    let anchor = match read_anchor(path) {
        Ok(value) => value,
        Err(message) => {
            return broken_snapshot(
                path.exists() || marker_path(path).exists(),
                0,
                0,
                format!("{message}. {local_boundary}"),
            );
        }
    };

    if anchor.is_some() && !path.exists() {
        return broken_snapshot(
            true,
            0,
            0,
            format!("The initialized audit ledger data file is missing. {local_boundary}"),
        );
    }

    let records = match read_all_at(path) {
        Ok(records) => records,
        Err(error) => {
            return broken_snapshot(
                anchor.is_some() || path.exists(),
                error.broken_at,
                error.broken_at,
                format!("{}. {local_boundary}", error.message),
            );
        }
    };

    if let Err(index) = verify_records(&records) {
        return broken_snapshot(
            anchor.is_some() || path.exists(),
            records.len(),
            index,
            format!("Audit hash chain is broken at record {index}. {local_boundary}"),
        );
    }

    if let Some(anchor) = &anchor {
        if let Err(message) = validate_anchor(anchor, &records) {
            return broken_snapshot(
                true,
                records.len(),
                records.len(),
                format!("{message}. {local_boundary}"),
            );
        }
    }

    let initialized = anchor.is_some() || path.exists();
    let detail = if initialized {
        format!("Local audit hash chain is intact. {local_boundary}")
    } else {
        format!("Audit ledger has not been initialized yet. {local_boundary}")
    };
    let length = records.len();
    AuditLedgerSnapshot {
        records,
        verification: AuditVerification {
            initialized,
            length,
            broken_at: None,
            detail,
        },
    }
}

fn broken_snapshot(
    initialized: bool,
    length: usize,
    broken_at: usize,
    detail: String,
) -> AuditLedgerSnapshot {
    AuditLedgerSnapshot {
        records: Vec::new(),
        verification: AuditVerification {
            initialized,
            length,
            broken_at: Some(broken_at),
            detail,
        },
    }
}

/// Verify the default-path ledger and report initialization separately from integrity.
pub fn verify_chain() -> AuditVerification {
    read_snapshot().verification
}

/// Read the default ledger and its anchor once, then replay exactly that record vector.
pub fn read_snapshot() -> AuditLedgerSnapshot {
    // An append changes both the JSONL ledger and its count/tip anchor.  Holding
    // the append lock through both reads and verification prevents an in-process
    // reader from combining an old anchor with a new ledger (or vice versa).
    with_append_lock(|| match default_path() {
        Ok(path) => audit_snapshot_at(&path),
        Err(message) => broken_snapshot(false, 0, 0, message),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    /// A unique temp path so parallel test runs never collide.
    fn temp_log_path(tag: &str) -> PathBuf {
        let unique = format!("index_audit_test_{tag}_{}.jsonl", now_unix());
        std::env::temp_dir().join(unique)
    }

    fn cleanup(path: &Path) {
        let _ = std::fs::remove_file(path);
        let _ = std::fs::remove_file(marker_path(path));
        let _ = std::fs::remove_file(transaction_path(path));
        let _ = std::fs::remove_file(transaction_path(path).with_extension("json.tmp"));
        let _ = std::fs::remove_file(path.with_extension("jsonl.tmp"));
    }

    #[test]
    fn snapshot_read_lock_excludes_concurrent_append() {
        let held = lock_appends();
        let (attempting_tx, attempting_rx) = mpsc::channel();
        let (completed_tx, completed_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            attempting_tx.send(()).expect("announce attempt");
            with_append_lock(|| {
                completed_tx.send(()).expect("announce completion");
            });
        });

        attempting_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker starts before acquiring append lock");
        assert!(
            completed_rx
                .recv_timeout(Duration::from_millis(100))
                .is_err(),
            "a ledger snapshot/append body ran while append lock was held"
        );
        drop(held);
        completed_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker proceeds once append lock releases");
        worker.join().expect("worker joins");
    }

    #[test]
    fn append_three_then_verify_ok() {
        let path = temp_log_path("ok");
        cleanup(&path);

        let r0 =
            append_at(&path, "alice", "artifact.trust", Some("a1".into()), None).expect("append 0");
        let r1 = append_at(&path, "bob", "policy.update", None, Some("bumped".into()))
            .expect("append 1");
        let r2 = append_at(&path, "system", "scan.run", Some("a2".into()), None).expect("append 2");

        // seq increments, chain links forward.
        assert_eq!(r0.seq, 0);
        assert_eq!(r1.seq, 1);
        assert_eq!(r2.seq, 2);
        assert_eq!(r0.prev_hash, GENESIS_PREV_HASH);
        assert_eq!(r1.prev_hash, r0.hash);
        assert_eq!(r2.prev_hash, r1.hash);

        let all = read_all_at(&path).expect("read");
        assert_eq!(all.len(), 3);
        assert_eq!(verify_records(&all), Ok(()));

        cleanup(&path);
    }

    #[test]
    fn empty_chain_is_ok() {
        let records: Vec<AuditRecord> = Vec::new();
        assert_eq!(verify_records(&records), Ok(()));
    }

    #[test]
    fn genesis_prev_hash_is_64_hex_zeros() {
        // Locks the constant to the spec's `"0".repeat(64)` so a miscounted literal
        // can't silently diverge from what an external chain validator expects.
        assert_eq!(GENESIS_PREV_HASH.len(), 64);
        assert!(GENESIS_PREV_HASH.chars().all(|c| c == '0'));
    }

    #[test]
    fn tampered_middle_record_breaks_at_that_index() {
        let path = temp_log_path("tamper");
        cleanup(&path);

        let _ = append_at(&path, "alice", "a0", None, None).expect("append 0");
        let _ = append_at(&path, "bob", "a1", None, None).expect("append 1");
        let _ = append_at(&path, "carol", "a2", None, None).expect("append 2");

        let mut all = read_all_at(&path).expect("read");
        assert_eq!(all.len(), 3);
        assert_eq!(verify_records(&all), Ok(()));

        // Hand-tamper the middle record's action in the in-memory vec. Its stored `hash`
        // no longer matches the recomputed one, so the replay must break at index 1.
        all[1].action = "a1-TAMPERED".to_string();
        assert_eq!(verify_records(&all), Err(1));

        cleanup(&path);
    }

    #[test]
    fn reordered_records_break_the_chain() {
        let path = temp_log_path("reorder");
        cleanup(&path);

        let _ = append_at(&path, "alice", "a0", None, None).expect("append 0");
        let _ = append_at(&path, "bob", "a1", None, None).expect("append 1");

        let mut all = read_all_at(&path).expect("read");
        assert_eq!(all.len(), 2);
        all.swap(0, 1);
        // The new first record's prev_hash != genesis, so it breaks at index 0.
        assert_eq!(verify_records(&all), Err(0));

        cleanup(&path);
    }

    #[test]
    fn concurrent_appends_never_fork_the_chain() {
        // Eight threads race one append each through the process-wide lock; a fork
        // (two records claiming the same prev_hash) would break verify at that index.
        let path = temp_log_path("concurrent");
        cleanup(&path);

        let mut handles = Vec::new();
        for i in 0..8 {
            let p = path.clone();
            handles.push(std::thread::spawn(move || {
                append_at(&p, "user", &format!("action-{i}"), None, None)
                    .expect("concurrent append")
            }));
        }
        for h in handles {
            h.join().expect("thread join");
        }

        let all = read_all_at(&path).expect("read");
        assert_eq!(all.len(), 8);
        assert_eq!(verify_records(&all), Ok(()));
        // Sequences are exactly 0..8 with no duplicates.
        let mut seqs: Vec<u64> = all.iter().map(|r| r.seq).collect();
        seqs.sort_unstable();
        assert_eq!(seqs, (0..8).collect::<Vec<u64>>());

        cleanup(&path);
    }

    #[test]
    fn established_ledger_deletion_is_broken_not_new_genesis() {
        let path = temp_log_path("resync");
        cleanup(&path);

        let _ = append_at(&path, "alice", "a0", None, None).expect("append 0");
        let _ = append_at(&path, "bob", "a1", None, None).expect("append 1");
        std::fs::remove_file(&path).expect("delete log");

        let verification = verify_chain_at(&path);
        assert!(verification.initialized);
        assert_eq!(verification.broken_at, Some(0));
        assert!(verification.detail.contains("data file is missing"));
        assert!(append_at(&path, "carol", "a2", None, None).is_err());

        cleanup(&path);
    }

    #[test]
    fn uninitialized_ledger_is_intact_but_distinct_from_initialized() {
        let path = temp_log_path("uninitialized");
        cleanup(&path);

        let verification = verify_chain_at(&path);
        assert!(!verification.initialized);
        assert_eq!(verification.length, 0);
        assert_eq!(verification.broken_at, None);
        assert!(verification.detail.contains("not been initialized"));
        assert!(verification.detail.contains("same-admin attacker"));

        cleanup(&path);
    }

    #[test]
    fn malformed_nonempty_line_breaks_verification() {
        let path = temp_log_path("malformed");
        cleanup(&path);
        let _ = append_at(&path, "alice", "a0", None, None).expect("append");
        let mut file = OpenOptions::new().append(true).open(&path).expect("open");
        writeln!(file, "{{ definitely-not-json").expect("write corruption");

        let verification = verify_chain_at(&path);
        assert!(verification.initialized);
        assert_eq!(verification.length, 1);
        assert_eq!(verification.broken_at, Some(1));
        assert!(verification
            .detail
            .contains("malformed nonempty audit line"));
        assert!(read_all_at(&path).is_err());
        let snapshot = audit_snapshot_at(&path);
        assert!(
            snapshot.records.is_empty(),
            "broken data is never returned as audit history"
        );
        assert_eq!(snapshot.verification.broken_at, Some(1));

        cleanup(&path);
    }

    #[test]
    fn valid_looking_tail_truncation_breaks_anchor_check() {
        let path = temp_log_path("tail-truncation");
        cleanup(&path);
        let _ = append_at(&path, "alice", "a0", None, None).expect("append 0");
        let _ = append_at(&path, "bob", "a1", None, None).expect("append 1");
        let contents = std::fs::read_to_string(&path).expect("read");
        let first = contents.lines().next().expect("first line");
        std::fs::write(&path, format!("{first}\n")).expect("truncate valid tail");

        let verification = verify_chain_at(&path);
        assert!(verification.initialized);
        assert_eq!(verification.length, 1);
        assert_eq!(verification.broken_at, Some(1));
        assert!(verification
            .detail
            .contains("does not match its local anchor"));
        assert!(append_at(&path, "carol", "a2", None, None).is_err());
        let snapshot = audit_snapshot_at(&path);
        assert!(
            snapshot.records.is_empty(),
            "anchor mismatch must not expose partial records"
        );
        assert_eq!(snapshot.verification.broken_at, Some(1));

        cleanup(&path);
    }

    #[test]
    fn unterminated_final_record_is_rejected_before_wal_or_mutation() {
        let path = temp_log_path("unterminated-tail");
        cleanup(&path);
        append_at(&path, "alice", "before", None, None).expect("seed append");

        let mut ledger = std::fs::read(&path).expect("read ledger");
        assert_eq!(ledger.pop(), Some(b'\n'));
        std::fs::write(&path, &ledger).expect("remove terminal newline");
        let anchor = std::fs::read(marker_path(&path)).expect("read anchor");

        let error = append_at(&path, "bob", "must-not-append", None, None)
            .expect_err("unterminated ledger must not be extended");
        assert!(error.contains("unterminated final JSONL record"));
        assert_eq!(std::fs::read(&path).expect("ledger unchanged"), ledger);
        assert_eq!(
            std::fs::read(marker_path(&path)).expect("anchor unchanged"),
            anchor
        );
        assert!(
            !transaction_path(&path).exists(),
            "WAL is not created for a rejected preimage"
        );

        cleanup(&path);
    }

    #[test]
    fn interrupted_append_recovers_at_each_durable_transaction_boundary() {
        let cases = [
            (AppendFault::JournalSynced, 1),
            (AppendFault::LedgerPrefixSynced, 2),
            (AppendFault::RecordSynced, 2),
            (AppendFault::AnchorCommitted, 2),
            (AppendFault::JournalCleaned, 2),
        ];

        for (fault, expected_length) in cases {
            let path = temp_log_path(&format!("recover-{fault:?}"));
            cleanup(&path);
            append_at(&path, "alice", "before", None, None).expect("seed append");

            append_at_inner(&path, "bob", "interrupted", None, None, Some(fault))
                .expect_err("injected interruption must be visible to the caller");
            assert!(
                transaction_path(&path).exists() || fault == AppendFault::JournalCleaned,
                "only cleanup may leave no recovery journal"
            );
            if fault == AppendFault::LedgerPrefixSynced {
                let partial = std::fs::read_to_string(&path).expect("read partial ledger");
                assert!(
                    !partial.ends_with('\n'),
                    "fault must leave a prefix, not a complete JSONL record"
                );
            }

            let recovered = audit_snapshot_at(&path);
            assert_eq!(recovered.verification.broken_at, None, "fault={fault:?}");
            assert_eq!(recovered.records.len(), expected_length, "fault={fault:?}");
            assert!(
                !transaction_path(&path).exists(),
                "recovery finalizes its journal, fault={fault:?}"
            );
            let replay = audit_snapshot_at(&path);
            assert_eq!(replay.verification.broken_at, None, "fault={fault:?}");
            assert_eq!(
                replay.records.len(),
                recovered.records.len(),
                "recovery is idempotent"
            );
            assert_eq!(
                expected_tip(&replay.records),
                expected_tip(&recovered.records),
                "recovery is idempotent"
            );

            cleanup(&path);
        }
    }

    #[test]
    fn first_append_can_roll_back_from_a_pre_record_journal() {
        let path = temp_log_path("first-append-recovery");
        cleanup(&path);

        append_at_inner(
            &path,
            "alice",
            "interrupted-first",
            None,
            None,
            Some(AppendFault::JournalSynced),
        )
        .expect_err("interruption");
        let recovered = audit_snapshot_at(&path);
        assert_eq!(recovered.verification.broken_at, None);
        assert!(!recovered.verification.initialized);
        assert!(recovered.records.is_empty());
        assert!(
            !marker_path(&path).exists(),
            "WAL precedes the first anchor"
        );
        assert!(!transaction_path(&path).exists());

        cleanup(&path);
    }

    #[test]
    fn pending_journal_never_accepts_a_tampered_or_corrupt_ledger() {
        let path = temp_log_path("journal-tamper");
        cleanup(&path);
        append_at(&path, "alice", "before", None, None).expect("seed append");
        append_at_inner(
            &path,
            "bob",
            "interrupted",
            None,
            None,
            Some(AppendFault::RecordSynced),
        )
        .expect_err("interruption");

        let contents = std::fs::read_to_string(&path).expect("read ledger");
        std::fs::write(&path, contents.replacen("\"bob\"", "\"eve\"", 1)).expect("tamper ledger");
        let snapshot = audit_snapshot_at(&path);
        assert!(snapshot.records.is_empty());
        assert_eq!(snapshot.verification.broken_at, Some(0));
        assert!(snapshot.verification.detail.contains("recovery is blocked"));
        assert!(
            transaction_path(&path).exists(),
            "ambiguous journal is retained"
        );
        assert!(append_at(&path, "carol", "blocked", None, None).is_err());

        cleanup(&path);
    }

    #[test]
    fn pending_journal_rejects_a_tampered_partial_tail() {
        let path = temp_log_path("partial-tail-tamper");
        cleanup(&path);
        append_at(&path, "alice", "before", None, None).expect("seed append");
        append_at_inner(
            &path,
            "bob",
            "interrupted",
            None,
            None,
            Some(AppendFault::LedgerPrefixSynced),
        )
        .expect_err("interruption");

        let mut bytes = std::fs::read(&path).expect("read partial ledger");
        let last = bytes.last_mut().expect("prefix is not empty");
        *last = last.wrapping_add(1);
        std::fs::write(&path, bytes).expect("tamper partial tail");
        let snapshot = audit_snapshot_at(&path);
        assert!(snapshot.records.is_empty());
        assert_eq!(snapshot.verification.broken_at, Some(0));
        assert!(snapshot.verification.detail.contains("recovery is blocked"));
        assert!(
            transaction_path(&path).exists(),
            "ambiguous journal is retained"
        );

        cleanup(&path);
    }

    #[test]
    fn malformed_recovery_journal_fails_closed() {
        let path = temp_log_path("malformed-journal");
        cleanup(&path);
        std::fs::write(transaction_path(&path), b"not json").expect("write journal");

        let snapshot = audit_snapshot_at(&path);
        assert!(snapshot.records.is_empty());
        assert_eq!(snapshot.verification.broken_at, Some(0));
        assert!(snapshot
            .verification
            .detail
            .contains("recovery journal is malformed"));
        assert!(append_at(&path, "alice", "blocked", None, None).is_err());

        cleanup(&path);
    }

    #[test]
    fn same_length_external_rewrite_blocks_the_next_append() {
        let path = temp_log_path("same-length-rewrite");
        cleanup(&path);
        let _ = append_at(&path, "alice", "a0", None, None).expect("append 0");
        let original = std::fs::read_to_string(&path).expect("read");
        let tampered = original.replacen("\"alice\"", "\"carol\"", 1);
        assert_eq!(tampered.len(), original.len());
        std::fs::write(&path, tampered).expect("rewrite at identical length");

        let error =
            append_at(&path, "bob", "a1", None, None).expect_err("tamper must block append");
        assert!(error.contains("broken at record 0"), "got: {error}");

        cleanup(&path);
    }

    #[test]
    fn sequence_gap_breaks_at_the_bad_record() {
        let path = temp_log_path("sequence");
        cleanup(&path);
        let _ = append_at(&path, "alice", "a0", None, None).expect("append 0");
        let _ = append_at(&path, "bob", "a1", None, None).expect("append 1");
        let mut all = read_all_at(&path).expect("read");
        all[1].seq = 7;
        assert_eq!(verify_records(&all), Err(1));
        cleanup(&path);
    }

    #[test]
    fn serde_uses_camel_case_for_artifact_id() {
        let record = AuditRecord {
            seq: 0,
            ts: 1,
            actor: "a".into(),
            action: "b".into(),
            artifact_id: Some("x".into()),
            detail: None,
            prev_hash: GENESIS_PREV_HASH.into(),
            hash: "deadbeef".into(),
        };
        let json = serde_json::to_string(&record).expect("serialize");
        assert!(json.contains("\"artifactId\":\"x\""), "got: {json}");
        assert!(json.contains("\"prevHash\""), "got: {json}");
    }
}
