// @agent-context: GOVERN IPC surface — team policy, artifact vetting / denying, and the
// tamper-evident audit log. Every mutating action writes one chained audit record before
// returning, so a security lead can replay an intact, tamper-evident history.

use std::collections::HashSet;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, OnceLock};

use serde::{Deserialize, Serialize};

use crate::govern::audit::{self, AuditRecord};
use crate::models::policy::{self as policy_model, Enforcement, TeamPolicy};
use crate::models::security::VerdictLevel;
use crate::util::sha256_hex;

fn mutation_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn lock_mutations() -> MutexGuard<'static, ()> {
    match mutation_lock().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Where the vetted-artifact id set is persisted (sibling of config.json / policy.json).
fn vetted_path() -> Result<PathBuf, String> {
    crate::state_paths::resolve()?.durable_file("vetted.json")
}

fn load_vetted_checked() -> Result<HashSet<String>, String> {
    let path = vetted_path()?;
    load_vetted_checked_at(&path)
}

fn load_vetted_checked_at(path: &std::path::Path) -> Result<HashSet<String>, String> {
    if vetted_transaction_path(path).exists() {
        return Err("vetted recovery journal is still pending".to_string());
    }
    let anchor = read_vetted_anchor(path)?;
    let contents = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && anchor.is_none() => {
            return Ok(HashSet::new());
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(
                "vetted state was previously initialized but vetted.json is missing".to_string(),
            );
        }
        Err(e) => return Err(format!("failed to read vetted state: {e}")),
    };
    let ids: Vec<String> = serde_json::from_str(&contents)
        .map_err(|e| format!("vetted state is corrupt and blocks Govern mutations: {e}"))?;
    let set = validate_vetted(ids.into_iter().collect())?;
    if let Some(anchor) = &anchor {
        validate_vetted_anchor(anchor, &set)?;
    } else {
        write_vetted_anchor(path, &set)?;
    }
    Ok(set)
}

fn validate_vetted(vetted: HashSet<String>) -> Result<HashSet<String>, String> {
    let mut invalid = Vec::new();
    let mut normalized = HashSet::new();
    for id in vetted {
        match policy_model::normalize_artifact_id(&id) {
            Ok(canonical) if canonical == id => {
                normalized.insert(canonical);
            }
            Ok(canonical) => invalid.push(format!("{id} (canonical: {canonical})")),
            Err(_) => invalid.push(id),
        }
    }
    invalid.sort();
    if invalid.is_empty() {
        Ok(normalized)
    } else {
        Err(format!(
            "legacy invalid ids block Govern until migrated from vetted.json: {}",
            invalid.join(", ")
        ))
    }
}

/// pub(crate) test seam mirroring config::load_from: an explicit path, total behavior.
#[cfg(test)]
pub(crate) fn load_vetted_at(path: &std::path::Path) -> HashSet<String> {
    if let Ok(bytes) = std::fs::read(vetted_transaction_path(path)) {
        if let Ok(transaction) = serde_json::from_slice::<VettedTransaction>(&bytes) {
            return transaction.before.into_iter().collect();
        }
        // A corrupt recovery journal means the committed state is ambiguous. Empty is
        // the fail-closed choice for scanner evaluation; Govern commands return an error.
        return HashSet::new();
    }
    let set = match std::fs::read_to_string(path) {
        Ok(s) => serde_json::from_str::<Vec<String>>(&s)
            .map(|v| v.into_iter().collect())
            .unwrap_or_default(),
        Err(_) => HashSet::new(),
    };
    match read_vetted_anchor(path) {
        Ok(Some(anchor)) if validate_vetted_anchor(&anchor, &set).is_ok() => set,
        Ok(None) if path.exists() => set,
        _ => HashSet::new(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VettedTransaction {
    version: u8,
    transaction_id: String,
    mutation_id: String,
    actor: String,
    action: String,
    artifact_id: Option<String>,
    removed_invalid_demo_ids: Vec<String>,
    before_sha256: String,
    after_sha256: String,
    before: Vec<String>,
    after: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct VettedAnchor {
    version: u8,
    count: u64,
    sha256: String,
}

fn vetted_anchor_path(path: &std::path::Path) -> PathBuf {
    path.with_extension("initialized")
}

fn vetted_hash(set: &HashSet<String>) -> Result<String, String> {
    let values = sorted_vetted(set);
    let bytes = serde_json::to_vec(&values).map_err(|e| e.to_string())?;
    Ok(sha256_hex(&bytes))
}

fn read_vetted_anchor(path: &std::path::Path) -> Result<Option<VettedAnchor>, String> {
    match std::fs::read(vetted_anchor_path(path)) {
        Ok(bytes) => {
            let anchor: VettedAnchor = serde_json::from_slice(&bytes)
                .map_err(|e| format!("vetted state anchor is malformed: {e}"))?;
            if anchor.version != 1 {
                return Err(format!(
                    "unsupported vetted state anchor version {}",
                    anchor.version
                ));
            }
            Ok(Some(anchor))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("failed to read vetted state anchor: {e}")),
    }
}

fn write_vetted_anchor(path: &std::path::Path, set: &HashSet<String>) -> Result<(), String> {
    let anchor_path = vetted_anchor_path(path);
    let anchor = VettedAnchor {
        version: 1,
        count: set.len() as u64,
        sha256: vetted_hash(set)?,
    };
    let bytes = serde_json::to_vec_pretty(&anchor).map_err(|e| e.to_string())?;
    let tmp = anchor_path.with_extension("initialized.tmp");
    let mut file = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
    file.write_all(&bytes).map_err(|e| e.to_string())?;
    file.sync_data().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &anchor_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

fn validate_vetted_anchor(anchor: &VettedAnchor, set: &HashSet<String>) -> Result<(), String> {
    let actual_hash = vetted_hash(set)?;
    if anchor.count != set.len() as u64 || anchor.sha256 != actual_hash {
        return Err(format!(
            "vetted state does not match its local anchor (expected {} ids ending {}, found {} ids ending {})",
            anchor.count,
            anchor.sha256,
            set.len(),
            actual_hash
        ));
    }
    Ok(())
}

fn vetted_transaction_path(path: &std::path::Path) -> PathBuf {
    path.with_extension("transaction.json")
}

fn write_vetted_transaction(
    path: &std::path::Path,
    transaction: &VettedTransaction,
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let json = serde_json::to_vec_pretty(transaction).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    let mut file = std::fs::File::create(&tmp).map_err(|e| e.to_string())?;
    file.write_all(&json).map_err(|e| e.to_string())?;
    file.sync_data().map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

fn sorted_vetted(set: &HashSet<String>) -> Vec<String> {
    let mut values: Vec<String> = set.iter().cloned().collect();
    values.sort();
    values
}

fn recover_vetted_pending_at<F>(path: &std::path::Path, mut append_audit: F) -> Result<(), String>
where
    F: FnMut(&str, &str, Option<String>, Option<String>) -> Result<(), String>,
{
    let journal_path = vetted_transaction_path(path);
    let bytes = match std::fs::read(&journal_path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("failed to read vetted recovery journal: {e}")),
    };
    let transaction: VettedTransaction = serde_json::from_slice(&bytes)
        .map_err(|e| format!("failed to parse vetted recovery journal: {e}"))?;
    if transaction.version != 1 {
        return Err(format!(
            "unsupported vetted recovery journal version {}",
            transaction.version
        ));
    }
    let before: HashSet<String> = transaction.before.iter().cloned().collect();
    let after: HashSet<String> = transaction.after.iter().cloned().collect();
    if let Some(anchor) = read_vetted_anchor(path)? {
        let matches_before = validate_vetted_anchor(&anchor, &before).is_ok();
        let matches_after = validate_vetted_anchor(&anchor, &after).is_ok();
        if !matches_before && !matches_after {
            return Err(
                "vetted recovery journal does not match the anchored state on disk".to_string(),
            );
        }
    }
    save_vetted_at(path, &before)?;
    let detail = serde_json::json!({
        "mutationId": &transaction.mutation_id,
        "transactionId": &transaction.transaction_id,
        "beforeSha256": &transaction.before_sha256,
        "afterSha256": &transaction.after_sha256,
        "changedFields": ["vetted"],
        "removedInvalidDemoIds": &transaction.removed_invalid_demo_ids,
        "result": "rolled-back-during-recovery"
    })
    .to_string();
    append_audit(
        "system",
        "vetted-recovery-rollback",
        transaction.artifact_id,
        Some(detail),
    )?;
    std::fs::remove_file(&journal_path)
        .map_err(|e| format!("failed to remove vetted recovery journal: {e}"))
}

fn recover_vetted_pending() -> Result<(), String> {
    let path = vetted_path()?;
    recover_vetted_pending_at(&path, |actor, action, artifact_id, detail| {
        audit::append(actor, action, artifact_id, detail).map(|_| ())
    })
}

struct VettedAuditMutation<'a> {
    mutation_id: &'a str,
    actor: &'a str,
    action: &'a str,
    artifact_id: Option<&'a str>,
    removed_invalid_demo_ids: &'a [String],
    before_sha256: &'a str,
    after_sha256: &'a str,
}

fn commit_vetted_with_audit_at<F>(
    path: &std::path::Path,
    before: &HashSet<String>,
    after: &HashSet<String>,
    mutation: &VettedAuditMutation<'_>,
    mut append_audit: F,
) -> Result<(), String>
where
    F: FnMut(&str, &str, Option<String>, Option<String>) -> Result<(), String>,
{
    let transaction_id = sha256_hex(
        format!(
            "{}|{}|{}|{}|{}",
            serde_json::to_string(&sorted_vetted(before)).map_err(|e| e.to_string())?,
            serde_json::to_string(&sorted_vetted(after)).map_err(|e| e.to_string())?,
            mutation.mutation_id,
            mutation.action,
            mutation.artifact_id.unwrap_or("")
        )
        .as_bytes(),
    );
    let journal_path = vetted_transaction_path(path);
    let transaction = VettedTransaction {
        version: 1,
        transaction_id: transaction_id.clone(),
        mutation_id: mutation.mutation_id.to_string(),
        actor: mutation.actor.to_string(),
        action: mutation.action.to_string(),
        artifact_id: mutation.artifact_id.map(str::to_string),
        removed_invalid_demo_ids: mutation.removed_invalid_demo_ids.to_vec(),
        before_sha256: mutation.before_sha256.to_string(),
        after_sha256: mutation.after_sha256.to_string(),
        before: sorted_vetted(before),
        after: sorted_vetted(after),
    };
    write_vetted_transaction(&journal_path, &transaction)?;
    save_vetted_at(path, after)?;
    let detail = serde_json::json!({
        "mutationId": mutation.mutation_id,
        "transactionId": transaction_id,
        "beforeSha256": mutation.before_sha256,
        "afterSha256": mutation.after_sha256,
        "changedFields": ["vetted"],
        "removedInvalidDemoIds": mutation.removed_invalid_demo_ids,
        "result": "committed"
    })
    .to_string();
    if let Err(audit_error) = append_audit(
        mutation.actor,
        mutation.action,
        mutation.artifact_id.map(str::to_string),
        Some(detail),
    ) {
        let rollback = save_vetted_at(path, before);
        let rollback_detail = serde_json::json!({
            "mutationId": mutation.mutation_id,
            "transactionId": transaction.transaction_id,
            "beforeSha256": mutation.before_sha256,
            "afterSha256": mutation.after_sha256,
            "changedFields": ["vetted"],
            "removedInvalidDemoIds": mutation.removed_invalid_demo_ids,
            "result": "rolled-back"
        })
        .to_string();
        let rollback_audit = append_audit(
            "system",
            "vetted-change-rollback",
            mutation.artifact_id.map(str::to_string),
            Some(rollback_detail),
        );
        if rollback.is_ok() && rollback_audit.is_ok() {
            let _ = std::fs::remove_file(&journal_path);
        }
        return Err(format!(
            "audit append failed; vetted state rollback result={rollback:?}, recovery audit result={rollback_audit:?}: {audit_error}"
        ));
    }
    std::fs::remove_file(&journal_path)
        .map_err(|e| format!("failed to remove vetted recovery journal: {e}"))
}

fn commit_vetted_with_audit(
    before: &HashSet<String>,
    after: &HashSet<String>,
    mutation: &VettedAuditMutation<'_>,
) -> Result<(), String> {
    let path = vetted_path()?;
    commit_vetted_with_audit_at(
        &path,
        before,
        after,
        mutation,
        |actor, action, artifact_id, detail| {
            audit::append(actor, action, artifact_id, detail).map(|_| ())
        },
    )
}

/// pub(crate) test seam: sorted, atomic (temp file + rename) persist to an explicit path.
pub(crate) fn save_vetted_at(path: &std::path::Path, set: &HashSet<String>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut list: Vec<&String> = set.iter().collect();
    list.sort();
    let json = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())?;
    // Atomic write: temp file + rename, so crash mid-write cannot corrupt vetted set.
    let tmp = path.with_extension("json.tmp");
    let write_result = (|| -> Result<(), std::io::Error> {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(json.as_bytes())?;
        file.sync_data()
    })();
    write_result.map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })?;
    write_vetted_anchor(path, set)
}

fn with_govern_mutation_lock<T>(read: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let _guard = lock_mutations();
    read()
}

/// Validate an artifact id is well-formed (prevents injection into the audit log).
fn validate_mutation_id(id: &str) -> Result<String, String> {
    let normalized = id.trim();
    if !(8..=128).contains(&normalized.len()) {
        return Err("mutation id must be between 8 and 128 bytes".to_string());
    }
    if !normalized
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':' | b'.'))
    {
        return Err("mutation id contains unsupported characters".to_string());
    }
    Ok(normalized.to_string())
}

/// Audit-chain health, surfaced to the CISO panel.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditStatus {
    pub intact: bool,
    pub broken_at: Option<u64>,
    pub length: u64,
    pub initialized: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MutationProof {
    pub expected_revision: String,
    pub mutation_id: String,
    #[serde(default)]
    pub confirm_weakening: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PolicyMutationRequest {
    pub policy: TeamPolicy,
    #[serde(flatten)]
    pub proof: MutationProof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactMutationRequest {
    pub artifact_id: String,
    #[serde(flatten)]
    pub proof: MutationProof,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernPolicySnapshot {
    pub policy: TeamPolicy,
    pub vetted: Vec<String>,
    pub revision: String,
}

/// Read model for the entire Govern screen. The audit ledger is read and
/// verified once, so policy state and audit status arrive as one coherent snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GovernSnapshot {
    pub policy: TeamPolicy,
    pub vetted: Vec<String>,
    pub revision: String,
    pub audit: Vec<AuditRecord>,
    pub status: AuditStatus,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyAuditDetail<'a> {
    mutation_id: &'a str,
    transaction_id: &'a str,
    before_sha256: &'a str,
    after_sha256: &'a str,
    changed_fields: &'a [&'static str],
    result: &'a str,
}

fn snapshot_from(
    policy: TeamPolicy,
    vetted: HashSet<String>,
) -> Result<GovernPolicySnapshot, String> {
    let policy = policy_model::normalize_and_validate(policy)?;
    let mut vetted: Vec<String> = vetted.into_iter().collect();
    vetted.sort();
    let canonical = serde_json::to_vec(&(&policy, &vetted))
        .map_err(|e| format!("failed to serialize govern state revision: {e}"))?;
    Ok(GovernPolicySnapshot {
        policy,
        vetted,
        revision: sha256_hex(&canonical),
    })
}

fn migrate_legacy_vetted_demo_ids_at<F>(
    path: &std::path::Path,
    policy: &TeamPolicy,
    mut append_audit: F,
) -> Result<bool, String>
where
    F: FnMut(&str, &str, Option<String>, Option<String>) -> Result<(), String>,
{
    let anchor = read_vetted_anchor(path)?;
    let contents = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && anchor.is_none() => {
            return Ok(false);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(
                "vetted state was previously initialized but vetted.json is missing".to_string(),
            );
        }
        Err(e) => return Err(format!("failed to read vetted state for migration: {e}")),
    };
    let ids: Vec<String> = serde_json::from_str(&contents)
        .map_err(|e| format!("vetted state is corrupt and blocks migration: {e}"))?;
    let before: HashSet<String> = ids.into_iter().collect();
    if let Some(anchor) = &anchor {
        validate_vetted_anchor(anchor, &before)?;
    }

    let mut removed: Vec<String> = before
        .iter()
        .filter(|id| id.trim().to_ascii_lowercase().starts_with("index-demo:"))
        .cloned()
        .collect();
    removed.sort();
    if removed.is_empty() {
        if anchor.is_none() {
            write_vetted_anchor(path, &before)?;
        }
        return Ok(false);
    }

    let after: HashSet<String> = before
        .iter()
        .filter(|id| !id.trim().to_ascii_lowercase().starts_with("index-demo:"))
        .cloned()
        .collect();
    let after = validate_vetted(after)?;
    let before_bytes = serde_json::to_vec(&(policy, sorted_vetted(&before)))
        .map_err(|e| format!("failed to hash legacy vetted state: {e}"))?;
    let before_revision = sha256_hex(&before_bytes);
    let after_revision = snapshot_from(policy.clone(), after.clone())?.revision;
    let mutation_id = format!("system-vetted-demo-{}", &before_revision[..16]);

    commit_vetted_with_audit_at(
        path,
        &before,
        &after,
        &VettedAuditMutation {
            mutation_id: &mutation_id,
            actor: "system",
            action: "vetted-demo-migration",
            artifact_id: None,
            removed_invalid_demo_ids: &removed,
            before_sha256: &before_revision,
            after_sha256: &after_revision,
        },
        |actor, action, artifact_id, detail| append_audit(actor, action, artifact_id, detail),
    )?;
    Ok(true)
}

fn migrate_legacy_vetted_demo_ids(policy: &TeamPolicy) -> Result<(), String> {
    let path = vetted_path()?;
    migrate_legacy_vetted_demo_ids_at(&path, policy, |actor, action, artifact_id, detail| {
        audit::append(actor, action, artifact_id, detail).map(|_| ())
    })
    .map(|_| ())
}

/// The complete policy state can recover an interrupted transaction or migrate a
/// legacy record and append audit evidence.  Every caller must therefore run it
/// inside GOVERN_MUTATION_LOCK, before any possible audit append.
fn current_govern_state() -> Result<(TeamPolicy, HashSet<String>), String> {
    recover_vetted_pending()?;
    let policy = policy_model::load_policy()?;
    migrate_legacy_vetted_demo_ids(&policy)?;
    Ok((policy, load_vetted_checked()?))
}

fn current_snapshot() -> Result<GovernPolicySnapshot, String> {
    let (policy, vetted) = current_govern_state()?;
    snapshot_from(policy, vetted)
}

/// Load the policy inputs needed by TRUST scanning without holding the GOVERN
/// lock during the filesystem traversal.  This encloses only the stateful
/// recovery/migration read, so its potential audit append shares the same
/// GOVERN_MUTATION_LOCK ordering as screen snapshots and mutations.
pub(crate) fn load_policy_state_for_scan() -> Result<(TeamPolicy, HashSet<String>), String> {
    with_govern_mutation_lock(current_govern_state)
}

fn threshold_rank(level: VerdictLevel) -> u8 {
    match level {
        VerdictLevel::Green => 0,
        VerdictLevel::Yellow => 1,
        VerdictLevel::Red => 2,
        VerdictLevel::NotScanned => 3,
    }
}

fn policy_weakens(before: &TeamPolicy, after: &TeamPolicy) -> bool {
    (before.enforcement == Enforcement::Advisory && after.enforcement == Enforcement::Off)
        || threshold_rank(after.quarantine_at) > threshold_rank(before.quarantine_at)
        || before
            .denylist
            .iter()
            .any(|id| !after.denylist.contains(id))
        || after
            .allowlist
            .iter()
            .any(|id| !before.allowlist.contains(id))
}

fn authorize_mutation(
    proof: &MutationProof,
    current_revision: &str,
    weakening: bool,
) -> Result<String, String> {
    let mutation_id = validate_mutation_id(&proof.mutation_id)?;
    if proof.expected_revision != current_revision {
        return Err(format!(
            "stale govern state: expected revision {}, current revision {current_revision}",
            proof.expected_revision
        ));
    }
    if weakening && !proof.confirm_weakening {
        return Err("explicit confirmation is required for this policy weakening".to_string());
    }
    let audit_snapshot = audit::read_snapshot();
    if audit_snapshot.verification.broken_at.is_some() {
        return Err(format!(
            "audit ledger integrity check blocks mutation: {}",
            audit_snapshot.verification.detail
        ));
    }
    for record in audit_snapshot.records {
        let duplicate = record
            .detail
            .as_deref()
            .and_then(|detail| serde_json::from_str::<serde_json::Value>(detail).ok())
            .and_then(|value| {
                value
                    .get("mutationId")
                    .and_then(serde_json::Value::as_str)
                    .map(|seen| seen == mutation_id)
            })
            .unwrap_or(false);
        if duplicate {
            return Err(format!("mutation id has already been used: {mutation_id}"));
        }
    }
    Ok(mutation_id)
}

#[tauri::command]
pub fn get_policy() -> Result<GovernPolicySnapshot, String> {
    with_govern_mutation_lock(current_snapshot)
}

#[tauri::command]
pub fn get_govern_snapshot() -> Result<GovernSnapshot, String> {
    // Keep policy/vetted state and audit state on the same side of every Govern
    // mutation. The nested audit read takes AUDIT_APPEND_LOCK, preserving the only
    // allowed lock order: GOVERN_MUTATION_LOCK first.
    with_govern_mutation_lock(|| {
        let policy_snapshot = current_snapshot()?;
        Ok(govern_snapshot_from(
            policy_snapshot,
            audit::read_snapshot(),
        ))
    })
}

fn govern_snapshot_from(
    policy_snapshot: GovernPolicySnapshot,
    ledger: audit::AuditLedgerSnapshot,
) -> GovernSnapshot {
    let status = audit_status_from(ledger.verification);
    GovernSnapshot {
        policy: policy_snapshot.policy,
        vetted: policy_snapshot.vetted,
        revision: policy_snapshot.revision,
        audit: if status.intact {
            ledger.records
        } else {
            Vec::new()
        },
        status,
    }
}

#[tauri::command]
pub fn set_policy(request: PolicyMutationRequest) -> Result<GovernPolicySnapshot, String> {
    let _guard = lock_mutations();
    let current = current_snapshot()?;
    let after = policy_model::normalize_and_validate(request.policy)?;
    let weakening = policy_weakens(&current.policy, &after);
    let mutation_id = authorize_mutation(&request.proof, &current.revision, weakening)?;
    if current.policy == after {
        return Ok(current);
    }
    let before_hash = policy_model::canonical_hash(&current.policy)?;
    let after_hash = policy_model::canonical_hash(&after)?;
    let fields = policy_model::changed_fields(&current.policy, &after);
    policy_model::commit_with_audit(&current.policy, &after, |transaction_id, rollback| {
        let detail = serde_json::to_string(&PolicyAuditDetail {
            mutation_id: &mutation_id,
            transaction_id,
            before_sha256: &before_hash,
            after_sha256: &after_hash,
            changed_fields: &fields,
            result: if rollback { "rolled-back" } else { "committed" },
        })
        .map_err(|e| format!("failed to serialize policy audit detail: {e}"))?;
        audit::append(
            "user",
            if rollback {
                "policy-change-rollback"
            } else {
                "policy-change"
            },
            None,
            Some(detail),
        )
        .map(|_| ())
    })?;
    current_snapshot()
}

#[tauri::command]
pub fn get_vetted() -> Result<Vec<String>, String> {
    with_govern_mutation_lock(|| {
        let mut vetted: Vec<String> = load_vetted_checked()?.into_iter().collect();
        vetted.sort();
        Ok(vetted)
    })
}

#[tauri::command]
pub fn vet_artifact(request: ArtifactMutationRequest) -> Result<GovernPolicySnapshot, String> {
    let _guard = lock_mutations();
    let artifact_id = policy_model::normalize_artifact_id(&request.artifact_id)?;
    let current = current_snapshot()?;
    let mutation_id = authorize_mutation(&request.proof, &current.revision, true)?;
    let before = load_vetted_checked()?;
    let mut after = before.clone();
    if !after.insert(artifact_id.clone()) {
        return Ok(current);
    }
    let after_revision = snapshot_from(current.policy.clone(), after.clone())?.revision;
    commit_vetted_with_audit(
        &before,
        &after,
        &VettedAuditMutation {
            mutation_id: &mutation_id,
            actor: "user",
            action: "vet",
            artifact_id: Some(&artifact_id),
            removed_invalid_demo_ids: &[],
            before_sha256: &current.revision,
            after_sha256: &after_revision,
        },
    )?;
    current_snapshot()
}

#[tauri::command]
pub fn unvet_artifact(request: ArtifactMutationRequest) -> Result<GovernPolicySnapshot, String> {
    let _guard = lock_mutations();
    let artifact_id = policy_model::normalize_artifact_id(&request.artifact_id)?;
    let current = current_snapshot()?;
    let mutation_id = authorize_mutation(&request.proof, &current.revision, false)?;
    let before = load_vetted_checked()?;
    let mut after = before.clone();
    if !after.remove(&artifact_id) {
        return Ok(current);
    }
    let after_revision = snapshot_from(current.policy.clone(), after.clone())?.revision;
    commit_vetted_with_audit(
        &before,
        &after,
        &VettedAuditMutation {
            mutation_id: &mutation_id,
            actor: "user",
            action: "unvet",
            artifact_id: Some(&artifact_id),
            removed_invalid_demo_ids: &[],
            before_sha256: &current.revision,
            after_sha256: &after_revision,
        },
    )?;
    current_snapshot()
}

#[tauri::command]
pub fn deny_artifact(request: ArtifactMutationRequest) -> Result<GovernPolicySnapshot, String> {
    let _guard = lock_mutations();
    let artifact_id = policy_model::normalize_artifact_id(&request.artifact_id)?;
    let current = current_snapshot()?;
    let mutation_id = authorize_mutation(&request.proof, &current.revision, false)?;
    if current.policy.denylist.contains(&artifact_id) {
        return Ok(current);
    }
    let mut after = current.policy.clone();
    after.allowlist.retain(|id| id != &artifact_id);
    after.denylist.push(artifact_id.clone());
    after = policy_model::normalize_and_validate(after)?;
    let before_hash = policy_model::canonical_hash(&current.policy)?;
    let after_hash = policy_model::canonical_hash(&after)?;
    let fields = policy_model::changed_fields(&current.policy, &after);
    policy_model::commit_with_audit(&current.policy, &after, |transaction_id, rollback| {
        let detail = serde_json::to_string(&PolicyAuditDetail {
            mutation_id: &mutation_id,
            transaction_id,
            before_sha256: &before_hash,
            after_sha256: &after_hash,
            changed_fields: &fields,
            result: if rollback { "rolled-back" } else { "committed" },
        })
        .map_err(|e| format!("failed to serialize deny audit detail: {e}"))?;
        audit::append(
            "user",
            if rollback { "deny-rollback" } else { "deny" },
            Some(artifact_id.clone()),
            Some(detail),
        )
        .map(|_| ())
    })?;
    current_snapshot()
}

#[tauri::command]
pub fn get_audit_log() -> Result<Vec<AuditRecord>, String> {
    audit_records_from_snapshot(audit::read_snapshot())
}

fn audit_records_from_snapshot(
    snapshot: audit::AuditLedgerSnapshot,
) -> Result<Vec<AuditRecord>, String> {
    if snapshot.verification.broken_at.is_some() {
        return Err(format!(
            "audit ledger integrity check failed: {}",
            snapshot.verification.detail
        ));
    }
    Ok(snapshot.records)
}

#[tauri::command]
pub fn verify_audit() -> Result<AuditStatus, String> {
    with_govern_mutation_lock(|| Ok(audit_status_from(audit::read_snapshot().verification)))
}

fn audit_status_from(verification: audit::AuditVerification) -> AuditStatus {
    AuditStatus {
        intact: verification.broken_at.is_none(),
        broken_at: verification.broken_at.map(|index| index as u64),
        length: verification.length as u64,
        initialized: verification.initialized,
        detail: verification.detail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    fn policy_snapshot_fixture() -> GovernPolicySnapshot {
        snapshot_from(TeamPolicy::default(), HashSet::new()).expect("fixture policy")
    }

    #[test]
    fn govern_snapshot_never_exposes_records_for_nonintact_ledger_cases() {
        let record = AuditRecord {
            seq: 0,
            ts: 1,
            actor: "fixture".to_string(),
            action: "fixture".to_string(),
            artifact_id: None,
            detail: None,
            prev_hash: "0".repeat(64),
            hash: "1".repeat(64),
        };
        for detail in [
            "malformed audit line",
            "hash chain broken",
            "anchor mismatch",
        ] {
            let snapshot = govern_snapshot_from(
                policy_snapshot_fixture(),
                audit::AuditLedgerSnapshot {
                    records: vec![record.clone()],
                    verification: audit::AuditVerification {
                        initialized: true,
                        length: 1,
                        broken_at: Some(0),
                        detail: detail.to_string(),
                    },
                },
            );
            assert!(!snapshot.status.intact, "{detail}");
            assert!(snapshot.audit.is_empty(), "{detail}");
        }
    }

    #[test]
    fn legacy_audit_log_rejects_broken_hash_and_malformed_snapshots() {
        let record = AuditRecord {
            seq: 0,
            ts: 1,
            actor: "fixture".to_string(),
            action: "fixture".to_string(),
            artifact_id: None,
            detail: None,
            prev_hash: "0".repeat(64),
            hash: "1".repeat(64),
        };
        for detail in [
            "audit hash chain is broken",
            "malformed nonempty audit line",
        ] {
            let result = audit_records_from_snapshot(audit::AuditLedgerSnapshot {
                records: vec![record.clone()],
                verification: audit::AuditVerification {
                    initialized: true,
                    length: 1,
                    broken_at: Some(0),
                    detail: detail.to_string(),
                },
            });
            let error = result.expect_err(detail);
            assert!(error.contains("integrity check failed"));
            assert!(error.contains(detail));
        }
    }

    #[test]
    fn snapshot_and_scan_state_reads_exclude_concurrent_govern_mutation() {
        let held = lock_mutations();
        let (attempting_tx, attempting_rx) = mpsc::channel();
        let (completed_tx, completed_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            attempting_tx.send(()).expect("announce attempt");
            with_govern_mutation_lock(|| {
                completed_tx.send(()).expect("announce completion");
                Ok(())
            })
            .expect("lock body");
        });

        attempting_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker starts before acquiring lock");
        assert!(
            completed_rx
                .recv_timeout(Duration::from_millis(100))
                .is_err(),
            "a snapshot, scan-state read, or mutation body ran while the Govern lock was held"
        );
        drop(held);
        completed_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("worker proceeds once the Govern lock releases");
        worker.join().expect("worker joins");
    }

    fn temp_vetted(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir()
            .join(format!("index-govern-test-{tag}-{nanos}"))
            .join("vetted.json")
    }

    #[test]
    fn validate_artifact_id_bounds() {
        assert!(
            policy_model::normalize_artifact_id("").is_err(),
            "empty id rejected"
        );
        assert!(
            policy_model::normalize_artifact_id(&"a".repeat(256)).is_ok(),
            "256 chars accepted"
        );
        assert!(
            policy_model::normalize_artifact_id(&"a".repeat(257)).is_err(),
            "257 chars rejected"
        );
        assert!(policy_model::normalize_artifact_id("claude-code:abc123").is_ok());
        assert!(policy_model::normalize_artifact_id("index-demo:anything").is_err());
    }

    #[test]
    fn vetted_round_trips_sorted_and_atomic() {
        let path = temp_vetted("round-trip");
        let mut set = HashSet::new();
        set.insert("zeta:1".to_string());
        set.insert("alpha:2".to_string());
        save_vetted_at(&path, &set).expect("save must succeed");

        // Persisted form is a SORTED json array (stable diffs, stable audits).
        let text = std::fs::read_to_string(&path).unwrap();
        let arr: Vec<String> = serde_json::from_str(&text).unwrap();
        assert_eq!(arr, ["alpha:2", "zeta:1"]);

        let loaded = load_vetted_at(&path);
        assert_eq!(loaded, set);
        // No temp file left behind by the atomic write.
        assert!(!path.with_extension("json.tmp").exists());
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn vetted_state_is_strict_after_initialization() {
        let missing = temp_vetted("missing");
        assert!(load_vetted_at(&missing).is_empty());
        assert!(load_vetted_checked_at(&missing)
            .expect("uninitialized is empty")
            .is_empty());

        let corrupt = temp_vetted("corrupt");
        save_vetted_at(&corrupt, &HashSet::from(["safe:1".to_string()])).expect("seed");
        std::fs::write(&corrupt, "{ not json").expect("corrupt");
        assert!(load_vetted_at(&corrupt).is_empty());
        let error = load_vetted_checked_at(&corrupt).expect_err("Govern must fail closed");
        assert!(error.contains("vetted state is corrupt"));

        let deleted = temp_vetted("deleted");
        save_vetted_at(&deleted, &HashSet::from(["safe:1".to_string()])).expect("seed");
        std::fs::remove_file(&deleted).expect("delete data only");
        assert!(load_vetted_at(&deleted).is_empty());
        let error = load_vetted_checked_at(&deleted).expect_err("deletion detected");
        assert!(error.contains("previously initialized"));

        let truncated = temp_vetted("truncated");
        save_vetted_at(
            &truncated,
            &HashSet::from(["safe:1".to_string(), "safe:2".to_string()]),
        )
        .expect("seed");
        std::fs::write(&truncated, "[\"safe:1\"]").expect("valid-looking truncation");
        assert!(load_vetted_at(&truncated).is_empty());
        let error = load_vetted_checked_at(&truncated).expect_err("anchor mismatch");
        assert!(error.contains("does not match its local anchor"));

        if let Some(parent) = corrupt.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        if let Some(parent) = deleted.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        if let Some(parent) = truncated.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn legacy_demo_vetted_ids_migrate_with_exact_audit_detail() {
        let path = temp_vetted("demo-migration");
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("parent");
        }
        std::fs::write(
            &path,
            "[\"claude-code:abc123\",\"index-demo:travel-manager-legacy\"]",
        )
        .expect("seed legacy");
        let policy = TeamPolicy::default();
        let mut audit_action = String::new();
        let mut audit_detail = serde_json::Value::Null;
        assert!(migrate_legacy_vetted_demo_ids_at(
            &path,
            &policy,
            |_actor, action, _artifact_id, detail| {
                audit_action = action.to_string();
                audit_detail =
                    serde_json::from_str(detail.as_deref().expect("detail")).expect("json");
                Ok(())
            }
        )
        .expect("migration"));
        assert_eq!(audit_action, "vetted-demo-migration");
        assert_eq!(
            audit_detail["removedInvalidDemoIds"],
            serde_json::json!(["index-demo:travel-manager-legacy"])
        );
        assert_eq!(
            load_vetted_checked_at(&path).expect("strict load"),
            HashSet::from(["claude-code:abc123".to_string()])
        );
        assert!(vetted_anchor_path(&path).exists());
        assert!(!vetted_transaction_path(&path).exists());
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn pending_vetted_transaction_recovers_before_state() {
        let path = temp_vetted("recovery");
        let before = HashSet::from(["safe:1".to_string()]);
        let after = HashSet::from(["safe:1".to_string(), "safe:2".to_string()]);
        save_vetted_at(&path, &after).expect("simulate uncommitted state");
        let transaction = VettedTransaction {
            version: 1,
            transaction_id: "tx-recovery".to_string(),
            mutation_id: "mutation-recovery".to_string(),
            actor: "user".to_string(),
            action: "vet".to_string(),
            artifact_id: Some("safe:2".to_string()),
            removed_invalid_demo_ids: Vec::new(),
            before_sha256: "before".to_string(),
            after_sha256: "after".to_string(),
            before: sorted_vetted(&before),
            after: sorted_vetted(&after),
        };
        write_vetted_transaction(&vetted_transaction_path(&path), &transaction).expect("journal");
        let mut recovery_action = String::new();
        recover_vetted_pending_at(&path, |_actor, action, _artifact_id, _detail| {
            recovery_action = action.to_string();
            Ok(())
        })
        .expect("recover");
        assert_eq!(recovery_action, "vetted-recovery-rollback");
        assert_eq!(load_vetted_checked_at(&path).expect("load"), before);
        assert!(!vetted_transaction_path(&path).exists());
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn backend_classifies_every_required_weakening() {
        let advisory = TeamPolicy {
            enforcement: Enforcement::Advisory,
            quarantine_at: VerdictLevel::Yellow,
            denylist: vec!["blocked:1".to_string()],
            ..TeamPolicy::default()
        };

        let mut off = advisory.clone();
        off.enforcement = Enforcement::Off;
        assert!(policy_weakens(&advisory, &off));

        let mut raised_threshold = advisory.clone();
        raised_threshold.quarantine_at = VerdictLevel::Red;
        assert!(policy_weakens(&advisory, &raised_threshold));

        let mut removed_deny = advisory.clone();
        removed_deny.denylist.clear();
        assert!(policy_weakens(&advisory, &removed_deny));

        let mut added_allow = advisory.clone();
        added_allow.allowlist.push("trusted:1".to_string());
        assert!(policy_weakens(&advisory, &added_allow));

        let mut stronger = advisory.clone();
        stronger.denylist.push("blocked:2".to_string());
        assert!(!policy_weakens(&advisory, &stronger));
    }

    #[test]
    fn mutation_requests_use_flat_camel_case_wire_shape() {
        let request = ArtifactMutationRequest {
            artifact_id: "claude-code:abc123".to_string(),
            proof: MutationProof {
                expected_revision: "a".repeat(64),
                mutation_id: "mutation-123".to_string(),
                confirm_weakening: true,
            },
        };
        let value = serde_json::to_value(request).expect("serialize");
        assert_eq!(value["artifactId"], "claude-code:abc123");
        assert_eq!(value["expectedRevision"], "a".repeat(64));
        assert_eq!(value["mutationId"], "mutation-123");
        assert_eq!(value["confirmWeakening"], true);
        assert!(value.get("proof").is_none());
    }

    #[test]
    fn stale_and_unconfirmed_mutations_are_rejected_before_disk_work() {
        let stale = MutationProof {
            expected_revision: "old".to_string(),
            mutation_id: "mutation-stale".to_string(),
            confirm_weakening: true,
        };
        let error = authorize_mutation(&stale, "current", true).expect_err("stale rejected");
        assert!(error.starts_with("stale govern state:"));

        let unconfirmed = MutationProof {
            expected_revision: "current".to_string(),
            mutation_id: "mutation-unconfirmed".to_string(),
            confirm_weakening: false,
        };
        let error =
            authorize_mutation(&unconfirmed, "current", true).expect_err("confirm required");
        assert_eq!(
            error,
            "explicit confirmation is required for this policy weakening"
        );

        let untouched = temp_vetted("unconfirmed-policy-bytes");
        if let Some(parent) = untouched.parent() {
            std::fs::create_dir_all(parent).expect("parent");
        }
        let original = br#"{"enforcement":"advisory","quarantineAt":"yellow"}"#;
        std::fs::write(&untouched, original).expect("seed sentinel");
        let before = std::fs::read(&untouched).expect("read before");
        let error =
            authorize_mutation(&unconfirmed, "current", true).expect_err("confirm required");
        assert_eq!(
            error,
            "explicit confirmation is required for this policy weakening"
        );
        assert_eq!(
            std::fs::read(&untouched).expect("read after"),
            before,
            "unconfirmed weakening must leave policy bytes untouched"
        );
        if let Some(parent) = untouched.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }

        let invalid_id = MutationProof {
            expected_revision: "current".to_string(),
            mutation_id: "short".to_string(),
            confirm_weakening: true,
        };
        let error =
            authorize_mutation(&invalid_id, "current", true).expect_err("mutation id rejected");
        assert!(error.contains("between 8 and 128 bytes"));
    }
}
