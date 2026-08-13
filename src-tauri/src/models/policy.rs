// @agent-context: the team policy engine. Decides what a team lead's policy DOES with
// a TRUST verdict — allow it, quarantine it (fail-closed when unscanned), treat it as
// vetted (allowlist override), or deny it outright. `evaluate` is pure; persistence is
// a tiny JSON file at the OS config dir and is path-injectable so tests never touch it.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use serde::{Deserialize, Serialize};

use super::security::{SecurityVerdict, VerdictLevel};
use crate::util::sha256_hex;

pub const MAX_ARTIFACT_ID_BYTES: usize = 256;
pub const MAX_POLICY_IDS_PER_LIST: usize = 4096;
const POLICY_TX_VERSION: u8 = 1;
const POLICY_DOCUMENT_VERSION: u8 = 1;
const POLICY_ANCHOR_VERSION: u8 = 1;

fn policy_io_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn lock_policy_io() -> MutexGuard<'static, ()> {
    match policy_io_lock().lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// What INDEX has decided about a single artifact under the active policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyState {
    /// Below the quarantine threshold (or enforcement off) — usable.
    Allowed,
    /// At/above the quarantine threshold, or unscanned (fail-closed) — held back.
    Quarantined,
    /// Explicitly trusted by a team lead (vetted set or allowlist), threshold bypassed.
    Vetted,
    /// Explicitly blocked by the denylist — never usable.
    Denied,
}

/// How hard the policy bites. `Off` is the safe default: evaluate to Allowed and let
/// the UI surface verdicts without blocking. `Advisory` runs the real decision logic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Enforcement {
    #[default]
    Off,
    Advisory,
}

/// A team lead's policy: the enforcement mode, the verdict level at which artifacts get
/// quarantined, and explicit allow/deny overrides keyed by artifact id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TeamPolicy {
    #[serde(default)]
    pub enforcement: Enforcement,
    /// The lowest verdict level that triggers quarantine. Default Red: only red
    /// artifacts (and unscanned ones, fail-closed) are held back.
    #[serde(default = "default_quarantine_at")]
    pub quarantine_at: VerdictLevel,
    /// Artifact ids treated as Vetted regardless of verdict.
    #[serde(default)]
    pub allowlist: Vec<String>,
    /// Artifact ids treated as Denied regardless of verdict.
    #[serde(default)]
    pub denylist: Vec<String>,
}

fn default_quarantine_at() -> VerdictLevel {
    VerdictLevel::Red
}

impl Default for TeamPolicy {
    fn default() -> Self {
        TeamPolicy {
            enforcement: Enforcement::Off,
            quarantine_at: VerdictLevel::Red,
            allowlist: Vec::new(),
            denylist: Vec::new(),
        }
    }
}

pub fn normalize_artifact_id(id: &str) -> Result<String, String> {
    let normalized = id.trim();
    if normalized.is_empty() {
        return Err("artifact id must not be empty".to_string());
    }
    if normalized.len() > MAX_ARTIFACT_ID_BYTES {
        return Err(format!(
            "artifact id exceeds maximum length of {MAX_ARTIFACT_ID_BYTES} bytes"
        ));
    }
    if normalized.chars().any(char::is_control) {
        return Err("artifact id must not contain control characters".to_string());
    }
    if normalized.to_ascii_lowercase().starts_with("index-demo:") {
        return Err(format!(
            "demo artifact ids cannot be governed or persisted; remove legacy id: {normalized}"
        ));
    }
    Ok(normalized.to_string())
}

fn normalize_list(ids: Vec<String>, field: &str) -> Result<Vec<String>, String> {
    if ids.len() > MAX_POLICY_IDS_PER_LIST {
        return Err(format!(
            "{field} exceeds maximum of {MAX_POLICY_IDS_PER_LIST} artifact ids"
        ));
    }
    let mut normalized = ids
        .into_iter()
        .map(|id| normalize_artifact_id(&id))
        .collect::<Result<Vec<_>, _>>()?;
    normalized.sort();
    normalized.dedup();
    Ok(normalized)
}

/// Canonicalize policy ids before evaluation, persistence, hashing, or audit.
pub fn normalize_and_validate(mut policy: TeamPolicy) -> Result<TeamPolicy, String> {
    if policy.quarantine_at == VerdictLevel::NotScanned {
        return Err("quarantineAt must be green, yellow, or red".to_string());
    }
    policy.allowlist = normalize_list(policy.allowlist, "allowlist")?;
    policy.denylist = normalize_list(policy.denylist, "denylist")?;
    let allowed: HashSet<&str> = policy.allowlist.iter().map(String::as_str).collect();
    if let Some(overlap) = policy
        .denylist
        .iter()
        .find(|id| allowed.contains(id.as_str()))
    {
        return Err(format!(
            "artifact id appears in both allowlist and denylist: {overlap}"
        ));
    }
    Ok(policy)
}

pub fn canonical_hash(policy: &TeamPolicy) -> Result<String, String> {
    let canonical = normalize_and_validate(policy.clone())?;
    let json = serde_json::to_vec(&canonical)
        .map_err(|e| format!("failed to serialize policy for hashing: {e}"))?;
    Ok(sha256_hex(&json))
}

pub fn changed_fields(before: &TeamPolicy, after: &TeamPolicy) -> Vec<&'static str> {
    let mut fields = Vec::new();
    if before.enforcement != after.enforcement {
        fields.push("enforcement");
    }
    if before.quarantine_at != after.quarantine_at {
        fields.push("quarantineAt");
    }
    if before.allowlist != after.allowlist {
        fields.push("allowlist");
    }
    if before.denylist != after.denylist {
        fields.push("denylist");
    }
    fields
}

/// Rank a verdict level for threshold comparison. Higher rank = more dangerous.
/// `NotScanned` is handled by the caller (fail-closed) before this is reached, so it
/// maps to the most-dangerous rank here as a defensive fallback.
fn level_rank(level: VerdictLevel) -> u8 {
    match level {
        VerdictLevel::Green => 0,
        VerdictLevel::Yellow => 1,
        VerdictLevel::Red => 2,
        // Defensive: callers fail-closed on NotScanned before ranking.
        VerdictLevel::NotScanned => u8::MAX,
    }
}

/// O(1) allow/deny membership for the per-artifact hot path. The lists stay Vec on disk
/// (stable JSON order for the UI and the audit trail); a scan over many artifacts builds
/// this ONCE instead of re-walking both Vecs per artifact.
pub struct PolicyIndex {
    allowlist: HashSet<String>,
    denylist: HashSet<String>,
}

impl PolicyIndex {
    pub fn build(policy: &TeamPolicy) -> PolicyIndex {
        PolicyIndex {
            allowlist: policy.allowlist.iter().cloned().collect(),
            denylist: policy.denylist.iter().cloned().collect(),
        }
    }
}

/// Decide the policy state for one artifact.
///
/// Order of precedence:
/// 1. Enforcement off            -> Allowed (no blocking, UI-only verdicts)
/// 2. On the denylist            -> Denied
/// 3. Vetted set or allowlist    -> Vetted (threshold bypassed)
/// 4. No verdict / NotScanned    -> Quarantined (FAIL-CLOSED)
/// 5. verdict rank >= threshold  -> Quarantined, else Allowed
///
/// `index` must be built from the same `policy` (see PolicyIndex::build), once per scan.
pub fn evaluate(
    verdict: Option<&SecurityVerdict>,
    artifact_id: &str,
    policy: &TeamPolicy,
    index: &PolicyIndex,
    vetted: &HashSet<String>,
) -> PolicyState {
    if policy.enforcement == Enforcement::Off {
        return PolicyState::Allowed;
    }

    if index.denylist.contains(artifact_id) {
        return PolicyState::Denied;
    }

    if vetted.contains(artifact_id) || index.allowlist.contains(artifact_id) {
        return PolicyState::Vetted;
    }

    let level = verdict.map(|v| v.level);
    match level {
        // FAIL-CLOSED: anything we never scanned is held back, not waved through.
        None | Some(VerdictLevel::NotScanned) => PolicyState::Quarantined,
        Some(level) => {
            if level_rank(level) >= level_rank(policy.quarantine_at) {
                PolicyState::Quarantined
            } else {
                PolicyState::Allowed
            }
        }
    }
}

/// Default on-disk location: {config_dir}/index/policy.json.
fn default_policy_path() -> Result<PathBuf, String> {
    crate::state_paths::resolve()?.durable_file("policy.json")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyTransaction {
    version: u8,
    transaction_id: String,
    before: TeamPolicy,
    after: TeamPolicy,
}

fn transaction_path(policy_path: &Path) -> PathBuf {
    policy_path.with_extension("transaction.json")
}

fn policy_anchor_path(policy_path: &Path) -> PathBuf {
    policy_path.with_extension("integrity.json")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyDocument {
    version: u8,
    policy: TeamPolicy,
    sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyAnchor {
    version: u8,
    sha256: String,
}

enum StoredPolicy {
    Legacy(TeamPolicy),
    Anchored(TeamPolicy),
}

fn write_transaction(path: &Path, transaction: &PolicyTransaction) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create policy transaction dir: {e}"))?;
    }
    let bytes = serde_json::to_vec_pretty(transaction)
        .map_err(|e| format!("failed to serialize policy transaction: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    let mut file = std::fs::File::create(&tmp)
        .map_err(|e| format!("failed to create policy transaction: {e}"))?;
    file.write_all(&bytes)
        .map_err(|e| format!("failed to write policy transaction: {e}"))?;
    file.sync_data()
        .map_err(|e| format!("failed to sync policy transaction: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("failed to commit policy transaction: {e}")
    })
}

fn read_transaction(path: &Path) -> Result<Option<PolicyTransaction>, String> {
    match std::fs::read(path) {
        Ok(bytes) => {
            let transaction = serde_json::from_slice::<PolicyTransaction>(&bytes)
                .map_err(|e| format!("failed to parse policy recovery journal: {e}"))?;
            if transaction.version != POLICY_TX_VERSION {
                return Err(format!(
                    "unsupported policy recovery journal version {}",
                    transaction.version
                ));
            }
            Ok(Some(transaction))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("failed to read policy recovery journal: {e}")),
    }
}

fn remove_transaction(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("failed to remove policy recovery journal: {e}")),
    }
}

fn read_policy_anchor(path: &Path) -> Result<Option<PolicyAnchor>, String> {
    let anchor_path = policy_anchor_path(path);
    match std::fs::read(&anchor_path) {
        Ok(bytes) => {
            let anchor = serde_json::from_slice::<PolicyAnchor>(&bytes)
                .map_err(|e| format!("policy integrity anchor is corrupt: {e}"))?;
            if anchor.version != POLICY_ANCHOR_VERSION {
                return Err(format!(
                    "unsupported policy integrity anchor version {}",
                    anchor.version
                ));
            }
            Ok(Some(anchor))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("failed to read policy integrity anchor: {e}")),
    }
}

fn read_stored_policy(path: &Path) -> Result<Option<StoredPolicy>, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("failed to read policy file: {e}")),
    };
    let value = serde_json::from_slice::<serde_json::Value>(&bytes)
        .map_err(|e| format!("policy state is corrupt and blocks scans: {e}"))?;
    let looks_anchored = value.get("version").is_some()
        || value.get("policy").is_some()
        || value.get("sha256").is_some();
    if looks_anchored {
        let document = serde_json::from_value::<PolicyDocument>(value)
            .map_err(|e| format!("policy state is corrupt and blocks scans: {e}"))?;
        if document.version != POLICY_DOCUMENT_VERSION {
            return Err(format!(
                "unsupported policy document version {}",
                document.version
            ));
        }
        let policy = normalize_and_validate(document.policy)?;
        let actual_hash = canonical_hash(&policy)?;
        if document.sha256 != actual_hash {
            return Err(format!(
                "policy state does not match its embedded integrity hash (expected {}, found {})",
                document.sha256, actual_hash
            ));
        }
        return Ok(Some(StoredPolicy::Anchored(policy)));
    }
    serde_json::from_value::<TeamPolicy>(value)
        .map(StoredPolicy::Legacy)
        .map(Some)
        .map_err(|e| format!("policy state is corrupt and blocks scans: {e}"))
}

fn atomic_write(path: &Path, bytes: &[u8], noun: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("failed to create {noun} dir: {e}"))?;
    }
    let tmp = path.with_extension(format!(
        "{}.tmp",
        path.extension()
            .and_then(|extension| extension.to_str())
            .unwrap_or("json")
    ));
    let write_result = (|| -> Result<(), std::io::Error> {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_data()
    })();
    if let Err(e) = write_result {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("failed to write {noun}: {e}"));
    }
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("failed to commit {noun}: {e}"));
    }
    Ok(())
}

/// Write the pre-integrity policy representation. This is used only to restore an
/// interrupted migration to its byte-compatible legacy shape.
fn save_policy_raw_to(path: &Path, policy: &TeamPolicy) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(policy)
        .map_err(|e| format!("failed to serialize legacy policy: {e}"))?;
    atomic_write(path, &bytes, "legacy policy file")
}

fn write_policy_anchor(path: &Path, hash: &str) -> Result<(), String> {
    let anchor = PolicyAnchor {
        version: POLICY_ANCHOR_VERSION,
        sha256: hash.to_string(),
    };
    let bytes = serde_json::to_vec_pretty(&anchor)
        .map_err(|e| format!("failed to serialize policy integrity anchor: {e}"))?;
    atomic_write(&policy_anchor_path(path), &bytes, "policy integrity anchor")
}

fn save_policy_to(path: &Path, policy: &TeamPolicy) -> Result<(), String> {
    let policy = normalize_and_validate(policy.clone())?;
    let hash = canonical_hash(&policy)?;
    let document = PolicyDocument {
        version: POLICY_DOCUMENT_VERSION,
        policy,
        sha256: hash.clone(),
    };
    let bytes = serde_json::to_vec_pretty(&document)
        .map_err(|e| format!("failed to serialize policy state: {e}"))?;
    atomic_write(path, &bytes, "policy file")?;
    write_policy_anchor(path, &hash)
}

fn validate_policy_anchor(
    path: &Path,
    policy: &TeamPolicy,
    anchor: Option<&PolicyAnchor>,
) -> Result<(), String> {
    let Some(anchor) = anchor else {
        return Err(
            "policy state is initialized but its integrity anchor is missing; scans are blocked"
                .to_string(),
        );
    };
    let actual_hash = canonical_hash(policy)?;
    if anchor.sha256 != actual_hash {
        return Err(format!(
            "policy state does not match its integrity anchor (expected {}, found {})",
            anchor.sha256, actual_hash
        ));
    }
    if !path.exists() {
        return Err(
            "policy state was previously initialized but policy.json is missing; scans are blocked"
                .to_string(),
        );
    }
    Ok(())
}

fn remove_policy_anchor(path: &Path) -> Result<(), String> {
    match std::fs::remove_file(policy_anchor_path(path)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("failed to remove policy integrity anchor: {e}")),
    }
}

fn recover_pending_at<F>(path: &Path, mut append_recovery: F) -> Result<bool, String>
where
    F: FnMut(&str) -> Result<(), String>,
{
    let journal_path = transaction_path(path);
    let Some(transaction) = read_transaction(&journal_path)? else {
        return Ok(false);
    };
    save_policy_to(path, &transaction.before)?;
    append_recovery(&transaction.transaction_id)?;
    remove_transaction(&journal_path)?;
    Ok(true)
}

fn commit_with_audit_at<F>(
    path: &Path,
    before: &TeamPolicy,
    after: &TeamPolicy,
    mut append_audit: F,
) -> Result<(), String>
where
    F: FnMut(&str, bool) -> Result<(), String>,
{
    let before = normalize_and_validate(before.clone())?;
    let after = normalize_and_validate(after.clone())?;
    if before == after {
        return Ok(());
    }

    let transaction_id = sha256_hex(
        format!(
            "{}|{}|{}",
            canonical_hash(&before)?,
            canonical_hash(&after)?,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        )
        .as_bytes(),
    );
    let journal_path = transaction_path(path);
    let transaction = PolicyTransaction {
        version: POLICY_TX_VERSION,
        transaction_id: transaction_id.clone(),
        before: before.clone(),
        after: after.clone(),
    };
    write_transaction(&journal_path, &transaction)?;

    if let Err(commit_error) = save_policy_to(path, &after) {
        let rollback_result = save_policy_to(path, &before);
        if rollback_result.is_ok() {
            let _ = remove_transaction(&journal_path);
        }
        return match rollback_result {
            Ok(()) => Err(format!(
                "policy persistence failed and the prior policy was restored: {commit_error}"
            )),
            Err(rollback_error) => Err(format!(
                "policy persistence failed and recovery remains pending in the journal: {commit_error}; rollback error: {rollback_error}"
            )),
        };
    }

    if let Err(audit_error) = append_audit(&transaction_id, false) {
        let rollback_result = save_policy_to(path, &before);
        let rollback_audit = append_audit(&transaction_id, true);
        if rollback_result.is_ok() && rollback_audit.is_ok() {
            let _ = remove_transaction(&journal_path);
        }
        return match (rollback_result, rollback_audit) {
            (Ok(()), Ok(())) => Err(format!(
                "audit append failed; policy change was rolled back: {audit_error}"
            )),
            (Err(rollback_error), _) => Err(format!(
                "audit append failed and policy rollback is pending in the recovery journal: {audit_error}; rollback error: {rollback_error}"
            )),
            (Ok(()), Err(rollback_audit_error)) => Err(format!(
                "audit append failed; policy was rolled back but recovery audit is pending in the journal: {audit_error}; recovery audit error: {rollback_audit_error}"
            )),
        };
    }

    remove_transaction(&journal_path)
}

fn legacy_demo_ids(policy: &TeamPolicy) -> Vec<String> {
    let mut ids: Vec<String> = policy
        .allowlist
        .iter()
        .chain(policy.denylist.iter())
        .filter(|id| id.trim().to_ascii_lowercase().starts_with("index-demo:"))
        .cloned()
        .collect();
    ids.sort();
    ids.dedup();
    ids
}

fn migrate_legacy_demo_ids_at<F>(
    path: &Path,
    before: &TeamPolicy,
    mut append_audit: F,
) -> Result<Option<TeamPolicy>, String>
where
    F: FnMut(&str, &[String], &[&'static str], &str, &str, bool) -> Result<(), String>,
{
    let removed = legacy_demo_ids(before);
    if removed.is_empty() {
        return Ok(None);
    }
    let mut after = before.clone();
    after
        .allowlist
        .retain(|id| !id.trim().to_ascii_lowercase().starts_with("index-demo:"));
    after
        .denylist
        .retain(|id| !id.trim().to_ascii_lowercase().starts_with("index-demo:"));
    let after = normalize_and_validate(after)?;
    let before_bytes = serde_json::to_vec(before)
        .map_err(|e| format!("failed to hash legacy policy before migration: {e}"))?;
    let before_hash = sha256_hex(&before_bytes);
    let after_hash = canonical_hash(&after)?;
    let mut changed_fields = Vec::new();
    if before
        .allowlist
        .iter()
        .any(|id| id.trim().to_ascii_lowercase().starts_with("index-demo:"))
    {
        changed_fields.push("allowlist");
    }
    if before
        .denylist
        .iter()
        .any(|id| id.trim().to_ascii_lowercase().starts_with("index-demo:"))
    {
        changed_fields.push("denylist");
    }
    let transaction_id = sha256_hex(
        format!(
            "legacy-demo-migration|{before_hash}|{after_hash}|{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        )
        .as_bytes(),
    );
    let journal_path = transaction_path(path);
    let transaction = PolicyTransaction {
        version: POLICY_TX_VERSION,
        transaction_id: transaction_id.clone(),
        before: before.clone(),
        after: after.clone(),
    };
    write_transaction(&journal_path, &transaction)?;
    save_policy_to(path, &after)?;
    if let Err(audit_error) = append_audit(
        &transaction_id,
        &removed,
        &changed_fields,
        &before_hash,
        &after_hash,
        false,
    ) {
        let rollback = save_policy_raw_to(path, before).and_then(|()| remove_policy_anchor(path));
        let rollback_audit = append_audit(
            &transaction_id,
            &removed,
            &changed_fields,
            &before_hash,
            &after_hash,
            true,
        );
        if rollback.is_ok() && rollback_audit.is_ok() {
            let _ = remove_transaction(&journal_path);
        }
        return Err(format!(
            "legacy demo policy migration audit failed; rollback result={rollback:?}, recovery audit result={rollback_audit:?}: {audit_error}"
        ));
    }
    remove_transaction(&journal_path)?;
    Ok(Some(after))
}

fn load_policy_at<F>(
    path: &Path,
    audit_initialized: bool,
    mut append_migration_audit: F,
) -> Result<TeamPolicy, String>
where
    F: FnMut(&str, &[String], &[&'static str], &str, &str, bool) -> Result<(), String>,
{
    recover_pending_at(path, |transaction_id| {
        append_migration_audit(transaction_id, &[], &[], "", "", true)
    })?;

    let anchor = read_policy_anchor(path)?;
    let Some(stored) = read_stored_policy(path)? else {
        if anchor.is_some() || audit_initialized {
            return Err(
                "policy state was previously initialized but policy.json is missing; scans are blocked"
                    .to_string(),
            );
        }
        let policy = TeamPolicy::default();
        save_policy_to(path, &policy)?;
        return Ok(policy);
    };

    match stored {
        StoredPolicy::Anchored(policy) => {
            validate_policy_anchor(path, &policy, anchor.as_ref())?;
            Ok(policy)
        }
        StoredPolicy::Legacy(raw) => {
            if anchor.is_some() {
                return Err(
                    "legacy policy data conflicts with an existing integrity anchor; scans are blocked"
                        .to_string(),
                );
            }
            if let Some(migrated) =
                migrate_legacy_demo_ids_at(path, &raw, &mut append_migration_audit)?
            {
                return Ok(migrated);
            }
            let canonical = normalize_and_validate(raw)?;
            // One-time migration of a valid unanchored policy. This rewrites only the
            // policy state into its canonical integrity envelope; audit history is untouched.
            save_policy_to(path, &canonical)?;
            Ok(canonical)
        }
    }
}

#[cfg(test)]
fn load_policy_from(path: &Path) -> Result<TeamPolicy, String> {
    load_policy_at(
        path,
        false,
        |_transaction_id, _removed, _changed_fields, _before_hash, _after_hash, _rollback| Ok(()),
    )
}

#[cfg(test)]
fn load_policy_raw_from(path: &Path) -> Result<TeamPolicy, String> {
    match read_stored_policy(path)? {
        Some(StoredPolicy::Legacy(policy) | StoredPolicy::Anchored(policy)) => Ok(policy),
        None => Ok(TeamPolicy::default()),
    }
}

/// Load the singleton policy. A true first run durably creates the canonical default.
/// Once either the policy anchor or audit ledger exists, missing/corrupt/mismatched policy
/// state is an error so scans cannot silently fall back to `Off`.
pub fn load_policy() -> Result<TeamPolicy, String> {
    let _guard = lock_policy_io();
    let path = default_policy_path()?;
    let audit_verification = crate::govern::audit::verify_chain();
    load_policy_at(
        &path,
        audit_verification.initialized,
        |transaction_id, removed, changed_fields, before_hash, after_hash, rollback| {
            if removed.is_empty() {
                let detail = serde_json::json!({
                    "transactionId": transaction_id,
                    "result": "rolled-back-during-recovery"
                })
                .to_string();
                return crate::govern::audit::append(
                    "system",
                    "policy-recovery-rollback",
                    None,
                    Some(detail),
                )
                .map(|_| ());
            }
            let detail = serde_json::json!({
                "transactionId": transaction_id,
                "removedInvalidDemoIds": removed,
                "beforeSha256": before_hash,
                "afterSha256": after_hash,
                "changedFields": changed_fields,
                "result": if rollback { "rolled-back" } else { "committed" }
            })
            .to_string();
            crate::govern::audit::append(
                "system",
                if rollback {
                    "policy-demo-migration-rollback"
                } else {
                    "policy-demo-migration"
                },
                None,
                Some(detail),
            )
            .map(|_| ())
        },
    )
}

pub fn commit_with_audit<F>(
    before: &TeamPolicy,
    after: &TeamPolicy,
    append_audit: F,
) -> Result<(), String>
where
    F: FnMut(&str, bool) -> Result<(), String>,
{
    let _guard = lock_policy_io();
    let path = default_policy_path()?;
    commit_with_audit_at(&path, before, after, append_audit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::security::{SecurityVerdict, VerdictLevel};

    fn temp_policy_path(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir()
            .join(format!("index-policy-{tag}-{nanos}"))
            .join("policy.json")
    }

    fn cleanup_policy(path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    fn verdict(level: VerdictLevel) -> SecurityVerdict {
        SecurityVerdict {
            level,
            findings: Vec::new(),
            detector_version: 0,
            scanned_at: None,
            evasion_tags: Vec::new(),
        }
    }

    fn advisory() -> TeamPolicy {
        TeamPolicy {
            enforcement: Enforcement::Advisory,
            ..TeamPolicy::default()
        }
    }

    /// Test shim: build the index from the same policy, as production callers must.
    fn eval(
        verdict: Option<&SecurityVerdict>,
        artifact_id: &str,
        policy: &TeamPolicy,
        vetted: &HashSet<String>,
    ) -> PolicyState {
        evaluate(
            verdict,
            artifact_id,
            policy,
            &PolicyIndex::build(policy),
            vetted,
        )
    }

    #[test]
    fn enforcement_off_always_allows() {
        let policy = TeamPolicy::default(); // Off by default
        let vetted = HashSet::new();
        // Even a red verdict is Allowed when enforcement is off.
        let v = verdict(VerdictLevel::Red);
        assert_eq!(
            eval(Some(&v), "a:1", &policy, &vetted),
            PolicyState::Allowed
        );
        // And even with nothing scanned.
        assert_eq!(eval(None, "a:1", &policy, &vetted), PolicyState::Allowed);
    }

    #[test]
    fn denylist_denies() {
        let mut policy = advisory();
        policy.denylist.push("bad:1".to_string());
        let vetted = HashSet::new();
        let v = verdict(VerdictLevel::Green);
        assert_eq!(
            eval(Some(&v), "bad:1", &policy, &vetted),
            PolicyState::Denied
        );
    }

    #[test]
    fn denylist_beats_allowlist_and_vetted() {
        let mut policy = advisory();
        policy.denylist.push("x:1".to_string());
        policy.allowlist.push("x:1".to_string());
        let mut vetted = HashSet::new();
        vetted.insert("x:1".to_string());
        let v = verdict(VerdictLevel::Green);
        assert_eq!(eval(Some(&v), "x:1", &policy, &vetted), PolicyState::Denied);
    }

    #[test]
    fn not_scanned_quarantines_fail_closed() {
        let policy = advisory();
        let vetted = HashSet::new();
        // No verdict at all -> quarantined.
        assert_eq!(
            eval(None, "u:1", &policy, &vetted),
            PolicyState::Quarantined
        );
        // Explicit NotScanned verdict -> quarantined.
        let v = verdict(VerdictLevel::NotScanned);
        assert_eq!(
            eval(Some(&v), "u:1", &policy, &vetted),
            PolicyState::Quarantined
        );
    }

    #[test]
    fn red_at_threshold_red_quarantines() {
        let policy = advisory(); // quarantine_at defaults to Red
        let vetted = HashSet::new();
        let v = verdict(VerdictLevel::Red);
        assert_eq!(
            eval(Some(&v), "r:1", &policy, &vetted),
            PolicyState::Quarantined
        );
    }

    #[test]
    fn green_below_threshold_is_allowed() {
        let policy = advisory(); // quarantine_at Red
        let vetted = HashSet::new();
        let v = verdict(VerdictLevel::Green);
        assert_eq!(
            eval(Some(&v), "g:1", &policy, &vetted),
            PolicyState::Allowed
        );
        // Yellow is also below the Red threshold.
        let y = verdict(VerdictLevel::Yellow);
        assert_eq!(
            eval(Some(&y), "y:1", &policy, &vetted),
            PolicyState::Allowed
        );
    }

    #[test]
    fn yellow_threshold_quarantines_yellow_and_red() {
        let mut policy = advisory();
        policy.quarantine_at = VerdictLevel::Yellow;
        let vetted = HashSet::new();
        assert_eq!(
            eval(
                Some(&verdict(VerdictLevel::Yellow)),
                "y:1",
                &policy,
                &vetted
            ),
            PolicyState::Quarantined
        );
        assert_eq!(
            eval(Some(&verdict(VerdictLevel::Red)), "r:1", &policy, &vetted),
            PolicyState::Quarantined
        );
        assert_eq!(
            eval(Some(&verdict(VerdictLevel::Green)), "g:1", &policy, &vetted),
            PolicyState::Allowed
        );
    }

    #[test]
    fn vetted_set_overrides_verdict() {
        let policy = advisory();
        let mut vetted = HashSet::new();
        vetted.insert("v:1".to_string());
        // A red artifact that's vetted comes back Vetted, not Quarantined.
        let v = verdict(VerdictLevel::Red);
        assert_eq!(eval(Some(&v), "v:1", &policy, &vetted), PolicyState::Vetted);
    }

    #[test]
    fn allowlist_overrides_verdict() {
        let mut policy = advisory();
        policy.allowlist.push("a:1".to_string());
        let vetted = HashSet::new();
        let v = verdict(VerdictLevel::Red);
        assert_eq!(eval(Some(&v), "a:1", &policy, &vetted), PolicyState::Vetted);
    }

    #[test]
    fn serde_strings_are_kebab() {
        let s = match serde_json::to_string(&PolicyState::Quarantined) {
            Ok(s) => s,
            Err(e) => panic!("serialize failed: {e}"),
        };
        assert_eq!(s, "\"quarantined\"");
        let e = match serde_json::to_string(&Enforcement::Advisory) {
            Ok(s) => s,
            Err(e) => panic!("serialize failed: {e}"),
        };
        assert_eq!(e, "\"advisory\"");
    }

    #[test]
    fn default_policy_is_off_red_empty() {
        let p = TeamPolicy::default();
        assert_eq!(p.enforcement, Enforcement::Off);
        assert_eq!(p.quarantine_at, VerdictLevel::Red);
        assert!(p.allowlist.is_empty());
        assert!(p.denylist.is_empty());
    }

    #[test]
    fn true_first_run_persists_canonical_default_and_integrity_anchor() {
        let path = temp_policy_path("first-run");
        cleanup_policy(&path);
        let loaded = load_policy_from(&path).expect("first run");
        assert_eq!(loaded.enforcement, Enforcement::Off);
        assert_eq!(loaded.quarantine_at, VerdictLevel::Red);
        assert!(path.exists());
        assert!(policy_anchor_path(&path).exists());
        assert!(matches!(
            read_stored_policy(&path).expect("read"),
            Some(StoredPolicy::Anchored(_))
        ));
        cleanup_policy(&path);
    }

    #[test]
    fn initialized_policy_deletion_corruption_and_hash_mismatch_fail_closed() {
        let deleted = temp_policy_path("deleted");
        save_policy_to(&deleted, &advisory()).expect("seed");
        std::fs::remove_file(&deleted).expect("delete policy data");
        let error = load_policy_from(&deleted).expect_err("deletion must fail");
        assert!(error.contains("previously initialized"));

        let corrupt = temp_policy_path("corrupt");
        save_policy_to(&corrupt, &advisory()).expect("seed");
        std::fs::write(&corrupt, "{ not json").expect("corrupt");
        let error = load_policy_from(&corrupt).expect_err("corruption must fail");
        assert!(error.contains("corrupt"));

        let mismatch = temp_policy_path("mismatch");
        save_policy_to(&mismatch, &advisory()).expect("seed");
        let mut document = match read_stored_policy(&mismatch).expect("read") {
            Some(StoredPolicy::Anchored(policy)) => PolicyDocument {
                version: POLICY_DOCUMENT_VERSION,
                policy,
                sha256: "0".repeat(64),
            },
            _ => panic!("expected anchored policy"),
        };
        document.policy.quarantine_at = VerdictLevel::Yellow;
        let bytes = serde_json::to_vec_pretty(&document).expect("serialize tamper");
        std::fs::write(&mismatch, bytes).expect("tamper");
        let error = load_policy_from(&mismatch).expect_err("hash mismatch must fail");
        assert!(error.contains("embedded integrity hash"));

        let anchor_mismatch = temp_policy_path("anchor-mismatch");
        save_policy_to(&anchor_mismatch, &advisory()).expect("seed");
        write_policy_anchor(&anchor_mismatch, &"f".repeat(64)).expect("tamper anchor");
        let error = load_policy_from(&anchor_mismatch).expect_err("anchor mismatch must fail");
        assert!(error.contains("does not match its integrity anchor"));

        let missing_anchor = temp_policy_path("missing-anchor");
        save_policy_to(&missing_anchor, &advisory()).expect("seed");
        std::fs::remove_file(policy_anchor_path(&missing_anchor)).expect("delete anchor");
        let error = load_policy_from(&missing_anchor).expect_err("missing anchor must fail");
        assert!(error.contains("integrity anchor is missing"));

        cleanup_policy(&deleted);
        cleanup_policy(&corrupt);
        cleanup_policy(&mismatch);
        cleanup_policy(&anchor_mismatch);
        cleanup_policy(&missing_anchor);
    }

    #[test]
    fn audit_evidence_blocks_missing_policy_even_without_policy_anchor() {
        let path = temp_policy_path("audit-evidence");
        cleanup_policy(&path);
        let error = load_policy_at(
            &path,
            true,
            |_transaction_id, _removed, _changed_fields, _before_hash, _after_hash, _rollback| {
                Ok(())
            },
        )
        .expect_err("audit evidence must distinguish deletion from first run");
        assert!(error.contains("previously initialized"));
        assert!(!path.exists());
        cleanup_policy(&path);
    }

    #[test]
    fn valid_unanchored_policy_migrates_without_an_audit_append() {
        let path = temp_policy_path("legacy");
        let legacy = TeamPolicy {
            enforcement: Enforcement::Advisory,
            quarantine_at: VerdictLevel::Yellow,
            allowlist: vec![" zeta:1 ".to_string(), "alpha:1".to_string()],
            denylist: vec!["blocked:1".to_string()],
        };
        save_policy_raw_to(&path, &legacy).expect("seed legacy");
        let mut audit_calls = 0;
        let loaded = load_policy_at(
            &path,
            true,
            |_transaction_id, _removed, _changed_fields, _before_hash, _after_hash, _rollback| {
                audit_calls += 1;
                Ok(())
            },
        )
        .expect("migrate");
        assert_eq!(loaded.allowlist, ["alpha:1", "zeta:1"]);
        assert_eq!(audit_calls, 0, "migration must not rewrite audit history");
        assert!(policy_anchor_path(&path).exists());
        assert!(matches!(
            read_stored_policy(&path).expect("read"),
            Some(StoredPolicy::Anchored(_))
        ));
        cleanup_policy(&path);
    }

    #[test]
    fn save_then_load_roundtrips() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("index_policy_rt_{}", crate::util::now_unix()));
        let path = dir.join("policy.json");

        let mut policy = advisory();
        policy.quarantine_at = VerdictLevel::Yellow;
        policy.allowlist.push("ok:1".to_string());
        policy.denylist.push("no:1".to_string());

        match save_policy_to(&path, &policy) {
            Ok(()) => {}
            Err(e) => panic!("save failed: {e}"),
        }

        let loaded = match load_policy_from(&path) {
            Ok(p) => p,
            Err(e) => panic!("load failed: {e}"),
        };
        assert_eq!(loaded.enforcement, Enforcement::Advisory);
        assert_eq!(loaded.quarantine_at, VerdictLevel::Yellow);
        assert_eq!(loaded.allowlist, vec!["ok:1".to_string()]);
        assert_eq!(loaded.denylist, vec!["no:1".to_string()]);

        // Cleanup.
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_ids_are_trimmed_sorted_and_deduplicated() {
        let policy = TeamPolicy {
            allowlist: vec![
                " zeta:1 ".to_string(),
                "alpha:1".to_string(),
                "alpha:1".to_string(),
            ],
            denylist: vec!["omega:1".to_string(), " beta:1 ".to_string()],
            ..TeamPolicy::default()
        };
        let normalized = normalize_and_validate(policy).expect("normalize");
        assert_eq!(normalized.allowlist, ["alpha:1", "zeta:1"]);
        assert_eq!(normalized.denylist, ["beta:1", "omega:1"]);
    }

    #[test]
    fn overlap_demo_ids_and_oversized_lists_are_rejected() {
        let overlap = TeamPolicy {
            allowlist: vec!["same:1".to_string()],
            denylist: vec![" same:1 ".to_string()],
            ..TeamPolicy::default()
        };
        assert!(normalize_and_validate(overlap)
            .expect_err("overlap rejected")
            .contains("both allowlist and denylist"));

        let demo = TeamPolicy {
            allowlist: vec!["index-demo:travel-manager-legacy".to_string()],
            ..TeamPolicy::default()
        };
        let error = normalize_and_validate(demo).expect_err("demo rejected");
        assert!(error.contains("index-demo:travel-manager-legacy"));

        let oversized = TeamPolicy {
            allowlist: vec!["x:1".to_string(); MAX_POLICY_IDS_PER_LIST + 1],
            ..TeamPolicy::default()
        };
        assert!(normalize_and_validate(oversized)
            .expect_err("oversized list rejected")
            .contains("exceeds maximum"));

        let invalid_threshold = TeamPolicy {
            quarantine_at: VerdictLevel::NotScanned,
            ..TeamPolicy::default()
        };
        assert!(normalize_and_validate(invalid_threshold)
            .expect_err("not-scanned threshold rejected")
            .contains("quarantineAt"));
    }

    #[test]
    fn failed_audit_append_rolls_policy_back() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("index_policy_tx_{}", crate::util::now_unix()));
        let path = dir.join("policy.json");
        let before = TeamPolicy::default();
        let mut after = advisory();
        after.denylist.push("blocked:1".to_string());
        save_policy_to(&path, &before).expect("seed");

        let mut calls = 0;
        let error = commit_with_audit_at(&path, &before, &after, |_transaction_id, rollback| {
            calls += 1;
            if rollback {
                Ok(())
            } else {
                Err("injected audit failure".to_string())
            }
        })
        .expect_err("transaction fails");

        assert!(error.contains("rolled back"));
        assert_eq!(calls, 2);
        assert_eq!(load_policy_from(&path).expect("load"), before);
        assert!(!transaction_path(&path).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_op_policy_commit_writes_no_audit_or_journal() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("index_policy_noop_{}", crate::util::now_unix()));
        let path = dir.join("policy.json");
        let policy = TeamPolicy::default();
        save_policy_to(&path, &policy).expect("seed");
        let mut audit_calls = 0;
        commit_with_audit_at(&path, &policy, &policy, |_transaction_id, _rollback| {
            audit_calls += 1;
            Ok(())
        })
        .expect("no-op");
        assert_eq!(audit_calls, 0);
        assert!(!transaction_path(&path).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reset_is_a_persisted_audited_policy_change() {
        let path = temp_policy_path("reset");
        let before = TeamPolicy {
            enforcement: Enforcement::Advisory,
            quarantine_at: VerdictLevel::Yellow,
            allowlist: vec![],
            denylist: vec!["blocked:1".to_string()],
        };
        let reset = TeamPolicy::default();
        save_policy_to(&path, &before).expect("seed");
        let mut audit_events = 0;
        commit_with_audit_at(&path, &before, &reset, |_transaction_id, rollback| {
            assert!(!rollback);
            audit_events += 1;
            Ok(())
        })
        .expect("reset");
        assert_eq!(audit_events, 1);
        assert_eq!(load_policy_from(&path).expect("load reset"), reset);
        assert!(path.exists());
        assert!(policy_anchor_path(&path).exists());
        cleanup_policy(&path);
    }

    #[test]
    fn confirmed_weakening_appends_exactly_one_committed_event() {
        let path = temp_policy_path("confirmed-weakening");
        let before = TeamPolicy {
            enforcement: Enforcement::Advisory,
            quarantine_at: VerdictLevel::Yellow,
            allowlist: vec![],
            denylist: vec!["blocked:1".to_string()],
        };
        let after = TeamPolicy::default();
        save_policy_to(&path, &before).expect("seed");

        let confirmed = true;
        let mut events = Vec::new();
        if confirmed {
            commit_with_audit_at(&path, &before, &after, |transaction_id, rollback| {
                events.push((transaction_id.to_string(), rollback));
                Ok(())
            })
            .expect("confirmed weakening");
        }

        assert_eq!(events.len(), 1);
        assert!(!events[0].1);
        assert_eq!(load_policy_from(&path).expect("load"), after);
        cleanup_policy(&path);
    }

    #[test]
    fn pending_journal_recovers_old_policy_before_load() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("index_policy_recovery_{}", crate::util::now_unix()));
        let path = dir.join("policy.json");
        let before = TeamPolicy::default();
        let after = advisory();
        save_policy_to(&path, &after).expect("simulate persisted uncommitted policy");
        let transaction = PolicyTransaction {
            version: POLICY_TX_VERSION,
            transaction_id: "recovery-test".to_string(),
            before: before.clone(),
            after,
        };
        write_transaction(&transaction_path(&path), &transaction).expect("write journal");

        let mut recovered_id = String::new();
        assert!(recover_pending_at(&path, |transaction_id| {
            recovered_id = transaction_id.to_string();
            Ok(())
        })
        .expect("recover"));
        assert_eq!(recovered_id, "recovery-test");
        assert_eq!(load_policy_from(&path).expect("load"), before);
        assert!(!transaction_path(&path).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_demo_policy_ids_migrate_with_named_audit_evidence() {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "index_policy_demo_migration_{}",
            crate::util::now_unix()
        ));
        let path = dir.join("policy.json");
        let legacy = TeamPolicy {
            denylist: vec!["index-demo:travel-manager-legacy".to_string()],
            ..TeamPolicy::default()
        };
        save_policy_raw_to(&path, &legacy).expect("seed legacy");

        let mut audited_removed = Vec::new();
        let migrated = migrate_legacy_demo_ids_at(
            &path,
            &legacy,
            |_transaction_id, removed, changed_fields, before_hash, after_hash, rollback| {
                assert!(!rollback);
                assert_ne!(before_hash, after_hash);
                assert_eq!(changed_fields, ["denylist"]);
                audited_removed = removed.to_vec();
                Ok(())
            },
        )
        .expect("migrate")
        .expect("migration happened");

        assert_eq!(audited_removed, ["index-demo:travel-manager-legacy"]);
        assert!(migrated.denylist.is_empty());
        assert_eq!(load_policy_from(&path).expect("load"), migrated);
        assert!(!transaction_path(&path).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_demo_migration_audit_restores_legacy_policy() {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "index_policy_demo_rollback_{}",
            crate::util::now_unix()
        ));
        let path = dir.join("policy.json");
        let legacy = TeamPolicy {
            allowlist: vec!["index-demo:legacy".to_string()],
            ..TeamPolicy::default()
        };
        save_policy_raw_to(&path, &legacy).expect("seed legacy");

        let error = migrate_legacy_demo_ids_at(
            &path,
            &legacy,
            |_transaction_id, _removed, _changed_fields, _before_hash, _after_hash, rollback| {
                if rollback {
                    Ok(())
                } else {
                    Err("injected migration audit failure".to_string())
                }
            },
        )
        .expect_err("migration must fail");

        assert!(error.contains("migration audit failed"));
        assert_eq!(load_policy_raw_from(&path).expect("raw load"), legacy);
        assert!(!transaction_path(&path).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
