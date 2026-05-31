// @agent-context: tiny cross-cutting helpers. No business logic.

use std::time::{SystemTime, UNIX_EPOCH};

/// Current unix time in seconds (0 on the impossible clock-before-epoch case;
/// never panics — honors the no-unwrap rule).
pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Lowercase hex SHA-256 of the given bytes. Used for stable artifact ids
/// and content fingerprints (known-malicious cross-reference).
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}
