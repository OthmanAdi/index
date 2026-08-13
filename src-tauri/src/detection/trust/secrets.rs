// @agent-context: leaked-secret detector. High-precision patterns only (AWS keys,
// GitHub tokens, Anthropic/OpenAI keys, PEM private keys) so a security lead's first
// run is not buried in false positives. Obvious placeholders/examples are suppressed,
// and every match is REDACTED before it leaves the backend (the UI never sees the
// full secret). Severity is Warn: real, but agent config is full of examples, so we
// surface rather than block.
//
// @agent-context: two precision controls layered on top of the literal patterns:
//   1. a Shannon-entropy gate (entropy_per_char > 3.5 bits AND len >= 32) powers a
//      generic "unknown high-entropy token" rule so custom/vendor API keys are caught
//      without flooding on dictionary words, and it also rescues real keys that happen
//      to sit inside fenced ``` code blocks.
//   2. fenced code blocks are treated as documentation: a literal-pattern match inside
//      one is dropped UNLESS it also clears the entropy gate (i.e. it looks like a real
//      secret, not a prose example).

use std::sync::OnceLock;

use regex::Regex;

use crate::models::security::{Finding, FindingCategory, Severity};

/// Minimum Shannon entropy (bits per character) for a token to count as
/// "high entropy". Real random keys sit well above this; English words and
/// repetitive identifiers sit below it.
const ENTROPY_BITS_PER_CHAR: f64 = 3.5;

/// Minimum token length before the entropy gate is even considered. Short
/// tokens can score high entropy by chance, so we require real key length.
const ENTROPY_MIN_LEN: usize = 32;

/// Cap findings per artifact (mirrors egress.rs): a token-dense file must not balloon
/// the findings Vec serialized over IPC, and the cap also bounds push_unique's linear
/// overlap scan. The verdict is already made by the first findings; truncate silently.
const MAX_FINDINGS: usize = 6;

struct SecretRule {
    id: &'static str,
    label: &'static str,
    re: Regex,
}

fn rules() -> &'static Vec<SecretRule> {
    static RULES: OnceLock<Vec<SecretRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        let mut v = Vec::new();
        let mut add = |id, label, pat: &str| {
            if let Ok(re) = Regex::new(pat) {
                v.push(SecretRule { id, label, re });
            }
        };
        add(
            "secret.aws_access_key",
            "AWS access key id",
            r"AKIA[0-9A-Z]{16}",
        );
        add(
            "secret.github_token",
            "GitHub token",
            r"gh[pousr]_[A-Za-z0-9]{36,}",
        );
        // GitHub fine-grained personal access tokens carry the github_pat_ prefix.
        add(
            "secret.github_fine_grained_pat",
            "GitHub fine-grained PAT",
            r"github_pat_[0-9A-Za-z_]{22,}",
        );
        add(
            "secret.anthropic_key",
            "Anthropic API key",
            r"sk-ant-[A-Za-z0-9_\-]{20,}",
        );
        // @agent-context: OpenAI bare sk- keys are the worst false-positive source
        // (any "sk-" + 32 chars trips it). We match the shape here but gate it in
        // scan(): a project/service-account prefix is trusted outright, while a bare
        // sk- token must also clear the entropy gate to be reported.
        add(
            "secret.openai_key",
            "OpenAI API key",
            r"sk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}",
        );
        add(
            "secret.private_key",
            "PEM private key block",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        );
        v
    })
}

/// Candidate tokens for the generic high-entropy rule: any long run of
/// key-ish characters. The entropy gate, not the pattern, decides what fires.
fn generic_token_re() -> &'static Option<Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[A-Za-z0-9_\-]{32,}").ok())
}

pub fn scan(text: &str) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    let fences = fenced_ranges(text);

    for rule in rules() {
        if findings.len() >= MAX_FINDINGS {
            break;
        }
        for m in rule.re.find_iter(text) {
            if findings.len() >= MAX_FINDINGS {
                break;
            }
            let matched = m.as_str();

            // OpenAI rule would also catch sk-ant-... — let the Anthropic rule own those.
            if rule.id == "secret.openai_key" && matched.starts_with("sk-ant-") {
                continue;
            }

            // OpenAI bare sk- (no project/service prefix) is too noisy on its own:
            // require it to also look random. Prefixed keys are trusted as-is.
            if rule.id == "secret.openai_key"
                && !matched.starts_with("sk-proj-")
                && !matched.starts_with("sk-svcacct-")
                && !passes_entropy_gate(matched)
            {
                continue;
            }

            if is_placeholder(matched) {
                continue;
            }

            // Inside a fenced code block we treat literal matches as documentation
            // unless they actually look like a live secret (clear the entropy gate).
            if in_any_range(m.start(), &fences) && !passes_entropy_gate(matched) {
                continue;
            }

            push_unique(
                &mut findings,
                Finding {
                    id: rule.id.to_string(),
                    severity: Severity::Warn,
                    category: FindingCategory::Secret,
                    message: format!("Possible {} committed in plaintext.", rule.label),
                    span: Some((m.start(), m.end())),
                    snippet: Some(redact(matched)),
                },
            );
        }
    }

    // Generic catch-all: unknown / vendor API keys that no literal rule covers.
    // Only high-entropy long tokens qualify, so dictionary text never trips it.
    if let Some(re) = generic_token_re() {
        for m in re.find_iter(text) {
            if findings.len() >= MAX_FINDINGS {
                break;
            }
            let matched = m.as_str();
            if is_placeholder(matched) || !passes_entropy_gate(matched) {
                continue;
            }
            push_unique(
                &mut findings,
                Finding {
                    id: "secret.high_entropy_token".to_string(),
                    severity: Severity::Warn,
                    category: FindingCategory::Secret,
                    message: "Possible high-entropy secret (unrecognized API key) in plaintext."
                        .to_string(),
                    span: Some((m.start(), m.end())),
                    snippet: Some(redact(matched)),
                },
            );
        }
    }

    findings
}

/// Push a finding unless an existing one already covers an overlapping span
/// (so the generic rule does not double-report what a literal rule caught).
/// Enforces MAX_FINDINGS as the final backstop for every caller.
fn push_unique(findings: &mut Vec<Finding>, f: Finding) {
    if findings.len() >= MAX_FINDINGS {
        return;
    }
    if let Some((s, e)) = f.span {
        let overlaps = findings.iter().any(|g| match g.span {
            Some((gs, ge)) => s < ge && gs < e,
            None => false,
        });
        if overlaps {
            return;
        }
    }
    findings.push(f);
}

/// Shannon-entropy gate: a token qualifies as a likely real secret when it is
/// long enough, its per-character entropy clears the threshold, AND it has the
/// character-class mix of a key rather than prose. This is the single helper
/// behind the generic rule, the bare-OpenAI tightening, and the fenced-code
/// rescue.
///
/// @agent-context: entropy alone is not enough. A diverse English sentence
/// ("the_quick_brown_fox_...") can clear 3.5 bits/char, so we also require the
/// token to *look* like a key (contains a digit, is not a word-like run of
/// lowercase-plus-separators, and is not an UPPER_SNAKE constant). That mix is
/// what separates random keys from identifiers without re-introducing the
/// false positives the literal rules were written to avoid.
fn passes_entropy_gate(s: &str) -> bool {
    if s.chars().count() < ENTROPY_MIN_LEN {
        return false;
    }
    shannon_entropy_per_char(s) > ENTROPY_BITS_PER_CHAR && looks_keylike(s)
}

/// Heuristic for "this is a credential, not an identifier or prose token".
/// Keys carry digits and mixed case; words and constants do not.
fn looks_keylike(s: &str) -> bool {
    let mut lower = 0usize;
    let mut upper = 0usize;
    let mut digit = 0usize;
    let mut separator = 0usize;
    for c in s.chars() {
        if c.is_ascii_lowercase() {
            lower += 1;
        } else if c.is_ascii_uppercase() {
            upper += 1;
        } else if c.is_ascii_digit() {
            digit += 1;
        } else {
            // '_' / '-' and anything else non-alphanumeric.
            separator += 1;
        }
    }
    let has_alpha = lower + upper > 0;
    // A word-like token is all-lowercase (or all-uppercase) letters joined by
    // separators, with no digits — that is an identifier/constant, not a key.
    let word_like = digit == 0 && separator > 0 && (upper == 0 || lower == 0);
    digit > 0 && has_alpha && !word_like
}

/// Shannon entropy in bits per character of `s` (0.0 for empty input).
fn shannon_entropy_per_char(s: &str) -> f64 {
    let mut counts: std::collections::HashMap<char, usize> = std::collections::HashMap::new();
    let mut total = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let total_f = total as f64;
    let mut entropy = 0.0f64;
    for &count in counts.values() {
        let p = count as f64 / total_f;
        entropy -= p * p.log2();
    }
    entropy
}

/// Byte ranges (half-open) covered by fenced ``` code blocks. A line whose
/// trimmed content starts with ``` toggles in/out of a fence. An unterminated
/// fence extends to end of input.
fn fenced_ranges(text: &str) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut open_at: Option<usize> = None;
    let mut offset = 0usize;

    for line in text.split_inclusive('\n') {
        let is_fence = line.trim_start().starts_with("```");
        if is_fence {
            match open_at {
                None => {
                    // Fence content starts after this opening line.
                    open_at = Some(offset + line.len());
                }
                Some(start) => {
                    // Content ends where this closing line begins.
                    ranges.push((start, offset));
                    open_at = None;
                }
            }
        }
        offset += line.len();
    }

    if let Some(start) = open_at {
        ranges.push((start, text.len()));
    }
    ranges
}

/// True if `pos` falls within any of the (half-open) ranges.
fn in_any_range(pos: usize, ranges: &[(usize, usize)]) -> bool {
    ranges.iter().any(|&(s, e)| pos >= s && pos < e)
}

/// Obvious docs/example values that should not alarm anyone.
fn is_placeholder(s: &str) -> bool {
    let lower = s.to_lowercase();
    lower.contains("example")
        || lower.contains("xxxx")
        || lower.contains("your")
        || lower.contains("placeholder")
        || lower.contains("redacted")
        || s.contains('<')
        || s.contains("...")
}

/// Keep the first 4 and last 2 characters; mask the middle.
fn redact(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let n = chars.len();
    if n <= 8 {
        return "*".repeat(n);
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[n - 2..].iter().collect();
    format!("{head}{}{tail}", "*".repeat(6))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppresses_aws_example_key() {
        let f = scan("aws_access_key_id = AKIAIOSFODNN7EXAMPLE");
        assert!(f.is_empty(), "got {:?}", f);
    }

    #[test]
    fn flags_and_redacts_real_shaped_key() {
        let f = scan("key: AKIA1234567890ABCDEF");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].category, FindingCategory::Secret);
        let snip = f[0].snippet.clone().unwrap_or_default();
        assert!(snip.contains('*'));
        assert!(!snip.contains("1234567890"));
    }

    #[test]
    fn ignores_ordinary_prose() {
        let f = scan("This skill formats your code and runs the tests.");
        assert!(f.is_empty(), "got {:?}", f);
    }

    #[test]
    fn flags_custom_high_entropy_key() {
        // A vendor key no literal rule knows about: random base62, 40 chars.
        let key = "Zx9Qw7Lm2Pv5Tk8Rb3Nf6Hd1Gc4Js0Ya7Ue2Wq9";
        assert!(key.len() >= 32);
        let f = scan(&format!("MYAPP_TOKEN={key}"));
        assert!(
            f.iter().any(|x| x.id == "secret.high_entropy_token"),
            "expected high-entropy finding, got {:?}",
            f
        );
        // And it is redacted, never echoed in full.
        let snip = f
            .iter()
            .find(|x| x.id == "secret.high_entropy_token")
            .and_then(|x| x.snippet.clone())
            .unwrap_or_default();
        assert!(snip.contains('*'));
        assert!(!snip.contains(key));
    }

    #[test]
    fn does_not_flag_low_entropy_dictionary_string() {
        // 40 chars but only two distinct characters -> low entropy.
        let low = "abababababababababababababababababababab";
        assert!(low.len() >= 32);
        let f = scan(&format!("note = {low}"));
        assert!(
            f.is_empty(),
            "low-entropy string must not trip the gate, got {:?}",
            f
        );
    }

    #[test]
    fn does_not_flag_long_natural_language() {
        // Long repetitive identifier-ish prose stays under the gate.
        let f = scan("the_quick_brown_fox_jumps_over_the_lazy_sleeping_dog_again");
        assert!(f.is_empty(), "got {:?}", f);
    }

    #[test]
    fn flags_github_fine_grained_pat() {
        let pat = "github_pat_11ABCDE0Y0aBcDeFgHiJkL_MnOpQrStUvWxYz0123456789AbCdEfGh";
        let f = scan(&format!("token: {pat}"));
        assert!(
            f.iter().any(|x| x.id == "secret.github_fine_grained_pat"),
            "expected fine-grained PAT finding, got {:?}",
            f
        );
        // Generic rule must not double-report it.
        let count = f.len();
        assert_eq!(count, 1, "expected exactly one finding, got {:?}", f);
    }

    #[test]
    fn suppresses_placeholder_pat() {
        let f = scan("token: github_pat_YOUR_TOKEN_HERE_REPLACE_ME_XXXX");
        assert!(f.is_empty(), "got {:?}", f);
    }

    #[test]
    fn flags_openai_proj_key() {
        let key = "sk-proj-AbCdEf0123456789AbCdEf0123456789AbCd";
        let f = scan(&format!("OPENAI_API_KEY={key}"));
        assert!(
            f.iter().any(|x| x.id == "secret.openai_key"),
            "expected openai finding, got {:?}",
            f
        );
    }

    #[test]
    fn bare_openai_token_needs_entropy() {
        // Bare sk- + low-entropy filler does NOT fire (tightened rule).
        let low = "sk-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let f = scan(&format!("key={low}"));
        assert!(
            !f.iter().any(|x| x.id == "secret.openai_key"),
            "low-entropy bare sk- must not fire, got {:?}",
            f
        );

        // Bare sk- + genuinely random body DOES fire via the entropy gate.
        let hi = "sk-Zx9Qw7Lm2Pv5Tk8Rb3Nf6Hd1Gc4Js0Ya7Ue";
        let f2 = scan(&format!("key={hi}"));
        assert!(
            f2.iter()
                .any(|x| x.id == "secret.openai_key" || x.id == "secret.high_entropy_token"),
            "high-entropy bare sk- must fire, got {:?}",
            f2
        );
    }

    #[test]
    fn skips_low_entropy_match_inside_fenced_block() {
        // A documented example AWS-shaped key inside ``` is treated as docs and
        // suppressed (it does not clear the entropy gate).
        let doc = "Here is the format:\n```\nAKIAAAAAAAAAAAAAAAAA\n```\n";
        let f = scan(doc);
        assert!(
            f.is_empty(),
            "low-entropy fenced example must be suppressed, got {:?}",
            f
        );
    }

    #[test]
    fn rescues_real_secret_inside_fenced_block() {
        // A genuinely random key inside ``` still fires, because it clears the gate.
        let key = "Zx9Qw7Lm2Pv5Tk8Rb3Nf6Hd1Gc4Js0Ya7Ue2Wq9";
        let doc = format!("```\nexport TOKEN={key}\n```\n");
        let f = scan(&doc);
        assert!(
            !f.is_empty(),
            "real secret inside fence must still be flagged, got {:?}",
            f
        );
    }

    #[test]
    fn findings_are_capped_per_artifact() {
        // Ten distinct AWS-shaped keys on separate lines: the report stops at the cap.
        let mut doc = String::new();
        for i in 0..10 {
            doc.push_str(&format!("key_{i} = AKIA{:016}\n", i * 7 + 1));
        }
        let f = scan(&doc);
        assert_eq!(f.len(), MAX_FINDINGS, "got {:?}", f.len());
    }

    #[test]
    fn entropy_gate_basics() {
        // Below min length -> never passes regardless of randomness.
        assert!(!passes_entropy_gate("Zx9Qw7Lm2Pv5"));
        // Long + random -> passes.
        assert!(passes_entropy_gate(
            "Zx9Qw7Lm2Pv5Tk8Rb3Nf6Hd1Gc4Js0Ya7Ue2Wq9"
        ));
        // Long + repetitive -> fails.
        assert!(!passes_entropy_gate(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
    }
}
