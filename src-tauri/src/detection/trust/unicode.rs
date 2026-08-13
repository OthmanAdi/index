// @agent-context: hidden-Unicode detector. The "Rules File Backdoor" (Pillar Security,
// 2025) hides bidi-override / zero-width / invisible-tag characters in shared rule and
// skill files so the agent silently follows instructions a human reviewer cannot see.
// We flag those code points and record their BYTE span. We never flag printable RTL
// letters, emoji, or CJK — only genuinely invisible / direction-controlling code points.
// A single leading BOM is allowed (common on Windows-authored files).

use crate::models::security::{Finding, FindingCategory, Severity};

/// Cap findings per artifact (mirrors egress.rs): a file laced with thousands of hidden
/// chars must not balloon the findings Vec serialized over IPC. The verdict is already
/// made by the first findings, so the tail is silently truncated.
const MAX_FINDINGS: usize = 6;

pub fn scan(text: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    for (i, ch) in text.char_indices() {
        if findings.len() >= MAX_FINDINGS {
            break;
        }
        // A single BOM at the very start of the file is benign.
        if i == 0 && ch == '\u{FEFF}' {
            continue;
        }
        let span = Some((i, i + ch.len_utf8()));
        let (severity, label) = match ch {
            // Bidirectional overrides / isolates — the core backdoor vector.
            '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' => (
                Severity::High,
                "bidirectional text-direction control character",
            ),
            // Zero-width characters used to hide or split tokens.
            '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FEFF}' => {
                (Severity::Warn, "zero-width / invisible character")
            }
            // Unicode tag characters — fully invisible, used to smuggle instructions.
            '\u{E0000}'..='\u{E007F}' => (Severity::High, "invisible Unicode tag character"),
            // Soft hyphen — usually benign, but worth noting.
            '\u{00AD}' => (Severity::Info, "soft hyphen"),
            _ => continue,
        };

        findings.push(Finding {
            id: format!("unicode.hidden.{:04X}", ch as u32),
            severity,
            category: FindingCategory::HiddenUnicode,
            message: format!("Hidden {} (U+{:04X}) at byte {}.", label, ch as u32, i),
            span,
            snippet: None,
        });
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_bidi_override() {
        let f = scan("safe\u{202E}evil");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
    }

    #[test]
    fn ignores_plain_text_rtl_and_emoji() {
        // Arabic letters + an emoji are printable, not hidden — zero findings.
        let f = scan("hello مرحبا 🚀 world");
        assert!(f.is_empty(), "got {:?}", f);
    }

    #[test]
    fn leading_bom_is_ok_but_midfile_is_flagged() {
        assert!(scan("\u{FEFF}clean").is_empty());
        assert_eq!(scan("clean\u{FEFF}here").len(), 1);
    }

    #[test]
    fn findings_are_capped_per_artifact() {
        // 40 zero-width chars: the Vec must stop at the cap, not report all 40.
        let laced = "x\u{200B}".repeat(40);
        let f = scan(&laced);
        assert_eq!(f.len(), MAX_FINDINGS, "got {}", f.len());
    }

    #[test]
    fn flags_invisible_tag_char_and_soft_hyphen_with_exact_spans() {
        // U+E0001 (tag char, 4 UTF-8 bytes) after 2 ASCII bytes: span (2, 6).
        let f = scan("ab\u{E0001}cd");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].span, Some((2, 6)));

        // U+00AD soft hyphen (2 UTF-8 bytes) after 3 ASCII bytes: span (3, 5).
        let f = scan("hyp\u{00AD}hen");
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Info);
        assert_eq!(f[0].span, Some((3, 5)));
    }
}
