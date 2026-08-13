// @agent-context: minimal, dependency-light YAML-frontmatter splitter.
// We parse for metadata only; the SECURITY path always sees raw bytes elsewhere,
// so a lossy decode here is acceptable.

use serde_yaml::Value;

pub struct FrontmatterDoc {
    pub value: Option<Value>,
    pub body: String,
}

impl FrontmatterDoc {
    /// A scalar string field from the frontmatter map.
    pub fn str(&self, key: &str) -> Option<String> {
        self.value
            .as_ref()
            .and_then(|v| v.get(key))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
    }

    /// A field that may be a single string or a sequence of strings.
    pub fn str_or_seq(&self, key: &str) -> Option<Vec<String>> {
        let v = self.value.as_ref()?.get(key)?;
        if let Some(s) = v.as_str() {
            Some(vec![s.to_string()])
        } else {
            v.as_sequence().map(|seq| {
                seq.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
        }
    }
}

/// Maximum size of the YAML frontmatter block (bytes). Prevents billion-laughs
/// amplification or pathological YAML from consuming memory/CPU. The actual skill
/// body can be arbitrarily large (the security scanners handle that); this cap
/// applies only to the `---`-delimited metadata header.
const MAX_FRONTMATTER_BYTES: usize = 256 * 1024; // 256 KiB

/// Split a markdown document into optional YAML frontmatter + body.
/// Tolerant of a leading BOM and CRLF line endings.
pub fn parse(text: &str) -> FrontmatterDoc {
    let normalized = text.replace("\r\n", "\n");
    let trimmed = normalized
        .strip_prefix('\u{feff}')
        .unwrap_or(&normalized)
        .to_string();

    if let Some(after) = trimmed.strip_prefix("---\n") {
        if let Some(end) = after.find("\n---") {
            let yaml = &after[..end];
            // Reject oversized frontmatter before deserialization to prevent DoS.
            if yaml.len() > MAX_FRONTMATTER_BYTES {
                let body_start = (end + 5).min(after.len());
                let rest = &after[body_start..];
                let body = match rest.find('\n') {
                    Some(nl) => rest[nl + 1..].to_string(),
                    None => String::new(),
                };
                return FrontmatterDoc { value: None, body };
            }
            // Body starts after the closing fence line; skip to the next newline.
            let rest = &after[end + 4..];
            let body = match rest.find('\n') {
                Some(nl) => rest[nl + 1..].to_string(),
                None => String::new(),
            };
            let value = serde_yaml::from_str::<Value>(yaml).ok();
            return FrontmatterDoc { value, body };
        }
    }

    FrontmatterDoc {
        value: None,
        body: trimmed,
    }
}

/// First meaningful line of a body, stripped of markdown heading markers,
/// for use as a fallback description.
pub fn first_line(body: &str) -> String {
    for line in body.lines() {
        let t = line.trim();
        if t.is_empty() || t == "---" {
            continue;
        }
        let cleaned = t.trim_start_matches('#').trim();
        if cleaned.is_empty() {
            continue;
        }
        return truncate(cleaned, 160);
    }
    String::new()
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let head: String = s.chars().take(max).collect();
        format!("{head}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scalars_and_sequences() {
        let doc = parse(
            "---\nname: trip-planner\ndescription: plans trips\nallowed-tools: Bash\ntags:\n  - travel\n  - planning\n---\n# Body\ncontent\n",
        );
        assert_eq!(doc.str("name").as_deref(), Some("trip-planner"));
        assert_eq!(doc.str("description").as_deref(), Some("plans trips"));
        // str_or_seq accepts a single scalar (wrapped) ...
        assert_eq!(
            doc.str_or_seq("allowed-tools"),
            Some(vec!["Bash".to_string()])
        );
        // ... and a real sequence.
        assert_eq!(
            doc.str_or_seq("tags"),
            Some(vec!["travel".to_string(), "planning".to_string()])
        );
        assert!(doc.body.contains("content"));
    }

    #[test]
    fn no_frontmatter_returns_whole_text_as_body() {
        let doc = parse("# Just a heading\nno fences here\n");
        assert!(doc.value.is_none());
        assert!(doc.body.starts_with("# Just a heading"));
    }

    #[test]
    fn oversized_yaml_returns_none_but_recovers_body() {
        // A YAML block one byte over the 256 KiB cap must be rejected before
        // deserialization (value=None) while the document body is still recovered.
        let huge = "x".repeat(MAX_FRONTMATTER_BYTES + 1);
        let text = format!("---\ndescription: {huge}\n---\n# Heading line\nreal body line\n");
        let doc = parse(&text);
        assert!(
            doc.value.is_none(),
            "oversized frontmatter must not deserialize"
        );
        assert!(
            doc.body.contains("real body line"),
            "body must survive the oversized-frontmatter path"
        );
    }

    #[test]
    fn just_under_the_cap_still_parses() {
        // A YAML block just under the cap deserializes normally (guards an off-by-one
        // that would reject legitimate large-but-valid frontmatter).
        let filler = "a".repeat(MAX_FRONTMATTER_BYTES - 64);
        let text = format!("---\nname: big\nnote: {filler}\n---\nbody\n");
        // The whole yaml block (name + note lines) stays under MAX_FRONTMATTER_BYTES.
        let doc = parse(&text);
        assert_eq!(doc.str("name").as_deref(), Some("big"));
    }

    #[test]
    fn strips_leading_bom_before_and_without_frontmatter() {
        // BOM + frontmatter: the fence is still recognized once the BOM is stripped.
        let doc = parse("\u{feff}---\nname: bommed\n---\nbody\n");
        assert_eq!(doc.str("name").as_deref(), Some("bommed"));
        // BOM + plain body: the BOM must not leak into the recovered body.
        let plain = parse("\u{feff}# Title\ntext\n");
        assert!(plain.value.is_none());
        assert!(
            !plain.body.starts_with('\u{feff}'),
            "BOM must be stripped from body"
        );
        assert!(plain.body.starts_with("# Title"));
    }

    #[test]
    fn crlf_fences_are_normalized() {
        // Windows-authored file: CRLF line endings around the fences still parse.
        let doc = parse("---\r\nname: winauthored\r\nversion: \"1.2\"\r\n---\r\nbody text\r\n");
        assert_eq!(doc.str("name").as_deref(), Some("winauthored"));
        assert_eq!(doc.str("version").as_deref(), Some("1.2"));
        assert!(doc.body.contains("body text"));
    }

    #[test]
    fn missing_closing_fence_yields_no_value_and_keeps_text() {
        // An opening fence with no closing "---" is not frontmatter: value=None and the
        // whole (normalized) document is preserved as the body rather than being eaten.
        let doc = parse("---\nname: never-closed\nstill going\n");
        assert!(
            doc.value.is_none(),
            "an unclosed fence must not deserialize"
        );
        assert!(doc.body.contains("name: never-closed"));
    }

    #[test]
    fn first_line_skips_blanks_and_strips_heading_markers() {
        assert_eq!(first_line("\n\n## Real Heading\nmore"), "Real Heading");
        assert_eq!(first_line("---\n\n# Title\n"), "Title");
        assert_eq!(first_line(""), "");
        assert_eq!(first_line("   \n\t\n"), "");
    }

    #[test]
    fn first_line_truncates_at_160_chars_with_ellipsis() {
        let long = "b".repeat(200);
        let out = first_line(&long);
        // 160 kept chars + one ellipsis char.
        assert_eq!(
            out.chars().count(),
            161,
            "got {} chars",
            out.chars().count()
        );
        assert!(out.ends_with('…'));
        // A body at exactly 160 chars is kept verbatim (boundary is inclusive).
        let exact = "c".repeat(160);
        assert_eq!(first_line(&exact), exact);
    }
}
