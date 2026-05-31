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
        } else if let Some(seq) = v.as_sequence() {
            Some(
                seq.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect(),
            )
        } else {
            None
        }
    }
}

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
