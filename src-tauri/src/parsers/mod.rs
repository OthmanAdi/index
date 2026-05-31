// @agent-context: format parsers. frontmatter splits YAML+body; claude_hooks
// turns a Claude settings.json into per-hook synthetic artifacts so the
// highest-severity class (hooks = arbitrary shell) is actually scannable.
pub mod claude_hooks;
pub mod frontmatter;
