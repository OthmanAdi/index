// @agent-context: the agent registry — single source of truth for where each
// coding agent stores its skills / commands / hooks / rules. v2 covers ~56 coding
// agents + the shared ~/.agents/skills store. Adding an agent is one AgentSpec entry.
//
// Paths use $HOME, expanded at scan time. Each glob carries the ArtifactType it yields.
// Only GLOBAL ($HOME-anchored) globs live here — the scanner expands $HOME, not $PROJECT.
//
// @agent-context: settings.json / settings.local.json globs are declared as
// ArtifactType::Config; the scanner routes them to parsers::claude_hooks by filename
// (is_settings_file) and expands them into per-hook Hook artifacts. Keep them as Config.

use crate::models::artifact::ArtifactType;

pub struct GlobSpec {
    pub pattern: &'static str,
    pub artifact_type: ArtifactType,
}

pub struct AgentSpec {
    pub id: &'static str,
    pub name: &'static str,
    /// Brand color (hex) used by the UI for the agent chip.
    pub color: &'static str,
    pub globs: Vec<GlobSpec>,
}

fn g(pattern: &'static str, artifact_type: ArtifactType) -> GlobSpec {
    GlobSpec { pattern, artifact_type }
}

/// The shared cross-agent skills store, read by many agents.
fn shared_skills() -> GlobSpec {
    g("$HOME/.agents/skills/**/SKILL.md", ArtifactType::Skill)
}

pub fn registry() -> Vec<AgentSpec> {
    vec![
        AgentSpec {
            id: "claude-code",
            name: "Claude Code",
            color: "#f28c54",
            globs: vec![
                g("$HOME/.claude/skills/**/SKILL.md", ArtifactType::Skill),
                g("$HOME/.claude/commands/**/*.md", ArtifactType::Command),
                g("$HOME/.claude/agents/**/*.md", ArtifactType::Rule),
                g("$HOME/.claude/settings.json", ArtifactType::Config),
                g("$HOME/.claude/settings.local.json", ArtifactType::Config),
                g("$HOME/.claude/CLAUDE.md", ArtifactType::Rule),
                shared_skills(),
            ],
        },
        AgentSpec {
            id: "codex",
            name: "Codex",
            color: "#4dc8b0",
            globs: vec![
                g("$HOME/.codex/skills/**/SKILL.md", ArtifactType::Skill),
                g("$HOME/.codex/AGENTS.md", ArtifactType::Rule),
                shared_skills(),
            ],
        },
        AgentSpec {
            id: "opencode",
            name: "OpenCode",
            color: "#5ab0ff",
            globs: vec![
                g("$HOME/.config/opencode/skills/**/SKILL.md", ArtifactType::Skill),
                shared_skills(),
            ],
        },
        AgentSpec {
            id: "github-copilot",
            name: "GitHub Copilot",
            color: "#57a0ff",
            globs: vec![
                g("$HOME/.copilot/skills/**/SKILL.md", ArtifactType::Skill),
                g("$HOME/.copilot/skills/**/*.instructions.md", ArtifactType::Rule),
                shared_skills(),
            ],
        },
        AgentSpec {
            id: "cursor",
            name: "Cursor",
            color: "#a58cff",
            globs: vec![
                g("$HOME/.cursor/skills/**/SKILL.md", ArtifactType::Skill),
                g("$HOME/.cursor/rules/**/*.mdc", ArtifactType::Rule),
                shared_skills(),
            ],
        },
        AgentSpec {
            id: "crush",
            name: "Crush",
            color: "#e08f54",
            globs: vec![
                g("$HOME/.config/crush/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "windsurf",
            name: "Windsurf",
            color: "#49bed9",
            globs: vec![
                g("$HOME/.codeium/windsurf/skills/**/SKILL.md", ArtifactType::Skill),
                g("$HOME/.windsurf/global_rules.md", ArtifactType::Rule),
            ],
        },
        AgentSpec {
            id: "gemini-cli",
            name: "Gemini CLI",
            color: "#d5b347",
            globs: vec![
                g("$HOME/.gemini/skills/**/SKILL.md", ArtifactType::Skill),
                g("$HOME/.gemini/GEMINI.md", ArtifactType::Rule),
                shared_skills(),
            ],
        },
        AgentSpec {
            id: "cline",
            name: "Cline",
            color: "#d082d6",
            globs: vec![
                g("$HOME/.cline/skills/**/SKILL.md", ArtifactType::Skill),
                shared_skills(),
            ],
        },
        AgentSpec {
            id: "roo",
            name: "Roo Code",
            color: "#cf7ca7",
            globs: vec![
                g("$HOME/.roo/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "continue",
            name: "Continue",
            color: "#5fb77b",
            globs: vec![
                g("$HOME/.continue/skills/**/SKILL.md", ArtifactType::Skill),
                g("$HOME/.continue/rules/**/*.md", ArtifactType::Rule),
            ],
        },
        AgentSpec {
            id: "aider",
            name: "Aider",
            color: "#82b36d",
            globs: vec![
                g("$HOME/.aider.conf.yml", ArtifactType::Config),
            ],
        },
        AgentSpec {
            id: "tabnine-cli",
            name: "Tabnine CLI",
            color: "#6f88d9",
            globs: vec![
                g("$HOME/.tabnine/agent/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "augment",
            name: "Augment",
            color: "#3fa89a",
            globs: vec![
                g("$HOME/.augment/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "openhands",
            name: "OpenHands",
            color: "#7ea8ff",
            globs: vec![
                g("$HOME/.openhands/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "devin",
            name: "Devin for Terminal",
            color: "#7b9ab2",
            globs: vec![
                g("$HOME/.config/devin/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "aider-desk",
            name: "AiderDesk",
            color: "#89b9a0",
            globs: vec![
                g("$HOME/.aider-desk/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "amp",
            name: "Amp",
            color: "#86a8ff",
            globs: vec![
                g("$HOME/.config/amp/skills/**/SKILL.md", ArtifactType::Skill),
                g("$HOME/.config/agents/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "antigravity",
            name: "Antigravity",
            color: "#8ea467",
            globs: vec![
                g("$HOME/.gemini/antigravity/skills/**/SKILL.md", ArtifactType::Skill),
                shared_skills(),
            ],
        },
        AgentSpec {
            id: "openclaw",
            name: "OpenClaw",
            color: "#6dbf9f",
            globs: vec![
                g("$HOME/.openclaw/skills/**/SKILL.md", ArtifactType::Skill),
                g("$HOME/.clawdbot/skills/**/SKILL.md", ArtifactType::Skill),
                g("$HOME/.moltbot/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "codearts-agent",
            name: "CodeArts Agent",
            color: "#7b89d4",
            globs: vec![
                g("$HOME/.codeartsdoer/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "codebuddy",
            name: "CodeBuddy",
            color: "#5cb6a7",
            globs: vec![
                g("$HOME/.codebuddy/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "codemaker",
            name: "Codemaker",
            color: "#6ca2c2",
            globs: vec![
                g("$HOME/.codemaker/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "codestudio",
            name: "Code Studio",
            color: "#7099d0",
            globs: vec![
                g("$HOME/.codestudio/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "command-code",
            name: "Command Code",
            color: "#8f9cc7",
            globs: vec![
                g("$HOME/.commandcode/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "cortex",
            name: "Cortex Code",
            color: "#6f8ea6",
            globs: vec![
                g("$HOME/.snowflake/cortex/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "deepagents",
            name: "Deep Agents",
            color: "#7b83be",
            globs: vec![
                g("$HOME/.deepagents/agent/skills/**/SKILL.md", ArtifactType::Skill),
                shared_skills(),
            ],
        },
        AgentSpec {
            id: "dexto",
            name: "Dexto",
            color: "#65a8b0",
            globs: vec![
                g("$HOME/.dexto/skills/**/SKILL.md", ArtifactType::Skill),
                shared_skills(),
            ],
        },
        AgentSpec {
            id: "factory-droid",
            name: "Droid",
            color: "#7d9f72",
            globs: vec![
                g("$HOME/.factory/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "firebender",
            name: "Firebender",
            color: "#cf8557",
            globs: vec![
                g("$HOME/.firebender/skills/**/SKILL.md", ArtifactType::Skill),
                shared_skills(),
            ],
        },
        AgentSpec {
            id: "forgecode",
            name: "ForgeCode",
            color: "#9b7abd",
            globs: vec![
                g("$HOME/.forge/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "goose",
            name: "Goose",
            color: "#8bb08a",
            globs: vec![
                g("$HOME/.config/goose/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "junie",
            name: "Junie",
            color: "#a17db0",
            globs: vec![
                g("$HOME/.junie/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "iflow-cli",
            name: "iFlow CLI",
            color: "#6ba9bf",
            globs: vec![
                g("$HOME/.iflow/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "kilo",
            name: "Kilo Code",
            color: "#75b19a",
            globs: vec![
                g("$HOME/.kilocode/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "kimi-cli",
            name: "Kimi Code CLI",
            color: "#6d9ad9",
            globs: vec![
                g("$HOME/.kimi/skills/**/SKILL.md", ArtifactType::Skill),
                g("$HOME/.config/agents/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "kiro-cli",
            name: "Kiro CLI",
            color: "#7ea6c8",
            globs: vec![
                g("$HOME/.kiro/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "kode",
            name: "Kode",
            color: "#71a0b6",
            globs: vec![
                g("$HOME/.kode/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "mcpjam",
            name: "MCPJam",
            color: "#7f9cb8",
            globs: vec![
                g("$HOME/.mcpjam/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "mistral-vibe",
            name: "Mistral Vibe",
            color: "#8fa2d2",
            globs: vec![
                g("$HOME/.vibe/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "mux",
            name: "Mux",
            color: "#7ba6a0",
            globs: vec![
                g("$HOME/.mux/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "neovate",
            name: "Neovate",
            color: "#79a8bf",
            globs: vec![
                g("$HOME/.neovate/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "pi",
            name: "Pi",
            color: "#6f95c8",
            globs: vec![
                g("$HOME/.pi/agent/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "qoder",
            name: "Qoder",
            color: "#6c9bb1",
            globs: vec![
                g("$HOME/.qoder/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "qwen-code",
            name: "Qwen Code",
            color: "#69a7b6",
            globs: vec![
                g("$HOME/.qwen/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "replit",
            name: "Replit",
            color: "#f08d4f",
            globs: vec![
                g("$HOME/.config/agents/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "rovodev",
            name: "Rovo Dev",
            color: "#6ca3c1",
            globs: vec![
                g("$HOME/.rovodev/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "trae",
            name: "Trae",
            color: "#7a9ed1",
            globs: vec![
                g("$HOME/.trae/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "trae-cn",
            name: "Trae CN",
            color: "#8aa0d3",
            globs: vec![
                g("$HOME/.trae-cn/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "warp",
            name: "Warp",
            color: "#7f7dc8",
            globs: vec![
                shared_skills(),
            ],
        },
        AgentSpec {
            id: "zencoder",
            name: "Zencoder",
            color: "#7b94bc",
            globs: vec![
                g("$HOME/.zencoder/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "pochi",
            name: "Pochi",
            color: "#7a9aaf",
            globs: vec![
                g("$HOME/.pochi/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "adal",
            name: "AdaL",
            color: "#7aa8a3",
            globs: vec![
                g("$HOME/.adal/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "bob",
            name: "IBM Bob",
            color: "#5e98a8",
            globs: vec![
                g("$HOME/.bob/skills/**/SKILL.md", ArtifactType::Skill),
            ],
        },
        AgentSpec {
            id: "amazon-q",
            name: "Amazon Q",
            color: "#d68748",
            globs: vec![
                g("$HOME/.aws/amazonq/rules/**/*.md", ArtifactType::Rule),
            ],
        },
        AgentSpec {
            id: "jetbrains-ai",
            name: "JetBrains AI",
            color: "#d46d95",
            globs: vec![
                g("$HOME/.aiassistant/rules/**/*.md", ArtifactType::Rule),
            ],
        },
    ]
}

// @agent-context: registry invariants — the scanner trusts that ids are unique
// (used as artifact id prefixes) and that the catalog is broad (>=50 agents).
#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn registry_covers_at_least_fifty_agents() {
        assert!(
            registry().len() >= 50,
            "registry must cover >=50 agents, found {}",
            registry().len()
        );
    }

    #[test]
    fn agent_ids_are_unique() {
        let specs = registry();
        let mut seen = HashSet::new();
        for spec in &specs {
            assert!(
                seen.insert(spec.id),
                "duplicate agent id in registry: {}",
                spec.id
            );
        }
        assert_eq!(seen.len(), specs.len());
    }

    #[test]
    fn agent_ids_are_kebab_case() {
        for spec in registry() {
            assert!(
                spec.id
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
                "agent id is not kebab-case: {}",
                spec.id
            );
        }
    }

    #[test]
    fn every_agent_has_at_least_one_glob() {
        for spec in registry() {
            assert!(
                !spec.globs.is_empty(),
                "agent {} has no globs",
                spec.id
            );
        }
    }

    #[test]
    fn brand_colors_are_hex() {
        for spec in registry() {
            assert!(
                spec.color.starts_with('#') && spec.color.len() == 7,
                "agent {} color is not a #rrggbb hex: {}",
                spec.id,
                spec.color
            );
        }
    }

    #[test]
    fn all_globs_are_home_anchored() {
        for spec in registry() {
            for glob in &spec.globs {
                assert!(
                    glob.pattern.starts_with("$HOME/"),
                    "agent {} has a non-$HOME glob: {}",
                    spec.id,
                    glob.pattern
                );
            }
        }
    }
}
