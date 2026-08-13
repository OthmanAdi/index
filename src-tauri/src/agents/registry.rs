// @agent-context: versioned, data-oriented catalog of coding-agent artifact
// locations. Path bases are resolved at runtime by project_roots.rs, so
// environment overrides and platform-specific locations are testable without
// mutating process-global environment variables.
//
// Skill-directory data is synchronized to vercel-labs/skills at the immutable
// revision below. INDEX-specific rule/config/history locations are additive.

use std::sync::OnceLock;

use crate::models::artifact::ArtifactType;

pub const LOCATION_REGISTRY_VERSION: u32 = 3;
pub const UPSTREAM_SKILLS_COMMIT: &str = "e173b8c88f2581cfdaa1b6767c6519a08155790e";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseDir {
    Home,
    /// XDG_CONFIG_HOME, with ~/.config fallback on every platform.
    ConfigHome,
    /// APPDATA on Windows, Application Support on macOS.
    AppData,
    FlatpakConfigHome,
    EnvOrHome {
        variable: &'static str,
        fallback: &'static str,
    },
    Project,
    Absolute(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocationScope {
    Global,
    Project,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attribution {
    Agent,
    /// Compatibility surface consumed by multiple agents. It must never be
    /// assigned to whichever registry entry happens to appear first.
    Shared,
}

#[derive(Debug, Clone)]
pub struct GlobSpec {
    pub base: BaseDir,
    pub pattern: &'static str,
    pub artifact_type: ArtifactType,
    pub scope: LocationScope,
    pub attribution: Attribution,
}

impl GlobSpec {
    pub const fn new(
        base: BaseDir,
        pattern: &'static str,
        artifact_type: ArtifactType,
        scope: LocationScope,
        attribution: Attribution,
    ) -> Self {
        Self {
            base,
            pattern,
            artifact_type,
            scope,
            attribution,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RootSpec {
    pub base: BaseDir,
    pub path: &'static str,
}

impl RootSpec {
    pub const fn new(base: BaseDir, path: &'static str) -> Self {
        Self { base, path }
    }

    #[cfg(test)]
    pub const fn env_or_home(
        variable: &'static str,
        fallback: &'static str,
        path: &'static str,
    ) -> Self {
        Self::new(BaseDir::EnvOrHome { variable, fallback }, path)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct HistorySpec {
    pub base: BaseDir,
    pub pattern: &'static str,
}

pub struct AgentSpec {
    pub id: &'static str,
    pub name: &'static str,
    /// Brand color (hex) used by the UI for the agent chip.
    pub color: &'static str,
    pub globs: Vec<GlobSpec>,
    /// Installation probes are deliberately independent from shared skill
    /// stores, so ~/.agents/skills does not make every compatible agent appear
    /// installed.
    pub install_probes: Vec<RootSpec>,
    /// Known local history locations used only to derive valid project roots.
    /// Conversation parsing belongs to Observe, not the TRUST scanner.
    pub history_roots: Vec<HistorySpec>,
}

#[derive(Clone, Copy)]
struct AgentSeed {
    id: &'static str,
    name: &'static str,
    color: &'static str,
    global_base: BaseDir,
    global_skill: Option<&'static str>,
    project_skill: Option<&'static str>,
    probes: &'static [RootSpec],
}

const HOME: BaseDir = BaseDir::Home;
const CONFIG: BaseDir = BaseDir::ConfigHome;
const PROJECT: BaseDir = BaseDir::Project;
const CODEX_HOME: BaseDir = BaseDir::EnvOrHome {
    variable: "CODEX_HOME",
    fallback: ".codex",
};
const CLAUDE_HOME: BaseDir = BaseDir::EnvOrHome {
    variable: "CLAUDE_CONFIG_DIR",
    fallback: ".claude",
};
const VIBE_HOME: BaseDir = BaseDir::EnvOrHome {
    variable: "VIBE_HOME",
    fallback: ".vibe",
};
const HERMES_HOME: BaseDir = BaseDir::EnvOrHome {
    variable: "HERMES_HOME",
    fallback: ".hermes",
};
const AUTOHAND_HOME: BaseDir = BaseDir::EnvOrHome {
    variable: "AUTOHAND_HOME",
    fallback: ".autohand",
};
const GROK_HOME: BaseDir = BaseDir::EnvOrHome {
    variable: "GROK_HOME",
    fallback: ".grok",
};

macro_rules! roots {
    ($($base:expr => $path:expr),* $(,)?) => {
        &[$(RootSpec::new($base, $path)),*]
    };
}

// The first 75 entries mirror the pinned upstream catalog, including Universal.
// Aider, Amazon Q, and JetBrains AI remain as INDEX config/rule extensions.
const AGENTS: &[AgentSeed] = &[
    AgentSeed {
        id: "aider-desk",
        name: "AiderDesk",
        color: "#89b9a0",
        global_base: HOME,
        global_skill: Some(".aider-desk/skills/**/SKILL.md"),
        project_skill: Some(".aider-desk/skills/**/SKILL.md"),
        probes: roots![HOME => ".aider-desk"],
    },
    AgentSeed {
        id: "amp",
        name: "Amp",
        color: "#86a8ff",
        global_base: CONFIG,
        global_skill: Some("agents/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![CONFIG => "amp"],
    },
    AgentSeed {
        id: "antigravity",
        name: "Antigravity",
        color: "#8ea467",
        global_base: HOME,
        global_skill: Some(".gemini/antigravity/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![HOME => ".gemini/antigravity"],
    },
    AgentSeed {
        id: "antigravity-cli",
        name: "Antigravity CLI",
        color: "#819e72",
        global_base: HOME,
        global_skill: Some(".gemini/antigravity-cli/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![HOME => ".gemini/antigravity-cli"],
    },
    AgentSeed {
        id: "astrbot",
        name: "AstrBot",
        color: "#70a5bc",
        global_base: HOME,
        global_skill: Some(".astrbot/data/skills/**/SKILL.md"),
        project_skill: Some("data/skills/**/SKILL.md"),
        probes: roots![HOME => ".astrbot"],
    },
    AgentSeed {
        id: "autohand-code",
        name: "Autohand Code CLI",
        color: "#7f9fc0",
        global_base: AUTOHAND_HOME,
        global_skill: Some("skills/**/SKILL.md"),
        project_skill: Some(".autohand/skills/**/SKILL.md"),
        probes: roots![AUTOHAND_HOME => ""],
    },
    AgentSeed {
        id: "augment",
        name: "Augment",
        color: "#3fa89a",
        global_base: HOME,
        global_skill: Some(".augment/skills/**/SKILL.md"),
        project_skill: Some(".augment/skills/**/SKILL.md"),
        probes: roots![HOME => ".augment"],
    },
    AgentSeed {
        id: "bob",
        name: "IBM Bob",
        color: "#5e98a8",
        global_base: HOME,
        global_skill: Some(".bob/skills/**/SKILL.md"),
        project_skill: Some(".bob/skills/**/SKILL.md"),
        probes: roots![HOME => ".bob"],
    },
    AgentSeed {
        id: "claude-code",
        name: "Claude Code",
        color: "#f28c54",
        global_base: CLAUDE_HOME,
        global_skill: Some("skills/**/SKILL.md"),
        project_skill: Some(".claude/skills/**/SKILL.md"),
        probes: roots![CLAUDE_HOME => ""],
    },
    AgentSeed {
        id: "openclaw",
        name: "OpenClaw",
        color: "#6dbf9f",
        global_base: HOME,
        global_skill: Some(".openclaw/skills/**/SKILL.md"),
        project_skill: Some("skills/**/SKILL.md"),
        probes: roots![HOME => ".openclaw", HOME => ".clawdbot", HOME => ".moltbot"],
    },
    AgentSeed {
        id: "cline",
        name: "Cline",
        color: "#d082d6",
        global_base: HOME,
        global_skill: Some(".agents/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![HOME => ".cline", HOME => ".cline/data", BaseDir::AppData => "cline-standalone"],
    },
    AgentSeed {
        id: "codearts-agent",
        name: "CodeArts Agent",
        color: "#7b89d4",
        global_base: HOME,
        global_skill: Some(".codeartsdoer/skills/**/SKILL.md"),
        project_skill: Some(".codeartsdoer/skills/**/SKILL.md"),
        probes: roots![HOME => ".codeartsdoer"],
    },
    AgentSeed {
        id: "codebuddy",
        name: "CodeBuddy",
        color: "#5cb6a7",
        global_base: HOME,
        global_skill: Some(".codebuddy/skills/**/SKILL.md"),
        project_skill: Some(".codebuddy/skills/**/SKILL.md"),
        probes: roots![HOME => ".codebuddy"],
    },
    AgentSeed {
        id: "codemaker",
        name: "Codemaker",
        color: "#6ca2c2",
        global_base: HOME,
        global_skill: Some(".codemaker/skills/**/SKILL.md"),
        project_skill: Some(".codemaker/skills/**/SKILL.md"),
        probes: roots![HOME => ".codemaker"],
    },
    AgentSeed {
        id: "codestudio",
        name: "Code Studio",
        color: "#7099d0",
        global_base: HOME,
        global_skill: Some(".codestudio/skills/**/SKILL.md"),
        project_skill: Some(".codestudio/skills/**/SKILL.md"),
        probes: roots![HOME => ".codestudio"],
    },
    AgentSeed {
        id: "codex",
        name: "Codex",
        color: "#4dc8b0",
        global_base: CODEX_HOME,
        global_skill: Some("skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![CODEX_HOME => "", BaseDir::Absolute("/etc/codex") => ""],
    },
    AgentSeed {
        id: "command-code",
        name: "Command Code",
        color: "#8f9cc7",
        global_base: HOME,
        global_skill: Some(".commandcode/skills/**/SKILL.md"),
        project_skill: Some(".commandcode/skills/**/SKILL.md"),
        probes: roots![HOME => ".commandcode"],
    },
    AgentSeed {
        id: "continue",
        name: "Continue",
        color: "#5fb77b",
        global_base: HOME,
        global_skill: Some(".continue/skills/**/SKILL.md"),
        project_skill: Some(".continue/skills/**/SKILL.md"),
        probes: roots![HOME => ".continue"],
    },
    AgentSeed {
        id: "cortex",
        name: "Cortex Code",
        color: "#6f8ea6",
        global_base: HOME,
        global_skill: Some(".snowflake/cortex/skills/**/SKILL.md"),
        project_skill: Some(".cortex/skills/**/SKILL.md"),
        probes: roots![HOME => ".snowflake/cortex"],
    },
    AgentSeed {
        id: "crush",
        name: "Crush",
        color: "#e08f54",
        global_base: CONFIG,
        global_skill: Some("crush/skills/**/SKILL.md"),
        project_skill: Some(".crush/skills/**/SKILL.md"),
        probes: roots![CONFIG => "crush"],
    },
    AgentSeed {
        id: "cursor",
        name: "Cursor",
        color: "#a58cff",
        global_base: HOME,
        global_skill: Some(".cursor/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![HOME => ".cursor", BaseDir::AppData => "Cursor"],
    },
    AgentSeed {
        id: "deepagents",
        name: "Deep Agents",
        color: "#7b83be",
        global_base: HOME,
        global_skill: Some(".deepagents/agent/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![HOME => ".deepagents"],
    },
    AgentSeed {
        id: "devin",
        name: "Devin for Terminal",
        color: "#7b9ab2",
        global_base: CONFIG,
        global_skill: Some("devin/skills/**/SKILL.md"),
        project_skill: Some(".devin/skills/**/SKILL.md"),
        probes: roots![CONFIG => "devin"],
    },
    AgentSeed {
        id: "dexto",
        name: "Dexto",
        color: "#65a8b0",
        global_base: HOME,
        global_skill: Some(".agents/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![HOME => ".dexto"],
    },
    AgentSeed {
        id: "droid",
        name: "Droid",
        color: "#7d9f72",
        global_base: HOME,
        global_skill: Some(".factory/skills/**/SKILL.md"),
        project_skill: Some(".factory/skills/**/SKILL.md"),
        probes: roots![HOME => ".factory"],
    },
    AgentSeed {
        id: "eve",
        name: "Eve",
        color: "#7494bd",
        global_base: HOME,
        global_skill: None,
        project_skill: Some("agent/skills/**/SKILL.md"),
        probes: roots![],
    },
    AgentSeed {
        id: "firebender",
        name: "Firebender",
        color: "#cf8557",
        global_base: HOME,
        global_skill: Some(".firebender/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![HOME => ".firebender"],
    },
    AgentSeed {
        id: "forgecode",
        name: "ForgeCode",
        color: "#9b7abd",
        global_base: HOME,
        global_skill: Some(".forge/skills/**/SKILL.md"),
        project_skill: Some(".forge/skills/**/SKILL.md"),
        probes: roots![HOME => ".forge"],
    },
    AgentSeed {
        id: "gemini-cli",
        name: "Gemini CLI",
        color: "#d5b347",
        global_base: HOME,
        global_skill: Some(".gemini/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![HOME => ".gemini"],
    },
    AgentSeed {
        id: "github-copilot",
        name: "GitHub Copilot",
        color: "#57a0ff",
        global_base: HOME,
        global_skill: Some(".copilot/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![HOME => ".copilot"],
    },
    AgentSeed {
        id: "goose",
        name: "Goose",
        color: "#8bb08a",
        global_base: CONFIG,
        global_skill: Some("goose/skills/**/SKILL.md"),
        project_skill: Some(".goose/skills/**/SKILL.md"),
        probes: roots![CONFIG => "goose"],
    },
    AgentSeed {
        id: "grok",
        name: "Grok Build",
        color: "#8290c6",
        global_base: GROK_HOME,
        global_skill: Some("skills/**/SKILL.md"),
        project_skill: Some(".grok/skills/**/SKILL.md"),
        probes: roots![GROK_HOME => ""],
    },
    AgentSeed {
        id: "hermes-agent",
        name: "Hermes Agent",
        color: "#d39a55",
        global_base: HERMES_HOME,
        global_skill: Some("skills/**/SKILL.md"),
        project_skill: Some(".hermes/skills/**/SKILL.md"),
        probes: roots![HERMES_HOME => ""],
    },
    AgentSeed {
        id: "inference-sh",
        name: "inference.sh",
        color: "#719fae",
        global_base: HOME,
        global_skill: Some(".inferencesh/skills/**/SKILL.md"),
        project_skill: Some(".inferencesh/skills/**/SKILL.md"),
        probes: roots![HOME => ".inferencesh"],
    },
    AgentSeed {
        id: "jazz",
        name: "Jazz",
        color: "#8b82b7",
        global_base: HOME,
        global_skill: Some(".jazz/skills/**/SKILL.md"),
        project_skill: Some(".jazz/skills/**/SKILL.md"),
        probes: roots![HOME => ".jazz"],
    },
    AgentSeed {
        id: "junie",
        name: "Junie",
        color: "#a17db0",
        global_base: HOME,
        global_skill: Some(".junie/skills/**/SKILL.md"),
        project_skill: Some(".junie/skills/**/SKILL.md"),
        probes: roots![HOME => ".junie"],
    },
    AgentSeed {
        id: "iflow-cli",
        name: "iFlow CLI",
        color: "#6ba9bf",
        global_base: HOME,
        global_skill: Some(".iflow/skills/**/SKILL.md"),
        project_skill: Some(".iflow/skills/**/SKILL.md"),
        probes: roots![HOME => ".iflow"],
    },
    AgentSeed {
        id: "kilo",
        name: "Kilo Code",
        color: "#75b19a",
        global_base: HOME,
        global_skill: Some(".kilocode/skills/**/SKILL.md"),
        project_skill: Some(".kilocode/skills/**/SKILL.md"),
        probes: roots![HOME => ".kilocode"],
    },
    AgentSeed {
        id: "kimchi",
        name: "Kimchi",
        color: "#9b9168",
        global_base: CONFIG,
        global_skill: Some("kimchi/harness/skills/**/SKILL.md"),
        project_skill: Some(".kimchi/skills/**/SKILL.md"),
        probes: roots![CONFIG => "kimchi"],
    },
    AgentSeed {
        id: "kimi-code-cli",
        name: "Kimi Code CLI",
        color: "#6d9ad9",
        global_base: HOME,
        global_skill: Some(".agents/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![HOME => ".kimi-code", HOME => ".kimi"],
    },
    AgentSeed {
        id: "kiro-cli",
        name: "Kiro CLI",
        color: "#7ea6c8",
        global_base: HOME,
        global_skill: Some(".kiro/skills/**/SKILL.md"),
        project_skill: Some(".kiro/skills/**/SKILL.md"),
        probes: roots![HOME => ".kiro"],
    },
    AgentSeed {
        id: "kode",
        name: "Kode",
        color: "#71a0b6",
        global_base: HOME,
        global_skill: Some(".kode/skills/**/SKILL.md"),
        project_skill: Some(".kode/skills/**/SKILL.md"),
        probes: roots![HOME => ".kode"],
    },
    AgentSeed {
        id: "lingma",
        name: "Lingma",
        color: "#6b9ec0",
        global_base: HOME,
        global_skill: Some(".lingma/skills/**/SKILL.md"),
        project_skill: Some(".lingma/skills/**/SKILL.md"),
        probes: roots![HOME => ".lingma"],
    },
    AgentSeed {
        id: "loaf",
        name: "Loaf",
        color: "#8da16f",
        global_base: HOME,
        global_skill: Some(".agents/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![HOME => ".loaf"],
    },
    AgentSeed {
        id: "mcpjam",
        name: "MCPJam",
        color: "#7f9cb8",
        global_base: HOME,
        global_skill: Some(".mcpjam/skills/**/SKILL.md"),
        project_skill: Some(".mcpjam/skills/**/SKILL.md"),
        probes: roots![HOME => ".mcpjam"],
    },
    AgentSeed {
        id: "mistral-vibe",
        name: "Mistral Vibe",
        color: "#8fa2d2",
        global_base: VIBE_HOME,
        global_skill: Some("skills/**/SKILL.md"),
        project_skill: Some(".vibe/skills/**/SKILL.md"),
        probes: roots![VIBE_HOME => ""],
    },
    AgentSeed {
        id: "moxby",
        name: "Moxby",
        color: "#7b91ac",
        global_base: HOME,
        global_skill: Some(".moxby/skills/**/SKILL.md"),
        project_skill: Some(".moxby/skills/**/SKILL.md"),
        probes: roots![HOME => ".moxby"],
    },
    AgentSeed {
        id: "mux",
        name: "Mux",
        color: "#7ba6a0",
        global_base: HOME,
        global_skill: Some(".mux/skills/**/SKILL.md"),
        project_skill: Some(".mux/skills/**/SKILL.md"),
        probes: roots![HOME => ".mux"],
    },
    AgentSeed {
        id: "opencode",
        name: "OpenCode",
        color: "#5ab0ff",
        global_base: CONFIG,
        global_skill: Some("opencode/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![CONFIG => "opencode", HOME => ".local/share/opencode"],
    },
    AgentSeed {
        id: "openhands",
        name: "OpenHands",
        color: "#7ea8ff",
        global_base: HOME,
        global_skill: Some(".openhands/skills/**/SKILL.md"),
        project_skill: Some(".openhands/skills/**/SKILL.md"),
        probes: roots![HOME => ".openhands"],
    },
    AgentSeed {
        id: "ona",
        name: "Ona",
        color: "#7a9db6",
        global_base: HOME,
        global_skill: Some(".ona/skills/**/SKILL.md"),
        project_skill: Some(".ona/skills/**/SKILL.md"),
        probes: roots![HOME => ".ona"],
    },
    AgentSeed {
        id: "pi",
        name: "Pi",
        color: "#6f95c8",
        global_base: HOME,
        global_skill: Some(".pi/agent/skills/**/SKILL.md"),
        project_skill: Some(".pi/skills/**/SKILL.md"),
        probes: roots![HOME => ".pi/agent"],
    },
    AgentSeed {
        id: "qoder",
        name: "Qoder",
        color: "#6c9bb1",
        global_base: HOME,
        global_skill: Some(".qoder/skills/**/SKILL.md"),
        project_skill: Some(".qoder/skills/**/SKILL.md"),
        probes: roots![HOME => ".qoder"],
    },
    AgentSeed {
        id: "qoder-cn",
        name: "Qoder CN",
        color: "#7898b8",
        global_base: HOME,
        global_skill: Some(".qoder-cn/skills/**/SKILL.md"),
        project_skill: Some(".qoder/skills/**/SKILL.md"),
        probes: roots![HOME => ".qoder-cn"],
    },
    AgentSeed {
        id: "qwen-code",
        name: "Qwen Code",
        color: "#69a7b6",
        global_base: HOME,
        global_skill: Some(".qwen/skills/**/SKILL.md"),
        project_skill: Some(".qwen/skills/**/SKILL.md"),
        probes: roots![HOME => ".qwen"],
    },
    AgentSeed {
        id: "replit",
        name: "Replit",
        color: "#f08d4f",
        global_base: CONFIG,
        global_skill: Some("agents/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![],
    },
    AgentSeed {
        id: "reasonix",
        name: "Reasonix",
        color: "#7699ad",
        global_base: HOME,
        global_skill: Some(".reasonix/skills/**/SKILL.md"),
        project_skill: Some(".reasonix/skills/**/SKILL.md"),
        probes: roots![HOME => ".reasonix"],
    },
    AgentSeed {
        id: "rovodev",
        name: "Rovo Dev",
        color: "#6ca3c1",
        global_base: HOME,
        global_skill: Some(".rovodev/skills/**/SKILL.md"),
        project_skill: Some(".rovodev/skills/**/SKILL.md"),
        probes: roots![HOME => ".rovodev"],
    },
    AgentSeed {
        id: "roo",
        name: "Roo Code",
        color: "#cf7ca7",
        global_base: HOME,
        global_skill: Some(".roo/skills/**/SKILL.md"),
        project_skill: Some(".roo/skills/**/SKILL.md"),
        probes: roots![HOME => ".roo"],
    },
    AgentSeed {
        id: "tabnine-cli",
        name: "Tabnine CLI",
        color: "#6f88d9",
        global_base: HOME,
        global_skill: Some(".tabnine/agent/skills/**/SKILL.md"),
        project_skill: Some(".tabnine/agent/skills/**/SKILL.md"),
        probes: roots![HOME => ".tabnine"],
    },
    AgentSeed {
        id: "terramind",
        name: "Terramind",
        color: "#7b9b87",
        global_base: HOME,
        global_skill: Some(".terramind/skills/**/SKILL.md"),
        project_skill: Some(".terramind/skills/**/SKILL.md"),
        probes: roots![HOME => ".terramind"],
    },
    AgentSeed {
        id: "tinycloud",
        name: "Tinycloud",
        color: "#71a2af",
        global_base: HOME,
        global_skill: Some(".tinycloud/skills/**/SKILL.md"),
        project_skill: Some(".tinycloud/skills/**/SKILL.md"),
        probes: roots![HOME => ".tinycloud"],
    },
    AgentSeed {
        id: "trae",
        name: "Trae",
        color: "#7a9ed1",
        global_base: HOME,
        global_skill: Some(".trae/skills/**/SKILL.md"),
        project_skill: Some(".trae/skills/**/SKILL.md"),
        probes: roots![HOME => ".trae"],
    },
    AgentSeed {
        id: "trae-cn",
        name: "Trae CN",
        color: "#8aa0d3",
        global_base: HOME,
        global_skill: Some(".trae-cn/skills/**/SKILL.md"),
        project_skill: Some(".trae/skills/**/SKILL.md"),
        probes: roots![HOME => ".trae-cn"],
    },
    AgentSeed {
        id: "warp",
        name: "Warp",
        color: "#7f7dc8",
        global_base: HOME,
        global_skill: Some(".agents/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![HOME => ".warp"],
    },
    AgentSeed {
        id: "windsurf",
        name: "Windsurf",
        color: "#49bed9",
        global_base: HOME,
        global_skill: Some(".codeium/windsurf/skills/**/SKILL.md"),
        project_skill: Some(".windsurf/skills/**/SKILL.md"),
        probes: roots![HOME => ".codeium/windsurf"],
    },
    AgentSeed {
        id: "zed",
        name: "Zed",
        color: "#70a28b",
        global_base: HOME,
        global_skill: Some(".agents/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![CONFIG => "zed", BaseDir::AppData => "Zed", BaseDir::FlatpakConfigHome => "zed"],
    },
    AgentSeed {
        id: "zcode",
        name: "ZCode",
        color: "#7695bd",
        global_base: HOME,
        global_skill: Some(".zcode/skills/**/SKILL.md"),
        project_skill: Some(".zcode/skills/**/SKILL.md"),
        probes: roots![HOME => ".zcode", BaseDir::Absolute("/Applications/ZCode.app") => ""],
    },
    AgentSeed {
        id: "zencoder",
        name: "Zencoder",
        color: "#7b94bc",
        global_base: HOME,
        global_skill: Some(".zencoder/skills/**/SKILL.md"),
        project_skill: Some(".zencoder/skills/**/SKILL.md"),
        probes: roots![HOME => ".zencoder"],
    },
    AgentSeed {
        id: "zenflow",
        name: "Zenflow",
        color: "#8194b2",
        global_base: HOME,
        global_skill: Some(".zencoder/skills/**/SKILL.md"),
        project_skill: Some(".zencoder/skills/**/SKILL.md"),
        probes: roots![HOME => ".zencoder"],
    },
    AgentSeed {
        id: "neovate",
        name: "Neovate",
        color: "#79a8bf",
        global_base: HOME,
        global_skill: Some(".neovate/skills/**/SKILL.md"),
        project_skill: Some(".neovate/skills/**/SKILL.md"),
        probes: roots![HOME => ".neovate"],
    },
    AgentSeed {
        id: "pochi",
        name: "Pochi",
        color: "#7a9aaf",
        global_base: HOME,
        global_skill: Some(".pochi/skills/**/SKILL.md"),
        project_skill: Some(".pochi/skills/**/SKILL.md"),
        probes: roots![HOME => ".pochi"],
    },
    AgentSeed {
        id: "promptscript",
        name: "PromptScript",
        color: "#8a91aa",
        global_base: HOME,
        global_skill: None,
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![],
    },
    AgentSeed {
        id: "adal",
        name: "AdaL",
        color: "#7aa8a3",
        global_base: HOME,
        global_skill: Some(".adal/skills/**/SKILL.md"),
        project_skill: Some(".adal/skills/**/SKILL.md"),
        probes: roots![HOME => ".adal"],
    },
    AgentSeed {
        id: "universal",
        name: "Shared agent skills",
        color: "#9b9b94",
        global_base: CONFIG,
        global_skill: Some("agents/skills/**/SKILL.md"),
        project_skill: Some(".agents/skills/**/SKILL.md"),
        probes: roots![HOME => ".agents/skills", CONFIG => "agents/skills"],
    },
    AgentSeed {
        id: "aider",
        name: "Aider",
        color: "#82b36d",
        global_base: HOME,
        global_skill: None,
        project_skill: None,
        probes: roots![HOME => ".aider.conf.yml"],
    },
    AgentSeed {
        id: "amazon-q",
        name: "Amazon Q",
        color: "#d68748",
        global_base: HOME,
        global_skill: None,
        project_skill: None,
        probes: roots![HOME => ".aws/amazonq"],
    },
    AgentSeed {
        id: "jetbrains-ai",
        name: "JetBrains AI",
        color: "#d46d95",
        global_base: HOME,
        global_skill: None,
        project_skill: None,
        probes: roots![HOME => ".aiassistant"],
    },
];

pub fn registry() -> &'static Vec<AgentSpec> {
    static REGISTRY: OnceLock<Vec<AgentSpec>> = OnceLock::new();
    REGISTRY.get_or_init(build_registry)
}

fn build_registry() -> Vec<AgentSpec> {
    AGENTS
        .iter()
        .map(|seed| {
            let mut globs = Vec::new();
            if let Some(pattern) = seed.global_skill {
                globs.push(skill_glob(seed.global_base, pattern, LocationScope::Global));
            }
            if let Some(pattern) = seed.project_skill {
                globs.push(skill_glob(PROJECT, pattern, LocationScope::Project));
            }
            add_index_extensions(seed.id, &mut globs);
            AgentSpec {
                id: seed.id,
                name: seed.name,
                color: seed.color,
                globs,
                install_probes: seed.probes.to_vec(),
                history_roots: history_roots(seed.id),
            }
        })
        .collect()
}

fn skill_glob(base: BaseDir, pattern: &'static str, scope: LocationScope) -> GlobSpec {
    let shared = pattern == ".agents/skills/**/SKILL.md"
        || (base == BaseDir::ConfigHome && pattern == "agents/skills/**/SKILL.md");
    GlobSpec::new(
        base,
        pattern,
        ArtifactType::Skill,
        scope,
        if shared {
            Attribution::Shared
        } else {
            Attribution::Agent
        },
    )
}

fn add_index_extensions(id: &str, globs: &mut Vec<GlobSpec>) {
    let mut add = |base, pattern, artifact_type, scope| {
        globs.push(GlobSpec::new(
            base,
            pattern,
            artifact_type,
            scope,
            Attribution::Agent,
        ));
    };
    match id {
        "claude-code" => {
            for (pattern, artifact_type) in [
                ("commands/**/*.md", ArtifactType::Command),
                ("agents/**/*.md", ArtifactType::Rule),
                ("settings.json", ArtifactType::Config),
                ("settings.local.json", ArtifactType::Config),
                ("CLAUDE.md", ArtifactType::Rule),
            ] {
                add(CLAUDE_HOME, pattern, artifact_type, LocationScope::Global);
            }
            for (pattern, artifact_type) in [
                (".claude/commands/**/*.md", ArtifactType::Command),
                (".claude/agents/**/*.md", ArtifactType::Rule),
                (".claude/settings.json", ArtifactType::Config),
                (".claude/settings.local.json", ArtifactType::Config),
                ("CLAUDE.md", ArtifactType::Rule),
                (".claude/CLAUDE.md", ArtifactType::Rule),
            ] {
                add(PROJECT, pattern, artifact_type, LocationScope::Project);
            }
        }
        "codex" => {
            add(
                CODEX_HOME,
                "AGENTS.md",
                ArtifactType::Rule,
                LocationScope::Global,
            );
            add(
                PROJECT,
                "AGENTS.md",
                ArtifactType::Rule,
                LocationScope::Project,
            );
            add(
                PROJECT,
                ".codex/skills/**/SKILL.md",
                ArtifactType::Skill,
                LocationScope::Project,
            );
        }
        "cursor" => {
            add(
                HOME,
                ".cursor/rules/**/*.mdc",
                ArtifactType::Rule,
                LocationScope::Global,
            );
            add(
                PROJECT,
                ".cursor/rules/**/*.mdc",
                ArtifactType::Rule,
                LocationScope::Project,
            );
        }
        "continue" => {
            add(
                HOME,
                ".continue/rules/**/*.md",
                ArtifactType::Rule,
                LocationScope::Global,
            );
            add(
                PROJECT,
                ".continue/rules/**/*.md",
                ArtifactType::Rule,
                LocationScope::Project,
            );
        }
        "windsurf" => {
            add(
                HOME,
                ".windsurf/global_rules.md",
                ArtifactType::Rule,
                LocationScope::Global,
            );
            add(
                PROJECT,
                ".windsurf/rules/**/*.md",
                ArtifactType::Rule,
                LocationScope::Project,
            );
        }
        "gemini-cli" => {
            add(
                HOME,
                ".gemini/GEMINI.md",
                ArtifactType::Rule,
                LocationScope::Global,
            );
            add(
                PROJECT,
                "GEMINI.md",
                ArtifactType::Rule,
                LocationScope::Project,
            );
            add(
                PROJECT,
                ".gemini/GEMINI.md",
                ArtifactType::Rule,
                LocationScope::Project,
            );
        }
        "github-copilot" => {
            add(
                HOME,
                ".copilot/skills/**/*.instructions.md",
                ArtifactType::Rule,
                LocationScope::Global,
            );
            add(
                PROJECT,
                ".github/instructions/**/*.instructions.md",
                ArtifactType::Rule,
                LocationScope::Project,
            );
        }
        "aider" => {
            add(
                HOME,
                ".aider.conf.yml",
                ArtifactType::Config,
                LocationScope::Global,
            );
            add(
                PROJECT,
                ".aider.conf.yml",
                ArtifactType::Config,
                LocationScope::Project,
            );
        }
        "amazon-q" => add(
            HOME,
            ".aws/amazonq/rules/**/*.md",
            ArtifactType::Rule,
            LocationScope::Global,
        ),
        "jetbrains-ai" => add(
            HOME,
            ".aiassistant/rules/**/*.md",
            ArtifactType::Rule,
            LocationScope::Global,
        ),
        _ => {}
    }
}

fn history_roots(id: &str) -> Vec<HistorySpec> {
    match id {
        "claude-code" => vec![HistorySpec {
            base: CLAUDE_HOME,
            pattern: "projects/**/*.jsonl",
        }],
        "codex" => vec![
            HistorySpec {
                base: CODEX_HOME,
                pattern: "sessions/**/*.jsonl",
            },
            HistorySpec {
                base: CODEX_HOME,
                pattern: "archived_sessions/**/*.jsonl",
            },
        ],
        "gemini-cli" => vec![HistorySpec {
            base: HOME,
            pattern: ".gemini/tmp/**/chats/session-*.json",
        }],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn registry_is_pinned_and_covers_current_upstream() {
        assert_eq!(LOCATION_REGISTRY_VERSION, 3);
        assert_eq!(
            UPSTREAM_SKILLS_COMMIT,
            "e173b8c88f2581cfdaa1b6767c6519a08155790e"
        );
        assert!(
            registry().len() >= 75,
            "current upstream contains 75 entries"
        );
        for id in ["hermes-agent", "kimi-code-cli", "zed", "universal"] {
            assert!(
                registry().iter().any(|agent| agent.id == id),
                "missing {id}"
            );
        }
    }

    #[test]
    fn agent_ids_are_unique_and_kebab_case() {
        let mut seen = HashSet::new();
        for spec in registry() {
            assert!(seen.insert(spec.id), "duplicate agent id: {}", spec.id);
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
    fn registry_entries_have_locations_or_independent_probes() {
        for spec in registry() {
            assert!(
                !spec.globs.is_empty() || !spec.install_probes.is_empty(),
                "{} has neither locations nor probes",
                spec.id
            );
            assert!(
                spec.color.starts_with('#') && spec.color.len() == 7,
                "{} has invalid color {}",
                spec.id,
                spec.color
            );
        }
    }

    #[test]
    fn shared_compatibility_globs_are_never_agent_attributed() {
        for spec in registry() {
            for glob in &spec.globs {
                if glob.pattern.contains(".agents/skills/")
                    || (glob.base == BaseDir::ConfigHome
                        && glob.pattern.starts_with("agents/skills/"))
                {
                    assert_eq!(
                        glob.attribution,
                        Attribution::Shared,
                        "{} incorrectly claims shared root {}",
                        spec.id,
                        glob.pattern
                    );
                }
            }
        }
    }

    #[test]
    fn project_locations_are_explicitly_project_scoped() {
        for spec in registry() {
            for glob in &spec.globs {
                if glob.base == BaseDir::Project {
                    assert_eq!(glob.scope, LocationScope::Project);
                }
            }
        }
    }

    #[test]
    fn installation_probes_do_not_use_shared_skill_store_for_consumers() {
        for spec in registry().iter().filter(|spec| spec.id != "universal") {
            assert!(
                spec.install_probes
                    .iter()
                    .all(|probe| probe.path != ".agents/skills" && probe.path != "agents/skills"),
                "{} uses shared skills as an installation probe",
                spec.id
            );
        }
    }
}
