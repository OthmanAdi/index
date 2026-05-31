// @agent-context: TypeScript mirror of the Rust models. Union literals MUST byte-match
// the serde rename strings in src-tauri/src/models/{artifact,security}.rs.

export type ArtifactType =
  | 'skill'
  | 'command'
  | 'hook'
  | 'rule'
  | 'mcp'
  | 'config'
  | 'other';

export type Scope = 'global' | 'project';

export type VerdictLevel = 'green' | 'yellow' | 'red' | 'not-scanned';

export type Severity = 'info' | 'warn' | 'high' | 'critical';

export type FindingCategory =
  | 'hidden-unicode'
  | 'secret'
  | 'dangerous-shell'
  | 'broad-tool-grant'
  | 'pre-trust-rce'
  | 'known-malicious'
  | 'invalid-utf8';

export interface Finding {
  id: string;
  severity: Severity;
  category: FindingCategory;
  message: string;
  span?: [number, number];
  snippet?: string;
}

export interface SecurityVerdict {
  level: VerdictLevel;
  findings: Finding[];
  detectorVersion: number;
  scannedAt?: number;
}

export interface Provenance {
  repositoryUrl?: string | null;
  marketplace?: string | null;
  author?: string | null;
  signed: boolean;
  crossRefHits: number;
}

export interface ArtifactMetadata {
  version?: string;
  author?: string;
  tags?: string[];
  allowedTools?: string;
  hookEvent?: string;
  hookCommand?: string;
  repositoryUrl?: string;
}

export interface Artifact {
  id: string;
  name: string;
  description: string;
  artifactType: ArtifactType;
  agentId: string;
  agentName: string;
  filePath: string;
  scope: Scope;
  metadata: ArtifactMetadata;
  security?: SecurityVerdict;
  provenance?: Provenance | null;
}

export interface TrustCounts {
  red: number;
  yellow: number;
  green: number;
  notScanned: number;
}

export interface TrustReport {
  counts: TrustCounts;
  artifactsScanned: number;
  artifactsSkipped: number;
  artifactsErrored: number;
  agentsScanned: number;
  detectorVersion: number;
  scannedAt?: number;
}

export interface ScanOutcome {
  artifacts: Artifact[];
  report: TrustReport;
}

/** Agent-identity dot hues per agent id. Each value is the DESIGN.md §2 `--agent-*`
 *  token reference (never a raw hex), so the rendered dot reads through the locked
 *  token, honoring "reference by token, never hardcode a hex in a component" (§2).
 *  Provenance markers only, never fills or text. */
export const AGENT_COLORS: Record<string, string> = {
  'claude-code': 'var(--agent-claude-code)', // warm orange
  cursor: 'var(--agent-cursor)', // violet
  windsurf: 'var(--agent-windsurf)', // teal
  'github-copilot': 'var(--agent-github-copilot)', // deep blue
  codex: 'var(--agent-codex)', // light cyan
  'gemini-cli': 'var(--agent-gemini-cli)', // pale olive
  cline: 'var(--agent-cline)', // magenta
  continue: 'var(--agent-continue)', // sea green
  opencode: 'var(--agent-opencode)', // azure
  goose: 'var(--agent-goose)', // lime
  amp: 'var(--agent-amp)', // rose
  'factory-droid': 'var(--agent-factory-droid)', // pale steel-cyan
};

export function agentColor(id: string): string {
  return AGENT_COLORS[id] ?? 'var(--neutral)'; // unknown -> the not-scanned neutral token
}
