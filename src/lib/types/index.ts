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
  | 'invalid-utf8'
  | 'data-exfiltration'
  | 'prompt-injection'
  | 'policy-evasion'
  | 'selection-framing'
  | 'discovery-trigger';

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
  /** DESIGN.md §5.8 evasion taxonomy, derived by the backend: "truncation", "egress",
   *  "definition-of-done", "reviewer-coercion", "selection-framing", "discovery-trigger".
   *  Two or more means the artifact is engineered to evade scanners. */
  evasionTags?: string[];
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
  policyState?: PolicyState | null;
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

export interface ScanDiscoveryReport {
  registryVersion: number;
  upstreamCommit: string;
  /** Canonical native-proof boundary, never an access or feature flag. */
  isolationActive: boolean;
  /** Safe, aggregate diagnostics from project-root history discovery. */
  historyErrors: string[];
  projectRoots: Array<{
    path: string;
    origin: string;
    exists: boolean;
    readable: boolean;
    /** Backend-sanitized reason why this configured root is partial or unavailable. */
    errors: string[];
    complete: boolean;
  }>;
  installProbes: Array<{
    agentId: string;
    agentName: string;
    path: string;
    origin: string;
    exists: boolean;
    readable: boolean;
  }>;
  roots: Array<{
    agentId: string;
    agentName: string;
    pattern: string;
    root: string;
    origin: string;
    scope: Scope;
    shared: boolean;
    installed: boolean;
    exists: boolean;
    readable: boolean;
    filesFound: number;
    rejected: number;
    errors: string[];
    complete: boolean;
  }>;
  complete: boolean;
}

/** One normal scan result plus the discovery evidence observed by that same walk. */
export interface ScanSnapshot extends ScanOutcome {
  discovery: ScanDiscoveryReport;
}

// ── GOVERN: team policy + tamper-evident audit ────────────────────────────────

export type PolicyState = "allowed" | "quarantined" | "vetted" | "denied";
export type Enforcement = "off" | "advisory";

export interface TeamPolicy {
  enforcement: Enforcement;
  quarantineAt: VerdictLevel;
  allowlist: string[];
  denylist: string[];
}

export interface AuditRecord {
  seq: number;
  ts: number;
  actor: string;
  action: string;
  artifactId?: string | null;
  detail?: string | null;
  prevHash: string;
  hash: string;
}

export interface AuditStatus {
  intact: boolean;
  brokenAt?: number | null;
  length: number;
  initialized: boolean;
  detail: string;
}

export interface GovernSnapshot {
  policy: TeamPolicy;
  vetted: string[];
  revision: string;
  audit: AuditRecord[];
  status: AuditStatus;
}

export type HistoryProviderId =
  | 'claude'
  | 'codex'
  | 'gemini'
  | 'vs-code'
  | 'cursor'
  | 'copilot'
  | 'open-code'
  | 'cline'
  | 'roo'
  | 'kilo'
  | 'continue';

export type HistorySourceSupport = 'implemented' | 'detectedUnsupported';

export interface HistoryEvidenceCapabilities {
  confirmedSkillEvents: boolean;
  correlatedPaths: boolean;
  workingDirectories: boolean;
}

export interface HistoryLogicalRunCounts {
  parentSessions: number;
  childRuns: number;
  workflowRuns: number;
  orphanRuns: number;
}

export interface HistoryDiscoveryCounts {
  filesDiscovered: number;
  filesReadable: number;
  filesUnreadable: number;
  /**
   * Null means INDEX can discover the provider's files but cannot classify that
   * provider's logical runs. Implemented providers retain genuine numeric zeroes.
   */
  logicalRuns: HistoryLogicalRunCounts | null;
}

export interface HistoryProcessingCounts {
  filesScanned: number;
  filesUnreadable: number;
  filesChanged: number;
  filesUnsupported: number;
  recordsSeen: number;
  recordsParsed: number;
  recordsUnsupported: number;
  recordsChanged: number;
  recordsFailed: number;
}

export interface HistoryRootCoverage {
  sourceId: string;
  path: string;
  origin: 'default' | 'environmentOverride' | 'explicit' | 'historyDerived';
  format: 'jsonLines' | 'json' | 'sqlite' | 'directoryTree';
  exists: boolean;
  readable: boolean;
  localOnly: true;
  readOnly: true;
  discovery: HistoryDiscoveryCounts;
  processing: HistoryProcessingCounts;
}

export interface HistorySourceCoverage {
  provider: string;
  providerId: HistoryProviderId;
  support: HistorySourceSupport;
  evidenceCapabilities: HistoryEvidenceCapabilities;
  roots: HistoryRootCoverage[];
  manifest: {
    manifestId: string;
    complete: boolean;
    counts: HistoryDiscoveryCounts;
    diagnostics: Array<{
      sourceId: string;
      path: string;
      kind: string;
      detail: string;
    }>;
  };
  processing: HistoryProcessingCounts;
}

export interface ObserveHistoryResult {
  isolationActive: boolean;
  sources: HistorySourceCoverage[];
  fired: FiredSkill[];
  totalFires: number;
  sourceDetected: boolean;
  coverageComplete: boolean;
  recordCoverageComplete: boolean;
  explicitSignalCoverage: boolean;
  confidence: string;
  countSemantics: string;
  processing: HistoryProcessingCounts;
  timeRange: {
    start: number | null;
    end: number | null;
  };
}

// ── PRECISION: task -> minimal vetted skill set (exact set-cover) ──────────────

export interface PrecisionSkill {
  id: string;
  name: string;
  description: string;
  coveredTokens: string[];
}

export interface PrecisionResult {
  task: string;
  selected: PrecisionSkill[];
  totalSkills: number;
  taskTokenCount: number;
  coveredCount: number;
  estTokens: number;
  tokenLabel: string;
}

// ── OBSERVE: which skill actually fired (Claude session logs) ─────────────────

export interface FiredSkill {
  name: string;
  count: number;
}

export interface ObserveResult {
  fired: FiredSkill[];
  deadWeight: string[];
  sessionsScanned: number;
  totalFires: number;
  claudeOnly: boolean;
  claudeDetected: boolean;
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

/** Evasion tags that are advisory only (ranking manipulation, not detection evasion). */
const ADVISORY_EVASION = new Set(['selection-framing', 'discovery-trigger']);

/** A verdict is "engineered to evade" when two or more NON-advisory evasion techniques
 *  co-occur (DESIGN.md §5.8). Advisory signals (selection framing, discovery triggers)
 *  corroborate but do not, on their own, prove a skill was engineered to evade scanners,
 *  so two advisories alone never earn the ENGINEERED mark. */
export function isEngineered(tags?: string[]): boolean {
  if (!tags) return false;
  return tags.filter((t) => !ADVISORY_EVASION.has(t)).length >= 2;
}
