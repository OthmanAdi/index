// @agent-context: OBSERVE presentation store. Prefers the coverage-aware v2 history
// command and falls back to the legacy Claude reader while older packaged backends are
// still in circulation. Both responses are normalized into evidence-safe UI data:
// unknown counts stay unknown, transcript content is never retained, and legacy
// `sessionsScanned` is labelled as files read rather than logical sessions.

import { invoke } from '@tauri-apps/api/core';
import type { FiredSkill, ObserveResult } from '$lib/types';
import { scanStore } from './scan.svelte';
import { errorClassificationText, safeErrorMessage } from '$lib/errors';

type JsonRecord = Record<string, unknown>;

export interface ObserveSourceCoverage {
  provider: string;
  providerId: string | null;
  detected: boolean;
  support: 'implemented' | 'detectedUnsupported' | 'legacy' | 'unknown';
  manifestComplete: boolean | null;
  evidenceCapabilities: {
    confirmedSkillEvents: boolean;
    correlatedPaths: boolean;
    workingDirectories: boolean;
  } | null;
  roots: number | null;
  filesDiscovered: number | null;
  filesReadable: number | null;
  filesScanned: number | null;
  filesUnreadable: number | null;
  filesChanged: number | null;
  filesUnsupported: number | null;
  logicalRuns: {
    parentSessions: number;
    childRuns: number;
    workflowRuns: number;
    orphanRuns: number;
  } | null;
  recordsParsed: number | null;
  recordsUnsupported: number | null;
}

export interface ObservePresentation {
  mode: 'coverage' | 'legacy';
  isolationActive: boolean;
  fired: FiredSkill[];
  totalFires: number;
  sources: ObserveSourceCoverage[];
  sourceDetected: boolean;
  coverageComplete: boolean;
  confidence: string;
  countSemantics: string;
  filesScanned: number | null;
  filesUnreadable: number | null;
  filesChanged: number | null;
  filesUnsupported: number | null;
  recordsParsed: number | null;
  rangeStart: string | number | null;
  rangeEnd: string | number | null;
  explicitSignalCoverage: boolean;
}

class ObserveStore {
  result = $state<ObservePresentation | null>(null);
  loading = $state(false);
  error = $state<string | null>(null);
}

export const observeStore = new ObserveStore();

function record(value: unknown): JsonRecord | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as JsonRecord)
    : null;
}

function numberAt(value: JsonRecord | null, ...keys: string[]): number | null {
  if (!value) return null;
  for (const key of keys) {
    const candidate = value[key];
    if (typeof candidate === 'number' && Number.isFinite(candidate) && candidate >= 0) {
      return candidate;
    }
  }
  return null;
}

function stringAt(value: JsonRecord | null, ...keys: string[]): string | null {
  if (!value) return null;
  for (const key of keys) {
    const candidate = value[key];
    if (typeof candidate === 'string' && candidate.trim()) return candidate.trim();
  }
  return null;
}

function booleanAt(value: JsonRecord | null, ...keys: string[]): boolean | null {
  if (!value) return null;
  for (const key of keys) {
    const candidate = value[key];
    if (typeof candidate === 'boolean') return candidate;
  }
  return null;
}

function firedSkills(value: unknown): FiredSkill[] {
  if (!Array.isArray(value)) return [];
  return value
    .flatMap((entry) => {
      const item = record(entry);
      const name = stringAt(item, 'name', 'skill');
      const count = numberAt(item, 'count', 'fires', 'signals');
      return name && count !== null ? [{ name, count }] : [];
    })
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
}

function normalizeLogicalRuns(
  discovery: JsonRecord | null,
  support: ObserveSourceCoverage['support'],
): ObserveSourceCoverage['logicalRuns'] {
  // Never trust legacy flattened zeroes for a provider whose classifier is absent.
  if (support === 'detectedUnsupported') return null;

  const grouped =
    record(discovery?.logicalRuns) ??
    record(discovery?.logicalRunCounts) ??
    record(discovery?.runCounts);
  const source = grouped ?? discovery;
  const parentSessions = numberAt(source, 'parentSessions', 'parent', 'logicalSessions');
  const childRuns = numberAt(source, 'childRuns', 'subagentRuns', 'subagent', 'subagents');
  const workflowRuns = numberAt(source, 'workflowRuns', 'workflow', 'workflows');
  const orphanRuns = numberAt(source, 'orphanRuns', 'orphan', 'orphans');
  if (
    parentSessions === null ||
    childRuns === null ||
    workflowRuns === null ||
    orphanRuns === null
  ) {
    return null;
  }
  return { parentSessions, childRuns, workflowRuns, orphanRuns };
}

function normalizeSource(value: unknown): ObserveSourceCoverage | null {
  const source = record(value);
  if (!source) return null;
  const manifest = record(source.manifest);
  const capabilities = record(source.evidenceCapabilities) ?? record(source.capabilities);
  const discovery =
    record(source.discovery) ?? record(source.counts) ?? record(manifest?.counts) ?? manifest ?? source;
  const processing = record(source.processing) ?? record(source.processingCounts) ?? source;
  const rootRecords = Array.isArray(source.roots)
    ? source.roots.flatMap((root) => {
        const item = record(root);
        return item ? [item] : [];
      })
    : [];
  const roots = Array.isArray(source.roots)
    ? source.roots.length
    : numberAt(source, 'rootCount', 'rootsCount');
  const filesDiscovered = numberAt(discovery, 'discovered', 'filesDiscovered', 'candidates');
  const support: ObserveSourceCoverage['support'] =
    stringAt(source, 'support') === 'implemented'
      ? 'implemented'
      : stringAt(source, 'support') === 'detectedUnsupported'
        ? 'detectedUnsupported'
        : 'unknown';

  return {
    provider: stringAt(source, 'source', 'provider', 'name', 'sourceId') ?? 'Unknown source',
    providerId: stringAt(source, 'providerId', 'provider_id'),
    detected:
      (filesDiscovered ?? 0) > 0 ||
      rootRecords.some((root) => booleanAt(root, 'exists') === true),
    support,
    manifestComplete: booleanAt(manifest, 'complete'),
    evidenceCapabilities: capabilities
      ? {
          confirmedSkillEvents:
            booleanAt(capabilities, 'confirmedSkillEvents', 'confirmed_skill_events') ?? false,
          correlatedPaths:
            booleanAt(capabilities, 'correlatedPaths', 'correlated_paths') ?? false,
          workingDirectories:
            booleanAt(capabilities, 'workingDirectories', 'working_directories') ?? false,
        }
      : null,
    roots,
    filesDiscovered,
    filesReadable: numberAt(discovery, 'readable', 'filesReadable'),
    filesScanned: numberAt(processing, 'scanned', 'filesScanned'),
    filesUnreadable:
      numberAt(processing, 'unreadable', 'filesUnreadable') ??
      numberAt(discovery, 'unreadable', 'filesUnreadable'),
    filesChanged: numberAt(processing, 'changed', 'filesChanged'),
    filesUnsupported: numberAt(processing, 'unsupported', 'filesUnsupported'),
    logicalRuns: normalizeLogicalRuns(discovery, support),
    recordsParsed: numberAt(processing, 'recordsParsed', 'parsedRecords', 'records'),
    recordsUnsupported: numberAt(processing, 'recordsUnsupported'),
  };
}

function normalizeCoverage(raw: unknown): ObservePresentation {
  const value = record(raw) ?? {};
  const processing = record(value.processing) ?? record(value.processingCounts);
  const range =
    record(value.timeRange) ??
    record(value.range) ??
    record(processing?.timeRange) ??
    record(processing?.range);
  const sources = Array.isArray(value.sources)
    ? value.sources.flatMap((source) => {
        const normalized = normalizeSource(source);
        return normalized ? [normalized] : [];
      })
    : [];
  const fired = firedSkills(value.fired);
  const recordsParsed =
    numberAt(processing, 'recordsParsed', 'parsedRecords', 'records') ??
    numberAt(value, 'recordsParsed', 'parsedRecords', 'records') ??
    sources.reduce<number | null>(
      (sum, source) =>
        source.recordsParsed === null ? sum : (sum ?? 0) + source.recordsParsed,
      null,
    );
  const detectedSources = sources.filter((source) => source.detected);
  const complete =
    (booleanAt(value, 'coverageComplete', 'complete') ?? false) &&
    detectedSources.length > 0 &&
    detectedSources.every(
      (source) =>
        source.support === 'implemented' &&
        source.manifestComplete === true &&
        source.filesUnsupported === 0,
    );
  const explicitSignalCoverage =
    (booleanAt(value, 'explicitSignalCoverage', 'explicitSignalsComplete') ?? false) &&
    detectedSources.length > 0 &&
    detectedSources.every(
      (source) =>
        source.support === 'implemented' &&
        source.manifestComplete === true &&
        source.evidenceCapabilities?.confirmedSkillEvents === true &&
        source.filesUnsupported === 0,
    );

  return {
    mode: 'coverage',
    isolationActive: booleanAt(value, 'isolationActive') ?? false,
    fired,
    totalFires:
      numberAt(value, 'totalFires', 'totalSignals') ??
      fired.reduce((sum, skill) => sum + skill.count, 0),
    sources,
    sourceDetected:
      booleanAt(value, 'sourceDetected', 'historyDetected') ??
      sources.length > 0,
    coverageComplete: complete,
    confidence:
      stringAt(value, 'confidence', 'coverageConfidence') ?? 'Not reported',
    countSemantics:
      stringAt(value, 'countSemantics', 'semantics') ??
      'Counts distinguish logical parent sessions from child and workflow runs.',
    filesScanned:
      numberAt(processing, 'filesScanned', 'scanned') ??
      numberAt(value, 'filesScanned', 'scanned'),
    filesUnreadable:
      numberAt(processing, 'filesUnreadable', 'unreadable') ??
      numberAt(value, 'filesUnreadable', 'unreadable'),
    filesChanged:
      numberAt(processing, 'filesChanged', 'changed') ??
      numberAt(value, 'filesChanged', 'changed'),
    filesUnsupported:
      numberAt(processing, 'filesUnsupported', 'unsupported') ??
      numberAt(value, 'filesUnsupported', 'unsupported'),
    recordsParsed,
    rangeStart:
      stringAt(range, 'start', 'from', 'earliest') ??
      numberAt(range, 'start', 'from', 'earliest') ??
      stringAt(value, 'rangeStart', 'firstTimestamp', 'earliest') ??
      numberAt(value, 'rangeStart', 'firstTimestamp', 'earliest') ??
      stringAt(processing, 'rangeStart', 'firstTimestamp', 'firstEventUnixMs') ??
      numberAt(processing, 'rangeStart', 'firstTimestamp', 'firstEventUnixMs'),
    rangeEnd:
      stringAt(range, 'end', 'to', 'latest') ??
      numberAt(range, 'end', 'to', 'latest') ??
      stringAt(value, 'rangeEnd', 'lastTimestamp', 'latest') ??
      numberAt(value, 'rangeEnd', 'lastTimestamp', 'latest') ??
      stringAt(processing, 'rangeEnd', 'lastTimestamp', 'lastEventUnixMs') ??
      numberAt(processing, 'rangeEnd', 'lastTimestamp', 'lastEventUnixMs'),
    explicitSignalCoverage,
  };
}

function normalizeLegacy(value: ObserveResult): ObservePresentation {
  return {
    mode: 'legacy',
    isolationActive: false,
    fired: [...value.fired].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)),
    totalFires: value.totalFires,
    sources: value.claudeDetected
      ? [
          {
            provider: 'Claude Code',
            providerId: 'claude',
            detected: true,
            support: 'legacy',
            manifestComplete: false,
            evidenceCapabilities: {
              confirmedSkillEvents: true,
              correlatedPaths: false,
              workingDirectories: false,
            },
            roots: null,
            filesDiscovered: null,
            filesReadable: null,
            filesScanned: value.sessionsScanned,
            filesUnreadable: null,
            filesChanged: null,
            filesUnsupported: null,
            logicalRuns: null,
            recordsParsed: null,
            recordsUnsupported: null,
          },
        ]
      : [],
    sourceDetected: value.claudeDetected,
    coverageComplete: false,
    confidence: 'Limited',
    countSemantics:
      'Compatibility reader: the scanned count is transcript files, not logical sessions. Discovery, child-run, parse-error, and time-range coverage are unavailable.',
    filesScanned: value.sessionsScanned,
    filesUnreadable: null,
    filesChanged: null,
    filesUnsupported: null,
    recordsParsed: null,
    rangeStart: null,
    rangeEnd: null,
    explicitSignalCoverage: false,
  };
}

function missingV2Command(error: unknown): boolean {
  const message = errorClassificationText(error);
  return (
    message.includes('observe_history_stats') &&
    (message.includes('not found') ||
      message.includes('unknown command') ||
      message.includes('unknown ipc') ||
      message.includes('does not exist'))
  );
}

export async function loadObserve() {
  observeStore.loading = true;
  observeStore.error = null;
  try {
    const skillNames = scanStore.artifacts
      .filter((artifact) => artifact.artifactType === 'skill')
      .map((artifact) => artifact.name);

    try {
      const result = await invoke<unknown>('observe_history_stats', {
        scannedSkillNames: skillNames,
      });
      observeStore.result = normalizeCoverage(result);
    } catch (error) {
      if (!missingV2Command(error)) throw error;
      const legacy = await invoke<ObserveResult>('observe_skill_stats', {
        scannedSkillNames: skillNames,
      });
      observeStore.result = normalizeLegacy(legacy);
    }
  } catch (error) {
    // Additive failure: keep the last trustworthy result visible and never expose IPC detail.
    observeStore.error = safeErrorMessage('observe', error);
  } finally {
    observeStore.loading = false;
  }
}
