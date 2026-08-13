// @agent-context: the scan store (Svelte 5 runes singleton). Calls the scan_artifacts
// IPC command, holds the artifacts + aggregate trust report, and exposes the derived
// filter state the Overlay renders. No legacy writable/derived stores.

import { invoke } from '@tauri-apps/api/core';
import type {
  Artifact,
  ScanDiscoveryReport,
  ScanSnapshot,
  TrustReport,
  VerdictLevel,
  ArtifactType,
} from '$lib/types';
import { safeErrorMessage } from '$lib/errors';

export type VerdictFilter = 'all' | VerdictLevel;
export type TypeFilter = 'all' | ArtifactType;

class ScanStore {
  artifacts = $state<Artifact[]>([]);
  report = $state<TrustReport | null>(null);
  /**
   * One authority generation for both ways discovery can be obtained.
   *
   * A successful normal scan commits its artifacts, verdict report, and discovery report as one
   * snapshot. Locations may explicitly retry its standalone command, but a later scan always
   * supersedes that retry. Conversely, when a scan is already in flight, Locations joins that
   * promise instead of starting a second filesystem traversal. No completion from an older
   * generation may alter data, errors, or loading state for the newer one.
   */
  private latestResultGeneration = 0;
  private activeScan: { generation: number; promise: Promise<void> } | null = null;
  private activeDiscovery: { generation: number; promise: Promise<void> } | null = null;

  /** Filesystem coverage belongs to the latest successful machine scan. */
  discoveryReport = $state<ScanDiscoveryReport | null>(null);
  discoveryLoading = $state(false);
  discoveryError = $state<string | null>(null);
  loading = $state(false);
  /** §7.1 mapped, privacy-safe error line. */
  error = $state<string | null>(null);
  scannedOnce = $state(false);

  query = $state('');
  verdictFilter = $state<VerdictFilter>('all');
  typeFilter = $state<TypeFilter>('all');
  private expandedIds = $state<string[]>([]);

  isExpanded(artifactId: string): boolean {
    return this.expandedIds.includes(artifactId);
  }

  setExpanded(artifactId: string, expanded: boolean) {
    this.expandedIds = expanded
      ? this.expandedIds.includes(artifactId)
        ? this.expandedIds
        : [...this.expandedIds, artifactId]
      : this.expandedIds.filter((id) => id !== artifactId);
  }

  /** Artifacts after search + verdict + type filters. */
  filtered = $derived.by(() => {
    const q = this.query.trim().toLowerCase();
    return this.artifacts.filter((a) => {
      if (this.verdictFilter !== 'all') {
        const level = a.security?.level ?? 'not-scanned';
        if (level !== this.verdictFilter) return false;
      }
      if (this.typeFilter !== 'all' && a.artifactType !== this.typeFilter) return false;
      if (q) {
        const hay = `${a.name} ${a.description} ${a.agentName} ${a.filePath}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  });

  /** Filtered artifacts grouped by agent, agent order stable by name. */
  grouped = $derived.by(() => {
    const map = new Map<string, { agentId: string; agentName: string; items: Artifact[] }>();
    for (const a of this.filtered) {
      let g = map.get(a.agentId);
      if (!g) {
        g = { agentId: a.agentId, agentName: a.agentName, items: [] };
        map.set(a.agentId, g);
      }
      g.items.push(a);
    }
    return [...map.values()].sort((x, y) => x.agentName.localeCompare(y.agentName));
  });

  /** True when any search/verdict/type filter is off its default. Drives the two
   *  different §7.1 empty-state sentences (filtered-empty vs never-scanned). */
  filtersActive = $derived(
    this.verdictFilter !== 'all' || this.typeFilter !== 'all' || this.query.trim().length > 0,
  );

  /** §7.1: reset search + verdict + type filters to their defaults. */
  resetFilters() {
    this.query = '';
    this.verdictFilter = 'all';
    this.typeFilter = 'all';
  }

  /** §14.1: dismiss the additive error banner. Last-good artifacts/report stay rendered. */
  dismissError() {
    this.error = null;
  }

  dismissDiscoveryError() {
    this.discoveryError = null;
  }

  /** Explicitly retry the standalone discovery command for Locations. Normal scans
   * already provide their own coverage evidence, so they never call this afterwards. */
  async loadDiscovery(force = false) {
    // A normal scan returns discovery from the same traversal as its verdict. Joining it is the
    // only coherent answer while it is in flight, including an explicit Locations retry.
    if (this.activeScan) return this.activeScan.promise;
    if (this.activeDiscovery) return this.activeDiscovery.promise;
    if (!force && this.discoveryReport) return;

    const generation = ++this.latestResultGeneration;
    this.discoveryLoading = true;
    this.dismissDiscoveryError();
    const promise = (async () => {
      try {
        const report = await invoke<ScanDiscoveryReport>('scan_discovery_report');
        if (generation !== this.latestResultGeneration) return;
        this.discoveryReport = report;
      } catch (error) {
        if (generation !== this.latestResultGeneration) return;
        // Preserve last-good coverage when a standalone refresh fails.
        this.discoveryError = safeErrorMessage('discovery', error);
      } finally {
        if (generation === this.latestResultGeneration) this.discoveryLoading = false;
        if (this.activeDiscovery?.generation === generation) this.activeDiscovery = null;
      }
    })();
    this.activeDiscovery = { generation, promise };
    return promise;
  }

  async scan() {
    const generation = ++this.latestResultGeneration;
    this.loading = true;
    // Locations can render an honest loading state and join this traversal while it runs.
    this.discoveryLoading = true;
    this.error = null;
    this.dismissDiscoveryError();
    const promise = (async () => {
      try {
        const out = await invoke<ScanSnapshot>('scan_artifacts');
        if (generation !== this.latestResultGeneration) return;
        this.artifacts = out.artifacts;
        this.report = out.report;
        this.discoveryReport = out.discovery;
        this.scannedOnce = true;
      } catch (error) {
        if (generation !== this.latestResultGeneration) return;
        // §14.1 errors are additive, never destructive: keep the last-good artifacts/report
        // so a failed rescan does not blank a good table. When data exists the Overlay
        // renders the mapped banner above the last rows; only a first-ever failure (no
        // artifacts) is a blocking state.
        this.error = safeErrorMessage('trust', error);
      } finally {
        if (generation === this.latestResultGeneration) {
          this.loading = false;
          this.discoveryLoading = false;
        }
        if (this.activeScan?.generation === generation) this.activeScan = null;
      }
    })();
    this.activeScan = { generation, promise };
    return promise;
  }
}

export const scanStore = new ScanStore();
