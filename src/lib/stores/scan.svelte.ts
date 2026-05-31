// @agent-context: the scan store (Svelte 5 runes singleton). Calls the scan_artifacts
// IPC command, holds the artifacts + aggregate trust report, and exposes the derived
// filter state the Overlay renders. No legacy writable/derived stores.

import { invoke } from '@tauri-apps/api/core';
import type { Artifact, ScanOutcome, TrustReport, VerdictLevel, ArtifactType } from '$lib/types';

export type VerdictFilter = 'all' | VerdictLevel;
export type TypeFilter = 'all' | ArtifactType;

class ScanStore {
  artifacts = $state<Artifact[]>([]);
  report = $state<TrustReport | null>(null);
  loading = $state(false);
  error = $state<string | null>(null);
  scannedOnce = $state(false);

  query = $state('');
  verdictFilter = $state<VerdictFilter>('all');
  typeFilter = $state<TypeFilter>('all');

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

  async scan() {
    this.loading = true;
    this.error = null;
    try {
      const out = await invoke<ScanOutcome>('scan_artifacts');
      this.artifacts = out.artifacts;
      this.report = out.report;
      this.scannedOnce = true;
    } catch (e) {
      this.error = String(e);
    } finally {
      this.loading = false;
    }
  }
}

export const scanStore = new ScanStore();
