// @agent-context: PRECISION store (Svelte 5 runes singleton). Calls the
// precision_translate IPC command, which maps a free-text task to a minimal vetted
// skill set (exact set-cover). runPrecision surfaces failures through `error`.

import { invoke } from '@tauri-apps/api/core';
import type { PrecisionResult } from '$lib/types';
import { safeErrorMessage } from '$lib/errors';

class PrecisionStore {
  task = $state('');
  result = $state<PrecisionResult | null>(null);
  loading = $state(false);
  error = $state<string | null>(null);
}

export const precisionStore = new PrecisionStore();

export async function runPrecision() {
  precisionStore.loading = true;
  precisionStore.error = null;
  try {
    precisionStore.result = await invoke<PrecisionResult>('precision_translate', {
      task: precisionStore.task,
    });
  } catch (error) {
    // Preserve result so a transient failure never blanks a trustworthy previous reading.
    precisionStore.error = safeErrorMessage('precision', error);
  } finally {
    precisionStore.loading = false;
  }
}
