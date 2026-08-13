// @agent-context: GOVERN store (Svelte 5 runes singleton). Every mutation is
// optimistic-concurrency protected by the backend revision and carries a unique
// mutation id. Weakening is never silently retried with confirmation.

import { invoke } from '@tauri-apps/api/core';
import type { TeamPolicy, AuditRecord, AuditStatus, GovernSnapshot } from '$lib/types';
import {
  isGovernConfirmationRequired,
  isGovernIntegrityBlocked,
  isStaleGovernError,
  safeErrorMessage,
  type UiOperation,
} from '$lib/errors';

type GovernPolicySnapshot = Pick<GovernSnapshot, 'policy' | 'vetted' | 'revision'>;

class GovernStore {
  policy = $state<TeamPolicy | null>(null);
  vetted = $state<string[]>([]);
  revision = $state<string | null>(null);
  audit = $state<AuditRecord[]>([]);
  status = $state<AuditStatus | null>(null);
  loading = $state(true);
  saving = $state(false);
  mutating = $state(false);
  hasLoaded = $state(false);
  stale = $state(false);
  confirmationRequired = $state(false);
  integrityBlocked = $state(false);
  error = $state<string | null>(null);
}

export const governStore = new GovernStore();

type GovernOp = 'load' | 'save' | 'vet' | 'unvet' | 'deny';

let mutationSequence = 0;
let latestLoadId = 0;
let snapshotGeneration = 0;

function mutationId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  mutationSequence += 1;
  const random = Math.random().toString(36).slice(2);
  return `index-${Date.now().toString(36)}-${mutationSequence.toString(36)}-${random}`;
}

function setError(e: unknown, op: GovernOp): void {
  governStore.stale = isStaleGovernError(e);
  governStore.confirmationRequired = isGovernConfirmationRequired(e);
  const integrityFailure = isGovernIntegrityBlocked(e);
  // An integrity failure is sticky until an accepted, later snapshot proves the
  // ledger intact. Clearing it at the start of an unrelated request would make
  // a known-bad ledger briefly writable while that request is in flight.
  const enteredIntegrityBlock = integrityFailure && !governStore.integrityBlocked;
  governStore.integrityBlocked = governStore.integrityBlocked || integrityFailure;
  // A mutation-side integrity refusal is newer than any read already in flight.
  // Invalidate those reads before they can apply an old intact snapshot. A load
  // failure needs no invalidation because it owns the request being settled.
  if (enteredIntegrityBlock && op !== 'load') snapshotGeneration += 1;
  governStore.error = safeErrorMessage(`govern-${op}` as UiOperation, e);
}

function clearError(): void {
  governStore.error = null;
  governStore.stale = false;
  governStore.confirmationRequired = false;
}

function applySnapshot(snapshot: GovernPolicySnapshot): void {
  governStore.policy = snapshot.policy;
  governStore.vetted = snapshot.vetted;
  governStore.revision = snapshot.revision;
}

function applyGovernSnapshot(snapshot: GovernSnapshot): void {
  applySnapshot(snapshot);
  governStore.audit = snapshot.audit;
  governStore.status = snapshot.status;
  // Snapshot application is generation-fenced by each caller. It is the only
  // path that can clear an integrity lock, and only an explicit intact result
  // may do that. A stale response therefore cannot reopen GOVERN mutations.
  governStore.integrityBlocked = !snapshot.status.intact;
}

function blockMutationForIntegrity(op: Exclude<GovernOp, 'load'>): void {
  setError(
    'audit ledger integrity check blocks mutation: waiting for an intact govern snapshot',
    op,
  );
}

/** A committed mutation is newer than every in-flight read. */
function markMutationCommitted(): number {
  latestLoadId += 1;
  snapshotGeneration += 1;
  governStore.loading = false;
  return snapshotGeneration;
}

export async function loadGovern(): Promise<boolean> {
  const requestId = ++latestLoadId;
  const requestGeneration = snapshotGeneration;
  governStore.loading = true;
  clearError();
  try {
    const snapshot = await invoke<GovernSnapshot>('get_govern_snapshot');
    if (requestId !== latestLoadId || requestGeneration !== snapshotGeneration) return false;
    applyGovernSnapshot(snapshot);
    return true;
  } catch (e) {
    if (requestId !== latestLoadId || requestGeneration !== snapshotGeneration) return false;
    setError(e, 'load');
    return false;
  } finally {
    if (requestId === latestLoadId && requestGeneration === snapshotGeneration) {
      governStore.loading = false;
      governStore.hasLoaded = true;
    }
  }
}

async function expectedRevision(op: Exclude<GovernOp, 'load'>): Promise<string | null> {
  if (governStore.integrityBlocked) {
    blockMutationForIntegrity(op);
    return null;
  }
  if (!governStore.revision) {
    const loaded = await loadGovern();
    if (!loaded) return null;
  }
  if (governStore.integrityBlocked) {
    blockMutationForIntegrity(op);
    return null;
  }
  if (!governStore.revision) {
    setError('stale govern state: no loaded revision', op);
    return null;
  }
  return governStore.revision;
}

async function refreshGovernAfterMutation(op: GovernOp, expectedGeneration: number): Promise<void> {
  const requestLoadId = latestLoadId;
  try {
    const snapshot = await invoke<GovernSnapshot>('get_govern_snapshot');
    // A foreground load issued after this refresh is authoritative. Without its
    // request id here, a delayed refresh could replace a newly observed broken
    // status with an older intact one.
    if (expectedGeneration === snapshotGeneration && requestLoadId === latestLoadId) {
      applyGovernSnapshot(snapshot);
    }
  } catch (e) {
    if (expectedGeneration !== snapshotGeneration || requestLoadId !== latestLoadId) return;
    // The policy mutation already committed. Keep its returned snapshot, but make the
    // single-snapshot refresh failure visible instead of pretending Govern is current.
    setError(e, op);
  }
}

export async function savePolicy(
  policy: TeamPolicy,
  confirmWeakening = false,
): Promise<boolean> {
  if (governStore.integrityBlocked) {
    blockMutationForIntegrity('save');
    return false;
  }
  governStore.saving = true;
  clearError();
  try {
    const revision = await expectedRevision('save');
    if (!revision) return false;
    const snapshot = await invoke<GovernPolicySnapshot>('set_policy', {
      request: {
        policy,
        expectedRevision: revision,
        mutationId: mutationId(),
        confirmWeakening,
      },
    });
    const committedGeneration = markMutationCommitted();
    applySnapshot(snapshot);
    await refreshGovernAfterMutation('save', committedGeneration);
    return true;
  } catch (e) {
    setError(e, 'save');
    return false;
  } finally {
    governStore.saving = false;
  }
}

async function mutateArtifact(
  command: 'vet_artifact' | 'unvet_artifact' | 'deny_artifact',
  op: 'vet' | 'unvet' | 'deny',
  artifactId: string,
  confirmWeakening: boolean,
): Promise<boolean> {
  if (governStore.integrityBlocked) {
    blockMutationForIntegrity(op);
    return false;
  }
  governStore.mutating = true;
  clearError();
  try {
    const revision = await expectedRevision(op);
    if (!revision) return false;
    const snapshot = await invoke<GovernPolicySnapshot>(command, {
      request: {
        artifactId,
        expectedRevision: revision,
        mutationId: mutationId(),
        confirmWeakening,
      },
    });
    const committedGeneration = markMutationCommitted();
    applySnapshot(snapshot);
    await refreshGovernAfterMutation(op, committedGeneration);
    return true;
  } catch (e) {
    setError(e, op);
    return false;
  } finally {
    governStore.mutating = false;
  }
}

/** Vetting bypasses scan-policy decisions, so it always requires explicit review. */
export async function vet(id: string, confirmWeakening = false): Promise<boolean> {
  return mutateArtifact('vet_artifact', 'vet', id, confirmWeakening);
}

/** Removing a vetted override strengthens the scan policy. */
export async function unvet(id: string): Promise<boolean> {
  return mutateArtifact('unvet_artifact', 'unvet', id, false);
}

/** Adding a deny rule strengthens the scan policy. */
export async function deny(id: string): Promise<boolean> {
  return mutateArtifact('deny_artifact', 'deny', id, false);
}

export function dismissError(): void {
  clearError();
}
