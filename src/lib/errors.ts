/**
 * UI-safe IPC failure copy. Native error text can include local paths, command names, or
 * implementation detail, so it must never be rendered in the product surface.
 */
export type UiOperation =
  | 'precision'
  | 'observe'
  | 'trust'
  | 'discovery'
  | 'govern-load'
  | 'govern-save'
  | 'govern-vet'
  | 'govern-unvet'
  | 'govern-deny';

/** Extract a message only for local error classification. Never render this value. */
export function errorClassificationText(error: unknown): string {
  if (typeof error === 'string') return error.toLowerCase();
  if (error instanceof Error) return error.message.toLowerCase();
  if (
    typeof error === 'object' &&
    error !== null &&
    'message' in error &&
    typeof error.message === 'string'
  ) {
    return error.message.toLowerCase();
  }
  return '';
}

export function isStaleGovernError(error: unknown): boolean {
  return errorClassificationText(error).startsWith('stale govern state:');
}

export function isGovernConfirmationRequired(error: unknown): boolean {
  return errorClassificationText(error).includes('explicit confirmation is required');
}

export function isGovernIntegrityBlocked(error: unknown): boolean {
  const text = errorClassificationText(error);
  return (
    text.startsWith('audit ledger integrity check blocks mutation:') ||
    (text.includes('audit ledger') &&
      (text.includes('malformed') || text.includes('integrity') || text.includes('chain')))
  );
}

/** Return operation-specific copy only. Never expose the native error value. */
export function safeErrorMessage(operation: UiOperation, error?: unknown): string {
  switch (operation) {
    case 'precision':
      return 'Precision could not calculate a minimal skill set. Your previous result is still shown. Try again.';
    case 'observe':
      return 'Local history could not be indexed. Your previous result is still shown. Try again.';
    case 'trust':
      return 'Scan failed. The index could not be read. Your previous results remain visible. Rescan to try again.';
    case 'discovery':
      return 'Location coverage could not be read. Your previous report remains visible. Try again.';
    case 'govern-load':
    case 'govern-save':
    case 'govern-vet':
    case 'govern-unvet':
    case 'govern-deny': {
      const text = errorClassificationText(error);
      if (isStaleGovernError(error)) {
        return 'This scan policy changed since you opened it. Reload the current revision, then review your preserved changes again.';
      }
      if (isGovernConfirmationRequired(error)) {
        return 'This change weakens the scan policy. Review the before and after values, then confirm it explicitly.';
      }
      if (text.startsWith('audit ledger integrity check blocks mutation:')) {
        return 'INDEX blocked this change because the audit ledger is not trustworthy. Repair or deliberately reinitialize the ledger before changing policy.';
      }
      if (isGovernIntegrityBlocked(error)) {
        return 'The audit ledger could not be verified. INDEX will not hide the integrity failure or allow policy mutations.';
      }
      if (text.startsWith('mutation id has already been used:')) {
        return 'INDEX rejected a repeated mutation. Review the current policy before trying again.';
      }
      if (text.includes('demo artifact ids cannot be governed')) {
        return text.includes('remove legacy id:')
          ? 'A retired internal test artifact id is stored in policy.json. Remove that legacy id before Govern can continue.'
          : 'Legacy INDEX test artifact ids cannot change your machine scan policy.';
      }
      if (text.includes('legacy invalid ids block govern')) {
        return 'Legacy invalid ids in vetted.json block Govern until they are migrated.';
      }
      if (text.includes('appears in both allowlist and denylist')) {
        return 'An artifact cannot be in both the allowlist and denylist.';
      }
      if (text.includes('exceeds maximum length')) {
        return 'That artifact id is too long. Use an id of 256 characters or fewer.';
      }
      if (text.includes('must not be empty')) return 'Enter an artifact id.';
      switch (operation) {
        case 'govern-load':
          return 'Could not load Govern. Your previous policy remains visible. Try again.';
        case 'govern-save':
          return 'Could not save this scan policy. Your proposed changes have been preserved.';
        case 'govern-vet':
          return 'Could not vet this artifact. Your current policy remains visible. Try again.';
        case 'govern-unvet':
          return 'Could not remove this artifact from the vetted set. Your current policy remains visible. Try again.';
        case 'govern-deny':
          return 'Could not add this artifact to the denylist. Your current policy remains visible. Try again.';
      }
    }
  }
}
