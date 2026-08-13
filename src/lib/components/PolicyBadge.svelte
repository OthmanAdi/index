<script lang="ts">
  // DESIGN.md §5.3 / §6.3 (v2) — the GOVERN policy-state reading. Policy states are NOT
  // verdict levels (vetted maps to the brand accent, and the words differ), so this
  // cannot import VerdictReading; instead it rebuilds the SAME reading anatomy (§16.1):
  // the identical [2px edge][8px dot][UPPERCASE word] marks, tokens, and sizes as
  // VerdictReading's row size, so the 6-to-9px dot drift the audit found is gone. No
  // count slot (a policy state has no count), no filled background, no pill. No role
  // attribute: a reading is a value, not a live region — this matches VerdictReading and
  // avoids one role="status" per artifact row churning screen-reader output.
  // Hues: allowed=green, vetted=accent (brand, not a verdict), quarantined=amber,
  // denied=red. Props {state} unchanged; renders nothing for an unknown/absent state.
  import type { PolicyState } from '$lib/types';

  let { state }: { state: PolicyState | undefined } = $props();

  const m = $derived(readingMeta(state));

  function readingMeta(s: PolicyState | undefined) {
    switch (s) {
      case 'allowed':
        return { hue: 'var(--green)', word: 'ALLOWED' };
      case 'vetted':
        return { hue: 'var(--accent)', word: 'VETTED' };
      case 'quarantined':
        return { hue: 'var(--amber)', word: 'QUARANTINED' };
      case 'denied':
        return { hue: 'var(--red)', word: 'DENIED' };
      default:
        return null;
    }
  }
</script>

{#if m}
  <span class="reading" style="--hue:{m.hue}">
    <span class="edge" aria-hidden="true"></span>
    <span class="dot" aria-hidden="true"></span>
    <span class="word">{m.word}</span>
  </span>
{/if}

<style>
  /* §6.3 row anatomy, policy variant: [2px edge][8px dot][word]. Same marks and sizes as
     VerdictReading's row size (§16.1), minus the count column. No pill, no filled fill. */
  .reading {
    display: inline-grid;
    grid-template-columns: 2px 8px auto;
    align-items: center;
    gap: var(--space-snug);
    padding-block: var(--space-hair);
  }
  .edge {
    width: 2px;
    align-self: stretch;
    background: var(--hue);
    border-radius: var(--r-1);
  }
  .dot {
    width: 8px;
    height: 8px;
    flex: none;
    border-radius: 50%;
    background: var(--hue);
  }
  .word {
    font-family: var(--font-ui);
    font-size: var(--text-label);
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--hue);
    white-space: nowrap;
  }
</style>
