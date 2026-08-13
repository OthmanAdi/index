<script lang="ts">
  // DESIGN.md §5.3 / §6.3 (v2) — THE single verdict reading. Exactly one component
  // renders every reading in the product (§16.1); B2-B4 import it, never re-roll the
  // edge+dot+word by hand (the audit found it drifting across five-plus copies, dots
  // 6-9px). A verdict is an instrument reading, not a pill: [2px hue edge-rule][reading
  // dot][UPPERCASE word][tabular count]. not-scanned / undefined = neutral hue + hollow
  // dot, so absence of measurement never looks like a measured pass. No role attribute:
  // a reading is a value, not a live region (one role="status" per row churns SR output).
  import type { VerdictLevel } from '$lib/types';

  let {
    level,
    count = 0,
    size = 'row',
  }: { level: VerdictLevel | undefined; count?: number; size?: 'row' | 'summary' } = $props();

  // Verdict word map (§5.3): green=CLEAR, yellow=REVIEW, red=BLOCK, not-scanned=NOT
  // SCANNED. hollow dot only for the absence-of-measurement reading. The retired ad hoc
  // synonyms this replaces are banned user-facing (§6.3 v2, §16.4).
  const map = {
    green: { hue: 'var(--green)', word: 'CLEAR', hollow: false },
    yellow: { hue: 'var(--amber)', word: 'REVIEW', hollow: false },
    red: { hue: 'var(--red)', word: 'BLOCK', hollow: false },
    'not-scanned': { hue: 'var(--neutral)', word: 'NOT SCANNED', hollow: true },
  } as const;

  const m = $derived(map[level ?? 'not-scanned']);
</script>

<span class="reading reading--{size}" style="--hue:{m.hue}">
  <span class="edge" aria-hidden="true"></span>
  <span class="dot" class:hollow={m.hollow} aria-hidden="true"></span>
  <span class="word">{m.word}</span>
  <!-- A summary tile always shows its count (0 is a real reading: "0 BLOCK" on a clean scan);
       hiding it would collapse the tile's second grid row and misalign the strip. A row hides
       a zero so clean / not-scanned rows stay uncluttered (§5.3 "when a score exists"). -->
  {#if size === 'summary' || count > 0}<span class="count tnum">{count}</span>{/if}
</span>

<style>
  /* Shared marks: the dot + word carry the verdict hue; the edge is the needle gutter.
     Verdict color stays a small high-confidence mark, never a flood-fill (§5.3). */
  .dot {
    flex: none;
    border-radius: 50%;
    background: var(--hue);
  }
  .dot.hollow {
    background: transparent;
    box-shadow: inset 0 0 0 1.5px var(--hue); /* hollow = no reading taken */
  }
  .edge {
    width: 2px;
    align-self: stretch;
    background: var(--hue);
    border-radius: var(--r-1);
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
  .count {
    font-family: var(--font-data);
    font-feature-settings: var(--num);
  }

  /* ROW (§6.3 reference grid): [2px edge][8px dot][word auto][count 4ch]. The fixed
     4ch slot keeps counts lined up down a table even when a row hides its zero count. */
  .reading--row {
    display: inline-grid;
    grid-template-columns: 2px 8px auto 4ch;
    align-items: center;
    gap: var(--space-snug);
    padding-block: var(--space-hair);
  }
  .reading--row .dot {
    width: 8px;
    height: 8px;
  }
  .reading--row .count {
    font-size: var(--text-data);
    text-align: right;
    color: var(--muted);
  }

  /* SUMMARY (§5.6 big-reading exception): 10px dot, the count in Fraunces --text-display
     with tabular figures. The big number is --ink so a strip of summary tiles never
     floods with verdict color; the hue lives only in the edge, dot, and word (§5.3). */
  .reading--summary {
    display: inline-grid;
    grid-template-columns: 2px auto auto;
    column-gap: var(--space-snug);
    row-gap: var(--space-tight);
    align-items: center;
  }
  .reading--summary .edge {
    grid-column: 1;
    grid-row: 1 / 3;
  }
  .reading--summary .dot {
    grid-column: 2;
    grid-row: 1;
    width: 10px;
    height: 10px;
  }
  .reading--summary .word {
    grid-column: 3;
    grid-row: 1;
    justify-self: start;
  }
  .reading--summary .count {
    grid-column: 2 / 4;
    grid-row: 2;
    justify-self: start;
    font-family: var(--font-display);
    font-optical-sizing: auto;
    font-weight: 540;
    font-variation-settings: 'opsz' 96, 'SOFT' 8, 'WONK' 0;
    font-size: var(--text-display);
    line-height: var(--lh-display);
    color: var(--ink);
  }
</style>
