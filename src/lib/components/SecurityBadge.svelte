<script lang="ts">
  // @agent-context: the verdict READING (DESIGN.md §5.3 / §6.3). A verdict is an
  // instrument reading, never a pill: a 2px verdict-hue edge-rule + an 8px reading
  // dot + the UPPERCASE verdict word (Space Grotesk, tracking 0.04em) + an optional
  // right-aligned mono count. not-scanned = neutral hue + hollow dot. No filled
  // background, ever. Props {level, count} are unchanged so ArtifactRow keeps importing it.
  import type { VerdictLevel } from '$lib/types';

  let { level, count = 0 }: { level: VerdictLevel | undefined; count?: number } = $props();

  const m = $derived(readingMeta(level));

  // Verdict word map (DESIGN.md §5.3): green=CLEAR, yellow=REVIEW, red=BLOCK,
  // not-scanned=NOT SCANNED. hollow dot only for the absence-of-measurement reading.
  function readingMeta(l: VerdictLevel | undefined) {
    switch (l) {
      case 'red':
        return { hue: 'var(--red)', word: 'BLOCK', hollow: false, title: 'High or critical findings' };
      case 'yellow':
        return { hue: 'var(--amber)', word: 'REVIEW', hollow: false, title: 'Low-severity findings' };
      case 'green':
        return { hue: 'var(--green)', word: 'CLEAR', hollow: false, title: 'Scanned, nothing found' };
      default:
        return { hue: 'var(--neutral)', word: 'NOT SCANNED', hollow: true, title: 'Not scanned' };
    }
  }
</script>

<span class="reading" style="--hue:{m.hue}" role="status" title={m.title}>
  <span class="edge" aria-hidden="true"></span>
  <span class="dot" class:hollow={m.hollow} aria-hidden="true"></span>
  <span class="word">{m.word}</span>
  {#if count > 0}<span class="score tnum">{count}</span>{/if}
</span>

<style>
  /* §6.3 anatomy: [edge-rule 2px][reading dot 8px][verdict word][numeric reading].
     Not a pill, no filled background. The reading reads like a gauge. */
  .reading {
    display: inline-flex;
    align-items: center;
    gap: var(--space-snug);
    padding-block: var(--space-hair);
    white-space: nowrap;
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
  .dot.hollow {
    background: transparent;
    box-shadow: inset 0 0 0 1.5px var(--hue); /* hollow = no reading taken */
  }
  .word {
    font-family: var(--font-ui);
    font-size: var(--text-label);
    font-weight: 600;
    letter-spacing: 0.04em; /* UPPERCASE verdict word, tight tracking (§3) */
    color: var(--hue);
  }
  .score {
    font-family: var(--font-data);
    font-size: var(--text-data);
    text-align: right;
    color: var(--muted);
  }
</style>
