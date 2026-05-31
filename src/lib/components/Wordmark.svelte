<script lang="ts">
  // DESIGN.md §5.7 — the index-tab / ledger-bracket mark wrapping the leading I,
  // strokes only (currentColor), followed by the wordmark in REAL Fraunces.
  // variant 'ink'  : entire mark is currentColor (chrome default).
  // variant 'seal' : brand-seal lockup — bracket strokes switch to --gold, the
  //                  word stays currentColor (Pro / lock / about only).
  let { variant = 'ink' }: { variant?: 'ink' | 'seal' } = $props();

  // Seal lockup recolors ONLY the bracket strokes; the word never goes gold.
  const stroke = $derived(variant === 'seal' ? 'var(--gold)' : 'currentColor');
</script>

<span class="wordmark" role="img" aria-label="INDEX">
  <!-- index-tab / ledger bracket = the leading I: catalog-drawer tab (top stroke +
       right-angle return down the left), drawn with strokes only, square caps,
       true right angles, never filled, never rounded. -->
  <svg
    class="mark"
    width="28"
    height="34"
    viewBox="0 0 28 34"
    fill="none"
    xmlns="http://www.w3.org/2000/svg"
    aria-hidden="true"
    focusable="false">
    <g stroke={stroke} stroke-width="2" stroke-linecap="square" stroke-linejoin="miter" fill="none">
      <!-- top stroke -->
      <path d="M5 6 H23" />
      <!-- right-angle return down the left = the stem of the I / corner of a ledger sheet -->
      <path d="M9 6 V28" />
      <!-- bottom stroke -->
      <path d="M5 28 H23" />
      <!-- faint baseline tick: the ledger rule the mark sits on.
           Ends at H23 (under the bracket, matching the top/bottom strokes) so it
           never clips the viewBox width of 28. -->
      <path d="M5 31 H23" stroke-width="1" opacity="0.45" />
    </g>
  </svg>
  <!-- wordmark in REAL Fraunces (var(--font-display)); the bracket supplies the
       leading I, so the word continues with NDEX. -->
  <span class="word" aria-hidden="true">NDEX</span>
</span>

<style>
  .wordmark {
    display: inline-flex;
    align-items: center;
    gap: var(--space-hair);
    color: currentColor;
    line-height: var(--lh-wordmark);
  }
  .mark {
    display: block;
    flex: none;
  }
  .word {
    font-family: var(--font-display);
    font-optical-sizing: auto;
    font-variation-settings: 'opsz' 36, 'SOFT' 8, 'WONK' 0;
    font-weight: 540;
    letter-spacing: 0.06em;
    font-size: var(--text-wordmark);
    line-height: var(--lh-wordmark);
    color: currentColor;
  }
</style>
