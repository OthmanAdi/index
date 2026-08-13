<script lang="ts">
  // DESIGN.md §13 — the ONLY icon source in the product (§16.1, §16.5): no icon font,
  // no emoji, no dingbat, no dependency. Inline SVG, viewBox 0 0 16 16, fill none,
  // stroke currentColor, stroke-width 1.5, square caps, miter joins (true right angles,
  // never rounded): the same hand that drew the wordmark bracket. aria-hidden — meaning
  // is carried by adjacent text. Color is always currentColor, so the lock renders
  // brand brass in a seal context (which the banned color-emoji could never honor) and the
  // chevron inherits its parent's ink.
  type IconName = 'lock' | 'chevron' | 'close' | 'copy' | 'external' | 'tick-bracket';
  let { name, size = 14 }: { name: IconName; size?: number } = $props();
</script>

<svg
  class="icon icon--{name}"
  width={size}
  height={size}
  viewBox="0 0 16 16"
  fill="none"
  stroke="currentColor"
  stroke-width="1.5"
  stroke-linecap="square"
  stroke-linejoin="miter"
  aria-hidden="true"
  focusable="false">
  {#if name === 'lock'}
    <!-- stroked body rect + shackle arc -->
    <rect x="3.5" y="7" width="9" height="6" />
    <path d="M5.5 7 V5 A2.5 2.5 0 0 1 10.5 5 V7" />
  {:else if name === 'chevron'}
    <!-- two strokes meeting at a right angle, points RIGHT; parents rotate via CSS -->
    <path d="M6 4 L10 8 L6 12" />
  {:else if name === 'close'}
    <path d="M4 4 L12 12" />
    <path d="M12 4 L4 12" />
  {:else if name === 'copy'}
    <!-- two offset stroked rects -->
    <rect x="3" y="3" width="7" height="7" />
    <rect x="6" y="6" width="7" height="7" />
  {:else if name === 'external'}
    <!-- box open at the top-right + a corner arrow leaving it -->
    <path d="M12 8 V12 H4 V4 H8" />
    <path d="M9 7 L13 3" />
    <path d="M9.5 3 H13 V6.5" />
  {:else if name === 'tick-bracket'}
    <!-- §6.1 loading glyph: a 6px corner bracket, two strokes -->
    <path d="M5 5 H11" />
    <path d="M5 5 V11" />
  {/if}
</svg>

<style>
  .icon {
    display: block;
    flex: none;
  }
  /* §12.3 — chevron rotation is transform-only over --dur-1 --ease-snap; the parent
     owns the rotate() state (e.g. .open :global(svg) { transform: rotate(90deg) }),
     this owns the animation so every chevron in the product turns identically. */
  .icon--chevron {
    transition: transform var(--dur-1) var(--ease-snap);
  }
</style>
