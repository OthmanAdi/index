<script lang="ts">
  import { fade, fly } from 'svelte/transition';
  import { cubicIn, cubicOut } from 'svelte/easing';
  import { prefersReducedMotion } from 'svelte/motion';
  import { appStore } from '$lib/stores/app.svelte';
  import TabBar from '$lib/components/TabBar.svelte';
  import Overlay from '$lib/components/Overlay.svelte';
  import GovernView from '$lib/components/GovernView.svelte';
  import PrecisionView from '$lib/components/PrecisionView.svelte';
  import ObserveView from '$lib/components/ObserveView.svelte';
  import Wordmark from '$lib/components/Wordmark.svelte';
</script>

<div class="shell">
  <header class="masthead rule-strong">
    <div class="brand">
      <Wordmark variant="ink" />
      <span class="tagline">trust control plane</span>
    </div>
  </header>

  <TabBar />

  <main class="body field-ruling">
      <!-- §12.1 pillar crossfade: {#key} swaps the view, the outgoing fades on --dur-2
           --ease-exit and the incoming flies in 4px on --dur-3 --ease-standard. cubicOut
           / cubicIn stand in for --ease-standard / --ease-exit (their bezier equivalents);
           prefersReducedMotion zeroes the motion so §12 is disabled under reduced-motion.
           Both views share one grid cell so the crossfade happens in place (a ledger
           turns a page, it does not carousel). -->
      <div class="view-stack">
        {#key appStore.tab}
          <div
            class="view"
            id="pillar-view"
            role="tabpanel"
            in:fly={{
              y: prefersReducedMotion.current ? 0 : 4,
              duration: prefersReducedMotion.current ? 0 : 220,
              easing: cubicOut,
            }}
            out:fade={{ duration: prefersReducedMotion.current ? 0 : 140, easing: cubicIn }}>
            {#if appStore.tab === 'trust'}
              <Overlay />
            {:else if appStore.tab === 'govern'}
              <GovernView />
            {:else if appStore.tab === 'precision'}
              <PrecisionView />
            {:else}
              <ObserveView />
            {/if}
          </div>
        {/key}
      </div>
  </main>
</div>

<style>
  /* App shell: column layout, --page-x gutter, paper-1 body (§2, §4 LAYOUT). */
  .shell {
    display: flex;
    flex-direction: column;
    height: 100vh;
    padding: 0 var(--page-x);
    background: var(--paper-1);
  }

  /* §6.6 — the instrument masthead, separated from the tabs by a strong divider. */
  .masthead {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-roomy);
    padding: var(--space-base) 0 var(--space-snug);
  }
  .brand {
    display: flex;
    align-items: baseline;
    gap: var(--space-base);
    color: var(--ink);
  }
  .tagline {
    font-family: var(--font-ui);
    font-size: var(--text-label);
    line-height: var(--lh-label);
    letter-spacing: 0.02em;
    color: var(--faint);
  }

  /* §12.1 — both views occupy one grid cell so the outgoing fade and incoming fly
     overlap in place. The scroll + field-ruling stay on .body. */
  .view-stack {
    display: grid;
  }
  .view-stack > .view {
    grid-area: 1 / 1;
    min-width: 0;
  }

  /* Body keeps the scroll behavior; the field-ruling supplies the §5.2 seismograph. */
  .body {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
  }
</style>
