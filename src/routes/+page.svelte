<script lang="ts">
  import { appStore } from '$lib/stores/app.svelte';
  import TabBar from '$lib/components/TabBar.svelte';
  import UpgradeGate from '$lib/components/UpgradeGate.svelte';
  import Overlay from '$lib/components/Overlay.svelte';
  import Wordmark from '$lib/components/Wordmark.svelte';

  // Free edition: TRUST is the whole app. No entitlement, no activation gate.
  // The Pro pillars (Govern, Precision, Observe) are surfaced as an honest upsell
  // card at the end of the Trust view and a persistent link in the masthead.
  const PRO_URL = 'https://pearly-tower-8b9h.here.now/#index';
</script>

<div class="shell">
  <header class="masthead rule-strong">
    <div class="brand">
      <Wordmark variant="ink" />
      <span class="tagline">security scan for agent skills</span>
    </div>
    <a class="pro-link" href={PRO_URL} target="_blank" rel="noreferrer noopener">
      INDEX Pro
    </a>
  </header>

  <TabBar />

  <main class="body field-ruling">
    {#if appStore.tab === 'trust'}
      <Overlay />
      <UpgradeGate />
    {/if}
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

  /* §6.6 — the instrument masthead. Wordmark + tagline on the left, the persistent
     Pro link on the right, separated from the tabs by a .rule-strong divider. */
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

  /* Persistent Pro link: the brand accent (never a verdict hue), text only, no fill.
     A brand link stays visually separable from every reading (DESIGN.md principle 3). */
  .pro-link {
    font-family: var(--font-ui);
    font-size: var(--text-label);
    line-height: var(--lh-label);
    font-weight: 600;
    letter-spacing: 0.02em;
    color: var(--accent);
    text-decoration: none;
    white-space: nowrap;
  }
  .pro-link:hover {
    text-decoration: underline;
    text-underline-offset: 3px;
  }
  .pro-link:focus-visible {
    outline: 2px solid var(--ring);
    outline-offset: 2px;
  }

  /* Body keeps the scroll behavior; the field-ruling class supplies the
     near-subliminal seismograph texture (§5.2). */
  .body {
    flex: 1;
    min-height: 0;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
  }
</style>
