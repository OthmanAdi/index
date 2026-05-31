<script lang="ts">
  // @agent-context: pillar nav. The free edition ships TRUST only, so the bar holds
  // a single tab. The Pro pillars (Govern, Precision, Observe) are surfaced as an
  // honest upsell elsewhere in the shell, not as locked tabs.
  import { appStore, type Tab } from '$lib/stores/app.svelte';

  const tabs: { id: Tab; label: string }[] = [{ id: 'trust', label: 'Trust' }];
</script>

<nav class="tabbar rule-strong">
  {#each tabs as t (t.id)}
    <button
      class="tab"
      class:tab--active={appStore.tab === t.id}
      onclick={() => (appStore.tab = t.id)}>
      <span class="label">{t.label}</span>
    </button>
  {/each}
</nav>

<style>
  /* §6.6 — pillar nav. The .tab / .tab--active helpers (app.css) supply the
     Space Grotesk --text-label voice, --muted at rest / --ink active, and the
     2px --accent index-tab bracket on the active tab's leading edge. This file
     adds only the row layout. */
  .tabbar {
    display: flex;
    align-items: stretch;
    gap: var(--space-tight);
  }
</style>
