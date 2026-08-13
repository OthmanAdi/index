<script lang="ts">
  import { appStore, type Tab } from '$lib/stores/app.svelte';
  const tabs: { id: Tab; label: string }[] = [
    { id: 'trust', label: 'Trust' },
    { id: 'govern', label: 'Govern' },
    { id: 'precision', label: 'Precision' },
    { id: 'observe', label: 'Observe' },
  ];

  // Refs for the single sliding indicator: measure the active button's leading edge.
  let buttons = $state<HTMLButtonElement[]>([]);
  let indicatorX = $state(0);

  // §12.2 — the ONE index-tab bracket rides to the active tab's offsetLeft; transform
  // only, so a single element animates across tabs (a per-tab pseudo-element cannot).
  $effect(() => {
    const i = tabs.findIndex((t) => t.id === appStore.tab);
    const el = buttons[i];
    if (el) indicatorX = el.offsetLeft;
  });

  // Left / Right arrows move selection across the tablist (selection follows focus).
  function onKeydown(e: KeyboardEvent, i: number) {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
    e.preventDefault();
    const next =
      e.key === 'ArrowRight' ? (i + 1) % tabs.length : (i - 1 + tabs.length) % tabs.length;
    appStore.tab = tabs[next].id;
    buttons[next]?.focus();
  }
</script>

<!-- role=tablist lives on a generic container, not the <nav> landmark: a landmark
     element cannot carry an interactive widget role (a11y_no_noninteractive_element_to_
     interactive_role), and the APG tabs pattern puts tablist on a plain box. -->
<div class="tabbar rule-strong" role="tablist" aria-label="Pillars">
  {#each tabs as t, i (t.id)}
    <button
      bind:this={buttons[i]}
      class="tab"
      class:tab--active={appStore.tab === t.id}
      role="tab"
      aria-selected={appStore.tab === t.id}
      aria-controls="pillar-view"
      tabindex={appStore.tab === t.id ? 0 : -1}
      onclick={() => (appStore.tab = t.id)}
      onkeydown={(e) => onKeydown(e, i)}>
      <span class="label">{t.label}</span>
    </button>
  {/each}
  <!-- §5.5 / §12.2 the single index-tab bracket, slid via inline translateX. -->
  <span class="tab-indicator" aria-hidden="true" style="transform: translateX({indicatorX}px)"
  ></span>
</div>

<style>
  /* §6.6 — pillar nav. The .tab / .tab--active helpers (app.css) supply the Space
     Grotesk --text-label voice, --muted at rest / --ink active. This file adds the row
     layout and the sliding bracket. */
  .tabbar {
    position: relative; /* offsetParent for the absolutely-positioned indicator */
    display: flex;
    align-items: stretch;
    gap: var(--space-tight);
  }

  /* §5.5 + §12.2 — the index-tab bracket: strokes only (a 2px vertical via border-left
     + a 6px right-angle return via border-top), never a filled bar. Absolutely placed
     and slid to the active tab's leading edge by the inline translateX above. */
  .tab-indicator {
    position: absolute;
    left: 0;
    top: 50%;
    width: 6px;
    height: 14px;
    margin-top: -7px;
    border-left: 2px solid var(--accent);
    border-top: 2px solid var(--accent);
    pointer-events: none;
    transition: transform var(--dur-2) var(--ease-standard);
  }
</style>
