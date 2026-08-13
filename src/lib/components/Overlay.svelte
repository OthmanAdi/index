<script lang="ts">
  // @agent-context: the TRUST view (DESIGN.md §6.7). Owns the verdict-reading chain: a
  // Fraunces view title, the summary strip as four VerdictReading readings (size
  // 'summary', big tabular counts + verdict-hue dot/edge) plus a mono coverage line, the
  // search field and verdict/type filter chips, and the agent-grouped verdict table
  // (ArtifactRow). One VerdictReading renders every reading (§6.3 v2, §16.1): the ad hoc
  // verdict synonyms are retired in favor of BLOCK / REVIEW / CLEAR / NOT SCANNED
  // everywhere user-facing.
  import { onMount } from 'svelte';
  import { scanStore, type VerdictFilter, type TypeFilter } from '$lib/stores/scan.svelte';
  import { isEngineered, type VerdictLevel } from '$lib/types';
  import ArtifactRow from './ArtifactRow.svelte';
  import DiscoveryCoverage from './DiscoveryCoverage.svelte';
  import VerdictReading from './VerdictReading.svelte';
  import Icon from './Icon.svelte';

  const s = scanStore;

  // §12.5 sticky-topbar hairline: a 1px sentinel above the sticky header; an
  // IntersectionObserver toggles `scrolled` the instant it clips away (content scrolled
  // under the bar), and the hairline fades in via opacity (--dur-1). Torn down on unmount.
  let scrolled = $state(false);
  let sentinel = $state<HTMLElement>();

  onMount(() => {
    if (!s.scannedOnce && !s.loading) s.scan();

    let io: IntersectionObserver | undefined;
    if (sentinel && typeof IntersectionObserver !== 'undefined') {
      io = new IntersectionObserver(([entry]) => (scrolled = !entry.isIntersecting), {
        threshold: 0,
      });
      io.observe(sentinel);
    }
    return () => io?.disconnect();
  });

  // §6.4 verdict filter chips: the SAME canonical words as the rows they filter (BLOCK /
  // REVIEW / CLEAR / NOT SCANNED); the ad hoc verdict synonyms are retired (§6.3 v2,
  // §16.4). The hue lives on the dot + text only; a selected verdict
  // chip takes its OWN verdict hue on the border, never the brand accent (audit finding
  // on §6.4). 'All' is not a verdict, so it carries the neutral muted hue.
  const verdictChips: { id: VerdictFilter; label: string; color: string }[] = [
    { id: 'all', label: 'All', color: 'var(--muted)' },
    { id: 'red', label: 'BLOCK', color: 'var(--red)' },
    { id: 'yellow', label: 'REVIEW', color: 'var(--amber)' },
    { id: 'green', label: 'CLEAR', color: 'var(--green)' },
    { id: 'not-scanned', label: 'NOT SCANNED', color: 'var(--neutral)' },
  ];

  // §7.1 filter chips are all plural: 'config' -> 'Configs' (the lone singular defect).
  const typeChips: { id: TypeFilter; label: string }[] = [
    { id: 'all', label: 'All types' },
    { id: 'skill', label: 'Skills' },
    { id: 'command', label: 'Commands' },
    { id: 'hook', label: 'Hooks' },
    { id: 'rule', label: 'Rules' },
    { id: 'config', label: 'Configs' },
  ];

  const counts = $derived(s.report?.counts);

  // The four summary readings, mapped to VerdictLevel so the ONE VerdictReading component
  // renders them (size 'summary': 10px dot, big Fraunces count, hollow dot on NOT SCANNED)
  // with the same canonical words the rows show (§6.3 v2).
  const summaryReadings = $derived(
    counts
      ? [
          { level: 'red' as VerdictLevel, count: counts.red },
          { level: 'yellow' as VerdictLevel, count: counts.yellow },
          { level: 'green' as VerdictLevel, count: counts.green },
          { level: 'not-scanned' as VerdictLevel, count: counts.notScanned },
        ]
      : [],
  );

  // v4 evasion visibility: how many artifacts carry an evasion technique, and how many
  // are engineered to evade (two or more non-advisory techniques, DESIGN §5.8).
  const evasionCount = $derived(
    s.artifacts.filter((a) => (a.security?.evasionTags?.length ?? 0) > 0).length,
  );
  const engineeredCount = $derived(
    s.artifacts.filter((a) => isEngineered(a.security?.evasionTags)).length,
  );

  // §12.4 row stagger: a flat, cross-group row index so the first ten rows settle in;
  // rows past ten get no --stagger-i and appear instantly (a settle, not a parade).
  const groupedWithOffsets = $derived.by(() => {
    let offset = 0;
    return s.grouped.map((g) => {
      const startIndex = offset;
      offset += g.items.length;
      return { ...g, startIndex };
    });
  });

  // §7.1 counts of a thousand or more render with locale separators; toLocaleString is a
  // no-op below 1000, so it is safe to apply to every count rendered here.
  function fmt(n: number | undefined): string {
    return n === undefined ? '' : n.toLocaleString();
  }

  const SKELETON_ROWS = [0, 1, 2, 3, 4, 5];
  const STAGGER_CAP = 10;
</script>

<div class="app">
  <!-- §12.5 scroll sentinel (see .topbar-sentinel): 1px, absolutely placed, no layout cost -->
  <span class="topbar-sentinel" bind:this={sentinel} aria-hidden="true"></span>
  <header class="topbar" class:scrolled>
    <div class="brand">
      <h1 class="title">Trust</h1>
      <span class="tag"
        >Static security scan of your installed skills, commands, hooks, rules, and configs.</span>
    </div>
    <div class="actions">
      {#if s.report}
        <span class="ruleset tnum" title="Detector ruleset version"
          >ruleset v{s.report.detectorVersion}</span>
      {/if}
      <button
        class="btn btn-primary rescan-btn"
        onclick={() => s.scan()}
        disabled={s.loading}
        aria-busy={s.loading}>
        {#if s.loading}<span class="tick"><Icon name="tick-bracket" size={12} /></span>Scanning{:else}Rescan{/if}
      </button>
    </div>
  </header>

  <DiscoveryCoverage />

  {#if counts}
    <section class="summary">
      <!-- §12.4: only the summary strip re-runs the settle on a rescan; keying by the
           report identity recreates these four readings each scan so the stagger replays,
           while the table below updates in place (calmer). -->
      {#key s.report}
        <div class="readings">
          {#each summaryReadings as r, i (r.level)}
            <div class="settle reading-tile" style="--stagger-i:{i}">
              <VerdictReading level={r.level} count={r.count} size="summary" />
            </div>
          {/each}
        </div>
      {/key}
      <div class="coverage tnum">
        {fmt(s.report?.artifactsScanned)} artifacts · {fmt(s.report?.agentsScanned)} catalog groups represented
        {#if s.report?.artifactsSkipped}· {fmt(s.report.artifactsSkipped)} skipped{/if}
        {#if s.report?.artifactsErrored}· {fmt(s.report.artifactsErrored)} errored{/if}
        {#if evasionCount > 0}· {fmt(evasionCount)} with an evasion technique{/if}
        {#if engineeredCount > 0}· {fmt(engineeredCount)} engineered to evade{/if}
      </div>
    </section>
  {/if}

  <section class="controls">
    <input
      class="field"
      type="text"
      aria-label="Search artifacts by name, description, agent, or path"
      placeholder="Search name, description, agent, path"
      bind:value={s.query} />
    <div class="chips">
      {#each verdictChips as c (c.id)}
        <button
          class="chip verdict-chip"
          class:chip--selected={s.verdictFilter === c.id}
          style="--c:{c.color}"
          aria-pressed={s.verdictFilter === c.id}
          onclick={() => (s.verdictFilter = c.id)}>
          <span class="chip-dot" aria-hidden="true"></span>{c.label}
        </button>
      {/each}
    </div>
    <div class="chips">
      {#each typeChips as c (c.id)}
        <button
          class="chip"
          class:chip--selected={s.typeFilter === c.id}
          aria-pressed={s.typeFilter === c.id}
          onclick={() => (s.typeFilter = c.id)}>{c.label}</button>
      {/each}
    </div>
  </section>

  <section class="list">
    {#if s.loading && !s.scannedOnce}
      <!-- §14.2 first-scan skeletons (no shimmer): the ruling + row pitch already say a
           table is coming. Replaced in place by the §12.4 settle when the scan lands. -->
      <div class="skeletons" aria-hidden="true">
        {#each SKELETON_ROWS as i (i)}
          <div class="skel-row"><span class="skel-bar"></span><span class="skel-bar"></span></div>
        {/each}
      </div>
    {:else if s.error && s.artifacts.length === 0}
      <!-- §14.1 blocking error: there is nothing to show AND the fetch failed. -->
      <div class="state state--error" role="alert">
        <p class="state-msg">{s.error}</p>
      </div>
    {:else}
      {#if s.error}
        <!-- §14.1 errors are additive: the last-good rows below stay rendered. -->
        <div class="banner banner-red" role="alert">
          <div class="banner-body">
            <span class="banner-msg">{s.error}</span>
          </div>
          <button class="banner-x" onclick={() => s.dismissError()} aria-label="Dismiss error">
            <Icon name="close" size={12} />
          </button>
        </div>
      {/if}
      {#if s.grouped.length === 0}
        <div class="state">
          {#if s.filtersActive}
            <p class="state-msg">No artifacts match the current filters.</p>
            <button class="btn btn-ghost" onclick={() => s.resetFilters()}>Clear filters</button>
          {:else}
            <p class="state-msg">No artifacts scanned yet. Run a scan to populate the index.</p>
          {/if}
        </div>
      {:else}
        {#each groupedWithOffsets as group (group.agentId)}
          <div class="agent">
            <div class="agent-head rule">
              <span class="agent-dot" data-agent={group.agentId}></span>
              <span class="agent-name">{group.agentName}</span>
              <span class="agent-count tnum">{fmt(group.items.length)}</span>
            </div>
            <div class="agent-rows">
              {#each group.items as a, ii (a.id)}
                <ArtifactRow
                  artifact={a}
                  expanded={s.isExpanded(a.id)}
                  onExpandedChange={(expanded) => s.setExpanded(a.id, expanded)}
                  staggerIndex={group.startIndex + ii < STAGGER_CAP
                    ? group.startIndex + ii
                    : undefined} />
              {/each}
            </div>
          </div>
        {/each}
      {/if}
    {/if}
  </section>
</div>

<style>
  .app {
    display: flex;
    flex-direction: column;
    padding-bottom: var(--space-roomy);
  }

  /* ── topbar ──────────────────────────────────────────────────────────────── */
  .topbar {
    display: flex;
    align-items: flex-end;
    justify-content: space-between;
    gap: var(--space-base);
    padding: var(--space-roomy) 0 var(--space-base);
    position: sticky;
    top: 0;
    background: var(--paper-1);
    z-index: 5;
  }
  /* §12.5 the hairline that separates the sticky bar from content scrolled under it,
     revealed via opacity (--dur-1) only once the sentinel has clipped away. */
  .topbar::after {
    content: '';
    position: absolute;
    left: 0;
    right: 0;
    bottom: 0;
    height: 1px;
    background: var(--line);
    opacity: 0;
    transition: opacity var(--dur-1) var(--ease-standard);
    pointer-events: none;
  }
  .topbar.scrolled::after {
    opacity: 1;
  }
  /* §12.5 the 1px scroll sentinel: absolutely placed at the top of the (relative) .app so
     it never affects layout; observed to toggle .scrolled the instant it clips away. */
  .topbar-sentinel {
    position: absolute;
    top: 0;
    left: 0;
    width: 1px;
    height: 1px;
    pointer-events: none;
  }
  .brand {
    display: flex;
    align-items: baseline;
    flex-wrap: wrap;
    gap: var(--space-base);
    color: var(--ink);
  }
  /* §3 view-title role: Fraunces, opsz ~36, sentence case, one per view. */
  .title {
    margin: 0;
    font-family: var(--font-display);
    font-optical-sizing: auto;
    font-variation-settings: 'opsz' 36, 'SOFT' 8, 'WONK' 0;
    font-weight: 540;
    font-size: var(--text-title);
    line-height: var(--lh-title);
    color: var(--ink);
  }
  .tag {
    font-family: var(--font-ui);
    color: var(--muted);
    font-size: var(--text-body);
  }
  .actions {
    display: flex;
    align-items: center;
    gap: var(--space-base);
    flex: none;
  }
  /* §6.1 + §7.1: the busy primary keeps its resting width (min-width sized to the longest
     label so the tick + "Scanning" swap never resizes it) and centers its content. */
  .rescan-btn {
    min-width: 7rem;
    justify-content: center;
  }
  .ruleset {
    font-family: var(--font-data);
    color: var(--faint);
    font-size: var(--text-micro);
    white-space: nowrap;
  }

  /* ── §5.6 summary as instrument readings (VerdictReading, size 'summary') ──── */
  .summary {
    display: grid;
    grid-template-columns: minmax(0, max-content) minmax(0, 1fr);
    align-items: center;
    gap: var(--space-wide);
    padding: var(--space-tight) 0 var(--space-base);
  }
  .readings {
    display: flex;
    gap: var(--space-wide);
    flex-wrap: wrap;
    min-width: 0;
  }
  /* Each reading tile is the §12.4 settle element (opacity + 4px rise, staggered); it
     hugs the VerdictReading it wraps. */
  .reading-tile {
    display: flex;
  }
  /* §5.6 coverage line: mono, tabular, faint. Counts come from the real report. */
  .coverage {
    align-self: center;
    min-width: 0;
    justify-self: end;
    font-family: var(--font-data);
    color: var(--faint);
    font-size: var(--text-data);
    text-align: right;
    overflow-wrap: anywhere;
  }
  /* Native 1196px windows place the dense verdict readings and the complete coverage
     sentence on separate ledger lines rather than clipping either count at the edge. */
  @media (max-width: 1240px) {
    .summary {
      grid-template-columns: minmax(0, 1fr);
      gap: var(--space-snug);
    }
    .coverage {
      justify-self: start;
      text-align: left;
    }
  }

  /* ── controls ────────────────────────────────────────────────────────────── */
  .controls {
    display: flex;
    flex-direction: column;
    gap: var(--space-snug);
    padding-bottom: var(--space-base);
  }
  .chips {
    display: flex;
    gap: var(--space-tight);
    flex-wrap: wrap;
  }
  /* §6.4 verdict chip: the dot always carries the verdict hue; the fill stays paper. The
     text takes the hue only while selected. */
  .chip-dot {
    width: 6px;
    height: 6px;
    flex: none;
    border-radius: 50%;
    background: var(--c, var(--muted));
  }
  /* Audit fix on §6.4: a verdict-colored control never shows the brand accent. A selected
     verdict chip takes its OWN verdict hue on the border and keeps the paper fill (no
     accent-wash), so brand indigo and a verdict hue never appear on one control. Type
     chips carry no --c and keep the standard accent selected treatment from app.css. */
  .verdict-chip.chip--selected {
    border-color: var(--c);
    background: var(--paper-2);
    color: var(--c);
  }

  /* ── list ────────────────────────────────────────────────────────────────── */
  .list {
    display: flex;
    flex-direction: column;
    gap: var(--space-section);
    padding-bottom: var(--space-section);
  }
  /* §7.1 empty / blocking-error states: a centered column for mapped safe copy. */
  .state {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: var(--space-base);
    font-family: var(--font-ui);
    color: var(--muted);
    text-align: center;
    padding: var(--space-bay) var(--space-roomy);
  }
  .state-msg {
    margin: 0;
  }
  .state--error .state-msg {
    color: var(--red);
  }
  /* §14.1 additive error banner (shared .banner / .banner-red from app.css). */
  .banner {
    justify-content: space-between;
  }
  .banner-body {
    display: flex;
    flex-direction: column;
    gap: var(--space-hair);
    min-width: 0;
  }
  .banner-msg {
    font-family: var(--font-ui);
    font-size: var(--text-body);
    color: var(--ink);
  }
  /* §14.4 dismiss: the 12px stroke close icon in a >=24px hit area. */
  .banner-x {
    flex: none;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;
    height: 24px;
    margin: calc(-1 * var(--space-tight)) calc(-1 * var(--space-tight)) 0 0;
    padding: 0;
    background: none;
    border: none;
    border-radius: var(--r-1);
    color: var(--faint);
    cursor: pointer;
    transition: color var(--dur-1) var(--ease-standard);
  }
  .banner-x:hover {
    color: var(--ink);
  }

  .agent {
    width: 100%;
  }
  /* Each agent's rows flow into as many ~22rem columns as the window allows. The groups
     themselves stack full-width, so nothing overlaps and a row expands in place inside
     its own grid cell. */
  .agent-rows {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(22rem, 1fr));
    gap: var(--space-snug) var(--space-base);
    align-items: start;
  }
  .agent-head {
    display: flex;
    align-items: center;
    gap: var(--space-snug);
    padding: var(--space-tight) var(--space-hair) var(--space-snug);
    margin-bottom: var(--space-snug);
  }
  /* §2 agent-identity dot: a small provenance marker (6 to 8px), never a fill or text. */
  .agent-dot {
    width: 8px;
    height: 8px;
    flex: none;
    border-radius: 50%;
  }
  .agent-name {
    font-family: var(--font-ui);
    font-weight: 600;
    font-size: var(--text-body);
    color: var(--ink);
  }
  /* §5.6 agent count: mono tabular, faint, no pill. */
  .agent-count {
    font-family: var(--font-data);
    color: var(--faint);
    font-size: var(--text-data);
  }
</style>
