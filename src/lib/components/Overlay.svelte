<script lang="ts">
  // @agent-context: the TRUST view (DESIGN.md §6.7). Owns the verdict-reading chain:
  // a Fraunces view title, the summary strip as four instrument readings (big tabular
  // counts + verdict-hue dot/edge) plus a mono coverage line, the search field and
  // verdict/type filter chips, and the agent-grouped verdict table (ArtifactRow). All
  // behavior is unchanged: the onMount scan, the scanStore bindings, the grouped/
  // filtered derivations, and every filter stay exactly as they were.
  import { onMount } from 'svelte';
  import { scanStore, type VerdictFilter, type TypeFilter } from '$lib/stores/scan.svelte';
  import ArtifactRow from './ArtifactRow.svelte';

  const s = scanStore;

  onMount(() => {
    if (!s.scannedOnce && !s.loading) s.scan();
  });

  // Verdict filter chips carry their hue on the dot + text only, never as a fill
  // (§6.4). Hues map to the verdict tokens: red, amber (yellow key), green, neutral.
  const verdictChips: { id: VerdictFilter; label: string; color: string }[] = [
    { id: 'all', label: 'All', color: 'var(--muted)' },
    { id: 'red', label: 'Red', color: 'var(--red)' },
    { id: 'yellow', label: 'Warn', color: 'var(--amber)' },
    { id: 'green', label: 'Clean', color: 'var(--green)' },
    { id: 'not-scanned', label: 'Unscanned', color: 'var(--neutral)' },
  ];

  const typeChips: { id: TypeFilter; label: string }[] = [
    { id: 'all', label: 'All types' },
    { id: 'skill', label: 'Skills' },
    { id: 'command', label: 'Commands' },
    { id: 'hook', label: 'Hooks' },
    { id: 'rule', label: 'Rules' },
    { id: 'config', label: 'Config' },
  ];

  const counts = $derived(s.report?.counts);

  // The four summary readings, one per verdict bucket, big count from the real report.
  const readings = $derived(
    counts
      ? [
          { label: 'Red', n: counts.red, hue: 'var(--red)' },
          { label: 'Warn', n: counts.yellow, hue: 'var(--amber)' },
          { label: 'Clean', n: counts.green, hue: 'var(--green)' },
          { label: 'Unscanned', n: counts.notScanned, hue: 'var(--neutral)' },
        ]
      : [],
  );
</script>

<div class="app field-ruling">
  <header class="topbar">
    <div class="brand">
      <h1 class="title">Trust</h1>
      <span class="tag">Static security scan of your installed skills, hooks, and rules.</span>
    </div>
    <div class="actions">
      {#if s.report}
        <span class="ruleset tnum" title="Detector ruleset version">ruleset v{s.report.detectorVersion}</span>
      {/if}
      <button class="btn btn-primary" onclick={() => s.scan()} disabled={s.loading} aria-busy={s.loading}>
        {s.loading ? 'Scanning' : 'Rescan'}
      </button>
    </div>
  </header>

  {#if counts}
    <section class="summary">
      <div class="readings">
        {#each readings as r (r.label)}
          <div class="reading" style="--hue:{r.hue}">
            <span class="edge" aria-hidden="true"></span>
            <div class="reading-body">
              <span class="n tnum">{r.n}</span>
              <span class="l"><span class="dot" aria-hidden="true"></span>{r.label}</span>
            </div>
          </div>
        {/each}
      </div>
      <div class="coverage tnum">
        {s.report?.artifactsScanned} artifacts · {s.report?.agentsScanned} agents
        {#if s.report?.artifactsSkipped}· {s.report.artifactsSkipped} skipped{/if}
        {#if s.report?.artifactsErrored}· {s.report.artifactsErrored} errored{/if}
      </div>
    </section>
  {/if}

  <section class="controls">
    <input
      class="field"
      type="text"
      placeholder="Search name, description, agent, path"
      bind:value={s.query} />
    <div class="chips">
      {#each verdictChips as c (c.id)}
        <button
          class="chip"
          class:chip--selected={s.verdictFilter === c.id}
          style="--c:{c.color}"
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
          onclick={() => (s.typeFilter = c.id)}>{c.label}</button>
      {/each}
    </div>
  </section>

  <section class="list">
    {#if s.error}
      <div class="state error">Scan failed: {s.error}</div>
    {:else if s.loading && !s.scannedOnce}
      <div class="state">Scanning your agents.</div>
    {:else if s.grouped.length === 0}
      <div class="state">
        {s.scannedOnce
          ? 'No artifacts match the current filters.'
          : 'No skills scanned yet. Run a scan to populate the index.'}
      </div>
    {:else}
      {#each s.grouped as group (group.agentId)}
        <div class="agent">
          <div class="agent-head rule">
            <span class="agent-dot" data-agent={group.agentId}></span>
            <span class="agent-name">{group.agentName}</span>
            <span class="agent-count tnum">{group.items.length}</span>
          </div>
          <div class="agent-rows">
            {#each group.items as a (a.id)}
              <ArtifactRow artifact={a} />
            {/each}
          </div>
        </div>
      {/each}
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
  .ruleset {
    font-family: var(--font-data);
    color: var(--faint);
    font-size: var(--text-micro);
    white-space: nowrap;
  }

  /* ── §5.6 summary as instrument readings ─────────────────────────────────── */
  .summary {
    display: flex;
    align-items: center;
    gap: var(--space-wide);
    padding: var(--space-tight) 0 var(--space-base);
    flex-wrap: wrap;
  }
  .readings {
    display: flex;
    gap: var(--space-wide);
    flex-wrap: wrap;
  }
  /* Each reading: a 2px verdict-hue edge-rule + a big Fraunces count + a labeled dot.
     No filled card, no colored background (§5.3 / §8). */
  .reading {
    display: flex;
    align-items: stretch;
    gap: var(--space-snug);
  }
  .reading .edge {
    width: 2px;
    flex: none;
    background: var(--hue);
    border-radius: var(--r-1);
  }
  .reading-body {
    display: flex;
    flex-direction: column;
    gap: var(--space-hair);
  }
  /* The big numeric reading is the §5.6 serif exception: Fraunces, optical sizing,
     low WONK, tabular figures still on so the digits line up. */
  .reading .n {
    font-family: var(--font-display);
    font-optical-sizing: auto;
    font-variation-settings: 'opsz' 96, 'SOFT' 8, 'WONK' 0;
    font-weight: 540;
    font-size: var(--text-display);
    line-height: var(--lh-display);
    color: var(--ink);
  }
  .reading .l {
    display: inline-flex;
    align-items: center;
    gap: var(--space-tight);
    font-family: var(--font-ui);
    font-size: var(--text-label);
    letter-spacing: 0.02em;
    color: var(--muted);
  }
  .reading .dot {
    width: 8px;
    height: 8px;
    flex: none;
    border-radius: 50%;
    background: var(--hue);
  }
  /* §5.6 coverage line: mono, tabular, faint. Counts come from the real report. */
  .coverage {
    align-self: center;
    margin-left: auto;
    font-family: var(--font-data);
    color: var(--faint);
    font-size: var(--text-data);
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
  /* Verdict chip dot carries the hue; the chip fill stays paper (§6.4). The chip
     text takes the hue only while selected, never the background. */
  .chip-dot {
    width: 6px;
    height: 6px;
    flex: none;
    border-radius: 50%;
    background: var(--c, var(--muted));
  }
  .chip.chip--selected .chip-dot {
    background: var(--c, var(--accent));
  }
  .chip.chip--selected {
    color: var(--c, var(--ink));
  }

  /* ── list ────────────────────────────────────────────────────────────────── */
  .list {
    display: flex;
    flex-direction: column;
    gap: var(--space-section);
    padding-bottom: var(--space-section);
  }
  .state {
    font-family: var(--font-ui);
    color: var(--muted);
    text-align: center;
    padding: var(--space-bay) var(--space-roomy);
  }
  .state.error {
    color: var(--red);
  }
  .agent {
    width: 100%;
  }
  /* Each agent's rows flow into as many ~22rem columns as the window allows. The
     groups themselves stack full-width, so nothing overlaps and a row expands in
     place inside its own grid cell. */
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
  /* §2 agent-identity dot: a small provenance marker, never a fill or text. */
  .agent-dot {
    width: 9px;
    height: 9px;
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
