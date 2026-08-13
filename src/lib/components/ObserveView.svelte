<script lang="ts">
  // @agent-context: OBSERVE is a coverage report, not a usage verdict. It renders only
  // aggregate metadata returned by the local reader, distinguishes files from logical
  // sessions and child runs, and never labels an installed skill "dead weight" when
  // source coverage or explicit-signal coverage is incomplete.
  import { observeStore, loadObserve } from '$lib/stores/observe.svelte';
  import type { ObserveSourceCoverage } from '$lib/stores/observe.svelte';
  import Icon from './Icon.svelte';

  const o = observeStore;

  const ranked = $derived.by(() => {
    const fired = o.result?.fired ?? [];
    const max = fired.length ? Math.max(...fired.map((skill) => skill.count)) : 0;
    return fired.map((skill) => ({
      ...skill,
      pct: max > 0 ? Math.max(4, Math.round((skill.count / max) * 100)) : 0,
    }));
  });

  const detectedSources = $derived((o.result?.sources ?? []).filter((source) => source.detected));

  interface KnownRunTotal {
    known: number | null;
    unknownProviders: number;
  }

  function sumKnownRuns(
    sources: ObserveSourceCoverage[],
    select: (source: NonNullable<ObserveSourceCoverage['logicalRuns']>) => number,
  ): KnownRunTotal {
    let known = 0;
    let knownProviders = 0;
    let unknownProviders = 0;
    for (const source of sources) {
      if (source.logicalRuns === null) {
        unknownProviders += 1;
      } else {
        known += select(source.logicalRuns);
        knownProviders += 1;
      }
    }
    return {
      known: knownProviders > 0 ? known : null,
      unknownProviders,
    };
  }

  function sumComplete(
    sources: ObserveSourceCoverage[],
    select: (source: ObserveSourceCoverage) => number | null,
  ): number | null {
    if (sources.length === 0) return null;
    let total = 0;
    for (const source of sources) {
      const value = select(source);
      if (value === null) return null;
      total += value;
    }
    return total;
  }

  const totals = $derived.by(() => {
    const sources = detectedSources;
    return {
      providers:
        new Set(sources.map((source) => source.providerId ?? source.provider)).size || null,
      parentSessions: sumKnownRuns(sources, (runs) => runs.parentSessions),
      subagentRuns: sumKnownRuns(sources, (runs) => runs.childRuns),
      workflowRuns: sumKnownRuns(sources, (runs) => runs.workflowRuns),
      orphanRuns: sumKnownRuns(sources, (runs) => runs.orphanRuns),
      unknownRunProviders: sources.filter((source) => source.logicalRuns === null).length,
      discovered: sumComplete(sources, (source) => source.filesDiscovered),
      scanned: o.result?.filesScanned ?? sumComplete(sources, (source) => source.filesScanned),
      unreadable:
        o.result?.filesUnreadable ?? sumComplete(sources, (source) => source.filesUnreadable),
      changed: o.result?.filesChanged ?? sumComplete(sources, (source) => source.filesChanged),
      unsupported:
        o.result?.filesUnsupported ?? sumComplete(sources, (source) => source.filesUnsupported),
      recordsParsed:
        o.result?.recordsParsed ?? sumComplete(sources, (source) => source.recordsParsed),
    };
  });

  function count(value: number | null): string {
    return value === null ? '—' : value.toLocaleString();
  }

  function runCount(total: KnownRunTotal): string {
    if (total.known === null) return 'Unknown';
    const subtotal = total.known.toLocaleString();
    return total.unknownProviders > 0 ? `${subtotal} + unknown` : subtotal;
  }

  function sourceStatus(source: ObserveSourceCoverage): string {
    if (source.support === 'detectedUnsupported') return 'Unsupported · no parser';
    if (source.support === 'legacy') return 'Compatibility reader';
    if (source.manifestComplete === false) return 'Partial manifest';
    if ((source.filesUnsupported ?? 0) > 0) return 'Parser gaps';
    if (source.support === 'implemented') return 'Parser available';
    return 'Support unknown';
  }

  function capabilitySummary(source: ObserveSourceCoverage): string {
    if (source.support === 'detectedUnsupported') {
      return 'File discovery only; message evidence was not parsed';
    }
    const capabilities = source.evidenceCapabilities;
    if (!capabilities) return 'Evidence capabilities not reported';
    const available = [
      capabilities.confirmedSkillEvents ? 'explicit skill events' : null,
      capabilities.correlatedPaths ? 'path correlation' : null,
      capabilities.workingDirectories ? 'working directories' : null,
    ].filter((value): value is string => value !== null);
    return available.length > 0 ? available.join(' · ') : 'No explicit evidence capability';
  }

  function time(value: string | number | null): string {
    if (value === null) return 'Unknown';
    const date =
      typeof value === 'number'
        ? new Date(value < 10_000_000_000 ? value * 1000 : value)
        : new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return new Intl.DateTimeFormat(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    }).format(date);
  }

  const timeRange = $derived(
    o.result
      ? o.result.rangeStart === null && o.result.rangeEnd === null
        ? 'Unknown'
        : `${time(o.result.rangeStart)} → ${time(o.result.rangeEnd)}`
      : 'Unknown',
  );
</script>

  <div class="observe">
    <header class="head">
      <div class="title">
        <span class="kicker">Observe</span>
        <h2>Local history coverage</h2>
        <p class="sub">
          Inspect aggregate evidence from coding-agent histories without displaying transcript
          content. Counts stay separated by provider, file, logical session, and child run.
        </p>
      </div>
      <button
        class="btn btn-primary scan-btn"
        onclick={() => loadObserve()}
        disabled={o.loading}
        aria-busy={o.loading}>
        {#if o.loading}
          <span class="tick" aria-hidden="true"><Icon name="tick-bracket" size={12} /></span>
          <span>Indexing locally</span>
        {:else}
          <span>Scan local history</span>
        {/if}
      </button>
    </header>

    <div class="posture rule" aria-label="History scan posture">
      <span class="posture-item"><span class="posture-dot"></span>Local only</span>
      <span class="posture-item"><span class="posture-dot"></span>Read only</span>
      {#if o.result?.isolationActive}
        <span class="posture-item proof">
          <span class="posture-dot"></span>Hermetic proof active
        </span>
      {/if}
      <span class="posture-copy">No transcript text is shown or uploaded.</span>
    </div>

    {#if o.error}
        <div class="banner banner-red" role="alert">
          <div class="banner-body">
            <p class="banner-msg">{o.error}</p>
          </div>
          <button class="btn btn-ghost retry" type="button" onclick={() => loadObserve()} disabled={o.loading}>Retry</button>
          <button
            class="banner-x"
            type="button"
            aria-label="Dismiss error"
            onclick={() => (o.error = null)}>
            <Icon name="close" size={12} />
          </button>
        </div>
      {/if}

      {#if o.loading && !o.result}
        <div class="skeletons" aria-hidden="true">
          {#each Array.from({ length: 6 }) as _, i (i)}
            <div class="skel-row"><span class="skel-bar"></span><span class="skel-bar"></span></div>
          {/each}
        </div>
      {:else if o.result && !o.result.sourceDetected}
        <p class="state rule">
          No supported local history source was found. Nothing was classified as unused.
        </p>
      {:else if !o.result}
        {#if !o.error}
          <p class="state rule">
            No history index yet. Start a local scan to measure the available coverage.
          </p>
        {/if}
      {:else}
        <section class="coverage-summary" aria-labelledby="coverage-heading">
          <div class="coverage-heading">
            <div>
              <span class="section-label" id="coverage-heading">Coverage statement</span>
              <p>{o.result.countSemantics}</p>
            </div>
            <div class="badges">
              <span class:complete={o.result.coverageComplete} class="coverage-badge">
                {o.result.coverageComplete ? 'Complete coverage' : 'Partial coverage'}
              </span>
              <span class="confidence-badge">Confidence · {o.result.confidence}</span>
            </div>
          </div>
          {#if o.result.mode === 'legacy'}
            <p class="compat-note">
              Compatibility reader active. Unknown values remain blank instead of being reported as
              zero.
            </p>
          {/if}
        </section>

        <div class="kpis">
          <div class="card kpi settle" style="--stagger-i:0">
            <span class="kpi-val tnum">{count(totals.providers)}</span>
            <span class="kpi-label">Providers</span>
          </div>
          <div class="card kpi settle" style="--stagger-i:1">
            <span class:partial-total={totals.parentSessions.unknownProviders > 0} class="kpi-val tnum"
              >{runCount(totals.parentSessions)}</span>
            <span class="kpi-label">Classified parent sessions</span>
          </div>
          <div class="card kpi settle" style="--stagger-i:2">
            <span class:partial-total={totals.subagentRuns.unknownProviders > 0} class="kpi-val tnum"
              >{runCount(totals.subagentRuns)}</span>
            <span class="kpi-label">Classified child / subagent runs</span>
          </div>
          <div class="card kpi settle" style="--stagger-i:3">
            <span class="kpi-val tnum">{count(totals.recordsParsed)}</span>
            <span class="kpi-label">Records parsed</span>
          </div>
        </div>

        <section class="panel block source-panel">
          <div class="panel-head rule-strong">
            <span>Source coverage</span>
            <span class="count tnum">{detectedSources.length.toLocaleString()} detected</span>
          </div>
          <div class="file-ledger" role="table" aria-label="History file coverage">
            <div class="ledger-row ledger-head" role="row">
              <span role="columnheader">Provider</span>
              <span role="columnheader">Discovered</span>
              <span role="columnheader">Readable</span>
              <span role="columnheader">Scanned</span>
              <span role="columnheader">Unreadable</span>
              <span role="columnheader">Changed</span>
              <span role="columnheader">Unsupported</span>
            </div>
            {#each detectedSources as source, sourceIndex (`${source.provider}-${sourceIndex}`)}
              <div class="ledger-row" role="row">
                <span class="provider" role="cell">
                  <span class="provider-line">
                    <span class="provider-name">{source.provider}</span>
                    <span
                      class:unsupported={source.support === 'detectedUnsupported'}
                      class="source-status">{sourceStatus(source)}</span>
                  </span>
                  <span class="provider-meta">
                    {source.roots === null
                      ? 'roots unknown'
                      : `${source.roots.toLocaleString()} ${source.roots === 1 ? 'root' : 'roots'}`}
                  </span>
                  <span class="provider-capability">{capabilitySummary(source)}</span>
                </span>
                <span class="tnum" role="cell">{count(source.filesDiscovered)}</span>
                <span class="tnum" role="cell">{count(source.filesReadable)}</span>
                <span class="tnum" role="cell">{count(source.filesScanned)}</span>
                <span class="tnum" role="cell">{count(source.filesUnreadable)}</span>
                <span class="tnum" role="cell">{count(source.filesChanged)}</span>
                <span
                  class:unsupported-reading={(source.filesUnsupported ?? 0) > 0}
                  class="tnum"
                  role="cell">{count(source.filesUnsupported)}</span>
              </div>
            {/each}
          </div>
          <div class="source-foot rule">
            <span>Files · {count(totals.scanned)} scanned / {count(totals.discovered)} discovered</span>
            <span>{count(totals.unreadable)} unreadable</span>
            <span>{count(totals.changed)} changed</span>
            <span>{count(totals.unsupported)} unsupported / no parser</span>
          </div>
        </section>

        <section class="panel block run-panel">
          <div class="panel-head rule-strong">Run classification</div>
          <p class="classification-note">
            {#if totals.unknownRunProviders > 0}
              Known subtotals from implemented parsers are shown alongside an unknown remainder for
              {totals.unknownRunProviders.toLocaleString()}
              {totals.unknownRunProviders === 1 ? 'detected provider' : 'detected providers'}.
            {:else}
              Every detected provider shown here has an implemented logical-run classifier.
            {/if}
            The unclassified value counts files, not runs.
          </p>
          <dl class="run-grid">
            <div>
              <dt>Classified parent sessions</dt>
              <dd class:partial-total={totals.parentSessions.unknownProviders > 0} class="tnum">
                {runCount(totals.parentSessions)}
              </dd>
            </div>
            <div>
              <dt>Classified child / subagent runs</dt>
              <dd class:partial-total={totals.subagentRuns.unknownProviders > 0} class="tnum">
                {runCount(totals.subagentRuns)}
              </dd>
            </div>
            <div>
              <dt>Classified workflow runs</dt>
              <dd class:partial-total={totals.workflowRuns.unknownProviders > 0} class="tnum">
                {runCount(totals.workflowRuns)}
              </dd>
            </div>
            <div>
              <dt>Classified orphan runs</dt>
              <dd class:partial-total={totals.orphanRuns.unknownProviders > 0} class="tnum">
                {runCount(totals.orphanRuns)}
              </dd>
            </div>
            <div>
              <dt>Unclassified files</dt>
              <dd class="tnum">{count(totals.unsupported)}</dd>
            </div>
          </dl>
          <div class="evidence-window rule">
            <span>Evidence window</span>
            <strong>{timeRange}</strong>
          </div>
        </section>

        <section class="panel block signal-panel">
          <div class="panel-head rule-strong">
            <span>Explicit skill signals</span>
            <span class="count tnum">{o.result.totalFires.toLocaleString()} events</span>
          </div>
          <p class="signal-note">
            Parser-recognized skill events only. Automatic instruction loading and providers without
            an explicit skill signal are not inferred.
          </p>
          {#if ranked.length === 0}
            <p class="empty">No explicit skill signals were found in the readable records.</p>
          {:else}
            <ul class="bars" aria-label="Explicit skill signals by count">
              {#each ranked as skill, i (skill.name)}
                <li
                  class="bar-row settle"
                  style="--stagger-i:{Math.min(i, 10)}"
                  aria-label="{skill.name}: {skill.count.toLocaleString()} explicit signals">
                  <span class="bar-name" title={skill.name}>{skill.name}</span>
                  <span class="track" aria-hidden="true">
                    <span class="fill" style="--pct:{skill.pct / 100}"></span>
                  </span>
                  <span class="bar-count tnum">{skill.count.toLocaleString()}</span>
                </li>
              {/each}
            </ul>
          {/if}
          {#if !o.result.coverageComplete || !o.result.explicitSignalCoverage}
            <p class="no-verdict rule">
              No unused-skill verdict is produced: complete history and explicit-signal coverage have
              not both been established.
            </p>
          {/if}
        </section>
      {/if}
  </div>

<style>
  .observe {
    display: grid;
    grid-template-columns: minmax(0, 1.35fr) minmax(18rem, 0.65fr);
    align-items: start;
    gap: var(--space-base) var(--space-wide);
    padding: var(--space-roomy) 0 var(--space-section);
  }
  .head,
  .posture,
  .state,
  .banner,
  .skeletons,
  .coverage-summary,
  .kpis,
  .signal-panel {
    grid-column: 1 / -1;
  }
  .head {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--space-base);
  }
  .title {
    display: flex;
    flex-direction: column;
    gap: var(--space-tight);
  }
  .title h2 {
    margin: 0;
    max-width: 22ch;
    font-family: var(--font-display);
    font-optical-sizing: auto;
    font-variation-settings: 'opsz' 36, 'SOFT' 8, 'WONK' 0;
    font-weight: 540;
    font-size: var(--text-title);
    line-height: var(--lh-title);
    color: var(--ink);
    text-wrap: balance;
  }
  .sub {
    margin: 0;
    max-width: var(--measure);
    font-family: var(--font-ui);
    font-size: var(--text-body);
    line-height: var(--lh-body);
    color: var(--muted);
    text-wrap: pretty;
  }
  .scan-btn {
    min-width: 11.5rem;
    min-height: 40px;
    justify-content: center;
    transition-property: color, background-color, border-color, transform;
  }
  .scan-btn:active:not(:disabled) {
    transform: scale(0.96);
  }
  .posture {
    display: flex;
    align-items: center;
    gap: var(--space-base);
    min-height: 40px;
    color: var(--faint);
    font-family: var(--font-data);
    font-size: var(--text-micro);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .posture-item {
    display: inline-flex;
    align-items: center;
    gap: var(--space-tight);
    color: var(--ink);
  }
  .posture-dot {
    width: 7px;
    height: 7px;
    border-radius: 50%;
    background: var(--green);
  }
  .posture-copy {
    margin-left: auto;
    text-align: right;
  }
  .banner-body {
    display: flex;
    min-width: 0;
    flex: 1;
    flex-direction: column;
    gap: var(--space-hair);
  }
  .banner-msg {
    margin: 0;
  }
  .banner-msg {
    font-family: var(--font-ui);
    font-size: var(--text-body);
    line-height: var(--lh-body);
    color: var(--ink);
  }
  .retry { flex: none; }
  .banner-x {
    display: inline-flex;
    width: 40px;
    height: 40px;
    flex: none;
    align-items: center;
    justify-content: center;
    padding: 0;
    border: 0;
    border-radius: var(--r-1);
    background: transparent;
    color: var(--faint);
    cursor: pointer;
    transition-property: color, transform;
    transition-duration: var(--dur-1);
    transition-timing-function: var(--ease-standard);
  }
  .banner-x:hover {
    color: var(--ink);
  }
  .banner-x:active {
    transform: scale(0.96);
  }
  .skeletons {
    display: flex;
    flex-direction: column;
  }
  .state {
    padding: var(--space-section) var(--space-base);
    color: var(--muted);
    font-family: var(--font-ui);
    font-size: var(--text-body);
    line-height: var(--lh-body);
    text-align: center;
  }
  .coverage-summary {
    padding: var(--space-base) var(--space-roomy);
    border-top: 1px solid var(--line-strong);
    border-bottom: 1px solid var(--line);
  }
  .coverage-heading {
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: var(--space-base);
  }
  .coverage-heading p,
  .compat-note {
    margin: var(--space-tight) 0 0;
    max-width: 68ch;
    color: var(--muted);
    font-family: var(--font-ui);
    font-size: var(--text-label);
    line-height: var(--lh-body);
    text-wrap: pretty;
  }
  .section-label {
    color: var(--faint);
    font-family: var(--font-ui);
    font-size: var(--text-label);
    line-height: var(--lh-label);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .badges {
    display: flex;
    flex: none;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: var(--space-tight);
  }
  .coverage-badge,
  .confidence-badge {
    padding: var(--space-tight) var(--space-snug);
    border: 1px solid var(--neutral-line);
    border-radius: var(--r-2);
    color: var(--muted);
    background: var(--paper-1);
    font-family: var(--font-data);
    font-size: var(--text-micro);
    line-height: var(--lh-label);
    white-space: nowrap;
  }
  .coverage-badge.complete {
    border-color: var(--green-line);
    color: var(--green);
  }
  .compat-note {
    color: var(--faint);
  }
  .kpis {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: var(--space-base);
  }
  .kpi {
    display: flex;
    min-height: 8rem;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    gap: var(--space-tight);
    padding: var(--space-base);
    text-align: center;
  }
  .kpi:hover {
    border-color: var(--line);
  }
  .kpi-val {
    color: var(--ink);
    font-family: var(--font-display);
    font-optical-sizing: auto;
    font-variation-settings: 'opsz' 72, 'SOFT' 8, 'WONK' 0;
    font-size: var(--text-display);
    font-weight: 540;
    line-height: var(--lh-display);
    font-variant-numeric: tabular-nums;
  }
  .kpi-val.partial-total {
    color: var(--amber);
    font-family: var(--font-data);
    font-size: clamp(var(--text-body), 2.2vw, var(--text-title));
    font-weight: 500;
  }
  .kpi-label {
    color: var(--faint);
    font-family: var(--font-ui);
    font-size: var(--text-label);
    line-height: var(--lh-label);
    text-transform: uppercase;
    letter-spacing: 0.025em;
    text-wrap: balance;
  }
  .block {
    padding: var(--space-base) var(--space-roomy) var(--space-roomy);
  }
  .panel-head {
    display: flex;
    align-items: baseline;
    gap: var(--space-snug);
    padding-bottom: var(--space-snug);
    margin-bottom: var(--space-base);
    color: var(--faint);
    font-family: var(--font-ui);
    font-size: var(--text-label);
    line-height: var(--lh-label);
    text-transform: uppercase;
    letter-spacing: 0.025em;
  }
  .panel-head .count {
    margin-left: auto;
    color: var(--muted);
    font-family: var(--font-data);
    font-size: var(--text-micro);
    letter-spacing: 0;
  }
  .file-ledger {
    min-width: 0;
    overflow-x: auto;
  }
  .ledger-row {
    display: grid;
    grid-template-columns: minmax(18rem, 1.35fr) repeat(6, minmax(5.5rem, 0.5fr));
    min-width: 58rem;
    align-items: center;
    gap: var(--space-base);
    min-height: 44px;
    border-bottom: 1px solid var(--line);
    color: var(--muted);
    font-family: var(--font-data);
    font-size: var(--text-data);
    font-variant-numeric: tabular-nums;
  }
  .ledger-row > span:not(:first-child) {
    text-align: right;
  }
  .ledger-head {
    min-height: 32px;
    color: var(--faint);
    font-family: var(--font-ui);
    font-size: var(--text-micro);
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }
  .provider {
    display: flex;
    min-width: 0;
    flex-direction: column;
    gap: 2px;
    text-align: left;
  }
  .provider-line {
    display: flex;
    min-width: 0;
    align-items: center;
    gap: var(--space-tight);
  }
  .provider-name {
    overflow: hidden;
    color: var(--ink);
    font-family: var(--font-ui);
    font-size: var(--text-body);
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .provider-meta {
    color: var(--faint);
    font-size: var(--text-micro);
  }
  .provider-capability {
    overflow: hidden;
    color: var(--faint);
    font-family: var(--font-ui);
    font-size: var(--text-micro);
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .source-status {
    flex: none;
    padding: 2px var(--space-tight);
    border: 1px solid var(--neutral-line);
    border-radius: var(--r-2);
    color: var(--neutral);
    background: var(--neutral-wash);
    font-family: var(--font-data);
    font-size: var(--text-micro);
    line-height: var(--lh-label);
    white-space: nowrap;
  }
  .source-status.unsupported {
    border-color: var(--amber-line);
    color: var(--amber);
    background: var(--amber-wash);
  }
  .unsupported-reading {
    color: var(--amber);
  }
  .source-foot {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-base);
    padding-top: var(--space-base);
    color: var(--faint);
    font-family: var(--font-data);
    font-size: var(--text-micro);
    font-variant-numeric: tabular-nums;
  }
  .run-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: var(--space-base);
    margin: 0;
  }
  .run-grid div {
    display: flex;
    min-width: 0;
    flex-direction: column;
    gap: var(--space-tight);
  }
  .run-grid dt {
    color: var(--faint);
    font-family: var(--font-ui);
    font-size: var(--text-micro);
    line-height: var(--lh-label);
    text-transform: uppercase;
    letter-spacing: 0.025em;
  }
  .run-grid dd {
    margin: 0;
    color: var(--ink);
    font-family: var(--font-data);
    font-size: var(--text-title);
    font-variant-numeric: tabular-nums;
  }
  .run-grid dd.partial-total {
    color: var(--amber);
    font-size: var(--text-body);
  }
  .classification-note {
    margin: 0 0 var(--space-base);
    color: var(--faint);
    font-family: var(--font-ui);
    font-size: var(--text-label);
    line-height: var(--lh-body);
    text-wrap: pretty;
  }
  .evidence-window {
    display: flex;
    flex-direction: column;
    gap: var(--space-tight);
    padding-top: var(--space-base);
    margin-top: var(--space-base);
    color: var(--faint);
    font-family: var(--font-ui);
    font-size: var(--text-micro);
    text-transform: uppercase;
    letter-spacing: 0.025em;
  }
  .evidence-window strong {
    color: var(--muted);
    font-family: var(--font-data);
    font-size: var(--text-data);
    font-weight: 450;
    text-transform: none;
    letter-spacing: 0;
  }
  .signal-note,
  .no-verdict,
  .empty {
    margin: 0;
    color: var(--faint);
    font-family: var(--font-ui);
    font-size: var(--text-label);
    line-height: var(--lh-body);
    text-wrap: pretty;
  }
  .bars {
    display: flex;
    flex-direction: column;
    gap: var(--space-snug);
    padding: 0;
    margin: var(--space-base) 0 0;
    list-style: none;
  }
  .bar-row {
    display: grid;
    grid-template-columns: minmax(8rem, 14rem) 1fr auto;
    align-items: center;
    gap: var(--space-base);
    border-radius: var(--r-1);
  }
  .bar-name {
    overflow: hidden;
    color: var(--ink);
    font-family: var(--font-ui);
    font-size: var(--text-body);
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .track {
    height: 4px;
    overflow: hidden;
    border-radius: var(--r-1);
    background: var(--line-strong);
  }
  .fill {
    display: block;
    width: 100%;
    height: 100%;
    border-radius: var(--r-1);
    background: var(--accent);
    transform: scaleX(var(--pct, 0));
    transform-origin: left center;
    animation: bar-grow var(--dur-3) var(--ease-standard) both;
    animation-delay: calc(var(--stagger-i, 0) * 28ms);
  }
  @keyframes bar-grow {
    from {
      transform: scaleX(0);
    }
    to {
      transform: scaleX(var(--pct, 0));
    }
  }
  .bar-count {
    min-width: 3ch;
    color: var(--muted);
    font-family: var(--font-data);
    font-size: var(--text-data);
    text-align: right;
    font-variant-numeric: tabular-nums;
  }
  .no-verdict {
    padding-top: var(--space-base);
    margin-top: var(--space-base);
  }
  @media (max-width: 900px) {
    .observe {
      grid-template-columns: 1fr;
    }
    .source-panel,
    .run-panel {
      grid-column: 1 / -1;
    }
  }
  @media (max-width: 680px) {
    .head,
    .coverage-heading {
      flex-direction: column;
    }
    .scan-btn {
      width: 100%;
    }
    .posture {
      align-items: flex-start;
      flex-wrap: wrap;
    }
    .posture-copy {
      width: 100%;
      margin-left: 0;
      text-align: left;
    }
    .badges {
      justify-content: flex-start;
    }
    .kpis {
      grid-template-columns: repeat(2, minmax(0, 1fr));
    }
    .bar-row {
      grid-template-columns: minmax(7rem, 10rem) 1fr auto;
      gap: var(--space-snug);
    }
  }
</style>
