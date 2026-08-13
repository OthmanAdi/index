<script lang="ts">
  // @agent-context: PRECISION view. Task -> minimal skill set (exact set-cover). Leads
  // visually with skills-reduced (primary metric); token count is secondary + labeled
  // (honesty). Invoke failures are surfaced through precisionStore.error.
  import Icon from '$lib/components/Icon.svelte';
  import { precisionStore, runPrecision } from '$lib/stores/precision.svelte';

  const p = precisionStore;

  const result = $derived(p.result);
  const canRun = $derived(p.task.trim().length > 0 && !p.loading);

  function submit() {
    if (canRun) runPrecision();
  }
</script>

  <div class="precision">
    <header class="head">
      <span class="kicker">Precision</span>
      <h2 class="view-title">Minimal skill set for a task</h2>
      <p class="lede">
        Describe what the agent needs to do. Precision returns the smallest set of skills
        that covers it, by exact set-cover.
      </p>
    </header>

    <section class="input">
      <label class="field-label" for="precision-task">Task specification</label>
      <textarea
        id="precision-task"
        class="field field--data task"
        rows="4"
        disabled={p.loading}
        aria-busy={p.loading}
        placeholder="e.g. refactor a Rust Tauri command and write tests for it"
        bind:value={p.task}></textarea>
      <div class="actions">
        <button
          class="btn btn-primary run"
          onclick={submit}
          disabled={!canRun}
          aria-busy={p.loading}>
          {#if p.loading}
            <span class="tick" aria-hidden="true"><Icon name="tick-bracket" size={12} /></span>
            <span>Solving</span>
          {:else}
            <span>Find minimal skill set</span>
          {/if}
        </button>
      </div>
    </section>

    <section class="output">
      {#if p.error}
        <!-- §14.1 errors are additive and never a verdict. The previous result stays below. -->
        <div class="banner banner-red" role="alert">
          <div class="banner-body">
            <p class="banner-msg">{p.error}</p>
          </div>
          <button class="btn btn-ghost retry" type="button" onclick={submit} disabled={!canRun}>Retry</button>
          <button
            class="banner-x"
            type="button"
            aria-label="Dismiss error"
            onclick={() => (p.error = null)}>
            <Icon name="close" size={12} />
          </button>
        </div>
      {/if}

      {#if p.loading && !result}
        <!-- §14.2 first-load skeletons: hairline rows at the --lh pitch, no shimmer. -->
        <div class="skeletons" aria-hidden="true">
          {#each Array.from({ length: 6 }) as _, i (i)}
            <div class="skel-row"><span class="skel-bar"></span><span class="skel-bar"></span></div>
          {/each}
        </div>
      {:else if result}
        {#if result.selected.length === 0}
        <!-- The real backend rule (precision.rs): INDEX pools every scanned Skill artifact
             whose verdict is not BLOCK. Govern vetting does not change this output, so the
             copy names the actual rule rather than promising a vetting fix that never lands. -->
          <p class="state">
            No skill covers any term in this task. INDEX pools every scanned skill that is
            not BLOCK.
          </p>
        {:else}
        <!-- The result echoes the task it answered (result carries task), so a result can
             never silently belong to text the user has already replaced. -->
          <p class="task-echo">task: {result.task}</p>
          <div class="headline settle" style="--stagger-i:0">
            <span class="reading-display tnum">
              <span class="count">{result.selected.length.toLocaleString()}</span><span class="of">
                of {result.totalSkills.toLocaleString()}</span>
            </span>
            <span class="headline-label">skills selected</span>
          </div>
          <p class="headline-note">
            Minimal set covers {result.coveredCount.toLocaleString()} of {result.taskTokenCount.toLocaleString()}
            required {result.taskTokenCount === 1 ? 'capability' : 'capabilities'}.
          </p>

          <ul class="skills">
            {#each result.selected as skill, si (skill.id)}
              <li class="card skill settle" style="--stagger-i:{Math.min(si + 1, 10)}">
                <div class="skill-top">
                  <span class="name">{skill.name}</span>
                  <span class="desc">{skill.description}</span>
                </div>
                {#if skill.coveredTokens.length > 0}
                  <div class="tokens">
                    {#each skill.coveredTokens as t, ti (ti)}
                      <!-- capability tokens are words (e.g. 'rust', 'tests'), not figures,
                           so no .tnum here; .token keeps the mono voice via var(--font-data). -->
                      <span class="token">{t}</span>
                    {/each}
                  </div>
                {/if}
              </li>
            {/each}
          </ul>

          <p class="secondary">
            <span class="metric"
              >est. <span class="num tnum">{result.estTokens.toLocaleString()}</span
              ><span class="unit"> tok</span></span>
            <span class="metric-label">({result.tokenLabel})</span>
            <span class="rule-dot" aria-hidden="true"></span>
            <span class="metric"
              ><span class="num tnum">{result.coveredCount.toLocaleString()}</span><span class="unit"
                >/</span><span class="num tnum">{result.taskTokenCount.toLocaleString()}</span
              ><span class="unit"> task terms matched</span></span>
          </p>
        {/if}
      {:else if !p.error}
        <p class="state">Enter a task and run Precision to see the minimal skill set.</p>
      {/if}
    </section>
  </div>

<style>
  /* The intro spans the top; the task input (left) and the result set (right) sit
     side by side so you can tweak the task and watch the skill set update. */
  .precision {
    display: grid;
    grid-template-columns: minmax(0, 24rem) minmax(0, 1fr);
    align-items: start;
    gap: var(--space-base) var(--space-wide);
    padding: var(--space-base) 0 var(--space-section);
  }
  @media (max-width: 820px) {
    .precision {
      grid-template-columns: 1fr;
    }
  }

  /* ── Intro: shared .kicker (§16.1), Fraunces title, Space Grotesk lede ──────── */
  .head {
    grid-column: 1 / -1;
  }
  .view-title {
    margin: var(--space-tight) 0 var(--space-snug);
    font-family: var(--font-display);
    font-optical-sizing: auto;
    font-variation-settings: 'opsz' 36, 'SOFT' 8, 'WONK' 0;
    font-weight: 540;
    font-size: var(--text-title);
    line-height: var(--lh-title);
    color: var(--ink);
  }
  .lede {
    margin: 0;
    font-family: var(--font-ui);
    font-size: var(--text-lede);
    line-height: var(--lh-lede);
    color: var(--muted);
    max-width: var(--measure);
  }

  /* ── Task input (left) ────────────────────────────────────────────────────── */
  .input {
    display: flex;
    flex-direction: column;
    gap: var(--space-snug);
  }
  .field-label {
    font-family: var(--font-ui);
    font-size: var(--text-label);
    line-height: var(--lh-label);
    letter-spacing: 0.02em;
    color: var(--muted);
  }
  .task {
    resize: vertical;
    min-height: 5rem;
    line-height: var(--lh-data);
  }
  .actions {
    display: flex;
    justify-content: flex-end;
  }
  /* Loading = the shared .tick bracket glyph (§13, keyframes in app.css). The button
     keeps its resting width across the swap so it never resizes mid-solve (§7.1). */
  .run {
    min-width: 12rem;
    justify-content: center;
  }

  /* ── Output (right) ───────────────────────────────────────────────────────── */
  .output {
    display: flex;
    flex-direction: column;
    gap: var(--space-base);
  }
  /* Plain empty-state line (no dashed box), matching TRUST and OBSERVE (§6.7). */
  .state {
    margin: 0;
    font-family: var(--font-ui);
    font-size: var(--text-body);
    line-height: var(--lh-body);
    color: var(--muted);
    padding: var(--space-section) var(--space-base);
    text-align: center;
  }

  /* ── §14.1 inline error banner (.banner + .banner-red from app.css) ─────────── */
  .banner-body {
    display: flex;
    flex-direction: column;
    gap: var(--space-hair);
    min-width: 0;
    flex: 1;
  }
  .banner-msg {
    margin: 0;
    font-family: var(--font-ui);
    font-size: var(--text-body);
    line-height: var(--lh-body);
    color: var(--ink);
  }
  .retry { flex: none; }
  .banner-x {
    flex: none;
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: 24px;                 /* §14.4 hit area >= 24px for the 12px glyph */
    height: 24px;
    padding: 0;
    border: none;
    background: transparent;
    color: var(--faint);
    cursor: pointer;
    border-radius: var(--r-1);
    transition: color var(--dur-1) var(--ease-standard);
  }
  .banner-x:hover {
    color: var(--ink);
  }

  /* ── §14.2 skeletons ──────────────────────────────────────────────────────── */
  .skeletons {
    display: flex;
    flex-direction: column;
  }

  /* ── Headline reading: the big numeric reading that earns Fraunces (§5.6) ────── */
  .task-echo {
    margin: 0;
    font-family: var(--font-data);
    font-size: var(--text-micro);
    line-height: var(--lh-micro);
    color: var(--faint);
    word-break: break-word;
  }
  .headline {
    display: flex;
    align-items: baseline;
    gap: var(--space-snug);
    padding-top: var(--space-snug);
  }
  /* Fraunces opsz ~96, low WONK, tabular figures on (§5.6). */
  .reading-display {
    font-family: var(--font-display);
    font-optical-sizing: auto;
    font-variation-settings: 'opsz' 96, 'SOFT' 8, 'WONK' 0;
    font-weight: 540;
    font-size: var(--text-display);
    line-height: var(--lh-display);
  }
  .reading-display .count {
    color: var(--accent);
  }
  .reading-display .of {
    color: var(--muted);
  }
  .headline-label {
    font-family: var(--font-ui);
    font-size: var(--text-label);
    line-height: var(--lh-label);
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--faint);
  }
  .headline-note {
    margin: 0;
    font-family: var(--font-ui);
    font-size: var(--text-body);
    line-height: var(--lh-body);
    color: var(--muted);
  }

  /* ── Selected skills: each a .card, revealed with the §12.4 settle stagger ──── */
  .skills {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--space-snug);
  }
  .skill {
    display: flex;
    flex-direction: column;
    gap: var(--space-snug);
  }
  /* Static result card: not interactive, so it must not inherit the clickable
     firm-border hover (findings app.css:230). */
  .skill:hover {
    border-color: var(--line);
  }
  .skill-top {
    display: flex;
    flex-direction: column;
    gap: var(--space-hair);
  }
  .skill .name {
    font-family: var(--font-ui);
    font-size: var(--text-body);
    font-weight: 600;
    color: var(--ink);
  }
  .skill .desc {
    font-family: var(--font-ui);
    font-size: var(--text-body);
    line-height: var(--lh-body);
    color: var(--muted);
  }
  /* Covered-token chips: --r-2 rect (never a capsule). §8 wash-contrast rule: --ink
     text carries the contrast on --accent-wash, with a 1px --accent token border. */
  .tokens {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-tight);
  }
  .token {
    font-family: var(--font-data);
    font-size: var(--text-micro);
    line-height: var(--lh-micro);
    color: var(--ink);
    border: 1px solid var(--accent);
    background: var(--accent-wash);
    border-radius: var(--r-2);
    padding: var(--space-hair) var(--space-snug);
    white-space: nowrap;
  }

  /* ── Secondary line: mono --faint, --text-micro unit suffixes, honest label ── */
  .secondary {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-snug);
    margin: 0;
    padding-top: var(--space-hair);
    font-family: var(--font-data);
    font-size: var(--text-data);
    line-height: var(--lh-data);
    color: var(--faint);
  }
  .secondary .num {
    color: var(--muted);
  }
  .secondary .unit {
    font-size: var(--text-micro);
    color: var(--faint);
  }
  .secondary .metric-label {
    color: var(--faint);
  }
  .rule-dot {
    width: 3px;
    height: 3px;
    border-radius: var(--r-1);
    background: var(--line-strong);
  }
</style>
