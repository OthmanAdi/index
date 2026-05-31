<script lang="ts">
  // @agent-context: a single ledger row in the TRUST verdict table (DESIGN.md §6.7).
  // Anatomy left to right: leading verdict edge-rule (§5.3) + registry call-number
  // (mono, §5.4) + name (Space Grotesk) + description (--muted, truncates) + agent
  // context, then the SecurityBadge reading on the trailing edge.
  // Expanded detail carries the file path (mono --faint, break-all) and the findings
  // list, each a severity reading + category + message + mono snippet. Rows never get
  // a colored background: the verdict lives in the leading edge-rule and the reading.
  import type { Artifact, Severity, ArtifactType, VerdictLevel } from '$lib/types';
  import SecurityBadge from './SecurityBadge.svelte';

  let { artifact }: { artifact: Artifact } = $props();

  let open = $state(false);

  const findings = $derived(artifact.security?.findings ?? []);
  const level = $derived(artifact.security?.level);
  // Leading edge-rule hue follows the verdict reading map (§5.3); not-scanned = neutral.
  const edgeHue = $derived(verdictHue(level));
  // Registry call-number (§5.4): a stable type segment + a deterministic short code
  // derived from the artifact id, mono + tabular, fixed width so columns align.
  const callNumber = $derived(callNumberFor(artifact.artifactType, artifact.id));

  function verdictHue(l: VerdictLevel | undefined): string {
    switch (l) {
      case 'red':
        return 'var(--red)';
      case 'yellow':
        return 'var(--amber)';
      case 'green':
        return 'var(--green)';
      default:
        return 'var(--neutral)';
    }
  }

  // §5.3 severity reading hue: critical/high read as BLOCK red, warn as REVIEW amber,
  // info as the neutral no-signal hue.
  function sevHue(s: Severity): string {
    switch (s) {
      case 'critical':
      case 'high':
        return 'var(--red)';
      case 'warn':
        return 'var(--amber)';
      default:
        return 'var(--neutral)';
    }
  }

  // §5.4 call-number: AGT-style segment per artifact type, then a 4-digit stable code
  // hashed from the id. Never localized, selectable, fixed width.
  const TYPE_SEG: Record<ArtifactType, string> = {
    skill: 'SKL',
    command: 'CMD',
    hook: 'HOOK',
    rule: 'RULE',
    mcp: 'MCP',
    config: 'CFG',
    other: 'ART',
  };
  function callNumberFor(type: ArtifactType, id: string): string {
    // FNV-1a over the id -> a stable 4-digit code; same id always yields the same number.
    let h = 0x811c9dc5;
    for (let i = 0; i < id.length; i++) {
      h ^= id.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    const code = (h >>> 0) % 10000;
    return `${TYPE_SEG[type] ?? 'ART'}-${String(code).padStart(4, '0')}`;
  }
</script>

<div class="row" class:open style="--edge:{edgeHue}">
  <button class="head" onclick={() => (open = !open)} aria-expanded={open}>
    <span class="edge" aria-hidden="true"></span>
    <span class="chev" class:open aria-hidden="true">&#9656;</span>
    <span class="call tnum">{callNumber}</span>
    <span class="name">{artifact.name}</span>
    <span class="desc">{artifact.description}</span>
    <span class="badges">
      <SecurityBadge {level} count={findings.length} />
    </span>
  </button>

  {#if open}
    <div class="detail">
      <div class="path">{artifact.filePath}</div>
      {#if findings.length === 0}
        <div class="clean">
          {level === 'not-scanned'
            ? 'Not scanned. No reading available for this artifact.'
            : 'No findings from the current detectors.'}
        </div>
      {:else}
        <ul class="findings">
          <!-- Key by index: a single artifact can carry two findings with the same id+span
               (e.g. a detector firing twice), and a duplicate key throws each_key_duplicate
               mid-render, which silently aborts the whole dropdown. The list is static per
               artifact, so the positional key is safe. -->
          {#each findings as f, i (i)}
            <li>
              <span class="sev" style="--s:{sevHue(f.severity)}">
                <span class="sev-dot" aria-hidden="true"></span>
                <span class="sev-word">{f.severity}</span>
              </span>
              <span class="cat">{f.category}</span>
              <span class="msg">{f.message}</span>
              {#if f.snippet}<code class="snip">{f.snippet}</code>{/if}
            </li>
          {/each}
        </ul>
      {/if}
    </div>
  {/if}
</div>

<style>
  /* §6.7 row: hairline structure, never a colored fill. The verdict lives in the 2px
     leading edge-rule and the trailing reading. Hover lifts to --paper-2 (background
     only); open/selected firms the border to --line-strong and adds the accent
     registration bracket on the leading corner (§5.5). */
  .row {
    position: relative;
    border: 1px solid var(--line);
    border-radius: var(--r-3);
    background: transparent;
    transition: border-color var(--dur-2) var(--ease-standard);
  }
  .row.open {
    border-color: var(--line-strong);
    /* When opened inside the multi-column grid, take the full width and drop the
       detail below cleanly, instead of stretching the whole grid row of neighbours. */
    grid-column: 1 / -1;
  }
  /* Accent registration bracket on the leading corner of the open row (§5.5):
     two 1px strokes meeting at a right angle, strokes only, never a fill. */
  .row.open::before {
    content: '';
    position: absolute;
    top: 5px;
    left: 5px;
    width: 8px;
    height: 8px;
    border-top: 1px solid var(--accent);
    border-left: 1px solid var(--accent);
    pointer-events: none;
  }

  .head {
    display: flex;
    align-items: center;
    gap: var(--space-base);
    width: 100%;
    background: none;
    border: none;
    color: var(--ink);
    text-align: left;
    padding: var(--space-snug) var(--space-base);
    cursor: pointer;
    font-family: var(--font-ui);
    border-radius: var(--r-3);
    transition: background-color var(--dur-1) var(--ease-standard);
  }
  .head:hover {
    background: var(--paper-2); /* lift is background only, never a colored fill */
  }
  .head:focus-visible {
    outline: 2px solid var(--ring);
    outline-offset: 2px;                 /* match the global +2px outset (app.css §6) for coherence */
  }

  /* §5.3 leading verdict edge-rule (the needle gutter). */
  .edge {
    width: 2px;
    align-self: stretch;
    flex: none;
    background: var(--edge);
    border-radius: var(--r-1);
  }
  .chev {
    color: var(--faint);
    transition: transform var(--dur-2) var(--ease-standard);
    font-size: var(--text-micro);
    flex: none;
  }
  .chev.open {
    transform: rotate(90deg);
  }
  /* §5.4 registry call-number: mono, tabular, fixed width so columns align. */
  .call {
    font-family: var(--font-data);
    font-size: var(--text-micro);
    color: var(--faint);
    flex: none;
    min-width: 7ch;
    letter-spacing: 0;
  }
  .name {
    font-family: var(--font-ui);
    font-weight: 600;
    font-size: var(--text-body);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    min-width: 0;
    max-width: 18ch;
    flex: 0 1 auto;
  }
  .desc {
    font-family: var(--font-ui);
    color: var(--muted);
    font-size: var(--text-body);
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    min-width: 0;
    flex: 1 1 auto;
  }
  .badges {
    display: flex;
    align-items: center;
    gap: var(--space-base);
    flex: none;
    margin-left: auto;
    padding-left: var(--space-snug);
  }

  .detail {
    padding: var(--space-tight) var(--space-base) var(--space-base) var(--space-section);
    border-top: 1px solid var(--line);
  }
  /* §5.4 path: mono, faintest ink, break-all (a path is data, not prose). */
  .path {
    font-family: var(--font-data);
    font-size: var(--text-data);
    color: var(--faint);
    margin: var(--space-snug) 0 var(--space-snug);
    word-break: break-all;
  }
  .clean {
    font-family: var(--font-ui);
    color: var(--muted);
    font-size: var(--text-body);
  }
  .findings {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--space-snug);
  }
  .findings li {
    display: grid;
    grid-template-columns: auto auto 1fr;
    gap: var(--space-snug);
    align-items: baseline;
    font-size: var(--text-body);
  }
  /* §5.3 severity reading: dot + UPPERCASE word in the severity hue, no pill. */
  .sev {
    display: inline-flex;
    align-items: center;
    gap: var(--space-tight);
    align-self: center;
  }
  .sev-dot {
    width: 6px;
    height: 6px;
    flex: none;
    border-radius: 50%;
    background: var(--s);
  }
  .sev-word {
    font-family: var(--font-ui);
    font-size: var(--text-micro);
    font-weight: 600;
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--s);
  }
  .cat {
    font-family: var(--font-ui);
    color: var(--faint);
    font-size: var(--text-label);
  }
  .msg {
    font-family: var(--font-ui);
    color: var(--ink);
  }
  /* §5.6 snippet: mono code, recessed paper, break-all. */
  .snip {
    grid-column: 3;
    display: block;
    margin-top: var(--space-tight);
    background: var(--paper-1);
    border: 1px solid var(--line);
    border-radius: var(--r-2);
    padding: var(--space-snug) var(--space-base);
    font-family: var(--font-data);
    font-size: var(--text-code);
    line-height: var(--lh-code);
    color: var(--muted);
    word-break: break-all;
  }
</style>
