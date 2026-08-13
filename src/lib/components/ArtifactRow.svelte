<script module lang="ts">
  // Per-instance unique id source for the disclosure's aria-controls target (a11y): a
  // module counter guarantees a collision-free id even when two artifact ids collide
  // after sanitizing, and it is assigned once per instance so it is stable across renders.
  let uid = 0;
</script>

<script lang="ts">
  // @agent-context: a single ledger row in the TRUST verdict table (DESIGN.md §6.7).
  // Anatomy left to right: leading verdict edge-rule (§5.3) + registry call-number
  // (mono, §5.4 v2: AGT-nnn · SKL-nnnn) + name (Space Grotesk) + description (--muted,
  // truncates) + the trailing verdict stack (the VerdictReading + evasion tags stacked
  // below the verdict word, §9) and the PolicyBadge. The expanded detail carries the file
  // path, the full copyable artifact.id (§5.4), the findings list, and the Vet / Deny
  // governance actions (§14.4). Rows never get a colored background: the
  // verdict lives in the leading edge-rule and the reading.
  import { onDestroy } from 'svelte';
  import { cubicIn, cubicOut } from 'svelte/easing';
  import { prefersReducedMotion } from 'svelte/motion';
  import type { Artifact, Severity, ArtifactType, VerdictLevel, FindingCategory } from '$lib/types';
  import { isEngineered, AGENT_COLORS } from '$lib/types';
  import VerdictReading from './VerdictReading.svelte';
  import PolicyBadge from './PolicyBadge.svelte';
  import Icon from './Icon.svelte';
  import { governStore, loadGovern, vet, deny } from '$lib/stores/govern.svelte';

  let {
    artifact,
    staggerIndex,
    expanded = false,
    onExpandedChange = () => {},
  }: {
    artifact: Artifact;
    staggerIndex?: number;
    expanded?: boolean;
    onExpandedChange?: (expanded: boolean) => void;
  } = $props();

  // Stable, unique per instance so aria-controls points at exactly this row's detail.
  const detailId = `artifact-detail-${uid++}`;

  const findings = $derived(artifact.security?.findings ?? []);
  const level = $derived(artifact.security?.level);
  // Leading edge-rule hue follows the verdict reading map (§5.3); not-scanned = neutral.
  const edgeHue = $derived(verdictHue(level));
  // §5.4 v2 call-number: agent segment then artifact segment, dot-separated, fixed width.
  const callNumber = $derived(
    `${agentSegment(artifact.agentId)} · ${artifactSegment(artifact.artifactType, artifact.id)}`,
  );
  // DESIGN §5.8 evasion-aware verdict: the technique tags the backend derived from the
  // findings, plus the "engineered" meta-mark when two or more techniques co-occur.
  const evasionTags = $derived(artifact.security?.evasionTags ?? []);
  // ENGINEERED requires two or more NON-advisory techniques (DESIGN §5.8): two advisory
  // signals (a superlative + a keyword line) on a benign skill must never earn the mark.
  const engineered = $derived(isEngineered(evasionTags));
  // The compact ledger row truncates visually, never semantically. The disclosure has the
  // complete identity in its accessible name and native title, then exposes the path on open.
  const artifactIdentity = $derived(
    `${artifact.name}. ${artifact.description}. ${artifact.agentName}. ${artifact.filePath}`,
  );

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

  // Human label for a finding category (the data-model kebab string). Advisory
  // categories carry an "(advisory)" suffix so the muted, non-condemning reading is clear.
  const CATEGORY_LABEL: Record<FindingCategory, string> = {
    'hidden-unicode': 'hidden unicode',
    secret: 'secret',
    'dangerous-shell': 'dangerous shell',
    'broad-tool-grant': 'broad tool grant',
    'pre-trust-rce': 'pre-trust RCE',
    'known-malicious': 'known malicious',
    'invalid-utf8': 'invalid UTF-8',
    'data-exfiltration': 'data exfiltration',
    'prompt-injection': 'prompt injection',
    'policy-evasion': 'policy evasion',
    'selection-framing': 'selection framing (advisory)',
    'discovery-trigger': 'discovery trigger (advisory)',
  };
  function catLabel(c: FindingCategory): string {
    return CATEGORY_LABEL[c] ?? c;
  }

  // §5.4 v2 agent segment: AGT- + the 1-based position of the artifact's agent id in the
  // frontend's stable AGENT_COLORS key order (mirrors registry order), zero-padded to 3.
  // An id not in the list renders AGT-000 (the address stays complete, agent unknown).
  const AGENT_KEYS = Object.keys(AGENT_COLORS);
  function agentSegment(agentId: string): string {
    const i = AGENT_KEYS.indexOf(agentId);
    return i === -1 ? 'AGT-000' : `AGT-${String(i + 1).padStart(3, '0')}`;
  }

  // §5.4 artifact segment: a type prefix + a 4-digit stable code hashed from the id.
  const TYPE_SEG: Record<ArtifactType, string> = {
    skill: 'SKL',
    command: 'CMD',
    hook: 'HOOK',
    rule: 'RULE',
    mcp: 'MCP',
    config: 'CFG',
    other: 'ART',
  };
  function artifactSegment(type: ArtifactType, id: string): string {
    // FNV-1a over the id -> a stable 4-digit code; same id always yields the same number.
    let h = 0x811c9dc5;
    for (let i = 0; i < id.length; i++) {
      h ^= id.charCodeAt(i);
      h = Math.imul(h, 0x01000193);
    }
    const code = (h >>> 0) % 10000;
    return `${TYPE_SEG[type] ?? 'ART'}-${String(code).padStart(4, '0')}`;
  }

  // §5.4: the full untruncated artifact.id copied to the clipboard, because an address you
  // cannot copy cannot be governed. Brief 'Copied' confirmation, then it reverts.
  let copied = $state(false);
  let copyTimer: ReturnType<typeof setTimeout> | undefined;
  async function copyId() {
    try {
      await navigator.clipboard.writeText(artifact.id);
      copied = true;
      clearTimeout(copyTimer);
      copyTimer = setTimeout(() => (copied = false), 1500);
    } catch {
      // clipboard unavailable: the value stays selectable for a manual copy
    }
  }

  // §14.4 governance actions, wired to the govern store's vet()/deny() (they
  // were exported but uncalled). Deny is a two-step inline confirm with the danger button;
  // a brief logbook confirmation reads out after each, then clears.
  let denyArmed = $state(false);
  let vetArmed = $state(false);
  let vetConfirmed = $state(false);
  let actionMsg = $state<string | null>(null);
  let actionError = $state<string | null>(null);
  let actionTimer: ReturnType<typeof setTimeout> | undefined;
  const isVetted = $derived(governStore.vetted.includes(artifact.id));
  const isDenied = $derived(governStore.policy?.denylist.includes(artifact.id) ?? false);
  const governanceBlocked = $derived(governStore.integrityBlocked);

  $effect(() => {
    if (!governanceBlocked) return;
    // A known-broken audit ledger is a hard stop, including any review that was
    // already open when the integrity result arrived.
    denyArmed = false;
    vetArmed = false;
    vetConfirmed = false;
  });

  function showIntegrityBlock() {
    actionError =
      governStore.error ?? 'Governance actions are unavailable until audit integrity is restored.';
  }

  function confirmMsg(msg: string) {
    actionMsg = msg;
    clearTimeout(actionTimer);
    actionTimer = setTimeout(() => (actionMsg = null), 2500);
  }
  async function doVet() {
    if (governanceBlocked) {
      showIntegrityBlock();
      return;
    }
    if (!vetConfirmed) return;
    actionError = null;
    const applied = await vet(artifact.id, true);
    if (!applied) {
      actionError = governStore.error;
      return;
    }
    vetArmed = false;
    vetConfirmed = false;
    confirmMsg('Vetted. Recorded in the audit ledger.');
  }
  async function doDeny() {
    if (governanceBlocked) {
      showIntegrityBlock();
      return;
    }
    actionError = null;
    const applied = await deny(artifact.id);
    if (!applied) {
      actionError = governStore.error;
      return;
    }
    denyArmed = false;
    confirmMsg('Denied. Recorded in the audit ledger.');
  }
  async function prepareVetReview() {
    actionError = null;
    if (governanceBlocked) {
      showIntegrityBlock();
      return;
    }
    if (!governStore.revision && !(await loadGovern())) {
      actionError = governStore.error;
      return;
    }
    if (governanceBlocked) {
      showIntegrityBlock();
      return;
    }
    denyArmed = false;
    vetConfirmed = false;
    vetArmed = true;
  }
  async function prepareDenyReview() {
    actionError = null;
    if (governanceBlocked) {
      showIntegrityBlock();
      return;
    }
    if (!governStore.revision && !(await loadGovern())) {
      actionError = governStore.error;
      return;
    }
    if (governanceBlocked) {
      showIntegrityBlock();
      return;
    }
    vetArmed = false;
    vetConfirmed = false;
    denyArmed = true;
  }
  async function reloadForAction() {
    const loaded = await loadGovern();
    if (!loaded) {
      actionError = governStore.error;
      return;
    }
    actionError = null;
    vetConfirmed = false;
  }

  onDestroy(() => {
    clearTimeout(copyTimer);
    clearTimeout(actionTimer);
  });

  // §12.3 row-detail reveal: opacity 0->1 + translateY(-4px)->0 on enter (--ease-standard),
  // reversed on collapse (--ease-exit). Height is never animated: the block mounts, then
  // settles. The 140ms mirrors --dur-2 (Svelte transitions take a numeric ms);
  // prefersReducedMotion zeroes it so §12 stays disabled under reduced-motion.
  function reveal(_node: Element, { out = false }: { out?: boolean } = {}) {
    return {
      duration: prefersReducedMotion.current ? 0 : 140,
      easing: out ? cubicIn : cubicOut,
      css: (t: number) => `opacity:${t};transform:translateY(${(t - 1) * 4}px)`,
    };
  }
</script>

<div
  class="row"
  class:open={expanded}
  class:bracket-corner={expanded}
  class:settle={staggerIndex !== undefined}
  style="--edge:{edgeHue};"
  style:--stagger-i={staggerIndex}>
  <button
    class="head"
    onclick={() => onExpandedChange(!expanded)}
    aria-expanded={expanded}
    aria-controls={detailId}
    aria-label={artifactIdentity}
    title={artifactIdentity}>
    <span class="edge" aria-hidden="true"></span>
    <span class="chev" class:open={expanded}><Icon name="chevron" size={12} /></span>
    <span class="call tnum">{callNumber}</span>
    <span class="name" title={artifact.name}>{artifact.name}</span>
    <span class="desc" title={artifact.description}>{artifact.description}</span>
    <span class="badges">
      <!-- §9 anatomy: the verdict word on top, the evasion tags stacked directly below it
           (Space Grotesk --text-micro --faint, tracking 0.04em, never colored — the hue
           already lives in the reading). ENGINEERED carries the §9 hairline underscore. -->
      <span class="verdict-stack">
        <VerdictReading {level} count={findings.length} />
        {#if evasionTags.length > 0}
          <span class="evasion-tags" title="Evasion techniques: {evasionTags.join(', ')}">
            {#if engineered}
              <span class="evasion-eng">ENGINEERED</span>
            {:else}
              {evasionTags.join(' · ')}
            {/if}
          </span>
        {/if}
      </span>
      {#if artifact.policyState && artifact.policyState !== 'allowed'}
        <PolicyBadge state={artifact.policyState ?? undefined} />
      {/if}
    </span>
  </button>

  {#if expanded}
    <div class="detail" id={detailId} in:reveal out:reveal={{ out: true }}>
      <div class="path">{artifact.filePath}</div>

      <!-- §5.4: the full artifact.id as a copyable mono value — the string GOVERN's
           allow/deny/vet fields key on, surfaced so an address can actually be governed. -->
      <div class="idrow">
        <span class="idkey">artifact id</span>
        <code class="idval">{artifact.id}</code>
        <button class="copy" onclick={copyId} aria-label="Copy artifact id">
          <Icon name="copy" size={12} />
          <span class="copy-label">{copied ? 'Copied' : 'Copy'}</span>
        </button>
      </div>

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
              <span class="cat">{catLabel(f.category)}</span>
              <span class="msg">{f.message}</span>
              {#if f.snippet}<code class="snip">{f.snippet}</code>{/if}
            </li>
          {/each}
        </ul>
      {/if}

        <!-- Real rows use revision-aware actions; vetting is a weakening and therefore
             receives an explicit before/after review. -->
        <div class="row-actions">
          {#if vetArmed}
            <div class="row-review" aria-labelledby="{detailId}-vet-title">
              <strong id="{detailId}-vet-title">Review vetted override</strong>
              <p>
                <span>Before: {isVetted ? 'Vetted override already active' : 'No vetted override'}</span>
                <span>After: Vetted override bypasses this artifact's scan-policy decision</span>
              </p>
              <p class="row-scope">
                This changes INDEX scan policy only. It does not enforce behavior in the agent runtime.
              </p>
              <label class="row-confirm">
                <input
                  type="checkbox"
                  bind:checked={vetConfirmed}
                  disabled={governStore.mutating || governanceBlocked} />
                <span>I reviewed and confirm this policy weakening.</span>
              </label>
              <div class="row-review-actions">
                <button
                  class="btn btn-danger"
                  onclick={doVet}
                  disabled={!vetConfirmed || governStore.mutating || governanceBlocked}
                  aria-busy={governStore.mutating}>
                  Confirm vet
                </button>
                <button
                  class="btn btn-ghost"
                  onclick={() => { vetArmed = false; vetConfirmed = false; actionError = null; }}>
                  Cancel
                </button>
              </div>
            </div>
          {:else}
            <button
              class="btn btn-ghost"
              onclick={prepareVetReview}
              disabled={isVetted || governStore.mutating || governanceBlocked}>
              {isVetted ? 'Vetted' : 'Vet'}
            </button>
          {/if}
          {#if denyArmed}
            <div class="row-review" aria-labelledby="{detailId}-deny-title">
              <strong id="{detailId}-deny-title">Review deny rule</strong>
              <p>
                <span>Before: {isDenied ? 'Already on denylist' : 'Not on denylist'}</span>
                <span>After: Denied by INDEX scan policy</span>
              </p>
              <div class="row-review-actions">
                <button
                  class="btn btn-danger"
                  onclick={doDeny}
                  disabled={governStore.mutating || governanceBlocked}>
                  Confirm deny
                </button>
                <button class="btn btn-ghost" onclick={() => { denyArmed = false; actionError = null; }}>
                  Cancel
                </button>
              </div>
            </div>
          {:else}
            <button
              class="btn btn-danger"
              onclick={prepareDenyReview}
              disabled={isDenied || governStore.mutating || governanceBlocked}>
              {isDenied ? 'Denied' : 'Deny'}
            </button>
          {/if}
          {#if actionMsg}<span class="action-msg" role="status">{actionMsg}</span>{/if}
          {#if actionError}
            <div class="action-error" role="alert">
              <span>{actionError}</span>
              {#if governStore.stale}
                <button class="btn btn-ghost" onclick={reloadForAction}>Reload and re-review</button>
              {/if}
            </div>
          {/if}
        </div>
    </div>
  {/if}
</div>

<style>
  /* §6.7 row: hairline structure, never a colored fill. The verdict lives in the 2px
     leading edge-rule and the trailing reading. Hover lifts to --paper-2 (background
     only); open firms the border to --line-strong and gains the shared .bracket-corner
     registration mark (§5.5, §16.1) on the leading corner. */
  .row {
    position: relative;
    border: 1px solid var(--line);
    border-radius: var(--r-3);
    background: transparent;
    transition: border-color var(--dur-2) var(--ease-standard);
  }
  .row.open {
    border-color: var(--line-strong);
    /* When opened inside the multi-column grid, take the full width and drop the detail
       below cleanly, instead of stretching the whole grid row of neighbours. */
    grid-column: 1 / -1;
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
    outline-offset: 2px; /* match the global +2px outset (app.css §6) for coherence */
  }

  /* §5.3 leading verdict edge-rule (the needle gutter). */
  .edge {
    width: 2px;
    align-self: stretch;
    flex: none;
    background: var(--edge);
    border-radius: var(--r-1);
  }
  /* §13 chevron: the stroke Icon points RIGHT by default; the parent rotates it 90deg
     when open. The transition (--dur-1 --ease-snap) is owned by Icon (§12.3). */
  .chev {
    display: inline-flex;
    align-items: center;
    color: var(--faint);
    flex: none;
  }
  .chev.open :global(svg) {
    transform: rotate(90deg);
  }
  /* §5.4 registry call-number: mono, tabular, fixed width so columns align (nowrap: the
     AGT-nnn · SEG-nnnn address is never wrapped or localized). */
  .call {
    font-family: var(--font-data);
    font-size: var(--text-micro);
    color: var(--faint);
    flex: none;
    white-space: nowrap;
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
    align-items: flex-start;
    gap: var(--space-base);
    flex: none;
    margin-left: auto;
    padding-left: var(--space-snug);
  }
  /* §9 the verdict word on top, its evasion tags stacked directly below. */
  .verdict-stack {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-hair);
  }
  /* §9 evasion tags: Space Grotesk, --text-micro, --faint, tracking 0.04em, uppercase,
     never mono and never colored (the hue already lives in the reading). */
  .evasion-tags {
    font-family: var(--font-ui);
    font-size: var(--text-micro);
    line-height: var(--lh-micro);
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--faint);
    white-space: nowrap;
  }
  /* §9 the ENGINEERED meta-mark: the strongest sentence rendered as the quietest mark,
     a hairline --line-strong underscore. */
  .evasion-eng {
    border-bottom: 1px solid var(--line-strong);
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
  /* §5.4 the copyable full id: an uppercase --faint key, the mono value, and a copy
     control with a brief 'Copied' text swap. */
  .idrow {
    display: flex;
    align-items: center;
    gap: var(--space-snug);
    margin: 0 0 var(--space-snug);
    min-width: 0;
  }
  .idkey {
    font-family: var(--font-ui);
    font-size: var(--text-micro);
    line-height: var(--lh-micro);
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--faint);
    flex: none;
  }
  .idval {
    font-family: var(--font-data);
    font-size: var(--text-data);
    line-height: var(--lh-data);
    color: var(--muted);
    word-break: break-all;
    min-width: 0;
  }
  .copy {
    flex: none;
    display: inline-flex;
    align-items: center;
    gap: var(--space-tight);
    font-family: var(--font-ui);
    font-size: var(--text-micro);
    line-height: 1;
    letter-spacing: 0.02em;
    color: var(--faint);
    background: none;
    border: 1px solid var(--line);
    border-radius: var(--r-2);
    padding: var(--space-hair) var(--space-snug);
    cursor: pointer;
    transition:
      color var(--dur-1) var(--ease-standard),
      border-color var(--dur-1) var(--ease-standard);
  }
  .copy:hover {
    color: var(--ink);
    border-color: var(--line-strong);
  }
  .copy-label {
    display: inline-block;
    min-width: 2.75rem; /* holds width across the Copy / Copied swap so the button never jumps */
    text-align: left;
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
  /* §5.3 severity reading: a compact dot + UPPERCASE severity word in the severity hue
     (§6.3 v2 permits a compact dot+word for sub-finding severities; it shows the finding's
     own severity, which the verdict-word component could not carry). */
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
  /* §14.4 governance actions, closed off by a hairline from the findings above. */
  .row-actions {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-snug);
    margin-top: var(--space-base);
    padding-top: var(--space-base);
    border-top: 1px solid var(--line);
  }
  .action-msg {
    font-family: var(--font-ui);
    font-size: var(--text-body);
    color: var(--muted);
  }
  .row-review {
    flex-basis: 100%;
    padding: var(--space-base);
    border: 1px solid var(--line-strong);
    border-left: 2px solid var(--red);
    font-family: var(--font-ui);
    font-size: var(--text-body);
    line-height: var(--lh-body);
  }
  .row-review strong { color: var(--ink); }
  .row-review p {
    display: flex;
    flex-direction: column;
    gap: var(--space-hair);
    margin: var(--space-snug) 0;
    color: var(--muted);
  }
  .row-review .row-scope {
    color: var(--faint);
  }
  .row-confirm {
    display: flex;
    align-items: flex-start;
    gap: var(--space-snug);
    margin-top: var(--space-base);
    color: var(--ink);
  }
  .row-confirm input {
    margin-top: 0.2em;
    accent-color: var(--red);
  }
  .row-review-actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-snug);
    margin-top: var(--space-base);
  }
  .action-error {
    flex-basis: 100%;
    display: flex;
    align-items: flex-start;
    flex-wrap: wrap;
    gap: var(--space-snug);
    padding-left: var(--space-base);
    border-left: 2px solid var(--red);
    font-family: var(--font-ui);
    font-size: var(--text-body);
    color: var(--red);
  }
</style>
