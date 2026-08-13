<script lang="ts">
  import Icon from './Icon.svelte';
  import VerdictReading from './VerdictReading.svelte';
  import {
    governStore,
    loadGovern,
    savePolicy,
    unvet,
    dismissError,
  } from '$lib/stores/govern.svelte';
  import type { Enforcement, VerdictLevel, TeamPolicy } from '$lib/types';

  // @agent-context: local form state — never bind:value straight to the shared
  // governStore.policy (it's null pre-load and we must not mutate it before Save).
  // Seeded from the loaded policy via a $effect keyed on policy identity.
  let enforcement = $state<Enforcement>('off');
  let quarantineAt = $state<VerdictLevel>('yellow');
  let denylist = $state<string[]>([]);
  let allowlist = $state<string[]>([]);
  let denyInput = $state('');
  let allowInput = $state('');
  let seededRevision = $state<string | null>(null);
  let reviewDraft = $state<TeamPolicy | null>(null);
  let weakeningConfirmed = $state(false);
  let backendWeakeningRequired = $state(false);
  let reviewNotice = $state<string | null>(null);

  $effect(() => {
    const p = governStore.policy;
    const revision = governStore.revision;
    if (!p || !revision || reviewDraft || revision === seededRevision) return;
    // A revision refresh must not overwrite unsaved form edits. The stale-state path
    // deliberately preserves them and asks the operator to re-review against the new base.
    if (seededRevision && formDirty) return;
    enforcement = p.enforcement;
    quarantineAt = p.quarantineAt;
    denylist = [...p.denylist];
    allowlist = [...p.allowlist];
    seededRevision = revision;
  });

  const enforcementOpts: { id: Enforcement; label: string }[] = [
    { id: 'off', label: 'Off' },
    { id: 'advisory', label: 'Advisory' },
  ];

  const TEAM_POLICY_DEFAULTS: TeamPolicy = {
    enforcement: 'off',
    quarantineAt: 'red',
    allowlist: [],
    denylist: [],
  };

  // Quarantine threshold is a verdict level, so its options are labelled with the canonical
  // verdict words (§6.3 v2) via verdictWord, never the retired colour-name synonyms (§16.4).
  const quarantineLevels: VerdictLevel[] = ['green', 'yellow', 'red'];

  // §5.3 verdict word map, reused for the threshold options and the quarantine banner.
  function verdictWord(level: VerdictLevel): string {
    switch (level) {
      case 'green':
        return 'CLEAR';
      case 'yellow':
        return 'REVIEW';
      case 'red':
        return 'BLOCK';
      default:
        return 'NOT SCANNED';
    }
  }

  const thresholdWord = $derived(verdictWord(quarantineAt));

  function normalized(policy: TeamPolicy): TeamPolicy {
    return {
      ...policy,
      allowlist: [...new Set(policy.allowlist.map((id) => id.trim()).filter(Boolean))].sort(),
      denylist: [...new Set(policy.denylist.map((id) => id.trim()).filter(Boolean))].sort(),
    };
  }

  function samePolicy(a: TeamPolicy, b: TeamPolicy): boolean {
    return JSON.stringify(normalized(a)) === JSON.stringify(normalized(b));
  }

  const formPolicy = $derived.by<TeamPolicy>(() => ({
    enforcement,
    quarantineAt,
    allowlist: [...allowlist],
    denylist: [...denylist],
  }));
  const formDirty = $derived(
    !!governStore.policy && !samePolicy(governStore.policy, formPolicy),
  );
  // The store only clears this after a newer, accepted intact snapshot. Keep
  // staging controls locked too, so a visibly broken ledger never invites a
  // change that cannot be applied.
  const mutationsBlocked = $derived(governStore.integrityBlocked);

  type ReviewChange = { field: string; before: string; after: string };

  function formatList(items: string[]): string {
    return items.length ? items.join(', ') : 'None';
  }

  const reviewChanges = $derived.by<ReviewChange[]>(() => {
    const before = governStore.policy;
    const after = reviewDraft;
    if (!before || !after) return [];
    const changes: ReviewChange[] = [];
    if (before.enforcement !== after.enforcement) {
      changes.push({ field: 'Enforcement', before: before.enforcement, after: after.enforcement });
    }
    if (before.quarantineAt !== after.quarantineAt) {
      changes.push({
        field: 'Quarantine threshold',
        before: verdictWord(before.quarantineAt),
        after: verdictWord(after.quarantineAt),
      });
    }
    if (formatList(before.denylist) !== formatList(after.denylist)) {
      changes.push({
        field: 'Denylist',
        before: formatList(before.denylist),
        after: formatList(after.denylist),
      });
    }
    if (formatList(before.allowlist) !== formatList(after.allowlist)) {
      changes.push({
        field: 'Allowlist',
        before: formatList(before.allowlist),
        after: formatList(after.allowlist),
      });
    }
    return changes;
  });

  const levelRank: Record<VerdictLevel, number> = {
    green: 0,
    yellow: 1,
    red: 2,
    'not-scanned': 3,
  };

  const weakeningReasons = $derived.by<string[]>(() => {
    const before = governStore.policy;
    const after = reviewDraft;
    if (!before || !after) return [];
    const reasons: string[] = [];
    if (before.enforcement === 'advisory' && after.enforcement === 'off') {
      reasons.push('Turns advisory scan-policy decisions off.');
    }
    if (levelRank[after.quarantineAt] > levelRank[before.quarantineAt]) {
      reasons.push('Raises the quarantine threshold, so fewer findings are held back.');
    }
    const removedDeny = before.denylist.filter((id) => !after.denylist.includes(id));
    if (removedDeny.length) {
      reasons.push(`Removes ${removedDeny.length} ${removedDeny.length === 1 ? 'entry' : 'entries'} from the denylist.`);
    }
    const addedAllow = after.allowlist.filter((id) => !before.allowlist.includes(id));
    if (addedAllow.length) {
      reasons.push(`Adds ${addedAllow.length} ${addedAllow.length === 1 ? 'override' : 'overrides'} to the allowlist.`);
    }
    return reasons;
  });
  const requiresWeakeningConfirmation = $derived(
    weakeningReasons.length > 0 || backendWeakeningRequired || governStore.confirmationRequired,
  );

  function addDeny() {
    if (mutationsBlocked) return;
    const v = denyInput.trim();
    if (v && !denylist.includes(v)) denylist = [...denylist, v];
    denyInput = '';
  }
  function removeDeny(id: string) {
    if (mutationsBlocked) return;
    denylist = denylist.filter((x) => x !== id);
  }
  function addAllow() {
    if (mutationsBlocked) return;
    const v = allowInput.trim();
    if (v && !allowlist.includes(v)) allowlist = [...allowlist, v];
    allowInput = '';
  }
  function removeAllow(id: string) {
    if (mutationsBlocked) return;
    allowlist = allowlist.filter((x) => x !== id);
  }

  function openPolicyReview(policy: TeamPolicy, notice: string | null = null) {
    reviewNotice = notice;
    reviewDraft = normalized(policy);
    weakeningConfirmed = false;
    backendWeakeningRequired = false;
  }

  function reviewPolicy() {
    if (mutationsBlocked) return;
    openPolicyReview(formPolicy);
  }

  function resetTeamPolicy() {
    if (mutationsBlocked) return;
    enforcement = TEAM_POLICY_DEFAULTS.enforcement;
    quarantineAt = TEAM_POLICY_DEFAULTS.quarantineAt;
    allowlist = [...TEAM_POLICY_DEFAULTS.allowlist];
    denylist = [...TEAM_POLICY_DEFAULTS.denylist];
    allowInput = '';
    denyInput = '';
    openPolicyReview(
      TEAM_POLICY_DEFAULTS,
      'Team policy reset staged. Enforcement becomes Off, so INDEX remains advisory only. Separately vetted approvals are preserved.',
    );
  }

  function closeReview() {
    reviewDraft = null;
    weakeningConfirmed = false;
    backendWeakeningRequired = false;
    reviewNotice = null;
  }

  async function applyReview() {
    if (mutationsBlocked || !reviewDraft || (requiresWeakeningConfirmation && !weakeningConfirmed)) return;
    const saved = await savePolicy(reviewDraft, requiresWeakeningConfirmation);
    if (!saved) {
      if (governStore.confirmationRequired) backendWeakeningRequired = true;
      return;
    }
    const current = governStore.policy;
    if (current) {
      enforcement = current.enforcement;
      quarantineAt = current.quarantineAt;
      denylist = [...current.denylist];
      allowlist = [...current.allowlist];
    }
    seededRevision = governStore.revision;
    closeReview();
  }

  async function reloadAndReview() {
    const preserved = normalized(reviewDraft ?? formPolicy);
    const loaded = await loadGovern();
    if (!loaded) return;
    enforcement = preserved.enforcement;
    quarantineAt = preserved.quarantineAt;
    denylist = [...preserved.denylist];
    allowlist = [...preserved.allowlist];
    seededRevision = governStore.revision;
    reviewDraft = preserved;
    weakeningConfirmed = false;
    backendWeakeningRequired = false;
    reviewNotice = 'Current policy reloaded. Review the preserved proposal against this new revision.';
  }

  function fmtTs(ts: number): string {
    return new Date(ts * 1000).toLocaleString();
  }

  function legacyPolicyDetail(action: string, detail: string | null | undefined): string | null {
    if ((action === 'policy-change' || action === 'policy.update') && !detail) {
      return 'Legacy policy save, exact fields unavailable';
    }
    return null;
  }

  // Audit ledger filter state
  let auditSearch = $state('');
  let auditActionFilter = $state('all');

  const auditActions = $derived.by(() => {
    const set = new Set<string>();
    for (const r of governStore.audit) set.add(r.action);
    return [...set].sort();
  });

  const filteredAudit = $derived.by(() => {
    const q = auditSearch.trim().toLowerCase();
    return governStore.audit.filter((r) => {
      if (auditActionFilter !== 'all' && r.action !== auditActionFilter) return false;
      if (q) {
        const hay = `${r.actor} ${r.action} ${r.artifactId ?? ''} ${r.detail ?? ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  });

  // Render cap (§ audit ledger): a large fleet can accrue thousands of records; the
  // ledger renders only the most recent 500 (the tail, since records are append-order)
  // and states the elision plainly. verify_audit still replays the whole chain server-side.
  const AUDIT_RENDER_CAP = 500;
  const auditCapped = $derived(filteredAudit.length > AUDIT_RENDER_CAP);
  const displayAudit = $derived(
    auditCapped ? filteredAudit.slice(-AUDIT_RENDER_CAP) : filteredAudit,
  );

  // @agent-context: presentation-only helpers — the sha256 hash in the catalog forms
  // `sha256:9f2c…a1` (short, §5.4/§6.7) and `sha256:<full>` (the inline reveal + copy
  // target). Neither touches the stored value. Short hashes pass through whole.
  function shaShort(hash: string): string {
    const h = hash.startsWith('sha256:') ? hash.slice(7) : hash;
    if (h.length <= 10) return `sha256:${h}`;
    return `sha256:${h.slice(0, 4)}…${h.slice(-2)}`;
  }
  function shaFull(hash: string): string {
    const h = hash.startsWith('sha256:') ? hash.slice(7) : hash;
    return `sha256:${h}`;
  }
  async function copyHash(hash: string): Promise<void> {
    try {
      await navigator.clipboard?.writeText(shaFull(hash));
    } catch {
      // Clipboard blocked: the hash cell is user-select:all as the manual copy path.
    }
  }

  // §14.2 first-load skeleton: six hairline rows at the --lh pitch (no shimmer).
  const SKELETON_ROWS = Array.from({ length: 6 });

  // GovernView is keyed per tab, so entering the pillar loads one coherent policy/audit
  // snapshot and returning reloads any out-of-app ledger changes.
  $effect(() => {
    void loadGovern();
  });
</script>

  <div class="govern">
    <!-- §3 one-title-per-view: the Fraunces view title GOVERN was missing. -->
    <header class="view-head">
      <h1 class="view-title">Govern</h1>
      <span class="view-sub">Scan policy and a tamper-evident audit ledger.</span>
      <p class="scope-note">
        This policy changes how INDEX labels scan results. It does not enforce settings
        inside Claude, Codex, Cursor, or any other agent runtime.
      </p>
    </header>

    {#if governStore.error}
      <!-- §14.1 additive error: mapped safe copy and a dismiss control. -->
      <div class="banner banner-red err-banner" role="alert">
        <div class="err-body">
          <span class="err-msg">{governStore.error}</span>
          {#if governStore.stale}
            <button class="btn btn-ghost err-action" onclick={reloadAndReview}>
              Reload current policy and re-review
            </button>
          {/if}
        </div>
        <button class="err-x" aria-label="Dismiss error" onclick={dismissError}>
          <Icon name="close" size={12} />
        </button>
      </div>
    {/if}

    {#if mutationsBlocked}
      <div class="banner banner-red integrity-banner" role="alert">
        Audit integrity cannot be verified. GOVERN changes are locked until INDEX receives an intact audit snapshot.
      </div>
    {/if}

    <!-- Policy panel -->
    <section class="panel pane">
      <div class="pane-head rule-strong">
        <span class="title">Team policy</span>
        <!-- A write never starts here. Operators first see an exact before/after review. -->
        <button
          class="btn btn-primary save-btn"
          onclick={reviewPolicy}
          disabled={mutationsBlocked || governStore.saving || !governStore.policy || !formDirty}
          aria-busy={governStore.saving}>
          Review changes
        </button>
      </div>

      <div class="rows">
        <label class="fieldgroup">
          <span class="lbl">Enforcement</span>
          <select class="field" bind:value={enforcement} disabled={mutationsBlocked}>
            {#each enforcementOpts as o (o.id)}
              <option value={o.id}>{o.label}</option>
            {/each}
          </select>
        </label>

        <label class="fieldgroup">
          <span class="lbl">Quarantine at</span>
          <select class="field" bind:value={quarantineAt} disabled={mutationsBlocked}>
            {#each quarantineLevels as lvl (lvl)}
              <option value={lvl}>{verdictWord(lvl)}</option>
            {/each}
          </select>
        </label>
      </div>

      {#if enforcement === 'advisory'}
        <!-- Quarantine / fail-closed posture. Amber leading edge wires --amber-line (§16.2);
             informational, not an error, so no alert role and no verdict-flooded fill. -->
        <div class="banner banner-quarantine quarantine-note">
          <span class="quarantine-msg">
            Advisory enforcement. Artifacts at or above {thresholdWord} are quarantined;
            unscanned artifacts are held back (fail-closed).
          </span>
        </div>
      {/if}

      <div class="listblock">
        <span class="lbl">Denylist</span>
        <div class="chips">
          <!-- keyed by index to avoid each_key_duplicate on equal ids -->
          {#each denylist as id, i (i)}
            <span class="idchip idchip--deny">
              <span class="idchip-dot" aria-hidden="true"></span>
              <span class="idchip-id">{id}</span>
              <button class="idchip-x" aria-label="Remove {id}" onclick={() => removeDeny(id)} disabled={mutationsBlocked}>
                <Icon name="close" size={12} />
              </button>
            </span>
          {/each}
          {#if denylist.length === 0}<span class="empty">No denied artifacts.</span>{/if}
        </div>
        <!-- Denying is destructive (§14.4): the submit is the danger button. -->
        <form class="addrow" onsubmit={(e) => { e.preventDefault(); addDeny(); }}>
          <input class="field field--data" type="text" placeholder="artifact id to deny" bind:value={denyInput} disabled={mutationsBlocked} />
          <button type="submit" class="btn btn-danger" disabled={mutationsBlocked}>Add</button>
        </form>
      </div>

      <div class="listblock">
        <span class="lbl">Allowlist</span>
        <div class="chips">
          <!-- keyed by index to avoid each_key_duplicate on equal ids -->
          {#each allowlist as id, i (i)}
            <span class="idchip idchip--allow">
              <span class="idchip-dot" aria-hidden="true"></span>
              <span class="idchip-id">{id}</span>
              <button class="idchip-x" aria-label="Remove {id}" onclick={() => removeAllow(id)} disabled={mutationsBlocked}>
                <Icon name="close" size={12} />
              </button>
            </span>
          {/each}
          {#if allowlist.length === 0}<span class="empty">No allowed artifacts.</span>{/if}
        </div>
        <form class="addrow" onsubmit={(e) => { e.preventDefault(); addAllow(); }}>
          <input class="field field--data" type="text" placeholder="artifact id to allow" bind:value={allowInput} disabled={mutationsBlocked} />
          <button type="submit" class="btn btn-ghost" disabled={mutationsBlocked}>Add</button>
        </form>
      </div>

      <div class="policy-reset">
        <div>
          <span class="lbl">Policy defaults</span>
          <p>
            Enforcement becomes Off, so INDEX remains advisory only. Quarantine returns to
            BLOCK, and the TeamPolicy allowlist and denylist are cleared. Separately vetted
            approvals are preserved.
          </p>
        </div>
        <button
          class="btn btn-ghost"
          onclick={resetTeamPolicy}
          disabled={mutationsBlocked || governStore.saving || !governStore.policy}>
          Reset team policy
        </button>
      </div>

      {#if reviewDraft}
        <section class="review" aria-labelledby="policy-review-title">
          <div class="review-head">
            <div>
              <span class="lbl">Pending operation</span>
              <h2 id="policy-review-title">Review scan-policy changes</h2>
            </div>
            <button class="err-x" aria-label="Close policy review" onclick={closeReview}>
              <Icon name="close" size={12} />
            </button>
          </div>

          <p class="review-scope">
            These settings affect INDEX scan decisions only. They do not change or block
            behavior in an agent runtime.
          </p>

          {#if reviewNotice}
            <p class="review-notice" role="status">{reviewNotice}</p>
          {/if}

          {#if reviewChanges.length === 0}
            <p class="empty">The proposal now matches the current policy. Nothing will be written.</p>
          {:else}
            <div class="diff-grid" role="table" aria-label="Policy changes">
              <div class="diff-row diff-row--head" role="row">
                <span role="columnheader">Setting</span>
                <span role="columnheader">Before</span>
                <span role="columnheader">After</span>
              </div>
              {#each reviewChanges as change (change.field)}
                <div class="diff-row" role="row">
                  <span class="diff-field" role="cell">{change.field}</span>
                  <span role="cell"><code>{change.before}</code></span>
                  <span role="cell"><code>{change.after}</code></span>
                </div>
              {/each}
            </div>
          {/if}

          {#if requiresWeakeningConfirmation}
            <div class="weakening">
              <strong>This proposal weakens the current scan policy.</strong>
              {#if weakeningReasons.length}
                <ul>
                  {#each weakeningReasons as reason (reason)}
                    <li>{reason}</li>
                  {/each}
                </ul>
              {:else}
                <p>The backend classified this proposal as a policy weakening.</p>
              {/if}
              <label class="confirm-check">
                <input type="checkbox" bind:checked={weakeningConfirmed} disabled={mutationsBlocked} />
                <span>I reviewed the before and after values and confirm this weakening.</span>
              </label>
            </div>
          {/if}

          <div class="review-actions">
            <button class="btn btn-ghost" onclick={closeReview}>Keep editing</button>
            <button
              class="btn"
              class:btn-danger={requiresWeakeningConfirmation}
              class:btn-primary={!requiresWeakeningConfirmation}
              onclick={applyReview}
              disabled={mutationsBlocked || governStore.saving || reviewChanges.length === 0 ||
                (requiresWeakeningConfirmation && !weakeningConfirmed)}
              aria-busy={governStore.saving}>
              {governStore.saving ? 'Applying' : 'Apply reviewed change'}
            </button>
          </div>
        </section>
      {/if}
    </section>

    <!-- Vetted panel -->
    <section class="panel pane">
      <div class="pane-head rule-strong">
        <span class="title">Vetted</span>
        <span class="count tnum">{governStore.vetted.length.toLocaleString()}</span>
      </div>
      <div class="chips">
        <!-- keyed by index to avoid each_key_duplicate on equal ids -->
        {#each governStore.vetted as id, i (i)}
          <span class="idchip idchip--vetted">
            <span class="idchip-dot" aria-hidden="true"></span>
            <span class="idchip-id">{id}</span>
            <button
              class="idchip-x"
              aria-label="Unvet {id}"
              disabled={mutationsBlocked || governStore.mutating}
              onclick={() => unvet(id)}>
              <Icon name="close" size={12} />
            </button>
          </span>
        {/each}
        {#if governStore.vetted.length === 0}<span class="empty">No vetted artifacts.</span>{/if}
      </div>
    </section>

    <!-- Audit ledger -->
    <section class="panel audit-panel">
      <div class="pane-head rule-strong">
        <span class="title">Audit ledger</span>
      </div>

      {#if governStore.loading && !governStore.hasLoaded}
        <!-- §14.2 first-load skeleton: hairline rows at the --lh pitch, no shimmer. -->
        <div class="ledger-skel" aria-hidden="true">
          {#each SKELETON_ROWS as _, i (i)}
            <div class="skel-row"><span class="skel-bar"></span><span class="skel-bar"></span></div>
          {/each}
        </div>
      {:else}
        {#if governStore.status}
          {#if governStore.status.intact && governStore.status.initialized !== false}
            <p class="chain">
              <VerdictReading level="green" />
              <span class="chain-msg">
                Audit chain intact. <span class="tnum">{governStore.status.length.toLocaleString()}</span> records.
              </span>
            </p>
          {:else if governStore.status.intact}
            <p class="chain">
              <VerdictReading level="not-scanned" />
              <span class="chain-msg">
                Audit ledger is not initialized yet. The first governed change will establish it.
                {#if governStore.status.detail}<span class="chain-detail tnum">{governStore.status.detail}</span>{/if}
              </span>
            </p>
          {:else}
            <p class="chain chain--broken" role="alert">
              <VerdictReading level="red" />
              <span class="chain-msg">
                Chain broken at record <span class="tnum">{governStore.status.brokenAt}</span>.
                Mutations are blocked.
              </span>
            </p>
          {/if}
        {/if}

        {#if governStore.audit.length === 0}
          <p class="empty pad">No audit records yet. Policy changes and vetting will append here.</p>
        {:else}
          <!-- Filter controls -->
          <div class="audit-filters">
            <input
              class="field field--search"
              type="text"
              placeholder="Search actor, action, artifact"
              aria-label="Search audit records"
              bind:value={auditSearch} />
            <select
              class="field"
              aria-label="Filter audit records by action"
              bind:value={auditActionFilter}>
              <option value="all">All actions</option>
              {#each auditActions as a (a)}
                <option value={a}>{a}</option>
              {/each}
            </select>
            {#if filteredAudit.length !== governStore.audit.length}
              <span class="filter-count tnum">
                {filteredAudit.length.toLocaleString()} of {governStore.audit.length.toLocaleString()}
              </span>
            {/if}
          </div>

          {#if filteredAudit.length === 0}
            <p class="empty pad">No records match the current filter.</p>
          {:else}
            {#if auditCapped}
              <p class="cap-note">Showing the latest {AUDIT_RENDER_CAP} of {filteredAudit.length.toLocaleString()} records.</p>
            {/if}

            <div class="ledger field-ruling" role="table" aria-label="Audit ledger">
              <div class="led-head rule-double" role="row">
                <span class="led-label" role="presentation">LEDGER HEAD</span>
                <span class="col-seq" role="columnheader">#</span>
                <span class="col-ts" role="columnheader">Time</span>
                <span class="col-actor" role="columnheader">Actor</span>
                <span class="col-action" role="columnheader">Action</span>
                <span class="col-artifact" role="columnheader">Artifact</span>
                <span class="col-hash" role="columnheader">Hash</span>
              </div>
              <div class="led-body" role="rowgroup">
                {#each displayAudit as r, i (r.seq)}
                  {@const broken = governStore.status && !governStore.status.intact && governStore.status.brokenAt === r.seq}
                  <!-- tabindex 0: §6.7 audit rows are keyboard navigable, so the row takes
                       focus and its :focus-within reveals the full sha256 inline (the
                       pointer hover affords the same). .settle staggers the first-load
                       reveal (§12.4); keyed by r.seq, so a reload updates rows in place. -->
                  <div
                    class="led-row rule settle"
                    class:led-row--broken={broken}
                    style="--stagger-i:{Math.min(i, 10)}"
                    role="row"
                    tabindex="0">
                    <span class="col-seq tnum" role="cell">{r.seq}</span>
                    <span class="col-ts tnum" role="cell">{fmtTs(r.ts)}</span>
                    <span class="col-actor" role="cell">{r.actor}</span>
                    <span class="col-action" role="cell">
                      <span class="action" class:action--broken={broken}>
                        <span class="action-dot" aria-hidden="true"></span>{r.action}
                      </span>
                      {#if legacyPolicyDetail(r.action, r.detail)}
                        <span class="legacy-policy-detail">
                          {legacyPolicyDetail(r.action, r.detail)}
                        </span>
                      {/if}
                    </span>
                    <span class="col-artifact" role="cell">{r.artifactId ?? ''}</span>
                    <span class="col-hash" role="cell">
                      <span class="hash-wrap">
                        <span class="hash-short tnum">{shaShort(r.hash)}</span>
                        <span class="hash-full tnum" aria-hidden="true">{shaFull(r.hash)}</span>
                      </span>
                      <button
                        class="hash-copy"
                        aria-label="Copy hash for record {r.seq}"
                        onclick={() => copyHash(r.hash)}>
                        <Icon name="copy" size={12} />
                      </button>
                    </span>
                  </div>
                {/each}
              </div>
            </div>
          {/if}
        {/if}
      {/if}
    </section>
  </div>

<style>
  /* @agent-context: GOVERN view — a Fraunces view title over two .panel columns (policy +
     vetted) and a full-width audit ledger. Layout/structure only; the palette, type
     voices, chips, fields, buttons, banners, skeletons and rules come from the global
     tokens + utilities in app.css (DESIGN.md §2/§3/§5/§6/§12/§14). No raw hex, no pills. */
  .govern {
    display: grid;
    grid-template-columns: minmax(0, 1fr) minmax(0, 1fr);
    align-items: start;
    gap: var(--space-roomy);
    padding: var(--space-roomy) 0 var(--space-section);
  }
  /* View head + error banner span both columns; Policy + Vetted sit side by side; the
     wide audit ledger spans the full width. */
  .view-head,
  .err-banner,
  .audit-panel { grid-column: 1 / -1; }

  @media (max-width: 760px) {
    .govern { grid-template-columns: 1fr; }
  }

  /* §3 view-title role: Fraunces, opsz ~36, sentence case, one per view (matches TRUST). */
  .view-head {
    display: flex;
    align-items: baseline;
    flex-wrap: wrap;
    gap: var(--space-base);
    margin-bottom: var(--space-tight);
  }
  .view-title {
    margin: 0;
    font-family: var(--font-display);
    font-optical-sizing: auto;
    font-variation-settings: 'opsz' 36, 'SOFT' 8, 'WONK' 0;
    font-weight: 540;
    font-size: var(--text-title);
    line-height: var(--lh-title);
    color: var(--ink);
  }
  .view-sub {
    font-family: var(--font-ui);
    font-size: var(--text-body);
    color: var(--muted);
  }
  .scope-note {
    flex-basis: 100%;
    margin: 0;
    padding-left: var(--space-base);
    border-left: 2px solid var(--line-strong);
    font-family: var(--font-ui);
    font-size: var(--text-body);
    line-height: var(--lh-body);
    color: var(--muted);
  }

  .pane { padding: var(--space-roomy); }

  /* Section head closed with a hairline header rule (§5.1). */
  .pane-head {
    display: flex;
    align-items: center;
    gap: var(--space-base);
    padding-bottom: var(--space-snug);
    margin-bottom: var(--space-base);
  }
  /* Panel titles are the editorial serif at section size (§3 role map). */
  .title {
    font-family: var(--font-display);
    font-optical-sizing: auto;
    font-variation-settings: 'opsz' 36, 'SOFT' 8, 'WONK' 0;
    font-weight: 540;
    font-size: var(--text-section);
    line-height: var(--lh-section);
    color: var(--ink);
  }
  .title + .btn { margin-left: auto; }
  /* Keeps its resting width across the Save/Saving swap (§7.1), label centered. */
  .save-btn {
    min-width: 8.5rem;
    justify-content: center;
  }

  /* Count is a comparable number: mono + tabular, one ink-step down (§5.6). */
  .count {
    margin-left: auto;
    font-family: var(--font-data);
    font-size: var(--text-data);
    color: var(--muted);
  }

  .rows {
    display: flex;
    gap: var(--space-roomy);
    flex-wrap: wrap;
    margin-bottom: var(--space-base);
  }
  .fieldgroup {
    display: flex;
    flex-direction: column;
    gap: var(--space-tight);
  }
  /* UI label: Space Grotesk, faint, tracked (§3). */
  .lbl {
    font-family: var(--font-ui);
    font-size: var(--text-label);
    line-height: var(--lh-label);
    letter-spacing: 0.02em;
    text-transform: uppercase;
    color: var(--faint);
  }

  .listblock {
    display: flex;
    flex-direction: column;
    gap: var(--space-snug);
    margin-top: var(--space-base);
  }
  .policy-reset {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-base);
    margin-top: var(--space-roomy);
    padding-top: var(--space-base);
    border-top: 1px solid var(--line);
  }
  .policy-reset p {
    max-width: 46rem;
    margin: var(--space-tight) 0 0;
    font-family: var(--font-ui);
    font-size: var(--text-body);
    line-height: var(--lh-body);
    color: var(--muted);
  }
  .policy-reset .btn { flex: none; }
  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-tight);
    align-items: center;
  }

  /* ── Id chip — a --r-2 rect (§6.4), NOT a capsule. The list hue lives on the
        dot + text only, never as a fill. Close glyph hover affects only itself. */
  .idchip {
    display: inline-flex;
    align-items: center;
    gap: var(--space-snug);
    font-family: var(--font-data);
    font-size: var(--text-data);
    line-height: var(--lh-data);
    border: 1px solid var(--line);
    background: var(--paper-2);
    border-radius: var(--r-2);
    padding: var(--space-hair) var(--space-snug);
    color: var(--ink);
    white-space: nowrap;
  }
  .idchip-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex: none;
    background: var(--faint);
  }
  .idchip-id { font-family: var(--font-data); }
  .idchip--deny   { border-color: var(--red-line); }
  .idchip--deny   .idchip-dot { background: var(--red); }
  .idchip--deny   .idchip-id  { color: var(--red); }
  .idchip--allow  { border-color: var(--green-line); }
  .idchip--allow  .idchip-dot { background: var(--green); }
  .idchip--allow  .idchip-id  { color: var(--green); }
  .idchip--vetted { border-color: var(--accent); }
  .idchip--vetted .idchip-dot { background: var(--accent); }
  .idchip--vetted .idchip-id  { color: var(--accent); }

  /* Close glyph: the 12px stroke Icon in a 24px hit target (§16.3), hover turns the
     glyph --red on a paint-only transition (§14.4 destructive removal, §4 v2). */
  .idchip-x {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: var(--space-wide);
    height: var(--space-wide);
    flex: none;
    padding: 0;
    background: none;
    border: none;
    color: var(--faint);
    cursor: pointer;
    border-radius: var(--r-1);
    transition: color var(--dur-1) var(--ease-standard);
  }
  .idchip-x:hover  { color: var(--red); }
  .idchip-x:active { transform: translateY(1px); }
  .idchip-x:disabled { opacity: 0.45; cursor: wait; }

  .empty {
    font-family: var(--font-ui);
    color: var(--muted);
    font-size: var(--text-body);
  }
  .empty.pad { padding: var(--space-snug) 0; }

  .addrow {
    display: flex;
    gap: var(--space-snug);
  }
  .addrow .field { flex: 1; }

  /* ── Error banner extras (shared .banner / .banner-red supply the strip + red edge). */
  .err-banner,
  .integrity-banner { margin-bottom: var(--space-base); }
  .err-body {
    display: flex;
    flex-direction: column;
    gap: var(--space-hair);
    flex: 1;
    min-width: 0;
  }
  .err-msg {
    font-family: var(--font-ui);
    font-size: var(--text-body);
    color: var(--ink);
  }
  .err-x {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: var(--space-wide);
    height: var(--space-wide);
    flex: none;
    padding: 0;
    background: none;
    border: none;
    color: var(--faint);
    cursor: pointer;
    border-radius: var(--r-1);
    transition: color var(--dur-1) var(--ease-standard);
  }
  .err-x:hover  { color: var(--ink); }
  .err-x:active { transform: translateY(1px); }
  .err-action {
    align-self: flex-start;
    margin-top: var(--space-tight);
  }

  /* ── Mutation review: an in-app, keyboard reachable before/after surface. */
  .review {
    margin-top: var(--space-roomy);
    padding-top: var(--space-base);
    border-top: 2px solid var(--line-strong);
  }
  .review-head {
    display: flex;
    justify-content: space-between;
    gap: var(--space-base);
    align-items: flex-start;
  }
  .review h2 {
    margin: var(--space-hair) 0 0;
    font-family: var(--font-display);
    font-size: var(--text-section);
    line-height: var(--lh-section);
    font-weight: 540;
  }
  .review-scope,
  .review-notice {
    margin: var(--space-base) 0;
    font-family: var(--font-ui);
    font-size: var(--text-body);
    line-height: var(--lh-body);
    color: var(--muted);
  }
  .review-notice {
    padding-left: var(--space-base);
    border-left: 2px solid var(--accent);
    color: var(--ink);
  }
  .diff-grid {
    overflow-x: auto;
    border: 1px solid var(--line);
  }
  .diff-row {
    display: grid;
    grid-template-columns: minmax(8rem, 0.7fr) minmax(10rem, 1fr) minmax(10rem, 1fr);
    border-top: 1px solid var(--line);
  }
  .diff-row:first-child { border-top: none; }
  .diff-row > span {
    padding: var(--space-snug);
    border-left: 1px solid var(--line);
    word-break: break-word;
  }
  .diff-row > :first-child { border-left: none; }
  .diff-row--head {
    font-family: var(--font-ui);
    font-size: var(--text-micro);
    letter-spacing: 0.04em;
    text-transform: uppercase;
    color: var(--faint);
  }
  .diff-field {
    font-family: var(--font-ui);
    font-size: var(--text-body);
    color: var(--ink);
  }
  .diff-row code {
    font-family: var(--font-data);
    font-size: var(--text-data);
    color: var(--muted);
    white-space: normal;
  }
  .weakening {
    margin-top: var(--space-base);
    padding: var(--space-base);
    border: 1px solid var(--red-line);
    border-left: 2px solid var(--red);
    font-family: var(--font-ui);
    font-size: var(--text-body);
    line-height: var(--lh-body);
  }
  .weakening strong { color: var(--red); }
  .weakening ul,
  .weakening p {
    margin: var(--space-snug) 0;
  }
  .confirm-check {
    display: flex;
    align-items: flex-start;
    gap: var(--space-snug);
    margin-top: var(--space-base);
    color: var(--ink);
  }
  .confirm-check input {
    margin-top: 0.2em;
    accent-color: var(--red);
  }
  .review-actions {
    display: flex;
    justify-content: flex-end;
    flex-wrap: wrap;
    gap: var(--space-snug);
    margin-top: var(--space-base);
  }

  /* ── Quarantine banner: informational, amber leading edge wires --amber-line (§16.2). */
  .quarantine-note { margin-top: var(--space-base); }
  .banner-quarantine { border-left: 2px solid var(--amber-line); }
  .quarantine-msg {
    font-family: var(--font-ui);
    font-size: var(--text-body);
    line-height: var(--lh-body);
    color: var(--muted);
  }

  /* ── Chain status — a §6.3 VerdictReading gauge (green CLEAR intact / red BLOCK broken)
        plus a plain sentence carrying the tabular specifics. No hand-rolled reading. */
  .chain {
    display: flex;
    align-items: center;
    gap: var(--space-snug);
    margin: 0 0 var(--space-base);
    flex-wrap: wrap;
  }
  .chain-msg {
    font-family: var(--font-ui);
    font-size: var(--text-body);
    color: var(--muted);
  }
  .chain-detail {
    display: block;
    margin-top: var(--space-hair);
    font-size: var(--text-micro);
    color: var(--faint);
    word-break: break-word;
  }
  .chain-msg .tnum { color: var(--muted); }
  .chain--broken .chain-msg .tnum { color: var(--red); }

  /* ── Audit ledger (§5.1 + §6.7) — true ledger: fixed --lh rows, hairline columns,
        header closed with .rule-double, running head labelled in Fraunces, seq + sha256
        in mono .tnum, actor/action in Space Grotesk. No colored row fills. */

  /* First-load skeleton container (rows + bars come from app.css §14.2). */
  .ledger-skel {
    display: flex;
    flex-direction: column;
  }

  /* ── Filter bar: search + action dropdown + count (§6.4 chip + §6.5 field). */
  .audit-filters {
    display: flex;
    gap: var(--space-snug);
    align-items: center;
    margin-bottom: var(--space-base);
    flex-wrap: wrap;
  }
  .field--search { flex: 1; min-width: 14rem; }
  .filter-count {
    font-family: var(--font-data);
    font-size: var(--text-micro);
    color: var(--faint);
    white-space: nowrap;
  }
  /* Render-cap notice (§ audit ledger): mono --text-micro, --faint. */
  .cap-note {
    margin: 0 0 var(--space-snug);
    font-family: var(--font-data);
    font-size: var(--text-micro);
    line-height: var(--lh-micro);
    color: var(--faint);
  }
  .ledger {
    width: 100%;
    overflow-x: auto;
  }
  .led-head,
  .led-row {
    display: grid;
    grid-template-columns:
      3.5ch
      minmax(11ch, max-content)
      minmax(7ch, 1fr)
      minmax(7ch, 1fr)
      minmax(8ch, 1.4fr)
      minmax(16ch, max-content);
    align-items: center;
    column-gap: var(--space-base);
  }
  .led-head {
    position: relative;
    min-height: var(--lh);
    padding-bottom: var(--space-tight);
    margin-bottom: var(--space-snug);
  }
  /* Running head label, editorial serif, sits above the seq column (§6.7). role=
     presentation so it doesn't break the role=row required-children structure. */
  .led-label {
    position: absolute;
    top: calc(-1 * var(--space-base));
    left: 0;
    font-family: var(--font-display);
    font-optical-sizing: auto;
    font-variation-settings: 'opsz' 18, 'SOFT' 8, 'WONK' 0;
    font-weight: 540;
    font-size: var(--text-micro);
    letter-spacing: 0.06em;
    color: var(--faint);
  }
  .led-head span:not(.led-label) {
    font-family: var(--font-ui);
    font-size: var(--text-micro);
    line-height: var(--lh-micro);
    letter-spacing: 0.02em;
    text-transform: uppercase;
    color: var(--faint);
  }

  .led-row {
    position: relative;
    min-height: var(--lh);
    padding-block: var(--space-hair);
    /* leading needle gutter; transparent unless the chain breaks here */
    box-shadow: inset 2px 0 0 0 transparent;
    transition: background-color var(--dur-1) var(--ease-standard);
  }
  .led-row:hover { background: var(--paper-3); }
  /* §6.7 keyboard reach: an instant inset --ring on the focused row. Offset is negative
     so the ring tracks inside the full-width ledger grid, matching the row hover. */
  .led-row:focus-visible {
    outline: 2px solid var(--ring);
    outline-offset: -2px;
  }
  /* Tamper row: a --red left edge (the needle gutter), never a red fill (§6.7). */
  .led-row--broken { box-shadow: inset 2px 0 0 0 var(--red); }

  /* Mono data columns: paths/hashes/counts (§3, §5.4, §5.6). */
  .col-seq {
    font-family: var(--font-data);
    font-size: var(--text-data);
    color: var(--muted);
    text-align: right;
  }
  .col-ts {
    font-family: var(--font-data);
    font-size: var(--text-data);
    color: var(--muted);
    white-space: nowrap;
  }
  .col-actor {
    font-family: var(--font-ui);
    font-size: var(--text-body);
    color: var(--ink);
  }
  .col-artifact {
    font-family: var(--font-data);
    font-size: var(--text-data);
    color: var(--faint);
    word-break: break-all;
  }

  /* ── Hash cell (§5.4 + §6.7) — short catalog form + copy button at rest; the full
        sha256 fades in inline on row hover/focus (opacity only, --dur-2 — no layout
        shift, no width animation), replacing the mouse-only title tooltip. */
  .col-hash {
    display: inline-flex;
    align-items: center;
    gap: var(--space-tight);
  }
  /* Anchors the reveal to the short hash's box so the full-hash overlay never covers the
     copy button (which sits to its right). */
  .hash-wrap {
    position: relative;
    display: inline-flex;
  }
  .hash-short {
    font-family: var(--font-data);
    font-size: var(--text-data);
    color: var(--faint);
    white-space: nowrap;
    user-select: all;
    cursor: text;
  }
  .hash-copy {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    width: var(--space-wide);
    height: var(--space-wide);
    flex: none;
    padding: 0;
    background: none;
    border: none;
    color: var(--faint);
    cursor: pointer;
    border-radius: var(--r-1);
    transition: color var(--dur-1) var(--ease-standard);
  }
  .hash-copy:hover { color: var(--accent); }
  /* The full hash: an overlay anchored to the short hash's right edge, revealed via opacity
     so no column re-flows. Keyboard users reach it through the focusable row (:focus-within). */
  .hash-full {
    position: absolute;
    top: 50%;
    right: 0;
    transform: translateY(-50%);
    z-index: 3;
    opacity: 0;
    pointer-events: none;
    padding: var(--space-hair) var(--space-snug);
    background: var(--paper-3);
    border: 1px solid var(--line);
    border-radius: var(--r-2);
    box-shadow: var(--shadow-2);
    font-family: var(--font-data);
    font-size: var(--text-data);
    color: var(--muted);
    white-space: nowrap;
    user-select: all;
    transition: opacity var(--dur-2) var(--ease-standard);
  }
  .led-row:hover .hash-full,
  .led-row:focus-within .hash-full {
    opacity: 1;
    pointer-events: auto;
  }

  /* ── Action — a small reading (faint dot + word), not a pill (§6.7). Space Grotesk;
        the action is not a verdict, so it carries no verdict hue unless its own row is
        the tamper break. */
  .action {
    display: inline-flex;
    align-items: center;
    gap: var(--space-snug);
    font-family: var(--font-ui);
    font-size: var(--text-label);
    letter-spacing: 0.02em;
    color: var(--muted);
  }
  .action-dot {
    width: 6px;
    height: 6px;
    border-radius: 50%;
    flex: none;
    background: var(--faint);
  }
  .action--broken { color: var(--red); }
  .action--broken .action-dot { background: var(--red); }
  .legacy-policy-detail {
    display: block;
    margin-top: var(--space-hair);
    font-family: var(--font-ui);
    font-size: var(--text-micro);
    line-height: var(--lh-body);
    color: var(--faint);
  }
</style>
