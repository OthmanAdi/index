<script lang="ts">
  import { scanStore } from '$lib/stores/scan.svelte';
  import type { ScanDiscoveryReport } from '$lib/types';

  type RootProbe = ScanDiscoveryReport['roots'][number];
  type InstallProbe = ScanDiscoveryReport['installProbes'][number];
  type ProjectRootProbe = ScanDiscoveryReport['projectRoots'][number];

  const s = scanStore;

  const report = $derived(s.discoveryReport);
  const filesFound = $derived(
    report?.roots.reduce((total, probe) => total + probe.filesFound, 0) ?? 0,
  );
  const safelySkipped = $derived(
    report?.roots.reduce((total, probe) => total + probe.rejected, 0) ?? 0,
  );
  const detectedAgents = $derived.by(() => {
    const ids = new Set(
      report?.installProbes
        .filter((probe) => probe.exists)
        .map((probe) => probe.agentId) ?? [],
    );
    return ids.size;
  });

  function handleToggle(event: Event) {
    const details = event.currentTarget as HTMLDetailsElement;
    if (details.open) void s.loadDiscovery();
  }

  function rootStatus(probe: RootProbe): { label: string; problem: boolean } {
    if (!probe.exists) return { label: 'NOT FOUND', problem: false };
    if (!probe.readable) return { label: 'UNREADABLE', problem: true };
    if (!probe.complete || probe.errors.length > 0) return { label: 'PARTIAL', problem: true };
    if (probe.filesFound === 0) return { label: 'EMPTY', problem: false };
    return { label: 'COMPLETE', problem: false };
  }

  function projectRootStatus(probe: ProjectRootProbe): { label: string; problem: boolean } {
    if (!probe.exists) return { label: 'UNAVAILABLE', problem: true };
    if (!probe.readable) return { label: 'UNREADABLE', problem: true };
    if (!probe.complete || probe.errors.length > 0) return { label: 'PARTIAL', problem: true };
    return { label: 'READY', problem: false };
  }

  function installStatus(probe: InstallProbe): { label: string; problem: boolean } {
    if (!probe.exists) return { label: 'NOT FOUND', problem: false };
    if (!probe.readable) return { label: 'UNREADABLE', problem: true };
    return { label: 'DETECTED', problem: false };
  }

  function shortCommit(commit: string): string {
    return commit.length > 12 ? commit.slice(0, 12) : commit;
  }
</script>

<details class="coverage-shell" ontoggle={handleToggle}>
  <summary class="coverage-trigger">
    <span class="trigger-main">
      <span class="trigger-title">Locations</span>
      <span class="trigger-copy">See exactly where this machine was checked</span>
    </span>
    <span class="trigger-meta tnum">
      {#if report}
        {report.projectRoots.length.toLocaleString()} project roots ·
        {report.roots.length.toLocaleString()} location checks ·
        {filesFound.toLocaleString()} file matches
      {:else if s.discoveryLoading}
        LOADING
      {:else}
        NOT PROBED
      {/if}
    </span>
    <span class="disclosure" aria-hidden="true">+</span>
  </summary>

  <div class="coverage-body">
    <div class="privacy-note">
      <strong>Local and read-only.</strong>
      INDEX checks registered agent locations and bounded project roots. It does not crawl the
      drive, upload paths, or upload file contents.
    </div>

    {#if s.discoveryLoading && !report}
      <div class="coverage-state" aria-live="polite">Reading registered locations…</div>
    {:else if s.discoveryError && !report}
      <div class="coverage-state coverage-state--error" role="alert">
        <p>{s.discoveryError}</p>
        <button class="btn btn-ghost retry" onclick={() => s.loadDiscovery(true)}>Try again</button>
      </div>
    {:else if report}
      {#if s.discoveryError}
        <div class="refresh-error" role="alert">
          <span>
            {s.discoveryError}
            {report.complete
              ? ' The last complete report remains below.'
              : ' The last partial report remains below.'}
          </span>
          <button class="btn btn-ghost retry" onclick={() => s.loadDiscovery(true)}>Retry</button>
        </div>
      {/if}

      <div class="report-summary tnum">
        <span>{report.complete ? 'COMPLETE REPORT' : 'PARTIAL REPORT'}</span>
        {#if report.isolationActive}
          <span>HERMETIC PROOF ACTIVE</span>
        {/if}
        <span>{detectedAgents.toLocaleString()} agents detected independently</span>
        <span>{safelySkipped.toLocaleString()} candidates skipped safely</span>
        <span>registry v{report.registryVersion}</span>
        <span title={report.upstreamCommit}>source {shortCommit(report.upstreamCommit)}</span>
      </div>

      {#if report.historyErrors.length > 0}
        <div class="history-warning" role="status">
          <strong>Project-root history is partial.</strong>
          <span>Some recent project locations could not be recovered. Retry Locations after checking local file access.</span>
          <ul class="errors">
            {#each report.historyErrors.slice(0, 5) as error, index (`${index}:${error}`)}
              <li>{error}</li>
            {/each}
          </ul>
        </div>
      {/if}

      <details class="report-section" open>
        <summary>
          <span>Project roots</span>
          <span class="section-count tnum">{report.projectRoots.length.toLocaleString()}</span>
        </summary>
        <div class="section-body">
          {#if report.projectRoots.length === 0}
            <p class="empty-copy">
              No bounded project root was detected. Project locations were not counted as empty.
            </p>
          {:else}
            <ul class="project-list">
              {#each report.projectRoots as root (`${root.origin}:${root.path}`)}
                {@const status = projectRootStatus(root)}
                <li class="project-root">
                  <div class="project-root-head">
                    <span class="path">{root.path}</span>
                    <span class:status--problem={status.problem} class="status">{status.label}</span>
                  </div>
                  <div class="probe-meta">
                    <span>{root.origin}</span>
                    <span>{root.exists ? 'exists' : 'path unavailable'}</span>
                    <span>{root.readable ? 'readable' : root.exists ? 'unreadable' : 'not opened'}</span>
                    <span>{root.complete ? 'complete' : 'incomplete'}</span>
                  </div>
                  {#if root.errors.length > 0}
                    <ul class="errors">
                      {#each root.errors as error, index (`${index}:${error}`)}
                        <li>{error}</li>
                      {/each}
                    </ul>
                  {:else if !root.complete}
                    <p class="safe-skip">
                      This configured project root was not fully available to this scan.
                    </p>
                  {/if}
                </li>
              {/each}
            </ul>
          {/if}
        </div>
      </details>

      <details class="report-section">
        <summary>
          <span>Independent agent evidence</span>
          <span class="section-count tnum">{report.installProbes.length.toLocaleString()} probes</span>
        </summary>
        <div class="section-body probe-list">
          {#if report.installProbes.length === 0}
            <p class="empty-copy">
              No independent installation probe was registered. This is unsupported, not an empty
              agent installation.
            </p>
          {:else}
            {#each report.installProbes as probe, index (`${probe.agentId}:${probe.path}:${index}`)}
              {@const status = installStatus(probe)}
              <article class="probe">
                <div class="probe-head">
                  <span class="agent-name">{probe.agentName}</span>
                  <span class:status--problem={status.problem} class="status">{status.label}</span>
                </div>
                <div class="path">{probe.path}</div>
                <div class="probe-meta">
                  <span>{probe.origin}</span>
                  <span>{probe.exists ? 'exists' : 'path absent'}</span>
                  <span>{probe.readable ? 'readable' : probe.exists ? 'not readable' : 'not opened'}</span>
                </div>
              </article>
            {/each}
          {/if}
        </div>
      </details>

      <details class="report-section">
        <summary>
          <span>Location checks</span>
          <span class="section-count tnum">{report.roots.length.toLocaleString()}</span>
        </summary>
        <div class="section-body probe-list">
          <p class="location-check-copy">
            A separate location check runs for each registered agent/artifact pattern, so multiple
            checks can target one project root. File matches may also repeat the same physical file
            across checks.
          </p>
          {#if report.roots.length === 0}
            <p class="empty-copy">
              No registered location checks resolved on this machine. Nothing was reported as empty
              or scanned.
            </p>
          {:else}
            {#each report.roots as probe (`${probe.agentId}:${probe.scope}:${probe.pattern}`)}
              {@const status = rootStatus(probe)}
              <article class="probe">
                <div class="probe-head">
                  <span class="agent-name">{probe.agentName}</span>
                  <span class:status--problem={status.problem} class="status">{status.label}</span>
                </div>
                <div class="path">{probe.root}</div>
                <div class="pattern" title={probe.pattern}>{probe.pattern}</div>
                <div class="probe-meta tnum">
                  <span>{probe.scope}</span>
                  <span>{probe.origin}</span>
                  <span>{probe.shared ? 'shared root' : 'agent root'}</span>
                  <span>{probe.installed ? 'agent evidence found' : 'no agent evidence'}</span>
                  <span>{probe.exists ? 'exists' : 'path absent'}</span>
                  <span>{probe.readable ? 'readable' : probe.exists ? 'unreadable' : 'not opened'}</span>
                  <span>{probe.filesFound.toLocaleString()} file matches</span>
                  <span>{probe.complete ? 'complete' : 'incomplete'}</span>
                </div>
                {#if probe.rejected > 0}
                  <p class="safe-skip">
                    {probe.rejected.toLocaleString()} alias, reparse, or outside-root
                    {probe.rejected === 1 ? 'candidate was' : 'candidates were'} skipped safely.
                    These are deduplication and containment decisions, not scan failures.
                  </p>
                {/if}
                {#if probe.errors.length > 0}
                  <ul class="errors">
                    {#each probe.errors as error, index (`${index}:${error}`)}
                      <li>{error}</li>
                    {/each}
                  </ul>
                {/if}
              </article>
            {/each}
          {/if}
        </div>
      </details>

      <dl class="state-key">
        <div>
          <dt>Empty</dt>
          <dd>The path exists and is readable, but no matching files were found.</dd>
        </div>
        <div>
          <dt>Unreadable</dt>
          <dd>The path exists, but INDEX could not read it.</dd>
        </div>
        <div>
          <dt>Unsupported</dt>
          <dd>No registered location or reader exists, so it is not emitted as an empty probe.</dd>
        </div>
        <div>
          <dt>Not probed</dt>
          <dd>The coverage report has not loaded, or a platform location could not resolve.</dd>
        </div>
      </dl>

      <p class="platform-note">
        Windows paths above reflect this machine. macOS path coverage is registry-defined and
        fixture-tested only in this release; a packaged macOS runtime has not been validated.
      </p>
    {:else}
      <div class="coverage-state">
        Location coverage has not been probed. Close and reopen Locations to try again.
      </div>
    {/if}
  </div>
</details>

<style>
  .coverage-shell {
    margin-bottom: var(--space-base);
    background: var(--paper-2);
    border: 1px solid var(--line);
    border-radius: var(--r-3);
    box-shadow: var(--shadow-1);
  }

  .coverage-trigger,
  .report-section > summary {
    cursor: pointer;
    list-style: none;
  }
  .coverage-trigger::-webkit-details-marker,
  .report-section > summary::-webkit-details-marker {
    display: none;
  }

  .coverage-trigger {
    min-height: 44px;
    display: flex;
    align-items: center;
    gap: var(--space-base);
    padding: var(--space-snug) var(--space-base);
  }
  .coverage-trigger:focus-visible,
  .report-section > summary:focus-visible {
    outline: 2px solid var(--ring);
    outline-offset: 2px;
  }
  .trigger-main {
    min-width: 0;
    display: flex;
    align-items: baseline;
    flex-wrap: wrap;
    gap: var(--space-snug);
  }
  .trigger-title {
    font-weight: 600;
    color: var(--ink);
  }
  .trigger-copy {
    color: var(--muted);
    font-size: var(--text-label);
    text-wrap: pretty;
  }
  .trigger-meta {
    margin-left: auto;
    color: var(--faint);
    font-family: var(--font-data);
    font-size: var(--text-micro);
    text-align: right;
    text-wrap: balance;
  }
  .disclosure {
    width: 1.25rem;
    flex: none;
    color: var(--faint);
    font-family: var(--font-data);
    text-align: center;
    transition: transform var(--dur-2) var(--ease-standard);
  }
  .coverage-shell[open] > .coverage-trigger .disclosure {
    transform: rotate(45deg);
  }

  .coverage-body {
    display: flex;
    flex-direction: column;
    gap: var(--space-base);
    padding: 0 var(--space-base) var(--space-base);
    border-top: 1px solid var(--line);
  }
  .privacy-note {
    padding-top: var(--space-base);
    color: var(--muted);
    font-size: var(--text-body);
    text-wrap: pretty;
  }
  .privacy-note strong {
    color: var(--ink);
  }

  .coverage-state {
    padding: var(--space-wide) var(--space-base);
    color: var(--muted);
    text-align: center;
  }
  .coverage-state p {
    margin: 0;
  }
  .coverage-state--error {
    color: var(--red);
  }
  .retry {
    min-height: 40px;
    margin-top: var(--space-base);
  }
  .refresh-error {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-base);
    padding: var(--space-snug) var(--space-base);
    color: var(--red);
    background: var(--red-wash);
    border-left: 2px solid var(--red);
    border-radius: var(--r-2);
    font-size: var(--text-label);
  }

  .report-summary {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-tight) var(--space-base);
    color: var(--faint);
    font-family: var(--font-data);
    font-size: var(--text-micro);
  }
  .report-summary span:not(:last-child)::after {
    content: ' ·';
    color: var(--line-strong);
  }
  .history-warning {
    padding: var(--space-snug) var(--space-base);
    color: var(--muted);
    background: var(--gold-wash);
    border-left: 2px solid var(--gold);
    border-radius: var(--r-2);
    font-size: var(--text-label);
  }
  .history-warning strong,
  .history-warning span {
    display: block;
  }
  .history-warning strong {
    color: var(--ink);
    margin-bottom: var(--space-hair);
  }

  .report-section {
    border-top: 1px solid var(--line);
  }
  .report-section > summary {
    min-height: 44px;
    display: flex;
    align-items: center;
    gap: var(--space-base);
    color: var(--ink);
    font-size: var(--text-label);
    font-weight: 600;
    letter-spacing: 0.02em;
  }
  .report-section > summary::before {
    content: '+';
    width: 1rem;
    color: var(--faint);
    font-family: var(--font-data);
    text-align: center;
    transition: transform var(--dur-2) var(--ease-standard);
  }
  .report-section[open] > summary::before {
    transform: rotate(45deg);
  }
  .section-count {
    margin-left: auto;
    color: var(--faint);
    font-family: var(--font-data);
    font-size: var(--text-micro);
    font-weight: 400;
  }
  .section-body {
    padding: 0 0 var(--space-base) calc(1rem + var(--space-base));
  }

  .project-list,
  .errors {
    margin: 0;
    padding: 0;
    list-style: none;
  }
  .project-list {
    display: flex;
    flex-direction: column;
    gap: var(--space-snug);
  }
  .project-root {
    min-width: 0;
    padding: var(--space-snug);
    background: var(--paper-1);
    border: 1px solid var(--line);
    border-radius: var(--r-2);
  }
  .project-root-head {
    display: flex;
    align-items: baseline;
    gap: var(--space-base);
  }
  .project-root-head .status {
    margin-left: auto;
  }

  .probe-list {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 25rem), 1fr));
    gap: var(--space-snug);
  }
  .probe {
    min-width: 0;
    padding: var(--space-base);
    background: var(--paper-1);
    border: 1px solid var(--line);
    border-radius: var(--r-2);
  }
  .probe-head {
    display: flex;
    align-items: baseline;
    gap: var(--space-base);
    margin-bottom: var(--space-tight);
  }
  .agent-name {
    min-width: 0;
    color: var(--ink);
    font-weight: 600;
    text-wrap: pretty;
  }
  .status {
    margin-left: auto;
    flex: none;
    color: var(--muted);
    font-family: var(--font-data);
    font-size: var(--text-micro);
    letter-spacing: 0.03em;
  }
  .status--problem {
    color: var(--red);
  }
  .path,
  .pattern {
    color: var(--muted);
    font-family: var(--font-data);
    font-size: var(--text-data);
    overflow-wrap: anywhere;
  }
  .pattern {
    margin-top: var(--space-tight);
    color: var(--faint);
    font-size: var(--text-micro);
  }
  .probe-meta {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-hair) var(--space-snug);
    margin-top: var(--space-snug);
    color: var(--faint);
    font-family: var(--font-data);
    font-size: var(--text-micro);
  }
  .probe-meta span:not(:last-child)::after {
    content: ' ·';
    color: var(--line-strong);
  }
  .safe-skip {
    margin: var(--space-snug) 0 0;
    color: var(--muted);
    font-size: var(--text-label);
    text-wrap: pretty;
  }
  .location-check-copy {
    grid-column: 1 / -1;
    margin: 0;
    color: var(--muted);
    font-size: var(--text-label);
    text-wrap: pretty;
  }
  .errors {
    display: flex;
    flex-direction: column;
    gap: var(--space-tight);
    margin-top: var(--space-snug);
    color: var(--red);
    font-family: var(--font-data);
    font-size: var(--text-micro);
  }
  .errors li {
    overflow-wrap: anywhere;
  }

  .empty-copy {
    margin: 0;
    color: var(--muted);
    text-wrap: pretty;
  }
  .state-key {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 14rem), 1fr));
    gap: var(--space-snug) var(--space-base);
    margin: 0;
    padding-top: var(--space-base);
    border-top: 1px solid var(--line);
  }
  .state-key div {
    min-width: 0;
  }
  .state-key dt {
    color: var(--ink);
    font-size: var(--text-label);
    font-weight: 600;
  }
  .state-key dd {
    margin: var(--space-hair) 0 0;
    color: var(--faint);
    font-size: var(--text-micro);
    text-wrap: pretty;
  }
  .platform-note {
    margin: 0;
    color: var(--faint);
    font-size: var(--text-micro);
    text-wrap: pretty;
  }

  @media (max-width: 36rem) {
    .coverage-trigger {
      align-items: flex-start;
      flex-wrap: wrap;
    }
    .trigger-main {
      flex: 1 1 calc(100% - 2rem);
      flex-direction: column;
      align-items: flex-start;
      gap: var(--space-hair);
    }
    .trigger-meta {
      order: 3;
      width: 100%;
      margin-left: 0;
      text-align: left;
    }
    .disclosure {
      margin-left: auto;
    }
    .refresh-error {
      align-items: flex-start;
      flex-direction: column;
      gap: var(--space-snug);
    }
    .section-body {
      padding-left: 0;
    }
  }
</style>
