<script lang="ts">
  // @agent-context: the static INDEX Pro upsell card (free edition). There is no
  // activation here and no entitlement concept: this card only explains what the Pro
  // pillars do and links out. TRUST, the security scan, is the whole free app and is
  // always on. Honest copy: no "any key unlocks", no fake gate. DESIGN.md §6.9 brand-
  // seal styling (gold bracket wordmark + gold PRO pill) is preserved; the only gold
  // in the app lives here, never in the verdict column.
  import Wordmark from './Wordmark.svelte';

  const PRO_URL = 'https://pearly-tower-8b9h.here.now/#index';

  const features: { name: string; desc: string }[] = [
    { name: 'Govern', desc: 'team policy with a tamper-evident audit log' },
    { name: 'Precision', desc: 'the minimal vetted skill set for a task' },
    { name: 'Observe', desc: 'which installed skills actually fire' },
  ];
</script>

<section class="upsell" aria-label="INDEX Pro">
  <div class="panel seal field-ruling">
    <!-- DESIGN.md §6.9 brand-seal: the gold-bracket wordmark + a gold PRO pill
         (a --r-2 rect on --gold-wash, never a capsule, never amber). -->
    <div class="toprow">
      <Wordmark variant="seal" />
      <span class="pro" aria-hidden="true">
        <span class="lock">&#128274;</span>
        PRO
      </span>
    </div>

    <h2 class="title">INDEX Pro</h2>
    <p class="lede">
      Trust, the security scan, is free and always on. Three more pillars ship in INDEX Pro,
      for teams that need to govern a fleet:
    </p>

    <!-- @agent-context: feature rows are hairline-ruled list items (§5.1), strokes only,
         never a colored fill. Keyed by index to avoid each_key_duplicate. -->
    <ul class="features">
      {#each features as f, i (i)}
        <li class="rule">
          <span class="fname">{f.name}</span>
          <span class="fdesc">{f.desc}</span>
        </li>
      {/each}
    </ul>

    <a class="btn btn-primary learn" href={PRO_URL} target="_blank" rel="noreferrer noopener">
      Learn about INDEX Pro
    </a>
  </div>
</section>

<style>
  /* @agent-context: §6.9 the brand-seal upsell. Centered, --paper-2 panel at the
     --r-4 max radius. The only place gold appears at scale; no verdict hues here, and
     gold + amber never coexist. Token-only: no raw hex, no GitHub palette. */
  .upsell {
    display: flex;
    justify-content: center;
    padding: var(--space-bay) 0 var(--space-section);
  }
  .panel.seal {
    width: 100%;
    max-width: 40rem;
    border-radius: var(--r-4);                 /* largest container, never exceed --r-4 */
    padding: var(--space-wide) var(--space-wide) var(--space-roomy);
    text-align: left;
  }

  .toprow {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-base);
    margin-bottom: var(--space-roomy);
    color: var(--ink);                         /* the seal wordmark word inherits ink */
  }

  /* PRO pill — a --r-2 rect, --gold text on --gold-wash. Static, no interactive
     states (§6.9). Never a capsule, never amber. */
  .pro {
    display: inline-flex;
    align-items: center;
    gap: var(--space-tight);
    font-family: var(--font-ui);
    font-size: var(--text-label);
    font-weight: 600;
    letter-spacing: 0.06em;
    color: var(--gold);
    background: var(--gold-wash);
    border-radius: var(--r-2);                 /* rect, not a capsule */
    padding: var(--space-hair) var(--space-snug);
  }
  .lock {
    font-size: var(--text-label);
    line-height: 1;
    color: var(--gold);                        /* the lock glyph is gold (§6.9) */
  }

  /* View title — Fraunces (the editorial serif earns its place on a title). */
  .title {
    margin: 0 0 var(--space-snug);
    font-family: var(--font-display);
    font-optical-sizing: auto;
    font-variation-settings: 'opsz' 36, 'SOFT' 8, 'WONK' 0;
    font-weight: 540;
    font-size: var(--text-section);
    line-height: var(--lh-section);
    letter-spacing: 0;
    color: var(--ink);
  }

  .lede {
    margin: 0 0 var(--space-roomy);
    font-size: var(--text-body);
    line-height: var(--lh-body);
    color: var(--muted);
    max-width: var(--measure);
  }

  /* Feature rows — hairline-ruled list items (.rule supplies the bottom hairline). */
  .features {
    list-style: none;
    margin: 0 0 var(--space-roomy);
    padding: 0;
  }
  .features li {
    position: relative;
    display: flex;
    align-items: baseline;
    gap: var(--space-base);
    padding: var(--space-snug) 0 var(--space-snug) var(--space-base);
  }
  .fname {
    flex: none;
    min-width: 6rem;
    font-family: var(--font-ui);
    font-size: var(--text-body);
    font-weight: 540;
    color: var(--ink);
  }
  .fdesc {
    font-family: var(--font-ui);
    font-size: var(--text-body);
    line-height: var(--lh-body);
    color: var(--muted);
  }

  /* Primary action (§6.1 primary button), rendered as a link out to the Pro page. */
  .learn {
    display: inline-flex;
    align-items: center;
    white-space: nowrap;
    text-decoration: none;
  }
</style>
