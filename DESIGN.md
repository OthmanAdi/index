# INDEX Design Language

This is the single locked design system for INDEX. It is the source of truth: a linter validates against it and other agents build from it. Honor it exactly. The data model and IPC stay as they are; this document replaces the entire visual language, which is currently a pixel-faithful GitHub-dark clone (`#0d1117` / `#161b22` / `#30363d` / `#58a6ff`, `ui-monospace` as the only font, flat 6px rects, 999px pills) that reads as AI-generated.

Stack: Tauri v2 + SvelteKit (Svelte 5 runes) + Tailwind v4. Dark theme ships first. A light "paper / ledger" theme is noted as future and is out of scope for this revision.

House rule for all prose in this file and in the product: no em-dash and no hyphen-as-pause. Use commas, colons, parentheses, or words. Compound hyphens (well-architected, tamper-evident) are fine. Code blocks and CLI flags are exempt.

---

## 1. Identity and Metaphor

INDEX is the instrument-grade ledger of record for agent skills: the authoritative index that tells a security lead, in a single glance, which auto-loaded skills, hooks, commands, rules, and configs are safe to run on a fleet, and then holds the line as policy, precision, and proof. It reads like a cross between a financial tear-sheet, a card-catalog drawer, and a calibrated lab instrument: near-monochrome warm-graphite chrome that stays quiet until a verdict demands attention, hairline ruling that organizes dense data the way ledger paper does, and tabular figures that line up so totals can be trusted. A verdict is a reading, the audit trail is a ledger, and INDEX itself is the record: every skill on the fleet has a call number, a current reading, and a tamper-evident history. The posture is calm but alert, archival but live. It never performs, it reports. The CISO does not want a dashboard that feels designed, they want an instrument that feels correct, and INDEX earns that trust by looking like a measurement, not a marketing surface.

### Audience and use case

Security, platform, and engineering leads accountable to a CISO. Technical, skeptical, they live in terminals and dashboards. The core job: answer "which auto-loaded agent skills are safe to run on my fleet."

### Scope of this edition

This free edition is **TRUST**: a static security scan over the raw bytes of every skill, hook, command, rule, and config across 50+ agents. Each artifact gets a reading: red, amber, green, or not-scanned. The scan runs locally and nothing leaves the machine. Team and workflow pillars (Govern, Precision, Observe) ship in INDEX Pro and are out of scope for this document.

### Tone

Technical, austere, instrument-grade, with an editorial-authority layer. Not playful, not soft.

### The five design principles (locked)

**Principle 1: Color is signal.** The chrome is near-monochrome warm-graphite ink (very low chroma, warm-neutral hue ~70 to 95, never blue-tinted). Saturated color is reserved for meaning only: verdicts (red / amber / green / neutral), the brand accent, agent-identity dots. Stated so a developer can enforce it in review: chrome is ink, color is meaning. If a pixel is colored, it must be answering a question. A reviewer rejects any decorative use of saturated color (gradients for mood, colored card fills, colored section dividers, accent headings). If you cannot name the question a color answers, remove it and use the ink ramp.

**Principle 2: Three type voices.** Display is the editorial serif Fraunces (variable: wordmark, view titles, big numeric readings) used with restraint (low WONK and SOFT, optical sizing). UI and body is the technical grotesque Space Grotesk (labels, buttons, descriptions, nav). Data is the mono Spline Sans Mono (paths, sha256 hashes, code snippets, token counts, tabular figures). Mono only where it earns its place. This kills the all-mono AI smell. System fallbacks are provided.

**Principle 3: Brand is separable from every verdict.** The brand accent must be visually separable from all three verdict hues, so a brand link is never confused with a verdict. Verdicts own red (~25), amber (~70), green (~145). The clean gap is blue-violet: the brand accent is a confident indigo with a violet lean, deeper and more saturated and more violet than GitHub sky-blue, around `oklch(66% 0.15 274)`. Hue math confirms this: 274 sits 111 to 129 degrees from every verdict anchor, so a brand link can never read as a reading. A second brand color, brass / gold around `oklch(80% 0.11 85)`, is reserved only for Pro / premium / brand-seal contexts (the lock, the PRO pill, the wordmark mark). Gold sits only 15 degrees from amber on the hue ring, which is exactly why it is quarantined to brand and seal contexts and physically never rendered in the verdict column.

**Principle 4: Structure via hairlines and ledger ruling.** Structure comes from 1px hairlines and a subtle ledger / graph-paper ruling motif, not heavy boxes. Tabular numerals everywhere data appears. Elevation via layered hairlines plus minimal shadow, not heavy blur. Restrained radius scale for an instrument feel (about 2 / 4 / 6 / 10px, small by default). Strict 4pt spacing scale with semantic names.

**Principle 5: Calm but alert.** Motion is fast, purposeful, eased. Transform and opacity only, named easings, `prefers-reduced-motion` respected. Focus rings appear instantly at >= 3:1 contrast.

---

## 2. Design Tokens

All colors are OKLCH, exposed as named CSS custom properties. Reference by token, never hardcode a hex or an OKLCH literal in a component. The block below is the shippable artifact: paste it into `src/app.css` (after `@import 'tailwindcss';`) to replace the current `:root`. The hex comment beside each token is the verified 8-bit sRGB rendering, present for review only, not for use.

The hue chrome is locked to 90 to 95 (warm graphite). No surface, line, or text token is blue-tinted. The only cool token outside brand and agents is `--neutral` (hue 250), and that coolness is the signal: it reads as "no reading / not scanned," visually distinct from the warm chrome so an unscanned item never blends into the background.

A future light "paper / ledger" theme would ship through a semantic-alias token layer (role tokens such as `--surface-1` or `--text-primary` aliased onto these primitives, swapped per theme) so components never change, and it is explicitly out of scope for this revision.

```css
:root {
  color-scheme: dark;

  /* ── TYPE VOICE TOKENS — reference by token, never hardcode a family ──────── */
  /* Variable family names ('… Variable') are the @fontsource face names; the
     variable axes (opsz/SOFT/WONK on Fraunces) only resolve under these names. */
  --font-display: 'Fraunces Variable', 'Fraunces', ui-serif, Georgia, Cambria,
                  'Times New Roman', Times, serif;            /* wordmark, view titles, big numeric readings */
  --font-ui:      'Space Grotesk Variable', 'Space Grotesk', ui-sans-serif,
                  system-ui, -apple-system, 'Segoe UI', Roboto, Helvetica, Arial,
                  sans-serif;                                  /* labels, buttons, nav, descriptions */
  --font-data:    'Spline Sans Mono Variable', 'Spline Sans Mono', ui-monospace,
                  'SF Mono', 'SFMono-Regular', Menlo, Consolas, 'Liberation Mono',
                  'Courier New', monospace;                    /* paths, sha256, code, token counts */
  --num: 'tnum' 1, 'lnum' 1;   /* tabular + lining numerals wherever data appears */

  /* ── SURFACES — warm graphite, very low chroma, never blue (hue ~90) ──────── */
  --paper-0:      oklch(12.5% 0.006 90);   /* #070605  deepest canvas            */
  --paper-1:      oklch(16.5% 0.006 90);   /* #0f0e0b  app body / base panel     */
  --paper-2:      oklch(20.5% 0.007 90);   /* #181714  cards, ledger rows        */
  --paper-3:      oklch(25.0% 0.008 92);   /* #23221d  raised panel / popover / menu */
  --line:         oklch(32.0% 0.008 92);   /* #34332e  1px hairline (decorative rule, WCAG 1.4.11 exempt) */
  --line-strong:  oklch(48.5% 0.010 92);   /* #615f59  meaningful divider / graph rule (3.02:1 vs paper-1) */

  /* ── TEXT — on the paper surfaces ─────────────────────────────────────────── */
  --ink:    oklch(94.0% 0.004 95);   /* #ecebe8  primary   (16.2:1 on paper-1)   */
  --muted:  oklch(76.0% 0.006 92);   /* #b2b1ad  secondary (8.99:1 on paper-1)   */
  --faint:  oklch(62.0% 0.007 92);   /* #878681  tertiary / labels (5.29:1 on paper-1, UI threshold) */

  /* ── BRAND — indigo-violet (hue 274, 111° clear of every verdict) ─────────── */
  --accent:        oklch(66.0% 0.150 274);  /* #7788ed  link / primary action (6.00:1 on paper-1) */
  --accent-hover:  oklch(73.0% 0.130 274);  /* #8fa1f9  hover (in-gamut)        */
  --accent-wash:   oklch(30.0% 0.060 274);  /* #252b4c  subtle fill behind brand chips */
  --ring:          oklch(72.0% 0.140 274);  /* #8a9cfc  focus ring (7.58:1 vs paper-1, instant) */

  /* ── BRAND GOLD / BRASS — Pro / premium / seal ONLY (never in verdict column) ─ */
  --gold:       oklch(80.0% 0.110 85);   /* #deb866  lock, PRO pill, wordmark mark (10.25:1 on paper-1) */
  --gold-wash:  oklch(34.0% 0.050 80);   /* #463518  gold chip fill              */

  /* ── VERDICTS — a reading is red / amber / green / neutral ────────────────── */
  /* RED — danger / fail (hue 25). Data-model VerdictLevel key: "red". */
  --red:        oklch(69.0% 0.175 25);   /* #f56762  solid fg (6.43:1 on paper-1) */
  --red-line:   oklch(53.0% 0.150 25);   /* #b2403d  border   (3.40:1 vs paper-1) */
  --red-wash:   oklch(28.5% 0.075 25);   /* #491816  bg tint  (red on it = 4.91:1) */

  /* AMBER — warn / review (hue 70). Data-model VerdictLevel key: "yellow". */
  --amber:      oklch(80.0% 0.150 70);   /* #faab3f  solid fg (10.08:1 on paper-1) */
  --amber-line: oklch(62.0% 0.130 70);   /* #b77610  border   (5.16:1 vs paper-1) */
  --amber-wash: oklch(32.0% 0.060 65);   /* #482c0d  bg tint  (amber on it = 6.68:1) */

  /* GREEN — pass / safe (hue 150). Data-model VerdictLevel key: "green". */
  --green:      oklch(76.0% 0.140 150);  /* #68ca80  solid fg (9.51:1 on paper-1) */
  --green-line: oklch(58.0% 0.115 150);  /* #418d55  border   (4.75:1 vs paper-1) */
  --green-wash: oklch(30.0% 0.060 150);  /* #14361d  bg tint  (green on it = 6.57:1) */

  /* NEUTRAL — not-scanned / no reading (low-chroma, hue 250 = "absence of signal").
     Data-model VerdictLevel key: "not-scanned". */
  --neutral:      oklch(72.0% 0.012 250); /* #9fa5ac  solid fg (7.77:1 on paper-1) */
  --neutral-line: oklch(50.0% 0.012 250); /* #5e646a  border   (3.22:1 vs paper-1) */
  --neutral-wash: oklch(28.0% 0.012 250); /* #25292f  bg tint  (neutral on it = 5.88:1) */

  /* ── AGENT IDENTITY DOTS — 6 to 8px provenance markers only, never fills/text.
     Keys match the real agent ids in src-tauri agents/registry.rs and
     src/lib/types/index.ts AGENT_COLORS. Gated by mutual ΔEok >= 0.10 and >= 0.13
     versus brand --accent and --neutral (contrast spec below), all >= 3:1 on
     paper-2. agentColor() fallback for an unknown id = --neutral.
     The cool blues are re-spaced and stratified by lightness so none reads as the
     brand mark or as the not-scanned neutral: codex light cyan, factory-droid pale
     steel-cyan, opencode mid azure, github-copilot deep blue. */
  --agent-claude-code:    oklch(70.0% 0.140 40);   /* #e67d58  warm orange        */
  --agent-cursor:         oklch(77.0% 0.140 310);  /* #d09af7  violet (lighter/pinker than brand) */
  --agent-windsurf:       oklch(75.5% 0.135 182);  /* #02cbb6  teal               */
  --agent-github-copilot: oklch(52.0% 0.100 248);  /* #346d9f  deep blue (low L, clear of brand 274) */
  --agent-codex:          oklch(84.0% 0.130 212);  /* #46e1fc  light cyan         */
  --agent-gemini-cli:     oklch(84.5% 0.060 100);  /* #d5cea1  pale olive         */
  --agent-cline:          oklch(66.0% 0.150 331);  /* #c56dbc  magenta            */
  --agent-continue:       oklch(64.0% 0.117 154);  /* #4aa16b  sea green          */
  --agent-opencode:       oklch(74.0% 0.147 230);  /* #04baf5  azure              */
  --agent-goose:          oklch(76.0% 0.130 126);  /* #9cc060  lime               */
  --agent-amp:            oklch(75.5% 0.145 356);  /* #f686b2  rose               */
  --agent-factory-droid:  oklch(91.0% 0.050 230);  /* #c0e8fd  pale steel-cyan (off neutral 250) */

  /* ── RADIUS — small by default (instrument feel) ──────────────────────────── */
  --r-1: 2px;  --r-2: 4px;  --r-3: 6px;  --r-4: 10px;

  /* ── SPACING — strict 4pt scale with semantic names ───────────────────────── */
  --space-hair: 2px;   --space-tight: 4px;  --space-snug: 8px;   --space-base: 12px;
  --space-roomy: 16px; --space-wide: 24px;  --space-section: 32px; --space-bay: 48px;

  /* ── ELEVATION — layered hairlines + minimal shadow, never heavy blur ─────── */
  --shadow-1: 0 1px 0 0 oklch(0% 0 0 / 0.30);                              /* hairline lift (cards) */
  --shadow-2: 0 1px 0 0 oklch(0% 0 0 / 0.35), 0 4px 12px -4px oklch(0% 0 0 / 0.45); /* popover / menu */
  --shadow-3: 0 1px 0 0 oklch(0% 0 0 / 0.40), 0 8px 24px -6px oklch(0% 0 0 / 0.55); /* modal / overlay */

  /* ── MOTION — fast, purposeful, transform/opacity only ────────────────────── */
  --dur-1: 80ms;   /* state flips: hover, dot, tick */
  --dur-2: 140ms;  /* default UI transition         */
  --dur-3: 220ms;  /* panel/overlay entrance        */
  --ease-standard: cubic-bezier(0.2, 0, 0, 1);     /* enter / settle      */
  --ease-exit:     cubic-bezier(0.4, 0, 1, 1);     /* leave               */
  --ease-snap:     cubic-bezier(0.3, 0, 0.1, 1);   /* instrument tick     */

  /* ── LAYOUT ───────────────────────────────────────────────────────────────── */
  --page-x: 24px;     /* shared horizontal gutter (header, tab bar, every view align to one edge) */
  --measure: 74ch;    /* caps prose width; data (tables, artifact grid) is free to use full width */
  --lh: 24px;         /* ledger row height + graph-paper ruling pitch */
}
```

### Contrast note

All 52 contrast pairs PASS with zero gamut-clipped tokens. Body text >= 4.5:1, UI / large / non-text indicators >= 3:1 (WCAG 2.1, OKLCH to OKLab to linear sRGB via the Ottosson matrices, then relative luminance and contrast). Agent dots are additionally gated by mutual ΔEok >= 0.10 and ΔEok >= 0.13 versus brand `--accent` and `--neutral`, so no dot reads as the brand mark or as the not-scanned verdict. The full table:

```
PAIR                                  RATIO    MIN   RESULT
----------------------------------------------------------------
ink on paper-0 (body)                 16.98    4.5   PASS
ink on paper-1 (body)                 16.19    4.5   PASS
ink on paper-2 (body)                 15.04    4.5   PASS
ink on paper-3 (body)                 13.36    4.5   PASS
muted on paper-0 (body)                9.43    4.5   PASS
muted on paper-1 (body)                8.99    4.5   PASS
muted on paper-2 (body)                8.35    4.5   PASS
faint on paper-0 (UI label)            5.55    3.0   PASS
faint on paper-1 (UI label)            5.29    3.0   PASS
faint on paper-2 (UI label)            4.91    3.0   PASS
accent link on paper-0                 6.29    4.5   PASS
accent link on paper-1                 6.00    4.5   PASS
accent link on paper-2                 5.57    4.5   PASS
accent-hover on paper-1                7.94    4.5   PASS
focus ring vs paper-0 (>=3:1)          7.95    3.0   PASS
focus ring vs paper-1 (>=3:1)          7.58    3.0   PASS
focus ring vs paper-2 (>=3:1)          7.04    3.0   PASS
gold on paper-0                       10.75    4.5   PASS
gold on paper-1                       10.25    4.5   PASS
gold on its wash                       6.26    4.5   PASS
red text on paper-1                    6.43    4.5   PASS
amber text on paper-1                 10.08    4.5   PASS
green text on paper-1                  9.51    4.5   PASS
neutral text on paper-1                7.77    4.5   PASS
red text on paper-2                    5.97    4.5   PASS
amber text on paper-2                  9.36    4.5   PASS
green text on paper-2                  8.83    4.5   PASS
neutral text on paper-2                7.21    4.5   PASS
red on red-wash (chip)                 4.91    4.5   PASS
amber on amber-wash (chip)             6.68    4.5   PASS
green on green-wash (chip)             6.57    4.5   PASS
neutral on neutral-wash (chip)         5.88    4.5   PASS
red-line vs paper-1 (>=3:1)            3.40    3.0   PASS
amber-line vs paper-1 (>=3:1)          5.16    3.0   PASS
green-line vs paper-1 (>=3:1)          4.75    3.0   PASS
neutral-line vs paper-1 (>=3:1)        3.22    3.0   PASS
line-strong vs paper-1 (>=3:1)         3.02    3.0   PASS
dot claude-code vs paper-2             6.36    3.0   PASS
dot cursor vs paper-2                  8.20    3.0   PASS
dot windsurf vs paper-2                8.70    3.0   PASS
dot github-copilot vs paper-2          3.27    3.0   PASS
dot codex vs paper-2                  11.41    3.0   PASS
dot gemini-cli vs paper-2             11.20    3.0   PASS
dot cline vs paper-2                   5.35    3.0   PASS
dot continue vs paper-2                5.61    3.0   PASS
dot opencode vs paper-2                8.00    3.0   PASS
dot goose vs paper-2                   8.62    3.0   PASS
dot amp vs paper-2                     7.66    3.0   PASS
dot factory-droid vs paper-2          13.85    3.0   PASS
faint on paper-3 (UI label)            4.39    3.0   PASS
muted on paper-3 (body)                7.45    4.5   PASS
hollow not-scanned dot ring (neutral inset on paper-2)  7.23    3.0   PASS
----------------------------------------------------------------
ALL 52 PAIRS PASS
```

Decisions that matter for the next wave:

- `--line` is intentionally below 3:1 (about 1.6:1). Pure 1px decorative rules are exempt under WCAG 1.4.11 (non-text contrast applies to indicators that convey state or structure). When a divider must carry meaning (the seismograph / ledger ruling, a focus track), use `--line-strong`, verified at 3.02:1.
- Brand vs verdict separation is structural, not just visual: accent hue 274 is 111 degrees from the nearest verdict anchor, so a brand link can never be mistaken for a red / amber / green reading.
- Gold is role-gated. Despite being 15 degrees from amber in hue, it carries no verdict semantics and never appears in the verdict / reading column, so it cannot collide with an amber warning.
- Agent dots pass contrast and one more gate: every dot is separated by ΔEok (OKLab Euclidean distance) of at least 0.10 from every other dot, and at least 0.13 from both brand `--accent` (oklch 66% 0.15 274) and `--neutral` (oklch 72% 0.012 250). That keeps no dot reading as the brand mark or as the not-scanned verdict. The three cool blues (codex, opencode, github-copilot) and the steel factory-droid are re-spaced and stratified by lightness to clear this, not only by hue.
- `--accent-wash` and the four `*-wash` tokens are background only. Their contrast comes from the text or border drawn on top (the chip pairs verify this). Do not place body text directly on `--accent-wash` without using `--ink`.

---

## 3. Typography

Three deliberate voices. Mono only where it earns its place: paths, hashes, counts, code, tabular figures. This kills the all-mono AI smell.

### Packages (verified from the published @fontsource tarballs, 2026-05-30)

| Voice | Token | Package | Version | `@fontsource` family name | Axes exposed |
|-------|-------|---------|---------|---------------------------|--------------|
| Display | `--font-display` | `@fontsource-variable/fraunces` | 5.2.9 | `'Fraunces Variable'` | `opsz` `wght` `SOFT` `WONK` `ital` |
| UI / body | `--font-ui` | `@fontsource-variable/space-grotesk` | 5.2.10 | `'Space Grotesk Variable'` | `wght` only |
| Data | `--font-data` | `@fontsource-variable/spline-sans-mono` | 5.2.8 | `'Spline Sans Mono Variable'` | `wght` `ital` |

Install (pinned):

```
pnpm add @fontsource-variable/fraunces@5.2.9 @fontsource-variable/space-grotesk@5.2.10 @fontsource-variable/spline-sans-mono@5.2.8
```

### Exact `@import` lines

These must sit at the very top of `src/app.css`, above `@import 'tailwindcss';` (the CSS spec requires `@import` before any other rule). Fraunces has a real gotcha: only the `full.css` build carries every axis (`opsz` + `wght` + `SOFT` + `WONK`) in one woff2. The `index.css` / `wght.css` builds load a weight-only instance, and `font-variation-settings: 'opsz' / 'SOFT' / 'WONK'` will silently have no effect. INDEX drives opsz and SOFT and WONK, so it must use `full.css`.

```css
/* Fraunces — FULL build is the ONLY one with opsz + wght + SOFT + WONK together */
@import '@fontsource-variable/fraunces/full.css';
/* Space Grotesk — wght only, no italic axis exists */
@import '@fontsource-variable/space-grotesk/wght.css';
/* Spline Sans Mono — wght (+ wght-italic.css only if italic is ever needed) */
@import '@fontsource-variable/spline-sans-mono/wght.css';

@import 'tailwindcss';
```

Axis facts (case-sensitive tags): Fraunces `wght 100-900` (default 400), `opsz 9-144` (default 14, lowercase tag), `SOFT 0-100` (default 0, uppercase tag), `WONK 0-1` (uppercase tag, a 0/1 toggle not a smooth range). Space Grotesk `wght 300-700` only, no italic (faux-italic via `font-style: italic` if ever forced). Spline Sans Mono `wght 300-700` plus a real `ital` axis delivered as the separate `-italic` file. All faces are `font-display: swap`. Subsets: Fraunces and Space Grotesk ship latin / latin-ext / vietnamese, Spline Sans Mono ships latin / latin-ext.

Fraunces is used with restraint: low WONK and SOFT, optical sizing on. Example for a big numeric reading:

```css
.reading-display {
  font-family: var(--font-display);
  font-optical-sizing: auto;
  font-weight: 540;
  font-variation-settings: 'opsz' 96, 'SOFT' 8, 'WONK' 0;
  font-variant-numeric: tabular-nums lining-nums;  /* digits still line up */
}
```

### Type scale (rem, 16px root)

Tokenize the scale so the linter can check sizes against it. Names are roles, not pixel values.

```css
:root {
  --text-wordmark: 1.5rem;   --lh-wordmark: 1.1;   /* 24px  Fraunces, tracking 0.06em */
  --text-display:  2.5rem;   --lh-display:  1.05;  /* 40px  big numeric reading, Fraunces opsz ~96 */
  --text-title:    1.5rem;   --lh-title:    1.2;   /* 24px  view title, Fraunces opsz ~36 */
  --text-section:  1.125rem; --lh-section:  1.25;  /* 18px  section header, Fraunces or Space Grotesk */
  --text-lede:     1rem;     --lh-lede:     1.55;  /* 16px  intro prose, Space Grotesk, capped at --measure */
  --text-body:     0.875rem; --lh-body:     1.5;   /* 14px  default body / description, Space Grotesk */
  --text-label:    0.75rem;  --lh-label:    1.2;   /* 12px  UI label / nav, Space Grotesk, tracking 0.02em */
  --text-data:     0.8125rem;--lh-data:     1.45;  /* 13px  paths / hashes / counts, Spline Sans Mono */
  --text-code:     0.8125rem;--lh-code:     1.55;  /* 13px  code snippet block, Spline Sans Mono */
  --text-micro:    0.6875rem;--lh-micro:    1.2;   /* 11px  unit suffixes (tok, ms, %), call-number captions */
}
```

Tracking (`letter-spacing`): wordmark and verdict words `0.06em`; UI labels and nav `0.02em`; uppercase verdict words tight at `0.04em`; body and data `0`. Never letter-space mono data values beyond 0.

### Role map

| Role | Token(s) | Voice | Notes |
|------|----------|-------|-------|
| Wordmark | `--text-wordmark` | display (Fraunces) | tracking 0.06em, low SOFT / WONK, optical sizing |
| View title | `--text-title` | display (Fraunces) | opsz ~36, one per view, sentence case |
| Big numeric reading | `--text-display` | display (Fraunces) | the summary-card exception that earns the serif; tabular figures on |
| Section header | `--text-section` | display or UI | paired with the double-rule (see signature devices) |
| Lede / intro prose | `--text-lede` | UI (Space Grotesk) | capped at `--measure` |
| Body / description | `--text-body` | UI (Space Grotesk) | default text |
| Label / nav / button | `--text-label` | UI (Space Grotesk) | tracking 0.02em |
| Verdict word | `--text-label` | UI (Space Grotesk) | UPPERCASE, tracking 0.04em |
| Data value | `--text-data` | data (Spline Sans Mono) | paths, hashes, counts, timestamps, tabular figures |
| Code snippet | `--text-code` | data (Spline Sans Mono) | finding snippets, command blocks |
| Call number | `--text-data` | data (Spline Sans Mono) | tabular figures, fixed width, never localized |
| Unit suffix / micro | `--text-micro` | data (Spline Sans Mono) | `tok` / `ms` / `%`, one ink-step down, never bold |

No number that can be compared or summed is ever set in a proportional UI font. Every such number carries `font-variant-numeric: tabular-nums lining-nums` (via `--num`).

---

## 4. Space, Radius, Elevation, Motion

### Spacing (strict 4pt, semantic names)

`--space-hair` 2 / `--space-tight` 4 / `--space-snug` 8 / `--space-base` 12 / `--space-roomy` 16 / `--space-wide` 24 / `--space-section` 32 / `--space-bay` 48. Use the token, never a raw px gap. View gutter is `--page-x` (24px); section vertical rhythm is `--space-section`; the ledger row pitch is `--lh` (24px) and the graph-paper ruling pitch matches it.

### Radius (small by default)

`--r-1` 2px (chips, dots-as-squares, inline ticks), `--r-2` 4px (buttons, inputs, badges), `--r-3` 6px (cards, panels), `--r-4` 10px (modals, the largest container). Never exceed `--r-4`. No 999px pills anywhere: the flat-pill look is part of the AI-generated smell we are removing. A "chip" is a `--r-2` rect, not a capsule.

### Elevation (hairline first, shadow minimal)

Elevation reads as layered hairlines, not blur. The recipe, in order of preference:

1. **Base surface step**: move up one `--paper-N` rung (paper-1 to paper-2 to paper-3). This alone carries most hierarchy.
2. **Hairline border**: 1px `--line` outline. A raised panel is a paper step plus a hairline, no shadow.
3. **Shadow token, sparingly**: `--shadow-1` for resting cards (a 1px dark lift, no blur halo), `--shadow-2` for popovers and menus (small offset blur), `--shadow-3` for modals and the overlay scrim. Never stack a large soft glow. Never use a colored shadow.

A focused reading panel adds corner registration marks (signature device 5), not a heavier shadow.

### Motion (fast, purposeful, transform / opacity only)

Durations: `--dur-1` 80ms (state flips: hover, dot fill, ledger tick), `--dur-2` 140ms (default UI transition), `--dur-3` 220ms (panel and overlay entrance). Easings: `--ease-standard` `cubic-bezier(0.2,0,0,1)` for enter and settle, `--ease-exit` `cubic-bezier(0.4,0,1,1)` for leave, `--ease-snap` `cubic-bezier(0.3,0,0.1,1)` for an instrument tick (a value clicking into place). Animate only `transform` and `opacity`. Never animate layout properties, color, or box-shadow blur. No looping or attention-seeking motion: this is an instrument, not a toy.

Focus rings are exempt from transition: they appear instantly (0ms) at the `--ring` color, >= 3:1 against any surface. Reduced motion:

```css
@media (prefers-reduced-motion: reduce) {
  *, *::before, *::after {
    animation-duration: 0.01ms !important;
    animation-iteration-count: 1 !important;
    transition-duration: 0.01ms !important;
    scroll-behavior: auto !important;
  }
  /* graph-paper ruling (device 2) is also disabled here: it is decorative texture */
}
```

---

## 5. Signature Devices

Seven devices carry the hand-made, instrument-grade look. Each is specified tightly enough to build.

### 5.1 Ledger hairline ruling

All structure is 1px hairlines from the ink ramp, never boxes or cards-with-shadows. Tables get a horizontal rule under each row at the faintest ink step (`--line`) and a slightly stronger rule under the header (`--line-strong`). The signature move is a thin **double rule**, two 1px lines 3px apart, under section headers and above ledger totals, the way an accountant closes a column. Vertical rules between columns appear only in true tabular views and only at `--line`, so the grid reads as paper, not as a spreadsheet cage.

```css
.rule          { border-bottom: 1px solid var(--line); }
.rule-strong   { border-bottom: 1px solid var(--line-strong); }
.rule-double {                       /* close a column, accountant-style */
  border-bottom: 1px solid var(--line-strong);
  box-shadow: 0 3px 0 -2px var(--line-strong);   /* second line 3px below, transform-free */
}
```

### 5.2 Graph-paper field ruling (very low contrast)

The empty regions of dense views (the canvas behind a verdict table, the background of the ledger pane) carry an optional faint ruling: horizontal lines every `--lh` (24px) at about 3% contrast against the surface, with an even fainter vertical at the column gutter. It must be near-subliminal: present when you look for it, invisible when you read. Implement as a `repeating-linear-gradient` on a `::before` layer at low opacity, never printed under text, and disabled under reduced-motion. This is the seismograph-paper texture that says instrument. Opacity is capped at 0.12; never raise it. The shipped value sits at 0.10.

```css
.field-ruling { position: relative; }
.field-ruling::before {
  content: ''; position: absolute; inset: 0; pointer-events: none; z-index: 0;
  background-image: repeating-linear-gradient(
    to bottom, transparent 0, transparent calc(var(--lh) - 1px),
    var(--line) calc(var(--lh) - 1px), var(--line) var(--lh));
  opacity: 0.10;            /* near-subliminal; HARD CAP 0.12 — never raise (§5.2) */
}
.field-ruling > * { position: relative; z-index: 1; }
@media (prefers-reduced-motion: reduce) { .field-ruling::before { display: none; } }
```

### 5.3 The verdict reading

The single most important component. A verdict is rendered as an instrument reading, not a status pill. Layout, left to right: a fixed-width **reading dot** (8px, the verdict hue), then the verdict word in Space Grotesk uppercase at tight tracking, then, when a score exists, a **numeric reading** in Spline Sans Mono with tabular figures right-aligned in a fixed `4ch` slot. The whole reading sits against a 2px verdict-hue **edge-rule** on the row leading edge (the needle gutter), never a filled background. A not-scanned reading uses neutral slate and a hollow dot, so absence of measurement looks different from a measured pass. It must read like a gauge: calm at green, unmistakable at red.

Verdict word map (data-model `VerdictLevel` to displayed word and token):

| `VerdictLevel` | Word | Hue token | Dot |
|----------------|------|-----------|-----|
| `green` | `CLEAR` | `--green` | filled |
| `yellow` | `REVIEW` | `--amber` | filled |
| `red` | `BLOCK` | `--red` | filled |
| `not-scanned` | `NOT SCANNED` | `--neutral` | hollow |

A red row is signaled by a red edge-rule and red reading, not a red background, so the data stays legible and twenty rows of mixed verdicts read as one calm table. Verdict color is a small high-confidence mark (dot, rule, word), never a flood-fill of a row.

### 5.4 Registry call-numbers

Every indexed artifact gets a stable, monospace **call number** in the spirit of a library catalog or a financial CUSIP, rendered in Spline Sans Mono with tabular figures: `AGT-014 · SKL-0007` style, agent segment then artifact segment, dot-separated, fixed width so columns align. Call numbers are selectable, copyable, and never localized. They give the product its archival authority: a skill is not just a name, it is a record with an address. Any sha256 the scan surfaces is the same mono family, truncated as `sha256:9f2c…a1` with the full value behind a copy affordance.

### 5.5 The index-tab / ledger-bracket motif

The recurring graphic primitive is a **bracket tab**: a short horizontal stroke with a single right-angle return, like the metal tab on a catalog drawer or the corner bracket on a ledger sheet. It appears as the wordmark mark (5.7), the active-nav indicator (a 2px `--accent` bracket on the leading edge of the selected nav item, not a filled pill), the current-selection marker in lists, and the corner registration marks on the four corners of a focused reading panel (two 1px strokes meeting at a right angle, 8px each, inset 6px). The bracket is always drawn with strokes, never filled, always at a true right angle. It ties wordmark, nav, and panels into one instrument.

### 5.6 Tabular figures, everywhere data lives

Every number that can be compared or summed uses `font-variant-numeric: tabular-nums lining-nums` and the Spline Sans Mono data voice: token counts, scan counts, percentages, timestamps, skills-fired counts, ledger sequence numbers. Counts right-align in their cells; units (`tok`, `ms`, `%`) are set one ink-step down (`--faint`) at `--text-micro` and never bold. The big numeric readings on summary cards are the exception that earns the serif: Fraunces with optical sizing, low WONK, tabular figures still on, so the headline reading is editorial but the digits line up. No number in the product is ever set in a proportional UI font.

```css
.tnum { font-variant-numeric: tabular-nums lining-nums; font-feature-settings: var(--num); }
```

### 5.7 Wordmark / Logo

The mark is an **index tab bracket** wrapping the leading `I`, drawn in strokes only, monochrome (inherits `currentColor`, so it is ink in chrome and gold only in the brand-seal lockup). It is a catalog-drawer tab: a top stroke and a right-angle return down the left, reading as both the serif `I` and the corner of a ledger sheet. The wordmark text is Fraunces, tight tracking, optical sizing, low SOFT / WONK.

```svg
<svg width="148" height="34" viewBox="0 0 148 34" fill="none" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="INDEX">
  <!-- index-tab / ledger bracket mark: strokes only, currentColor -->
  <g stroke="currentColor" stroke-width="2" stroke-linecap="square" fill="none">
    <!-- catalog-drawer tab: top stroke + right-angle return = the leading I -->
    <path d="M5 6 H23" />
    <path d="M9 6 V28" />
    <path d="M5 28 H23" />
    <!-- faint baseline tick: the ledger rule the mark sits on -->
    <path d="M5 31 H30" stroke-width="1" opacity="0.45" />
  </g>
  <!-- wordmark: Fraunces in production; tspan kerning here is illustrative -->
  <text x="34" y="25" font-family="Fraunces, Georgia, 'Times New Roman', serif"
        font-size="24" font-weight="540" letter-spacing="0.06em" fill="currentColor">NDEX</text>
</svg>
```

Builder notes: in code the wordmark text is real Fraunces (`var(--font-display)`) with `font-optical-sizing: auto` and a low `WONK` axis. The `NDEX` here only stands in because inline SVG `<text>` will not load the variable axes reliably. The leading stem sitting left of the bracket centre is intentional: it reads as a catalog-drawer tab and a ledger corner bracket, not as a centred I, so builders should not "correct" it to the middle. The mark scales to a standalone 24x24 favicon by keeping the bracket and dropping the baseline tick. In the **brand-seal lockup only** (Pro, the lock, the about screen), the bracket strokes switch to `var(--gold)`. Everywhere else the entire mark is `currentColor` ink. Never fill the bracket, never round its corners, never set it in a non-serif.

### Reference systems

- **Bloomberg Terminal.** Borrow: information density without panic, monochrome chrome where color is strictly functional state, tabular columns an expert scans by the thousand, the sense that the screen is an instrument an expert operates. Avoid: its actual palette (amber-on-black and clashing function-key colors), the 1990s bevels, the hostile learning curve presented as a feature. Take its discipline, not its decade.
- **Edward Tufte / financial tear-sheets (Morningstar-style one-pagers).** Borrow: maximal data-ink ratio, hairline rules and the double-rule-to-close-a-column convention, sparkline-grade restraint, numbers that line up so a total is trustworthy at a glance. Avoid: pure-white print-paper assumptions (INDEX ships dark first) and academic dryness with zero hierarchy. INDEX still needs an editorial top layer (Fraunces readings) to guide the eye.
- **Linear (the product UI, not its marketing site).** Borrow: the warm-neutral dark surface ladder built from hairlines rather than shadows, a single scarce chromatic accent used only on brand and focus, fast transform-only motion, restraint as a brand value. Avoid: the blue-violet-leaning surface tint (INDEX chrome is warm graphite, not cool blue-black), the all-one-sans voice (INDEX runs three deliberate voices), and treating the accent as the personality. INDEX's personality is the ledger, not the indigo.

---

## 6. Component Contracts

Every component below uses only the tokens above. States listed as applicable: default, hover, focus-visible, active, disabled, loading, error, success. Focus-visible is always a 0ms `--ring` outline at >= 3:1, drawn as `outline: 2px solid var(--ring); outline-offset: 2px` (never an inner glow, never a color swap that removes the affordance). Disabled is always `opacity: 0.45; cursor: not-allowed` with no hover response.

### 6.1 Button (primary / ghost / danger)

Anatomy: a `--r-2` rect, `--text-label` Space Grotesk at weight 540, padding `--space-snug` `--space-base`, optional 14px leading icon. No pill radius. Tokens: text `--ink`, fills and lines per variant below.

- **Primary** uses `--accent` as a 1px line plus `--accent-wash` fill, text `--ink`. Hover: line and fill brighten toward `--accent-hover`. Active: translate `transform: translateY(1px)`. It marks the one brand action on a view; never two primaries side by side.
- **Ghost** is the default action: transparent fill, 1px `--line`, text `--ink`. Hover: fill `--paper-2`, line `--line-strong`. Active: `translateY(1px)`.
- **Danger** is reserved for destructive confirms (deny an artifact, clear a scan): 1px `--red-line`, fill `--red-wash`, text `--red`. Hover: line to `--red`. Never use red for a non-destructive primary.

States: default / hover / focus-visible / active / disabled as above. Loading: replace the label with a 12px indeterminate tick (opacity pulse on a single bracket glyph, `--dur-2` `--ease-snap`), button stays sized, `aria-busy="true"`, pointer disabled. Error and success are not button states; the surrounding view shows the outcome reading.

### 6.2 Panel / Card

Anatomy: `--paper-2` surface, 1px `--line` border, `--r-3` radius, padding `--space-roomy`, `--shadow-1`. A card title is `--text-section`; a card body is `--text-body` `--muted`. A focused or selected card gains corner registration marks (device 5.5) and a 1px `--line-strong` border, not a heavier shadow. Tokens: surface `--paper-2`, border `--line` / `--line-strong`, shadow `--shadow-1`. States: default / hover (border to `--line-strong`, no lift) / focus-visible (ring) / selected (registration marks). No disabled / loading / error / success at the card level; those belong to the content inside.

### 6.3 Badge (verdict reading)

This is device 5.3, the gauge. Anatomy: `[edge-rule 2px][reading dot 8px][verdict word][numeric reading 4ch]`. The badge is not a pill and has no filled background. Tokens: hue from the verdict map (`--green` / `--amber` / `--red` / `--neutral`), word in `--font-ui` uppercase `--text-label` tracking 0.04em, number in `--font-data` `.tnum`. The reference implementation replaces the current `SecurityBadge.svelte` (today a `color-mix` pill).

```svelte
<!-- VerdictReading.svelte — replaces the pill in SecurityBadge.svelte -->
<script lang="ts">
  import type { VerdictLevel } from '$lib/types';
  let { level, score }: { level: VerdictLevel | undefined; score?: number } = $props();
  const map = {
    green:        { hue: 'var(--green)',   word: 'CLEAR',       hollow: false },
    yellow:       { hue: 'var(--amber)',   word: 'REVIEW',      hollow: false },
    red:          { hue: 'var(--red)',     word: 'BLOCK',       hollow: false },
    'not-scanned':{ hue: 'var(--neutral)', word: 'NOT SCANNED', hollow: true  },
  } as const;
  const m = $derived(map[level ?? 'not-scanned']);
</script>

<span class="reading" style="--hue:{m.hue}" role="status">
  <span class="edge" aria-hidden="true"></span>
  <span class="dot" class:hollow={m.hollow} aria-hidden="true"></span>
  <span class="word">{m.word}</span>
  {#if score !== undefined}<span class="score tnum">{score}</span>{/if}
</span>

<style>
  .reading { display: inline-grid; grid-template-columns: 2px 8px auto 4ch; align-items: center;
             gap: var(--space-snug); padding-block: var(--space-hair); }
  .edge  { width: 2px; align-self: stretch; background: var(--hue); border-radius: var(--r-1); }
  .dot   { width: 8px; height: 8px; border-radius: 50%; background: var(--hue); }
  .dot.hollow { background: transparent; box-shadow: inset 0 0 0 1.5px var(--hue); }
  .word  { font-family: var(--font-ui); font-size: var(--text-label); font-weight: 600;
           letter-spacing: 0.04em; color: var(--hue); }
  .score { font-family: var(--font-data); font-feature-settings: var(--num);
           text-align: right; color: var(--muted); }
</style>
```

`--num` is the single source for tabular figures across the product: every place that lines up digits sets `font-feature-settings: var(--num)` (the `.score` here, the `.tnum` utility in §5.6), never a hardcoded `font-variant-numeric`, so one token controls all tabular and lining numerals.

States: the four verdict levels are the states. No hover / active. Focus-visible applies only when the reading is itself a button (opens findings): ring as standard. Loading equivalent: while a scan runs, the row shows the `not-scanned` reading, not a spinner inside the badge.

### 6.4 Chip / filter

Anatomy: a `--r-2` rect (not a capsule), `--text-label` Space Grotesk, 1px `--line`, fill `--paper-2`, optional leading agent-identity dot (6px, `--agent-*`). A verdict filter chip uses the verdict hue only on its dot and text, never as a fill. Tokens: `--line`, `--paper-2`, `--ink`; selected adds `--accent` line plus `--accent-wash` fill. States: default / hover (`--line-strong`) / focus-visible (ring) / selected (accent line + wash) / disabled (0.45). A removable chip has a trailing 12px close glyph; its hover affects only the glyph.

### 6.5 Field / Input / Select / Textarea

Anatomy: `--paper-1` field on a `--paper-2` panel (recessed), 1px `--line`, `--r-2`, padding `--space-snug` `--space-base`, text `--ink` in `--font-ui`, placeholder `--faint`. A field that accepts a path, hash, or token budget uses `--font-data` for its value. A label above is `--text-label` `--muted`. Select uses the same shell with a trailing 12px chevron; its menu is a `--paper-3` popover with `--shadow-2`. Tokens: `--paper-1`, `--line`, `--ink`, `--faint`. States:

- default / hover (border `--line-strong`)
- focus-visible (border `--accent`, plus the standard `--ring` outline)
- active (same as focus)
- disabled (0.45, `--paper-1` unchanged, no caret)
- loading (async validation: a 12px tick at the trailing edge, `aria-busy`)
- error: border `--red-line`, a `--text-micro` `--red` message below, `aria-invalid="true"`. Message is a reading, not an apology (see voice).
- success: border `--green-line` only when confirmation is meaningful (a verified license key, a parsed path); no green by default, because absence of error is the resting state, not a success to celebrate.

### 6.6 Tab (pillar nav)

Anatomy: horizontal nav, `--text-label` Space Grotesk, each item padded `--space-snug` `--space-base`, separated from the view by a `--rule-strong`. The active tab carries the index-tab bracket (device 5.5): a 2px `--accent` bracket on its leading or bottom edge, not a filled pill, not a background. Tokens: text `--muted` at rest, `--ink` active, indicator `--accent`. States: default (`--muted`) / hover (`--ink`, no indicator) / focus-visible (ring) / active-selected (`--ink` + accent bracket). The bracket slides between tabs with `transform` over `--dur-2` `--ease-standard`. The free edition ships a single Trust tab, but the bracket and slide are specified for any future tab.

### 6.7 Table (verdict table)

The verdict table (TRUST view, rows of `Artifact`) is a hairline grid: leading verdict edge-rule (device 5.3), then call number (mono), name (Space Grotesk), agent dot + agent name, path (mono `--faint`, truncated middle), then the verdict reading. Rows never get a colored background; the verdict lives in the edge-rule and reading only.

States: row default / hover (`--paper-2` lift via background, `--dur-1`) / focus-visible (ring on the row, keyboard navigable) / selected (registration-mark left bracket in `--accent`). Loading: skeleton rows are hairline outlines at `--line` with no shimmer (no animated gradient: that is slop). Empty: the field-ruling shows through with an empty-state line (see voice). Error: a single `--red` reading row stating what failed. Success is not a table state.

### 6.8 The Pro card (UpgradeGate / brand-seal)

The free edition carries one brand-seal surface: a static INDEX Pro card at the end of the Trust view (and a matching link in the masthead). Anatomy: a `--paper-2` panel with the brand-seal wordmark (gold bracket, device 5.7), a `--text-section` Fraunces title, a `--text-body` `--muted` description, a hairline-ruled feature list, and a single primary link out. This is the only place gold appears at scale: `--gold` for the lock glyph, the `PRO` pill (a `--r-2` rect with `--gold` text on `--gold-wash`, never a capsule, never amber), and the seal bracket. Tokens: `--gold`, `--gold-wash`, `--accent` (the link), `--paper-2`. Gold and amber never coexist in this or any view's verdict column. The card is static: no key input, no activation, no fake unlock. States: default / hover and focus-visible on the link (standard). The `PRO` pill itself is static and has no interactive states.

---

## 7. Voice and Microcopy

House rules: no em-dash and no hyphen-as-pause in prose, matter-of-fact tone, no marketing fluff, no internal jargon leaking to the user (no "ReAct," no "telemetry," no "adapter pattern," no "set-cover" jargon dump). Honest copy: no fabricated metrics, ever.

| Context | Do | Don't |
|---------|-----|-------|
| Verdict label | `BLOCK · 2 high-severity findings` | `Uh oh, this skill might be risky!` |
| Empty state | `No skills scanned yet. Run a scan to populate the index.` | `Nothing here yet, but exciting things are coming.` |
| Scan in progress | `Scanning 1,204 artifacts across 18 agents.` | `Hang tight while we work our magic.` |
| Finding detail | `Policy updated by alice@example.com. sha256:9f2c…a1.` | `Someone made a change (you can trust us, it's all logged).` |
| Not-scanned state | `Not scanned. No reading available for this artifact.` | `Status unknown (we couldn't quite figure this one out).` |
| Error | `Scan failed: 3 files unreadable. View paths.` | `Oops, something went wrong on our end.` |
| Brand / Pro surface | `Pro: team policy and tamper-evident audit ledger.` | `Unlock the full power of INDEX with Pro, our most popular plan.` |

Rule of thumb for any new string: write it as a line in a lab logbook or a footnote on a tear-sheet. State the reading, the count, or the action. Never reassure, never sell, never apologize with personality. If a sentence could appear in a CISO's incident report unchanged, it is in voice. Counts in copy come from real data (`TrustReport`); never hardcode an example number into shipping UI.

---

## 8. Anti-Slop Guardrails

This design must never drift back into the AI-generated look it replaces. The linter and every building agent enforce this checklist:

- **No GitHub-dark palette.** The hexes `#0d1117`, `#161b22`, `#30363d`, `#58a6ff`, `#f85149`, `#d29922`, `#3fb950`, `#6e7681`, `#e6edf3`, `#8b949e` are forbidden. No surface, line, or text token is blue-tinted; chrome hue stays 90 to 95. If a surface looks cool, it is wrong.
- **No all-mono.** Three voices or it is wrong. Mono (`--font-data`) is only for paths, hashes, code, counts, and tabular figures. UI and body text is Space Grotesk; titles and big readings are Fraunces. A screen set entirely in mono fails review.
- **No flat pills everywhere.** No 999px / fully rounded capsules. Radius never exceeds `--r-4` (10px). Badges and chips are `--r-2` rects. The verdict is a reading (dot + edge-rule + word), not a pill.
- **No decorative color.** Saturated color answers a question (verdict, brand, agent identity, Pro seal) or it is removed. No gradient-for-mood, no colored card fills, no colored section dividers, no accent headings. Gold appears only in Pro / seal contexts and never in the verdict column. Amber never appears in brand / seal chrome.
- **No low-contrast text on a wash.** Never place `--faint` or `--muted` text on any `*-wash` fill; a wash carries contrast only via `--ink` text or a token border on top. This covers `--accent-wash`, `--gold-wash`, and the four verdict washes alike.
- **No fabricated metrics.** Every number on screen traces to real IPC data. No placeholder "99.9%", no invented counts, no fake trend arrows.
- **No heavy elevation.** Hierarchy is paper steps plus hairlines first, shadow last and minimal. No large soft glows, no colored shadows, no glassmorphism blur.
- **No attention-seeking motion.** Transform and opacity only, fast and eased, reduced-motion respected. No looping animation, no shimmer skeletons, no spinners inside a verdict reading.
- **No marketing voice.** Matter-of-fact, no em-dash-as-pause, no reassurance, no jargon leak. If a string sells or apologizes with personality, rewrite it as a logbook line.

If any change would reintroduce one of these, stop and reconcile against this document. This file is the spine; the data model and IPC stay, the visual language is this.
