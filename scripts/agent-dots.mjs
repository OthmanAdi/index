// INDEX agent-dot reconciliation — OKLCH ΔEok + WCAG contrast via Ottosson matrices.
// Methodology mirrors the DESIGN.md §2 contrast table: OKLCH -> OKLab -> linear sRGB
// (Ottosson inverse matrices) -> relative luminance -> WCAG contrast. ΔEok is plain
// Euclidean distance in OKLab (ΔE_OK). Run: node scripts/agent-dots.mjs

// ── OKLCH (L 0..1, C, h°) -> OKLab (L, a, b) ──────────────────────────────────
function lchToLab(L, C, h) {
  const hr = (h * Math.PI) / 180;
  return [L, C * Math.cos(hr), C * Math.sin(hr)];
}

// ── OKLab -> linear sRGB (Björn Ottosson's inverse matrices) ──────────────────
function labToLinearSrgb(L, a, b) {
  const l_ = L + 0.3963377774 * a + 0.2158037573 * b;
  const m_ = L - 0.1055613458 * a - 0.0638541728 * b;
  const s_ = L - 0.0894841775 * a - 1.2914855480 * b;
  const l = l_ * l_ * l_;
  const m = m_ * m_ * m_;
  const s = s_ * s_ * s_;
  return [
    +4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
    -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
    -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s,
  ];
}

// ── linear sRGB -> gamma sRGB (0..1), for hex + gamut report ───────────────────
function linToGamma(c) {
  const cl = Math.min(1, Math.max(0, c));
  return cl <= 0.0031308 ? 12.92 * cl : 1.055 * Math.pow(cl, 1 / 2.4) - 0.055;
}

function outOfGamut(lin) {
  return lin.some((c) => c < -1e-4 || c > 1 + 1e-4);
}

function toHex([r, g, b]) {
  const h = (v) => Math.round(linToGamma(v) * 255).toString(16).padStart(2, '0');
  return `#${h(r)}${h(g)}${h(b)}`;
}

// ── relative luminance (WCAG 2.x) straight from linear sRGB ───────────────────
function relLum(lin) {
  const [r, g, b] = lin.map((c) => Math.min(1, Math.max(0, c)));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(lchA, lchB) {
  const la = relLum(labToLinearSrgb(...lchToLab(...lchA)));
  const lb = relLum(labToLinearSrgb(...lchToLab(...lchB)));
  const [hi, lo] = la >= lb ? [la, lb] : [lb, la];
  return (hi + 0.05) / (lo + 0.05);
}

// ── ΔEok: Euclidean distance in OKLab ─────────────────────────────────────────
function deltaEok(lchA, lchB) {
  const [L1, a1, b1] = lchToLab(...lchA);
  const [L2, a2, b2] = lchToLab(...lchB);
  return Math.hypot(L1 - L2, a1 - a2, b1 - b2);
}

// OKLCH literals here use L as a FRACTION (0..1). DESIGN.md writes L as a percent.
const pct = (l, c, h) => [l / 100, c, h];

// ── Fixed anchors from DESIGN.md ──────────────────────────────────────────────
const ACCENT = pct(66.0, 0.15, 274); //  --accent  brand mark
const NEUTRAL = pct(72.0, 0.012, 250); // --neutral not-scanned verdict
const PAPER2 = pct(20.5, 0.007, 90); //  --paper-2 dot background

// thresholds
const MIN_PAIR = 0.10; // mutual ΔEok between any two dots
const MIN_ANCHOR = 0.13; // ΔEok vs --accent AND vs --neutral
const MIN_CONTRAST = 3.0; // WCAG non-text on paper-2

// ── solved agent dots ─────────────────────────────────────────────────────────
// Warm / distinct identities kept on their original hue family with light tuning:
//   claude-code warm orange, cursor violet, windsurf teal, cline magenta, amp rose,
//   gemini-cli olive, goose lime, continue sea-green.
// Cool blues RE-SPACED to be mutually distinct and clear of brand 274:
//   codex (cyan-lean 210), opencode (azure 244), github-copilot (periwinkle 264,
//   pulled DOWN in L and UP in C so it parts from both brand 274 and opencode).
// factory-droid pushed OFF neutral hue 250 to a real-chroma steel-cyan at 205,
//   lighter than the cool blues so it never reads as --neutral or as the brand.
// Values below were found by the lattice search (see SOLVE block) then frozen.
const DOTS = {
  'claude-code':    pct(70.0, 0.140, 40),
  'cursor':         pct(77.0, 0.140, 310),
  'windsurf':       pct(75.5, 0.135, 182),
  'github-copilot': pct(52.0, 0.100, 248),
  'codex':          pct(84.0, 0.130, 212),
  'gemini-cli':     pct(84.5, 0.060, 100),
  'cline':          pct(66.0, 0.150, 331),
  'continue':       pct(64.0, 0.117, 154),
  'opencode':       pct(74.0, 0.147, 230),
  'goose':          pct(76.0, 0.130, 126),
  'amp':            pct(75.5, 0.145, 356),
  'factory-droid':  pct(91.0, 0.050, 230),
};

const names = Object.keys(DOTS);

// ── lattice search: re-run with `--solve` to re-derive any failing dots ───────
// Identity bands keep each agent's rough colour; the search picks the in-band
// point that maximizes the worst-case margin across ALL gates. Deterministic.
// SAFE = how far above each floor a feasible point must sit, so rounding to two
// decimals cannot drop a pair under threshold.
const SAFE = 0.012;
function feasible(cand, others, cr, dA, dN) {
  if (outOfGamut(labToLinearSrgb(...lchToLab(...cand)))) return false;
  if (cr < MIN_CONTRAST + 0.05) return false;
  if (dA < MIN_ANCHOR + SAFE || dN < MIN_ANCHOR + SAFE) return false;
  for (const o of others) if (deltaEok(cand, o) < MIN_PAIR + SAFE) return false;
  return true;
}
function evalDot(cand, others) {
  const cr = contrast(cand, PAPER2);
  const dA = deltaEok(cand, ACCENT);
  const dN = deltaEok(cand, NEUTRAL);
  if (
    outOfGamut(labToLinearSrgb(...lchToLab(...cand))) ||
    cr < MIN_CONTRAST ||
    dA < MIN_ANCHOR ||
    dN < MIN_ANCHOR
  )
    return -Infinity;
  let worstPair = Infinity;
  for (const o of others) worstPair = Math.min(worstPair, deltaEok(cand, o));
  if (worstPair < MIN_PAIR) return -Infinity;
  return Math.min(
    (cr - MIN_CONTRAST) / 5,
    dA - MIN_ANCHOR,
    dN - MIN_ANCHOR,
    worstPair - MIN_PAIR,
  );
}

if (process.argv.includes('--solve')) {
  // Hue layout is decided by hand (the load-bearing call); the search only tunes
  // L and C inside each band so identity is preserved while every gate clears.
  // Warm / distinct agents keep their original hue family with light tuning room;
  // the congested cool half-ring (codex / factory-droid / opencode / github-copilot)
  // is re-spaced and stratified by lightness. Cool layout: windsurf 184 (teal),
  // codex 211 (light cyan, high L), factory-droid 226 (pale steel, highest L),
  // opencode 231 (mid azure, mid L), github-copilot 249 (deep blue, low L). Brand
  // accent 274 and neutral 250 are the two forbidden anchors the blues part from.
  // Violets: cursor 311, cline 330, amp 354, well apart from each other and 274.
  // bands: [Lmin,Lmax],[Cmin,Cmax],[hmin,hmax]
  const bands = {
    'claude-code':    [[68, 72], [0.13, 0.16], [40, 46]],     // warm orange
    'cursor':         [[74, 80], [0.11, 0.15], [304, 312]],   // violet, lighter/pinker than brand
    'windsurf':       [[71, 77], [0.12, 0.15], [182, 191]],   // teal
    'github-copilot': [[47, 53], [0.08, 0.12], [248, 254]],   // deep blue, the feasible pocket (L far below accent + neutral)
    'codex':          [[79, 85], [0.09, 0.13], [206, 214]],   // light cyan, top of the L stratification
    'gemini-cli':     [[78, 85], [0.05, 0.08], [100, 112]],   // pale olive
    'cline':          [[64, 72], [0.14, 0.17], [322, 332]],   // magenta
    'continue':       [[64, 72], [0.09, 0.13], [154, 164]],   // sea green
    'opencode':       [[68, 74], [0.13, 0.16], [228, 234]],   // mid azure, darker than codex / fd
    'goose':          [[73, 81], [0.12, 0.16], [126, 136]],   // lime
    'amp':            [[68, 76], [0.14, 0.17], [348, 356]],   // rose
    'factory-droid':  [[86, 91], [0.05, 0.07], [222, 230]],   // pale steel-cyan, raised chroma, clear of 250 and 274
  };
  // Per-agent "tasteful" targets: keep chroma close to original identity (not max)
  // and L near a calm reading level. Used only by --tasteful to pick, among the
  // SAFE-feasible points, the one closest to a moderate, on-brand colour.
  const target = {
    'claude-code':    [0.70, 0.14], 'cursor':       [0.76, 0.13],
    'windsurf':       [0.74, 0.12], 'github-copilot':[0.52, 0.10],
    'codex':          [0.82, 0.11], 'gemini-cli':   [0.83, 0.06],
    'cline':          [0.68, 0.15], 'continue':     [0.70, 0.11],
    'opencode':       [0.72, 0.13], 'goose':        [0.76, 0.13],
    'amp':            [0.73, 0.14], 'factory-droid': [0.89, 0.06],
  };
  const TASTEFUL = process.argv.includes('--tasteful');
  const cur = {};
  for (const n of names) {
    const [[Lo, Lhi], [Co, Chi], [ho, hhi]] = bands[n];
    cur[n] = pct((Lo + Lhi) / 2, +(((Co + Chi) / 2)).toFixed(3), Math.round((ho + hhi) / 2));
  }
  const stepL = 0.5, stepC = 0.0025, stepH = 1;
  // Pass 1..N: max-margin ascent to land in the feasible basin.
  // If --tasteful, the LAST few passes switch to: among SAFE-feasible candidates,
  // minimize cost = |C-targetC| + 0.5*|L-targetL| (prefer the calm on-brand point).
  const PASSES = 16;
  for (let pass = 0; pass < PASSES; pass++) {
    const tasteNow = TASTEFUL && pass >= 6;
    for (const n of names) {
      const [[Lo, Lhi], [Co, Chi], [ho, hhi]] = bands[n];
      const others = names.filter((m) => m !== n).map((m) => cur[m]);
      let best = cur[n];
      let bestScore = evalDot(best, others);
      let bestCost = Infinity;
      const [tL, tC] = target[n];
      // seed cost for current best if it is SAFE-feasible
      {
        const cr = contrast(best, PAPER2), dA = deltaEok(best, ACCENT), dN = deltaEok(best, NEUTRAL);
        if (feasible(best, others, cr, dA, dN)) bestCost = Math.abs(best[1] - tC) + 0.5 * Math.abs(best[0] - tL);
      }
      for (let L = Lo; L <= Lhi + 1e-9; L += stepL)
        for (let C = Co; C <= Chi + 1e-9; C += stepC)
          for (let h = ho; h <= hhi + 1e-9; h += stepH) {
            const cand = pct(+L.toFixed(1), +C.toFixed(4), h);
            if (tasteNow) {
              const cr = contrast(cand, PAPER2), dA = deltaEok(cand, ACCENT), dN = deltaEok(cand, NEUTRAL);
              if (!feasible(cand, others, cr, dA, dN)) continue;
              const cost = Math.abs(cand[1] - tC) + 0.5 * Math.abs(cand[0] - tL);
              if (cost < bestCost) { bestCost = cost; best = cand; }
            } else {
              const sc = evalDot(cand, others);
              if (sc > bestScore) { bestScore = sc; best = cand; }
            }
          }
      cur[n] = best;
    }
  }
  console.log('=== SOLVED LATTICE POINTS (paste into DOTS) ===');
  for (const n of names) {
    const [L, C, h] = cur[n];
    console.log(`  '${n}':${' '.repeat(16 - n.length)} pct(${(L * 100).toFixed(1)}, ${(+C).toFixed(3)}, ${h}),`);
  }
  console.log('');
  // adopt solved set for the report below
  for (const n of names) DOTS[n] = cur[n];
}

let allPass = true;
const fmt = (n, w = 6) => n.toFixed(4).padStart(w);

console.log('\n=== AGENT DOT OKLCH (solved) ===');
for (const n of names) {
  const [L, C, h] = DOTS[n];
  const lin = labToLinearSrgb(...lchToLab(L, C, h));
  const hex = toHex(lin);
  const gamut = outOfGamut(lin) ? '  *** OUT OF GAMUT ***' : '';
  console.log(
    `${n.padEnd(16)} oklch(${(L * 100).toFixed(1)}% ${C.toFixed(3)} ${h})  ${hex}${gamut}`,
  );
  if (gamut) allPass = false;
}

console.log('\n=== contrast on paper-2 (need >= 3.0) ===');
let minContrast = Infinity;
for (const n of names) {
  const cr = contrast(DOTS[n], PAPER2);
  minContrast = Math.min(minContrast, cr);
  const ok = cr >= MIN_CONTRAST;
  if (!ok) allPass = false;
  console.log(`dot ${n.padEnd(16)} vs paper-2  ${fmt(cr)}  ${ok ? 'PASS' : 'FAIL'}`);
}

console.log('\n=== ΔEok vs brand --accent (need >= 0.13) ===');
let minAccent = Infinity;
for (const n of names) {
  const d = deltaEok(DOTS[n], ACCENT);
  minAccent = Math.min(minAccent, d);
  const ok = d >= MIN_ANCHOR;
  if (!ok) allPass = false;
  console.log(`${n.padEnd(16)} vs accent  ${fmt(d)}  ${ok ? 'PASS' : 'FAIL'}`);
}

console.log('\n=== ΔEok vs --neutral (need >= 0.13) ===');
let minNeutral = Infinity;
for (const n of names) {
  const d = deltaEok(DOTS[n], NEUTRAL);
  minNeutral = Math.min(minNeutral, d);
  const ok = d >= MIN_ANCHOR;
  if (!ok) allPass = false;
  console.log(`${n.padEnd(16)} vs neutral ${fmt(d)}  ${ok ? 'PASS' : 'FAIL'}`);
}

console.log('\n=== mutual ΔEok between every dot pair (need >= 0.10) ===');
let minPair = Infinity;
let minPairWho = '';
for (let i = 0; i < names.length; i++) {
  for (let j = i + 1; j < names.length; j++) {
    const d = deltaEok(DOTS[names[i]], DOTS[names[j]]);
    if (d < minPair) {
      minPair = d;
      minPairWho = `${names[i]} / ${names[j]}`;
    }
    if (d < MIN_PAIR) {
      allPass = false;
      console.log(`  FAIL ${names[i]} / ${names[j]}  ${fmt(d)}`);
    }
  }
}

console.log('\n=== SUMMARY ===');
console.log(`min mutual ΔEok (dot pairs):  ${minPair.toFixed(4)}  (${minPairWho})`);
console.log(`min ΔEok vs brand --accent:   ${minAccent.toFixed(4)}`);
console.log(`min ΔEok vs --neutral:        ${minNeutral.toFixed(4)}`);
console.log(`min contrast on paper-2:      ${minContrast.toFixed(4)}`);
console.log(`\n${allPass ? 'ALL PASS' : '*** SOME CHECKS FAILED ***'}\n`);

// ── helper to also emit the extra DESIGN.md contrast-table rows on demand ─────
if (process.argv.includes('--extra')) {
  const FAINT = pct(62.0, 0.007, 92);
  const MUTED = pct(76.0, 0.006, 92);
  const PAPER3 = pct(25.0, 0.008, 92);
  console.log('=== extra contrast-table pairs (TASK B.3) ===');
  console.log(`faint on paper-3              ${contrast(FAINT, PAPER3).toFixed(2)}`);
  console.log(`muted on paper-3              ${contrast(MUTED, PAPER3).toFixed(2)}`);
  console.log(`neutral (hollow dot ring) on paper-2  ${contrast(NEUTRAL, PAPER2).toFixed(2)}`);
}
