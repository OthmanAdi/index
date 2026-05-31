# INDEX

A local-first security scan for the skills your AI coding agents auto-load.

INDEX reads the skills, hooks, commands, rules, and configs that coding agents (Claude Code, Cursor, Copilot, Codex, and 50+ others) load on your machine, and tells you which are safe to run. Each artifact gets a clear, review, or block reading. The scan runs entirely on your machine. Nothing leaves it: no account, no upload, no server.

## What it does

Coding agents auto-load instruction files from dozens of locations. A single skill or hook can carry a hidden Unicode payload, a leaked credential, a `curl | sh`, or a remote-exec shape that runs before you ever see a dialog. INDEX scans for those and reports a per-artifact reading:

- **CLEAR** (green): no findings from the current detectors.
- **REVIEW** (amber): something worth a look before you trust it.
- **BLOCK** (red): a high-confidence finding (dangerous shell, a leaked secret, a known-malicious match).
- **NOT SCANNED** (neutral): the file was skipped (for example, over the size cap). Never conflated with clean.

What it detects:

- Hidden and bidirectional Unicode (the "Rules File Backdoor" shape).
- Leaked secrets, entropy-gated to keep the noise down.
- Dangerous shell in hooks and broad tool grants.
- The CVE-2025-59536 pre-trust remote-exec shape.
- Known-malicious content via cross-reference.

Bundled sibling scripts next to an artifact are scanned too, so a clean SKILL.md cannot hide a payload in a script beside it.

## Install

Download the latest release for your OS from the Releases page, or build from source.

### Build from source

Requirements: Rust (stable), Node with pnpm, and the Tauri 2 prerequisites for your OS.

```
pnpm install
pnpm tauri dev               # run in development
pnpm tauri build             # produce a desktop installer
cd src-tauri && cargo test   # run the backend test suite
```

## How it scans

1. A registry defines, per agent, where that agent keeps its skills, hooks, commands, rules, and configs.
2. The scanner globs those paths and hands each file to the right parser (Markdown plus YAML frontmatter, or a settings parser for hooks).
3. Every file is normalized into one universal artifact shape, so the rest of the app never sees an agent-specific format.
4. The TRUST detectors run over the raw bytes of each artifact and stamp a reading.
5. The UI lists the artifacts grouped by agent. Open a row to see the file path and every finding (category, severity, message, and a redacted snippet). Secrets are redacted in the backend; the full value never reaches the UI.

Filter by the search box, the verdict chips, and the type chips. Rescan at any time.

## Stack

Tauri 2, Rust backend, Svelte 5 (runes) frontend, SvelteKit static adapter. Local-first: the scan runs on disk, on demand. No server.

## INDEX Pro

This is the free edition, and it is the security scan in full. Three more pillars ship in INDEX Pro, for teams that need to govern a fleet:

- **Govern**: team policy with a tamper-evident audit log.
- **Precision**: the minimal vetted skill set for a task.
- **Observe**: which installed skills actually fire.

Read about INDEX Pro at https://pearly-tower-8b9h.here.now/#index .
