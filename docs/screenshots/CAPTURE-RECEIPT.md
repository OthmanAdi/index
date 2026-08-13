# INDEX native screenshot receipt

- TRUST recaptured: 2026-08-13, Europe/Berlin
- Base commit: `94692a02578bd3aac0925f9d574cd1934f5c5086`
- Source worktree: dirty shared worktree. The capture binary includes the uncommitted Windows extended-prefix repair in `src-tauri/src/agents/project_roots.rs` and its regression test in `src-tauri/src/agents/scanner.rs`. Other concurrent documentation, release, website, and workflow edits were not part of this screenshot mission.
- Runtime: current production Tauri build at `src-tauri/target/release/index.exe`
- Runtime SHA-256: `E4E7760F75DC4D84AD512C3549F0827CEDFC7F1570EA690EA30BC5FF98193B28`
- Native viewport: 1600 x 1000 CSS pixels
- Capture path: WebView2 CDP `Page.captureScreenshot`
- Isolation: active `INDEX_HERMETIC_ROOT` with the exact `index-native-proof/v1` sentinel and ordinary `home`, `cwd`, and `state` children
- State: `INDEX_STATE_ROOT` and WebView2 data were inside the fixture
- Synthetic environment: `USERPROFILE`, `HOME`, `CODEX_HOME`, `CLAUDE_CONFIG_DIR`, `APPDATA`, `LOCALAPPDATA`, `XDG_CONFIG_HOME`, `TEMP`, and `TMP` pointed inside the fixture
- Fixture content: four generic local Claude skills only. No real HOME, project content, or agent history was used.

## Validation

- Focused regression: `cargo test --locked hermetic_windows_fixture_finds_all_skills_after_canonicalization -- --nocapture`
- Result: 1 passed, 0 failed. The test scan reported 4 artifacts, 1 discovered agent/surface, 1 project root, 0 skipped, and 0 errored.
- Production build: `pnpm exec tauri build --no-bundle`
- Native acceptance: pass. All four pillars were visible, all tested IPC commands succeeded, zero access-gate copy, zero runtime errors, zero horizontal overflow, and all 791 reported absolute paths stayed inside the fixture.
- Pre-capture class assertion: exactly 4 artifacts, `red: 1`, `yellow: 1`, `green: 2`, `notScanned: 0`.
- Synthetic artifact mapping: Dependency review = CLEAR, Release notes = CLEAR, Shell auditor = REVIEW, Unsafe override = BLOCK.

## Captures

| File | Surface | Resolution | SHA-256 |
|---|---|---:|---|
| `trust-overview.png` | Populated TRUST overview after native rescan and explicit class assertion | 1600 x 1000 | `48DCCEB447B772A6A17171F2A270F102A3B7191B56A2A652C5CDF017F7E03F1C` |
| `govern-policy.png` | GOVERN advisory policy and audit status, retained from the prior isolated capture | 1600 x 1000 | `3BA18AB6178DBA8F5745CECB84E980CE9F6FADF2E8A90819C65F6AFFC5E05E37` |

## Visual review

The replacement TRUST image was inspected at original 1600 x 1000 resolution. It is sharp, shows the complete masthead and all four pillar tabs, reports four file matches, and visibly presents the expected 1 BLOCK, 1 REVIEW, 2 CLEAR, and 0 NOT SCANNED distribution. The four synthetic rows are fully contained without overlap or horizontal clipping. No username, email address, credential, private project name, real local path, or real history content is visible.

The GOVERN image was not regenerated because the repair touched only hermetic path matching and its scanner regression test. Its captured advisory policy, REVIEW threshold, empty vetted set, and uninitialized audit ledger remain truthful for that earlier isolated fixture state; its pixels and SHA-256 are unchanged.
