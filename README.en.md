# INDEX

> Local governance and risk classification for AI-agent skills, rules, hooks, and configuration.

[![CI](https://github.com/OthmanAdi/index/actions/workflows/ci.yml/badge.svg)](https://github.com/OthmanAdi/index/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/OthmanAdi/index?display_name=tag&sort=semver)](https://github.com/OthmanAdi/index/releases)
[![License: MPL-2.0](https://img.shields.io/badge/license-MPL--2.0-c8a45a.svg)](LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/package-Windows%20x64-2b579a.svg)](#installation)

**[Deutsche Hauptfassung](README.md)**

Companies standardize AI agents quickly, but their skills, commands, hooks,
rules, and configuration often spread faster than their inventory and policy
controls. Teams lose a dependable view of ownership, risk classes, applicable
policy, and actual usage.

INDEX brings those surfaces into one local desktop application. Its four
pillars, **TRUST**, **GOVERN**, **PRECISION**, and **OBSERVE**, support inventory,
technical review, policy, selection, and usage visibility. INDEX is not a
certification and does not guarantee that an artifact is safe. Its results are
inspectable signals for human and organizational decisions.

INDEX 0.2.0 is one fully unlocked open-source application. It has no Pro edition,
activation, license server, product account, checkout, or telemetry. The current
packaged target is **Windows x64**. Other native packages are not claimed.

Developed in Berlin by [Ahmad Othman Ammar Adi](AUTHORS.md). README reviewed
13 August 2026.

## Four pillars

| Pillar | Purpose |
| --- | --- |
| **TRUST** | Scans supported agent artifacts and sibling scripts as raw bytes, reporting BLOCK, REVIEW, CLEAR, or NOT SCANNED. |
| **GOVERN** | Records local policy, vet and deny decisions, and a hash-chained audit log. |
| **PRECISION** | Finds the smallest reviewed skill set that completely covers a task. |
| **OBSERVE** | Classifies supported local agent histories and reports usage plus coverage limits without displaying transcript text. |

![INDEX TRUST overview showing four synthetic artifacts, filters, and BLOCK, REVIEW, and CLEAR classes](docs/screenshots/trust-overview.png)

![INDEX GOVERN policy showing advisory mode, review threshold, and audit status](docs/screenshots/govern-policy.png)

Detector Ruleset V5 checks supported artifacts for technical patterns including
hidden Unicode, credential-like strings, risky shell constructs, broad tool
grants, prompt injection, autonomous egress, and evasion shapes. Findings are
redacted. Advisory signals never change a verdict alone, and unsupported or
unreadable content is reported as NOT SCANNED rather than clear.

Static analysis has limits. Context, false positives, and unknown attack patterns
still require professional review. INDEX does not replace security review,
certification, compliance assessment, or organizational approval.

## Installation

Official binaries, when all evidence is present, are published on
[GitHub Releases](https://github.com/OthmanAdi/index/releases). A complete release
includes a signed Windows x64 executable, SHA-256 checksums, signing evidence,
provenance, an SBOM, third-party notices, and a compliance receipt.

```powershell
Get-FileHash .\INDEX-0.2.0-windows-x64.exe -Algorithm SHA256
Get-Content .\SHA256SUMS.txt
```

The tag workflow fails closed without configured Authenticode signing or when
signature validation fails. This repository does not publish unsigned release
binaries.

## Build from source

Requirements:

- Node.js 20 or newer and pnpm 10
- Rust stable
- [Tauri 2 prerequisites for Windows](https://v2.tauri.app/start/prerequisites/)

```powershell
git clone https://github.com/OthmanAdi/index.git
Set-Location index
pnpm install --frozen-lockfile
pnpm check
pnpm test:release
pnpm build
pnpm tauri -- dev
```

Use the provenance-aware route for a local production build:

```powershell
pnpm tauri:build
```

A local production build is unsigned unless you configure Windows code signing.
It is a developer build, not an official INDEX distribution.

## Architecture

```text
Svelte 5 desktop UI
        |
        | typed Tauri commands
        v
Rust control plane
  +-- agent discovery and parsing
  +-- byte-oriented TRUST detectors
  +-- GOVERN policy and audit chain
  +-- exact set-cover selection
  +-- local history classification
        |
        v
OS configuration directory / index
```

The desktop application processes scans, policy, audit records, and the OBSERVE
cache locally. Set `INDEX_STATE_ROOT` to an absolute local path for isolated
smoke and acceptance runs.

## Contributing

Focused bug reports, reproducible false positives, and clearly scoped pull
requests are welcome. Run the following before submitting a pull request:

```powershell
pnpm install --frozen-lockfile
pnpm check
pnpm test:release
pnpm build
```

Use [GitHub Issues](https://github.com/OthmanAdi/index/issues) for support and
bug reports. Do not post secrets, transcript content, personal data, or local
user paths.

## License

INDEX is available under the [Mozilla Public License 2.0](LICENSE). The author,
publisher, and copyright holder is
[Ahmad Othman Ammar Adi](AUTHORS.md). Third-party components retain their
respective terms; notices and the CycloneDX SBOM are part of the release
evidence.
