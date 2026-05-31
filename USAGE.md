# Using INDEX

## First run

Launch INDEX. It scans your installed agents on open and lands on the Trust tab. Everything runs on your machine: there is no sign-in and nothing is uploaded.

## Trust

- The summary strip shows Red / Warn / Clean / Unscanned counts and a coverage line (artifacts, agents, skipped, errored).
- Artifacts are grouped by agent. Each row carries a security badge with its reading.
- Click a row to expand it: you see the file path and every finding (category, severity, message, and a redacted snippet). Secrets are redacted in the backend; the full value never reaches the UI.
- Filter with the search box, the verdict chips (red / warn / clean / unscanned), and the type chips (skill / command / hook / rule / config).
- Rescan at any time.

## Readings

- **CLEAR** (green): no findings from the current detectors.
- **REVIEW** (amber): worth a look before you trust it.
- **BLOCK** (red): a high-confidence finding.
- **NOT SCANNED** (neutral): the file was skipped (for example, over the size cap). This is never the same as clean.

## Where INDEX stores data

INDEX is stateless between runs: it scans on launch and on demand, and reads only from your agents' own skill, hook, command, rule, and config locations. It does not write a profile, an account, or telemetry.

## INDEX Pro

The free edition is the security scan in full. Three more pillars ship in INDEX Pro, for teams that need to govern a fleet: Govern (team policy plus a tamper-evident audit log), Precision (the minimal vetted skill set for a task), and Observe (which installed skills actually fire). Read about INDEX Pro at https://pearly-tower-8b9h.here.now/#index .
