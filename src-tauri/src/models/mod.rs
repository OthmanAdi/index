// @agent-context: universal data models shared across the scanner, detectors, and IPC.
//   artifact    — the one shape every parser produces (the frontend contract)
//   security    — TRUST verdict types (levels, findings, the aggregate report)
//   scan        — the ScanOutcome wrapper returned by the scan IPC command
//   provenance  — where an artifact came from (repo, marketplace, author, signing)
pub mod artifact;
pub mod policy;
pub mod provenance;
pub mod scan;
pub mod security;
