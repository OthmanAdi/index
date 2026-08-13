// @agent-context: PRECISION — the "task -> minimal vetted skill set" reducer for the
//   trust-control-plane. Given a free-text task, it tokenizes the task, tokenizes each
//   vetted (non-Red) skill, and runs a deterministic greedy EXACT set-cover to pick the
//   smallest subset of skills whose combined tokens cover the task's tokens. The headline
//   metric is the reduction: selected.len vs the total vetted pool. This module owns the
//   pure algorithm (setcover); the IPC layer (commands/precision.rs) wires it to scan_all
//   No file I/O lives here — setcover is pure and order-independent.
pub mod setcover;
