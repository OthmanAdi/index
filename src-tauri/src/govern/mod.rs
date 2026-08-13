// @agent-context: GOVERN — append-only governance surfaces for the trust-control-plane.
//   audit — a tamper-evident sha256 hash-chain of actor/action events (JSONL on disk).
// Each record links to the previous via prev_hash so any edit/reorder/delete of the
// file breaks the chain at the first altered link. This module owns the on-disk format;
// the IPC layer (commands/) wires append/read/verify to the frontend.
pub mod audit;
