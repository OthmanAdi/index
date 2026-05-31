// @agent-context: detection layer. trust = the security pillar (static detectors
// over raw bytes producing a SecurityVerdict). sibling = capped bundled-payload scan
// that runs the trust detectors over a SKILL.md's neighbouring scripts/reference/assets
// and re-labels each finding back onto the parent skill.
pub mod sibling;
pub mod trust;
