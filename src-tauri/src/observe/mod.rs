// @agent-context: OBSERVE is a local-only, read-only history observability engine.
// Provider discovery freezes deterministic source manifests; parsers stream source logs;
// the disposable derived index keeps coverage and explicit skill-use evidence without
// modifying histories or uploading content. `reader` remains for one-release IPC
// compatibility while the v2 service is the truthful dashboard path.
pub mod discovery;
pub mod index;
pub mod model;
pub mod providers;
pub mod reader;
pub mod registry;
pub mod service;
