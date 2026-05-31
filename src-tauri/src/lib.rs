// @agent-context: INDEX library crate (internal codename "plumb").
// Thin Tauri wiring; real logic lives in the modules below.
// Module map:
//   models/     — universal Artifact + SecurityVerdict shapes (the frontend contract)
//   agents/     — registry of agent path specs + the filesystem scanner
//   parsers/    — frontmatter splitter + Claude settings.json hook parser
//   detection/  — the TRUST pillar: static security detectors over raw bytes
//   commands/   — Tauri IPC surface, registered in run()

mod util;
mod models;
mod parsers;
mod agents;
mod detection;
mod commands;

#[tauri::command]
fn ping() -> String {
    "pong".to_string()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            ping,
            commands::scan::scan_artifacts,
            commands::scan::list_agents
        ])
        .run(tauri::generate_context!())
        .expect("error while running INDEX");
}
