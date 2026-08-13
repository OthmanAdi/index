// @agent-context: INDEX library crate and Tauri entry wiring.
// Thin Tauri wiring; real logic lives in the modules below.
// Module map:
//   models/     — universal Artifact + SecurityVerdict shapes (the frontend contract)
//   agents/     — registry of agent path specs + the filesystem scanner
//   parsers/    — frontmatter splitter + Claude settings.json hook parser
//   detection/  — the TRUST pillar: static security detectors over raw bytes
//   commands/   — Tauri IPC surface, registered in run()

mod agents;
mod commands;
mod detection;
mod govern;
mod models;
mod observe;
mod parsers;
mod precision;
mod proof_mode;
mod state_paths;
mod util;

#[tauri::command]
fn ping() -> String {
    "pong".to_string()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    if let Err(message) = state_paths::initialize() {
        eprintln!("INDEX fatal state path error: {message}");
        std::process::exit(1);
    }
    let builder = tauri::Builder::default();
    // Registered first, before any other plugin or IPC wiring: a second INDEX process
    // would race the first one's read-then-append audit writes and fork the
    // tamper-evident hash chain. The callback is a no-op on purpose — the second
    // launch just exits; no focus/raise behavior is needed for a single-window app.
    #[cfg(desktop)]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|_app, _argv, _cwd| {}));
    builder
        .plugin(tauri_plugin_opener::init())
        .setup(|_app| {
            // In debug builds, open the webview devtools automatically so the console is
            // visible without a keyboard shortcut. Excluded from release.
            #[cfg(debug_assertions)]
            {
                use tauri::Manager;
                if let Some(w) = _app.get_webview_window("main") {
                    w.open_devtools();
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            ping,
            commands::scan::scan_artifacts,
            commands::scan::scan_discovery_report,
            commands::scan::list_agents,
            commands::govern::get_policy,
            commands::govern::get_govern_snapshot,
            commands::govern::set_policy,
            commands::govern::get_vetted,
            commands::govern::vet_artifact,
            commands::govern::unvet_artifact,
            commands::govern::deny_artifact,
            commands::govern::get_audit_log,
            commands::govern::verify_audit,
            commands::precision::precision_translate,
            commands::observe::observe_history_stats,
            commands::observe::observe_skill_stats
        ])
        .run(tauri::generate_context!())
        .unwrap_or_else(|e| {
            eprintln!("INDEX fatal error: {e}");
            std::process::exit(1);
        });
}
