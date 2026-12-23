use tauri::State;

use crate::{
    adapters::{linux::dpkg::DpkgDiscovery, storage::sqlite_history::SqliteHistoryStore},
    core::{
        model::{scan::InventoryScan, scan_history::ScanHistory},
        services::inventory,
    },
};

#[tauri::command]
fn get_software(
    discovery: State<'_, DpkgDiscovery>,
    history: State<'_, SqliteHistoryStore>,
) -> Result<InventoryScan, String> {
    inventory::scan(&*discovery, &*history)
}

#[tauri::command]
fn get_scan_history(history: State<'_, SqliteHistoryStore>) -> Result<ScanHistory, String> {
    inventory::history(&*history, 30)
}

pub fn run() {
    let history =
        SqliteHistoryStore::open_default().expect("No se pudo abrir la base local de SBuln");
    tauri::Builder::default()
        .manage(DpkgDiscovery)
        .manage(history)
        .invoke_handler(tauri::generate_handler![get_software, get_scan_history])
        .run(tauri::generate_context!("tauri.conf.json"))
        .expect("No se pudo iniciar SBuln");
}
