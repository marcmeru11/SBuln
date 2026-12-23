use tauri::State;

use crate::{
    adapters::linux::dpkg::DpkgDiscovery,
    core::{model::installed_software::InstalledSoftware, services::inventory},
};

#[tauri::command]
fn get_software(discovery: State<'_, DpkgDiscovery>) -> Result<Vec<InstalledSoftware>, String> {
    inventory::discover(&*discovery)
}

pub fn run() {
    tauri::Builder::default()
        .manage(DpkgDiscovery)
        .invoke_handler(tauri::generate_handler![get_software])
        .run(tauri::generate_context!("tauri.conf.json"))
        .expect("No se pudo iniciar SBuln");
}
