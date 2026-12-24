use std::sync::Arc;

use tauri::State;

use crate::{
    adapters::{
        linux::dpkg::DpkgDiscovery,
        storage::sqlite_history::SqliteHistoryStore,
        vulnerabilities::{cisa_kev::CisaKevEnricher, nvd::NvdEnricher, osv::OsvSource},
    },
    core::{
        model::vulnerability::VulnerabilityFindingsPage,
        model::{installed_software::InstalledSoftware, scan_history::ScanHistory},
        services::{inventory, vulnerability_analysis},
    },
};

type StorageState = Arc<tokio::sync::OnceCell<Result<SqliteHistoryStore, String>>>;

async fn storage_ready(storage: &StorageState) -> Result<SqliteHistoryStore, String> {
    loop {
        if let Some(result) = storage.get() {
            return result.clone();
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

#[tauri::command]
fn get_software(discovery: State<'_, DpkgDiscovery>) -> Result<Vec<InstalledSoftware>, String> {
    let started = std::time::Instant::now();
    crate::diagnostics::info("IPC get_software: inicio de descubrimiento dpkg");
    let result = inventory::discover(&*discovery);
    match &result {
        Ok(packages) => crate::diagnostics::info(format!(
            "IPC get_software: {} paquetes en {} ms",
            packages.len(),
            started.elapsed().as_millis()
        )),
        Err(error) => crate::diagnostics::error(format!(
            "IPC get_software falló tras {} ms: {error}",
            started.elapsed().as_millis()
        )),
    }
    result
}

#[tauri::command]
async fn get_scan_history(storage: State<'_, StorageState>) -> Result<ScanHistory, String> {
    crate::diagnostics::info("Historial: cargando últimos escaneos");
    let history = storage_ready(&storage).await?;
    let result = tauri::async_runtime::spawn_blocking(move || inventory::history(&history, 30))
        .await
        .map_err(|error| format!("Falló el hilo del historial: {error}"))?;
    if let Err(error) = &result {
        crate::diagnostics::error(format!("Historial: carga fallida: {error}"));
    }
    result
}

#[tauri::command]
async fn analyze_vulnerabilities(
    storage: State<'_, StorageState>,
) -> Result<VulnerabilityFindingsPage, String> {
    let cache = storage_ready(&storage).await?;
    tauri::async_runtime::spawn_blocking(move || {
        crate::diagnostics::info("Análisis iniciado en hilo de trabajo");
        let result = (|| {
            let packages = inventory::discover(&DpkgDiscovery)?;
            let osv = OsvSource;
            let nvd = NvdEnricher;
            let kev = CisaKevEnricher;
            let report =
                vulnerability_analysis::analyze_and_cache(&packages, &osv, &[&nvd, &kev], &cache)?;
            crate::diagnostics::info(format!(
                "Análisis guardado; solicitando primera página de {} hallazgos",
                report.total_findings
            ));
            use crate::core::ports::vulnerability_cache::VulnerabilityCache;
            cache
                .latest_findings_page(1, "", "", "")?
                .ok_or_else(|| "No se encontró el informe recién guardado".to_string())
        })();
        match &result {
            Ok(page) => crate::diagnostics::info(format!(
                "Análisis finalizado: página {} con {} de {} hallazgos, {} fuentes",
                page.page,
                page.findings.len(),
                page.total_findings,
                page.sources.len()
            )),
            Err(error) => crate::diagnostics::error(format!("Análisis fallido: {error}")),
        }
        result
    })
    .await
    .map_err(|error| format!("Falló el hilo de análisis: {error}"))?
}

#[tauri::command]
async fn get_vulnerability_findings_page(
    storage: State<'_, StorageState>,
    page: usize,
    query: String,
    severity: String,
    exploited: String,
) -> Result<Option<VulnerabilityFindingsPage>, String> {
    let cache = storage_ready(&storage).await?;
    tauri::async_runtime::spawn_blocking(move || {
        use crate::core::ports::vulnerability_cache::VulnerabilityCache;
        cache.latest_findings_page(page, &query, &severity, &exploited)
    })
    .await
    .map_err(|error| format!("Falló la consulta de página: {error}"))?
}

#[tauri::command]
fn open_osv_vulnerability(vulnerability_id: String) -> Result<(), String> {
    if vulnerability_id.is_empty()
        || vulnerability_id.len() > 200
        || !vulnerability_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err("Identificador de vulnerabilidad no válido".into());
    }
    let url = format!("https://osv.dev/vulnerability/{vulnerability_id}");
    std::process::Command::new("xdg-open")
        .arg(url)
        .spawn()
        .map(|_| ())
        .map_err(|error| format!("No se pudo abrir OSV en el navegador: {error}"))
}

pub fn run() {
    let storage: StorageState = Arc::new(tokio::sync::OnceCell::new());
    let storage_for_setup = Arc::clone(&storage);
    tauri::Builder::default()
        .manage(DpkgDiscovery)
        .manage(storage)
        .setup(move |_| {
            tauri::async_runtime::spawn(async move {
                crate::diagnostics::info("Arranque: abriendo almacenamiento en segundo plano");
                let result = tauri::async_runtime::spawn_blocking(SqliteHistoryStore::open_default)
                    .await
                    .map_err(|error| format!("Falló el hilo de almacenamiento: {error}"))
                    .and_then(|result| result);
                match &result {
                    Ok(_) => crate::diagnostics::info("Arranque: almacenamiento listo"),
                    Err(error) => crate::diagnostics::error(format!(
                        "Arranque: almacenamiento fallido: {error}"
                    )),
                }
                let _ = storage_for_setup.set(result);
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_software,
            get_scan_history,
            analyze_vulnerabilities,
            get_vulnerability_findings_page,
            open_osv_vulnerability
        ])
        .run(tauri::generate_context!("tauri.conf.json"))
        .expect("No se pudo iniciar SBuln");
}
