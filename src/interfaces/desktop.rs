use std::sync::Arc;

use tauri::State;

use crate::{
    adapters::{
        platform::{self, CurrentDiscovery, PlatformInfo},
        storage::sqlite_history::SqliteHistoryStore,
        vulnerabilities::{cisa_kev::CisaKevEnricher, nvd::NvdEnricher, osv::OsvSource},
    },
    core::{
        model::remediation::{
            CleanupPlan, PackageRemediationPlan, RemediationActionRecord, RemediationResult,
            SecurityUpdateApproval, SecurityUpdateBatchPreview, SecurityUpdateBatchResult,
        },
        model::vulnerability::VulnerabilityFindingsPage,
        model::{installed_software::InstalledSoftware, scan_history::ScanHistory},
        services::{inventory, remediation, vulnerability_analysis},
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
fn get_software(discovery: State<'_, CurrentDiscovery>) -> Result<Vec<InstalledSoftware>, String> {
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
fn get_platform_info() -> PlatformInfo {
    platform::info()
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
            let packages = inventory::discover(&CurrentDiscovery::default())?;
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
async fn get_package_remediation_plan(
    package_id: String,
    package_version: String,
    vulnerability_ids: Vec<String>,
) -> Result<PackageRemediationPlan, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let packages = remediation::current_packages()?;
        let package = packages
            .iter()
            .find(|item| item.id == package_id)
            .ok_or_else(|| {
                "El paquete ya no aparece instalado; actualiza el inventario".to_string()
            })?;
        if package.version != package_version {
            return Err("La versión instalada cambió desde el análisis; vuelve a analizar".into());
        }
        crate::diagnostics::info(format!(
            "IPC security update: evaluando {} ({} avisos)",
            package.name,
            vulnerability_ids.len()
        ));
        let started = std::time::Instant::now();
        let result = remediation::prepare_package_plan(package, &vulnerability_ids, &OsvSource);
        crate::diagnostics::info(format!(
            "IPC security update: {} terminó en {} ms ({})",
            package.name,
            started.elapsed().as_millis(),
            if result.is_ok() {
                "plan preparado"
            } else {
                "error"
            }
        ));
        result
    })
    .await
    .map_err(|error| format!("Falló el hilo de plan de reparación: {error}"))?
}

#[tauri::command]
async fn get_live_package_vulnerability_ids(package_id: String) -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use crate::core::ports::vulnerability_sources::VulnerabilitySource;
        let packages = remediation::current_packages()?;
        let package = packages
            .into_iter()
            .find(|item| item.id == package_id)
            .ok_or_else(|| "El paquete actualizado ya no aparece instalado".to_string())?;
        OsvSource.query(&[package]).map(|findings| {
            findings
                .into_iter()
                .map(|finding| finding.vulnerability_id)
                .collect()
        })
    })
    .await
    .map_err(|error| format!("Falló la verificación OSV del paquete: {error}"))?
}

#[tauri::command]
async fn get_remediation_history(
    storage: State<'_, StorageState>,
) -> Result<Vec<RemediationActionRecord>, String> {
    let history = storage_ready(&storage).await?;
    tauri::async_runtime::spawn_blocking(move || history.recent_remediation_actions())
        .await
        .map_err(|error| format!("Falló el hilo del historial de reparaciones: {error}"))?
}

#[tauri::command]
async fn get_cleanup_plan() -> Result<CleanupPlan, String> {
    tauri::async_runtime::spawn_blocking(remediation::prepare_cleanup_plan)
        .await
        .map_err(|error| format!("Falló el hilo de limpieza: {error}"))?
}

#[tauri::command]
async fn execute_cleanup(approved_simulation: String) -> Result<RemediationResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let (code, output) = remediation::execute_cleanup(&approved_simulation)?;
        Ok(RemediationResult {
            package_name: "apt autoremove".into(),
            exit_code: Some(code),
            output,
            success: code == 0,
            verification: None,
            history_error: None,
        })
    })
    .await
    .map_err(|error| format!("Falló el hilo de limpieza: {error}"))?
}

#[tauri::command]
async fn get_package_vulnerability_findings(
    storage: State<'_, StorageState>,
    package_id: String,
) -> Result<Vec<crate::core::model::vulnerability::VulnerabilityFinding>, String> {
    let history = storage_ready(&storage).await?;
    tauri::async_runtime::spawn_blocking(move || {
        history.add_package_remediation_findings(&package_id)
    })
    .await
    .map_err(|error| format!("Falló la carga de CVE del paquete: {error}"))?
}

#[tauri::command]
async fn get_latest_package_vulnerability_findings(
    storage: State<'_, StorageState>,
    package_id: String,
) -> Result<Vec<crate::core::model::vulnerability::VulnerabilityFinding>, String> {
    let history = storage_ready(&storage).await?;
    tauri::async_runtime::spawn_blocking(move || history.latest_findings_for_package(&package_id))
        .await
        .map_err(|error| format!("Falló la carga de avisos del paquete: {error}"))?
}

#[tauri::command]
async fn get_vulnerable_package_ids(
    storage: State<'_, StorageState>,
) -> Result<Vec<String>, String> {
    let history = storage_ready(&storage).await?;
    tauri::async_runtime::spawn_blocking(move || history.latest_vulnerable_package_ids())
        .await
        .map_err(|error| format!("Falló la carga de paquetes vulnerables: {error}"))?
}

#[tauri::command]
async fn get_security_update_checkpoint(
    storage: State<'_, StorageState>,
) -> Result<Option<crate::core::model::remediation::SecurityUpdateCheckpoint>, String> {
    let history = storage_ready(&storage).await?;
    tauri::async_runtime::spawn_blocking(move || history.get_security_update_checkpoint())
        .await
        .map_err(|error| format!("Falló la lectura del progreso de actualizaciones: {error}"))?
}

#[tauri::command]
async fn save_security_update_checkpoint(
    storage: State<'_, StorageState>,
    payload: String,
) -> Result<(), String> {
    if payload.len() > 250_000_000 {
        return Err("El checkpoint de actualizaciones supera el límite permitido".into());
    }
    let history = storage_ready(&storage).await?;
    tauri::async_runtime::spawn_blocking(move || history.save_security_update_checkpoint(&payload))
        .await
        .map_err(|error| format!("Falló el guardado del progreso de actualizaciones: {error}"))?
}

#[tauri::command]
async fn get_remediation_queue(
    storage: State<'_, StorageState>,
) -> Result<Vec<crate::core::model::vulnerability::VulnerabilityFinding>, String> {
    let history = storage_ready(&storage).await?;
    tauri::async_runtime::spawn_blocking(move || history.remediation_queue())
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn import_remediation_findings(
    storage: State<'_, StorageState>,
    findings: Vec<crate::core::model::vulnerability::VulnerabilityFinding>,
) -> Result<(), String> {
    let history = storage_ready(&storage).await?;
    tauri::async_runtime::spawn_blocking(move || history.import_remediation_findings(&findings))
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn remove_remediation_package(
    storage: State<'_, StorageState>,
    package_id: String,
) -> Result<(), String> {
    let history = storage_ready(&storage).await?;
    tauri::async_runtime::spawn_blocking(move || history.remove_remediation_package(&package_id))
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn clear_remediation_queue(storage: State<'_, StorageState>) -> Result<(), String> {
    let history = storage_ready(&storage).await?;
    tauri::async_runtime::spawn_blocking(move || history.clear_remediation_queue())
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn execute_remediation(
    storage: State<'_, StorageState>,
    package_id: String,
    package_name: String,
    candidate_version: String,
    simulation: String,
    installed_version: String,
    vulnerability_ids: Vec<String>,
    covered_vulnerability_ids: Vec<String>,
) -> Result<RemediationResult, String> {
    let history = storage_ready(&storage).await?;
    tauri::async_runtime::spawn_blocking(move || {
        let packages = remediation::current_packages()?;
        let package = packages
            .iter()
            .find(|item| item.id == package_id)
            .ok_or_else(|| "El paquete ya no aparece instalado".to_string())?;
        if package.name != package_name {
            return Err("La identidad del paquete cambió desde que se aprobó el plan".into());
        }
        if package.version != installed_version {
            if !remediation::deb_version_at_least(&package.version, &candidate_version) {
                return Err(format!(
                    "La versión instalada de {package_name} cambió a {}, pero aún no alcanza la candidata aprobada {}; vuelve a evaluar el plan",
                    package.version, candidate_version
                ));
            }
            let output = format!(
                "{package_name} ya quedó actualizado a {} durante una actualización anterior del lote.",
                package.version
            );
            let history_error = covered_vulnerability_ids
                .iter()
                .map(|id| {
                    history.record_remediation_action(
                        &package_name,
                        id,
                        &candidate_version,
                        true,
                        &output,
                    )
                })
                .find_map(Result::err);
            return Ok(RemediationResult {
                package_name,
                exit_code: Some(0),
                output,
                success: true,
                verification: None,
                history_error,
            });
        }
        let current_plan =
            remediation::prepare_package_plan(package, &vulnerability_ids, &OsvSource)?;
        let mut current_covered = current_plan
            .covered_findings
            .iter()
            .map(|finding| finding.vulnerability_id.clone())
            .collect::<Vec<_>>();
        let mut approved_covered = covered_vulnerability_ids;
        current_covered.sort();
        approved_covered.sort();
        if !current_plan.can_apply
            || current_plan.candidate_version.as_deref() != Some(candidate_version.as_str())
            || current_covered != approved_covered
        {
            return Err("La evidencia o la candidata cambiaron; vuelve a evaluar el plan".into());
        }
        if current_plan.simulation != simulation {
            crate::diagnostics::info(format!(
                "Actualización: la simulación de {package_name} cambió por el estado actual de apt; se usará la simulación revalidada"
            ));
        }
        let (code, output) = remediation::execute_upgrade(
            &package_name,
            &candidate_version,
            &current_plan.simulation,
            &package.version,
        )?;
        let success = code == 0;
        let history_error = current_plan
            .covered_findings
            .iter()
            .filter_map(|finding| {
                finding.fixed_version.as_deref().map(|fixed_version| {
                    history.record_remediation_action(
                        &package_name,
                        &finding.vulnerability_id,
                        fixed_version,
                        success,
                        &output,
                    )
                })
            })
            .find_map(Result::err);
        Ok(RemediationResult {
            package_name,
            exit_code: Some(code),
            output,
            success,
            verification: None,
            history_error,
        })
    })
    .await
    .map_err(|error| format!("Falló el hilo de actualización: {error}"))?
}

fn prepare_security_update_batch(
    approvals: &[SecurityUpdateApproval],
) -> Result<SecurityUpdateBatchPreview, String> {
    if !cfg!(target_os = "linux") {
        return Err(
            "Las actualizaciones de seguridad todavía no están disponibles en esta plataforma"
                .into(),
        );
    }
    if approvals.len() > 2000 {
        return Err("El lote supera el máximo de 2000 paquetes".into());
    }
    let packages = remediation::current_packages()?;
    let mut pending = Vec::new();
    let mut already_current = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for approval in approvals {
        if !seen.insert(approval.package_id.as_str()) {
            return Err(format!(
                "El paquete {} está duplicado en el lote",
                approval.package_name
            ));
        }
        let package = packages
            .iter()
            .find(|package| package.id == approval.package_id)
            .ok_or_else(|| format!("{} ya no está instalado", approval.package_name))?;
        if package.name != approval.package_name {
            return Err(format!(
                "La identidad de {} cambió desde el análisis",
                approval.package_name
            ));
        }
        if remediation::deb_version_at_least(&package.version, &approval.candidate_version) {
            already_current.push(approval.package_id.clone());
            continue;
        }
        if !remediation::deb_version_at_least(&approval.candidate_version, &package.version) {
            return Err(format!(
                "La candidata de {} es anterior a la versión instalada",
                approval.package_name
            ));
        }
        pending.push(approval);
    }
    if pending.is_empty() {
        return Ok(SecurityUpdateBatchPreview {
            package_ids: Vec::new(),
            already_current_package_ids: already_current,
            simulation: String::new(),
        });
    }
    let package_specs = pending
        .iter()
        .map(|approval| format!("{}={}", approval.package_name, approval.candidate_version))
        .collect::<Vec<_>>();
    let (simulation, ok) = remediation::simulate_update_batch(&package_specs)?;
    if !ok || !remediation::update_batch_simulation_is_safe(&simulation, &package_specs) {
        return Err(format!(
            "La simulación conjunta de apt falló, es demasiado larga o propone retiradas. No se aplicará el lote.\n{}",
            simulation
        ));
    }
    Ok(SecurityUpdateBatchPreview {
        package_ids: pending
            .iter()
            .map(|approval| approval.package_id.clone())
            .collect(),
        already_current_package_ids: already_current,
        simulation,
    })
}

#[tauri::command]
async fn get_security_update_batch_preview(
    approvals: Vec<SecurityUpdateApproval>,
) -> Result<SecurityUpdateBatchPreview, String> {
    tauri::async_runtime::spawn_blocking(move || prepare_security_update_batch(&approvals))
        .await
        .map_err(|error| format!("Falló el hilo de simulación conjunta: {error}"))?
}

#[tauri::command]
async fn execute_security_update_batch(
    storage: State<'_, StorageState>,
    approvals: Vec<SecurityUpdateApproval>,
    approved_simulation: String,
    approved_package_ids: Vec<String>,
) -> Result<SecurityUpdateBatchResult, String> {
    let history = storage_ready(&storage).await?;
    tauri::async_runtime::spawn_blocking(move || {
        let current = prepare_security_update_batch(&approvals)?;
        let mut current_ids = current.package_ids.clone();
        let mut approved_ids = approved_package_ids;
        current_ids.sort();
        approved_ids.sort();
        if current_ids != approved_ids || current.simulation != approved_simulation {
            return Err(
                "El estado de apt cambió desde la vista previa conjunta. Vuelve a revisar el lote"
                    .into(),
            );
        }
        let package_specs = approvals
            .iter()
            .filter(|approval| current.package_ids.contains(&approval.package_id))
            .map(|approval| format!("{}={}", approval.package_name, approval.candidate_version))
            .collect::<Vec<_>>();
        let (exit_code, output) = if package_specs.is_empty() {
            (
                0,
                "Todos los paquetes elegibles ya estaban actualizados por dependencias del lote."
                    .into(),
            )
        } else {
            crate::diagnostics::info(format!(
                "Security update batch: solicitando una autorización para {} paquetes",
                package_specs.len()
            ));
            let mut command = std::process::Command::new("pkexec");
            command.args(["apt-get", "--yes", "install", "--only-upgrade", "--"]);
            command.args(&package_specs);
            let result = command.output().map_err(|error| {
                format!("No se pudo iniciar el lote autorizado de apt: {error}")
            })?;
            let mut output = String::from_utf8_lossy(&result.stdout).into_owned();
            output.push_str(&String::from_utf8_lossy(&result.stderr));
            (result.status.code().unwrap_or(-1), output)
        };
        let after = remediation::current_packages()?;
        let completed_package_ids = approvals
            .iter()
            .filter(|approval| {
                current
                    .already_current_package_ids
                    .contains(&approval.package_id)
                    || after.iter().any(|package| {
                        package.id == approval.package_id
                            && remediation::deb_version_at_least(
                                &package.version,
                                &approval.candidate_version,
                            )
                    })
            })
            .map(|approval| approval.package_id.clone())
            .collect::<Vec<_>>();
        let failed_package_ids = approvals
            .iter()
            .filter(|approval| !completed_package_ids.contains(&approval.package_id))
            .map(|approval| approval.package_id.clone())
            .collect::<Vec<_>>();
        let history_error = approvals
            .iter()
            .filter(|approval| completed_package_ids.contains(&approval.package_id))
            .flat_map(|approval| {
                approval.covered_vulnerability_ids.iter().map(|id| {
                    history.record_remediation_action(
                        &approval.package_name,
                        id,
                        &approval.candidate_version,
                        true,
                        &output,
                    )
                })
            })
            .find_map(Result::err);
        Ok(SecurityUpdateBatchResult {
            exit_code,
            output,
            success: failed_package_ids.is_empty() && exit_code == 0,
            completed_package_ids,
            failed_package_ids,
            history_error,
        })
    })
    .await
    .map_err(|error| format!("Falló el hilo del lote autorizado: {error}"))?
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
    #[cfg(target_os = "linux")]
    let result = std::process::Command::new("xdg-open").arg(&url).spawn();
    #[cfg(windows)]
    let result = std::process::Command::new("cmd.exe")
        .args(["/C", "start", "", &url])
        .spawn();
    #[cfg(target_os = "macos")]
    let result = std::process::Command::new("open").arg(&url).spawn();
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    return Err("Abrir enlaces no está implementado para esta plataforma".into());
    #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
    result
        .map(|_| ())
        .map_err(|error| format!("No se pudo abrir OSV en el navegador: {error}"))
}

pub fn run() {
    let storage: StorageState = Arc::new(tokio::sync::OnceCell::new());
    let storage_for_setup = Arc::clone(&storage);
    tauri::Builder::default()
        .manage(CurrentDiscovery::default())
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
            get_platform_info,
            get_scan_history,
            analyze_vulnerabilities,
            get_vulnerability_findings_page,
            get_package_remediation_plan,
            get_live_package_vulnerability_ids,
            get_remediation_history,
            get_cleanup_plan,
            execute_cleanup,
            get_package_vulnerability_findings,
            get_latest_package_vulnerability_findings,
            get_vulnerable_package_ids,
            get_security_update_checkpoint,
            save_security_update_checkpoint,
            get_remediation_queue,
            import_remediation_findings,
            remove_remediation_package,
            clear_remediation_queue,
            execute_remediation,
            get_security_update_batch_preview,
            execute_security_update_batch,
            open_osv_vulnerability
        ])
        .run(tauri::generate_context!("tauri.conf.json"))
        .expect("No se pudo iniciar SBuln");
}
