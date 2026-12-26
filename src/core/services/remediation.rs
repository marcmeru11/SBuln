use std::process::Command;

use percent_encoding::percent_decode_str;
use reqwest::blocking::Client;
use serde::Deserialize;

use crate::core::{
    model::{
        installed_software::InstalledSoftware,
        remediation::{CleanupPlan, PackageRemediationPlan, RemediationFindingStatus},
    },
    services::inventory,
};

#[derive(Deserialize)]
struct OsvAdvisory {
    #[serde(default)]
    affected: Vec<OsvAffected>,
}
#[derive(Deserialize)]
struct OsvAffected {
    package: OsvPackage,
    #[serde(default)]
    ranges: Vec<OsvRange>,
}
#[derive(Deserialize)]
struct OsvPackage {
    ecosystem: String,
    name: String,
}
#[derive(Deserialize)]
struct OsvRange {
    #[serde(default)]
    events: Vec<OsvEvent>,
}
#[derive(Deserialize)]
struct OsvEvent {
    fixed: Option<String>,
}

pub fn prepare_package_plan(
    package: &InstalledSoftware,
    vulnerability_ids: &[String],
) -> Result<PackageRemediationPlan, String> {
    if !package.id.starts_with("dpkg:") {
        return Err("El paquete no es válido para este plan".into());
    }
    let (source_name, source_version, distribution) = package
        .package_url
        .as_deref()
        .and_then(parse_deb_purl)
        .ok_or_else(|| "No hay identidad PURL Debian/Ubuntu para validar los avisos".to_string())?;

    // apt can rule out a package before any OSV detail requests are needed.
    // This matters for kernel packages that may have hundreds of selected CVEs.
    let (candidate_version, simulation, simulation_ok) = apt_simulation(&package.name)?;
    let update_available = candidate_version
        .as_deref()
        .is_some_and(|candidate| deb_version_lt(&package.version, candidate));
    let simulation_installs_candidate = candidate_version.as_deref().is_some_and(|candidate| {
        simulation_installs_package(&simulation, &package.name, candidate)
    });
    let removals_detected = simulation_has_removals(&simulation);
    let early_reason = if !update_available {
        Some(format!(
            "apt no ofrece una versión más nueva que la instalada (instalada: {}; candidata: {}). Actualiza el índice de paquetes y vuelve a evaluar.",
            package.version,
            candidate_version.as_deref().unwrap_or("ninguna")
        ))
    } else if !simulation_ok {
        Some("apt no pudo simular de forma correcta la actualización del paquete.".to_string())
    } else if removals_detected {
        Some(
            "La simulación de apt propone retirar paquetes; revisa esos cambios manualmente."
                .to_string(),
        )
    } else if !simulation_installs_candidate {
        Some("apt no incluyó la versión candidata en la simulación; puede estar retenida o bloqueada.".to_string())
    } else {
        None
    };
    if let Some(reason) = early_reason {
        let unresolved_findings = vulnerability_ids
            .iter()
            .map(|vulnerability_id| RemediationFindingStatus {
                vulnerability_id: vulnerability_id.clone(),
                fixed_version: None,
                message: reason.clone(),
            })
            .collect();
        return Ok(PackageRemediationPlan {
            package_id: package.id.clone(),
            package_name: package.name.clone(),
            installed_version: package.version.clone(),
            candidate_version,
            update_available,
            simulation,
            can_apply: false,
            covered_findings: Vec::new(),
            already_fixed_findings: Vec::new(),
            unresolved_findings,
            reason: Some(reason),
        });
    }

    let client = Client::builder()
        .connect_timeout(std::time::Duration::from_secs(4))
        .timeout(std::time::Duration::from_secs(10))
        .user_agent("SBuln/0.3 (local package remediation planning)")
        .build()
        .map_err(|error| error.to_string())?;
    let ecosystem = current_osv_ecosystem(&distribution)?;
    let mut covered_findings = Vec::new();
    let mut already_fixed_findings = Vec::new();
    let mut unresolved_findings = Vec::new();

    // Fetch advisory details with bounded concurrency. A sequential lookup made
    // a package with hundreds of CVEs take several minutes to finish planning.
    let advisory_results = std::thread::scope(|scope| {
        let chunk_size = vulnerability_ids.len().div_ceil(16).max(1);
        let handles = vulnerability_ids
            .chunks(chunk_size)
            .map(|chunk| {
                let client = &client;
                let source_name = &source_name;
                let source_version = &source_version;
                let ecosystem = &ecosystem;
                scope.spawn(move || {
                    chunk
                        .iter()
                        .map(|vulnerability_id| {
                            let result = if valid_identifier(vulnerability_id) {
                                advisory_fixed_version(
                                    client,
                                    vulnerability_id,
                                    source_name,
                                    source_version,
                                    ecosystem,
                                )
                            } else {
                                Err("Identificador de aviso no válido".into())
                            };
                            (vulnerability_id.clone(), result)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect::<Vec<_>>();
        handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap_or_default())
            .collect::<std::collections::HashMap<_, _>>()
    });

    for vulnerability_id in vulnerability_ids {
        if !valid_identifier(vulnerability_id) {
            unresolved_findings.push(RemediationFindingStatus {
                vulnerability_id: vulnerability_id.clone(),
                fixed_version: None,
                message: "Identificador de aviso no válido".into(),
            });
            continue;
        }
        match advisory_results
            .get(vulnerability_id)
            .cloned()
            .unwrap_or_else(|| Err("No se pudo completar la consulta a OSV para este aviso".into()))
        {
            Ok(Some(fixed_version)) => covered_findings.push(RemediationFindingStatus {
                vulnerability_id: vulnerability_id.clone(),
                fixed_version: Some(fixed_version),
                message: "Versión corregida encontrada en OSV".into(),
            }),
            Ok(None) => already_fixed_findings.push(RemediationFindingStatus {
                vulnerability_id: vulnerability_id.clone(),
                fixed_version: None,
                message: "La versión fuente instalada ya alcanza una versión corregida de OSV"
                    .into(),
            }),
            Err(error) => unresolved_findings.push(RemediationFindingStatus {
                vulnerability_id: vulnerability_id.clone(),
                fixed_version: None,
                message: error,
            }),
        }
    }

    let candidate_covers = |fixed: &str| {
        candidate_version
            .as_deref()
            .is_some_and(|candidate| !deb_version_lt(candidate, fixed))
    };
    let mut not_covered = Vec::new();
    let evaluated_findings = std::mem::take(&mut covered_findings);
    for finding in evaluated_findings {
        if finding
            .fixed_version
            .as_deref()
            .is_some_and(candidate_covers)
        {
            covered_findings.push(finding);
        } else {
            let message = if !update_available {
                "No hay una actualización de apt más nueva que la instalada".into()
            } else {
                "La candidata de apt no alcanza la versión corregida indicada por OSV".into()
            };
            not_covered.push(RemediationFindingStatus { message, ..finding });
        }
    }
    unresolved_findings.extend(not_covered);
    let can_apply = simulation_ok
        && update_available
        && simulation_installs_candidate
        && !removals_detected
        && !covered_findings.is_empty();
    let reason = if !update_available {
        Some("apt no ofrece una versión más nueva que la instalada; actualiza el índice de paquetes y vuelve a evaluar.".into())
    } else if !simulation_ok {
        Some("apt no pudo simular de forma correcta la actualización del paquete.".into())
    } else if removals_detected {
        Some(
            "La simulación de apt propone retirar paquetes; revisa esos cambios manualmente."
                .into(),
        )
    } else if !simulation_installs_candidate {
        Some("apt no incluyó la versión candidata en la simulación; puede estar retenida o bloqueada.".into())
    } else if covered_findings.is_empty() {
        Some("La actualización candidata no cubre ninguno de los CVE seleccionados.".into())
    } else {
        None
    };
    Ok(PackageRemediationPlan {
        package_id: package.id.clone(),
        package_name: package.name.clone(),
        installed_version: package.version.clone(),
        candidate_version,
        update_available,
        simulation,
        can_apply,
        covered_findings,
        already_fixed_findings,
        unresolved_findings,
        reason,
    })
}

fn advisory_fixed_version(
    client: &Client,
    vulnerability_id: &str,
    source_name: &str,
    source_version: &str,
    ecosystem: &str,
) -> Result<Option<String>, String> {
    let advisory: OsvAdvisory = client
        .get(format!("https://api.osv.dev/v1/vulns/{vulnerability_id}"))
        .send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .map_err(|error| format!("No se pudo consultar OSV: {error}"))?
        .json()
        .map_err(|error| format!("Respuesta de OSV inválida: {error}"))?;
    let affected = advisory.affected.iter().filter(|affected| {
        affected.package.name.eq_ignore_ascii_case(source_name)
            && affected.package.ecosystem.eq_ignore_ascii_case(ecosystem)
    });
    let fixed_versions = affected
        .flat_map(|affected| affected.ranges.iter())
        .flat_map(|range| range.events.iter())
        .filter_map(|event| event.fixed.clone())
        .collect::<Vec<_>>();
    if fixed_versions.is_empty() {
        return Err(format!(
            "OSV no publicó una versión corregida para {source_name} en {ecosystem}"
        ));
    }
    let mut applicable_fixes = fixed_versions
        .into_iter()
        .filter(|fixed| deb_version_lt(source_version, fixed))
        .collect::<Vec<_>>();
    applicable_fixes.sort_by(|left, right| {
        if left == right {
            std::cmp::Ordering::Equal
        } else if deb_version_lt(left, right) {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        }
    });
    Ok(applicable_fixes.into_iter().next())
}

pub fn prepare_cleanup_plan() -> Result<CleanupPlan, String> {
    let output = Command::new("apt-get")
        .args(["--simulate", "autoremove"])
        .output()
        .map_err(|error| format!("No se pudo simular apt autoremove: {error}"))?;
    let mut full_simulation = String::from_utf8_lossy(&output.stdout).into_owned();
    full_simulation.push_str(&String::from_utf8_lossy(&output.stderr));
    let review_complete = full_simulation.chars().count() <= 16_000;
    let packages = full_simulation
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix("Remv "))
        .filter_map(|line| line.split_whitespace().next())
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let simulation = limit_output(full_simulation);
    let can_apply = output.status.success() && !packages.is_empty() && review_complete;
    let reason = if !output.status.success() {
        Some("apt no pudo generar la simulación de limpieza.".into())
    } else if !review_complete {
        Some("La simulación es demasiado larga para revisarla completa; no se permitirá retirarlos desde aquí.".into())
    } else if packages.is_empty() {
        Some("apt no propone paquetes automáticos para retirar.".into())
    } else {
        None
    };
    Ok(CleanupPlan {
        packages,
        simulation,
        can_apply,
        reason,
    })
}

pub fn execute_cleanup(approved_simulation: &str) -> Result<(i32, String), String> {
    if approved_simulation.chars().count() > 16_100 {
        return Err("La simulación de limpieza no es válida; vuelve a evaluarla".into());
    }
    let current = prepare_cleanup_plan()?;
    if !current.can_apply || current.simulation != approved_simulation {
        return Err("La lista de paquetes cambió desde la simulación; vuelve a evaluarla".into());
    }
    let output = Command::new("pkexec")
        .args(["apt-get", "--yes", "autoremove"])
        .output()
        .map_err(|error| format!("No se pudo iniciar pkexec/apt-get autoremove: {error}"))?;
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&output.stderr));
    Ok((output.status.code().unwrap_or(-1), limit_output(combined)))
}

pub fn execute_upgrade(
    package_name: &str,
    approved_candidate: &str,
    approved_simulation: &str,
    approved_installed: &str,
) -> Result<(i32, String), String> {
    if !valid_package_name(package_name) || !valid_deb_version(approved_candidate) {
        return Err("Nombre de paquete o versión no válidos".into());
    }
    if approved_simulation.chars().count() > 16_100 {
        return Err("La vista previa de apt no es válida; vuelve a evaluar el plan".into());
    }
    let installed = Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", "--", package_name])
        .output()
        .map_err(|error| format!("No se pudo verificar la versión instalada: {error}"))?;
    if !installed.status.success()
        || String::from_utf8_lossy(&installed.stdout).trim() != approved_installed
    {
        return Err(
            "La versión instalada cambió desde que se preparó el plan; vuelve a evaluarlo".into(),
        );
    }
    let candidate_is_newer = Command::new("dpkg")
        .args([
            "--compare-versions",
            approved_candidate,
            "gt",
            approved_installed,
        ])
        .status()
        .is_ok_and(|status| status.success());
    if !candidate_is_newer {
        return Err("apt ya no ofrece una versión más nueva que la instalada".into());
    }
    let (candidate, simulation, ok) = apt_simulation(package_name)?;
    if !ok {
        return Err(format!(
            "La simulación de apt no está disponible:\n{simulation}"
        ));
    }
    if simulation != approved_simulation {
        return Err("El plan de apt cambió desde la vista previa; vuelve a evaluarlo".into());
    }
    if simulation.lines().any(|line| {
        line.trim_start().starts_with("Remv ")
            || line.to_ascii_lowercase().contains("will be removed")
    }) {
        return Err("apt propone quitar paquetes; no se ejecutará esta remediación".into());
    }
    if candidate.as_deref() != Some(approved_candidate) {
        return Err(
            "La candidata de apt cambió desde que se preparó el plan; vuelve a evaluarlo".into(),
        );
    }
    let package_spec = format!("{package_name}={approved_candidate}");
    let output = Command::new("pkexec")
        .args([
            "apt-get",
            "--yes",
            "install",
            "--only-upgrade",
            "--",
            &package_spec,
        ])
        .output()
        .map_err(|error| format!("No se pudo iniciar pkexec/apt-get: {error}"))?;
    let mut combined = String::from_utf8_lossy(&output.stdout).into_owned();
    combined.push_str(&String::from_utf8_lossy(&output.stderr));
    Ok((output.status.code().unwrap_or(-1), limit_output(combined)))
}

fn apt_simulation(package_name: &str) -> Result<(Option<String>, String, bool), String> {
    if !valid_package_name(package_name) {
        return Err("Nombre de paquete dpkg no válido".into());
    }
    let output = Command::new("apt-get")
        .args([
            "--simulate",
            "install",
            "--only-upgrade",
            "--",
            package_name,
        ])
        .output()
        .map_err(|error| format!("No se pudo simular la actualización con apt-get: {error}"))?;
    let mut simulation = String::from_utf8_lossy(&output.stdout).into_owned();
    simulation.push_str(&String::from_utf8_lossy(&output.stderr));
    let candidate = if let Some(candidate) = simulated_candidate(&simulation, package_name) {
        Some(candidate)
    } else {
        apt_candidate(package_name)?
    };
    Ok((candidate, limit_output(simulation), output.status.success()))
}

fn simulated_candidate(simulation: &str, package_name: &str) -> Option<String> {
    simulation.lines().find_map(|line| {
        let mut words = line.split_whitespace();
        if words.next() != Some("Inst") || words.next() != Some(package_name) {
            return None;
        }
        line.split_once('(')
            .and_then(|(_, version_and_rest)| version_and_rest.split_whitespace().next())
            .map(|version| version.trim_end_matches(')').to_owned())
    })
}

fn limit_output(output: String) -> String {
    let mut chars = output.chars();
    let mut limited: String = chars.by_ref().take(16_000).collect();
    if chars.next().is_some() {
        limited.push_str("\n[Salida truncada]");
    }
    limited
}

fn simulation_has_removals(simulation: &str) -> bool {
    simulation.lines().any(|line| {
        line.trim_start().starts_with("Remv ")
            || line.to_ascii_lowercase().contains("will be removed")
    })
}

fn simulation_installs_package(simulation: &str, package_name: &str, candidate: &str) -> bool {
    simulation.lines().any(|line| {
        let mut words = line.split_whitespace();
        if words.next() != Some("Inst") || words.next() != Some(package_name) {
            return false;
        }
        line.split_once('(')
            .and_then(|(_, version_and_rest)| version_and_rest.split_whitespace().next())
            .is_some_and(|version| version.trim_end_matches(')') == candidate)
    })
}

fn apt_candidate(package_name: &str) -> Result<Option<String>, String> {
    let output = Command::new("apt-cache")
        .args(["policy", "--", package_name])
        .output()
        .map_err(|error| format!("No se pudo consultar apt-cache: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "apt-cache falló: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(text.lines().find_map(|line| {
        line.trim()
            .strip_prefix("Candidate:")
            .map(str::trim)
            .filter(|value| *value != "(none)")
            .map(str::to_owned)
    }))
}

fn parse_deb_purl(purl: &str) -> Option<(String, String, String)> {
    let (kind, body) = purl.split_once(':')?;
    if kind != "pkg" {
        return None;
    }
    let (path, _) = body.split_once('?').unwrap_or((body, ""));
    let (path, version) = path.rsplit_once('@')?;
    let mut parts = path.split('/');
    if parts.next()? != "deb" {
        return None;
    }
    let distro = parts.next()?;
    let source_name = parts.next()?;
    let ecosystem = match distro {
        "debian" => "Debian",
        "ubuntu" => "Ubuntu",
        _ => return None,
    };
    // SBuln's Ubuntu PURLs predate the optional `arch=source` qualifier. The
    // package name/version are still the source identity supplied by dpkg.
    Some((
        percent_decode_str(source_name)
            .decode_utf8()
            .ok()?
            .into_owned(),
        percent_decode_str(version).decode_utf8().ok()?.into_owned(),
        ecosystem.into(),
    ))
}

fn current_osv_ecosystem(distribution: &str) -> Result<String, String> {
    let contents = std::fs::read_to_string("/etc/os-release")
        .map_err(|error| format!("No se pudo identificar la distribución: {error}"))?;
    let values: std::collections::HashMap<_, _> = contents
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key, value.trim_matches('"')))
        .collect();
    match distribution {
        "Ubuntu" => {
            let version = values
                .get("VERSION_ID")
                .ok_or("Falta VERSION_ID en os-release")?;
            let lts = values.get("VERSION_CODENAME").is_some() && version.ends_with(".04");
            Ok(if lts {
                format!("Ubuntu:{version}:LTS")
            } else {
                format!("Ubuntu:{version}")
            })
        }
        "Debian" => values
            .get("VERSION_ID")
            .map(|version| format!("Debian:{version}"))
            .ok_or_else(|| "Falta VERSION_ID en os-release".into()),
        _ => Err("Distribución no soportada por la evaluación OSV".into()),
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 200
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn deb_version_lt(left: &str, right: &str) -> bool {
    Command::new("dpkg")
        .args(["--compare-versions", left, "lt", right])
        .status()
        .is_ok_and(|status| status.success())
}
fn valid_package_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 180
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b':' | b'-' | b'_')
        })
}
fn valid_deb_version(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 200
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b':' | b'~' | b'-' | b'_')
        })
}

pub fn current_packages() -> Result<Vec<InstalledSoftware>, String> {
    inventory::discover(&crate::adapters::linux::dpkg::DpkgDiscovery)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_debian_and_ubuntu_source_purls() {
        assert_eq!(
            parse_deb_purl("pkg:deb/debian/openssl@1.2%2Bdeb12u3?arch=source").unwrap(),
            ("openssl".into(), "1.2+deb12u3".into(), "Debian".into())
        );
        assert_eq!(
            parse_deb_purl("pkg:deb/ubuntu/linux@6.8.0-52.53").unwrap(),
            ("linux".into(), "6.8.0-52.53".into(), "Ubuntu".into())
        );
        assert!(parse_deb_purl("pkg:rpm/ubuntu/linux@1").is_none());
    }

    #[test]
    fn command_arguments_are_restricted_to_package_and_deb_version_syntax() {
        assert!(valid_package_name("linux-headers-6.8.0-52-generic"));
        assert!(valid_package_name("libfoo:amd64"));
        assert!(!valid_package_name("foo;rm -rf /"));
        assert!(valid_deb_version("1:2.3-0ubuntu1~24.04"));
        assert!(!valid_deb_version("2.0 && reboot"));
        assert!(valid_identifier("UBUNTU-CVE-2024-50302"));
        assert!(!valid_identifier("../CVE"));
    }

    #[test]
    fn apt_simulation_candidate_is_read_from_the_install_line() {
        let simulation = "Inst sudo [1.9.15p5-3ubuntu5.24.04.2] (1.9.15p5-3ubuntu5.24.04.5 Ubuntu:24.04/noble-updates [amd64])\nConf sudo (1.9.15p5-3ubuntu5.24.04.5 Ubuntu:24.04/noble-updates [amd64])";
        assert_eq!(
            simulated_candidate(simulation, "sudo"),
            Some("1.9.15p5-3ubuntu5.24.04.5".into())
        );
        assert_eq!(simulated_candidate(simulation, "sudo-ldap"), None);
    }

    #[test]
    fn package_update_requires_a_strictly_newer_debian_version() {
        assert!(deb_version_lt("1.0-1", "1.0-2"));
        assert!(!deb_version_lt("1.0-2", "1.0-2"));
        assert!(!deb_version_lt("2.0-1", "1.9-9"));
    }

    #[test]
    fn cleanup_parser_only_accepts_actual_removal_lines() {
        assert!(simulation_has_removals("Remv libdemo [1.0]\n"));
        assert!(simulation_has_removals(
            "The following packages will be REMOVED:\n"
        ));
        assert!(!simulation_has_removals("Inst libdemo [1.0] (1.1 repo)\n"));
    }

    #[test]
    fn package_plan_requires_apt_simulation_to_install_the_candidate() {
        let simulation = "Inst libdemo [1.0-1] (1.2-1 noble-updates [amd64])\n";
        assert!(simulation_installs_package(simulation, "libdemo", "1.2-1"));
        assert!(!simulation_installs_package(simulation, "other", "1.2-1"));
        assert!(!simulation_installs_package(simulation, "libdemo", "1.3-1"));
    }
}
