use std::process::Command;

use percent_encoding::percent_decode_str;
use reqwest::blocking::Client;
use serde::Deserialize;

use crate::core::{
    model::{installed_software::InstalledSoftware, remediation::RemediationPlan},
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

pub fn prepare_plan(
    package: &InstalledSoftware,
    vulnerability_id: &str,
) -> Result<RemediationPlan, String> {
    if !valid_identifier(vulnerability_id) || !package.id.starts_with("dpkg:") {
        return Err("El paquete o identificador no es válido para este plan".into());
    }
    let evidence_url = format!("https://osv.dev/vulnerability/{vulnerability_id}");
    let (source_name, source_version, ecosystem) = package
        .package_url
        .as_deref()
        .and_then(parse_deb_purl)
        .ok_or_else(|| "No hay identidad PURL Debian/Ubuntu para validar el aviso".to_string())?;

    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .user_agent("SBuln/0.3 (local remediation planning)")
        .build()
        .map_err(|error| error.to_string())?;
    let query_ecosystem = current_osv_ecosystem(&ecosystem)?;
    let advisory: OsvAdvisory = client
        .get(format!("https://api.osv.dev/v1/vulns/{vulnerability_id}"))
        .send()
        .and_then(reqwest::blocking::Response::error_for_status)
        .map_err(|error| format!("No se pudo consultar la evidencia OSV: {error}"))?
        .json()
        .map_err(|error| format!("Respuesta de OSV inválida: {error}"))?;

    let matching_affected = advisory
        .affected
        .iter()
        .filter(|affected| {
            affected.package.name.eq_ignore_ascii_case(&source_name)
                && affected
                    .package
                    .ecosystem
                    .eq_ignore_ascii_case(&query_ecosystem)
        })
        .collect::<Vec<_>>();
    if matching_affected.is_empty() {
        return Err(format!(
            "OSV no incluye {source_name} en {query_ecosystem} para este aviso"
        ));
    }
    let fixed_versions = matching_affected
        .iter()
        .flat_map(|affected| affected.ranges.iter())
        .flat_map(|range| range.events.iter())
        .filter_map(|event| event.fixed.clone())
        .collect::<Vec<_>>();
    let (candidate_version, simulation, simulation_ok) = apt_simulation(&package.name)?;
    let fixed_version = fixed_versions
        .iter()
        .find(|fixed| {
            deb_version_lt(&source_version, fixed)
                && candidate_version
                    .as_ref()
                    .is_some_and(|candidate| !deb_version_lt(candidate, fixed))
        })
        .or_else(|| {
            fixed_versions
                .iter()
                .find(|fixed| deb_version_lt(&source_version, fixed))
        })
        .cloned();
    if fixed_version.is_none() && !fixed_versions.is_empty() {
        return Err("OSV indica que la versión fuente instalada ya está corregida".into());
    }
    let removals_detected = simulation.lines().any(|line| {
        line.trim_start().starts_with("Remv ")
            || line.to_ascii_lowercase().contains("will be removed")
    });
    let candidate_covers_fix = fixed_version.as_ref().is_some_and(|fixed| {
        candidate_version
            .as_ref()
            .is_some_and(|candidate| !deb_version_lt(candidate, fixed))
    });
    let can_apply = simulation_ok && candidate_covers_fix && !removals_detected;
    let reason = if fixed_version.is_none() {
        Some(
            "OSV no publicó una versión corregida verificable para este paquete y ecosistema."
                .into(),
        )
    } else if !simulation_ok {
        Some("apt no pudo simular una actualización segura para este paquete.".into())
    } else if removals_detected {
        Some("La simulación de apt propone quitar paquetes; la remediación queda bloqueada para revisión manual.".into())
    } else if !candidate_covers_fix {
        Some("La versión candidata de los repositorios no alcanza la versión corregida indicada por OSV.".into())
    } else {
        None
    };
    let confidence = if can_apply { "Alta" } else { "Insuficiente" };
    let recommendation = match (&fixed_version, &candidate_version) {
        (Some(fixed), Some(candidate)) => format!(
            "OSV indica corregido desde {fixed}; apt ofrece {candidate} para {}.",
            package.name
        ),
        (Some(fixed), None) => {
            format!("OSV indica corregido desde {fixed}; no hay candidato disponible en apt.")
        }
        _ => "No hay una versión corregida confirmada en la evidencia OSV consultada.".into(),
    };

    Ok(RemediationPlan {
        package_id: package.id.clone(),
        package_name: package.name.clone(),
        installed_version: package.version.clone(),
        vulnerability_id: vulnerability_id.into(),
        fixed_version,
        evidence_url,
        confidence: confidence.into(),
        recommendation,
        simulation,
        candidate_version,
        can_apply,
        removals_detected,
        reason,
    })
}

pub fn execute_upgrade(
    package_name: &str,
    fixed_version: &str,
    approved_candidate: &str,
    approved_simulation: &str,
    approved_installed: &str,
) -> Result<(i32, String), String> {
    if !valid_package_name(package_name)
        || !valid_deb_version(fixed_version)
        || !valid_deb_version(approved_candidate)
    {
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
    let (_, simulation, ok) = apt_simulation(package_name)?;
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
    let candidate = apt_candidate(package_name)?
        .ok_or_else(|| "apt no ofrece una versión candidata".to_string())?;
    if candidate != approved_candidate {
        return Err(
            "La candidata de apt cambió desde que se preparó el plan; vuelve a evaluarlo".into(),
        );
    }
    let meets_fix = Command::new("dpkg")
        .args(["--compare-versions", &candidate, "ge", fixed_version])
        .status()
        .is_ok_and(|status| status.success());
    if !meets_fix {
        return Err("La versión candidata cambió y ya no alcanza la versión corregida".into());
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
    let candidate = apt_candidate(package_name)?;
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
    Ok((candidate, limit_output(simulation), output.status.success()))
}

fn limit_output(output: String) -> String {
    let mut chars = output.chars();
    let mut limited: String = chars.by_ref().take(16_000).collect();
    if chars.next().is_some() {
        limited.push_str("\n[Salida truncada]");
    }
    limited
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
}
