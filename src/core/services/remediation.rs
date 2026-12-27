use std::{
    io::Read,
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};

use crate::core::{
    model::{
        installed_software::InstalledSoftware,
        remediation::{CleanupPlan, PackageRemediationPlan, RemediationFindingStatus},
    },
    ports::vulnerability_sources::VulnerabilitySource,
};

pub fn prepare_package_plan(
    package: &InstalledSoftware,
    vulnerability_ids: &[String],
    source: &dyn VulnerabilitySource,
) -> Result<PackageRemediationPlan, String> {
    let plan_started = Instant::now();
    crate::diagnostics::info(format!(
        "Plan de seguridad: iniciando {} con {} avisos",
        package.name,
        vulnerability_ids.len()
    ));
    if !package.id.starts_with("dpkg:") {
        return Err("El paquete no es válido para este plan".into());
    }
    package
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

    let candidate = candidate_version.as_deref().ok_or_else(|| {
        "apt indicó una actualización, pero no se pudo determinar su versión candidata".to_string()
    })?;
    let mut candidate_package = package.clone();
    candidate_package.version = candidate.to_owned();
    candidate_package.package_url = package
        .package_url
        .as_deref()
        .and_then(|purl| purl_at_version(purl, candidate));
    if candidate_package.package_url.is_none() {
        return Err("No se pudo preparar la identidad PURL de la candidata para OSV".into());
    }
    crate::diagnostics::info(format!(
        "Plan de seguridad: consultando OSV para {} en la candidata {}",
        package.name, candidate
    ));
    let query_started = Instant::now();
    let candidate_findings = source.query(&[candidate_package])?;
    crate::diagnostics::info(format!(
        "Plan de seguridad: OSV devolvió {} avisos para {} en {} ms",
        candidate_findings.len(),
        package.name,
        query_started.elapsed().as_millis()
    ));
    let candidate_ids = candidate_findings
        .into_iter()
        .map(|finding| finding.vulnerability_id)
        .collect::<std::collections::HashSet<_>>();
    let (covered_findings, unresolved_findings) =
        candidate_coverage(vulnerability_ids, &candidate_ids, candidate);
    let already_fixed_findings = Vec::new();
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
    crate::diagnostics::info(format!(
        "Plan de seguridad: {} terminó en {} ms ({} cubiertos, {} sin resolver)",
        package.name,
        plan_started.elapsed().as_millis(),
        covered_findings.len(),
        unresolved_findings.len()
    ));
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

pub fn prepare_cleanup_plan() -> Result<CleanupPlan, String> {
    if !cfg!(target_os = "linux") {
        return Err("La limpieza de paquetes todavía no está disponible en esta plataforma".into());
    }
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
    if !cfg!(target_os = "linux") {
        return Err("La limpieza de paquetes todavía no está disponible en esta plataforma".into());
    }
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
    if !cfg!(target_os = "linux") {
        return Err(
            "La actualización de paquetes todavía no está disponible en esta plataforma".into(),
        );
    }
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

pub fn simulate_update_batch(package_specs: &[String]) -> Result<(String, bool), String> {
    if !cfg!(target_os = "linux") {
        return Err(
            "Las actualizaciones por lote todavía no están disponibles en esta plataforma".into(),
        );
    }
    if package_specs.is_empty() || package_specs.len() > 2000 {
        return Err("El lote de paquetes no es válido".into());
    }
    if package_specs.iter().any(|spec| {
        let Some((name, version)) = spec.split_once('=') else {
            return true;
        };
        !valid_package_name(name) || !valid_deb_version(version)
    }) {
        return Err("El lote contiene un paquete o una versión no válidos".into());
    }
    let mut args = vec!["--simulate", "install", "--only-upgrade", "--"];
    args.extend(package_specs.iter().map(String::as_str));
    let output = run_command_with_timeout(
        Command::new("apt-get").args(args),
        Duration::from_secs(60),
        "La simulación conjunta de apt superó el límite de 60 segundos".into(),
    )?;
    let mut simulation = String::from_utf8_lossy(&output.stdout).into_owned();
    simulation.push_str(&String::from_utf8_lossy(&output.stderr));
    let review_complete = simulation.chars().count() <= 250_000;
    Ok((simulation, output.status.success() && review_complete))
}

pub fn update_batch_simulation_is_safe(simulation: &str, package_specs: &[String]) -> bool {
    !simulation_has_removals(simulation)
        && package_specs.iter().all(|spec| {
            spec.split_once('=').is_some_and(|(name, version)| {
                simulation_installs_package(simulation, name, version)
            })
        })
}

fn apt_simulation(package_name: &str) -> Result<(Option<String>, String, bool), String> {
    if !valid_package_name(package_name) {
        return Err("Nombre de paquete dpkg no válido".into());
    }
    let started = Instant::now();
    crate::diagnostics::info(format!(
        "apt: iniciando simulación de actualización para {package_name}"
    ));
    let output = run_command_with_timeout(
        Command::new("apt-get").args([
            "--simulate",
            "install",
            "--only-upgrade",
            "--",
            package_name,
        ]),
        Duration::from_secs(30),
        "La simulación de apt superó el límite de 30 segundos".into(),
    )
    .map_err(|error| {
        crate::diagnostics::error(format!("apt: simulación de {package_name}: {error}"));
        error
    })?;
    let mut simulation = String::from_utf8_lossy(&output.stdout).into_owned();
    simulation.push_str(&String::from_utf8_lossy(&output.stderr));
    let candidate = if let Some(candidate) = simulated_candidate(&simulation, package_name) {
        Some(candidate)
    } else {
        apt_candidate(package_name)?
    };
    crate::diagnostics::info(format!(
        "apt: simulación de {package_name} terminó en {} ms (candidata: {})",
        started.elapsed().as_millis(),
        candidate.as_deref().unwrap_or("ninguna")
    ));
    Ok((candidate, limit_output(simulation), output.status.success()))
}

fn run_command_with_timeout(
    command: &mut Command,
    timeout: Duration,
    timeout_message: String,
) -> Result<Output, String> {
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| error.to_string())?;
    let mut stdout = child.stdout.take().ok_or("No se pudo leer stdout de apt")?;
    let mut stderr = child.stderr.take().ok_or("No se pudo leer stderr de apt")?;
    let stdout_reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.read_to_end(&mut bytes);
        bytes
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stderr.read_to_end(&mut bytes);
        bytes
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait().map_err(|error| error.to_string())? {
            Some(status) => break status,
            None if started.elapsed() >= timeout => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(timeout_message);
            }
            None => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    let stdout = stdout_reader
        .join()
        .map_err(|_| "Falló el lector de salida de apt".to_string())?;
    let stderr = stderr_reader
        .join()
        .map_err(|_| "Falló el lector de errores de apt".to_string())?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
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
    let output = run_command_with_timeout(
        Command::new("apt-cache").args(["policy", "--", package_name]),
        Duration::from_secs(10),
        "apt-cache superó el límite de 10 segundos".into(),
    )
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

fn purl_at_version(purl: &str, version: &str) -> Option<String> {
    let (path, query) = purl.split_once('?').unwrap_or((purl, ""));
    let (package, _) = path.rsplit_once('@')?;
    let encoded = utf8_percent_encode(version, NON_ALPHANUMERIC);
    Some(if query.is_empty() {
        format!("{package}@{encoded}")
    } else {
        format!("{package}@{encoded}?{query}")
    })
}

fn candidate_coverage(
    vulnerability_ids: &[String],
    candidate_ids: &std::collections::HashSet<String>,
    candidate_version: &str,
) -> (Vec<RemediationFindingStatus>, Vec<RemediationFindingStatus>) {
    let mut covered = Vec::new();
    let mut unresolved = Vec::new();
    for id in vulnerability_ids {
        let still_affected = candidate_ids.contains(id);
        let status = RemediationFindingStatus {
            vulnerability_id: id.clone(),
            fixed_version: (!still_affected).then(|| candidate_version.to_owned()),
            message: if still_affected {
                "OSV sigue reportando el aviso para la versión candidata".into()
            } else {
                "OSV no reporta el aviso para la versión candidata".into()
            },
        };
        if still_affected {
            unresolved.push(status);
        } else {
            covered.push(status);
        }
    }
    (covered, unresolved)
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

pub fn deb_version_at_least(version: &str, minimum: &str) -> bool {
    Command::new("dpkg")
        .args(["--compare-versions", version, "ge", minimum])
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
    crate::adapters::platform::discover()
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
    fn candidate_purl_keeps_distribution_and_uses_candidate_version() {
        assert_eq!(
            purl_at_version("pkg:deb/ubuntu/linux@6.8.0-139.139", "6.8.0-163.163").as_deref(),
            Some("pkg:deb/ubuntu/linux@6%2E8%2E0%2D163%2E163")
        );
        assert_eq!(
            purl_at_version("pkg:deb/debian/demo@1.0?arch=source", "1.1+deb").as_deref(),
            Some("pkg:deb/debian/demo@1%2E1%2Bdeb?arch=source")
        );
    }

    #[test]
    fn candidate_coverage_marks_only_still_reported_ids_unresolved() {
        let requested = vec!["OSV-1".into(), "OSV-2".into()];
        let still_affected = std::collections::HashSet::from(["OSV-2".to_string()]);
        let (covered, unresolved) = candidate_coverage(&requested, &still_affected, "2.0-1");
        assert_eq!(covered.len(), 1);
        assert_eq!(covered[0].vulnerability_id, "OSV-1");
        assert_eq!(covered[0].fixed_version.as_deref(), Some("2.0-1"));
        assert_eq!(unresolved.len(), 1);
        assert_eq!(unresolved[0].vulnerability_id, "OSV-2");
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
        assert!(deb_version_at_least("1.0-2", "1.0-2"));
        assert!(deb_version_at_least("1.0-3", "1.0-2"));
        assert!(!deb_version_at_least("1.0-1", "1.0-2"));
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

    #[test]
    fn batch_simulation_requires_each_candidate_and_rejects_removals() {
        let specs = vec!["demo=1.2-1".into(), "other=3.0-1".into()];
        let safe = "Inst demo [1.0-1] (1.2-1 repo)\nInst other [2.0-1] (3.0-1 repo)\n";
        assert!(update_batch_simulation_is_safe(safe, &specs));
        assert!(!update_batch_simulation_is_safe(
            "Inst demo [1.0-1] (1.2-1 repo)\nRemv important [1.0]\n",
            &specs
        ));
        assert!(!update_batch_simulation_is_safe(
            "Inst demo [1.0-1] (1.2-1 repo)\n",
            &specs
        ));
    }
}
