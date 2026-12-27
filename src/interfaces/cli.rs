use crate::{
    adapters::{
        platform::CurrentDiscovery,
        storage::sqlite_history::SqliteHistoryStore,
        vulnerabilities::{cisa_kev::CisaKevEnricher, nvd::NvdEnricher, osv::OsvSource},
    },
    core::services::inventory,
};

pub fn run_inventory(args: &[String]) -> Result<(), i32> {
    let json = args.iter().any(|arg| arg == "--json");
    let search_index = args.iter().position(|arg| arg == "--search");
    let search = search_index.and_then(|index| args.get(index + 1));
    if search_index.is_some() && search.is_none() {
        eprintln!("Falta el texto después de --search");
        return Err(2);
    }
    let history = SqliteHistoryStore::open_default().map_err(|error| {
        eprintln!("{error}");
        1
    })?;
    let scan = inventory::scan(&CurrentDiscovery::default(), &history).map_err(|error| {
        eprintln!("Error: {error}");
        1
    })?;
    let mut packages = scan.packages;
    if let Some(term) = search {
        let term = term.to_lowercase();
        packages.retain(|package| package.name.to_lowercase().contains(&term));
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&packages).expect("serialización JSON")
        );
    } else {
        println!("Paquetes instalados: {}", packages.len());
        println!("{:<48} {:<28} {}", "NOMBRE", "VERSIÓN", "ECOSISTEMA");
        for package in packages {
            println!(
                "{:<48} {:<28} {}",
                package.name,
                package.version,
                package.ecosystem.as_deref().unwrap_or("-")
            );
        }
    }
    eprintln!(
        "Escaneo guardado #{} ({} añadidos, {} cambiados, {} eliminados)",
        scan.summary.id,
        scan.summary.added_count,
        scan.summary.changed_count,
        scan.summary.removed_count
    );
    Ok(())
}

pub fn print_history() -> Result<(), i32> {
    let history = SqliteHistoryStore::open_default().map_err(|error| {
        eprintln!("{error}");
        1
    })?;
    let result = inventory::history(&history, 30).map_err(|error| {
        eprintln!("{error}");
        1
    })?;
    if result.scans.is_empty() {
        println!("Todavía no hay escaneos guardados.");
        return Ok(());
    }
    println!(
        "{:<6} {:<22} {:>8} {:>8} {:>8} {:>8}",
        "ID", "FECHA UTC", "PAQUETES", "NUEVOS", "CAMBIOS", "QUITADOS"
    );
    for scan in result.scans {
        println!(
            "{:<6} {:<22} {:>8} {:>8} {:>8} {:>8}",
            scan.id,
            format_timestamp(scan.scanned_at),
            scan.package_count,
            scan.added_count,
            scan.changed_count,
            scan.removed_count
        );
    }
    Ok(())
}

pub fn analyze_vulnerabilities(json: bool) -> Result<(), i32> {
    use crate::core::services::vulnerability_analysis;
    let packages = inventory::discover(&CurrentDiscovery::default()).map_err(|error| {
        eprintln!("{error}");
        1
    })?;
    let cache = SqliteHistoryStore::open_default().map_err(|error| {
        eprintln!("{error}");
        1
    })?;
    let osv = OsvSource;
    let nvd = NvdEnricher;
    let kev = CisaKevEnricher;
    let report = vulnerability_analysis::analyze_and_cache(&packages, &osv, &[&nvd, &kev], &cache)
        .map_err(|error| {
            eprintln!("{error}");
            1
        })?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("serialización del análisis")
        );
    } else {
        for source in &report.sources {
            println!(
                "{}: {}{}",
                source.source,
                if source.ok { "OK" } else { "ERROR" },
                format!(" — {}", source.message)
            );
        }
        println!("Hallazgos: {}", report.total_findings);
        for finding in report.findings.iter().take(500) {
            println!(
                "{}  {}  {}  CVSS {}{}",
                finding.package_id,
                finding
                    .aliases
                    .iter()
                    .find(|id| id.starts_with("CVE-"))
                    .unwrap_or(&finding.vulnerability_id),
                finding.severity.as_deref().unwrap_or("Sin severidad"),
                finding
                    .cvss_score
                    .map(|score| score.to_string())
                    .unwrap_or_else(|| "—".into()),
                if finding.known_exploited {
                    format!(
                        "  KEV desde {}",
                        finding
                            .kev_date_added
                            .as_deref()
                            .unwrap_or("fecha desconocida")
                    )
                } else {
                    String::new()
                }
            );
        }
        if report.total_findings > 500 {
            println!("Mostrando los primeros 500. El análisis completo queda en JSON con --json.");
        }
    }
    Ok(())
}

/// Performs an online smoke test against a fixed, known-vulnerable Debian
/// source package. This checks OSV connectivity, PURL parsing and result mapping.
pub fn check_osv() -> Result<(), i32> {
    use crate::{
        adapters::vulnerabilities::osv::OsvSource,
        core::{
            model::installed_software::InstalledSoftware,
            ports::vulnerability_sources::VulnerabilitySource,
        },
    };

    let package = InstalledSoftware {
        id: "self-test:openssl".into(),
        name: "openssl".into(),
        version: "1.1.1n-0+deb11u1".into(),
        vendor: None,
        ecosystem: Some("debian".into()),
        install_path: None,
        package_url: Some("pkg:deb/debian/openssl@1.1.1n-0%2Bdeb11u1?arch=source".into()),
    };
    let findings = OsvSource.query(&[package]).map_err(|error| {
        eprintln!("FALLO: OSV no respondió correctamente: {error}");
        1
    })?;
    if findings.iter().any(|finding| {
        finding.vulnerability_id == "DEBIAN-CVE-2022-0778"
            || finding.aliases.iter().any(|alias| alias == "CVE-2022-0778")
    }) {
        println!("OK: OSV devolvió CVE-2022-0778 para OpenSSL 1.1.1n-0+deb11u1.");
        Ok(())
    } else {
        eprintln!(
            "FALLO: OSV respondió, pero no devolvió la vulnerabilidad esperada CVE-2022-0778. La API cambió o la consulta PURL no está funcionando como se esperaba."
        );
        Err(1)
    }
}

fn format_timestamp(epoch: i64) -> String {
    let output = std::process::Command::new("date")
        .args(["-u", "-d", &format!("@{epoch}"), "+%Y-%m-%d %H:%M:%S"])
        .output();
    output
        .map(|value| String::from_utf8_lossy(&value.stdout).trim().to_string())
        .unwrap_or_else(|_| epoch.to_string())
}
