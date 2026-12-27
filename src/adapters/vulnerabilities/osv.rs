use std::collections::HashMap;

use reqwest::blocking::Client;
use serde::Deserialize;

use crate::core::{
    model::{installed_software::InstalledSoftware, vulnerability::VulnerabilityFinding},
    ports::vulnerability_sources::VulnerabilitySource,
};

const OSV_API: &str = "https://api.osv.dev/v1";

#[derive(Default)]
pub struct OsvSource;

#[derive(Deserialize)]
struct BatchResponse {
    results: Vec<BatchResult>,
}
#[derive(Deserialize, Default)]
struct BatchResult {
    #[serde(default)]
    vulns: Vec<VulnerabilityId>,
    #[serde(default)]
    next_page_token: Option<String>,
}
struct PendingPage {
    package_id: String,
    purl: String,
    token: String,
}
#[derive(Deserialize)]
struct VulnerabilityId {
    id: String,
}
impl VulnerabilitySource for OsvSource {
    fn name(&self) -> &'static str {
        "OSV"
    }

    fn query(&self, packages: &[InstalledSoftware]) -> Result<Vec<VulnerabilityFinding>, String> {
        let started = std::time::Instant::now();
        crate::diagnostics::info(format!(
            "OSV: iniciando consulta para {} paquetes",
            packages.len()
        ));
        let result = (|| {
            // OSV only receives packages with a real, ecosystem-specific PURL.
            // Windows registry/AppX records do not have one, and fabricating a
            // generic coordinate would create misleading vulnerability matches.
            let identified = packages
                .iter()
                .filter(|package| package.package_url.is_some())
                .collect::<Vec<_>>();
            if identified.is_empty() {
                crate::diagnostics::info(format!(
                    "OSV: {} paquetes omitidos porque no tienen PURL compatible",
                    packages.len()
                ));
                return Ok(Vec::new());
            }
            let client = Client::builder()
                .timeout(std::time::Duration::from_secs(45))
                .user_agent("SBuln/0.2 (local vulnerability inventory)")
                .build()
                .map_err(|error| error.to_string())?;
            let mut associations: HashMap<String, Vec<String>> = HashMap::new();
            let chunks = identified.chunks(500);
            let chunk_count = chunks.len();
            for (chunk_index, chunk) in chunks.enumerate() {
                crate::diagnostics::info(format!(
                    "OSV: enviando lote {} de {} ({} paquetes)",
                    chunk_index + 1,
                    chunk_count,
                    chunk.len()
                ));
                let queries: Vec<_> = chunk
                    .iter()
                    .filter_map(|package| {
                        package
                            .package_url
                            .as_ref()
                            .map(|purl| serde_json::json!({"package":{"purl":purl}}))
                    })
                    .collect();
                if queries.is_empty() {
                    continue;
                }
                let response: BatchResponse = client
                    .post(format!("{OSV_API}/querybatch"))
                    .json(&serde_json::json!({"queries":queries}))
                    .send()
                    .and_then(reqwest::blocking::Response::error_for_status)
                    .map_err(|error| format!("OSV querybatch: {error}"))?
                    .json()
                    .map_err(|error| format!("Respuesta OSV inválida: {error}"))?;
                if response.results.len()
                    != chunk
                        .iter()
                        .filter(|package| package.package_url.is_some())
                        .count()
                {
                    return Err(
                        "OSV devolvió un número de resultados distinto al número de consultas"
                            .into(),
                    );
                }
                let mut pending_pages = Vec::new();
                for (package, result) in chunk
                    .iter()
                    .filter(|package| package.package_url.is_some())
                    .zip(response.results)
                {
                    record_vulnerabilities(&mut associations, &package.id, &result.vulns);
                    if let Some(token) = result.next_page_token {
                        pending_pages.push(PendingPage {
                            package_id: package.id.clone(),
                            purl: package.package_url.clone().expect("filtered PURL"),
                            token,
                        });
                    }
                }
                crate::diagnostics::info(format!(
                    "OSV: lote {} recibido; {} consultas requieren paginación",
                    chunk_index + 1,
                    pending_pages.len()
                ));

                // OSV paginates each query independently. Re-submit only queries with
                // tokens, preserving package association and collecting every page.
                let mut page_round = 0;
                while !pending_pages.is_empty() {
                    page_round += 1;
                    crate::diagnostics::info(format!(
                        "OSV: solicitando página {} para {} paquetes",
                        page_round,
                        pending_pages.len()
                    ));
                    if page_round > 1000 {
                        return Err("OSV excedió el límite de 1000 páginas por lote".into());
                    }
                    let page_queries: Vec<_> = pending_pages
                        .iter()
                        .map(|page| {
                            serde_json::json!({
                                "package": {"purl": page.purl},
                                "page_token": page.token
                            })
                        })
                        .collect();
                    let page_response: BatchResponse = client
                        .post(format!("{OSV_API}/querybatch"))
                        .json(&serde_json::json!({"queries":page_queries}))
                        .send()
                        .and_then(reqwest::blocking::Response::error_for_status)
                        .map_err(|error| format!("OSV querybatch (página {page_round}): {error}"))?
                        .json()
                        .map_err(|error| {
                            format!("Respuesta OSV inválida en página {page_round}: {error}")
                        })?;
                    if page_response.results.len() != pending_pages.len() {
                        return Err(format!(
                            "OSV devolvió {} resultados para {} consultas paginadas",
                            page_response.results.len(),
                            pending_pages.len()
                        ));
                    }
                    let mut next_pages = Vec::new();
                    for (page, result) in pending_pages.into_iter().zip(page_response.results) {
                        record_vulnerabilities(&mut associations, &page.package_id, &result.vulns);
                        if let Some(token) = result.next_page_token {
                            next_pages.push(PendingPage { token, ..page });
                        }
                    }
                    pending_pages = next_pages;
                }
            }

            crate::diagnostics::info(format!(
                "OSV: preparando {} avisos únicos sin peticiones individuales adicionales",
                associations.len()
            ));
            let mut findings = Vec::new();
            for (id, package_ids) in associations {
                let aliases: Vec<String> = cve_alias(&id).into_iter().collect();
                let reference = Some(format!("https://osv.dev/vulnerability/{id}"));
                for package_id in package_ids {
                    findings.push(VulnerabilityFinding {
                        package_id,
                        vulnerability_id: id.clone(),
                        aliases: aliases.clone(),
                        summary: format!("Aviso de seguridad OSV {id}"),
                        severity: None,
                        cvss_score: None,
                        reference: reference.clone(),
                        source: "OSV".into(),
                        known_exploited: false,
                        kev_date_added: None,
                    });
                }
            }
            Ok(findings)
        })();
        match &result {
            Ok(findings) => crate::diagnostics::info(format!(
                "OSV: consulta terminada en {:.1}s con {} hallazgos asociados",
                started.elapsed().as_secs_f64(),
                findings.len()
            )),
            Err(error) => crate::diagnostics::error(format!(
                "OSV: consulta fallida tras {:.1}s: {error}",
                started.elapsed().as_secs_f64()
            )),
        }
        result
    }
}

fn cve_alias(id: &str) -> Option<String> {
    let start = id.find("CVE-")?;
    let mut parts = id[start..].split('-');
    let prefix = parts.next()?;
    let year = parts.next()?;
    let sequence = parts.next()?;
    if prefix != "CVE" || year.len() != 4 || !year.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let sequence: String = sequence
        .bytes()
        .take_while(u8::is_ascii_digit)
        .map(char::from)
        .collect();
    (sequence.len() >= 4).then(|| format!("CVE-{year}-{sequence}"))
}

fn record_vulnerabilities(
    associations: &mut HashMap<String, Vec<String>>,
    package_id: &str,
    vulnerabilities: &[VulnerabilityId],
) {
    for vulnerability in vulnerabilities {
        associations
            .entry(vulnerability.id.clone())
            .or_default()
            .push(package_id.to_owned());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::ports::vulnerability_sources::VulnerabilitySource;

    #[test]
    fn normalizes_cve_aliases_and_ignores_non_cve_ids() {
        assert_eq!(
            cve_alias("UBUNTU-CVE-2024-50302"),
            Some("CVE-2024-50302".into())
        );
        assert_eq!(
            cve_alias("CVE-2023-12345-extra"),
            Some("CVE-2023-12345".into())
        );
        assert_eq!(cve_alias("GHSA-abcd-efgh-1234"), None);
        assert_eq!(cve_alias("CVE-24-12"), None);
    }

    #[test]
    fn maps_advisory_to_each_package_only_once_per_record() {
        let mut map = HashMap::new();
        record_vulnerabilities(
            &mut map,
            "dpkg:a",
            &[VulnerabilityId { id: "OSV-1".into() }],
        );
        assert_eq!(map.get("OSV-1").unwrap(), &["dpkg:a"]);
    }

    #[test]
    fn skips_packages_without_a_supported_package_url_without_claiming_findings() {
        let package = InstalledSoftware {
            id: "windows:registry:machine:demo".into(),
            name: "Demo application".into(),
            version: "1.0".into(),
            vendor: Some("Example".into()),
            ecosystem: Some("windows-registry".into()),
            install_path: None,
            package_url: None,
        };
        assert!(OsvSource.query(&[package]).unwrap().is_empty());
    }
}
