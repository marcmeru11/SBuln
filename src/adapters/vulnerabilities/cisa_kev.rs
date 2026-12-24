use std::{collections::HashMap, time::Duration};

use reqwest::blocking::Client;
use serde::Deserialize;

use crate::core::{
    model::vulnerability::VulnerabilityFinding, ports::vulnerability_sources::VulnerabilityEnricher,
};

const KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

#[derive(Default)]
pub struct CisaKevEnricher;

#[derive(Deserialize)]
struct Catalog {
    vulnerabilities: Vec<KevEntry>,
}
#[derive(Deserialize)]
struct KevEntry {
    #[serde(rename = "cveID")]
    cve_id: String,
    #[serde(rename = "dateAdded")]
    date_added: String,
}

impl VulnerabilityEnricher for CisaKevEnricher {
    fn name(&self) -> &'static str {
        "CISA KEV"
    }

    fn enrich(&self, findings: &mut [VulnerabilityFinding]) -> Result<String, String> {
        crate::diagnostics::info("CISA KEV: descargando catálogo");
        let catalog: Catalog = Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent("SBuln/0.2")
            .build()
            .map_err(|error| error.to_string())?
            .get(KEV_URL)
            .send()
            .and_then(reqwest::blocking::Response::error_for_status)
            .map_err(|error| format!("CISA KEV: {error}"))?
            .json()
            .map_err(|error| format!("Catálogo CISA KEV inválido: {error}"))?;
        let entries: HashMap<String, String> = catalog
            .vulnerabilities
            .into_iter()
            .map(|entry| (entry.cve_id, entry.date_added))
            .collect();
        crate::diagnostics::info(format!(
            "CISA KEV: catálogo recibido con {} CVE",
            entries.len()
        ));
        let mut matched = 0;
        for finding in findings {
            if let Some(date) = std::iter::once(finding.vulnerability_id.as_str())
                .chain(finding.aliases.iter().map(String::as_str))
                .find_map(|id| entries.get(id))
            {
                finding.known_exploited = true;
                finding.kev_date_added = Some(date.clone());
                matched += 1;
            }
        }
        crate::diagnostics::info(format!(
            "CISA KEV: {} hallazgos marcados como explotados",
            matched
        ));
        Ok(format!(
            "Consulta completada: {} CVE en catálogo, {matched} hallazgos marcados como explotados",
            entries.len()
        ))
    }
}
