use std::{collections::HashMap, time::Duration};

use reqwest::blocking::Client;
use serde_json::Value;

use crate::core::{
    model::vulnerability::VulnerabilityFinding, ports::vulnerability_sources::VulnerabilityEnricher,
};

const NVD_API: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

#[derive(Default)]
pub struct NvdEnricher;

impl VulnerabilityEnricher for NvdEnricher {
    fn name(&self) -> &'static str {
        "NVD"
    }

    fn enrich(&self, findings: &mut [VulnerabilityFinding]) -> Result<String, String> {
        let mut ids: Vec<String> = findings
            .iter()
            .flat_map(|finding| {
                std::iter::once(finding.vulnerability_id.as_str())
                    .chain(finding.aliases.iter().map(String::as_str))
            })
            .filter(|id| id.starts_with("CVE-"))
            .map(str::to_owned)
            .collect();
        ids.sort();
        ids.dedup();
        crate::diagnostics::info(format!("NVD: {} CVE para enriquecer", ids.len()));
        if ids.is_empty() {
            return Ok("No había CVE que enriquecer".into());
        }

        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .user_agent("SBuln/0.2")
            .build()
            .map_err(|error| error.to_string())?;
        let api_key = std::env::var("NVD_API_KEY").ok();
        let total_ids = ids.len();
        if api_key.is_none() && ids.len() > 500 {
            ids.truncate(500);
            crate::diagnostics::info(format!(
                "NVD: limitado a 500 de {total_ids} CVE para respetar el límite público sin API key"
            ));
        }
        let mut records = HashMap::new();
        for (index, chunk) in ids.chunks(100).enumerate() {
            crate::diagnostics::info(format!(
                "NVD: solicitando lote {} de {} ({} CVE)",
                index + 1,
                ids.len().div_ceil(100),
                chunk.len()
            ));
            if index > 0 && api_key.is_none() {
                std::thread::sleep(Duration::from_secs(7));
            }
            let mut request = client.get(NVD_API).query(&[("cveIds", chunk.join(","))]);
            if let Some(key) = api_key.as_deref() {
                request = request.header("apiKey", key);
            }
            let response: Value = request
                .send()
                .and_then(reqwest::blocking::Response::error_for_status)
                .map_err(|error| format!("NVD: {error}"))?
                .json()
                .map_err(|error| format!("Respuesta NVD inválida: {error}"))?;
            for item in response
                .get("vulnerabilities")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(cve) = item.get("cve") {
                    if let Some(id) = cve.get("id").and_then(Value::as_str) {
                        records.insert(id.to_owned(), cve.clone());
                    }
                }
            }
        }
        for finding in findings {
            let record = std::iter::once(finding.vulnerability_id.as_str())
                .chain(finding.aliases.iter().map(String::as_str))
                .find_map(|id| records.get(id));
            let Some(record) = record else {
                continue;
            };
            if finding.summary.is_empty() || finding.summary == "Sin descripción OSV" {
                finding.summary = record
                    .get("descriptions")
                    .and_then(Value::as_array)
                    .and_then(|items| {
                        items
                            .iter()
                            .find(|item| item.get("lang").and_then(Value::as_str) == Some("en"))
                    })
                    .and_then(|item| item.get("value"))
                    .and_then(Value::as_str)
                    .unwrap_or(&finding.summary)
                    .to_owned();
            }
            let metric = [
                "cvssMetricV40",
                "cvssMetricV31",
                "cvssMetricV30",
                "cvssMetricV2",
            ]
            .iter()
            .find_map(|key| {
                record
                    .get("metrics")
                    .and_then(|metrics| metrics.get(*key))
                    .and_then(Value::as_array)
                    .and_then(|items| items.first())
                    .and_then(|item| item.get("cvssData"))
            });
            if let Some(metric) = metric {
                finding.cvss_score = metric
                    .get("baseScore")
                    .and_then(Value::as_f64)
                    .map(|value| value as f32);
                finding.severity = metric
                    .get("baseSeverity")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| finding.cvss_score.map(score_label));
            }
            if finding.reference.is_none() {
                finding.reference = record
                    .get("references")
                    .and_then(Value::as_array)
                    .and_then(|refs| refs.first())
                    .and_then(|item| item.get("url"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
            }
        }
        Ok(if ids.len() < total_ids {
            format!(
                "Enriquecimiento parcial: consultados {} de {total_ids} CVE (límite público sin NVD_API_KEY)",
                ids.len()
            )
        } else {
            format!("Consulta completada: {} CVE consultados", ids.len())
        })
    }
}

fn score_label(score: f32) -> String {
    match score {
        s if s >= 9.0 => "CRITICAL",
        s if s >= 7.0 => "HIGH",
        s if s >= 4.0 => "MEDIUM",
        s if s > 0.0 => "LOW",
        _ => "NONE",
    }
    .into()
}

#[cfg(test)]
mod tests {
    use super::score_label;

    #[test]
    fn cvss_scores_map_to_expected_severity_bands() {
        assert_eq!(score_label(9.8), "CRITICAL");
        assert_eq!(score_label(7.0), "HIGH");
        assert_eq!(score_label(4.0), "MEDIUM");
        assert_eq!(score_label(0.1), "LOW");
        assert_eq!(score_label(0.0), "NONE");
    }
}
