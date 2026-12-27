use std::process::Command;

use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

use crate::core::{
    model::installed_software::InstalledSoftware, ports::software_discovery::SoftwareDiscovery,
};

impl crate::adapters::platform::PlatformAdapter for DpkgDiscovery {
    fn info(&self) -> crate::adapters::platform::PlatformInfo {
        crate::adapters::platform::PlatformInfo {
            label: "Linux · dpkg",
            inventory_source: "dpkg",
            package_updates: true,
            cleanup: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DpkgDiscovery;

impl SoftwareDiscovery for DpkgDiscovery {
    fn discover(&self) -> Result<Vec<InstalledSoftware>, String> {
        let ecosystem = osv_debian_ecosystem();
        let output = Command::new("dpkg-query")
            .args([
                "-W",
                "-f=${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n",
            ])
            .output()
            .map_err(|e| format!("No se pudo ejecutar dpkg-query: {e}"))?;
        if !output.status.success() {
            return Err(format!(
                "dpkg-query terminó con error: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| {
                let mut fields = line.splitn(4, '\t');
                let name = fields.next()?.trim();
                let version = fields.next()?.trim();
                let source_name = fields.next().unwrap_or_default().trim();
                let source_version = fields.next().unwrap_or_default().trim();
                if name.is_empty() || version.is_empty() {
                    return None;
                }
                // OSV's Debian and Ubuntu data is keyed by source packages. dpkg
                // exposes that identity separately from the installed binary package.
                let query_name = if source_name.is_empty() {
                    name
                } else {
                    source_name
                };
                let query_version = if source_version.is_empty() {
                    version
                } else {
                    source_version
                };
                let purl_version = utf8_percent_encode(query_version, NON_ALPHANUMERIC).to_string();
                let purl = ecosystem.map(|ecosystem| {
                    if ecosystem == "Debian" {
                        format!("pkg:deb/debian/{query_name}@{purl_version}?arch=source")
                    } else {
                        format!("pkg:deb/ubuntu/{query_name}@{purl_version}")
                    }
                });
                Some(InstalledSoftware {
                    id: format!("dpkg:{name}"),
                    name: name.into(),
                    version: version.into(),
                    vendor: None,
                    ecosystem: Some(
                        ecosystem
                            .map(str::to_ascii_lowercase)
                            .unwrap_or_else(|| "deb (distribución no identificada)".into()),
                    ),
                    install_path: None,
                    package_url: purl,
                })
            })
            .collect())
    }
}

/// OSV keeps Debian and Ubuntu in distinct ecosystems. Debian-based derivatives
/// inherit the closest package ecosystem from ID/ID_LIKE; unknown distributions
/// fail closed instead of presenting an empty result as a successful scan.
fn osv_debian_ecosystem() -> Option<&'static str> {
    let contents = std::fs::read_to_string("/etc/os-release").ok()?;
    let values: std::collections::HashMap<_, _> = contents
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key, value.trim_matches('"').to_ascii_lowercase()))
        .collect();
    let id = values.get("ID").map(String::as_str).unwrap_or_default();
    let like = values
        .get("ID_LIKE")
        .map(String::as_str)
        .unwrap_or_default();
    if id == "ubuntu" || like.split_whitespace().any(|value| value == "ubuntu") {
        Some("Ubuntu")
    } else if id == "debian" || like.split_whitespace().any(|value| value == "debian") {
        Some("Debian")
    } else {
        None
    }
}
