use std::process::Command;

use crate::core::{
    model::installed_software::InstalledSoftware, ports::software_discovery::SoftwareDiscovery,
};

#[derive(Debug, Default)]
pub struct DpkgDiscovery;

impl SoftwareDiscovery for DpkgDiscovery {
    fn discover(&self) -> Result<Vec<InstalledSoftware>, String> {
        let output = Command::new("dpkg-query")
            .args(["-W", "-f=${binary:Package}\t${Version}\t${Architecture}\n"])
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
                let mut fields = line.splitn(3, '\t');
                let name = fields.next()?.trim();
                let version = fields.next()?.trim();
                let architecture = fields.next()?.trim();
                if name.is_empty() || version.is_empty() {
                    return None;
                }
                let purl = if architecture.is_empty() {
                    format!("pkg:deb/{name}@{version}")
                } else {
                    format!("pkg:deb/{name}@{version}?arch={architecture}")
                };
                Some(InstalledSoftware {
                    id: format!("dpkg:{name}"),
                    name: name.into(),
                    version: version.into(),
                    vendor: None,
                    ecosystem: Some("deb".into()),
                    install_path: None,
                    package_url: Some(purl),
                })
            })
            .collect())
    }
}
