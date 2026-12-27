#[cfg(windows)]
use std::process::Command;

#[cfg(any(windows, test))]
use serde::Deserialize;

#[cfg(windows)]
use crate::core::{
    model::installed_software::InstalledSoftware, ports::software_discovery::SoftwareDiscovery,
};

#[cfg(windows)]
impl crate::adapters::platform::PlatformAdapter for WindowsDiscovery {
    fn info(&self) -> crate::adapters::platform::PlatformInfo {
        crate::adapters::platform::PlatformInfo {
            label: "Windows · Registry + AppX",
            inventory_source: "Registry + AppX/MSIX",
            package_updates: false,
            cleanup: false,
        }
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, Debug, Default)]
pub struct WindowsDiscovery;

#[cfg(any(windows, test))]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct WindowsAppRecord {
    id: String,
    name: String,
    version: Option<String>,
    vendor: Option<String>,
    install_path: Option<String>,
    source: String,
}

#[cfg(windows)]
const DISCOVERY_SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$apps = @()
$uninstallPaths = @(
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
foreach ($path in $uninstallPaths) {
  foreach ($entry in @(Get-ItemProperty -Path $path -ErrorAction SilentlyContinue)) {
    if (-not [string]::IsNullOrWhiteSpace($entry.DisplayName) -and -not $entry.SystemComponent) {
      $scope = if ($path.StartsWith('HKCU:')) { 'user' } else { 'machine' }
      $apps += [pscustomobject]@{
        Id = "registry:${scope}:$($entry.PSChildName)"
        Name = $entry.DisplayName.Trim()
        Version = [string]$entry.DisplayVersion
        Vendor = [string]$entry.Publisher
        InstallPath = [string]$entry.InstallLocation
        Source = 'registry'
      }
    }
  }
}
foreach ($entry in @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { -not $_.IsFramework -and -not $_.IsResourcePackage })) {
  $apps += [pscustomobject]@{
    Id = "appx:$($entry.PackageFullName)"
    Name = [string]$entry.Name
    Version = [string]$entry.Version
    Vendor = [string]$entry.Publisher
    InstallPath = [string]$entry.InstallLocation
    Source = 'appx'
  }
}
ConvertTo-Json -InputObject @($apps) -Compress -Depth 3
"#;

#[cfg(windows)]
impl SoftwareDiscovery for WindowsDiscovery {
    fn discover(&self) -> Result<Vec<InstalledSoftware>, String> {
        let output = Command::new("powershell.exe")
            .args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                DISCOVERY_SCRIPT,
            ])
            .output()
            .map_err(|error| {
                format!("No se pudo iniciar PowerShell para inventariar Windows: {error}")
            })?;
        if !output.status.success() {
            return Err(format!(
                "El inventario de Windows terminó con error: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        let records: Vec<WindowsAppRecord> = serde_json::from_str(stdout.trim())
            .map_err(|error| format!("PowerShell devolvió un inventario inválido: {error}"))?;
        let mut packages = records
            .into_iter()
            .filter_map(|record| {
                let name = record.name.trim();
                if name.is_empty() || record.id.trim().is_empty() {
                    return None;
                }
                Some(InstalledSoftware {
                    id: format!("windows:{}", record.id.trim()),
                    name: name.to_owned(),
                    version: record
                        .version
                        .filter(|value| !value.trim().is_empty())
                        .unwrap_or_else(|| "unknown".into()),
                    vendor: record.vendor.filter(|value| !value.trim().is_empty()),
                    ecosystem: Some(
                        if record.source == "appx" {
                            "windows-appx"
                        } else {
                            "windows-registry"
                        }
                        .into(),
                    ),
                    install_path: record.install_path.filter(|value| !value.trim().is_empty()),
                    // Registry and AppX identities are not package coordinates in an
                    // OSV-supported ecosystem. Never invent a PURL or claim a clean scan.
                    package_url: None,
                })
            })
            .collect::<Vec<_>>();
        packages.sort_by(|left, right| {
            left.name
                .to_lowercase()
                .cmp(&right.name.to_lowercase())
                .then_with(|| left.id.cmp(&right.id))
        });
        packages.dedup_by(|left, right| left.id == right.id);
        Ok(packages)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_registry_and_appx_records_have_separate_stable_identities() {
        let records: Vec<WindowsAppRecord> = serde_json::from_str(
            r#"[
              {"Id":"registry:machine:{123}","Name":"Editor","Version":"1.2","Vendor":"Acme","InstallPath":"C:\\Apps\\Editor","Source":"registry"},
              {"Id":"appx:Editor_1.2_x64__publisher","Name":"Editor","Version":"1.2","Vendor":"Acme","InstallPath":"C:\\Program Files\\WindowsApps","Source":"appx"}
            ]"#,
        ).unwrap();
        assert_eq!(records.len(), 2);
        assert_ne!(records[0].id, records[1].id);
        assert_eq!(records[0].source, "registry");
        assert_eq!(records[1].source, "appx");
        assert_eq!(records[0].name, "Editor");
        assert_eq!(records[0].version.as_deref(), Some("1.2"));
        assert_eq!(records[0].vendor.as_deref(), Some("Acme"));
        assert_eq!(records[0].install_path.as_deref(), Some("C:\\Apps\\Editor"));
    }
}
