use serde::Serialize;

use crate::core::{
    model::installed_software::InstalledSoftware, ports::software_discovery::SoftwareDiscovery,
};

#[cfg(target_os = "linux")]
pub type CurrentDiscovery = crate::adapters::linux::dpkg::DpkgDiscovery;

#[cfg(windows)]
pub type CurrentDiscovery = crate::adapters::windows::WindowsDiscovery;

#[cfg(not(any(target_os = "linux", windows)))]
#[derive(Clone, Copy, Debug, Default)]
pub struct CurrentDiscovery;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PlatformInfo {
    pub label: &'static str,
    pub inventory_source: &'static str,
    pub package_updates: bool,
    pub cleanup: bool,
}

pub trait PlatformAdapter: SoftwareDiscovery + Send + Sync {
    fn info(&self) -> PlatformInfo;
}

#[cfg(not(any(target_os = "linux", windows)))]
impl SoftwareDiscovery for CurrentDiscovery {
    fn discover(&self) -> Result<Vec<InstalledSoftware>, String> {
        Err(format!(
            "El adaptador de inventario no está implementado para {}",
            std::env::consts::OS
        ))
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
impl PlatformAdapter for CurrentDiscovery {
    fn info(&self) -> PlatformInfo {
        PlatformInfo {
            label: "Unsupported platform",
            inventory_source: "—",
            package_updates: false,
            cleanup: false,
        }
    }
}

pub fn discover() -> Result<Vec<InstalledSoftware>, String> {
    CurrentDiscovery::default().discover()
}

pub fn info() -> PlatformInfo {
    CurrentDiscovery::default().info()
}
