use crate::core::{
    model::installed_software::InstalledSoftware, ports::software_discovery::SoftwareDiscovery,
};

pub fn discover(provider: &impl SoftwareDiscovery) -> Result<Vec<InstalledSoftware>, String> {
    provider.discover()
}
