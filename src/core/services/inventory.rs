use crate::core::{
    model::{
        installed_software::InstalledSoftware, scan::InventoryScan, scan_history::ScanHistory,
    },
    ports::{scan_history::ScanHistoryStore, software_discovery::SoftwareDiscovery},
};

pub fn discover(provider: &impl SoftwareDiscovery) -> Result<Vec<InstalledSoftware>, String> {
    provider.discover()
}

pub fn scan(
    provider: &impl SoftwareDiscovery,
    history: &impl ScanHistoryStore,
) -> Result<InventoryScan, String> {
    let packages = provider.discover()?;
    let summary = history.record(&packages)?;
    Ok(InventoryScan { summary, packages })
}

pub fn history(store: &impl ScanHistoryStore, limit: usize) -> Result<ScanHistory, String> {
    store.list(limit)
}
