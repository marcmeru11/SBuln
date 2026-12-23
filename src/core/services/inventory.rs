use crate::core::{
    model::{scan::InventoryScan, scan_history::ScanHistory},
    ports::{scan_history::ScanHistoryStore, software_discovery::SoftwareDiscovery},
};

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
