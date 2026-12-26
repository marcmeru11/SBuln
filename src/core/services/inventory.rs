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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::model::{scan::ScanSummary, scan_history::ScanHistory};

    struct Discovery;
    impl SoftwareDiscovery for Discovery {
        fn discover(&self) -> Result<Vec<InstalledSoftware>, String> {
            Ok(vec![InstalledSoftware {
                id: "dpkg:demo".into(),
                name: "demo".into(),
                version: "1".into(),
                vendor: None,
                ecosystem: Some("ubuntu".into()),
                install_path: None,
                package_url: None,
            }])
        }
    }
    struct History;
    impl ScanHistoryStore for History {
        fn record(&self, packages: &[InstalledSoftware]) -> Result<ScanSummary, String> {
            Ok(ScanSummary {
                id: 1,
                scanned_at: 10,
                package_count: packages.len(),
                added_count: 1,
                removed_count: 0,
                changed_count: 0,
            })
        }
        fn list(&self, limit: usize) -> Result<ScanHistory, String> {
            assert_eq!(limit, 5);
            Ok(ScanHistory { scans: vec![] })
        }
    }

    #[test]
    fn scan_records_the_discovered_inventory() {
        let scan = scan(&Discovery, &History).unwrap();
        assert_eq!(scan.summary.package_count, 1);
        assert_eq!(scan.packages[0].id, "dpkg:demo");
    }

    #[test]
    fn history_forwards_requested_limit() {
        assert!(history(&History, 5).unwrap().scans.is_empty());
    }
}
