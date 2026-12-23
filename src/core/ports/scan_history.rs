use crate::core::model::{
    installed_software::InstalledSoftware, scan::ScanSummary, scan_history::ScanHistory,
};

pub trait ScanHistoryStore: Send + Sync {
    fn record(&self, packages: &[InstalledSoftware]) -> Result<ScanSummary, String>;
    fn list(&self, limit: usize) -> Result<ScanHistory, String>;
}
