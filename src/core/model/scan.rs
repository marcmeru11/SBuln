use serde::Serialize;

use super::installed_software::InstalledSoftware;

#[derive(Debug, Clone, Serialize)]
pub struct ScanSummary {
    pub id: i64,
    pub scanned_at: i64,
    pub package_count: usize,
    pub added_count: usize,
    pub removed_count: usize,
    pub changed_count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct InventoryScan {
    pub summary: ScanSummary,
    pub packages: Vec<InstalledSoftware>,
}
