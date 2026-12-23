use super::scan::ScanSummary;

#[derive(Debug, Clone, serde::Serialize)]
pub struct ScanHistory {
    pub scans: Vec<ScanSummary>,
}
