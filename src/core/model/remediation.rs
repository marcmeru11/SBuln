use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageRemediationPlan {
    pub package_id: String,
    pub package_name: String,
    pub installed_version: String,
    pub candidate_version: Option<String>,
    pub update_available: bool,
    pub simulation: String,
    pub can_apply: bool,
    pub covered_findings: Vec<RemediationFindingStatus>,
    pub already_fixed_findings: Vec<RemediationFindingStatus>,
    pub unresolved_findings: Vec<RemediationFindingStatus>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationFindingStatus {
    pub vulnerability_id: String,
    pub fixed_version: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanupPlan {
    pub packages: Vec<String>,
    pub simulation: String,
    pub can_apply: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationResult {
    pub package_name: String,
    pub exit_code: Option<i32>,
    pub output: String,
    pub success: bool,
    pub verification: Option<String>,
    pub history_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationActionRecord {
    pub created_at: i64,
    pub package_name: String,
    pub vulnerability_id: String,
    pub fixed_version: String,
    pub success: bool,
    pub output: String,
}
