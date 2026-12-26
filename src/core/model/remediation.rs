use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationPlan {
    pub package_id: String,
    pub package_name: String,
    pub installed_version: String,
    pub vulnerability_id: String,
    pub fixed_version: Option<String>,
    pub evidence_url: String,
    pub confidence: String,
    pub recommendation: String,
    pub simulation: String,
    pub candidate_version: Option<String>,
    pub can_apply: bool,
    pub removals_detected: bool,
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
