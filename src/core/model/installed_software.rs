use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct InstalledSoftware {
    pub id: String,
    pub name: String,
    pub version: String,
    pub vendor: Option<String>,
    pub ecosystem: Option<String>,
    pub install_path: Option<String>,
    pub package_url: Option<String>,
}
