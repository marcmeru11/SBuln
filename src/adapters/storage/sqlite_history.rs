use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

use keyring::{Entry, Error as KeyringError};
use rusqlite::{Connection, OptionalExtension, params};
use zeroize::Zeroizing;

use crate::core::{
    model::{
        installed_software::InstalledSoftware,
        remediation::RemediationActionRecord,
        remediation::SecurityUpdateCheckpoint,
        scan::ScanSummary,
        scan_history::ScanHistory,
        vulnerability::{
            SeverityCounts, VulnerabilityFinding, VulnerabilityFindingsPage, VulnerabilityReport,
        },
    },
    ports::{scan_history::ScanHistoryStore, vulnerability_cache::VulnerabilityCache},
};

pub struct SqliteHistoryStore {
    connection: Arc<Mutex<Connection>>,
}

impl Clone for SqliteHistoryStore {
    fn clone(&self) -> Self {
        Self {
            connection: Arc::clone(&self.connection),
        }
    }
}

impl SqliteHistoryStore {
    pub fn save_security_update_checkpoint(&self, payload: &str) -> Result<(), String> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        connection.execute(
            "INSERT INTO security_update_checkpoint (id, saved_at, payload) VALUES (1, unixepoch(), ?1)
             ON CONFLICT(id) DO UPDATE SET saved_at=excluded.saved_at, payload=excluded.payload",
            [payload],
        ).map_err(db_error)?;
        Ok(())
    }

    pub fn get_security_update_checkpoint(
        &self,
    ) -> Result<Option<SecurityUpdateCheckpoint>, String> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        connection
            .query_row(
                "SELECT saved_at, payload FROM security_update_checkpoint WHERE id=1",
                [],
                |row| {
                    Ok(SecurityUpdateCheckpoint {
                        saved_at: row.get(0)?,
                        payload: row.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(db_error)
    }

    pub fn latest_vulnerable_package_ids(&self) -> Result<Vec<String>, String> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        let mut statement = connection
            .prepare(
                "SELECT DISTINCT package_id FROM analysis_findings
             WHERE report_id=(SELECT id FROM analysis_reports ORDER BY id DESC LIMIT 1)
             ORDER BY package_id",
            )
            .map_err(db_error)?;
        statement
            .query_map([], |row| row.get(0))
            .map_err(db_error)?
            .collect::<Result<Vec<String>, _>>()
            .map_err(db_error)
    }

    pub fn remediation_queue(&self) -> Result<Vec<VulnerabilityFinding>, String> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        let mut statement = connection.prepare("SELECT finding_json FROM remediation_queue ORDER BY added_at, package_id, vulnerability_id").map_err(db_error)?;
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(db_error)?
            .map(|json| {
                let json = json.map_err(db_error)?;
                serde_json::from_str(&json).map_err(|error| error.to_string())
            })
            .collect::<Result<Vec<_>, String>>()
    }

    pub fn add_remediation_finding(
        &self,
        package_id: &str,
        vulnerability_id: &str,
    ) -> Result<Option<VulnerabilityFinding>, String> {
        let finding = self
            .latest_findings_for_package(package_id)?
            .into_iter()
            .find(|item| item.vulnerability_id == vulnerability_id);
        if let Some(finding) = finding {
            let json = serde_json::to_string(&finding).map_err(|error| error.to_string())?;
            let connection = self
                .connection
                .lock()
                .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
            connection.execute("INSERT OR IGNORE INTO remediation_queue (package_id, vulnerability_id, finding_json, added_at) VALUES (?1, ?2, ?3, unixepoch())", params![package_id, vulnerability_id, json]).map_err(db_error)?;
            Ok(Some(finding))
        } else {
            Ok(None)
        }
    }

    pub fn add_package_remediation_findings(
        &self,
        package_id: &str,
    ) -> Result<Vec<VulnerabilityFinding>, String> {
        // Read findings for this exact package once, then insert them atomically.
        // Re-running the same report query once per CVE made bulk adds needlessly
        // slow and left the UI waiting while the spinner appeared stuck.
        let connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        let mut statement = connection.prepare("SELECT package_id, vulnerability_id, aliases_json, summary, severity, cvss_score, reference, source, known_exploited, kev_date_added FROM analysis_findings WHERE report_id=(SELECT id FROM analysis_reports ORDER BY id DESC LIMIT 1) AND package_id=?1 ORDER BY severity_rank, cvss_score DESC, vulnerability_id").map_err(db_error)?;
        let package_findings = statement
            .query_map([package_id], |row| {
                let aliases_json: String = row.get(2)?;
                Ok(VulnerabilityFinding {
                    package_id: row.get(0)?,
                    vulnerability_id: row.get(1)?,
                    aliases: serde_json::from_str(&aliases_json).unwrap_or_default(),
                    summary: row.get(3)?,
                    severity: row.get(4)?,
                    cvss_score: row.get(5)?,
                    reference: row.get(6)?,
                    source: row.get(7)?,
                    known_exploited: row.get::<_, i64>(8)? != 0,
                    kev_date_added: row.get(9)?,
                })
            })
            .map_err(db_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_error)?;

        let transaction = connection.unchecked_transaction().map_err(db_error)?;
        for finding in &package_findings {
            let json = serde_json::to_string(finding).map_err(|error| error.to_string())?;
            transaction.execute(
                "INSERT OR IGNORE INTO remediation_queue (package_id, vulnerability_id, finding_json, added_at) VALUES (?1, ?2, ?3, unixepoch())",
                params![package_id, finding.vulnerability_id, json],
            ).map_err(db_error)?;
        }
        transaction.commit().map_err(db_error)?;
        Ok(package_findings)
    }

    pub fn import_remediation_findings(
        &self,
        findings: &[VulnerabilityFinding],
    ) -> Result<(), String> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        let transaction = connection.unchecked_transaction().map_err(db_error)?;
        for finding in findings {
            if finding.package_id.is_empty() || finding.vulnerability_id.is_empty() {
                continue;
            }
            let json = serde_json::to_string(finding).map_err(|error| error.to_string())?;
            transaction.execute(
                "INSERT OR IGNORE INTO remediation_queue (package_id, vulnerability_id, finding_json, added_at) VALUES (?1, ?2, ?3, unixepoch())",
                params![finding.package_id, finding.vulnerability_id, json],
            ).map_err(db_error)?;
        }
        transaction.commit().map_err(db_error)
    }

    pub fn remove_remediation_package(&self, package_id: &str) -> Result<(), String> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        connection
            .execute(
                "DELETE FROM remediation_queue WHERE package_id=?1",
                [package_id],
            )
            .map_err(db_error)?;
        Ok(())
    }

    pub fn clear_remediation_queue(&self) -> Result<(), String> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        connection
            .execute("DELETE FROM remediation_queue", [])
            .map_err(db_error)?;
        Ok(())
    }

    pub fn latest_findings_for_package(
        &self,
        package_id: &str,
    ) -> Result<Vec<VulnerabilityFinding>, String> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        let mut statement = connection.prepare("SELECT package_id, vulnerability_id, aliases_json, summary, severity, cvss_score, reference, source, known_exploited, kev_date_added FROM analysis_findings WHERE report_id=(SELECT id FROM analysis_reports ORDER BY id DESC LIMIT 1) AND package_id=?1 ORDER BY severity_rank, cvss_score DESC, vulnerability_id").map_err(db_error)?;
        statement
            .query_map([package_id], |row| {
                let aliases_json: String = row.get(2)?;
                Ok(VulnerabilityFinding {
                    package_id: row.get(0)?,
                    vulnerability_id: row.get(1)?,
                    aliases: serde_json::from_str(&aliases_json).unwrap_or_default(),
                    summary: row.get(3)?,
                    severity: row.get(4)?,
                    cvss_score: row.get(5)?,
                    reference: row.get(6)?,
                    source: row.get(7)?,
                    known_exploited: row.get::<_, i64>(8)? != 0,
                    kev_date_added: row.get(9)?,
                })
            })
            .map_err(db_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_error)
    }

    pub fn recent_remediation_actions(&self) -> Result<Vec<RemediationActionRecord>, String> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        let mut statement = connection.prepare(
            "SELECT created_at, package_name, vulnerability_id, fixed_version, success, output FROM remediation_actions ORDER BY id DESC LIMIT 50",
        ).map_err(db_error)?;
        statement
            .query_map([], |row| {
                Ok(RemediationActionRecord {
                    created_at: row.get(0)?,
                    package_name: row.get(1)?,
                    vulnerability_id: row.get(2)?,
                    fixed_version: row.get(3)?,
                    success: row.get::<_, i64>(4)? != 0,
                    output: row.get(5)?,
                })
            })
            .map_err(db_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_error)
    }

    pub fn record_remediation_action(
        &self,
        package_name: &str,
        vulnerability_id: &str,
        fixed_version: &str,
        success: bool,
        output: &str,
    ) -> Result<(), String> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_secs() as i64)
            .unwrap_or_default();
        let shortened: String = output.chars().take(16_000).collect();
        connection.execute(
            "INSERT INTO remediation_actions (created_at, package_name, vulnerability_id, fixed_version, success, output) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![created_at, package_name, vulnerability_id, fixed_version, success, shortened],
        ).map_err(db_error)?;
        Ok(())
    }

    pub fn open_default() -> Result<Self, String> {
        crate::diagnostics::info("Almacenamiento: resolviendo carpeta de datos");
        let path = database_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("No se pudo crear la carpeta de datos: {error}"))?;
        }
        crate::diagnostics::info("Almacenamiento: carpeta de datos disponible");
        let backup_path = path.with_extension("sqlite3.plaintext-backup");
        if !path.exists() && backup_path.exists() {
            fs::rename(&backup_path, &path).map_err(|error| {
                format!(
                    "No se pudo recuperar la base anterior tras una migración interrumpida: {error}"
                )
            })?;
        }

        crate::diagnostics::info("Almacenamiento: conectando con Secret Service");
        let entry =
            Entry::new("com.sbuln.desktop", "inventory-database-key-v1").map_err(|error| {
                format!("No se pudo acceder al almacén de secretos del sistema: {error}")
            })?;
        crate::diagnostics::info("Almacenamiento: consultando clave de cifrado");
        let key = match entry.get_password() {
            Ok(key) => Zeroizing::new(key),
            Err(KeyringError::NoEntry) => {
                if path.exists() && !is_plaintext_database(&path) {
                    return Err(format!(
                        "La base {} parece cifrada pero no hay una clave en Secret Service. No se reemplazó la base ni se generó otra clave.",
                        path.display()
                    ));
                }
                let key = Zeroizing::new(generate_key()?);
                entry.set_password(key.as_str()).map_err(|error| {
                    format!("No se pudo guardar la clave de la base en Secret Service: {error}")
                })?;
                key
            }
            Err(error) => {
                return Err(format!(
                    "No se pudo recuperar la clave de SBuln desde Secret Service: {error}"
                ));
            }
        };

        crate::diagnostics::info("Almacenamiento: abriendo base SQLCipher");
        let connection = if path.exists() {
            match open_encrypted(&path, key.as_str()) {
                Ok(connection) => {
                    if backup_path.exists() {
                        fs::remove_file(&backup_path).map_err(|error| format!("La base está cifrada, pero quedó una copia plaintext de migración que no se pudo borrar: {error}"))?;
                    }
                    connection
                }
                Err(encrypted_error) => {
                    if is_plaintext_database(&path) {
                        crate::diagnostics::info(
                            "Almacenamiento: migrando base SQLite a SQLCipher",
                        );
                        migrate_plaintext_database(&path, key.as_str())?;
                        open_encrypted(&path, key.as_str()).map_err(|error| {
                            format!("La migración de SBuln terminó, pero la base cifrada no abre: {error}")
                        })?
                    } else {
                        return Err(format!(
                            "No se pudo abrir la base cifrada. La clave del almacén de secretos no coincide o el archivo está dañado: {encrypted_error}"
                        ));
                    }
                }
            }
        } else {
            open_encrypted(&path, key.as_str()).map_err(db_error)?
        };
        crate::diagnostics::info("Almacenamiento: base abierta; preparando esquema SQLite");
        connection
            .execute_batch(
                "PRAGMA foreign_keys = ON;
             CREATE TABLE IF NOT EXISTS scans (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               scanned_at INTEGER NOT NULL,
               package_count INTEGER NOT NULL,
               added_count INTEGER NOT NULL,
               removed_count INTEGER NOT NULL,
               changed_count INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS scan_packages (
               scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
               software_id TEXT NOT NULL,
               name TEXT NOT NULL,
               version TEXT NOT NULL,
               vendor TEXT,
               ecosystem TEXT,
               install_path TEXT,
               package_url TEXT,
               PRIMARY KEY(scan_id, software_id)
             );
             CREATE TABLE IF NOT EXISTS analysis_reports (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               scanned_at INTEGER NOT NULL,
               report_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS analysis_findings (
               report_id INTEGER NOT NULL REFERENCES analysis_reports(id) ON DELETE CASCADE,
               ordinal INTEGER NOT NULL,
               package_id TEXT NOT NULL,
               vulnerability_id TEXT NOT NULL,
               aliases_json TEXT NOT NULL,
               summary TEXT NOT NULL,
               severity TEXT,
               severity_rank INTEGER NOT NULL,
               cvss_score REAL,
               reference TEXT,
               source TEXT NOT NULL,
               known_exploited INTEGER NOT NULL,
               kev_date_added TEXT,
               PRIMARY KEY(report_id, ordinal)
             );
             CREATE TABLE IF NOT EXISTS remediation_actions (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               created_at INTEGER NOT NULL,
               package_name TEXT NOT NULL,
               vulnerability_id TEXT NOT NULL,
               fixed_version TEXT NOT NULL,
               success INTEGER NOT NULL,
               output TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS remediation_queue (
               package_id TEXT NOT NULL,
               vulnerability_id TEXT NOT NULL,
               finding_json TEXT NOT NULL,
               added_at INTEGER NOT NULL,
               PRIMARY KEY(package_id, vulnerability_id)
             );
             CREATE TABLE IF NOT EXISTS security_update_checkpoint (
               id INTEGER PRIMARY KEY CHECK(id=1),
               saved_at INTEGER NOT NULL,
               payload TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans(scanned_at DESC);",
            )
            .map_err(db_error)?;
        crate::diagnostics::info("Almacenamiento: esquema listo; comprobando índice de severidad");
        let mut column_statement = connection
            .prepare("PRAGMA table_info(analysis_findings)")
            .map_err(db_error)?;
        let mut columns = column_statement
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(db_error)?;
        let mut has_severity_rank = false;
        for column in &mut columns {
            if column.map_err(db_error)? == "severity_rank" {
                has_severity_rank = true;
            }
        }
        drop(columns);
        drop(column_statement);
        if !has_severity_rank {
            connection
                .execute_batch(
                    "ALTER TABLE analysis_findings
                       ADD COLUMN severity_rank INTEGER NOT NULL DEFAULT 5;
                     UPDATE analysis_findings SET severity_rank = CASE UPPER(COALESCE(severity, ''))
                       WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2
                       WHEN 'LOW' THEN 3 WHEN 'NONE' THEN 4 ELSE 5 END;",
                )
                .map_err(db_error)?;
        }
        connection
            .execute_batch(
                "CREATE INDEX IF NOT EXISTS idx_analysis_findings_page_v2
                   ON analysis_findings(report_id, severity_rank, cvss_score DESC,
                     known_exploited DESC, package_id, vulnerability_id);
                 CREATE INDEX IF NOT EXISTS idx_analysis_findings_package_search
                   ON analysis_findings(report_id, package_id COLLATE NOCASE);
                 CREATE INDEX IF NOT EXISTS idx_analysis_findings_vulnerability_search
                   ON analysis_findings(report_id, vulnerability_id COLLATE NOCASE);",
            )
            .map_err(db_error)?;
        crate::diagnostics::info("Almacenamiento: inicialización terminada");
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
        })
    }
}

impl VulnerabilityCache for SqliteHistoryStore {
    fn save(&self, report: &VulnerabilityReport) -> Result<(), String> {
        let metadata = VulnerabilityReport {
            scanned_at: report.scanned_at,
            findings: Vec::new(),
            total_findings: report.total_findings.max(report.findings.len()),
            sources: report.sources.clone(),
        };
        let json = serde_json::to_string(&metadata)
            .map_err(|error| format!("No se pudo serializar el análisis: {error}"))?;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        let transaction = connection.transaction().map_err(db_error)?;
        transaction
            .execute(
                "INSERT INTO analysis_reports (scanned_at, report_json) VALUES (?1, ?2)",
                params![metadata.scanned_at, json],
            )
            .map_err(db_error)?;
        let report_id = transaction.last_insert_rowid();
        crate::diagnostics::info(format!(
            "Caché: guardando {} hallazgos en SQLite",
            report.findings.len()
        ));
        insert_findings(&transaction, report_id, &report.findings)?;
        transaction
            .execute(
                "DELETE FROM analysis_reports WHERE id NOT IN (
                   SELECT id FROM analysis_reports ORDER BY id DESC LIMIT 3
                 )",
                [],
            )
            .map_err(db_error)?;
        transaction.commit().map_err(db_error)?;
        crate::diagnostics::info("Caché: informe y páginas guardados correctamente");
        Ok(())
    }

    fn latest_findings_page(
        &self,
        requested_page: usize,
        query: &str,
        severity: &str,
        exploited: &str,
    ) -> Result<Option<VulnerabilityFindingsPage>, String> {
        const PAGE_SIZE: usize = 50;
        let mut connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        let latest: Option<(i64, String)> = connection
            .query_row(
                "SELECT id, report_json FROM analysis_reports ORDER BY id DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(db_error)?;
        let Some((report_id, json)) = latest else {
            return Ok(None);
        };
        let mut metadata: VulnerabilityReport = serde_json::from_str(&json)
            .map_err(|error| format!("El análisis guardado no se puede leer: {error}"))?;
        metadata.total_findings = metadata.total_findings.max(metadata.findings.len());

        let stored_count: i64 = connection
            .query_row(
                "SELECT COUNT(*) FROM analysis_findings WHERE report_id = ?1",
                [report_id],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        if stored_count == 0 && !metadata.findings.is_empty() {
            // One-time upgrade for reports saved before findings were normalized.
            crate::diagnostics::info(format!(
                "Caché: migrando {} hallazgos antiguos a páginas SQLite",
                metadata.findings.len()
            ));
            let transaction = connection.transaction().map_err(db_error)?;
            insert_findings(&transaction, report_id, &metadata.findings)?;
            let available = metadata.findings.len();
            if available < metadata.total_findings {
                metadata.total_findings = available;
                metadata.sources.push(crate::core::model::vulnerability::SourceStatus {
                    source: "Caché".into(),
                    ok: false,
                    message: format!(
                        "Este informe histórico solo conservaba {available} hallazgos. Ejecuta de nuevo el análisis para paginar el conjunto completo."
                    ),
                });
            }
            metadata.findings.clear();
            let compact_json = serde_json::to_string(&metadata)
                .map_err(|error| format!("No se pudo actualizar el informe guardado: {error}"))?;
            transaction
                .execute(
                    "UPDATE analysis_reports SET report_json = ?1 WHERE id = ?2",
                    params![compact_json, report_id],
                )
                .map_err(db_error)?;
            transaction.commit().map_err(db_error)?;
            crate::diagnostics::info("Caché: migración a paginación finalizada");
        }

        let page = requested_page.max(1);
        let offset = page.saturating_sub(1).saturating_mul(PAGE_SIZE);
        let trimmed_query = query.trim();
        let package_query = if trimmed_query.to_ascii_lowercase().starts_with("dpkg:") {
            trimmed_query.to_owned()
        } else {
            format!("dpkg:{trimmed_query}")
        };
        let package_pattern = format!("{package_query}%");
        let vulnerability_pattern = format!("{trimmed_query}%");
        let is_cve_query = trimmed_query.to_ascii_uppercase().starts_with("CVE-");
        let search_clause = if is_cve_query {
            "vulnerability_id LIKE ?4 COLLATE NOCASE OR aliases_json LIKE ?5 COLLATE NOCASE"
        } else {
            "package_id LIKE ?3 COLLATE NOCASE OR vulnerability_id LIKE ?4 COLLATE NOCASE"
        };
        let matching_findings: i64 = connection
            .query_row(
                &format!(
                    "SELECT COUNT(*) FROM analysis_findings
                     WHERE report_id = ?1 AND (?2 = '' OR ({search_clause}))
                       AND (?6 = '' OR severity_rank = CASE ?6 WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'unknown' THEN 5 ELSE 99 END)
                       AND (?7 = '' OR (?7 = 'exploited' AND known_exploited = 1) OR (?7 = 'not-exploited' AND known_exploited = 0))"
                ),
                params![report_id, trimmed_query, package_pattern, vulnerability_pattern, format!("%{trimmed_query}%"), severity, exploited],
                |row| row.get(0),
            )
            .map_err(db_error)?;
        let mut statement = connection
            .prepare(
                &format!(
                    "SELECT package_id, vulnerability_id, aliases_json, summary, severity,
                            cvss_score, reference, source, known_exploited, kev_date_added
                     FROM analysis_findings
                     WHERE report_id = ?1 AND (?2 = '' OR ({search_clause}))
                       AND (?6 = '' OR severity_rank = CASE ?6 WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'unknown' THEN 5 ELSE 99 END)
                       AND (?7 = '' OR (?7 = 'exploited' AND known_exploited = 1) OR (?7 = 'not-exploited' AND known_exploited = 0))
                     ORDER BY severity_rank, cvss_score DESC, known_exploited DESC,
                              package_id, vulnerability_id
                     LIMIT ?8 OFFSET ?9"
                ),
            )
            .map_err(db_error)?;
        let findings = statement
            .query_map(
                params![
                    report_id,
                    trimmed_query,
                    package_pattern,
                    vulnerability_pattern,
                    format!("%{trimmed_query}%"),
                    severity,
                    exploited,
                    PAGE_SIZE as i64,
                    offset as i64
                ],
                |row| {
                    let aliases_json: String = row.get(2)?;
                    let aliases = serde_json::from_str(&aliases_json).unwrap_or_default();
                    Ok(VulnerabilityFinding {
                        package_id: row.get(0)?,
                        vulnerability_id: row.get(1)?,
                        aliases,
                        summary: row.get(3)?,
                        severity: row.get(4)?,
                        cvss_score: row.get(5)?,
                        reference: row.get(6)?,
                        source: row.get(7)?,
                        known_exploited: row.get::<_, i64>(8)? != 0,
                        kev_date_added: row.get(9)?,
                    })
                },
            )
            .map_err(db_error)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(db_error)?;

        let severity_counts = connection.query_row(
            "SELECT SUM(severity_rank=0), SUM(severity_rank=1), SUM(severity_rank=2), SUM(severity_rank=3), SUM(severity_rank>=4), SUM(known_exploited=1) FROM analysis_findings WHERE report_id=?1",
            [report_id],
            |row| Ok(SeverityCounts { critical: row.get::<_, Option<i64>>(0)?.unwrap_or(0) as usize, high: row.get::<_, Option<i64>>(1)?.unwrap_or(0) as usize, medium: row.get::<_, Option<i64>>(2)?.unwrap_or(0) as usize, low: row.get::<_, Option<i64>>(3)?.unwrap_or(0) as usize, unknown: row.get::<_, Option<i64>>(4)?.unwrap_or(0) as usize, exploited: row.get::<_, Option<i64>>(5)?.unwrap_or(0) as usize }),
        ).map_err(db_error)?;

        crate::diagnostics::info(format!(
            "Caché: página {page} cargada ({} de {} coincidencias; filtro con {} resultados)",
            findings.len(),
            metadata.total_findings.max(stored_count as usize),
            matching_findings
        ));
        Ok(Some(VulnerabilityFindingsPage {
            scanned_at: metadata.scanned_at,
            total_findings: metadata.total_findings.max(stored_count as usize),
            matching_findings: matching_findings as usize,
            page,
            page_size: PAGE_SIZE,
            sources: metadata.sources,
            severity_counts,
            findings,
        }))
    }
}

fn insert_findings(
    connection: &Connection,
    report_id: i64,
    findings: &[VulnerabilityFinding],
) -> Result<(), String> {
    let mut statement = connection
        .prepare_cached(
            "INSERT INTO analysis_findings (
               report_id, ordinal, package_id, vulnerability_id, aliases_json, summary,
               severity, severity_rank, cvss_score, reference, source, known_exploited, kev_date_added
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        )
        .map_err(db_error)?;
    for (ordinal, finding) in findings.iter().enumerate() {
        let aliases = serde_json::to_string(&finding.aliases)
            .map_err(|error| format!("No se pudieron guardar alias CVE: {error}"))?;
        statement
            .execute(params![
                report_id,
                ordinal as i64,
                finding.package_id,
                finding.vulnerability_id,
                aliases,
                finding.summary,
                finding.severity,
                severity_rank(finding.severity.as_deref()),
                finding.cvss_score,
                finding.reference,
                finding.source,
                finding.known_exploited,
                finding.kev_date_added,
            ])
            .map_err(db_error)?;
        if ordinal > 0 && ordinal % 100_000 == 0 {
            crate::diagnostics::info(format!("Caché: guardados {ordinal} hallazgos"));
        }
    }
    Ok(())
}

fn severity_rank(severity: Option<&str>) -> i64 {
    match severity.unwrap_or_default().to_ascii_uppercase().as_str() {
        "CRITICAL" => 0,
        "HIGH" => 1,
        "MEDIUM" => 2,
        "LOW" => 3,
        "NONE" => 4,
        _ => 5,
    }
}

fn open_encrypted(path: &Path, key: &str) -> Result<Connection, rusqlite::Error> {
    let connection = Connection::open(path)?;
    connection.pragma_update(None, "key", key)?;
    connection.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    })?;
    Ok(connection)
}

fn is_plaintext_database(path: &Path) -> bool {
    let mut header = [0u8; 16];
    fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut header))
        .is_ok_and(|_| header == *b"SQLite format 3\0")
}

fn migrate_plaintext_database(path: &Path, key: &str) -> Result<(), String> {
    let temporary_path = path.with_extension("sqlite3.encrypted.tmp");
    let backup_path = path.with_extension("sqlite3.plaintext-backup");
    if temporary_path.exists() {
        fs::remove_file(&temporary_path)
            .map_err(|error| format!("No se pudo limpiar un temporal de migración: {error}"))?;
    }
    let cipher = Connection::open_in_memory().map_err(db_error)?;
    cipher
        .pragma_update(None, "key", key)
        .map_err(|error| format!("No se pudo inicializar SQLCipher para la migración: {error}"))?;
    let attach = format!(
        "ATTACH DATABASE {} AS plaintext KEY ''; ATTACH DATABASE {} AS encrypted KEY {}; SELECT sqlcipher_export('encrypted', 'plaintext'); DETACH DATABASE encrypted; DETACH DATABASE plaintext;",
        sql_quote(&path.to_string_lossy()),
        sql_quote(&temporary_path.to_string_lossy()),
        sql_quote(key),
    );
    cipher
        .execute_batch(&attach)
        .map_err(|error| format!("No se pudo cifrar la base SQLite existente: {error}"))?;
    drop(cipher);
    open_encrypted(&temporary_path, key)
        .map_err(|error| format!("No se pudo verificar la base migrada: {error}"))?;

    if backup_path.exists() {
        fs::remove_file(&backup_path).map_err(|error| {
            format!("No se pudo limpiar una copia anterior de migración: {error}")
        })?;
    }
    fs::rename(path, &backup_path)
        .map_err(|error| format!("No se pudo apartar la base original para migrar: {error}"))?;
    if let Err(error) = fs::rename(&temporary_path, path) {
        let _ = fs::rename(&backup_path, path);
        return Err(format!(
            "No se pudo instalar la base cifrada; se restauró la base original: {error}"
        ));
    }
    fs::remove_file(&backup_path).map_err(|error| format!("La base está cifrada, pero no se pudo borrar la copia plaintext de migración {}: {error}", backup_path.display()))?;
    Ok(())
}

fn sql_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

fn generate_key() -> Result<String, String> {
    let mut random = [0u8; 32];
    fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|error| format!("No se pudo generar la clave SQLCipher: {error}"))?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

impl ScanHistoryStore for SqliteHistoryStore {
    fn record(&self, packages: &[InstalledSoftware]) -> Result<ScanSummary, String> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        let tx = connection.unchecked_transaction().map_err(db_error)?;
        let previous_id: Option<i64> = tx
            .query_row("SELECT id FROM scans ORDER BY id DESC LIMIT 1", [], |row| {
                row.get(0)
            })
            .optional()
            .map_err(db_error)?;
        let mut old_versions = std::collections::HashMap::new();
        if let Some(id) = previous_id {
            let mut statement = tx
                .prepare("SELECT software_id, version FROM scan_packages WHERE scan_id = ?1")
                .map_err(db_error)?;
            let rows = statement
                .query_map([id], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(db_error)?;
            for row in rows {
                let (id, version) = row.map_err(db_error)?;
                old_versions.insert(id, version);
            }
        }
        let mut added = 0usize;
        let mut changed = 0usize;
        for package in packages {
            match old_versions.remove(&package.id) {
                None => added += 1,
                Some(old_version) if old_version != package.version => changed += 1,
                Some(_) => {}
            }
        }
        let removed = old_versions.len();
        let scanned_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_secs() as i64;
        tx.execute("INSERT INTO scans (scanned_at, package_count, added_count, removed_count, changed_count) VALUES (?1, ?2, ?3, ?4, ?5)", params![scanned_at, packages.len() as i64, added as i64, removed as i64, changed as i64]).map_err(db_error)?;
        let id = tx.last_insert_rowid();
        {
            let mut statement = tx.prepare("INSERT INTO scan_packages (scan_id, software_id, name, version, vendor, ecosystem, install_path, package_url) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)").map_err(db_error)?;
            for package in packages {
                statement
                    .execute(params![
                        id,
                        package.id,
                        package.name,
                        package.version,
                        package.vendor,
                        package.ecosystem,
                        package.install_path,
                        package.package_url
                    ])
                    .map_err(db_error)?;
            }
        }
        tx.commit().map_err(db_error)?;
        Ok(ScanSummary {
            id,
            scanned_at,
            package_count: packages.len(),
            added_count: added,
            removed_count: removed,
            changed_count: changed,
        })
    }

    fn list(&self, limit: usize) -> Result<ScanHistory, String> {
        let connection = self
            .connection
            .lock()
            .map_err(|_| "La conexión SQLite quedó bloqueada".to_string())?;
        let mut statement = connection.prepare("SELECT id, scanned_at, package_count, added_count, removed_count, changed_count FROM scans ORDER BY id DESC LIMIT ?1").map_err(db_error)?;
        let rows = statement
            .query_map([limit.min(i64::MAX as usize) as i64], |row| {
                Ok(ScanSummary {
                    id: row.get(0)?,
                    scanned_at: row.get(1)?,
                    package_count: row.get::<_, i64>(2)? as usize,
                    added_count: row.get::<_, i64>(3)? as usize,
                    removed_count: row.get::<_, i64>(4)? as usize,
                    changed_count: row.get::<_, i64>(5)? as usize,
                })
            })
            .map_err(db_error)?;
        let scans = rows.collect::<Result<Vec<_>, _>>().map_err(db_error)?;
        Ok(ScanHistory { scans })
    }
}

fn database_path() -> Result<PathBuf, String> {
    #[cfg(windows)]
    {
        let base = std::env::var_os("LOCALAPPDATA")
            .or_else(|| std::env::var_os("APPDATA"))
            .ok_or_else(|| "No se pudo localizar AppData de Windows".to_string())?;
        return Ok(PathBuf::from(base).join("SBuln/inventory.sqlite3"));
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")
            .ok_or_else(|| "No se pudo localizar la carpeta de usuario".to_string())?;
        return Ok(PathBuf::from(home).join("Library/Application Support/SBuln/inventory.sqlite3"));
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(data_dir) = std::env::var_os("XDG_DATA_HOME") {
            return Ok(PathBuf::from(data_dir).join("sbuln/inventory.sqlite3"));
        }
        let home = std::env::var_os("HOME")
            .ok_or_else(|| "No se pudo localizar la carpeta de usuario".to_string())?;
        Ok(PathBuf::from(home).join(".local/share/sbuln/inventory.sqlite3"))
    }
}

fn db_error(error: rusqlite::Error) -> String {
    format!("Error SQLite: {error}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_store() -> SqliteHistoryStore {
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch("CREATE TABLE analysis_reports (id INTEGER PRIMARY KEY, scanned_at INTEGER, report_json TEXT); CREATE TABLE analysis_findings (report_id INTEGER, ordinal INTEGER, package_id TEXT, vulnerability_id TEXT, aliases_json TEXT, summary TEXT, severity TEXT, severity_rank INTEGER, cvss_score REAL, reference TEXT, source TEXT, known_exploited INTEGER, kev_date_added TEXT); CREATE TABLE remediation_actions (id INTEGER PRIMARY KEY AUTOINCREMENT, created_at INTEGER, package_name TEXT, vulnerability_id TEXT, fixed_version TEXT, success INTEGER, output TEXT); CREATE TABLE remediation_queue (package_id TEXT NOT NULL, vulnerability_id TEXT NOT NULL, finding_json TEXT NOT NULL, added_at INTEGER NOT NULL, PRIMARY KEY(package_id, vulnerability_id)); CREATE TABLE security_update_checkpoint (id INTEGER PRIMARY KEY CHECK(id=1), saved_at INTEGER NOT NULL, payload TEXT NOT NULL);").unwrap();
        connection
            .execute(
                "INSERT INTO analysis_reports VALUES (1, 10, '{\"scanned_at\":10,\"findings\":[],\"total_findings\":2,\"sources\":[]}')",
                [],
            )
            .unwrap();
        connection.execute("INSERT INTO analysis_findings VALUES (1, 0, 'dpkg:a', 'OSV-1', '[\"CVE-2024-1111\"]', 'summary', 'HIGH', 1, 8.0, NULL, 'OSV', 0, NULL), (1, 1, 'dpkg:b', 'OSV-2', '[]', 'other', NULL, 5, NULL, NULL, 'OSV', 0, NULL)", []).unwrap();
        SqliteHistoryStore {
            connection: Arc::new(Mutex::new(connection)),
        }
    }

    #[test]
    fn package_finding_query_returns_only_exact_package_records() {
        let findings = test_store().latest_findings_for_package("dpkg:a").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].vulnerability_id, "OSV-1");
        assert_eq!(findings[0].aliases, ["CVE-2024-1111"]);
    }

    #[test]
    fn vulnerable_package_list_is_unique_and_uses_latest_report() {
        let store = test_store();
        assert_eq!(
            store.latest_vulnerable_package_ids().unwrap(),
            ["dpkg:a", "dpkg:b"]
        );
    }

    #[test]
    fn security_update_checkpoint_is_persisted_and_replaced() {
        let store = test_store();
        assert!(store.get_security_update_checkpoint().unwrap().is_none());
        store
            .save_security_update_checkpoint("{\"plans\":[]}")
            .unwrap();
        let saved = store.get_security_update_checkpoint().unwrap().unwrap();
        assert_eq!(saved.payload, "{\"plans\":[]}");
        store
            .save_security_update_checkpoint("{\"plans\":[1]}")
            .unwrap();
        assert_eq!(
            store
                .get_security_update_checkpoint()
                .unwrap()
                .unwrap()
                .payload,
            "{\"plans\":[1]}"
        );
    }

    #[test]
    fn vulnerability_search_matches_package_prefix_and_cve_alias() {
        let store = test_store();
        let package_matches = store.latest_findings_page(1, "a", "", "").unwrap().unwrap();
        assert_eq!(package_matches.matching_findings, 1);
        assert_eq!(package_matches.findings[0].package_id, "dpkg:a");

        let cve_matches = store
            .latest_findings_page(1, "CVE-2024-1111", "", "")
            .unwrap()
            .unwrap();
        assert_eq!(cve_matches.matching_findings, 1);
        assert_eq!(cve_matches.findings[0].vulnerability_id, "OSV-1");
    }

    #[test]
    fn remediation_action_is_saved_and_read_from_store() {
        let store = test_store();
        store
            .record_remediation_action("demo", "OSV-1", "1.2", true, "done")
            .unwrap();
        let history = store.recent_remediation_actions().unwrap();
        assert_eq!(history.len(), 1);
        assert!(history[0].success);
        assert_eq!(history[0].output, "done");
    }

    #[test]
    fn package_queue_persists_findings_and_avoids_duplicates() {
        let store = test_store();
        assert_eq!(
            store
                .add_package_remediation_findings("dpkg:a")
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .add_package_remediation_findings("dpkg:a")
                .unwrap()
                .len(),
            1
        );
        let queue = store.remediation_queue().unwrap();
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].package_id, "dpkg:a");
        store.add_package_remediation_findings("dpkg:b").unwrap();
        store.remove_remediation_package("dpkg:a").unwrap();
        let queue = store.remediation_queue().unwrap();
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].package_id, "dpkg:b");
    }

    #[test]
    fn add_all_for_package_uses_the_same_exact_package_path_as_single_add() {
        let store = test_store();
        {
            let connection = store.connection.lock().unwrap();
            for ordinal in 2..=8 {
                connection
                    .execute(
                        "INSERT INTO analysis_findings VALUES (1, ?1, 'dpkg:a', ?2, '[]', 'summary', 'HIGH', 1, 8.0, NULL, 'OSV', 0, NULL)",
                        params![ordinal, format!("OSV-{ordinal}")],
                    )
                    .unwrap();
            }
        }

        let added = store.add_package_remediation_findings("dpkg:a").unwrap();
        assert_eq!(added.len(), 8);
        assert!(added.iter().all(|finding| finding.package_id == "dpkg:a"));

        let queue = store.remediation_queue().unwrap();
        assert_eq!(queue.len(), 8);
        assert!(queue.iter().all(|finding| finding.package_id == "dpkg:a"));
        assert!(!queue.iter().any(|finding| finding.package_id == "dpkg:b"));
    }

    #[test]
    fn legacy_queue_import_is_atomic_and_deduplicates_entries() {
        let store = test_store();
        let finding = store
            .latest_findings_for_package("dpkg:a")
            .unwrap()
            .remove(0);
        store
            .import_remediation_findings(&[finding.clone(), finding])
            .unwrap();
        let queue = store.remediation_queue().unwrap();
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].package_id, "dpkg:a");
    }
}
