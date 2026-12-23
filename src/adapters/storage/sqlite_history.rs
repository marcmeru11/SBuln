use std::{
    fs,
    path::PathBuf,
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use rusqlite::{Connection, OptionalExtension, params};

use crate::core::{
    model::{installed_software::InstalledSoftware, scan::ScanSummary, scan_history::ScanHistory},
    ports::scan_history::ScanHistoryStore,
};

pub struct SqliteHistoryStore {
    connection: Mutex<Connection>,
}

impl SqliteHistoryStore {
    pub fn open_default() -> Result<Self, String> {
        let path = database_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| format!("No se pudo crear la carpeta de datos: {error}"))?;
        }
        let connection = Connection::open(path).map_err(db_error)?;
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
             CREATE INDEX IF NOT EXISTS idx_scans_scanned_at ON scans(scanned_at DESC);",
            )
            .map_err(db_error)?;
        Ok(Self {
            connection: Mutex::new(connection),
        })
    }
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
    if let Some(data_dir) = std::env::var_os("XDG_DATA_HOME") {
        return Ok(PathBuf::from(data_dir).join("sbuln/inventory.sqlite3"));
    }
    let home = std::env::var_os("HOME")
        .ok_or_else(|| "No se pudo localizar la carpeta de usuario".to_string())?;
    Ok(PathBuf::from(home).join(".local/share/sbuln/inventory.sqlite3"))
}

fn db_error(error: rusqlite::Error) -> String {
    format!("Error SQLite: {error}")
}
