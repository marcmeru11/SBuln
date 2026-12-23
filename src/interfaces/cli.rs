use crate::{
    adapters::{linux::dpkg::DpkgDiscovery, storage::sqlite_history::SqliteHistoryStore},
    core::services::inventory,
};

pub fn run_inventory(args: &[String]) -> Result<(), i32> {
    let json = args.iter().any(|arg| arg == "--json");
    let search_index = args.iter().position(|arg| arg == "--search");
    let search = search_index.and_then(|index| args.get(index + 1));
    if search_index.is_some() && search.is_none() {
        eprintln!("Falta el texto después de --search");
        return Err(2);
    }
    let history = SqliteHistoryStore::open_default().map_err(|error| {
        eprintln!("{error}");
        1
    })?;
    let scan = inventory::scan(&DpkgDiscovery, &history).map_err(|error| {
        eprintln!("Error: {error}");
        1
    })?;
    let mut packages = scan.packages;
    if let Some(term) = search {
        let term = term.to_lowercase();
        packages.retain(|package| package.name.to_lowercase().contains(&term));
    }
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&packages).expect("serialización JSON")
        );
    } else {
        println!("Paquetes instalados: {}", packages.len());
        println!("{:<48} {:<28} {}", "NOMBRE", "VERSIÓN", "ECOSISTEMA");
        for package in packages {
            println!(
                "{:<48} {:<28} {}",
                package.name,
                package.version,
                package.ecosystem.as_deref().unwrap_or("-")
            );
        }
    }
    eprintln!(
        "Escaneo guardado #{} ({} añadidos, {} cambiados, {} eliminados)",
        scan.summary.id,
        scan.summary.added_count,
        scan.summary.changed_count,
        scan.summary.removed_count
    );
    Ok(())
}

pub fn print_history() -> Result<(), i32> {
    let history = SqliteHistoryStore::open_default().map_err(|error| {
        eprintln!("{error}");
        1
    })?;
    let result = inventory::history(&history, 30).map_err(|error| {
        eprintln!("{error}");
        1
    })?;
    if result.scans.is_empty() {
        println!("Todavía no hay escaneos guardados.");
        return Ok(());
    }
    println!(
        "{:<6} {:<22} {:>8} {:>8} {:>8} {:>8}",
        "ID", "FECHA UTC", "PAQUETES", "NUEVOS", "CAMBIOS", "QUITADOS"
    );
    for scan in result.scans {
        println!(
            "{:<6} {:<22} {:>8} {:>8} {:>8} {:>8}",
            scan.id,
            format_timestamp(scan.scanned_at),
            scan.package_count,
            scan.added_count,
            scan.changed_count,
            scan.removed_count
        );
    }
    Ok(())
}

fn format_timestamp(epoch: i64) -> String {
    let output = std::process::Command::new("date")
        .args(["-u", "-d", &format!("@{epoch}"), "+%Y-%m-%d %H:%M:%S"])
        .output();
    output
        .map(|value| String::from_utf8_lossy(&value.stdout).trim().to_string())
        .unwrap_or_else(|_| epoch.to_string())
}
