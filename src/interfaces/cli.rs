use crate::{adapters::linux::dpkg::DpkgDiscovery, core::services::inventory};

pub fn run_inventory(args: &[String]) -> Result<(), i32> {
    let json = args.iter().any(|arg| arg == "--json");
    let search_index = args.iter().position(|arg| arg == "--search");
    let search = search_index.and_then(|index| args.get(index + 1));
    if search_index.is_some() && search.is_none() {
        eprintln!("Falta el texto después de --search");
        return Err(2);
    }
    let mut packages = inventory::discover(&DpkgDiscovery).map_err(|error| {
        eprintln!("Error: {error}");
        1
    })?;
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
    Ok(())
}
