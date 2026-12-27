mod adapters;
mod core;
mod diagnostics;
mod interfaces;

use std::{env, process};

fn usage() {
    #[cfg(target_os = "linux")]
    let platform = "Linux (Debian/Ubuntu)";
    #[cfg(windows)]
    let platform = "Windows";
    #[cfg(target_os = "macos")]
    let platform = "macOS";
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    let platform = "plataforma actual";
    eprintln!(
        "SBuln · inventario para {platform}\n\nUso:\n  SBuln                 Abre la interfaz de escritorio Tauri\n  SBuln inventory [--json] [--search TEXTO]\n  SBuln history          Muestra el historial de escaneos\n  SBuln analyze [--json] Consulta OSV, NVD y CISA KEV\n  SBuln check-osv        Comprueba OSV con una versión vulnerable conocida\n  SBuln --help"
    );
}

fn main() {
    diagnostics::info("SBuln iniciando");
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "inventory") {
        if let Err(code) = interfaces::cli::run_inventory(&args[1..]) {
            process::exit(code);
        }
        return;
    }
    if args.first().is_some_and(|arg| arg == "history") {
        if let Err(code) = interfaces::cli::print_history() {
            process::exit(code);
        }
        return;
    }
    if args.first().is_some_and(|arg| arg == "analyze") {
        if let Err(code) =
            interfaces::cli::analyze_vulnerabilities(args.iter().any(|arg| arg == "--json"))
        {
            process::exit(code);
        }
        return;
    }
    if args.first().is_some_and(|arg| arg == "check-osv") {
        if let Err(code) = interfaces::cli::check_osv() {
            process::exit(code);
        }
        return;
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        usage();
        return;
    }
    interfaces::desktop::run();
}
