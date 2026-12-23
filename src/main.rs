mod adapters;
mod core;
mod interfaces;

use std::{env, process};

fn usage() {
    eprintln!(
        "SBuln · inventario Linux (Ubuntu/Debian)\n\nUso:\n  SBuln                 Abre la interfaz de escritorio Tauri\n  SBuln inventory [--json] [--search TEXTO]\n  SBuln history          Muestra el historial de escaneos\n  SBuln --help"
    );
}

fn main() {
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
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        usage();
        return;
    }
    interfaces::desktop::run();
}
