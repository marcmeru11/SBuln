pub mod installed_apps;

#[cfg(windows)]
pub use installed_apps::WindowsDiscovery;
