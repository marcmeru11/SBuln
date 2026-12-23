use crate::core::model::installed_software::InstalledSoftware;

pub trait SoftwareDiscovery {
    fn discover(&self) -> Result<Vec<InstalledSoftware>, String>;
}
