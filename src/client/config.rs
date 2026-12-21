use std::path::PathBuf;

use anyhow::Result;
use oath::client::{ClientApp, ClientConfig as OathClientConfig};

pub const APP: ClientApp = ClientApp::new("desk", "DESK");

pub type ClientConfig = OathClientConfig;

pub fn default_config_path() -> Result<PathBuf> {
    APP.default_config_path()
}
