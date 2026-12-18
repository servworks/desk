use std::path::PathBuf;

use anyhow::Result;
use oath::client::{ClientApp, ClientConfig as OathClientConfig, ServerProfile};
use url::Url;

pub const APP: ClientApp = ClientApp::new("desk", "DESK");

pub type ClientConfig = OathClientConfig;

pub fn default_config_path() -> Result<PathBuf> {
    APP.default_config_path()
}

pub fn ensure_transport(url: &Url, insecure_http: bool) -> Result<()> {
    oath::client::validate_server_url(url, insecure_http)
}

pub fn new_server_profile(
    url: Url,
    token: Option<String>,
    insecure_http: bool,
) -> Result<ServerProfile> {
    ServerProfile::new(url, token, insecure_http)
}
