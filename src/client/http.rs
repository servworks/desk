use std::path::Path;

use anyhow::{Context, Result, bail};
use oath::client::{ClientConfig, ServerProfile, build_http_client};
use reqwest::{Client, Method};
use serde_json::Value;
use url::Url;

use crate::client::config::APP;

pub struct ApiClient {
    http: Client,
    base_url: Url,
    token: Option<String>,
}

impl ApiClient {
    pub fn from_env_or_config(cfg_path: &Path, server_override: Option<&str>) -> Result<Self> {
        let env_url = std::env::var(APP.env_url())
            .ok()
            .filter(|s| !s.trim().is_empty());
        let env_tok = std::env::var(APP.env_token())
            .ok()
            .filter(|s| !s.trim().is_empty());
        let env_srv = std::env::var(APP.env_server())
            .ok()
            .filter(|s| !s.trim().is_empty());

        let (base_url, token) = if let Some(u) = env_url {
            let parsed = Url::parse(&u).with_context(|| format!("invalid DESK_URL {u:?}"))?;
            (parsed, env_tok)
        } else {
            let cfg = ClientConfig::load(cfg_path)?;
            let name = server_override
                .map(ToOwned::to_owned)
                .or(env_srv)
                .or(cfg.default_server.clone())
                .ok_or_else(|| {
                    anyhow::anyhow!("no desk server configured; run `desk login` or set DESK_URL")
                })?;
            let profile: &ServerProfile = cfg
                .servers
                .get(&name)
                .ok_or_else(|| anyhow::anyhow!("unknown server profile {name:?}"))?;
            let tok = env_tok.or(profile.resolved_token()?);
            (profile.url.clone(), tok)
        };

        let http = build_http_client(std::time::Duration::from_secs(30))?;
        Ok(Self {
            http,
            base_url,
            token,
        })
    }

    pub async fn api_json(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Result<Value> {
        let mut url = self.base_url.clone();
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("invalid base URL"))?;
            path.pop_if_empty();
            path.push("api");
            path.push("v1");
            for seg in segments {
                path.push(seg);
            }
        }
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }
        let mut req = self.http.request(method.clone(), url.clone());
        if let Some(ref tok) = self.token {
            req = req.bearer_auth(tok);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("{method} {url}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("HTTP {status}: {text}");
        }
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).with_context(|| format!("decoding JSON from {url}"))
    }
}

pub fn print_json(val: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(val)?);
    Ok(())
}
