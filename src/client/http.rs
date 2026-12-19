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
        let text = self.api_text(method, segments, query, body).await?;
        if text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text).with_context(|| format!("decoding JSON from {}", self.base_url))
    }

    pub async fn api_text(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Result<String> {
        let url = self.build_url(segments, query)?;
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
        Ok(text)
    }

    pub async fn api_upload_file(
        &self,
        segments: &[&str],
        filename: &str,
        bytes: Vec<u8>,
    ) -> Result<Value> {
        let url = self.build_url(segments, &[])?;
        let boundary = format!("desk-boundary-{}", uuid::Uuid::new_v4().simple());
        let safe_name = filename.replace(['"', '\r', '\n'], "_");
        let mut body = Vec::with_capacity(bytes.len() + 256);
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{safe_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
            )
            .as_bytes(),
        );
        body.extend_from_slice(&bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let mut req = self
            .http
            .post(url.clone())
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body);
        if let Some(ref tok) = self.token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.with_context(|| format!("POST {url}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("HTTP {status}: {text}");
        }
        serde_json::from_str(&text).with_context(|| format!("decoding JSON from {url}"))
    }

    fn build_url(&self, segments: &[&str], query: &[(&str, &str)]) -> Result<Url> {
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
        Ok(url)
    }
}

pub fn print_json(val: &Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(val)?);
    Ok(())
}
