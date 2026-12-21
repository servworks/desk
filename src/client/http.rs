use anyhow::{Context, Result};
use oath::{
    cli::GlobalArgs,
    client::{ApiClient as OathApiClient, HttpApiError, parse_json_response, read_bounded},
};
use reqwest::Method;
use serde_json::Value;
use url::Url;

use crate::client::config::APP;

#[derive(Clone)]
pub struct ApiClient {
    inner: OathApiClient,
}

impl ApiClient {
    pub async fn from_global(global: &GlobalArgs) -> Result<Self> {
        let inner = global.api_client(APP, "desk").await?;
        Ok(Self { inner })
    }

    pub fn inner(&self) -> &OathApiClient {
        &self.inner
    }

    pub async fn raw_get_text(&self, path: &str) -> Result<String> {
        let resp = self
            .inner
            .request(Method::GET, path)?
            .send()
            .await
            .with_context(|| format!("GET {path}"))?;
        let status = resp.status();
        let text = read_bounded(resp, 8 * 1024 * 1024).await?;
        if !status.is_success() {
            return Err(HttpApiError::from_response(status, text).into());
        }
        Ok(text)
    }

    pub async fn raw_get_json(&self, path: &str) -> Result<Value> {
        self.inner.get_json(path).await
    }

    pub async fn api_json(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Result<Value> {
        let url = self.build_url(segments, query)?;
        let mut req = self.inner.http.request(method.clone(), url.clone());
        if let Some(ref tok) = self.inner.token {
            req = req.bearer_auth(tok);
        }
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req
            .send()
            .await
            .with_context(|| format!("{method} {url}"))?;
        parse_json_response(resp).await
    }

    pub async fn api_text(
        &self,
        method: Method,
        segments: &[&str],
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Result<String> {
        let url = self.build_url(segments, query)?;
        let mut req = self.inner.http.request(method.clone(), url.clone());
        if let Some(ref tok) = self.inner.token {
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
        let text = read_bounded(resp, 32 * 1024 * 1024).await?;
        if !status.is_success() {
            return Err(HttpApiError::from_response(status, text).into());
        }
        Ok(text)
    }

    pub async fn api_bytes(&self, segments: &[&str], query: &[(&str, &str)]) -> Result<Vec<u8>> {
        let url = self.build_url(segments, query)?;
        let mut req = self.inner.http.get(url.clone());
        if let Some(ref tok) = self.inner.token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.with_context(|| format!("GET {url}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = read_bounded(resp, 64 * 1024).await.unwrap_or_default();
            return Err(HttpApiError::from_response(status, text).into());
        }
        let bytes = resp.bytes().await.context("reading response bytes")?;
        Ok(bytes.to_vec())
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
            .inner
            .http
            .post(url.clone())
            .header(
                "content-type",
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(body);
        if let Some(ref tok) = self.inner.token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.with_context(|| format!("POST {url}"))?;
        parse_json_response(resp).await
    }

    pub async fn open_sse_stream(
        &self,
        segments: &[&str],
        query: &[(&str, &str)],
    ) -> Result<reqwest::Response> {
        let url = self.build_url(segments, query)?;
        let mut req = self
            .inner
            .http
            .get(url.clone())
            .header("accept", "text/event-stream");
        if let Some(ref tok) = self.inner.token {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await.with_context(|| format!("GET {url}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = read_bounded(resp, 64 * 1024).await.unwrap_or_default();
            return Err(HttpApiError::from_response(status, text).into());
        }
        Ok(resp)
    }

    fn build_url(&self, segments: &[&str], query: &[(&str, &str)]) -> Result<Url> {
        let mut url = self.inner.base_url.clone();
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
