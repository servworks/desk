use std::{path::PathBuf, process::Command};

use anyhow::{Context, Result, bail};
use oath::client::{ClientApp, ClientConfig as OathClientConfig};
use reqwest::Method;

use crate::client::http::ApiClient;

pub const APP: ClientApp = ClientApp::new("desk", "DESK");

pub type ClientConfig = OathClientConfig;

pub fn default_config_path() -> Result<PathBuf> {
    APP.default_config_path()
}

/// Reads the `origin` Git remote URL from the current working directory.
pub fn detect_cwd_git_remote() -> Option<String> {
    let out = Command::new("git")
        .args(["remote", "get-url", "origin"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let url = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if url.is_empty() { None } else { Some(url) }
}

/// Reads `desk.project` from the local repository `.git/config`.
pub fn read_local_git_project() -> Option<String> {
    let out = Command::new("git")
        .args(["config", "--local", "--get", "desk.project"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let key = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if key.is_empty() { None } else { Some(key) }
}

/// Writes `desk.project = <KEY>` into the local repository `.git/config`.
pub fn write_local_git_project(key: &str) -> Result<()> {
    let trimmed = key.trim();
    if trimmed.is_empty() {
        bail!("project key cannot be empty");
    }
    let out = Command::new("git")
        .args(["config", "--local", "desk.project", trimmed])
        .output()
        .context("running git config --local desk.project")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        bail!("failed to write desk.project to .git/config: {stderr}");
    }
    Ok(())
}

/// Normalizes a Git remote URL or `owner/repo` slug for case-insensitive matching.
pub fn normalize_remote_for_match(raw: &str) -> String {
    let mut s = raw.trim().to_owned();
    for prefix in ["https://", "http://", "ssh://", "git://", "file://"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_owned();
            break;
        }
    }
    if let Some(at) = s.find('@') {
        let before_slash = s.find('/').unwrap_or(s.len());
        let before_colon = s.find(':').unwrap_or(s.len());
        if at < before_slash && at < before_colon {
            s = s[at + 1..].to_owned();
        }
    }
    if let Some(colon) = s.find(':')
        && !s[..colon].contains('/')
    {
        s.replace_range(colon..=colon, "/");
    }
    let s = s.trim_end_matches('/').trim_end_matches(".git");
    s.to_ascii_lowercase()
}

/// Extracts the trailing `owner/repo` pair from a Git remote URL or slug.
pub fn extract_owner_repo(raw: &str) -> Option<String> {
    let norm = normalize_remote_for_match(raw);
    let parts: Vec<&str> = norm.split('/').filter(|p| !p.is_empty()).collect();
    if parts.len() >= 2 {
        Some(format!(
            "{}/{}",
            parts[parts.len() - 2],
            parts[parts.len() - 1]
        ))
    } else {
        None
    }
}

/// Returns true when a CWD remote URL matches a Desk project's `repo_url` or `repo_binding`.
pub fn remotes_match(remote: &str, repo_url: Option<&str>, repo_binding: Option<&str>) -> bool {
    let norm_remote = normalize_remote_for_match(remote);
    if norm_remote.is_empty() {
        return false;
    }
    if let Some(url) = repo_url
        && !url.trim().is_empty()
        && normalize_remote_for_match(url) == norm_remote
    {
        return true;
    }
    if let Some(binding) = repo_binding
        && !binding.trim().is_empty()
    {
        let norm_binding = normalize_remote_for_match(binding);
        if norm_binding == norm_remote {
            return true;
        }
        if let Some(owner_repo) = extract_owner_repo(remote)
            && owner_repo == norm_binding
        {
            return true;
        }
    }
    false
}

/// Derives a valid 2-10 character Desk project key from a Git remote URL.
pub fn derive_project_key_from_remote(remote: &str) -> String {
    let repo_name = extract_owner_repo(remote)
        .and_then(|pair| pair.rsplit('/').next().map(ToOwned::to_owned))
        .unwrap_or_else(|| remote.to_owned());
    let mut key = String::new();
    for ch in repo_name.chars() {
        if ch.is_ascii_alphanumeric() {
            let up = ch.to_ascii_uppercase();
            if key.is_empty() && !up.is_ascii_uppercase() {
                continue;
            }
            key.push(up);
            if key.len() == 10 {
                break;
            }
        }
    }
    if key.len() < 2 {
        "PROJ".to_owned()
    } else {
        key
    }
}

/// Derives a display project name from a Git remote URL.
pub fn derive_project_name_from_remote(remote: &str) -> String {
    let repo_name = extract_owner_repo(remote)
        .and_then(|pair| pair.rsplit('/').next().map(ToOwned::to_owned))
        .unwrap_or_else(|| "Project".to_owned());
    let mut out = String::new();
    let mut cap_next = true;
    for ch in repo_name.chars() {
        if ch == '-' || ch == '_' {
            out.push(' ');
            cap_next = true;
        } else if cap_next {
            out.push(ch.to_ascii_uppercase());
            cap_next = false;
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        "Project".to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Resolves a project key from an explicit argument, local `.git/config`, or `DESK_PROJECT`.
pub fn resolve_cwd_project(explicit: Option<&str>) -> Result<String> {
    if let Some(p) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(p.to_owned());
    }
    if let Some(k) = read_local_git_project() {
        return Ok(k);
    }
    if let Ok(env_p) = std::env::var("DESK_PROJECT") {
        let trimmed = env_p.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_owned());
        }
    }
    bail!("no project specified; pass -p <KEY> or run 'desk project init' in a Git repository")
}

/// Resolves a project key from explicit arg, `.git/config`, `DESK_PROJECT`, or matching CWD `origin` remote.
pub async fn resolve_cwd_project_with_api(
    api: &ApiClient,
    explicit: Option<&str>,
) -> Result<String> {
    if let Ok(key) = resolve_cwd_project(explicit) {
        return Ok(key);
    }
    if let Some(remote) = detect_cwd_git_remote()
        && let Ok(val) = api.api_json(Method::GET, &["projects"], &[], None).await
        && let Some(arr) = val.as_array()
    {
        for proj in arr {
            let repo_url = proj["repo_url"].as_str();
            let repo_binding = proj["repo_binding"].as_str();
            if remotes_match(&remote, repo_url, repo_binding)
                && let Some(key) = proj["key"].as_str()
            {
                return Ok(key.to_owned());
            }
        }
    }
    bail!("no project specified; pass -p <KEY> or run 'desk project init' in a Git repository")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_matching_handles_ssh_https_and_slugs() {
        assert!(remotes_match(
            "git@github.com:servworks/desk.git",
            Some("https://github.com/servworks/desk.git"),
            Some("servworks/desk"),
        ));
        assert!(remotes_match(
            "https://veco.bresilla.com/servworks/desk",
            None,
            Some("servworks/desk"),
        ));
        assert!(!remotes_match(
            "https://github.com/servworks/halo.git",
            Some("https://github.com/servworks/desk.git"),
            Some("servworks/desk"),
        ));
        assert_eq!(
            derive_project_key_from_remote("git@github.com:servworks/my-cool_repo.git"),
            "MYCOOLREPO"
        );
        assert_eq!(
            derive_project_name_from_remote("git@github.com:servworks/my-cool_repo.git"),
            "My Cool Repo"
        );
    }
}
