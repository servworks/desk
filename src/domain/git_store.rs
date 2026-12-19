//! Git repository binding validation and orphan-ref (`refs/desk/state`) bare Git storage engine.

use std::{
    collections::{BTreeMap, HashMap},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex as StdMutex, OnceLock},
};

use anyhow::{Context, Result, bail, ensure};
use oath::config::resolve_credential_path;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tempfile::NamedTempFile;
use tokio::{io::AsyncWriteExt, process::Command};
use url::Url;
use uuid::Uuid;

use crate::{
    config::IntegrationsConfig,
    db::models::{
        CommentRow, Cycle, GitAccountRow, Label, Milestone, Project, TicketRow, WorkflowState,
    },
    domain::lexorank::rank_between,
    server::state::now_iso,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

pub const DEFAULT_GIT_REF: &str = "refs/desk/state";

fn project_git_lock(project_id: &str) -> Arc<tokio::sync::Mutex<()>> {
    static LOCKS: OnceLock<StdMutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>> =
        OnceLock::new();
    let map = LOCKS.get_or_init(|| StdMutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    guard
        .entry(project_id.to_owned())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedGitRepo {
    pub git_provider: String,
    pub repo_binding: String,
    pub repo_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitSyncResult {
    pub project_key: String,
    pub storage_mode: String,
    pub git_ref: String,
    pub commit_sha: String,
    pub exported_tickets: usize,
    pub imported_tickets: usize,
    pub pushed: bool,
    pub push_note: Option<String>,
    pub synced_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitStateSummary {
    pub project_key: String,
    pub git_provider: String,
    pub repo_binding: Option<String>,
    pub repo_url: Option<String>,
    pub storage_mode: String,
    pub git_ref: String,
    pub commit_sha: Option<String>,
    pub ticket_files: Vec<String>,
    pub last_git_sync_at: Option<String>,
    pub last_git_sync_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GitTicketDoc {
    pub schema_version: u32,
    pub id: String,
    pub key_text: String,
    pub number: i64,
    pub kind: String,
    pub title: String,
    pub description_md: String,
    pub state_slug: String,
    pub priority: String,
    pub assignee: Option<String>,
    pub reporter: String,
    pub resolution: Option<String>,
    pub estimate_points: Option<f64>,
    pub start_date: Option<String>,
    pub due_at: Option<String>,
    pub labels: Vec<String>,
    pub comments: Vec<GitCommentDoc>,
    pub created_at: String,
    pub updated_at: String,
    pub completed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GitCommentDoc {
    pub id: String,
    pub author: String,
    pub body_md: String,
    pub created_at: String,
    pub updated_at: String,
}

pub fn validate_git_provider(raw: &str) -> Result<String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "veco" | "github" | "gitlab" | "gitea" | "git" => Ok(norm),
        other => {
            bail!("invalid git_provider {other:?} (expected veco, github, gitlab, gitea, or git)")
        }
    }
}

pub fn validate_storage_mode(raw: &str) -> Result<String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "local" | "git" => Ok(norm),
        other => bail!("invalid storage_mode {other:?} (expected local or git)"),
    }
}

pub fn validate_git_ref(raw: &str) -> Result<String> {
    let r = raw.trim();
    ensure!(
        r.starts_with("refs/desk/") && r.len() > "refs/desk/".len(),
        "git_ref must live under refs/desk/* (e.g. refs/desk/state)"
    );
    ensure!(
        !r.contains("..")
            && !r.ends_with('/')
            && !r.ends_with(".lock")
            && r.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.')),
        "invalid git_ref {r:?}"
    );
    Ok(r.to_owned())
}

fn validate_repo_slug(slug: &str) -> Result<String> {
    let cleaned = slug
        .trim()
        .trim_start_matches('/')
        .trim_end_matches('/')
        .trim_end_matches(".git");
    ensure!(
        cleaned.contains('/') && !cleaned.contains(".."),
        "repo_binding must be in owner/repo format (got {slug:?})"
    );
    ensure!(
        cleaned
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.')),
        "repo_binding contains invalid characters: {slug:?}"
    );
    let parts: Vec<&str> = cleaned.split('/').collect();
    ensure!(
        parts.len() >= 2 && parts.iter().all(|p| !p.is_empty()),
        "repo_binding must have non-empty owner/name segments"
    );
    Ok(cleaned.to_owned())
}

fn infer_provider_from_host(host: &str) -> &'static str {
    let h = host.to_ascii_lowercase();
    if h == "github.com" || h.ends_with(".github.com") {
        "github"
    } else if h == "gitlab.com" || h.ends_with(".gitlab.com") {
        "gitlab"
    } else if h.contains("veco.") || h.contains("git.bresilla.") {
        "veco"
    } else {
        "git"
    }
}

/// Validates and normalizes a required Git repository binding from `(provider, repo_binding, repo_url)`.
pub fn normalize_git_repo(
    provider_opt: Option<&str>,
    repo_binding_opt: Option<&str>,
    repo_url_opt: Option<&str>,
    default_veco_base: Option<&str>,
) -> Result<NormalizedGitRepo> {
    let raw_url = repo_url_opt.map(str::trim).filter(|s| !s.is_empty());
    let raw_binding = repo_binding_opt.map(str::trim).filter(|s| !s.is_empty());

    // Treat a URL pasted into repo_binding as repo_url.
    let (raw_binding, raw_url) = match (raw_binding, raw_url) {
        (Some(b), None)
            if b.starts_with("https://")
                || b.starts_with("http://")
                || b.starts_with("ssh://")
                || b.starts_with("git@")
                || b.starts_with("file://") =>
        {
            (None, Some(b))
        }
        other => other,
    };

    if let Some(url_str) = raw_url {
        let (inferred_provider, extracted_slug, canonical_url) =
            if let Some(rest) = url_str.strip_prefix("git@") {
                let (host, path) = rest
                    .split_once(':')
                    .ok_or_else(|| anyhow::anyhow!("invalid SSH git URL {url_str:?}"))?;
                ensure!(
                    !host.is_empty() && !host.contains(char::is_whitespace),
                    "invalid SSH git host"
                );
                let slug = validate_repo_slug(path)?;
                (
                    infer_provider_from_host(host).to_owned(),
                    slug,
                    url_str.to_owned(),
                )
            } else {
                let parsed = Url::parse(url_str)
                    .with_context(|| format!("invalid git repo_url {url_str:?}"))?;
                ensure!(
                    matches!(parsed.scheme(), "https" | "http" | "ssh" | "file"),
                    "repo_url must use https, http, ssh, or file scheme"
                );
                let host = parsed.host_str().unwrap_or("");
                let slug = if parsed.scheme() == "file" {
                    let tail = parsed
                        .path()
                        .trim_end_matches('/')
                        .rsplit('/')
                        .take(2)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect::<Vec<_>>()
                        .join("/");
                    validate_repo_slug(&tail)?
                } else {
                    validate_repo_slug(parsed.path())?
                };
                (
                    infer_provider_from_host(host).to_owned(),
                    slug,
                    url_str.to_owned(),
                )
            };

        let git_provider = match provider_opt.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => validate_git_provider(p)?,
            None => inferred_provider,
        };
        let repo_binding = match raw_binding {
            Some(b) => validate_repo_slug(b)?,
            None => extracted_slug,
        };
        return Ok(NormalizedGitRepo {
            git_provider,
            repo_binding,
            repo_url: canonical_url,
        });
    }

    let binding_raw = raw_binding.ok_or_else(|| {
        anyhow::anyhow!("a Git repository (repo_binding or repo_url) is required for every project")
    })?;
    let repo_binding = validate_repo_slug(binding_raw)?;
    let git_provider = match provider_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(p) => validate_git_provider(p)?,
        None => "veco".to_owned(),
    };
    let base = match git_provider.as_str() {
        "github" => "https://github.com",
        "gitlab" => "https://gitlab.com",
        _ => default_veco_base
            .map(|u| u.trim().trim_end_matches('/'))
            .filter(|u| !u.is_empty())
            .unwrap_or("https://veco.bresilla.com"),
    };
    let repo_url = format!("{base}/{repo_binding}.git");
    Ok(NormalizedGitRepo {
        git_provider,
        repo_binding,
        repo_url,
    })
}

pub fn project_has_bound_repo(project: &Project) -> bool {
    project
        .repo_binding
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
        && project
            .repo_url
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty())
}

pub fn project_bare_repo_dir(local_storage_dir: &Path, project_id: &str) -> PathBuf {
    let base = local_storage_dir.parent().unwrap_or(local_storage_dir);
    base.join("repos").join(format!("{project_id}.git"))
}

async fn run_git(
    git_dir: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    extra_header: Option<&str>,
) -> Result<String> {
    run_git_with_transport(git_dir, args, stdin_bytes, extra_header, None).await
}

async fn run_git_with_transport(
    git_dir: &Path,
    args: &[&str],
    stdin_bytes: Option<&[u8]>,
    extra_header: Option<&str>,
    ssh_command: Option<&str>,
) -> Result<String> {
    let mut cmd = Command::new("git");
    cmd.arg("--git-dir").arg(git_dir);
    if let Some(hdr) = extra_header {
        cmd.arg("-c").arg(format!("http.extraHeader={hdr}"));
    }
    if let Some(ssh_cmd) = ssh_command {
        cmd.env("GIT_SSH_COMMAND", ssh_cmd);
    }
    cmd.args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if stdin_bytes.is_some() {
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    let mut child = cmd
        .spawn()
        .with_context(|| format!("spawning git {:?}", args))?;
    if let Some(data) = stdin_bytes
        && let Some(mut stdin) = child.stdin.take()
    {
        stdin.write_all(data).await?;
    }
    let out = child.wait_with_output().await?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        bail!("git {} failed: {}", args.join(" "), stderr.trim());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

async fn ensure_bare_repo(git_dir: &Path) -> Result<()> {
    if git_dir.join("HEAD").exists() {
        return Ok(());
    }
    if let Some(parent) = git_dir.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let out = Command::new("git")
        .arg("init")
        .arg("--bare")
        .arg(git_dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context("spawning git init --bare")?;
    ensure!(
        out.status.success(),
        "git init --bare failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

async fn git_hash_blob(git_dir: &Path, content: &[u8]) -> Result<String> {
    run_git(
        git_dir,
        &["hash-object", "-w", "--stdin"],
        Some(content),
        None,
    )
    .await
}

async fn git_mktree(git_dir: &Path, entries: &[(String, String, String)]) -> Result<String> {
    let mut lines = String::new();
    for (mode, kind, spec) in entries {
        lines.push_str(&format!("{mode} {kind} {spec}\n"));
    }
    run_git(git_dir, &["mktree"], Some(lines.as_bytes()), None).await
}

async fn git_rev_parse_opt(git_dir: &Path, rev: &str) -> Option<String> {
    run_git(
        git_dir,
        &["rev-parse", "--verify", "--quiet", rev],
        None,
        None,
    )
    .await
    .ok()
    .filter(|s| !s.is_empty())
}

/// Writes the full project & ticket state to the project's orphan Git ref (`refs/desk/state`).
pub async fn write_project_snapshot_to_git(
    pool: &SqlitePool,
    local_storage_dir: &Path,
    project: &Project,
    actor: &str,
    message: &str,
    extra_parent: Option<&str>,
) -> Result<(String, usize)> {
    let git_ref = validate_git_ref(&project.git_ref)?;
    let git_dir = project_bare_repo_dir(local_storage_dir, &project.id);
    ensure_bare_repo(&git_dir).await?;

    let states: Vec<WorkflowState> =
        sqlx::query_as("SELECT * FROM workflow_states WHERE project_id = ? ORDER BY position ASC")
            .bind(&project.id)
            .fetch_all(pool)
            .await?;
    let state_slug_by_id: BTreeMap<String, String> = states
        .iter()
        .map(|s| (s.id.clone(), s.slug.clone()))
        .collect();
    let labels: Vec<Label> =
        sqlx::query_as("SELECT * FROM labels WHERE project_id = ? ORDER BY name ASC")
            .bind(&project.id)
            .fetch_all(pool)
            .await?;
    let cycles: Vec<Cycle> =
        sqlx::query_as("SELECT * FROM cycles WHERE project_id = ? ORDER BY number ASC")
            .bind(&project.id)
            .fetch_all(pool)
            .await?;
    let milestones: Vec<Milestone> =
        sqlx::query_as("SELECT * FROM milestones WHERE project_id = ? ORDER BY name ASC")
            .bind(&project.id)
            .fetch_all(pool)
            .await?;
    let tickets: Vec<TicketRow> = sqlx::query_as(
        "SELECT * FROM tickets WHERE project_id = ? AND archived_at IS NULL ORDER BY number ASC",
    )
    .bind(&project.id)
    .fetch_all(pool)
    .await?;

    let mut ticket_entries: Vec<(String, String, String)> = Vec::with_capacity(tickets.len());
    for t in &tickets {
        let t_labels: Vec<(String,)> = sqlx::query_as(
            "SELECT l.name FROM ticket_labels tl JOIN labels l ON l.id = tl.label_id WHERE tl.ticket_id = ? ORDER BY l.name ASC",
        )
        .bind(&t.id)
        .fetch_all(pool)
        .await?;
        let comments: Vec<CommentRow> =
            sqlx::query_as("SELECT * FROM comments WHERE ticket_id = ? ORDER BY created_at ASC")
                .bind(&t.id)
                .fetch_all(pool)
                .await?;
        let doc = GitTicketDoc {
            schema_version: 1,
            id: t.id.clone(),
            key_text: t.key_text.clone(),
            number: t.number,
            kind: t.kind.clone(),
            title: t.title.clone(),
            description_md: t.description_md.clone(),
            state_slug: state_slug_by_id
                .get(&t.state_id)
                .cloned()
                .unwrap_or_else(|| "backlog".into()),
            priority: t.priority.clone(),
            assignee: t.assignee.clone(),
            reporter: t.reporter.clone(),
            resolution: t.resolution.clone(),
            estimate_points: t.estimate_points,
            start_date: t.start_date.clone(),
            due_at: t.due_at.clone(),
            labels: t_labels.into_iter().map(|(n,)| n).collect(),
            comments: comments
                .into_iter()
                .map(|c| GitCommentDoc {
                    id: c.id,
                    author: c.author,
                    body_md: c.body_md,
                    created_at: c.created_at,
                    updated_at: c.updated_at,
                })
                .collect(),
            created_at: t.created_at.clone(),
            updated_at: t.updated_at.clone(),
            completed_at: t.completed_at.clone(),
        };
        let bytes = serde_json::to_vec_pretty(&doc)?;
        let blob = git_hash_blob(&git_dir, &bytes).await?;
        ticket_entries.push((
            "100644".into(),
            "blob".into(),
            format!("{blob}\t{}.json", t.key_text),
        ));
    }

    let proj_json = serde_json::to_vec_pretty(&json!({
        "schema_version": 1,
        "key": project.key,
        "name": project.name,
        "description": project.description,
        "git_provider": project.git_provider,
        "repo_binding": project.repo_binding,
        "repo_url": project.repo_url,
        "storage_mode": project.storage_mode,
        "git_ref": git_ref,
    }))?;
    let states_json = serde_json::to_vec_pretty(&states)?;
    let labels_json = serde_json::to_vec_pretty(&labels)?;
    let cycles_json = serde_json::to_vec_pretty(&cycles)?;
    let milestones_json = serde_json::to_vec_pretty(&milestones)?;

    let mut root_entries = vec![
        (
            "100644".into(),
            "blob".into(),
            format!(
                "{}\tcycles.json",
                git_hash_blob(&git_dir, &cycles_json).await?
            ),
        ),
        (
            "100644".into(),
            "blob".into(),
            format!(
                "{}\tlabels.json",
                git_hash_blob(&git_dir, &labels_json).await?
            ),
        ),
        (
            "100644".into(),
            "blob".into(),
            format!(
                "{}\tmilestones.json",
                git_hash_blob(&git_dir, &milestones_json).await?
            ),
        ),
        (
            "100644".into(),
            "blob".into(),
            format!(
                "{}\tproject.json",
                git_hash_blob(&git_dir, &proj_json).await?
            ),
        ),
        (
            "100644".into(),
            "blob".into(),
            format!(
                "{}\tstates.json",
                git_hash_blob(&git_dir, &states_json).await?
            ),
        ),
    ];
    if !ticket_entries.is_empty() {
        let tickets_tree = git_mktree(&git_dir, &ticket_entries).await?;
        root_entries.push((
            "040000".into(),
            "tree".into(),
            format!("{tickets_tree}\ttickets"),
        ));
    }
    let root_tree = git_mktree(&git_dir, &root_entries).await?;

    let existing_tip = git_rev_parse_opt(&git_dir, &git_ref).await;
    let mut parents: Vec<String> = Vec::new();
    if let Some(tip) = existing_tip.clone() {
        parents.push(tip);
    }
    if let Some(ep) = extra_parent
        && !parents.iter().any(|p| p == ep)
    {
        parents.push(ep.to_owned());
    }

    // Skip creating a duplicate commit when tree hash is identical to current tip.
    if let Some(ref tip) = existing_tip
        && extra_parent.is_none()
        && let Ok(existing_tree) = run_git(
            &git_dir,
            &["rev-parse", &format!("{tip}^{{tree}}")],
            None,
            None,
        )
        .await
        && existing_tree == root_tree
    {
        return Ok((tip.clone(), tickets.len()));
    }

    let mut commit_cmd = Command::new("git");
    commit_cmd
        .arg("--git-dir")
        .arg(&git_dir)
        .arg("commit-tree")
        .arg(&root_tree);
    for p in &parents {
        commit_cmd.arg("-p").arg(p);
    }
    commit_cmd
        .arg("-m")
        .arg(message)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", actor)
        .env("GIT_AUTHOR_EMAIL", format!("{actor}@desk.local"))
        .env("GIT_COMMITTER_NAME", "desk")
        .env("GIT_COMMITTER_EMAIL", "desk@servworks.local")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let out = commit_cmd
        .output()
        .await
        .context("spawning git commit-tree")?;
    ensure!(
        out.status.success(),
        "git commit-tree failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let commit_sha = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    run_git(&git_dir, &["update-ref", &git_ref, &commit_sha], None, None).await?;

    let now = now_iso();
    let _ = sqlx::query(
        "UPDATE projects SET last_git_sync_at = ?, last_git_sync_sha = ?, last_git_sync_error = NULL WHERE id = ?",
    )
    .bind(&now)
    .bind(&commit_sha)
    .bind(&project.id)
    .execute(pool)
    .await;

    Ok((commit_sha, tickets.len()))
}

async fn import_tickets_from_git_ref(
    pool: &SqlitePool,
    git_dir: &Path,
    project: &Project,
    rev: &str,
) -> Result<usize> {
    let listing = match run_git(
        git_dir,
        &["ls-tree", "-r", "--name-only", rev, "tickets"],
        None,
        None,
    )
    .await
    {
        Ok(s) => s,
        Err(_) => return Ok(0),
    };
    let states: Vec<WorkflowState> =
        sqlx::query_as("SELECT * FROM workflow_states WHERE project_id = ? ORDER BY position ASC")
            .bind(&project.id)
            .fetch_all(pool)
            .await?;
    let default_state_id = states
        .iter()
        .find(|s| s.is_default != 0)
        .or_else(|| states.first())
        .map(|s| s.id.clone())
        .ok_or_else(|| anyhow::anyhow!("project has no workflow states"))?;

    let mut imported = 0usize;
    let mut max_num = project.next_issue_number.saturating_sub(1);

    for path in listing
        .lines()
        .map(str::trim)
        .filter(|l| l.ends_with(".json"))
    {
        let spec = format!("{rev}:{path}");
        let raw = run_git(git_dir, &["cat-file", "-p", &spec], None, None).await?;
        let Ok(doc) = serde_json::from_str::<GitTicketDoc>(&raw) else {
            continue;
        };
        let state_id = states
            .iter()
            .find(|s| s.slug.eq_ignore_ascii_case(&doc.state_slug))
            .map(|s| s.id.clone())
            .unwrap_or_else(|| default_state_id.clone());

        let existing: Option<(String, String)> = sqlx::query_as(
            "SELECT id, updated_at FROM tickets WHERE project_id = ? AND (id = ? OR upper(key_text) = upper(?))",
        )
        .bind(&project.id)
        .bind(&doc.id)
        .bind(&doc.key_text)
        .fetch_optional(pool)
        .await?;

        if let Some((ex_id, ex_updated)) = existing {
            if doc.updated_at > ex_updated {
                sqlx::query(
                    concat!(
                        "UPDATE tickets SET title = ?, description_md = ?, state_id = ?, priority = ?, ",
                        "assignee = ?, resolution = ?, estimate_points = ?, start_date = ?, due_at = ?, ",
                        "updated_at = ?, completed_at = ? WHERE id = ?"
                    ),
                )
                .bind(&doc.title)
                .bind(&doc.description_md)
                .bind(&state_id)
                .bind(&doc.priority)
                .bind(&doc.assignee)
                .bind(&doc.resolution)
                .bind(doc.estimate_points)
                .bind(&doc.start_date)
                .bind(&doc.due_at)
                .bind(&doc.updated_at)
                .bind(&doc.completed_at)
                .bind(&ex_id)
                .execute(pool)
                .await?;
                imported += 1;
            }
            for c in &doc.comments {
                let _ = sqlx::query(
                    "INSERT OR IGNORE INTO comments (id, ticket_id, author, body_md, edited, created_at, updated_at) VALUES (?, ?, ?, ?, 0, ?, ?)",
                )
                .bind(&c.id)
                .bind(&ex_id)
                .bind(&c.author)
                .bind(&c.body_md)
                .bind(&c.created_at)
                .bind(&c.updated_at)
                .execute(pool)
                .await;
            }
        } else {
            let num = if doc.number > 0 {
                doc.number
            } else {
                max_num + 1
            };
            max_num = max_num.max(num);
            let id_taken: bool = if doc.id.trim().is_empty() {
                true
            } else {
                sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM tickets WHERE id = ?")
                    .bind(&doc.id)
                    .fetch_one(pool)
                    .await
                    .unwrap_or(0)
                    > 0
            };
            let tid = if id_taken {
                Uuid::now_v7().to_string()
            } else {
                doc.id.clone()
            };
            let preferred_key = format!("{}-{num}", project.key);
            let key_text = if doc.key_text.trim().is_empty()
                || !doc
                    .key_text
                    .to_ascii_uppercase()
                    .starts_with(&format!("{}-", project.key))
            {
                preferred_key
            } else {
                doc.key_text.clone()
            };
            let rank = rank_between(None, None);
            sqlx::query(
                concat!(
                    "INSERT INTO tickets (id, project_id, project_key, number, key_text, kind, title, description_md, ",
                    "state_id, priority, assignee, reporter, resolution, estimate_points, start_date, due_at, ",
                    "board_rank, created_at, updated_at, completed_at) ",
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
                ),
            )
            .bind(&tid)
            .bind(&project.id)
            .bind(&project.key)
            .bind(num)
            .bind(&key_text)
            .bind(&doc.kind)
            .bind(&doc.title)
            .bind(&doc.description_md)
            .bind(&state_id)
            .bind(&doc.priority)
            .bind(&doc.assignee)
            .bind(&doc.reporter)
            .bind(&doc.resolution)
            .bind(doc.estimate_points)
            .bind(&doc.start_date)
            .bind(&doc.due_at)
            .bind(&rank)
            .bind(&doc.created_at)
            .bind(&doc.updated_at)
            .bind(&doc.completed_at)
            .execute(pool)
            .await?;
            for c in &doc.comments {
                let cid = if id_taken {
                    Uuid::now_v7().to_string()
                } else {
                    c.id.clone()
                };
                let _ = sqlx::query(
                    "INSERT OR IGNORE INTO comments (id, ticket_id, author, body_md, edited, created_at, updated_at) VALUES (?, ?, ?, ?, 0, ?, ?)",
                )
                .bind(&cid)
                .bind(&tid)
                .bind(&c.author)
                .bind(&c.body_md)
                .bind(&c.created_at)
                .bind(&c.updated_at)
                .execute(pool)
                .await;
            }
            imported += 1;
        }
    }

    if max_num >= project.next_issue_number {
        let _ = sqlx::query("UPDATE projects SET next_issue_number = ? WHERE id = ?")
            .bind(max_num + 1)
            .bind(&project.id)
            .execute(pool)
            .await;
    }

    Ok(imported)
}

pub fn validate_auth_mode(raw: &str) -> Result<String> {
    let mode = raw.trim().to_ascii_lowercase();
    match mode.as_str() {
        "" | "token" => Ok("token".into()),
        "ssh" => Ok("ssh".into()),
        "both" => Ok("both".into()),
        _ => bail!("unsupported auth_mode {raw:?}; expected token, ssh, or both"),
    }
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn write_ephemeral_ssh_key(pem: &str) -> Result<NamedTempFile> {
    let mut f = NamedTempFile::new().context("creating temporary SSH key file")?;
    std::fs::set_permissions(f.path(), std::fs::Permissions::from_mode(0o600))
        .context("setting 0600 permissions on temporary SSH key")?;
    let mut normalized = pem.replace("\r\n", "\n");
    if !normalized.ends_with('\n') {
        normalized.push('\n');
    }
    std::io::Write::write_all(&mut f, normalized.as_bytes())
        .context("writing temporary SSH key")?;
    Ok(f)
}

/// Generates a fresh Ed25519 SSH keypair `(private_pem, public_openssh)` using `ssh-keygen`.
pub async fn generate_ed25519_keypair(comment: &str) -> Result<(String, String)> {
    let tmp = tempfile::tempdir().context("creating temp dir for ssh-keygen")?;
    let key_path = tmp.path().join("id_ed25519");
    let safe_comment = if comment.trim().is_empty() {
        "desk@servworks"
    } else {
        comment.trim()
    };
    let out = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", safe_comment, "-f"])
        .arg(&key_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context("spawning ssh-keygen")?;
    ensure!(
        out.status.success(),
        "ssh-keygen failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let priv_pem = tokio::fs::read_to_string(&key_path)
        .await
        .context("reading generated SSH private key")?;
    let pub_key = tokio::fs::read_to_string(key_path.with_extension("pub"))
        .await
        .context("reading generated SSH public key")?
        .trim()
        .to_owned();
    Ok((priv_pem, pub_key))
}

/// Validates a private key PEM and derives its OpenSSH public key line via `ssh-keygen -y`.
pub async fn derive_ssh_public_key(private_pem: &str) -> Result<String> {
    let tmp = write_ephemeral_ssh_key(private_pem)?;
    let out = Command::new("ssh-keygen")
        .args(["-y", "-f"])
        .arg(tmp.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context("spawning ssh-keygen -y")?;
    ensure!(
        out.status.success(),
        "invalid SSH private key: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Reads or derives the OpenSSH public key and SHA256 fingerprint for a key file on disk.
pub async fn inspect_ssh_key_file(path: &Path) -> Result<(String, String)> {
    let resolved = resolve_credential_path(path);
    ensure!(
        resolved.exists(),
        "SSH key file not found: {}",
        resolved.display()
    );
    let pub_sidecar = PathBuf::from(format!("{}.pub", resolved.display()));
    let pub_key = if pub_sidecar.exists() {
        tokio::fs::read_to_string(&pub_sidecar)
            .await
            .context("reading SSH .pub file")?
            .trim()
            .to_owned()
    } else {
        let out = Command::new("ssh-keygen")
            .args(["-y", "-f"])
            .arg(&resolved)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .context("spawning ssh-keygen -y")?;
        ensure!(
            out.status.success(),
            "ssh-keygen -y failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    let mut fp_tmp = NamedTempFile::new().context("creating temp pubkey file")?;
    std::io::Write::write_all(&mut fp_tmp, format!("{pub_key}\n").as_bytes())?;
    let fp_out = Command::new("ssh-keygen")
        .args(["-l", "-f"])
        .arg(fp_tmp.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .ok();
    let fingerprint = fp_out
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default();
    Ok((pub_key, fingerprint))
}

/// Resolves the server-level default SSH key file from `integrations.veco` or `integrations.git`.
pub fn resolve_server_ssh_key(
    integrations: &IntegrationsConfig,
    provider: Option<&str>,
) -> Option<(PathBuf, String, Option<u16>)> {
    if matches!(provider, Some("veco") | None)
        && let Some(ref v) = integrations.veco
        && let Some(ref p) = v.ssh_key_file
    {
        let resolved = resolve_credential_path(p);
        if resolved.exists() {
            let user = v
                .ssh_user
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "git".into());
            return Some((resolved, user, v.ssh_port));
        }
    }
    if let Some(ref g) = integrations.git
        && let Some(ref p) = g.ssh_key_file
    {
        let resolved = resolve_credential_path(p);
        if resolved.exists() {
            let user = g
                .ssh_user
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| "git".into());
            return Some((resolved, user, g.ssh_port));
        }
    }
    None
}

#[derive(Debug, Clone)]
pub enum SshKeySource {
    File(PathBuf),
    InlinePem(String),
}

/// Resolved credential (HTTP token and/or SSH key) for authenticating against a Git remote.
#[derive(Debug, Clone)]
pub struct ResolvedGitAuth {
    pub provider: String,
    pub auth_mode: String,
    pub username: String,
    pub token: Option<String>,
    pub ssh_key: Option<SshKeySource>,
    pub ssh_user: String,
    pub ssh_port: Option<u16>,
}

impl ResolvedGitAuth {
    /// Formats the `Authorization` header suitable for Smart HTTP Git transport.
    pub fn git_http_header(&self) -> Option<String> {
        let tok = self
            .token
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())?;
        if self.provider == "veco" {
            Some(format!("Authorization: Bearer {tok}"))
        } else {
            let user = if self.username.trim().is_empty() {
                "x-access-token"
            } else {
                self.username.trim()
            };
            let creds = BASE64.encode(format!("{user}:{tok}"));
            Some(format!("Authorization: Basic {creds}"))
        }
    }

    pub fn prefers_ssh(&self) -> bool {
        self.ssh_key.is_some()
            && (self.auth_mode == "ssh" || self.auth_mode == "both" || self.token.is_none())
    }
}

/// Converts an `http(s)://host/owner/repo.git` URL into `ssh://user@host[:port]/owner/repo.git`.
pub fn https_url_to_ssh(remote_url: &str, ssh_user: &str, ssh_port: Option<u16>) -> Option<String> {
    let parsed = Url::parse(remote_url).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    let host = parsed.host_str()?;
    let path = parsed.path().trim_start_matches('/');
    if path.is_empty() {
        return None;
    }
    let user = if ssh_user.trim().is_empty() {
        "git"
    } else {
        ssh_user.trim()
    };
    let port_part = match ssh_port {
        Some(p) if p != 22 => format!(":{p}"),
        _ => String::new(),
    };
    Some(format!("ssh://{user}@{host}{port_part}/{path}"))
}

fn known_hosts_path(local_storage_dir: &Path) -> PathBuf {
    let base = local_storage_dir.parent().unwrap_or(local_storage_dir);
    base.join("known_hosts")
}

fn build_ssh_command(key_path: &Path, known_hosts: &Path, ssh_port: Option<u16>) -> String {
    let mut parts = vec![
        "ssh".to_owned(),
        "-i".to_owned(),
        shell_quote(&key_path.display().to_string()),
        "-o".to_owned(),
        "IdentitiesOnly=yes".to_owned(),
        "-o".to_owned(),
        "BatchMode=yes".to_owned(),
        "-o".to_owned(),
        "ConnectTimeout=15".to_owned(),
        "-o".to_owned(),
        "StrictHostKeyChecking=accept-new".to_owned(),
        "-o".to_owned(),
        format!(
            "UserKnownHostsFile={}",
            shell_quote(&known_hosts.display().to_string())
        ),
    ];
    if let Some(p) = ssh_port
        && p != 22
    {
        parts.push("-p".to_owned());
        parts.push(p.to_string());
    }
    parts.join(" ")
}

struct PreparedGitTransport {
    remote_url: String,
    http_header: Option<String>,
    ssh_command: Option<String>,
    _ephemeral_key: Option<NamedTempFile>,
}

fn is_scp_ssh_url(s: &str) -> bool {
    !s.contains("://")
        && s.split_once(':')
            .is_some_and(|(lhs, rhs)| lhs.contains('@') && !rhs.is_empty())
}

fn prepare_git_transport(
    local_storage_dir: &Path,
    remote_url: &str,
    auth: Option<&ResolvedGitAuth>,
) -> Result<PreparedGitTransport> {
    let is_http = remote_url.starts_with("http://") || remote_url.starts_with("https://");
    let is_ssh = remote_url.starts_with("ssh://") || is_scp_ssh_url(remote_url);

    let known_hosts = known_hosts_path(local_storage_dir);
    if let Some(parent) = known_hosts.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    if let Some(a) = auth {
        let use_ssh = (is_ssh && a.ssh_key.is_some()) || (is_http && a.prefers_ssh());
        if use_ssh && let Some(ref src) = a.ssh_key {
            let effective_url = if is_http {
                https_url_to_ssh(remote_url, &a.ssh_user, a.ssh_port)
                    .unwrap_or_else(|| remote_url.to_owned())
            } else {
                remote_url.to_owned()
            };
            let (key_path, ephemeral) = match src {
                SshKeySource::File(p) => (p.clone(), None),
                SshKeySource::InlinePem(pem) => {
                    let f = write_ephemeral_ssh_key(pem)?;
                    (f.path().to_path_buf(), Some(f))
                }
            };
            let ssh_cmd = build_ssh_command(&key_path, &known_hosts, a.ssh_port);
            return Ok(PreparedGitTransport {
                remote_url: effective_url,
                http_header: None,
                ssh_command: Some(ssh_cmd),
                _ephemeral_key: ephemeral,
            });
        }
        if is_http && let Some(hdr) = a.git_http_header() {
            return Ok(PreparedGitTransport {
                remote_url: remote_url.to_owned(),
                http_header: Some(hdr),
                ssh_command: None,
                _ephemeral_key: None,
            });
        }
    }

    Ok(PreparedGitTransport {
        remote_url: remote_url.to_owned(),
        http_header: None,
        ssh_command: None,
        _ephemeral_key: None,
    })
}

/// Tests SSH authentication to a Git host using `ssh -T`.
pub async fn test_ssh_connection(
    local_storage_dir: &Path,
    base_url: &str,
    ssh_user: &str,
    ssh_port: Option<u16>,
    key: &SshKeySource,
) -> Result<String> {
    let parsed = Url::parse(base_url)
        .with_context(|| format!("invalid base_url for SSH test: {base_url:?}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("base_url has no host"))?;
    let user = if ssh_user.trim().is_empty() {
        "git"
    } else {
        ssh_user.trim()
    };
    let known_hosts = known_hosts_path(local_storage_dir);
    if let Some(parent) = known_hosts.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let (key_path, _ephemeral) = match key {
        SshKeySource::File(p) => (p.clone(), None),
        SshKeySource::InlinePem(pem) => {
            let f = write_ephemeral_ssh_key(pem)?;
            (f.path().to_path_buf(), Some(f))
        }
    };
    let mut cmd = Command::new("ssh");
    cmd.args([
        "-T",
        "-i",
        &key_path.display().to_string(),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "StrictHostKeyChecking=accept-new",
        "-o",
        &format!("UserKnownHostsFile={}", known_hosts.display()),
    ]);
    if let Some(p) = ssh_port
        && p != 22
    {
        cmd.args(["-p", &p.to_string()]);
    }
    cmd.arg(format!("{user}@{host}"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = cmd.output().await.context("spawning ssh -T")?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout).trim(),
        String::from_utf8_lossy(&out.stderr).trim()
    )
    .trim()
    .to_owned();
    let lower = combined.to_ascii_lowercase();
    if lower.contains("permission denied")
        || lower.contains("connection refused")
        || lower.contains("could not resolve hostname")
        || lower.contains("timed out")
        || lower.contains("host key verification failed")
        || lower.contains("no route to host")
    {
        bail!("SSH test failed: {combined}");
    }
    if out.status.success()
        || lower.contains("successfully authenticated")
        || lower.contains("welcome")
        || lower.contains("hi ")
        || lower.contains("interactive shell")
        || lower.contains("git-receive-pack")
        || lower.contains("veco")
    {
        return Ok(if combined.is_empty() {
            format!("SSH authenticated to {user}@{host}")
        } else {
            combined
        });
    }
    bail!(
        "SSH handshake exited {}: {}",
        out.status.code().unwrap_or(-1),
        combined
    )
}

fn auth_from_account(acct: GitAccountRow) -> ResolvedGitAuth {
    let token = (!acct.token.trim().is_empty()).then(|| acct.token.trim().to_owned());
    let ssh_key = (!acct.ssh_private_key.trim().is_empty())
        .then(|| SshKeySource::InlinePem(acct.ssh_private_key.clone()));
    let ssh_user = if acct.username.trim().is_empty() {
        "git".into()
    } else {
        acct.username.trim().to_owned()
    };
    let ssh_port = acct
        .ssh_port
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0);
    ResolvedGitAuth {
        provider: acct.provider,
        auth_mode: if acct.auth_mode.trim().is_empty() {
            if ssh_key.is_some() && token.is_some() {
                "both".into()
            } else if ssh_key.is_some() {
                "ssh".into()
            } else {
                "token".into()
            }
        } else {
            acct.auth_mode
        },
        username: acct.username,
        token,
        ssh_key,
        ssh_user,
        ssh_port,
    }
}

/// Resolves the Git credential (token and/or SSH key) for a project:
/// explicit `git_account_id`, latest provider account, or server defaults (`ssh-key-file` / `token-file`).
pub async fn resolve_project_git_auth(
    pool: &SqlitePool,
    integrations: &IntegrationsConfig,
    project: &Project,
) -> Option<ResolvedGitAuth> {
    if let Some(ref acct_id) = project.git_account_id
        && let Ok(Some(acct)) =
            sqlx::query_as::<_, GitAccountRow>("SELECT * FROM git_accounts WHERE id = ?")
                .bind(acct_id)
                .fetch_optional(pool)
                .await
    {
        let resolved = auth_from_account(acct);
        if resolved.token.is_some() || resolved.ssh_key.is_some() {
            return Some(resolved);
        }
    }
    if let Ok(Some(acct)) = sqlx::query_as::<_, GitAccountRow>(
        "SELECT * FROM git_accounts WHERE provider = ? AND (token != '' OR ssh_private_key != '') ORDER BY updated_at DESC LIMIT 1",
    )
    .bind(&project.git_provider)
    .fetch_optional(pool)
    .await
    {
        return Some(auth_from_account(acct));
    }

    let server_ssh = resolve_server_ssh_key(integrations, Some(&project.git_provider));
    let server_token = if project.git_provider == "veco" {
        integrations
            .veco
            .as_ref()
            .and_then(|v| v.load_token("veco").ok().flatten())
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
    } else {
        None
    };

    if server_ssh.is_some() || server_token.is_some() {
        let (ssh_key, ssh_user, ssh_port) = match server_ssh {
            Some((path, user, port)) => (Some(SshKeySource::File(path)), user, port),
            None => (None, "git".into(), None),
        };
        let auth_mode = match (&ssh_key, &server_token) {
            (Some(_), Some(_)) => "both",
            (Some(_), None) => "ssh",
            _ => "token",
        }
        .to_owned();
        return Some(ResolvedGitAuth {
            provider: project.git_provider.clone(),
            auth_mode,
            username: String::new(),
            token: server_token,
            ssh_key,
            ssh_user,
            ssh_port,
        });
    }
    None
}

/// Commits the current SQLite snapshot to `refs/desk/*` and pushes to the remote if configured.
pub async fn commit_and_push_project_snapshot(
    pool: &SqlitePool,
    local_storage_dir: &Path,
    integrations: &IntegrationsConfig,
    project: &Project,
    actor: &str,
    message: &str,
) -> Result<(String, bool, Option<String>)> {
    let lock = project_git_lock(&project.id);
    let _guard = lock.lock().await;
    let git_ref = validate_git_ref(&project.git_ref)?;
    let (commit_sha, _) =
        write_project_snapshot_to_git(pool, local_storage_dir, project, actor, message, None)
            .await?;
    let Some(remote_url) = project
        .repo_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok((commit_sha, false, Some("no repo_url bound".into())));
    };
    let git_dir = project_bare_repo_dir(local_storage_dir, &project.id);
    let auth = resolve_project_git_auth(pool, integrations, project).await;
    let transport = prepare_git_transport(local_storage_dir, remote_url, auth.as_ref())?;
    let push_spec = format!("{git_ref}:{git_ref}");
    let (pushed, push_note) = match run_git_with_transport(
        &git_dir,
        &["push", &transport.remote_url, &push_spec],
        None,
        transport.http_header.as_deref(),
        transport.ssh_command.as_deref(),
    )
    .await
    {
        Ok(_) => (true, None),
        Err(err) => (false, Some(err.to_string())),
    };
    let synced_at = now_iso();
    let _ = sqlx::query(
        "UPDATE projects SET last_git_sync_at = ?, last_git_sync_sha = ?, last_git_sync_error = ? WHERE id = ?",
    )
    .bind(&synced_at)
    .bind(&commit_sha)
    .bind(&push_note)
    .bind(&project.id)
    .execute(pool)
    .await;
    Ok((commit_sha, pushed, push_note))
}

/// Fetches remote `refs/desk/*`, merges into SQLite, commits updated snapshot, and pushes back.
pub async fn sync_project_git_ref(
    pool: &SqlitePool,
    local_storage_dir: &Path,
    project: &Project,
    auth: Option<&ResolvedGitAuth>,
    actor: &str,
) -> Result<GitSyncResult> {
    let lock = project_git_lock(&project.id);
    let _guard = lock.lock().await;
    let git_ref = validate_git_ref(&project.git_ref)?;
    let remote_url = project
        .repo_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("project {} has no repo_url bound", project.key))?;
    let git_dir = project_bare_repo_dir(local_storage_dir, &project.id);
    ensure_bare_repo(&git_dir).await?;

    let transport = prepare_git_transport(local_storage_dir, remote_url, auth)?;

    let remote_tracking_ref = "refs/desk/remote-head";
    let fetch_spec = format!("+{git_ref}:{remote_tracking_ref}");
    let mut imported_tickets = 0usize;
    let mut fetched_sha = None;

    if run_git_with_transport(
        &git_dir,
        &["fetch", "--no-tags", &transport.remote_url, &fetch_spec],
        None,
        transport.http_header.as_deref(),
        transport.ssh_command.as_deref(),
    )
    .await
    .is_ok()
        && let Some(rsha) = git_rev_parse_opt(&git_dir, remote_tracking_ref).await
    {
        imported_tickets = import_tickets_from_git_ref(pool, &git_dir, project, &rsha).await?;
        fetched_sha = Some(rsha);
    }

    let (commit_sha, exported_tickets) = write_project_snapshot_to_git(
        pool,
        local_storage_dir,
        project,
        actor,
        &format!(
            "desk: sync {} ({exported_or_actor})",
            project.key,
            exported_or_actor = actor
        ),
        fetched_sha.as_deref(),
    )
    .await?;

    let push_spec = format!("{git_ref}:{git_ref}");
    let (pushed, push_note) = match run_git_with_transport(
        &git_dir,
        &["push", &transport.remote_url, &push_spec],
        None,
        transport.http_header.as_deref(),
        transport.ssh_command.as_deref(),
    )
    .await
    {
        Ok(_) => (true, None),
        Err(err) => (false, Some(err.to_string())),
    };

    let synced_at = now_iso();
    let _ = sqlx::query(
        "UPDATE projects SET last_git_sync_at = ?, last_git_sync_sha = ?, last_git_sync_error = ? WHERE id = ?",
    )
    .bind(&synced_at)
    .bind(&commit_sha)
    .bind(&push_note)
    .bind(&project.id)
    .execute(pool)
    .await;

    Ok(GitSyncResult {
        project_key: project.key.clone(),
        storage_mode: project.storage_mode.clone(),
        git_ref,
        commit_sha,
        exported_tickets,
        imported_tickets,
        pushed,
        push_note,
        synced_at,
    })
}

pub async fn inspect_git_state(
    local_storage_dir: &Path,
    project: &Project,
) -> Result<GitStateSummary> {
    let git_dir = project_bare_repo_dir(local_storage_dir, &project.id);
    let mut commit_sha = project.last_git_sync_sha.clone();
    let mut ticket_files = Vec::new();
    if git_dir.join("HEAD").exists()
        && let Some(tip) = git_rev_parse_opt(&git_dir, &project.git_ref).await
    {
        commit_sha = Some(tip.clone());
        if let Ok(list) = run_git(
            &git_dir,
            &["ls-tree", "-r", "--name-only", &tip, "tickets"],
            None,
            None,
        )
        .await
        {
            ticket_files = list
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(ToOwned::to_owned)
                .collect();
        }
    }
    Ok(GitStateSummary {
        project_key: project.key.clone(),
        git_provider: project.git_provider.clone(),
        repo_binding: project.repo_binding.clone(),
        repo_url: project.repo_url.clone(),
        storage_mode: project.storage_mode.clone(),
        git_ref: project.git_ref.clone(),
        commit_sha,
        ticket_files,
        last_git_sync_at: project.last_git_sync_at.clone(),
        last_git_sync_error: project.last_git_sync_error.clone(),
    })
}

pub fn normalize_veco_repo_list(veco_base: &str, raw: Value) -> Vec<Value> {
    let base = veco_base.trim().trim_end_matches('/');
    let arr = raw
        .as_array()
        .cloned()
        .or_else(|| raw.get("items").and_then(|v| v.as_array()).cloned())
        .or_else(|| raw.get("repos").and_then(|v| v.as_array()).cloned())
        .or_else(|| raw.get("data").and_then(|v| v.as_array()).cloned())
        .unwrap_or_default();
    arr.into_iter()
        .filter_map(|item| {
            let owner = item
                .get("owner")
                .and_then(|v| v.as_str().or_else(|| v.get("username").and_then(|u| u.as_str())))
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let full_name = item
                .get("full_name")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .or_else(|| match (owner, name) {
                    (Some(o), Some(n)) => Some(format!("{o}/{n}")),
                    _ => None,
                })?;
            let clone_url = item
                .get("clone_url")
                .or_else(|| item.get("http_url"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("{base}/{full_name}.git"));
            Some(json!({
                "provider": "veco",
                "full_name": full_name,
                "owner": owner.unwrap_or_else(|| full_name.split('/').next().unwrap_or("")),
                "name": name.unwrap_or_else(|| full_name.rsplit('/').next().unwrap_or(&full_name)),
                "clone_url": clone_url,
                "default_branch": item.get("default_branch").and_then(|v| v.as_str()).unwrap_or("main"),
                "description": item.get("description").and_then(|v| v.as_str()).unwrap_or(""),
                "private": item.get("private").and_then(|v| v.as_bool()).unwrap_or(false),
            }))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_veco_slug_and_external_urls() {
        let v = normalize_git_repo(
            None,
            Some("servworks/desk"),
            None,
            Some("https://veco.bresilla.com"),
        )
        .unwrap();
        assert_eq!(v.git_provider, "veco");
        assert_eq!(v.repo_binding, "servworks/desk");
        assert_eq!(v.repo_url, "https://veco.bresilla.com/servworks/desk.git");

        let gh = normalize_git_repo(
            None,
            None,
            Some("https://github.com/servworks/desk.git"),
            None,
        )
        .unwrap();
        assert_eq!(gh.git_provider, "github");
        assert_eq!(gh.repo_binding, "servworks/desk");
        assert_eq!(gh.repo_url, "https://github.com/servworks/desk.git");

        assert!(normalize_git_repo(None, None, None, None).is_err());
        assert!(validate_git_ref("refs/heads/main").is_err());
        assert!(validate_git_ref("refs/desk/state").is_ok());
        assert_eq!(
            https_url_to_ssh("https://veco.bresilla.com/servworks/desk.git", "git", None)
                .as_deref(),
            Some("ssh://git@veco.bresilla.com/servworks/desk.git")
        );
        assert_eq!(
            https_url_to_ssh(
                "https://veco.bresilla.com/servworks/desk.git",
                "git",
                Some(2222)
            )
            .as_deref(),
            Some("ssh://git@veco.bresilla.com:2222/servworks/desk.git")
        );
    }
}
