use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Project {
    pub id: String,
    pub key: String,
    pub name: String,
    pub description: String,
    pub icon: String,
    pub color: String,
    pub visibility: String,
    pub next_issue_number: i64,
    pub git_provider: String,
    pub git_account_id: Option<String>,
    pub repo_binding: Option<String>,
    pub repo_url: Option<String>,
    pub storage_mode: String,
    pub git_ref: String,
    pub last_git_sync_at: Option<String>,
    pub last_git_sync_sha: Option<String>,
    pub last_git_sync_error: Option<String>,
    pub enforce_transitions: i64,
    pub artifact_retention_days: Option<i64>,
    pub require_checks_on_close: i64,
    pub archived_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct GitAccountRow {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub base_url: String,
    pub username: String,
    pub token: String,
    pub auth_mode: String,
    pub ssh_private_key: String,
    pub ssh_public_key: String,
    pub ssh_port: Option<i64>,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GitAccountView {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub base_url: String,
    pub username: String,
    pub auth_mode: String,
    pub has_token: bool,
    pub token_hint: String,
    pub has_ssh_key: bool,
    pub ssh_public_key: String,
    pub ssh_port: Option<i64>,
    pub created_by: String,
    pub created_at: String,
    pub updated_at: String,
}

impl From<GitAccountRow> for GitAccountView {
    fn from(r: GitAccountRow) -> Self {
        let trimmed = r.token.trim();
        let has_token = !trimmed.is_empty();
        let token_hint = if trimmed.len() >= 4 {
            format!("••••{}", &trimmed[trimmed.len() - 4..])
        } else if has_token {
            "••••".into()
        } else {
            String::new()
        };
        let has_ssh_key = !r.ssh_private_key.trim().is_empty();
        Self {
            id: r.id,
            name: r.name,
            provider: r.provider,
            base_url: r.base_url,
            username: r.username,
            auth_mode: if r.auth_mode.trim().is_empty() {
                "token".into()
            } else {
                r.auth_mode
            },
            has_token,
            token_hint,
            has_ssh_key,
            ssh_public_key: r.ssh_public_key,
            ssh_port: r.ssh_port,
            created_by: r.created_by,
            created_at: r.created_at,
            updated_at: r.updated_at,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct WorkflowState {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub slug: String,
    pub category: String,
    pub color: String,
    pub position: i64,
    pub wip_limit: Option<i64>,
    pub is_default: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct WorkflowTransition {
    pub id: String,
    pub project_id: String,
    pub from_state_id: Option<String>,
    pub to_state_id: String,
    pub name: String,
    pub conditions_json: String,
    pub validators_json: String,
    pub post_functions_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Cycle {
    pub id: String,
    pub project_id: String,
    pub number: i64,
    pub name: String,
    pub goal: String,
    pub starts_at: String,
    pub ends_at: String,
    pub status: String,
    pub auto_rollover: i64,
    pub completed_points: f64,
    pub completed_count: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct CycleSnapshot {
    pub id: String,
    pub cycle_id: String,
    pub snapshot_date: String,
    pub total_count: i64,
    pub done_count: i64,
    pub in_progress_count: i64,
    pub total_points: f64,
    pub done_points: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Milestone {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub description: String,
    pub start_date: Option<String>,
    pub target_date: Option<String>,
    pub status: String,
    pub bank_cache: Option<String>,
    pub bank_repo: Option<String>,
    pub bank_version: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TicketRow {
    pub id: String,
    pub project_id: String,
    pub project_key: String,
    pub number: i64,
    pub key_text: String,
    pub kind: String,
    pub title: String,
    pub description_md: String,
    pub state_id: String,
    pub priority: String,
    pub assignee: Option<String>,
    pub reporter: String,
    pub parent_id: Option<String>,
    pub plan_id: Option<String>,
    pub plan_slug: Option<String>,
    pub plan_local_id: Option<String>,
    pub goal_text: Option<String>,
    pub wave_index: Option<i64>,
    pub target_files_json: String,
    pub conflict_group: Option<String>,
    pub acceptance_json: String,
    pub close_reason: Option<String>,
    pub claimed_by: Option<String>,
    pub claim_agent_id: Option<String>,
    pub claim_branch: Option<String>,
    pub claimed_at: Option<String>,
    pub claim_expires_at: Option<String>,
    pub cycle_id: Option<String>,
    pub milestone_id: Option<String>,
    pub estimate_points: Option<f64>,
    pub start_date: Option<String>,
    pub due_at: Option<String>,
    pub sla_breach_at: Option<String>,
    pub snoozed_until: Option<String>,
    pub resolution: Option<String>,
    pub original_estimate_minutes: Option<i64>,
    pub remaining_estimate_minutes: Option<i64>,
    pub security_level: String,
    pub board_rank: String,
    pub archived_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub completed_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TicketSummary {
    #[serde(flatten)]
    pub ticket: TicketRow,
    pub state_name: String,
    pub state_slug: String,
    pub state_category: String,
    pub state_color: String,
    pub labels: Vec<Label>,
    pub components: Vec<Component>,
    pub subtask_total: i64,
    pub subtask_done: i64,
    pub comment_count: i64,
    pub watcher_count: i64,
    pub dev_links: Vec<DevLink>,
    pub sla_status: Option<SlaStatusView>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlaStatusView {
    pub policy_name: String,
    pub remaining_response_mins: Option<i64>,
    pub remaining_resolution_mins: Option<i64>,
    pub paused: bool,
    pub breached: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Label {
    pub id: String,
    pub project_id: Option<String>,
    pub name: String,
    pub color: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Component {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub description: String,
    pub lead: Option<String>,
    pub default_assignee_mode: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TicketVersionView {
    pub milestone_id: String,
    pub name: String,
    pub relation: String,
    pub bank_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TicketLink {
    pub id: String,
    pub source_ticket_id: String,
    pub target_ticket_id: String,
    pub kind: String,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TicketLinkView {
    pub id: String,
    pub kind: String,
    pub direction: String,
    pub peer_id: String,
    pub peer_key: String,
    pub peer_title: String,
    pub peer_state_category: String,
    pub created_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ChecklistItem {
    pub id: String,
    pub ticket_id: String,
    pub text: String,
    pub done: i64,
    pub position: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct CustomField {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub slug: String,
    pub field_type: String,
    pub options_json: String,
    pub required: i64,
    pub position: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CustomFieldValue {
    pub field_id: String,
    pub slug: String,
    pub name: String,
    pub field_type: String,
    pub value: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct CommentRow {
    pub id: String,
    pub ticket_id: String,
    pub author: String,
    pub body_md: String,
    pub edited: i64,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommentView {
    #[serde(flatten)]
    pub comment: CommentRow,
    pub reactions: Vec<ReactionSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReactionSummary {
    pub emoji: String,
    pub count: i64,
    pub users: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Attachment {
    pub id: String,
    pub ticket_id: String,
    pub project_id: Option<String>,
    pub plan_id: Option<String>,
    pub kind: String,
    pub filename: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub storage_backend: String,
    pub storage_key: String,
    pub pinned: i64,
    pub expires_at: Option<String>,
    pub state: String,
    pub expired_at: Option<String>,
    pub uploaded_by: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct VerificationCheck {
    pub id: String,
    pub project_id: String,
    pub ticket_id: String,
    pub check_key: String,
    pub kind: String,
    pub label: String,
    pub config_json: String,
    pub required: i64,
    pub status: String,
    pub last_run_at: Option<String>,
    pub last_actor: Option<String>,
    pub last_output_summary: Option<String>,
    pub last_artifact_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct DevLink {
    pub id: String,
    pub ticket_id: String,
    pub provider: String,
    pub kind: String,
    pub external_id: String,
    pub repo: String,
    pub title: String,
    pub url: String,
    pub status: String,
    pub metadata_json: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Worklog {
    pub id: String,
    pub ticket_id: String,
    pub author: String,
    pub minutes: i64,
    pub note: String,
    pub logged_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct SavedView {
    pub id: String,
    pub project_id: Option<String>,
    pub owner: String,
    pub shared: i64,
    pub name: String,
    pub query: String,
    pub layout: String,
    pub group_by: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TicketTemplate {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub kind: String,
    pub priority: String,
    pub title_prefix: String,
    pub body_md: String,
    pub labels_json: String,
    pub checklist_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ActivityEntry {
    pub id: String,
    pub project_id: String,
    pub ticket_id: Option<String>,
    pub actor: String,
    pub action: String,
    pub detail_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct AutomationRule {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub enabled: i64,
    pub trigger_event: String,
    pub condition_json: String,
    pub action_type: String,
    pub action_json: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct ProjectMember {
    pub project_id: String,
    pub principal: String,
    pub principal_kind: String,
    pub role: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct SlaPolicy {
    pub id: String,
    pub project_id: String,
    pub name: String,
    pub match_dql: String,
    pub first_response_mins: Option<i64>,
    pub resolution_mins: Option<i64>,
    pub pause_categories_json: String,
    pub enabled: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TicketSlaState {
    pub ticket_id: String,
    pub policy_id: String,
    pub started_at: String,
    pub paused_at: Option<String>,
    pub elapsed_mins: i64,
    pub first_responded_at: Option<String>,
    pub resolved_at: Option<String>,
    pub breached_response: i64,
    pub breached_resolution: i64,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Dashboard {
    pub id: String,
    pub project_id: Option<String>,
    pub owner: String,
    pub shared: i64,
    pub name: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct DashboardWidget {
    pub id: String,
    pub dashboard_id: String,
    pub kind: String,
    pub title: String,
    pub config_json: String,
    pub position: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct IntakeForm {
    pub id: String,
    pub project_id: String,
    pub slug: String,
    pub title: String,
    pub description: String,
    pub default_kind: String,
    pub default_priority: String,
    pub fields_json: String,
    pub public_enabled: i64,
    pub require_auth: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct OutboundWebhook {
    pub id: String,
    pub project_id: Option<String>,
    pub url: String,
    pub secret: String,
    pub events_json: String,
    pub enabled: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct Notification {
    pub id: String,
    pub recipient: String,
    pub ticket_id: Option<String>,
    pub ticket_key: Option<String>,
    pub kind: String,
    pub actor: String,
    pub title: String,
    pub body: String,
    pub read_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct SshKeyRecord {
    pub id: String,
    pub subject: String,
    pub name: String,
    pub fingerprint: String,
    pub public_key: String,
    pub admin: i64,
    pub claims_json: String,
    pub audiences_json: String,
    pub parent_jti: Option<String>,
    pub expires_at: Option<i64>,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct TokenRecord {
    pub jti: String,
    pub subject: String,
    pub name: String,
    pub alg: String,
    pub scopes_json: String,
    pub parent_jti: Option<String>,
    pub audiences_json: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
    pub revoked_at: Option<i64>,
}
