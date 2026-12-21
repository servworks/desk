use axum::{Json, extract::State};
use serde_json::{Value, json};

use crate::server::state::AppState;

pub fn openapi_document() -> Value {
    let mut doc: Value = serde_json::from_str(r#"{
        "openapi": "3.1.0",
        "info": {
            "title": "Servworks Desk API",
            "version": "0.2.2",
            "description": "Project management, ticketing, cycles, roadmaps, DQL search, and protocol-only sibling integrations."
        },
        "paths": {
            "/healthz": { "get": { "summary": "Liveness probe" } },
            "/readyz": { "get": { "summary": "Readiness probe" } },
            "/metrics": { "get": { "summary": "Prometheus metrics (loopback/admin)" } },
            "/.well-known/halo-plugin.json": { "get": { "summary": "Halo external plugin discovery manifest" } },
            "/api/v1/schema": { "get": { "summary": "OpenAPI 3.1 document" } },
            "/api/v1/auth/whoami": { "get": { "summary": "Inspect authenticated identity" } },
            "/api/v1/auth/cli-login": { "get": { "summary": "Browser-assisted CLI login redirect" } },
            "/api/v1/auth/cli-exchange": { "post": { "summary": "Exchange one-time CLI login code for PQ JWT" } },
            "/api/v1/auth/ssh-keys": { "get": { "summary": "List SSH keys" }, "post": { "summary": "Register SSH key" } },
            "/api/v1/auth/ssh-keys/{id}": { "delete": { "summary": "Delete SSH key" } },
            "/api/v1/auth/ssh/challenge": { "post": { "summary": "Create SSH login challenge" } },
            "/api/v1/auth/ssh/verify": { "post": { "summary": "Verify signed SSH login challenge" } },
            "/api/v1/tokens": { "get": { "summary": "List registered tokens" }, "post": { "summary": "Mint scoped PQ JWT token" } },
            "/api/v1/tokens/{jti}": { "get": { "summary": "Get token metadata by JTI" }, "delete": { "summary": "Revoke token by JTI" } },
            "/api/v1/tokens/{jti}/rotate": { "post": { "summary": "Rotate token and revoke previous JTI" } },
            "/api/v1/admin/backup": { "post": { "summary": "Trigger encrypted SQLite S3 backup (admin)" } },
            "/api/v1/internal/revocations": { "post": { "summary": "HMAC-signed JTI revocation webhook" } },
            "/api/v1/projects": { "get": { "summary": "List projects" }, "post": { "summary": "Create project" } },
            "/api/v1/projects/{key}": { "get": { "summary": "Get project" }, "patch": { "summary": "Update project" }, "delete": { "summary": "Delete project" } },
            "/api/v1/projects/{key}/git-state": { "get": { "summary": "Inspect bound Git repository and refs/desk/state status" } },
            "/api/v1/projects/{key}/git-sync": { "post": { "summary": "Fetch, merge, commit, and push refs/desk/state with remote Git repo" } },
            "/api/v1/projects/{key}/states": { "get": { "summary": "List workflow states" }, "post": { "summary": "Create workflow state" } },
            "/api/v1/projects/{key}/states/{id}": { "patch": { "summary": "Update workflow state" }, "delete": { "summary": "Delete workflow state" } },
            "/api/v1/projects/{key}/labels": { "get": { "summary": "List labels" }, "post": { "summary": "Create label" } },
            "/api/v1/projects/{key}/labels/{id}": { "delete": { "summary": "Delete label" } },
            "/api/v1/projects/{key}/fields": { "get": { "summary": "List custom fields" }, "post": { "summary": "Create custom field" } },
            "/api/v1/projects/{key}/fields/{id}": { "delete": { "summary": "Delete custom field" } },
            "/api/v1/projects/{key}/templates": { "get": { "summary": "List templates" }, "post": { "summary": "Create template" } },
            "/api/v1/projects/{key}/templates/{id}": { "delete": { "summary": "Delete template" } },
            "/api/v1/projects/{key}/automations": { "get": { "summary": "List automation rules" }, "post": { "summary": "Create automation rule" } },
            "/api/v1/projects/{key}/automations/{id}": { "patch": { "summary": "Update automation rule" }, "delete": { "summary": "Delete automation rule" } },
            "/api/v1/projects/{key}/transitions": { "get": { "summary": "List workflow transition rules" }, "post": { "summary": "Create workflow transition rule" } },
            "/api/v1/projects/{key}/transitions/{id}": { "delete": { "summary": "Delete workflow transition rule" } },
            "/api/v1/projects/{key}/components": { "get": { "summary": "List project components" }, "post": { "summary": "Create project component" } },
            "/api/v1/projects/{key}/components/{id}": { "delete": { "summary": "Delete project component" } },
            "/api/v1/projects/{key}/members": { "get": { "summary": "List project RBAC members" }, "post": { "summary": "Add or update project member role" } },
            "/api/v1/projects/{key}/members/{sub}": { "delete": { "summary": "Remove project member" } },
            "/api/v1/projects/{key}/sla-policies": { "get": { "summary": "List SLA policies" }, "post": { "summary": "Create SLA policy" } },
            "/api/v1/projects/{key}/sla-policies/{id}": { "delete": { "summary": "Delete SLA policy" } },
            "/api/v1/projects/{key}/intake-forms": { "get": { "summary": "List intake forms" }, "post": { "summary": "Create intake form" } },
            "/api/v1/projects/{key}/intake-forms/{id}": { "delete": { "summary": "Delete intake form" } },
            "/api/v1/projects/{key}/reports/burndown": { "get": { "summary": "Cycle burndown time series" } },
            "/api/v1/projects/{key}/reports/burnup": { "get": { "summary": "Cycle burnup time series" } },
            "/api/v1/projects/{key}/reports/velocity": { "get": { "summary": "Cross-cycle velocity report" } },
            "/api/v1/projects/{key}/reports/cfd": { "get": { "summary": "Cumulative Flow Diagram series" } },
            "/api/v1/projects/{key}/reports/cycle-time": { "get": { "summary": "Cycle time and lead time percentiles" } },
            "/api/v1/projects/{key}/reports/created-vs-resolved": { "get": { "summary": "Created vs resolved daily counts" } },
            "/api/v1/projects/{key}/dashboard": { "get": { "summary": "Project dashboard summary metrics" } },
            "/api/v1/projects/{key}/export": { "get": { "summary": "Export tickets as JSON or CSV" } },
            "/api/v1/projects/{key}/import": { "post": { "summary": "Import tickets from Desk JSON, CSV, or Jira JSON" } },
            "/api/v1/projects/{key}/cycles": { "get": { "summary": "List cycles" }, "post": { "summary": "Create cycle" } },
            "/api/v1/projects/{key}/cycles/{id}": { "patch": { "summary": "Update cycle" } },
            "/api/v1/projects/{key}/cycles/{id}/rollover": { "post": { "summary": "Close cycle and roll over unfinished tickets" } },
            "/api/v1/projects/{key}/milestones": { "get": { "summary": "List milestones" }, "post": { "summary": "Create milestone" } },
            "/api/v1/projects/{key}/milestones/{id}": { "patch": { "summary": "Update milestone" }, "delete": { "summary": "Delete milestone" } },
            "/api/v1/projects/{key}/milestones/{id}/changelog": { "get": { "summary": "Generate Markdown release notes for milestone" } },
            "/api/v1/projects/{key}/triage": { "get": { "summary": "List triage queue" } },
            "/api/v1/tickets": { "get": { "summary": "Search/list tickets with DQL (?q=...)" }, "post": { "summary": "Create ticket" } },
            "/api/v1/tickets/bulk": { "post": { "summary": "Bulk update tickets" } },
            "/api/v1/tickets/{key}": { "get": { "summary": "Get ticket details" }, "patch": { "summary": "Update ticket" }, "delete": { "summary": "Delete ticket" } },
            "/api/v1/tickets/{key}/move": { "post": { "summary": "Move ticket across workflow states with LexoRank" } },
            "/api/v1/tickets/{key}/clone": { "post": { "summary": "Clone ticket" } },
            "/api/v1/tickets/{key}/move-project": { "post": { "summary": "Move ticket to another project with permanent key redirect alias" } },
            "/api/v1/tickets/{key}/watchers": { "get": { "summary": "List ticket watchers" }, "post": { "summary": "Watch ticket" } },
            "/api/v1/tickets/{key}/watchers/{sub}": { "delete": { "summary": "Remove ticket watcher" } },
            "/api/v1/tickets/{key}/context": { "get": { "summary": "Compact agent context bundle" } },
            "/api/v1/tickets/{key}/comments": { "get": { "summary": "List comments" }, "post": { "summary": "Create comment" } },
            "/api/v1/tickets/{key}/comments/{id}": { "patch": { "summary": "Update comment" }, "delete": { "summary": "Delete comment" } },
            "/api/v1/tickets/{key}/comments/{id}/reactions": { "post": { "summary": "Toggle reaction on comment" } },
            "/api/v1/tickets/{key}/checklist": { "get": { "summary": "List checklist items" }, "post": { "summary": "Add checklist item" } },
            "/api/v1/tickets/{key}/checklist/{id}": { "patch": { "summary": "Update checklist item" }, "delete": { "summary": "Delete checklist item" } },
            "/api/v1/tickets/{key}/links": { "get": { "summary": "List typed issue links" }, "post": { "summary": "Create typed issue link" } },
            "/api/v1/tickets/{key}/links/{id}": { "delete": { "summary": "Delete typed issue link" } },
            "/api/v1/tickets/{key}/dev-links": { "get": { "summary": "List dev links" }, "post": { "summary": "Attach dev link" } },
            "/api/v1/tickets/{key}/dev-links/{id}": { "delete": { "summary": "Delete dev link" } },
            "/api/v1/tickets/{key}/attachments": { "get": { "summary": "List attachments" }, "post": { "summary": "Upload attachment" } },
            "/api/v1/tickets/{key}/attachments/{id}": { "get": { "summary": "Download attachment" }, "delete": { "summary": "Delete attachment" } },
            "/api/v1/tickets/{key}/worklogs": { "get": { "summary": "List worklogs" }, "post": { "summary": "Log time" } },
            "/api/v1/tickets/{key}/worklogs/{id}": { "patch": { "summary": "Update worklog" }, "delete": { "summary": "Delete worklog" } },
            "/api/v1/tickets/{key}/activity": { "get": { "summary": "List ticket activity log" } },
            "/api/v1/tickets/{key}/triage/{action}": { "post": { "summary": "Accept, duplicate, snooze, or decline triage ticket" } },
            "/api/v1/views": { "get": { "summary": "List saved views" }, "post": { "summary": "Create saved view" } },
            "/api/v1/views/{id}": { "delete": { "summary": "Delete saved view" } },
            "/api/v1/dashboards": { "get": { "summary": "List dashboards" }, "post": { "summary": "Create dashboard" } },
            "/api/v1/dashboards/{id}": { "delete": { "summary": "Delete dashboard" } },
            "/api/v1/dashboards/{id}/widgets": { "post": { "summary": "Add dashboard widget" } },
            "/api/v1/intake/{slug}": { "get": { "summary": "Fetch intake form schema" }, "post": { "summary": "Submit intake form into Triage" } },
            "/api/v1/inbox": { "get": { "summary": "List notifications" } },
            "/api/v1/inbox/read-all": { "post": { "summary": "Mark all notifications read" } },
            "/api/v1/inbox/{id}/read": { "post": { "summary": "Mark notification read" } },
            "/api/v1/events": { "get": { "summary": "Server-Sent Events live stream" } },
            "/api/v1/webhooks/git": { "post": { "summary": "Inbound veco/GitHub/Gitea git webhook" } },
            "/api/v1/webhooks/cast": { "post": { "summary": "Inbound Cast CI webhook" } },
            "/api/v1/webhooks/outbound": { "get": { "summary": "List outbound webhooks" }, "post": { "summary": "Create outbound webhook" } },
            "/api/v1/webhooks/outbound/{id}": { "delete": { "summary": "Delete outbound webhook" } },
            "/api/v1/integrations/git/repos": { "get": { "summary": "Discover Git repositories from Veco or configured forges" } },
            "/api/v1/integrations/git/ssh-key": { "get": { "summary": "Get server default SSH deploy public key" } },
            "/api/v1/integrations/git/accounts": { "get": { "summary": "List saved Git accounts (secrets redacted)" }, "post": { "summary": "Add a Git account with SSH key and/or token" } },
            "/api/v1/integrations/git/accounts/{id}": { "delete": { "summary": "Delete a saved Git forge account" } },
            "/api/v1/integrations/git/accounts/{id}/test": { "post": { "summary": "Test connectivity for a saved Git forge account" } },
            "/api/v1/integrations/veco/import-issue": { "post": { "summary": "Import/link a veco Radicle issue onto a desk project" } },
            "/api/v1/integrations/bank/versions": { "get": { "summary": "Query Bank release versions for milestone linking" } }
        }
    }"#).expect("valid static OpenAPI document");
    doc["info"]["version"] = json!(env!("CARGO_PKG_VERSION"));
    doc
}

pub async fn get_schema() -> Json<Value> {
    Json(openapi_document())
}

pub async fn halo_plugin_discovery(State(state): State<AppState>) -> Json<Value> {
    let public_url = state
        .config
        .public_url
        .clone()
        .unwrap_or_else(|| format!("http://{}", state.config.listen));
    Json(json!({
        "schema_version": 1,
        "id": "desk",
        "name": "desk",
        "description": "Projects, issues, cycles & roadmaps",
        "version": env!("CARGO_PKG_VERSION"),
        "icon": "kanban",
        "url": public_url,
        "health_path": "/healthz",
        "ready_path": "/readyz",
        "api_prefix": "/api/v1",
        "nav": [
            { "id": "work", "label": "Work", "path": "/work" },
            { "id": "plan", "label": "Plan", "path": "/plan" },
            { "id": "insights", "label": "Insights", "path": "/insights" },
            { "id": "inbox", "label": "Inbox", "path": "/inbox" }
        ]
    }))
}
