use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::Result;
use axum::http::{HeaderMap, header};
use oath::{
    claims::{SERVWORKS_CLAIMS_KEY, ServworksClaims, glob_matches},
    config::{LoadedProxyAuth, TokenAuthConfig},
    proxy::extract_proxy_identity,
    token::{Claims, TokenVerifier},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    db::models::{Project, TicketRow},
    error::ApiError,
};
use sqlx::SqlitePool;

pub const SSH_NAMESPACE: &str = "servworks-login:desk";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectPerm {
    #[serde(default)]
    pub read: bool,
    #[serde(default)]
    pub write: bool,
    #[serde(default)]
    pub triage: bool,
    #[serde(default)]
    pub admin: bool,
}

impl ProjectPerm {
    pub fn full() -> Self {
        Self {
            read: true,
            write: true,
            triage: true,
            admin: true,
        }
    }

    pub fn member() -> Self {
        Self {
            read: true,
            write: true,
            triage: true,
            admin: false,
        }
    }

    pub fn merge_or(&mut self, other: &Self) {
        self.read |= other.read;
        self.write |= other.write;
        self.triage |= other.triage;
        self.admin |= other.admin;
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeskClaims {
    #[serde(default)]
    pub create_project: bool,
    #[serde(default)]
    pub projects: BTreeMap<String, ProjectPerm>,
}

impl DeskClaims {
    pub fn from_servworks(claims: &ServworksClaims) -> Self {
        claims
            .extra
            .get("desk")
            .and_then(|v| serde_json::from_value::<DeskClaims>(v.clone()).ok())
            .unwrap_or_default()
    }

    pub fn into_extra_map(self) -> BTreeMap<String, Value> {
        let mut map = BTreeMap::new();
        if let Ok(val) = serde_json::to_value(self) {
            map.insert("desk".into(), val);
        }
        map
    }

    pub fn project_perm(&self, top_admin: bool, project_key: &str) -> ProjectPerm {
        if top_admin {
            return ProjectPerm::full();
        }
        let mut merged = ProjectPerm::default();
        for (pat, perm) in &self.projects {
            if glob_matches(pat, project_key)
                || glob_matches(pat, &project_key.to_ascii_uppercase())
            {
                merged.merge_or(perm);
            }
        }
        if merged.admin {
            merged.write = true;
            merged.triage = true;
            merged.read = true;
        } else if merged.write {
            merged.triage = true;
            merged.read = true;
        } else if merged.triage {
            merged.read = true;
        }
        merged
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthPrincipal {
    pub sub: String,
    pub admin: bool,
    pub auth_method: String,
    pub jti: Option<String>,
    pub groups: BTreeSet<String>,
    pub desk: DeskClaims,
}

impl AuthPrincipal {
    pub fn can_create_project(&self) -> bool {
        self.admin || self.desk.create_project
    }

    pub fn perm_for_project(&self, key: &str) -> ProjectPerm {
        self.desk.project_perm(self.admin, key)
    }

    pub fn require_project_read(&self, key: &str) -> Result<(), ApiError> {
        if self.perm_for_project(key).read {
            Ok(())
        } else {
            Err(ApiError::Forbidden(format!(
                "missing read permission for project {key}"
            )))
        }
    }

    pub fn require_project_write(&self, key: &str) -> Result<(), ApiError> {
        if self.perm_for_project(key).write {
            Ok(())
        } else {
            Err(ApiError::Forbidden(format!(
                "missing write permission for project {key}"
            )))
        }
    }

    pub fn require_project_triage(&self, key: &str) -> Result<(), ApiError> {
        if self.perm_for_project(key).triage {
            Ok(())
        } else {
            Err(ApiError::Forbidden(format!(
                "missing triage permission for project {key}"
            )))
        }
    }

    pub fn require_project_admin(&self, key: &str) -> Result<(), ApiError> {
        if self.perm_for_project(key).admin {
            Ok(())
        } else {
            Err(ApiError::Forbidden(format!(
                "missing admin permission for project {key}"
            )))
        }
    }

    pub fn require_admin(&self) -> Result<(), ApiError> {
        if self.admin {
            Ok(())
        } else {
            Err(ApiError::Forbidden("admin role required".into()))
        }
    }

    /// Merges token/proxy project permissions with SQLite `project_members` roles.
    pub async fn effective_project_perm(
        &self,
        pool: &SqlitePool,
        project: &Project,
    ) -> ProjectPerm {
        let mut perm = self.perm_for_project(&project.key);
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT principal, principal_kind, role FROM project_members WHERE project_id = ?",
        )
        .bind(&project.id)
        .fetch_all(pool)
        .await
        .unwrap_or_default();

        for (principal, kind, role) in rows {
            let matched = match kind.as_str() {
                "user" => principal == self.sub,
                "group" => self.groups.contains(&principal),
                _ => false,
            };
            if !matched {
                continue;
            }
            let role_perm = match role.as_str() {
                "admin" | "maintainer" => ProjectPerm::full(),
                "member" => ProjectPerm::member(),
                "reporter" => ProjectPerm {
                    read: true,
                    write: true,
                    triage: false,
                    admin: false,
                },
                "viewer" => ProjectPerm {
                    read: true,
                    ..Default::default()
                },
                _ => ProjectPerm::default(),
            };
            perm.merge_or(&role_perm);
        }
        perm
    }

    /// Checks whether the principal can view a ticket (enforcing `security_level = 'restricted'`).
    pub async fn can_view_ticket(&self, pool: &SqlitePool, ticket: &TicketRow) -> bool {
        if ticket.security_level != "restricted" {
            return true;
        }
        if self.admin
            || self.perm_for_project(&ticket.project_key).admin
            || ticket.reporter == self.sub
            || ticket.assignee.as_deref() == Some(self.sub.as_str())
        {
            return true;
        }
        let acl: Vec<(String, String)> = sqlx::query_as(
            "SELECT principal, principal_kind FROM ticket_security_acl WHERE ticket_id = ?",
        )
        .bind(&ticket.id)
        .fetch_all(pool)
        .await
        .unwrap_or_default();
        acl.iter().any(|(p, k)| match k.as_str() {
            "user" => p == &self.sub,
            "group" => self.groups.contains(p),
            _ => false,
        })
    }
}

pub fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let trimmed = raw.trim();
    trimmed
        .strip_prefix("Bearer ")
        .or_else(|| trimmed.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

pub fn principal_from_claims(claims: &Claims) -> AuthPrincipal {
    let desk = DeskClaims::from_servworks(&claims.servworks);
    AuthPrincipal {
        sub: claims.sub.clone(),
        admin: claims.servworks.admin,
        auth_method: "bearer".into(),
        jti: Some(claims.jti.clone()),
        groups: BTreeSet::new(),
        desk,
    }
}

pub fn resolve_proxy_principal(
    proxy: &LoadedProxyAuth,
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
) -> Result<Option<AuthPrincipal>, ApiError> {
    let maybe = extract_proxy_identity(proxy, headers, peer_ip, false)
        .map_err(|_| ApiError::Unauthorized("malformed proxy identity headers".into()))?;
    let Some(id) = maybe else {
        return Ok(None);
    };
    let groups: BTreeSet<String> = id.groups.into_iter().collect();
    let admin = id.admin || groups.contains("admin") || groups.contains("desk_admin");
    let mut projects = BTreeMap::new();
    let perm = if admin {
        ProjectPerm::full()
    } else if groups.contains("desk_viewer") && !groups.contains("desk_member") {
        ProjectPerm {
            read: true,
            ..Default::default()
        }
    } else {
        ProjectPerm::member()
    };
    projects.insert("*".into(), perm);
    let create_project = admin || !groups.contains("desk_viewer");
    Ok(Some(AuthPrincipal {
        sub: id.sub,
        admin,
        auth_method: "proxy".into(),
        jti: None,
        groups,
        desk: DeskClaims {
            create_project,
            projects,
        },
    }))
}

pub fn load_verifier(cfg: Option<&TokenAuthConfig>) -> Result<Option<TokenVerifier>> {
    let Some(token_cfg) = cfg else {
        return Ok(None);
    };
    let verifier = token_cfg.load_verifier()?;
    Ok(Some(verifier))
}

pub fn claims_namespace_key() -> &'static str {
    SERVWORKS_CLAIMS_KEY
}
