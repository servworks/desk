use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use anyhow::Result;
use axum::http::{HeaderMap, header};
use oath::{
    claims::{DeskAccess, DeskProjectPermissions, SERVWORKS_CLAIMS_KEY, ServworksClaims},
    config::{LoadedProxyAuth, TokenAuthConfig},
    proxy::extract_proxy_identity,
    token::{Claims, TokenVerifier},
};
use serde::Serialize;
use sqlx::SqlitePool;

use crate::{
    db::models::{Project, TicketRow},
    error::ApiError,
};

pub const SSH_NAMESPACE: &str = "servworks-login:desk";

pub type DeskClaims = DeskAccess;
pub type ProjectPerm = DeskProjectPermissions;

#[derive(Debug, Clone, Serialize)]
pub struct AuthPrincipal {
    pub sub: String,
    pub admin: bool,
    pub auth_method: String,
    pub jti: Option<String>,
    pub exp: Option<u64>,
    pub audiences: Vec<String>,
    pub groups: BTreeSet<String>,
    pub claims: ServworksClaims,
    pub desk: DeskAccess,
}

fn expand_implied_perms(mut perm: DeskProjectPermissions) -> DeskProjectPermissions {
    if perm.admin {
        perm.write = true;
        perm.triage = true;
        perm.read = true;
    } else if perm.write {
        perm.triage = true;
        perm.read = true;
    } else if perm.triage {
        perm.read = true;
    }
    perm
}

impl AuthPrincipal {
    pub fn can_create_project(&self) -> bool {
        self.admin || self.desk.create_project
    }

    pub fn perm_for_project(&self, key: &str) -> DeskProjectPermissions {
        let mut perm = self.desk.project_perms(self.admin, key);
        let upper = key.to_ascii_uppercase();
        if upper != key {
            perm.merge_or(&self.desk.project_perms(self.admin, &upper));
        }
        expand_implied_perms(perm)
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
    ) -> DeskProjectPermissions {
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
                "admin" | "maintainer" => DeskProjectPermissions::full(),
                "member" => DeskProjectPermissions::member(),
                "reporter" => DeskProjectPermissions {
                    read: true,
                    write: true,
                    triage: false,
                    admin: false,
                },
                "viewer" => DeskProjectPermissions::viewer(),
                _ => DeskProjectPermissions::default(),
            };
            perm.merge_or(&role_perm);
        }
        expand_implied_perms(perm)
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
    let desk = claims.servworks.desk_access();
    let mut normalized_claims = claims.servworks.clone();
    normalized_claims.desk = Some(desk.clone());
    normalized_claims.extra.remove("desk");
    AuthPrincipal {
        sub: claims.sub.clone(),
        admin: claims.servworks.admin,
        auth_method: "bearer".into(),
        jti: Some(claims.jti.clone()),
        exp: Some(claims.exp),
        audiences: claims
            .aud
            .as_ref()
            .map(oath::claims::Audience::to_vec)
            .unwrap_or_default(),
        groups: BTreeSet::new(),
        claims: normalized_claims,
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
        DeskProjectPermissions::full()
    } else if groups.contains("desk_viewer") && !groups.contains("desk_member") {
        DeskProjectPermissions::viewer()
    } else {
        DeskProjectPermissions::member()
    };
    projects.insert("*".into(), perm);
    let create_project = admin || !groups.contains("desk_viewer");
    let desk = DeskAccess {
        create_project,
        projects,
    };
    let claims = ServworksClaims {
        admin,
        desk: Some(desk.clone()),
        ..Default::default()
    };
    Ok(Some(AuthPrincipal {
        sub: id.sub,
        admin,
        auth_method: "proxy".into(),
        jti: None,
        exp: None,
        audiences: vec!["desk".into()],
        groups,
        claims,
        desk,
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
