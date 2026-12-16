//! Admin endpoints for the Microsoft Graph group -> role mappings. Behind the
//! Graph routes (`/integrations/graph/role-mappings`), so the Graph
//! self-hosted refusal applies here too.

use actix_web::{web, HttpResponse, Responder};
use serde_json::{json, Value};
use tracing::error;

use crate::errors;
use crate::extractors::{AuthContext, TenantConn};
use crate::models::WorkspaceRole;
use crate::repository::{workspace_graph_role_mappings as graph_repo, workspace_ldap_settings};
use crate::services::directory_roles::{validate_role_mappings, DirectorySource};

use super::msgraph_integration::refused_on_hosted;

/// GET /integrations/graph/role-mappings
pub async fn get_role_mappings(mut tc: TenantConn, auth: AuthContext) -> impl Responder {
    if let Some(refused) = refused_on_hosted() {
        return refused;
    }
    if !auth.is_workspace_admin() {
        return errors::forbidden("Only admins can view Microsoft Graph role mappings");
    }
    match tc.run(graph_repo::get_role_mappings) {
        Ok(role_mappings) => HttpResponse::Ok().json(json!({ "role_mappings": role_mappings })),
        Err(e) => {
            error!(error = %e, "get graph role mappings failed");
            errors::internal("Failed to load Microsoft Graph role mappings")
        }
    }
}

/// PUT /integrations/graph/role-mappings. Body: `{ "role_mappings": [...] }`.
/// An empty list turns the mapping off.
pub async fn set_role_mappings(
    mut tc: TenantConn,
    auth: AuthContext,
    body: web::Json<Value>,
) -> impl Responder {
    if let Some(refused) = refused_on_hosted() {
        return refused;
    }
    if !auth.is_workspace_admin() {
        return errors::forbidden("Only admins can edit Microsoft Graph role mappings");
    }
    let Some(role_mappings) = body.get("role_mappings") else {
        return errors::unprocessable_entity("role_mappings is required");
    };
    if let Err(msg) = validate_role_mappings(DirectorySource::Microsoft, role_mappings) {
        return errors::unprocessable_entity(msg);
    }
    // Granting admin is an owner decision: an admin who is not an owner may not add one.
    let grants_admin = role_mappings
        .as_array()
        .into_iter()
        .flatten()
        .any(|r| r.get("role").and_then(Value::as_str) == Some("admin"));
    if grants_admin && auth.workspace_role != Some(WorkspaceRole::Owner) {
        return errors::forbidden("Only an owner can map a group to the admin role");
    }

    // One role source per workspace: LDAP and Graph must not both set roles.
    let ldap_maps = match tc.run(workspace_ldap_settings::get) {
        Ok(row) => row.is_some_and(|r| has_rules(&r.group_config, "role_mappings")),
        Err(e) => {
            error!(error = %e, "load ldap settings for graph role check failed");
            return errors::internal("Failed to load LDAP settings");
        }
    };
    if ldap_maps && has_rules(role_mappings, "") {
        return errors::unprocessable_entity(
            "LDAP already maps roles for this workspace. Clear its role mappings first.",
        );
    }

    match tc.run(|conn| graph_repo::set_role_mappings(conn, role_mappings)) {
        Ok(()) => HttpResponse::Ok().json(json!({ "role_mappings": role_mappings })),
        Err(e) => {
            error!(error = %e, "set graph role mappings failed");
            errors::internal("Failed to save Microsoft Graph role mappings")
        }
    }
}

/// True when `value[key]` (or `value` itself when `key` is empty) is a non-empty list.
fn has_rules(value: &Value, key: &str) -> bool {
    let list = if key.is_empty() {
        Some(value)
    } else {
        value.get(key)
    };
    list.and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
}
