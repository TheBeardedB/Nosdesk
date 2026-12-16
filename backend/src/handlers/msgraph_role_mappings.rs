//! Admin endpoints for the Microsoft Graph group -> role mappings. Behind the
//! Graph routes, so the Graph self-hosted refusal applies here too.
//!
//! Admins pick a synced group by name. The backend resolves the group's Entra
//! object ID and stores it with the rule. The object ID never leaves the server.

use actix_web::{web, HttpResponse, Responder};
use serde::Deserialize;
use serde_json::{json, Value};
use tracing::error;

use crate::errors;
use crate::extractors::{AuthContext, TenantConn};
use crate::models::WorkspaceRole;
use crate::repository::{workspace_graph_role_mappings as graph_repo, workspace_ldap_settings};
use crate::services::directory_roles::{validate_role_mappings, DirectorySource};

use super::msgraph_integration::refused_on_hosted;

/// One mapping as the admin sends it: a synced group name, an optional label and a role.
#[derive(Debug, Deserialize)]
pub struct RoleMappingInput {
    pub group_name: String,
    #[serde(default)]
    pub label: String,
    pub role: String,
}

#[derive(Debug, Deserialize)]
pub struct RoleMappingsRequest {
    pub role_mappings: Vec<RoleMappingInput>,
}

/// GET /integrations/graph/groups: the names of the synced Graph groups, for the picker.
pub async fn get_synced_group_names(mut tc: TenantConn, auth: AuthContext) -> impl Responder {
    if let Some(refused) = refused_on_hosted() {
        return refused;
    }
    if !auth.is_workspace_admin() {
        return errors::forbidden("Only admins can view Microsoft Graph groups");
    }
    match tc.run(graph_repo::synced_group_names) {
        Ok(names) => HttpResponse::Ok().json(json!({ "groups": names })),
        Err(e) => {
            error!(error = %e, "list synced graph groups failed");
            errors::internal("Failed to load Microsoft Graph groups")
        }
    }
}

/// GET /integrations/graph/role-mappings
pub async fn get_role_mappings(mut tc: TenantConn, auth: AuthContext) -> impl Responder {
    if let Some(refused) = refused_on_hosted() {
        return refused;
    }
    if !auth.is_workspace_admin() {
        return errors::forbidden("Only admins can view Microsoft Graph role mappings");
    }
    match tc.run(graph_repo::get_role_mappings) {
        Ok(saved) => HttpResponse::Ok().json(json!({ "role_mappings": public_view(&saved) })),
        Err(e) => {
            error!(error = %e, "get graph role mappings failed");
            errors::internal("Failed to load Microsoft Graph role mappings")
        }
    }
}

/// PUT /integrations/graph/role-mappings. An empty list turns the mapping off.
pub async fn set_role_mappings(
    mut tc: TenantConn,
    auth: AuthContext,
    body: web::Json<RoleMappingsRequest>,
) -> impl Responder {
    if let Some(refused) = refused_on_hosted() {
        return refused;
    }
    if !auth.is_workspace_admin() {
        return errors::forbidden("Only admins can edit Microsoft Graph role mappings");
    }
    let inputs = body.into_inner().role_mappings;

    // Granting admin is an owner decision: an admin who is not an owner may not add one.
    let grants_admin = inputs.iter().any(|r| r.role == "admin");
    if grants_admin && auth.workspace_role != Some(WorkspaceRole::Owner) {
        return errors::forbidden("Only an owner can map a group to the admin role");
    }

    // One role source per workspace: LDAP and Graph must not both set roles.
    if !inputs.is_empty() {
        let ldap_maps = match tc.run(workspace_ldap_settings::get) {
            Ok(row) => row.is_some_and(|r| non_empty_list(&r.group_config["role_mappings"])),
            Err(e) => {
                error!(error = %e, "load ldap settings for graph role check failed");
                return errors::internal("Failed to load LDAP settings");
            }
        };
        if ldap_maps {
            return errors::unprocessable_entity(
                "LDAP already maps roles for this workspace. Clear its role mappings first.",
            );
        }
    }

    let stored = match resolve_inputs(&mut tc, &inputs) {
        Ok(stored) => stored,
        Err(response) => return response,
    };
    if let Err(msg) = validate_role_mappings(DirectorySource::Microsoft, &stored) {
        return errors::unprocessable_entity(msg);
    }

    match tc.run(|conn| graph_repo::set_role_mappings(conn, &stored)) {
        Ok(()) => HttpResponse::Ok().json(json!({ "role_mappings": public_view(&stored) })),
        Err(e) => {
            error!(error = %e, "set graph role mappings failed");
            errors::internal("Failed to save Microsoft Graph role mappings")
        }
    }
}

/// Turns the admin's picks into stored rules, each with its group's object ID.
/// Refuses a blank or unknown name, and a name that more than one group has.
fn resolve_inputs(tc: &mut TenantConn, inputs: &[RoleMappingInput]) -> Result<Value, HttpResponse> {
    let mut stored = Vec::with_capacity(inputs.len());
    for input in inputs {
        let name = input.group_name.trim();
        if name.is_empty() {
            return Err(errors::unprocessable_entity(
                "each role mapping needs a group",
            ));
        }
        let ids = match tc.run(|conn| graph_repo::synced_group_ids_named(conn, name)) {
            Ok(ids) => ids,
            Err(e) => {
                error!(error = %e, "resolve graph group name failed");
                return Err(errors::internal("Failed to look up Microsoft Graph groups"));
            }
        };
        let group_id = match ids.as_slice() {
            [only] => only.clone(),
            [] => {
                return Err(errors::unprocessable_entity(format!(
                    "no synced Microsoft Graph group is named '{name}'"
                )))
            }
            _ => {
                return Err(errors::unprocessable_entity(format!(
                    "more than one synced Microsoft Graph group is named '{name}'"
                )))
            }
        };
        let label = input.label.trim();
        stored.push(json!({
            "group_id": group_id,
            "group_name": name,
            "label": if label.is_empty() { name } else { label },
            "role": input.role,
        }));
    }
    Ok(Value::Array(stored))
}

/// The rules without their object IDs, for the admin screen.
fn public_view(stored: &Value) -> Value {
    let rules = stored.as_array().map(Vec::as_slice).unwrap_or_default();
    Value::Array(
        rules
            .iter()
            .map(|r| {
                json!({
                    "group_name": r.get("group_name").cloned().unwrap_or(Value::Null),
                    "label": r.get("label").cloned().unwrap_or(Value::Null),
                    "role": r.get("role").cloned().unwrap_or(Value::Null),
                })
            })
            .collect(),
    )
}

fn non_empty_list(value: &Value) -> bool {
    value.as_array().is_some_and(|a| !a.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_admin_view_hides_object_ids() {
        let stored = json!([{
            "group_id": "8f3c-aaa",
            "group_name": "Helpdesk",
            "label": "Helpdesk admins",
            "role": "admin",
        }]);
        let view = public_view(&stored);
        assert_eq!(
            view,
            json!([{ "group_name": "Helpdesk", "label": "Helpdesk admins", "role": "admin" }])
        );
        assert!(!view.to_string().contains("8f3c-aaa"));
    }
}
