//! Administrative prelink by verified provider namespace and immutable subject.
use crate::ReqPrincipal;
use actix_web::{HttpResponse, put, web};
use rauthy_api_types::auth_providers::ProviderBindingRequest;
use rauthy_data::entity::api_keys::{AccessGroup, AccessRights};
use rauthy_error::ErrorResponse;

/// Requires both Users:update and AuthProviders:update, or an MFA-qualified
/// administrator session. Never accepts email as a target selector.
#[utoipa::path(
    put, path = "/users/{id}/provider_binding", tag = "users",
    request_body = ProviderBindingRequest,
    responses((status = 204, description = "Bound or already bound"),
              (status = 400, description = "Invalid binding or conflict", body = ErrorResponse),
              (status = 403, description = "Forbidden", body = ErrorResponse),
              (status = 404, description = "Unknown user or provider", body = ErrorResponse)),
)]
#[put("/users/{id}/provider_binding")]
pub async fn put_provider_binding(
    id: web::Path<String>,
    web::Json(payload): web::Json<ProviderBindingRequest>,
    principal: ReqPrincipal,
) -> Result<HttpResponse, ErrorResponse> {
    principal.validate_api_key_or_admin_session(AccessGroup::Users, AccessRights::Update)?;
    principal
        .validate_api_key_or_admin_session(AccessGroup::AuthProviders, AccessRights::Update)?;
    rauthy_data::entity::provider_binding::bind(
        &id,
        &payload.provider_id,
        &payload.issuer,
        &payload.subject,
    )
    .await?;
    // No upstream subject, email, key, credential or request body in audit logs.
    tracing::info!(
        event = "admin_provider_binding",
        outcome = "bound",
        "administrative provider binding completed"
    );
    Ok(HttpResponse::NoContent().finish())
}
