use crate::ReqPrincipal;
use actix_web::web::{Json, Path};
use actix_web::{HttpResponse, delete, get, post};
use rauthy_api_types::jwt_bearer_issuers::{JwtBearerIssuerRequest, JwtBearerIssuerResponse};
use rauthy_data::entity::api_keys::{AccessGroup, AccessRights};
use rauthy_data::entity::jwt_bearer_issuers::JwtBearerIssuer;
use rauthy_error::ErrorResponse;
use validator::Validate;

/// Returns all configured RFC 7523 `jwt-bearer` trusted issuers
///
/// **Permissions**
/// - rauthy_admin
#[utoipa::path(
    get,
    path = "/jwt_bearer_issuers",
    tag = "jwt_bearer",
    responses(
        (status = 200, description = "Ok", body = [JwtBearerIssuerResponse]),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
)]
#[get("/jwt_bearer_issuers")]
pub async fn get_jwt_bearer_issuers(
    principal: ReqPrincipal,
) -> Result<HttpResponse, ErrorResponse> {
    // An assertion issuer can vouch for any user in its allowlist, so reading and writing it is
    // as sensitive as client configuration and reuses the same access group.
    principal.validate_api_key_or_admin_session(AccessGroup::Clients, AccessRights::Read)?;

    let res = JwtBearerIssuer::find_all()
        .await?
        .into_iter()
        .map(JwtBearerIssuerResponse::from)
        .collect::<Vec<_>>();
    Ok(HttpResponse::Ok().json(res))
}

/// Adds a new RFC 7523 `jwt-bearer` trusted issuer
///
/// Trusting an issuer means trusting it to assert *who a user is*, so every field is an
/// allowlist and the defaults are closed. See the `jwt_bearer` book page.
///
/// **Permissions**
/// - rauthy_admin
#[utoipa::path(
    post,
    path = "/jwt_bearer_issuers",
    tag = "jwt_bearer",
    request_body = JwtBearerIssuerRequest,
    responses(
        (status = 200, description = "Ok", body = JwtBearerIssuerResponse),
        (status = 400, description = "BadRequest", body = ErrorResponse),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
    ),
)]
#[post("/jwt_bearer_issuers")]
pub async fn post_jwt_bearer_issuer(
    principal: ReqPrincipal,
    Json(payload): Json<JwtBearerIssuerRequest>,
) -> Result<HttpResponse, ErrorResponse> {
    principal.validate_api_key_or_admin_session(AccessGroup::Clients, AccessRights::Create)?;
    payload.validate()?;

    let seed = payload.into_entity()?;
    let slf = JwtBearerIssuer::create(JwtBearerIssuer::from_seed(seed)).await?;
    Ok(HttpResponse::Ok().json(JwtBearerIssuerResponse::from(slf)))
}

/// Deletes an RFC 7523 `jwt-bearer` trusted issuer
///
/// Assertions from it stop being accepted immediately.
///
/// **Permissions**
/// - rauthy_admin
#[utoipa::path(
    delete,
    path = "/jwt_bearer_issuers/{id}",
    tag = "jwt_bearer",
    responses(
        (status = 204, description = "NoContent"),
        (status = 401, description = "Unauthorized", body = ErrorResponse),
        (status = 403, description = "Forbidden", body = ErrorResponse),
        (status = 404, description = "NotFound", body = ErrorResponse),
    ),
)]
#[delete("/jwt_bearer_issuers/{id}")]
pub async fn delete_jwt_bearer_issuer(
    principal: ReqPrincipal,
    id: Path<String>,
) -> Result<HttpResponse, ErrorResponse> {
    principal.validate_api_key_or_admin_session(AccessGroup::Clients, AccessRights::Delete)?;

    JwtBearerIssuer::delete(id.as_str()).await?;
    Ok(HttpResponse::NoContent().finish())
}
