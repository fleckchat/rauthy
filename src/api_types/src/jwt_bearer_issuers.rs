//! Admin API payloads for RFC 7523 `jwt-bearer` trusted issuers.
use rauthy_common::regex::RE_URI;
use rauthy_error::{ErrorResponse, ErrorResponseType};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use validator::Validate;

/// How the assertion's `sub` is resolved to a Rauthy user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum SubjectModeRequest {
    /// `sub` is the Rauthy user id.
    #[serde(rename = "user_id")]
    UserId,
    /// `sub` is matched against a custom user attribute.
    #[serde(rename = "attribute")]
    Attribute,
    /// `sub` is matched against the user's email. Trusts the issuer with the whole user base,
    /// so it is never a default.
    #[serde(rename = "email")]
    Email,
}

impl SubjectModeRequest {
    #[inline]
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UserId => "user_id",
            Self::Attribute => "attribute",
            Self::Email => "email",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Validate, ToSchema)]
#[cfg_attr(debug_assertions, derive(Serialize))]
pub struct JwtBearerIssuerRequest {
    /// The exact `iss` an assertion must carry, compared byte for byte.
    ///
    /// Validation: `[a-zA-Z0-9,.:/_-&?=~#!$'()*+%@]+$`
    #[validate(regex(path = "*RE_URI", code = "[a-zA-Z0-9,.:/_-&?=~#!$'()*+%@]+$"))]
    pub issuer: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Remote JWKS endpoint. Takes precedence over `jwks`, so issuer-side key rotation needs no
    /// Rauthy change.
    ///
    /// Validation: `[a-zA-Z0-9,.:/_-&?=~#!$'()*+%@]+$`
    #[validate(regex(path = "*RE_URI", code = "[a-zA-Z0-9,.:/_-&?=~#!$'()*+%@]+$"))]
    pub jwks_uri: Option<String>,
    /// A statically pinned JWKS, as JSON, for an issuer Rauthy cannot reach.
    pub jwks: Option<String>,
    /// Allowed signature algorithms. Asymmetric only, and only what Rauthy's JWK layer can
    /// verify: `RS256`, `RS384`, `RS512`, `EdDSA` / `Ed25519`, `ML-DSA-44`, `ML-DSA-65`,
    /// `ML-DSA-87`. There is no `ES256`: Rauthy implements no NIST-curve ECDSA, so such an
    /// issuer is refused here instead of failing at verification time.
    pub allowed_algs: Vec<String>,
    /// Client ids that may present assertions from this issuer. Must not be empty.
    pub allowed_clients: Vec<String>,
    /// The ceiling on what an assertion from this issuer can buy. Must not be empty.
    pub allowed_scopes: Vec<String>,
    pub subject_mode: SubjectModeRequest,
    /// The custom user attribute `sub` is matched against for `subject_mode = attribute`.
    pub subject_attribute: Option<String>,
    /// Accept an assertion whose subject resolves to no user. Dangerous, therefore explicit.
    #[serde(default)]
    pub allow_any_subject: bool,
    /// Require `jti` and enforce single use. Defaults to `true`; turning it off makes a
    /// captured assertion replayable until it expires.
    #[serde(default = "default_true")]
    pub require_jti: bool,
    /// Maximum `exp - iat` an assertion may claim, in seconds.
    #[serde(default = "default_max_lifetime")]
    #[validate(range(min = 1, max = 86400))]
    pub max_lifetime: i32,
    /// Clock skew allowance, in seconds.
    #[serde(default = "default_leeway")]
    #[validate(range(min = 0, max = 600))]
    pub leeway: i32,
}

const fn default_true() -> bool {
    true
}

const fn default_max_lifetime() -> i32 {
    300
}

const fn default_leeway() -> i32 {
    60
}

impl JwtBearerIssuerRequest {
    /// Converts the payload into the stored entity shape.
    ///
    /// # Errors
    ///
    /// When a list field is empty or contains a value that cannot be stored as CSV: a comma
    /// inside a client id or scope would silently split into two allowlist entries.
    pub fn into_entity(
        self,
    ) -> Result<rauthy_data_entity_shim::JwtBearerIssuerSeed, ErrorResponse> {
        for (field, values) in [
            ("allowed_algs", &self.allowed_algs),
            ("allowed_clients", &self.allowed_clients),
            ("allowed_scopes", &self.allowed_scopes),
        ] {
            if values.is_empty() {
                return Err(ErrorResponse::new(
                    ErrorResponseType::BadRequest,
                    format!("`{field}` must not be empty"),
                ));
            }
            for v in values {
                if v.contains(',') || v.trim().is_empty() {
                    return Err(ErrorResponse::new(
                        ErrorResponseType::BadRequest,
                        format!("`{field}` values must be non-empty and must not contain a comma"),
                    ));
                }
            }
        }

        Ok(rauthy_data_entity_shim::JwtBearerIssuerSeed {
            issuer: self.issuer,
            enabled: self.enabled,
            jwks_uri: self.jwks_uri,
            jwks: self.jwks,
            allowed_algs: self.allowed_algs.join(","),
            allowed_clients: self.allowed_clients.join(","),
            allowed_scopes: self.allowed_scopes.join(","),
            subject_mode: self.subject_mode.as_str().to_string(),
            subject_attribute: self.subject_attribute,
            allow_any_subject: self.allow_any_subject,
            require_jti: self.require_jti,
            max_lifetime: self.max_lifetime,
            leeway: self.leeway,
        })
    }
}

/// The admin-facing view of a trusted issuer.
///
/// `jwks` is included because it is public key material by definition; there is no secret in
/// this type at all, which is why the whole issuer can be returned as configured.
#[derive(Debug, Clone, Serialize, ToSchema)]
#[cfg_attr(debug_assertions, derive(Deserialize))]
pub struct JwtBearerIssuerResponse {
    pub id: String,
    pub issuer: String,
    pub enabled: bool,
    pub jwks_uri: Option<String>,
    pub jwks: Option<String>,
    pub allowed_algs: Vec<String>,
    pub allowed_clients: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub subject_mode: String,
    pub subject_attribute: Option<String>,
    pub allow_any_subject: bool,
    pub require_jti: bool,
    pub max_lifetime: i32,
    pub leeway: i32,
    pub created_at: i64,
    pub updated_at: i64,
}

/// The seed shape shared between the API payload and the storage entity.
///
/// It lives here rather than in `rauthy-data` so `rauthy-api-types` keeps its position as a
/// leaf crate: the data crate depends on the api types, never the other way round.
pub mod rauthy_data_entity_shim {
    #[derive(Debug, Clone)]
    pub struct JwtBearerIssuerSeed {
        pub issuer: String,
        pub enabled: bool,
        pub jwks_uri: Option<String>,
        pub jwks: Option<String>,
        pub allowed_algs: String,
        pub allowed_clients: String,
        pub allowed_scopes: String,
        pub subject_mode: String,
        pub subject_attribute: Option<String>,
        pub allow_any_subject: bool,
        pub require_jti: bool,
        pub max_lifetime: i32,
        pub leeway: i32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req() -> JwtBearerIssuerRequest {
        JwtBearerIssuerRequest {
            issuer: "https://idp.local".to_string(),
            enabled: true,
            jwks_uri: Some("https://idp.local/jwks".to_string()),
            jwks: None,
            allowed_algs: vec!["RS256".to_string()],
            allowed_clients: vec!["bff".to_string()],
            allowed_scopes: vec!["openid".to_string(), "profile".to_string()],
            subject_mode: SubjectModeRequest::UserId,
            subject_attribute: None,
            allow_any_subject: false,
            require_jti: true,
            max_lifetime: 300,
            leeway: 60,
        }
    }

    #[test]
    fn lists_are_joined_and_the_mode_is_stored_as_its_wire_name() {
        let seed = req().into_entity().unwrap();
        assert_eq!(seed.allowed_scopes, "openid,profile");
        assert_eq!(seed.allowed_clients, "bff");
        assert_eq!(seed.subject_mode, "user_id");
        assert!(seed.require_jti);
        assert!(!seed.allow_any_subject);
    }

    #[test]
    fn an_empty_allowlist_is_refused() {
        for mutate in [
            |r: &mut JwtBearerIssuerRequest| r.allowed_algs.clear(),
            |r: &mut JwtBearerIssuerRequest| r.allowed_clients.clear(),
            |r: &mut JwtBearerIssuerRequest| r.allowed_scopes.clear(),
        ] {
            let mut r = req();
            mutate(&mut r);
            assert!(r.into_entity().is_err());
        }
    }

    #[test]
    fn a_comma_or_blank_inside_a_list_value_is_refused() {
        // Stored as CSV, so a comma would silently become two allowlist entries and widen what
        // the issuer may do.
        let mut r = req();
        r.allowed_clients = vec!["bff,admin".to_string()];
        assert!(r.into_entity().is_err());

        let mut r = req();
        r.allowed_scopes = vec!["  ".to_string()];
        assert!(r.into_entity().is_err());
    }

    #[test]
    fn the_defaults_close_the_dangerous_options() {
        let json = r#"{
            "issuer": "https://idp.local",
            "jwks_uri": "https://idp.local/jwks",
            "allowed_algs": ["RS256"],
            "allowed_clients": ["bff"],
            "allowed_scopes": ["openid"],
            "subject_mode": "user_id"
        }"#;
        let parsed: JwtBearerIssuerRequest = serde_json::from_str(json).unwrap();
        assert!(parsed.enabled);
        assert!(parsed.require_jti, "replay protection must default to on");
        assert!(
            !parsed.allow_any_subject,
            "allow_any_subject must default to off"
        );
        assert_eq!(parsed.max_lifetime, 300);
        assert_eq!(parsed.leeway, 60);
    }
}
