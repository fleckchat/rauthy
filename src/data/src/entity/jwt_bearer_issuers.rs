//! Admin-configured trusted issuers for the RFC 7523 `jwt-bearer` grant.
//!
//! An issuer here is a party Rauthy trusts to *assert who a user is*. That is a much stronger
//! statement than "this client may call the token endpoint", so nothing about it is implicit:
//! the issuer string must match exactly, the signing keys are pinned by JWKS URI or by value,
//! only asymmetric algorithms are accepted, and both the clients that may present an assertion
//! and the scopes it may buy are allowlists. Everything defaults to the closed position.
use crate::database::{Cache, DB};
use crate::entity::jwk::{JWKS, JWKSPublicKey, JwkKeyPairAlg};
use chrono::Utc;
use hiqlite::macros::{FromRow, params};
use rauthy_common::is_hiqlite;
use rauthy_derive::FromPgRow;
use rauthy_error::{ErrorResponse, ErrorResponseType};
use serde::{Deserialize, Serialize};
use std::str::FromStr;
use tracing::debug;

/// Signature algorithms an assertion may be signed with.
///
/// Asymmetric only, and deliberately not configurable beyond this list: a shared-secret (HMAC)
/// assertion would mean Rauthy and the issuer hold the same key, so "the issuer asserted this"
/// could no longer be distinguished from "someone with our own secret asserted this".
///
/// This is the intersection of "asymmetric" and "what [`JWKSPublicKey::validate_token_signature`]
/// can actually verify", so it is exactly the set of signatures Rauthy can check: the RSA family,
/// Ed25519 under both its JOSE names (`EdDSA` and the RFC 9864 `Ed25519`), and the ML-DSA family.
/// There is no `ES256` here, because Rauthy's JWK layer does not implement the NIST curves at all
/// — [`JwkKeyPairAlg`] has no such variant, so an `ES256` issuer is refused at configuration time
/// rather than failing later at verification.
pub const ALLOWED_ALGS: [JwkKeyPairAlg; 8] = [
    JwkKeyPairAlg::RS256,
    JwkKeyPairAlg::RS384,
    JwkKeyPairAlg::RS512,
    JwkKeyPairAlg::EdDSA,
    JwkKeyPairAlg::Ed25519,
    JwkKeyPairAlg::MlDsa44,
    JwkKeyPairAlg::MlDsa65,
    JwkKeyPairAlg::MlDsa87,
];

/// How the assertion's `sub` is turned into a Rauthy user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubjectMode {
    /// `sub` is the Rauthy user id.
    UserId,
    /// `sub` is matched against a custom user attribute, e.g. an id carried over from a
    /// system that owned the users before Rauthy did.
    Attribute,
    /// `sub` is matched against the user's email.
    ///
    /// Off unless configured: an issuer that can assert arbitrary email addresses can claim any
    /// account whose address it guesses, so this mode trusts the issuer with the whole user
    /// base rather than with one identifier.
    Email,
}

impl SubjectMode {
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

impl FromStr for SubjectMode {
    type Err = ErrorResponse;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "user_id" => Ok(Self::UserId),
            "attribute" => Ok(Self::Attribute),
            "email" => Ok(Self::Email),
            _ => Err(ErrorResponse::new(
                ErrorResponseType::BadRequest,
                format!("invalid `subject_mode`: {value}"),
            )),
        }
    }
}

/// A trusted assertion issuer, in its stored shape.
///
/// The list-valued columns stay `String` here for the same reason `AuthProvider` keeps
/// `claim_mappings` as one: a row derive that parsed them would have to `unwrap()` on a corrupt
/// row. Parsing happens in the accessors below, where a failure is a returned error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, FromRow, FromPgRow)]
pub struct JwtBearerIssuer {
    pub id: String,
    /// The exact `iss` an assertion must carry. Compared byte for byte, never by prefix or
    /// host: a trailing-slash or sub-path difference is a different issuer.
    pub issuer: String,
    pub enabled: bool,
    /// Remote JWKS. Takes precedence over `jwks` when both are set, so key rotation at the
    /// issuer needs no Rauthy change.
    pub jwks_uri: Option<String>,
    /// Statically pinned JWKS, for an issuer that publishes no endpoint Rauthy can reach.
    pub jwks: Option<String>,
    /// CSV of [`JwkKeyPairAlg`] names.
    pub allowed_algs: String,
    /// CSV of client ids that may present an assertion from this issuer. Never empty.
    pub allowed_clients: String,
    /// CSV ceiling on what an assertion from this issuer can buy. Never empty.
    pub allowed_scopes: String,
    /// One of `user_id`, `attribute`, `email`.
    pub subject_mode: String,
    /// The custom user attribute `sub` is matched against in [`SubjectMode::Attribute`].
    pub subject_attribute: Option<String>,
    /// Accept an assertion whose subject resolves to no user.
    ///
    /// Dangerous and therefore explicit: it turns a failed subject lookup from a rejection into
    /// a client-only token, which hides issuer or migration mistakes instead of surfacing them.
    pub allow_any_subject: bool,
    /// Require `jti` and enforce single use. On by default, because without it a captured
    /// assertion is replayable until it expires.
    pub require_jti: bool,
    /// Maximum `exp - iat` an assertion may claim, in seconds.
    pub max_lifetime: i32,
    /// Clock skew allowance for `nbf`/`iat`/`exp`, in seconds.
    pub leeway: i32,
    pub created_at: i64,
    pub updated_at: i64,
}

impl JwtBearerIssuer {
    /// The algorithms this issuer may sign with.
    ///
    /// # Errors
    ///
    /// When a stored algorithm name is unknown or not asymmetric.
    pub fn algs(&self) -> Result<Vec<JwkKeyPairAlg>, ErrorResponse> {
        let mut out = Vec::with_capacity(2);
        for raw in self.allowed_algs.split(',').filter(|s| !s.is_empty()) {
            let alg = JwkKeyPairAlg::from_str(raw)?;
            if !ALLOWED_ALGS.contains(&alg) {
                return Err(ErrorResponse::new(
                    ErrorResponseType::Internal,
                    format!("`{raw}` is not allowed for assertions"),
                ));
            }
            out.push(alg);
        }
        if out.is_empty() {
            return Err(ErrorResponse::new(
                ErrorResponseType::Internal,
                "the issuer has no allowed signature algorithm",
            ));
        }
        Ok(out)
    }

    /// The pinned JWKS, when the issuer has one.
    ///
    /// # Errors
    ///
    /// When the stored JSON is not a JWKS.
    pub fn jwks_parsed(&self) -> Result<Option<JWKS>, ErrorResponse> {
        match &self.jwks {
            None => Ok(None),
            Some(json) => Ok(Some(serde_json::from_str(json)?)),
        }
    }

    /// How `sub` is resolved to a user.
    ///
    /// # Errors
    ///
    /// When the stored mode is unknown.
    pub fn mode(&self) -> Result<SubjectMode, ErrorResponse> {
        SubjectMode::from_str(&self.subject_mode)
    }

    /// Validates the configuration itself, before it is ever persisted.
    ///
    /// # Errors
    ///
    /// When a field would produce an issuer that cannot be evaluated safely: no keys, an empty
    /// allowlist, a symmetric algorithm, or an attribute mode without an attribute.
    pub fn validate_config(&self) -> Result<(), ErrorResponse> {
        if self.issuer.trim().is_empty() {
            return Err(ErrorResponse::new(
                ErrorResponseType::BadRequest,
                "`issuer` must not be empty",
            ));
        }
        if self.jwks_uri.is_none() && self.jwks.is_none() {
            return Err(ErrorResponse::new(
                ErrorResponseType::BadRequest,
                "either `jwks_uri` or `jwks` is required",
            ));
        }
        if let Some(uri) = &self.jwks_uri
            && !uri.starts_with("https://")
            && !uri.starts_with("http://")
        {
            return Err(ErrorResponse::new(
                ErrorResponseType::BadRequest,
                "`jwks_uri` must be an http(s) URL",
            ));
        }
        // Rejects an empty list, an unknown name and a symmetric algorithm in one place.
        self.algs()?;
        if let Some(jwks) = self.jwks_parsed()?
            && jwks.keys.is_empty()
        {
            return Err(ErrorResponse::new(
                ErrorResponseType::BadRequest,
                "`jwks` must contain at least one key",
            ));
        }
        if self.allowed_clients.split(',').all(|c| c.trim().is_empty()) {
            return Err(ErrorResponse::new(
                ErrorResponseType::BadRequest,
                "`allowed_clients` must not be empty",
            ));
        }
        if self.allowed_scopes.split(',').all(|s| s.trim().is_empty()) {
            return Err(ErrorResponse::new(
                ErrorResponseType::BadRequest,
                "`allowed_scopes` must not be empty",
            ));
        }
        if self.mode()? == SubjectMode::Attribute
            && self
                .subject_attribute
                .as_deref()
                .is_none_or(|a| a.trim().is_empty())
        {
            return Err(ErrorResponse::new(
                ErrorResponseType::BadRequest,
                "`subject_attribute` is required for `subject_mode = attribute`",
            ));
        }
        if self.max_lifetime < 1 {
            return Err(ErrorResponse::new(
                ErrorResponseType::BadRequest,
                "`max_lifetime` must be > 0",
            ));
        }
        if self.leeway < 0 {
            return Err(ErrorResponse::new(
                ErrorResponseType::BadRequest,
                "`leeway` must not be negative",
            ));
        }
        Ok(())
    }

    #[inline]
    #[must_use]
    pub fn allows_client(&self, client_id: &str) -> bool {
        self.allowed_clients.split(',').any(|c| c == client_id)
    }

    #[inline]
    #[must_use]
    pub fn allows_scope(&self, scope: &str) -> bool {
        self.allowed_scopes.split(',').any(|s| s == scope)
    }

    /// Resolves the signing key for a `kid`, from the remote JWKS or the pinned one.
    ///
    /// # Errors
    ///
    /// When the key cannot be found, or the issuer has no usable key material.
    pub async fn signing_key(&self, kid: Option<&str>) -> Result<JWKSPublicKey, ErrorResponse> {
        if let Some(uri) = &self.jwks_uri {
            let kid = kid.ok_or_else(|| {
                ErrorResponse::new(
                    ErrorResponseType::BadRequest,
                    "the assertion header must contain a `kid` for a JWKS-based issuer",
                )
            })?;
            return JWKSPublicKey::fetch_remote(uri, kid.to_string()).await;
        }

        let jwks = self.jwks_parsed()?.ok_or_else(|| {
            ErrorResponse::new(
                ErrorResponseType::Internal,
                "the issuer has neither `jwks_uri` nor `jwks`",
            )
        })?;
        // A single pinned key may be used without a `kid`; with several, the assertion has to
        // say which one, or a signature could be checked against the wrong key by luck.
        let key = match (kid, jwks.keys.len()) {
            (Some(kid), _) => jwks.keys.iter().find(|k| k.kid.as_deref() == Some(kid)),
            (None, 1) => jwks.keys.first(),
            (None, _) => {
                return Err(ErrorResponse::new(
                    ErrorResponseType::BadRequest,
                    "the assertion header must contain a `kid` when the issuer pins several keys",
                ));
            }
        };
        key.cloned().ok_or_else(|| {
            ErrorResponse::new(
                ErrorResponseType::BadRequest,
                "no matching key for the assertion's `kid`",
            )
        })
    }
}

// CRUD
impl JwtBearerIssuer {
    /// Builds an entity from an admin payload seed, minting the storage id.
    #[must_use]
    pub fn from_seed(
        seed: rauthy_api_types::jwt_bearer_issuers::rauthy_data_entity_shim::JwtBearerIssuerSeed,
    ) -> Self {
        Self {
            id: rauthy_common::utils::new_store_id(),
            issuer: seed.issuer,
            enabled: seed.enabled,
            jwks_uri: seed.jwks_uri,
            jwks: seed.jwks,
            allowed_algs: seed.allowed_algs,
            allowed_clients: seed.allowed_clients,
            allowed_scopes: seed.allowed_scopes,
            subject_mode: seed.subject_mode,
            subject_attribute: seed.subject_attribute,
            allow_any_subject: seed.allow_any_subject,
            require_jti: seed.require_jti,
            max_lifetime: seed.max_lifetime,
            leeway: seed.leeway,
            created_at: 0,
            updated_at: 0,
        }
    }

    /// Inserts a new trusted issuer.
    ///
    /// # Errors
    ///
    /// On invalid configuration, or when the `issuer` already exists.
    pub async fn create(mut slf: Self) -> Result<Self, ErrorResponse> {
        slf.validate_config()?;
        let now = Utc::now().timestamp();
        slf.created_at = now;
        slf.updated_at = now;

        let sql = r"
INSERT INTO jwt_bearer_issuers
(id, issuer, enabled, jwks_uri, jwks, allowed_algs, allowed_clients, allowed_scopes,
subject_mode, subject_attribute, allow_any_subject, require_jti, max_lifetime, leeway,
created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)";

        if is_hiqlite() {
            DB::hql()
                .execute(
                    sql,
                    params!(
                        slf.id.clone(),
                        slf.issuer.clone(),
                        slf.enabled,
                        slf.jwks_uri.clone(),
                        slf.jwks.clone(),
                        slf.allowed_algs.clone(),
                        slf.allowed_clients.clone(),
                        slf.allowed_scopes.clone(),
                        slf.subject_mode.clone(),
                        slf.subject_attribute.clone(),
                        slf.allow_any_subject,
                        slf.require_jti,
                        slf.max_lifetime,
                        slf.leeway,
                        slf.created_at,
                        slf.updated_at
                    ),
                )
                .await?;
        } else {
            DB::pg_execute(
                sql,
                &[
                    &slf.id,
                    &slf.issuer,
                    &slf.enabled,
                    &slf.jwks_uri,
                    &slf.jwks,
                    &slf.allowed_algs,
                    &slf.allowed_clients,
                    &slf.allowed_scopes,
                    &slf.subject_mode,
                    &slf.subject_attribute,
                    &slf.allow_any_subject,
                    &slf.require_jti,
                    &slf.max_lifetime,
                    &slf.leeway,
                    &slf.created_at,
                    &slf.updated_at,
                ],
            )
            .await?;
        }

        Self::cache_invalidate(&slf.issuer).await?;
        Ok(slf)
    }

    /// Looks a trusted issuer up by its exact `iss` value.
    ///
    /// # Errors
    ///
    /// [`ErrorResponseType::NotFound`] when no issuer matches.
    pub async fn find_by_issuer(issuer: &str) -> Result<Self, ErrorResponse> {
        let idx = Self::cache_idx(issuer);
        let client = DB::hql();
        if let Some(slf) = client.get(Cache::App, idx.clone()).await? {
            return Ok(slf);
        }

        let sql = "SELECT * FROM jwt_bearer_issuers WHERE issuer = $1";
        let slf: Self = if is_hiqlite() {
            DB::hql()
                .query_map_one(sql, params!(issuer.to_string()))
                .await?
        } else {
            DB::pg_query_one(sql, &[&issuer]).await?
        };

        client.put(Cache::App, idx, &slf, None).await?;
        Ok(slf)
    }

    /// All configured issuers, for the admin API.
    ///
    /// # Errors
    ///
    /// On a database error.
    pub async fn find_all() -> Result<Vec<Self>, ErrorResponse> {
        let sql = "SELECT * FROM jwt_bearer_issuers ORDER BY issuer ASC";
        let res = if is_hiqlite() {
            DB::hql().query_map(sql, params!()).await?
        } else {
            DB::pg_query(sql, &[], 4).await?
        };
        Ok(res)
    }

    /// Deletes a trusted issuer. Assertions from it stop being accepted immediately.
    ///
    /// # Errors
    ///
    /// On a database error.
    pub async fn delete(id: &str) -> Result<(), ErrorResponse> {
        let slf = {
            let sql = "SELECT * FROM jwt_bearer_issuers WHERE id = $1";
            let slf: Self = if is_hiqlite() {
                DB::hql()
                    .query_map_one(sql, params!(id.to_string()))
                    .await?
            } else {
                DB::pg_query_one(sql, &[&id]).await?
            };
            slf
        };

        let sql = "DELETE FROM jwt_bearer_issuers WHERE id = $1";
        if is_hiqlite() {
            DB::hql().execute(sql, params!(id.to_string())).await?;
        } else {
            DB::pg_execute(sql, &[&id]).await?;
        }

        Self::cache_invalidate(&slf.issuer).await?;
        Ok(())
    }

    #[inline]
    fn cache_idx(issuer: &str) -> String {
        format!("jwt_bearer_iss_{issuer}")
    }

    async fn cache_invalidate(issuer: &str) -> Result<(), ErrorResponse> {
        DB::hql()
            .delete(Cache::App, Self::cache_idx(issuer))
            .await?;
        Ok(())
    }
}

/// Single-use guard for assertion `jti`s.
///
/// The uniqueness is enforced by the table's primary key rather than by a read-then-write, so
/// two concurrent presentations of the same assertion cannot both pass: one `INSERT` wins and
/// the other violates the key. With Hiqlite that decision is made by the Raft leader, so it
/// holds across the whole cluster, not just inside one node.
pub struct JwtBearerReplay;

impl JwtBearerReplay {
    /// Records a `jti` as used, returning `false` when it was already present.
    ///
    /// # Errors
    ///
    /// On a database error other than the expected unique violation.
    pub async fn admit(issuer_id: &str, jti: &str, exp: i64) -> Result<bool, ErrorResponse> {
        // `ON CONFLICT DO NOTHING` makes the replay a *row count*, not an error: the insert
        // either creates the row (1) or finds it already there (0). Reading the outcome from
        // the count instead of parsing a driver's unique-violation message keeps the check
        // identical on SQLite and Postgres, and a real database failure stays an error
        // instead of being mistaken for a replay.
        let sql = "INSERT INTO jwt_bearer_replay (issuer_id, jti, exp) VALUES ($1, $2, $3) \
                   ON CONFLICT (issuer_id, jti) DO NOTHING";
        let rows = if is_hiqlite() {
            DB::hql()
                .execute(sql, params!(issuer_id.to_string(), jti.to_string(), exp))
                .await?
        } else {
            DB::pg_execute(sql, &[&issuer_id, &jti, &exp]).await?
        };

        if rows == 0 {
            debug!(issuer_id, "jwt-bearer assertion `jti` replay rejected");
            return Ok(false);
        }
        Ok(true)
    }

    /// Drops records whose assertion has expired: after `exp` a replay is refused by the
    /// expiry check itself, so the row has no job left.
    ///
    /// # Errors
    ///
    /// On a database error.
    pub async fn cleanup() -> Result<(), ErrorResponse> {
        let now = Utc::now().timestamp();
        let sql = "DELETE FROM jwt_bearer_replay WHERE exp < $1";
        if is_hiqlite() {
            DB::hql().execute(sql, params!(now)).await?;
        } else {
            DB::pg_execute(sql, &[&now]).await?;
        }
        Ok(())
    }
}

impl From<JwtBearerIssuer> for rauthy_api_types::jwt_bearer_issuers::JwtBearerIssuerResponse {
    fn from(value: JwtBearerIssuer) -> Self {
        let csv = |v: &str| {
            v.split(',')
                .filter(|p| !p.is_empty())
                .map(String::from)
                .collect::<Vec<_>>()
        };
        Self {
            allowed_algs: csv(&value.allowed_algs),
            allowed_clients: csv(&value.allowed_clients),
            allowed_scopes: csv(&value.allowed_scopes),
            id: value.id,
            issuer: value.issuer,
            enabled: value.enabled,
            jwks_uri: value.jwks_uri,
            jwks: value.jwks,
            subject_mode: value.subject_mode,
            subject_attribute: value.subject_attribute,
            allow_any_subject: value.allow_any_subject,
            require_jti: value.require_jti,
            max_lifetime: value.max_lifetime,
            leeway: value.leeway,
            created_at: value.created_at,
            updated_at: value.updated_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issuer() -> JwtBearerIssuer {
        JwtBearerIssuer {
            id: "i1".to_string(),
            issuer: "https://idp.local/".to_string(),
            enabled: true,
            jwks_uri: Some("https://idp.local/jwks".to_string()),
            jwks: None,
            allowed_algs: "RS256".to_string(),
            allowed_clients: "bff".to_string(),
            allowed_scopes: "openid,email".to_string(),
            subject_mode: "user_id".to_string(),
            subject_attribute: None,
            allow_any_subject: false,
            require_jti: true,
            max_lifetime: 300,
            leeway: 60,
            created_at: 1,
            updated_at: 1,
        }
    }

    #[test]
    fn the_allowed_algs_are_exactly_the_verifiable_asymmetric_ones() {
        // The allowlist must not promise an algorithm the JWK layer cannot verify, and must not
        // silently omit one it can: both would only show up as a confusing runtime failure.
        // Pinned as a set, so adding a `JwkKeyPairAlg` variant forces a decision here.
        assert_eq!(
            ALLOWED_ALGS,
            [
                JwkKeyPairAlg::RS256,
                JwkKeyPairAlg::RS384,
                JwkKeyPairAlg::RS512,
                JwkKeyPairAlg::EdDSA,
                JwkKeyPairAlg::Ed25519,
                JwkKeyPairAlg::MlDsa44,
                JwkKeyPairAlg::MlDsa65,
                JwkKeyPairAlg::MlDsa87,
            ]
        );
        // `ES256` is the notable absence: there is no such `JwkKeyPairAlg` variant at all, so
        // it cannot be allowlisted even by accident. Same for the symmetric family.
        assert!(JwkKeyPairAlg::from_str("ES256").is_err());
        assert!(JwkKeyPairAlg::from_str("HS256").is_err());

        let mut slf = issuer();
        for alg in ["RS256", "RS384", "RS512", "EdDSA", "Ed25519", "ML-DSA-44"] {
            slf.allowed_algs = alg.to_string();
            assert!(slf.algs().is_ok(), "{alg} must be configurable");
        }
        // A symmetric or unknown name never parses into an allowed algorithm.
        for alg in ["HS256", "ES256", "none", "RS255"] {
            slf.allowed_algs = alg.to_string();
            assert!(slf.algs().is_err(), "{alg} must not be configurable");
        }
        // An empty allowlist is not "allow everything".
        slf.allowed_algs = String::new();
        assert!(slf.algs().is_err());
    }

    #[test]
    fn a_config_that_cannot_be_evaluated_safely_is_refused() {
        assert!(issuer().validate_config().is_ok());

        // No key material at all: nothing could ever be verified.
        let mut slf = issuer();
        slf.jwks_uri = None;
        assert!(slf.validate_config().is_err());

        // A non-http(s) JWKS location.
        let mut slf = issuer();
        slf.jwks_uri = Some("file:///etc/passwd".to_string());
        assert!(slf.validate_config().is_err());

        // Empty allowlists would widen, not narrow.
        for empty in ["allowed_clients", "allowed_scopes"] {
            let mut slf = issuer();
            match empty {
                "allowed_clients" => slf.allowed_clients = String::new(),
                _ => slf.allowed_scopes = String::new(),
            }
            assert!(slf.validate_config().is_err(), "empty {empty}");
        }

        // Attribute mode without the attribute it resolves against.
        let mut slf = issuer();
        slf.subject_mode = "attribute".to_string();
        assert!(slf.validate_config().is_err());
        slf.subject_attribute = Some("  ".to_string());
        assert!(slf.validate_config().is_err());
        slf.subject_attribute = Some("ext_id".to_string());
        assert!(slf.validate_config().is_ok());

        // A zero or negative lifetime, and a negative leeway, are nonsense bounds.
        let mut slf = issuer();
        slf.max_lifetime = 0;
        assert!(slf.validate_config().is_err());
        let mut slf = issuer();
        slf.leeway = -1;
        assert!(slf.validate_config().is_err());

        // An unknown subject mode cannot be evaluated.
        let mut slf = issuer();
        slf.subject_mode = "whatever".to_string();
        assert!(slf.validate_config().is_err());
    }

    #[test]
    fn the_allowlists_match_whole_entries_only() {
        let slf = issuer();
        assert!(slf.allows_client("bff"));
        // A prefix or substring must never pass, or the CSV would leak authority.
        assert!(!slf.allows_client("bf"));
        assert!(!slf.allows_client("bffx"));
        assert!(!slf.allows_client(""));

        assert!(slf.allows_scope("openid"));
        assert!(slf.allows_scope("email"));
        assert!(!slf.allows_scope("profile"));
        assert!(!slf.allows_scope("openid,email"));
        assert!(!slf.allows_scope("open"));
    }

    #[test]
    fn a_pinned_jwks_needs_a_kid_as_soon_as_it_holds_several_keys() {
        let one = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"a","x":"AA"}]}"#;
        let two = r#"{"keys":[
            {"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"a","x":"AA"},
            {"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"b","x":"BB"}
        ]}"#;

        let mut slf = issuer();
        slf.jwks_uri = None;
        slf.allowed_algs = "EdDSA".to_string();
        slf.jwks = Some(one.to_string());
        assert!(slf.validate_config().is_ok());
        assert!(slf.jwks_parsed().unwrap().is_some());

        // An empty JWKS is not a usable issuer.
        slf.jwks = Some(r#"{"keys":[]}"#.to_string());
        assert!(slf.validate_config().is_err());

        // Garbage is a configuration error, not a panic.
        slf.jwks = Some("not json".to_string());
        assert!(slf.jwks_parsed().is_err());

        slf.jwks = Some(two.to_string());
        assert!(slf.validate_config().is_ok());
        assert_eq!(slf.jwks_parsed().unwrap().unwrap().keys.len(), 2);
    }

    #[test]
    fn the_subject_mode_round_trips_through_its_stored_name() {
        for mode in [
            SubjectMode::UserId,
            SubjectMode::Attribute,
            SubjectMode::Email,
        ] {
            assert_eq!(SubjectMode::from_str(mode.as_str()).unwrap(), mode);
        }
        assert!(SubjectMode::from_str("user-id").is_err());
        assert!(SubjectMode::from_str("").is_err());
    }
}
