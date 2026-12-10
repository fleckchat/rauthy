//! RFC 7523 §2.1: the JWT assertion authorization grant.
//!
//! A client presents an `assertion` — a JWT signed by an issuer Rauthy has been configured to
//! trust — and receives a token for the user that assertion names. There is no redirect and no
//! user interaction, which is exactly why every part of it is an allowlist: the issuer, its
//! signing algorithms, the clients that may present its assertions, and the scopes those
//! assertions may buy are all admin-configured and closed by default.
//!
//! The grant does not authenticate the *client* — the regular client authentication does that,
//! and a confidential client is required. The assertion authenticates the *user*, so the
//! security of this flow rests on three things: the signature, the exact issuer match, and the
//! single-use `jti`.
use crate::token_set::{
    AuthCodeFlow, AuthTime, ConsentCheck, DeviceCodeFlow, DpopFingerprint, TokenScopes, TokenSet,
};
use actix_web::HttpRequest;
use actix_web::http::header::{HeaderName, HeaderValue};
use chrono::Utc;
use rauthy_api_types::oidc::{GrantType, TokenRequest};
use rauthy_common::constants::HEADER_DPOP_NONCE;
use rauthy_data::entity::clients::Client;
use rauthy_data::entity::dpop_proof::DPoPProof;
use rauthy_data::entity::jwk::JwkKeyPairAlg;
use rauthy_data::entity::jwt_bearer_issuers::{JwtBearerIssuer, JwtBearerReplay, SubjectMode};
use rauthy_data::entity::scopes::Scope;
use rauthy_data::entity::user_attr::UserAttrValueEntity;
use rauthy_data::entity::users::User;
use rauthy_data::events::event::Event;
use rauthy_data::rauthy_config::RauthyConfig;
use rauthy_error::{ErrorResponse, ErrorResponseType};
use rauthy_jwt::claims::JwtTokenType;
use serde::Deserialize;
use std::str::FromStr;
use tracing::{debug, warn};

/// The parts of an assertion Rauthy evaluates.
///
/// Deliberately not Rauthy's own claim type: this token was minted elsewhere, so it carries
/// only what RFC 7523 requires plus the optional timing claims. `aud` accepts both a string and
/// an array, because both are valid JWT and issuers differ.
#[derive(Debug, Deserialize)]
struct Assertion {
    iss: String,
    sub: Option<String>,
    #[serde(default)]
    aud: Audience,
    exp: Option<i64>,
    nbf: Option<i64>,
    iat: Option<i64>,
    jti: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
    #[default]
    None,
}

impl Audience {
    fn contains(&self, expected: &str) -> bool {
        match self {
            Self::One(aud) => aud == expected,
            Self::Many(auds) => auds.iter().any(|a| a == expected),
            Self::None => false,
        }
    }

    /// Whether any audience names this server, under either spelling of the issuer URL or the
    /// token endpoint. Kept as one function so the accepted set is stated once.
    fn names_self(&self, issuer: &str, issuer_no_slash: &str, token_endpoint: &str) -> bool {
        self.contains(issuer) || self.contains(issuer_no_slash) || self.contains(token_endpoint)
    }

    fn is_empty(&self) -> bool {
        match self {
            Self::One(aud) => aud.is_empty(),
            Self::Many(auds) => auds.is_empty(),
            Self::None => true,
        }
    }
}

/// The JOSE header of the assertion.
#[derive(Debug, Deserialize)]
struct AssertionHeader {
    alg: String,
    kid: Option<String>,
    typ: Option<String>,
}

/// RFC 7523 JWT bearer grant.
#[tracing::instrument(skip_all, fields(client_id = req_data.client_id))]
pub async fn grant_type_jwt_bearer(
    req: HttpRequest,
    req_data: TokenRequest,
) -> Result<(TokenSet, Vec<(HeaderName, HeaderValue)>), ErrorResponse> {
    // Client authentication first: an unauthenticated caller must never reach assertion
    // parsing, so a malformed-token error can't be used to probe which issuers exist.
    let (client_id, client_secret) = req_data.try_get_client_id_secret(&req)?;
    let client = Client::find(client_id).await?;

    // A dynamic client manages its own metadata, so it could opt itself into a grant that
    // asserts user identities. Refused for the same reason as for the token exchange.
    if client.is_dynamic() {
        return Err(ErrorResponse::new(
            ErrorResponseType::BadRequest,
            "the jwt-bearer grant is not allowed for dynamic clients",
        ));
    }
    client.validate_enabled()?;
    if !client.confidential {
        return Err(ErrorResponse::new(
            ErrorResponseType::BadRequest,
            "the jwt-bearer grant is allowed for confidential clients only",
        ));
    }
    let secret = client_secret.ok_or_else(|| {
        ErrorResponse::new(ErrorResponseType::BadRequest, "'client_secret' is missing")
    })?;
    client.validate_secret(secret, &req).await?;
    // Deny-by-default, like every extended grant: the URN has to be in `flows_enabled`.
    client.validate_flow(GrantType::JwtBearer)?;
    let header_origin = client.get_validated_origin_header(&req)?;

    let mut headers = Vec::new();
    let dpop_fingerprint =
        if let Some(proof) = DPoPProof::opt_validated_from(&req, &header_origin).await? {
            if let Some(nonce) = &proof.claims.nonce {
                headers.push((
                    HeaderName::from_str(HEADER_DPOP_NONCE).unwrap(),
                    HeaderValue::from_str(nonce)?,
                ));
            }
            Some(DpopFingerprint(proof.jwk_fingerprint()?))
        } else {
            None
        };

    let assertion_raw = req_data.assertion.as_deref().ok_or_else(|| {
        ErrorResponse::new(ErrorResponseType::InvalidRequest, "'assertion' is missing")
    })?;

    // Parse before verifying: the `iss` decides which keys to verify against, so the claims are
    // read first and trusted only after the signature check below.
    let (header, claims) = decode_unverified(assertion_raw)?;

    let issuer = JwtBearerIssuer::find_by_issuer(&claims.iss)
        .await
        .map_err(|err| {
            if err.error == ErrorResponseType::NotFound {
                warn!(iss = %claims.iss, "jwt-bearer assertion from an untrusted issuer");
                // Deliberately not "unknown issuer": a client must not learn which issuers are
                // configured by comparing error messages.
                ErrorResponse::new(ErrorResponseType::InvalidGrant, "invalid 'assertion'")
            } else {
                err
            }
        })?;
    if !issuer.enabled {
        return Err(ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "invalid 'assertion'",
        ));
    }
    if !issuer.allows_client(&client.id) {
        warn!(
            client_id = %client.id, iss = %issuer.issuer,
            "client is not allowed to present assertions from this issuer"
        );
        return Err(ErrorResponse::new(
            ErrorResponseType::Unauthorized,
            "this client may not present assertions from this issuer",
        ));
    }

    // `typ` is optional in RFC 7523, but when present it must not claim to be something else.
    if let Some(typ) = &header.typ
        && !typ.eq_ignore_ascii_case("JWT")
    {
        return Err(ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' header 'typ' must be 'JWT'",
        ));
    }

    // The algorithm comes from the header, so it is attacker-controlled: it is checked against
    // the issuer's allowlist *before* a key is fetched, which is what stops `none` and any
    // symmetric algorithm from ever reaching verification.
    let alg = JwkKeyPairAlg::from_str(&header.alg).map_err(|_| {
        ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            format!("unsupported 'assertion' algorithm: {}", header.alg),
        )
    })?;
    if !issuer.algs()?.iter().any(|a| same_alg(*a, alg)) {
        warn!(
            iss = %issuer.issuer, alg = %header.alg,
            "jwt-bearer assertion signed with a non-allowed algorithm"
        );
        return Err(ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' algorithm is not allowed for this issuer",
        ));
    }

    let key = issuer.signing_key(header.kid.as_deref()).await?;
    // The key must be for the very algorithm the header claims, or the allowlist check above
    // would be meaningless: an attacker could name an allowed `alg` and have the signature
    // verified by whatever key the `kid` happens to point at.
    if !same_alg(*key.alg()?, alg) {
        return Err(ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' algorithm does not match its signing key",
        ));
    }
    let mut buf = Vec::with_capacity(512);
    key.validate_token_signature(assertion_raw, &mut buf)
        .map_err(|_| {
            warn!(iss = %issuer.issuer, "jwt-bearer assertion signature validation failed");
            ErrorResponse::new(
                ErrorResponseType::InvalidGrant,
                "invalid 'assertion' signature",
            )
        })?;

    // Everything from here on is a validated claim.

    // RFC 7523 §3 (3): the assertion must be addressed to this authorization server. Rauthy
    // accepts its issuer URL or its token endpoint, which are the two values an issuer would
    // reasonably use, and nothing else: a missing or foreign `aud` means the assertion was
    // minted for someone else and could be forwarded here.
    // `issuer` is configured with a trailing slash; an issuer writing `aud` by hand will just
    // as often omit it, and both name the same server. The token endpoint is accepted too,
    // which is what RFC 7523 §3 (3) suggests for an assertion aimed at the token endpoint.
    let iss_self = &RauthyConfig::get().issuer;
    let iss_no_slash = iss_self.trim_end_matches('/');
    // Built exactly like `WellKnown::new` builds `token_endpoint`, so the value accepted here
    // is the one discovery advertises. `issuer` always carries its trailing slash.
    let token_endpoint = format!("{iss_self}oidc/token");
    if claims.aud.is_empty() {
        return Err(ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' is missing 'aud'",
        ));
    }
    if !claims
        .aud
        .names_self(iss_self, iss_no_slash, &token_endpoint)
    {
        warn!(iss = %issuer.issuer, "jwt-bearer assertion 'aud' does not name this server");
        return Err(ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' 'aud' does not name this authorization server",
        ));
    }

    let now = Utc::now().timestamp();
    let leeway = i64::from(issuer.leeway);

    // RFC 7523 §3 (4): `exp` is required, and an expired assertion is rejected.
    let exp = claims.exp.ok_or_else(|| {
        ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' is missing 'exp'",
        )
    })?;
    // Every timestamp below comes from the assertion, so it is attacker-controlled and may be
    // any `i64` - including the extremes. All arithmetic is therefore saturating: a bogus value
    // must produce a rejection, never an overflow panic or a wrapped comparison that passes.
    if exp <= now.saturating_sub(leeway) {
        return Err(ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' has expired",
        ));
    }
    if let Some(nbf) = claims.nbf
        && nbf > now.saturating_add(leeway)
    {
        return Err(ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' is not yet valid",
        ));
    }
    if let Some(iat) = claims.iat
        && iat > now.saturating_add(leeway)
    {
        return Err(ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' 'iat' is in the future",
        ));
    }
    // A long-lived assertion is a bearer credential for the user's identity, so its lifetime is
    // capped per issuer. Measured from `iat` when given, otherwise from now, which is the
    // stricter reading when an issuer omits it.
    let issued = claims.iat.unwrap_or(now);
    // An assertion that expires before it was issued is nonsense, and without this check it
    // would sail through the ceiling below on a negative difference.
    if exp < issued {
        return Err(ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' 'exp' is before its 'iat'",
        ));
    }
    if exp.saturating_sub(issued) > i64::from(issuer.max_lifetime) {
        warn!(
            iss = %issuer.issuer,
            "jwt-bearer assertion lifetime exceeds the configured maximum"
        );
        return Err(ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' lifetime exceeds the maximum allowed for this issuer",
        ));
    }

    // `jti` is required here, but it is *claimed* further down, right before the token is
    // issued. Claiming it at this point would mean a request that is rejected afterwards -
    // a scope the issuer may not buy, a disabled user - had still spent the issuer's
    // single-use credential, and the client could not retry with a corrected request.
    let jti = if issuer.require_jti {
        Some(claims.jti.as_deref().ok_or_else(|| {
            ErrorResponse::new(
                ErrorResponseType::InvalidGrant,
                "the 'assertion' is missing 'jti'",
            )
        })?)
    } else {
        None
    };

    // RFC 7523 §3 (2): `sub` is REQUIRED. This is checked before resolution and independently
    // of `allow_any_subject`, which widens *which subjects resolve to a user* - not whether an
    // assertion may name nobody at all. An assertion without a subject is malformed, and
    // accepting it would turn a missing claim into a client-only token.
    let Some(sub) = claims.sub.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Err(ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' is missing 'sub'",
        ));
    };

    // Subject resolution. Which identifier `sub` is depends on the issuer's configured mode,
    // because an issuer that predates Rauthy will not know Rauthy's user ids.
    let user = resolve_user(&issuer, sub).await?;
    let user = match (user, issuer.allow_any_subject) {
        (Some(user), _) => Some(user),
        // Explicitly configured: the assertion is accepted without a user, and the resulting
        // token represents the client only.
        (None, true) => {
            debug!(
                iss = %issuer.issuer,
                "jwt-bearer assertion subject resolved to no user, allowed by configuration"
            );
            None
        }
        (None, false) => {
            return Err(ErrorResponse::new(
                ErrorResponseType::InvalidGrant,
                "the 'assertion' subject does not resolve to a known user",
            ));
        }
    };
    if let Some(user) = &user {
        user.check_enabled()?;
        user.check_expired()?;
        client.validate_user_groups(user)?;
    }

    // Scopes are bounded twice: by what the client may ask for at all, and by what this issuer
    // is trusted to buy. The result is the intersection, never a union.
    let matrix_enabled = RauthyConfig::get().vars.matrix.msc3861_enable;
    let client_allows = |s: &str| {
        client.default_scopes.split(',').any(|d| d == s)
            || client
                .scopes
                .split(',')
                .any(|allowed| Scope::matches(allowed, s, matrix_enabled))
    };
    let scope = match req_data.scope.as_deref() {
        Some(requested) => {
            let mut granted = Vec::with_capacity(2);
            for s in requested.split_whitespace() {
                if !client_allows(s) {
                    return Err(ErrorResponse::new(
                        ErrorResponseType::BadRequest,
                        format!("the requested scope '{s}' is not allowed for this client"),
                    ));
                }
                if !issuer.allows_scope(s) {
                    return Err(ErrorResponse::new(
                        ErrorResponseType::BadRequest,
                        format!("the requested scope '{s}' is not allowed for this issuer"),
                    ));
                }
                granted.push(s);
            }
            granted.join(" ")
        }
        // Without an explicit request the client's defaults apply, still filtered by the
        // issuer's allowance so an issuer can never widen what a client gets by default.
        None => client
            .default_scopes
            .split(',')
            .filter(|s| !s.is_empty() && issuer.allows_scope(s))
            .collect::<Vec<_>>()
            .join(" "),
    };

    // Everything deterministic about this request has now been accepted, so the assertion is
    // claimed. The insert *is* the check: a second presentation of the same `jti` loses the
    // primary-key race, including when both arrive at the same instant on different nodes.
    // Stored with the leeway added, because the assertion stays acceptable until `exp + leeway`
    // and the row has to outlive every window in which it could still be replayed.
    if let Some(jti) = jti
        && !JwtBearerReplay::admit(&issuer.id, jti, exp.saturating_add(leeway)).await?
    {
        warn!(iss = %issuer.issuer, "jwt-bearer assertion replay rejected");
        return Err(ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "this 'assertion' has already been used",
        ));
    }

    // An empty intersection must stay empty, not fall back to the client's defaults.
    let token_scopes = Some(TokenScopes::new(scope.as_str()));

    // `allow_any_subject` was set and the subject named nobody: the result represents the
    // client alone, so there is no identity to put in an `id_token` and nothing a refresh token
    // could refresh on a user's behalf. Only the scope ceiling computed above applies.
    let Some(user) = user else {
        let lifetime = i64::from(client.access_token_lifetime);
        let (_jti, access_token) = TokenSet::build_access_token(
            None,
            &client,
            dpop_fingerprint.clone(),
            lifetime,
            TokenScopes::new(scope.as_str()),
            None,
            None,
            None,
            None,
            DeviceCodeFlow::No,
        )
        .await?;

        if RauthyConfig::get().vars.events.generate_token_issued {
            Event::token_issued(GrantType::JwtBearer.as_str(), &client.id, None)
                .send()
                .await?;
        }

        let ts = TokenSet {
            access_token,
            token_type: if dpop_fingerprint.is_some() {
                JwtTokenType::DPoP
            } else {
                JwtTokenType::Bearer
            },
            id_token: None,
            expires_in: client.access_token_lifetime,
            refresh_token: None,
            scope: Some(scope),
            issued_token_type: None,
        };
        return Ok((ts, headers));
    };

    // From here the regular user token path does the work, so an `openid` scope yields an
    // `id_token`, custom attributes are mapped exactly as in the auth-code flow, and a refresh
    // token is issued when the client is configured for one. The assertion replaces the login,
    // not the token shape.
    let ts = TokenSet::from_user(
        &user,
        &client,
        AuthTime::now(),
        dpop_fingerprint,
        None,
        token_scopes,
        None,
        None,
        AuthCodeFlow::No,
        DeviceCodeFlow::No,
        // There is no browser to show a consent screen to; the trust is the admin's issuer
        // configuration, which is what consent would otherwise establish.
        ConsentCheck::Exempt,
    )
    .await?;

    if RauthyConfig::get().vars.events.generate_token_issued {
        Event::token_issued(
            GrantType::JwtBearer.as_str(),
            &client.id,
            Some(user.email.as_str()),
        )
        .send()
        .await?;
    }

    Ok((ts, headers))
}

/// Whether two algorithm names denote the same signature algorithm.
///
/// `EdDSA` and `Ed25519` are two JOSE names for one thing: the latter is the specific
/// registration from RFC 9864, and Rauthy's own JWK layer verifies both with the same code. An
/// issuer allowlisting one spelling therefore allows an assertion using the other, and a key
/// published under one spelling may sign an assertion naming the other. Any other pair is a
/// genuinely different algorithm and must not be treated as equal.
#[inline]
fn same_alg(a: JwkKeyPairAlg, b: JwkKeyPairAlg) -> bool {
    matches!(
        (a, b),
        (
            JwkKeyPairAlg::EdDSA | JwkKeyPairAlg::Ed25519,
            JwkKeyPairAlg::EdDSA | JwkKeyPairAlg::Ed25519
        )
    ) || a == b
}

/// Splits and decodes the assertion without verifying it.
///
/// Everything this returns is untrusted until the signature has been checked by the caller.
fn decode_unverified(assertion: &str) -> Result<(AssertionHeader, Assertion), ErrorResponse> {
    let mut parts = assertion.split('.');
    let (Some(header_b64), Some(claims_b64), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' is not a JWT",
        ));
    };

    let header_raw = base64_url_no_pad_decode(header_b64)?;
    let header: AssertionHeader = serde_json::from_slice(&header_raw).map_err(|_| {
        ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' header is malformed",
        )
    })?;

    let claims_raw = base64_url_no_pad_decode(claims_b64)?;
    let claims: Assertion = serde_json::from_slice(&claims_raw).map_err(|_| {
        ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' payload is malformed",
        )
    })?;

    Ok((header, claims))
}

fn base64_url_no_pad_decode(value: &str) -> Result<Vec<u8>, ErrorResponse> {
    rauthy_common::utils::base64_url_no_pad_decode(value).map_err(|_| {
        ErrorResponse::new(
            ErrorResponseType::InvalidGrant,
            "the 'assertion' is not valid base64url",
        )
    })
}

/// Maps the assertion's `sub` onto a Rauthy user according to the issuer's configured mode.
///
/// `sub` is guaranteed non-empty by the caller, which rejects a missing one outright. `Ok(None)`
/// here therefore means "this subject named no known user", never "there was no subject".
async fn resolve_user(issuer: &JwtBearerIssuer, sub: &str) -> Result<Option<User>, ErrorResponse> {
    let found = match issuer.mode()? {
        SubjectMode::UserId => opt_user(User::find(sub.to_string()).await)?,
        SubjectMode::Email => opt_user(User::find_by_email(sub.to_string()).await)?,
        SubjectMode::Attribute => {
            let attr = issuer.subject_attribute.as_deref().ok_or_else(|| {
                ErrorResponse::new(
                    ErrorResponseType::Internal,
                    "the issuer has no `subject_attribute` configured",
                )
            })?;
            let ids = UserAttrValueEntity::find_user_ids_by_value(attr, sub).await?;
            // Ambiguity is a configuration error, not a login: picking one of several users
            // would hand an assertion to an account its issuer never named.
            if ids.len() > 1 {
                warn!(
                    iss = %issuer.issuer, attr,
                    "jwt-bearer assertion subject matches several users"
                );
                return Err(ErrorResponse::new(
                    ErrorResponseType::InvalidGrant,
                    "the 'assertion' subject is ambiguous",
                ));
            }
            match ids.into_iter().next() {
                Some(id) => opt_user(User::find(id).await)?,
                None => None,
            }
        }
    };
    Ok(found)
}

/// Turns the expected `NotFound` into `None` while keeping every other error fatal: a database
/// failure must not be read as "no such user" and silently continue.
fn opt_user(res: Result<User, ErrorResponse>) -> Result<Option<User>, ErrorResponse> {
    match res {
        Ok(user) => Ok(Some(user)),
        Err(err) if err.error == ErrorResponseType::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audience_accepts_string_and_array_and_rejects_absence() {
        // Both JWT spellings of `aud` are valid, and an issuer may use either.
        let one: Audience = serde_json::from_str(r#""https://rauthy.local/auth/v1""#).unwrap();
        assert!(one.contains("https://rauthy.local/auth/v1"));
        assert!(!one.contains("https://other.local"));
        assert!(!one.is_empty());

        let many: Audience =
            serde_json::from_str(r#"["https://other.local","https://rauthy.local/auth/v1"]"#)
                .unwrap();
        assert!(many.contains("https://rauthy.local/auth/v1"));
        assert!(!many.contains("https://nope.local"));

        // An absent or empty `aud` must never satisfy the check: that is the difference
        // between an assertion minted for this server and one that merely reached it.
        let none = Audience::None;
        assert!(none.is_empty());
        assert!(!none.contains("https://rauthy.local/auth/v1"));
        let empty: Audience = serde_json::from_str("[]").unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn the_audience_accepts_either_issuer_spelling_and_the_token_endpoint() {
        let iss = "http://localhost:8081/auth/v1/";
        let no_slash = "http://localhost:8081/auth/v1";
        let te = "http://localhost:8081/auth/v1/oidc/token";

        for aud in [iss, no_slash, te] {
            let parsed: Audience = serde_json::from_str(&format!("\"{aud}\"")).unwrap();
            assert!(
                parsed.names_self(iss, no_slash, te),
                "{aud} must be accepted"
            );
        }
        // A different server, and a prefix of ours, must not pass.
        for aud in [
            "http://localhost:8081/auth",
            "http://localhost:8082/auth/v1/",
            "https://evil.example.com/auth/v1/",
        ] {
            let parsed: Audience = serde_json::from_str(&format!("\"{aud}\"")).unwrap();
            assert!(
                !parsed.names_self(iss, no_slash, te),
                "{aud} must be refused"
            );
        }
    }

    #[test]
    fn the_two_ed25519_spellings_are_one_algorithm_and_nothing_else_is() {
        // RFC 9864 registered `Ed25519` for what JOSE already had as `EdDSA`, and Rauthy
        // verifies both with the same code. An issuer allowlisting one must accept the other,
        // or a key published under the newer name could not be used at all.
        for (a, b) in [
            (JwkKeyPairAlg::EdDSA, JwkKeyPairAlg::Ed25519),
            (JwkKeyPairAlg::Ed25519, JwkKeyPairAlg::EdDSA),
            (JwkKeyPairAlg::EdDSA, JwkKeyPairAlg::EdDSA),
            (JwkKeyPairAlg::RS256, JwkKeyPairAlg::RS256),
            (JwkKeyPairAlg::MlDsa44, JwkKeyPairAlg::MlDsa44),
        ] {
            assert!(same_alg(a, b), "{a:?} and {b:?} are the same algorithm");
        }

        // Everything else stays distinct: this is the check that keeps the issuer's allowlist
        // meaningful, so a wrong pair being "equal" here would be a signature-confusion bug.
        for (a, b) in [
            (JwkKeyPairAlg::RS256, JwkKeyPairAlg::RS384),
            (JwkKeyPairAlg::RS256, JwkKeyPairAlg::RS512),
            (JwkKeyPairAlg::RS256, JwkKeyPairAlg::EdDSA),
            (JwkKeyPairAlg::EdDSA, JwkKeyPairAlg::MlDsa44),
            (JwkKeyPairAlg::Ed25519, JwkKeyPairAlg::RS256),
            (JwkKeyPairAlg::MlDsa44, JwkKeyPairAlg::MlDsa65),
        ] {
            assert!(!same_alg(a, b), "{a:?} and {b:?} must not be equal");
        }
    }

    #[test]
    fn a_non_jwt_assertion_is_rejected_before_any_lookup() {
        for bad in [
            "",
            "not-a-jwt",
            "only.two",
            "a.b.c.d",
            "!!!.!!!.!!!",
            "eyJhbGciOiJSUzI1NiJ9.bm90LWpzb24.sig",
        ] {
            assert!(decode_unverified(bad).is_err(), "{bad} must not decode");
        }
    }

    #[test]
    fn a_well_formed_assertion_decodes_its_header_and_claims() {
        // {"alg":"RS256","kid":"k1","typ":"JWT"} / {"iss":"https://idp.local","sub":"u-1",
        // "aud":"https://rauthy.local/auth/v1","exp":2000000000,"jti":"j-1"}
        let assertion = concat!(
            "eyJhbGciOiJSUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiSldUIn0",
            ".eyJpc3MiOiJodHRwczovL2lkcC5sb2NhbCIsInN1YiI6InUtMSIsImF1ZCI6Imh0dHBzOi8vcmF1dGh5",
            "LmxvY2FsL2F1dGgvdjEiLCJleHAiOjIwMDAwMDAwMDAsImp0aSI6ImotMSJ9",
            ".c2lnbmF0dXJl"
        );
        let (header, claims) = decode_unverified(assertion).unwrap();
        assert_eq!(header.alg, "RS256");
        assert_eq!(header.kid.as_deref(), Some("k1"));
        assert_eq!(header.typ.as_deref(), Some("JWT"));
        assert_eq!(claims.iss, "https://idp.local");
        assert_eq!(claims.sub.as_deref(), Some("u-1"));
        assert_eq!(claims.exp, Some(2_000_000_000));
        assert_eq!(claims.jti.as_deref(), Some("j-1"));
        assert!(claims.aud.contains("https://rauthy.local/auth/v1"));
    }
}
