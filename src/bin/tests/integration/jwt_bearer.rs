//! RFC 7523 `jwt-bearer` grant.
//!
//! The assertions here are signed with a locally generated Ed25519 key that is pinned into the
//! trusted issuer as a static JWKS, so the tests need no second identity provider and no
//! network: everything the grant validates is decided by values this module controls.
use crate::common::{
    TestUser, USER_PASSWORD, create_client, delete_client, delete_user, get_auth_headers,
    get_backend_url, put_client, rotate_client_secret,
};
use crate::expect_status;
use chrono::Utc;
use ed25519_compact::{KeyPair, Noise, Seed};
use pretty_assertions::assert_eq;
use rauthy_api_types::clients::{NewClientRequest, UpdateClientRequest};
use rauthy_api_types::jwt_bearer_issuers::{
    JwtBearerIssuerRequest, JwtBearerIssuerResponse, SubjectModeRequest,
};
use rauthy_api_types::oidc::{GrantType, JwkKeyPairAlg, TokenRequest};
use rauthy_common::utils::{base64_url_encode, base64_url_no_pad_encode, new_store_id};
use rauthy_service::token_set::TokenSet;
use reqwest::Response;
use reqwest::header::HeaderMap;
use serde_json::json;
use std::error::Error;

const REDIRECT_URI: &str = "http://localhost/callback";

/// The signing identity of the fake upstream issuer.
struct Issuer {
    iss: String,
    kid: String,
    kp: KeyPair,
}

impl Issuer {
    fn new() -> Self {
        Self {
            iss: format!("https://idp-{}.local", new_store_id().to_lowercase()),
            kid: new_store_id(),
            kp: KeyPair::from_seed(Seed::generate()),
        }
    }

    /// The pinned JWKS, as the admin API takes it.
    fn jwks(&self) -> String {
        json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": self.kid,
                "alg": "EdDSA",
                "x": base64_url_encode(self.kp.pk.as_slice()),
            }]
        })
        .to_string()
    }

    /// Signs an assertion over the given claims, with this issuer's `kid`.
    fn sign(&self, claims: &serde_json::Value) -> String {
        self.sign_with(
            &json!({"alg": "EdDSA", "typ": "JWT", "kid": self.kid}),
            claims,
        )
    }

    /// Signs with an explicit header, for the header-validation cases.
    fn sign_with(&self, header: &serde_json::Value, claims: &serde_json::Value) -> String {
        let mut token = format!(
            "{}.{}",
            base64_url_no_pad_encode(header.to_string().as_bytes()),
            base64_url_no_pad_encode(claims.to_string().as_bytes()),
        );
        let sig = self.kp.sk.sign(&token, Some(Noise::generate()));
        token = format!("{token}.{}", base64_url_no_pad_encode(sig.as_ref()));
        token
    }
}

/// The claims of a valid assertion for `sub`, which each test then mutates.
fn claims(iss: &str, sub: &str) -> serde_json::Value {
    let now = Utc::now().timestamp();
    json!({
        "iss": iss,
        "sub": sub,
        "aud": get_backend_url(),
        "iat": now,
        "exp": now + 120,
        "jti": new_store_id(),
    })
}

fn issuer_request(
    iss: &Issuer,
    client_id: &str,
    mode: SubjectModeRequest,
) -> JwtBearerIssuerRequest {
    JwtBearerIssuerRequest {
        issuer: iss.iss.clone(),
        enabled: true,
        jwks_uri: None,
        jwks: Some(iss.jwks()),
        allowed_algs: vec!["EdDSA".to_string()],
        allowed_clients: vec![client_id.to_string()],
        allowed_scopes: vec!["openid".to_string(), "email".to_string()],
        subject_mode: mode,
        subject_attribute: None,
        allow_any_subject: false,
        require_jti: true,
        max_lifetime: 300,
        leeway: 60,
    }
}

async fn create_issuer(
    admin: &HeaderMap,
    req: &JwtBearerIssuerRequest,
) -> Result<JwtBearerIssuerResponse, Box<dyn Error>> {
    let res = reqwest::Client::new()
        .post(format!("{}/jwt_bearer_issuers", get_backend_url()))
        .headers(admin.clone())
        .json(req)
        .send()
        .await?;
    let res = expect_status!(res, 200, "create jwt-bearer issuer");
    Ok(res.json::<JwtBearerIssuerResponse>().await?)
}

async fn delete_issuer(admin: &HeaderMap, id: &str) -> Result<(), Box<dyn Error>> {
    let res = reqwest::Client::new()
        .delete(format!("{}/jwt_bearer_issuers/{id}", get_backend_url()))
        .headers(admin.clone())
        .send()
        .await?;
    expect_status!(res, 204, "delete jwt-bearer issuer");
    Ok(())
}

/// A confidential client with the `jwt-bearer` grant enabled.
async fn bearer_client(
    http: &reqwest::Client,
    admin: &HeaderMap,
    flows: Vec<GrantType>,
) -> Result<(String, String), Box<dyn Error>> {
    let id = format!("jwt-bearer-{}", new_store_id().to_lowercase());
    create_client(
        http,
        admin,
        &NewClientRequest {
            id: id.clone(),
            secret: None,
            name: Some("JWT Bearer Test".to_string()),
            confidential: true,
            redirect_uris: vec![REDIRECT_URI.to_string()],
            post_logout_redirect_uris: None,
            consent: None,
        },
    )
    .await?;

    put_client(
        http,
        admin,
        &id,
        &UpdateClientRequest {
            name: Some("JWT Bearer Test".to_string()),
            confidential: true,
            redirect_uris: vec![REDIRECT_URI.to_string()],
            post_logout_redirect_uris: None,
            allowed_origins: None,
            enabled: true,
            flows_enabled: flows,
            access_token_alg: JwkKeyPairAlg::EdDSA,
            id_token_alg: JwkKeyPairAlg::EdDSA,
            auth_code_lifetime: 60,
            access_token_lifetime: 300,
            scopes: vec!["openid".to_string(), "email".to_string()],
            default_scopes: vec!["openid".to_string()],
            challenges: Some(vec!["S256".to_string()]),
            force_mfa: false,
            client_uri: None,
            contacts: None,
            backchannel_logout_uri: None,
            restrict_group_prefix: None,
            claims: None,
            claims_at_root: false,
            allowed_resources: None,
            default_aud: None,
            consent: None,
            actor_same_client: false,
            scim: None,
        },
    )
    .await?;

    let secret = rotate_client_secret(http, admin, &id).await?;
    Ok((id, secret))
}

/// POSTs the grant with the given assertion and returns the raw response.
async fn post_assertion(
    http: &reqwest::Client,
    client_id: &str,
    secret: &str,
    assertion: &str,
    scope: Option<&str>,
) -> Result<Response, Box<dyn Error>> {
    let req = TokenRequest {
        grant_type: GrantType::JwtBearer,
        client_id: Some(client_id.to_string()),
        client_secret: Some(secret.to_string()),
        assertion: Some(assertion.to_string()),
        scope: scope.map(String::from),
        ..Default::default()
    };
    Ok(http
        .post(format!("{}/oidc/token", get_backend_url()))
        .form(&req)
        .send()
        .await?)
}

/// The happy path, plus the two properties that make the grant useful: an `id_token` when
/// `openid` is requested, and claims that name the user the assertion named.
#[tokio::test]
async fn test_jwt_bearer_success() -> Result<(), Box<dyn Error>> {
    let admin = get_auth_headers().await?;
    let http = reqwest::Client::new();

    let user = TestUser::new("JwtBearer Success", USER_PASSWORD).await?;
    let (client_id, secret) = bearer_client(
        &http,
        &admin,
        vec![GrantType::AuthorizationCode, GrantType::JwtBearer],
    )
    .await?;
    let iss = Issuer::new();
    let issuer = create_issuer(
        &admin,
        &issuer_request(&iss, &client_id, SubjectModeRequest::UserId),
    )
    .await?;

    let assertion = iss.sign(&claims(&iss.iss, &user.user.id));
    let res = post_assertion(&http, &client_id, &secret, &assertion, Some("openid email")).await?;
    let res = expect_status!(res, 200, "jwt-bearer grant");
    let ts = res.json::<TokenSet>().await?;

    assert!(ts.access_token.len() > 20);
    // `openid` was requested, so the identity part must be there: this is the difference
    // between a token exchange and a login-equivalent grant.
    let id_token = ts.id_token.as_deref().expect("id_token for openid scope");
    let claims = crate::common::decode_claims(id_token);
    assert_eq!(claims["sub"].as_str(), Some(user.user.id.as_str()));
    assert_eq!(claims["email"].as_str(), Some(user.user.email.as_str()));
    let access_claims = crate::common::decode_claims(&ts.access_token);
    assert_eq!(access_claims["sub"].as_str(), Some(user.user.id.as_str()));

    delete_issuer(&admin, &issuer.id).await?;
    delete_client(&admin, &client_id).await?;
    delete_user(&admin, &user.user.email).await?;
    Ok(())
}

/// Every way an assertion must be refused. One client and one issuer for all of them, because
/// the rejection must not depend on configuration drift between cases.
#[tokio::test]
async fn test_jwt_bearer_rejections() -> Result<(), Box<dyn Error>> {
    let admin = get_auth_headers().await?;
    let http = reqwest::Client::new();

    let user = TestUser::new("JwtBearer Reject", USER_PASSWORD).await?;
    let (client_id, secret) = bearer_client(&http, &admin, vec![GrantType::JwtBearer]).await?;
    let iss = Issuer::new();
    let issuer = create_issuer(
        &admin,
        &issuer_request(&iss, &client_id, SubjectModeRequest::UserId),
    )
    .await?;
    let now = Utc::now().timestamp();

    // A tampered signature: same claims, a different key.
    let other = Issuer::new();
    let forged = other.sign_with(
        &json!({"alg": "EdDSA", "typ": "JWT", "kid": iss.kid}),
        &claims(&iss.iss, &user.user.id),
    );
    let res = post_assertion(&http, &client_id, &secret, &forged, None).await?;
    assert_eq!(res.status().as_u16(), 400, "bad signature must be refused");

    // An unknown issuer, signed correctly by itself: trust is per-issuer, not per-signature.
    let untrusted = other.sign(&claims(&other.iss, &user.user.id));
    let res = post_assertion(&http, &client_id, &secret, &untrusted, None).await?;
    assert_eq!(res.status().as_u16(), 400, "untrusted issuer");

    // `aud` naming someone else: an assertion minted for another server must not be forwarded.
    let mut c = claims(&iss.iss, &user.user.id);
    c["aud"] = json!("https://not-this-rauthy.example.com");
    let res = post_assertion(&http, &client_id, &secret, &iss.sign(&c), None).await?;
    assert_eq!(res.status().as_u16(), 400, "foreign aud");

    // A missing `aud` is not a pass either.
    let mut c = claims(&iss.iss, &user.user.id);
    c.as_object_mut().unwrap().remove("aud");
    let res = post_assertion(&http, &client_id, &secret, &iss.sign(&c), None).await?;
    assert_eq!(res.status().as_u16(), 400, "missing aud");

    // Expired, and missing `exp` entirely: RFC 7523 requires it.
    let mut c = claims(&iss.iss, &user.user.id);
    c["iat"] = json!(now - 600);
    c["exp"] = json!(now - 300);
    let res = post_assertion(&http, &client_id, &secret, &iss.sign(&c), None).await?;
    assert_eq!(res.status().as_u16(), 400, "expired assertion");

    let mut c = claims(&iss.iss, &user.user.id);
    c.as_object_mut().unwrap().remove("exp");
    let res = post_assertion(&http, &client_id, &secret, &iss.sign(&c), None).await?;
    assert_eq!(res.status().as_u16(), 400, "missing exp");

    // Not yet valid.
    let mut c = claims(&iss.iss, &user.user.id);
    c["nbf"] = json!(now + 3600);
    let res = post_assertion(&http, &client_id, &secret, &iss.sign(&c), None).await?;
    assert_eq!(res.status().as_u16(), 400, "nbf in the future");

    // Longer-lived than the issuer allows: a long-lived assertion is a bearer credential for
    // the user's identity, so the ceiling is the point.
    let mut c = claims(&iss.iss, &user.user.id);
    c["exp"] = json!(now + 4000);
    let res = post_assertion(&http, &client_id, &secret, &iss.sign(&c), None).await?;
    assert_eq!(res.status().as_u16(), 400, "lifetime over the maximum");

    // An `exp` before the `iat`: nonsense, and it must not slip past the lifetime ceiling on a
    // negative difference.
    let mut c = claims(&iss.iss, &user.user.id);
    c["iat"] = json!(now + 100);
    c["exp"] = json!(now + 60);
    let res = post_assertion(&http, &client_id, &secret, &iss.sign(&c), None).await?;
    assert_eq!(res.status().as_u16(), 400, "exp before iat");

    // The timestamp extremes: every claim is attacker-controlled, so these must be rejections
    // and never an arithmetic overflow.
    for (iat, exp) in [
        (json!(i64::MIN), json!(i64::MAX)),
        (json!(i64::MIN), json!(i64::MIN)),
        (json!(i64::MAX), json!(i64::MAX)),
        (json!(0), json!(i64::MAX)),
    ] {
        let mut c = claims(&iss.iss, &user.user.id);
        c["iat"] = iat.clone();
        c["exp"] = exp.clone();
        let res = post_assertion(&http, &client_id, &secret, &iss.sign(&c), None).await?;
        assert_eq!(
            res.status().as_u16(),
            400,
            "iat {iat} / exp {exp} must be refused"
        );
    }

    // A missing `jti` while the issuer requires one.
    let mut c = claims(&iss.iss, &user.user.id);
    c.as_object_mut().unwrap().remove("jti");
    let res = post_assertion(&http, &client_id, &secret, &iss.sign(&c), None).await?;
    assert_eq!(res.status().as_u16(), 400, "missing jti");

    // RFC 7523 §3 (2): `sub` is REQUIRED. A missing or blank one is malformed, and must not be
    // read as "this assertion names nobody".
    for sub in [None, Some(""), Some("   ")] {
        let mut c = claims(&iss.iss, &user.user.id);
        match sub {
            None => {
                c.as_object_mut().unwrap().remove("sub");
            }
            Some(s) => c["sub"] = json!(s),
        }
        let res = post_assertion(&http, &client_id, &secret, &iss.sign(&c), None).await?;
        assert_eq!(res.status().as_u16(), 400, "sub {sub:?} must be refused");
    }

    // An algorithm the issuer does not allow, including the `none` algorithm.
    for alg in ["none", "HS256", "RS256"] {
        let token = iss.sign_with(
            &json!({"alg": alg, "typ": "JWT", "kid": iss.kid}),
            &claims(&iss.iss, &user.user.id),
        );
        let res = post_assertion(&http, &client_id, &secret, &token, None).await?;
        assert_eq!(res.status().as_u16(), 400, "alg {alg} must be refused");
    }

    // A subject that resolves to no user, with `allow_any_subject` off.
    let res = post_assertion(
        &http,
        &client_id,
        &secret,
        &iss.sign(&claims(&iss.iss, &new_store_id())),
        None,
    )
    .await?;
    assert_eq!(res.status().as_u16(), 400, "unknown subject");

    // Scope escalation: a scope the issuer is not trusted to buy, and one the client does not
    // have at all.
    for scope in ["profile", "address"] {
        let res = post_assertion(
            &http,
            &client_id,
            &secret,
            &iss.sign(&claims(&iss.iss, &user.user.id)),
            Some(scope),
        )
        .await?;
        assert_eq!(
            res.status().as_u16(),
            400,
            "scope {scope} must not be grantable"
        );
    }

    // A wrong client secret, and no secret at all.
    let res = post_assertion(
        &http,
        &client_id,
        "not-the-secret",
        &iss.sign(&claims(&iss.iss, &user.user.id)),
        None,
    )
    .await?;
    // Rauthy answers a bad client secret on the token endpoint with 400, like its other
    // grants; the point here is that it is refused, not which of the two codes it is.
    assert_eq!(res.status().as_u16(), 400, "wrong client secret");

    // A malformed assertion must not reach any lookup.
    for bad in ["", "not-a-jwt", "a.b", "a.b.c.d"] {
        let res = post_assertion(&http, &client_id, &secret, bad, None).await?;
        assert!(
            res.status().is_client_error(),
            "malformed assertion {bad} must be refused"
        );
    }

    delete_issuer(&admin, &issuer.id).await?;
    delete_client(&admin, &client_id).await?;
    delete_user(&admin, &user.user.email).await?;
    Ok(())
}

/// A `jti` is single use, including when the same assertion arrives twice at the same moment.
#[tokio::test]
async fn test_jwt_bearer_jti_replay() -> Result<(), Box<dyn Error>> {
    let admin = get_auth_headers().await?;
    let http = reqwest::Client::new();

    let user = TestUser::new("JwtBearer Replay", USER_PASSWORD).await?;
    let (client_id, secret) = bearer_client(&http, &admin, vec![GrantType::JwtBearer]).await?;
    let iss = Issuer::new();
    let issuer = create_issuer(
        &admin,
        &issuer_request(&iss, &client_id, SubjectModeRequest::UserId),
    )
    .await?;

    // Sequential replay: the second presentation of the very same assertion is refused.
    let assertion = iss.sign(&claims(&iss.iss, &user.user.id));
    let res = post_assertion(&http, &client_id, &secret, &assertion, None).await?;
    expect_status!(res, 200, "first use of the assertion");
    let res = post_assertion(&http, &client_id, &secret, &assertion, None).await?;
    assert_eq!(
        res.status().as_u16(),
        400,
        "the same jti must not pass twice"
    );

    // Concurrent replay: exactly one of two simultaneous presentations may win. This is what
    // the primary key buys over a read-then-write check.
    let assertion = iss.sign(&claims(&iss.iss, &user.user.id));
    let (a, b) = tokio::join!(
        post_assertion(&http, &client_id, &secret, &assertion, None),
        post_assertion(&http, &client_id, &secret, &assertion, None),
    );
    let codes = [a?.status().as_u16(), b?.status().as_u16()];
    assert_eq!(
        codes.iter().filter(|c| **c == 200).count(),
        1,
        "exactly one concurrent use may succeed, got {codes:?}"
    );

    delete_issuer(&admin, &issuer.id).await?;
    delete_client(&admin, &client_id).await?;
    delete_user(&admin, &user.user.email).await?;
    Ok(())
}

/// A request that fails *after* the `jti` was admitted must not burn the assertion: the issuer
/// minted a single-use credential, and a rejected attempt that consumed it would lock the client
/// out of a retry it is entitled to.
#[tokio::test]
async fn test_jwt_bearer_failed_request_does_not_consume_the_jti() -> Result<(), Box<dyn Error>> {
    let admin = get_auth_headers().await?;
    let http = reqwest::Client::new();

    let user = TestUser::new("JwtBearer NoBurn", USER_PASSWORD).await?;
    let (client_id, secret) = bearer_client(&http, &admin, vec![GrantType::JwtBearer]).await?;
    let iss = Issuer::new();
    let issuer = create_issuer(
        &admin,
        &issuer_request(&iss, &client_id, SubjectModeRequest::UserId),
    )
    .await?;

    // One assertion, presented first with a scope the issuer may not buy. The scope check sits
    // after the replay admission, so this is exactly the ordering that could consume it.
    let assertion = iss.sign(&claims(&iss.iss, &user.user.id));
    let res = post_assertion(&http, &client_id, &secret, &assertion, Some("profile")).await?;
    assert_eq!(
        res.status().as_u16(),
        400,
        "a scope outside the issuer's allowance must be refused"
    );

    // The very same assertion must still work: the failure above spent nothing.
    let res = post_assertion(&http, &client_id, &secret, &assertion, Some("openid")).await?;
    expect_status!(
        res,
        200,
        "the assertion must survive a request that failed after the jti check"
    );

    delete_issuer(&admin, &issuer.id).await?;
    delete_client(&admin, &client_id).await?;
    delete_user(&admin, &user.user.email).await?;
    Ok(())
}

/// A client that has not been opted into the grant, and a client the issuer does not list.
#[tokio::test]
async fn test_jwt_bearer_client_gating() -> Result<(), Box<dyn Error>> {
    let admin = get_auth_headers().await?;
    let http = reqwest::Client::new();

    let user = TestUser::new("JwtBearer Gating", USER_PASSWORD).await?;
    // Opted in, and listed by the issuer.
    let (allowed_id, allowed_secret) =
        bearer_client(&http, &admin, vec![GrantType::JwtBearer]).await?;
    // Opted in, but NOT listed by the issuer.
    let (other_id, other_secret) = bearer_client(&http, &admin, vec![GrantType::JwtBearer]).await?;
    // Not opted into the grant at all.
    let (no_flow_id, no_flow_secret) =
        bearer_client(&http, &admin, vec![GrantType::AuthorizationCode]).await?;

    let iss = Issuer::new();
    let issuer = create_issuer(
        &admin,
        &issuer_request(&iss, &allowed_id, SubjectModeRequest::UserId),
    )
    .await?;

    let res = post_assertion(
        &http,
        &allowed_id,
        &allowed_secret,
        &iss.sign(&claims(&iss.iss, &user.user.id)),
        None,
    )
    .await?;
    expect_status!(res, 200, "the allowed client may use the grant");

    let res = post_assertion(
        &http,
        &other_id,
        &other_secret,
        &iss.sign(&claims(&iss.iss, &user.user.id)),
        None,
    )
    .await?;
    assert_eq!(
        res.status().as_u16(),
        401,
        "a client the issuer does not list must be refused"
    );

    let res = post_assertion(
        &http,
        &no_flow_id,
        &no_flow_secret,
        &iss.sign(&claims(&iss.iss, &user.user.id)),
        None,
    )
    .await?;
    assert!(
        res.status().is_client_error(),
        "a client without the grant in flows_enabled must be refused"
    );

    delete_issuer(&admin, &issuer.id).await?;
    for id in [&allowed_id, &other_id, &no_flow_id] {
        delete_client(&admin, id).await?;
    }
    delete_user(&admin, &user.user.email).await?;
    Ok(())
}

/// A disabled user cannot be asserted into a token.
#[tokio::test]
async fn test_jwt_bearer_disabled_user() -> Result<(), Box<dyn Error>> {
    let admin = get_auth_headers().await?;
    let http = reqwest::Client::new();

    let user = TestUser::new("JwtBearer Disabled", USER_PASSWORD).await?;
    let (client_id, secret) = bearer_client(&http, &admin, vec![GrantType::JwtBearer]).await?;
    let iss = Issuer::new();
    let issuer = create_issuer(
        &admin,
        &issuer_request(&iss, &client_id, SubjectModeRequest::UserId),
    )
    .await?;

    // Works while enabled, so the disabled case below is the only difference.
    let res = post_assertion(
        &http,
        &client_id,
        &secret,
        &iss.sign(&claims(&iss.iss, &user.user.id)),
        None,
    )
    .await?;
    expect_status!(res, 200, "enabled user");

    let mut update = serde_json::to_value(&user.user)?;
    update["enabled"] = json!(false);
    let res = reqwest::Client::new()
        .put(format!("{}/users/{}", get_backend_url(), user.user.id))
        .headers(admin.clone())
        .json(&update)
        .send()
        .await?;
    expect_status!(res, 200, "disable the user");

    let res = post_assertion(
        &http,
        &client_id,
        &secret,
        &iss.sign(&claims(&iss.iss, &user.user.id)),
        None,
    )
    .await?;
    assert!(
        res.status().is_client_error(),
        "a disabled user must not be assertable"
    );

    delete_issuer(&admin, &issuer.id).await?;
    delete_client(&admin, &client_id).await?;
    delete_user(&admin, &user.user.email).await?;
    Ok(())
}

/// `sub` resolved against a custom user attribute: the migration case, where the asserting
/// system knows an id Rauthy did not mint.
#[tokio::test]
async fn test_jwt_bearer_subject_attribute_mode() -> Result<(), Box<dyn Error>> {
    let admin = get_auth_headers().await?;
    let http = reqwest::Client::new();

    let attr_name = format!("ext_id_{}", new_store_id().to_lowercase());
    let res = reqwest::Client::new()
        .post(format!("{}/users/attr", get_backend_url()))
        .headers(admin.clone())
        .json(&json!({"name": attr_name, "desc": "external id for jwt-bearer tests"}))
        .send()
        .await?;
    expect_status!(res, 200, "create the user attribute");

    let user = TestUser::new("JwtBearer Attr", USER_PASSWORD).await?;
    let external_id = new_store_id();
    let res = reqwest::Client::new()
        .put(format!("{}/users/{}/attr", get_backend_url(), user.user.id))
        .headers(admin.clone())
        .json(&json!({"values": [{"key": attr_name, "value": external_id}]}))
        .send()
        .await?;
    expect_status!(res, 200, "set the attribute value");

    let (client_id, secret) = bearer_client(&http, &admin, vec![GrantType::JwtBearer]).await?;
    let iss = Issuer::new();
    let mut req = issuer_request(&iss, &client_id, SubjectModeRequest::Attribute);
    req.subject_attribute = Some(attr_name.clone());
    let issuer = create_issuer(&admin, &req).await?;

    // The external id resolves to the user that carries it.
    let res = post_assertion(
        &http,
        &client_id,
        &secret,
        &iss.sign(&claims(&iss.iss, &external_id)),
        Some("openid"),
    )
    .await?;
    let res = expect_status!(res, 200, "attribute subject mode");
    let ts = res.json::<TokenSet>().await?;
    let claims_json = crate::common::decode_claims(&ts.access_token);
    assert_eq!(claims_json["sub"].as_str(), Some(user.user.id.as_str()));

    // The Rauthy user id is NOT accepted in this mode: the mode decides which identifier is
    // authoritative, so accepting both would widen what the issuer can name.
    let res = post_assertion(
        &http,
        &client_id,
        &secret,
        &iss.sign(&claims(&iss.iss, &user.user.id)),
        None,
    )
    .await?;
    assert_eq!(
        res.status().as_u16(),
        400,
        "a user id must not resolve in attribute mode"
    );

    delete_issuer(&admin, &issuer.id).await?;
    delete_client(&admin, &client_id).await?;
    delete_user(&admin, &user.user.email).await?;
    let res = reqwest::Client::new()
        .delete(format!("{}/users/attr/{}", get_backend_url(), attr_name))
        .headers(admin.clone())
        .send()
        .await?;
    let _ = res;
    Ok(())
}

/// The issuer configuration round-trips through the admin API, and the dangerous options stay
/// closed unless they are set.
#[tokio::test]
async fn test_jwt_bearer_issuer_config_persistence() -> Result<(), Box<dyn Error>> {
    let admin = get_auth_headers().await?;
    let http = reqwest::Client::new();

    let (client_id, _secret) = bearer_client(&http, &admin, vec![GrantType::JwtBearer]).await?;
    let iss = Issuer::new();
    let created = create_issuer(
        &admin,
        &issuer_request(&iss, &client_id, SubjectModeRequest::UserId),
    )
    .await?;

    assert_eq!(created.issuer, iss.iss);
    assert_eq!(created.allowed_algs, vec!["EdDSA".to_string()]);
    assert_eq!(created.allowed_clients, vec![client_id.clone()]);
    assert_eq!(
        created.allowed_scopes,
        vec!["openid".to_string(), "email".to_string()]
    );
    assert_eq!(created.subject_mode, "user_id");
    assert!(created.require_jti, "replay protection defaults to on");
    assert!(!created.allow_any_subject, "allow_any_subject defaults off");
    assert!(created.created_at > 0);

    // Readable through the list endpoint, which is what an operator sees.
    let res = reqwest::Client::new()
        .get(format!("{}/jwt_bearer_issuers", get_backend_url()))
        .headers(admin.clone())
        .send()
        .await?;
    let res = expect_status!(res, 200, "list jwt-bearer issuers");
    let all = res.json::<Vec<JwtBearerIssuerResponse>>().await?;
    assert!(all.iter().any(|i| i.id == created.id));

    // A symmetric algorithm is refused at configuration time, not at assertion time: the
    // shared secret would make "the issuer said so" unprovable.
    let mut bad = issuer_request(&iss, &client_id, SubjectModeRequest::UserId);
    bad.issuer = format!("{}-hs", iss.iss);
    bad.allowed_algs = vec!["HS256".to_string()];
    let res = reqwest::Client::new()
        .post(format!("{}/jwt_bearer_issuers", get_backend_url()))
        .headers(admin.clone())
        .json(&bad)
        .send()
        .await?;
    assert!(
        res.status().is_client_error(),
        "a symmetric alg must not be configurable"
    );

    // Attribute mode without an attribute cannot be stored.
    let mut bad = issuer_request(&iss, &client_id, SubjectModeRequest::Attribute);
    bad.issuer = format!("{}-noattr", iss.iss);
    let res = reqwest::Client::new()
        .post(format!("{}/jwt_bearer_issuers", get_backend_url()))
        .headers(admin.clone())
        .json(&bad)
        .send()
        .await?;
    assert!(
        res.status().is_client_error(),
        "attribute mode needs an attribute"
    );

    // Deleting it takes effect: the issuer is gone from the list.
    delete_issuer(&admin, &created.id).await?;
    let res = reqwest::Client::new()
        .get(format!("{}/jwt_bearer_issuers", get_backend_url()))
        .headers(admin.clone())
        .send()
        .await?;
    let res = expect_status!(res, 200, "list after delete");
    let all = res.json::<Vec<JwtBearerIssuerResponse>>().await?;
    assert!(!all.iter().any(|i| i.id == created.id));

    delete_client(&admin, &client_id).await?;
    Ok(())
}

/// Discovery advertises the new grant, and the existing grants are untouched.
#[tokio::test]
async fn test_jwt_bearer_discovery_metadata() -> Result<(), Box<dyn Error>> {
    let res = reqwest::Client::new()
        .get(format!(
            "{}/.well-known/openid-configuration",
            get_backend_url()
        ))
        .send()
        .await?;
    let res = expect_status!(res, 200, "discovery document");
    let doc = res.json::<serde_json::Value>().await?;
    let grants = doc["grant_types_supported"]
        .as_array()
        .expect("grant_types_supported")
        .iter()
        .filter_map(|g| g.as_str())
        .collect::<Vec<_>>();

    assert!(grants.contains(&"urn:ietf:params:oauth:grant-type:jwt-bearer"));
    for existing in [
        "authorization_code",
        "client_credentials",
        "password",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:device_code",
        "urn:ietf:params:oauth:grant-type:token-exchange",
    ] {
        assert!(
            grants.contains(&existing),
            "{existing} must still be advertised"
        );
    }
    Ok(())
}
