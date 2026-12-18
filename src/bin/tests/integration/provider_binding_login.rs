//! Synthetic upstream callback proof, not production Google verification.
use crate::common::{
    PKCE_VERIFIER, TestUser, USER_PASSWORD, accept_all, consent_required,
    cookie_csrf_headers_from_res_direct, get_auth_headers, get_backend_url, get_solved_pow,
    mock_idp_base, serve_mock_idp,
};
use rauthy_api_types::auth_providers::{ProviderCallbackRequest, ProviderLoginRequest};
use rauthy_api_types::oidc::LoginConsent;
use rauthy_common::sha256;
use rauthy_common::utils::base64_url_encode;
use reqwest::header::{self, HeaderValue};
use serde_json::{Value, json};
use std::error::Error;
use std::sync::OnceLock;
static EMAIL: OnceLock<String> = OnceLock::new();
fn claims(code: &str) -> Value {
    json!({"sub":if code=="wrong" {"unbound-subject"} else {"prelinked-subject"},"email":EMAIL.get().unwrap(),"email_verified":true})
}
async fn callback(
    http: &reqwest::Client,
    provider: &str,
    code: &str,
) -> Result<reqwest::Response, Box<dyn Error>> {
    let backend = get_backend_url();
    let session = http.post(format!("{backend}/oidc/session")).send().await?;
    let headers = cookie_csrf_headers_from_res_direct(session).await?;
    let challenge = base64_url_encode(sha256!(PKCE_VERIFIER.as_bytes()));
    let send = async |consent: Option<LoginConsent>| {
        http.post(format!("{backend}/providers/login"))
            .headers(headers.clone())
            .json(&ProviderLoginRequest {
                email: None,
                client_id: "rauthy".into(),
                redirect_uri: format!("{backend}/oidc/callback"),
                scopes: None,
                state: None,
                nonce: None,
                code_challenge: Some(challenge.clone()),
                code_challenge_method: Some("S256".into()),
                resource: None,
                pow: get_solved_pow().await,
                provider_id: provider.into(),
                pkce_challenge: challenge.clone(),
                handle: None,
                fwda: None,
                consent,
            })
            .send()
            .await
    };
    let content = consent_required(send(None).await?).await;
    let response = send(Some(accept_all(&content))).await?;
    assert_eq!(response.status().as_u16(), 202);
    let cookie = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|c| c.to_str().ok()?.split_once(';').map(|(p, _)| p.to_owned()))
        .find(|c| c.contains("UpstreamAuthCallback="))
        .ok_or("callback cookie missing")?;
    let location = reqwest::Url::parse(
        response
            .headers()
            .get(header::LOCATION)
            .ok_or("location missing")?
            .to_str()?,
    )?;
    let state = location
        .query_pairs()
        .find(|(k, _)| k == "state")
        .ok_or("state missing")?
        .1
        .into_owned();
    let xsrf_token = response.text().await?;
    let mut callback_headers = headers.clone();
    callback_headers.insert(
        header::COOKIE,
        HeaderValue::from_str(&format!("{}; {cookie}", headers[header::COOKIE].to_str()?))?,
    );
    Ok(http
        .post(format!("{backend}/providers/callback"))
        .headers(callback_headers)
        .json(&ProviderCallbackRequest {
            state,
            code: code.into(),
            xsrf_token,
            pkce_verifier: PKCE_VERIFIER.into(),
            iss_atproto: None,
        })
        .send()
        .await?)
}
#[tokio::test]
async fn prelinked_subject_logs_into_existing_user_but_same_email_other_subject_cannot_adopt()
-> Result<(), Box<dyn Error>> {
    let http = reqwest::Client::new();
    let admin = get_auth_headers().await?;
    let backend = get_backend_url();
    let user = TestUser::new("Prelink callback", USER_PASSWORD).await?;
    EMAIL
        .set(user.user.email.clone())
        .map_err(|_| "fixture already initialized")?;
    serve_mock_idp(claims);
    let base = mock_idp_base();
    let issuer = format!("https://prelinked-{}.invalid/", user.user.id);
    let response=http.post(format!("{backend}/providers/create")).headers(admin.clone()).json(&json!({"name":"Prelink callback fixture","typ":"custom","enabled":true,"issuer":issuer,"authorization_endpoint":format!("{base}/authorize"),"token_endpoint":format!("{base}/token"),"userinfo_endpoint":format!("{base}/userinfo"),"use_pkce":true,"client_secret_basic":false,"client_secret_post":false,"auto_onboarding":false,"auto_link":false,"hide_login":true,"client_id":"rauthy","scope":"openid"})).send().await?;
    assert_eq!(response.status().as_u16(), 200);
    let provider: Value = response.json().await?;
    let id = provider["id"].as_str().ok_or("provider id missing")?;
    assert_eq!(
        http.put(format!("{backend}/users/{}/provider_binding", user.user.id))
            .headers(admin.clone())
            .json(&json!({"provider_id":id,"issuer":issuer,"subject":"prelinked-subject"}))
            .send()
            .await?
            .status()
            .as_u16(),
        204
    );
    assert_eq!(callback(&http, id, "correct").await?.status().as_u16(), 202);
    assert!(
        callback(&http, id, "wrong")
            .await?
            .status()
            .is_client_error()
    );
    let after: Value = http
        .get(format!("{backend}/users/{}", user.user.id))
        .headers(admin.clone())
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(after["id"], user.user.id);
    assert_eq!(after["federation_uid"], "prelinked-subject");
    // A prelinked login never takes the federated-create path, so it mints no `fleck_user_id`.
    let attrs: Value = http
        .get(format!("{backend}/users/{}/attr", user.user.id))
        .headers(admin.clone())
        .send()
        .await?
        .json()
        .await?;
    assert!(
        !attrs["values"]
            .as_array()
            .ok_or("attr values missing")?
            .iter()
            .any(|v| v["key"] == "fleck_user_id"),
        "{attrs}"
    );
    crate::common::delete_user(&admin, &user.user.email).await?;
    http.delete(format!("{backend}/providers/{id}"))
        .headers(admin)
        .send()
        .await?
        .error_for_status()?;
    Ok(())
}
