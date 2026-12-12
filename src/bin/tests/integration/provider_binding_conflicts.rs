//! Real HTTP binding conflicts; synthetic provider namespace, no Google traffic.
use crate::common::{TestUser, USER_PASSWORD, get_auth_headers, get_backend_url};
use serde_json::json;
use std::error::Error;

#[tokio::test]
async fn prelink_is_idempotent_and_concurrent_claims_cannot_reassign() -> Result<(), Box<dyn Error>>
{
    let http = reqwest::Client::new();
    let admin = get_auth_headers().await?;
    let backend = get_backend_url();
    let first = TestUser::new("Prelink First", USER_PASSWORD).await?;
    let second = TestUser::new("Prelink Second", USER_PASSWORD).await?;
    let issuer = format!("https://prelink-{}.invalid/", first.user.id);
    let created = http.post(format!("{backend}/providers/create"))
        .headers(admin.clone()).json(&json!({
            "name":"Prelink synthetic provider", "typ":"custom", "enabled":true,
            "issuer":issuer,"authorization_endpoint":"http://localhost:1/authorize",
            "token_endpoint":"http://localhost:1/token", "userinfo_endpoint":"http://localhost:1/userinfo",
            "use_pkce":true,"client_secret_basic":false,"client_secret_post":false,
            "auto_onboarding":false,"auto_link":false,"hide_login":true,"client_id":"fixture","scope":"openid"
        })).send().await?;
    assert!(
        created.status().is_success(),
        "provider creation status {}",
        created.status()
    );
    let provider: serde_json::Value = created.json().await?;
    let provider_id = provider["id"]
        .as_str()
        .ok_or("provider response lacks id")?;
    let body =
        json!({"provider_id":provider_id,"issuer":issuer,"subject":"fixture-immutable-subject"});
    let url_a = format!("{backend}/users/{}/provider_binding", first.user.id);
    let url_b = format!("{backend}/users/{}/provider_binding", second.user.id);
    let (a, b) = tokio::join!(
        http.put(&url_a).headers(admin.clone()).json(&body).send(),
        http.put(&url_b).headers(admin.clone()).json(&body).send()
    );
    let codes = [a?.status().as_u16(), b?.status().as_u16()];
    assert_eq!(
        codes.iter().filter(|c| **c == 204).count(),
        1,
        "one race winner: {codes:?}"
    );
    assert_eq!(
        codes.iter().filter(|c| **c == 400).count(),
        1,
        "one conflict: {codes:?}"
    );
    let winner = if codes[0] == 204 { &url_a } else { &url_b };
    assert_eq!(
        http.put(winner)
            .headers(admin.clone())
            .json(&body)
            .send()
            .await?
            .status()
            .as_u16(),
        204
    );
    let mut different = body.clone();
    different["subject"] = json!("different-subject");
    assert_eq!(
        http.put(winner)
            .headers(admin.clone())
            .json(&different)
            .send()
            .await?
            .status()
            .as_u16(),
        400
    );
    let mut foreign = body.clone();
    foreign["issuer"] = json!("https://wrong.invalid/");
    assert_eq!(
        http.put(winner)
            .headers(admin.clone())
            .json(&foreign)
            .send()
            .await?
            .status()
            .as_u16(),
        400
    );
    assert_eq!(
        http.put(format!(
            "{backend}/users/nonexistent-fixture-user/provider_binding"
        ))
        .headers(admin.clone())
        .json(&body)
        .send()
        .await?
        .status()
        .as_u16(),
        404
    );
    // The failed reassignment must leave the winning tuple intact.
    let id = if codes[0] == 204 {
        &first.user.id
    } else {
        &second.user.id
    };
    let user: serde_json::Value = http
        .get(format!("{backend}/users/{id}"))
        .headers(admin.clone())
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(user["federation_uid"], "fixture-immutable-subject");
    assert_eq!(user["auth_provider_id"], provider_id);
    crate::common::delete_user(&admin, &first.user.email).await?;
    crate::common::delete_user(&admin, &second.user.email).await?;
    let removed = http
        .delete(format!("{backend}/providers/{provider_id}"))
        .headers(admin)
        .send()
        .await?;
    assert!(removed.status().is_success());
    Ok(())
}
