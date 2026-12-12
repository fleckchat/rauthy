//! Administrative prelink HTTP contract; no real Google account or secrets.
use crate::common::{TestUser, USER_PASSWORD, get_auth_headers, get_backend_url};
use serde_json::json;
use std::error::Error;

#[tokio::test]
async fn prelink_requires_authority_and_never_uses_email_as_a_selector()
-> Result<(), Box<dyn Error>> {
    let http = reqwest::Client::new();
    let admin = get_auth_headers().await?;
    let user = TestUser::new("Prelink target", USER_PASSWORD).await?;
    let url = format!(
        "{}/users/{}/provider_binding",
        get_backend_url(),
        user.user.id
    );
    let body = json!({"provider_id":"nonexistent-provider", "issuer":"https://fixture.invalid/", "subject":"immutable-subject"});
    let response = http.put(&url).json(&body).send().await?;
    assert!(matches!(response.status().as_u16(), 401 | 403));
    let response = http
        .put(&url)
        .headers(admin.clone())
        .json(&body)
        .send()
        .await?;
    assert_eq!(response.status().as_u16(), 404);
    let key_name = format!("prelink-{}", &user.user.id[..8]);
    let key_response = http.post(format!("{}/api_keys", get_backend_url()))
        .headers(admin.clone()).json(&json!({"name":key_name,"exp":null,"access":[{"group":"Users","access_rights":["update"]}]})).send().await?;
    assert_eq!(key_response.status().as_u16(), 200);
    let key = key_response.text().await?;
    let denied = http
        .put(&url)
        .header("Authorization", format!("API-Key {key}"))
        .json(&body)
        .send()
        .await?;
    assert_eq!(
        denied.status().as_u16(),
        403,
        "Users:update alone cannot bind a provider"
    );
    let removed = http
        .delete(format!("{}/api_keys/{key_name}", get_backend_url()))
        .headers(admin.clone())
        .send()
        .await?;
    assert!(removed.status().is_success());
    // Each permission is independently necessary; both together reach provider lookup.
    for (suffix, access, expected) in [
        (
            "providers",
            json!([{"group":"AuthProviders","access_rights":["update"]}]),
            403,
        ),
        (
            "both",
            json!([
                {"group":"Users","access_rights":["update"]},
                {"group":"AuthProviders","access_rights":["update"]}
            ]),
            404,
        ),
    ] {
        let name = format!("pl-{}-{suffix}", &user.user.id[..6]);
        let created = http
            .post(format!("{}/api_keys", get_backend_url()))
            .headers(admin.clone())
            .json(&json!({"name":name,"exp":null,"access":access}))
            .send()
            .await?;
        assert_eq!(created.status().as_u16(), 200);
        let key = created.text().await?;
        let response = http
            .put(&url)
            .header("Authorization", format!("API-Key {key}"))
            .json(&body)
            .send()
            .await?;
        assert_eq!(
            response.status().as_u16(),
            expected,
            "permission case {suffix}"
        );
        let removed = http
            .delete(format!("{}/api_keys/{name}", get_backend_url()))
            .headers(admin.clone())
            .send()
            .await?;
        assert!(removed.status().is_success());
    }
    // Email is not accepted as an additional matching/adoption instruction.
    let response = http.put(&url).headers(admin).json(&json!({"provider_id":"nonexistent-provider", "issuer":"https://fixture.invalid/", "subject":"immutable-subject", "email":"same-email@localhost"})).send().await?;
    assert_eq!(response.status().as_u16(), 400);
    crate::common::delete_user(&get_auth_headers().await?, &user.user.email).await?;
    Ok(())
}
