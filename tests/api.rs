use axum::body::Body;
use axum::http::{header, Request, StatusCode};

use pronet_server::{bootstrap_admin, build_app, connect_db, now, Config};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn test_app() -> axum::Router {
    test_app_with(Config::default()).await
}

async fn test_app_with(config: Config) -> axum::Router {
    let pool = connect_db("sqlite::memory:").await.unwrap();
    bootstrap_admin(&pool, "admin", "test-password-123")
        .await
        .unwrap();
    build_app(pool, config)
}

async fn call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value, String) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let body = match body {
        Some(v) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let res = app.clone().oneshot(req.body(body).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&bytes).to_string();
    let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, value, text)
}

async fn admin_token(app: &axum::Router) -> String {
    let (status, v, _) = call(
        app,
        "POST",
        "/api/v1/admin/login",
        None,
        Some(json!({ "username": "admin", "password": "test-password-123" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    v["admin_token"].as_str().unwrap().to_string()
}

async fn register(app: &axum::Router) -> (String, String) {
    let (status, v, _) = call(
        app,
        "POST",
        "/api/v1/devices/register",
        None,
        Some(json!({ "name": "phone", "platform": "android" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    (
        v["user_id"].as_str().unwrap().to_string(),
        v["device_token"].as_str().unwrap().to_string(),
    )
}

async fn add_config(app: &axum::Router, admin: &str) {
    let (status, _, _) = call(
        app,
        "POST",
        "/api/v1/admin/configs",
        Some(admin),
        Some(json!({
            "name": "Germany 1",
            "protocol": "vless",
            "share_link": "vless://00000000-0000-0000-0000-000000000000@example.com:443#Germany-1",
            "country": "DE",
            "city": "Frankfurt"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
}

#[tokio::test]
async fn health_ok() {
    let app = test_app().await;
    let (status, v, _) = call(&app, "GET", "/api/v1/health", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["status"], "ok");
}

#[tokio::test]
async fn device_registration_and_me() {
    let app = test_app().await;
    let (user_id, token) = register(&app).await;
    let (status, v, _) = call(&app, "GET", "/api/v1/me", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["user_id"], user_id);
    assert_eq!(v["subscription"]["state"], "active");
    assert_eq!(v["subscription"]["daily_cap_bytes"], 1_073_741_824);

    let (status, _, _) = call(&app, "GET", "/api/v1/me", Some("bogus"), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(&app, "GET", "/api/v1/me", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn device_limit_enforced() {
    let app = test_app_with(Config {
        max_devices_per_user: 2,
        ..Config::default()
    })
    .await;
    let (_, token) = register(&app).await;
    let (status, _, _) = call(
        &app,
        "POST",
        "/api/v1/devices/register",
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, v, _) = call(
        &app,
        "POST",
        "/api/v1/devices/register",
        Some(&token),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(v["error"]["code"], "device_limit");
}

#[tokio::test]
async fn subscription_requires_auth_and_returns_base64() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    add_config(&app, &admin).await;
    let (_, token) = register(&app).await;

    let (status, _, _) = call(&app, "GET", "/api/v1/subscription", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, _, text) = call(&app, "GET", "/api/v1/subscription", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    use base64::{engine::general_purpose::STANDARD, Engine};
    let decoded = String::from_utf8(STANDARD.decode(text.trim()).unwrap()).unwrap();
    assert!(decoded.starts_with("vless://"));

    let (status, v, _) = call(
        &app,
        "GET",
        "/api/v1/subscription?format=json",
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["configs"][0]["country"], "DE");
}

#[tokio::test]
async fn admin_authz_and_config_validation() {
    let app = test_app().await;
    let (_, device_token) = register(&app).await;

    // Device token is not an admin token.
    let (status, _, _) = call(
        &app,
        "GET",
        "/api/v1/admin/configs",
        Some(&device_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Wrong password rejected.
    let (status, _, _) = call(
        &app,
        "POST",
        "/api/v1/admin/login",
        None,
        Some(json!({ "username": "admin", "password": "wrong" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let admin = admin_token(&app).await;
    // Share link scheme must match protocol.
    let (status, v, _) = call(
        &app,
        "POST",
        "/api/v1/admin/configs",
        Some(&admin),
        Some(json!({
            "name": "Bad",
            "protocol": "vless",
            "share_link": "trojan://secret@example.com:443"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], "invalid_config");
}

#[tokio::test]
async fn usage_idempotent_and_cap_enforced() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    add_config(&app, &admin).await;
    let (user_id, token) = register(&app).await;

    let (status, node, _) = call(
        &app,
        "POST",
        "/api/v1/admin/nodes",
        Some(&admin),
        Some(json!({ "name": "node-de-1", "region": "DE" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let node_id = node["id"].as_str().unwrap().to_string();
    let node_key = node["node_key"].as_str().unwrap().to_string();

    let report = json!({
        "report_id": "r-1",
        "user_id": user_id,
        "upload_bytes": 100,
        "download_bytes": 900,
        "period_end": now()
    });
    let send = |app: axum::Router, key: String, report: Value| {
        let node_id = node_id.clone();
        async move {
            let req = Request::builder()
                .method("POST")
                .uri(format!("/api/v1/nodes/{node_id}/usage"))
                .header("x-node-key", key)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(report.to_string()))
                .unwrap();
            let res = app.oneshot(req).await.unwrap();
            let status = res.status();
            let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
                .await
                .unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        }
    };

    let (status, v) = send(app.clone(), node_key.clone(), report.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["duplicate"], false);

    // Same report again: accepted but not double-counted.
    let (status, v) = send(app.clone(), node_key.clone(), report.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["duplicate"], true);

    let (_, me, _) = call(&app, "GET", "/api/v1/me", Some(&token), None).await;
    assert_eq!(me["subscription"]["used_today_bytes"], 1000);

    // Wrong node key rejected.
    let (status, _) = send(app.clone(), "pnk_wrong".to_string(), report.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Shrink the cap below usage: subscription must refuse.
    let (status, _, _) = call(
        &app,
        "PUT",
        &format!("/api/v1/admin/users/{user_id}/cap"),
        Some(&admin),
        Some(json!({ "daily_cap_bytes": 500 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, v, _) = call(&app, "GET", "/api/v1/subscription", Some(&token), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(v["error"]["code"], "daily_cap_exceeded");
}

#[tokio::test]
async fn revoke_and_renew() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    add_config(&app, &admin).await;
    let (user_id, token) = register(&app).await;

    let (status, _, _) = call(
        &app,
        "POST",
        &format!("/api/v1/admin/users/{user_id}/revoke"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, v, _) = call(&app, "GET", "/api/v1/subscription", Some(&token), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(v["error"]["code"], "subscription_revoked");

    let (status, v, _) = call(
        &app,
        "POST",
        &format!("/api/v1/admin/users/{user_id}/renew"),
        Some(&admin),
        Some(json!({ "days": 30 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(v["expires_at"].as_i64().unwrap() > now());

    let (status, _, _) = call(&app, "GET", "/api/v1/subscription", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn rate_limit_on_register() {
    let app = test_app_with(Config {
        rate_limit_per_minute: 2,
        ..Config::default()
    })
    .await;
    for _ in 0..2 {
        let (status, _, _) = call(
            &app,
            "POST",
            "/api/v1/devices/register",
            None,
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
    }
    let (status, v, _) = call(
        &app,
        "POST",
        "/api/v1/devices/register",
        None,
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(v["error"]["code"], "rate_limited");
}
