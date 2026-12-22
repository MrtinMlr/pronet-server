use axum::body::Body;
use axum::http::{header, Request, StatusCode};

use pronet_server::{
    bootstrap_admin, bootstrap_admin_with_role, build_app, connect_db, now, Config, SqlitePool,
};
use serde_json::{json, Value};
use tower::ServiceExt;

async fn test_app() -> axum::Router {
    test_app_with(Config::default()).await
}

async fn test_app_with(config: Config) -> axum::Router {
    test_app_with_pool(config).await.0
}

async fn test_app_with_pool(config: Config) -> (axum::Router, SqlitePool) {
    // Real SQLite database in a temp file (not a mock), unique per test.
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let path = std::env::temp_dir().join(format!("pronet-test-{}-{n}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let pool = connect_db(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    bootstrap_admin(&pool, "admin", "test-password-123")
        .await
        .unwrap();
    let app = build_app(pool.clone(), config);
    (app, pool)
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

async fn register_full(app: &axum::Router) -> (String, String, String) {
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
        v["device_id"].as_str().unwrap().to_string(),
        v["device_token"].as_str().unwrap().to_string(),
    )
}

async fn create_node(app: &axum::Router, admin: &str, name: &str) -> (String, String) {
    let (status, v, _) = call(
        app,
        "POST",
        "/api/v1/admin/nodes",
        Some(admin),
        Some(json!({ "name": name, "region": "DE" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    (
        v["id"].as_str().unwrap().to_string(),
        v["node_key"].as_str().unwrap().to_string(),
    )
}

async fn node_call(
    app: &axum::Router,
    method: &str,
    uri: &str,
    key: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut req = Request::builder().method(method).uri(uri);
    if let Some(k) = key {
        req = req.header("x-node-key", k);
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
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn counter_report(
    report_id: &str,
    user_id: &str,
    epoch: i64,
    sequence: i64,
    cumulative_up: i64,
    cumulative_down: i64,
) -> Value {
    json!({
        "report_id": report_id,
        "user_id": user_id,
        "counter_epoch": epoch,
        "counter_sequence": sequence,
        "cumulative_uplink_bytes": cumulative_up,
        "cumulative_downlink_bytes": cumulative_down,
        "period_end": now()
    })
}

async fn used_today(app: &axum::Router, token: &str) -> i64 {
    let (status, me, _) = call(app, "GET", "/api/v1/me", Some(token), None).await;
    assert_eq!(status, StatusCode::OK);
    me["subscription"]["used_today_bytes"].as_i64().unwrap()
}

#[tokio::test]
async fn health_ok() {
    let app = test_app().await;
    let (status, v, _) = call(&app, "GET", "/api/v1/health", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["status"], "ok");
    // Minimal: no version/service/environment fingerprint for public callers.
    assert_eq!(v.as_object().unwrap().len(), 1);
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

    let report = counter_report("r-1", &user_id, 1, 1, 100, 900);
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
    assert_eq!(v["applied"], true);
    assert_eq!(v["delta_uplink_bytes"], 100);
    assert_eq!(v["delta_downlink_bytes"], 900);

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
        rate_limit_user_per_minute: 2,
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

// ---------- fourth-audit tests ----------

#[tokio::test]
async fn counter_out_of_order_and_stale_epoch_ignored() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    let (user_id, token) = register(&app).await;
    let (node_id, node_key) = create_node(&app, &admin, "node-1").await;
    let uri = format!("/api/v1/nodes/{node_id}/usage");

    let (status, v) = node_call(
        &app,
        "POST",
        &uri,
        Some(&node_key),
        Some(counter_report("a1", &user_id, 7, 1, 40, 60)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["applied"], true);

    // Sequence jumps ahead: delta is cumulative diff (400 - 100).
    let (_, v) = node_call(
        &app,
        "POST",
        &uri,
        Some(&node_key),
        Some(counter_report("a3", &user_id, 7, 3, 160, 240)),
    )
    .await;
    assert_eq!(v["applied"], true);
    assert_eq!(used_today(&app, &token).await, 400);

    // Older sequence in the same epoch: acknowledged, stored raw, no delta.
    let (status, v) = node_call(
        &app,
        "POST",
        &uri,
        Some(&node_key),
        Some(counter_report("a2", &user_id, 7, 2, 100, 150)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["accepted"], true);
    assert_eq!(v["applied"], false);
    assert_eq!(v["reason"], "out_of_order");
    assert_eq!(used_today(&app, &token).await, 400);

    // Delayed report from before a restart (older epoch): stale, no delta.
    let (_, v) = node_call(
        &app,
        "POST",
        &uri,
        Some(&node_key),
        Some(counter_report("a0", &user_id, 6, 99, 10_000, 10_000)),
    )
    .await;
    assert_eq!(v["applied"], false);
    assert_eq!(v["reason"], "stale_epoch");
    assert_eq!(used_today(&app, &token).await, 400);
}

#[tokio::test]
async fn counter_node_restart_new_epoch_counts_from_zero() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    let (user_id, token) = register(&app).await;
    let (node_id, node_key) = create_node(&app, &admin, "node-1").await;
    let uri = format!("/api/v1/nodes/{node_id}/usage");

    let (_, v) = node_call(
        &app,
        "POST",
        &uri,
        Some(&node_key),
        Some(counter_report("b1", &user_id, 100, 5, 400, 600)),
    )
    .await;
    assert_eq!(v["applied"], true);
    assert_eq!(used_today(&app, &token).await, 1000);

    // Node restarts: new epoch, counters back near zero. The whole new
    // cumulative value is the delta, not a negative diff.
    let (_, v) = node_call(
        &app,
        "POST",
        &uri,
        Some(&node_key),
        Some(counter_report("b2", &user_id, 200, 1, 100, 200)),
    )
    .await;
    assert_eq!(v["applied"], true);
    assert_eq!(v["delta_uplink_bytes"], 100);
    assert_eq!(v["delta_downlink_bytes"], 200);
    assert_eq!(used_today(&app, &token).await, 1300);

    // Same new epoch continues diffing normally.
    let (_, v) = node_call(
        &app,
        "POST",
        &uri,
        Some(&node_key),
        Some(counter_report("b3", &user_id, 200, 2, 120, 230)),
    )
    .await;
    assert_eq!(v["delta_uplink_bytes"], 20);
    assert_eq!(v["delta_downlink_bytes"], 30);
    assert_eq!(used_today(&app, &token).await, 1350);
}

#[tokio::test]
async fn concurrent_duplicate_report_counted_once() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    let (user_id, token) = register(&app).await;
    let (node_id, node_key) = create_node(&app, &admin, "node-1").await;
    let uri = format!("/api/v1/nodes/{node_id}/usage");
    let report = counter_report("dup-1", &user_id, 1, 1, 250, 250);

    let mut handles = Vec::new();
    for _ in 0..8 {
        let app = app.clone();
        let uri = uri.clone();
        let key = node_key.clone();
        let report = report.clone();
        handles.push(tokio::spawn(async move {
            node_call(&app, "POST", &uri, Some(&key), Some(report)).await
        }));
    }
    let mut applied = 0;
    for h in handles {
        let (status, v) = h.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        if v["applied"] == true {
            applied += 1;
        } else {
            assert_eq!(v["duplicate"], true);
        }
    }
    assert_eq!(applied, 1);
    assert_eq!(used_today(&app, &token).await, 500);
}

#[tokio::test]
async fn concurrent_near_cap_reports_counted_exactly_and_cap_enforced() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    add_config(&app, &admin).await;
    let (user_id, token) = register(&app).await;
    // Cap 1000; four nodes each report 400 concurrently (total 1600).
    let (status, _, _) = call(
        &app,
        "PUT",
        &format!("/api/v1/admin/users/{user_id}/cap"),
        Some(&admin),
        Some(json!({ "daily_cap_bytes": 1000 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let mut handles = Vec::new();
    for i in 0..4 {
        let (node_id, node_key) = create_node(&app, &admin, &format!("node-{i}")).await;
        let app = app.clone();
        let uri = format!("/api/v1/nodes/{node_id}/usage");
        let report = counter_report(&format!("cap-{i}"), &user_id, 1, 1, 100, 300);
        handles.push(tokio::spawn(async move {
            node_call(&app, "POST", &uri, Some(&node_key), Some(report)).await
        }));
    }
    for h in handles {
        let (status, v) = h.await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["applied"], true);
    }
    // No lost updates under concurrency, and the cap now refuses access.
    assert_eq!(used_today(&app, &token).await, 1600);
    let (status, v, _) = call(&app, "GET", "/api/v1/subscription", Some(&token), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(v["error"]["code"], "daily_cap_exceeded");
}

#[tokio::test]
async fn revoked_subscription_no_access_and_renew_sets_dates_and_cap() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    add_config(&app, &admin).await;
    let (user_id, token) = register(&app).await;

    let (status, v, _) = call(
        &app,
        "POST",
        &format!("/api/v1/admin/users/{user_id}/revoke"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(v["change_id"].as_i64().unwrap() > 0);

    // Revoked: no new subscription access.
    let (status, v, _) = call(&app, "GET", "/api/v1/subscription", Some(&token), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(v["error"]["code"], "subscription_revoked");
    let (_, me, _) = call(&app, "GET", "/api/v1/me", Some(&token), None).await;
    assert_eq!(me["subscription"]["state"], "revoked");

    // Renew with a new cap, atomically: explicit start/end dates stored.
    let before = now();
    let (status, v, _) = call(
        &app,
        "POST",
        &format!("/api/v1/admin/users/{user_id}/renew"),
        Some(&admin),
        Some(json!({ "days": 30, "daily_cap_bytes": 5_000_000 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let starts = v["subscription_starts_at"].as_i64().unwrap();
    let ends = v["subscription_ends_at"].as_i64().unwrap();
    assert!(starts >= before && starts <= now());
    assert_eq!(ends - starts, 30 * 86_400);
    assert_eq!(v["daily_cap_bytes"], 5_000_000);

    let (_, me, _) = call(&app, "GET", "/api/v1/me", Some(&token), None).await;
    assert_eq!(me["subscription"]["state"], "active");
    assert_eq!(me["subscription"]["subscription_starts_at"], starts);
    assert_eq!(me["subscription"]["subscription_ends_at"], ends);
    assert_eq!(me["subscription"]["daily_cap_bytes"], 5_000_000);
    let (status, _, _) = call(&app, "GET", "/api/v1/subscription", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);

    // Renewing while active extends the end and keeps the start date.
    let (status, v, _) = call(
        &app,
        "POST",
        &format!("/api/v1/admin/users/{user_id}/renew"),
        Some(&admin),
        Some(json!({ "days": 10 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["subscription_starts_at"], starts);
    assert_eq!(
        v["subscription_ends_at"].as_i64().unwrap(),
        ends + 10 * 86_400
    );
    assert_eq!(v["daily_cap_bytes"], 5_000_000);
}

#[tokio::test]
async fn device_isolation_and_device_id_alone_never_authenticates() {
    let app = test_app().await;
    let (_, device_a, token_a) = register_full(&app).await;
    let (_, device_b, token_b) = register_full(&app).await;

    // Device A cannot read, rotate or revoke device B.
    for (method, uri) in [
        ("GET", format!("/api/v1/devices/{device_b}")),
        ("POST", format!("/api/v1/devices/{device_b}/rotate-token")),
        ("POST", format!("/api/v1/devices/{device_b}/revoke")),
    ] {
        let (status, v, _) = call(&app, method, &uri, Some(&token_a), None).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {uri}");
        assert_eq!(v["error"]["code"], "device_isolation");
    }
    // B is untouched.
    let (status, _, _) = call(&app, "GET", "/api/v1/me", Some(&token_b), None).await;
    assert_eq!(status, StatusCode::OK);

    // device_id alone is not a credential, in header or query form.
    let (status, _, _) = call(&app, "GET", "/api/v1/me", Some(&device_a), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &app,
        "GET",
        &format!("/api/v1/me?device_id={device_a}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(
        &app,
        "GET",
        &format!("/api/v1/devices/{device_a}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn token_rotation_invalidates_old_token() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    let (_, device_id, token) = register_full(&app).await;

    // Self-service rotation with the current token.
    let (status, v, _) = call(
        &app,
        "POST",
        &format!("/api/v1/devices/{device_id}/rotate-token"),
        Some(&token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token2 = v["device_token"].as_str().unwrap().to_string();
    assert_ne!(token2, token);
    let (status, _, _) = call(&app, "GET", "/api/v1/me", Some(&token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(&app, "GET", "/api/v1/me", Some(&token2), None).await;
    assert_eq!(status, StatusCode::OK);

    // Admin rotation also kills the previous token immediately.
    let (status, v, _) = call(
        &app,
        "POST",
        &format!("/api/v1/admin/devices/{device_id}/rotate-token"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let token3 = v["device_token"].as_str().unwrap().to_string();
    let (status, _, _) = call(&app, "GET", "/api/v1/me", Some(&token2), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = call(&app, "GET", "/api/v1/me", Some(&token3), None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn device_revocation_admin_and_self() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    let (user_id, device_id, token) = register_full(&app).await;

    // Admin lists the user's devices (no tokens exposed), then revokes.
    let (status, v, text) = call(
        &app,
        "GET",
        &format!("/api/v1/admin/users/{user_id}/devices"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["devices"][0]["device_id"], device_id);
    assert!(!text.contains(&token));

    let (status, v, _) = call(
        &app,
        "POST",
        &format!("/api/v1/admin/devices/{device_id}/revoke"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(v["change_id"].as_i64().unwrap() > 0);
    let (status, _, _) = call(&app, "GET", "/api/v1/me", Some(&token), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // A revoked device cannot rotate itself back to life.
    let (status, _, _) = call(
        &app,
        "POST",
        &format!("/api/v1/admin/devices/{device_id}/rotate-token"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Self-service revocation.
    let (_, device2, token2) = register_full(&app).await;
    let (status, _, _) = call(
        &app,
        "POST",
        &format!("/api/v1/devices/{device2}/revoke"),
        Some(&token2),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(&app, "GET", "/api/v1/me", Some(&token2), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn revocation_cursor_polling_returns_changes_in_order() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    let (user_id, _token) = register(&app).await;
    let (node_id, node_key) = create_node(&app, &admin, "node-1").await;
    let changes_uri = |cursor: i64| format!("/api/v1/nodes/{node_id}/changes?cursor={cursor}");

    // Fresh node: nothing yet, cursor stays at 0.
    let (status, v) = node_call(&app, "GET", &changes_uri(0), Some(&node_key), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["changes"].as_array().unwrap().len(), 0);
    assert_eq!(v["next_cursor"], 0);

    // Revoke, then poll: the change arrives with a monotonic id.
    call(
        &app,
        "POST",
        &format!("/api/v1/admin/users/{user_id}/revoke"),
        Some(&admin),
        None,
    )
    .await;
    let (_, v) = node_call(&app, "GET", &changes_uri(0), Some(&node_key), None).await;
    let changes = v["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["kind"], "subscription_revoked");
    assert_eq!(changes[0]["user_id"], user_id);
    assert_eq!(changes[0]["payload"]["state"], "revoked");
    let cursor = v["next_cursor"].as_i64().unwrap();
    assert_eq!(cursor, changes[0]["id"].as_i64().unwrap());

    // Polling from the new cursor: nothing re-delivered.
    let (_, v) = node_call(&app, "GET", &changes_uri(cursor), Some(&node_key), None).await;
    assert_eq!(v["changes"].as_array().unwrap().len(), 0);
    assert_eq!(v["next_cursor"], cursor);

    // Offline catch-up: several changes happen while the node is away;
    // one poll from the old cursor returns all of them in order.
    call(
        &app,
        "POST",
        &format!("/api/v1/admin/users/{user_id}/renew"),
        Some(&admin),
        Some(json!({ "days": 5 })),
    )
    .await;
    call(
        &app,
        "PUT",
        &format!("/api/v1/admin/users/{user_id}/cap"),
        Some(&admin),
        Some(json!({ "daily_cap_bytes": 12345 })),
    )
    .await;
    call(
        &app,
        "POST",
        &format!("/api/v1/admin/users/{user_id}/revoke"),
        Some(&admin),
        None,
    )
    .await;
    let (_, v) = node_call(&app, "GET", &changes_uri(cursor), Some(&node_key), None).await;
    let kinds: Vec<&str> = v["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        vec![
            "subscription_renewed",
            "cap_changed",
            "subscription_revoked"
        ]
    );
    let ids: Vec<i64> = v["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_i64().unwrap())
        .collect();
    assert!(ids.windows(2).all(|w| w[0] < w[1]));

    // The /revocations alias serves the same feed.
    let (status, v) = node_call(
        &app,
        "GET",
        &format!("/api/v1/nodes/{node_id}/revocations?cursor={cursor}"),
        Some(&node_key),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["changes"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn wrong_node_credential_rejected_everywhere() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    let (user_id, _token) = register(&app).await;
    let (node_id, _node_key) = create_node(&app, &admin, "node-1").await;
    let report = counter_report("w1", &user_id, 1, 1, 1, 1);

    for (method, uri, body) in [
        (
            "POST",
            format!("/api/v1/nodes/{node_id}/usage"),
            Some(report.clone()),
        ),
        ("POST", format!("/api/v1/nodes/{node_id}/heartbeat"), None),
        ("GET", format!("/api/v1/nodes/{node_id}/changes"), None),
    ] {
        let (status, _) = node_call(&app, method, &uri, Some("pnk_wrong"), body.clone()).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri} wrong key");
        let (status, _) = node_call(&app, method, &uri, None, body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri} no key");
    }
    // Unknown node id is a 404, not an auth bypass.
    let (status, _) = node_call(
        &app,
        "POST",
        "/api/v1/nodes/node_nope/heartbeat",
        Some("pnk_whatever"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn audit_log_records_admin_actions_without_secrets() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    add_config(&app, &admin).await;
    let (user_id, device_id, token) = register_full(&app).await;
    let (_node_id, node_key) = create_node(&app, &admin, "node-1").await;
    call(
        &app,
        "POST",
        &format!("/api/v1/admin/users/{user_id}/revoke"),
        Some(&admin),
        None,
    )
    .await;
    call(
        &app,
        "POST",
        &format!("/api/v1/admin/devices/{device_id}/rotate-token"),
        Some(&admin),
        None,
    )
    .await;

    let (status, v, text) = call(&app, "GET", "/api/v1/admin/audit-log", Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK);
    let actions: Vec<&str> = v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["action"].as_str().unwrap())
        .collect();
    for expected in [
        "admin_login",
        "config_created",
        "node_created",
        "subscription_revoked",
        "device_token_rotated",
    ] {
        assert!(
            actions.contains(&expected),
            "missing {expected}: {actions:?}"
        );
    }
    let revoke_entry = v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "subscription_revoked")
        .unwrap();
    assert_eq!(revoke_entry["actor_type"], "admin");
    assert_eq!(revoke_entry["actor_id"], "admin");
    assert_eq!(revoke_entry["target_type"], "user");
    assert_eq!(revoke_entry["target_id"], user_id);
    assert!(revoke_entry["created_at"].as_i64().unwrap() > 0);

    // No secrets anywhere in the audit log.
    assert!(!text.contains("vless://"));
    assert!(!text.contains(&node_key));
    assert!(!text.contains(&token));
    assert!(!text.contains("test-password-123"));

    // Device tokens cannot read the audit log.
    let (_, _, device_token) = register_full(&app).await;
    let (status, _, _) = call(
        &app,
        "GET",
        "/api/v1/admin/audit-log",
        Some(&device_token),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn separate_rate_limit_buckets_per_surface() {
    let app = test_app_with(Config {
        rate_limit_user_per_minute: 2,
        rate_limit_device_per_minute: 100,
        rate_limit_node_per_minute: 100,
        rate_limit_admin_per_minute: 100,
        ..Config::default()
    })
    .await;
    let mut token = String::new();
    for _ in 0..2 {
        let (status, v, _) = call(
            &app,
            "POST",
            "/api/v1/devices/register",
            None,
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        token = v["device_token"].as_str().unwrap().to_string();
    }
    // User bucket exhausted...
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
    // ...but admin and device surfaces have their own buckets.
    let admin = admin_token(&app).await;
    let (status, _, _) = call(&app, "GET", "/api/v1/me", Some(&token), None).await;
    assert_eq!(status, StatusCode::OK);
    let (node_id, node_key) = create_node(&app, &admin, "node-1").await;
    let (status, _) = node_call(
        &app,
        "POST",
        &format!("/api/v1/nodes/{node_id}/heartbeat"),
        Some(&node_key),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn node_ack_pending_and_config_drift_visible() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    let (user_id, _token) = register(&app).await;
    let (node_id, key) = create_node(&app, &admin, "fra-1").await;
    // A subscription change creates a pending change for the node.
    let (status, _, _) = call(
        &app,
        "POST",
        &format!("/api/v1/admin/users/{user_id}/revoke"),
        Some(&admin),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, v, _) = call(&app, "GET", "/api/v1/admin/nodes", Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK);
    let node = &v["nodes"][0];
    assert!(node["pending_changes"].as_i64().unwrap() >= 1);
    assert_eq!(node["config_drift"], false);
    // Node fetches and acks; pending drops to zero.
    let (status, feed) = node_call(
        &app,
        "GET",
        &format!("/api/v1/nodes/{node_id}/changes?cursor=0"),
        Some(&key),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let next = feed["next_cursor"].as_i64().unwrap();
    let (status, _) = node_call(
        &app,
        "POST",
        &format!("/api/v1/nodes/{node_id}/changes/ack"),
        Some(&key),
        Some(json!({ "cursor": next })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // Heartbeat reporting an old config version flags drift.
    let (status, hb) = node_call(
        &app,
        "POST",
        &format!("/api/v1/nodes/{node_id}/heartbeat"),
        Some(&key),
        Some(json!({ "applied_config_version": 1 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(hb["expected_config_version"].as_i64().unwrap() >= 0);
    let (_, v, _) = call(&app, "GET", "/api/v1/admin/nodes", Some(&admin), None).await;
    assert_eq!(v["nodes"][0]["pending_changes"], 0);
    assert_eq!(v["nodes"][0]["config_drift"], true);
}

#[tokio::test]
async fn node_key_rotation_kills_old_key() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    let (node_id, old_key) = create_node(&app, &admin, "fra-1").await;
    let (status, v, _) = call(
        &app,
        "POST",
        &format!("/api/v1/admin/nodes/{node_id}/rotate-key"),
        Some(&admin),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let new_key = v["node_key"].as_str().unwrap().to_string();
    assert_ne!(new_key, old_key);
    let (status, _) = node_call(
        &app,
        "POST",
        &format!("/api/v1/nodes/{node_id}/heartbeat"),
        Some(&old_key),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = node_call(
        &app,
        "POST",
        &format!("/api/v1/nodes/{node_id}/heartbeat"),
        Some(&new_key),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn reconciliation_ok_and_future_period_end_clamped_to_today() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    let (user_id, token) = register(&app).await;
    let (node_id, key) = create_node(&app, &admin, "fra-1").await;
    // Node clock two days in the future must not book traffic into a
    // future day to dodge today's cap.
    let mut report = counter_report("r-future", &user_id, 1, 1, 100, 900);
    report["period_end"] = json!(now() + 2 * 86_400);
    let (status, v) = node_call(
        &app,
        "POST",
        &format!("/api/v1/nodes/{node_id}/usage"),
        Some(&key),
        Some(report),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["applied"], true);
    assert_eq!(used_today(&app, &token).await, 1000);
    let (status, v, _) = call(
        &app,
        "GET",
        "/api/v1/admin/usage/reconciliation",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["ok"], true);
    assert_eq!(v["mismatches"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn admin_stats_counts_states_devices_nodes_and_usage() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    // Unauthenticated stats are rejected.
    let (status, _, _) = call(&app, "GET", "/api/v1/admin/stats", None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (user_a, _dev_a, _tok_a) = register_full(&app).await;
    let (user_b, _dev_b, _tok_b) = register_full(&app).await;
    add_config(&app, &admin).await;
    let (_node_id, _key) = create_node(&app, &admin, "fra-1").await;
    // Revoke one user so state tallies differ.
    let (status, _, _) = call(
        &app,
        "POST",
        &format!("/api/v1/admin/users/{user_b}/revoke"),
        Some(&admin),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let _ = user_a;

    let (status, v, _) = call(&app, "GET", "/api/v1/admin/stats", Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["users"]["total"], 2);
    assert_eq!(v["users"]["active"], 1);
    assert_eq!(v["users"]["revoked"], 1);
    assert_eq!(v["users"]["expired"], 0);
    assert_eq!(v["devices"]["total"], 2);
    assert_eq!(v["devices"]["online"], 2);
    assert_eq!(v["nodes"]["total"], 1);
    assert_eq!(v["nodes"]["offline"], 1);
    assert_eq!(v["configs"]["total"], 1);
    assert_eq!(v["configs"]["enabled"], 1);
    assert_eq!(v["usage"]["today_bytes"], 0);
    assert_eq!(v["alerts"]["cap_alerts"], 0);
    assert!(v["generated_at"].as_i64().unwrap() > 0);
}

async fn login_as(app: &axum::Router, username: &str, password: &str) -> (StatusCode, Value) {
    let (status, v, _) = call(
        app,
        "POST",
        "/api/v1/admin/login",
        None,
        Some(json!({ "username": username, "password": password })),
    )
    .await;
    (status, v)
}

/// Call with a User-Agent and a simulated TCP peer (ConnectInfo), the two
/// inputs the audit log records.
#[allow(clippy::too_many_arguments)]
async fn call_from(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    body: Option<Value>,
    ip: &str,
    user_agent: &str,
    forwarded_for: Option<&str>,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::USER_AGENT, user_agent);
    if let Some(t) = token {
        req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    if let Some(xff) = forwarded_for {
        req = req.header("x-forwarded-for", xff);
    }
    let body = match body {
        Some(v) => {
            req = req.header(header::CONTENT_TYPE, "application/json");
            Body::from(v.to_string())
        }
        None => Body::empty(),
    };
    let mut req = req.body(body).unwrap();
    let addr: std::net::SocketAddr = format!("{ip}:43210").parse().unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(addr));
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn rbac_viewer_read_only_support_no_secrets() {
    let (app, pool) = test_app_with_pool(Config::default()).await;
    bootstrap_admin_with_role(&pool, "support1", "support-password-1", "support")
        .await
        .unwrap();
    bootstrap_admin_with_role(&pool, "viewer1", "viewer-password-1", "viewer")
        .await
        .unwrap();
    assert!(bootstrap_admin_with_role(&pool, "x", "y", "superuser")
        .await
        .is_err());
    let admin = admin_token(&app).await;
    add_config(&app, &admin).await;
    let (user_id, _token) = register(&app).await;

    let (status, v) = login_as(&app, "viewer1", "viewer-password-1").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["role"], "viewer");
    let viewer = v["admin_token"].as_str().unwrap().to_string();
    // Viewer: operational reads yes...
    for uri in [
        "/api/v1/admin/users",
        "/api/v1/admin/stats",
        "/api/v1/admin/nodes",
        "/api/v1/admin/usage",
    ] {
        let (status, _, _) = call(&app, "GET", uri, Some(&viewer), None).await;
        assert_eq!(status, StatusCode::OK, "viewer GET {uri}");
    }
    // ...secrets and mutations no.
    for (method, uri, body) in [
        ("GET", "/api/v1/admin/configs", None),
        ("GET", "/api/v1/admin/audit-log", None),
        (
            "POST",
            &format!("/api/v1/admin/users/{user_id}/renew"),
            Some(json!({ "days": 30 })),
        ),
        ("POST", "/api/v1/admin/nodes", Some(json!({ "name": "n1" }))),
    ] {
        let (status, v, _) = call(&app, method, uri, Some(&viewer), body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "viewer {method} {uri}");
        assert_eq!(v["error"]["code"], "forbidden_role");
    }

    let (status, v) = login_as(&app, "support1", "support-password-1").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["role"], "support");
    let support = v["admin_token"].as_str().unwrap().to_string();
    // Support: user operations yes...
    let (status, _, _) = call(
        &app,
        "POST",
        &format!("/api/v1/admin/users/{user_id}/renew"),
        Some(&support),
        Some(json!({ "days": 30 })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    // ...share links, node keys and the audit log no.
    for (method, uri, body) in [
        ("GET", "/api/v1/admin/configs", None),
        ("GET", "/api/v1/admin/audit-log", None),
        ("POST", "/api/v1/admin/nodes", Some(json!({ "name": "n1" }))),
        (
            "POST",
            "/api/v1/admin/configs",
            Some(json!({
                "name": "x", "protocol": "vless",
                "share_link": "vless://00000000-0000-0000-0000-000000000000@example.com:443#x"
            })),
        ),
    ] {
        let (status, _, _) = call(&app, method, uri, Some(&support), body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "support {method} {uri}");
    }
    // Admin still does everything.
    let (status, _, _) = call(&app, "GET", "/api/v1/admin/configs", Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = call(&app, "GET", "/api/v1/admin/audit-log", Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn audit_log_records_ip_user_agent_and_failed_login() {
    let app = test_app().await;
    // Failed login from a known peer, with a spoofed X-Forwarded-For that
    // must be ignored while trust_proxy_headers is off (the default).
    let (status, _) = call_from(
        &app,
        "POST",
        "/api/v1/admin/login",
        None,
        Some(json!({ "username": "admin", "password": "wrong" })),
        "203.0.113.7",
        "AttackerScanner/1.0",
        Some("198.51.100.99"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let admin = admin_token(&app).await;
    let (status, _) = call_from(
        &app,
        "POST",
        "/api/v1/admin/configs",
        Some(&admin),
        Some(json!({
            "name": "DE 1", "protocol": "vless",
            "share_link": "vless://00000000-0000-0000-0000-000000000000@example.com:443#DE"
        })),
        "192.0.2.10",
        "ProNetPanel/1.0",
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, v, _) = call(&app, "GET", "/api/v1/admin/audit-log", Some(&admin), None).await;
    assert_eq!(status, StatusCode::OK);
    let entries = v["entries"].as_array().unwrap();
    let failed = entries
        .iter()
        .find(|e| e["action"] == "admin_login_failed")
        .expect("failed login audit row");
    assert_eq!(failed["ip"], "203.0.113.7");
    assert_eq!(failed["user_agent"], "AttackerScanner/1.0");
    let created = entries
        .iter()
        .find(|e| e["action"] == "config_created")
        .expect("config_created audit row");
    assert_eq!(created["ip"], "192.0.2.10");
    assert_eq!(created["user_agent"], "ProNetPanel/1.0");
}

#[tokio::test]
async fn audit_ip_uses_forwarded_for_only_when_proxy_trusted() {
    let config = Config {
        trust_proxy_headers: true,
        ..Config::default()
    };
    let app = test_app_with(config).await;
    let (status, _) = call_from(
        &app,
        "POST",
        "/api/v1/admin/login",
        None,
        Some(json!({ "username": "admin", "password": "wrong" })),
        "10.0.0.1",
        "Browser/1.0",
        Some("203.0.113.55, 10.0.0.1"),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let admin = admin_token(&app).await;
    let (_, v, _) = call(&app, "GET", "/api/v1/admin/audit-log", Some(&admin), None).await;
    let failed = v["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["action"] == "admin_login_failed")
        .unwrap()
        .clone();
    assert_eq!(failed["ip"], "203.0.113.55");
}

#[tokio::test]
async fn clock_skew_within_tolerance_ok_beyond_flagged_and_clamped() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    let (user_id, token) = register(&app).await;
    let (node_id, key) = create_node(&app, &admin, "skew-node").await;
    let report = |seq: i64, cumulative: i64, period_end: i64| {
        json!({
            "report_id": format!("skew-{seq}"),
            "user_id": user_id,
            "counter_epoch": 1,
            "counter_sequence": seq,
            "cumulative_uplink_bytes": 0,
            "cumulative_downlink_bytes": cumulative,
            "period_end": period_end
        })
    };
    // 60 s ahead: inside the 300 s tolerance, not flagged.
    let (status, v) = node_call(
        &app,
        "POST",
        &format!("/api/v1/nodes/{node_id}/usage"),
        Some(&key),
        Some(report(1, 100, now() + 60)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["clock_skew_exceeded"], false);
    assert!(v["clock_skew_seconds"].as_i64().unwrap() > 0);
    assert!(v["server_time"].as_i64().unwrap() > 0);
    // 1 h ahead: flagged as a broken clock, but still accepted and booked
    // to today (clamped), never into a future day.
    let (status, v) = node_call(
        &app,
        "POST",
        &format!("/api/v1/nodes/{node_id}/usage"),
        Some(&key),
        Some(report(2, 300, now() + 3600)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["clock_skew_exceeded"], true);
    assert_eq!(used_today(&app, &token).await, 300);
}

#[tokio::test]
async fn node_health_score_unknown_then_healthy_after_heartbeat() {
    let app = test_app().await;
    let admin = admin_token(&app).await;
    let (node_id, key) = create_node(&app, &admin, "health-node").await;
    // Never seen: score is null/unknown, not 0.
    let (status, v, _) = call(
        &app,
        "GET",
        &format!("/api/v1/admin/nodes/{node_id}/health"),
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(v["health_score"].is_null());
    assert_eq!(v["health_status"], "unknown");
    let (status, _, _) = call(
        &app,
        "GET",
        "/api/v1/admin/nodes/node_nope/health",
        Some(&admin),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // After a heartbeat the node scores as healthy in both the endpoint
    // and the list.
    let (status, _) = node_call(
        &app,
        "POST",
        &format!("/api/v1/nodes/{node_id}/heartbeat"),
        Some(&key),
        Some(json!({})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, v, _) = call(
        &app,
        "GET",
        &format!("/api/v1/admin/nodes/{node_id}/health"),
        Some(&admin),
        None,
    )
    .await;
    assert!(v["health_score"].as_i64().unwrap() >= 80, "{v}");
    assert_eq!(v["health_status"], "healthy");
    let (_, v, _) = call(&app, "GET", "/api/v1/admin/nodes", Some(&admin), None).await;
    assert_eq!(v["nodes"][0]["health_status"], "healthy");
}

#[tokio::test]
async fn openapi_yaml_is_served() {
    let app = test_app().await;
    let (status, _, text) = call(&app, "GET", "/api/v1/openapi.yaml", None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(text.contains("openapi: 3.1.0"));
    assert!(text.contains("/admin/audit-log:"));
    assert!(text.contains("/nodes/{id}/usage:"));
}
