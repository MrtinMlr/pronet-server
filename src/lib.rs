//! ProNet backend API v1.
//!
//! One Rust service that the Android app talks to now and the admin panel
//! will talk to later. VPN nodes (Xray) are separate infrastructure: they
//! only report usage counters here, authenticated by a node key.
//!
//! Security rules enforced throughout:
//! - Device tokens, node keys and admin session tokens are stored only as
//!   SHA-256 hashes; plaintext is returned exactly once at creation.
//! - Config share links (which contain secrets) are only ever returned to
//!   an authenticated device with an active, in-cap subscription, or to an
//!   authenticated admin. Never in public responses, never in logs.
//! - Usage comes from node counters, never from app reports, and node
//!   reports are idempotent by `report_id`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use sqlx::{Row, SqlitePool};
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_DAILY_CAP: i64 = 1_073_741_824; // 1 GiB

#[derive(Clone, Debug)]
pub struct Config {
    pub max_devices_per_user: i64,
    pub rate_limit_per_minute: u32,
    pub admin_session_ttl_secs: i64,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_devices_per_user: 5,
            rate_limit_per_minute: 120,
            admin_session_ttl_secs: 12 * 3600,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub config: Config,
    rate: Arc<Mutex<HashMap<String, (i64, u32)>>>,
}

pub async fn connect_db(url: &str) -> Result<SqlitePool, sqlx::Error> {
    let opts: SqliteConnectOptions = url.parse::<SqliteConnectOptions>()?.create_if_missing(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opts)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

/// Bootstrap the single admin from env-style credentials. Idempotent:
/// re-running with the same username updates the password hash.
pub async fn bootstrap_admin(
    pool: &SqlitePool,
    username: &str,
    password: &str,
) -> Result<(), String> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| e.to_string())?
        .to_string();
    sqlx::query(
        "INSERT INTO admins (id, username, password_hash, created_at) VALUES (?, ?, ?, ?) \
         ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash",
    )
    .bind(new_id("adm"))
    .bind(username)
    .bind(hash)
    .bind(now())
    .execute(pool)
    .await
    .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn build_app(pool: SqlitePool, config: Config) -> Router {
    let state = AppState {
        pool,
        config,
        rate: Arc::new(Mutex::new(HashMap::new())),
    };
    let api = Router::new()
        .route("/health", get(health))
        .route("/devices/register", post(register_device))
        .route("/me", get(me))
        .route("/subscription", get(subscription))
        .route("/nodes/{id}/usage", post(node_usage))
        .route("/nodes/{id}/heartbeat", post(node_heartbeat))
        .route("/admin/login", post(admin_login))
        .route(
            "/admin/configs",
            get(admin_list_configs).post(admin_create_config),
        )
        .route(
            "/admin/configs/{id}",
            put(admin_update_config).delete(admin_delete_config),
        )
        .route("/admin/users", get(admin_list_users))
        .route("/admin/users/{id}/renew", post(admin_renew_user))
        .route("/admin/users/{id}/revoke", post(admin_revoke_user))
        .route("/admin/users/{id}/activate", post(admin_activate_user))
        .route("/admin/users/{id}/cap", put(admin_set_cap))
        .route(
            "/admin/nodes",
            get(admin_list_nodes).post(admin_create_node),
        )
        .route("/admin/usage", get(admin_usage));
    Router::new()
        .nest("/api/v1", api)
        .layer(middleware::from_fn_with_state(state.clone(), rate_limit))
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

// ---------- helpers ----------

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn day_start(ts: i64) -> i64 {
    ts - ts.rem_euclid(86_400)
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", random_hex(12))
}

fn hash_token(token: &str) -> String {
    let digest = Sha256::digest(token.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

struct ApiError(StatusCode, &'static str, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (
            self.0,
            Json(json!({ "error": { "code": self.1, "message": self.2 } })),
        )
            .into_response()
    }
}

fn err(status: StatusCode, code: &'static str, msg: impl Into<String>) -> ApiError {
    ApiError(status, code, msg.into())
}

fn db_err(e: sqlx::Error) -> ApiError {
    tracing::error!(error = %e, "database error");
    err(
        StatusCode::INTERNAL_SERVER_ERROR,
        "internal",
        "internal error",
    )
}

type ApiResult<T> = Result<T, ApiError>;

fn bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(|s| s.trim().to_string())
}

struct DeviceAuth {
    user_id: String,
    device_id: String,
}

async fn auth_device(state: &AppState, headers: &HeaderMap) -> ApiResult<DeviceAuth> {
    let token = bearer(headers).ok_or_else(|| {
        err(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "device token required",
        )
    })?;
    let row = sqlx::query("SELECT id, user_id FROM devices WHERE token_hash = ?")
        .bind(hash_token(&token))
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| {
            err(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "invalid device token",
            )
        })?;
    let auth = DeviceAuth {
        device_id: row.get("id"),
        user_id: row.get("user_id"),
    };
    let _ = sqlx::query("UPDATE devices SET last_seen_at = ? WHERE id = ?")
        .bind(now())
        .bind(&auth.device_id)
        .execute(&state.pool)
        .await;
    Ok(auth)
}

async fn auth_admin(state: &AppState, headers: &HeaderMap) -> ApiResult<String> {
    let token = bearer(headers).ok_or_else(|| {
        err(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "admin token required",
        )
    })?;
    let row = sqlx::query("SELECT admin_id, expires_at FROM admin_sessions WHERE token_hash = ?")
        .bind(hash_token(&token))
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| {
            err(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "invalid admin token",
            )
        })?;
    if row.get::<i64, _>("expires_at") <= now() {
        return Err(err(
            StatusCode::UNAUTHORIZED,
            "session_expired",
            "admin session expired",
        ));
    }
    Ok(row.get("admin_id"))
}

async fn auth_node(state: &AppState, headers: &HeaderMap, node_id: &str) -> ApiResult<()> {
    let key = headers
        .get("x-node-key")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            err(
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "node key required",
            )
        })?;
    let row = sqlx::query("SELECT key_hash FROM nodes WHERE id = ?")
        .bind(node_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "node_not_found", "node not found"))?;
    if row.get::<String, _>("key_hash") != hash_token(key) {
        return Err(err(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "invalid node key",
        ));
    }
    let _ = sqlx::query("UPDATE nodes SET last_seen_at = ? WHERE id = ?")
        .bind(now())
        .bind(node_id)
        .execute(&state.pool)
        .await;
    Ok(())
}

async fn usage_today(pool: &SqlitePool, user_id: &str) -> ApiResult<i64> {
    let start = day_start(now());
    let row = sqlx::query(
        "SELECT COALESCE(SUM(upload_bytes + download_bytes), 0) AS total \
         FROM usage_reports WHERE user_id = ? AND period_end >= ? AND period_end < ?",
    )
    .bind(user_id)
    .bind(start)
    .bind(start + 86_400)
    .fetch_one(pool)
    .await
    .map_err(db_err)?;
    Ok(row.get("total"))
}

struct UserRow {
    id: String,
    status: String,
    daily_cap_bytes: i64,
    expires_at: Option<i64>,
    created_at: i64,
}

async fn get_user(pool: &SqlitePool, id: &str) -> ApiResult<UserRow> {
    let row = sqlx::query(
        "SELECT id, status, daily_cap_bytes, expires_at, created_at FROM users WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(pool)
    .await
    .map_err(db_err)?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "user_not_found", "user not found"))?;
    Ok(UserRow {
        id: row.get("id"),
        status: row.get("status"),
        daily_cap_bytes: row.get("daily_cap_bytes"),
        expires_at: row.get("expires_at"),
        created_at: row.get("created_at"),
    })
}

fn subscription_state(user: &UserRow) -> &'static str {
    if user.status == "revoked" {
        "revoked"
    } else if user.expires_at.map(|e| e <= now()).unwrap_or(false) {
        "expired"
    } else {
        "active"
    }
}

// ---------- rate limiting ----------

async fn rate_limit(State(state): State<AppState>, req: Request, next: Next) -> Response {
    // Only throttle public/auth surfaces; node usage reports are already
    // authenticated by node key and may legitimately burst after downtime.
    let path = req.uri().path().to_string();
    let throttled = path.ends_with("/devices/register")
        || path.ends_with("/admin/login")
        || path.ends_with("/subscription");
    if throttled {
        let ip = req
            .extensions()
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip().to_string())
            .unwrap_or_else(|| "unknown".to_string());
        let key = format!("{ip}:{path}");
        let minute = now() / 60;
        let mut map = state.rate.lock().unwrap();
        let entry = map.entry(key).or_insert((minute, 0));
        if entry.0 != minute {
            *entry = (minute, 0);
        }
        entry.1 += 1;
        if entry.1 > state.config.rate_limit_per_minute {
            return err(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many requests, slow down",
            )
            .into_response();
        }
    }
    next.run(req).await
}

// ---------- public / device endpoints ----------

async fn health() -> Json<Value> {
    Json(json!({ "status": "ok", "service": "pronet-server", "version": VERSION }))
}

#[derive(Deserialize)]
struct RegisterDevice {
    name: Option<String>,
    platform: Option<String>,
}

/// Anonymous, device-first registration. Without an Authorization header a
/// new anonymous user is created; with a valid device token the new device
/// is linked to the same user (device limit enforced).
async fn register_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<RegisterDevice>,
) -> ApiResult<impl IntoResponse> {
    let user_id = if bearer(&headers).is_some() {
        let auth = auth_device(&state, &headers).await?;
        let count: i64 = sqlx::query("SELECT COUNT(*) AS c FROM devices WHERE user_id = ?")
            .bind(&auth.user_id)
            .fetch_one(&state.pool)
            .await
            .map_err(db_err)?
            .get("c");
        if count >= state.config.max_devices_per_user {
            return Err(err(
                StatusCode::FORBIDDEN,
                "device_limit",
                "device limit reached for this user",
            ));
        }
        auth.user_id
    } else {
        let id = new_id("usr");
        sqlx::query(
            "INSERT INTO users (id, status, daily_cap_bytes, expires_at, created_at) \
             VALUES (?, 'active', ?, NULL, ?)",
        )
        .bind(&id)
        .bind(DEFAULT_DAILY_CAP)
        .bind(now())
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
        id
    };

    let device_id = new_id("dev");
    let token = format!("pnd_{}", random_hex(32));
    sqlx::query(
        "INSERT INTO devices (id, user_id, name, platform, token_hash, created_at, last_seen_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&device_id)
    .bind(&user_id)
    .bind(&body.name)
    .bind(&body.platform)
    .bind(hash_token(&token))
    .bind(now())
    .bind(now())
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "user_id": user_id,
            "device_id": device_id,
            "device_token": token,
        })),
    ))
}

async fn me(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    let auth = auth_device(&state, &headers).await?;
    let user = get_user(&state.pool, &auth.user_id).await?;
    let used = usage_today(&state.pool, &user.id).await?;
    Ok(Json(json!({
        "user_id": user.id,
        "device_id": auth.device_id,
        "subscription": {
            "state": subscription_state(&user),
            "expires_at": user.expires_at,
            "daily_cap_bytes": user.daily_cap_bytes,
            "used_today_bytes": used,
        }
    })))
}

#[derive(Deserialize)]
struct SubscriptionQuery {
    format: Option<String>,
}

/// The subscription feed the app imports. Default: standard base64 share
/// links. `?format=json` returns structured configs. Enforces subscription
/// state and the daily cap from node-reported usage.
async fn subscription(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SubscriptionQuery>,
) -> ApiResult<Response> {
    let auth = auth_device(&state, &headers).await?;
    let user = get_user(&state.pool, &auth.user_id).await?;
    match subscription_state(&user) {
        "revoked" => {
            return Err(err(
                StatusCode::FORBIDDEN,
                "subscription_revoked",
                "subscription revoked",
            ))
        }
        "expired" => {
            return Err(err(
                StatusCode::FORBIDDEN,
                "subscription_expired",
                "subscription expired",
            ))
        }
        _ => {}
    }
    let used = usage_today(&state.pool, &user.id).await?;
    if used >= user.daily_cap_bytes {
        return Err(err(
            StatusCode::FORBIDDEN,
            "daily_cap_exceeded",
            "daily usage cap reached",
        ));
    }

    let rows = sqlx::query(
        "SELECT id, name, protocol, share_link, country, city FROM configs \
         WHERE enabled = 1 ORDER BY sort_order, created_at",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;

    if q.format.as_deref() == Some("json") {
        let configs: Vec<Value> = rows
            .iter()
            .map(|r| {
                json!({
                    "id": r.get::<String, _>("id"),
                    "name": r.get::<String, _>("name"),
                    "protocol": r.get::<String, _>("protocol"),
                    "share_link": r.get::<String, _>("share_link"),
                    "country": r.get::<Option<String>, _>("country"),
                    "city": r.get::<Option<String>, _>("city"),
                })
            })
            .collect();
        return Ok(Json(json!({
            "configs": configs,
            "used_today_bytes": used,
            "daily_cap_bytes": user.daily_cap_bytes,
            "expires_at": user.expires_at,
        }))
        .into_response());
    }

    let links: Vec<String> = rows
        .iter()
        .map(|r| r.get::<String, _>("share_link"))
        .collect();
    let body = B64.encode(links.join("\n"));
    Ok((
        [
            (
                header::CONTENT_TYPE,
                "text/plain; charset=utf-8".to_string(),
            ),
            (
                header::HeaderName::from_static("subscription-userinfo"),
                format!(
                    "upload=0; download={used}; total={}; expire={}",
                    user.daily_cap_bytes,
                    user.expires_at.unwrap_or(0)
                ),
            ),
        ],
        body,
    )
        .into_response())
}

// ---------- node endpoints ----------

#[derive(Deserialize)]
struct UsageReport {
    report_id: String,
    user_id: String,
    device_id: Option<String>,
    upload_bytes: i64,
    download_bytes: i64,
    period_end: i64,
}

/// Idempotent usage intake from a VPN node. Retrying the same `report_id`
/// returns `duplicate: true` and does not double-count. Backfill after node
/// downtime is accepted: `period_end` may be in the past.
async fn node_usage(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Json(body): Json<UsageReport>,
) -> ApiResult<Json<Value>> {
    auth_node(&state, &headers, &node_id).await?;
    if body.upload_bytes < 0 || body.download_bytes < 0 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid_usage",
            "byte counts must be >= 0",
        ));
    }
    // User must exist; unknown users are rejected so accounting never
    // silently attaches traffic to nobody.
    get_user(&state.pool, &body.user_id).await?;

    let result = sqlx::query(
        "INSERT OR IGNORE INTO usage_reports \
         (report_id, node_id, user_id, device_id, upload_bytes, download_bytes, period_end, received_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&body.report_id)
    .bind(&node_id)
    .bind(&body.user_id)
    .bind(&body.device_id)
    .bind(body.upload_bytes)
    .bind(body.download_bytes)
    .bind(body.period_end)
    .bind(now())
    .execute(&state.pool)
    .await
    .map_err(db_err)?;

    Ok(Json(json!({
        "accepted": true,
        "duplicate": result.rows_affected() == 0,
    })))
}

async fn node_heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth_node(&state, &headers, &node_id).await?;
    Ok(Json(json!({ "ok": true, "server_time": now() })))
}

// ---------- admin endpoints (panel-ready) ----------

#[derive(Deserialize)]
struct AdminLogin {
    username: String,
    password: String,
}

async fn admin_login(
    State(state): State<AppState>,
    Json(body): Json<AdminLogin>,
) -> ApiResult<Json<Value>> {
    let row = sqlx::query("SELECT id, password_hash FROM admins WHERE username = ?")
        .bind(&body.username)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?;
    let invalid = || {
        err(
            StatusCode::UNAUTHORIZED,
            "invalid_credentials",
            "invalid username or password",
        )
    };
    let row = row.ok_or_else(invalid)?;
    let stored: String = row.get("password_hash");
    let parsed = PasswordHash::new(&stored).map_err(|_| invalid())?;
    Argon2::default()
        .verify_password(body.password.as_bytes(), &parsed)
        .map_err(|_| invalid())?;

    let token = format!("pna_{}", random_hex(32));
    let expires = now() + state.config.admin_session_ttl_secs;
    sqlx::query(
        "INSERT INTO admin_sessions (token_hash, admin_id, expires_at, created_at) VALUES (?, ?, ?, ?)",
    )
    .bind(hash_token(&token))
    .bind(row.get::<String, _>("id"))
    .bind(expires)
    .bind(now())
    .execute(&state.pool)
    .await
    .map_err(db_err)?;
    Ok(Json(json!({ "admin_token": token, "expires_at": expires })))
}

#[derive(Deserialize, Serialize)]
struct ConfigInput {
    name: String,
    protocol: String,
    share_link: String,
    country: Option<String>,
    city: Option<String>,
    enabled: Option<bool>,
    sort_order: Option<i64>,
}

const PROTOCOLS: [&str; 6] = ["vless", "vmess", "trojan", "ss", "wireguard", "hysteria2"];

fn validate_config(input: &ConfigInput) -> ApiResult<()> {
    if input.name.trim().is_empty() || input.name.len() > 120 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid_config",
            "name required (max 120 chars)",
        ));
    }
    if !PROTOCOLS.contains(&input.protocol.as_str()) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid_config",
            format!("protocol must be one of {}", PROTOCOLS.join(", ")),
        ));
    }
    let scheme = format!("{}://", input.protocol);
    if !input.share_link.starts_with(&scheme) || input.share_link.len() > 4096 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid_config",
            "share_link must start with the protocol scheme",
        ));
    }
    Ok(())
}

fn config_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    json!({
        "id": r.get::<String, _>("id"),
        "name": r.get::<String, _>("name"),
        "protocol": r.get::<String, _>("protocol"),
        "share_link": r.get::<String, _>("share_link"),
        "country": r.get::<Option<String>, _>("country"),
        "city": r.get::<Option<String>, _>("city"),
        "enabled": r.get::<i64, _>("enabled") != 0,
        "sort_order": r.get::<i64, _>("sort_order"),
        "created_at": r.get::<i64, _>("created_at"),
        "updated_at": r.get::<i64, _>("updated_at"),
    })
}

async fn admin_list_configs(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    let rows = sqlx::query("SELECT * FROM configs ORDER BY sort_order, created_at")
        .fetch_all(&state.pool)
        .await
        .map_err(db_err)?;
    Ok(Json(
        json!({ "configs": rows.iter().map(config_json).collect::<Vec<_>>() }),
    ))
}

async fn admin_create_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<ConfigInput>,
) -> ApiResult<impl IntoResponse> {
    auth_admin(&state, &headers).await?;
    validate_config(&input)?;
    let id = new_id("cfg");
    sqlx::query(
        "INSERT INTO configs (id, name, protocol, share_link, country, city, enabled, sort_order, created_at, updated_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&id)
    .bind(&input.name)
    .bind(&input.protocol)
    .bind(&input.share_link)
    .bind(&input.country)
    .bind(&input.city)
    .bind(input.enabled.unwrap_or(true) as i64)
    .bind(input.sort_order.unwrap_or(0))
    .bind(now())
    .bind(now())
    .execute(&state.pool)
    .await
    .map_err(db_err)?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

async fn admin_update_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<ConfigInput>,
) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    validate_config(&input)?;
    let result = sqlx::query(
        "UPDATE configs SET name = ?, protocol = ?, share_link = ?, country = ?, city = ?, \
         enabled = ?, sort_order = ?, updated_at = ? WHERE id = ?",
    )
    .bind(&input.name)
    .bind(&input.protocol)
    .bind(&input.share_link)
    .bind(&input.country)
    .bind(&input.city)
    .bind(input.enabled.unwrap_or(true) as i64)
    .bind(input.sort_order.unwrap_or(0))
    .bind(now())
    .bind(&id)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;
    if result.rows_affected() == 0 {
        return Err(err(
            StatusCode::NOT_FOUND,
            "config_not_found",
            "config not found",
        ));
    }
    Ok(Json(json!({ "ok": true })))
}

async fn admin_delete_config(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    let result = sqlx::query("DELETE FROM configs WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    if result.rows_affected() == 0 {
        return Err(err(
            StatusCode::NOT_FOUND,
            "config_not_found",
            "config not found",
        ));
    }
    Ok(Json(json!({ "ok": true })))
}

async fn admin_list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT u.id, u.status, u.daily_cap_bytes, u.expires_at, u.created_at, \
         (SELECT COUNT(*) FROM devices d WHERE d.user_id = u.id) AS device_count \
         FROM users u ORDER BY u.created_at",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;
    let mut users = Vec::new();
    for r in &rows {
        let user = UserRow {
            id: r.get("id"),
            status: r.get("status"),
            daily_cap_bytes: r.get("daily_cap_bytes"),
            expires_at: r.get("expires_at"),
            created_at: r.get("created_at"),
        };
        users.push(json!({
            "id": user.id,
            "state": subscription_state(&user),
            "daily_cap_bytes": user.daily_cap_bytes,
            "used_today_bytes": usage_today(&state.pool, &user.id).await?,
            "expires_at": user.expires_at,
            "device_count": r.get::<i64, _>("device_count"),
            "created_at": user.created_at,
        }));
    }
    Ok(Json(json!({ "users": users })))
}

#[derive(Deserialize)]
struct RenewInput {
    days: i64,
}

async fn admin_renew_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<RenewInput>,
) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    if input.days <= 0 || input.days > 3650 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid_days",
            "days must be 1..=3650",
        ));
    }
    let user = get_user(&state.pool, &id).await?;
    let base = user.expires_at.filter(|e| *e > now()).unwrap_or_else(now);
    let expires = base + input.days * 86_400;
    sqlx::query("UPDATE users SET expires_at = ?, status = 'active' WHERE id = ?")
        .bind(expires)
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    Ok(Json(json!({ "ok": true, "expires_at": expires })))
}

async fn admin_revoke_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    get_user(&state.pool, &id).await?;
    sqlx::query("UPDATE users SET status = 'revoked' WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    Ok(Json(json!({ "ok": true })))
}

async fn admin_activate_user(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    get_user(&state.pool, &id).await?;
    sqlx::query("UPDATE users SET status = 'active' WHERE id = ?")
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct CapInput {
    daily_cap_bytes: i64,
}

async fn admin_set_cap(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<CapInput>,
) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    if input.daily_cap_bytes < 0 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid_cap",
            "cap must be >= 0",
        ));
    }
    get_user(&state.pool, &id).await?;
    sqlx::query("UPDATE users SET daily_cap_bytes = ? WHERE id = ?")
        .bind(input.daily_cap_bytes)
        .bind(&id)
        .execute(&state.pool)
        .await
        .map_err(db_err)?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
struct NodeInput {
    name: String,
    region: Option<String>,
}

async fn admin_create_node(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(input): Json<NodeInput>,
) -> ApiResult<impl IntoResponse> {
    auth_admin(&state, &headers).await?;
    if input.name.trim().is_empty() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid_node",
            "name required",
        ));
    }
    let id = new_id("node");
    let key = format!("pnk_{}", random_hex(32));
    sqlx::query(
        "INSERT INTO nodes (id, name, region, key_hash, last_seen_at, created_at) VALUES (?, ?, ?, ?, NULL, ?)",
    )
    .bind(&id)
    .bind(&input.name)
    .bind(&input.region)
    .bind(hash_token(&key))
    .bind(now())
    .execute(&state.pool)
    .await
    .map_err(db_err)?;
    // Node key is returned exactly once; only its hash is stored.
    Ok((
        StatusCode::CREATED,
        Json(json!({ "id": id, "node_key": key })),
    ))
}

async fn admin_list_nodes(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT id, name, region, last_seen_at, created_at FROM nodes ORDER BY created_at",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;
    let nodes: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<String, _>("id"),
                "name": r.get::<String, _>("name"),
                "region": r.get::<Option<String>, _>("region"),
                "last_seen_at": r.get::<Option<i64>, _>("last_seen_at"),
                "created_at": r.get::<i64, _>("created_at"),
            })
        })
        .collect();
    Ok(Json(json!({ "nodes": nodes })))
}

#[derive(Deserialize)]
struct UsageQuery {
    user_id: Option<String>,
    days: Option<i64>,
}

async fn admin_usage(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<UsageQuery>,
) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    let days = q.days.unwrap_or(7).clamp(1, 366);
    let since = day_start(now()) - (days - 1) * 86_400;
    let rows = sqlx::query(
        "SELECT user_id, CAST(period_end / 86400 AS INTEGER) AS day, \
         SUM(upload_bytes) AS up, SUM(download_bytes) AS down \
         FROM usage_reports WHERE period_end >= ? AND (? IS NULL OR user_id = ?) \
         GROUP BY user_id, day ORDER BY day",
    )
    .bind(since)
    .bind(&q.user_id)
    .bind(&q.user_id)
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;
    let daily: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "user_id": r.get::<String, _>("user_id"),
                "day_start": r.get::<i64, _>("day") * 86_400,
                "upload_bytes": r.get::<i64, _>("up"),
                "download_bytes": r.get::<i64, _>("down"),
            })
        })
        .collect();
    Ok(Json(json!({ "daily": daily })))
}
