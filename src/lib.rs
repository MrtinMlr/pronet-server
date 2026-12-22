//! ProNet backend API v1.
//!
//! One Rust service that the Android app talks to now and the admin panel
//! will talk to later. VPN nodes (Xray) are separate infrastructure: they
//! only report usage counters here, authenticated by a node key.
//!
//! Security rules enforced throughout:
//! - Device tokens, node keys and admin session tokens are stored only as
//!   SHA-256 hashes; plaintext is returned exactly once at creation. This
//!   is deliberate, not a shortcut: these tokens are 256-bit random values
//!   (32 bytes from the OS RNG), so a leaked hash cannot be brute-forced
//!   or dictionary-attacked the way a human password can, and a fast hash
//!   keeps auth an indexed lookup. A slow salted hash (Argon2id/bcrypt)
//!   would add no security here -- it exists for low-entropy passwords,
//!   which is exactly where this codebase uses Argon2id (admin logins) --
//!   and would hurt: salted hashes cannot be looked up by index, so every
//!   request would need a table scan plus an expensive verify, a built-in
//!   denial-of-service lever. See docs/adr/0002-token-hashing.md.
//! - Admin accounts have roles (admin / support / viewer). Only `admin`
//!   can read config share links, manage nodes/keys or read the audit
//!   log; `support` can run user/device operations; `viewer` is read-only
//!   and never sees share links or node keys.
//! - Audit rows record the actor's IP and User-Agent (forensics). The IP
//!   is the TCP peer unless `trust_proxy_headers` is enabled, in which
//!   case the first `X-Forwarded-For` entry is used -- only enable that
//!   behind a reverse proxy that sets/strips the header itself.
//! - Config share links (which contain secrets) are only ever returned to
//!   an authenticated device with an active, in-cap subscription, or to an
//!   authenticated admin. Never in public responses, never in logs.
//! - Usage comes from node counters, never from app reports. Nodes report
//!   cumulative counters with an epoch + sequence; the backend diffs them
//!   against stored counter state (reset/out-of-order/duplicate safe) and
//!   keeps raw reports separate from the daily aggregation.
//! - Revocations propagate to nodes through a cursor-based changes feed
//!   (eventual consistency: nodes poll, offline nodes catch up).
//! - Every admin mutation is written to an audit log (secret-free).
//! - `device_id` alone never authenticates; only the device token does.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use axum::extract::{ConnectInfo, FromRequestParts, Path, Query, Request, State};
use axum::http::request::Parts;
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
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::Row;
pub use sqlx::SqlitePool;
use tower_http::cors::CorsLayer;
use tower_http::trace::TraceLayer;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_DAILY_CAP: i64 = 1_073_741_824; // 1 GiB

#[derive(Clone, Debug)]
pub struct Config {
    pub max_devices_per_user: i64,
    /// Public/user surface (device registration), per IP per minute.
    pub rate_limit_user_per_minute: u32,
    /// Authenticated device surface (/me, /subscription, device self-service).
    pub rate_limit_device_per_minute: u32,
    /// Node surface (usage reports, heartbeat, changes polling).
    pub rate_limit_node_per_minute: u32,
    /// Admin surface (login + /admin/*).
    pub rate_limit_admin_per_minute: u32,
    pub admin_session_ttl_secs: i64,
    /// How far a node clock may run ahead of server time before a usage
    /// report is flagged `clock_skew_exceeded`. Reports are never booked
    /// into a future day regardless (attribution clamps to server time);
    /// the tolerance only decides what counts as a broken node clock
    /// worth surfacing to operators instead of normal drift.
    pub clock_skew_tolerance_secs: i64,
    /// Trust `X-Forwarded-For` for the audit-log IP. Only safe behind a
    /// reverse proxy that overwrites the header; otherwise clients could
    /// spoof their audit IP.
    pub trust_proxy_headers: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_devices_per_user: 5,
            rate_limit_user_per_minute: 60,
            rate_limit_device_per_minute: 240,
            rate_limit_node_per_minute: 600,
            rate_limit_admin_per_minute: 120,
            admin_session_ttl_secs: 12 * 3600,
            clock_skew_tolerance_secs: 300,
            trust_proxy_headers: false,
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
    let opts: SqliteConnectOptions = url
        .parse::<SqliteConnectOptions>()?
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .busy_timeout(std::time::Duration::from_secs(10))
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(opts)
        .await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

/// Admin roles, most to least privileged. `admin` can do everything,
/// including reading config share links and the audit log. `support` can
/// run user/device operations (renew, revoke, cap, device revoke/rotate)
/// and read operational data, but never sees share links or node keys.
/// `viewer` is read-only operational data, also without secrets.
pub const ROLES: [&str; 3] = ["admin", "support", "viewer"];

/// Bootstrap the full admin from env-style credentials. Idempotent:
/// re-running with the same username updates the password hash and role.
pub async fn bootstrap_admin(
    pool: &SqlitePool,
    username: &str,
    password: &str,
) -> Result<(), String> {
    bootstrap_admin_with_role(pool, username, password, "admin").await
}

/// Bootstrap (create or update) an admin-panel account with a role.
/// Passwords are low-entropy human secrets, so they get Argon2id --
/// unlike the 256-bit random tokens, which get SHA-256 (see crate docs).
pub async fn bootstrap_admin_with_role(
    pool: &SqlitePool,
    username: &str,
    password: &str,
    role: &str,
) -> Result<(), String> {
    if !ROLES.contains(&role) {
        return Err(format!("role must be one of {}", ROLES.join(", ")));
    }
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| e.to_string())?
        .to_string();
    sqlx::query(
        "INSERT INTO admins (id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?) \
         ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash, \
         role = excluded.role",
    )
    .bind(new_id("adm"))
    .bind(username)
    .bind(hash)
    .bind(role)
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
        .route("/openapi.yaml", get(openapi_yaml))
        .route("/devices/register", post(register_device))
        .route("/devices/{id}", get(device_self))
        .route("/devices/{id}/rotate-token", post(device_rotate_token))
        .route("/devices/{id}/revoke", post(device_revoke_self))
        .route("/me", get(me))
        .route("/subscription", get(subscription))
        .route("/nodes/{id}/usage", post(node_usage))
        .route("/nodes/{id}/heartbeat", post(node_heartbeat))
        .route("/nodes/{id}/changes", get(node_changes))
        .route("/nodes/{id}/changes/ack", post(node_changes_ack))
        .route("/nodes/{id}/revocations", get(node_changes))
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
        .route("/admin/users/{id}/devices", get(admin_list_user_devices))
        .route("/admin/devices/{id}/revoke", post(admin_revoke_device))
        .route(
            "/admin/devices/{id}/rotate-token",
            post(admin_rotate_device_token),
        )
        .route("/admin/nodes/{id}/rotate-key", post(admin_rotate_node_key))
        .route("/admin/nodes/{id}/health", get(admin_node_health))
        .route("/admin/stats", get(admin_stats))
        .route("/admin/usage", get(admin_usage))
        .route("/admin/usage/reconciliation", get(admin_reconciliation))
        .route("/admin/audit-log", get(admin_audit_log));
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
    let row =
        sqlx::query("SELECT id, user_id FROM devices WHERE token_hash = ? AND revoked_at IS NULL")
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

/// Who is calling, for the audit log: peer IP + User-Agent. Extracted
/// from the TCP peer (`ConnectInfo`) and headers; `X-Forwarded-For` is
/// honoured only when `trust_proxy_headers` is configured (see Config).
#[derive(Clone, Default)]
struct ClientInfo {
    ip: Option<String>,
    user_agent: Option<String>,
}

impl FromRequestParts<AppState> for ClientInfo {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let mut ip = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|c| c.0.ip().to_string());
        if state.config.trust_proxy_headers {
            if let Some(first) = parts
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.split(',').next())
                .map(|v| v.trim())
                .filter(|v| v.parse::<std::net::IpAddr>().is_ok())
            {
                ip = Some(first.to_string());
            }
        }
        let user_agent = parts
            .headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.chars().take(256).collect::<String>());
        Ok(ClientInfo { ip, user_agent })
    }
}

struct AdminAuth {
    #[allow(dead_code)] // kept for future per-admin authorization
    id: String,
    username: String,
    role: String,
}

impl AdminAuth {
    /// Full admin only: config share links, node/key management, audit log.
    fn require_admin(&self) -> ApiResult<()> {
        if self.role == "admin" {
            Ok(())
        } else {
            Err(err(
                StatusCode::FORBIDDEN,
                "forbidden_role",
                "this action requires the admin role",
            ))
        }
    }

    /// Admin or support: user/device operations. Viewer is read-only.
    fn require_support(&self) -> ApiResult<()> {
        if self.role == "admin" || self.role == "support" {
            Ok(())
        } else {
            Err(err(
                StatusCode::FORBIDDEN,
                "forbidden_role",
                "this action requires the support or admin role",
            ))
        }
    }
}

async fn auth_admin(state: &AppState, headers: &HeaderMap) -> ApiResult<AdminAuth> {
    let token = bearer(headers).ok_or_else(|| {
        err(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "admin token required",
        )
    })?;
    let row = sqlx::query(
        "SELECT s.admin_id AS admin_id, s.expires_at AS expires_at, a.username AS username, \
         a.role AS role \
         FROM admin_sessions s JOIN admins a ON a.id = s.admin_id WHERE s.token_hash = ?",
    )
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
    Ok(AdminAuth {
        id: row.get("admin_id"),
        username: row.get("username"),
        role: row.get("role"),
    })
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
    let row = sqlx::query(
        "SELECT COALESCE(upload_bytes + download_bytes, 0) AS total \
         FROM daily_usage WHERE user_id = ? AND day_start = ?",
    )
    .bind(user_id)
    .bind(day_start(now()))
    .fetch_optional(pool)
    .await
    .map_err(db_err)?;
    Ok(row.map(|r| r.get("total")).unwrap_or(0))
}

struct UserRow {
    id: String,
    status: String,
    daily_cap_bytes: i64,
    expires_at: Option<i64>,
    subscription_starts_at: Option<i64>,
    subscription_ends_at: Option<i64>,
    created_at: i64,
}

async fn get_user(pool: &SqlitePool, id: &str) -> ApiResult<UserRow> {
    let row = sqlx::query(
        "SELECT id, status, daily_cap_bytes, expires_at, subscription_starts_at, \
         subscription_ends_at, created_at FROM users WHERE id = ?",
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
        subscription_starts_at: row.get("subscription_starts_at"),
        subscription_ends_at: row.get("subscription_ends_at"),
        created_at: row.get("created_at"),
    })
}

async fn get_user_tx(tx: &mut Tx<'_>, id: &str) -> ApiResult<UserRow> {
    let row = sqlx::query(
        "SELECT id, status, daily_cap_bytes, expires_at, subscription_starts_at, \
         subscription_ends_at, created_at FROM users WHERE id = ?",
    )
    .bind(id)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "user_not_found", "user not found"))?;
    Ok(UserRow {
        id: row.get("id"),
        status: row.get("status"),
        daily_cap_bytes: row.get("daily_cap_bytes"),
        expires_at: row.get("expires_at"),
        subscription_starts_at: row.get("subscription_starts_at"),
        subscription_ends_at: row.get("subscription_ends_at"),
        created_at: row.get("created_at"),
    })
}

fn subscription_state(user: &UserRow) -> &'static str {
    let ends = user.subscription_ends_at.or(user.expires_at);
    if user.status == "revoked" {
        "revoked"
    } else if ends.map(|e| e <= now()).unwrap_or(false) {
        "expired"
    } else {
        "active"
    }
}

/// Secret-free snapshot nodes need to enforce a subscription change.
fn user_change_payload(user: &UserRow) -> Value {
    json!({
        "user_id": user.id,
        "state": subscription_state(user),
        "daily_cap_bytes": user.daily_cap_bytes,
        "subscription_starts_at": user.subscription_starts_at,
        "subscription_ends_at": user.subscription_ends_at.or(user.expires_at),
    })
}

// ---------- audit log + changes feed (transactional helpers) ----------

type Tx<'a> = sqlx::Transaction<'a, sqlx::Sqlite>;

/// Append to the admin audit log inside an existing transaction, so the
/// mutation and its audit row commit or roll back together.
/// `details` must never contain tokens, keys, passwords or share links.
#[allow(clippy::too_many_arguments)] // one row's columns, kept explicit at call sites
async fn audit_tx(
    tx: &mut Tx<'_>,
    client: &ClientInfo,
    actor_type: &str,
    actor_id: &str,
    action: &str,
    target_type: &str,
    target_id: Option<&str>,
    details: Value,
) -> ApiResult<()> {
    sqlx::query(
        "INSERT INTO admin_audit_log \
         (actor_type, actor_id, action, target_type, target_id, details, ip, user_agent, created_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(actor_type)
    .bind(actor_id)
    .bind(action)
    .bind(target_type)
    .bind(target_id)
    .bind(details.to_string())
    .bind(&client.ip)
    .bind(&client.user_agent)
    .bind(now())
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Append a node-visible change inside an existing transaction; returns the
/// monotonic change id (the cursor nodes poll with).
async fn change_tx(
    tx: &mut Tx<'_>,
    kind: &str,
    user_id: Option<&str>,
    device_id: Option<&str>,
    payload: Value,
) -> ApiResult<i64> {
    let result = sqlx::query(
        "INSERT INTO changes (kind, user_id, device_id, payload, created_at) \
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(kind)
    .bind(user_id)
    .bind(device_id)
    .bind(payload.to_string())
    .bind(now())
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(result.last_insert_rowid())
}

// ---------- rate limiting ----------

async fn rate_limit(State(state): State<AppState>, req: Request, next: Next) -> Response {
    // Separate buckets per surface, so a burst on one (e.g. node usage
    // backfill after downtime) never starves another (e.g. admin login).
    // Limits are per identity per minute and env-configurable (see Config).
    let path = req.uri().path().to_string();
    let (bucket, limit) = if path.contains("/admin/") {
        ("admin", state.config.rate_limit_admin_per_minute)
    } else if path.contains("/nodes/") {
        ("node", state.config.rate_limit_node_per_minute)
    } else if path.ends_with("/devices/register") {
        ("user", state.config.rate_limit_user_per_minute)
    } else if path.ends_with("/health") {
        return next.run(req).await;
    } else {
        ("device", state.config.rate_limit_device_per_minute)
    };
    let ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    // Authenticated callers get their own counter (hashed, never stored raw),
    // so devices behind one NAT do not throttle each other.
    let credential = req
        .headers()
        .get(header::AUTHORIZATION)
        .or_else(|| req.headers().get("x-node-key"))
        .and_then(|v| v.to_str().ok())
        .map(|v| hash_token(v)[..16].to_string());
    let identity = match credential {
        Some(c) => format!("{ip}:{c}"),
        None => ip,
    };
    let key = format!("{bucket}:{identity}");
    let minute = now() / 60;
    // Persistent counter (survives restart, shared across instances on the
    // same DB). Identity is IP + hashed credential, never raw. Falls back
    // to the in-memory map only if the DB write fails, so a DB hiccup
    // cannot take the whole API down.
    let persisted: Result<i64, sqlx::Error> = async {
        let row = sqlx::query(
            "INSERT INTO rate_limits (bucket_key, window_minute, count) VALUES (?, ?, 1) \
             ON CONFLICT(bucket_key, window_minute) DO UPDATE SET count = count + 1 \
             RETURNING count",
        )
        .bind(&key)
        .bind(minute)
        .fetch_one(&state.pool)
        .await?;
        Ok(row.get::<i64, _>("count"))
    }
    .await;
    let count = match persisted {
        Ok(c) => {
            // Opportunistic cleanup of old windows (cheap, indexed).
            if c == 1 {
                let _ = sqlx::query("DELETE FROM rate_limits WHERE window_minute < ?")
                    .bind(minute - 2)
                    .execute(&state.pool)
                    .await;
            }
            c
        }
        Err(_) => {
            let mut map = state.rate.lock().unwrap();
            if map.len() > 10_000 {
                map.retain(|_, (m, _)| *m == minute);
            }
            let entry = map.entry(key).or_insert((minute, 0));
            if entry.0 != minute {
                *entry = (minute, 0);
            }
            entry.1 += 1;
            entry.1 as i64
        }
    };
    if count > limit as i64 {
        return err(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many requests, slow down",
        )
        .into_response();
    }
    next.run(req).await
}

// ---------- public / device endpoints ----------

/// Minimal public health check: no version, service or environment
/// details for unauthenticated callers to fingerprint. Still verifies
/// the database answers, so orchestrators (Docker HEALTHCHECK) get a
/// truthful signal: 200 `{"status":"ok"}` or 503 `{"status":"error"}`.
async fn health(State(state): State<AppState>) -> impl IntoResponse {
    match sqlx::query_scalar::<_, i64>("SELECT 1")
        .fetch_one(&state.pool)
        .await
    {
        Ok(_) => (StatusCode::OK, Json(json!({ "status": "ok" }))),
        Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "error" })),
        ),
    }
}

/// The OpenAPI description of this API, served from the copy in the repo
/// root so the deployed binary and the published spec cannot drift.
async fn openapi_yaml() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/yaml; charset=utf-8")],
        include_str!("../openapi.yaml"),
    )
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
            "INSERT INTO users (id, status, daily_cap_bytes, expires_at, \
             subscription_starts_at, subscription_ends_at, created_at) \
             VALUES (?, 'active', ?, NULL, ?, NULL, ?)",
        )
        .bind(&id)
        .bind(DEFAULT_DAILY_CAP)
        .bind(now())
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
            "subscription_starts_at": user.subscription_starts_at,
            "subscription_ends_at": user.subscription_ends_at.or(user.expires_at),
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
            "subscription_starts_at": user.subscription_starts_at,
            "subscription_ends_at": user.subscription_ends_at.or(user.expires_at),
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

/// A device may only read/act on itself. The path id must match the device
/// the presented token belongs to; `device_id` alone never authenticates.
fn require_own_device(auth: &DeviceAuth, id: &str) -> ApiResult<()> {
    if auth.device_id != id {
        return Err(err(
            StatusCode::FORBIDDEN,
            "device_isolation",
            "a device token can only access its own device",
        ));
    }
    Ok(())
}

async fn device_self(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = auth_device(&state, &headers).await?;
    require_own_device(&auth, &id)?;
    let row = sqlx::query(
        "SELECT id, user_id, name, platform, created_at, last_seen_at, revoked_at, \
         token_rotated_at FROM devices WHERE id = ?",
    )
    .bind(&id)
    .fetch_one(&state.pool)
    .await
    .map_err(db_err)?;
    Ok(Json(json!({
        "device_id": row.get::<String, _>("id"),
        "user_id": row.get::<String, _>("user_id"),
        "name": row.get::<Option<String>, _>("name"),
        "platform": row.get::<Option<String>, _>("platform"),
        "created_at": row.get::<i64, _>("created_at"),
        "last_seen_at": row.get::<Option<i64>, _>("last_seen_at"),
        "revoked_at": row.get::<Option<i64>, _>("revoked_at"),
        "token_rotated_at": row.get::<Option<i64>, _>("token_rotated_at"),
    })))
}

/// Shared rotation: replace the token hash (old token dies immediately),
/// record the change for nodes and audit it, all in one transaction.
async fn rotate_device_token(
    state: &AppState,
    client: &ClientInfo,
    device_id: &str,
    actor_type: &str,
    actor_id: &str,
) -> ApiResult<String> {
    let row = sqlx::query("SELECT user_id, revoked_at FROM devices WHERE id = ?")
        .bind(device_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| {
            err(
                StatusCode::NOT_FOUND,
                "device_not_found",
                "device not found",
            )
        })?;
    if row.get::<Option<i64>, _>("revoked_at").is_some() {
        return Err(err(
            StatusCode::FORBIDDEN,
            "device_revoked",
            "device is revoked",
        ));
    }
    let user_id: String = row.get("user_id");
    let token = format!("pnd_{}", random_hex(32));
    let mut tx = state.pool.begin().await.map_err(db_err)?;
    sqlx::query(
        "UPDATE devices SET token_hash = ?, token_rotated_at = ? WHERE id = ? AND revoked_at IS NULL",
    )
    .bind(hash_token(&token))
    .bind(now())
    .bind(device_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    change_tx(
        &mut tx,
        "device_token_rotated",
        Some(&user_id),
        Some(device_id),
        json!({ "user_id": user_id, "device_id": device_id }),
    )
    .await?;
    audit_tx(
        &mut tx,
        client,
        actor_type,
        actor_id,
        "device_token_rotated",
        "device",
        Some(device_id),
        json!({ "user_id": user_id }),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(token)
}

/// Shared revocation: mark revoked AND replace the token hash with a random
/// one, so the old token can never authenticate again. One transaction with
/// the changes-feed entry and the audit row.
async fn revoke_device(
    state: &AppState,
    client: &ClientInfo,
    device_id: &str,
    actor_type: &str,
    actor_id: &str,
) -> ApiResult<i64> {
    let row = sqlx::query("SELECT user_id FROM devices WHERE id = ?")
        .bind(device_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| {
            err(
                StatusCode::NOT_FOUND,
                "device_not_found",
                "device not found",
            )
        })?;
    let user_id: String = row.get("user_id");
    let mut tx = state.pool.begin().await.map_err(db_err)?;
    sqlx::query(
        "UPDATE devices SET revoked_at = COALESCE(revoked_at, ?), token_hash = ? WHERE id = ?",
    )
    .bind(now())
    .bind(hash_token(&random_hex(32)))
    .bind(device_id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let change_id = change_tx(
        &mut tx,
        "device_revoked",
        Some(&user_id),
        Some(device_id),
        json!({ "user_id": user_id, "device_id": device_id, "revoked": true }),
    )
    .await?;
    audit_tx(
        &mut tx,
        client,
        actor_type,
        actor_id,
        "device_revoked",
        "device",
        Some(device_id),
        json!({ "user_id": user_id }),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(change_id)
}

/// Self-service rotation with the current token. The old token stops
/// working as soon as this returns; the new one is shown exactly once.
async fn device_rotate_token(
    State(state): State<AppState>,
    client: ClientInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = auth_device(&state, &headers).await?;
    require_own_device(&auth, &id)?;
    let token = rotate_device_token(&state, &client, &id, "device", &id).await?;
    Ok(Json(json!({ "device_id": id, "device_token": token })))
}

/// Self-service revocation (e.g. "log out this device everywhere").
async fn device_revoke_self(
    State(state): State<AppState>,
    client: ClientInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let auth = auth_device(&state, &headers).await?;
    require_own_device(&auth, &id)?;
    let change_id = revoke_device(&state, &client, &id, "device", &id).await?;
    Ok(Json(json!({ "ok": true, "change_id": change_id })))
}

// ---------- node endpoints ----------

#[derive(Deserialize)]
struct UsageReport {
    report_id: String,
    user_id: String,
    device_id: Option<String>,
    /// Increases on every node restart (e.g. boot timestamp or a persistent
    /// boot counter). A new epoch means counters restarted from zero.
    counter_epoch: i64,
    /// Monotonic within one epoch.
    counter_sequence: i64,
    cumulative_uplink_bytes: i64,
    cumulative_downlink_bytes: i64,
    period_end: i64,
}

fn counter_delta(cumulative: i64, previous: i64) -> i64 {
    if cumulative >= previous {
        cumulative - previous
    } else {
        // Counter went backwards inside one epoch (unexpected reset):
        // count what the counter currently shows rather than going negative.
        cumulative
    }
}

/// Counter-based usage intake from a VPN node.
///
/// The node reports *cumulative* counters; the backend computes the delta
/// against the stored counter state for (node, user), all in one
/// transaction (`BEGIN IMMEDIATE`, so concurrent reports serialize and cap
/// accounting stays consistent):
/// - same `report_id` again -> `duplicate: true`, counted once;
/// - older epoch -> stale, stored raw, acknowledged, no delta;
/// - newer epoch (node restart) -> counters restarted from zero,
///   delta = the new cumulative values;
/// - same epoch, sequence <= last seen -> out-of-order, stored raw,
///   acknowledged, no delta;
/// - otherwise delta = cumulative - previous cumulative.
///
/// Raw reports land in `raw_counter_reports`; accepted deltas update
/// `counter_state`, the `daily_usage` aggregation and the delta ledger
/// (`usage_reports`) atomically.
async fn node_usage(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Json(body): Json<UsageReport>,
) -> ApiResult<Json<Value>> {
    auth_node(&state, &headers, &node_id).await?;
    if body.counter_epoch < 0
        || body.counter_sequence < 0
        || body.cumulative_uplink_bytes < 0
        || body.cumulative_downlink_bytes < 0
        || body.period_end <= 0
    {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid_usage",
            "epoch, sequence and cumulative byte counts must be >= 0 and period_end > 0",
        ));
    }

    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(db_err)?;

    // User must exist; unknown users are rejected so accounting never
    // silently attaches traffic to nobody.
    let user_exists: Option<String> = sqlx::query_scalar("SELECT id FROM users WHERE id = ?")
        .bind(&body.user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
    if user_exists.is_none() {
        return Err(err(
            StatusCode::NOT_FOUND,
            "user_not_found",
            "user not found",
        ));
    }
    if let Some(device_id) = &body.device_id {
        let owner: Option<String> = sqlx::query_scalar("SELECT user_id FROM devices WHERE id = ?")
            .bind(device_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
        if owner.as_deref() != Some(body.user_id.as_str()) {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "device_mismatch",
                "device does not belong to this user",
            ));
        }
    }

    // Idempotent retry: same report_id is acknowledged, never re-counted.
    let already: Option<String> =
        sqlx::query_scalar("SELECT report_id FROM raw_counter_reports WHERE report_id = ?")
            .bind(&body.report_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
    if already.is_some() {
        tx.commit().await.map_err(db_err)?;
        return Ok(Json(json!({
            "accepted": true,
            "duplicate": true,
            "applied": false,
            "reason": "duplicate",
            "delta_uplink_bytes": 0,
            "delta_downlink_bytes": 0,
        })));
    }

    let prev = sqlx::query(
        "SELECT counter_epoch, counter_sequence, cumulative_uplink_bytes, \
         cumulative_downlink_bytes FROM counter_state WHERE node_id = ? AND user_id = ?",
    )
    .bind(&node_id)
    .bind(&body.user_id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;

    let (applied, reason, delta_up, delta_down) = match &prev {
        None => (
            true,
            "applied",
            body.cumulative_uplink_bytes,
            body.cumulative_downlink_bytes,
        ),
        Some(row) => {
            let epoch: i64 = row.get("counter_epoch");
            let sequence: i64 = row.get("counter_sequence");
            if body.counter_epoch < epoch {
                (false, "stale_epoch", 0, 0)
            } else if body.counter_epoch > epoch {
                // Node restart: counters restarted from zero.
                (
                    true,
                    "applied",
                    body.cumulative_uplink_bytes,
                    body.cumulative_downlink_bytes,
                )
            } else if body.counter_sequence <= sequence {
                (false, "out_of_order", 0, 0)
            } else {
                (
                    true,
                    "applied",
                    counter_delta(
                        body.cumulative_uplink_bytes,
                        row.get("cumulative_uplink_bytes"),
                    ),
                    counter_delta(
                        body.cumulative_downlink_bytes,
                        row.get("cumulative_downlink_bytes"),
                    ),
                )
            }
        }
    };

    sqlx::query(
        "INSERT INTO raw_counter_reports \
         (report_id, node_id, user_id, device_id, counter_epoch, counter_sequence, \
          cumulative_uplink_bytes, cumulative_downlink_bytes, delta_uplink_bytes, \
          delta_downlink_bytes, applied, reason, period_end, received_at) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&body.report_id)
    .bind(&node_id)
    .bind(&body.user_id)
    .bind(&body.device_id)
    .bind(body.counter_epoch)
    .bind(body.counter_sequence)
    .bind(body.cumulative_uplink_bytes)
    .bind(body.cumulative_downlink_bytes)
    .bind(delta_up)
    .bind(delta_down)
    .bind(applied as i64)
    .bind(reason)
    .bind(body.period_end)
    .bind(now())
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;

    if applied {
        sqlx::query(
            "INSERT INTO counter_state \
             (node_id, user_id, device_id, counter_epoch, counter_sequence, \
              cumulative_uplink_bytes, cumulative_downlink_bytes, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(node_id, user_id) DO UPDATE SET \
              device_id = excluded.device_id, \
              counter_epoch = excluded.counter_epoch, \
              counter_sequence = excluded.counter_sequence, \
              cumulative_uplink_bytes = excluded.cumulative_uplink_bytes, \
              cumulative_downlink_bytes = excluded.cumulative_downlink_bytes, \
              updated_at = excluded.updated_at",
        )
        .bind(&node_id)
        .bind(&body.user_id)
        .bind(&body.device_id)
        .bind(body.counter_epoch)
        .bind(body.counter_sequence)
        .bind(body.cumulative_uplink_bytes)
        .bind(body.cumulative_downlink_bytes)
        .bind(now())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        // Daily aggregation (separate from raw reports), attributed to the
        // UTC day the traffic period ended. A node clock running into the
        // future is clamped to server time so traffic can never be booked
        // into a future day (which would dodge today's cap) -- even inside
        // the skew tolerance, which only decides whether the drift is
        // flagged as a broken clock in the response. Old period_end
        // values are honoured for offline backfill.
        let attributed_end = body.period_end.min(now());
        sqlx::query(
            "INSERT INTO daily_usage (user_id, day_start, upload_bytes, download_bytes, updated_at) \
             VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT(user_id, day_start) DO UPDATE SET \
              upload_bytes = upload_bytes + excluded.upload_bytes, \
              download_bytes = download_bytes + excluded.download_bytes, \
              updated_at = excluded.updated_at",
        )
        .bind(&body.user_id)
        .bind(day_start(attributed_end))
        .bind(delta_up)
        .bind(delta_down)
        .bind(now())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        // Delta ledger (v1 table), one row per accepted report.
        sqlx::query(
            "INSERT INTO usage_reports \
             (report_id, node_id, user_id, device_id, upload_bytes, download_bytes, period_end, received_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&body.report_id)
        .bind(&node_id)
        .bind(&body.user_id)
        .bind(&body.device_id)
        .bind(delta_up)
        .bind(delta_down)
        .bind(body.period_end)
        .bind(now())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }

    sqlx::query("UPDATE nodes SET last_report_at = ? WHERE id = ?")
        .bind(now())
        .bind(&node_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    // Clock-skew reporting: the node can compare period_end against
    // server_time and fix its clock; operators see skew beyond the
    // tolerance flagged instead of silently clamped.
    let clock_skew_seconds = body.period_end - now();
    Ok(Json(json!({
        "accepted": true,
        "duplicate": false,
        "applied": applied,
        "reason": reason,
        "delta_uplink_bytes": delta_up,
        "delta_downlink_bytes": delta_down,
        "server_time": now(),
        "clock_skew_seconds": clock_skew_seconds,
        "clock_skew_exceeded": clock_skew_seconds > state.config.clock_skew_tolerance_secs,
    })))
}

#[derive(Deserialize)]
struct ChangesQuery {
    cursor: Option<i64>,
    limit: Option<i64>,
}

/// Revocation/subscription change feed for nodes.
///
/// Nodes poll with the last change id they applied (`?cursor=<id>`, start
/// at 0) and apply returned changes in order, then store `next_cursor`.
/// Propagation is eventually consistent: a change is visible on the node's
/// next poll (recommended every 30-60 s), and a node that was offline
/// catches up from its stored cursor on reconnect. Payloads contain no
/// tokens, keys or config share links.
async fn node_changes(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Query(q): Query<ChangesQuery>,
) -> ApiResult<Json<Value>> {
    auth_node(&state, &headers, &node_id).await?;
    let cursor = q.cursor.unwrap_or(0).max(0);
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let rows = sqlx::query(
        "SELECT id, kind, user_id, device_id, payload, created_at FROM changes \
         WHERE id > ? ORDER BY id ASC LIMIT ?",
    )
    .bind(cursor)
    .bind(limit)
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;
    let mut next_cursor = cursor;
    let changes: Vec<Value> = rows
        .iter()
        .map(|r| {
            let id: i64 = r.get("id");
            next_cursor = id;
            json!({
                "id": id,
                "kind": r.get::<String, _>("kind"),
                "user_id": r.get::<Option<String>, _>("user_id"),
                "device_id": r.get::<Option<String>, _>("device_id"),
                "payload": serde_json::from_str::<Value>(&r.get::<String, _>("payload"))
                    .unwrap_or(Value::Null),
                "created_at": r.get::<i64, _>("created_at"),
            })
        })
        .collect();
    Ok(Json(json!({
        "changes": changes,
        "next_cursor": next_cursor,
        "server_time": now(),
    })))
}

#[derive(Deserialize, Default)]
struct HeartbeatBody {
    /// Config-set version the node has applied (max configs.updated_at it
    /// has seen); compared against the backend's expected version so the
    /// panel can flag drift.
    applied_config_version: Option<i64>,
    /// Highest change-feed id the node has applied.
    ack_cursor: Option<i64>,
}

async fn node_heartbeat(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    body: Option<Json<HeartbeatBody>>,
) -> ApiResult<Json<Value>> {
    auth_node(&state, &headers, &node_id).await?;
    let body = body.map(|Json(b)| b).unwrap_or_default();
    if let Some(v) = body.applied_config_version {
        sqlx::query("UPDATE nodes SET applied_config_version = ? WHERE id = ?")
            .bind(v)
            .bind(&node_id)
            .execute(&state.pool)
            .await
            .map_err(db_err)?;
    }
    if let Some(cursor) = body.ack_cursor {
        record_ack(&state, &node_id, cursor).await?;
    }
    let expected: i64 = sqlx::query_scalar("SELECT COALESCE(MAX(updated_at), 0) FROM configs")
        .fetch_one(&state.pool)
        .await
        .map_err(db_err)?;
    Ok(Json(json!({
        "ok": true,
        "server_time": now(),
        "expected_config_version": expected,
    })))
}

/// Record that a node applied changes up to `cursor`. Monotonic: a stale
/// ack never moves the recorded cursor backwards.
async fn record_ack(state: &AppState, node_id: &str, cursor: i64) -> ApiResult<()> {
    sqlx::query(
        "UPDATE nodes SET last_ack_cursor = MAX(last_ack_cursor, ?), last_ack_at = ? WHERE id = ?",
    )
    .bind(cursor.max(0))
    .bind(now())
    .bind(node_id)
    .execute(&state.pool)
    .await
    .map_err(db_err)?;
    Ok(())
}

#[derive(Deserialize)]
struct AckBody {
    cursor: i64,
}

/// Outbox acknowledgement: fetching changes is not applying them. The node
/// posts this after applying, so the panel can show pending changes per
/// node and an offline node that never acked is visible, not assumed done.
async fn node_changes_ack(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
    Json(body): Json<AckBody>,
) -> ApiResult<Json<Value>> {
    auth_node(&state, &headers, &node_id).await?;
    record_ack(&state, &node_id, body.cursor).await?;
    Ok(Json(
        json!({ "ok": true, "acked_cursor": body.cursor.max(0) }),
    ))
}

// ---------- admin endpoints (panel-ready) ----------

#[derive(Deserialize)]
struct AdminLogin {
    username: String,
    password: String,
}

async fn admin_login(
    State(state): State<AppState>,
    client: ClientInfo,
    Json(body): Json<AdminLogin>,
) -> ApiResult<Json<Value>> {
    let row = sqlx::query("SELECT id, password_hash, role FROM admins WHERE username = ?")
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
    // Failed logins are audit-logged with IP/User-Agent too: that is
    // exactly the trail needed to spot credential stuffing. The attempted
    // username is attacker-controlled, so it is truncated.
    let audit_failed = |state: &AppState, client: &ClientInfo, username: &str| {
        let pool = state.pool.clone();
        let (ip, ua) = (client.ip.clone(), client.user_agent.clone());
        let actor: String = username.chars().take(128).collect();
        async move {
            let _ = sqlx::query(
                "INSERT INTO admin_audit_log \
                 (actor_type, actor_id, action, target_type, target_id, details, ip, user_agent, created_at) \
                 VALUES ('admin', ?, 'admin_login_failed', 'admin', NULL, '{}', ?, ?, ?)",
            )
            .bind(actor)
            .bind(ip)
            .bind(ua)
            .bind(now())
            .execute(&pool)
            .await;
        }
    };
    let row = match row {
        Some(r) => r,
        None => {
            audit_failed(&state, &client, &body.username).await;
            return Err(invalid());
        }
    };
    let stored: String = row.get("password_hash");
    let parsed = PasswordHash::new(&stored).map_err(|_| invalid())?;
    if Argon2::default()
        .verify_password(body.password.as_bytes(), &parsed)
        .is_err()
    {
        audit_failed(&state, &client, &body.username).await;
        return Err(invalid());
    }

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
    let _ = sqlx::query(
        "INSERT INTO admin_audit_log \
         (actor_type, actor_id, action, target_type, target_id, details, ip, user_agent, created_at) \
         VALUES ('admin', ?, 'admin_login', 'admin', ?, '{}', ?, ?, ?)",
    )
    .bind(&body.username)
    .bind(row.get::<String, _>("id"))
    .bind(&client.ip)
    .bind(&client.user_agent)
    .bind(now())
    .execute(&state.pool)
    .await;
    Ok(Json(json!({
        "admin_token": token,
        "expires_at": expires,
        "username": body.username,
        "role": row.get::<String, _>("role"),
    })))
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
    // Share links are secrets: support/viewer never see them.
    auth_admin(&state, &headers).await?.require_admin()?;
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
    client: ClientInfo,
    headers: HeaderMap,
    Json(input): Json<ConfigInput>,
) -> ApiResult<impl IntoResponse> {
    let admin = auth_admin(&state, &headers).await?;
    admin.require_admin()?;
    validate_config(&input)?;
    let id = new_id("cfg");
    let mut tx = state.pool.begin().await.map_err(db_err)?;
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
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    audit_tx(
        &mut tx,
        &client,
        "admin",
        &admin.username,
        "config_created",
        "config",
        Some(&id),
        json!({ "name": input.name, "protocol": input.protocol }),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok((StatusCode::CREATED, Json(json!({ "id": id }))))
}

async fn admin_update_config(
    State(state): State<AppState>,
    client: ClientInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<ConfigInput>,
) -> ApiResult<Json<Value>> {
    let admin = auth_admin(&state, &headers).await?;
    admin.require_admin()?;
    validate_config(&input)?;
    let mut tx = state.pool.begin().await.map_err(db_err)?;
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
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    if result.rows_affected() == 0 {
        return Err(err(
            StatusCode::NOT_FOUND,
            "config_not_found",
            "config not found",
        ));
    }
    audit_tx(
        &mut tx,
        &client,
        "admin",
        &admin.username,
        "config_updated",
        "config",
        Some(&id),
        json!({ "name": input.name, "protocol": input.protocol, "enabled": input.enabled.unwrap_or(true) }),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(json!({ "ok": true })))
}

async fn admin_delete_config(
    State(state): State<AppState>,
    client: ClientInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let admin = auth_admin(&state, &headers).await?;
    admin.require_admin()?;
    let mut tx = state.pool.begin().await.map_err(db_err)?;
    let result = sqlx::query("DELETE FROM configs WHERE id = ?")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    if result.rows_affected() == 0 {
        return Err(err(
            StatusCode::NOT_FOUND,
            "config_not_found",
            "config not found",
        ));
    }
    audit_tx(
        &mut tx,
        &client,
        "admin",
        &admin.username,
        "config_deleted",
        "config",
        Some(&id),
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(json!({ "ok": true })))
}

async fn admin_list_users(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    let rows = sqlx::query(
        "SELECT u.id, u.status, u.daily_cap_bytes, u.expires_at, \
         u.subscription_starts_at, u.subscription_ends_at, u.created_at, \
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
            subscription_starts_at: r.get("subscription_starts_at"),
            subscription_ends_at: r.get("subscription_ends_at"),
            created_at: r.get("created_at"),
        };
        users.push(json!({
            "id": user.id,
            "state": subscription_state(&user),
            "daily_cap_bytes": user.daily_cap_bytes,
            "used_today_bytes": usage_today(&state.pool, &user.id).await?,
            "subscription_starts_at": user.subscription_starts_at,
            "subscription_ends_at": user.subscription_ends_at.or(user.expires_at),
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
    /// Optional new daily cap, applied atomically with the renewal.
    daily_cap_bytes: Option<i64>,
}

/// Renew is one transaction: status, explicit start/end dates, optional cap,
/// the node-visible change and the audit row commit together or not at all.
/// Extending a still-active subscription keeps its original start date and
/// extends the end; renewing a revoked/expired one starts a new window now.
async fn admin_renew_user(
    State(state): State<AppState>,
    client: ClientInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<RenewInput>,
) -> ApiResult<Json<Value>> {
    let admin = auth_admin(&state, &headers).await?;
    admin.require_support()?;
    if input.days <= 0 || input.days > 3650 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid_days",
            "days must be 1..=3650",
        ));
    }
    if input.daily_cap_bytes.map(|c| c < 0).unwrap_or(false) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid_cap",
            "cap must be >= 0",
        ));
    }
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(db_err)?;
    let row = sqlx::query(
        "SELECT id, status, daily_cap_bytes, expires_at, subscription_starts_at, \
         subscription_ends_at, created_at FROM users WHERE id = ?",
    )
    .bind(&id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, "user_not_found", "user not found"))?;
    let user = UserRow {
        id: row.get("id"),
        status: row.get("status"),
        daily_cap_bytes: row.get("daily_cap_bytes"),
        expires_at: row.get("expires_at"),
        subscription_starts_at: row.get("subscription_starts_at"),
        subscription_ends_at: row.get("subscription_ends_at"),
        created_at: row.get("created_at"),
    };
    let now_ts = now();
    let current_end = user.subscription_ends_at.or(user.expires_at);
    let still_active = user.status != "revoked" && current_end.map(|e| e > now_ts).unwrap_or(false);
    let starts_at = if still_active {
        user.subscription_starts_at.unwrap_or(now_ts)
    } else {
        now_ts
    };
    let base = if still_active {
        current_end.unwrap()
    } else {
        now_ts
    };
    let ends_at = base + input.days * 86_400;
    let cap = input.daily_cap_bytes.unwrap_or(user.daily_cap_bytes);
    sqlx::query(
        "UPDATE users SET status = 'active', subscription_starts_at = ?, \
         subscription_ends_at = ?, expires_at = ?, daily_cap_bytes = ? WHERE id = ?",
    )
    .bind(starts_at)
    .bind(ends_at)
    .bind(ends_at)
    .bind(cap)
    .bind(&id)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let renewed = UserRow {
        status: "active".to_string(),
        daily_cap_bytes: cap,
        expires_at: Some(ends_at),
        subscription_starts_at: Some(starts_at),
        subscription_ends_at: Some(ends_at),
        ..user
    };
    let change_id = change_tx(
        &mut tx,
        "subscription_renewed",
        Some(&id),
        None,
        user_change_payload(&renewed),
    )
    .await?;
    audit_tx(
        &mut tx,
        &client,
        "admin",
        &admin.username,
        "subscription_renewed",
        "user",
        Some(&id),
        json!({
            "days": input.days,
            "subscription_starts_at": starts_at,
            "subscription_ends_at": ends_at,
            "daily_cap_bytes": cap,
        }),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(json!({
        "ok": true,
        "subscription_starts_at": starts_at,
        "subscription_ends_at": ends_at,
        "expires_at": ends_at,
        "daily_cap_bytes": cap,
        "change_id": change_id,
    })))
}

/// Revoke is one transaction: status flip, node-visible change and audit
/// row commit together. Nodes learn about it on their next changes poll.
async fn admin_revoke_user(
    State(state): State<AppState>,
    client: ClientInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let admin = auth_admin(&state, &headers).await?;
    admin.require_support()?;
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(db_err)?;
    let result = sqlx::query("UPDATE users SET status = 'revoked' WHERE id = ?")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    if result.rows_affected() == 0 {
        return Err(err(
            StatusCode::NOT_FOUND,
            "user_not_found",
            "user not found",
        ));
    }
    let user = get_user_tx(&mut tx, &id).await?;
    let change_id = change_tx(
        &mut tx,
        "subscription_revoked",
        Some(&id),
        None,
        user_change_payload(&user),
    )
    .await?;
    audit_tx(
        &mut tx,
        &client,
        "admin",
        &admin.username,
        "subscription_revoked",
        "user",
        Some(&id),
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(json!({ "ok": true, "change_id": change_id })))
}

async fn admin_activate_user(
    State(state): State<AppState>,
    client: ClientInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let admin = auth_admin(&state, &headers).await?;
    admin.require_support()?;
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(db_err)?;
    let result = sqlx::query("UPDATE users SET status = 'active' WHERE id = ?")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    if result.rows_affected() == 0 {
        return Err(err(
            StatusCode::NOT_FOUND,
            "user_not_found",
            "user not found",
        ));
    }
    let user = get_user_tx(&mut tx, &id).await?;
    let change_id = change_tx(
        &mut tx,
        "subscription_activated",
        Some(&id),
        None,
        user_change_payload(&user),
    )
    .await?;
    audit_tx(
        &mut tx,
        &client,
        "admin",
        &admin.username,
        "subscription_activated",
        "user",
        Some(&id),
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(json!({ "ok": true, "change_id": change_id })))
}

#[derive(Deserialize)]
struct CapInput {
    daily_cap_bytes: i64,
}

async fn admin_set_cap(
    State(state): State<AppState>,
    client: ClientInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<CapInput>,
) -> ApiResult<Json<Value>> {
    let admin = auth_admin(&state, &headers).await?;
    admin.require_support()?;
    if input.daily_cap_bytes < 0 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid_cap",
            "cap must be >= 0",
        ));
    }
    let mut tx = state
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(db_err)?;
    let result = sqlx::query("UPDATE users SET daily_cap_bytes = ? WHERE id = ?")
        .bind(input.daily_cap_bytes)
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    if result.rows_affected() == 0 {
        return Err(err(
            StatusCode::NOT_FOUND,
            "user_not_found",
            "user not found",
        ));
    }
    let user = get_user_tx(&mut tx, &id).await?;
    let change_id = change_tx(
        &mut tx,
        "cap_changed",
        Some(&id),
        None,
        user_change_payload(&user),
    )
    .await?;
    audit_tx(
        &mut tx,
        &client,
        "admin",
        &admin.username,
        "cap_changed",
        "user",
        Some(&id),
        json!({ "daily_cap_bytes": input.daily_cap_bytes }),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(json!({ "ok": true, "change_id": change_id })))
}

#[derive(Deserialize)]
struct NodeInput {
    name: String,
    region: Option<String>,
}

async fn admin_create_node(
    State(state): State<AppState>,
    client: ClientInfo,
    headers: HeaderMap,
    Json(input): Json<NodeInput>,
) -> ApiResult<impl IntoResponse> {
    let admin = auth_admin(&state, &headers).await?;
    admin.require_admin()?;
    if input.name.trim().is_empty() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "invalid_node",
            "name required",
        ));
    }
    let id = new_id("node");
    let key = format!("pnk_{}", random_hex(32));
    let mut tx = state.pool.begin().await.map_err(db_err)?;
    sqlx::query(
        "INSERT INTO nodes (id, name, region, key_hash, last_seen_at, created_at) VALUES (?, ?, ?, ?, NULL, ?)",
    )
    .bind(&id)
    .bind(&input.name)
    .bind(&input.region)
    .bind(hash_token(&key))
    .bind(now())
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    audit_tx(
        &mut tx,
        &client,
        "admin",
        &admin.username,
        "node_created",
        "node",
        Some(&id),
        json!({ "name": input.name, "region": input.region }),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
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
    let rows = sqlx::query(&format!("{NODE_SELECT} ORDER BY created_at"))
        .fetch_all(&state.pool)
        .await
        .map_err(db_err)?;
    let nodes: Vec<Value> = rows.iter().map(node_json).collect();
    Ok(Json(json!({ "nodes": nodes })))
}

/// Node health score, 0-100, from signals the backend actually has:
/// heartbeat freshness (50), change-feed ack lag (25), config drift (15)
/// and usage-report recency (10). A node that has never been seen scores
/// `null` ("unknown") rather than 0, so a freshly created node is not
/// indistinguishable from a dead one. This is an operator signal for
/// spotting sick nodes, not a routing input yet.
fn node_health_score(
    last_seen_at: Option<i64>,
    last_report_at: Option<i64>,
    pending_changes: i64,
    config_drift: bool,
    applied_config_version: Option<i64>,
) -> (Option<i64>, &'static str) {
    let Some(seen) = last_seen_at else {
        return (None, "unknown");
    };
    let ts = now();
    let seen_age = (ts - seen).max(0);
    let freshness = match seen_age {
        0..=300 => 50,
        301..=900 => 35,
        901..=1800 => 20,
        1801..=3600 => 10,
        _ => 0,
    };
    let ack = match pending_changes {
        0 => 25,
        1..=5 => 18,
        6..=20 => 10,
        _ => 0,
    };
    let config = if config_drift {
        0
    } else if applied_config_version.is_some() {
        15
    } else {
        7 // never reported a version: unknown, not proven drifted
    };
    let reporting = match last_report_at {
        Some(t) if ts - t <= 3600 => 10,
        Some(t) if ts - t <= 86_400 => 5,
        Some(_) => 0,
        None => 5, // no traffic yet is not proof of sickness
    };
    let score = freshness + ack + config + reporting;
    let status = if score >= 80 {
        "healthy"
    } else if score >= 50 {
        "degraded"
    } else {
        "unhealthy"
    };
    (Some(score), status)
}

fn node_json(r: &sqlx::sqlite::SqliteRow) -> Value {
    let pending = (r.get::<i64, _>("latest_change_id") - r.get::<i64, _>("last_ack_cursor")).max(0);
    let drift = match r.get::<Option<i64>, _>("applied_config_version") {
        Some(v) => v != r.get::<i64, _>("expected_config_version"),
        None => false,
    };
    let (score, status) = node_health_score(
        r.get("last_seen_at"),
        r.get("last_report_at"),
        pending,
        drift,
        r.get("applied_config_version"),
    );
    json!({
        "id": r.get::<String, _>("id"),
        "name": r.get::<String, _>("name"),
        "region": r.get::<Option<String>, _>("region"),
        "last_seen_at": r.get::<Option<i64>, _>("last_seen_at"),
        "created_at": r.get::<i64, _>("created_at"),
        "last_report_at": r.get::<Option<i64>, _>("last_report_at"),
        "last_ack_cursor": r.get::<i64, _>("last_ack_cursor"),
        "last_ack_at": r.get::<Option<i64>, _>("last_ack_at"),
        "pending_changes": pending,
        "applied_config_version": r.get::<Option<i64>, _>("applied_config_version"),
        "expected_config_version": r.get::<i64, _>("expected_config_version"),
        "config_drift": drift,
        "key_rotated_at": r.get::<Option<i64>, _>("key_rotated_at"),
        "health_score": score,
        "health_status": status,
    })
}

const NODE_SELECT: &str = "SELECT id, name, region, last_seen_at, created_at, last_report_at, \
     last_ack_cursor, last_ack_at, applied_config_version, key_rotated_at, \
     (SELECT COALESCE(MAX(id), 0) FROM changes) AS latest_change_id, \
     (SELECT COALESCE(MAX(updated_at), 0) FROM configs) AS expected_config_version \
     FROM nodes";

/// One node's health: same fields as the list row, for panel detail views
/// and external monitoring. Any admin role may read it (no secrets).
async fn admin_node_health(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(node_id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    let row = sqlx::query(&format!("{NODE_SELECT} WHERE id = ?"))
        .bind(&node_id)
        .fetch_optional(&state.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "node_not_found", "node not found"))?;
    Ok(Json(node_json(&row)))
}

/// Rotate a node's key: the old key dies immediately, the new one is
/// shown exactly once, and the rotation lands in the audit log.
async fn admin_rotate_node_key(
    State(state): State<AppState>,
    client: ClientInfo,
    headers: HeaderMap,
    Path(node_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let admin = auth_admin(&state, &headers).await?;
    admin.require_admin()?;
    let key = format!("pnk_{}", random_hex(32));
    let mut tx = state.pool.begin().await.map_err(db_err)?;
    let done = sqlx::query("UPDATE nodes SET key_hash = ?, key_rotated_at = ? WHERE id = ?")
        .bind(hash_token(&key))
        .bind(now())
        .bind(&node_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    if done.rows_affected() == 0 {
        return Err(err(
            StatusCode::NOT_FOUND,
            "node_not_found",
            "node not found",
        ));
    }
    audit_tx(
        &mut tx,
        &client,
        "admin",
        &admin.username,
        "node_key_rotated",
        "node",
        Some(&node_id),
        json!({}),
    )
    .await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(json!({ "id": node_id, "node_key": key })))
}

/// Reconciliation: recompute daily totals from the raw applied counter
/// reports and compare with the daily_usage aggregation. Any drift (bug,
/// manual DB edit, partial restore) shows up as a mismatch row instead of
/// silently wrong cap accounting.
async fn admin_reconciliation(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    let rows = sqlx::query(
        "WITH raw AS ( \
           SELECT user_id, \
                  CAST(MIN(period_end, received_at) / 86400 AS INTEGER) * 86400 AS day_start, \
                  SUM(delta_uplink_bytes) AS up, SUM(delta_downlink_bytes) AS down \
           FROM raw_counter_reports WHERE applied = 1 \
           GROUP BY user_id, day_start), \
         keys AS ( \
           SELECT user_id, day_start FROM raw \
           UNION SELECT user_id, day_start FROM daily_usage) \
         SELECT k.user_id AS user_id, k.day_start AS day_start, \
                COALESCE(r.up, 0) AS raw_up, COALESCE(r.down, 0) AS raw_down, \
                COALESCE(d.upload_bytes, 0) AS agg_up, \
                COALESCE(d.download_bytes, 0) AS agg_down \
         FROM keys k \
         LEFT JOIN raw r ON r.user_id = k.user_id AND r.day_start = k.day_start \
         LEFT JOIN daily_usage d ON d.user_id = k.user_id AND d.day_start = k.day_start \
         ORDER BY k.day_start, k.user_id",
    )
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;
    let mut mismatches = Vec::new();
    for r in &rows {
        let (raw_up, raw_down, agg_up, agg_down): (i64, i64, i64, i64) = (
            r.get("raw_up"),
            r.get("raw_down"),
            r.get("agg_up"),
            r.get("agg_down"),
        );
        if raw_up != agg_up || raw_down != agg_down {
            mismatches.push(json!({
                "user_id": r.get::<String, _>("user_id"),
                "day_start": r.get::<i64, _>("day_start"),
                "raw_upload_bytes": raw_up,
                "raw_download_bytes": raw_down,
                "aggregated_upload_bytes": agg_up,
                "aggregated_download_bytes": agg_down,
            }));
        }
    }
    Ok(Json(json!({
        "ok": mismatches.is_empty(),
        "checked_rows": rows.len(),
        "mismatches": mismatches,
    })))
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
        "SELECT user_id, day_start, upload_bytes AS up, download_bytes AS down \
         FROM daily_usage WHERE day_start >= ? AND (? IS NULL OR user_id = ?) \
         ORDER BY day_start",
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
                "day_start": r.get::<i64, _>("day_start"),
                "upload_bytes": r.get::<i64, _>("up"),
                "download_bytes": r.get::<i64, _>("down"),
            })
        })
        .collect();
    Ok(Json(json!({ "daily": daily })))
}

async fn admin_list_user_devices(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    get_user(&state.pool, &id).await?;
    let rows = sqlx::query(
        "SELECT id, name, platform, created_at, last_seen_at, revoked_at, token_rotated_at \
         FROM devices WHERE user_id = ? ORDER BY created_at",
    )
    .bind(&id)
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;
    let devices: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "device_id": r.get::<String, _>("id"),
                "name": r.get::<Option<String>, _>("name"),
                "platform": r.get::<Option<String>, _>("platform"),
                "created_at": r.get::<i64, _>("created_at"),
                "last_seen_at": r.get::<Option<i64>, _>("last_seen_at"),
                "revoked_at": r.get::<Option<i64>, _>("revoked_at"),
                "token_rotated_at": r.get::<Option<i64>, _>("token_rotated_at"),
            })
        })
        .collect();
    Ok(Json(json!({ "devices": devices })))
}

/// Admin revocation of any device; propagates to nodes via the changes feed.
async fn admin_revoke_device(
    State(state): State<AppState>,
    client: ClientInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let admin = auth_admin(&state, &headers).await?;
    admin.require_support()?;
    let change_id = revoke_device(&state, &client, &id, "admin", &admin.username).await?;
    Ok(Json(json!({ "ok": true, "change_id": change_id })))
}

/// Admin token rotation; the new token is returned exactly once so the
/// admin can hand it to the device owner. The old token dies immediately.
async fn admin_rotate_device_token(
    State(state): State<AppState>,
    client: ClientInfo,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let admin = auth_admin(&state, &headers).await?;
    admin.require_support()?;
    let token = rotate_device_token(&state, &client, &id, "admin", &admin.username).await?;
    Ok(Json(json!({ "device_id": id, "device_token": token })))
}

#[derive(Deserialize)]
struct AuditQuery {
    limit: Option<i64>,
    cursor: Option<i64>,
}

/// Admin audit log, newest first. `?cursor=<id>` pages to older entries.
/// Entries never contain tokens, keys, passwords or config share links.
async fn admin_audit_log(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<Value>> {
    // The audit log contains actor IPs/User-Agents: admin only.
    auth_admin(&state, &headers).await?.require_admin()?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    let rows = sqlx::query(
        "SELECT id, actor_type, actor_id, action, target_type, target_id, details, ip, user_agent, created_at \
         FROM admin_audit_log WHERE (? IS NULL OR id < ?) ORDER BY id DESC LIMIT ?",
    )
    .bind(q.cursor)
    .bind(q.cursor)
    .bind(limit)
    .fetch_all(&state.pool)
    .await
    .map_err(db_err)?;
    let entries: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.get::<i64, _>("id"),
                "actor_type": r.get::<String, _>("actor_type"),
                "actor_id": r.get::<String, _>("actor_id"),
                "action": r.get::<String, _>("action"),
                "target_type": r.get::<String, _>("target_type"),
                "target_id": r.get::<Option<String>, _>("target_id"),
                "details": serde_json::from_str::<Value>(&r.get::<String, _>("details"))
                    .unwrap_or(Value::Null),
                "ip": r.get::<Option<String>, _>("ip"),
                "user_agent": r.get::<Option<String>, _>("user_agent"),
                "created_at": r.get::<i64, _>("created_at"),
            })
        })
        .collect();
    let next_cursor = entries.last().and_then(|e| e["id"].as_i64());
    Ok(Json(
        json!({ "entries": entries, "next_cursor": next_cursor }),
    ))
}

/// Aggregate counters for the admin panel dashboard. Counts only:
/// subscription state tallies, device/node liveness, config counts and
/// traffic totals. No revenue or payment data exists in this system.
async fn admin_stats(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Json<Value>> {
    auth_admin(&state, &headers).await?;
    let ts = now();
    let today = day_start(ts);
    let scalar = |row: &sqlx::sqlite::SqliteRow, col: &str| -> i64 {
        use sqlx::Row;
        row.get::<Option<i64>, _>(col).unwrap_or(0)
    };
    let users = sqlx::query(
        "SELECT COUNT(*) AS total, \
         SUM(CASE WHEN status = 'revoked' THEN 1 ELSE 0 END) AS revoked, \
         SUM(CASE WHEN status != 'revoked' \
              AND COALESCE(subscription_ends_at, expires_at) IS NOT NULL \
              AND COALESCE(subscription_ends_at, expires_at) <= ? THEN 1 ELSE 0 END) AS expired \
         FROM users",
    )
    .bind(ts)
    .fetch_one(&state.pool)
    .await
    .map_err(db_err)?;
    let (users_total, users_revoked, users_expired) = (
        scalar(&users, "total"),
        scalar(&users, "revoked"),
        scalar(&users, "expired"),
    );
    let devices = sqlx::query(
        "SELECT COUNT(*) AS total, \
         SUM(CASE WHEN revoked_at IS NULL AND last_seen_at IS NOT NULL \
              AND last_seen_at >= ? THEN 1 ELSE 0 END) AS online, \
         SUM(CASE WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END) AS revoked \
         FROM devices",
    )
    .bind(ts - 900)
    .fetch_one(&state.pool)
    .await
    .map_err(db_err)?;
    let nodes = sqlx::query(
        "SELECT COUNT(*) AS total, \
         SUM(CASE WHEN last_seen_at IS NOT NULL AND last_seen_at >= ? THEN 1 ELSE 0 END) AS online, \
         SUM(CASE WHEN last_seen_at IS NOT NULL AND last_seen_at < ? \
              AND last_seen_at >= ? THEN 1 ELSE 0 END) AS stale, \
         COALESCE(SUM(MAX((SELECT COALESCE(MAX(id), 0) FROM changes) - last_ack_cursor, 0)), 0) \
              AS pending_changes \
         FROM nodes",
    )
    .bind(ts - 300)
    .bind(ts - 300)
    .bind(ts - 1800)
    .fetch_one(&state.pool)
    .await
    .map_err(db_err)?;
    let nodes_total = scalar(&nodes, "total");
    let nodes_online = scalar(&nodes, "online");
    let nodes_stale = scalar(&nodes, "stale");
    let configs = sqlx::query(
        "SELECT COUNT(*) AS total, \
         SUM(CASE WHEN enabled = 1 THEN 1 ELSE 0 END) AS enabled FROM configs",
    )
    .fetch_one(&state.pool)
    .await
    .map_err(db_err)?;
    let usage = sqlx::query(
        "SELECT \
         SUM(CASE WHEN day_start = ? THEN upload_bytes + download_bytes ELSE 0 END) AS today_bytes, \
         SUM(CASE WHEN day_start >= ? THEN upload_bytes + download_bytes ELSE 0 END) AS last_30d_bytes, \
         SUM(upload_bytes + download_bytes) AS total_bytes \
         FROM daily_usage",
    )
    .bind(today)
    .bind(today - 29 * 86_400)
    .fetch_one(&state.pool)
    .await
    .map_err(db_err)?;
    let cap_alerts = sqlx::query(
        "SELECT COUNT(*) AS n FROM users u \
         WHERE u.status != 'revoked' AND u.daily_cap_bytes > 0 \
         AND COALESCE((SELECT upload_bytes + download_bytes FROM daily_usage d \
                       WHERE d.user_id = u.id AND d.day_start = ?), 0) \
             >= u.daily_cap_bytes * 4 / 5",
    )
    .bind(today)
    .fetch_one(&state.pool)
    .await
    .map_err(db_err)?;
    Ok(Json(json!({
        "generated_at": ts,
        "users": {
            "total": users_total,
            "active": users_total - users_revoked - users_expired,
            "expired": users_expired,
            "revoked": users_revoked,
        },
        "devices": {
            "total": scalar(&devices, "total"),
            "online": scalar(&devices, "online"),
            "revoked": scalar(&devices, "revoked"),
            "online_window_seconds": 900,
        },
        "nodes": {
            "total": nodes_total,
            "online": nodes_online,
            "stale": nodes_stale,
            "offline": nodes_total - nodes_online - nodes_stale,
            "pending_changes": scalar(&nodes, "pending_changes"),
        },
        "configs": {
            "total": scalar(&configs, "total"),
            "enabled": scalar(&configs, "enabled"),
        },
        "usage": {
            "today_bytes": scalar(&usage, "today_bytes"),
            "last_30d_bytes": scalar(&usage, "last_30d_bytes"),
            "total_bytes": scalar(&usage, "total_bytes"),
        },
        "alerts": { "cap_alerts": scalar(&cap_alerts, "n") },
    })))
}
