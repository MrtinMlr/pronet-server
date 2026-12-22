use std::net::SocketAddr;

use pronet_server::{bootstrap_admin, bootstrap_admin_with_role, build_app, connect_db, Config};

/// `pronet-server healthcheck`: probe the local /api/v1/health and exit
/// 0/1. Lets the Docker image (no curl/wget) define a truthful
/// HEALTHCHECK against the minimal health endpoint.
fn healthcheck() -> ! {
    use std::io::{Read, Write};
    let bind = std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string());
    let port = bind.rsplit(':').next().unwrap_or("8080");
    let ok = (|| -> std::io::Result<bool> {
        let mut stream = std::net::TcpStream::connect(format!("127.0.0.1:{port}"))?;
        stream.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
        stream.write_all(
            b"GET /api/v1/health HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )?;
        let mut buf = String::new();
        stream.read_to_string(&mut buf)?;
        Ok(buf.starts_with("HTTP/1.1 200") || buf.starts_with("HTTP/1.0 200"))
    })()
    .unwrap_or(false);
    std::process::exit(if ok { 0 } else { 1 });
}

#[tokio::main]
async fn main() {
    if std::env::args().nth(1).as_deref() == Some("healthcheck") {
        healthcheck();
    }
    // LOG_FORMAT=json gives structured JSON logs for log aggregators;
    // anything else keeps the human-readable default.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "pronet_server=info,tower_http=info".into());
    if std::env::var("LOG_FORMAT").as_deref() == Ok("json") {
        tracing_subscriber::fmt()
            .json()
            .with_env_filter(filter)
            .init();
    } else {
        tracing_subscriber::fmt().with_env_filter(filter).init();
    }

    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://pronet.db".to_string());
    let bind = std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0:8080".to_string());

    let pool = connect_db(&database_url)
        .await
        .expect("failed to open database / run migrations");

    if let (Ok(user), Ok(pass)) = (
        std::env::var("ADMIN_USERNAME"),
        std::env::var("ADMIN_PASSWORD"),
    ) {
        bootstrap_admin(&pool, &user, &pass)
            .await
            .expect("failed to bootstrap admin");
        tracing::info!("admin account ready");
    } else {
        tracing::warn!("ADMIN_USERNAME/ADMIN_PASSWORD not set: admin login disabled");
    }
    // Optional lower-privilege panel accounts (RBAC): support can run
    // user/device operations, viewer is read-only; neither sees config
    // share links or node keys.
    for (user_var, pass_var, role) in [
        ("SUPPORT_USERNAME", "SUPPORT_PASSWORD", "support"),
        ("VIEWER_USERNAME", "VIEWER_PASSWORD", "viewer"),
    ] {
        if let (Ok(user), Ok(pass)) = (std::env::var(user_var), std::env::var(pass_var)) {
            bootstrap_admin_with_role(&pool, &user, &pass, role)
                .await
                .expect("failed to bootstrap panel account");
            tracing::info!(role, "panel account ready");
        }
    }

    let mut config = Config::default();
    if let Ok(v) = std::env::var("MAX_DEVICES_PER_USER") {
        if let Ok(n) = v.parse() {
            config.max_devices_per_user = n;
        }
    }
    // Separate rate-limit buckets per surface. The legacy
    // RATE_LIMIT_PER_MINUTE still works as the user-surface limit.
    fn env_limit(var: &str, slot: &mut u32) {
        if let Ok(v) = std::env::var(var) {
            if let Ok(n) = v.parse() {
                *slot = n;
            }
        }
    }
    env_limit(
        "RATE_LIMIT_PER_MINUTE",
        &mut config.rate_limit_user_per_minute,
    );
    env_limit(
        "RATE_LIMIT_USER_PER_MINUTE",
        &mut config.rate_limit_user_per_minute,
    );
    env_limit(
        "RATE_LIMIT_DEVICE_PER_MINUTE",
        &mut config.rate_limit_device_per_minute,
    );
    env_limit(
        "RATE_LIMIT_NODE_PER_MINUTE",
        &mut config.rate_limit_node_per_minute,
    );
    env_limit(
        "RATE_LIMIT_ADMIN_PER_MINUTE",
        &mut config.rate_limit_admin_per_minute,
    );
    if let Ok(v) = std::env::var("CLOCK_SKEW_TOLERANCE_SECS") {
        if let Ok(n) = v.parse::<i64>() {
            config.clock_skew_tolerance_secs = n.max(0);
        }
    }
    // Only behind a reverse proxy that overwrites X-Forwarded-For.
    config.trust_proxy_headers = matches!(
        std::env::var("TRUST_PROXY_HEADERS").as_deref(),
        Ok("1" | "true")
    );

    let app = build_app(pool, config);
    let addr: SocketAddr = bind.parse().expect("BIND_ADDR must be host:port");
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind");
    tracing::info!(%addr, "pronet-server listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("server error");
}
