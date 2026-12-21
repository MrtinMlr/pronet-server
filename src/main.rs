use std::net::SocketAddr;

use pronet_server::{bootstrap_admin, build_app, connect_db, Config};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "pronet_server=info,tower_http=info".into()),
        )
        .init();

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

    let mut config = Config::default();
    if let Ok(v) = std::env::var("MAX_DEVICES_PER_USER") {
        if let Ok(n) = v.parse() {
            config.max_devices_per_user = n;
        }
    }
    if let Ok(v) = std::env::var("RATE_LIMIT_PER_MINUTE") {
        if let Ok(n) = v.parse() {
            config.rate_limit_per_minute = n;
        }
    }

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
