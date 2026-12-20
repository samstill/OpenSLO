mod config;
mod cookies;
mod handlers;
mod oidc;
mod proxy;
mod store;
mod webhook;

use anyhow::{Context, Result};
use config::Config;
use handlers::{build_router, AppState};
use oidc::{unix_now, OidcProvider};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use store::Store;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;
use webhook::WebhookDispatcher;

const PRUNE_INTERVAL: Duration = Duration::from_secs(3600);

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--healthcheck" || a == "healthcheck") {
        let url = args
            .windows(2)
            .find(|w| w[0] == "--healthcheck" || w[0] == "healthcheck")
            .and_then(|w| w[1].starts_with("http").then_some(w[1].as_str()))
            .unwrap_or("http://127.0.0.1:8080/_sso/health");
        return run_healthcheck(url).await;
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let config_path = std::env::var("CONFIG_PATH")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/config/config.toml"));
    let cfg = Config::load(&config_path)
        .with_context(|| format!("loading config from {}", config_path.display()))?;

    let store = Store::open(std::path::Path::new(&cfg.server.database))
        .with_context(|| format!("opening database {}", cfg.server.database))?;
    let oidc = OidcProvider::new(
        &cfg.oidc.issuer,
        &cfg.oidc.client_id,
        &cfg.oidc.client_secret,
        &cfg.oidc.scopes,
        cfg.server.clock_leeway_secs,
        &cfg.oidc.allowed_algs,
        cfg.oidc.require_pq,
    )?;
    let webhooks = WebhookDispatcher::new(store.clone(), &cfg.apps)?;

    let listen_addr: SocketAddr = cfg
        .server
        .listen
        .parse()
        .with_context(|| format!("invalid server.listen address {:?}", cfg.server.listen))?;

    info!(
        listen = %listen_addr,
        issuer = %cfg.oidc.issuer,
        apps = cfg.apps.len(),
        audiences = cfg.known_audiences().len(),
        allowed_algs = ?cfg.oidc.allowed_algs,
        require_pq = cfg.oidc.require_pq,
        gateway_oidc = cfg.gateway_oidc_enabled(),
        webhooks = webhooks.has_targets(),
        "starting OpenSLO"
    );

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Spawn durable webhook outbox retry worker.
    let worker_webhooks = webhooks.clone();
    let worker_rx = shutdown_rx.clone();
    let webhook_task = tokio::spawn(async move {
        worker_webhooks.run_worker(worker_rx).await;
    });

    // Spawn periodic SQLite pruning task.
    let prune_store = store.clone();
    let mut prune_rx = shutdown_rx.clone();
    let prune_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = tokio::time::sleep(PRUNE_INTERVAL) => {
                    if let Err(err) = prune_store.prune(unix_now()).await {
                        warn!(error = %err, "periodic store prune failed");
                    }
                }
                changed = prune_rx.changed() => {
                    if changed.is_ok() && *prune_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let state = AppState::new(cfg, store, oidc, webhooks);
    let app = build_router(state);

    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("binding {listen_addr}"))?;

    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal(shutdown_tx));

    server.await.context("HTTP server error")?;

    let _ = webhook_task.await;
    let _ = prune_task.await;
    info!("OpenSLO stopped cleanly");
    Ok(())
}

async fn run_healthcheck(url: &str) -> Result<()> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()?;
    let resp = client.get(url).send().await?;
    if !resp.status().is_success() {
        anyhow::bail!("healthcheck failed with HTTP {}", resp.status().as_u16());
    }
    Ok(())
}

async fn shutdown_signal(tx: watch::Sender<bool>) {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received");
    let _ = tx.send(true);
}
