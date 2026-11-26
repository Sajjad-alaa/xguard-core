use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
};

use anyhow::anyhow;
use axum::{
    Extension, Router,
    routing::{get, post},
    serve,
};
use secrecy::ExposeSecret;
use semver::Version;
use sqlx::PgPool;
use tokio::{net::TcpListener, sync::oneshot::Sender as OneshotSender};
use tracing::{info, instrument, warn};
use xguard_common::{VERSION, config::XGuardConfig};
use xguard_core::{
    handle_404,
    handlers::{
        component_setup::{setup_proxy_tls_stream, stream_proxy_acme},
        resource_display::get_locations_display,
        settings::get_settings_essentials,
    },
    health_check,
};
use xguard_web_ui::{index, svg, web_asset};

use crate::{
    handlers::{
        auto_wizard::{
            get_auto_adoption_result, get_external_ssl_info, get_internal_ssl_info,
            set_external_url_settings, set_internal_url_settings, set_mfa_settings,
            set_vpn_settings,
        },
        initial_wizard::{
            create_admin, create_ca, finish_setup, get_ca, get_wizard_state, proxy_list,
            set_general_config, setup_login, setup_session, upload_ca,
        },
        session_info::get_session_info,
        version::get_version,
    },
    setup_token::SetupToken,
};

pub fn build_setup_webapp(
    pool: PgPool,
    version: Version,
    setup_shutdown_tx: OneshotSender<()>,
    setup_token: SetupToken,
) -> Router {
    Router::<()>::new()
        .route("/", get(index))
        .route("/{*path}", get(index))
        .route("/fonts/{*path}", get(web_asset))
        .route("/assets/{*path}", get(web_asset))
        .route("/svg/{*path}", get(svg))
        .nest(
            "/api/v1",
            Router::<()>::new()
                .route("/health", get(health_check))
                .route("/version", get(get_version))
                .route("/settings_essentials", get(get_settings_essentials))
                .route("/session-info", get(get_session_info))
                .route("/network/display", get(get_locations_display))
                .route("/wizard", get(get_wizard_state))
                .route("/proxy", get(proxy_list))
                .route("/proxy/setup/stream", post(setup_proxy_tls_stream))
                .route("/proxy/acme/stream", post(stream_proxy_acme))
                .nest(
                    "/initial_setup",
                    Router::<()>::new()
                        .route("/ca", post(create_ca).get(get_ca))
                        .route("/ca/upload", post(upload_ca))
                        .route("/general_config", post(set_general_config))
                        .route("/admin", post(create_admin))
                        .route("/login", post(setup_login))
                        .route("/session", get(setup_session))
                        // .route("/step", post(advance_setup_step))
                        .route("/auto_adoption", get(get_auto_adoption_result))
                        .route(
                            "/auto_wizard/internal_url_settings",
                            post(set_internal_url_settings).get(get_internal_ssl_info),
                        )
                        .route(
                            "/auto_wizard/external_url_settings",
                            post(set_external_url_settings).get(get_external_ssl_info),
                        )
                        .route("/auto_wizard/vpn_settings", post(set_vpn_settings))
                        .route("/auto_wizard/mfa_settings", post(set_mfa_settings))
                        .route("/finish", post(finish_setup)),
                ),
        )
        .fallback_service(get(handle_404))
        .layer(Extension(pool))
        .layer(Extension(setup_token))
        .layer(Extension(version))
        .layer(Extension(Arc::new(Mutex::new(Some(setup_shutdown_tx)))))
}

/// Whether Core runs in a container, where binding to loopback would make the wizard
/// unreachable and the published port already decides who can reach it.
fn running_in_container() -> bool {
    Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || std::env::var_os("container").is_some()
}

/// Where the setup wizard listens: `XGUARD_SETUP_BIND_ADDRESS`, else `XGUARD_HTTP_BIND_ADDRESS`,
/// else loopback, or all addresses inside a container.
#[must_use]
pub fn setup_bind_address(config: &XGuardConfig, in_container: bool) -> IpAddr {
    if let Some(address) = config.setup_bind_address.or(config.http_bind_address) {
        return address;
    }
    if in_container {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }
}

/// The setup code: `XGUARD_SETUP_TOKEN` when set, else a new random one.
pub fn resolve_setup_token(config: &XGuardConfig) -> Result<SetupToken, anyhow::Error> {
    match &config.setup_token {
        Some(value) => SetupToken::configured(value.expose_secret()).map_err(|err| anyhow!(err)),
        None => Ok(SetupToken::generate()),
    }
}

#[instrument(skip_all)]
pub async fn run_setup_web_server(
    pool: PgPool,
    config: &XGuardConfig,
) -> Result<(), anyhow::Error> {
    let setup_token = resolve_setup_token(config)?;
    let (setup_shutdown_tx, setup_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let setup_webapp = build_setup_webapp(
        pool.clone(),
        xguard_version::Version::parse(VERSION)?,
        setup_shutdown_tx,
        setup_token.clone(),
    );

    let in_container = running_in_container();
    let addr = SocketAddr::new(setup_bind_address(config, in_container), config.http_port);
    if config.setup_bind_address.is_none() && config.http_bind_address.is_none() {
        if in_container {
            info!(
                "Running in a container: the setup wizard listens on all addresses; the \
                 container's published port decides who can reach it"
            );
        } else {
            warn!(
                "The setup wizard listens on {addr} only. To run it from another machine, \
                 use an SSH tunnel or set XGUARD_SETUP_BIND_ADDRESS (or XGUARD_HTTP_BIND_ADDRESS)"
            );
        }
    }

    info!("Starting initial setup web server on {addr}");
    if config.setup_token.is_some() {
        info!("The setup wizard asks for the setup code set in XGUARD_SETUP_TOKEN");
    } else {
        warn!(
            "Initial setup code: {} - enter it on the first screen of the setup wizard",
            setup_token.display()
        );
    }
    let listener = TcpListener::bind(&addr).await?;
    serve(
        listener,
        setup_webapp.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        setup_shutdown_rx.await.ok();
        info!("Shutting down initial setup web server");
    })
    .await
    .map_err(|err| anyhow!("Web server can't be started {err}"))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use super::*;

    #[test]
    fn setup_listens_on_loopback_unless_told_otherwise() {
        let mut config = XGuardConfig::new_test_config();
        assert_eq!(
            setup_bind_address(&config, false),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            setup_bind_address(&config, true),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );

        // The existing bind setting keeps working.
        config.http_bind_address = Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(
            setup_bind_address(&config, false),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        );

        // The setup-specific setting wins.
        config.setup_bind_address = Some(IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(
            setup_bind_address(&config, true),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
    }

    #[test]
    fn setup_token_comes_from_config_or_is_generated() {
        let mut config = XGuardConfig::new_test_config();
        let generated = resolve_setup_token(&config).unwrap();
        assert!(generated.matches(generated.display()));

        config.setup_token = Some("scripted-setup-code-123".into());
        let configured = resolve_setup_token(&config).unwrap();
        assert!(configured.matches("scripted-setup-code-123"));

        config.setup_token = Some("short".into());
        assert!(resolve_setup_token(&config).is_err());
    }
}
