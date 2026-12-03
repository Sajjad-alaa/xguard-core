use std::{collections::HashMap, sync::Arc, time::Duration};

use chrono::{NaiveDateTime, TimeDelta, Utc};
use sqlx::PgPool;
use thiserror::Error;
use tokio::{
    sync::{
        mpsc::{self, UnboundedSender, unbounded_channel},
        watch,
    },
    time::timeout,
};
use tonic::{Request, service::Interceptor};
use xguard_common::{
    VERSION,
    db::{
        Id,
        models::{Certificates, ProxyCertSource, Settings, User, proxy::Proxy},
    },
    types::proxy::ProxyControlMessage,
};
use xguard_grpc_tls::certs::{ProxyTlsTarget, proxy_mtls_channel};
use xguard_proto::proxy::{
    AcmeChallenge, AcmeLogs, AcmeStep, acme_issue_event, proxy_client::ProxyClient,
};
use xguard_version::{Version, client::ClientVersionInterceptor};

use crate::mail::templates;

/// Maximum time (seconds) allowed for the ACME flow to complete end-to-end.
#[cfg(not(test))]
pub const ACME_TIMEOUT: Duration = Duration::from_mins(5);
#[cfg(test)]
pub const ACME_TIMEOUT: Duration = Duration::from_secs(1);
const LETSENCRYPT_EXPIRY_THRESHOLD: TimeDelta = TimeDelta::days(14);

#[derive(Debug, Error)]
pub(crate) enum LetsencryptError {
    #[error("Failed to load certificates: {0}")]
    CertificatesLoadFailed(sqlx::Error),
    #[error("Failed to resolve proxy hostname: {0}")]
    ProxyHostnameFailed(String),
    #[error("Failed to load Edge list from DB: {0}")]
    ProxyListLoadFailed(sqlx::Error),
    #[error("No Edge found in database")]
    NoProxyFound,
    #[error("ACME certificate issuance timed out after {} seconds", timeout.as_secs())]
    AcmeTimedOut { timeout: Duration },
    #[error("Failed to reload certificates for saving: {0}")]
    CertificateReloadFailed(sqlx::Error),
    #[error("Failed to save certificate: {0}")]
    CertificateSaveFailed(sqlx::Error),
    #[error("ACME issuance failed: {0}")]
    AcmeIssuanceFailed(String),
}

/// Refreshes the proxy HTTPS certificate through the Edge ACME flow when the
/// currently stored Let's Encrypt certificate is close to expiry.
///
/// Returns `Ok(())` when refresh is not needed or when renewal completes
/// successfully. Returns [`LetsencryptError`] only for operational failures in
/// the refresh flow itself.
pub(crate) async fn do_letsencrypt_refresh(
    pool: &PgPool,
    proxy_control_tx: mpsc::Sender<ProxyControlMessage>,
) -> Result<(), LetsencryptError> {
    debug!("Performing letsencrypt cert validity check");
    let Some(certs) = Certificates::get(pool)
        .await
        .map_err(LetsencryptError::CertificatesLoadFailed)?
    else {
        warn!("Missing certificates configuration, aborting letsencrypt expiry check");
        return Ok(());
    };

    if certs.proxy_http_cert_source != ProxyCertSource::LetsEncrypt {
        info!(
            "Edge certificate source is {:?}, skipping Letsencrypt expiry check",
            certs.proxy_http_cert_source
        );
        return Ok(());
    }

    let Some(expiry) = certs.proxy_http_cert_expiry else {
        info!(
            "Edge certificate has no expiry date, skipping Letsencrypt refresh certificate refresh"
        );
        return Ok(());
    };

    let expire_in = expiry - Utc::now().naive_utc();
    if expire_in > LETSENCRYPT_EXPIRY_THRESHOLD {
        info!(
            "Letsencrypt certificate expires in {} days, skipping refresh",
            expire_in.num_days()
        );
        return Ok(());
    }

    info!(
        "Letsencrypt certificate expires in {} days, performing certificate refresh",
        expire_in.num_days()
    );
    let settings = Settings::get_current_settings();
    let domain = settings
        .proxy_hostname()
        .map_err(|err| LetsencryptError::ProxyHostnameFailed(err.to_string()))?;
    let account_credentials_json = certs.acme_account_credentials.clone().unwrap_or_default();
    let proxies = Proxy::list(pool)
        .await
        .map_err(LetsencryptError::ProxyListLoadFailed)?;
    let Some(proxy) = proxies.into_iter().next() else {
        warn!("No Edge found in database, aborting Letsencrypt expiry check");
        return Err(LetsencryptError::NoProxyFound);
    };

    let proxy_host = proxy.address.clone();
    let proxy_port = proxy.port as u16;
    info!(
        "Triggering ACME HTTP-01 via Edge gRPC TriggerAcme for domain: {domain} \
         Edge={proxy_host}:{proxy_port}"
    );

    let (progress_tx, _progress_rx) = unbounded_channel::<AcmeStep>();

    match timeout(
        ACME_TIMEOUT,
        call_proxy_trigger_acme(
            pool,
            &proxy,
            domain.clone(),
            account_credentials_json,
            progress_tx,
        ),
    )
    .await
    {
        Ok(Ok((cert_pem, key_pem, new_account_credentials_json))) => {
            let acme_cert_expiry = parse_cert_expiry(&cert_pem);
            match Certificates::get_or_default(pool).await {
                Ok(updated_certs)
                    if updated_certs.proxy_http_cert_source != ProxyCertSource::LetsEncrypt =>
                {
                    // The admin switched to another certificate source while the renewal ran.
                    warn!(
                        "Edge certificate source changed to {:?} during the Let's Encrypt renewal; \
                         discarding the renewed certificate",
                        updated_certs.proxy_http_cert_source
                    );
                    return Ok(());
                }
                Ok(mut updated_certs) => {
                    updated_certs.acme_domain = Some(domain.clone());
                    updated_certs.proxy_http_cert_pem = Some(cert_pem.clone());
                    updated_certs.proxy_http_cert_key_pem = Some(key_pem.clone());
                    updated_certs.proxy_http_cert_expiry = acme_cert_expiry;
                    updated_certs.acme_account_credentials = Some(new_account_credentials_json);
                    updated_certs.proxy_http_cert_source = ProxyCertSource::LetsEncrypt;
                    if let Err(e) = updated_certs.save(pool).await {
                        error!("Failed to save certificate: {e}");
                        return Err(LetsencryptError::CertificateSaveFailed(e));
                    }
                }
                Err(e) => {
                    error!("Failed to reload certificates for saving: {e}");
                    return Err(LetsencryptError::CertificateReloadFailed(e));
                }
            }

            // Broadcast certs to the proxy via bidi channel
            let msg = ProxyControlMessage::BroadcastHttpsCerts { cert_pem, key_pem };
            if let Err(e) = proxy_control_tx.send(msg).await {
                error!("Failed to broadcast HttpsCerts to Edge: {e}");
            }

            info!("ACME certificate issued and saved for domain: {domain}");
        }
        Ok(Err((acme_err, logs))) => {
            error!("ACME issuance failed: {acme_err}");
            if let Err(err) = send_le_refresh_failed_emails(pool, &acme_err, &logs).await {
                error!("Sending letsencrypt refresh email notification failed: {err}");
            }
            return Err(LetsencryptError::AcmeIssuanceFailed(acme_err));
        }
        Err(_) => {
            error!(
                "ACME certificate issuance timed out after \
                 {}.",
                ACME_TIMEOUT.as_secs(),
            );
            return Err(LetsencryptError::AcmeTimedOut {
                timeout: ACME_TIMEOUT,
            });
        }
    }

    Ok(())
}

/// Sends a failed Let's Encrypt refresh notification email to all active
/// administrators.
///
/// The provided log lines are joined into a single text attachment and sent
/// with the notification email.
async fn send_le_refresh_failed_emails(
    pool: &PgPool,
    error_message: &str,
    logs: &[String],
) -> Result<(), anyhow::Error> {
    let mut conn = pool.begin().await?;
    let admin_users = User::find_admins(&mut *conn).await?;
    for user in admin_users {
        templates::letsencrypt_cert_refresh_failed_mail(
            &user.email,
            &mut conn,
            error_message,
            &logs.join("\n"),
        )
        .await?;
    }

    Ok(())
}

/// Parses the expiry timestamp from a PEM-encoded certificate.
///
/// Returns the certificate `not_after` value, or `None` if the PEM cannot be
/// parsed or the expiry cannot be extracted.
pub(crate) fn parse_cert_expiry(cert_pem: &str) -> Option<NaiveDateTime> {
    let der = xguard_certs::parse_pem_certificate(cert_pem)
        .map_err(|e| warn!("Failed to parse ACME cert PEM for expiry: {e}"))
        .ok()?;
    xguard_certs::CertificateInfo::from_der(&der)
        .map(|info| info.not_after)
        .map_err(|e| warn!("Failed to extract expiry from ACME cert: {e}"))
        .ok()
}

/// Extra trust anchors from `XGUARD_ACME_EXTRA_ROOTS_PATH` (see [`init_acme_extra_roots`]).
static ACME_EXTRA_ROOTS: std::sync::OnceLock<Vec<rustls_pki_types::CertificateDer<'static>>> =
    std::sync::OnceLock::new();

/// Loads extra roots trusted for ACME certificates (for example Let's Encrypt staging) from a
/// PEM bundle. Call once at start.
pub fn init_acme_extra_roots(path: Option<&str>) {
    use rustls_pki_types::{CertificateDer, pem::PemObject};

    let Some(path) = path.map(str::trim).filter(|p| !p.is_empty()) else {
        return;
    };
    let roots = match CertificateDer::pem_file_iter(path) {
        Ok(iter) => iter.filter_map(Result::ok).collect::<Vec<_>>(),
        Err(err) => {
            warn!("Failed to read extra ACME roots from {path}: {err}");
            return;
        }
    };
    info!("Trusting {} extra root(s) for ACME certificates", roots.len());
    let _ = ACME_EXTRA_ROOTS.set(roots);
}

/// Extra trust anchors for tests (a test CA stands in for Let's Encrypt).
#[cfg(test)]
static TEST_ACME_ROOTS: std::sync::Mutex<Vec<rustls_pki_types::CertificateDer<'static>>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) fn trust_test_acme_root(der: &[u8]) {
    TEST_ACME_ROOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(rustls_pki_types::CertificateDer::from(der.to_vec()));
}

/// Verifies `chain` (leaf first) up to the public Web PKI roots (Mozilla's set, which includes
/// Let's Encrypt's), for `domain`, as a TLS client would: an Edge must not be able to hand Core
/// a self-signed or privately issued certificate as the "Let's Encrypt" one.
fn verify_acme_chain(
    chain: &[rustls_pki_types::CertificateDer<'static>],
    domain: &str,
) -> Result<(), String> {
    use std::sync::Arc;

    use rustls::{RootCertStore, client::WebPkiServerVerifier, client::danger::ServerCertVerifier};
    use rustls_pki_types::{ServerName, UnixTime};

    let mut roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for der in ACME_EXTRA_ROOTS.get().into_iter().flatten() {
        let _ = roots.add(der.clone());
    }
    #[cfg(test)]
    for der in TEST_ACME_ROOTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
    {
        let _ = roots.add(der.clone());
    }
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .map_err(|err| format!("cannot set up certificate verification: {err}"))?;
    let (leaf, intermediates) = chain
        .split_first()
        .ok_or_else(|| "certificate PEM holds no certificate".to_owned())?;
    let name = ServerName::try_from(domain.to_owned())
        .map_err(|err| format!("ACME domain {domain:?} is not a valid name: {err}"))?;
    verifier
        .verify_server_cert(leaf, intermediates, &name, &[], UnixTime::now())
        .map(|_| ())
        .map_err(|err| format!("certificate chain is not trusted: {err}"))
}

/// Check a certificate an Edge returned from a `TriggerAcme` run before Core stores it or sends
/// it to any Edge. The chain and key must parse, the key must belong to the leaf, the leaf must be
/// valid now, its subject alternative names must be exactly the requested `domain`, and the chain
/// must verify up to the public Web PKI roots (see [`verify_acme_chain`]).
/// Returns the certificate's expiry.
pub(crate) fn validate_acme_certificate(
    cert_pem: &str,
    key_pem: &str,
    domain: &str,
) -> Result<NaiveDateTime, String> {
    use rustls::sign::CertifiedKey;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use x509_parser::{extensions::GeneralName, parse_x509_certificate};

    let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("certificate PEM does not parse: {err}"))?;
    let leaf = chain
        .first()
        .cloned()
        .ok_or_else(|| "certificate PEM holds no certificate".to_owned())?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|err| format!("private key PEM does not parse: {err}"))?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|err| format!("private key is not usable: {err}"))?;
    CertifiedKey::new(chain.clone(), signing_key)
        .keys_match()
        .map_err(|_| "private key does not match the certificate".to_owned())?;

    let (_, parsed) = parse_x509_certificate(&leaf)
        .map_err(|err| format!("certificate does not parse: {err}"))?;
    let now = Utc::now().timestamp();
    let validity = parsed.validity();
    if validity.not_after.timestamp() <= now {
        return Err("certificate has expired".to_owned());
    }
    if validity.not_before.timestamp() > now {
        return Err("certificate is not valid yet".to_owned());
    }

    let expected = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if expected.is_empty() {
        return Err("no ACME domain is configured".to_owned());
    }
    let san = parsed
        .subject_alternative_name()
        .map_err(|err| format!("certificate SAN does not parse: {err}"))?
        .ok_or_else(|| "certificate has no subject alternative names".to_owned())?;
    let mut names = Vec::new();
    for name in &san.value.general_names {
        match name {
            GeneralName::DNSName(dns) => {
                names.push(dns.trim_end_matches('.').to_ascii_lowercase());
            }
            GeneralName::IPAddress(bytes) => {
                let ip = match bytes.len() {
                    4 => <[u8; 4]>::try_from(*bytes).map(std::net::IpAddr::from).ok(),
                    16 => <[u8; 16]>::try_from(*bytes)
                        .map(std::net::IpAddr::from)
                        .ok(),
                    _ => None,
                };
                names.push(ip.map_or_else(|| "<invalid ip>".to_owned(), |ip| ip.to_string()));
            }
            other => names.push(format!("{other:?}")),
        }
    }
    if names.is_empty() || names.iter().any(|name| *name != expected) {
        return Err(format!(
            "certificate names {names:?} do not match the ACME domain {expected:?}"
        ));
    }
    verify_acme_chain(&chain, &expected)?;

    let expiry = chrono::DateTime::from_timestamp(validity.not_after.timestamp(), 0)
        .ok_or_else(|| "certificate expiry is out of range".to_owned())?
        .naive_utc();
    Ok(expiry)
}

/// Maps a proto [`AcmeStep`] to the SSE step string expected by the frontend.
pub(crate) fn acme_step_name(step: AcmeStep) -> &'static str {
    match step {
        AcmeStep::Unspecified | AcmeStep::Connecting => "Connecting",
        AcmeStep::CheckingDomain => "CheckingDomain",
        AcmeStep::ValidatingDomain => "ValidatingDomain",
        AcmeStep::IssuingCertificate => "IssuingCertificate",
    }
}

/// Connects to the proxy's permanent `Proxy` gRPC service and calls `TriggerAcme`.
///
/// Returns `(cert_pem, key_pem, account_credentials_json)` on success, or
/// `(error_message, log_lines)` on failure where `log_lines` are the proxy log entries
/// collected during the ACME run (sent by the proxy via an [`AcmeLogs`] event).
pub(crate) async fn call_proxy_trigger_acme(
    pool: &PgPool,
    proxy: &Proxy<Id>,
    domain: String,
    account_credentials_json: String,
    progress_tx: UnboundedSender<AcmeStep>,
) -> Result<(String, String, String), (String, Vec<String>)> {
    let certs = Certificates::get_or_default(pool)
        .await
        .map_err(|e| (format!("Failed to load certificates: {e}"), Vec::new()))?;
    let ca_cert_der = certs.ca_cert_der.ok_or_else(|| {
        (
            "CA certificate not found in settings".to_owned(),
            Vec::new(),
        )
    })?;

    let cert_serial = proxy.certificate_serial.as_deref().ok_or_else(|| {
        (
            "Edge certificate serial not provisioned".to_owned(),
            Vec::new(),
        )
    })?;

    // Seed a one-shot serial map so the rustls verifier validates the server cert serial.
    let (_, certs_rx) = watch::channel(Arc::new(HashMap::from([(
        proxy.id,
        cert_serial.to_owned(),
    )])));

    let channel = proxy_mtls_channel(
        ProxyTlsTarget {
            id: proxy.id,
            address: &proxy.address,
            port: proxy.port,
            client_cert_der: proxy.core_client_cert_der.as_deref(),
            client_key_der: proxy.core_client_cert_key_der.as_deref(),
        },
        &ca_cert_der,
        certs_rx,
    )
    .map_err(|e| (format!("Failed to build mTLS channel: {e}"), Vec::new()))?;

    let version = Version::parse(VERSION)
        .map_err(|e| (format!("Failed to parse core version: {e}"), Vec::new()))?;
    let version_interceptor = ClientVersionInterceptor::new(version);

    let mut client = ProxyClient::with_interceptor(channel, move |req: Request<()>| {
        version_interceptor.clone().call(req)
    });

    let mut stream = client
        .trigger_acme(AcmeChallenge {
            domain: domain.clone(),
            account_credentials_json,
        })
        .await
        .map_err(|e| (format!("TriggerAcme RPC failed: {e}"), Vec::new()))?
        .into_inner();

    let mut collected_logs: Vec<String> = Vec::new();

    loop {
        match stream.message().await {
            Ok(Some(event)) => match event.payload {
                Some(acme_issue_event::Payload::Progress(p)) => {
                    if let Ok(step) = AcmeStep::try_from(p.step) {
                        let _ = progress_tx.send(step);
                    }
                }
                Some(acme_issue_event::Payload::Certificate(cert)) => {
                    // Accept the certificate only after checking it: a broken or foreign one
                    // would otherwise be stored and pushed to every Edge.
                    if let Err(reason) =
                        validate_acme_certificate(&cert.cert_pem, &cert.key_pem, &domain)
                    {
                        warn!("Rejected the certificate Edge returned for {domain}: {reason}");
                        return Err((
                            format!("Edge returned an unusable certificate: {reason}"),
                            collected_logs,
                        ));
                    }
                    return Ok((cert.cert_pem, cert.key_pem, cert.account_credentials_json));
                }
                Some(acme_issue_event::Payload::Logs(AcmeLogs { lines })) => {
                    collected_logs = lines;
                }
                None => {
                    return Err((
                        "TriggerAcme stream sent an event with no payload".to_owned(),
                        collected_logs,
                    ));
                }
            },
            Ok(None) => {
                return Err((
                    "TriggerAcme stream ended without delivering a certificate".to_owned(),
                    collected_logs,
                ));
            }
            Err(e) => {
                return Err((
                    format!("Failed to read TriggerAcme response: {e}"),
                    collected_logs,
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, SocketAddr},
        pin::Pin,
        sync::{Arc, Once},
        time::Duration,
    };

    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use tokio::{
        net::TcpListener,
        sync::{Mutex, mpsc},
        task::JoinHandle,
        time::{sleep, timeout},
    };
    use tokio_stream::{self as stream};
    use tonic::{
        Request, Response, Status, Streaming,
        transport::{Identity, Server, ServerTlsConfig},
    };
    use xguard_certs::{
        CertificateAuthority, Csr, DnType, ExtendedKeyUsagePurpose, PemLabel, generate_key_pair,
    };
    use xguard_common::{
        db::{
            models::{Certificates, ProxyCertSource, Settings, User, proxy::Proxy},
            setup_pool,
        },
        secret::SecretStringWrapper,
        types::proxy::ProxyControlMessage,
    };
    use xguard_proto::proxy::{
        AcmeCertificate, AcmeIssueEvent, AcmeLogs, AcmeProgress, AcmeStep, proxy_server,
    };

    use super::{ACME_TIMEOUT, LetsencryptError, do_letsencrypt_refresh};

    const TEST_ACCOUNT_JSON: &str = r#"{"account_url":"https://acme.example/account/1"}"#;

    enum MockAcmeBehavior {
        Success {
            cert_pem: String,
            key_pem: String,
            account_credentials_json: String,
            logs: Vec<String>,
        },
        RpcError(Status),
        Hang,
    }

    struct MockProxyService {
        behavior: Arc<Mutex<MockAcmeBehavior>>,
    }

    #[tonic::async_trait]
    impl proxy_server::Proxy for MockProxyService {
        type BidiStream = Pin<
            Box<
                dyn tokio_stream::Stream<Item = Result<xguard_proto::proxy::CoreRequest, Status>>
                    + Send,
            >,
        >;
        type TriggerAcmeStream =
            Pin<Box<dyn tokio_stream::Stream<Item = Result<AcmeIssueEvent, Status>> + Send>>;

        async fn bidi(
            &self,
            _request: Request<Streaming<xguard_proto::proxy::CoreResponse>>,
        ) -> Result<Response<Self::BidiStream>, Status> {
            Ok(Response::new(Box::pin(stream::empty())))
        }

        async fn purge(&self, _request: Request<()>) -> Result<Response<()>, Status> {
            Ok(Response::new(()))
        }

        async fn trigger_acme(
            &self,
            _request: Request<xguard_proto::proxy::AcmeChallenge>,
        ) -> Result<Response<Self::TriggerAcmeStream>, Status> {
            let behavior = self.behavior.lock().await;
            match &*behavior {
                MockAcmeBehavior::Success {
                    cert_pem,
                    key_pem,
                    account_credentials_json,
                    logs,
                } => {
                    let mut events = vec![Ok(AcmeIssueEvent {
                        payload: Some(xguard_proto::proxy::acme_issue_event::Payload::Progress(
                            AcmeProgress {
                                step: AcmeStep::CheckingDomain as i32,
                            },
                        )),
                    })];
                    if !logs.is_empty() {
                        events.push(Ok(AcmeIssueEvent {
                            payload: Some(xguard_proto::proxy::acme_issue_event::Payload::Logs(
                                AcmeLogs {
                                    lines: logs.clone(),
                                },
                            )),
                        }));
                    }
                    events.push(Ok(AcmeIssueEvent {
                        payload: Some(xguard_proto::proxy::acme_issue_event::Payload::Certificate(
                            AcmeCertificate {
                                cert_pem: cert_pem.clone(),
                                key_pem: key_pem.clone(),
                                account_credentials_json: account_credentials_json.clone(),
                            },
                        )),
                    }));
                    Ok(Response::new(Box::pin(stream::iter(events))))
                }
                MockAcmeBehavior::RpcError(status) => Err(status.clone()),
                MockAcmeBehavior::Hang => Ok(Response::new(Box::pin(stream::pending::<
                    Result<AcmeIssueEvent, Status>,
                >()))),
            }
        }
    }

    struct MockAcmeServer {
        port: u16,
        server_cert_serial: String,
        task: JoinHandle<()>,
    }

    impl MockAcmeServer {
        async fn start(
            ca: &CertificateAuthority<'_>,
            common_name: &str,
            behavior: MockAcmeBehavior,
        ) -> Self {
            init_rustls_crypto_provider();
            let (identity, server_cert_serial) = make_server_identity(ca, common_name);
            let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .expect("failed to bind mock ACME server");
            let port = listener.local_addr().expect("missing local addr").port();
            let service = MockProxyService {
                behavior: Arc::new(Mutex::new(behavior)),
            };
            let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
            let task = tokio::spawn(async move {
                Server::builder()
                    .tls_config(ServerTlsConfig::new().identity(identity))
                    .expect("failed to configure TLS for mock ACME server")
                    .add_service(proxy_server::ProxyServer::new(service))
                    .serve_with_incoming(incoming)
                    .await
                    .expect("mock ACME server failed");
            });

            tokio::task::yield_now().await;

            Self {
                port,
                server_cert_serial,
                task,
            }
        }
    }

    impl Drop for MockAcmeServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn make_server_identity(
        ca: &CertificateAuthority<'_>,
        common_name: &str,
    ) -> (Identity, String) {
        let key_pair = generate_key_pair().expect("failed to generate key pair");
        let san = vec![common_name.to_owned()];
        let dn = vec![(DnType::CommonName, common_name)];
        let csr = Csr::new(&key_pair, &san, dn).expect("failed to create CSR");
        let cert = ca
            .sign_server_cert(&csr)
            .expect("failed to sign server cert");
        let serial = xguard_certs::CertificateInfo::from_der(cert.der())
            .expect("failed to parse server cert info")
            .serial;
        let cert_pem =
            xguard_certs::der_to_pem(cert.der(), PemLabel::Certificate).expect("cert PEM");
        let key_pem =
            xguard_certs::der_to_pem(key_pair.serialize_der().as_slice(), PemLabel::PrivateKey)
                .expect("key PEM");
        (Identity::from_pem(cert_pem, key_pem), serial)
    }

    fn init_rustls_crypto_provider() {
        static INIT: Once = Once::new();
        INIT.call_once(|| {
            rustls::crypto::ring::default_provider()
                .install_default()
                .ok();
        });
    }

    async fn seed_settings(pool: &sqlx::PgPool, hostname: &str) {
        xguard_common::db::models::settings::initialize_current_settings(pool)
            .await
            .expect("failed to initialize settings");
        let mut settings = Settings::get_current_settings();
        settings.public_proxy_url = format!("https://{hostname}");
        settings.smtp.server = Some("smtp.example.com".into());
        settings.smtp.port = Some(587);
        settings.smtp.sender = Some("noreply@example.com".into());
        settings.smtp.user = Some(String::new());
        settings.smtp.password = Some(SecretStringWrapper::from(""));
        xguard_common::db::models::settings::set_settings(Some(settings));
    }

    async fn seed_admin(pool: &sqlx::PgPool) {
        let _ = User::new("admin", None, "Admin", "User", "admin@example.com", None)
            .save(pool)
            .await
            .expect("failed to save admin user");
    }

    fn make_ca() -> CertificateAuthority<'static> {
        CertificateAuthority::new("Test CA", "test@example.com", 365).expect("failed to create CA")
    }

    async fn seed_ca(pool: &sqlx::PgPool, ca: &CertificateAuthority<'_>) {
        Certificates {
            ca_cert_der: Some(ca.cert_der().to_vec()),
            ca_key_der: Some(ca.key_pair_der().to_vec()),
            ca_expiry: Some(ca.expiry().expect("missing CA expiry")),
            ..Default::default()
        }
        .save(pool)
        .await
        .expect("failed to save CA certs");
    }

    async fn seed_letsencrypt_cert(
        pool: &sqlx::PgPool,
        ca: &CertificateAuthority<'_>,
        common_name: &str,
        valid_for_days: i64,
    ) {
        let key_pair = generate_key_pair().expect("failed to generate key pair");
        let san = vec![common_name.to_owned()];
        let dn = vec![(DnType::CommonName, common_name)];
        let csr = Csr::new(&key_pair, &san, dn).expect("failed to create CSR");
        let cert = ca
            .sign_csr_with_validity(&csr, valid_for_days, &[ExtendedKeyUsagePurpose::ServerAuth])
            .expect("failed to sign cert");
        let cert_pem =
            xguard_certs::der_to_pem(cert.der(), PemLabel::Certificate).expect("cert PEM");
        let key_pem =
            xguard_certs::der_to_pem(key_pair.serialize_der().as_slice(), PemLabel::PrivateKey)
                .expect("key PEM");
        let expiry = super::parse_cert_expiry(&cert_pem).expect("expected cert expiry");

        let mut certs = Certificates::get_or_default(pool)
            .await
            .expect("failed to load certificates");
        certs.proxy_http_cert_source = ProxyCertSource::LetsEncrypt;
        certs.proxy_http_cert_pem = Some(cert_pem);
        certs.proxy_http_cert_key_pem = Some(key_pem);
        certs.proxy_http_cert_expiry = Some(expiry);
        certs.acme_account_credentials = Some(TEST_ACCOUNT_JSON.to_owned());
        certs.save(pool).await.expect("failed to save LE certs");
    }

    async fn create_proxy(
        pool: &sqlx::PgPool,
        address: &str,
        port: u16,
        certificate_serial: &str,
        core_client_cert: &xguard_certs::CoreClientCert,
    ) {
        let mut proxy = Proxy::new("test-proxy", address, i32::from(port), "tester");
        proxy.enabled = true;
        proxy.certificate_serial = Some(certificate_serial.to_owned());
        proxy.core_client_cert_der = Some(core_client_cert.cert_der.clone());
        proxy.core_client_cert_key_der = Some(core_client_cert.key_der.clone());
        proxy.core_client_cert_expiry = Some(core_client_cert.expiry);
        proxy.save(pool).await.expect("failed to save proxy");
    }

    async fn drain_broadcasts(
        rx: &mut mpsc::Receiver<ProxyControlMessage>,
    ) -> Vec<(String, String)> {
        sleep(Duration::from_millis(50)).await;
        let mut broadcasts = Vec::new();
        while let Ok(message) = rx.try_recv() {
            if let ProxyControlMessage::BroadcastHttpsCerts { cert_pem, key_pem } = message {
                broadcasts.push((cert_pem, key_pem));
            }
        }
        broadcasts
    }

    #[sqlx::test]
    async fn letsencrypt_refresh_skips_when_certificate_not_due(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let pool = setup_pool(options).await;
        let ca = make_ca();
        seed_settings(&pool, "refresh.example.com").await;
        seed_ca(&pool, &ca).await;
        seed_letsencrypt_cert(&pool, &ca, "refresh.example.com", 89).await;

        let certs_before = Certificates::get_or_default(&pool)
            .await
            .expect("failed to load certificates");

        let (proxy_control_tx, mut proxy_control_rx) = mpsc::channel(8);
        let result = do_letsencrypt_refresh(&pool, proxy_control_tx).await;

        assert!(result.is_ok(), "expected skip to succeed, got {result:?}");

        let certs_after = Certificates::get_or_default(&pool)
            .await
            .expect("failed to reload certificates");
        assert_eq!(
            certs_after.proxy_http_cert_pem,
            certs_before.proxy_http_cert_pem
        );
        assert_eq!(
            certs_after.proxy_http_cert_key_pem,
            certs_before.proxy_http_cert_key_pem
        );
        assert_eq!(
            drain_broadcasts(&mut proxy_control_rx).await,
            [] as [(String, String); 0]
        );
    }

    #[sqlx::test]
    async fn letsencrypt_refresh_returns_no_proxy_found_when_due(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let pool = setup_pool(options).await;
        let ca = make_ca();
        seed_settings(&pool, "refresh.example.com").await;
        seed_ca(&pool, &ca).await;
        seed_letsencrypt_cert(&pool, &ca, "refresh.example.com", 1).await;

        let (proxy_control_tx, _proxy_control_rx) = mpsc::channel(8);
        let result = do_letsencrypt_refresh(&pool, proxy_control_tx).await;

        assert!(matches!(result, Err(LetsencryptError::NoProxyFound)));
    }

    #[sqlx::test]
    async fn letsencrypt_refresh_success_persists_certificate_and_broadcasts(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let pool = setup_pool(options).await;
        let ca = make_ca();
        super::trust_test_acme_root(ca.cert_der());
        seed_settings(&pool, "localhost").await;
        seed_ca(&pool, &ca).await;
        seed_letsencrypt_cert(&pool, &ca, "localhost", 1).await;

        let (new_cert_pem, new_key_pem) = {
            let key_pair = generate_key_pair().expect("failed to generate key pair");
            let san = vec!["localhost".to_owned()];
            let dn = vec![(DnType::CommonName, "localhost")];
            let csr = Csr::new(&key_pair, &san, dn).expect("failed to create CSR");
            let cert = ca.sign_server_cert(&csr).expect("failed to sign cert");
            (
                xguard_certs::der_to_pem(cert.der(), PemLabel::Certificate).expect("cert PEM"),
                xguard_certs::der_to_pem(key_pair.serialize_der().as_slice(), PemLabel::PrivateKey)
                    .expect("key PEM"),
            )
        };

        let mock_server = MockAcmeServer::start(
            &ca,
            "localhost",
            MockAcmeBehavior::Success {
                cert_pem: new_cert_pem.clone(),
                key_pem: new_key_pem.clone(),
                account_credentials_json: r#"{"account_url":"https://acme.example/account/2"}"#
                    .to_owned(),
                logs: vec!["proxy log line".to_owned()],
            },
        )
        .await;
        let core_client_cert = ca
            .issue_core_client_cert("localhost")
            .expect("failed to issue core client cert");
        create_proxy(
            &pool,
            "localhost",
            mock_server.port,
            &mock_server.server_cert_serial,
            &core_client_cert,
        )
        .await;

        let (proxy_control_tx, mut proxy_control_rx) = mpsc::channel(8);
        let result = do_letsencrypt_refresh(&pool, proxy_control_tx).await;

        assert!(
            result.is_ok(),
            "expected successful refresh, got {result:?}"
        );

        let certs = Certificates::get_or_default(&pool)
            .await
            .expect("failed to reload certificates");
        assert_eq!(
            certs.proxy_http_cert_pem.as_deref(),
            Some(new_cert_pem.as_str())
        );
        assert_eq!(
            certs.proxy_http_cert_key_pem.as_deref(),
            Some(new_key_pem.as_str())
        );
        assert_eq!(
            certs.acme_account_credentials.as_deref(),
            Some(r#"{"account_url":"https://acme.example/account/2"}"#)
        );
        assert_eq!(certs.acme_domain.as_deref(), Some("localhost"));
        assert_eq!(certs.proxy_http_cert_source, ProxyCertSource::LetsEncrypt);
        assert!(certs.proxy_http_cert_expiry.is_some());

        let broadcasts = drain_broadcasts(&mut proxy_control_rx).await;
        assert_eq!(broadcasts.len(), 1);
        assert_eq!(broadcasts[0].0, new_cert_pem);
        assert_eq!(broadcasts[0].1, new_key_pem);
    }

    #[sqlx::test]
    async fn letsencrypt_refresh_returns_acme_issuance_failed_on_rpc_error(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let pool = setup_pool(options).await;
        let ca = make_ca();
        seed_settings(&pool, "localhost").await;
        seed_ca(&pool, &ca).await;
        seed_admin(&pool).await;
        seed_letsencrypt_cert(&pool, &ca, "localhost", 1).await;

        let mock_server = MockAcmeServer::start(
            &ca,
            "localhost",
            MockAcmeBehavior::RpcError(Status::unavailable("rpc unavailable")),
        )
        .await;
        let core_client_cert = ca
            .issue_core_client_cert("localhost")
            .expect("failed to issue core client cert");
        create_proxy(
            &pool,
            "localhost",
            mock_server.port,
            &mock_server.server_cert_serial,
            &core_client_cert,
        )
        .await;

        let (proxy_control_tx, _proxy_control_rx) = mpsc::channel(8);
        let result = do_letsencrypt_refresh(&pool, proxy_control_tx).await;

        assert!(matches!(
            result,
            Err(LetsencryptError::AcmeIssuanceFailed(message)) if message.contains("TriggerAcme RPC failed")
        ));
    }

    #[sqlx::test]
    async fn letsencrypt_refresh_returns_acme_timed_out_when_stream_hangs(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let pool = setup_pool(options).await;
        let ca = make_ca();
        seed_settings(&pool, "localhost").await;
        seed_ca(&pool, &ca).await;
        seed_admin(&pool).await;
        seed_letsencrypt_cert(&pool, &ca, "localhost", 1).await;

        let mock_server = MockAcmeServer::start(&ca, "localhost", MockAcmeBehavior::Hang).await;
        let core_client_cert = ca
            .issue_core_client_cert("localhost")
            .expect("failed to issue core client cert");
        create_proxy(
            &pool,
            "localhost",
            mock_server.port,
            &mock_server.server_cert_serial,
            &core_client_cert,
        )
        .await;

        let (proxy_control_tx, _proxy_control_rx) = mpsc::channel(8);
        let result = timeout(
            ACME_TIMEOUT + Duration::from_secs(5),
            do_letsencrypt_refresh(&pool, proxy_control_tx),
        )
        .await
        .expect("refresh should finish before outer timeout");

        assert!(matches!(
            result,
            Err(LetsencryptError::AcmeTimedOut { timeout }) if timeout == ACME_TIMEOUT
        ));

        drop(mock_server);
        sleep(Duration::from_millis(50)).await;
    }

    fn issue_cert(
        ca: &CertificateAuthority<'_>,
        names: &[&str],
        valid_for_days: i64,
    ) -> (String, String) {
        let key_pair = generate_key_pair().expect("failed to generate key pair");
        let san = names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>();
        let dn = vec![(DnType::CommonName, names[0])];
        let csr = Csr::new(&key_pair, &san, dn).expect("failed to create CSR");
        let cert = ca
            .sign_csr_with_validity(&csr, valid_for_days, &[ExtendedKeyUsagePurpose::ServerAuth])
            .expect("failed to sign cert");
        (
            xguard_certs::der_to_pem(cert.der(), PemLabel::Certificate).expect("cert PEM"),
            xguard_certs::der_to_pem(key_pair.serialize_der().as_slice(), PemLabel::PrivateKey)
                .expect("key PEM"),
        )
    }

    #[test]
    fn acme_certificate_validation() {
        use super::validate_acme_certificate;

        init_rustls_crypto_provider();
        // Attack: an Edge returns a certificate it issued itself (a private CA) for the right
        // name. It used to be accepted and pushed to every Edge as the Let's Encrypt one.
        let rogue = make_ca();
        let (rogue_cert, rogue_key) = issue_cert(&rogue, &["edge.example.com"], 90);
        let err = validate_acme_certificate(&rogue_cert, &rogue_key, "edge.example.com")
            .unwrap_err();
        assert!(err.contains("not trusted"), "{err}");

        let ca = make_ca();
        super::trust_test_acme_root(ca.cert_der());
        let (cert, key) = issue_cert(&ca, &["edge.example.com"], 90);
        let expiry = validate_acme_certificate(&cert, &key, "Edge.Example.com.")
            .expect("matching certificate is accepted");
        assert!(expiry > chrono::Utc::now().naive_utc());

        // Garbage.
        assert!(validate_acme_certificate("not a cert", &key, "edge.example.com").is_err());
        assert!(validate_acme_certificate(&cert, "not a key", "edge.example.com").is_err());
        // Another key.
        let (_, other_key) = issue_cert(&ca, &["edge.example.com"], 90);
        let err = validate_acme_certificate(&cert, &other_key, "edge.example.com").unwrap_err();
        assert!(err.contains("does not match"), "{err}");
        // Another domain, or an extra one.
        let err = validate_acme_certificate(&cert, &key, "other.example.com").unwrap_err();
        assert!(err.contains("do not match the ACME domain"), "{err}");
        let (wide_cert, wide_key) = issue_cert(&ca, &["edge.example.com", "evil.example"], 90);
        assert!(validate_acme_certificate(&wide_cert, &wide_key, "edge.example.com").is_err());
        assert!(validate_acme_certificate(&cert, &key, " ").is_err());
        // Expired.
        let (old_cert, old_key) = issue_cert(&ca, &["edge.example.com"], -1);
        let err = validate_acme_certificate(&old_cert, &old_key, "edge.example.com").unwrap_err();
        assert!(err.contains("expired"), "{err}");
    }

    #[sqlx::test]
    async fn letsencrypt_refresh_rejects_a_certificate_for_another_domain(
        _: PgPoolOptions,
        options: PgConnectOptions,
    ) {
        let pool = setup_pool(options).await;
        let ca = make_ca();
        seed_settings(&pool, "localhost").await;
        seed_ca(&pool, &ca).await;
        seed_admin(&pool).await;
        seed_letsencrypt_cert(&pool, &ca, "localhost", 1).await;
        let certs_before = Certificates::get_or_default(&pool)
            .await
            .expect("failed to load certificates");

        let (cert_pem, key_pem) = issue_cert(&ca, &["attacker.example"], 90);
        let mock_server = MockAcmeServer::start(
            &ca,
            "localhost",
            MockAcmeBehavior::Success {
                cert_pem,
                key_pem,
                account_credentials_json: TEST_ACCOUNT_JSON.to_owned(),
                logs: Vec::new(),
            },
        )
        .await;
        let core_client_cert = ca
            .issue_core_client_cert("localhost")
            .expect("failed to issue core client cert");
        create_proxy(
            &pool,
            "localhost",
            mock_server.port,
            &mock_server.server_cert_serial,
            &core_client_cert,
        )
        .await;

        let (proxy_control_tx, mut proxy_control_rx) = mpsc::channel(8);
        let result = do_letsencrypt_refresh(&pool, proxy_control_tx).await;
        assert!(matches!(
            result,
            Err(LetsencryptError::AcmeIssuanceFailed(message)) if message.contains("unusable certificate")
        ));

        let certs_after = Certificates::get_or_default(&pool)
            .await
            .expect("failed to reload certificates");
        assert_eq!(
            certs_after.proxy_http_cert_pem,
            certs_before.proxy_http_cert_pem
        );
        assert_eq!(
            certs_after.proxy_http_cert_key_pem,
            certs_before.proxy_http_cert_key_pem
        );
        assert_eq!(drain_broadcasts(&mut proxy_control_rx).await.len(), 0);
    }
}
