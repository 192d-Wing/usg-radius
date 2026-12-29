use clap::Parser;
use radius_server::server::AuthHandler;
use radius_server::{Config, RadiusServer, ServerConfig};
use std::process;
use std::sync::Arc;
use tracing::{error, info, warn};
use tracing_subscriber::{EnvFilter, layer::SubscriberExt, util::SubscriberInitExt};

/// Start the health-check and Prometheus metrics HTTP servers.
///
/// Driven entirely by environment variables so it maps cleanly onto a Kubernetes
/// ConfigMap/Secret:
///   * `HEALTH_PORT`  — health endpoints (`/health/live`, `/health/ready`). Default
///     `listen_port + 1000`.
///   * `METRICS_PORT` — Prometheus `/metrics`. Default `listen_port + 2000`.
///
/// Both servers bind dual-stack (`[::]`) so the kubelet can probe the pod over IPv4
/// or IPv6. Only compiled with the `observability` feature (pulls in axum). The
/// server is stateless; the session manager is backed by in-memory storage.
/// Load the optional authorization policy from POLICY_FILE into a shared,
/// live-editable cell. A missing file is fine (empty policy); a file that EXISTS
/// but cannot be read/parsed is fatal (silently starting empty would discard the
/// operator's authorization config — fail-open once enforced).
fn load_policy() -> (
    Arc<std::sync::RwLock<radius_server::PolicyConfig>>,
    Option<Arc<str>>,
) {
    let policy_file: Option<Arc<str>> = std::env::var("POLICY_FILE")
        .ok()
        .map(|p| Arc::from(p.as_str()));
    let loaded = match &policy_file {
        // No exists()-precheck (avoids a TOCTOU): a genuinely-absent file is a
        // fresh start; any other read error, or a parse/validation failure on a
        // file that DOES exist, is fatal — silently enforcing an empty or invalid
        // policy would be a fail-open / lockout hazard.
        Some(path) => match std::fs::read_to_string(path.as_ref()) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                info!("POLICY_FILE {path} does not exist yet; starting with an empty policy");
                radius_server::PolicyConfig::default()
            }
            Err(e) => {
                error!("POLICY_FILE {path} could not be read: {e}");
                process::exit(1);
            }
            // Validated on load, so a structurally-invalid file can't be loaded
            // and then enforced. The rules are those of the PUT API, plus one:
            // an unknown key is refused here, while the API ignores it.
            Ok(s) => match radius_server::PolicyConfig::from_json(&s) {
                Ok(p) => {
                    info!("Loaded authorization policy from {path}");
                    if let Some(warning) = p.warning() {
                        warn!("POLICY_FILE {path}: {warning}");
                    }
                    p
                }
                Err(e) => {
                    error!("POLICY_FILE {path} is invalid: {e}");
                    process::exit(1);
                }
            },
        },
        None => radius_server::PolicyConfig::default(),
    };
    (Arc::new(std::sync::RwLock::new(loaded)), policy_file)
}

/// `--validate`: check the two policy files with the functions startup uses.
/// Returns whether both are usable as far as could be seen. A file that is not
/// readable here may be readable on the server (like the certificates, which
/// `--validate` does not open either), so that is a warning.
fn check_policy_files(config: &Config) -> bool {
    if let Some(mgmt) = &config.mgmt
        && let Some(path) = &mgmt.access_policy_file
    {
        let result = std::fs::read_to_string(path)
            .map_err(|error| error.to_string())
            .and_then(|text| radius_server::AccessPolicy::from_json(&text, mgmt.context_sources()));
        if let Err(error) = result {
            eprintln!("mgmt.access_policy_file {path} is invalid: {error}");
            return false;
        }
    }
    let mut ok = true;
    let mut check =
        |what: &str, path: &str, missing: &str, parse: &dyn Fn(&str) -> Result<(), String>| {
            let problem = match std::fs::read_to_string(path) {
                Ok(text) => parse(&text).err(),
                Err(e) if e.kind() == std::io::ErrorKind::InvalidData => Some(e.to_string()),
                Err(e) => {
                    let missing = if e.kind() == std::io::ErrorKind::NotFound {
                        missing
                    } else {
                        ""
                    };
                    eprintln!("⚠️  WARNING: {what} {path} was not checked: {e}{missing}");
                    None
                }
            };
            if let Some(e) = problem {
                eprintln!("❌ Configuration validation failed!");
                eprintln!("   Error: {what} {path} is invalid: {e}");
                ok = false;
            }
        };
    if let Ok(path) = std::env::var("POLICY_FILE") {
        check(
            "POLICY_FILE",
            &path,
            "; the server would start with an empty policy",
            &|text| {
                let policy = radius_server::PolicyConfig::from_json(text)?;
                if let Some(warning) = policy.warning() {
                    eprintln!("⚠️  WARNING: POLICY_FILE {path}: {warning}");
                }
                Ok(())
            },
        );
    }
    ok
}

#[cfg(feature = "observability")]
async fn start_observability(
    config: &Config,
    policy: Arc<std::sync::RwLock<radius_server::PolicyConfig>>,
    policy_file: Option<Arc<str>>,
    accounting: Arc<dyn radius_server::AccountingHandler>,
    coa_registry: Arc<radius_server::coa::NasRegistry>,
) {
    use radius_server::state::{MemoryStateBackend, SharedSessionManager};
    use std::env;

    let listen_port = config.listen_port;
    let health_port = env::var("HEALTH_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(listen_port.saturating_add(1000));
    let metrics_port = env::var("METRICS_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(listen_port.saturating_add(2000));
    let mgmt_port = env::var("MGMT_PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(listen_port.saturating_add(3000));

    let session_manager = Arc::new(SharedSessionManager::new(Arc::new(
        MemoryStateBackend::new(),
    )));

    spawn_http_server(
        "health",
        health_port,
        Arc::clone(&session_manager),
        radius_server::start_health_server,
    );
    spawn_http_server(
        "metrics",
        metrics_port,
        Arc::clone(&session_manager),
        radius_server::start_metrics_server,
    );

    if config.mgmt.is_none() {
        return;
    }

    // Management API + policy editing for the operator UI. The `policy` cell is
    // shared with the request path (enforcement), so PUT edits take effect live
    // without a restart. Authorization (mTLS + IAM-style ABAC) is opt-in via the
    // `mgmt` config block; see load_access_policy.
    let mgmt_cfg = Arc::new(config.clone());
    let security = load_access_policy(config);

    // Hot-reload the IAM access policy on SIGHUP (Unix) so operators can update it
    // — e.g. after a ConfigMap change — without restarting the server.
    #[cfg(unix)]
    if let (Some(cell), Some(path)) = (
        security.access_policy.clone(),
        config
            .mgmt
            .as_ref()
            .and_then(|m| m.access_policy_file.clone()),
    ) {
        let sources = config
            .mgmt
            .as_ref()
            .map(|m| m.context_sources())
            .unwrap_or_default();
        spawn_access_policy_reloader(cell, path, sources);
    }

    let bind = format!("[::]:{mgmt_port}");
    match bind.parse::<std::net::SocketAddr>() {
        Ok(addr) => {
            info!("Starting management server on {bind}");
            tokio::spawn(async move {
                if let Err(e) = radius_server::start_mgmt_server(
                    mgmt_cfg,
                    session_manager,
                    policy,
                    policy_file,
                    security,
                    Some(accounting),
                    coa_registry,
                    addr,
                )
                .await
                {
                    warn!("management server error: {e}");
                }
            });
        }
        Err(e) => warn!("Invalid management bind address {bind}: {e}"),
    }
}

/// Load the IAM-style access policy referenced by `config.mgmt.access_policy_file`
/// into a [`MgmtSecurity`] bundle. A configured-but-broken policy file is fatal
/// (consistent with [`load_policy`]) — refusing to start beats silently running an
/// unenforced or partially-parsed access policy.
#[cfg(feature = "observability")]
fn load_access_policy(config: &Config) -> radius_server::MgmtSecurity {
    use radius_server::{AccessPolicy, MgmtSecurity};

    let Some(mgmt) = &config.mgmt else {
        return MgmtSecurity::default();
    };
    let access_policy = mgmt.access_policy_file.as_ref().map(|path| {
        let raw = std::fs::read_to_string(path).unwrap_or_else(|e| {
            error!("mgmt.access_policy_file {path} could not be read: {e}");
            process::exit(1);
        });
        let parsed = AccessPolicy::from_json(&raw, mgmt.context_sources()).unwrap_or_else(|e| {
            error!("mgmt.access_policy_file {path} is refused: {e}");
            process::exit(1);
        });
        info!("Loaded management access policy from {path}");
        // Held in a swappable cell so SIGHUP can reload it without a restart.
        Arc::new(std::sync::RwLock::new(Arc::new(parsed)))
    });

    // Audit denials to the same JSON audit log the request path uses.
    let audit = radius_server::AuditLogger::new(config.audit_log_path.clone())
        .map(Arc::new)
        .ok();

    MgmtSecurity {
        access_policy,
        trust_forwarded_identity: mgmt.trust_forwarded_identity,
        audit,
    }
}

/// Spawn a task that reloads the IAM access policy from `path` into `cell` on every
/// SIGHUP. A failed reload (unreadable/invalid file) keeps the currently-enforced
/// policy and logs the error — a bad edit can never disable authorization.
#[cfg(all(feature = "observability", unix))]
fn spawn_access_policy_reloader(
    cell: radius_server::SharedAccessPolicy,
    path: String,
    sources: radius_server::ContextSources,
) {
    use tokio::signal::unix::{SignalKind, signal};
    tokio::spawn(async move {
        let mut hup = match signal(SignalKind::hangup()) {
            Ok(s) => s,
            Err(e) => {
                warn!("could not install SIGHUP handler for access-policy reload: {e}");
                return;
            }
        };
        info!("SIGHUP will reload the management access policy from {path}");
        while hup.recv().await.is_some() {
            match radius_server::reload_access_policy(&cell, &path, sources) {
                Ok(()) => info!("reloaded management access policy from {path} (SIGHUP)"),
                Err(e) => error!("SIGHUP access-policy reload failed (keeping current): {e}"),
            }
        }
    });
}

/// Spawn one of the auxiliary HTTP servers (health or metrics) on `[::]:port`.
#[cfg(feature = "observability")]
fn spawn_http_server<F, Fut>(
    name: &'static str,
    port: u16,
    session_manager: Arc<radius_server::state::SharedSessionManager>,
    run: F,
) where
    F: FnOnce(Arc<radius_server::state::SharedSessionManager>, std::net::SocketAddr) -> Fut
        + Send
        + 'static,
    Fut: std::future::Future<Output = Result<(), Box<dyn std::error::Error>>> + Send,
{
    let bind = format!("[::]:{port}");
    match bind.parse::<std::net::SocketAddr>() {
        Ok(addr) => {
            info!("Starting {name} server on {bind}");
            tokio::spawn(async move {
                if let Err(e) = run(session_manager, addr).await {
                    warn!("{name} server error: {e}");
                }
            });
        }
        Err(e) => warn!("Invalid {name} bind address {bind}: {e}"),
    }
}

/// Wrap `inner` in an [`EapAuthHandler`](radius_server::EapAuthHandler) when
/// `config.eap` is set; exits the process if EAP cannot be configured.
fn with_eap(config: &Config, inner: Arc<dyn AuthHandler>) -> Arc<dyn AuthHandler> {
    let Some(eap_cfg) = &config.eap else {
        return inner;
    };
    #[cfg(not(feature = "tls"))]
    {
        let _ = (eap_cfg, inner);
        error!("config.eap is set but the binary was built without the `tls` feature");
        process::exit(1);
    }
    #[cfg(feature = "tls")]
    {
        let mut eap = radius_server::EapAuthHandler::new(inner);
        if let Err(e) = eap.configure_from_config(eap_cfg) {
            error!("Failed to configure EAP: {}", e);
            process::exit(1);
        }
        log_eap_methods(eap_cfg);
        Arc::new(eap)
    }
}

/// `eap.tls_session_resumption` as startup and `--validate` report it.
fn on_off(eap_cfg: &radius_server::config::EapConfig) -> &'static str {
    if eap_cfg.tls_session_resumption {
        "on"
    } else {
        "off"
    }
}

/// Startup lines for the enabled EAP methods (paths and switches only).
#[cfg(feature = "tls")]
fn log_eap_methods(eap_cfg: &radius_server::config::EapConfig) {
    info!("EAP TLS session resumption: {}", on_off(eap_cfg));
    if eap_cfg.enable_teap {
        let teap_tls = eap_cfg.teap_tls.as_ref().unwrap_or(&eap_cfg.tls);
        info!(
            "EAP-TEAP enabled (cert: {}, client certificate {})",
            teap_tls.cert_path,
            if teap_tls.require_client_cert {
                "required"
            } else {
                "not required"
            }
        );
    }
    if eap_cfg.enable_tls {
        if eap_cfg.server_status.is_some() {
            info!("EAP-TLS offers TLS 1.2 and TLS 1.3 with verified server certificate status");
        } else {
            info!("EAP-TLS offers TLS 1.2 only; eap.server_status is absent");
        }
        info!(
            "EAP-TLS enabled (cert: {}, anonymous NAI {})",
            eap_cfg.tls.cert_path,
            if eap_cfg.tls.allow_anonymous_identity {
                "allowed"
            } else {
                "not allowed"
            }
        );
    }
    if let Some(rev) = &eap_cfg.tls.revocation {
        info!(
            "EAP-TLS supplicant certificate revocation checking: mode {:?}, on_error {:?}, {} static CRL file(s), CRL fetch {}",
            rev.mode,
            rev.on_error,
            rev.crl.static_files.len(),
            if rev.crl.fetch { "on" } else { "off" }
        );
    }
}

/// USG RADIUS Server - RFC 2865 RADIUS Authentication Server
#[derive(Parser, Debug)]
// `version` is omitted here on purpose: the struct defines its own `-V/--version`
// field below (with custom output), so letting clap auto-generate `--version` too
// would create a duplicate `version` argument (panics clap's debug asserts).
#[command(author, about, long_about = None)]
#[command(name = "usg-radius")]
struct Cli {
    /// Path to configuration file
    #[arg(value_name = "CONFIG", default_value = "config.json")]
    config_path: String,

    /// Validate configuration and exit (doesn't start server)
    #[arg(short, long)]
    validate: bool,

    /// Print version information and exit
    #[arg(short = 'V', long)]
    version: bool,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    // Handle --version flag
    if cli.version {
        println!("USG RADIUS Server v{}", env!("CARGO_PKG_VERSION"));
        println!("RFC 2865 RADIUS Authentication Server");
        println!();
        println!("Repository: {}", env!("CARGO_PKG_REPOSITORY"));
        println!("License: {}", env!("CARGO_PKG_LICENSE"));
        process::exit(0);
    }

    // Load or create configuration (without logging first)
    let config = match Config::from_file(&cli.config_path) {
        Ok(cfg) => cfg,
        Err(e) => {
            // Initialize basic logging to show config creation messages
            tracing_subscriber::registry()
                .with(EnvFilter::new("info"))
                .with(tracing_subscriber::fmt::layer())
                .init();

            // If validation mode, just report error
            if cli.validate {
                eprintln!("❌ Configuration validation failed!");
                eprintln!("   Error: {}", e);
                process::exit(1);
            }

            // SEC-009 (CWE-636; NIST SP 800-53 SI-17): only a missing file
            // gets an example, written with `create_new` so an existing file
            // is never replaced. Every other error (parse, validation,
            // CHANGE_ME, unset `${VAR}`) is reported and the file is left
            // untouched. Either way the server does not start.
            if !e.is_not_found() {
                error!("Could not load config file {}: {}", cli.config_path, e);
                eprintln!("Error: could not load {}: {}", cli.config_path, e);
                process::exit(1);
            }

            warn!("Config file not found: {}", cli.config_path);
            info!("Creating example configuration at: {}", cli.config_path);

            let example_config = Config::example();
            if let Err(e) = example_config.to_new_file(&cli.config_path) {
                error!("Error creating example config: {}", e);
                process::exit(1);
            }

            // The example's secrets and passwords are CHANGE_ME placeholders
            // that `validate()` refuses, so it cannot start as written.
            error!(
                "Wrote an example configuration to {}: replace every CHANGE_ME secret and \
                 password, then restart the server",
                cli.config_path
            );
            eprintln!(
                "Wrote an example configuration to {}: edit it (replace every CHANGE_ME \
                 secret and password) and restart the server",
                cli.config_path
            );
            process::exit(1);
        }
    };

    if let Err(error) = config.validate_listener_security() {
        eprintln!("Configuration validation failed: {error}");
        process::exit(1);
    }
    #[cfg(all(feature = "observability", feature = "tls"))]
    if let Some(tls) = config.mgmt.as_ref().and_then(|mgmt| mgmt.tls.as_ref())
        && let Err(error) = radius_server::mgmt::validate_mgmt_tls(tls)
    {
        eprintln!("Management TLS configuration failed: {error}");
        process::exit(1);
    }

    // If validate-only mode, validate and exit
    if cli.validate {
        if !check_policy_files(&config) {
            process::exit(1);
        }
        println!("✓ Configuration validated successfully!");
        println!();
        println!("Configuration summary:");
        println!("  Listen: {}:{}", config.listen_address, config.listen_port);
        println!("  Clients: {}", config.clients.len());
        println!("  Users: {}", config.users.len());
        println!(
            "  Auth backend: {}",
            radius_server::backends::describe(&config)
        );
        println!(
            "  Accounting backend: {}",
            radius_server::backends::describe_accounting(&config)
        );
        println!(
            "  Log level: {}",
            config.log_level.as_deref().unwrap_or("info")
        );
        println!("  Strict RFC compliance: {}", config.strict_rfc_compliance);
        if let Some(ref path) = config.audit_log_path {
            println!("  Audit log: {}", path);
        }
        if let Some(eap) = &config.eap {
            println!("  EAP TLS session resumption: {}", on_off(eap));
        }
        println!();

        // Show client list
        if !config.clients.is_empty() {
            println!("Authorized clients:");
            for client in &config.clients {
                let status = if client.enabled { "✓" } else { "✗" };
                let name = client.name.as_deref().unwrap_or("(unnamed)");
                println!("  {} {} - {}", status, client.address, name);
            }
        } else {
            println!("⚠️  WARNING: No authorized clients configured!");
        }
        for w in config.message_authenticator_warnings() {
            eprintln!("⚠️  WARNING: {w}");
        }

        process::exit(0);
    }

    // Initialize tracing with configured log level
    let log_level = if let Some(ref level) = config.log_level {
        level.as_str()
    } else if config.verbose {
        "debug" // For backward compatibility with verbose flag
    } else {
        "info"
    };

    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_level)))
        .with(tracing_subscriber::fmt::layer())
        .init();

    info!("USG RADIUS Server v{}", env!("CARGO_PKG_VERSION"));
    info!("Based on RFC 2865 (RADIUS)");
    info!("Loaded configuration from: {}", cli.config_path);
    info!("");

    // The one credential backend `auth_backend` selects (users, LDAP or
    // PostgreSQL). Connect-or-fail: an unreachable or misconfigured backend
    // stops the start here, and the platform's restart backoff retries.
    let inner = match radius_server::backends::build_auth_handler(&config).await {
        Ok(handler) => handler,
        Err(e) => {
            error!("Authentication backend could not be started: {e}");
            process::exit(1);
        }
    };
    info!(
        "Authentication backend: {}",
        radius_server::backends::describe(&config)
    );

    // Display client configuration
    if config.clients.is_empty() {
        warn!("");
        warn!("⚠️  WARNING: No authorized clients configured!");
        warn!("   Server will accept requests from ANY IP address.");
        warn!("   Add clients to config.json for production use.");
    } else {
        info!("");
        info!("Authorized clients:");
        for client in &config.clients {
            let status = if client.enabled { "✓" } else { "✗" };
            let name = client.name.as_deref().unwrap_or("(unnamed)");
            info!("  {} {} - {}", status, client.address, name);
        }
    }
    for w in config.message_authenticator_warnings() {
        warn!("{w}");
    }

    // If EAP is configured, wrap the selected backend in an EapAuthHandler so
    // the server speaks EAP-TLS / EAP-TEAP. Otherwise use it directly (PAP/CHAP).
    let handler = with_eap(&config, inner);

    // Create server configuration with client validation
    // Load the authorization policy once and share the cell between the request
    // path (enforcement) and the management API (live editing).
    let (policy, policy_file) = load_policy();

    // The durable accounting store `accounting_backend` selects (memory, file
    // or PostgreSQL), composed with the in-memory live view the management
    // API reads (`GET /api/v1/sessions`). RFC 2866 §2: an Accounting-Response
    // is sent only after the store recorded the event. Connect-or-fail, like
    // the authentication backend.
    let built_accounting = match radius_server::backends::build_accounting(&config).await {
        Ok(built) => built,
        Err(e) => {
            error!("Accounting backend could not be started: {e}");
            process::exit(1);
        }
    };
    info!(
        "Accounting backend: {}",
        radius_server::backends::describe_accounting(&config)
    );
    let accounting = Arc::clone(&built_accounting.handler);

    // Reap sessions that never received a Stop (and went silent past the timeout)
    // so the live-session view doesn't accumulate stale entries.
    {
        let acct = Arc::clone(&built_accounting.live);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                tick.tick().await;
                let removed = acct.cleanup_stale_sessions();
                if removed > 0 {
                    info!("reaped {removed} stale accounting session(s)");
                }
            }
        });
    }

    let server_config = match ServerConfig::from_config(config.clone(), handler) {
        Ok(cfg) => cfg
            .with_policy(Arc::clone(&policy))
            .with_accounting_handler(accounting.clone()),
        Err(e) => {
            error!("Invalid configuration: {}", e);
            process::exit(1);
        }
    };

    // Display audit logging status
    if let Some(ref path) = config.audit_log_path {
        info!("");
        info!("Audit logging enabled: {}", path);
    }

    // The RADIUS server is created per-transport below (UDP binds a socket here;
    // RadSec terminates TLS in its own listener). `server_config` is moved into
    // whichever transport is selected.

    // Start health-check + metrics HTTP servers and connect the state backend.
    // Kubernetes liveness/readiness probes depend on the health endpoints; with
    // externalTrafficPolicy: Local the readiness state gates whether Cilium
    // advertises the anycast VIP from this node.
    // Shared registry of live RadSec connections, for server-originated
    // CoA/Disconnect (RFC 5176): the RadSec listener registers connections, the
    // management API originates requests against them.
    // Used only by the management API (observability) and the RadSec
    // listener (tls).
    #[cfg(any(feature = "observability", feature = "tls"))]
    let coa_registry = radius_server::coa::NasRegistry::new();

    #[cfg(feature = "observability")]
    start_observability(
        &config,
        Arc::clone(&policy),
        policy_file,
        accounting.clone(),
        Arc::clone(&coa_registry),
    )
    .await;
    #[cfg(not(feature = "observability"))]
    let _ = (policy_file, &accounting);

    info!("");
    info!("Server started successfully!");
    info!("Press Ctrl+C to stop");
    info!("");

    // Run server with graceful shutdown on SIGTERM/SIGINT (Kubernetes sends SIGTERM
    // then waits terminationGracePeriodSeconds before SIGKILL).
    let shutdown = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
            let mut int = signal(SignalKind::interrupt()).expect("install SIGINT handler");
            tokio::select! {
                _ = term.recv() => info!("Received SIGTERM, shutting down"),
                _ = int.recv()  => info!("Received SIGINT, shutting down"),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            info!("Received Ctrl-C, shutting down");
        }
    };

    // Select the transport per the SERVER-CONTRACT (G-1): RadSec is the locked,
    // FIPS-posture transport; plain UDP is a transitional, non-FIPS fallback.
    match config.transport {
        radius_server::config::Transport::UdpInsecure => {
            warn!(
                "transport = \"udp-insecure\": plain UDP RADIUS is NOT FIPS-approved \
                 and is spoofable — use RadSec (transport = \"radsec\") in production"
            );
            let server = match RadiusServer::new(server_config).await {
                Ok(srv) => srv,
                Err(e) => {
                    error!("Failed to create server: {}", e);
                    process::exit(1);
                }
            };
            tokio::select! {
                res = server.run() => {
                    if let Err(e) = res {
                        error!("Server error: {}", e);
                        process::exit(1);
                    }
                }
                _ = shutdown => {
                    info!("Graceful shutdown complete");
                }
            }
        }
        radius_server::config::Transport::Radsec => {
            #[cfg(feature = "tls")]
            {
                let radsec_cfg = match config.radsec.clone() {
                    Some(c) => c,
                    None => {
                        error!(
                            "transport = \"radsec\" but no `radsec` config block was provided \
                             (needs cert_path, key_path, client_ca_path)"
                        );
                        process::exit(1);
                    }
                };
                let server_config = Arc::new(server_config);
                tokio::select! {
                    res = radius_server::radsec::run(radsec_cfg, server_config, coa_registry) => {
                        if let Err(e) = res {
                            error!("RadSec listener error: {}", e);
                            process::exit(1);
                        }
                    }
                    _ = shutdown => {
                        info!("Graceful shutdown complete");
                    }
                }
            }
            #[cfg(not(feature = "tls"))]
            {
                let _ = server_config;
                error!("transport = \"radsec\" requires building with the `tls` feature");
                process::exit(1);
            }
        }
    }
}
