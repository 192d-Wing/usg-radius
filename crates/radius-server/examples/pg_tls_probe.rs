//! Interop probe for the PostgreSQL TLS bridge (`tests/interop`, scenario 18).
//!
//! Drives the public library API against a real PostgreSQL server and prints
//! `key=value` lines for `tests/interop/pg-probe/pg-tls-tests.sh` to assert on.
//! The role password is read from `PG_PROBE_PASSWORD`, never from the command
//! line, and is never printed.
//!
//! ```text
//! pg_tls_probe raw  --host H [--port P] [--db D] --user U --ca CA
//!     negotiated version=… suite=… group=…              (client side, the bridge)
//!     server_ssl=t server_version=… server_cipher=…     (server side, pg_stat_ssl)
//!     ssl_groups=…                                      (the server's configured groups)
//! pg_tls_probe auth …   seeds user `pgprobe`, then PostgresAuthHandler:
//!     auth_ok=<bool> auth_bad=<bool>
//! pg_tls_probe acct …   PostgresAccountingHandler::connect, verify_store, a query
//! (`--user` must be the append-only writer role; the probe runs no DDL):
//!     acct_negotiated version=… suite=… group=…
//!     acct_ok=true
//! ```
//!
//! Any failure prints `error=<Display of the error>` and exits 2.

use clap::{Args, Parser, Subcommand};
use radius_server::accounting::postgres::PostgresAccountingHandler;
use radius_server::pg_transport::{self, AccountingDatabaseConfig, Negotiated, PgConnectionConfig};
use radius_server::{AuthHandler, PostgresAuthHandler, PostgresConfig};
use rand::RngExt;
use std::fmt::Display;
use std::process::ExitCode;
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(about = "PostgreSQL TLS bridge interop probe")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Open a pool, report the negotiated TLS parameters from both ends.
    Raw(Target),
    /// Exercise PostgresAuthHandler (PAP against a bcrypt row) over TLS.
    Auth(Target),
    /// Exercise PostgresAccountingHandler over TLS.
    Acct(Target),
}

#[derive(Args)]
struct Target {
    /// Server name or IP literal; also the TLS identity checked against the SANs.
    #[arg(long)]
    host: String,
    #[arg(long, default_value_t = 5432)]
    port: u16,
    #[arg(long, default_value = "radius")]
    db: String,
    #[arg(long)]
    user: String,
    /// PEM bundle with the only trust anchor(s).
    #[arg(long)]
    ca: String,
}

impl Target {
    fn connection(&self) -> Result<PgConnectionConfig, String> {
        let password = std::env::var("PG_PROBE_PASSWORD")
            .ok()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| "PG_PROBE_PASSWORD is not set".to_string())?;
        Ok(PgConnectionConfig {
            host: self.host.clone(),
            port: self.port,
            database: self.db.clone(),
            username: self.user.clone(),
            password: password.into(),
            ca_path: Some(self.ca.clone()),
            ..PgConnectionConfig::default()
        })
    }
}

fn print_negotiated(prefix: &str, n: Option<Negotiated>) {
    match n {
        Some(n) => println!(
            "{prefix} version={:?} suite={:?} group={:?}",
            n.version, n.suite, n.group
        ),
        None => println!("{prefix} none"),
    }
}

fn err(e: impl Display) -> String {
    e.to_string()
}

async fn raw(target: &Target) -> Result<(), String> {
    let conn = target.connection()?;
    let transport = pg_transport::connect_pool(&conn, 1, Duration::from_secs(15))
        .await
        .map_err(err)?;
    print_negotiated("negotiated", transport.last_negotiated());

    // Server side: what PostgreSQL itself recorded for this backend.
    let (ssl, version, cipher): (bool, Option<String>, Option<String>) =
        sqlx::query_as("SELECT ssl, version, cipher FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
            .fetch_one(transport.pool())
            .await
            .map_err(err)?;
    println!(
        "server_ssl={} server_version={} server_cipher={}",
        if ssl { "t" } else { "f" },
        version.as_deref().unwrap_or("-"),
        cipher.as_deref().unwrap_or("-"),
    );
    let (groups,): (String,) = sqlx::query_as("SELECT current_setting('ssl_groups')")
        .fetch_one(transport.pool())
        .await
        .map_err(err)?;
    println!("ssl_groups={groups}");
    transport.close().await;
    Ok(())
}

async fn auth(target: &Target) -> Result<(), String> {
    let conn = target.connection()?;

    // Throw-away credential for this run, built at runtime.
    let secret: Zeroizing<[u8; 18]> = Zeroizing::new(rand::rng().random());
    let password: Zeroizing<String> =
        Zeroizing::new(secret.iter().map(|b| format!("{b:02x}")).collect());
    let wrong: Zeroizing<String> = Zeroizing::new(format!("{}x", password.as_str()));
    let hash = bcrypt::hash(password.as_str(), 10).map_err(err)?;

    let seed = pg_transport::connect_pool(&conn, 1, Duration::from_secs(15))
        .await
        .map_err(err)?;
    sqlx::query(
        "INSERT INTO users (username, password_hash, enabled) VALUES ('pgprobe', $1, true) \
         ON CONFLICT (username) DO UPDATE SET password_hash = EXCLUDED.password_hash, enabled = true",
    )
    .bind(&hash)
    .execute(seed.pool())
    .await
    .map_err(err)?;
    seed.close().await;

    let handler = PostgresAuthHandler::new(PostgresConfig {
        connection: conn,
        max_connections: 2,
        enable_password_cache: false,
        ..PostgresConfig::default()
    })
    .await
    .map_err(err)?;
    // `authenticate` blocks in place on the current multi-thread runtime.
    let ok = handler.authenticate("pgprobe", password.as_str());
    let bad = handler.authenticate("pgprobe", wrong.as_str());
    println!("auth_ok={ok} auth_bad={bad}");
    Ok(())
}

async fn acct(target: &Target) -> Result<(), String> {
    let config = AccountingDatabaseConfig {
        connection: target.connection()?,
        max_connections: 2,
        acquire_timeout_secs: 15,
        allow_privileged_role: false,
    };
    let handler = PostgresAccountingHandler::connect(&config)
        .await
        .map_err(err)?;
    print_negotiated("acct_negotiated", handler.last_negotiated());
    // Ok without the opt-out means the role has no violation.
    handler.verify_store(false).await.map_err(err)?;
    let active = handler.get_active_sessions_count().await.map_err(err)?;
    println!("acct_active_sessions={active}");
    println!("acct_ok=true");
    handler.close().await;
    Ok(())
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let result = match &cli.command {
        Command::Raw(t) => raw(t).await,
        Command::Auth(t) => auth(t).await,
        Command::Acct(t) => acct(t).await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            println!("error={e}");
            ExitCode::from(2)
        }
    }
}
