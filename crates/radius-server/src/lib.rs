//! RADIUS Server Implementation
//!
//! This crate provides a production-ready RADIUS server built on top of
//! the `radius-proto` protocol implementation.
//!
//! # Features
//!
//! - Async I/O with Tokio
//! - Pluggable authentication handlers
//! - JSON configuration
//! - User and client management
//! - Logging and monitoring
//! - Strict RFC 2865 compliance validation (default)
//! - JSON audit logging
//! - Rate limiting and DoS protection
//! - Request deduplication (replay attack prevention)
//! - Per-client IP validation and secrets
//!
//! # Example
//!
//! ```rust,no_run
//! use radius_server::{RadiusServer, ServerConfig, SimpleAuthHandler};
//! use std::sync::Arc;
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     // Create auth handler
//!     let mut handler = SimpleAuthHandler::new();
//!     handler.add_user("alice", "password");
//!
//!     // The convenience constructor is for loopback. Use a configured NAS
//!     // client list for listeners reachable from other hosts.
//!     let config = ServerConfig::new(
//!         "127.0.0.1:1812".parse()?,
//!         std::env::var("RADIUS_EXAMPLE_SECRET")?.into_bytes(),
//!         Arc::new(handler)
//!     );
//!
//!     let server = RadiusServer::new(config).await?;
//!     server.run().await?;
//!
//!     Ok(())
//! }
//! ```

pub mod access;
mod access_request;
mod access_rules;
pub mod accounting;
pub mod audit;
pub mod backend_attributes;
pub mod backends;
pub mod buffer_pool;
pub mod cache;
#[cfg(feature = "tls")]
pub mod client_verifier;
pub mod coa;
pub mod config;
pub mod eap_auth;
mod eap_reply;
pub mod health;
pub mod ldap_auth;
pub mod log_escape;
pub mod metrics;
pub mod mgmt;
pub mod pg_transport;
pub mod policy;
pub mod policy_enforce;
pub mod postgres_auth;
pub mod proxy;
#[cfg(feature = "tls")]
pub mod radsec;
pub mod radsec_frame;
pub mod ratelimit;
#[cfg(all(feature = "tls", any(test, feature = "revocation")))]
mod revocation_gate;
pub mod server;
#[cfg(feature = "tls")]
pub mod server_verifier;
pub mod state;
pub mod strict_json;
#[cfg(all(test, feature = "tls"))]
pub(crate) mod test_pki;
#[cfg(feature = "tls")]
pub mod tls_certs;

pub use access::{
    AccessContext, AccessDecision, AccessPolicy, ConditionEntry, ConditionOp,
    Effect as AccessEffect, Statement as AccessStatement,
};
pub use access_rules::ContextSources;
pub use accounting::durable::DurableAccounting;
pub use accounting::{AccountingHandler, AccountingResult, Session, SimpleAccountingHandler};
pub use audit::{AuditEntry, AuditEventType, AuditLogger, IdentitySource};
pub use cache::{Admission, ReplySlot, RequestCache, RequestFingerprint};
pub use config::{
    AccountingBackend, AccountingPort, AccountingPortMode, AuthBackend, Client, Config,
    ConfigError, User,
};
pub use eap_auth::EapAuthHandler;
pub use ldap_auth::{BindPassword, LdapAuthHandler, LdapConfig, LdapError};
pub use pg_transport::{
    AccountingDatabaseConfig, DbPassword, PgConnectError, PgConnectionConfig, PgTransportPool,
};
pub use policy::{
    AuthzProfile, Cause, Condition, Decision, Dictionary, Effect, Operator, PolicyConfig,
    PolicySet, ReplyAttribute, RequestContext, Rule, Undecided, UndecidedAttribute, dictionary,
};
pub use postgres_auth::{PostgresAuthHandler, PostgresConfig, PostgresError};
pub use ratelimit::{RateLimitConfig, RateLimiter};
pub use server::{
    AttributeLookupError, AuthHandler, AuthResult, RadiusServer, ServerConfig, ServerError,
    SimpleAuthHandler,
};

// Observability exports (health + metrics HTTP servers)
#[cfg(feature = "observability")]
pub use health::{HealthCheckState, HealthStatus, create_health_server, start_health_server};
#[cfg(feature = "observability")]
pub use metrics::{MetricsState, PrometheusMetrics, create_metrics_server, start_metrics_server};
#[cfg(feature = "observability")]
pub use mgmt::{
    CertIdentity, MgmtSecurity, MgmtState, SharedAccessPolicy, create_mgmt_server,
    reload_access_policy, start_mgmt_server,
};
