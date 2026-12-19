//! LDAP Authentication Handler Tests
//!
//! These tests verify the LDAP authentication handler functionality.
//! Note: Most tests are unit tests that don't require a real LDAP server.
//! Integration tests with a real LDAP server would require Docker or similar setup.

use radius_server::{BindPassword, LdapAuthHandler, LdapConfig, LdapError};

/// Runtime-built password so no credential literal appears in source.
fn test_password() -> String {
    ["pw", "-", &std::process::id().to_string()].concat()
}

/// A committed test CA certificate, used as the `ca_path` trust anchor.
fn test_ca_path() -> String {
    format!("{}/tests/pki/ca/root-ca.crt", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn test_ldap_handler_creation() {
    let config = LdapConfig {
        url: "ldaps://localhost:636".to_string(),
        base_dn: "dc=example,dc=com".to_string(),
        bind_dn: Some("cn=admin,dc=example,dc=com".to_string()),
        bind_password: Some(test_password().into()),
        search_filter: "(uid={username})".to_string(),
        attributes: vec!["dn".to_string(), "cn".to_string()],
        timeout: 10,
        verify_tls: true,
        ca_path: Some(test_ca_path()),
        ..Default::default()
    };

    // Construction validates the configuration and loads the CA bundle;
    // nothing is sent to the directory.
    assert!(LdapAuthHandler::new(config).is_ok());
}

#[test]
fn test_ldap_config_serialization() {
    use serde_json;

    let config = LdapConfig {
        url: "ldaps://ldap.example.com:636".to_string(),
        base_dn: "dc=corp,dc=example,dc=com".to_string(),
        bind_dn: Some("cn=service,dc=corp,dc=example,dc=com".to_string()),
        bind_password: Some(test_password().into()),
        search_filter: "(sAMAccountName={username})".to_string(),
        attributes: vec!["dn".to_string(), "memberOf".to_string()],
        timeout: 15,
        verify_tls: true,
        ..Default::default()
    };

    // Test serialization
    let json = serde_json::to_string_pretty(&config).expect("Failed to serialize");
    assert!(json.contains("ldaps://ldap.example.com:636"));
    assert!(json.contains("sAMAccountName"));

    // Test deserialization
    let deserialized: LdapConfig = serde_json::from_str(&json).expect("Failed to deserialize");
    assert_eq!(deserialized.url, config.url);
    assert_eq!(deserialized.base_dn, config.base_dn);
    assert_eq!(deserialized.search_filter, config.search_filter);
}

#[test]
fn test_ldap_config_with_defaults() {
    use serde_json;

    let json = r#"{
        "url": "ldap://ldap.local:389",
        "base_dn": "dc=local"
    }"#;

    let config: LdapConfig = serde_json::from_str(json).expect("Failed to parse");

    // Verify defaults are applied
    assert_eq!(config.url, "ldap://ldap.local:389");
    assert_eq!(config.base_dn, "dc=local");
    assert_eq!(config.search_filter, "(uid={username})"); // default
    assert_eq!(config.timeout, 10); // default
    assert!(config.verify_tls); // default
    assert!(config.bind_dn.is_none());
    assert!(config.bind_password.is_none());
}

#[test]
fn test_search_filter_templates() {
    // Test different search filter templates
    let filters = vec![
        ("(uid={username})", "testuser", "(uid=testuser)"),
        (
            "(sAMAccountName={username})",
            "jdoe",
            "(sAMAccountName=jdoe)",
        ),
        (
            "(mail={username}@example.com)",
            "alice",
            "(mail=alice@example.com)",
        ),
        (
            "(|(uid={username})(cn={username}))",
            "bob",
            "(|(uid=bob)(cn=bob))",
        ),
    ];

    for (template, username, expected) in filters {
        let result = template.replace("{username}", username);
        assert_eq!(result, expected, "Filter template failed for: {}", template);
    }
}

#[test]
fn test_ldap_config_environment_variable_support() {
    use serde_json;

    // Config with environment variable placeholders
    let json = r#"{
        "url": "ldaps://ldap.example.com:636",
        "base_dn": "dc=example,dc=com",
        "bind_dn": "cn=service,dc=example,dc=com",
        "bind_password": "${LDAP_PASSWORD}",
        "search_filter": "(uid={username})"
    }"#;

    let config: LdapConfig = serde_json::from_str(json).expect("Failed to parse");

    // The placeholder is kept verbatim: `${VAR}` is not expanded for
    // bind_password (Config::from_file expands only RADIUS secrets).
    let value = serde_json::to_value(&config).expect("Failed to serialize");
    assert_eq!(value["bind_password"], "${LDAP_PASSWORD}");
    // Debug output never shows it.
    assert!(!format!("{config:?}").contains("LDAP_PASSWORD"));
}

// QA: the whole server Config (which nests LdapConfig) never shows the LDAP
// bind password in Debug, before or after a serde round trip (to_file /
// from_file go through serde_json).
#[test]
fn server_config_debug_redacts_ldap_bind_password() {
    let pw = test_password();
    let config = radius_server::Config {
        ldap: Some(LdapConfig {
            bind_dn: Some("cn=svc,dc=example,dc=com".to_string()),
            bind_password: Some(pw.clone().into()),
            ..Default::default()
        }),
        ..radius_server::Config::default()
    };
    let json = serde_json::to_string(&config).expect("serialize");
    let back: radius_server::Config = serde_json::from_str(&json).expect("deserialize");
    for c in [&config, &back] {
        let shown = format!("{c:?}");
        assert!(!shown.contains(&pw));
        assert!(shown.contains("BindPassword(<redacted>)"));
        let shown = format!("{c:#?}");
        assert!(!shown.contains(&pw));
    }
}

#[test]
fn test_active_directory_config() {
    use serde_json;

    let json = r#"{
        "url": "ldaps://dc1.corp.example.com:636",
        "base_dn": "dc=corp,dc=example,dc=com",
        "bind_dn": "CN=RADIUS Service,OU=Service Accounts,DC=corp,DC=example,DC=com",
        "bind_password": "${AD_BIND_PASSWORD}",
        "search_filter": "(sAMAccountName={username})",
        "attributes": ["dn", "cn", "sAMAccountName", "memberOf", "userPrincipalName"],
        "timeout": 15,
        "verify_tls": true
    }"#;

    let config: LdapConfig = serde_json::from_str(json).expect("Failed to parse AD config");

    assert_eq!(config.url, "ldaps://dc1.corp.example.com:636");
    assert_eq!(config.search_filter, "(sAMAccountName={username})");
    assert_eq!(config.timeout, 15);
    assert!(config.attributes.contains(&"memberOf".to_string()));
    assert!(config.attributes.contains(&"userPrincipalName".to_string()));
}

#[test]
fn test_openldap_config() {
    use serde_json;

    let json = r#"{
        "url": "ldaps://ldap.example.com:636",
        "base_dn": "dc=example,dc=com",
        "bind_dn": "cn=radius-service,ou=service-accounts,dc=example,dc=com",
        "bind_password": "${LDAP_BIND_PASSWORD}",
        "search_filter": "(uid={username})",
        "attributes": ["dn", "cn", "uid", "memberOf"],
        "timeout": 10,
        "verify_tls": true
    }"#;

    let config: LdapConfig = serde_json::from_str(json).expect("Failed to parse LDAP config");

    assert_eq!(config.url, "ldaps://ldap.example.com:636");
    assert_eq!(config.search_filter, "(uid={username})");
    assert_eq!(config.timeout, 10);
}

// Note: The following tests would require a real LDAP server
// They are commented out but serve as documentation for integration testing

/*
#[tokio::test]
#[ignore] // Requires LDAP server
async fn test_ldap_connection() {
    use radius_server::AuthHandler;

    let config = LdapConfig {
        url: "ldap://localhost:389".to_string(),
        base_dn: "dc=example,dc=com".to_string(),
        bind_dn: Some("cn=admin,dc=example,dc=com".to_string()),
        bind_password: Some("admin".to_string()),
        search_filter: "(uid={username})".to_string(),
        attributes: vec!["dn".to_string()],
        timeout: 10,
        verify_tls: false,
    };

    let handler = LdapAuthHandler::new(config);

    // Test authentication with valid credentials
    let result = handler.authenticate("testuser", "testpass");
    assert!(result); // Should succeed if testuser exists with testpass
}

#[tokio::test]
#[ignore] // Requires LDAP server
async fn test_ldap_authentication_failure() {
    use radius_server::AuthHandler;

    let config = LdapConfig {
        url: "ldap://localhost:389".to_string(),
        base_dn: "dc=example,dc=com".to_string(),
        bind_dn: Some("cn=admin,dc=example,dc=com".to_string()),
        bind_password: Some("admin".to_string()),
        search_filter: "(uid={username})".to_string(),
        attributes: vec!["dn".to_string()],
        timeout: 10,
        verify_tls: false,
    };

    let handler = LdapAuthHandler::new(config);

    // Test authentication with invalid credentials
    let result = handler.authenticate("testuser", "wrongpassword");
    assert!(!result); // Should fail
}

#[tokio::test]
#[ignore] // Requires Active Directory
async fn test_active_directory_authentication() {
    use radius_server::AuthHandler;

    let config = LdapConfig {
        url: "ldaps://dc1.corp.example.com:636".to_string(),
        base_dn: "dc=corp,dc=example,dc=com".to_string(),
        bind_dn: Some("CN=RADIUS Service,OU=Services,DC=corp,DC=example,DC=com".to_string()),
        bind_password: Some("service_password".to_string()),
        search_filter: "(sAMAccountName={username})".to_string(),
        attributes: vec!["dn".to_string(), "memberOf".to_string()],
        timeout: 15,
        verify_tls: true,
    };

    let handler = LdapAuthHandler::new(config);

    // Test AD authentication
    let result = handler.authenticate("jdoe", "userpassword");
    assert!(result); // Should succeed if user exists
}
*/

#[test]
fn test_ldap_handler_implements_auth_handler() {
    use radius_server::AuthHandler;

    // The default (ldaps:// with no ca_path) is refused at construction.
    assert!(matches!(
        LdapAuthHandler::new(LdapConfig::default()),
        Err(LdapError::Config(_))
    ));

    let config = LdapConfig {
        url: "ldap://127.0.0.1:1".to_string(),
        allow_cleartext_bind: true,
        ..Default::default()
    };
    let handler = LdapAuthHandler::new(config).expect("cleartext opt-in is accepted");

    // Verify the handler implements AuthHandler trait
    // This is a compile-time check, but we can call the methods
    let _attrs = handler.get_accept_attributes("testuser");
    let _reject_attrs = handler.get_reject_attributes("testuser");

    // Both should return something
    // Test passes if we reach this point without panicking
}

#[test]
fn test_ldap_failover_config_multiple_urls() {
    use serde_json;

    // Test configuration with multiple LDAP servers for failover
    let json = r#"{
        "urls": [
            "ldap://ldap1.example.com:389",
            "ldap://ldap2.example.com:389",
            "ldap://ldap3.example.com:389"
        ],
        "base_dn": "dc=example,dc=com",
        "bind_dn": "cn=admin,dc=example,dc=com",
        "bind_password": "${LDAP_BIND_PASSWORD}",
        "search_filter": "(uid={username})"
    }"#;

    let config: LdapConfig = serde_json::from_str(json).expect("Failed to parse failover config");

    // Verify all URLs are loaded
    assert_eq!(config.urls.len(), 3);
    assert_eq!(config.urls[0], "ldap://ldap1.example.com:389");
    assert_eq!(config.urls[1], "ldap://ldap2.example.com:389");
    assert_eq!(config.urls[2], "ldap://ldap3.example.com:389");

    // Test get_server_urls() method
    let server_urls = config.get_server_urls();
    assert_eq!(server_urls.len(), 3);
    assert_eq!(server_urls[0], "ldap://ldap1.example.com:389");
}

#[test]
fn test_ldap_failover_config_backward_compatibility() {
    use serde_json;

    // Test that old single-URL config still works
    let json = r#"{
        "url": "ldap://ldap.example.com:389",
        "base_dn": "dc=example,dc=com"
    }"#;

    let config: LdapConfig = serde_json::from_str(json).expect("Failed to parse single URL config");

    // Verify single URL is used
    assert_eq!(config.url, "ldap://ldap.example.com:389");
    assert_eq!(config.urls.len(), 0);

    // get_server_urls() should return the single URL
    let server_urls = config.get_server_urls();
    assert_eq!(server_urls.len(), 1);
    assert_eq!(server_urls[0], "ldap://ldap.example.com:389");
}

#[test]
fn test_ldap_failover_config_urls_take_precedence() {
    use serde_json;

    // Test that urls field takes precedence over url field
    let json = r#"{
        "url": "ldap://old.example.com:389",
        "urls": [
            "ldap://new1.example.com:389",
            "ldap://new2.example.com:389"
        ],
        "base_dn": "dc=example,dc=com"
    }"#;

    let config: LdapConfig = serde_json::from_str(json).expect("Failed to parse config");

    // get_server_urls() should return urls field, not url field
    let server_urls = config.get_server_urls();
    assert_eq!(server_urls.len(), 2);
    assert_eq!(server_urls[0], "ldap://new1.example.com:389");
    assert_eq!(server_urls[1], "ldap://new2.example.com:389");
}

#[test]
fn test_ldap_failover_active_directory_config() {
    use serde_json;

    // Test Active Directory with multiple domain controllers
    let json = r#"{
        "urls": [
            "ldaps://dc1.corp.example.com:636",
            "ldaps://dc2.corp.example.com:636",
            "ldaps://dc3.corp.example.com:636"
        ],
        "base_dn": "dc=corp,dc=example,dc=com",
        "bind_dn": "CN=RADIUS Service,OU=Service Accounts,DC=corp,DC=example,DC=com",
        "bind_password": "${AD_BIND_PASSWORD}",
        "search_filter": "(sAMAccountName={username})",
        "attributes": ["dn", "cn", "sAMAccountName", "memberOf"],
        "timeout": 15,
        "verify_tls": true
    }"#;

    let config: LdapConfig =
        serde_json::from_str(json).expect("Failed to parse AD failover config");

    assert_eq!(config.urls.len(), 3);
    assert!(config.urls[0].starts_with("ldaps://dc1"));
    assert!(config.urls[1].starts_with("ldaps://dc2"));
    assert!(config.urls[2].starts_with("ldaps://dc3"));
}

#[test]
fn test_ldap_failover_handler_creation() {
    // Test creating handler with multiple servers
    let config = LdapConfig {
        url: String::new(), // Empty single URL
        urls: vec![
            "ldap://ldap1.example.com:389".to_string(),
            "ldap://ldap2.example.com:389".to_string(),
        ],
        base_dn: "dc=example,dc=com".to_string(),
        bind_dn: Some("cn=admin,dc=example,dc=com".to_string()),
        bind_password: Some(BindPassword::from(test_password())),
        search_filter: "(uid={username})".to_string(),
        attributes: vec!["dn".to_string(), "cn".to_string()],
        timeout: 10,
        starttls: true,
        allow_cleartext_bind: false,
        ca_path: Some(test_ca_path()),
        verify_tls: true,
        max_connections: 10,
        acquire_timeout: 10,
        group_attribute: "memberOf".to_string(),
        group_attribute_mapping: std::collections::HashMap::new(),
        attribute_cache_ttl_secs: 60,
        attribute_cache_max_entries: 10_000,
    };

    // Both ldap:// servers are upgraded with StartTLS.
    assert!(LdapAuthHandler::new(config).is_ok());
}

/// The `ldap` block of a shipped example configuration.
fn example_ldap_block(file: &str) -> serde_json::Value {
    let path = format!("{}/examples/configs/{file}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).expect("example config");
    let mut root: serde_json::Value = serde_json::from_str(&text).expect("example JSON");
    root["ldap"].take()
}

#[test]
fn test_example_configs_build_handler_and_cleartext_is_refused() {
    for file in ["ldap.json", "active-directory.json"] {
        let mut block = example_ldap_block(file);
        // The shipped ca_path points at a deployment location; use a test CA.
        block["ca_path"] = serde_json::json!(test_ca_path());
        let config: LdapConfig = serde_json::from_value(block.clone()).expect("ldap block");
        assert!(config.validate().is_ok(), "{file}");
        assert!(LdapAuthHandler::new(config).is_ok(), "{file}");

        // Plain ldap:// without StartTLS or the opt-in fails closed.
        block["url"] = serde_json::json!("ldap://ldap.example.com:389");
        let config: LdapConfig = serde_json::from_value(block.clone()).expect("ldap block");
        assert!(
            matches!(LdapAuthHandler::new(config), Err(LdapError::Config(_))),
            "{file}"
        );

        // verify_tls = false is rejected rather than honoured.
        block["url"] = serde_json::json!("ldaps://ldap.example.com:636");
        block["verify_tls"] = serde_json::json!(false);
        let config: LdapConfig = serde_json::from_value(block).expect("ldap block");
        assert!(
            matches!(LdapAuthHandler::new(config), Err(LdapError::Config(_))),
            "{file}"
        );
    }
}
