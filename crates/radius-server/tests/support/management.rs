use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    net::TcpStream,
    path::Path,
    sync::Arc,
    time::Duration,
};

pub struct ManagementPki {
    tls: Value,
    client: Arc<rustls::ClientConfig>,
    pin: String,
}

impl ManagementPki {
    pub fn new(dir: &Path) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::from_params(&ca_params, &ca_key);
        let issue = |usage| {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec!["localhost".into()]).unwrap();
            params.extended_key_usages = vec![usage];
            (params.signed_by(&key, &issuer).unwrap(), key)
        };
        let (server, server_key) = issue(ExtendedKeyUsagePurpose::ServerAuth);
        let (client, client_key) = issue(ExtendedKeyUsagePurpose::ClientAuth);
        let write = |name: &str, pem: String| {
            let path = dir.join(name);
            std::fs::write(&path, pem).unwrap();
            path
        };
        let tls = json!({
            "cert_path": write("mgmt-server.pem", server.pem()),
            "key_path": write("mgmt-server-key.pem", server_key.serialize_pem()),
            "client_ca_path": write("mgmt-ca.pem", ca.pem()),
        });
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let pin = hex::encode(Sha256::digest(client.der().as_ref()));
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![client.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key.serialize_der())),
            )
            .unwrap();
        Self {
            tls,
            client: Arc::new(client),
            pin,
        }
    }

    pub fn config(&self, policy: &Path, trust: bool) -> Value {
        json!({
            "tls": self.tls,
            "access_policy_file": policy,
            "trust_forwarded_identity": trust,
            "forwarded_identity_proxy_fingerprint": trust.then_some(&self.pin),
        })
    }

    pub fn request(&self, port: u16, request: &str) -> Option<String> {
        let tcp = TcpStream::connect(("127.0.0.1", port)).ok()?;
        tcp.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        let client = rustls::ClientConnection::new(
            Arc::clone(&self.client),
            ServerName::try_from("localhost").unwrap(),
        )
        .ok()?;
        let mut stream = rustls::StreamOwned::new(client, tcp);
        stream.write_all(request.as_bytes()).ok()?;
        let mut response = String::new();
        let _ = stream.read_to_string(&mut response);
        Some(response)
    }
}
