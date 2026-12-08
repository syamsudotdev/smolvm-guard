//! The guard's own CA, and a TLS server config per key-bound host signed by it.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{bail, Context};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use time::{Duration, OffsetDateTime};

pub struct GuardCa {
    issuer: Issuer<'static, KeyPair>,
    provider: Arc<CryptoProvider>,
    /// Per host: the config and when its leaf certificate expires.
    configs: Mutex<HashMap<String, (Arc<ServerConfig>, OffsetDateTime)>>,
}

impl GuardCa {
    /// Load the CA, or create it when both files are missing. The key file is
    /// owner-only; the certificate is what the guest trusts.
    pub fn load_or_create(
        cert: &Path,
        key: &Path,
        provider: Arc<CryptoProvider>,
    ) -> anyhow::Result<Self> {
        let issuer = match (cert.exists(), key.exists()) {
            (true, true) => {
                crate::ensure_private(key)?;
                let key_pair = KeyPair::from_pem(&std::fs::read_to_string(key)?)
                    .with_context(|| format!("read CA key {}", key.display()))?;
                Issuer::from_ca_cert_pem(&std::fs::read_to_string(cert)?, key_pair)
                    .with_context(|| format!("read CA certificate {}", cert.display()))?
            }
            (false, false) => {
                let key_pair = KeyPair::generate()?;
                let mut params = CertificateParams::new(Vec::<String>::new())?;
                params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
                params
                    .distinguished_name
                    .push(DnType::CommonName, "smolvm-guard CA");
                params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
                let now = OffsetDateTime::now_utc();
                params.not_before = now - Duration::days(1);
                params.not_after = now + Duration::days(365);
                let certificate = params.self_signed(&key_pair)?;
                write_new(key, key_pair.serialize_pem().as_bytes(), 0o600)?;
                write_new(cert, certificate.pem().as_bytes(), 0o644)?;
                Issuer::new(params, key_pair)
            }
            _ => bail!(
                "only one of {} and {} exists; restore or remove both",
                cert.display(),
                key.display()
            ),
        };
        Ok(Self {
            issuer,
            provider,
            configs: Mutex::new(HashMap::new()),
        })
    }

    /// A server config that presents a certificate for `host` and offers
    /// HTTP/1.1 only. A leaf is issued again one day before it expires.
    pub fn server_config(&self, host: &str) -> anyhow::Result<Arc<ServerConfig>> {
        let now = OffsetDateTime::now_utc();
        let cached = self.configs.lock().ok().and_then(|c| c.get(host).cloned());
        if let Some((config, not_after)) = cached {
            if now + Duration::days(1) < not_after {
                return Ok(config);
            }
        }
        let key_pair = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![host.to_string()])?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        params.not_before = now - Duration::days(1);
        params.not_after = now + Duration::days(30);
        let certificate = params.signed_by(&key_pair, &self.issuer)?;
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
        let mut config = ServerConfig::builder_with_provider(self.provider.clone())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], key)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let config = Arc::new(config);
        if let Ok(mut configs) = self.configs.lock() {
            configs.insert(host.to_string(), (config.clone(), params.not_after));
        }
        Ok(config)
    }
}

fn write_new(path: &Path, bytes: &[u8], mode: u32) -> anyhow::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    file.write_all(bytes)?;
    Ok(())
}
