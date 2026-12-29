//! The per-session certificate authority and the trust bundle given to the
//! child.

use super::*;

pub(super) struct CertificateAuthority {
    pub(super) certificate: Certificate,
    pub(super) issuer: Issuer<'static, KeyPair>,
}

impl CertificateAuthority {
    pub(super) fn new() -> Result<Self> {
        Self::with_constraints("fnox proxy session", None)
    }

    /// An authority whose certificates are only good for `domains` and their
    /// subdomains, for programs that trust it for longer than one command.
    #[cfg(unix)]
    pub(super) fn for_domains(domains: &[String]) -> Result<Self> {
        let permitted = domains.iter().cloned().map(GeneralSubtree::DnsName);
        // Limits on names don't cover addresses
        let excluded = [
            CidrSubnet::V4([0; 4], [0; 4]),
            CidrSubnet::V6([0; 16], [0; 16]),
        ];
        let constraints = NameConstraints {
            permitted_subtrees: permitted.collect(),
            excluded_subtrees: excluded.map(GeneralSubtree::IpAddress).into(),
        };
        Self::with_constraints("fnox proxy relay", Some(constraints))
    }

    fn with_constraints(name: &str, constraints: Option<NameConstraints>) -> Result<Self> {
        let mut params = CertificateParams::new(Vec::<String>::new())
            .map_err(|error| proxy_error(format!("failed to configure CA: {error}")))?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        // Strict X.509 verification (Python 3.13+ enables it by default)
        // rejects a CA certificate without a keyUsage extension.
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.name_constraints = constraints;
        let key = KeyPair::generate()
            .map_err(|error| proxy_error(format!("failed to generate CA key: {error}")))?;
        let certificate = params
            .self_signed(&key)
            .map_err(|error| proxy_error(format!("failed to generate CA certificate: {error}")))?;
        Ok(Self {
            certificate,
            issuer: Issuer::new(params, key),
        })
    }

    /// Issues the certificate the proxy presents for `domain`.
    pub(super) fn host_certificate(&self, domain: &str) -> Result<(Certificate, KeyPair)> {
        let mut params = CertificateParams::new(vec![domain.to_string()]).map_err(|error| {
            proxy_error(format!("failed to configure TLS certificate: {error}"))
        })?;
        // Strict X.509 verification (Python 3.13+ enables it by default)
        // rejects a certificate that is not self-signed and has no AKI.
        params.use_authority_key_identifier_extension = true;
        let key = KeyPair::generate()
            .map_err(|error| proxy_error(format!("failed to generate TLS key: {error}")))?;
        let certificate = params
            .signed_by(&key, &self.issuer)
            .map_err(|error| proxy_error(format!("failed to sign TLS certificate: {error}")))?;
        Ok((certificate, key))
    }

    pub(super) fn server_config(&self, domain: &str) -> Result<ServerConfig> {
        let (certificate, key) = self.host_certificate(domain)?;
        let private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| proxy_error(format!("failed to configure TLS: {error}")))?
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], private_key)
            .map_err(|error| proxy_error(format!("failed to configure TLS: {error}")))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(config)
    }
}

/// Writes this machine's own roots and the proxy CA's certificate, given as
/// PEM, to a file that clients can use as their CA bundle.
pub fn write_trust_bundle(file: &mut impl Write, authority: &str) -> Result<()> {
    let native = rustls_native_certs::load_native_certs();
    if native.certs.is_empty() {
        return Err(proxy_error(format!(
            "failed to load native TLS roots for proxy trust bundle{}",
            native
                .errors
                .first()
                .map(|error| format!(": {error}"))
                .unwrap_or_default()
        )));
    }
    for error in native.errors {
        tracing::warn!("failed to load a native TLS root: {error}");
    }
    for certificate in native.certs {
        write_pem_certificate(file, certificate.as_ref())
            .map_err(|error| proxy_error(format!("failed to write native CA: {error}")))?;
    }
    file.write_all(authority.as_bytes())
        .map_err(|error| proxy_error(format!("failed to write proxy CA: {error}")))
}

pub(super) fn write_pem_certificate(file: &mut impl Write, der: &[u8]) -> std::io::Result<()> {
    writeln!(file, "-----BEGIN CERTIFICATE-----")?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    for line in encoded.as_bytes().chunks(64) {
        file.write_all(line)?;
        file.write_all(b"\n")?;
    }
    writeln!(file, "-----END CERTIFICATE-----")
}
