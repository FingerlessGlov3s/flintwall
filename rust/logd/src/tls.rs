//! TLS to a collector (RFC 5425): rustls with the RustCrypto provider (A-801). TLS 1.2 and 1.3, the
//! name checked against `tls-server-name` or `remote`, against `ca-pem` or the system's CAs, or with
//! `check-certificate=no` any certificate, its handshake signature still checked.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};

use crate::config::Action;

fn b64(s: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut n) = (0u32, 0);
    for &c in s {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => return None,
        } as u32;
        acc = acc << 6 | v;
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((acc >> n) as u8);
        }
    }
    Some(out)
}

/// Every CERTIFICATE block in a PEM text, as DER.
pub fn pem_blocks(pem: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = pem;
    while let Some(i) = rest.find("-----BEGIN CERTIFICATE-----") {
        let body = &rest[i + 27..];
        let Some(j) = body.find("-----END CERTIFICATE-----") else {
            break;
        };
        if let Some(der) = b64(&body.as_bytes()[..j]) {
            out.push(der);
        }
        rest = &body[j + 25..];
    }
    out
}

/// The certificates in a PEM text that make trust anchors, as x509.CertPool takes them.
pub fn certs_from_pem(pem: &str) -> Vec<CertificateDer<'static>> {
    pem_blocks(pem)
        .into_iter()
        .map(CertificateDer::from)
        .filter(|c| {
            let mut s = RootCertStore::empty();
            s.add(c.clone()).is_ok()
        })
        .collect()
}

/// The files the system's CAs may be in, where Go looks for them on Linux: also what the worker's
/// sandbox lets it read (landlock.rs).
pub fn ca_files() -> Vec<String> {
    let mut files: Vec<String> = std::env::var("SSL_CERT_FILE").into_iter().collect();
    files.extend(
        [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/ca-bundle.pem",
            "/etc/pki/tls/cacert.pem",
            "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
            "/etc/ssl/cert.pem",
        ]
        .iter()
        .map(|s| s.to_string()),
    );
    files
}

/// The system's CAs, where Go looks for them on Linux.
fn system_roots() -> RootCertStore {
    let mut s = RootCertStore::empty();
    for f in ca_files() {
        if let Ok(t) = std::fs::read_to_string(&f) {
            let (_, _) =
                s.add_parsable_certificates(pem_blocks(&t).into_iter().map(CertificateDer::from));
            if !s.is_empty() {
                break;
            }
        }
    }
    s
}

pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls_rustcrypto::provider())
}

/// check-certificate=no: any certificate, but the handshake's signature by its key still checked.
#[derive(Debug)]
struct AnyCertificate(Arc<CryptoProvider>);

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The client's config and the name it checks, for an action.
pub fn client_config(a: &Action) -> Result<(Arc<ClientConfig>, ServerName<'static>), String> {
    let name = if a.tls_server_name.is_empty() {
        &a.remote
    } else {
        &a.tls_server_name
    };
    let sn =
        ServerName::try_from(name.clone()).map_err(|e| format!("tls-server-name {name:?}: {e}"))?;
    let p = provider();
    let b = ClientConfig::builder_with_provider(p.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?;
    let cfg = if !a.check_certificate {
        b.dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate(p)))
            .with_no_client_auth()
    } else {
        let roots = if a.ca_pem.is_empty() {
            system_roots()
        } else {
            let mut s = RootCertStore::empty();
            s.add_parsable_certificates(certs_from_pem(&a.ca_pem));
            if s.is_empty() {
                return Err("the CA certificate doesn't parse".into());
            }
            s
        };
        b.with_root_certificates(roots).with_no_client_auth()
    };
    Ok((Arc::new(cfg), sn))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_and_pem() {
        assert_eq!(b64(b"aGVsbG8=").unwrap(), b"hello");
        assert_eq!(b64(b"aGVs\nbG8h").unwrap(), b"hello!");
        assert!(pem_blocks("no blocks").is_empty());
        assert_eq!(
            pem_blocks("-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n").len(),
            1
        );
        // Not a certificate, so not a trust anchor
        assert!(certs_from_pem(
            "-----BEGIN CERTIFICATE-----\naGVsbG8=\n-----END CERTIFICATE-----\n"
        )
        .is_empty());
    }

    #[test]
    fn a_name_or_an_address() {
        let a = Action {
            remote: "192.0.2.10".into(),
            check_certificate: false,
            ..Default::default()
        };
        let (_, n) = client_config(&a).unwrap();
        assert!(matches!(n, ServerName::IpAddress(_)));
        let a = Action {
            remote: "192.0.2.10".into(),
            tls_server_name: "logs.example.net".into(),
            check_certificate: true,
            ..Default::default()
        };
        let (_, n) = client_config(&a).unwrap();
        assert!(matches!(n, ServerName::DnsName(_)));
        let a = Action {
            remote: "x".into(),
            check_certificate: true,
            ca_pem: "junk".into(),
            ..Default::default()
        };
        assert!(client_config(&a).is_err());
    }
}
