use base64::engine::general_purpose::STANDARD as base64_engine;
use base64::Engine;
use pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pemfile::{certs, private_key};
use std::io::{self, Cursor};
use std::sync::Arc;
use std::sync::Once;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};

static INSTALL_PROVIDER: Once = Once::new();

fn install_provider() {
    INSTALL_PROVIDER.call_once(|| {
        let _ = ring::default_provider().install_default();
    });
}

pub fn from_base64_raw(pem: &str) -> io::Result<Vec<u8>> {
    if pem.as_bytes().iter().any(u8::is_ascii_whitespace) {
        let compact = pem
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace())
            .collect::<Vec<_>>();
        base64_engine.decode(compact)
    } else {
        base64_engine.decode(pem.as_bytes())
    }
    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))
}

pub fn certs_from_base64(cert_base64: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    load_certs_from_base64(cert_base64)
}

pub fn privkey_from_base64(privkey_base64: &str) -> io::Result<PrivateKeyDer<'static>> {
    load_keys_from_base64(privkey_base64)
}

pub fn tls_connector_from_base64(
    ca_cert_base64: &str,
) -> Result<TlsConnector, Box<dyn std::error::Error>> {
    install_provider();
    let mut root_store = RootCertStore::empty();
    let certs = load_certs_from_base64(ca_cert_base64)?;
    for cert in certs {
        root_store.add(cert)?;
    }
    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

pub fn tls_acceptor_from_base64(
    cert_base64: &str,
    privkey_base64: &str,
    h1: bool,
    h2: bool,
) -> Result<TlsAcceptor, Box<dyn std::error::Error + Send + Sync>> {
    install_provider();
    let certs = load_certs_from_base64(cert_base64)?;
    let key = load_keys_from_base64(privkey_base64)?;

    let mut server_config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;

    let mut protos = Vec::new();

    if h2 {
        protos.push(b"h2".to_vec());
    }

    if h1 {
        protos.push(b"http/1.1".to_vec());
        protos.push(b"http/1.0".to_vec());
    }

    server_config.alpn_protocols = protos;

    let tls_acceptor = TlsAcceptor::from(Arc::new(server_config));

    Ok(tls_acceptor)
}

pub fn load_certs_from_base64(cert_base64: &str) -> io::Result<Vec<CertificateDer<'static>>> {
    install_provider();
    let cert_bytes = from_base64_raw(cert_base64)?;
    let mut cursor = Cursor::new(cert_bytes);
    let certs = certs(&mut cursor).collect::<io::Result<Vec<_>>>()?;
    if certs.is_empty() {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "No certificates found",
        ))
    } else {
        Ok(certs)
    }
}

pub fn load_keys_from_base64(privkey_base64: &str) -> io::Result<PrivateKeyDer<'static>> {
    install_provider();
    let key_bytes = from_base64_raw(privkey_base64)?;
    let mut cursor = Cursor::new(key_bytes);
    private_key(&mut cursor)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "No private key found"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CERT_BASE64: &str = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUJmVENDQVNPZ0F3SUJBZ0lVQXA5WGs4WExEQzJSUWFqd2pnbC9TdVI2RG1Jd0NnWUlLb1pJemowRUF3SXcKRkRFU01CQUdBMVVFQXd3SmJHOWpZV3hvYjNOME1CNFhEVEkyTURZd05ERXpORFEwT1ZvWERUSTJNRFl3TlRFegpORFEwT1Zvd0ZERVNNQkFHQTFVRUF3d0piRzlqWVd4b2IzTjBNRmt3RXdZSEtvWkl6ajBDQVFZSUtvWkl6ajBECkFRY0RRZ0FFZVBBNlk1V085WTA2N0hmQzErYkZJUXBDVElJd2NnTHQ1c0RSc3RadVpFNXFtRVdPU1R6b3F3K3UKelFud21MNjB4VTJFUmhUSnVDTENXQUhnOXc0aGM2TlRNRkV3SFFZRFZSME9CQllFRkZrVyttMW0wbXZYcTlPdQpUSmQzcDJONEloYUJNQjhHQTFVZEl3UVlNQmFBRkZrVyttMW0wbXZYcTlPdVRKZDNwMk40SWhhQk1BOEdBMVVkCkV3RUIvd1FGTUFNQkFmOHdDZ1lJS29aSXpqMEVBd0lEU0FBd1JRSWhBUDMvUXl3TXFYTzU3cDJXcDB4eHc0MmgKRmltdlF2KzdCV1FudzZPWVFqU29BaUE3QVBsNmNDWVJMUlV3SzZ0cnVCR2YxMHNpem1PbnNBQTcraU9kd0svcApEdz09Ci0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K";
    const KEY_BASE64: &str = "LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0tCk1JR0hBZ0VBTUJNR0J5cUdTTTQ5QWdFR0NDcUdTTTQ5QXdFSEJHMHdhd0lCQVFRZ0YyOFlHQlF4U3lUWndrQ1UKQUZiUXMzSkxYcmVMRWxnQVhyQnlTMWJ5RktxaFJBTkNBQVI0OERwamxZNzFqVHJzZDhMWDVzVWhDa0pNZ2pCeQpBdTNtd05HeTFtNWtUbXFZUlk1SlBPaXJENjdOQ2ZDWXZyVEZUWVJHRk1tNElzSllBZUQzRGlGegotLS0tLUVORCBQUklWQVRFIEtFWS0tLS0tCg==";

    fn wrap_base64(input: &str) -> String {
        let mut wrapped = String::from(" \n");
        for chunk in input.as_bytes().chunks(64) {
            wrapped.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
            wrapped.push('\n');
        }
        wrapped.push('\t');
        wrapped
    }

    #[test]
    fn from_base64_raw_accepts_ascii_whitespace() {
        let plain = from_base64_raw(CERT_BASE64).expect("plain base64");
        let wrapped = from_base64_raw(&wrap_base64(CERT_BASE64)).expect("wrapped base64");
        assert_eq!(plain, wrapped);
    }

    #[test]
    fn cert_loader_aliases_parse_same_chain() {
        let certs = certs_from_base64(CERT_BASE64).expect("certs_from_base64");
        let loaded = load_certs_from_base64(CERT_BASE64).expect("load_certs_from_base64");
        assert_eq!(certs.len(), 1);
        assert_eq!(certs.len(), loaded.len());
        assert_eq!(certs[0].as_ref(), loaded[0].as_ref());
    }

    #[test]
    fn key_loader_aliases_parse_same_key() {
        let key = privkey_from_base64(KEY_BASE64).expect("privkey_from_base64");
        let loaded = load_keys_from_base64(KEY_BASE64).expect("load_keys_from_base64");
        assert_eq!(key.secret_der(), loaded.secret_der());
    }

    #[test]
    fn empty_certificate_input_is_invalid() {
        let err = load_certs_from_base64("").expect_err("empty certs should fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn invalid_base64_is_invalid_data() {
        let err = from_base64_raw("not base64").expect_err("invalid base64 should fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn builds_tls_acceptor_and_connector_from_base64() {
        tls_acceptor_from_base64(CERT_BASE64, KEY_BASE64, true, true).expect("tls acceptor");
        tls_connector_from_base64(CERT_BASE64).expect("tls connector");
    }
}
