use base64::engine::general_purpose::STANDARD as base64_engine;
use base64::Engine;
use pki_types::{CertificateDer, PrivateKeyDer};
use rustls_pemfile::{certs, private_key};
use std::io::{self, Cursor};
use std::sync::Arc;
use std::sync::Once;
use tokio_rustls::rustls::crypto::aws_lc_rs;
use tokio_rustls::rustls::crypto::CryptoProvider;
use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio_rustls::{TlsAcceptor, TlsConnector};

static INSTALL_PROVIDER: Once = Once::new();

/// Post-quantum TLS 1.3 cipher-suite ordering profile.
///
/// Both profiles negotiate hybrid FIPS 203 `X25519MLKEM768` key exchange first
/// (followed by `SECP256R1MLKEM768`, classical `X25519`/`P-256`/`P-384`, and pure
/// `MLKEM1024`/`MLKEM768`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TlsProfile {
    /// CNSA 2.0 / strict PQC profile: prefers 256-bit AEAD (`AES-256-GCM`,
    /// `ChaCha20-Poly1305`) ahead of 128-bit `AES-128-GCM` (~30-80 ns delta per
    /// 1200B packet on AES-NI/VAES).
    #[default]
    PqcStrict,
    /// Max-fanout low-CPU profile: keeps hybrid `X25519MLKEM768` key exchange
    /// first while preferring 10-round `AES-128-GCM` for highest aggregate CPU
    /// throughput.
    LowCpu,
}

/// Builds an `aws-lc-rs`-backed `rustls` crypto provider with FIPS 203 hybrid
/// post-quantum key exchange (`X25519MLKEM768` first, plus `SECP256R1MLKEM768`,
/// `MLKEM1024`, `MLKEM768`, and classical fallbacks) and profile-ordered cipher suites.
pub fn pqc_crypto_provider(profile: TlsProfile) -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::SECP256R1MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
        aws_lc_rs::kx_group::SECP384R1,
        aws_lc_rs::kx_group::MLKEM1024,
        aws_lc_rs::kx_group::MLKEM768,
    ];
    let preferred_order = match profile {
        TlsProfile::PqcStrict => [
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
        ],
        TlsProfile::LowCpu => [
            aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256,
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384,
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
    };
    for (insert_idx, target) in preferred_order.into_iter().enumerate() {
        if let Some(pos) = provider.cipher_suites.iter().position(|s| *s == target) {
            let suite = provider.cipher_suites.remove(pos);
            provider.cipher_suites.insert(insert_idx, suite);
        }
    }
    provider
}

/// Installs the default PQC (`TlsProfile::PqcStrict`) `aws-lc-rs` crypto
/// provider process-wide if no provider has been installed yet.
pub fn install_pqc_provider() {
    INSTALL_PROVIDER.call_once(|| {
        let _ = pqc_crypto_provider(TlsProfile::PqcStrict).install_default();
    });
}

fn install_provider() {
    install_pqc_provider();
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
    tls_connector_from_base64_with_profile(ca_cert_base64, TlsProfile::PqcStrict)
}

pub fn tls_connector_from_base64_with_profile(
    ca_cert_base64: &str,
    profile: TlsProfile,
) -> Result<TlsConnector, Box<dyn std::error::Error>> {
    install_provider();
    let mut root_store = RootCertStore::empty();
    let certs = load_certs_from_base64(ca_cert_base64)?;
    for cert in certs {
        root_store.add(cert)?;
    }
    let config = ClientConfig::builder_with_provider(Arc::new(pqc_crypto_provider(profile)))
        .with_safe_default_protocol_versions()?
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
    tls_acceptor_from_base64_with_profile(cert_base64, privkey_base64, h1, h2, TlsProfile::PqcStrict)
}

pub fn tls_acceptor_from_base64_with_profile(
    cert_base64: &str,
    privkey_base64: &str,
    h1: bool,
    h2: bool,
    profile: TlsProfile,
) -> Result<TlsAcceptor, Box<dyn std::error::Error + Send + Sync>> {
    install_provider();
    let certs = load_certs_from_base64(cert_base64)?;
    let key = load_keys_from_base64(privkey_base64)?;

    let mut server_config =
        ServerConfig::builder_with_provider(Arc::new(pqc_crypto_provider(profile)))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(certs, key)?;
    server_config.ignore_client_order = true;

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

    #[test]
    fn pqc_provider_orders_x25519mlkem768_and_profile_ciphers_first() {
        use tokio_rustls::rustls::NamedGroup;

        let strict = pqc_crypto_provider(TlsProfile::PqcStrict);
        assert_eq!(strict.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert_eq!(strict.kx_groups[1].name(), NamedGroup::secp256r1MLKEM768);
        assert!(strict
            .kx_groups
            .iter()
            .any(|g| g.name() == NamedGroup::MLKEM1024));
        assert_eq!(
            strict.cipher_suites[0],
            aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384
        );
        assert_eq!(
            strict.cipher_suites[1],
            aws_lc_rs::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256
        );

        let low_cpu = pqc_crypto_provider(TlsProfile::LowCpu);
        assert_eq!(low_cpu.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
        assert_eq!(
            low_cpu.cipher_suites[0],
            aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
        );
    }

    #[tokio::test]
    async fn negotiates_x25519mlkem768_and_aes_256_gcm_over_tls13() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        use tokio_rustls::rustls::NamedGroup;

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
        let cert_b64 = base64_engine.encode(cert.cert.pem());
        let key_b64 = base64_engine.encode(cert.key_pair.serialize_pem());

        let acceptor =
            tls_acceptor_from_base64(&cert_b64, &key_b64, true, true).expect("acceptor");
        let connector = tls_connector_from_base64(&cert_b64).expect("connector");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");

        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut tls = acceptor.accept(tcp).await.expect("server handshake");
            let (_, conn) = tls.get_ref();
            let kx = conn.negotiated_key_exchange_group().map(|g| g.name());
            let cs = conn.negotiated_cipher_suite();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.expect("read");
            tls.write_all(b"pong").await.expect("write");
            (kx, cs)
        });

        let tcp = TcpStream::connect(addr).await.expect("connect");
        let server_name = pki_types::ServerName::try_from("localhost").expect("server name");
        let mut client = connector
            .connect(server_name, tcp)
            .await
            .expect("client handshake");
        client.write_all(b"ping").await.expect("write");
        let mut reply = [0u8; 4];
        client.read_exact(&mut reply).await.expect("read");
        assert_eq!(&reply, b"pong");

        let (_, client_conn) = client.get_ref();
        assert_eq!(
            client_conn
                .negotiated_key_exchange_group()
                .map(|g| g.name()),
            Some(NamedGroup::X25519MLKEM768)
        );
        assert_eq!(
            client_conn.negotiated_cipher_suite(),
            Some(aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384)
        );

        let (server_kx, server_cs) = server.await.expect("server join");
        assert_eq!(server_kx, Some(NamedGroup::X25519MLKEM768));
        assert_eq!(
            server_cs,
            Some(aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384)
        );
    }
}
