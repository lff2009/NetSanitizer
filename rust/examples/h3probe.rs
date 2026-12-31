//! 临时诊断工具：用真正的 H3 客户端打 netsanitizer-edge 的 QUIC 入站，判断
//! “QUIC 握手成功但请求全超时”是服务端 h3 层问题还是客户端主动放弃。
//!
//! 用法：cargo run --example h3probe -- <addr:port> <sni> <url>
//! 例：  cargo run --example h3probe -- 192.168.100.1:28443 www.baidu.com https://www.baidu.com/

use std::sync::Arc;

use bytes::{Buf, Bytes};
use hyper::http::{Method, Request, Uri};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::ED25519,
        ]
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let addr: std::net::SocketAddr = args.next().expect("addr").parse()?;
    let sni = args.next().expect("sni");
    let url = args.next().expect("url");

    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls))?;
    let client_cfg = quinn::ClientConfig::new(Arc::new(crypto));

    let bind: std::net::SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };
    let mut endpoint = quinn::Endpoint::client(bind)?;
    endpoint.set_default_client_config(client_cfg);

    let t0 = std::time::Instant::now();
    let conn = match tokio::time::timeout(std::time::Duration::from_secs(10), endpoint.connect(addr, &sni)?).await {
        Ok(r) => r?,
        Err(_) => return Err("quic handshake timeout".into()),
    };
    println!("quic handshake ok in {:?}", t0.elapsed());

    let quic = h3_quinn::Connection::new(conn);
    let (mut driver, mut send_request) = h3::client::new(quic).await?;
    let drive = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let req = Request::builder()
        .method(Method::GET)
        .uri(url.parse::<Uri>()?)
        .header("user-agent", "h3probe/1")
        .body(())?;
    let mut stream = send_request.send_request(req).await?;
    stream.finish().await?;
    let resp = stream.recv_response().await?;
    println!("h3 status {} headers {:?}", resp.status(), resp.headers().len());
    let mut total = 0usize;
    while let Some(mut chunk) = stream.recv_data().await? {
        total += chunk.remaining();
        let _ = chunk.chunk();
    }
    println!("h3 body bytes {total}");
    let _ = stream.recv_trailers().await;
    drop(stream);
    drop(send_request);
    let _ = drive.await;
    endpoint.wait_idle().await;
    Ok(())
}
