//! Malicious inputs must be refused while they are still bounded.
use axum::{
    Router,
    body::Body,
    http::{Request, StatusCode},
    middleware,
    routing::post,
};
use hopae::provider::oidc::{
    discovery::Discovery,
    http::{EndpointPolicy, Fetcher},
    jwks::KeySet,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

#[tokio::test]
async fn security_gzip_bomb_and_oversized_headers_never_reach_handlers() {
    let app = Router::new()
        .route(
            "/",
            post(|| async {
                panic!("malicious input reached handler");
                #[allow(unreachable_code)]
                ""
            }),
        )
        .layer(middleware::from_fn(hopae::http::input::guard));
    let body = include_bytes!("fixtures/bomb-1mib.gz");
    assert!(body.len() < 2048); // Valid gzip expands to 1 MiB.
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header("content-encoding", "gzip")
                .body(Body::from(body.as_slice()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/")
                .header("x-large", "a".repeat(32 * 1024))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.status(),
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE
    );
    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/?{}", "a".repeat(17 * 1024)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::URI_TOO_LONG);
}

#[test]
fn security_configuration_has_read_size_depth_and_regular_file_bounds() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("config.json");
    std::fs::write(&file, vec![b' '; 1024 * 1024 + 1]).unwrap();
    assert!(matches!(
        hopae::config::load(&file),
        Err(hopae::config::ConfigError::TooLarge { .. })
    ));
    assert!(matches!(
        hopae::config::parse(&" ".repeat(1024 * 1024 + 1)),
        Err(hopae::config::ConfigError::TooLarge { .. })
    ));
    assert!(hopae::config::load(root.path()).is_err());
    let fifo = root.path().join("fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = send.send(hopae::config::load(&fifo).is_err());
    });
    assert!(receive.recv_timeout(Duration::from_secs(2)).unwrap());
    let nested = format!("{}0{}", "[".repeat(256), "]".repeat(256));
    assert!(hopae::config::parse(&nested).is_err());
    assert!(KeySet::parse(nested.as_bytes()).is_err());
    let policy = EndpointPolicy::new("https://issuer.test", &[], false);
    assert!(Discovery::parse(nested.as_bytes(), "https://issuer.test", &policy).is_err());
    for path in [
        "/../private",
        "/%2e%2e/private",
        "/a/../../private",
        "/a\\private",
    ] {
        assert!(hopae::gateway::canonical::canonical_path(path).is_err());
    }
}

/// Keep the stream open after sending one excessive chunk. A check after
/// response.bytes() would wait for EOF and fail the short test deadline.
async fn malicious_http(
    header: &str,
    payload: Vec<u8>,
    chunked: bool,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!("http://{}", listener.local_addr().unwrap());
    let header = header.to_string();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = [0; 4096];
        assert!(stream.read(&mut request).await.unwrap() > 0);
        stream
            .write_all(format!("HTTP/1.1 200 OK\r\n{header}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        if chunked {
            let _ = stream
                .write_all(format!("{:x}\r\n", payload.len()).as_bytes())
                .await;
        }
        let _ = stream.write_all(&payload).await;
        if chunked {
            let _ = stream.write_all(b"\r\n").await;
        }
        std::future::pending::<()>().await;
    });
    (endpoint, server)
}

#[tokio::test]
async fn security_drift_response_limit_is_enforced_before_eof() {
    for (headers, payload, chunked) in [
        ("Content-Length: 1073741824", vec![], false),
        (
            "Transfer-Encoding: chunked",
            vec![b' '; 1024 * 1024 + 1],
            true,
        ),
        ("Content-Encoding: br\r\nContent-Length: 5", vec![], false),
    ] {
        let (url, server) = malicious_http(headers, payload, chunked).await;
        let answer = tokio::time::timeout(
            Duration::from_secs(2),
            hopae::app::drift::drift_warnings(&url, "test-token", &[]),
        )
        .await;
        server.abort();
        let warnings = answer.expect("must not read an unbounded body to EOF");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("oversized"));
    }
}

#[tokio::test]
async fn security_oidc_rejects_compression_and_caps_streams() {
    for headers in [
        "Content-Encoding: br\r\nContent-Length: 5",
        "Content-Encoding: gzip\r\nContent-Length: 1000",
        "Content-Length: 1073741824",
        "Transfer-Encoding: chunked",
    ] {
        let (url, server) =
            malicious_http(headers, vec![0; 65537], headers.contains("chunked")).await;
        let fetcher = Fetcher::new(true);
        let url = url::Url::parse(&url).unwrap();
        let answer =
            tokio::time::timeout(Duration::from_secs(2), fetcher.send(fetcher.get(&url))).await;
        server.abort();
        assert!(answer.expect("must reject before EOF").is_err());
    }
}

#[test]
fn security_tls_default_has_no_certificate_compression() {
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    assert!(config.cert_compressors.is_empty());
    assert!(config.cert_decompressors.is_empty());
}

#[tokio::test]
async fn security_bounded_listener_preserves_http2() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    let router = Router::new().route("/", axum::routing::get(|| async { "ok" }));
    let server = tokio::spawn(hangang_runtime::serve_http(
        listener,
        router,
        std::future::pending(),
    ));
    let client = reqwest::Client::builder()
        .no_proxy()
        .http2_prior_knowledge()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let response = client.get(url).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.version(), reqwest::Version::HTTP_2);
    server.abort();
}
