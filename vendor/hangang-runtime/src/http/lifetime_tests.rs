//! Loopback regressions use the real lifetime and a controlled Tokio clock.
use super::*;
use axum::{body::Body, routing::get};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::Notify,
    task::JoinHandle,
};

struct Abort(JoinHandle<()>);
impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}

// Keep loopback I/O from causing automatic advancement of the paused clock.
fn controlled_clock() -> Abort {
    tokio::time::pause();
    Abort(tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    }))
}

async fn advance(seconds: u64) {
    tokio::time::advance(Duration::from_secs(seconds)).await;
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

async fn server(router: axum::Router) -> (std::net::SocketAddr, Abort) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = Abort(tokio::spawn(async move {
        serve_http(listener, router, std::future::pending())
            .await
            .unwrap();
    }));
    (addr, task)
}

async fn request(socket: &mut BufReader<TcpStream>, path: &str) {
    socket
        .get_mut()
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
        .await
        .unwrap();
}

async fn headers(socket: &mut BufReader<TcpStream>) -> (String, usize) {
    let mut all = String::new();
    let mut length = 0;
    loop {
        let mut line = String::new();
        assert_ne!(
            socket.read_line(&mut line).await.unwrap(),
            0,
            "unexpected EOF: {all}"
        );
        if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = n.trim().parse().unwrap();
        }
        all.push_str(&line);
        if line == "\r\n" {
            return (all, length);
        }
    }
}

async fn response(socket: &mut BufReader<TcpStream>) -> (String, Vec<u8>) {
    let (headers, len) = headers(socket).await;
    let mut body = vec![0; len];
    socket.read_exact(&mut body).await.unwrap();
    assert!(headers.starts_with("HTTP/1.1 200 OK"), "{headers}");
    (headers, body)
}

async fn warm_http1(socket: &mut BufReader<TcpStream>) {
    request(socket, "/ready").await;
    response(socket).await;
    for _ in 0..73 {
        advance(4).await;
        request(socket, "/ready").await;
        response(socket).await;
    }
    advance(2).await; // At 294 seconds, one second before retirement.
}

#[tokio::test]
async fn http1_lifetime_finishes_active_request_and_refuses_pipeline() {
    let entered = Arc::new(Notify::new());
    let completed = Arc::new(AtomicBool::new(false));
    let after = Arc::new(AtomicUsize::new(0));
    let router = axum::Router::new()
        .route("/ready", get(|| async { "ready" }))
        .route(
            "/slow",
            get({
                let entered = entered.clone();
                let completed = completed.clone();
                move || {
                    let entered = entered.clone();
                    let completed = completed.clone();
                    async move {
                        entered.notify_one();
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        completed.store(true, Ordering::SeqCst);
                        "finished"
                    }
                }
            }),
        )
        .route(
            "/after",
            get({
                let after = after.clone();
                move || {
                    after.fetch_add(1, Ordering::SeqCst);
                    async { "must not run" }
                }
            }),
        );
    let (addr, _server) = server(router).await;
    let mut socket = BufReader::new(TcpStream::connect(addr).await.unwrap());
    let _clock = controlled_clock();
    warm_http1(&mut socket).await;
    request(&mut socket, "/slow").await;
    entered.notified().await;
    advance(1).await;
    request(&mut socket, "/after").await;
    advance(2).await;
    let (headers, body) = response(&mut socket).await;
    assert_eq!(body, b"finished");
    assert!(completed.load(Ordering::SeqCst));
    assert!(
        headers
            .to_ascii_lowercase()
            .contains("connection: close\r\n"),
        "{headers}"
    );
    assert_eq!(
        socket.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert_eq!(after.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn http1_lifetime_drains_large_response_after_temporary_backpressure() {
    const SIZE: usize = 2 * 1024 * 1024;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, io::Error>>(1);
    let rx = Arc::new(tokio::sync::Mutex::new(Some(rx)));
    let router = axum::Router::new()
        .route("/ready", get(|| async { "ready" }))
        .route(
            "/stream",
            get(move || {
                let rx = rx.clone();
                async move {
                    axum::response::Response::builder()
                        .header("content-length", SIZE)
                        .body(Body::from_stream(
                            tokio_stream::wrappers::ReceiverStream::new(
                                rx.lock().await.take().unwrap(),
                            ),
                        ))
                        .unwrap()
                }
            }),
        );
    let (addr, _server) = server(router).await;
    let mut socket = BufReader::new(TcpStream::connect(addr).await.unwrap());
    let _clock = controlled_clock();
    warm_http1(&mut socket).await;
    request(&mut socket, "/stream").await;
    // Commit headers before retirement; they can no longer acquire Connection: close.
    tx.send(Ok(vec![7; 32 * 1024])).await.unwrap();
    let (_, len) = headers(&mut socket).await;
    assert_eq!(len, SIZE);
    advance(2).await; // Hold the producer and reader across retirement.
    let writer = Abort(tokio::spawn(async move {
        for _ in 1..64 {
            tx.send(Ok(vec![7; 32 * 1024])).await.unwrap();
        }
    }));
    let mut body = vec![0; SIZE];
    socket.read_exact(&mut body).await.unwrap();
    assert!(body.iter().all(|b| *b == 7));
    assert_eq!(
        socket.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    drop(writer);
}

#[tokio::test]
async fn http1_lifetime_grace_remains_bounded_for_stuck_handler() {
    struct Dropped(Arc<AtomicBool>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let entered = Arc::new(Notify::new());
    let dropped = Arc::new(AtomicBool::new(false));
    let router = axum::Router::new()
        .route("/ready", get(|| async { "ready" }))
        .route(
            "/stuck",
            get({
                let entered = entered.clone();
                let dropped = dropped.clone();
                move || {
                    let entered = entered.clone();
                    let dropped = dropped.clone();
                    async move {
                        let _dropped = Dropped(dropped);
                        entered.notify_one();
                        std::future::pending::<&'static str>().await
                    }
                }
            }),
        );
    let (addr, _server) = server(router).await;
    let mut socket = BufReader::new(TcpStream::connect(addr).await.unwrap());
    let _clock = controlled_clock();
    warm_http1(&mut socket).await;
    request(&mut socket, "/stuck").await;
    entered.notified().await;
    advance(1).await;
    advance(1).await;
    // The handler still owns the connection during the completion allowance.
    assert!(
        !dropped.load(Ordering::SeqCst),
        "retirement cancelled the active handler"
    );
    let mut byte = [0];
    assert!(
        matches!(socket.get_ref().try_read(&mut byte), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    );
    advance(31).await;
    assert_eq!(
        socket.read_u8().await.unwrap_err().kind(),
        io::ErrorKind::UnexpectedEof
    );
    assert!(dropped.load(Ordering::SeqCst));
}

#[tokio::test]
async fn http2_lifetime_sends_goaway_and_finishes_active_stream() {
    use http_body_util::{BodyExt, Empty};
    let entered = Arc::new(Notify::new());
    let completed = Arc::new(AtomicBool::new(false));
    let router = axum::Router::new()
        .route("/ready", get(|| async { "ready" }))
        .route(
            "/slow",
            get({
                let entered = entered.clone();
                let completed = completed.clone();
                move || {
                    let entered = entered.clone();
                    let completed = completed.clone();
                    async move {
                        entered.notify_one();
                        tokio::time::sleep(Duration::from_secs(2)).await;
                        completed.store(true, Ordering::SeqCst);
                        "finished"
                    }
                }
            }),
        );
    let (addr, _server) = server(router).await;
    let socket = TcpStream::connect(addr).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(socket))
            .await
            .unwrap();
    let _client = Abort(tokio::spawn(async {
        let _ = connection.await;
    }));
    let _clock = controlled_clock();
    let req = |path: &str| {
        axum::http::Request::builder()
            .uri(format!("http://localhost{path}"))
            .body(Empty::<axum::body::Bytes>::new())
            .unwrap()
    };
    sender
        .send_request(req("/ready"))
        .await
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap();
    for _ in 0..73 {
        advance(4).await;
        sender
            .send_request(req("/ready"))
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap();
    }
    advance(2).await;
    let mut active_sender = sender.clone();
    let pending = tokio::spawn(async move { active_sender.send_request(req("/slow")).await });
    entered.notified().await;
    advance(1).await;
    tokio::time::advance(Duration::from_millis(10)).await;
    assert!(!completed.load(Ordering::SeqCst));
    advance(2).await;
    let response = pending.await.unwrap();
    let response = response.expect("GOAWAY must preserve the active stream");
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.into_body().collect().await.unwrap().to_bytes(),
        "finished"
    );
    assert!(completed.load(Ordering::SeqCst));
    assert!(
        sender.ready().await.is_err(),
        "retired connection must reject new streams"
    );
}
