//! HTTP/1 and HTTP/2 listeners have bounded sockets, headers and lifetimes.
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use std::{future::Future, io, num::NonZeroUsize, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    time::{sleep, timeout},
};

// Allow the existing body-read (5 s) and provider-call (10 s) budgets, plus
// response delivery. Retirement never extends this allowance for new requests.
pub(crate) const CONNECTION_DRAIN: Duration = Duration::from_secs(30);

pub async fn serve_http(
    listener: TcpListener,
    router: axum::Router,
    shutdown: impl Future<Output = ()>,
) -> io::Result<()> {
    crate::serve_connections(
        listener,
        NonZeroUsize::new(2048).unwrap(),
        Duration::from_secs(5),
        move |socket, peer| {
            let headers_seen = Arc::new(tokio::sync::Notify::new());
            let notify = headers_seen.clone();
            let router = router
                .clone()
                .layer(axum::Extension(axum::extract::ConnectInfo(peer)))
                .layer(axum::middleware::from_fn(
                    move |request: axum::extract::Request, next: axum::middleware::Next| {
                        let notify = notify.clone();
                        async move {
                            notify.notify_one();
                            next.run(request).await
                        }
                    },
                ));
            async move {
                let mut builder =
                    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                builder
                    .http1()
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(5))
                    .max_headers(64)
                    .max_buf_size(32 * 1024);
                builder
                    .http2()
                    .timer(TokioTimer::new())
                    .max_header_list_size(32 * 1024)
                    .max_concurrent_streams(64)
                    .keep_alive_interval(Duration::from_secs(15))
                    .keep_alive_timeout(Duration::from_secs(5));
                let connection = builder
                    .serve_connection(TokioIo::new(socket), TowerToHyperService::new(router));
                tokio::pin!(connection);
                // Include protocol detection and the HTTP/2 preface in the first
                // header deadline; the HTTP/1 builder timer alone starts too late.
                tokio::select! {
                    _ = &mut connection => return,
                    seen = timeout(Duration::from_secs(5), headers_seen.notified()) => {
                        if seen.is_err() { return; }
                    }
                }
                // Retire admission first. Dropping the connection at this point
                // would cancel a handler or response that started just before it.
                tokio::select! {
                    biased;
                    _ = sleep(Duration::from_secs(295)) => {},
                    _ = &mut connection => return,
                }
                // Hyper disables HTTP/1 keep-alive (Connection: close when headers
                // are still writable), or sends HTTP/2 GOAWAY. Continue polling so
                // existing handlers and response bodies can finish under pressure.
                connection.as_mut().graceful_shutdown();
                let _ = timeout(CONNECTION_DRAIN, connection).await;
            }
        },
        shutdown,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    #[tokio::test]
    async fn oversized_headers_are_refused_before_handler() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = axum::Router::new().fallback(|| async {
            panic!("oversized request reached handler");
            #[allow(unreachable_code)]
            ""
        });
        let task = tokio::spawn(serve_http(listener, router, std::future::pending()));
        let mut client = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "GET / HTTP/1.1\r\nHost: localhost\r\nX-Large: {}\r\n\r\n",
            "a".repeat(40 * 1024)
        );
        client.write_all(request.as_bytes()).await.unwrap();
        let mut reply = [0; 512];
        let n = timeout(Duration::from_secs(2), client.read(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert!(n == 0 || String::from_utf8_lossy(&reply[..n]).starts_with("HTTP/1.1 431"));
        task.abort();
    }

    #[tokio::test]
    async fn incomplete_headers_have_a_total_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(serve_http(
            listener,
            axum::Router::new(),
            std::future::pending(),
        ));
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(b"G").await.unwrap();
        let mut reply = [0; 512];
        let n = timeout(Duration::from_secs(7), client.read(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert!(n == 0 || String::from_utf8_lossy(&reply[..n]).starts_with("HTTP/1.1 408"));
        task.abort();
    }
}

#[cfg(test)]
#[path = "http/lifetime_tests.rs"]
mod lifetime_tests;
