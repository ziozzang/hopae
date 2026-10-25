//! Bounds for untrusted HTTP input. Compression is not part of any Hopae API.
use axum::{
    body::{Body, to_bytes},
    extract::Request,
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use std::time::Duration;

pub const BODY_TIMEOUT: Duration = Duration::from_secs(5);

pub fn identity_encoding(headers: &HeaderMap) -> bool {
    headers.get_all("content-encoding").iter().all(|value| {
        value
            .to_str()
            .is_ok_and(|value| value.trim().eq_ignore_ascii_case("identity"))
    })
}

/// Applies before parsing or authentication; never attempts decompression.
pub async fn guard(request: Request, next: Next) -> Response {
    if !identity_encoding(request.headers()) {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    if request.headers().len() > 100
        || request
            .headers()
            .iter()
            .map(|(k, v)| k.as_str().len() + v.as_bytes().len())
            .sum::<usize>()
            > 32 * 1024
    {
        return StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE.into_response();
    }
    if request.uri().to_string().len() > 16 * 1024 {
        return StatusCode::URI_TOO_LONG.into_response();
    }
    next.run(request).await
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    TooLarge,
    Timeout,
}

/// A total read deadline, rather than a deadline reset by each small chunk.
pub async fn read(body: Body, limit: usize) -> Result<Bytes, ReadError> {
    tokio::time::timeout(BODY_TIMEOUT, to_bytes(body, limit))
        .await
        .map_err(|_| ReadError::Timeout)?
        .map_err(|_| ReadError::TooLarge)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, middleware, routing::post};
    use tower::ServiceExt;
    struct Stalled;
    impl http_body::Body for Stalled {
        type Data = Bytes;
        type Error = std::io::Error;
        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            std::task::Poll::Pending
        }
    }

    #[tokio::test]
    async fn compressed_bodies_are_rejected_without_reading_them() {
        let app = Router::new()
            .route("/", post(|| async { StatusCode::OK }))
            .layer(middleware::from_fn(guard));
        for encoding in ["gzip", "br", "zstd", "deflate", "identity, gzip"] {
            // An infinite/stalled compressed bomb must be refused before polling.
            let body = Body::new(Stalled);
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/")
                        .header("content-encoding", encoding)
                        .body(body)
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_body_expires_and_oversized_body_is_not_buffered() {
        let body = Body::new(Stalled);
        assert_eq!(read(body, 1024).await, Err(ReadError::Timeout));
        assert_eq!(
            read(Body::from(vec![0; 1025]), 1024).await,
            Err(ReadError::TooLarge)
        );
        assert_eq!(
            read(Body::from(vec![0; 1024]), 1024).await.unwrap().len(),
            1024
        );
    }
}
