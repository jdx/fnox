//! A local HTTP server standing in for Google Cloud APIs in unit tests.

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use serde_json::{Value, json};
use std::sync::Arc;

/// Serve `respond(method, path and query, JSON body)` and return the server's URL.
pub async fn serve<F>(respond: F) -> String
where
    F: Fn(&str, &str, &Value) -> (u16, Value) + Send + Sync + 'static,
{
    serve_with_headers(move |method, path, _, body| respond(method, path, body)).await
}

/// Like [`serve`], but `respond` also gets the request headers, before the body.
pub async fn serve_with_headers<F>(respond: F) -> String
where
    F: Fn(&str, &str, &HeaderMap, &Value) -> (u16, Value) + Send + Sync + 'static,
{
    let respond = Arc::new(respond);
    let app = axum::Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
            let respond = respond.clone();
            async move {
                let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let path = uri.path_and_query().unwrap().as_str();
                let (status, body) = respond(method.as_str(), path, &headers, &body);
                (StatusCode::from_u16(status).unwrap(), axum::Json(body))
            }
        },
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{address}")
}

/// An error in the format Google Cloud APIs use.
pub fn error(code: u16, status: &str, message: &str) -> (u16, Value) {
    (
        code,
        json!({ "error": { "code": code, "status": status, "message": message } }),
    )
}
