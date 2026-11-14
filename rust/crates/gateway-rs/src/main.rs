// Rust parity gateway scaffold. No device actions; not yet protocol equivalent.
use axum::{routing::get, Json, Router};
use serde_json::{json, Value};

async fn readyz() -> Json<Value> {
    Json(json!({"status":"ok","service":"devicebridge-rust"}))
}

#[tokio::main]
async fn main() {
    let app = Router::new().route("/readyz", get(readyz));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8081")
        .await
        .expect("bind local address");
    axum::serve(listener, app).await.expect("run server");
}
