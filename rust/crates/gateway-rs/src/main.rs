use axum::{
    extract::DefaultBodyLimit,
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};

#[derive(Deserialize)]
struct RpcRequest {
    jsonrpc: String,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

fn rpc(id: Value, result: Result<Value, (i64, &'static str)>) -> Value {
    match result {
        Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
        Err((code, message)) => {
            json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
        }
    }
}

async fn mcp(headers: HeaderMap, Json(body): Json<Value>) -> Response {
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.starts_with("application/json"))
        .unwrap_or(false);
    if !is_json {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "application/json required",
        )
            .into_response();
    }
    let request: RpcRequest = match serde_json::from_value(body) {
        Ok(v) => v,
        Err(_) => {
            return Json(rpc(Value::Null, Err((-32600, "invalid JSON-RPC request"))))
                .into_response()
        }
    };
    if request.jsonrpc != "2.0" || request.method.is_empty() {
        return Json(rpc(Value::Null, Err((-32600, "invalid JSON-RPC request")))).into_response();
    }
    let id = match request.id {
        Some(v) if !v.is_null() => v,
        _ if request.method.starts_with("notifications/") => {
            return StatusCode::ACCEPTED.into_response()
        }
        _ => return Json(rpc(Value::Null, Err((-32600, "request ID required")))).into_response(),
    };
    let result = match request.method.as_str() {
        "initialize" => {
            let version = request
                .params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("");
            if version.is_empty() {
                Err((-32602, "protocolVersion is required"))
            } else {
                Ok(json!({"protocolVersion":version,
                    "capabilities":{"tools":{"listChanged":false}},
                    "serverInfo":{"name":"devicebridge-rust","version":"0.1.0"}}))
            }
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools":[{
            "name":"devicebridge_status",
            "description":"Return static gateway readiness; never touches a computer.",
            "inputSchema":{"type":"object","properties":{},"additionalProperties":false}
        }]})),
        "tools/call" => {
            if request.params.get("name").and_then(Value::as_str) != Some("devicebridge_status") {
                Err((-32602, "unknown or malformed tool"))
            } else if request
                .params
                .get("arguments")
                .and_then(Value::as_object)
                .is_some_and(|m| !m.is_empty())
            {
                Err((-32602, "this tool takes no arguments"))
            } else {
                Ok(json!({"content":[{"type":"text",
                    "text":"DeviceBridge gateway ready (local development only; no devices connected)"}]}))
            }
        }
        _ => Err((-32601, "method not found")),
    };
    let mut response = Json(rpc(id, result)).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    response
}

async fn readyz() -> Json<Value> {
    Json(json!({"status":"ok","service":"devicebridge-rust"}))
}

fn app() -> Router {
    Router::new()
        .route("/readyz", get(readyz))
        .route("/mcp", post(mcp))
        .layer(DefaultBodyLimit::max(1 << 20))
}

#[tokio::main]
async fn main() {
    let addr = std::env::var("DEVICEBRIDGE_LISTEN").unwrap_or_else(|_| "127.0.0.1:8081".into());
    let parsed: std::net::SocketAddr = addr.parse().expect("use numeric loopback address");
    assert!(
        parsed.ip().is_loopback(),
        "unauthenticated gateway may only bind to loopback"
    );
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("bind local address");
    println!("DeviceBridge Rust gateway listening on {addr}");
    axum::serve(listener, app()).await.expect("run server");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rpc_responds_successfully() {
        assert_eq!(rpc(json!(1), Ok(json!({"a":1})))["result"]["a"], 1);
    }
    #[test]
    fn rpc_error_code() {
        assert_eq!(
            rpc(json!(1), Err((-32601, "method not found")))["error"]["code"],
            -32601
        );
    }
}
