use axum::{
    body::Bytes,
    extract::DefaultBodyLimit,
    http::{header, uri::Authority, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};

fn rpc(id: Value, result: Result<Value, (i64, &'static str)>) -> Value {
    match result {
        Ok(result) => json!({"jsonrpc":"2.0","id":id,"result":result}),
        Err((code, message)) => {
            json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
        }
    }
}

fn supported_legacy_version(version: &str) -> bool {
    matches!(version, "2025-03-26" | "2025-06-18" | "2025-11-25")
}

fn is_local_host(raw: &str) -> bool {
    let Ok(auth) = raw.parse::<Authority>() else {
        return false;
    };
    let host = auth.host().trim_start_matches('[').trim_end_matches(']');
    host == "localhost"
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn safe_origin(headers: &HeaderMap, raw_host: &str) -> bool {
    let Some(origin) = headers.get(header::ORIGIN) else {
        return true;
    };
    let Ok(origin) = origin.to_str() else {
        return false;
    };
    origin == format!("http://{raw_host}") && is_local_host(raw_host)
}

fn accepts_mcp(headers: &HeaderMap) -> bool {
    let mut json_ok = false;
    let mut sse_ok = false;
    for accept in headers.get_all(header::ACCEPT) {
        let Ok(accept) = accept.to_str() else {
            continue;
        };
        for part in accept.split(',') {
            let media = part.split(';').next().unwrap_or("").trim();
            if media.eq_ignore_ascii_case("application/json") {
                json_ok = true;
            }
            if media.eq_ignore_ascii_case("text/event-stream") {
                sse_ok = true;
            }
        }
    }
    json_ok && sse_ok
}

fn rpc_response(
    status: StatusCode,
    id: Value,
    result: Result<Value, (i64, &'static str)>,
) -> Response {
    let mut response = (status, Json(rpc(id, result))).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    response
        .headers_mut()
        .insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    response
}

async fn mcp(headers: HeaderMap, body: Bytes) -> Response {
    let Some(raw_host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return (StatusCode::FORBIDDEN, "local host required").into_response();
    };
    if !is_local_host(raw_host) || !safe_origin(&headers, raw_host) {
        return (StatusCode::FORBIDDEN, "local origin required").into_response();
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .unwrap_or("")
        .trim();
    if !content_type.eq_ignore_ascii_case("application/json") {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "application/json required",
        )
            .into_response();
    }
    if !accepts_mcp(&headers) {
        return (
            StatusCode::NOT_ACCEPTABLE,
            "Accept must include application/json and text/event-stream",
        )
            .into_response();
    }
    if let Some(version) = headers.get("mcp-protocol-version") {
        let version = version.to_str().unwrap_or("");
        if !supported_legacy_version(version) {
            return (StatusCode::BAD_REQUEST, "unsupported MCP protocol version").into_response();
        }
    }

    let request: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return rpc_response(
                StatusCode::BAD_REQUEST,
                Value::Null,
                Err((-32700, "parse error")),
            )
        }
    };
    let obj = match request.as_object() {
        Some(o) => o,
        None => {
            return rpc_response(
                StatusCode::BAD_REQUEST,
                Value::Null,
                Err((-32600, "invalid JSON-RPC request")),
            )
        }
    };
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let id = obj.get("id");
    if request.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || method.is_empty()
        || id.is_some_and(|v| !(v.is_null() || v.is_string() || v.is_number()))
    {
        return rpc_response(
            StatusCode::BAD_REQUEST,
            Value::Null,
            Err((-32600, "invalid JSON-RPC request")),
        );
    }
    let Some(id) = id else {
        if method.starts_with("notifications/") {
            return StatusCode::ACCEPTED.into_response();
        }
        return rpc_response(
            StatusCode::BAD_REQUEST,
            Value::Null,
            Err((-32600, "request ID required")),
        );
    };
    let id = id.clone();
    let params = request.get("params").unwrap_or(&Value::Null);
    let result = match method {
        "initialize" => {
            let version = params
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or("");
            if version.is_empty() {
                Err((-32602, "protocolVersion is required"))
            } else {
                let version = if supported_legacy_version(version) {
                    version
                } else {
                    "2025-11-25"
                };
                Ok(json!({"protocolVersion":version,
                    "capabilities":{"tools":{"listChanged":false}},
                    "serverInfo":{"name":"devicebridge-rust","version":"0.1.1"}}))
            }
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools":[{
            "name":"devicebridge_status",
            "description":"Return static gateway readiness; never touches a computer.",
            "inputSchema":{"type":"object","properties":{},"additionalProperties":false}
        }]})),
        "tools/call" => {
            if params.get("name").and_then(Value::as_str) != Some("devicebridge_status") {
                Err((-32602, "unknown or malformed tool"))
            } else if params
                .get("arguments")
                .is_some_and(|v| !v.is_object() && !v.is_null())
                || params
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
    rpc_response(StatusCode::OK, id, result)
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
    #[test]
    fn origin_and_host_validation() {
        assert!(is_local_host("127.0.0.1:8081"));
        assert!(!is_local_host("evil.test:8081"));
        assert!(!is_local_host("0.0.0.0:8081"));
        let mut headers = HeaderMap::new();
        headers.insert(header::ORIGIN, "http://evil.test".parse().unwrap());
        assert!(!safe_origin(&headers, "127.0.0.1:8081"));
    }
}
