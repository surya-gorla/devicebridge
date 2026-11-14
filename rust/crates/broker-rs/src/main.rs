// Synthetic-device-only Rust WebSocket broker. No filesystem or command execution.
// This is a local experiment, not a public service or production authentication.
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    http::{header, uri::Authority, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use subtle::ConstantTimeEq;

#[derive(Clone)]
struct Broker {
    token_hash: [u8; 32],
    max_devices: usize,
    sessions: Arc<Mutex<HashSet<String>>>,
}

impl Broker {
    fn new(token: &str, max_devices: usize) -> Result<Self, &'static str> {
        if token.len() < 32 {
            return Err("test token must be >= 32 bytes");
        }
        if !(1..=10000).contains(&max_devices) {
            return Err("max devices must be 1..10000");
        }
        let digest = Sha256::digest(token.as_bytes());
        let mut token_hash = [0u8; 32];
        token_hash.copy_from_slice(&digest);
        Ok(Self {
            token_hash,
            max_devices,
            sessions: Arc::new(Mutex::new(HashSet::new())),
        })
    }

    fn connected(&self) -> usize {
        self.sessions.lock().expect("session lock poisoned").len()
    }

    fn authorize(&self, provided: &str) -> bool {
        let digest = Sha256::digest(provided.as_bytes());
        let mut candidate = [0u8; 32];
        candidate.copy_from_slice(&digest);
        self.token_hash.ct_eq(&candidate).unwrap_u8() == 1
    }
}

#[derive(Deserialize, Serialize)]
struct Frame {
    #[serde(rename = "type")]
    kind: String,
    seq: i64,
}

fn local_host(host: &str) -> bool {
    let Ok(authority) = host.parse::<Authority>() else {
        return false;
    };
    let raw = authority
        .host()
        .trim_start_matches('[')
        .trim_end_matches(']');
    raw.eq_ignore_ascii_case("localhost")
        || raw
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn valid_device_id(id: &str) -> bool {
    if id.is_empty() || id.len() > 64 {
        return false;
    }
    let b = id.as_bytes();
    (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-' || *c == b'_')
}

async fn readyz(State(state): State<Arc<Broker>>, headers: HeaderMap) -> Response {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !local_host(host) {
        return (StatusCode::FORBIDDEN, "local host required").into_response();
    }
    Json(json!({
        "service":"devicebridge-rust-local-broker",
        "connected":state.connected(),
        "max_devices":state.max_devices,
    }))
    .into_response()
}

async fn connect(
    State(state): State<Arc<Broker>>,
    headers: HeaderMap,
    websocket: WebSocketUpgrade,
) -> Response {
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !local_host(host) {
        return (StatusCode::FORBIDDEN, "local host required").into_response();
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        if origin.to_str().ok() != Some(&format!("http://{host}")) {
            return (StatusCode::FORBIDDEN, "unexpected origin").into_response();
        }
    }
    let id = headers
        .get("x-device-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !valid_device_id(id) {
        return (StatusCode::BAD_REQUEST, "invalid device ID").into_response();
    }
    let authorization = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let Some(token) = authorization.strip_prefix("Bearer ") else {
        return (
            StatusCode::UNAUTHORIZED,
            "device test authentication required",
        )
            .into_response();
    };
    if !state.authorize(token) {
        return (
            StatusCode::UNAUTHORIZED,
            "device test authentication failed",
        )
            .into_response();
    }

    {
        let mut sessions = state.sessions.lock().expect("session lock poisoned");
        if sessions.contains(id) {
            return (StatusCode::CONFLICT, "device already connected").into_response();
        }
        if sessions.len() >= state.max_devices {
            return (StatusCode::TOO_MANY_REQUESTS, "device capacity reached").into_response();
        }
        sessions.insert(id.to_owned());
    }
    let failed_state = Arc::clone(&state);
    let failed_id = id.to_owned();
    let state_id = id.to_owned();
    websocket
        .max_frame_size(4096)
        .max_message_size(4096)
        .read_buffer_size(4096)
        .write_buffer_size(4096)
        .max_write_buffer_size(8192)
        .on_failed_upgrade(move |_| {
            failed_state
                .sessions
                .lock()
                .expect("session lock poisoned")
                .remove(&failed_id);
        })
        .on_upgrade(move |socket| async move {
            serve_synthetic(socket).await;
            state
                .sessions
                .lock()
                .expect("session lock poisoned")
                .remove(&state_id);
        })
}

async fn serve_synthetic(mut socket: WebSocket) {
    loop {
        let inbound = tokio::time::timeout(Duration::from_secs(45), socket.recv()).await;
        let text = match inbound {
            Ok(Some(Ok(Message::Text(text)))) => text,
            _ => return,
        };
        let Ok(frame) = serde_json::from_str::<Frame>(text.as_str()) else {
            return;
        };
        if frame.kind != "heartbeat" || frame.seq < 0 {
            return;
        }
        let output = Frame {
            kind: "ack".to_owned(),
            seq: frame.seq,
        };
        let Ok(body) = serde_json::to_string(&output) else {
            return;
        };
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            socket.send(Message::Text(body.into())),
        )
        .await;
        if !matches!(result, Ok(Ok(()))) {
            return;
        }
    }
}

fn app(state: Arc<Broker>) -> Router {
    Router::new()
        .route("/readyz", get(readyz))
        .route("/devices/connect", get(connect))
        .with_state(state)
}

#[tokio::main]
async fn main() {
    let mut addr =
        std::env::var("DEVICEBRIDGE_LISTEN").unwrap_or_else(|_| "127.0.0.1:8091".to_owned());
    let mut max_devices = 1000_usize;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-listen" => addr = args.next().expect("missing -listen value"),
            "-max-devices" => {
                max_devices = args
                    .next()
                    .expect("missing -max-devices value")
                    .parse()
                    .expect("invalid max-devices")
            }
            _ => panic!("unknown argument {arg}"),
        }
    }
    let address: SocketAddr = addr.parse().expect("numeric loopback socket required");
    assert!(
        address.ip().is_loopback(),
        "broker must only bind to loopback"
    );
    let token = std::env::var("DEVICEBRIDGE_BROKER_TOKEN").unwrap_or_default();
    let state = Arc::new(
        Broker::new(&token, max_devices).expect("invalid broker test token/configuration"),
    );
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .expect("broker bind failed");
    println!("synthetic-only Rust broker on {addr}; capacity={max_devices}");
    axum::serve(listener, app(state))
        .await
        .expect("broker failed");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn policy_config() {
        assert!(Broker::new("", 10).is_err());
        assert!(Broker::new("short", 10).is_err());
        assert!(Broker::new("x".repeat(32).as_str(), 0).is_err());
        assert!(Broker::new("x".repeat(32).as_str(), 10001).is_err());
        let s = Broker::new("x".repeat(32).as_str(), 1).unwrap();
        assert!(s.authorize("x".repeat(32).as_str()));
        assert!(!s.authorize("y".repeat(32).as_str()));
    }
    #[test]
    fn local_origin_boundaries() {
        assert!(local_host("127.0.0.1:8091"));
        assert!(local_host("[::1]:8091"));
        assert!(!local_host("0.0.0.0:8091"));
        assert!(!local_host("evil.test:8091"));
    }
    #[test]
    fn ids_are_nonambiguous_and_bounded() {
        assert!(valid_device_id("sim-000001"));
        assert!(valid_device_id("a_9"));
        for id in ["", "../outside", "/etc/passwd", "Capital", ".hidden", "a:b"] {
            assert!(!valid_device_id(id), "{id} unexpectedly allowed");
        }
        assert!(!valid_device_id(&"a".repeat(65)));
    }
}
