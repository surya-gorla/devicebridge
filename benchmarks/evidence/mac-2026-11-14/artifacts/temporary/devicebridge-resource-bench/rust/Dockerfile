FROM rust:1.99-slim-bookworm AS builder
WORKDIR /app
COPY rust /app/rust
RUN cargo build --manifest-path /app/rust/Cargo.toml --locked --release
FROM debian:bookworm-slim
COPY --from=builder /app/rust/target/release/devicebridge-gateway-rs /gateway
ENTRYPOINT ["/gateway"]
