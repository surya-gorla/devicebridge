.PHONY: test-go build-go test-rust build-rust check
test-go:
	go test ./...
build-go:
	go build -o bin/gateway-go ./cmd/gateway-go
test-rust:
	cd rust && cargo test --workspace
build-rust:
	cd rust && cargo build --workspace
check: test-go test-rust
