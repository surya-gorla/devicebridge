# Shared protocol contracts

Go and Rust must implement one versioned device protocol and the same externally visible MCP tool semantics.

Do not silently diverge on tool names, schemas, authorization, errors, job states, retries, or billing semantics. The initial v0 foundation exposes only `devicebridge_status` (no computer access).

Future device operations require a reviewed schema and cross-language conformance fixtures before implementation.
