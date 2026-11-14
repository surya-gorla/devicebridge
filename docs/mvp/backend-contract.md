Read-only workspace backend contract (Go)

The official SDK route and local file access are separated behind mcplocal.WorkspaceBackend: ListDir(ctx,path,approval) and ReadFile(ctx,path,approval).

The local-only direct workspace ignores empty approval tokens, while the demo broker rejects an empty approval and forwards a signed one-use grant. Permission enforcement belongs inside each backend, not only in the MCP handler. A remote device must independently check per-operation owner approval, workspace scope, expiration, payload limits and revocation.

The local implementation uses the tested agent.Files and os.Root APIs. The fake backend regression test proves an SDK client can successfully use the same MCP tools against a substitute data source, without hand-writing a second JSON-RPC server.

This test is synthetic and is NOT proof of OAuth, pairing, authorization, cloud connection, or production remote-computer security.
