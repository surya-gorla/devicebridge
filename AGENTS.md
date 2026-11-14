# Development instructions

- Never deploy paid infrastructure or start high-load traffic without explicit authorization and a cost cap.
- Treat DeviceBridge as security-sensitive remote computer control software.
- Default to denied permissions; no arbitrary shell execution in early milestones.
- Keep Go and Rust external behavior aligned through contracts and conformance tests.
- Never commit credentials, customer files, tokens or personal computer paths.
- Test locally before requesting review. Record the executed commands and outcomes.
- Changes to device authorization, quota accounting and protocol compatibility require negative tests.
- Use small PRs from feature branches to development; reserve main for reviewed releases.
- Never let a connected device fall back to in-memory-only authorization state; failed, missing, locked, mismatched or corrupt replay storage must deny access.
- A device must not silently reinitialize deleted used-grant or revoked-permission state; explicit enrollment is the only initialization path.
- Enrollment and device revocation must use an externally validated owner identity
  with exact issuer, audience, expiry and required scope; never accept tenant/user
  from a request body as authenticated identity.
- A display pairing code or AI-client login is never sufficient for device
  enrollment; require explicit owner consent plus possession of the device key.
- Do not expose the synthetic pairing-lab's fake account verifier on a network
  or claim RFC 8628 compliance for its custom local demo.
- A broker MUST authenticate each physical device with its individually
  enrolled private-key proof bound to the same connection; never fall back
  to the legacy single shared device test token for any product data path.
- Device revocation or loss of authorization storage must disconnect live
  sessions and deny every subsequent operation.
