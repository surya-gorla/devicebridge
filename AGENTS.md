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
