// Disposable protocol experiment. No external login, user account, browser,
// public listener, production claim or provider source modification.
import { randomBytes, generateKeyPairSync } from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer } from 'node:https';
import { setDefaultCACertificates } from 'node:tls';
import { createInterface } from 'node:readline';

// Do not enable a dependency's request/argument debug logging in this fixture.
process.env.DEBUG = '';
// The provider's reviewed attention helper sends static development notices
// through console.info. Keep those visible on stderr so stdout is one JSON
// evidence object; this does not alter or suppress provider behavior.
console.info = (...args) => console.error(...args);
const { default: Provider, errors: providerErrors } = await import('oidc-provider');
const client = await import('openid-client');

const protocolOnly = process.argv.includes('--protocol-only');
const report = {
  provider: 'oidc-provider@9.15.0', client: 'openid-client@6.9.0',
  checked_at: new Date().toISOString(),
  node: process.version, identity_transport: 'loopback HTTPS with verified temporary CA',
  device_transport: protocolOnly ? 'not run' : 'loopback WSS with verified temporary CA and enrolled-key proof',
  login: 'provider built-in development interaction; disposable fixture account, no real identity assurance',
  cases: {}, bridge: protocolOnly ? 'not run (explicit protocol-only mode)' : 'pending',
};
let stage = 'initialization';
const check = (condition, label) => {
  if (!condition) { const error = new Error(label); error.probeLabel = label; throw error; }
};
const passed = (label, evidence = {}) => { report.cases[label] = { passed: true, ...evidence }; };
const codeOf = (error) => {
  for (const candidate of [error?.error, error?.code, error?.name]) {
    if (typeof candidate === 'string' && /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(candidate)) return candidate;
  }
  return 'rejected';
};
async function rejected(label, action) {
  let failure;
  try { await action(); } catch (error) { failure = error; }
  check(failure, label);
  passed(label, { error: codeOf(failure) });
  return failure;
}

class Bridge {
  constructor(binary) {
    this.child = spawn(binary, [], { stdio: ['pipe', 'pipe', 'pipe'] });
    this.pending = [];
    this.responses = [];
    // Never forward subprocess stderr, which could contain an exception's
    // request context. The probe itself emits only bounded status objects.
    this.raceDetected = false;
    let diagnosticTail = '';
    this.child.stderr.on('data', (chunk) => {
      diagnosticTail = (diagnosticTail + chunk.toString()).slice(-4096);
      if (diagnosticTail.includes('DATA RACE')) this.raceDetected = true;
    });
    this.child.stdin.on('error', () => {});
    this.exited = new Promise((resolve) => this.child.once('exit', (code, signal) => {
      this.exit = { code, signal }; resolve(this.exit);
    }));
    this.lines = createInterface({ input: this.child.stdout });
    this.lines.on('line', (line) => {
      let value;
      try { value = JSON.parse(line); } catch { value = { ok: false, stage: 'invalid probe output' }; }
      const resolve = this.pending.shift();
      if (resolve) resolve(value); else this.responses.push(value);
    });
  }
  async command(command) {
    check(!this.exit, 'bridge probe exited before command');
    this.child.stdin.write(JSON.stringify(command) + '\n');
    let value;
    if (this.responses.length) value = this.responses.shift();
    else value = await Promise.race([
      new Promise((resolve) => this.pending.push(resolve)),
      new Promise((_, reject) => { const timer = setTimeout(() => reject(new Error('bridge probe timeout')), 12000); timer.unref(); }),
    ]);
    check(value.ok, `bridge_${value.stage || 'operation'}_failed`);
    if (command.action === 'close') {
      this.closed = true;
      const exited = await Promise.race([
        this.exited,
        new Promise((_, reject) => { const timer = setTimeout(() => reject(new Error('bridge exit deadline')), 4000); timer.unref(); }),
      ]);
      check(exited.code === 0 && !exited.signal && !this.raceDetected, 'Go race probe did not exit cleanly');
    }
    return value;
  }
  async stop() {
    if (!this.exit && !this.closed) {
      try { await this.command({ action: 'close' }); } catch { this.child.kill('SIGTERM'); }
    }
    this.lines.close(); this.child.stdin.end();
    if (!this.exit) this.child.kill('SIGTERM');
  }
}

const temp = mkdtempSync(join(tmpdir(), 'devicebridge-oidc-protocol-'));
let server;
let bridge;
try {
  chmodSync(temp, 0o700);
  const keyFile = join(temp, 'tls-key.pem');
  const certFile = join(temp, 'tls-cert.pem');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-noenc', '-days', '1',
    '-keyout', keyFile, '-out', certFile, '-subj', '/CN=DeviceBridge disposable protocol fixture',
    '-addext', 'subjectAltName=IP:127.0.0.1', '-addext', 'basicConstraints=critical,CA:TRUE',
  ], { stdio: 'ignore' });
  chmodSync(keyFile, 0o600);
  const ca = readFileSync(certFile, 'utf8');
  // Trust only this temporary certificate in this child process. Certificate
  // verification remains enabled; no machine trust store is changed.
  setDefaultCACertificates([ca]);
  let serveProvider = (_req, res) => { res.writeHead(503); res.end(); };
  let tokenRequests = 0;
  server = createServer({ key: readFileSync(keyFile), cert: ca }, (req, res) => {
    if (req.url === '/token') tokenRequests++;
    serveProvider(req, res);
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const issuer = `https://127.0.0.1:${server.address().port}`;
  const redirectUri = `${issuer}/fixture-callback`;
  const resourceClientSecret = randomBytes(32).toString('base64url');
  const issuerKeys = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const issuerJWK = issuerKeys.privateKey.export({ format: 'jwk' });
  Object.assign(issuerJWK, { kid: 'fixture-signing-key', use: 'sig', alg: 'RS256' });
  let opaqueResource = `${issuer}/mcp`;
  if (!protocolOnly) {
    check(process.env.DEVICEBRIDGE_IDP_PROBE, 'Go bridge probe executable required');
    bridge = new Bridge(process.env.DEVICEBRIDGE_IDP_PROBE);
    const started = await bridge.command({ action: 'init', issuer, ca, cert_file: certFile, key_file: keyFile });
    opaqueResource = started.resource;
    report.go = started.go_version;
  }
  const jwtResource = `${issuer}/jwt-resource`;
  const otherResource = `${issuer}/other-resource`;
  const resources = new Map([[opaqueResource, 'opaque'], [jwtResource, 'jwt'], [otherResource, 'opaque']]);
  const account = 'disposable-fixture-owner';
  const scope = 'devices:list files:read devices:manage';
  const provider = new Provider(issuer, {
    jwks: { keys: [issuerJWK] },
    clients: [
      ...['fixture-client-a', 'fixture-client-b'].map((id) => ({
        client_id: id, redirect_uris: [redirectUri], response_types: ['code'],
        grant_types: ['authorization_code'], token_endpoint_auth_method: 'none',
      })),
      {
        client_id: 'bridge-resource', client_secret: resourceClientSecret,
        redirect_uris: [], response_types: [], grant_types: [], token_endpoint_auth_method: 'client_secret_basic',
      },
    ],
    cookies: { keys: [randomBytes(32).toString('base64url')] },
    pkce: { required: () => true },
    features: {
      devInteractions: { enabled: true },
      introspection: {
        enabled: true,
        allowedPolicy: (_ctx, caller, token) => caller.clientId === 'bridge-resource' && resources.has(token.aud) && token.accountId === account,
      },
      revocation: { enabled: true, allowedPolicy: (_ctx, caller, token) => caller.clientId === token.clientId },
      resourceIndicators: {
        enabled: true,
        getResourceServerInfo(_ctx, resource) {
          const format = resources.get(resource);
          if (!format) throw new providerErrors.InvalidTarget();
          return { scope, audience: resource, accessTokenTTL: 300, accessTokenFormat: format, jwt: { sign: { alg: 'RS256' } } };
        },
      },
    },
    async findAccount(_ctx, id) {
      if (id !== account) return undefined;
      return { accountId: account, async claims() { return { sub: account }; } };
    },
    async extraTokenClaims(_ctx, token) {
      check(token.accountId === account, 'only the disposable fixture account may receive human claims');
      return { tenant_id: 'fixture-tenant', principal_type: 'user', nbf: Math.floor(Date.now() / 1000) };
    },
  });
  serveProvider = provider.callback();
  const scopedFetch = (url, options) => {
    check(new URL(url).origin === issuer, 'identity client attempted an unpinned network destination');
    return fetch(url, options);
  };
  const discoveryOptions = { timeout: 5, [client.customFetch]: scopedFetch };
  stage = 'provider discovery';
  const appA = await client.discovery(new URL(issuer), 'fixture-client-a', undefined, client.None(), discoveryOptions);
  const appB = await client.discovery(new URL(issuer), 'fixture-client-b', undefined, client.None(), discoveryOptions);
  const resourceClient = await client.discovery(new URL(issuer), 'bridge-resource', resourceClientSecret, client.ClientSecretBasic(resourceClientSecret), discoveryOptions);
  const metadata = appA.serverMetadata();
  for (const name of ['authorization_endpoint', 'token_endpoint', 'jwks_uri', 'introspection_endpoint', 'revocation_endpoint']) {
    check(new URL(metadata[name]).origin === issuer, 'provider metadata escaped pinned origin');
  }
  passed('provider_discovery_tls');

  // This small test user agent follows only this fixture's HTTPS routes and
  // submits the maintained provider's login/consent forms. It fetches no HTML
  // assets, external pages or real browser session. Cookies are isolated anew
  // for every authorization attempt and never leave the one origin.
  async function userAgent(start, decision = 'approve') {
    const cookies = new Map();
    let target = start, method = 'GET', body;
    let login = false, consent = false;
    for (let count = 0; count < 14; count++) {
      const url = new URL(target, issuer);
      check(url.origin === issuer, 'interaction attempted an external redirect');
      if (url.pathname === '/fixture-callback') return { url, login, consent };
      const response = await fetch(url, {
        method, body, redirect: 'manual', signal: AbortSignal.timeout(5000),
        headers: {
          ...(cookies.size ? { cookie: [...cookies].map(([key, value]) => `${key}=${value}`).join('; ') } : {}),
          ...(body ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
        },
      });
      for (const value of response.headers.getSetCookie()) {
        const pair = value.split(';', 1)[0];
        const equal = pair.indexOf('=');
        check(equal > 0, 'invalid fixture cookie');
        const name = pair.slice(0, equal);
        if (/max-age=0(?:;|$)/i.test(value)) cookies.delete(name); else cookies.set(name, pair.slice(equal + 1));
      }
      if (response.status >= 300 && response.status < 400) {
        target = response.headers.get('location'); check(target, 'redirect without location');
        await response.text(); method = 'GET'; body = undefined; continue;
      }
      const html = await response.text();
      if (response.status !== 200) return { status: response.status, login, consent };
      const action = html.match(/<form[^>]+action="([^"]+)"/i)?.[1];
      const prompt = html.match(/name="prompt" value="(login|consent)"/)?.[1];
      check(action && prompt, 'unexpected maintained-provider interaction form');
      target = action.replaceAll('&amp;', '&'); method = 'POST';
      if (prompt === 'login') {
        login = true;
        body = new URLSearchParams({ prompt, login: account, password: 'disposable-development-interaction-only' });
      } else {
        consent = true;
        check(html.includes(opaqueResource) || html.includes(jwtResource) || html.includes(otherResource), 'consent omitted the selected resource');
        if (decision === 'deny') {
          target = html.match(/href="([^"]+)">\[ Cancel \]/)?.[1];
          check(target, 'provider consent cancel route unavailable'); method = 'GET'; body = undefined;
        } else { body = new URLSearchParams({ prompt }); }
      }
    }
    throw new Error('bounded interaction redirect limit exceeded');
  }

  async function authorize(resource, decision = 'approve', changes = {}) {
    const state = client.randomState();
    const verifier = client.randomPKCECodeVerifier();
    const challenge = await client.calculatePKCECodeChallenge(verifier);
    const parameters = { redirect_uri: redirectUri, scope, resource, state, code_challenge: challenge, code_challenge_method: 'S256', ...changes };
    const url = client.buildAuthorizationUrl(appA, parameters);
    const outcome = await userAgent(url, decision);
    return { ...outcome, state, verifier, resource };
  }
  async function exchange(flow, config = appA, changes = {}) {
    check(flow.url, 'authorization did not return a callback');
    return client.authorizationCodeGrant(config, flow.url, {
      expectedState: flow.state, pkceCodeVerifier: flow.verifier, ...changes.checks,
    }, { resource: flow.resource, ...changes.parameters });
  }

  stage = 'authorization code and consent';
  const opaqueFlow = await authorize(opaqueResource);
  check(opaqueFlow.login && opaqueFlow.consent && opaqueFlow.url?.searchParams.has('code'), 'provider did not require login and explicit consent');
  const beforeStateCheck = tokenRequests;
  await rejected('wrong_state_rejected_by_maintained_client', () => exchange(opaqueFlow, appA, { checks: { expectedState: client.randomState() } }));
  check(tokenRequests === beforeStateCheck, 'bad state reached token exchange');
  const opaqueTokens = await exchange(opaqueFlow);
  check(opaqueTokens.token_type.toLowerCase() === 'bearer' && !opaqueTokens.access_token.includes('.'), 'provider did not issue opaque bearer');
  passed('authorization_code_s256_resource_and_consent');
  // A replay can invalidate the grant's previously issued tokens. Isolate
  // that negative flow from the token used by the later bridge control.
  const replayFlow = await authorize(opaqueResource);
  await exchange(replayFlow);
  await rejected('consumed_authorization_code_replay', () => exchange(replayFlow));
  const denied = await authorize(opaqueResource, 'deny');
  check(denied.consent && denied.url?.searchParams.get('error') === 'access_denied' && !denied.url.searchParams.has('code'), 'declined consent issued a code');
  passed('declined_consent_issues_no_code');

  for (const [name, action] of [
    ['wrong_pkce_verifier', async () => exchange(await authorize(opaqueResource), appA, { checks: { pkceCodeVerifier: client.randomPKCECodeVerifier() } })],
    ['wrong_client_for_authorization_code', async () => exchange(await authorize(opaqueResource), appB)],
    ['changed_resource_at_token_exchange', async () => exchange(await authorize(opaqueResource), appA, { parameters: { resource: otherResource } })],
    ['changed_redirect_at_token_exchange', async () => {
      const flow = await authorize(opaqueResource); flow.url.pathname = '/different-callback'; return exchange(flow);
    }],
  ]) { stage = name; await rejected(name, action); }
  stage = 'authorization request boundaries';
  const wrongRedirect = await authorize(opaqueResource, 'approve', { redirect_uri: `${issuer}/unregistered-callback` });
  check(wrongRedirect.status === 400 && !wrongRedirect.url, 'unregistered redirect was accepted');
  passed('unregistered_redirect_rejected_without_redirect');
  const wrongResource = await authorize(`${issuer}/unconfigured-resource`);
  check(wrongResource.status === 400 || (wrongResource.url?.searchParams.has('error') && !wrongResource.url.searchParams.has('code')), 'unknown resource was authorized');
  passed('unconfigured_resource_rejected');

  stage = 'actual opaque introspection';
  const active = await client.tokenIntrospection(resourceClient, opaqueTokens.access_token, { token_type_hint: 'access_token' });
  check(active.active && active.iss === issuer && active.aud === opaqueResource && active.sub === account && active.tenant_id === 'fixture-tenant' && active.principal_type === 'user', 'opaque provider profile mismatch');
  check(active.token_type === 'Bearer' && Number.isSafeInteger(active.iat) && Number.isSafeInteger(active.exp) && active.exp > active.iat, 'opaque lifetime/type profile mismatch');
  passed('opaque_live_introspection_with_configured_human_tenant_claims', { fields: Object.keys(active).sort(), jti_present: Object.hasOwn(active, 'jti') });
  const unauthorizedStatus = await client.tokenIntrospection(appB, opaqueTokens.access_token);
  check(unauthorizedStatus.active === false, 'other client learned active token metadata');
  passed('unauthorized_introspection_client_gets_inactive');
  const wrongSecret = new client.Configuration(metadata, 'bridge-resource', 'invalid-disposable-resource-secret', client.ClientSecretBasic('invalid-disposable-resource-secret'));
  wrongSecret[client.customFetch] = scopedFetch;
  await rejected('wrong_resource_client_secret', () => client.tokenIntrospection(wrongSecret, opaqueTokens.access_token));

  stage = 'JWT protocol incompatibility';
  const jwtTokens = await exchange(await authorize(jwtResource));
  const segments = jwtTokens.access_token.split('.');
  check(segments.length === 3, 'provider JWT format missing');
  const header = JSON.parse(Buffer.from(segments[0], 'base64url').toString());
  const claims = JSON.parse(Buffer.from(segments[1], 'base64url').toString());
  check(header.typ === 'at+jwt' && header.alg === 'RS256' && claims.aud === jwtResource, 'issued JWT profile mismatch');
  passed('maintained_provider_issues_rfc9068_shaped_jwt', { header_fields: Object.keys(header).sort(), claim_fields: Object.keys(claims).sort() });
  const introspectionError = await rejected('jwt_introspection_is_explicitly_unsupported', () => client.tokenIntrospection(resourceClient, jwtTokens.access_token));
  const revocationError = await rejected('jwt_revocation_is_explicitly_unsupported', () => client.tokenRevocation(appA, jwtTokens.access_token));
  check(codeOf(introspectionError) === 'unsupported_token_type' && codeOf(revocationError) === 'unsupported_token_type', 'unexpected JWT provider failure');

  if (bridge) {
    stage = 'Go remote verifier and enrolled MCP';
    const verifiedJWT = await bridge.command({
      action: 'jwt_control', token: jwtTokens.access_token, audience: jwtResource,
      public_key: issuerKeys.publicKey.export({ type: 'spki', format: 'pem' }),
      jwks_url: metadata.jwks_uri, introspection_url: metadata.introspection_endpoint,
      client_id: 'bridge-resource', client_secret: resourceClientSecret,
    });
    check(verifiedJWT.local_signature_verified && verifiedJWT.live_jwt_denied, 'JWT compatibility gate was bypassed');
    passed('existing_go_jwt_verifier_accepts_signature_but_live_jwt_mode_denies');
    const setup = await bridge.command({
      action: 'configure', token: opaqueTokens.access_token,
      introspection_url: metadata.introspection_endpoint,
      client_id: 'bridge-resource', client_secret: resourceClientSecret,
    });
    check(setup.ready, 'opaque bridge setup failed');
    const read = await bridge.command({ action: 'read', token: opaqueTokens.access_token });
    check(read.fixture_read && read.consumed_permissions === 1, 'real opaque-to-MCP fixture operation failed');
    passed('opaque_provider_to_guard_mcp_enrolled_fixture_read');
    const otherTokens = await exchange(await authorize(otherResource));
    const wrongAudience = await bridge.command({ action: 'deny', token: otherTokens.access_token });
    check(wrongAudience.denied && wrongAudience.consumed_permissions === 1, 'wrong-audience token reached device');
    passed('actual_provider_wrong_resource_denied_by_bridge');
    report.bridge = 'opaque live provider → shared HTTPS guard → official MCP → verified WSS → enrolled disposable fixture';
  }

  stage = 'opaque revocation';
  await client.tokenRevocation(appA, opaqueTokens.access_token, { token_type_hint: 'access_token' });
  const inactive = await client.tokenIntrospection(resourceClient, opaqueTokens.access_token);
  check(inactive.active === false, 'opaque token remained active after revocation');
  passed('opaque_token_revocation_changes_live_introspection');
  if (bridge) {
    const denied = await bridge.command({ action: 'deny', token: opaqueTokens.access_token });
    check(denied.denied && denied.consumed_permissions === 1, 'revoked token reached device');
    passed('revoked_provider_token_denied_before_device_permission');
    await bridge.command({ action: 'close' });
    passed('go_race_probe_exited_cleanly_after_cleanup', { exit_code: 0 });
  }
  report.result = 'pass';
  process.stdout.write(JSON.stringify(report, null, 2) + '\n');
} catch (error) {
  // Never print provider responses, tokens, credentials, key material or error
  // object causes. Stage/error class are sufficient to locate a failed gate.
  process.stderr.write(JSON.stringify({ result: 'fail', stage, error: codeOf(error), ...(error?.probeLabel ? { gate: error.probeLabel } : {}) }) + '\n');
  process.exitCode = 1;
} finally {
  await bridge?.stop();
  if (server) {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
  rmSync(temp, { recursive: true, force: true });
}
