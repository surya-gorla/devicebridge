import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs/promises';
import { createRequire, stripTypeScriptTypes, syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const expectedCommit = '304a8adca23d32f2878f796def9996eb7cb55ac4';
const expectedHashes = {
  'src/powershell/session.ts': '90f8135727b26a48231b0c99ba3b509fd1ccf37e2f5c92950965ba51f68ad2f7',
  'src/powershell/shell.ts': 'db5e9692c54b8ac88c9b123b9103d38f1dd48c2936e80961150317a2a3f96a71',
  'src/powershell/output.ts': '1e7033a110ed6f176fb99134c0185e958717205ac0df0dfff50412700ae7964d',
  'src/powershell/types.ts': '18608a2c72f00ece852d46f6ae8b1128c20cf507be4293125a650a3cbac589df',
  LICENSE: '25bed21743e0ae2854b9d16164ee19f97db019d3076f6d1daf126e56fa9ff281'
};

if (process.argv.length !== 3) {
  throw new Error('Usage: node probe.mjs /path/to/pinned/winreach-mcp-checkout');
}
const checkout = path.resolve(process.argv[2]);
const commit = execFileSync('git', ['-C', checkout, 'rev-parse', 'HEAD'], {
  encoding: 'utf8', timeout: 10_000
}).trim();
assert.equal(commit, expectedCommit, 'Unexpected upstream commit');
const sources = new Map();
for (const [relative, expected] of Object.entries(expectedHashes)) {
  const bytes = await fs.readFile(path.join(checkout, relative));
  assert.equal(createHash('sha256').update(bytes).digest('hex'), expected, `Changed upstream file: ${relative}`);
  sources.set(relative, bytes.toString('utf8'));
}

const scratch = await fs.mkdtemp(path.join(os.tmpdir(), 'devicebridge-winreach-probe-'));
const require = createRequire(import.meta.url);
const cp = require('node:child_process');
const originalSpawn = cp.spawn;
const children = [];
const managers = [];

// No shell process is created: source modules receive only this in-memory transport.
cp.spawn = () => {
  const child = new EventEmitter();
  child.stdout = new EventEmitter();
  child.stderr = new EventEmitter();
  child.writes = [];
  child.stdin = { write(data) { child.writes.push(data); return true; } };
  child.kill = () => { child.killed = true; return true; };
  children.push(child);
  return child;
};
syncBuiltinESMExports();

try {
  await fs.writeFile(path.join(scratch, 'package.json'), '{"type":"module"}\n');
  for (const name of ['session', 'shell', 'output', 'types']) {
    const source = sources.get(`src/powershell/${name}.ts`);
    await fs.writeFile(path.join(scratch, `${name}.js`), stripTypeScriptTypes(source, { mode: 'transform' }));
  }
  const { PowerShellSessionManager } = await import(pathToFileURL(path.join(scratch, 'session.js')));
  const runtime = { defaultCwd: scratch, defaultTimeoutMs: 1000, maxOutputBytes: 1024 };
  const fixture = () => {
    const manager = new PowerShellSessionManager(runtime);
    managers.push(manager);
    return { manager, session: manager.open(), child: children.at(-1) };
  };
  const markerOf = child => Buffer.from(child.writes.at(-1).trim(), 'base64')
    .toString().match(/__WINREACH_END_[a-f0-9_]+__/)[0];

  const capped = fixture();
  const cappedPending = capped.manager.send(capped.session.sessionId, {
    command: 'synthetic command', maxOutputBytes: 4
  });
  capped.child.stdout.emit('data', Buffer.from(`abcdefghij${markerOf(capped.child)}:exit=0\n`));
  const cappedResult = await cappedPending;
  assert.equal(cappedResult.stdout, 'abcdefghij');
  assert.equal(cappedResult.truncated, false);
  capped.manager.closeAll();

  const control = fixture();
  const controlPending = control.manager.send(control.session.sessionId, { command: 'synthetic failure' });
  control.child.stdout.emit('data', Buffer.from(`output${markerOf(control.child)}:exit=7\n`));
  const controlResult = await controlPending;
  assert.equal(controlResult.exitCode, 7);
  control.manager.closeAll();

  const fragmented = fixture();
  const fragmentedPending = fragmented.manager.send(fragmented.session.sessionId, { command: 'synthetic failure' });
  fragmented.child.stdout.emit('data', Buffer.from(`output${markerOf(fragmented.child)}`));
  fragmented.child.stdout.emit('data', Buffer.from(':exit=7\n'));
  const fragmentedResult = await fragmentedPending;
  assert.equal(fragmentedResult.exitCode, 0);
  fragmented.manager.closeAll();

  console.log(JSON.stringify({
    upstream: 'GhouI/winreach-mcp', upstreamCommit: commit,
    environment: { node: process.version, platform: process.platform, arch: process.arch },
    verifiedSourceSha256: expectedHashes,
    scope: 'Pinned upstream source after TypeScript erasure; mocked child transport; no PowerShell, Windows, HTTP endpoint or customer-device execution.',
    behavioralAssertionsPassed: 4,
    controlCompleteMarkerExit: controlResult.exitCode,
    findings: [
      { case: 'per-call-output-cap', requestedMaxOutputBytes: 4,
        returnedBytes: Buffer.byteLength(cappedResult.stdout), truncated: cappedResult.truncated },
      { case: 'fragmented-exit-marker', syntheticExit: 7, reportedExit: fragmentedResult.exitCode }
    ]
  }, null, 2));
} finally {
  for (const manager of managers) manager.closeAll();
  cp.spawn = originalSpawn;
  syncBuiltinESMExports();
  await fs.rm(scratch, { recursive: true, force: true });
}
