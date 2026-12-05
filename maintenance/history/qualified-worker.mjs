import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, realpathSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, isAbsolute, join, resolve } from 'node:path';

function regularFile(path, privateFile = false) {
  assert(typeof path === 'string' && isAbsolute(path) && resolve(path) === path
    && realpathSync(path) === path, 'Maintenance worker path must be canonical');
  const stat = lstatSync(path, { bigint: true });
  assert(stat.isFile() && stat.uid === BigInt(process.getuid()), 'Maintenance worker file must be owned and regular');
  if (privateFile) assert((stat.mode & 0o077n) === 0n, 'Maintenance qualification must be private');
  return [stat.dev, stat.ino, stat.size, stat.mtimeNs, stat.ctimeNs];
}

/** A separately qualified maintenance worker leaves the loaded capture worker intact.
 * The receipt binds both ends to the same store format and native lock protocol. */
export function qualifiedMaintenanceWorker(path, capture, environment = process.env) {
  const forceWasi = ['true', 'error'].includes(environment.NAPI_RS_FORCE_WASI);
  assert(!environment.NAPI_RS_NATIVE_LIBRARY_PATH && !forceWasi && !environment.NAPI_RS_WASI_FLAVOR,
    'Alternate native bindings are not qualified for this maintenance worker');
  const receiptIdentity = regularFile(path, true);
  const receipt = JSON.parse(readFileSync(path, 'utf8'));
  assert.equal(receipt.status, 'qualified');
  assert.equal(receipt.schemaVersion, 16);
  assert.equal(receipt.schemaFingerprint, capture.schemaFingerprint);
  assert.equal(receipt.compatibleCaptureWorkerSha256, capture.workerSha256);
  assert.equal(receipt.nativeSha256, capture.nativeSha256);
  assert.equal(receipt.nativeLoaderSha256, capture.nativeLoaderSha256);
  assert(/^[a-f0-9]{40}$/.test(receipt.sourceCommit), 'Invalid maintenance source revision');
  assert(/^[a-f0-9]{64}$/.test(receipt.workerSha256), 'Invalid maintenance worker digest');
  assert(/^[a-f0-9]{64}$/.test(receipt.nativeLoaderSha256), 'Invalid native loader digest');
  // This opt-in belongs to the qualified worker, not to a general schedule knob.
  // Older installed workers keep the original one-slice collection behavior.
  if (receipt.valueCollection !== undefined) assert.deepEqual(receipt.valueCollection,
    { maxSlices: 16, maxDurationMs: 250 }, 'Unqualified value collection bounds');
  const native = join(dirname(receipt.workerPath), 'profile-lock.darwin-arm64.node');
  const files = [receipt.workerPath, native, join(dirname(receipt.workerPath), 'native.cjs')];
  const expectedHashes = [receipt.workerSha256, receipt.nativeSha256, receipt.nativeLoaderSha256];
  if (receipt.hostClient !== undefined) {
    const client = receipt.hostClient;
    assert.equal(client.sourceHead, capture.sourceHead, 'Unqualified client source revision');
    assert.equal(client.sourceDiffSha256, capture.sourceDiffSha256, 'Unqualified client source changes');
    assert(/^[a-f0-9]{40}$/.test(client.sourceHead)
      && /^[a-f0-9]{64}$/.test(client.sourceDiffSha256)
      && /^[a-f0-9]{64}$/.test(client.sha256), 'Invalid client qualification');
    assert.equal(dirname(client.path), dirname(receipt.workerPath), 'Client must share the qualified native loader');
    files.push(client.path);
    expectedHashes.push(client.sha256);
  }
  const requireNative = createRequire(files[2]);
  const assertNativeSelection = () => {
    // This loader tries universal bindings before the pinned local arm64 file.
    // A new parent dependency must not silently change the locking protocol.
    for (const candidate of ['./profile-lock.darwin-universal.node', '@workspace/profile-lock-darwin-universal']) {
      try { requireNative.resolve(candidate); }
      catch (error) { if (error.code === 'MODULE_NOT_FOUND') continue; throw error; }
      throw new Error('Unqualified universal native binding is resolvable');
    }
  };
  assertNativeSelection();
  const identities = files.map(file => regularFile(file));
  for (const [index, expected] of expectedHashes.entries()) {
    assert.equal(createHash('sha256').update(readFileSync(files[index])).digest('hex'), expected);
  }
  return {
    workerPath: receipt.workerPath,
    hostClientPath: receipt.hostClient?.path,
    valueCollection: receipt.valueCollection && Object.freeze({ ...receipt.valueCollection }),
    assertCurrent() {
      assert.deepEqual(regularFile(path, true), receiptIdentity, 'Maintenance qualification changed');
      files.forEach((file, index) => assert.deepEqual(regularFile(file), identities[index], 'Maintenance worker changed'));
      assertNativeSelection();
    },
  };
}
