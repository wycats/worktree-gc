import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import test from 'node:test';
import { qualifiedMaintenanceWorker } from './qualified-worker.mjs';

const digest = data => createHash('sha256').update(data).digest('hex');
function fixture(run) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'maintenance-worker-')));
  const worker = join(root, 'worker.cjs'), native = join(root, 'profile-lock.darwin-arm64.node');
  const path = join(root, 'qualification.json');
  const capture = { workerSha256: digest('capture'), nativeSha256: digest('native'), nativeLoaderSha256: digest('loader'), schemaFingerprint: digest('schema') };
  const receipt = { status: 'qualified', schemaVersion: 16, schemaFingerprint: capture.schemaFingerprint,
    compatibleCaptureWorkerSha256: capture.workerSha256, nativeSha256: capture.nativeSha256,
    nativeLoaderSha256: capture.nativeLoaderSha256,
    workerPath: worker, workerSha256: digest('maintenance'), sourceCommit: 'a'.repeat(40) };
  const save = () => writeFileSync(path, JSON.stringify(receipt), { mode: 0o600 });
  writeFileSync(worker, 'maintenance'); writeFileSync(native, 'native'); writeFileSync(join(root,'native.cjs'), 'loader'); save();
  try { run({ root, worker, native, path, capture, receipt, save }); }
  finally { rmSync(root, { recursive: true }); }
}

test('a qualified separate worker binds capture, schema, native locks and immutable files', () => fixture(f => {
  const selected = qualifiedMaintenanceWorker(f.path, f.capture);
  assert.equal(selected.workerPath, f.worker);
  selected.assertCurrent();
  writeFileSync(f.worker, 'changed worker');
  assert.throws(() => selected.assertCurrent(), /changed/);
}));

test('a bundled host client binds exact source and bytes independently of development dependencies', () => fixture(f => {
  const client = join(f.root, 'host-client.mjs');
  writeFileSync(client, 'client');
  f.capture.sourceHead = 'b'.repeat(40);
  f.capture.sourceDiffSha256 = digest('source changes');
  f.receipt.hostClient = { path: client, sha256: digest('client'),
    sourceHead: f.capture.sourceHead, sourceDiffSha256: f.capture.sourceDiffSha256 };
  f.save();
  const selected = qualifiedMaintenanceWorker(f.path, f.capture);
  assert.equal(selected.hostClientPath, client);
  selected.assertCurrent();
  assert.throws(() => qualifiedMaintenanceWorker(f.path, { ...f.capture, sourceHead: 'c'.repeat(40) }), /source revision/);
  assert.throws(() => qualifiedMaintenanceWorker(f.path, { ...f.capture, sourceDiffSha256: digest('other') }), /source changes/);
  writeFileSync(client, 'changed client');
  assert.throws(() => selected.assertCurrent(), /changed/);
  assert.throws(() => qualifiedMaintenanceWorker(f.path, f.capture));
}));

test('only explicitly qualified workers opt in to bounded collection batches', () => fixture(f => {
  assert.equal(qualifiedMaintenanceWorker(f.path, f.capture).valueCollection, undefined);
  f.receipt.valueCollection = { maxSlices: 16, maxDurationMs: 250 }; f.save();
  assert.deepEqual(qualifiedMaintenanceWorker(f.path, f.capture).valueCollection, f.receipt.valueCollection);
  f.receipt.valueCollection.maxSlices = 64; f.save();
  assert.throws(() => qualifiedMaintenanceWorker(f.path, f.capture), /Unqualified value/);
}));

test('refuses wrong capture, schema, native library and incomplete qualification', () => {
  for (const key of ['compatibleCaptureWorkerSha256', 'schemaFingerprint', 'nativeSha256', 'nativeLoaderSha256', 'status']) fixture(f => {
    f.receipt[key] = 'wrong'; f.save();
    assert.throws(() => qualifiedMaintenanceWorker(f.path, f.capture));
  });
  fixture(f => { writeFileSync(f.native, 'changed native'); assert.throws(() => qualifiedMaintenanceWorker(f.path, f.capture)); });
  fixture(f => { writeFileSync(join(f.root,'native.cjs'), 'changed loader'); assert.throws(() => qualifiedMaintenanceWorker(f.path, f.capture)); });
});

test('refuses alternate native-loader selection without changing the environment', () => fixture(f => {
  for (const [key, value] of [['NAPI_RS_NATIVE_LIBRARY_PATH', 'other'], ['NAPI_RS_FORCE_WASI', 'true'],
    ['NAPI_RS_FORCE_WASI', 'error'], ['NAPI_RS_WASI_FLAVOR', 'wasm32-wasi']]) {
    assert.throws(() => qualifiedMaintenanceWorker(f.path, f.capture, { [key]: value }), /Alternate native/);
  }
  qualifiedMaintenanceWorker(f.path, f.capture, { NAPI_RS_FORCE_WASI: 'false' }).assertCurrent();
}));

test('refuses a universal binding added after qualification without loading it', () => {
  for (const packaged of [false, true]) fixture(f => {
    const selected = qualifiedMaintenanceWorker(f.path, f.capture);
    const path = packaged ? join(f.root, 'node_modules/@workspace/profile-lock-darwin-universal/index.node')
      : join(f.root, 'profile-lock.darwin-universal.node');
    if (packaged) mkdirSync(join(f.root, 'node_modules/@workspace/profile-lock-darwin-universal'), { recursive: true });
    writeFileSync(path, 'not a real native library: resolution must not execute it');
    assert.throws(() => selected.assertCurrent(), /Unqualified universal/);
    assert.throws(() => qualifiedMaintenanceWorker(f.path, f.capture), /Unqualified universal/);
  });
});

test('refuses nonprivate and redirected qualification, and detects replacement after selection', () => fixture(f => {
  chmodSync(f.path, 0o644);
  assert.throws(() => qualifiedMaintenanceWorker(f.path, f.capture), /private/);
  chmodSync(f.path, 0o600);
  symlinkSync(f.path, join(f.root, 'alias.json'));
  assert.throws(() => qualifiedMaintenanceWorker(join(f.root, 'alias.json'), f.capture), /canonical/);
  const selected = qualifiedMaintenanceWorker(f.path, f.capture);
  f.receipt.sourceCommit = 'b'.repeat(40); f.save();
  assert.throws(() => selected.assertCurrent(), /changed/);
}));
