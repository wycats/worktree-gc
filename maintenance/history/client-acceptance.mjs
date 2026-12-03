// Disposable real-worker acceptance for a separately bundled client. Invoke with
// the deployment's existing Node/Electron runtime; no live profile is opened.
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtemp, realpath, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [client, worker, captureWorker, archiveParent] = process.argv.slice(2);
assert(client && worker && captureWorker && archiveParent,
  'Usage: client-acceptance CLIENT WORKER CAPTURE_WORKER ARCHIVE_PARENT');
const { createNativeSQLiteStorage, readDirectoryVolumeIdentity } = await import(pathToFileURL(resolve(client)));
const root = await realpath(await mkdtemp(join(tmpdir(), 'maintenance-client-')));
const cold = await realpath(await mkdtemp(join(archiveParent, 'maintenance-client-')));
const context = { globalStorageUri: { scheme: 'file', authority: '', fsPath: join(root, 'global') },
  extensionPath: root, extension: { id: 'wycats.vscode-vercel' } };
const capture = createNativeSQLiteStorage(context, { workerUrl: pathToFileURL(resolve(captureWorker)) });
const maintenance = createNativeSQLiteStorage(context, { workerUrl: pathToFileURL(resolve(worker)) });
const bundle = {
  version: 1, imports: [], importsComplete: true,
  snapshot: { version: 1, complete: true, issues: [], conversationId: { state: 'absent' }, messages: [] },
  effectiveConfiguration: { model: 'synthetic', maxOutputTokens: 32, supportsTools: false, imageMimeTypes: [] },
  translation: { ok: true, body: { model: 'synthetic', max_output_tokens: 32, input: [] } },
};
try {
  assert(readDirectoryVolumeIdentity(cold)?.volumeUuid);
  const session = await capture.openProviderSession();
  const archivedId = randomUUID(), activeId = randomUUID();
  await session.beginRequestCommitted(randomUUID(), archivedId, bundle);
  await session.finalizeRequest(archivedId, randomUUID());
  const { history } = await maintenance.hostStorage.connect();
  const original = await history.readLocationBudgets();
  const limited = await history.setLocationBudget({ expectedRevision: original.revision,
    role: 'archive', maxAllocatedBytes: 65536 });
  const publish = () => maintenance.archives.archiveClosedRequests({ requestIds: [archivedId], directory: cold,
    maxGrowthBytes: 4 * 1024 ** 2, evidenceRetirement: 'inline', valueRetirement: 'deferred' });
  await assert.rejects(publish, { code: 'footprint_limit' });
  const expanded = await history.setLocationBudget({ expectedRevision: limited.revision,
    role: 'archive', maxAllocatedBytes: 64 * 1024 ** 2 });
  await assert.rejects(() => history.setLocationBudget({ expectedRevision: limited.revision,
    role: 'archive', maxAllocatedBytes: 32 * 1024 ** 2 }), { code: 'conflict' });
  assert.equal(expanded.workingBytes, original.workingBytes);
  assert.equal(expanded.captureBytes, original.captureBytes);
  const locators = await publish();
  // The fresh fixture enters concurrent-archive format before opening its
  // active request. Existing format-16 production stores need no such upgrade.
  await session.beginRequestCommitted(randomUUID(), activeId, bundle);
  assert.deepEqual(await publish(), locators, 'Pending publication must be replayable');
  const inspect = id => maintenance.inspection.inspectSavedRequest({ requestId: id, maxAttempts: 8, maxReadBytes: 4 * 1024 ** 2 });
  assert.equal((await inspect(archivedId)).location, 'archive');
  assert.deepEqual((await inspect(archivedId)).request.bundle, bundle);
  assert.deepEqual((await inspect(activeId)).request.bundle, bundle);
  await maintenance.reclamation.collectUnreferencedValues({ afterId: 0, maxRows: 4096, maxBytes: 8 * 1024 ** 2 });
  await maintenance.archives.restoreArchivedRequest(archivedId);
  assert.equal((await inspect(archivedId)).location, 'working');
  assert.deepEqual((await inspect(archivedId)).request.bundle, bundle);
  await session.finalizeRequest(activeId, randomUUID());
  assert.deepEqual(await history.integrity(), { integrity: 'ok', foreignKeys: 0 });
  console.log(JSON.stringify({ status: 'passed', client, worker, captureWorker,
    checks: ['independent bundled import', 'native volume identity', 'old capture worker coexistence',
      'archive quota refusal', 'revision-checked quota increase', 'stale revision refusal',
      'unchanged working/capture policy', 'pending publication replay', 'active request readback',
      'archive readback and restoration', 'database integrity'], at: new Date().toISOString() }));
} finally {
  await maintenance.closeAfterDrain(Promise.resolve());
  await capture.closeAfterDrain(Promise.resolve());
  for (const path of [root, cold]) {
    assert(path.split('/').at(-1).startsWith('maintenance-client-'));
    await rm(path, { recursive: true });
  }
}
