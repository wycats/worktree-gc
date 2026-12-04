// Real qualified worker/SQLite with only statfs free-byte observations varied
// inside disposable worker threads. Never fills a disk or opens a live profile.
import assert from 'node:assert/strict';
import { randomUUID, createHash } from 'node:crypto';
import { mkdtemp, realpath, readFile, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const [client, worker, archiveParent] = process.argv.slice(2).map(path => resolve(path));
assert(client && worker && archiveParent, 'Usage: free-space-acceptance CLIENT WORKER ARCHIVE_PARENT');
const { createNativeSQLiteStorage } = await import(pathToFileURL(client));
const root = await realpath(await mkdtemp(join(tmpdir(), 'maintenance-space-')));
const cold = await realpath(await mkdtemp(join(archiveParent, 'maintenance-space-')));
const observation = join(root, 'free-bytes.json'), wrapped = join(root, 'observed-worker.mjs');
const MiB = 1024 ** 2, GiB = 1024 ** 3;
const hash = async file => createHash('sha256').update(await readFile(file)).digest('hex');
const originalHash = await hash(worker);
await writeFile(observation, JSON.stringify(GiB));
await writeFile(wrapped, `
import fs from 'node:fs';
import { syncBuiltinESMExports } from 'node:module';
const original = fs.statfsSync;
const roots = ${JSON.stringify([root, cold])};
fs.statfsSync = function(path, options) {
  const result = original(path, options);
  if (roots.some(root => String(path) === root || String(path).startsWith(root + '/'))) {
    const bytes = JSON.parse(fs.readFileSync(${JSON.stringify(observation)}, 'utf8'));
    result.bavail = typeof result.bsize === 'bigint'
      ? BigInt(bytes) / result.bsize : Math.floor(bytes / result.bsize);
  }
  return result;
};
syncBuiltinESMExports();
await import(${JSON.stringify(pathToFileURL(worker).href)});
`);
const context = { globalStorageUri: { scheme: 'file', authority: '', fsPath: join(root, 'global') },
  extensionPath: root, extension: { id: 'wycats.vscode-vercel' } };
const storage = createNativeSQLiteStorage(context, { workerUrl: pathToFileURL(wrapped) });
const bundle = text => ({
  version: 1, imports: [], importsComplete: true,
  snapshot: { version: 1, complete: true, issues: [], conversationId: { state: 'absent' }, messages: [] },
  effectiveConfiguration: { model: 'synthetic', maxOutputTokens: 32, supportsTools: false, imageMimeTypes: [] },
  translation: { ok: true, body: { model: 'synthetic', max_output_tokens: 32,
    input: [{ role: 'user', content: [{ type: 'input_text', text }] }] } },
});
try {
  const session = await storage.openProviderSession();
  const closed = randomUUID(), active = randomUUID();
  await session.beginRequestCommitted(randomUUID(), closed, bundle('x'.repeat(MiB)));
  await session.finalizeRequest(closed, randomUUID());
  const { history } = await storage.hostStorage.connect();
  const policy = await history.readLocationBudgets();
  await history.setLocationBudget({ expectedRevision: policy.revision, role: 'archive', maxAllocatedBytes: 64 * MiB });
  const publish = () => storage.archives.archiveClosedRequests({ requestIds: [closed], directory: cold,
    maxGrowthBytes: 4 * MiB, evidenceRetirement: 'inline', valueRetirement: 'deferred' });
  await writeFile(observation, '0');
  await assert.rejects(publish, { code: 'free_space_limit' });
  await writeFile(observation, JSON.stringify(GiB));
  await publish();
  await session.beginRequestCommitted(randomUUID(), active, bundle('live response remains protected'));
  const before = await storage.reclamation.readCapacity();
  assert.equal(before.footprint.freeBytes, GiB);
  assert(before.activeResponseBytes > 0);
  const inspect = async id => {
    const { observedAt, ...saved } = await storage.inspection.inspectSavedRequest({
      requestId: id, maxAttempts: 8, maxReadBytes: 4 * MiB,
    });
    assert(Number.isSafeInteger(observedAt));
    return saved;
  };
  const retained = await inspect(active);
  await writeFile(observation, '0');
  const collect = afterId => storage.reclamation.collectUnreferencedValues({ afterId, maxRows: 4096,
    maxBytes: 8 * MiB, maxSlices: 16, maxDurationMs: 250 });
  await assert.rejects(() => collect(0), { code: 'free_space_limit' });
  await assert.rejects(() => storage.reclamation.reclaimWorkingPages({ maxPages: 256 }), { code: 'free_space_limit' });
  assert.deepEqual(await inspect(active), retained);
  await writeFile(observation, JSON.stringify(GiB));
  let cursor = 0, deletedBytes = 0, pagesRemoved = 0, done = false;
  for (let i = 0; i < 64 && !done; i++) {
    const result = await collect(cursor);
    cursor = result.nextAfterId; done = result.done; deletedBytes += result.deletedBytes;
  }
  assert(done, 'Bounded collection must finish');
  assert(deletedBytes > 0);
  for (let i = 0; i < 64; i++) {
    const result = await storage.reclamation.reclaimWorkingPages({ maxPages: 256 });
    pagesRemoved += result.pagesRemoved;
    if (result.status === 'complete' && result.after.freeListPages === 0) break;
  }
  const after = await storage.reclamation.readCapacity();
  assert(pagesRemoved > 0);
  assert(after.footprint.allocatedBytes < before.footprint.allocatedBytes);
  assert.equal(after.activeResponseBytes, before.activeResponseBytes);
  assert.deepEqual(await inspect(active), retained);
  assert.deepEqual((await inspect(closed)).request.bundle, bundle('x'.repeat(MiB)));
  await storage.archives.restoreArchivedRequest(closed);
  assert.equal((await inspect(closed)).location, 'working');
  assert.deepEqual((await inspect(closed)).request.bundle, bundle('x'.repeat(MiB)));
  await session.finalizeRequest(active, randomUUID());
  assert.deepEqual(await history.integrity(), { integrity: 'ok', foreignKeys: 0 });
  assert.equal(await hash(worker), originalHash);
  console.log(JSON.stringify({ status: 'passed', workerSha256: originalHash,
    simulatedFreeBytes: GiB, insufficientFreeBytes: 0, deletedBytes, pagesRemoved,
    workingBytesBefore: before.footprint.allocatedBytes, workingBytesAfter: after.footprint.allocatedBytes,
    activeResponseBytesPreserved: before.activeResponseBytes,
    checks: ['publication refusal/replay', 'collection and reclamation admission refusal',
      'sub-five-GiB collection and physical shrink', 'active response preservation',
      'archive restoration', 'integrity and foreign keys'], at: new Date().toISOString() }));
} finally {
  await storage.closeAfterDrain(Promise.resolve());
  for (const path of [root, cold]) {
    assert(path.split('/').at(-1).startsWith('maintenance-space-'));
    await rm(path, { recursive: true });
  }
}
