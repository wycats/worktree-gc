import { readDeployment } from './deployment.mjs';
import { qualifiedMaintenanceWorker } from './qualified-worker.mjs';
import assert from 'node:assert/strict';
import { createHash, randomUUID } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import {
  appendFileSync, closeSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync,
  readFileSync, realpathSync, renameSync, rmdirSync, statfsSync, unlinkSync, writeFileSync
} from 'node:fs';
import { isAbsolute, join, dirname, resolve, sep } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { setTimeout as sleep } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';

const deployment = readDeployment(process.env.FS_GC_DEPLOYMENT_FILE ?? new URL('./deployment.json', import.meta.url));
const ROOT = deployment.recovery_root;
const EVERYDAY_STORE = deployment.everyday_store;
const EVERYDAY_GLOBAL = deployment.everyday_global;
const EVERYDAY_REGISTRY = deployment.everyday_registry;
const ARCHIVE_MOUNT = deployment.archive_mount;
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

function everydayProfile(path) {
  assert(isAbsolute(path) && resolve(path) === path && realpathSync(path) === path, 'Invalid profile configuration path');
  const info = lstatSync(path);
  assert(info.isFile() && info.uid === process.getuid() && (info.mode & 0o077) === 0, 'Profile configuration must be private');
  const profile = JSON.parse(readFileSync(path, 'utf8'));
  assert.equal(profile.storeId, EVERYDAY_STORE);
  assert.equal(profile.globalStorage, EVERYDAY_GLOBAL);
  assert.equal(profile.installedManifest, EVERYDAY_REGISTRY);
  assert(Number.isSafeInteger(profile.archiveGiB) && profile.archiveGiB > 0
    && Number.isSafeInteger(profile.archiveGiB * 1024 ** 3), 'Invalid archive allowance');
  for (const key of ['schemaFingerprint', 'workerSha256', 'nativeSha256', 'sourceDiffSha256']) {
    assert(typeof profile[key] === 'string' && /^[a-f0-9]{64}$/.test(profile[key]), 'Invalid ' + key);
  }
  assert(typeof profile.sourceHead === 'string' && /^[a-f0-9]{40}$/.test(profile.sourceHead), 'Invalid source revision');
  for (const key of ['source', 'installedExtension', 'archiveDirectory']) {
    const dir = profile[key];
    assert(typeof dir === 'string' && isAbsolute(dir) && resolve(dir) === dir, 'Invalid ' + key);
  }
  assert.equal(dirname(profile.installedExtension), dirname(EVERYDAY_REGISTRY));
  assert(profile.archiveDirectory.startsWith(ARCHIVE_MOUNT + sep), 'Everyday archive must be on the qualified volume');
  assert(profile.cycleSeconds === undefined || (Number.isSafeInteger(profile.cycleSeconds)
    && profile.cycleSeconds >= 1 && profile.cycleSeconds <= 180), 'Invalid everyday cycle budget');
  assert(profile.maintenanceQualification === undefined || (typeof profile.maintenanceQualification === 'string'
    && isAbsolute(profile.maintenanceQualification)), 'Invalid maintenance qualification path');
  return profile;
}

const phase = process.argv[2] ?? 'inspect';
assert(['inspect', 'first', 'bulk', 'collect', 'reclaim', 'early-collect', 'maintain'].includes(phase), 'Unknown phase');
assert(process.argv.length <= (phase === 'maintain' ? 4 : 3), 'Unexpected arguments');
const profilePath = process.argv[3];
const everyday = profilePath === undefined ? undefined : everydayProfile(profilePath);
const everydayRoot = everyday && dirname(profilePath);
const SOURCE = everyday?.source ?? deployment.source;
const INSTALLED = everyday?.installedExtension
  ?? deployment.planning_installed;
const GLOBAL = everyday?.globalStorage ?? deployment.planning_global;
const DATABASE = join(GLOBAL, 'store/sqlite-v1/history.sqlite');
const COLD = everyday?.archiveDirectory ?? deployment.planning_archive;
const STORE = everyday?.storeId ?? deployment.planning_store;
const VOLUME = deployment.archive_uuid.toLowerCase();
const CANDIDATE_HASH = deployment.candidate_hash;
const GiB = 1024 ** 3, MiB = 1024 ** 2;
// A maintenance batch remains pending until each request’s bounded evidence
// cleanup finishes. Drain all pending IDs before any pre-batch driver rollback.
const MAINTENANCE_WAVE_SIZE = 512;
const MAINTENANCE_BATCH_SIZE = 16;
const MAINTENANCE_EVIDENCE_YIELD_MS = 25;
function maintenanceBudgetSeconds(workingBytes, explicitSeconds) {
  return explicitSeconds ?? (workingBytes > 4 * GiB ? 600 : 180);
}
const maintaining = process.argv[2] === 'maintain';
const CHECKPOINT = everydayRoot ? join(everydayRoot, 'checkpoint.json')
  : (maintaining ? join(deployment.history_root, 'checkpoint.json') : join(ROOT, 'capture-archive-job.json'));
const LOCK = join(everydayRoot ?? ROOT, 'capture-archive-job.lock');
const EVENTS = everydayRoot ? join(everydayRoot, 'events.jsonl')
  : (maintaining ? join(deployment.history_root, 'events.jsonl') : join(ROOT, 'capture-archive-events.jsonl'));
const CAPTURE_BYTES = everyday ? null : 64 * GiB;
const ARCHIVE_BYTES = (everyday?.archiveGiB ?? 96) * GiB;

// The immutable ID file is separate from the small per-operation checkpoint.
let ids = [];
let orderedFileHash;
if (!everyday) {
  const frozenBytes = readFileSync(join(ROOT, 'frozen-archive-candidates.json'));
  const frozen = JSON.parse(frozenBytes);
  ids = frozen.candidates.map(row => row.request_id);
  assert.equal(ids.length, deployment.candidate_count);
  assert.equal(new Set(ids).size, ids.length);
  assert.equal(sha256([...ids].sort().join('\n')), CANDIDATE_HASH);
  orderedFileHash = sha256(frozenBytes);
}
const startedAt = Date.now();
let deadline = startedAt + (maintaining ? (everyday?.cycleSeconds ?? 180) : 5400) * 1000;
let stopReason;
let lastRuntimeCheck = 0;
let identityDatabase;
let workerIdentity;
let onlineQualification;
let maintenanceQualification;
let maintenanceIdentity;
let everydayRuntime;
for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, () => { stopReason = signal; });

function validateEverydaySource() {
  assert.equal(realpathSync(SOURCE), SOURCE);
  const git = (...args) => execFileSync('/usr/bin/git', ['-c', 'color.ui=false', '-C', SOURCE, ...args], {
    env: { ...process.env, GIT_OPTIONAL_LOCKS: '0' }, maxBuffer: 8 * MiB,
  });
  assert.equal(git('rev-parse', 'HEAD').toString().trim(), everyday.sourceHead);
  assert.equal(sha256(git('diff', '--binary', '--no-ext-diff', '--no-textconv', 'HEAD', '--')), everyday.sourceDiffSha256);
  assert.equal(git('ls-files', '--others', '--exclude-standard').length, 0, 'Untracked source must be qualified');
}

function fileIdentity(path) {
  const stat = lstatSync(path, { bigint: true });
  assert(stat.isFile(), 'Expected a regular file');
  return [stat.dev, stat.ino, stat.size, stat.mtimeNs, stat.ctimeNs];
}

function assertEverydayRuntime() {
  const registry = JSON.parse(readFileSync(everyday.installedManifest, 'utf8'));
  const entries = registry.filter(entry => entry.identifier?.id?.toLowerCase() === 'wycats.vscode-vercel');
  assert.equal(entries.length, 1, 'Expected one active everyday extension');
  assert.equal(entries[0].location?.scheme, 'file');
  assert.equal(entries[0].location?.path, INSTALLED, 'Everyday extension is not the qualified active installation');

  const worker = join(INSTALLED, 'dist/storage-history-worker.cjs');
  const native = join(INSTALLED, 'dist/profile-lock.darwin-arm64.node');
  const loader = join(INSTALLED, 'dist/native.cjs');
  const installed = [fileIdentity(worker), fileIdentity(native), fileIdentity(loader)];
  const database = fileIdentity(DATABASE).slice(0, 2);
  if (!everydayRuntime) {
    assert.equal(realpathSync(INSTALLED), INSTALLED);
    assert.equal(realpathSync(GLOBAL), GLOBAL);
    assert.equal(realpathSync(COLD), COLD);
    assert.equal(sha256(readFileSync(worker)), everyday.workerSha256);
    assert.equal(sha256(readFileSync(native)), everyday.nativeSha256);
    identityDatabase = new DatabaseSync(DATABASE, { readOnly: true });
    identityDatabase.exec('PRAGMA busy_timeout=1000');
    everydayRuntime = { installed, database };
    maintenanceQualification = everyday.maintenanceQualification
      ? qualifiedMaintenanceWorker(everyday.maintenanceQualification,
        { ...everyday, nativeLoaderSha256: sha256(readFileSync(loader)) })
      : { workerPath: worker };
    // A pinned client is a release artifact, independent of development caches.
    // Legacy qualifications still require their exact source checkout.
    if (!maintenanceQualification.hostClientPath) validateEverydaySource();
  }
  maintenanceQualification.assertCurrent?.();
  assert.deepEqual(installed, everydayRuntime.installed, 'Qualified everyday runtime changed');
  assert.deepEqual(database, everydayRuntime.database, 'Everyday database was replaced');
  const meta = identityDatabase.prepare('SELECT schema_version,schema_fingerprint,store_id FROM history_store_meta WHERE singleton=1').get();
  assert.equal(meta.store_id, STORE);
  assert.equal(meta.schema_version, 16);
  assert.equal(meta.schema_fingerprint, everyday.schemaFingerprint);
  const budgets = identityDatabase.prepare(
    'SELECT working_bytes,capture_bytes,archive_bytes FROM history_capacity_policy WHERE singleton=1').get();
  assert.equal(budgets.working_bytes, 4 * GiB);
  assert.equal(budgets.capture_bytes, CAPTURE_BYTES);
  assert.equal(budgets.archive_bytes, ARCHIVE_BYTES);
}

function assertOnlineRuntime() {
  if (everyday) return assertEverydayRuntime();

  const worker = join(INSTALLED, 'dist/storage-history-worker.cjs');
  if (!onlineQualification) {
    onlineQualification = JSON.parse(readFileSync(join(ROOT, 'online-runtime-qualification.json'), 'utf8'));
    assert.equal(onlineQualification.status, 'online-archival-qualified');
    assert.equal(onlineQualification.sourceCommit, deployment.capture_source_head);
    assert.equal(onlineQualification.installedExtension, INSTALLED);
    assert.equal(onlineQualification.storeId, STORE);
    assert.equal(createHash('sha256').update(readFileSync(worker)).digest('hex'), onlineQualification.workerSha256);
    workerIdentity = lstatSync(worker, { bigint: true });
    identityDatabase = new DatabaseSync(DATABASE, { readOnly: true });
    maintenanceQualification = JSON.parse(readFileSync((maintaining ? join(deployment.history_root, 'qualified-worker.json') : join(ROOT, 'qualified-value-maintenance-worker.json')), 'utf8'));
    assert.equal(maintenanceQualification.status, 'qualified');
    assert.equal(maintenanceQualification.sourceCommit, deployment.source_head);
    assert.equal(maintenanceQualification.compatibleCaptureWorkerSha256, onlineQualification.workerSha256);
    assert.equal(maintenanceQualification.schemaFingerprint, onlineQualification.schemaFingerprint);
    assert.equal(createHash('sha256').update(readFileSync(maintenanceQualification.workerPath)).digest('hex'), maintenanceQualification.workerSha256);
    assert.equal(createHash('sha256').update(readFileSync(join(dirname(maintenanceQualification.workerPath),'profile-lock.darwin-arm64.node'))).digest('hex'),maintenanceQualification.nativeSha256);
    maintenanceIdentity = lstatSync(maintenanceQualification.workerPath, { bigint: true });
  }
  const present = lstatSync(worker, { bigint: true });
  assert.equal(present.dev, workerIdentity.dev);
  assert.equal(present.ino, workerIdentity.ino);
  assert.equal(present.size, workerIdentity.size);
  assert.equal(present.mtimeNs, workerIdentity.mtimeNs);
  const maintenance = lstatSync(maintenanceQualification.workerPath, { bigint: true });
  assert.equal(maintenance.dev, maintenanceIdentity.dev);
  assert.equal(maintenance.ino, maintenanceIdentity.ino);
  assert.equal(maintenance.size, maintenanceIdentity.size);
  assert.equal(maintenance.mtimeNs, maintenanceIdentity.mtimeNs);
  const meta = identityDatabase.prepare('SELECT schema_version,schema_fingerprint,store_id FROM history_store_meta WHERE singleton=1').get();
  assert.equal(meta.store_id, STORE);
  assert.equal(meta.schema_version, 16);
  assert.equal(meta.schema_fingerprint, onlineQualification.schemaFingerprint);
}

function event(kind, fields = {}) {
  appendFileSync(EVENTS, JSON.stringify({ at: new Date().toISOString(), kind, ...fields }) + '\n', { mode: 0o600 });
}

function freeBytes(path) {
  const fs = statfsSync(path, { bigint: true });
  return Number(fs.bavail * fs.bsize);
}

function guard() {
  // Online mutation requires the exact qualified worker and protocol. A profile
  // being open is expected; stale runtimes and later schema changes stop the job.
  if (!stopReason && Date.now() - lastRuntimeCheck >= 1000) {
    lastRuntimeCheck = Date.now();
    assertOnlineRuntime();
  }
  if (!stopReason && Date.now() >= deadline) stopReason = maintaining ? 'cycle-budget' : 'bounded-run-review';
  if (!stopReason && process.memoryUsage().rss > GiB) stopReason = 'RSS-limit';
  // The qualified worker admits each mutation against fresh free space,
  // journal scratch, pending archive promises and active response credits.
  // A blanket internal floor would also forbid the operations that free space.
  if (!stopReason && freeBytes(deployment.physical_ssd) < 2 * GiB) stopReason = 'physical-SSD-free-space';
  return !stopReason;
}

function compactCapacity(capacity) {
  const f = capacity.footprint;
  return {
    measuredAt: f.measuredAt, allocatedBytes: f.allocatedBytes, logicalBytes: f.logicalBytes,
    pageSize: f.pageSize, pageCount: f.pageCount, freeListPages: f.freeListPages,
    internalFreeBytes: freeBytes(GLOBAL), physicalSsdFreeBytes: freeBytes(deployment.physical_ssd),
    archives: f.archives.map(a => ({ filePath: a.filePath, state: a.state,
      allocatedBytes: a.state === 'available' ? a.allocatedBytes : null })),
  };
}

function validatePendingRequests(pendingIds, maxRequests) {
  assert(Array.isArray(pendingIds) && pendingIds.length <= maxRequests
    && new Set(pendingIds).size === pendingIds.length
    && pendingIds.every(id => typeof id === 'string'
      && /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(id)),
  'Invalid pending request receipt');
}

const seed = existsSync(CHECKPOINT) ? JSON.parse(readFileSync(CHECKPOINT, 'utf8')) : undefined;
const initialState = {
  version: 1, storeId: STORE, ...(everyday ? {} : { candidateHash: CANDIDATE_HASH, orderedFileHash }),
  nextIndex: 0, pendingIds: [], skipped: [], valueCursor: 0, valuesDone: false,
  archived: 0, batches: 0, collectedRows: 0, collectedBytes: 0, reclaimedPages: 0,
  status: 'prepared', phase: 'inspect',
};
let state = everyday ? { ...initialState, ...seed } : (seed ?? initialState);
assert.equal(state.storeId, STORE);
if (everyday) {
  assert.equal(state.version, 1);
  validatePendingRequests(state.pendingIds, maintaining ? MAINTENANCE_BATCH_SIZE : 1);
} else {
  assert.equal(state.candidateHash, CANDIDATE_HASH);
  assert.equal(state.orderedFileHash, orderedFileHash, 'Frozen candidate order changed');
  assert(Number.isSafeInteger(state.nextIndex) && state.nextIndex >= 0 && state.nextIndex <= ids.length);
}
if (maintaining) {
  validatePendingRequests(state.pendingIds, MAINTENANCE_BATCH_SIZE);
  if (state.status === 'prepared') state.valuesDone = true;
  ids = state.pendingIds;
  state.nextIndex = 0;
} else {
  assert.deepEqual(state.pendingIds, ids.slice(state.nextIndex, state.nextIndex + state.pendingIds.length));
}

const checkpointTimings = { calls: 0, wallMs: 0, cpuMs: 0, maxMs: 0 };
function checkpoint(fields = {}) {
  const began = performance.now(), cpu = process.cpuUsage();
  try {
    Object.assign(state, fields, { updatedAt: new Date().toISOString() });
    const temporary = `${CHECKPOINT}.${process.pid}.tmp`;
    const fd = openSync(temporary, 'wx', 0o600);
    try {
      writeFileSync(fd, JSON.stringify(state, null, 2) + '\n');
      fsyncSync(fd);
    } finally { closeSync(fd); }
    renameSync(temporary, CHECKPOINT);
    const directory = openSync(dirname(CHECKPOINT), 'r');
    try { fsyncSync(directory); } finally { closeSync(directory); }
  } finally {
    const elapsedMs = performance.now() - began, usage = process.cpuUsage(cpu);
    checkpointTimings.calls++;
    checkpointTimings.wallMs += elapsedMs;
    checkpointTimings.cpuMs += (usage.user + usage.system) / 1000;
    checkpointTimings.maxMs = Math.max(checkpointTimings.maxMs, elapsedMs);
  }
}

// These callers either read, roll back admission failures, or replay the same
// idempotent publication. Never retry identity, corruption or uncertain outcomes.
const operationTimings = {};
async function retryBusy(work, operation = 'unspecified', retryMeasurement = false) {
  for (let attempt = 0; ; attempt++) {
    const began = performance.now(), cpu = process.cpuUsage();
    try { return await work(); }
    catch (error) {
      error.operation = operation;
      const measurement = error.code === 'measurement_failed' && retryMeasurement;
      if ((!measurement && error.code !== 'busy') || attempt >= (measurement ? 2 : 3)
        || stopReason || !guard()) throw error;
      if (measurement) {
        state.measurementRetries = (state.measurementRetries ?? 0) + 1;
        event('measurement-retry', { operation, attempt: attempt + 1 });
      }
      await sleep((measurement ? 250 : 100) * 2 ** attempt);
    } finally {
      const elapsedMs = performance.now() - began, usage = process.cpuUsage(cpu);
      const row = operationTimings[operation] ??= {calls:0,wallMs:0,cpuMs:0,maxMs:0};
      row.calls++; row.wallMs += elapsedMs; row.cpuMs += (usage.user+usage.system)/1000; row.maxMs=Math.max(row.maxMs,elapsedMs);
      if(elapsedMs>1000) event('operation-time',{operation,elapsedMs:Math.round(elapsedMs),cpuMs:Math.round((usage.user+usage.system)/1000)});
    }
  }
}

let service;
async function capacity() {
  return compactCapacity(await retryBusy(() => service.reclamation.readCapacity(), 'read-capacity', true));
}

async function policy(allowArchiveSelection) {
  const configuration = everyday ? await service.archiveSelection.read()
    : await service.storageUse.readArchiveConfiguration();
  assert.equal(configuration, undefined,
    'Keep automatic eager maintenance off until bulk retirement finishes');
  let p = await service.archives.readLocationBudgets();
  assert.equal(p.storeId, STORE);
  assert.equal(p.workingBytes, 4 * GiB);
  assert.equal(p.captureBytes, CAPTURE_BYTES);
  if (p.archiveBytes === null && allowArchiveSelection) {
    await service.storageUse.setBudget({ expectedStoreId: STORE, expectedRevision: p.revision,
      role: 'archive', maxAllocatedBytes: ARCHIVE_BYTES });
    p = await service.archives.readLocationBudgets();
    assert.equal(p.workingBytes, 4 * GiB);
    assert.equal(p.captureBytes, CAPTURE_BYTES);
  }
  if (phase !== 'inspect') assert.equal(p.archiveBytes, ARCHIVE_BYTES, 'Unexpected archive policy');
  if (everyday) {
    const known = await capacity();
    assert(known.archives.every(archive => archive.filePath === join(COLD, STORE + '.vvhistory')
      && archive.state === 'available'), 'Unexpected everyday archive destination');
  }
  return p;
}

async function reclaim(maxSlices) {
  for (let index = 0; index < maxSlices && guard(); index++) {
    const result = await retryBusy(() => service.reclamation.reclaimWorkingPages({ maxPages: 256 }), 'reclaim-pages', true);
    state.reclaimedPages += result.pagesRemoved;
    if (result.status === 'unsupported') throw new Error('Qualified page reclamation became unsupported');
    if (result.status === 'complete' && result.after.freeListPages === 0) break;
    // Release the writer between slices so capture gets a chance to acquire it.
    await sleep(25);
  }
}

async function collectValuePage() {
  let result;
  try {
    result = await retryBusy(() => service.reclamation.collectUnreferencedValues({
      afterId: state.valueCursor, maxRows: 4096, maxBytes: 8 * MiB,
      ...maintenanceQualification?.valueCollection,
    }), 'collect-values', true);
  } catch (error) {
    if (error.code !== 'limit') throw error;
    // Native values can individually reach16MiB. Keep the normal WAL batch
    // small, but permit one such value without skipping it or stalling forever.
    result = await retryBusy(() => service.reclamation.collectUnreferencedValues({
      afterId: state.valueCursor, maxRows: 1, maxBytes: 32 * MiB, maxSlices: 1,
    }), 'collect-large-value', true);
  }
  state.collectionPages = (state.collectionPages ?? 0) + 1;
  state.collectedRows += result.deletedRows;
  state.collectedBytes += result.deletedBytes;
  checkpoint({ valueCursor: result.nextAfterId, valuesDone: result.done });
  // A positive deletion gets immediate, bounded reclamation. A routine scan
  // that freed nothing can leave any prior freelist debt to the next cycle.
  if (result.deletedBytes > 0 || phase !== 'maintain')
    await reclaim(Math.min(512, Math.ceil(result.deletedBytes / MiB) + 96));
  event('collection', { phase, cursor: state.valueCursor, done: state.valuesDone,
    deletedRows: result.deletedRows, deletedBytes: result.deletedBytes });
  return result;
}

async function archiveSlice() {
  const selected = ids.slice(state.nextIndex, state.nextIndex + 1);
  const nextWave = advanceArchiveWave(state.maintenanceWave);
  const finished = {
    nextIndex: state.nextIndex + 1, pendingIds: [],
    ...(nextWave ? { maintenanceWave: nextWave } : {}),
  };
  checkpoint({ pendingIds: selected });
  const began = performance.now();
  let locators;
  try {
    locators = await retryBusy(() => service.archives.archiveClosedRequests({
      requestIds: selected, directory: COLD, maxGrowthBytes: 128 * MiB,
      valueRetirement: 'deferred', evidenceRetirement: 'deferred',
    }), 'publish-request', true);
  } catch (error) {
    if (error.code !== 'limit') throw error;

    state.skipped.push({ requestId: selected[0], index: state.nextIndex, code: 'limit' });
    checkpoint(finished);
    event('retained-over-limit', { nextIndex: state.nextIndex, requestId: selected[0] });
    assert(state.skipped.length < 64, 'Inspect repeated single-request limits before continuing');
    return { complete: true, ids: [] };
  }
  assert.deepEqual(locators.map(l => l.requestId), selected);

  // Cold publication is durable. Never classify a later cleanup limit as a
  // skipped publication or clear the pending recovery pointer prematurely.
  while (guard()) {
    const cleaned = await retryBusy(() => service.reclamation.collectArchivedEvidence({
      requestId: selected[0], maxRows: 128, maxBytes: 32 * MiB,
    }), 'collect-evidence', true);
    if (cleaned.kind !== 'collected') {
      if (cleaned.kind === 'resident') event('restored-during-cleanup', { requestId: selected[0] });
      state.archived++;
      state.batches++;
      const elapsedMs = Math.round(performance.now() - began);
      // Maintenance publishes an entire wave before collecting. A resumed
      // publication can also invalidate an older checkpoint's partial cursor.
      // Keep the earlier bulk-job interleaving behavior for its frozen list.
      const valueCursor = nextWave || state.valuesDone ? 0 : state.valueCursor;
      checkpoint({ ...finished, valueCursor, valuesDone: false });
      event('archive', { nextIndex: state.nextIndex, count: 1, elapsedMs });
      return { complete: true, ids: selected };
    }
    state.evidenceRows = (state.evidenceRows ?? 0) + cleaned.deletedRows;
    state.evidenceBytes = (state.evidenceBytes ?? 0) + cleaned.deletedBytes;
    checkpoint();
    await sleep(100);
  }
  return { complete: false, ids: selected };
}

const collecting = { phase: 'collect' };
const archiving = requests => ({ phase: 'archive', requests });

function advanceArchiveWave(wave) {
  if (wave?.phase !== 'archive') return undefined;
  const requests = wave.requests + 1;
  return requests === MAINTENANCE_WAVE_SIZE ? collecting : archiving(requests);
}

function collectionDue() {
  const wave = state.maintenanceWave;
  if (wave.phase !== 'archive' || wave.requests === 0) return false;
  // A pre-upgrade partial wave has no start time: collect its debt once after
  // draining the pending publication, instead of guessing how old it is.
  return state.waveStartedAt == null;
}

// Publish overlapping snapshots together using the existing atomic archive
// protocol. Each evidence completion advances its own durable recovery pointer.
async function archivePendingBatch() {
  while (state.pendingIds.length && guard()) {
    const selected = state.pendingIds.slice(0, state.pendingBatchLimit ?? MAINTENANCE_BATCH_SIZE);
    const began = performance.now();
    let locators;
    try {
      locators = await retryBusy(() => service.archives.archiveClosedRequests({
        requestIds: selected, directory: COLD, maxGrowthBytes: 128 * MiB,
        valueRetirement: 'deferred', evidenceRetirement: 'deferred',
      }), 'publish-batch', true);
    } catch (error) {
      // A refused source retirement can leave a committed cold copy. The
      // idempotent replay verifies and reuses it; a smaller publication can
      // fund less journal scratch without relaxing either device's checks.
      const capacityRefusal = ['footprint_limit', 'free_space_limit'].includes(error.code);
      if (error.code !== 'limit' && !capacityRefusal) throw error;
      if (selected.length > 1) {
        checkpoint({ pendingBatchLimit: Math.max(1, Math.floor(selected.length / 2)) });
        event('split-batch', { count: selected.length, nextLimit: state.pendingBatchLimit, reason: error.code });
        continue;
      }
      // Lack of capacity is not an oversized request: retain the pending ID.
      if (capacityRefusal) throw error;
      state.skipped.push({ requestId: selected[0], code: 'limit' });
      checkpoint({ pendingIds: state.pendingIds.slice(1), maintenanceWave: advanceArchiveWave(state.maintenanceWave) });
      event('retained-over-limit', { requestId: selected[0] });
      assert(state.skipped.length < 64, 'Inspect repeated single-request limits before continuing');
      continue;
    }
    assert.deepEqual(locators.map(locator => locator.requestId), selected);
    event('published-batch', { count: selected.length, elapsedMs: Math.round(performance.now() - began) });
    for (const requestId of selected) {
      let complete = false;
      while (guard()) {
        const cleaned = await retryBusy(() => service.reclamation.collectArchivedEvidence({
          requestId, maxRows: 128, maxBytes: 32 * MiB,
        }), 'collect-evidence', true);
        if (cleaned.kind !== 'collected') {
          if (cleaned.kind === 'resident') event('restored-during-cleanup', { requestId });
          assert.equal(state.pendingIds[0], requestId);
          state.archived++;
          state.batches++;
          checkpoint({ pendingIds: state.pendingIds.slice(1),
            maintenanceWave: advanceArchiveWave(state.maintenanceWave), valueCursor: 0, valuesDone: false });
          event('archive', { count: 1, batchSize: selected.length });
          complete = true;
          break;
        }
        state.evidenceRows = (state.evidenceRows ?? 0) + cleaned.deletedRows;
        state.evidenceBytes = (state.evidenceBytes ?? 0) + cleaned.deletedBytes;
        // A partially cleaned request can already leave unreferenced values.
        // If the next slice is refused, the relief scan must include that debt.
        state.valueCursor = 0;
        state.valuesDone = false;
        // The durable pending ID already makes evidence replay safe. Persist
        // these counters at request completion, bounded exit or error instead
        // of forcing two fsyncs per slice. An abrupt exit can lose only recent
        // telemetry increments: cumulative evidence counters are lower bounds.
        // Every bounded transaction releases its lock; retain a capture yield.
        await sleep(MAINTENANCE_EVIDENCE_YIELD_MS);
      }
      if (!complete) return;
    }
  }
}

// Keep using the qualified publication, evidence, value and page operations.
// The SDK protects live capture heads and rechecks closure.
async function maintainWave(progress) {
  if (state.maintenanceWave === undefined) {
    // Legacy checkpoints do not distinguish a dirty partial wave from a scan
    // already underway. Complete that debt once, after any pending publication.
    let wave = collecting;
    if (state.valuesDone) wave = archiving(0);
    else if (state.pendingIds.length) wave = archiving(MAINTENANCE_WAVE_SIZE - 1);
    checkpoint({ maintenanceWave: wave });
  }
  const wave = state.maintenanceWave;
  assert(wave?.phase === 'collect' || (wave?.phase === 'archive'
    && Number.isSafeInteger(wave.requests) && wave.requests >= 0 && wave.requests < MAINTENANCE_WAVE_SIZE),
  'Invalid maintenance wave checkpoint');
  assert(!state.pendingIds.length || wave.phase === 'archive', 'Pending publication outside an archive wave');
  assert(state.pendingIds.length <= MAINTENANCE_WAVE_SIZE - (wave.requests ?? 0), 'Pending group exceeds wave');
  assert(state.pendingBatchLimit === undefined || (Number.isInteger(state.pendingBatchLimit)
    && state.pendingBatchLimit >= 1 && state.pendingBatchLimit <= MAINTENANCE_BATCH_SIZE), 'Invalid pending group limit');

  await reclaim(64);
  const capturedBefore = Date.now();
  let exhausted = false;
  // Match the existing idempotent protocol before making any new selection.
  if (state.pendingIds.length && guard()) {
    await archivePendingBatch();
  }

  while (guard() && !state.pendingIds.length) {
    if (collectionDue()) checkpoint({ maintenanceWave: collecting });
    if (state.maintenanceWave.phase === 'collect') {
      while (!state.valuesDone && guard()) await collectValuePage();
      if (!state.valuesDone) break;
      checkpoint({ maintenanceWave: archiving(0), waveStartedAt: null });
    }
    if (exhausted || !guard()) break;

    const measured = await capacity();
    checkpoint({ latestCapacity: measured });
    if (measured.allocatedBytes <= 4 * GiB) {
      if (state.valuesDone) break;
      exhausted = true;
      checkpoint({ maintenanceWave: collecting });
      continue;
    }

    // The durable phase controls when a full scan is due across short cycles.
    while (state.maintenanceWave.phase === 'archive' && guard()) {
      if (collectionDue()) {
        checkpoint({ maintenanceWave: collecting });
        break;
      }
      const page = await retryBusy(() => service.archives.listMaintenanceCandidates({
        capturedBefore, scanLimit: 256,
        ...(state.selectionCursor ? { after: state.selectionCursor } : {}),
      }), 'select-candidates');
      progress.scanned += page.scanned;
      const selected = page.candidates.slice(0, Math.min(MAINTENANCE_BATCH_SIZE,
        MAINTENANCE_WAVE_SIZE - state.maintenanceWave.requests));
      if (!selected.length) {
        if (page.next) {
          checkpoint({ selectionCursor: page.next });
          continue;
        }
        exhausted = true;
        checkpoint({ selectionCursor: null, maintenanceWave: collecting });
        break;
      }
      // Publication can safely repeat after interruption using its existing
      // idempotent protocol; the pending pointer survives until evidence drains.
      checkpoint({ selectionCursor: selected.at(-1), pendingIds: selected.map(candidate => candidate.requestId), nextIndex: 0,
        pendingBatchLimit: MAINTENANCE_BATCH_SIZE, waveStartedAt: state.waveStartedAt ?? Date.now() });
      await archivePendingBatch();
      if (state.pendingIds.length) break;
      await sleep(100);
    }
  }
}

async function maintain() {
  const progress = { scanned: 0 };
  let capacityPause = null;
  try {
    await maintainWave(progress);
  } catch (error) {
    // A native admission refusal is resumable; identity, uncertain outcomes,
    // measurement failures and quota-policy failures still need attention.
    if (error.code !== 'free_space_limit') throw error;
    capacityPause = { code: error.code, operation: error.operation ?? null };
    event('capacity-pause', capacityPause);
    if (['publish-batch', 'collect-evidence'].includes(error.operation)) {
      // Publication/evidence can need more scratch than value collection.
      // Collect existing debt through the same reference-checked SDK, without
      // clearing pending IDs, advancing selection, or retrying the publication
      // in this cycle. A partial scan resumes at its checkpoint next cycle.
      try {
        while (!state.valuesDone && guard()) await collectValuePage();
      } catch (reliefError) {
        if (reliefError.code !== 'free_space_limit') throw reliefError;
        capacityPause.collectionRefusal = {
          code: reliefError.code, operation: reliefError.operation ?? null,
        };
      }
    }
  }
  if (capacityPause && stopReason) capacityPause.collectionStopReason = stopReason;
  checkpoint({ status: 'maintenance-checkpointed',
    stopReason: capacityPause ? 'operation-free-space' : (stopReason ?? null),
    latestCapacity: await capacity(), lastCycleScanned: progress.scanned, capacityPause,
    errorCode: capacityPause?.code ?? null, errorOperation: capacityPause?.operation ?? null });
}

function requestCounts() {
  // Only indexed request metadata; no conversation bodies or full value scan.
  return identityDatabase.prepare(`SELECT
    (SELECT COUNT(*) FROM history_requests) AS total,
    (SELECT COUNT(*) FROM history_request_payloads) AS resident,
    (SELECT COUNT(*) FROM history_archives) AS archived`).get();
}

async function run() {
  if (phase !== 'inspect') assert.notEqual(state.status, 'uncertain', 'Inspect the durable pending outcome before resuming');
  await policy(phase === 'first');
  const initial = await capacity();
  if (phase === 'inspect') {
    console.log(JSON.stringify({ phase, storeId: STORE, capacity: initial, progress: { status: state.status, nextIndex: state.nextIndex, archived: state.archived, skipped: state.skipped.length, pendingIds: state.pendingIds } }, null, 2));
    return;
  }
  assert.notEqual(state.status, 'uncertain', 'Inspect the durable pending outcome before resuming');
  checkpoint({ phase, status: 'running', stopReason: null, errorCode: null, errorOperation: null,
    capacityPause: null, initialCapacity: state.initialCapacity ?? initial });

  if (maintaining) {
    // A larger backlog gets more work in this same scheduled invocation.
    // Setup time counts toward the bound; no operation or transaction grows.
    const cycleBudgetSeconds = maintenanceBudgetSeconds(initial.allocatedBytes, everyday?.cycleSeconds);
    deadline = startedAt + cycleBudgetSeconds * 1000;
    checkpoint({ cycleBudgetSeconds });
    const before = { at: Date.now(), counts: requestCounts(), allocatedBytes: initial.allocatedBytes,
      collectedBytes: state.collectedBytes, reclaimedPages: state.reclaimedPages };
    await maintain();
    const after = { at: Date.now(), counts: requestCounts(), allocatedBytes: state.latestCapacity.allocatedBytes,
      collectedBytes: state.collectedBytes, reclaimedPages: state.reclaimedPages };
    checkpoint({ lastCycle: { before, after, elapsedMs: after.at - before.at, cycleBudgetSeconds,
      newRequests: after.counts.total - before.counts.total,
      newlyArchived: after.counts.archived - before.counts.archived,
      residentDelta: after.counts.resident - before.counts.resident,
      workingBytesDelta: after.allocatedBytes - before.allocatedBytes,
      collectedBytes: after.collectedBytes - before.collectedBytes,
      reclaimedPages: after.reclaimedPages - before.reclaimedPages,
      // Invocation totals through maintain(), including setup and its final
      // checkpoint. Excludes this reporting checkpoint; stdout has the total.
      operationTimings, checkpointTimings: { ...checkpointTimings } } });
    event('maintenance-cycle', state.lastCycle);
  } else if (phase === 'early-collect') {
    const began = Date.now(), before = state.collectedBytes;
    checkpoint({ valueCursor: state.valuesDone ? 0 : state.valueCursor, valuesDone: false });
    while (guard() && Date.now() - began < 10 * 60_000
      && state.collectedBytes - before < 4 * GiB) {
      const result = await collectValuePage();
      state.latestCapacity = await capacity();
      checkpoint();
      if (result.done) break;
      await sleep(25);
    }
    checkpoint({ status: 'early-collection-checkpointed', latestCapacity: await capacity() });
  } else if (phase === 'first') {
    assert.equal(state.nextIndex, 0, 'Use bulk after the first committed slice');
    const result = await archiveSlice();
    assert(result.complete);
    assert(result.ids.length > 0, 'The first slice must verify an actual archived request');
    for (const requestId of result.ids) {
      const found = await service.inspection.inspectSavedRequest({ requestId, maxAttempts: 16, maxReadBytes: 128 * MiB });
      assert.equal(found.location, 'archive');
    }
    await sleep(100);
    await reclaim(4);
    checkpoint({ status: 'first-slice-verified', latestCapacity: await capacity() });
  } else if (phase === 'bulk') {
    while (state.nextIndex < ids.length && guard()) {
      await policy(false);
      const result = await archiveSlice();
      if (!result.complete) break;
      await sleep(100);
      await reclaim(4);
      await collectValuePage();
      if (state.batches % 8 === 0) state.latestCapacity = await capacity();
      checkpoint();
      await sleep(100);
    }
    checkpoint({ status: stopReason ? 'checkpointed' : 'request-retirement-finished', stopReason,
      latestCapacity: await capacity() });
  } else if (phase === 'collect') {
    assert.equal(state.nextIndex, ids.length, 'Retire the frozen candidate set before collecting values');
    while (!state.valuesDone && guard()) {
      await policy(false);
      await collectValuePage();
      state.latestCapacity = await capacity();
      checkpoint();
      await sleep(25);
    }
    checkpoint({ status: stopReason ? 'checkpointed' : 'value-collection-finished', stopReason,
      latestCapacity: await capacity() });
  } else {
    await reclaim(4096);
    checkpoint({ status: 'reclamation-pass-finished', stopReason, latestCapacity: await capacity() });
  }
  console.log(JSON.stringify({ phase, status: state.status, nextIndex: state.nextIndex,
    archived: state.archived, skipped: state.skipped.length, collectedBytes: state.collectedBytes,
    reclaimedPages: state.reclaimedPages, capacity: state.latestCapacity }, null, 2));
}

const mutates = phase !== 'inspect';
let token;
try {
  // A missing source or installed worker must never become a fresh-profile fallback.
  assert(lstatSync(DATABASE).isFile());
  assertOnlineRuntime();
  if (phase === 'first') {
    const backup = JSON.parse(readFileSync(join(ROOT, 'remount-update-rollback.json'), 'utf8'));
    assert.equal(backup.status, 'verified-quiescent-full-byte-copy');
    assert.equal(backup.source, deployment.planning_data);
  }
  assert.equal(realpathSync(GLOBAL), GLOBAL);
  assert(lstatSync(join(INSTALLED, 'dist/storage-history-worker.cjs')).isFile());
  const clientUrl = maintenanceQualification?.hostClientPath
    ? pathToFileURL(maintenanceQualification.hostClientPath)
    : pathToFileURL(join(SOURCE, 'src/storage/sqlite/native-storage.ts'));
  const { readDirectoryVolumeIdentity } = await import(maintenanceQualification?.hostClientPath
    ? clientUrl : pathToFileURL(join(SOURCE, 'packages/profile-lock/index.js')));
  assert.equal(readDirectoryVolumeIdentity(COLD)?.volumeUuid, VOLUME);
  if (mutates) {
    mkdirSync(LOCK, { mode: 0o700 });
    const proposedToken = randomUUID();
    writeFileSync(join(LOCK, 'owner.json'), JSON.stringify({ token: proposedToken, pid: process.pid, phase,
      source: SOURCE, startedAt: new Date().toISOString() }), { flag: 'wx', mode: 0o600 });
    token = proposedToken;
    if (!guard()) {
      if (!everyday) assert.fail(stopReason);
      checkpoint({ status: 'maintenance-checkpointed', stopReason, errorCode: null });
    }
  }
  if (!everyday || !stopReason) {
    const { createNativeSQLiteStorage } = await import(clientUrl);
    service = createNativeSQLiteStorage({ globalStorageUri: { scheme: 'file', authority: '', fsPath: GLOBAL },
      extensionPath: INSTALLED, extension: { id: 'wycats.vscode-vercel' } },
      maintenanceQualification ? { workerUrl: pathToFileURL(maintenanceQualification.workerPath) } : {});
    await run();
  }
} catch (error) {
  const code = error.code ?? error.name;
  const knownFailures = new Set(['busy', 'limit', 'invalid', 'identity', 'conflict', 'incompatible', 'corrupt',
    'measurement_failed', 'footprint_limit', 'free_space_limit', 'missing', 'not_resident']);
  const uncertain = error.code === 'uncertain' || (state.pendingIds.length > 0 && !knownFailures.has(error.code));
  if (mutates && token) checkpoint({ status: uncertain ? 'uncertain' : 'needs-attention', errorCode: code,
    errorOperation: error.operation ?? null });
  event('stopped', { phase, code, operation: error.operation ?? null });
  console.error(JSON.stringify({ phase, code, operation: error.operation ?? null, where: error.stack?.split('\n').find(line => line.trim().startsWith('at '))?.trim(),
    pendingIds: state.pendingIds, checkpoint: CHECKPOINT }));
  process.exitCode = 1;
} finally {
  console.log(JSON.stringify({operationTimings, checkpointTimings}));
  try { await service?.closeAfterDrain(Promise.resolve()); }
  catch (error) { event('close-failed', { code: error.code ?? error.name }); process.exitCode = 1; }
  identityDatabase?.close();
  if (token) {
    const ownerPath = join(LOCK, 'owner.json');
    if (JSON.parse(readFileSync(ownerPath, 'utf8')).token === token) {
      unlinkSync(ownerPath);
      rmdirSync(LOCK);
    }
  }
}
