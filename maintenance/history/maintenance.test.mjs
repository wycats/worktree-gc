import assert from 'node:assert/strict';
import {
  closeSync, fsyncSync, mkdtempSync, openSync, readFileSync, renameSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';

const driver = process.env.MAINTENANCE_TEST_DRIVER ?? './capture-archive-driver.mjs';
const text = readFileSync(new URL(driver, import.meta.url), 'utf8');
const constants = text.match(/^const MAINTENANCE_.*;$/gm).join('\n');
const functions = constants + '\n' + text.slice(text.indexOf('async function archiveSlice('), text.indexOf('\nasync function run()'));
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const GiB = 1024 ** 3;
const candidate = index => ({ requestId: 'request-' + index, capturedAt: index });
const candidates = Array.from({ length: 520 }, (_, index) => candidate(index + 1));

async function run(input, options = {}) {
  const state = structuredClone(input);
  const calls = [];
  let allowed = true;
  let bytes = options.bytes ?? 6 * GiB;
  let pageIndex = 0;
  let collectionIndex = 0;
  let completed = 0;
  let checkpointCopy;
  const checkpoints = [];
  function checkpoint(fields) {
    Object.assign(state, fields);
    checkpointCopy = structuredClone(state);
    checkpoints.push(checkpointCopy);
    options.checkpoint?.(checkpointCopy);
  }
  const pages = options.pages ?? [{ candidates: [candidate(1)], scanned: 1 }];
  const service = {
    archives: {
      async listMaintenanceCandidates(input) {
        calls.push(['select', input]);
        if (options.candidates) {
          const remaining = options.candidates.filter(row => row.capturedAt > (input.after?.capturedAt ?? 0));
          return { candidates: remaining, scanned: remaining.length };
        }
        return pages[pageIndex++] ?? { candidates: [], scanned: 0 };
      },
      async archiveClosedRequests(input) {
        calls.push(['publish', input.requestIds]);
        if (options.capacityError && input.requestIds.length > options.maxPublish)
          throw Object.assign(new Error(), { code: options.capacityError });
        if (input.requestIds.length > (options.maxPublish ?? Infinity)
          || input.requestIds.some(id => options.tooLarge?.includes(id))) throw Object.assign(new Error(), {code:'limit'});
        return input.requestIds.map(requestId => ({ requestId }));
      },
    },
    reclamation: {
      async collectArchivedEvidence(input) {
        calls.push(['evidence', input.requestId]);
        if (options.evidenceError) throw Object.assign(new Error(), {code:options.evidenceError});
        if (options.interruptEvidence) {
          allowed = false;
          return { kind: 'collected', deletedRows: 1, deletedBytes: 10 };
        }
        if (options.evidence) return options.evidence(input);
        return { kind: 'done' };
      },
    },
  };
  const execute = new AsyncFunction('state', 'service', 'checkpoint', 'guard', 'capacity', 'collectValuePage',
    'reclaim', 'sleep', 'retryBusy', 'assert', 'GiB', 'MiB', 'COLD', 'event',
    `let ids=[],stopReason=null; ${functions}; await maintain();`);
  await execute(state, service, checkpoint, () => allowed,
    async () => ({ allocatedBytes: bytes }),
    async () => {
      calls.push(['collect', state.valueCursor]);
      if (options.collectionError) throw Object.assign(new Error(), {
        code: options.collectionError, operation: 'collect-values',
      });
      const page = options.collection?.[collectionIndex++] ?? { afterId: 4000, done: true };
      checkpoint({ valueCursor: page.afterId, valuesDone: page.done });
      if (page.done) bytes = 3 * GiB;
      if (page.stop) allowed = false;
    },
    async () => {
      calls.push(['reclaim']);
      if (options.reclaimError) throw Object.assign(new Error(), {
        code: options.reclaimError, operation: 'reclaim-pages',
      });
    }, async () => options.sleep?.(), async (work, operation) => {
      try { return await work(); }
      catch (error) { error.operation = operation; throw error; }
    }, assert, GiB, 1024 ** 2, '/synthetic',
    kind => {
      if (kind === 'archive' && ++completed === options.stopAfterArchives) allowed = false;
    });
  return { calls, checkpoint: checkpointCopy, checkpoints };
}

const fresh = () => ({
  pendingIds: [], nextIndex: 0, valueCursor: 900, valuesDone: true, archived: 0, batches: 0, skipped: [],
});

test('below target does not select or retire history', async () => {
  const { calls } = await run(fresh(), { bytes: GiB });
  assert.deepEqual(calls, [['reclaim']]);
});

test('capacity refusals reduce publication scratch while retaining every request', async () => {
  for (const capacityError of ['footprint_limit', 'free_space_limit']) {
    const { calls, checkpoint } = await run(fresh(), { candidates: candidates.slice(0, 16),
      maxPublish: 2, capacityError });
    assert.deepEqual(calls.filter(([kind]) => kind === 'publish').slice(0, 4)
      .map(([, ids]) => ids.length), [16, 8, 4, 2]);
    assert.equal(checkpoint.archived, 16);
    assert.deepEqual(checkpoint.pendingIds, []);
    assert.deepEqual(checkpoint.skipped, []);
  }
});

test('a singleton quota refusal still needs attention and is never counted or skipped', async () => {
  for (const capacityError of ['footprint_limit']) {
    let last;
    await assert.rejects(run(fresh(), { candidates: candidates.slice(0, 16),
      maxPublish: 0, capacityError, checkpoint: saved => { last = saved; } }), { code: capacityError });
    assert.equal(last.pendingBatchLimit, 1);
    assert.equal(last.pendingIds.length, 16);
    assert.equal(last.archived, 0);
    assert.deepEqual(last.skipped, []);
  }
});

test('a refused publication yields to existing collection debt and retains every pending ID', async () => {
  const input = { ...fresh(), valuesDone: false, valueCursor: 0,
    maintenanceWave: { phase: 'archive', requests: 75 }, waveStartedAt: 1,
    pendingIds: ['request-76'], pendingBatchLimit: 1 };
  const first = await run(input, { maxPublish: 0, capacityError: 'free_space_limit',
    collection: [{ afterId: 4096, done: false, stop: true }] });
  assert.deepEqual(first.calls, [['reclaim'], ['publish', ['request-76']], ['collect', 0]]);
  assert.equal(first.checkpoint.status, 'maintenance-checkpointed');
  assert.equal(first.checkpoint.stopReason, 'operation-free-space');
  assert.equal(first.checkpoint.errorOperation, 'publish-batch');
  assert.equal(first.checkpoint.valueCursor, 4096);
  assert.deepEqual(first.checkpoint.pendingIds, input.pendingIds);
  assert.deepEqual(first.checkpoint.maintenanceWave, input.maintenanceWave);
  assert.equal(first.checkpoint.archived, 0);
  assert.deepEqual(first.checkpoint.skipped, []);
  const second = await run(first.checkpoint, { maxPublish: 0, capacityError: 'free_space_limit' });
  assert.deepEqual(second.calls.at(-1), ['collect', 4096]);
  assert.equal(second.checkpoint.latestCapacity.allocatedBytes, 3 * GiB);
  const resumed = await run(second.checkpoint, { bytes: 3 * GiB });
  assert.equal(resumed.checkpoint.archived, 1);
  assert.deepEqual(resumed.checkpoint.pendingIds, []);
  assert.equal(resumed.checkpoint.capacityPause, null);
  assert.equal(resumed.checkpoint.errorCode, null);
});

test('native free-space refusal checkpoints each operation without spinning', async () => {
  for (const [option, operation] of [['reclaimError', 'reclaim-pages'],
    ['collectionError', 'collect-values'], ['evidenceError', 'collect-evidence']]) {
    const input = { ...fresh(), ...(option === 'collectionError' ? { valuesDone: false } : {}) };
    const result = await run(input, { [option]: 'free_space_limit' });
    assert.equal(result.checkpoint.status, 'maintenance-checkpointed');
    assert.equal(result.checkpoint.stopReason, 'operation-free-space');
    assert.equal(result.checkpoint.errorOperation, operation);
    assert.deepEqual(result.checkpoint.skipped, []);
    assert(result.calls.length < 8);
  }
});

test('collection cannot bypass its own reserve when publication is refused', async () => {
  const input = { ...fresh(), valuesDone: false, pendingIds: ['request-1'],
    maintenanceWave: { phase: 'archive', requests: 1 } };
  const result = await run(input, { maxPublish: 0, capacityError: 'free_space_limit',
    collectionError: 'free_space_limit' });
  assert.deepEqual(result.checkpoint.pendingIds, input.pendingIds);
  assert.equal(result.checkpoint.valueCursor, input.valueCursor);
  assert.deepEqual(result.checkpoint.capacityPause.collectionRefusal,
    { code: 'free_space_limit', operation: 'collect-values' });
  for (const collectionError of ['uncertain', 'identity', 'corrupt', 'measurement_failed'])
    await assert.rejects(run(input, { maxPublish: 0, capacityError: 'free_space_limit', collectionError }),
      { code: collectionError });
});

test('partial evidence cleanup makes its newly unreferenced values eligible for relief', async () => {
  let slices = 0;
  const result = await run(fresh(), { evidence: () => {
    if (++slices === 1) return { kind: 'collected', deletedRows: 1, deletedBytes: 10 };
    throw Object.assign(new Error(), { code: 'free_space_limit' });
  } });
  assert.deepEqual(result.calls.at(-1), ['collect', 0]);
  assert.deepEqual(result.checkpoint.pendingIds, ['request-1']);
  assert.equal(result.checkpoint.evidenceRows, 1);
  assert.equal(result.checkpoint.archived, 0);
  assert.equal(result.checkpoint.errorOperation, 'collect-evidence');
});

test('uncertain and identity failures never cause batch subdivision', async () => {
  for (const capacityError of ['uncertain', 'identity', 'corrupt']) {
    let last;
    await assert.rejects(run(fresh(), { candidates: candidates.slice(0, 16),
      maxPublish: 0, capacityError, checkpoint: saved => { last = saved; } }), { code: capacityError });
    assert.equal(last.pendingBatchLimit, 16);
    assert.equal(last.pendingIds.length, 16);
    assert.equal(last.archived, 0);
    assert.deepEqual(last.skipped, []);
  }
});

test('exhausted selection collects retirement debt from a reset cursor', async () => {
  const { calls, checkpoint } = await run(fresh());
  assert.deepEqual(calls.map(call => call[0]), ['reclaim', 'select', 'publish', 'evidence', 'select', 'collect']);
  assert.equal(calls.at(-1)[1], 0);
  assert.equal(checkpoint.archived, 1);
  assert.deepEqual(checkpoint.pendingIds, []);
});

test('deadline during evidence keeps the publication pending and counts its completion once', async () => {
  const first = await run(fresh(), { interruptEvidence: true });
  assert.deepEqual(first.checkpoint.pendingIds, ['request-1']);
  assert.equal(first.checkpoint.archived, 0);
  assert.equal(first.checkpoint.evidenceRows, 1);
  const second = await run(first.checkpoint, { bytes: GiB });
  assert.deepEqual(second.calls, [['reclaim'], ['publish', ['request-1']], ['evidence', 'request-1'], ['collect', 0]]);
  assert.equal(second.checkpoint.archived, 1);
  assert.deepEqual(second.checkpoint.pendingIds, []);
  const third = await run(second.checkpoint, { bytes: GiB });
  assert.equal(third.checkpoint.archived, 1);
  assert.deepEqual(third.calls, [['reclaim']]);
});

test('evidence counters persist with request completion, not after each bounded slice', async () => {
  let slices = 0;
  const result = await run(fresh(), { candidates: candidates.slice(0, 2), stopAfterArchives: 1,
    evidence: () => ++slices <= 3
      ? { kind: 'collected', deletedRows: 128, deletedBytes: 1024 }
      : { kind: 'done' },
  });
  assert.equal(slices, 4);
  const counterCheckpoints = result.checkpoints.filter(state => state.evidenceRows > 0);
  assert.equal(counterCheckpoints.length, 2, 'Only request completion and bounded cycle exit write the counters');
  for (const state of counterCheckpoints) {
    assert.equal(state.evidenceRows, 384);
    assert.equal(state.evidenceBytes, 3072);
    assert.equal(state.archived, 1);
    assert.deepEqual(state.pendingIds, ['request-2']);
  }
});

test('abrupt exit after evidence deletion retains durable pending IDs for idempotent replay', async () => {
  let durable;
  let deleted = false;
  const evidence = () => {
    if (deleted) return { kind: 'done' };
    deleted = true;
    return { kind: 'collected', deletedRows: 128, deletedBytes: 1024 };
  };
  await assert.rejects(run(fresh(), { candidates: candidates.slice(0, 2), evidence,
    checkpoint: state => { durable = state; },
    sleep: () => { throw new Error('Abrupt exit before next checkpoint'); },
  }), /Abrupt exit/);
  assert.deepEqual(durable.pendingIds, ['request-1', 'request-2']);
  assert.equal(durable.archived, 0);
  assert.equal(durable.evidenceRows, undefined, 'Uncheckpointed telemetry may be lost');
  const resumed = await run(durable, { evidence, stopAfterArchives: 2 });
  assert.deepEqual(resumed.calls.find(([kind]) => kind === 'publish')[1], durable.pendingIds);
  assert.equal(resumed.checkpoint.archived, 2);
  assert.deepEqual(resumed.checkpoint.pendingIds, []);
  assert.equal(resumed.checkpoint.evidenceRows, undefined, 'Do not invent counts for already-deleted rows');
});

test('real checkpoint reports write timing and preserves the prior file when replacement fails', () => {
  const root = mkdtempSync(join(tmpdir(), 'history-checkpoint-test-'));
  const path = join(root, 'checkpoint.json');
  const source = text.slice(text.indexOf('const checkpointTimings ='), text.indexOf('// These callers'));
  const create = new Function('state', 'CHECKPOINT', 'openSync', 'writeFileSync', 'fsyncSync', 'closeSync',
    'renameSync', 'dirname', source + '; return { checkpoint, checkpointTimings };');
  const state = { pendingIds: ['request-1'] };
  const { checkpoint, checkpointTimings } = create(state, path, openSync, writeFileSync, fsyncSync,
    closeSync, renameSync, dirname);
  try {
    checkpoint({ evidenceRows: 128 });
    const saved = readFileSync(path, 'utf8');
    assert.deepEqual(JSON.parse(saved), state);
    assert.equal(checkpointTimings.calls, 1);
    assert(checkpointTimings.wallMs > 0);
    assert(checkpointTimings.cpuMs >= 0);
    writeFileSync(`${path}.${process.pid}.tmp`, 'occupied');
    assert.throws(() => checkpoint({ evidenceRows: 256 }), { code: 'EEXIST' });
    assert.equal(readFileSync(path, 'utf8'), saved);
    assert.equal(checkpointTimings.calls, 2, 'Include failed checkpoint attempts');
    assert(checkpointTimings.maxMs > 0 && checkpointTimings.maxMs <= checkpointTimings.wallMs);
  } finally {
    rmSync(root, { recursive: true });
  }
});

test('legacy partial collection resumes from its saved cursor', async () => {
  const { calls } = await run({ ...fresh(), valuesDone: false });
  assert.deepEqual(calls, [['reclaim'], ['collect', 900]]);
});

test('ineligible metadata page continues and exhausted scan resets the selector', async () => {
  const cursor = candidate(1);
  const { calls, checkpoint } = await run(fresh(), {
    pages: [{ candidates: [], scanned: 64, next: cursor }, { candidates: [], scanned: 1 }],
  });
  assert.deepEqual(calls[2][1].after, cursor);
  assert.equal(checkpoint.selectionCursor, null);
});

test('short cycles complete a 512-request wave before a value scan', async () => {
  let checkpoint = fresh();
  for (let archived = 0; archived < 512; archived += 2) {
    const next = await run(checkpoint, { candidates, stopAfterArchives: 2 });
    checkpoint = next.checkpoint;
    assert.equal(checkpoint.archived, archived + 2);
    assert.equal(checkpoint.valuesDone, false);
    assert.equal(checkpoint.valueCursor, 0);
    assert.equal(next.calls.some(([kind]) => kind === 'collect'), false);
  }
  const collection = await run(checkpoint, { candidates });
  assert.deepEqual(collection.calls, [['reclaim'], ['collect', 0]]);
});

test('a partial new value scan resumes without another publication', async () => {
  const first = await run(fresh(), { candidates, collection: [{ afterId: 3072, done: false, stop: true }] });
  assert.equal(first.checkpoint.archived, 512);
  assert.equal(first.checkpoint.valueCursor, 3072);
  const restart = await run(first.checkpoint, { candidates });
  assert.deepEqual(restart.calls, [['reclaim'], ['collect', 3072]]);
  assert.equal(restart.checkpoint.archived, 512);
});

test('the final pending publication commits the wave transition with its completion', async () => {
  const before = {
    ...fresh(), archived: 511, valuesDone: false, valueCursor: 0, selectionCursor: candidate(511),
    maintenanceWave: { phase: 'archive', requests: 511 },
    waveStartedAt: Date.now(),
  };
  const interrupted = await run(before, { candidates, interruptEvidence: true });
  assert.equal(interrupted.checkpoint.archived, 511);
  assert.deepEqual(interrupted.checkpoint.pendingIds, ['request-512']);
  assert.deepEqual(interrupted.checkpoint.maintenanceWave, before.maintenanceWave);
  const resumed = await run(interrupted.checkpoint, { candidates, stopAfterArchives: 1 });
  assert.equal(resumed.checkpoint.archived, 512);
  assert.deepEqual(resumed.checkpoint.maintenanceWave, { phase: 'collect' });
  assert.deepEqual(resumed.checkpoint.pendingIds, []);
  assert.deepEqual(resumed.calls, [['reclaim'], ['publish', ['request-512']], ['evidence', 'request-512']]);
});

test('age alone does not force another mostly-retained full scan', async () => {
  const {calls, checkpoint} = await run({...fresh(), valuesDone: false, valueCursor: 0,
    maintenanceWave: {phase: 'archive', requests: 2}, waveStartedAt: Date.now() - 31 * 60_000}, {candidates,stopAfterArchives:2});
  assert(!calls.some(([kind])=>kind==='collect'));
  assert.equal(checkpoint.maintenanceWave.requests,4);
});

test('a sixteen-request publication retains only unfinished evidence across restart', async () => {
  const first = await run(fresh(), {candidates, stopAfterArchives:2});
  assert.equal(first.calls.filter(([kind])=>kind==='publish').length,1);
  assert.equal(first.calls.find(([kind])=>kind==='publish')[1].length,16);
  assert.equal(first.checkpoint.archived,2);
  assert.deepEqual(first.checkpoint.pendingIds,candidates.slice(2,16).map(x=>x.requestId));
  const second = await run(first.checkpoint,{candidates,stopAfterArchives:14});
  assert.deepEqual(second.calls.find(([kind])=>kind==='publish')[1],first.checkpoint.pendingIds);
  assert.equal(second.checkpoint.archived,16);
  assert.deepEqual(second.checkpoint.pendingIds,[]);
  assert(!second.calls.some(([kind])=>kind==='select'));
});

test('oversized groups split while retaining every pending request', async () => {
  const {calls,checkpoint} = await run(fresh(), {candidates:candidates.slice(0,4),maxPublish:2});
  assert.deepEqual(calls.filter(([kind])=>kind==='publish').map(x=>x[1].length),[4,2,2]);
  assert.equal(checkpoint.archived,4);
  assert.equal(checkpoint.skipped.length,0);
  assert.equal(checkpoint.selectionCursor,null);
});

test('a single oversized member is retained without skipping its neighbors', async () => {
  const {checkpoint} = await run(fresh(), {candidates:candidates.slice(0,4),tooLarge:['request-2']});
  assert.equal(checkpoint.archived,3);
  assert.deepEqual(checkpoint.skipped,[{requestId:'request-2',code:'limit'}]);
  assert.deepEqual(checkpoint.pendingIds,[]);
});

test('an evidence limit after publication preserves the whole pending group', async () => {
  let checkpoint;
  await assert.rejects(run(fresh(),{candidates:candidates.slice(0,4),evidenceError:'limit',
    checkpoint:x=>{checkpoint=x;}}),error=>error.code==='limit');
  assert.deepEqual(checkpoint.pendingIds,candidates.slice(0,4).map(x=>x.requestId));
  assert.equal(checkpoint.archived,0);
  assert.equal(checkpoint.skipped.length,0);
});

test('the existing 81-request wave drains its pending publication then collects without another selection', async () => {
  const before = {...fresh(), valuesDone: false, valueCursor: 0, archived: 81,
    maintenanceWave: {phase: 'archive', requests: 81}, pendingIds: ['request-82']};
  const interrupted = await run(before, {interruptEvidence: true, candidates});
  assert.deepEqual(interrupted.checkpoint.pendingIds, ['request-82']);
  assert(!interrupted.calls.some(([kind]) => kind === 'collect'));
  const recovered = await run(interrupted.checkpoint, {candidates,
    collection:[{afterId: 4096, done:false, stop:true}]});
  assert.equal(recovered.checkpoint.archived, 82);
  assert.deepEqual(recovered.calls.map(([kind])=>kind), ['reclaim', 'publish', 'evidence', 'collect']);
  const resumed = await run(recovered.checkpoint, {candidates});
  assert.deepEqual(resumed.calls, [['reclaim'], ['collect', 4096]]);
  assert.equal(resumed.checkpoint.archived, 82);
});

test('bounded measurement recovery labels failures and never retries identity or uncertain results', async () => {
  const source = text.slice(text.indexOf('async function retryBusy('), text.indexOf('\nlet service;'));
  const execute = new AsyncFunction('work','guard','state','event','sleep',
    `let stopReason; const operationTimings={}; ${source}; return retryBusy(work, 'publish-request', true);`);
  for (const code of ['identity', 'corrupt', 'uncertain', 'measurement_failed']) {
    let calls=0; const events=[]; const state={};
    await assert.rejects(execute(async()=>{calls++;throw Object.assign(new Error(code),{code});},
      ()=>true,state,(...args)=>events.push(args),async()=>{}),
      error=>error.code===code && error.operation==='publish-request');
    assert.equal(calls, code==='measurement_failed'?3:1);
    assert.equal(events.length, code==='measurement_failed'?2:0);
  }
  let calls=0;
  const result=await execute(async()=>{if(++calls===1)throw Object.assign(new Error(),{code:'measurement_failed'});return 42;},
    ()=>true,{},()=>{},async()=>{});
  assert.equal(result,42); assert.equal(calls,2);
  calls=0;
  await assert.rejects(execute(async()=>{calls++;throw Object.assign(new Error(),{code:'measurement_failed'});},
    ()=>false,{},()=>{},async()=>{}));
  assert.equal(calls,1);
});

test('reaching the working target between cycles flushes a partial wave', async () => {
  const first = await run(fresh(), { candidates, stopAfterArchives: 2 });
  const restart = await run(first.checkpoint, { candidates, bytes: GiB });
  assert.equal(restart.calls[0][0], 'reclaim');
  assert.deepEqual(restart.calls[1], ['publish', first.checkpoint.pendingIds]);
  assert.deepEqual(restart.calls.at(-1), ['collect', 0]);
  assert(!restart.calls.some(([kind])=>kind==='select'));
  assert.deepEqual(restart.checkpoint.pendingIds, []);
  assert.equal(restart.checkpoint.valuesDone, true);
});

test('a dirty legacy checkpoint with pending publication invalidates the old cursor', async () => {
  const legacy = { ...fresh(), pendingIds: ['request-1'], valuesDone: false };
  const { calls, checkpoint } = await run(legacy, { candidates });
  assert.deepEqual(calls, [['reclaim'], ['publish', ['request-1']], ['evidence', 'request-1'], ['collect', 0]]);
  assert.equal(checkpoint.archived, 1);
  assert.deepEqual(checkpoint.pendingIds, []);
});

test('routine collection reclaims pages after positive deletions and skips zero-byte probes', async () => {
  const collection = text.slice(text.indexOf('async function collectValuePage()'), text.indexOf('async function archiveSlice('));
  const execute = new AsyncFunction('state', 'service', 'retryBusy', 'MiB', 'checkpoint', 'reclaim', 'event',
    'phase', 'maintenanceQualification', collection + '\nawait collectValuePage();');
  const calls = [];
  for (const [deletedBytes, removed, maintaining] of [[0, 0, true], [1, 1, true], [0, 0, false]]) {
    const state = { valueCursor: 10, collectedRows: 0, collectedBytes: 0 };
    const result = { deletedBytes, deletedRows: removed, nextAfterId: 12, done: false };
    const service = { reclamation: { collectUnreferencedValues: async () => result } };
    await execute(state, service, work => work(), 1024 ** 2, fields => Object.assign(state, fields),
      slices => { calls.push(slices); }, () => {}, maintaining ? 'maintain' : 'bulk');
    assert.equal(state.valueCursor, 12);
  }
  assert.deepEqual(calls, [97, 96]);
});

test('qualified batching keeps the oversized-value fallback to exactly one slice', async () => {
  const collection = text.slice(text.indexOf('async function collectValuePage()'), text.indexOf('async function archiveSlice('));
  const execute = new AsyncFunction('state', 'service', 'retryBusy', 'MiB', 'checkpoint', 'reclaim', 'event',
    'phase', 'maintenanceQualification', collection + '\nawait collectValuePage();');
  const inputs = [], state = { valueCursor: 10, collectedRows: 0, collectedBytes: 0 };
  const service = { reclamation: { collectUnreferencedValues: async input => {
    inputs.push(input);
    if (inputs.length === 1) throw Object.assign(new Error('oversized value'), { code: 'limit' });
    return { deletedBytes: 16 * 1024 ** 2, deletedRows: 1, nextAfterId: 11, done: false };
  } } };
  await execute(state, service, work => work(), 1024 ** 2, fields => Object.assign(state, fields),
    () => {}, () => {}, 'maintain', { valueCollection: { maxSlices: 16, maxDurationMs: 250 } });
  assert.deepEqual(inputs, [
    { afterId: 10, maxRows: 4096, maxBytes: 8 * 1024 ** 2, maxSlices: 16, maxDurationMs: 250 },
    { afterId: 10, maxRows: 1, maxBytes: 32 * 1024 ** 2, maxSlices: 1 },
  ]);
  assert.equal(state.valueCursor, 11);
});

test('entry validation accepts durable batches and rejects malformed or duplicate pending IDs', () => {
  const source = text.slice(text.indexOf('function validatePendingRequests('), text.indexOf('\nconst seed ='));
  const validate = new Function('assert', source + '; return validatePendingRequests;')(assert);
  const ids = Array.from({length:16},(_,i)=>'00000000-0000-0000-0000-'+String(i).padStart(12,'0'));
  assert.doesNotThrow(()=>validate(ids,16));
  assert.throws(()=>validate(ids,1));
  assert.throws(()=>validate([...ids, '10000000-0000-0000-0000-000000000000'],16));
  assert.throws(()=>validate([ids[0],ids[0]],16));
  assert.throws(()=>validate(['bad'],16));
  assert(text.includes('validatePendingRequests(state.pendingIds, maintaining ? MAINTENANCE_BATCH_SIZE : 1)'));
});
