import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

const driver = readFileSync(new URL('./capture-archive-driver.mjs', import.meta.url), 'utf8');
const GiB = 1024 ** 3;
const guardSource = driver.slice(driver.indexOf('function guard()'), driver.indexOf('\nfunction compactCapacity'));
function guardAt({ internalFree = GiB, physicalFree = 3 * GiB, deadline = Date.now() + 10000,
  rss = 0, identityError, maintaining = true } = {}) {
  let checked = false;
  const result = new Function('assertOnlineRuntime', 'freeBytes', 'process', 'deadline', 'GiB', 'maintaining', `
    const GLOBAL = 'internal', deployment = { physical_ssd: 'external' };
    let stopReason, lastRuntimeCheck = 0;
    ${guardSource}
    return { allowed: guard(), stopReason };
  `)(() => { checked = true; if (identityError) throw identityError; },
    path => path === 'internal' ? internalFree : physicalFree,
    { memoryUsage: () => ({ rss }) }, deadline, GiB, maintaining);
  assert(checked, 'The exact runtime must still be checked before dispatch');
  return result;
}

test('below five GiB delegates admission to the worker for both scheduler and manual phases', () => {
  for (const maintaining of [true, false]) for (const internalFree of [0, GiB, 4 * GiB, 5 * GiB])
    assert.deepEqual(guardAt({ maintaining, internalFree }), { allowed: true, stopReason: undefined });
  // Permission to ask the worker is not permission to write; real native
  // admission owns scratch, response credits and remaining free-space reserves.
});

test('runtime identity, physical backing, memory and deadline guards remain authoritative', () => {
  assert.throws(() => guardAt({ identityError: new Error('identity changed') }), /identity changed/);
  assert.equal(guardAt({ physicalFree: GiB }).stopReason, 'physical-SSD-free-space');
  assert.equal(guardAt({ rss: 2 * GiB }).stopReason, 'RSS-limit');
  assert.equal(guardAt({ deadline: 0 }).stopReason, 'cycle-budget');
});

test('the collection deadline does not disguise a publication capacity pause as healthy', async () => {
  const source = driver.slice(driver.indexOf('async function maintain()'), driver.indexOf('\nfunction requestCounts()'));
  const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
  const state = { valuesDone: false, pendingIds: ['retained'] };
  await new AsyncFunction('state', `
    let stopReason;
    const maintainWave = async () => { throw Object.assign(new Error(), {
      code: 'free_space_limit', operation: 'publish-batch' }); };
    const guard = () => !stopReason;
    const collectValuePage = async () => { stopReason = 'cycle-budget'; };
    const capacity = async () => ({ allocatedBytes: 1 });
    const checkpoint = fields => Object.assign(state, fields), event = () => {};
    ${source}
    await maintain();
  `)(state);
  assert.equal(state.stopReason, 'operation-free-space');
  assert.equal(state.capacityPause.collectionStopReason, 'cycle-budget');
  assert.deepEqual(state.pendingIds, ['retained']);
});

test('a capacity-paused cycle retains fresh progress accounting rather than the previous cycle', async () => {
  const start = driver.indexOf('  if (maintaining) {', driver.indexOf('async function run()'));
  const body = driver.slice(start, driver.indexOf("  } else if (phase === 'early-collect')", start)) + '\n}';
  const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
  const state = { collectedBytes: 10, reclaimedPages: 2, latestCapacity: { allocatedBytes: 6 * GiB } };
  let counts = 0;
  await new AsyncFunction('state', 'maintain', 'requestCounts', 'checkpoint', 'event', 'initial', `
    const maintaining = true, everyday = {}, startedAt = Date.now(), operationTimings = {}, checkpointTimings = {};
    const maintenanceBudgetSeconds = () => 600;
    let deadline;
    ${body}
  `)(state, async () => {
    Object.assign(state, { status: 'maintenance-checkpointed', stopReason: 'operation-free-space',
      errorCode: 'free_space_limit', latestCapacity: { allocatedBytes: 5 * GiB },
      collectedBytes: 10 + GiB, reclaimedPages: 2 + 100 });
  }, () => ++counts === 1 ? { total: 100, archived: 10, resident: 90 }
    : { total: 102, archived: 11, resident: 91 }, fields => Object.assign(state, fields),
  () => {}, { allocatedBytes: 6 * GiB });
  assert.equal(state.lastCycle.newRequests, 2);
  assert.equal(state.lastCycle.newlyArchived, 1);
  assert.equal(state.lastCycle.workingBytesDelta, -GiB);
  assert.equal(state.lastCycle.collectedBytes, GiB);
  assert.equal(state.lastCycle.reclaimedPages, 100);
  assert.equal(state.stopReason, 'operation-free-space');
});
