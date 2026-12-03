import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';

const driver = readFileSync(new URL('./capture-archive-driver.mjs', import.meta.url), 'utf8');
const GiB = 1024 ** 3;
const body = driver.slice(driver.indexOf('function maintenanceBudgetSeconds('), driver.indexOf('\nconst maintaining'));
const budget = new Function('GiB', `${body}; return maintenanceBudgetSeconds;`)(GiB);

test('catch-up remains active until the working target is reached', () => {
  assert.equal(budget(4 * GiB), 180);
  assert.equal(budget(4 * GiB + 1), 600);
  assert.equal(budget(8 * GiB), 600);
  assert.equal(budget(8 * GiB + 1), 600);
});

test('a configured shorter cycle remains authoritative under backlog', () => {
  assert.equal(budget(13 * GiB, 60), 60);
  assert.equal(budget(13 * GiB, 180), 180);
});

test('successive fresh measurements do not shorten catch-up at the old threshold', () => {
  for (const bytes of [13 * GiB, 8 * GiB + 1, 8 * GiB, 7 * GiB, 4 * GiB + 1])
    assert.equal(budget(bytes), 600);
  assert.equal(budget(4 * GiB), 180);
  assert.equal(budget(3 * GiB), 180);
  assert.equal(budget(5 * GiB), 600);
});
