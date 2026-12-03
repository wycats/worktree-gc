import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';

const driver = readFileSync(new URL('./capture-archive-driver.mjs', import.meta.url), 'utf8');
const GiB = 1024 ** 3;
const body = driver.slice(driver.indexOf('function maintenanceBudgetSeconds('), driver.indexOf('\nconst maintaining'));
const budget = new Function('GiB', `${body}; return maintenanceBudgetSeconds;`)(GiB);

test('catch-up begins only above twice the working target', () => {
  assert.equal(budget(4 * GiB), 180);
  assert.equal(budget(8 * GiB), 180);
  assert.equal(budget(8 * GiB + 1), 600);
});

test('a configured shorter cycle remains authoritative under backlog', () => {
  assert.equal(budget(13 * GiB, 60), 60);
  assert.equal(budget(13 * GiB, 180), 180);
});

test('catch-up returns to the normal bound when subsequent measured usage recedes', () => {
  assert.equal(budget(13 * GiB), 600);
  assert.equal(budget(7 * GiB), 180);
});
