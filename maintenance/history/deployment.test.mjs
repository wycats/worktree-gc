import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { readDeployment } from './deployment.mjs';

test('driver requires a private enabled deployment and preserves its exact identities', () => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'maintenance-config-')));
  try {
    const path = join(root, 'deployment.json');
    const config = JSON.parse(readFileSync(new URL('../deployment.example.json', import.meta.url)));
    const write = () => writeFileSync(path, JSON.stringify(config), { mode: 0o600 });
    write();
    assert.throws(() => readDeployment(path), /disabled/);
    config.enabled = true;
    write();
    assert.deepEqual(readDeployment(path), config);
    chmodSync(path, 0o644);
    assert.throws(() => readDeployment(path), /private/);
    chmodSync(path, 0o600);
    symlinkSync(path, join(root, 'link.json'));
    assert.throws(() => readDeployment(join(root, 'link.json')), /canonical/);
    config.source = '/example/../another';
    write();
    assert.throws(() => readDeployment(path), /Invalid source/);
  } finally {
    rmSync(root, { recursive: true });
  }
});
