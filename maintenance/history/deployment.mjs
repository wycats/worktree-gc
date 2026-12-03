import assert from 'node:assert/strict';
import { constants, openSync, closeSync, fstatSync, readFileSync, realpathSync } from 'node:fs';
import { isAbsolute, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const strings = ["history_root","source","source_head","planning_runtime","everyday_runtime","physical_ssd","build_image","build_mount","build_uuid","gateway_root","capture_relative_path","planning_store","everyday_store","archive_mount","recovery_root","everyday_global","everyday_registry","planning_installed","planning_global","planning_archive","archive_uuid","physical_uuid","candidate_hash","planning_data","allowed_home","capture_restore_root","capture_source_head"];
const paths = ["history_root","source","planning_runtime","everyday_runtime","physical_ssd","build_image","build_mount","gateway_root","archive_mount","recovery_root","everyday_global","everyday_registry","planning_installed","planning_global","planning_archive","planning_data","allowed_home","capture_restore_root"];
const fields = new Set(['version', 'enabled', 'candidate_count', 'profiles', ...strings]);

export function readDeployment(input) {
  const path = input instanceof URL ? fileURLToPath(input) : input;
  assert(isAbsolute(path) && resolve(path) === path && realpathSync(path) === path, 'Deployment file must be canonical');
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = fstatSync(fd);
    assert(stat.isFile() && stat.uid === process.getuid() && (stat.mode & 0o077) === 0 && stat.size <= 65536,
      'Deployment must be a small private file owned by this user');
    const bytes = readFileSync(fd);
    assert(bytes.length <= 65536, 'Deployment file is too large');
    const value = JSON.parse(bytes);
    assert(value.version === 1 && value.enabled === true, 'Deployment is disabled or unsupported');
    assert(Object.keys(value).every(key => fields.has(key)), 'Unknown deployment setting');
    for (const key of strings) assert(typeof value[key] === 'string' && value[key].length > 0, 'Missing ' + key);
    for (const key of paths) assert(isAbsolute(value[key]) && resolve(value[key]) === value[key], 'Invalid ' + key);
    assert(!isAbsolute(value.capture_relative_path) && !value.capture_relative_path.split('/').some(p => p === '.' || p === '..'), 'Invalid relative capture path');
    for (const key of ['build_uuid', 'physical_uuid', 'archive_uuid', 'planning_store', 'everyday_store'])
      assert(/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i.test(value[key]), 'Invalid ' + key);
    for (const key of ['source_head', 'capture_source_head']) assert(/^[a-f0-9]{40}$/.test(value[key]), 'Invalid ' + key);
    assert(/^[a-f0-9]{64}$/.test(value.candidate_hash) && Number.isSafeInteger(value.candidate_count) && value.candidate_count > 0, 'Invalid frozen candidates');
    const names = new Set();
    assert(Array.isArray(value.profiles), 'Missing coverage profiles');
    for (const [name, home, kind] of value.profiles) {
      assert(typeof name === 'string' && name && !names.has(name) && typeof home === 'string' && isAbsolute(home)
        && ['codex', 'gateway-report', 'vscode'].includes(kind), 'Invalid coverage profile');
      names.add(name);
    }
    return Object.freeze(value);
  } finally { closeSync(fd); }
}
