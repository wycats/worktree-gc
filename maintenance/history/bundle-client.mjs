// Build tooling only. No installation scripts or development node_modules are
// needed at runtime. Qualification still belongs to the owning SDK release.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { isBuiltin } from 'node:module';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

export async function bundleClient(build, source, output, zodPackage) {
  assert.equal(realpathSync(source), source, 'Use the qualified canonical source');
  const native = join(source, 'packages/profile-lock/index.js');
  const host = join(source, 'src/storage/sqlite/native-storage.ts');
  const manifest = JSON.parse(readFileSync(join(source, 'package.json')));
  const zod = JSON.parse(readFileSync(join(zodPackage, 'package.json')));
  assert.equal(zod.name, 'zod');
  assert.equal(zod.version, manifest.dependencies.zod, 'Zod must match the qualified SDK version exactly');
  const result = await build({
    stdin: { contents: `export { createNativeSQLiteStorage } from ${JSON.stringify(host)};\n`
      + `export { readDirectoryVolumeIdentity } from ${JSON.stringify(native)};`,
    resolveDir: source, sourcefile: 'maintenance-client-entry.mjs' },
    absWorkingDir: source, outfile: output, bundle: true, platform: 'node',
    format: 'esm', target: 'node22', write: false, metafile: true,
    plugins: [{ name: 'qualified-workspace-source', setup(builder) {
      builder.onResolve({ filter: /^@workspace\/profile-lock$/ }, () => ({ path: native }));
      builder.onResolve({ filter: /^zod$/ }, () => ({ path: join(realpathSync(zodPackage), 'index.js') }));
    } }],
  });
  assert.equal(result.outputFiles.length, 1);
  for (const file of Object.values(result.metafile.outputs))
    for (const dependency of file.imports)
      assert(!dependency.external || isBuiltin(dependency.path), `Unbundled runtime dependency: ${dependency.path}`);
  const hash = bytes => createHash('sha256').update(bytes).digest('hex');
  const inputs = Object.fromEntries(Object.keys(result.metafile.inputs)
    .filter(path => path !== 'maintenance-client-entry.mjs')
    .map(path => [path, hash(readFileSync(resolve(source, path)))]));
  writeFileSync(output, result.outputFiles[0].contents, { flag: 'wx', mode: 0o600 });
  return { clientSha256: hash(result.outputFiles[0].contents), inputs,
    externalImports: [...new Set(Object.values(result.metafile.outputs)
      .flatMap(file => file.imports.filter(item => item.external).map(item => item.path)))] };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [source, output, esbuildModule, zodPackage] = process.argv.slice(2);
  assert(source && output && esbuildModule && zodPackage,
    'Usage: bundle-client SOURCE OUTPUT ESBUILD_MODULE ZOD_PACKAGE');
  const { build } = await import(pathToFileURL(esbuildModule));
  console.log(JSON.stringify(await bundleClient(build, source, output, zodPackage), null, 2));
}
