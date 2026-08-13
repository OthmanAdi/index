import assert from 'node:assert/strict';
import {
  mkdtemp,
  mkdir,
  readFile,
  rm,
  symlink,
  unlink,
  writeFile,
} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  ENCODED_FLAG_SEPARATOR,
  PROVENANCE_SCHEMA,
  ProvenanceError,
  effectiveRustFlags,
  genericTauriArguments,
  productBuildArguments,
  rawBuildArtifactInputs,
  remapPathFlags,
  remappedEnvironment,
  requirePassingProvenanceResult,
  scanArtifactPaths,
  scanByteBuffers,
} from '../build-provenance.mjs';

const windowsRoots = {
  project: String.raw`C:\Users\private-user\Documents\index`,
  cargoHome: String.raw`C:\Users\private-user\.cargo`,
  rustupHome: String.raw`C:\Users\private-user\.rustup`,
  rustcSysroot: String.raw`C:\Users\private-user\.rustup\toolchains\stable`,
  cargoTarget: String.raw`C:\Users\private-user\Documents\index\src-tauri\target`,
};
const projectRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  '..',
);

function utf16be(value) {
  const little = Buffer.from(value, 'utf16le');
  const big = Buffer.alloc(little.length);
  for (let index = 0; index < little.length; index += 2) {
    big[index] = little[index + 1];
    big[index + 1] = little[index];
  }
  return big;
}

function peBytes(content = 'remapped') {
  return Buffer.concat([Buffer.from('MZ'), Buffer.from(content)]);
}

function msiBytes(content = 'compressed') {
  return Buffer.concat([
    Buffer.from('d0cf11e0a1b11ae1', 'hex'),
    Buffer.from(content),
  ]);
}

test('generic Tauri route rejects build and feature injection across separators', () => {
  const rejectedArguments = [
    ['build'],
    ['--', 'build'],
    ['build', '--features', 'alternate-surface'],
    ['--features', 'alternate-surface', '--', 'build'],
    ['--', 'build', '--features', 'alternate-surface'],
    ['--features=alternate-surface', '--', 'dev'],
    ['dev', '--', '--features', 'alternate-surface'],
    ['-F', 'alternate-surface', '--', 'dev'],
    ['dev', '--', '-F=alternate-surface'],
  ];

  for (const args of rejectedArguments) {
    assert.throws(
      () => genericTauriArguments(args),
      (error) =>
        error instanceof ProvenanceError &&
        error.code === 'CLI' &&
        /tauri:build/u.test(error.message),
      `expected rejection for ${JSON.stringify(args)}`,
    );
  }
});

test('generic Tauri route preserves development pass-through', () => {
  assert.deepEqual(genericTauriArguments(['dev']), ['dev']);
  assert.deepEqual(
    genericTauriArguments(['--', 'dev', '--', '--host', '127.0.0.1']),
    ['dev', '--', '--host', '127.0.0.1'],
  );
});

test('the product route owns build and rejects feature selection', () => {
  assert.deepEqual(productBuildArguments([]), ['build']);
  assert.deepEqual(productBuildArguments(['--debug']), ['build', '--debug']);
  for (const args of [
    ['build'],
    ['--', 'build'],
    ['--features', 'alternate-surface'],
    ['--', '--features=alternate-surface'],
    ['-F', 'alternate-surface'],
    ['-F=alternate-surface'],
  ]) {
    assert.throws(
      () => productBuildArguments(args),
      (error) => error instanceof ProvenanceError && error.code === 'CLI',
      `expected product route rejection for ${JSON.stringify(args)}`,
    );
  }
});

async function temporaryTree(t, prefix) {
  const root = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(() => rm(root, { recursive: true, force: true }));
  return root;
}

test('product package, binary, library, and lock root use INDEX names', async () => {
  const packageContract = JSON.parse(
    await readFile(path.join(projectRoot, 'package.json'), 'utf8'),
  );
  const cargoToml = (
    await readFile(path.join(projectRoot, 'src-tauri', 'Cargo.toml'), 'utf8')
  ).replace(/\r\n?/gu, '\n');
  const cargoLock = (
    await readFile(path.join(projectRoot, 'src-tauri', 'Cargo.lock'), 'utf8')
  ).replace(/\r\n?/gu, '\n');
  const main = (
    await readFile(path.join(projectRoot, 'src-tauri', 'src', 'main.rs'), 'utf8')
  ).replace(/\r\n?/gu, '\n');
  const provenanceHelper = await readFile(
    path.join(projectRoot, 'scripts', 'release', 'build-provenance.mjs'),
    'utf8',
  );
  assert.equal(packageContract.name, 'index');
  assert.equal(
    packageContract.scripts['tauri:build'],
    'node scripts/release/build-provenance.mjs build',
  );
  assert.match(cargoToml, /^\[package\]\nname = "index"$/m);
  assert.match(cargoToml, /^\[lib\]\nname = "index_lib"$/m);
  assert.match(cargoLock, /\[\[package\]\]\nname = "index"\nversion = "0\.2\.0"/);
  assert.match(main, /\bindex_lib::run\(\)/);
  assert.doesNotMatch(
    `${JSON.stringify(packageContract)}\n${cargoToml}\n${main}`,
    /\bplumb(?:_lib)?\b/,
  );
  assert.match(
    provenanceHelper,
    /spawn\(command, args, \{[\s\S]{0,180}shell: false,/u,
  );
  assert.match(
    provenanceHelper,
    /runWithRemap\(process\.execPath, \[tauriCliPath\(\), \.\.\.args\]/u,
  );
});

test('remap flags are deterministic, cover Windows slash variants, and preserve flags', () => {
  const flags = remapPathFlags(windowsRoots);
  assert.deepEqual(flags, remapPathFlags(windowsRoots));
  const backslashFlags = flags.filter((flag) => !flag.includes('C:/'));
  assert.ok(
    backslashFlags.findIndex((flag) => flag.includes('Documents\\index=')) <
      backslashFlags.findIndex((flag) => flag.includes('src-tauri\\target=')),
  );
  assert.ok(
    backslashFlags.findIndex((flag) => flag.includes('.rustup=')) <
      backslashFlags.findIndex((flag) => flag.includes('toolchains\\stable=')),
  );
  assert.ok(
    flags.some((flag) =>
      flag.includes(
        String.raw`--remap-path-prefix=C:\Users\private-user\Documents\index=`,
      ),
    ),
  );
  assert.ok(
    flags.some((flag) =>
      flag.includes('--remap-path-prefix=C:/Users/private-user/Documents/index='),
    ),
  );

  const encoded = ['-C', 'debuginfo=0'].join(ENCODED_FLAG_SEPARATOR);
  const environment = remappedEnvironment(windowsRoots, {
    CARGO_ENCODED_RUSTFLAGS: encoded,
    RUSTFLAGS: '-C target-cpu=native',
  });
  assert.deepEqual(
    environment.CARGO_ENCODED_RUSTFLAGS.split(ENCODED_FLAG_SEPARATOR).slice(0, 2),
    ['-C', 'debuginfo=0'],
  );
  assert.equal(Object.hasOwn(environment, 'RUSTFLAGS'), false);
  assert.deepEqual(
    effectiveRustFlags({ RUSTFLAGS: '-C "target-feature=+crt-static"' }),
    ['-C', 'target-feature=+crt-static'],
  );
  assert.deepEqual(
    effectiveRustFlags({
      CARGO_ENCODED_RUSTFLAGS: '',
      RUSTFLAGS: '-C target-cpu=native',
    }),
    [],
  );
  assert.deepEqual(
    effectiveRustFlags({
      RUSTFLAGS: String.raw`--remap-path-prefix="C:\Program Files\Rust"="D:\safe root"`,
    }),
    [String.raw`--remap-path-prefix=C:\Program Files\Rust=D:\safe root`],
  );
  assert.throws(
    () => effectiveRustFlags({ RUSTFLAGS: '-C "unterminated' }),
    (error) => error instanceof ProvenanceError && error.code === 'RUSTFLAGS',
  );
  assert.throws(
    () =>
      effectiveRustFlags({
        CARGO_ENCODED_RUSTFLAGS: `-C${ENCODED_FLAG_SEPARATOR}${ENCODED_FLAG_SEPARATOR}opt-level=2`,
      }),
    (error) => error instanceof ProvenanceError && error.code === 'RUSTFLAGS',
  );
  assert.deepEqual(effectiveRustFlags({ RUSTFLAGS: '--cfg ""' }), ['--cfg', '']);
});

test('scanner detects ANSI, UTF-16LE, and UTF-16BE roots without returning paths', () => {
  const privatePath = String.raw`C:\Users\private-user\Documents\index\src-tauri\src\main.rs`;
  const result = scanByteBuffers(
    [
      Buffer.from(privatePath, 'latin1'),
      Buffer.from(privatePath, 'utf16le'),
      utf16be(privatePath),
    ],
    windowsRoots,
  );
  assert.equal(result.passed, false);
  assert.deepEqual(
    new Set(result.findings.map((finding) => finding.encoding)),
    new Set(['ansi', 'utf16le', 'utf16be']),
  );
  assert.match(JSON.stringify(result), /project/);
  assert.doesNotMatch(JSON.stringify(result), /private-user|C:\\\\Users/);
});

test('scanner detects odd-offset UTF-16 paths and does not mistake URLs for UNC roots', () => {
  const privatePath = String.raw`C:\Users\private-user\Documents\index\src\main.rs`;
  const oddLittle = Buffer.concat([
    Buffer.from([0xff]),
    Buffer.from(privatePath, 'utf16le'),
  ]);
  const oddBig = Buffer.concat([Buffer.from([0xff]), utf16be(privatePath)]);
  const result = scanByteBuffers(
    [oddLittle, oddBig, Buffer.from('https://example.com/release/file')],
    windowsRoots,
  );
  assert.ok(
    result.findings.some(
      (finding) => finding.category === 'project' && finding.encoding === 'utf16le',
    ),
  );
  assert.ok(
    result.findings.some(
      (finding) => finding.category === 'project' && finding.encoding === 'utf16be',
    ),
  );
  assert.equal(
    result.findings.some((finding) => finding.category === 'windows-unc-root'),
    false,
  );
});

test('generic path checks require credible textual paths instead of binary prefixes', () => {
  const result = scanByteBuffers(
    [
      Buffer.from(String.raw`MZ C:\a\b \\a\b\c //a/b/c \\?\UNC\a\b`),
      Buffer.from(
        `${String.raw`MZ G:\H a:\Z,g Q:\:m:u: https://host/path file://server/share \\?\UNC`}${'\\'} ${String.raw`//?/UNC/.//..//?//cwd/payload/cwd/session_meta/payload/cwd/projectPath/project_path \\.\NUL`}`,
      ),
    ],
    windowsRoots,
  );
  assert.ok(
    result.findings.some(
      (finding) => finding.category === 'windows-drive-root',
    ),
  );
  assert.ok(
    result.findings.some(
      (finding) => finding.category === 'windows-unc-root',
    ),
  );
  assert.equal(
    result.findings
      .filter(
        (finding) =>
          finding.category === 'windows-drive-root' ||
          finding.category === 'windows-unc-root',
      )
      .reduce((total, finding) => total + finding.count, 0),
    4,
  );
});

test('distribution scan rejects adjacent PDB files with normalized evidence', async (t) => {
  const temporary = await temporaryTree(t, 'index-provenance-test-');
  await mkdir(path.join(temporary, 'bundle'));
  await writeFile(path.join(temporary, 'index.exe'), peBytes());
  await writeFile(path.join(temporary, 'index.pdb'), Buffer.from('symbols'));
  const result = await scanArtifactPaths([temporary], windowsRoots);
  assert.equal(result.passed, false);
  assert.deepEqual(result.findings, [
    { category: 'distributable-pdb', encoding: 'file', count: 1 },
  ]);
  assert.doesNotMatch(JSON.stringify(result), /provenance-test|Users[\\/]/);
});

test('raw-build scan tolerates an adjacent PDB but staged distribution scan rejects it', async (t) => {
  const temporary = await temporaryTree(t, 'index-raw-build-test-');
  await writeFile(path.join(temporary, 'index.exe'), peBytes());
  await writeFile(path.join(temporary, 'index.pdb'), Buffer.from('symbols'));
  const raw = await scanArtifactPaths([temporary], windowsRoots, {
    mode: 'raw-build',
  });
  assert.equal(raw.passed, true);
  assert.equal(raw.payloadInspection, 'not-enforced-for-raw-build');
  const staged = await scanArtifactPaths([temporary], windowsRoots);
  assert.equal(staged.passed, false);
  assert.ok(
    staged.findings.some((finding) => finding.category === 'distributable-pdb'),
  );
});

test('raw-build scan gates private roots while distribution retains generic path checks', async (t) => {
  const temporary = await temporaryTree(t, 'index-raw-path-policy-');
  const generic = path.join(temporary, 'generic.exe');
  const privateArtifact = path.join(temporary, 'private.exe');
  await writeFile(generic, peBytes(String.raw` C:\Windows\System32`));
  await writeFile(
    privateArtifact,
    peBytes(String.raw`C:\Users\private-user\Documents\index\source.rs`),
  );

  const rawGeneric = await scanArtifactPaths([generic], windowsRoots, {
    mode: 'raw-build',
  });
  assert.equal(rawGeneric.passed, true);
  assert.equal(rawGeneric.findings.length, 0);

  const validationGeneric = await scanArtifactPaths([generic], windowsRoots, {
    mode: 'validation',
  });
  assert.equal(validationGeneric.passed, false);
  assert.ok(
    validationGeneric.findings.some(
      (finding) => finding.category === 'windows-drive-root',
    ),
  );

  const rawPrivate = await scanArtifactPaths([privateArtifact], windowsRoots, {
    mode: 'raw-build',
  });
  assert.equal(rawPrivate.passed, false);
  assert.ok(
    rawPrivate.findings.some(
      (finding) =>
        finding.category === 'project' ||
        finding.category === 'windows-user-root',
    ),
  );
});

test('automatic raw-build scan selects only the route-owned portable executable', async (t) => {
  const temporary = await temporaryTree(t, 'index-raw-build-selection-');
  const release = path.join(temporary, 'src-tauri', 'target', 'release');
  await mkdir(path.join(release, 'bundle', 'nsis'), { recursive: true });
  await mkdir(path.join(release, 'deps'), { recursive: true });
  await writeFile(path.join(release, 'index.exe'), peBytes('remapped'));
  await writeFile(path.join(release, 'index.pdb'), Buffer.from('symbols'));
  await writeFile(
    path.join(release, 'bundle', 'nsis', 'old-setup.exe'),
    peBytes(String.raw`C:\Users\private-user\Documents\old-installer`),
  );
  await writeFile(
    path.join(release, 'deps', 'internal.rlib'),
    Buffer.from(String.raw`C:\Users\private-user\.rustup\toolchains`),
  );

  const inputs = await rawBuildArtifactInputs(
    temporary,
    {},
    ['build', '--features', 'alternate-surface'],
    'index.exe',
  );
  assert.deepEqual(inputs, [path.join(release, 'index.exe')]);
  const result = await scanArtifactPaths(inputs, windowsRoots, {
    mode: 'raw-build',
  });
  assert.equal(result.passed, true);
  assert.equal(result.filesScanned, 1);

  await writeFile(
    path.join(release, 'plumb_lib.dll'),
    Buffer.from(String.raw`C:\Users\private-user\.rustup\toolchains`),
  );
  await assert.rejects(
    rawBuildArtifactInputs(
      temporary,
      {},
      ['build', '--features', 'alternate-surface'],
      'index.exe',
    ),
    (error) =>
      error instanceof ProvenanceError &&
      error.code === 'RAW_BUILD_CONTAMINATION',
  );
});

test('raw-build artifact selection honors explicit target, profile, and target root', async (t) => {
  const temporary = await temporaryTree(t, 'index-explicit-target-');
  const project = path.join(temporary, 'project');
  const executable = path.join(
    project,
    'private-target',
    'x86_64-pc-windows-msvc',
    'debug',
    'index.exe',
  );
  await mkdir(path.dirname(executable), { recursive: true });
  await writeFile(executable, peBytes());
  const inputs = await rawBuildArtifactInputs(
    project,
    { CARGO_TARGET_DIR: 'private-target' },
    ['build', '--target', 'x86_64-pc-windows-msvc', '--debug'],
    'index.exe',
  );
  assert.deepEqual(inputs, [executable]);
  await assert.rejects(
    rawBuildArtifactInputs(
      project,
      {},
      ['build'],
      'plumb.exe',
    ),
    (error) =>
      error instanceof ProvenanceError &&
      error.code === 'RAW_BUILD_ARTIFACT',
  );
  await assert.rejects(
    rawBuildArtifactInputs(
      project,
      {},
      ['build', '--target', '..\\outside'],
      'index.exe',
    ),
    (error) =>
      error instanceof ProvenanceError &&
      error.code === 'RAW_BUILD_TARGET',
  );
});

test('raw-build root contamination fails before private bytes can be hidden by exact selection', async (t) => {
  const temporary = await temporaryTree(t, 'index-raw-contamination-');
  const release = path.join(temporary, 'src-tauri', 'target', 'release');
  await mkdir(release, { recursive: true });
  await writeFile(path.join(release, 'index.exe'), peBytes('current'));
  await writeFile(
    path.join(release, 'old-product.exe'),
    peBytes('apparently clean'),
  );
  await assert.rejects(
    rawBuildArtifactInputs(
      temporary,
      {},
      ['build'],
      'index.exe',
    ),
    (error) =>
      error instanceof ProvenanceError &&
      error.code === 'RAW_BUILD_CONTAMINATION' &&
      !/old-product/u.test(error.message),
  );
  const missingProject = path.join(temporary, 'missing-project');
  assert.deepEqual(
    await rawBuildArtifactInputs(
      missingProject,
      {},
      ['build'],
      'index.exe',
      { allowMissingDirectory: true },
    ),
    [
      path.join(
        missingProject,
        'src-tauri',
        'target',
        'release',
        'index.exe',
      ),
    ],
  );
});

test('ambiguous direct NSIS executable is rejected without an explicit payload contract', async (t) => {
  const temporary = await temporaryTree(t, 'index-nsis-test-');
  const stage = path.join(temporary, 'stage');
  const extracted = path.join(temporary, 'extracted');
  await mkdir(stage);
  await mkdir(extracted);
  const installer = path.join(stage, 'INDEX_0.2.0_x64-setup.exe');
  await writeFile(installer, peBytes('nsis-container'));
  await writeFile(path.join(extracted, 'index.exe'), peBytes('installed'));

  await assert.rejects(
    scanArtifactPaths([installer], windowsRoots),
    (error) => error instanceof ProvenanceError && error.code === 'DISTRIBUTION_ROOT',
  );
  const ambiguous = await scanArtifactPaths([stage], windowsRoots);
  assert.equal(ambiguous.passed, false);
  assert.ok(
    ambiguous.findings.some(
      (finding) => finding.category === 'ambiguous-distribution-executable',
    ),
  );
  const contracted = await scanArtifactPaths([stage], windowsRoots, {
    payloadContracts: [
      {
        containerPath: 'INDEX_0.2.0_x64-setup.exe',
        root: extracted,
      },
    ],
  });
  assert.equal(contracted.passed, true);
  assert.equal(contracted.payloadInspection, 'verified-extracted-payloads');
  assert.deepEqual(contracted.payloads.map((payload) => payload.containerPath), [
    'INDEX_0.2.0_x64-setup.exe',
  ]);
  assert.doesNotMatch(JSON.stringify(contracted), /index-nsis-test|Users[\\/]/);
});

test('MSI File-table portable identity is never accepted for NSIS', async (t) => {
  const temporary = await temporaryTree(t, 'index-nsis-msi-key-test-');
  const stage = path.join(temporary, 'stage');
  const extracted = path.join(temporary, 'extracted');
  await mkdir(stage);
  await mkdir(extracted);
  await writeFile(
    path.join(stage, 'INDEX_0.2.0_x64-setup.exe'),
    peBytes('nsis-container'),
  );
  await writeFile(path.join(extracted, 'Path'), peBytes('renamed-portable'));

  const result = await scanArtifactPaths([stage], windowsRoots, {
    payloadContracts: [
      {
        containerPath: 'INDEX_0.2.0_x64-setup.exe',
        root: extracted,
      },
    ],
  });
  assert.equal(result.passed, false);
  assert.ok(
    result.findings.some(
      (finding) =>
        finding.category === 'extracted-payload-missing-portable',
    ),
  );
  assert.equal(result.payloads[0].portable, null);
});

test('portable executable name is accepted only at the staged root', async (t) => {
  const stage = await temporaryTree(t, 'index-nested-exe-test-');
  const nested = path.join(stage, 'bundle', 'nsis');
  await mkdir(nested, { recursive: true });
  await writeFile(path.join(nested, 'index.exe'), peBytes('installer-shaped'));
  const result = await scanArtifactPaths([stage], windowsRoots);
  assert.equal(result.passed, false);
  assert.ok(
    result.findings.some(
      (finding) => finding.category === 'ambiguous-distribution-executable',
    ),
  );
});

test('MSI classification accepts the unique root File-table key emitted by 7-Zip', async (t) => {
  const temporary = await temporaryTree(t, 'index-msi-test-');
  const stage = path.join(temporary, 'stage');
  const extracted = path.join(temporary, 'extracted');
  await mkdir(stage);
  await mkdir(extracted);
  await writeFile(
    path.join(stage, 'INDEX_0.2.0_x64.msi'),
    msiBytes(String.raw`compressed C:\Windows\System32`),
  );
  await writeFile(path.join(extracted, 'Path'), peBytes('installed'));
  const unverified = await scanArtifactPaths([stage], windowsRoots);
  assert.equal(unverified.passed, false);
  assert.ok(
    unverified.findings.some(
      (finding) => finding.category === 'compressed-payload-unverified',
    ),
  );
  const verified = await scanArtifactPaths([stage], windowsRoots, {
    payloadContracts: [
      {
        containerPath: 'INDEX_0.2.0_x64.msi',
        root: extracted,
      },
    ],
  });
  assert.equal(verified.passed, true);
  assert.equal(verified.artifacts[0].kind, 'installer-msi');
  assert.deepEqual(verified.payloads[0].portable, {
    path: 'Path',
    representation: 'msi-file-table-key',
    sizeBytes: peBytes('installed').length,
    sha256: verified.payloads[0].artifacts[0].sha256,
  });
});

test('MSI extracted payload identity rejects absent, arbitrary, nested, and multiple PE candidates', async (t) => {
  const scenarios = [
    {
      name: 'absent',
      files: [['metadata', Buffer.from('not portable')]],
      category: 'extracted-payload-missing-portable',
    },
    {
      name: 'arbitrary',
      files: [['Application', peBytes('renamed')]],
      category: 'extracted-payload-unrecognized-portable',
    },
    {
      name: 'nested-key',
      files: [['nested/Path', peBytes('nested')]],
      category: 'extracted-payload-unrecognized-portable',
    },
    {
      name: 'wrong-case-key',
      files: [['path', peBytes('wrong-case')]],
      category: 'extracted-payload-unrecognized-portable',
    },
    {
      name: 'multiple',
      files: [
        ['Path', peBytes('table-key')],
        ['index.exe', peBytes('canonical')],
      ],
      category: 'extracted-payload-ambiguous-portable',
    },
  ];

  for (const scenario of scenarios) {
    await t.test(scenario.name, async (subtest) => {
      const temporary = await temporaryTree(
        subtest,
        `index-msi-identity-${scenario.name}-`,
      );
      const stage = path.join(temporary, 'stage');
      const extracted = path.join(temporary, 'extracted');
      await mkdir(stage);
      await mkdir(extracted);
      await writeFile(
        path.join(stage, 'INDEX_0.2.0_x64.msi'),
        msiBytes('container'),
      );
      for (const [relative, bytes] of scenario.files) {
        const target = path.join(extracted, relative);
        await mkdir(path.dirname(target), { recursive: true });
        await writeFile(target, bytes);
      }

      const result = await scanArtifactPaths([stage], windowsRoots, {
        payloadContracts: [
          {
            containerPath: 'INDEX_0.2.0_x64.msi',
            root: extracted,
          },
        ],
      });
      assert.equal(result.passed, false);
      assert.ok(
        result.findings.some(
          (finding) => finding.category === scenario.category,
        ),
      );
      assert.equal(result.payloads[0].portable, null);
    });
  }
});

test('compressed containers keep exact private-root checks while generic checks use extracted payloads', async (t) => {
  const temporary = await temporaryTree(t, 'index-container-path-test-');
  const stage = path.join(temporary, 'stage');
  const extracted = path.join(temporary, 'extracted');
  await mkdir(stage);
  await mkdir(extracted);
  await writeFile(
    path.join(stage, 'INDEX_0.2.0_x64.msi'),
    msiBytes(String.raw`C:\Users\private-user\Documents\index\source.rs`),
  );
  await writeFile(path.join(extracted, 'index.exe'), peBytes('installed'));
  const result = await scanArtifactPaths([stage], windowsRoots, {
    payloadContracts: [
      {
        containerPath: 'INDEX_0.2.0_x64.msi',
        root: extracted,
      },
    ],
  });
  assert.equal(result.passed, false);
  assert.ok(
    result.findings.some(
      (finding) =>
        finding.category === 'project' ||
        finding.category === 'windows-user-root',
    ),
  );
  assert.equal(
    result.findings.some(
      (finding) => finding.category === 'windows-drive-root',
    ),
    false,
  );
});

test('distribution stage rejects unlisted non-distribution files', async (t) => {
  const stage = await temporaryTree(t, 'index-unlisted-test-');
  await writeFile(path.join(stage, 'index.exe'), peBytes());
  await writeFile(path.join(stage, 'notes.txt'), Buffer.from('not a distribution artifact'));
  const result = await scanArtifactPaths([stage], windowsRoots);
  assert.equal(result.passed, false);
  assert.ok(
    result.findings.some(
      (finding) => finding.category === 'non-distribution-artifact',
    ),
  );
  assert.deepEqual(
    result.artifacts.map((artifact) => artifact.path),
    ['index.exe', 'notes.txt'],
  );
});

test('scanner refuses an explicit symbolic-link artifact input', async (t) => {
  const temporary = await temporaryTree(t, 'index-link-test-');
  const target = path.join(temporary, 'index.exe');
  const link = path.join(temporary, 'linked.exe');
  await writeFile(target, peBytes());
  try {
    await symlink(target, link, 'file');
  } catch (error) {
    if (process.platform === 'win32' && error?.code === 'EPERM') {
      t.skip('symbolic-link privilege is unavailable');
      return;
    }
    throw error;
  }
  await assert.rejects(
    scanArtifactPaths([link], windowsRoots, { mode: 'raw-build' }),
    (error) => error instanceof ProvenanceError && error.code === 'ARTIFACT_LINK',
  );
});

test('forged summary receipt is rejected and a current exact receipt passes', async (t) => {
  const stage = await temporaryTree(t, 'index-receipt-test-');
  await writeFile(path.join(stage, 'index.exe'), peBytes('current'));
  const receipt = await scanArtifactPaths([stage], windowsRoots);
  assert.equal(receipt.passed, true);
  assert.equal(receipt.schemaVersion, PROVENANCE_SCHEMA);
  assert.match(receipt.artifacts[0].sha256, /^[0-9a-f]{64}$/);
  assert.equal(receipt.artifacts[0].sizeBytes, peBytes('current').length);
  assert.equal(receipt.stagedRoot, '.');

  const forged = {
    schemaVersion: PROVENANCE_SCHEMA,
    mode: 'distribution',
    passed: true,
    stagedRoot: '.',
    filesScanned: 1,
    compressedContainers: 0,
    payloadInspection: 'not-applicable',
    findings: [],
  };
  await assert.rejects(
    requirePassingProvenanceResult(forged, {
      stagedRoot: stage,
      roots: windowsRoots,
    }),
    (error) =>
      error instanceof ProvenanceError && error.code === 'PROVENANCE_REQUIRED',
  );
  assert.deepEqual(
    await requirePassingProvenanceResult(receipt, {
      stagedRoot: stage,
      roots: windowsRoots,
      expectedPortableName: 'index.exe',
    }),
    receipt,
  );
  await assert.rejects(
    requirePassingProvenanceResult(receipt, {
      stagedRoot: stage,
      roots: windowsRoots,
      expectedPortableName: 'other.exe',
    }),
    (error) =>
      error instanceof ProvenanceError && error.code === 'PROVENANCE_PRODUCT',
  );
});

test('live verification rejects stale hashes and changed bytes of the same size', async (t) => {
  const stage = await temporaryTree(t, 'index-stale-test-');
  const executable = path.join(stage, 'index.exe');
  await writeFile(executable, peBytes('aaaa'));
  const receipt = await scanArtifactPaths([stage], windowsRoots);
  await writeFile(executable, peBytes('bbbb'));
  await assert.rejects(
    requirePassingProvenanceResult(receipt, {
      stagedRoot: stage,
      roots: windowsRoots,
    }),
    (error) =>
      error instanceof ProvenanceError && error.code === 'PROVENANCE_MISMATCH',
  );
});

test('live verification rejects extra and missing staged artifacts', async (t) => {
  const stage = await temporaryTree(t, 'index-inventory-test-');
  const executable = path.join(stage, 'index.exe');
  const extra = path.join(stage, 'extra.exe');
  await writeFile(executable, peBytes('product'));
  const receipt = await scanArtifactPaths([stage], windowsRoots);

  await writeFile(extra, peBytes('extra'));
  await assert.rejects(
    requirePassingProvenanceResult(receipt, {
      stagedRoot: stage,
      roots: windowsRoots,
    }),
    (error) =>
      error instanceof ProvenanceError && error.code === 'PROVENANCE_MISMATCH',
  );

  await unlink(extra);
  await unlink(executable);
  await assert.rejects(
    requirePassingProvenanceResult(receipt, {
      stagedRoot: stage,
      roots: windowsRoots,
    }),
    (error) =>
      error instanceof ProvenanceError && error.code === 'PROVENANCE_MISMATCH',
  );
});

test('live verification re-hashes the extracted payload bound to its installer', async (t) => {
  const temporary = await temporaryTree(t, 'index-payload-stale-test-');
  const stage = path.join(temporary, 'stage');
  const extracted = path.join(temporary, 'extracted');
  await mkdir(stage);
  await mkdir(extracted);
  await writeFile(path.join(stage, 'setup.exe'), peBytes('container'));
  const payloadExecutable = path.join(extracted, 'index.exe');
  await writeFile(payloadExecutable, peBytes('aaaa'));
  const payloadContracts = [
    {
      containerPath: 'setup.exe',
      root: extracted,
    },
  ];
  const receipt = await scanArtifactPaths([stage], windowsRoots, {
    payloadContracts,
  });
  assert.equal(receipt.passed, true);

  await writeFile(payloadExecutable, peBytes('bbbb'));
  await assert.rejects(
    requirePassingProvenanceResult(receipt, {
      stagedRoot: stage,
      roots: windowsRoots,
      payloadContracts,
    }),
    (error) =>
      error instanceof ProvenanceError && error.code === 'PROVENANCE_MISMATCH',
  );
});
