import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
  canonicalLockBytes,
  ComplianceError,
  deterministicUuid,
  generateCompliance,
  normalizeLicense,
  normalizeLicenseDocument,
  PRODUCT_LICENSE,
  PRODUCT_LICENSE_SHA256,
  parseCargoLock,
  parsePnpmPackageRecords,
} from '../generate-compliance.mjs';
import {
  discoverPrivateRoots,
  ProvenanceError,
  scanArtifactPaths,
} from '../build-provenance.mjs';

const sha256 = (value) =>
  createHash('sha256').update(value).digest('hex');

test('lock evidence canonicalizes LF and CRLF inputs to identical bytes and hashes', () => {
  const fixtures = [
    `version = 4

[[package]]
name = "alpha"
version = "1.2.3"
`,
    `lockfileVersion: '9.0'

packages:

  alpha@1.2.3:
    resolution: {integrity: sha256-ZGVm}

snapshots:
`,
  ];
  for (const fixture of fixtures) {
    const lf = canonicalLockBytes(Buffer.from(fixture), 'fixture lock');
    const crlf = canonicalLockBytes(
      Buffer.from(fixture.replaceAll('\n', '\r\n')),
      'fixture lock',
    );
    assert.deepEqual(crlf, lf);
    assert.equal(crlf.includes(0x0d), false);
    assert.equal(sha256(crlf), sha256(lf));
  }
});

test('lock evidence rejects invalid UTF-8 instead of hashing replacement text', () => {
  assert.throws(
    () => canonicalLockBytes(Buffer.from([0xff]), 'Cargo.lock'),
    (error) =>
      error instanceof ComplianceError &&
      error.code === 'LOCK_ENCODING' &&
      !error.message.includes('\ufffd'),
  );
});

test('Cargo.lock parser pins source and checksum without guessing metadata', () => {
  const packages = parseCargoLock(`version = 4

[[package]]
name = "alpha"
version = "1.2.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[[package]]
name = "local"
version = "0.2.0"
`);
  assert.deepEqual(
    packages.get(
      'alpha\0' +
        '1.2.3\0' +
        'registry+https://github.com/rust-lang/crates.io-index',
    ),
    {
      name: 'alpha',
      version: '1.2.3',
      source: 'registry+https://github.com/rust-lang/crates.io-index',
      checksum: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    },
  );
  assert.equal(packages.get(`local\0${'0.2.0'}\0`).checksum, null);
});

test('pnpm lock parser preserves exact SRI evidence and peer variants', () => {
  const records = parsePnpmPackageRecords(`lockfileVersion: '9.0'

packages:

  '@scope/pkg@2.0.0':
    resolution: {integrity: sha512-YWJjZA==}

  peerful@1.0.0(peer@3.0.0):
    resolution: {integrity: sha256-ZGVm}

snapshots:
`);
  assert.equal(records.get('@scope/pkg@2.0.0').integrity, 'sha512-YWJjZA==');
  assert.equal(
    records.get('peerful@1.0.0(peer@3.0.0)').integrity,
    'sha256-ZGVm',
  );
});

test('parsers fail closed when lock evidence is absent', () => {
  assert.throws(
    () => parseCargoLock('version = 4\n'),
    (error) => error instanceof ComplianceError && error.code === 'CARGO_LOCK',
  );
  assert.throws(
    () => parsePnpmPackageRecords('lockfileVersion: 9\n'),
    (error) => error instanceof ComplianceError && error.code === 'PNPM_LOCK',
  );
});

test('license declarations are normalized without synthesizing license text', () => {
  assert.equal(normalizeLicense(' MIT OR Apache-2.0 '), 'MIT OR Apache-2.0');
  assert.equal(
    normalizeLicense([{ type: 'MIT' }, { type: 'Apache-2.0' }]),
    'MIT OR Apache-2.0',
  );
  assert.equal(normalizeLicense({ type: 'OFL-1.1' }), 'OFL-1.1');
  assert.equal(normalizeLicense(null), null);
});

test('embedded license documents use stable line endings without trailing whitespace', () => {
  assert.equal(
    normalizeLicenseDocument('alpha \r\nbeta\t\r\ngamma  '),
    'alpha\nbeta\ngamma',
  );
});

test('CycloneDX serial UUID is deterministic and RFC-shaped', () => {
  const one = deterministicUuid('locked evidence');
  const two = deterministicUuid('locked evidence');
  assert.equal(one, two);
  assert.match(
    one,
    /^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
  );
});

test('product license is the approved unmodified MPL-2.0 text', () => {
  assert.match(PRODUCT_LICENSE, /^Mozilla Public License Version 2\.0\n/);
  assert.match(PRODUCT_LICENSE, /3\.1\. Distribution of Source Form/);
  assert.match(PRODUCT_LICENSE, /Mozilla Foundation is the license steward/);
  assert.equal(sha256(PRODUCT_LICENSE), PRODUCT_LICENSE_SHA256);
});

test('compliance receipts require a passing distribution provenance result', async () => {
  await assert.rejects(
    generateCompliance({
      projectRoot: process.cwd(),
    }),
    (error) =>
      error instanceof ProvenanceError && error.code === 'PROVENANCE_REQUIRED',
  );
});

test('compliance generation re-hashes the current staged root before metadata or writes', async (t) => {
  const stage = await mkdtemp(path.join(os.tmpdir(), 'index-compliance-stage-'));
  t.after(() => rm(stage, { recursive: true, force: true }));
  const executable = path.join(stage, 'index.exe');
  await writeFile(executable, Buffer.from('MZaaaa'));
  const roots = await discoverPrivateRoots({ projectRoot: process.cwd() });
  const receipt = await scanArtifactPaths([stage], roots);
  await writeFile(executable, Buffer.from('MZbbbb'));

  await assert.rejects(
    generateCompliance({
      projectRoot: process.cwd(),
      provenanceResult: receipt,
      stagedRoot: stage,
    }),
    (error) =>
      error instanceof ProvenanceError && error.code === 'PROVENANCE_MISMATCH',
  );
});
