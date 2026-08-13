import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const root = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  '..',
);
const schema = JSON.parse(
  await readFile(path.join(root, 'release', 'manifest.schema.json'), 'utf8'),
);
const product = JSON.parse(
  await readFile(path.join(root, 'product.json'), 'utf8'),
);

test('release manifest identifies one complete public-source product', () => {
  assert.equal(schema['x-contract'].distribution, 'complete-product');
  assert.equal(schema['x-contract'].publisher, product.publisher);
  assert.equal(schema['x-contract'].license, product.productLicense.spdx);
  assert.equal(
    schema.properties.source.properties.repository.const,
    product.canonical.repository.url,
  );
  assert.equal(schema.properties.source.properties.visibility.const, 'public');
  assert.equal(schema.properties.source.properties.dirty.const, false);
  assert.deepEqual(Object.keys(schema.properties).sort(), [
    'artifacts',
    'productId',
    'productVersion',
    'releaseEvidence',
    'schemaVersion',
    'source',
  ]);
});

test('release artifacts retain source binding, signing, and compliance evidence', () => {
  const evidence = schema.$defs.releaseEvidence;
  assert.deepEqual(
    [...evidence.required].sort(),
    [
      'checksumManifestPath',
      'complianceReceiptPath',
      'licensePath',
      'licenseSpdx',
      'noticePaths',
      'provenanceReceiptPath',
      'sbomPath',
      'signingEvidencePaths',
    ].sort(),
  );
  assert.equal(evidence.properties.licensePath.const, 'LICENSE');
  assert.equal(evidence.properties.licenseSpdx.const, 'MPL-2.0');
  assert.equal(
    evidence.properties.complianceReceiptPath.const,
    'release/compliance/generation-receipt.json',
  );
  assert.deepEqual(schema.$defs.artifact.properties.role.enum, [
    'portable-executable',
    'installer-msi',
    'installer-nsis',
  ]);
  assert.equal(schema.$defs.artifact.properties.signing.properties.status.const, 'signed');
});
