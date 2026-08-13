#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  access,
  mkdir,
  readFile,
  readdir,
  realpath,
  writeFile,
} from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { requirePassingProvenanceResult } from './build-provenance.mjs';

export const GENERATOR_VERSION = '1.0.0';
export const TARGET_TRIPLE = 'x86_64-pc-windows-msvc';
export const PRODUCT_AUTHOR = 'Ahmad Othman Ammar Adi';
export const PRODUCT_LICENSE_SPDX = 'MPL-2.0';
export const PRODUCT_LICENSE_SHA256 =
  '3f3d9e0024b1921b067d6f7f88deb4a60cbe7a78e76c64e3f1d7fc3b779b9d04';
export const PRODUCT_LICENSE = (
  await readFile(fileURLToPath(new URL('../../LICENSE', import.meta.url)), 'utf8')
).replace(/\r\n?/gu, '\n');

export class ComplianceError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'ComplianceError';
    this.code = code;
  }
}

const sha256 = (value) =>
  createHash('sha256').update(value).digest('hex');

export function canonicalLockBytes(value, label = 'lockfile') {
  const bytes = Buffer.isBuffer(value) ? value : Buffer.from(value);
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new ComplianceError(
      'LOCK_ENCODING',
      `${label} is not UTF-8 text`,
    );
  }
  return Buffer.from(text.replace(/\r\n?/gu, '\n'), 'utf8');
}

const stableSort = (values, key) =>
  [...values].sort((left, right) => key(left).localeCompare(key(right)));

const pathExists = async (candidate) => {
  try {
    await access(candidate);
    return true;
  } catch {
    return false;
  }
};

function execFile(command, args, cwd) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd,
      shell: false,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    const stdout = [];
    const stderr = [];
    child.stdout.on('data', (chunk) => stdout.push(chunk));
    child.stderr.on('data', (chunk) => stderr.push(chunk));
    child.once('error', (error) => reject(error));
    child.once('close', (code) => {
      const output = Buffer.concat(stdout).toString('utf8');
      const errors = Buffer.concat(stderr).toString('utf8');
      if (code !== 0) {
        reject(
          new ComplianceError(
            'COMMAND',
            `${command} ${args.join(' ')} exited ${code}: ${errors.trim()}`,
          ),
        );
        return;
      }
      resolve({ stdout: output, stderr: errors });
    });
  });
}

function parseTomlString(line, key) {
  const match = line.match(new RegExp(`^${key}\\s*=\\s*("(?:[^"\\\\]|\\\\.)*")\\s*$`));
  return match ? JSON.parse(match[1]) : null;
}

export function parseCargoLock(text) {
  const packages = new Map();
  for (const rawBlock of text.split('[[package]]').slice(1)) {
    const lines = rawBlock.replace(/\r\n?/g, '\n').split('\n');
    const name = lines.map((line) => parseTomlString(line, 'name')).find(Boolean);
    const version = lines
      .map((line) => parseTomlString(line, 'version'))
      .find(Boolean);
    const source =
      lines.map((line) => parseTomlString(line, 'source')).find(Boolean) ?? null;
    const checksum =
      lines.map((line) => parseTomlString(line, 'checksum')).find(Boolean) ?? null;
    if (!name || !version) {
      throw new ComplianceError('CARGO_LOCK', 'package block is missing name or version');
    }
    const key = `${name}\0${version}\0${source ?? ''}`;
    if (packages.has(key)) {
      throw new ComplianceError(
        'CARGO_LOCK',
        `duplicate package identity ${name} ${version} ${source ?? 'local'}`,
      );
    }
    packages.set(key, { name, version, source, checksum });
  }
  if (packages.size === 0) {
    throw new ComplianceError('CARGO_LOCK', 'no Cargo packages were parsed');
  }
  return packages;
}

export function parsePnpmPackageRecords(text) {
  const normalized = text.replace(/\r\n?/g, '\n');
  const packagesStart = normalized.indexOf('\npackages:\n');
  const snapshotsStart = normalized.indexOf('\nsnapshots:\n');
  if (packagesStart < 0 || snapshotsStart < packagesStart) {
    throw new ComplianceError('PNPM_LOCK', 'packages or snapshots section is missing');
  }
  const section = normalized.slice(packagesStart + '\npackages:\n'.length, snapshotsStart);
  const records = new Map();
  let current = null;
  for (const line of section.split('\n')) {
    const header = line.match(/^  ((?:'[^']+')|(?:"[^"]+")|(?:\S[^:]*)):\s*$/);
    if (header) {
      current = header[1];
      if (
        (current.startsWith("'") && current.endsWith("'")) ||
        (current.startsWith('"') && current.endsWith('"'))
      ) {
        current = current.slice(1, -1);
      }
      records.set(current, { key: current, integrity: null });
      continue;
    }
    if (!current) continue;
    const integrity = line.match(/\bintegrity:\s*(sha(?:256|384|512)-[A-Za-z0-9+/=]+)/);
    if (integrity) records.get(current).integrity = integrity[1];
  }
  if (records.size === 0) {
    throw new ComplianceError('PNPM_LOCK', 'no pnpm package records were parsed');
  }
  return records;
}

function pnpmRecordFor(records, name, version) {
  const exact = `${name}@${version}`;
  const matches = [...records.values()].filter(
    (record) => record.key === exact || record.key.startsWith(`${exact}(`),
  );
  if (matches.length === 0) {
    throw new ComplianceError(
      'PNPM_LOCK_MISMATCH',
      `${name} ${version} is installed but absent from pnpm-lock.yaml`,
    );
  }
  const integrities = new Set(matches.map((record) => record.integrity));
  if (integrities.size !== 1 || integrities.has(null)) {
    throw new ComplianceError(
      'PNPM_LOCK_INTEGRITY',
      `${name} ${version} does not have one pinned integrity`,
    );
  }
  return matches[0];
}

export function normalizeLicense(value) {
  if (typeof value === 'string' && value.trim()) return value.trim();
  if (Array.isArray(value)) {
    const entries = value.map(normalizeLicense).filter(Boolean);
    return entries.length > 0 ? entries.join(' OR ') : null;
  }
  if (value && typeof value === 'object') {
    return normalizeLicense(value.type ?? value.name);
  }
  return null;
}

export function normalizeLicenseDocument(value) {
  return value
    .replace(/\r\n?/g, '\n')
    .replace(/[ \t]+$/gmu, '')
    .replace(/\s+$/u, '');
}

function repositoryUrl(value) {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && typeof value.url === 'string') {
    return value.url;
  }
  return null;
}

function cargoPurl(name, version, source) {
  const base = `pkg:cargo/${encodeURIComponent(name)}@${encodeURIComponent(version)}`;
  if (!source || source.startsWith('registry+')) return base;
  return `${base}?source=${encodeURIComponent(source)}`;
}

function npmPurl(name, version) {
  const encodedName = name.startsWith('@')
    ? `%40${name.slice(1).split('/').map(encodeURIComponent).join('/')}`
    : encodeURIComponent(name);
  return `pkg:npm/${encodedName}@${encodeURIComponent(version)}`;
}

function sriHash(integrity) {
  const match = integrity.match(/^(sha256|sha384|sha512)-(.+)$/);
  if (!match) {
    throw new ComplianceError('PNPM_LOCK_INTEGRITY', `unsupported SRI ${integrity}`);
  }
  return {
    alg: match[1].toUpperCase().replace('SHA', 'SHA-'),
    content: Buffer.from(match[2], 'base64').toString('hex'),
  };
}

async function licenseDocuments(packageDir, explicitLicenseFile = null) {
  const candidates = [];
  if (explicitLicenseFile) {
    const explicit = path.resolve(packageDir, explicitLicenseFile);
    const relative = path.relative(packageDir, explicit);
    if (relative.startsWith('..') || path.isAbsolute(relative)) {
      throw new ComplianceError(
        'LICENSE_PATH',
        `license file escapes package root: ${explicitLicenseFile}`,
      );
    }
    candidates.push({ absolute: explicit, name: relative.replaceAll('\\', '/') });
  }
  for (const entry of await readdir(packageDir, { withFileTypes: true })) {
    if (
      entry.isFile() &&
      /^(?:licen[cs]e|copying|notice|copyright)(?:[._-].*)?$/i.test(entry.name)
    ) {
      candidates.push({ absolute: path.join(packageDir, entry.name), name: entry.name });
    }
  }
  const documents = [];
  const seen = new Set();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  for (const candidate of stableSort(candidates, (entry) => entry.name.toLowerCase())) {
    if (seen.has(candidate.absolute) || !(await pathExists(candidate.absolute))) continue;
    seen.add(candidate.absolute);
    const bytes = await readFile(candidate.absolute);
    if (bytes.length > 2_000_000) {
      throw new ComplianceError(
        'LICENSE_SIZE',
        `${candidate.absolute} exceeds the 2 MB license-file limit`,
      );
    }
    let content;
    try {
      content = decoder.decode(bytes);
    } catch {
      throw new ComplianceError(
        'LICENSE_ENCODING',
        `${candidate.absolute} is not UTF-8 text`,
      );
    }
    documents.push({
      name: candidate.name,
      sha256: sha256(bytes),
      content: normalizeLicenseDocument(content),
    });
  }
  return documents;
}

function externalReferences(pkg) {
  const references = [];
  const repository = repositoryUrl(pkg.repository);
  if (repository) references.push({ type: 'vcs', url: repository });
  if (pkg.homepage) references.push({ type: 'website', url: pkg.homepage });
  return stableSort(
    references.filter(
      (reference, index) =>
        references.findIndex(
          (candidate) =>
            candidate.type === reference.type && candidate.url === reference.url,
        ) === index,
    ),
    (reference) => `${reference.type}\0${reference.url}`,
  );
}

async function cargoEvidence({ manifestPath, lockPath, offline }) {
  const cargo = process.platform === 'win32' ? 'cargo.exe' : 'cargo';
  const args = [
    'metadata',
    '--locked',
    '--format-version',
    '1',
    '--filter-platform',
    TARGET_TRIPLE,
    '--manifest-path',
    manifestPath,
  ];
  if (offline) args.push('--offline');
  const result = await execFile(cargo, args, path.dirname(manifestPath));
  const metadata = JSON.parse(result.stdout);
  const packageById = new Map(metadata.packages.map((pkg) => [pkg.id, pkg]));
  const nodeById = new Map(metadata.resolve.nodes.map((node) => [node.id, node]));
  const modes = new Map([[metadata.resolve.root, new Set(['runtime'])]]);
  const queue = [{ id: metadata.resolve.root, mode: 'runtime' }];

  while (queue.length > 0) {
    const current = queue.shift();
    const node = nodeById.get(current.id);
    if (!node) {
      throw new ComplianceError('CARGO_METADATA', `missing resolve node ${current.id}`);
    }
    for (const dependency of node.deps) {
      const kinds =
        dependency.dep_kinds?.length > 0
          ? dependency.dep_kinds
          : [{ kind: null, target: null }];
      const nonDev = kinds.filter((entry) => entry.kind !== 'dev');
      if (nonDev.length === 0) continue;
      const mode =
        current.mode === 'runtime' &&
        nonDev.some((entry) => entry.kind === null || entry.kind === 'normal')
          ? 'runtime'
          : 'build';
      const dependencyModes = modes.get(dependency.pkg) ?? new Set();
      if (!dependencyModes.has(mode)) {
        dependencyModes.add(mode);
        modes.set(dependency.pkg, dependencyModes);
        queue.push({ id: dependency.pkg, mode });
      }
    }
  }

  const lockBytes = canonicalLockBytes(await readFile(lockPath), 'Cargo.lock');
  const lock = parseCargoLock(lockBytes.toString('utf8'));
  const components = [];
  const idToRef = new Map();
  for (const [id, componentModes] of modes) {
    if (id === metadata.resolve.root) continue;
    const pkg = packageById.get(id);
    if (!pkg) {
      throw new ComplianceError('CARGO_METADATA', `missing package ${id}`);
    }
    const license = normalizeLicense(pkg.license);
    if (!license) {
      throw new ComplianceError(
        'MISSING_LICENSE',
        `Cargo package ${pkg.name} ${pkg.version} has no declared license`,
      );
    }
    const lockEntry = lock.get(
      `${pkg.name}\0${pkg.version}\0${pkg.source ?? ''}`,
    );
    if (!lockEntry) {
      throw new ComplianceError(
        'CARGO_LOCK_MISMATCH',
        `${pkg.name} ${pkg.version} ${pkg.source ?? 'local'} is absent from Cargo.lock`,
      );
    }
    if (pkg.source?.startsWith('registry+') && !lockEntry.checksum) {
      throw new ComplianceError(
        'CARGO_LOCK_CHECKSUM',
        `${pkg.name} ${pkg.version} has no Cargo.lock checksum`,
      );
    }
    const purl = cargoPurl(pkg.name, pkg.version, pkg.source);
    idToRef.set(id, purl);
    const packageDir = path.dirname(pkg.manifest_path);
    components.push({
      ecosystem: 'cargo',
      id,
      bomRef: purl,
      name: pkg.name,
      version: pkg.version,
      license,
      scope: componentModes.has('runtime') ? 'required' : 'excluded',
      purl,
      checksum: lockEntry.checksum,
      externalReferences: externalReferences(pkg),
      licenseDocuments: await licenseDocuments(packageDir, pkg.license_file),
    });
  }

  const dependencies = [];
  for (const [id] of modes) {
    if (id === metadata.resolve.root) continue;
    const node = nodeById.get(id);
    const dependsOn = [];
    for (const dependency of node?.deps ?? []) {
      if (!modes.has(dependency.pkg)) continue;
      const hasNonDev =
        !dependency.dep_kinds?.length ||
        dependency.dep_kinds.some((entry) => entry.kind !== 'dev');
      if (hasNonDev && idToRef.has(dependency.pkg)) {
        dependsOn.push(idToRef.get(dependency.pkg));
      }
    }
    dependencies.push({
      ref: idToRef.get(id),
      dependsOn: [...new Set(dependsOn)].sort(),
    });
  }

  const rootNode = nodeById.get(metadata.resolve.root);
  const rootDependencies = [];
  for (const dependency of rootNode?.deps ?? []) {
    if (!modes.has(dependency.pkg)) continue;
    const hasNonDev =
      !dependency.dep_kinds?.length ||
      dependency.dep_kinds.some((entry) => entry.kind !== 'dev');
    if (hasNonDev && idToRef.has(dependency.pkg)) {
      rootDependencies.push(idToRef.get(dependency.pkg));
    }
  }

  return {
    components: stableSort(components, (component) => component.bomRef),
    dependencies: stableSort(dependencies, (dependency) => dependency.ref),
    rootDependencies: [...new Set(rootDependencies)].sort(),
    lockBytes,
    command: [
      'cargo',
      'metadata',
      '--locked',
      '--format-version',
      '1',
      '--filter-platform',
      TARGET_TRIPLE,
      '--manifest-path',
      'src-tauri/Cargo.toml',
      ...(offline ? ['--offline'] : []),
    ].join(' '),
  };
}

async function resolveInstalledDependency(packageDir, projectRoot, dependencyName) {
  const candidates = [
    path.join(packageDir, 'node_modules', ...dependencyName.split('/')),
    path.join(projectRoot, 'node_modules', ...dependencyName.split('/')),
  ];
  for (const candidate of candidates) {
    if (await pathExists(path.join(candidate, 'package.json'))) {
      return realpath(candidate);
    }
  }
  return null;
}

async function npmEvidence(projectRoot) {
  const packageJsonPath = path.join(projectRoot, 'package.json');
  const lockPath = path.join(projectRoot, 'pnpm-lock.yaml');
  const rootPackage = JSON.parse(await readFile(packageJsonPath, 'utf8'));
  const lockBytes = canonicalLockBytes(
    await readFile(lockPath),
    'pnpm-lock.yaml',
  );
  const lockRecords = parsePnpmPackageRecords(lockBytes.toString('utf8'));
  const directNames = Object.keys(rootPackage.dependencies ?? {}).sort();
  const queue = [];
  for (const name of directNames) {
    const packageDir = await resolveInstalledDependency(projectRoot, projectRoot, name);
    if (!packageDir) {
      throw new ComplianceError(
        'NODE_MODULES',
        `production dependency ${name} is not installed`,
      );
    }
    queue.push({ packageDir, direct: true });
  }

  const components = [];
  const dependencyMap = new Map();
  const keyToRef = new Map();
  const visited = new Set();
  while (queue.length > 0) {
    const current = queue.shift();
    const pkg = JSON.parse(
      await readFile(path.join(current.packageDir, 'package.json'), 'utf8'),
    );
    const identity = `${pkg.name}@${pkg.version}`;
    if (visited.has(identity)) continue;
    visited.add(identity);
    const license = normalizeLicense(pkg.license ?? pkg.licenses);
    if (!license) {
      throw new ComplianceError(
        'MISSING_LICENSE',
        `npm package ${identity} has no declared license`,
      );
    }
    const lockRecord = pnpmRecordFor(lockRecords, pkg.name, pkg.version);
    const purl = npmPurl(pkg.name, pkg.version);
    keyToRef.set(identity, purl);
    const dependencies = {
      ...(pkg.dependencies ?? {}),
      ...(pkg.optionalDependencies ?? {}),
    };
    const childIdentities = [];
    for (const dependencyName of Object.keys(dependencies).sort()) {
      const childDir = await resolveInstalledDependency(
        current.packageDir,
        projectRoot,
        dependencyName,
      );
      if (!childDir) {
        if (Object.hasOwn(pkg.optionalDependencies ?? {}, dependencyName)) continue;
        throw new ComplianceError(
          'NODE_MODULES',
          `${identity} dependency ${dependencyName} is not installed`,
        );
      }
      const childPackage = JSON.parse(
        await readFile(path.join(childDir, 'package.json'), 'utf8'),
      );
      childIdentities.push(`${childPackage.name}@${childPackage.version}`);
      queue.push({ packageDir: childDir, direct: false });
    }
    dependencyMap.set(identity, childIdentities);
    components.push({
      ecosystem: 'npm',
      id: identity,
      bomRef: purl,
      name: pkg.name,
      version: pkg.version,
      license,
      scope: 'required',
      purl,
      integrity: lockRecord.integrity,
      externalReferences: externalReferences(pkg),
      licenseDocuments: await licenseDocuments(
        current.packageDir,
        typeof pkg.license === 'object' ? pkg.license.url : null,
      ),
    });
  }

  const componentByIdentity = new Map(
    components.map((component) => [component.id, component]),
  );
  const dependencies = components.map((component) => ({
    ref: component.bomRef,
    dependsOn: [
      ...new Set(
        (dependencyMap.get(component.id) ?? [])
          .map((identity) => componentByIdentity.get(identity)?.bomRef)
          .filter(Boolean),
      ),
    ].sort(),
  }));
  const rootDependencies = directNames.map((name) => {
    const matching = components.find((component) => component.name === name);
    if (!matching) {
      throw new ComplianceError(
        'NODE_MODULES',
        `direct production dependency ${name} was not inventoried`,
      );
    }
    return matching.bomRef;
  });

  return {
    components: stableSort(components, (component) => component.bomRef),
    dependencies: stableSort(dependencies, (dependency) => dependency.ref),
    rootDependencies: [...new Set(rootDependencies)].sort(),
    lockBytes,
  };
}

export function deterministicUuid(seed) {
  const bytes = Buffer.from(sha256(seed).slice(0, 32), 'hex');
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20),
  ].join('-');
}

function cycloneDxComponent(component) {
  const result = {
    type: 'library',
    'bom-ref': component.bomRef,
    name: component.name,
    version: component.version,
    scope: component.scope,
    licenses: [{ license: { name: component.license } }],
    purl: component.purl,
    properties: [
      {
        name: 'index:declared-license-source',
        value:
          component.ecosystem === 'cargo'
            ? 'cargo-metadata'
            : 'installed-package-json',
      },
      {
        name: 'index:license-document-sha256',
        value:
          component.licenseDocuments.map((document) => document.sha256).join(',') ||
          'none-in-package-archive',
      },
    ],
  };
  if (component.checksum) {
    result.hashes = [{ alg: 'SHA-256', content: component.checksum }];
  } else if (component.integrity) {
    result.hashes = [sriHash(component.integrity)];
  }
  if (component.externalReferences.length > 0) {
    result.externalReferences = component.externalReferences;
  }
  return result;
}

function buildSbom({
  version,
  cargo,
  npm,
  cargoLockSha256,
  pnpmLockSha256,
}) {
  const rootRef = `pkg:generic/index@${version}`;
  const components = stableSort(
    [...cargo.components, ...npm.components],
    (component) => component.bomRef,
  );
  const dependencyMap = new Map();
  for (const dependency of [...cargo.dependencies, ...npm.dependencies]) {
    const values = dependencyMap.get(dependency.ref) ?? new Set();
    for (const child of dependency.dependsOn) values.add(child);
    dependencyMap.set(dependency.ref, values);
  }
  const dependencies = [
    {
      ref: rootRef,
      dependsOn: [...new Set([...cargo.rootDependencies, ...npm.rootDependencies])].sort(),
    },
    ...[...dependencyMap.entries()].map(([ref, dependsOn]) => ({
      ref,
      dependsOn: [...dependsOn].sort(),
    })),
  ];
  const seed = [
    version,
    TARGET_TRIPLE,
    cargoLockSha256,
    pnpmLockSha256,
    ...components.map((component) => component.bomRef),
  ].join('\n');
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${deterministicUuid(seed)}`,
    version: 1,
    metadata: {
      tools: {
        components: [
          {
            type: 'application',
            name: 'INDEX release compliance generator',
            version: GENERATOR_VERSION,
          },
        ],
      },
      component: {
        type: 'application',
        'bom-ref': rootRef,
        name: 'INDEX',
        version,
        authors: [{ name: PRODUCT_AUTHOR }],
        supplier: { name: PRODUCT_AUTHOR },
        copyright: `Copyright © 2026 ${PRODUCT_AUTHOR}`,
        licenses: [{ license: { id: PRODUCT_LICENSE_SPDX } }],
      },
      properties: [
        { name: 'index:publisher', value: PRODUCT_AUTHOR },
        { name: 'index:product-license', value: PRODUCT_LICENSE_SPDX },
        { name: 'index:target', value: TARGET_TRIPLE },
        { name: 'index:cargo-lock-sha256', value: cargoLockSha256 },
        { name: 'index:pnpm-lock-sha256', value: pnpmLockSha256 },
      ],
    },
    components: components.map(cycloneDxComponent),
    dependencies: stableSort(dependencies, (dependency) => dependency.ref),
    compositions: [
      {
        aggregate: 'complete',
        assemblies: [rootRef],
      },
    ],
  };
}

function buildNotice({
  version,
  components,
  cargoLockSha256,
  pnpmLockSha256,
  cargoCommand,
}) {
  const documents = new Map();
  for (const component of components) {
    for (const document of component.licenseDocuments) {
      const existing = documents.get(document.sha256);
      if (existing && existing.content !== document.content) {
        throw new ComplianceError(
          'LICENSE_HASH',
          `license digest collision ${document.sha256}`,
        );
      }
      documents.set(document.sha256, document);
    }
  }
  const lines = [
    `INDEX ${version} THIRD-PARTY NOTICES`,
    '',
    `Target: ${TARGET_TRIPLE}`,
    `Generator: INDEX release compliance generator ${GENERATOR_VERSION}`,
    '',
    'EVIDENCE',
    '',
    `Cargo.lock SHA-256: ${cargoLockSha256}`,
    `pnpm-lock.yaml SHA-256: ${pnpmLockSha256}`,
    `Cargo graph command: ${cargoCommand}`,
    '',
    'This file reports dependency license declarations from Cargo metadata and installed',
    'npm package metadata. License text below is copied from package archives and is',
    'deduplicated by SHA-256. No missing license text is synthesized.',
    '',
    `COMPONENTS (${components.length})`,
    '',
  ];
  for (const component of components) {
    const documentRefs =
      component.licenseDocuments.length > 0
        ? component.licenseDocuments
            .map((document) => `${document.name}:${document.sha256}`)
            .join(', ')
        : 'none found in package archive';
    lines.push(
      `[${component.ecosystem}] ${component.name} ${component.version}`,
      `Declared license: ${component.license}`,
      `Package URL: ${component.purl}`,
      `Distribution scope: ${component.scope}`,
      `License documents: ${documentRefs}`,
      '',
    );
  }
  lines.push(`DEDUPLICATED LICENSE DOCUMENTS (${documents.size})`, '');
  for (const [digest, document] of stableSort(
    [...documents.entries()],
    ([hash]) => hash,
  )) {
    lines.push(
      `===== BEGIN LICENSE DOCUMENT ${digest} (${document.name}) =====`,
      document.content,
      `===== END LICENSE DOCUMENT ${digest} =====`,
      '',
    );
  }
  return `${lines.join('\n').replace(/\n+$/u, '')}\n`;
}

async function writeOrVerify(target, content, verify) {
  const bytes = Buffer.isBuffer(content) ? content : Buffer.from(content);
  if (verify) {
    if (!(await pathExists(target))) {
      throw new ComplianceError('VERIFY_MISSING', `${target} does not exist`);
    }
    const current = await readFile(target);
    if (!current.equals(bytes)) {
      throw new ComplianceError(
        'VERIFY_DRIFT',
        `${target} differs from regenerated evidence`,
      );
    }
    return;
  }
  await mkdir(path.dirname(target), { recursive: true });
  await writeFile(target, bytes);
}

export async function generateCompliance({
  projectRoot,
  provenanceResult,
  stagedRoot,
  installerPayloads = [],
  offline = false,
  verify = false,
}) {
  const root = path.resolve(projectRoot);
  const provenance = await requirePassingProvenanceResult(provenanceResult, {
    stagedRoot,
    projectRoot: root,
    payloadContracts: installerPayloads,
    expectedPortableName: 'index.exe',
  });
  const product = JSON.parse(await readFile(path.join(root, 'product.json'), 'utf8'));
  const version = product.version;
  const [cargo, npm] = await Promise.all([
    cargoEvidence({
      manifestPath: path.join(root, 'src-tauri', 'Cargo.toml'),
      lockPath: path.join(root, 'src-tauri', 'Cargo.lock'),
      offline,
    }),
    npmEvidence(root),
  ]);
  const cargoLockSha256 = sha256(cargo.lockBytes);
  const pnpmLockSha256 = sha256(npm.lockBytes);
  const components = stableSort(
    [...cargo.components, ...npm.components],
    (component) => component.bomRef,
  );
  const sbom = buildSbom({
    version,
    cargo,
    npm,
    cargoLockSha256,
    pnpmLockSha256,
  });
  const sbomBytes = Buffer.from(`${JSON.stringify(sbom, null, 2)}\n`);
  const noticeBytes = Buffer.from(
    buildNotice({
      version,
      components,
      cargoLockSha256,
      pnpmLockSha256,
      cargoCommand: cargo.command,
    }),
  );

  const complianceRoot = path.join(root, 'release', 'compliance');
  const resourceRoot = path.join(root, 'src-tauri', 'resources');
  const productLicensePath = path.join(root, 'LICENSE');
  const noticePath = path.join(resourceRoot, 'THIRD_PARTY_NOTICES.txt');
  const sbomPath = path.join(resourceRoot, 'sbom.cdx.json');
  if (sha256(PRODUCT_LICENSE) !== PRODUCT_LICENSE_SHA256) {
    throw new ComplianceError(
      'PRODUCT_LICENSE',
      'LICENSE does not match the approved Mozilla Public License 2.0 text',
    );
  }
  await writeOrVerify(productLicensePath, PRODUCT_LICENSE, verify);
  await writeOrVerify(noticePath, noticeBytes, verify);
  await writeOrVerify(sbomPath, sbomBytes, verify);

  const receipt = {
    schemaVersion: 'index-release-compliance-receipt/v1',
    generatorVersion: GENERATOR_VERSION,
    productId: 'index',
    productVersion: version,
    target: TARGET_TRIPLE,
    inputs: {
      cargoLock: {
        path: 'src-tauri/Cargo.lock',
        sha256: cargoLockSha256,
      },
      pnpmLock: {
        path: 'pnpm-lock.yaml',
        sha256: pnpmLockSha256,
      },
    },
    outputs: {
      productLicense: {
        path: 'LICENSE',
        sizeBytes: Buffer.byteLength(PRODUCT_LICENSE),
        sha256: sha256(PRODUCT_LICENSE),
        spdx: PRODUCT_LICENSE_SPDX,
        copyrightHolder: PRODUCT_AUTHOR,
        scope: 'entire-product',
      },
      notice: {
        path: path.relative(root, noticePath).replaceAll('\\', '/'),
        sizeBytes: noticeBytes.length,
        sha256: sha256(noticeBytes),
      },
      sbom: {
        path: path.relative(root, sbomPath).replaceAll('\\', '/'),
        sizeBytes: sbomBytes.length,
        sha256: sha256(sbomBytes),
      },
    },
    inventory: {
      cargoComponents: cargo.components.length,
      npmComponents: npm.components.length,
      totalComponents: components.length,
      embeddedLicenseDocuments: new Set(
        components.flatMap((component) =>
          component.licenseDocuments.map((document) => document.sha256),
        ),
      ).size,
    },
    commands: {
      cargoMetadata: cargo.command,
    },
    provenance,
  };
  await writeOrVerify(
    path.join(complianceRoot, 'generation-receipt.json'),
    `${JSON.stringify(receipt, null, 2)}\n`,
    verify,
  );
  return receipt;
}

function parseArgs(argv) {
  const options = {
    projectRoot: path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      '..',
      '..',
    ),
    offline: false,
    verify: false,
    provenanceResultPath: null,
    stagedRoot: null,
    installerPayloads: [],
  };
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === '--offline') {
      options.offline = true;
    } else if (argument === '--verify') {
      options.verify = true;
    } else if (argument === '--project-root') {
      const value = argv[index + 1];
      if (!value) {
        throw new ComplianceError('CLI', `${argument} requires a value`);
      }
      options.projectRoot = value;
      index += 1;
    } else if (argument === '--provenance-result') {
      const value = argv[index + 1];
      if (!value) {
        throw new ComplianceError('CLI', '--provenance-result requires a value');
      }
      options.provenanceResultPath = value;
      index += 1;
    } else if (argument === '--staged-root') {
      const value = argv[index + 1];
      if (!value) {
        throw new ComplianceError('CLI', '--staged-root requires a value');
      }
      options.stagedRoot = value;
      index += 1;
    } else if (argument === '--installer-payload') {
      const containerPath = argv[index + 1];
      const payloadRoot = argv[index + 2];
      if (!containerPath || !payloadRoot) {
        throw new ComplianceError(
          'CLI',
          '--installer-payload requires a staged container path and extracted directory',
        );
      }
      options.installerPayloads.push({
        containerPath,
        root: payloadRoot,
      });
      index += 2;
    } else {
      throw new ComplianceError('CLI', `unknown argument ${argument}`);
    }
  }
  if (!options.provenanceResultPath) {
    throw new ComplianceError(
      'CLI',
      '--provenance-result is required and must name a passing distribution scan receipt',
    );
  }
  if (!options.stagedRoot) {
    throw new ComplianceError(
      'CLI',
      '--staged-root is required so provenance can be re-verified against current files',
    );
  }
  return options;
}

const isMain =
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  try {
    const options = parseArgs(process.argv.slice(2));
    const provenanceResult = JSON.parse(
      await readFile(path.resolve(options.provenanceResultPath), 'utf8'),
    );
    const receipt = await generateCompliance({
      projectRoot: options.projectRoot,
      provenanceResult,
      stagedRoot: path.resolve(options.stagedRoot),
      installerPayloads: options.installerPayloads.map((contract) => ({
        containerPath: contract.containerPath,
        root: path.resolve(contract.root),
      })),
      offline: options.offline,
      verify: options.verify,
    });
    process.stdout.write(`${JSON.stringify(receipt, null, 2)}\n`);
  } catch (error) {
    process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  }
}
