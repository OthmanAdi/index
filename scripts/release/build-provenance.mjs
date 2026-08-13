#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstat, readFile, readdir, realpath } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

export const PROVENANCE_SCHEMA = 'index-build-provenance/v2';
export const ENCODED_FLAG_SEPARATOR = '\u001f';

const SCRIPT_PATH = fileURLToPath(import.meta.url);
const DEFAULT_PROJECT_ROOT = path.resolve(path.dirname(SCRIPT_PATH), '..', '..');
const require = createRequire(import.meta.url);

const SAFE_BINARY_EXTENSIONS = new Set([
  '.a',
  '.dll',
  '.dylib',
  '.exe',
  '.lib',
  '.rlib',
  '.rmeta',
  '.so',
]);
const BUILD_INTERNAL_DIRECTORIES = new Set([
  '.fingerprint',
  'build',
  'deps',
  'examples',
  'incremental',
]);
const PORTABLE_EXECUTABLE_NAMES = new Set(['index.exe']);
const MSI_FILE_TABLE_PORTABLE_KEY = 'Path';
const CANONICAL_PORTABLE_IDENTITY = 'canonical-filename';
const MSI_FILE_TABLE_PORTABLE_IDENTITY = 'msi-file-table-key';
const MSI_MAGIC = Buffer.from('d0cf11e0a1b11ae1', 'hex');
const PE_MAGIC = Buffer.from('MZ');
const SHA256_PATTERN = /^[0-9a-f]{64}$/u;

export class ProvenanceError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'ProvenanceError';
    this.code = code;
  }
}

function spawnProcess(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd: options.cwd,
      env: options.env,
      shell: false,
      windowsHide: true,
      stdio: options.capture ? ['ignore', 'pipe', 'pipe'] : 'inherit',
    });
    const stdout = [];
    const stderr = [];
    if (options.capture) {
      child.stdout.on('data', (chunk) => stdout.push(chunk));
      child.stderr.on('data', (chunk) => stderr.push(chunk));
    }
    child.once('error', () => {
      reject(new ProvenanceError('COMMAND_START', 'required build tool could not start'));
    });
    child.once('close', (code, signal) => {
      if (code !== 0) {
        reject(
          new ProvenanceError(
            'COMMAND_FAILED',
            signal
              ? `required build tool ended after signal ${signal}`
              : `required build tool exited with code ${code}`,
          ),
        );
        return;
      }
      resolve({
        code,
        stdout: Buffer.concat(stdout).toString('utf8'),
        stderr: Buffer.concat(stderr).toString('utf8'),
      });
    });
  });
}

async function canonicalPath(candidate) {
  const resolved = path.resolve(candidate);
  try {
    return await realpath(resolved);
  } catch {
    return resolved;
  }
}

async function toolOutput(command, args, cwd, env) {
  const result = await spawnProcess(command, args, {
    cwd,
    env,
    capture: true,
  });
  const output = result.stdout.trim();
  if (!output) {
    throw new ProvenanceError('TOOL_OUTPUT', 'required build tool returned no path');
  }
  return output;
}

export async function discoverPrivateRoots({
  projectRoot = DEFAULT_PROJECT_ROOT,
  env = process.env,
  homedir = os.homedir(),
} = {}) {
  const project = await canonicalPath(projectRoot);
  const cargoHome = await canonicalPath(
    env.CARGO_HOME ? path.resolve(env.CARGO_HOME) : path.join(homedir, '.cargo'),
  );
  const rustupHome = await canonicalPath(
    env.RUSTUP_HOME
      ? path.resolve(env.RUSTUP_HOME)
      : await toolOutput('rustup', ['show', 'home'], project, env),
  );
  const rustcSysroot = await canonicalPath(
    await toolOutput('rustc', ['--print', 'sysroot'], project, env),
  );
  const cargoTarget = await canonicalPath(
    env.CARGO_TARGET_DIR
      ? path.resolve(project, env.CARGO_TARGET_DIR)
      : path.join(project, 'src-tauri', 'target'),
  );
  return {
    project,
    cargoHome,
    rustupHome,
    rustcSysroot,
    cargoTarget,
  };
}

function shellWords(value) {
  const words = [];
  let word = '';
  let quote = null;
  let started = false;
  for (let index = 0; index < value.length; index += 1) {
    const character = value[index];
    if (character === '\\' && quote !== "'") {
      const next = value[index + 1];
      if (next === '\\' || next === '"' || (!quote && next && /\s/u.test(next))) {
        word += next;
        started = true;
        index += 1;
      } else {
        word += character;
        started = true;
      }
    } else if (quote) {
      if (character === quote) quote = null;
      else {
        word += character;
        started = true;
      }
    } else if (character === '"' || character === "'") {
      quote = character;
      started = true;
    } else if (/\s/u.test(character)) {
      if (started) {
        words.push(word);
        word = '';
        started = false;
      }
    } else {
      word += character;
      started = true;
    }
  }
  if (quote) {
    throw new ProvenanceError('RUSTFLAGS', 'existing RUSTFLAGS has invalid quoting');
  }
  if (started) words.push(word);
  return words;
}

export function effectiveRustFlags(env = process.env) {
  if (
    Object.hasOwn(env, 'CARGO_ENCODED_RUSTFLAGS') &&
    env.CARGO_ENCODED_RUSTFLAGS !== undefined
  ) {
    if (env.CARGO_ENCODED_RUSTFLAGS === '') return [];
    const flags = env.CARGO_ENCODED_RUSTFLAGS.split(ENCODED_FLAG_SEPARATOR);
    if (flags.some((flag) => flag.length === 0)) {
      throw new ProvenanceError(
        'RUSTFLAGS',
        'existing CARGO_ENCODED_RUSTFLAGS contains an empty flag',
      );
    }
    return flags;
  }
  return env.RUSTFLAGS ? shellWords(env.RUSTFLAGS) : [];
}

function slashVariants(value) {
  const variants = new Set([value]);
  if (/^[A-Za-z]:[\\/]/u.test(value)) {
    const backslash = value.replaceAll('/', '\\');
    variants.add(backslash);
    variants.add(backslash.replaceAll('\\', '/'));
    variants.add(`\\\\?\\${backslash}`);
    variants.add(`//?/${backslash.replaceAll('\\', '/')}`);
  }
  return [...variants];
}

const ROOT_ALIASES = Object.freeze({
  project: '/index-build/project',
  cargoHome: '/index-build/cargo-home',
  rustupHome: '/index-build/rustup-home',
  rustcSysroot: '/index-build/rustc-sysroot',
  cargoTarget: '/index-build/cargo-target',
});

export function remapPathFlags(roots) {
  const mappings = Object.entries(ROOT_ALIASES)
    .filter(([category]) => roots[category])
    .flatMap(([category, replacement]) =>
      slashVariants(path.resolve(roots[category])).map((source) => ({
        source,
        replacement,
      })),
    )
    .sort(
      (left, right) =>
        left.source.length - right.source.length ||
        left.source.localeCompare(right.source) ||
        left.replacement.localeCompare(right.replacement),
    );
  const seen = new Set();
  return mappings
    .filter(({ source }) => {
      const key = process.platform === 'win32' ? source.toLowerCase() : source;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .map(({ source, replacement }) => `--remap-path-prefix=${source}=${replacement}`);
}

export function remappedEnvironment(roots, env = process.env) {
  const flags = [...effectiveRustFlags(env), ...remapPathFlags(roots)];
  const child = {
    ...env,
    CARGO_ENCODED_RUSTFLAGS: flags.join(ENCODED_FLAG_SEPARATOR),
  };
  delete child.RUSTFLAGS;
  return child;
}

function countMatches(text, regex) {
  let count = 0;
  regex.lastIndex = 0;
  while (regex.exec(text)) count += 1;
  return count;
}

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/gu, '\\$&');
}

function decodeUtf16Be(buffer) {
  const evenLength = buffer.length - (buffer.length % 2);
  const swapped = Buffer.allocUnsafe(evenLength);
  for (let index = 0; index < evenLength; index += 2) {
    swapped[index] = buffer[index + 1];
    swapped[index + 1] = buffer[index];
  }
  return swapped.toString('utf16le');
}

function decodedViews(buffer) {
  const views = [['ansi', buffer.toString('latin1')]];
  for (const offset of [0, 1]) {
    const available = buffer.length - offset;
    if (available < 2) continue;
    const aligned = buffer.subarray(offset, buffer.length - (available % 2));
    views.push(['utf16le', aligned.toString('utf16le')]);
    views.push(['utf16be', decodeUtf16Be(aligned)]);
  }
  return views;
}

function rootPatterns(roots) {
  return Object.entries(roots).flatMap(([category, root]) =>
    slashVariants(path.resolve(root)).map((variant) => ({
      category: category
        .replace('Home', '-home')
        .replace('Sysroot', '-sysroot')
        .replace(/[A-Z]/gu, (letter) => `-${letter.toLowerCase()}`),
      regex: new RegExp(escapeRegex(variant), 'giu'),
    })),
  );
}

function addFinding(counts, category, encoding, count) {
  if (count === 0) return;
  const key = `${category}\0${encoding}`;
  counts.set(key, (counts.get(key) ?? 0) + count);
}

export function scanByteBuffers(
  buffers,
  roots,
  {
    mode = 'distribution',
    pdbFiles = 0,
    compressedContainers = 0,
    payloadInspection = compressedContainers > 0 ? 'required' : 'not-applicable',
    includeGenericPaths = mode !== 'raw-build',
  } = {},
) {
  const counts = new Map();
  const exactPatterns = rootPatterns(roots);
  for (const buffer of buffers) {
    for (const [encoding, text] of decodedViews(buffer)) {
      for (const pattern of exactPatterns) {
        addFinding(
          counts,
          pattern.category,
          encoding,
          countMatches(text, pattern.regex),
        );
      }
      addFinding(
        counts,
        'windows-user-root',
        encoding,
        countMatches(text, /[A-Za-z]:[\\/](?:Users|Documents and Settings)[\\/]/giu),
      );
      if (includeGenericPaths) {
        addFinding(
          counts,
          'windows-drive-root',
          encoding,
          countMatches(
            text,
            /(?<![A-Za-z0-9])[A-Za-z]:[\\/][A-Za-z0-9 $%'+,._@()[\]{}~-]+(?:[\\/][A-Za-z0-9 $%'+,._@()[\]{}~-]+)+/gu,
          ),
        );
        addFinding(
          counts,
          'windows-unc-root',
          encoding,
          countMatches(
            text,
            /(?<![A-Za-z0-9:+?./\\-])(?:(?:\\\\|\/\/)\?[/\\]UNC[/\\][A-Za-z0-9._~-]+[\\/][A-Za-z0-9 $%'+,._@()[\]{}~-]+(?:[\\/][A-Za-z0-9 $%'+,._@()[\]{}~-]+)*|(?:\\\\|\/\/)(?!\?[/\\])(?!\.[\\/])[A-Za-z0-9._~-]+[\\/][A-Za-z0-9 $%'+,._@()[\]{}~-]+(?:[\\/][A-Za-z0-9 $%'+,._@()[\]{}~-]+)*)/gu,
          ),
        );
      }
      addFinding(
        counts,
        'posix-user-root',
        encoding,
        countMatches(text, /\/(?:home|Users)\/[^/\0\r\n]+\//gu),
      );
    }
  }
  addFinding(counts, 'distributable-pdb', 'file', pdbFiles);
  if (mode === 'distribution' && payloadInspection === 'required') {
    addFinding(
      counts,
      'compressed-payload-unverified',
      'container',
      compressedContainers,
    );
  }
  const findings = [...counts.entries()]
    .map(([key, count]) => {
      const [category, encoding] = key.split('\0');
      return { category, encoding, count };
    })
    .sort(
      (left, right) =>
        left.category.localeCompare(right.category) ||
        left.encoding.localeCompare(right.encoding),
    );
  return {
    schemaVersion: PROVENANCE_SCHEMA,
    mode,
    passed: findings.length === 0,
    filesScanned: buffers.length,
    compressedContainers,
    payloadInspection,
    findings,
  };
}

async function directoryEntries(directory, code = 'ARTIFACT_READ') {
  let entries;
  try {
    entries = await readdir(directory, { withFileTypes: true });
  } catch {
    throw new ProvenanceError(code, 'artifact directory could not be read');
  }
  return entries;
}

async function walkBinaryFiles(directory, options, files, pdb) {
  const entries = await directoryEntries(directory);
  for (const entry of entries) {
    if (entry.isSymbolicLink()) {
      throw new ProvenanceError('ARTIFACT_LINK', 'artifact input contains a symbolic link');
    }
    const absolute = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      if (options.skipBuildInternals && BUILD_INTERNAL_DIRECTORIES.has(entry.name)) {
        continue;
      }
      await walkBinaryFiles(absolute, options, files, pdb);
      continue;
    }
    if (!entry.isFile()) continue;
    const extension = path.extname(entry.name).toLowerCase();
    if (extension === '.pdb') {
      pdb.push(absolute);
      continue;
    }
    if (SAFE_BINARY_EXTENSIONS.has(extension)) files.push(absolute);
  }
}

async function walkAllFiles(directory, root = directory, files = []) {
  const entries = await directoryEntries(directory);
  for (const entry of entries) {
    if (entry.isSymbolicLink()) {
      throw new ProvenanceError('ARTIFACT_LINK', 'artifact tree contains a symbolic link');
    }
    const absolute = path.join(directory, entry.name);
    if (entry.isDirectory()) {
      await walkAllFiles(absolute, root, files);
    } else if (entry.isFile()) {
      files.push({
        absolute,
        relative: path.relative(root, absolute).replaceAll('\\', '/'),
      });
    } else {
      throw new ProvenanceError(
        'ARTIFACT_TYPE',
        'artifact tree contains an unsupported entry',
      );
    }
  }
  return files;
}

function normalizedRelative(value, code = 'ARTIFACT_PATH') {
  if (
    typeof value !== 'string' ||
    value.length === 0 ||
    value.includes('\0') ||
    path.win32.isAbsolute(value) ||
    path.posix.isAbsolute(value)
  ) {
    throw new ProvenanceError(code, 'artifact relationship path is not relative');
  }
  const normalized = value.replaceAll('\\', '/');
  if (
    normalized === '.' ||
    normalized === '..' ||
    normalized.startsWith('../') ||
    path.posix.normalize(normalized) !== normalized
  ) {
    throw new ProvenanceError(code, 'artifact relationship path is not normalized');
  }
  return normalized;
}

async function artifactBytes(absolute, code = 'ARTIFACT_READ') {
  let before;
  try {
    before = await lstat(absolute, { bigint: true });
  } catch {
    throw new ProvenanceError(code, 'artifact file could not be read');
  }
  if (!before.isFile() || before.isSymbolicLink()) {
    throw new ProvenanceError(code, 'artifact file is not a stable regular file');
  }
  let bytes;
  let after;
  try {
    bytes = await readFile(absolute);
    after = await lstat(absolute, { bigint: true });
  } catch {
    throw new ProvenanceError(code, 'artifact file could not be read');
  }
  if (
    !after.isFile() ||
    after.isSymbolicLink() ||
    before.dev !== after.dev ||
    before.ino !== after.ino ||
    before.size !== after.size ||
    before.mtimeNs !== after.mtimeNs ||
    before.ctimeNs !== after.ctimeNs ||
    BigInt(bytes.length) !== after.size
  ) {
    throw new ProvenanceError(code, 'artifact file changed during provenance scan');
  }
  return bytes;
}

function artifactRecord(relative, bytes, kind = null) {
  return {
    path: normalizedRelative(relative),
    ...(kind ? { kind } : {}),
    sizeBytes: bytes.length,
    sha256: createHash('sha256').update(bytes).digest('hex'),
  };
}

function addResultFindings(counts, findings) {
  for (const finding of findings) {
    addFinding(counts, finding.category, finding.encoding, finding.count);
  }
}

function sortedFindings(counts) {
  return [...counts.entries()]
    .map(([key, count]) => {
      const [category, encoding] = key.split('\0');
      return { category, encoding, count };
    })
    .sort(
      (left, right) =>
        left.category.localeCompare(right.category) ||
        left.encoding.localeCompare(right.encoding),
    );
}

function inventoryDigest(artifacts, payloads) {
  return createHash('sha256')
    .update(JSON.stringify({ artifacts, payloads }))
    .digest('hex');
}

async function checkedDirectory(candidate, missingCode, typeCode) {
  let metadata;
  try {
    metadata = await lstat(candidate);
  } catch {
    throw new ProvenanceError(missingCode, 'required artifact directory does not exist');
  }
  if (metadata.isSymbolicLink()) {
    throw new ProvenanceError(typeCode, 'required artifact directory is a symbolic link');
  }
  if (!metadata.isDirectory()) {
    throw new ProvenanceError(typeCode, 'required artifact input is not a directory');
  }
  return canonicalPath(candidate);
}

async function scanDistributionStage(stagedRoot, roots, payloadContracts) {
  const stage = await checkedDirectory(
    stagedRoot,
    'DISTRIBUTION_ROOT_MISSING',
    'DISTRIBUTION_ROOT',
  );
  const contractByContainer = new Map();
  const payloadRootKeys = new Set();
  for (const contract of payloadContracts) {
    if (!contract || typeof contract !== 'object') {
      throw new ProvenanceError(
        'INSTALLER_CONTRACT',
        'installer payload contract is malformed',
      );
    }
    const containerPath = normalizedRelative(
      contract.containerPath,
      'INSTALLER_CONTRACT',
    );
    if (contractByContainer.has(containerPath)) {
      throw new ProvenanceError(
        'INSTALLER_CONTRACT',
        'installer payload contract is duplicated',
      );
    }
    const payloadRoot = await checkedDirectory(
      contract.root,
      'PAYLOAD_MISSING',
      'PAYLOAD_TYPE',
    );
    const stageToPayload = path.relative(stage, payloadRoot);
    const payloadToStage = path.relative(payloadRoot, stage);
    const isContained = (relative) =>
      relative === '' ||
      (!relative.startsWith('..') && !path.isAbsolute(relative));
    if (isContained(stageToPayload) || isContained(payloadToStage)) {
      throw new ProvenanceError(
        'PAYLOAD_OVERLAP',
        'extracted payload directory overlaps the staged root',
      );
    }
    const key =
      process.platform === 'win32' ? payloadRoot.toLowerCase() : payloadRoot;
    if (payloadRootKeys.has(key)) {
      throw new ProvenanceError(
        'INSTALLER_CONTRACT',
        'extracted payload directory is reused by multiple installers',
      );
    }
    payloadRootKeys.add(key);
    contractByContainer.set(containerPath, { containerPath, root: payloadRoot });
  }

  const counts = new Map();
  const artifacts = [];
  const stageFiles = (await walkAllFiles(stage)).sort((left, right) =>
    left.relative.localeCompare(right.relative),
  );
  const stagePaths = new Set(stageFiles.map((file) => file.relative));
  const containerKinds = new Map();

  if (stageFiles.length === 0) {
    addFinding(counts, 'distribution-empty', 'inventory', 1);
  }

  for (const file of stageFiles) {
    const bytes = await artifactBytes(file.absolute);
    const extension = path.posix.extname(file.relative).toLowerCase();
    const compressedContainer =
      extension === '.msi' ||
      (extension === '.exe' && contractByContainer.has(file.relative));
    addResultFindings(
      counts,
      scanByteBuffers([bytes], roots, {
        mode: 'distribution',
        payloadInspection: 'not-applicable',
        includeGenericPaths: !compressedContainer,
      }).findings,
    );
    const relativeLower = file.relative.toLowerCase();
    let kind = 'rejected';
    if (extension === '.pdb') {
      addFinding(counts, 'distributable-pdb', 'file', 1);
    } else if (extension === '.msi') {
      kind = 'installer-msi';
      containerKinds.set(file.relative, kind);
      if (!bytes.subarray(0, MSI_MAGIC.length).equals(MSI_MAGIC)) {
        addFinding(counts, 'invalid-msi-signature', 'file', 1);
      }
    } else if (extension === '.exe') {
      if (!bytes.subarray(0, PE_MAGIC.length).equals(PE_MAGIC)) {
        addFinding(counts, 'invalid-executable-signature', 'file', 1);
      }
      if (contractByContainer.has(file.relative)) {
        kind = 'installer-nsis';
        containerKinds.set(file.relative, kind);
      } else if (PORTABLE_EXECUTABLE_NAMES.has(relativeLower)) {
        kind = 'portable-executable';
      } else {
        addFinding(counts, 'ambiguous-distribution-executable', 'file', 1);
      }
    } else {
      addFinding(counts, 'non-distribution-artifact', 'file', 1);
    }
    artifacts.push(artifactRecord(file.relative, bytes, kind));
  }

  for (const [containerPath] of contractByContainer) {
    if (!stagePaths.has(containerPath)) {
      addFinding(counts, 'installer-contract-missing-container', 'contract', 1);
    } else if (!containerKinds.has(containerPath)) {
      addFinding(counts, 'installer-contract-invalid-container', 'contract', 1);
    }
  }
  for (const [containerPath] of containerKinds) {
    if (!contractByContainer.has(containerPath)) {
      addFinding(counts, 'compressed-payload-unverified', 'container', 1);
    }
  }

  const payloads = [];
  for (const contract of [...contractByContainer.values()].sort((left, right) =>
    left.containerPath.localeCompare(right.containerPath),
  )) {
    const container = artifacts.find(
      (artifact) => artifact.path === contract.containerPath,
    );
    const containerKind = container?.kind ?? 'rejected';
    const files = (await walkAllFiles(contract.root)).sort((left, right) =>
      left.relative.localeCompare(right.relative),
    );
    const records = [];
    const portableCandidates = [];
    let portable = null;
    if (files.length === 0) {
      addFinding(counts, 'extracted-payload-empty', 'payload', 1);
    }
    for (const file of files) {
      const bytes = await artifactBytes(file.absolute, 'PAYLOAD_READ');
      addResultFindings(
        counts,
        scanByteBuffers([bytes], roots, {
          mode: 'distribution',
          payloadInspection: 'not-applicable',
        }).findings,
      );
      const basename = path.posix.basename(file.relative).toLowerCase();
      if (path.posix.extname(file.relative).toLowerCase() === '.pdb') {
        addFinding(counts, 'distributable-pdb', 'file', 1);
      }
      const isPortablePe = bytes.subarray(0, PE_MAGIC.length).equals(PE_MAGIC);
      const canonicalName = PORTABLE_EXECUTABLE_NAMES.has(basename);
      const msiFileTableKey =
        containerKind === 'installer-msi' &&
        file.relative === MSI_FILE_TABLE_PORTABLE_KEY;
      if ((canonicalName || msiFileTableKey) && !isPortablePe) {
        addFinding(counts, 'invalid-executable-signature', 'payload', 1);
      }
      if (
        isPortablePe &&
        (containerKind === 'installer-msi' || canonicalName)
      ) {
        portableCandidates.push({
          file,
          bytes,
          representation: canonicalName
            ? CANONICAL_PORTABLE_IDENTITY
            : msiFileTableKey
              ? MSI_FILE_TABLE_PORTABLE_IDENTITY
              : null,
        });
      }
      records.push(artifactRecord(file.relative, bytes));
    }
    if (portableCandidates.length === 0) {
      addFinding(counts, 'extracted-payload-missing-portable', 'payload', 1);
    } else if (portableCandidates.length > 1) {
      addFinding(
        counts,
        'extracted-payload-ambiguous-portable',
        'payload',
        portableCandidates.length,
      );
    } else if (!portableCandidates[0].representation) {
      addFinding(
        counts,
        'extracted-payload-unrecognized-portable',
        'payload',
        1,
      );
    } else {
      const candidate = portableCandidates[0];
      const record = artifactRecord(candidate.file.relative, candidate.bytes);
      portable = {
        path: record.path,
        representation: candidate.representation,
        sizeBytes: record.sizeBytes,
        sha256: record.sha256,
      };
    }
    payloads.push({
      containerPath: contract.containerPath,
      containerSizeBytes: container?.sizeBytes ?? 0,
      containerSha256: container?.sha256 ?? '0'.repeat(64),
      root: '.',
      portable,
      artifacts: records,
      inventorySha256: createHash('sha256')
        .update(JSON.stringify(records))
        .digest('hex'),
    });
    const finalPayloadPaths = (await walkAllFiles(contract.root))
      .map((file) => file.relative)
      .sort((left, right) => left.localeCompare(right));
    if (
      JSON.stringify(finalPayloadPaths) !==
      JSON.stringify(files.map((file) => file.relative))
    ) {
      throw new ProvenanceError(
        'PAYLOAD_CHANGED',
        'extracted payload inventory changed during provenance scan',
      );
    }
  }

  const finalStagePaths = (await walkAllFiles(stage))
    .map((file) => file.relative)
    .sort((left, right) => left.localeCompare(right));
  if (
    JSON.stringify(finalStagePaths) !==
    JSON.stringify(stageFiles.map((file) => file.relative))
  ) {
    throw new ProvenanceError(
      'ARTIFACT_CHANGED',
      'staged artifact inventory changed during provenance scan',
    );
  }

  const findings = sortedFindings(counts);
  const compressedContainers = containerKinds.size;
  const payloadInspection =
    compressedContainers === 0
      ? 'not-applicable'
      : containerKinds.size === contractByContainer.size &&
          [...containerKinds.keys()].every((item) => contractByContainer.has(item))
        ? 'verified-extracted-payloads'
        : 'required';
  return {
    schemaVersion: PROVENANCE_SCHEMA,
    mode: 'distribution',
    passed: findings.length === 0,
    stagedRoot: '.',
    filesScanned:
      artifacts.length +
      payloads.reduce((total, payload) => total + payload.artifacts.length, 0),
    compressedContainers,
    payloadInspection,
    artifacts,
    payloads,
    inventorySha256: inventoryDigest(artifacts, payloads),
    findings,
  };
}

async function scanBuildArtifacts(inputs, roots, mode, requireArtifacts) {
  const files = [];
  const pdb = [];
  for (const input of inputs) {
    let metadata;
    try {
      metadata = await lstat(input);
    } catch {
      throw new ProvenanceError('ARTIFACT_MISSING', 'artifact input does not exist');
    }
    if (metadata.isSymbolicLink()) {
      throw new ProvenanceError('ARTIFACT_LINK', 'artifact input is a symbolic link');
    }
    if (metadata.isDirectory()) {
      await walkBinaryFiles(
        input,
        { skipBuildInternals: mode !== 'validation' },
        files,
        pdb,
      );
    } else if (metadata.isFile()) {
      if (path.extname(input).toLowerCase() === '.pdb') pdb.push(input);
      else files.push(input);
    } else {
      throw new ProvenanceError('ARTIFACT_TYPE', 'artifact input is not a regular file');
    }
  }
  if (requireArtifacts && files.length === 0 && pdb.length === 0) {
    throw new ProvenanceError('ARTIFACT_EMPTY', 'no provenance-checkable artifacts found');
  }
  const counts = new Map();
  for (const file of files.sort()) {
    const bytes = await artifactBytes(file);
    addResultFindings(
      counts,
      scanByteBuffers([bytes], roots, {
        mode,
        payloadInspection: 'not-applicable',
      }).findings,
    );
  }
  const findings = sortedFindings(counts);
  return {
    schemaVersion: PROVENANCE_SCHEMA,
    mode,
    passed: findings.length === 0,
    filesScanned: files.length,
    compressedContainers: 0,
    payloadInspection:
      mode === 'raw-build' ? 'not-enforced-for-raw-build' : 'not-applicable',
    findings,
  };
}

export async function scanArtifactPaths(
  inputs,
  roots,
  {
    mode = 'distribution',
    requireArtifacts = true,
    payloadContracts = [],
  } = {},
) {
  if (mode === 'distribution') {
    if (inputs.length !== 1) {
      throw new ProvenanceError(
        'DISTRIBUTION_ROOT',
        'distribution scan requires exactly one staged directory',
      );
    }
    return scanDistributionStage(inputs[0], roots, payloadContracts);
  }
  if (payloadContracts.length > 0) {
    throw new ProvenanceError(
      'INSTALLER_CONTRACT',
      'installer payload contracts are valid only for distribution scans',
    );
  }
  return scanBuildArtifacts(inputs, roots, mode, requireArtifacts);
}

function exactKeys(value, expected) {
  return (
    value &&
    typeof value === 'object' &&
    !Array.isArray(value) &&
    Object.keys(value).sort().join('\0') === [...expected].sort().join('\0')
  );
}

function canonicalReceipt(result) {
  return {
    schemaVersion: result.schemaVersion,
    mode: result.mode,
    passed: result.passed,
    stagedRoot: result.stagedRoot,
    filesScanned: result.filesScanned,
    compressedContainers: result.compressedContainers,
    payloadInspection: result.payloadInspection,
    artifacts: result.artifacts,
    payloads: result.payloads,
    inventorySha256: result.inventorySha256,
    findings: result.findings,
  };
}

function validatePassingReceipt(result) {
  if (
    !exactKeys(result, [
      'artifacts',
      'compressedContainers',
      'filesScanned',
      'findings',
      'inventorySha256',
      'mode',
      'passed',
      'payloadInspection',
      'payloads',
      'schemaVersion',
      'stagedRoot',
    ]) ||
    result.schemaVersion !== PROVENANCE_SCHEMA ||
    result.mode !== 'distribution' ||
    result.passed !== true ||
    result.stagedRoot !== '.' ||
    !Array.isArray(result.findings) ||
    result.findings.length !== 0 ||
    result.payloadInspection === 'required' ||
    !Array.isArray(result.artifacts) ||
    result.artifacts.length < 1 ||
    !Array.isArray(result.payloads) ||
    !SHA256_PATTERN.test(result.inventorySha256 ?? '') ||
    !Number.isSafeInteger(result.filesScanned) ||
    result.filesScanned < 1
  ) {
    throw new ProvenanceError(
      'PROVENANCE_REQUIRED',
      'a passing distribution provenance result is required',
    );
  }
  const stagePaths = new Set();
  for (const artifact of result.artifacts) {
    if (
      !exactKeys(artifact, ['kind', 'path', 'sha256', 'sizeBytes']) ||
      !['installer-msi', 'installer-nsis', 'portable-executable'].includes(
        artifact.kind,
      ) ||
      normalizedRelative(artifact.path) !== artifact.path ||
      stagePaths.has(artifact.path) ||
      !Number.isSafeInteger(artifact.sizeBytes) ||
      artifact.sizeBytes < 1 ||
      !SHA256_PATTERN.test(artifact.sha256)
    ) {
      throw new ProvenanceError(
        'PROVENANCE_REQUIRED',
        'distribution provenance artifact inventory is invalid',
      );
    }
    stagePaths.add(artifact.path);
  }
  if (
    JSON.stringify([...stagePaths]) !==
    JSON.stringify([...stagePaths].sort((left, right) => left.localeCompare(right)))
  ) {
    throw new ProvenanceError(
      'PROVENANCE_REQUIRED',
      'distribution provenance artifact inventory is not sorted',
    );
  }
  const payloadContainers = new Set();
  let payloadFileCount = 0;
  for (const payload of result.payloads) {
    if (
      !exactKeys(payload, [
        'artifacts',
        'containerPath',
        'containerSha256',
        'containerSizeBytes',
        'inventorySha256',
        'portable',
        'root',
      ]) ||
      payload.root !== '.' ||
      normalizedRelative(payload.containerPath) !== payload.containerPath ||
      payloadContainers.has(payload.containerPath) ||
      !stagePaths.has(payload.containerPath) ||
      !Number.isSafeInteger(payload.containerSizeBytes) ||
      payload.containerSizeBytes < 1 ||
      !SHA256_PATTERN.test(payload.containerSha256 ?? '') ||
      !SHA256_PATTERN.test(payload.inventorySha256 ?? '') ||
      !exactKeys(payload.portable, [
        'path',
        'representation',
        'sha256',
        'sizeBytes',
      ]) ||
      normalizedRelative(payload.portable.path) !== payload.portable.path ||
      ![
        CANONICAL_PORTABLE_IDENTITY,
        MSI_FILE_TABLE_PORTABLE_IDENTITY,
      ].includes(payload.portable.representation) ||
      !Number.isSafeInteger(payload.portable.sizeBytes) ||
      payload.portable.sizeBytes < 1 ||
      !SHA256_PATTERN.test(payload.portable.sha256 ?? '') ||
      !Array.isArray(payload.artifacts) ||
      payload.artifacts.length < 1
    ) {
      throw new ProvenanceError(
        'PROVENANCE_REQUIRED',
        'distribution provenance payload relationship is invalid',
      );
    }
    const container = result.artifacts.find(
      (artifact) => artifact.path === payload.containerPath,
    );
    if (
      !container ||
      !container.kind.startsWith('installer-') ||
      container.sizeBytes !== payload.containerSizeBytes ||
      container.sha256 !== payload.containerSha256 ||
      createHash('sha256')
        .update(JSON.stringify(payload.artifacts))
        .digest('hex') !== payload.inventorySha256
    ) {
      throw new ProvenanceError(
        'PROVENANCE_REQUIRED',
        'distribution provenance payload is not bound to its installer',
      );
    }
    const portableArtifact = payload.artifacts.find(
      (artifact) => artifact.path === payload.portable.path,
    );
    const portableBasename = path.posix
      .basename(payload.portable.path)
      .toLowerCase();
    const expectedPortableRepresentation =
      container.kind === 'installer-msi' &&
      payload.portable.path === MSI_FILE_TABLE_PORTABLE_KEY
        ? MSI_FILE_TABLE_PORTABLE_IDENTITY
        : CANONICAL_PORTABLE_IDENTITY;
    if (
      !portableArtifact ||
      portableArtifact.sizeBytes !== payload.portable.sizeBytes ||
      portableArtifact.sha256 !== payload.portable.sha256 ||
      payload.portable.representation !== expectedPortableRepresentation ||
      (expectedPortableRepresentation === CANONICAL_PORTABLE_IDENTITY &&
        !PORTABLE_EXECUTABLE_NAMES.has(portableBasename)) ||
      (container.kind !== 'installer-msi' &&
        payload.portable.representation !== CANONICAL_PORTABLE_IDENTITY)
    ) {
      throw new ProvenanceError(
        'PROVENANCE_REQUIRED',
        'distribution provenance portable payload identity is invalid',
      );
    }
    payloadContainers.add(payload.containerPath);
    const paths = new Set();
    for (const artifact of payload.artifacts) {
      if (
        !exactKeys(artifact, ['path', 'sha256', 'sizeBytes']) ||
        normalizedRelative(artifact.path) !== artifact.path ||
        paths.has(artifact.path) ||
        !Number.isSafeInteger(artifact.sizeBytes) ||
        artifact.sizeBytes < 1 ||
        !SHA256_PATTERN.test(artifact.sha256)
      ) {
        throw new ProvenanceError(
          'PROVENANCE_REQUIRED',
          'distribution provenance payload inventory is invalid',
        );
      }
      paths.add(artifact.path);
    }
    if (
      JSON.stringify([...paths]) !==
      JSON.stringify([...paths].sort((left, right) => left.localeCompare(right)))
    ) {
      throw new ProvenanceError(
        'PROVENANCE_REQUIRED',
        'distribution provenance payload inventory is not sorted',
      );
    }
    payloadFileCount += payload.artifacts.length;
  }
  const containers = result.artifacts.filter((artifact) =>
    artifact.kind.startsWith('installer-'),
  );
  if (
    !Number.isSafeInteger(result.compressedContainers) ||
    result.compressedContainers !== containers.length ||
    payloadContainers.size !== containers.length ||
    containers.some((artifact) => !payloadContainers.has(artifact.path)) ||
    result.filesScanned !== result.artifacts.length + payloadFileCount ||
    result.payloadInspection !==
      (containers.length === 0
        ? 'not-applicable'
        : 'verified-extracted-payloads') ||
    inventoryDigest(result.artifacts, result.payloads) !== result.inventorySha256
  ) {
    throw new ProvenanceError(
      'PROVENANCE_REQUIRED',
      'distribution provenance receipt does not match its inventory',
    );
  }
  return canonicalReceipt(result);
}

export async function requirePassingProvenanceResult(
  result,
  {
    stagedRoot,
    projectRoot = DEFAULT_PROJECT_ROOT,
    roots = null,
    payloadContracts = [],
    expectedPortableName = null,
  } = {},
) {
  const receipt = validatePassingReceipt(result);
  if (!stagedRoot) {
    throw new ProvenanceError(
      'PROVENANCE_CURRENT',
      'current staged root is required for provenance verification',
    );
  }
  const currentRoots =
    roots ?? (await discoverPrivateRoots({ projectRoot: path.resolve(projectRoot) }));
  let current;
  try {
    current = await scanArtifactPaths([path.resolve(stagedRoot)], currentRoots, {
      mode: 'distribution',
      payloadContracts,
    });
  } catch (error) {
    if (error instanceof ProvenanceError) {
      throw new ProvenanceError(
        'PROVENANCE_CURRENT',
        'current staged distribution could not be verified',
      );
    }
    throw error;
  }
  if (
    !current.passed ||
    JSON.stringify(receipt) !== JSON.stringify(canonicalReceipt(current))
  ) {
    throw new ProvenanceError(
      'PROVENANCE_MISMATCH',
      'current staged distribution differs from the provenance receipt',
    );
  }
  if (
    expectedPortableName &&
    !current.artifacts.some(
      (artifact) =>
        artifact.kind === 'portable-executable' &&
        path.posix.basename(artifact.path).toLowerCase() ===
          expectedPortableName.toLowerCase(),
    )
  ) {
    throw new ProvenanceError(
      'PROVENANCE_PRODUCT',
      'current staged distribution does not contain the expected product executable',
    );
  }
  return current;
}

function tauriCliPath() {
  const packageJson = require.resolve('@tauri-apps/cli/package.json');
  return path.join(path.dirname(packageJson), 'tauri.js');
}

async function runWithRemap(command, args, projectRoot, roots, env) {
  return spawnProcess(command, args, {
    cwd: projectRoot,
    env: remappedEnvironment(roots, env),
  });
}

function outputProfile(args) {
  return args.includes('--debug') ? 'debug' : 'release';
}

function explicitBuildTarget(args) {
  let target = null;
  for (let index = 0; index < args.length; index += 1) {
    const argument = args[index];
    let candidate = null;
    if (argument === '--target' || argument === '-t') {
      candidate = args[index + 1];
      index += 1;
    } else if (argument.startsWith('--target=')) {
      candidate = argument.slice('--target='.length);
    } else if (argument.startsWith('-t=')) {
      candidate = argument.slice('-t='.length);
    } else if (argument.startsWith('-t') && argument.length > 2) {
      candidate = argument.slice(2);
    }
    if (candidate === null) continue;
    if (
      !candidate ||
      target !== null ||
      !/^[A-Za-z0-9_.-]+$/u.test(candidate)
    ) {
      throw new ProvenanceError(
        'RAW_BUILD_TARGET',
        'build target is not an unambiguous target directory name',
      );
    }
    target = candidate;
  }
  return target;
}

export async function rawBuildArtifactInputs(
  projectRoot,
  env,
  args,
  expectedPortableName,
  { allowMissingDirectory = false } = {},
) {
  const portableName =
    typeof expectedPortableName === 'string'
      ? expectedPortableName.toLowerCase()
      : '';
  if (
    expectedPortableName !== path.basename(expectedPortableName) ||
    !PORTABLE_EXECUTABLE_NAMES.has(portableName)
  ) {
    throw new ProvenanceError(
      'RAW_BUILD_ARTIFACT',
      'build route does not declare a recognized portable executable',
    );
  }
  const targetRoot = env.CARGO_TARGET_DIR
    ? path.resolve(projectRoot, env.CARGO_TARGET_DIR)
    : path.join(projectRoot, 'src-tauri', 'target');
  const target = explicitBuildTarget(args);
  const outputDirectory = path.join(
    targetRoot,
    ...(target ? [target] : []),
    outputProfile(args),
  );
  let entries;
  try {
    entries = await readdir(outputDirectory, { withFileTypes: true });
  } catch (error) {
    if (allowMissingDirectory && error?.code === 'ENOENT') {
      return [path.join(outputDirectory, portableName)];
    }
    throw new ProvenanceError(
      'ARTIFACT_READ',
      'artifact directory could not be read',
    );
  }
  const expectedStem = path.parse(portableName).name;
  const unexpected = entries.filter((entry) => {
    if (!entry.isFile() && !entry.isSymbolicLink()) return false;
    const lower = entry.name.toLowerCase();
    const extension = path.extname(lower);
    if (!SAFE_BINARY_EXTENSIONS.has(extension) && extension !== '.pdb') {
      return false;
    }
    return lower !== portableName && lower !== `${expectedStem}.pdb`;
  });
  if (unexpected.length > 0) {
    throw new ProvenanceError(
      'RAW_BUILD_CONTAMINATION',
      'build output contains unexpected root-level binaries that may enter a bundle',
    );
  }
  return [path.join(outputDirectory, portableName)];
}

async function runTauri(
  args,
  projectRoot,
  roots,
  env,
  expectedPortableName = null,
) {
  if (args[0] === 'build') {
    await rawBuildArtifactInputs(
      projectRoot,
      env,
      args,
      expectedPortableName,
      { allowMissingDirectory: true },
    );
  }
  await runWithRemap(process.execPath, [tauriCliPath(), ...args], projectRoot, roots, env);
  if (args[0] !== 'build') return null;
  const inputs = await rawBuildArtifactInputs(
    projectRoot,
    env,
    args,
    expectedPortableName,
  );
  const result = await scanArtifactPaths(inputs, roots, { mode: 'raw-build' });
  process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
  if (!result.passed) process.exitCode = 1;
  return result;
}

function withoutSeparator(args) {
  return args[0] === '--' ? args.slice(1) : args;
}

function isFeatureSelector(argument) {
  return (
    argument === '--features' ||
    argument.startsWith('--features=') ||
    argument === '-F' ||
    argument.startsWith('-F=')
  );
}

export function genericTauriArguments(rawArgs) {
  if (rawArgs.some((argument) => argument === 'build' || isFeatureSelector(argument))) {
    throw new ProvenanceError(
      'CLI',
      'production builds must use tauri:build',
    );
  }
  return withoutSeparator(rawArgs);
}

export function productBuildArguments(args) {
  if (args.includes('build')) {
    throw new ProvenanceError('CLI', 'build route owns the Tauri build command');
  }
  if (args.some(isFeatureSelector)) {
    throw new ProvenanceError('CLI', 'build route does not accept feature gates');
  }
  return ['build', ...args];
}

async function main(argv) {
  const [route, ...rawArgs] = argv;
  const args =
    route === 'tauri' ? genericTauriArguments(rawArgs) : withoutSeparator(rawArgs);
  const projectRoot = await canonicalPath(DEFAULT_PROJECT_ROOT);
  const roots = await discoverPrivateRoots({ projectRoot });

  if (route === 'tauri') {
    await runTauri(args, projectRoot, roots, process.env);
    return;
  }
  if (route === 'cargo') {
    if (args.length === 0) {
      throw new ProvenanceError('CLI', 'cargo route requires arguments');
    }
    await runWithRemap(
      process.platform === 'win32' ? 'cargo.exe' : 'cargo',
      args,
      projectRoot,
      roots,
      process.env,
    );
    return;
  }
  if (route === 'scan') {
    const validationIndex = args.indexOf('--validation');
    const mode = validationIndex >= 0 ? 'validation' : 'distribution';
    if (validationIndex >= 0) args.splice(validationIndex, 1);
    const payloadContracts = [];
    for (let index = 0; index < args.length; ) {
      if (args[index] !== '--installer-payload') {
        index += 1;
        continue;
      }
      const containerPath = args[index + 1];
      const payloadRoot = args[index + 2];
      if (!containerPath || !payloadRoot) {
        throw new ProvenanceError(
          'CLI',
          '--installer-payload requires a staged container path and extracted directory',
        );
      }
      payloadContracts.push({
        containerPath,
        root: path.resolve(projectRoot, payloadRoot),
      });
      args.splice(index, 3);
    }
    if (args.length === 0) {
      throw new ProvenanceError('CLI', 'scan route requires at least one artifact path');
    }
    const result = await scanArtifactPaths(
      args.map((item) => path.resolve(projectRoot, item)),
      roots,
      { mode, payloadContracts },
    );
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    if (!result.passed) process.exitCode = 1;
    return;
  }
  if (route === 'build') {
    const buildArgs = productBuildArguments(args);
    await runTauri(
      buildArgs,
      projectRoot,
      roots,
      process.env,
      'index.exe',
    );
    return;
  }
  throw new ProvenanceError('CLI', 'unknown build-provenance route');
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === SCRIPT_PATH;
if (isMain) {
  try {
    await main(process.argv.slice(2));
  } catch (error) {
    process.stderr.write(
      `${error instanceof Error ? error.message : 'unknown provenance failure'}\n`,
    );
    process.exitCode = 1;
  }
}
