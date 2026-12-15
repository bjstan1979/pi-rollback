import { randomUUID } from "node:crypto";
import {
  chmodSync,
  closeSync,
  existsSync,
  fchmodSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, win32 } from "node:path";
import { homedir } from "node:os";
import {
  packCaptureBatchSync,
  packPreflightAndRestoreSync,
  packReadBlobSync,
  packStoreBlobSync,
  packVerifyBlobSync,
} from "./native-store.js";

export function expandHomePrefix(value: string): string {
  if (value === "~") return homedir();
  if (value.startsWith("~/") || (process.platform === "win32" && value.startsWith("~\\"))) return join(homedir(), value.slice(2));
  return value;
}

export function defaultAgentDir(): string {
  const override = process.env.PI_CODING_AGENT_DIR?.trim();
  return override ? expandHomePrefix(override) : join(homedir(), ".pi", "agent");
}

export function defaultSnapshotRoot(): string {
  return join(defaultAgentDir(), "rollback-snapshots");
}

export function defaultBlobRoot(): string {
  return join(defaultSnapshotRoot(), "blobs");
}

export const BLOB_ROOT = defaultBlobRoot();
const BLOB_HASH_RE = /^[0-9a-f]{64}$/;

export type FileState =
  | { kind: "missing" }
  | { kind: "file"; blob: string; mode: number }
  | { kind: "symlink"; target: string };

function assertValidBlobDigest(blob: string): void {
  if (!BLOB_HASH_RE.test(blob)) {
    throw new Error(`Invalid rollback blob digest: ${blob}`);
  }
}

export interface AtomicWriteOptions {
  mode?: number;
  stagingDir?: string;
  tempPrefix?: string;
  refuseSymlink?: boolean;
  /** Call fsyncSync before atomic rename. Defaults to true; bulk blob commits may set false to avoid per-file journal stalls. */
  fsync?: boolean;
  /** Optional cache of directories already ensured to exist in this operation. */
  knownDirs?: Set<string>;
}

export function writeAtomicFile(destPath: string, content: Buffer | string, options: AtomicWriteOptions = {}): void {
  const mode = options.mode ?? 0o600;
  const doFsync = options.fsync !== false;
  const parentDir = dirname(destPath);
  const stagingDir = options.stagingDir ?? parentDir;
  if (!options.knownDirs?.has(parentDir)) {
    mkdirSync(parentDir, { recursive: true, mode: 0o700 });
    options.knownDirs?.add(parentDir);
  }
  if (stagingDir !== parentDir && !options.knownDirs?.has(stagingDir)) {
    mkdirSync(stagingDir, { recursive: true, mode: 0o700 });
    options.knownDirs?.add(stagingDir);
  }
  const temporary = join(stagingDir, `${options.tempPrefix ?? `.${basename(destPath)}.pi-rollback-`}${process.pid}-${randomUUID()}`);
  const fd = openSync(temporary, "wx", mode);
  let closed = false;
  try {
    writeFileSync(fd, content);
    try {
      fchmodSync(fd, mode);
    } catch {
      chmodSync(temporary, mode);
    }
    if (doFsync) fsyncSync(fd);
    closeSync(fd);
    closed = true;
    if (options.refuseSymlink) {
      let existing: ReturnType<typeof lstatSync> | undefined;
      try {
        existing = lstatSync(destPath);
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      }
      if (existing?.isSymbolicLink()) {
        throw new Error(`Refusing symbolic-link metadata path: ${destPath}`);
      }
    }
    renameSync(temporary, destPath);
    return;
  } catch (err) {
    if (!closed) {
      try {
        closeSync(fd);
      } catch {}
    }
    try {
      rmSync(temporary, { force: true });
    } catch {}
    throw err;
  }
}

export function storeBlob(content: Buffer, blobRoot = defaultBlobRoot(), _options: { fsync?: boolean } = {}): string {
  return packStoreBlobSync(blobRoot, content);
}

/**
 * Stat-keyed memo of the last hashed state per path. captureFileState runs for
 * every journaled file at every turn boundary (external-change reconciliation),
 * so without it each turn re-reads and re-hashes every tracked file. An entry is
 * trusted only when device, inode, size, mode, mtime and ctime all match and the
 * file was not modified within RACY_WINDOW_MS of the hash (the same "racy clean"
 * rule Git applies to its index), so same-second rewrites are always re-hashed.
 */
interface StatMemo {
  dev: number;
  ino: number;
  size: number;
  mode: number;
  mtimeMs: number;
  ctimeMs: number;
  hashedAt: number;
  blob: string;
  indexDev?: number;
  indexIno?: number;
}
const statMemo = new Map<string, StatMemo>();
const STAT_MEMO_LIMIT = 65_536;
const MANIFEST_MEMO_LIMIT = 256;
const RACY_WINDOW_MS = 2_000;

function packIndexIdentity(blobRoot: string): { dev: number; ino: number } | undefined {
  try {
    const st = lstatSync(join(blobRoot, "packs", "index.log"), { throwIfNoEntry: false });
    if (!st || !st.isFile()) return undefined;
    return { dev: st.dev, ino: st.ino };
  } catch {
    return undefined;
  }
}

export interface ManifestFileChange {
  path: string;
  before: FileState;
  after: FileState;
}

export interface RedoFileGuard {
  path: string;
  state: FileState;
}

const manifestMemo = new Map<string, ManifestFileChange[]>();
const fileGuardsMemo = new Map<string, RedoFileGuard[]>();

function putBoundedMemo<K, V>(memo: Map<K, V>, key: K, value: V, limit: number): void {
  if (memo.size >= limit) {
    const oldest = memo.keys().next().value;
    if (oldest !== undefined) memo.delete(oldest);
  }
  memo.set(key, value);
}

export function clearFileStateCache(): void {
  statMemo.clear();
  manifestMemo.clear();
  fileGuardsMemo.clear();
}

export function storeBatchManifest(
  changes: readonly ManifestFileChange[],
  blobRoot = defaultBlobRoot(),
  options: { fsync?: boolean } = {},
): string {
  const payload = Buffer.from(JSON.stringify({ version: 1, changes }), "utf8");
  const digest = storeBlob(payload, blobRoot, options);
  const key = `${blobRoot}\0${digest}`;
  putBoundedMemo(manifestMemo, key, changes.map((c) => ({ path: c.path, before: c.before, after: c.after })), MANIFEST_MEMO_LIMIT);
  return digest;
}

export function readBatchManifest(
  manifestBlob: string,
  blobRoot = defaultBlobRoot(),
): ManifestFileChange[] {
  assertValidBlobDigest(manifestBlob);
  const key = `${blobRoot}\0${manifestBlob}`;
  const cached = manifestMemo.get(key);
  if (cached) {
    manifestMemo.delete(key);
    manifestMemo.set(key, cached);
    return cached;
  }
  const content = packReadBlobSync(blobRoot, manifestBlob);
  const parsed = JSON.parse(content.toString("utf8")) as { version?: unknown; changes?: unknown };
  if (parsed?.version !== 1 || !Array.isArray(parsed.changes)) {
    throw new Error(`Invalid rollback batch manifest: ${manifestBlob}`);
  }
  const changes = parsed.changes as ManifestFileChange[];
  putBoundedMemo(manifestMemo, key, changes, MANIFEST_MEMO_LIMIT);
  return changes;
}

export function storeFileGuards(
  guards: readonly RedoFileGuard[],
  blobRoot = defaultBlobRoot(),
  options: { fsync?: boolean } = {},
): string {
  const payload = Buffer.from(JSON.stringify({ version: 1, guards }), "utf8");
  const digest = storeBlob(payload, blobRoot, options);
  const key = `${blobRoot}\0${digest}`;
  putBoundedMemo(fileGuardsMemo, key, guards.map((g) => ({ path: g.path, state: g.state })), MANIFEST_MEMO_LIMIT);
  return digest;
}

export function readFileGuards(
  fileGuardsBlob: string,
  blobRoot = defaultBlobRoot(),
): RedoFileGuard[] {
  assertValidBlobDigest(fileGuardsBlob);
  const key = `${blobRoot}\0${fileGuardsBlob}`;
  const cached = fileGuardsMemo.get(key);
  if (cached) {
    fileGuardsMemo.delete(key);
    fileGuardsMemo.set(key, cached);
    return cached;
  }
  const content = packReadBlobSync(blobRoot, fileGuardsBlob);
  const parsed = JSON.parse(content.toString("utf8")) as { version?: unknown; guards?: unknown };
  if (parsed?.version !== 1 || !Array.isArray(parsed.guards)) {
    throw new Error(`Invalid redo fileGuards manifest: ${fileGuardsBlob}`);
  }
  const guards = parsed.guards as RedoFileGuard[];
  putBoundedMemo(fileGuardsMemo, key, guards, MANIFEST_MEMO_LIMIT);
  return guards;
}

/**
 * Safely remove a directory ONLY if it is a real (non-symlink) empty directory.
 * Non-empty directories, files, symlinks, and missing paths are untouched.
 * Returns true if the directory was removed.
 */
export function removeEmptyDirSafe(dirPath: string): boolean {
  let st: ReturnType<typeof lstatSync> | undefined;
  try {
    st = lstatSync(dirPath, { throwIfNoEntry: false });
  } catch {
    return false;
  }
  if (!st || !st.isDirectory() || st.isSymbolicLink()) return false;
  try {
    rmdirSync(dirPath);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTEMPTY" || code === "EEXIST" || code === "EBUSY" || code === "ENOTDIR") {
      return false;
    }
    return false;
  }
}

/** Resolve existing symlinks so a write through cwd/link tracks the actual target. */
export function canonicalMutationPath(input: string, cwd: string): string {
  const absolute = resolve(cwd, input);
  if (existsSync(absolute)) return realpathSync(absolute);
  const suffix: string[] = [];
  let parent = absolute;
  while (!existsSync(parent)) {
    const next = dirname(parent);
    if (next === parent) break;
    suffix.unshift(basename(parent));
    parent = next;
  }
  return resolve(existsSync(parent) ? realpathSync(parent) : parent, ...suffix);
}

export function isCanonicalWithinPath(parent: string, child: string, allowEqual = true): boolean {
  const scoped = relative(parent, child);
  if (scoped === "") return allowEqual;
  return !scoped.startsWith("..") && !isAbsolute(scoped);
}

/** Canonicalize existing ancestors of a target path without dereferencing its final component. */
export function canonicalParentPath(target: string): string {
  const abs = resolve(target);
  const dir = dirname(abs);
  if (dir === abs) return abs;
  return join(canonicalMutationPath(dir, "/"), basename(abs));
}

export function isWithin(root: string, path: string, allowEqual = true): boolean {
  const absRoot = resolve(root);
  const canonicalRoot = existsSync(absRoot) ? realpathSync(absRoot) : canonicalMutationPath(absRoot, "/");
  return isCanonicalWithinPath(canonicalRoot, canonicalParentPath(path), allowEqual);
}

export function mutationPaths(toolName: string, input: unknown, cwd: string): string[] {
  const value = input && typeof input === "object" ? input as Record<string, unknown> : {};
  let candidate: unknown;
  if (toolName === "write" || toolName === "edit") candidate = value.path;
  else if (toolName === "ts_morph") candidate = value.filePath;
  if (typeof candidate !== "string" || !candidate.trim()) return [];
  const normalized = toolName === "write" || toolName === "edit" ? normalizeWriteEditPath(candidate, cwd) : candidate;
  return [canonicalMutationPath(normalized, cwd)];
}

export function seedStatMemo(
  path: string,
  blobRoot: string,
  info: { dev: number; ino: number; size: number; mode: number; mtimeMs: number; ctimeMs: number; blob: string },
  hashedAt = Date.now(),
): void {
  const idx = packIndexIdentity(blobRoot);
  const key = `${blobRoot}\0${path}`;
  if (statMemo.size >= STAT_MEMO_LIMIT && !statMemo.has(key)) {
    const oldest = statMemo.keys().next().value;
    if (oldest !== undefined) statMemo.delete(oldest);
  }
  statMemo.set(key, {
    dev: info.dev,
    ino: info.ino,
    size: info.size,
    mode: info.mode & 0o777,
    mtimeMs: info.mtimeMs,
    ctimeMs: info.ctimeMs,
    hashedAt,
    blob: info.blob,
    indexDev: idx?.dev,
    indexIno: idx?.ino,
  });
}

export function captureFileState(path: string, blobRoot = defaultBlobRoot(), _options: { fsync?: boolean } = {}): FileState {
  let stat: ReturnType<typeof lstatSync> | undefined;
  try {
    stat = lstatSync(path, { throwIfNoEntry: false });
  } catch {
    return { kind: "missing" };
  }
  if (!stat) return { kind: "missing" };
  if (stat.isSymbolicLink()) return { kind: "symlink", target: readlinkSync(path) };
  if (!stat.isFile()) throw new Error(`Rollback supports regular files and symlinks only: ${path}`);
  const mode = stat.mode & 0o777;
  const key = `${blobRoot}\0${path}`;
  const memo = statMemo.get(key);
  const idx = memo ? packIndexIdentity(blobRoot) : undefined;
  if (
    memo
    && idx !== undefined
    && memo.indexDev === idx.dev
    && memo.indexIno === idx.ino
    && memo.dev === stat.dev && memo.ino === stat.ino && memo.size === stat.size && memo.mode === mode
    && memo.mtimeMs === stat.mtimeMs && memo.ctimeMs === stat.ctimeMs
    && memo.hashedAt - stat.mtimeMs > RACY_WINDOW_MS
  ) {
    statMemo.delete(key);
    statMemo.set(key, memo);
    return { kind: "file", blob: memo.blob, mode };
  }
  const hashedAt = Date.now();
  const [item] = packCaptureBatchSync(blobRoot, [path]);
  if (!item || !item.ok || !item.state || item.state.kind !== "file") {
    throw new Error(item?.error ?? `Rollback failed to capture ${path}`);
  }
  const blob = item.state.blob;
  seedStatMemo(path, blobRoot, {
    dev: stat.dev,
    ino: stat.ino,
    size: stat.size,
    mode,
    mtimeMs: stat.mtimeMs,
    ctimeMs: stat.ctimeMs,
    blob,
  }, hashedAt);
  return { kind: "file", blob, mode };
}

export function sameFileState(a: FileState, b: FileState): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "missing") return true;
  if (a.kind === "symlink") return b.kind === "symlink" && a.target === b.target;
  return b.kind === "file" && a.blob === b.blob && a.mode === b.mode;
}

export function verifyBlobIntegrity(state: FileState, blobRoot = defaultBlobRoot(), verifiedBlobs?: Set<string>): void {
  if (state.kind !== "file") return;
  assertValidBlobDigest(state.blob);
  if (verifiedBlobs?.has(state.blob)) return;
  packVerifyBlobSync(blobRoot, state.blob);
  verifiedBlobs?.add(state.blob);
}

/**
 * Read-only preflight check before rollback/redo mutates disk: verify target
 * path is not a directory and that any required blob exists with valid SHA-256.
 */
export function verifyRestoreFileState(path: string, state: FileState, blobRoot = defaultBlobRoot(), verifiedBlobs?: Set<string>): void {
  let existing: ReturnType<typeof lstatSync> | undefined;
  try {
    existing = lstatSync(path);
  } catch {}
  if (state.kind === "missing") {
    if (existing?.isDirectory()) throw new Error(`Refusing to remove directory for missing file state: ${path}`);
    return;
  }
  if (state.kind === "symlink") {
    if (existing?.isDirectory()) throw new Error(`Refusing to replace directory with a restored symlink: ${path}`);
    return;
  }
  if (existing?.isDirectory()) {
    throw new Error(`Refusing to replace directory with a restored file: ${path} (move the directory aside first)`);
  }
  verifyBlobIntegrity(state, blobRoot, verifiedBlobs);
}

export function restoreFileState(
  path: string,
  state: FileState,
  blobRoot = defaultBlobRoot(),
  options: { fsync?: boolean; preverified?: boolean; knownDirs?: Set<string> } = {},
): void {
  let existing: ReturnType<typeof lstatSync> | undefined;
  try {
    existing = lstatSync(path);
  } catch {}
  if (state.kind === "missing") {
    if (existing) {
      if (existing.isDirectory()) throw new Error(`Refusing to remove directory for missing file state: ${path}`);
      rmSync(path, { force: true });
    }
    return;
  }
  if (state.kind === "symlink") {
    if (existing?.isDirectory()) throw new Error(`Refusing to replace directory with a restored symlink: ${path}`);
    const parentDir = dirname(path);
    if (!options.knownDirs?.has(parentDir)) {
      mkdirSync(parentDir, { recursive: true });
      options.knownDirs?.add(parentDir);
    }
    const temporary = join(parentDir, `.${basename(path)}.pi-rollback-${process.pid}-${randomUUID()}`);
    try {
      symlinkSync(state.target, temporary);
      renameSync(temporary, path);
    } catch (error) {
      try { rmSync(temporary, { force: true }); } catch {}
      throw error;
    }
    return;
  }
  // Fail closed like the "missing" branch above before touching PackStore:
  // a directory that took the file's place may hold unrelated, unjournaled work.
  if (existing?.isDirectory()) {
    throw new Error(`Refusing to replace directory with a restored file: ${path} (move the directory aside first)`);
  }
  assertValidBlobDigest(state.blob);
  const res = packPreflightAndRestoreSync(
    blobRoot,
    [{ path, kind: "file", blob: state.blob, mode: state.mode }],
    false,
  );
  if (!res.ok) {
    throw new Error(res.error ?? `Corrupt or missing rollback blob: ${state.blob}`);
  }
  const item = res.results?.[0];
  if (item && item.dev !== undefined && item.ino !== undefined && item.size !== undefined) {
    seedStatMemo(path, blobRoot, {
      dev: item.dev,
      ino: item.ino,
      size: item.size,
      mode: state.mode,
      mtimeMs: item.mtime_ms ?? 0,
      ctimeMs: item.ctime_ms ?? 0,
      blob: state.blob,
    });
  }
}

/**
 * Pi write/edit (and pi-agent-edit) expand `~/` and strip a leading `@` when
 * that literal path does not exist. `resolve(cwd, "@src/app.ts")` and
 * `resolve(cwd, "~/foo")` journal a different file than the tool writes.
 */
function normalizeWriteEditPath(input: string, cwd: string): string {
  let value = input;
  if (value.startsWith("@") && value.length > 1 && !existsSync(resolve(cwd, value))) {
    const stripped = value.slice(1);
    if (stripped.trim()) value = stripped;
  }
  return expandHomePrefix(value);
}



const DESTRUCTIVE_SEGMENT_REGEX = /(?:^|[\s;&|(=`/])(?:rm|rmdir|shred|unlink)(?:\s|$)|(?:^|[\s;&|(])(?:del|erase|rd)\s+\S|\btruncate\s+(?:-s|--size)\b|\bfind\b[^\n]*\s-delete(?:\s|$)|\bxargs\b[^\n]*\s(?:rm|rmdir)\b|git\s+(?:reset\s+--hard|clean\b|checkout\s+(?:--|\.)|restore\b|switch\s+--force|branch\s+-D\b)|(?:^|[\s;&|(])\bdd\b[^\n]*\bof=|\b(?:mkfs(?:\.\w+)?|wipefs)\b|\b(?:DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE|DELETE\s+FROM)\b|\bremove-item\b/i;

function isDestructiveTokenSegment(words: WordToken[]): boolean {
  let idx = 0;
  while (idx < words.length) {
    const w = words[idx]!.value;
    if (ENV_ASSIGN.test(w) || w === "env" || w === "command" || w === "builtin" || w === "noglob") {
      idx += 1;
      continue;
    }
    if (w === "sudo" || w === "doas") {
      idx += 1;
      while (idx < words.length && words[idx]!.value.startsWith("-")) idx += 1;
      continue;
    }
    break;
  }
  if (idx >= words.length) return false;
  const cmd = basename(words[idx]!.value).toLowerCase();
  const args = words.slice(idx + 1).map((t) => t.value);
  if (cmd === "rm" || cmd === "rmdir" || cmd === "shred" || cmd === "unlink" || cmd === "remove-item") return true;
  if (cmd === "truncate" && args.some((a) => a === "-s" || a.startsWith("-s") || a === "--size" || a.startsWith("--size="))) return true;
  if (cmd === "find" && args.includes("-delete")) return true;
  if (cmd === "xargs" && args.some((a) => basename(a) === "rm" || basename(a) === "rmdir")) return true;
  if (cmd === "dd" && args.some((a) => a.startsWith("of="))) return true;
  if (cmd === "git") {
    let subIdx = 0;
    const gitOptsWithArg = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"]);
    while (subIdx < args.length) {
      const a = args[subIdx]!;
      if (gitOptsWithArg.has(a) && subIdx + 1 < args.length) {
        subIdx += 2;
        continue;
      }
      if (a.startsWith("-")) {
        subIdx += 1;
        continue;
      }
      break;
    }
    if (subIdx < args.length) {
      const sub = args[subIdx]!;
      const subArgs = args.slice(subIdx + 1);
      if (sub === "clean" || sub === "restore") return true;
      if (sub === "reset" && subArgs.includes("--hard")) return true;
      if (sub === "switch" && (subArgs.includes("--force") || subArgs.includes("-f"))) return true;
      if (sub === "branch" && subArgs.includes("-D")) return true;
      if (sub === "checkout" && subArgs.some((a) => a === "--" || a === ".")) return true;
    }
  }
  return false;
}

/**
 * Detect shell commands whose side effects are plausibly irreversible (file
 * deletion, hard resets, mass table edits). Deliberately conservative: a false
 * positive only costs one extra checkpoint and snapshot, a false negative loses
 * data. Plain output redirection (`> file`) is intentionally not destructive
 * enough to guard.
 */
export function isDestructiveCommand(command: string): boolean {
  if (DESTRUCTIVE_SEGMENT_REGEX.test(command)) return true;
  for (const segment of splitSegments(tokenizeShell(command))) {
    const words = segment.tokens.filter((tok): tok is WordToken => tok.kind === "word");
    if (isDestructiveTokenSegment(words)) return true;
  }
  return false;
}

/**
 * POSIX locations that are never workspace roots: pseudo filesystems (a Git
 * snapshot of /dev or /proc hangs or fails), system config/binaries, and
 * top-level shared/mount containers (`/tmp`, `/var`, `/mnt/c`).
 */
const NON_WORKSPACE_PREFIXES = [
  "/dev/",
  "/proc/",
  "/sys/",
  "/run/",
  "/etc/",
  "/usr/bin/",
  "/usr/sbin/",
  "/bin/",
  "/sbin/",
  "/boot/",
  "/lost+found/",
];

const NON_WORKSPACE_EXACT_ROOTS = new Set([
  "/tmp",
  "/var",
  "/var/tmp",
  "/var/log",
  "/var/cache",
  "/mnt",
  "/media",
  "/opt",
  "/usr",
  "/home",
  "/Users",
]);

export function isNonWorkspacePath(path: string): boolean {
  const normalized = path.endsWith("/") ? path : `${path}/`;
  return NON_WORKSPACE_PREFIXES.some((prefix) => normalized.startsWith(prefix));
}

export function isUnsafeRootContainer(canonical: string): boolean {
  if (isNonWorkspacePath(canonical)) return true;
  if (NON_WORKSPACE_EXACT_ROOTS.has(canonical)) return true;
  if (/^\/(?:mnt|media|Volumes)\/[^/]+$/.test(canonical)) return true;
  return false;
}

type WordToken = { kind: "word"; value: string; quoted: boolean };
type ShellToken = WordToken | { kind: "op"; value: string };

/** Lightweight shell lexer: splits words and control/redirection operators while respecting quotes. */
function tokenizeShell(command: string): ShellToken[] {
  const tokens: ShellToken[] = [];
  let i = 0;
  const n = command.length;
  while (i < n) {
    const ch = command[i]!;
    if (ch === " " || ch === "\t" || ch === "\r") {
      i += 1;
      continue;
    }
    if (ch === "\n" || ch === ";") {
      tokens.push({ kind: "op", value: ";" });
      i += 1;
      continue;
    }
    if ((ch === "&" || ch === "|") && command[i + 1] === ch) {
      tokens.push({ kind: "op", value: ch + ch });
      i += 2;
      continue;
    }
    if (ch === "|") {
      tokens.push({ kind: "op", value: "|" });
      i += 1;
      continue;
    }
    // Redirections: >, >>, >|, &>, &>>, 1>, 1>>, 2>, 2>>
    const redir = /^(?:[12&]?>>|[12&]?>\|?)/.exec(command.slice(i));
    if (redir) {
      tokens.push({ kind: "op", value: redir[0] });
      i += redir[0].length;
      continue;
    }
    if (ch === "&" || ch === "<") {
      tokens.push({ kind: "op", value: ch });
      i += 1;
      continue;
    }
    let value = "";
    let quoted = false;
    while (i < n) {
      const c = command[i]!;
      if (c === " " || c === "\t" || c === "\r" || c === "\n" || c === ";" || c === "|" || c === "&" || c === ">" || c === "<") break;
      if (c === "'" || c === '"') {
        quoted = true;
        const quote = c;
        i += 1;
        while (i < n && command[i] !== quote) {
          if (quote === '"' && command[i] === "\\" && i + 1 < n && ['"', "$", "`", "\n"].includes(command[i + 1]!)) {
            i += 1;
            value += command[i]!;
          } else {
            value += command[i]!;
          }
          i += 1;
        }
        if (i < n && command[i] === quote) i += 1;
        continue;
      }
      if (c === "\\" && i + 1 < n && command[i + 1] !== "\n") {
        i += 1;
        value += command[i]!;
        i += 1;
        continue;
      }
      value += c;
      i += 1;
    }
    if (value || quoted) tokens.push({ kind: "word", value, quoted });
  }
  return tokens;
}

const OUTPUT_REDIR_OPS = new Set([">", ">>", ">|", "1>", "1>>", "1>|", "2>", "2>>", "2>|", "&>", "&>>", "&>|"]);
const SEGMENT_BREAK_OPS = new Set([";", "&&", "||", "|", "&"]);
const ENV_ASSIGN = /^[A-Za-z_][A-Za-z0-9_]*=/;

function isDynamicOrNonPathToken(value: string): boolean {
  if (!value || value === "-" || value.startsWith("&")) return true;
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(value)) return true; // URL
  if (/[$`*?\[\]]/.test(value)) return true; // shell variable, command subst, glob
  return false;
}

function resolveShellPath(raw: string, cwd: string, platform: string): string | undefined {
  let value = raw.trim();
  if (isDynamicOrNonPathToken(value)) return undefined;
  const home = platform === "win32" ? process.env.USERPROFILE : process.env.HOME;
  // `cd ~/x` is expanded by the shell; resolving it literally produced <cwd>/~/x.
  if (platform !== "win32" && home && (value === "~" || value.startsWith("~/"))) value = home + value.slice(1);
  else if (value.startsWith("~")) return undefined;
  const windows = platform === "win32" && !value.startsWith("/") && win32.isAbsolute(value);
  const resolved = windows ? win32.normalize(value) : resolve(cwd, value);
  const root = windows ? win32.parse(resolved).root : "/";
  if (resolved.toLowerCase() === root.toLowerCase() || (home && resolved.toLowerCase() === home.toLowerCase())) return undefined;
  if (!windows && isNonWorkspacePath(resolved)) return undefined;
  return resolved;
}

type ShellSegment = { tokens: ShellToken[]; joiner: "first" | "&&" | ";" | "||" | "|" | "&" };

function splitSegments(tokens: ShellToken[]): ShellSegment[] {
  const segments: ShellSegment[] = [];
  let current: ShellToken[] = [];
  let pendingJoiner: ShellSegment["joiner"] = "first";
  for (const token of tokens) {
    if (token.kind === "op" && SEGMENT_BREAK_OPS.has(token.value)) {
      if (current.length) { segments.push({ tokens: current, joiner: pendingJoiner }); current = []; }
      pendingJoiner = token.value as ShellSegment["joiner"];
    } else {
      current.push(token);
    }
  }
  if (current.length) segments.push({ tokens: current, joiner: pendingJoiner });
  return segments;
}

function collectOperands(args: WordToken[], optionsWithArg: ReadonlySet<string> = new Set()): string[] {
  const operands: string[] = [];
  let afterDoubleDash = false;
  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i]!;
    if (tok.kind !== "word") continue;
    const v = tok.value;
    if (!afterDoubleDash && v === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash && v.startsWith("-") && v.length > 1) {
      if (optionsWithArg.has(v)) i += 1;
      continue;
    }
    operands.push(v);
  }
  return operands;
}

function resolveRawShellDir(raw: string, cwd: string, platform: string): string | undefined {
  let value = raw.trim();
  if (isDynamicOrNonPathToken(value)) return undefined;
  const home = platform === "win32" ? process.env.USERPROFILE : process.env.HOME;
  if (platform !== "win32" && home && (value === "~" || value.startsWith("~/"))) value = home + value.slice(1);
  else if (value.startsWith("~")) return undefined;
  const windows = platform === "win32" && !value.startsWith("/") && win32.isAbsolute(value);
  return windows ? win32.normalize(value) : resolve(cwd, value);
}

function collectTransferHints(
  operands: string[],
  targetDir: string | undefined,
  baseDir: string,
  platform: string,
  srcIsFileTarget: boolean,
  all: Set<string>,
  addHint: (raw: string, isFileTarget?: boolean, base?: string) => string | undefined,
): void {
  if (targetDir) {
    const dir = addHint(targetDir, false, baseDir);
    for (const op of operands) {
      addHint(op, srcIsFileTarget, baseDir);
      if (dir) addHint(join(dir, basename(op)), true, baseDir);
    }
    return;
  }
  if (operands.length >= 2) {
    const last = operands.at(-1)!;
    const resolvedLast = resolveShellPath(last, baseDir, platform);
    const destIsDir = resolvedLast !== undefined && existsSync(resolvedLast) && lstatSync(resolvedLast).isDirectory();
    if (destIsDir && resolvedLast) {
      all.add(resolvedLast);
      for (let i = 0; i < operands.length - 1; i += 1) {
        const src = operands[i]!;
        addHint(src, srcIsFileTarget, baseDir);
        addHint(join(resolvedLast, basename(src)), true, baseDir);
      }
      return;
    }
    if (srcIsFileTarget) {
      for (const op of operands) addHint(op, true, baseDir);
    } else {
      for (let i = 0; i < operands.length - 1; i += 1) addHint(operands[i]!, false, baseDir);
      addHint(last, true, baseDir);
    }
    return;
  }
  if (srcIsFileTarget) {
    for (const op of operands) addHint(op, true, baseDir);
  }
}

function parseBashHints(command: string, cwd: string, platform: string): { all: string[]; fileTargets: string[] } {
  const all = new Set<string>();
  const fileTargets = new Set<string>();
  let effectiveCwd = cwd;

  const addHint = (raw: string, isFileTarget = false, baseDir = effectiveCwd): string | undefined => {
    const resolved = resolveShellPath(raw, baseDir, platform);
    if (!resolved) return undefined;
    all.add(resolved);
    if (isFileTarget) fileTargets.add(resolved);
    return resolved;
  };

  const segments = splitSegments(tokenizeShell(command));
  for (let segIdx = 0; segIdx < segments.length; segIdx += 1) {
    const { tokens: segment } = segments[segIdx]!;
    // A `cd` changes cwd for the NEXT segment only when that next segment runs
    // after a successful cd: `cd && sed` / `cd ; sed`. For `cd || sed` the sed
    // runs in the ORIGINAL cwd (cd failed), so it must not inherit the new cwd.
    const nextJoiner = segments[segIdx + 1]?.joiner;
    const cdCarries = nextJoiner === undefined || nextJoiner === ";" || nextJoiner === "&&";
    // 1. Redirection targets (`> file`, `>> file`, etc.) and strip redirections from command words.
    const words: WordToken[] = [];
    for (let i = 0; i < segment.length; i += 1) {
      const tok = segment[i]!;
      if (tok.kind === "op" && OUTPUT_REDIR_OPS.has(tok.value)) {
        const next = segment[i + 1];
        if (next?.kind === "word") {
          addHint(next.value, true);
          i += 1;
        }
        continue;
      }
      if (tok.kind === "op" && tok.value === "<") {
        const next = segment[i + 1];
        if (next?.kind === "word") {
          if (isAbsolute(next.value) || (platform === "win32" && !next.value.startsWith("/") && win32.isAbsolute(next.value))) {
            addHint(next.value, false);
          }
          i += 1;
        }
        continue;
      }
      if (tok.kind === "word") words.push(tok);
    }

    // 2. Always collect any explicit absolute path tokens (POSIX or Windows).
    for (const tok of words) {
      if (tok.kind !== "word") continue;
      if (isAbsolute(tok.value) || (platform === "win32" && !tok.value.startsWith("/") && win32.isAbsolute(tok.value))) {
        addHint(tok.value, false);
      }
    }

    // Skip leading env assignments (`FOO=1 cmd ...`) and wrappers (`env`, `sudo`, `command`).
    let cmdIdx = 0;
    while (cmdIdx < words.length) {
      const w = words[cmdIdx]!.value;
      if (ENV_ASSIGN.test(w) || w === "env" || w === "command") {
        cmdIdx += 1;
        continue;
      }
      if (w === "sudo") {
        cmdIdx += 1;
        while (cmdIdx < words.length && words[cmdIdx]!.value.startsWith("-")) cmdIdx += 1;
        continue;
      }
      break;
    }
    if (cmdIdx >= words.length) continue;

    const rawCmd = words[cmdIdx]!.value;
    const cmd = basename(rawCmd).toLowerCase();
    const args = words.slice(cmdIdx + 1);

    if (cmd === "cd") {
      const operands = collectOperands(args);
      if (operands[0]) {
        addHint(operands[0], false, effectiveCwd);
        const rawDir = resolveRawShellDir(operands[0], effectiveCwd, platform);
        // Only carry the new cwd into segments guaranteed to run after a successful
        // `cd`. Handle `cd ~` and `cd /` too even though they aren't workspace snapshot hints.
        if (rawDir && cdCarries) effectiveCwd = rawDir;
      }
      continue;
    }

    if (cmd === "git") {
      let gitCwd = effectiveCwd;
      let sawC = false;
      let subIdx = 0;
      const gitOptsWithArg = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--super-prefix", "--config-env"]);
      while (subIdx < args.length) {
        const v = args[subIdx]!.value;
        if (v === "-C" && subIdx + 1 < args.length) {
          const base = gitCwd;
          const dir = addHint(args[subIdx + 1]!.value, false, base);
          if (dir) gitCwd = dir;
          sawC = true;
          subIdx += 2;
          continue;
        }
        if (gitOptsWithArg.has(v) && subIdx + 1 < args.length) {
          subIdx += 2;
          continue;
        }
        if (v.startsWith("-")) {
          subIdx += 1;
          continue;
        }
        break;
      }
      if (subIdx < args.length) {
        const subCmd = args[subIdx]!.value;
        const subArgs = args.slice(subIdx + 1);
        if (subCmd === "rm") {
          const skipWorktree = subArgs.some((t) => t.value === "--cached" || t.value === "-n" || t.value === "--dry-run");
          if (!skipWorktree) {
            for (const op of collectOperands(subArgs)) addHint(op, true, gitCwd);
          }
        } else if (subCmd === "mv") {
          const dryRun = subArgs.some((t) => t.value === "-n" || t.value === "--dry-run");
          if (!dryRun) {
            collectTransferHints(collectOperands(subArgs), undefined, gitCwd, platform, true, all, addHint);
          }
        }
      }
      continue;
    }

    if (cmd === "rm" || cmd === "unlink" || cmd === "shred" || cmd === "rmdir") {
      for (const op of collectOperands(args)) addHint(op, cmd !== "rmdir");
      continue;
    }

    if (cmd === "mv" || cmd === "cp" || cmd === "install") {
      let targetDir: string | undefined;
      for (let i = 0; i < args.length; i += 1) {
        const v = args[i]!.value;
        if (v === "-t" && i + 1 < args.length) targetDir = args[i + 1]!.value;
        else if (v.startsWith("--target-directory=")) targetDir = v.slice("--target-directory=".length);
      }
      const opts = cmd === "mv"
        ? new Set(["-t", "-S", "--target-directory", "--suffix"])
        : new Set(["-t", "-S", "-m", "-o", "-g", "--target-directory", "--suffix"]);
      const operands = collectOperands(args, opts);
      collectTransferHints(operands, targetDir, effectiveCwd, platform, cmd === "mv", all, addHint);
      continue;
    }

    if (cmd === "sed") {
      let inPlace = false;
      let hasScriptFlag = false;
      const operands: string[] = [];
      let afterDoubleDash = false;
      for (let i = 0; i < args.length; i += 1) {
        const v = args[i]!.value;
        if (!afterDoubleDash && v === "--") {
          afterDoubleDash = true;
          continue;
        }
        if (!afterDoubleDash && v.startsWith("-") && v.length > 1) {
          if (v === "-i" || v.startsWith("-i") || v === "--in-place" || v.startsWith("--in-place=")) {
            inPlace = true;
            // BSD sed: `sed -i '' 's/a/b/' file` passes an empty backup suffix as next arg.
            if (v === "-i" && i + 1 < args.length && args[i + 1]!.quoted && args[i + 1]!.value === "") i += 1;
            continue;
          }
          if (v === "-e" || v === "-f" || v === "--expression" || v === "--file") {
            hasScriptFlag = true;
            i += 1;
            continue;
          }
          if (v.startsWith("--expression=") || v.startsWith("--file=")) {
            hasScriptFlag = true;
            continue;
          }
          continue;
        }
        operands.push(v);
      }
      if (inPlace) {
        const files = hasScriptFlag ? operands : operands.slice(1);
        for (const file of files) addHint(file, true);
      }
      continue;
    }

    if (cmd === "perl") {
      let inPlace = false;
      const operands: string[] = [];
      let afterDoubleDash = false;
      for (let i = 0; i < args.length; i += 1) {
        const v = args[i]!.value;
        if (!afterDoubleDash && v === "--") {
          afterDoubleDash = true;
          continue;
        }
        if (!afterDoubleDash && v.startsWith("-") && v.length > 1) {
          if (/^-[a-zA-Z]*i/.test(v)) inPlace = true;
          if (v === "-e" || v === "-E" || /^-[a-zA-Z]*[eE]$/.test(v)) i += 1;
          continue;
        }
        operands.push(v);
      }
      if (inPlace) {
        for (const file of operands) addHint(file, true);
      }
      continue;
    }

    if (cmd === "tee") {
      for (const op of collectOperands(args)) addHint(op, true);
      continue;
    }

    if (cmd === "truncate") {
      for (const op of collectOperands(args, new Set(["-s", "--size", "-r", "--reference"]))) addHint(op, true);
      continue;
    }

    if (cmd === "touch") {
      for (const op of collectOperands(args, new Set(["-d", "-r", "-t", "--date", "--reference"]))) addHint(op, true);
      continue;
    }

    if (cmd === "chmod" || cmd === "chown") {
      const operands = collectOperands(args, new Set(["--reference"]));
      for (const op of operands.slice(1)) addHint(op, true);
      continue;
    }

    if (cmd === "dd") {
      for (const tok of args) {
        if (tok.value.startsWith("of=")) addHint(tok.value.slice(3), true);
      }
      continue;
    }
  }

  return { all: [...all], fileTargets: [...fileTargets] };
}

/** Conservative hints only; arbitrary shell side effects cannot be inferred statically. */
export function bashPathHints(command: string, cwd: string, platform: string = process.platform): string[] {
  return parseBashHints(command, cwd, platform).all;
}

/**
 * Statically resolvable file mutation targets of a shell command (`rm`, `sed -i`,
 * `mv`, `cp` dest, `tee`, `truncate`, `dd of=`, `>`/`>>` redirections). Used for
 * lightweight per-file blob pre-snapshots without taking a full git tree snapshot.
 */
export function bashFileMutationHints(command: string, cwd: string, platform: string = process.platform): string[] {
  return parseBashHints(command, cwd, platform).fileTargets;
}
