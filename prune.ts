import { createHash, randomUUID } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  renameSync,
  rmSync,
  unlinkSync,
  type Stats,
} from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { clearFileStateCache, isWithin, writeAtomicFile } from "./journal.js";
import { packGcCompactSync, packReadBlobIfPresentSync } from "./native-store.js";

const HASH = /^[0-9a-f]{24}$/;
const TOKEN = /^[0-9a-f]{32}$/;
const ACTIVITY_FILE = ".activity.json";
const DELETE_INTENT_FILE = ".delete-intent.json";
const LAST_PRUNE_FILE = ".last-prune.json";
const DAY = 24 * 60 * 60 * 1_000;
const HOUR = 60 * 60 * 1_000;
const GB = 1024 ** 3;

export type PruneMode = "normal" | "sandbox";
export type ProcessLiveness = "alive" | "dead" | "unknown";

export interface PruneConfig {
  enabled: boolean;
  retentionMs: number;
  maxBytes: number;
  intervalMs: number;
  migrationGraceMs: number;
  warning?: string;
}

export interface PruneDependencies {
  now?: () => number;
  pid?: number;
  token?: () => string;
  processStartIdentity?: (pid: number) => string | undefined;
  processLiveness?: (pid: number, startIdentity?: string) => ProcessLiveness;
}

export interface LeaseHandle {
  path: string;
  owner: string;
  candidate: string;
  layoutRoot: string;
  record: LeaseRecord;
}

export interface PruneReport {
  planned: string[];
  removed: string[];
  bytesRemoved: number;
  remainingBytes: number;
  skipped: string[];
  protected: string[];
  errors: string[];
  blobsRemoved?: number;
  blobBytesRemoved?: number;
  remainingBlobBytes?: number;
}

interface LeaseRecord {
  owner: string;
  pid: number;
  startIdentity?: string;
  candidate: string;
  createdAt: number;
}

interface LockRecord {
  owner: string;
  pid: number;
  startIdentity?: string;
  createdAt: number;
}
interface DeleteIntentRecord {
  owner: string;
  candidate: string;
  mode: PruneMode;
  createdAt: number;
}

interface ActivityRecord {
  lastUsedAt: number;
  discoveredAt?: number;
}

interface Candidate {
  path: string;
  relativePath: string;
  bytes: number;
  activity: ActivityRecord;
  migrationProtected: boolean;
}

interface TrashCandidate {
  path: string;
  relativePath: string;
  bytes: number;
}

export interface PruneOptions {
  layoutRoot: string;
  mode: PruneMode;
  currentCandidate?: string;
  containmentRoot?: string;
  config: PruneConfig;
  dependencies?: PruneDependencies;
  /** Optional override for the content-addressed blob directory (defaults to `<layoutRoot>/blobs` in normal mode). */
  blobRoot?: string;
  /** Blobs referenced by the currently active session (including unflushed pending files). */
  protectedBlobs?: ReadonlySet<string>;
  /** Session JSONL root scanned to protect blobs referenced by recent or leased sessions. */
  sessionsDir?: string;
}

export const PRUNE_SETTING_NAMES = [
  "PI_ROLLBACK_PRUNE",
  "PI_ROLLBACK_RETENTION_DAYS",
  "PI_ROLLBACK_MAX_STORE_GB",
  "PI_ROLLBACK_PRUNE_INTERVAL_HOURS",
  "PI_ROLLBACK_MIGRATION_GRACE_DAYS",
] as const;

export type PruneSettingName = (typeof PRUNE_SETTING_NAMES)[number];
export type PruneSettings = Partial<Record<PruneSettingName, unknown>>;

export interface PruneSettingsLoadResult {
  settings: PruneSettings;
  warning?: string;
}

export function readPruneSettings(path: string): PruneSettingsLoadResult {
  if (!existsSync(path)) return { settings: {} };
  try {
    const value: unknown = JSON.parse(readFileSync(path, "utf8").replace(/^\uFEFF/, ""));
    if (typeof value !== "object" || value === null || Array.isArray(value)) throw new Error("settings root must be a JSON object");
    const record = value as Record<string, unknown>;
    return { settings: Object.fromEntries(PRUNE_SETTING_NAMES.filter((name) => name in record).map((name) => [name, record[name]])) };
  } catch (error) {
    return {
      settings: {},
      warning: `Automatic rollback pruning disabled: unable to read ${path}: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}

function configuredValue(env: NodeJS.ProcessEnv, settings: PruneSettings, name: PruneSettingName): unknown {
  return env[name] !== undefined ? env[name] : settings[name];
}

function parseNonNegative(value: unknown, name: PruneSettingName, fallback: number): number {
  if (value === undefined) return fallback;
  if (typeof value !== "number" && typeof value !== "string") throw new Error(`${name} must be a finite non-negative number`);
  if (typeof value === "string" && !value.trim()) throw new Error(`${name} must be a finite non-negative number`);
  const parsed = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(parsed) || parsed < 0) throw new Error(`${name} must be a finite non-negative number`);
  return parsed;
}

function parseToggle(value: unknown): boolean {
  if (value === undefined) return true;
  if (value === true || value === 1) return true;
  if (value === false || value === 0) return false;
  if (typeof value === "string") {
    const normalized = value.trim().toLowerCase();
    if (normalized === "1" || normalized === "true") return true;
    if (normalized === "0" || normalized === "false") return false;
  }
  throw new Error("PI_ROLLBACK_PRUNE must be 0, 1, false, or true");
}

export function parsePruneConfig(env: NodeJS.ProcessEnv = process.env, settings: PruneSettings = {}): PruneConfig {
  const disabled: PruneConfig = { enabled: false, retentionMs: 7 * DAY, maxBytes: 10 * GB, intervalMs: 6 * HOUR, migrationGraceMs: 7 * DAY };
  try {
    if (!parseToggle(configuredValue(env, settings, "PI_ROLLBACK_PRUNE"))) return disabled;
    const retentionMs = parseNonNegative(configuredValue(env, settings, "PI_ROLLBACK_RETENTION_DAYS"), "PI_ROLLBACK_RETENTION_DAYS", 7) * DAY;
    const maxBytes = parseNonNegative(configuredValue(env, settings, "PI_ROLLBACK_MAX_STORE_GB"), "PI_ROLLBACK_MAX_STORE_GB", 10) * GB;
    const intervalMs = parseNonNegative(configuredValue(env, settings, "PI_ROLLBACK_PRUNE_INTERVAL_HOURS"), "PI_ROLLBACK_PRUNE_INTERVAL_HOURS", 6) * HOUR;
    const migrationGraceMs = parseNonNegative(configuredValue(env, settings, "PI_ROLLBACK_MIGRATION_GRACE_DAYS"), "PI_ROLLBACK_MIGRATION_GRACE_DAYS", 7) * DAY;
    if (![retentionMs, maxBytes, intervalMs, migrationGraceMs].every(Number.isFinite)) throw new Error("configured value is too large");
    return { enabled: true, retentionMs, maxBytes, intervalMs, migrationGraceMs };
  } catch (error) {
    return { ...disabled, warning: `Automatic rollback pruning disabled: ${error instanceof Error ? error.message : String(error)}` };
  }
}

function defaultToken(): string {
  return randomUUID().replaceAll("-", "");
}

function readProcStartIdentity(pid: number): string | undefined {
  if (process.platform !== "linux") return undefined;
  try {
    const value = readFileSync(`/proc/${pid}/stat`, "utf8");
    const close = value.lastIndexOf(")");
    if (close < 0) return undefined;
    return value.slice(close + 2).trim().split(/\s+/)[19];
  } catch {
    return undefined;
  }
}

function defaultLiveness(pid: number, startIdentity?: string): ProcessLiveness {
  if (!Number.isSafeInteger(pid) || pid <= 0) return "unknown";
  if (process.platform === "linux" && startIdentity !== undefined) {
    try {
      const current = readProcStartIdentity(pid);
      if (current === undefined) return existsSync(`/proc/${pid}`) ? "unknown" : "dead";
      return current === startIdentity ? "alive" : "dead";
    } catch {
      return "unknown";
    }
  }
  try {
    process.kill(pid, 0);
    return "alive";
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ESRCH" ? "dead" : "unknown";
  }
}

function runtime(dependencies: PruneDependencies = {}) {
  return {
    now: dependencies.now ?? Date.now,
    pid: dependencies.pid ?? process.pid,
    token: dependencies.token ?? defaultToken,
    startIdentity: dependencies.processStartIdentity ?? readProcStartIdentity,
    liveness: dependencies.processLiveness ?? defaultLiveness,
  };
}

const LOCK_GRACE_MS = 5_000;

function tryLstat(path: string): Stats | undefined {
  try {
    return lstatSync(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
}

function ensureDirectory(path: string): void {
  const stat = tryLstat(path);
  if (stat) {
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error(`Unsafe rollback pruning directory: ${path}`);
    return;
  }
  mkdirSync(path, { recursive: true, mode: 0o700 });
}

function atomicJson(path: string, value: unknown, token: string, stagingDir?: string): void {
  writeAtomicFile(path, `${JSON.stringify(value)}\n`, {
    mode: 0o600,
    stagingDir,
    tempPrefix: `.tmp-${token}-`,
    refuseSymlink: true,
  });
}

export function validCandidateRelative(mode: PruneMode, candidate: string): boolean {
  if (isAbsolute(candidate) || candidate.includes("\\")) return false;
  const parts = candidate.split("/");
  return mode === "normal"
    ? (parts.length === 1 && HASH.test(parts[0]!)) || (parts.length === 2 && parts[0] === "sessions" && HASH.test(parts[1]!))
    : parts.length === 1 && HASH.test(parts[0]!);
}

export function assertSafeLayoutRoot(layoutRoot: string, containmentRoot?: string): void {
  const target = resolve(layoutRoot);
  if (!containmentRoot) {
    if (tryLstat(target)?.isSymbolicLink()) throw new Error(`Unsafe symbolic-link rollback layout: ${target}`);
    return;
  }
  const root = resolve(containmentRoot);
  const scoped = relative(root, target);
  if (scoped === "" || scoped === ".." || scoped.startsWith(`..${sep}`) || isAbsolute(scoped)) {
    throw new Error(`Rollback layout escapes workspace: ${target}`);
  }
  let current = root;
  for (const part of scoped.split(sep)) {
    current = join(current, part);
    if (tryLstat(current)?.isSymbolicLink()) throw new Error(`Unsafe symbolic-link rollback layout ancestor: ${current}`);
  }
}

function parseLease(value: unknown, mode: PruneMode): LeaseRecord {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("lease is not an object");
  const record = value as Partial<LeaseRecord>;
  if (typeof record.owner !== "string" || !TOKEN.test(record.owner)) throw new Error("invalid lease owner");
  if (!Number.isSafeInteger(record.pid) || record.pid! <= 0) throw new Error("invalid lease PID");
  if (record.startIdentity !== undefined && (typeof record.startIdentity !== "string" || !record.startIdentity)) throw new Error("invalid lease process identity");
  if (typeof record.candidate !== "string" || !validCandidateRelative(mode, record.candidate)) throw new Error("invalid lease candidate");
  if (typeof record.createdAt !== "number" || !Number.isFinite(record.createdAt) || record.createdAt < 0) throw new Error("invalid lease timestamp");
  return record as LeaseRecord;
}

function parseLock(value: unknown): LockRecord {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("lock owner is not an object");
  const record = value as Partial<LockRecord>;
  if (typeof record.owner !== "string" || !TOKEN.test(record.owner)) throw new Error("invalid lock owner");
  if (!Number.isSafeInteger(record.pid) || record.pid! <= 0) throw new Error("invalid lock PID");
  if (record.startIdentity !== undefined && (typeof record.startIdentity !== "string" || !record.startIdentity)) throw new Error("invalid lock process identity");
  if (typeof record.createdAt !== "number" || !Number.isFinite(record.createdAt) || record.createdAt < 0) throw new Error("invalid lock timestamp");
  return record as LockRecord;
}

function parseDeleteIntent(value: unknown, mode: PruneMode, owner: string): DeleteIntentRecord {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("delete intent is not an object");
  const record = value as Partial<DeleteIntentRecord>;
  if (record.owner !== owner || !TOKEN.test(owner)) throw new Error("invalid delete intent owner");
  if (record.mode !== mode) throw new Error("invalid delete intent mode");
  if (typeof record.candidate !== "string" || !validCandidateRelative(mode, record.candidate)) throw new Error("invalid delete intent candidate");
  if (typeof record.createdAt !== "number" || !Number.isFinite(record.createdAt) || record.createdAt < 0) throw new Error("invalid delete intent timestamp");
  return record as DeleteIntentRecord;
}

function readJson(path: string): unknown {
  const stat = lstatSync(path);
  if (!stat.isFile() || stat.isSymbolicLink()) throw new Error(`Metadata is not a regular file: ${path}`);
  return JSON.parse(readFileSync(path, "utf8"));
}

type PruneRuntime = ReturnType<typeof runtime>;

/**
 * Inspect an existing directory lock (`lockPath`) and reclaim it atomically only
 * when its owner is provably dead or an empty lock dir has outlived `LOCK_GRACE_MS`.
 * Guarded by a short-lived `.reclaim` dir and inode/owner re-checks so concurrent
 * reclaimers can never steal a brand-new live lock.
 */
function inspectOrReclaimDirLock(lockPath: string, rt: PruneRuntime, label: string): "absent" | "active" {
  const parent = dirname(lockPath);
  const lockName = basename(lockPath);
  const reclaimGuard = join(parent, `${lockName}-reclaim`);
  const lst = tryLstat(lockPath);
  if (!lst) return "absent";
  if (!lst.isDirectory() || lst.isSymbolicLink()) {
    throw new Error(`${label} is unreadable; refusing snapshot access: unsafe lock entry`);
  }

  let expectedOwner: string | undefined;
  try {
    const record = parseLock(readJson(join(lockPath, "owner.json")));
    if (rt.liveness(record.pid, record.startIdentity) !== "dead") return "active";
    expectedOwner = record.owner;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") {
      if (rt.now() - lst.mtimeMs <= LOCK_GRACE_MS) return "active";
    } else {
      throw new Error(`${label} is unreadable; refusing snapshot access: ${error instanceof Error ? error.message : String(error)}`);
    }
  }

  try {
    mkdirSync(reclaimGuard, { mode: 0o700 });
  } catch (guardErr) {
    if ((guardErr as NodeJS.ErrnoException).code !== "EEXIST") return "active";
    const guardStat = tryLstat(reclaimGuard);
    if (!guardStat || rt.now() - guardStat.mtimeMs <= LOCK_GRACE_MS) return "active";
    try {
      const abandonedGuard = join(parent, `${lockName}-reclaim-stale-${rt.token()}`);
      renameSync(reclaimGuard, abandonedGuard);
      rmSync(abandonedGuard, { recursive: true, force: true });
      mkdirSync(reclaimGuard, { mode: 0o700 });
    } catch {
      return "active";
    }
  }

  try {
    const curLst = tryLstat(lockPath);
    if (!curLst) return "absent";
    if (!curLst.isDirectory() || curLst.isSymbolicLink()) {
      throw new Error(`${label} is unreadable; refusing snapshot access: unsafe lock entry`);
    }
    if (curLst.ino !== lst.ino || curLst.dev !== lst.dev) {
      // Replaced concurrently by another process; re-evaluate without stealing.
      return "active";
    }
    try {
      const current = parseLock(readJson(join(lockPath, "owner.json")));
      if (expectedOwner === undefined || current.owner !== expectedOwner || rt.liveness(current.pid, current.startIdentity) !== "dead") {
        return "active";
      }
    } catch (recheckError) {
      if ((recheckError as NodeJS.ErrnoException).code === "ENOENT") {
        if (expectedOwner !== undefined || rt.now() - curLst.mtimeMs <= LOCK_GRACE_MS) return "active";
      } else {
        throw new Error(`${label} is unreadable; refusing snapshot access: ${recheckError instanceof Error ? recheckError.message : String(recheckError)}`);
      }
    }
    const stalePath = join(parent, `.stale-${lockName}-${rt.token()}`);
    renameSync(lockPath, stalePath);
    rmSync(stalePath, { recursive: true, force: true });
    return "absent";
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return "absent";
    throw err;
  } finally {
    try { rmSync(reclaimGuard, { recursive: true, force: true }); } catch {}
  }
}

function pruneLockActive(layoutRoot: string, dependencies: PruneDependencies): boolean {
  const lockPath = join(layoutRoot, ".prune-lock");
  return inspectOrReclaimDirLock(lockPath, runtime(dependencies), "Rollback prune lock") === "active";
}

export function createLease(layoutRoot: string, mode: PruneMode, candidate: string, dependencies: PruneDependencies = {}): LeaseHandle {
  if (!validCandidateRelative(mode, candidate)) throw new Error(`Invalid rollback lease candidate: ${candidate}`);
  const rt = runtime(dependencies);
  const owner = rt.token();
  if (!TOKEN.test(owner)) throw new Error("Invalid generated rollback lease token");
  ensureDirectory(layoutRoot);
  const leases = join(layoutRoot, ".leases");
  ensureDirectory(leases);
  const tempStaging = join(layoutRoot, ".tmp");
  ensureDirectory(tempStaging);
  const record: LeaseRecord = {
    owner,
    pid: rt.pid,
    startIdentity: rt.startIdentity(rt.pid),
    candidate,
    createdAt: rt.now(),
  };
  if (record.startIdentity === undefined) delete record.startIdentity;
  const path = join(leases, `${owner}.json`);
  atomicJson(path, record, rt.token(), tempStaging);
  try {
    if (pruneLockActive(layoutRoot, dependencies)) {
      throw new Error("Rollback lease creation overlapped active pruning; retry protection before snapshot access");
    }
  } catch (error) {
    try { unlinkSync(path); } catch {}
    throw error;
  }
  return { path, owner, candidate, layoutRoot, record };
}

export function refreshLease(handle: LeaseHandle, mode: PruneMode, dependencies: PruneDependencies = {}): LeaseHandle {
  const expected = join(handle.layoutRoot, ".leases", `${handle.owner}.json`);
  if (resolve(handle.path) !== resolve(expected)) throw new Error("Invalid rollback lease handle path");
  try {
    const existing = parseLease(readJson(handle.path), mode);
    if (
      existing.owner === handle.owner
      && existing.candidate === handle.candidate
      && existing.pid === handle.record.pid
      && existing.startIdentity === handle.record.startIdentity
    ) return handle;
  } catch {}
  return createLease(handle.layoutRoot, mode, handle.candidate, dependencies);
}

export function releaseLease(handle: LeaseHandle): void {
  try {
    const expected = join(handle.layoutRoot, ".leases", `${handle.owner}.json`);
    if (resolve(handle.path) !== resolve(expected)) return;
    const value = readJson(handle.path) as Partial<LeaseRecord>;
    if (value.owner === handle.owner) unlinkSync(handle.path);
  } catch {}
}

export function touchActivity(candidatePath: string, now: number = Date.now()): void {
  const stat = lstatSync(candidatePath);
  if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error(`Unsafe rollback candidate: ${candidatePath}`);
  const marker = join(candidatePath, ACTIVITY_FILE);
  atomicJson(marker, { lastUsedAt: now }, defaultToken());
}

export function readLastPruneAt(layoutRoot: string): number | undefined {
  const path = join(layoutRoot, LAST_PRUNE_FILE);
  if (!existsSync(path)) return undefined;
  try {
    const value = readJson(path) as { completedAt?: unknown };
    return typeof value.completedAt === "number" && Number.isFinite(value.completedAt) && value.completedAt >= 0
      ? value.completedAt
      : undefined;
  } catch {
    return undefined;
  }
}

export function touchLastPruneAt(layoutRoot: string, completedAt: number): void {
  if (!Number.isFinite(completedAt) || completedAt < 0) throw new Error("Invalid rollback prune completion timestamp");
  ensureDirectory(layoutRoot);
  atomicJson(join(layoutRoot, LAST_PRUNE_FILE), { completedAt }, defaultToken());
}

function allocatedBytes(stat: Stats): number {
  return typeof stat.blocks === "number" && Number.isFinite(stat.blocks) ? stat.blocks * 512 : stat.size;
}

function scanTree(path: string, root = path, includeRootMtime = true): { bytes: number; latestMtime: number } {
  const stat = lstatSync(path);
  let bytes = allocatedBytes(stat);
  let latestMtime = path === root && !includeRootMtime ? 0 : stat.mtimeMs;
  if (!stat.isDirectory() || stat.isSymbolicLink()) return { bytes, latestMtime };
  for (const name of readdirSync(path)) {
    if (path === root && name === ACTIVITY_FILE) continue;
    const child = scanTree(join(path, name), root, includeRootMtime);
    bytes += child.bytes;
    latestMtime = Math.max(latestMtime, child.latestMtime);
  }
  return { bytes, latestMtime };
}

function readActivity(candidatePath: string): ActivityRecord {
  const value = readJson(join(candidatePath, ACTIVITY_FILE));
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("activity marker is not an object");
  const marker = value as Partial<ActivityRecord>;
  if (typeof marker.lastUsedAt !== "number" || !Number.isFinite(marker.lastUsedAt) || marker.lastUsedAt < 0) throw new Error("invalid activity timestamp");
  if (marker.discoveredAt !== undefined && (typeof marker.discoveredAt !== "number" || !Number.isFinite(marker.discoveredAt) || marker.discoveredAt < 0)) {
    throw new Error("invalid discovery timestamp");
  }
  return marker as ActivityRecord;
}

function inspectCandidate(path: string, relativePath: string, now: number, migrationGraceMs: number, token: () => string): Candidate {
  const markerPath = join(path, ACTIVITY_FILE);
  const hadMarker = existsSync(markerPath);
  const scanned = scanTree(path, path, !hadMarker);
  let activity: ActivityRecord;
  if (hadMarker) {
    activity = readActivity(path);
    if (activity.discoveredAt !== undefined && scanned.latestMtime > activity.lastUsedAt) {
      activity = { ...activity, lastUsedAt: scanned.latestMtime };
      atomicJson(markerPath, activity, token());
    }
  } else {
    activity = { lastUsedAt: scanned.latestMtime, discoveredAt: now };
    atomicJson(markerPath, activity, token());
  }
  return {
    path,
    relativePath,
    bytes: scanned.bytes,
    activity,
    migrationProtected: activity.discoveredAt !== undefined && activity.discoveredAt + migrationGraceMs > now,
  };
}

function enumerateCandidates(layoutRoot: string, mode: PruneMode, skipped: string[]): Array<{ path: string; relativePath: string }> {
  if (!existsSync(layoutRoot)) return [];
  ensureDirectory(layoutRoot);
  const result: Array<{ path: string; relativePath: string }> = [];
  const add = (path: string, relativePath: string): void => {
    const stat = lstatSync(path);
    if (!stat.isDirectory() || stat.isSymbolicLink()) {
      skipped.push(relativePath);
      return;
    }
    if (!isWithin(layoutRoot, path, false) || !validCandidateRelative(mode, relativePath)) {
      skipped.push(relativePath);
      return;
    }
    result.push({ path, relativePath });
  };
  for (const entry of readdirSync(layoutRoot, { withFileTypes: true })) {
    const path = join(layoutRoot, entry.name);
    if (mode === "normal" && entry.name === "sessions") {
      if (!entry.isDirectory() || entry.isSymbolicLink()) {
        skipped.push("sessions");
        continue;
      }
      for (const child of readdirSync(path, { withFileTypes: true })) {
        const relativePath = `sessions/${child.name}`;
        if (HASH.test(child.name)) add(join(path, child.name), relativePath);
        else skipped.push(relativePath);
      }
    } else if (HASH.test(entry.name)) {
      add(path, entry.name);
    } else if (!["blobs", "bin", ".leases", ".trash", ".tmp", ".prune-lock", ".prune-lock-reclaim", ".last-prune.json", "locks"].includes(entry.name)) {
      skipped.push(entry.name);
    }
  }
  return result;
}

function activeLeases(layoutRoot: string, mode: PruneMode, dependencies: PruneDependencies): Set<string> {
  const leases = join(layoutRoot, ".leases");
  if (!tryLstat(leases)) return new Set();
  ensureDirectory(leases);
  const rt = runtime(dependencies);
  const active = new Set<string>();
  for (const entry of readdirSync(leases, { withFileTypes: true })) {
    const path = join(leases, entry.name);
    // Belt-and-suspenders: ignore/sweep stale in-flight temp files created by older versions,
    // while failing closed on symlinks, directories, or malformed lease records.
    if (entry.isFile() && !entry.isSymbolicLink() && /^\.tmp-[0-9a-f]{32}/.test(entry.name)) {
      const st = tryLstat(path);
      if (st && rt.now() - st.mtimeMs > LOCK_GRACE_MS) {
        try { unlinkSync(path); } catch {}
      }
      continue;
    }
    if (!entry.isFile() || entry.isSymbolicLink() || !/^[0-9a-f]{32}\.json$/.test(entry.name)) {
      throw new Error(`Malformed rollback lease entry: ${path}`);
    }
    let record: LeaseRecord;
    try {
      record = parseLease(readJson(path), mode);
    } catch (error) {
      throw new Error(`Unreadable rollback lease ${path}: ${error instanceof Error ? error.message : String(error)}`);
    }
    const state = rt.liveness(record.pid, record.startIdentity);
    if (state === "dead") {
      try {
        const current = parseLease(readJson(path), mode);
        if (current.owner === record.owner) unlinkSync(path);
      } catch {}
    } else {
      active.add(record.candidate);
    }
  }
  return active;
}

export interface ProcessLockHandle {
  path: string;
  owner: string;
}

export function acquireDirectoryLock(
  lockPath: string,
  dependencies: PruneDependencies = {},
  label = "Rollback lock",
): ProcessLockHandle | undefined {
  const rt = runtime(dependencies);
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const owner = rt.token();
    try {
      mkdirSync(lockPath, { mode: 0o700 });
      try {
        const record: LockRecord = { owner, pid: rt.pid, startIdentity: rt.startIdentity(rt.pid), createdAt: rt.now() };
        if (record.startIdentity === undefined) delete record.startIdentity;
        atomicJson(join(lockPath, "owner.json"), record, rt.token());
        return { path: lockPath, owner };
      } catch (error) {
        rmSync(lockPath, { recursive: true, force: true });
        throw error;
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      if (inspectOrReclaimDirLock(lockPath, rt, label) === "active") return undefined;
    }
  }
  return undefined;
}

export function releaseDirectoryLock(lock: ProcessLockHandle): void {
  try {
    const record = parseLock(readJson(join(lock.path, "owner.json")));
    if (record.owner === lock.owner) rmSync(lock.path, { recursive: true, force: true });
  } catch {}
}

function acquireLock(layoutRoot: string, dependencies: PruneDependencies): { path: string; owner: string } | undefined {
  return acquireDirectoryLock(join(layoutRoot, ".prune-lock"), dependencies, "Rollback prune lock");
}

function releaseLock(lock: { path: string; owner: string }): void {
  releaseDirectoryLock(lock);
}

function sweepStaleTempFiles(layoutRoot: string, now: number): void {
  const tempDir = join(layoutRoot, ".tmp");
  const stat = tryLstat(tempDir);
  if (!stat || stat.isSymbolicLink() || !stat.isDirectory()) return;
  for (const entry of readdirSync(tempDir, { withFileTypes: true })) {
    if (!entry.isFile() || entry.isSymbolicLink()) continue;
    const p = join(tempDir, entry.name);
    const st = tryLstat(p);
    if (st && now - st.mtimeMs > LOCK_GRACE_MS) {
      try { unlinkSync(p); } catch {}
    }
  }
}

function inspectTrash(layoutRoot: string, mode: PruneMode, report: PruneReport): TrashCandidate[] {
  const trash = join(layoutRoot, ".trash");
  if (!existsSync(trash)) return [];
  ensureDirectory(trash);
  const planned: TrashCandidate[] = [];
  for (const entry of readdirSync(trash, { withFileTypes: true })) {
    const path = join(trash, entry.name);
    const match = entry.name.match(/^([0-9a-f]{32})-([0-9a-f]{24})$/);
    if (!match || !entry.isDirectory() || entry.isSymbolicLink()) {
      report.skipped.push(relative(layoutRoot, path));
      continue;
    }
    try {
      const intent = parseDeleteIntent(readJson(join(path, DELETE_INTENT_FILE)), mode, match[1]!);
      if (basename(intent.candidate) !== match[2]) throw new Error("delete intent does not match quarantine name");
      planned.push({ path, relativePath: relative(layoutRoot, path), bytes: scanTree(path).bytes });
    } catch {
      report.skipped.push(relative(layoutRoot, path));
    }
  }
  return planned;
}

function sameActivity(a: ActivityRecord, b: ActivityRecord): boolean {
  return a.lastUsedAt === b.lastUsedAt && a.discoveredAt === b.discoveredAt;
}

const BLOB_JSON_RE = /"blob"\s*:\s*"([0-9a-f]{64})"/g;
const MANIFEST_BLOB_JSON_RE = /"manifestBlob"\s*:\s*"([0-9a-f]{64})"/g;
const FILE_GUARDS_BLOB_JSON_RE = /"fileGuardsBlob"\s*:\s*"([0-9a-f]{64})"/g;
const SESSION_ID_FILE_RE = /_([0-9a-fA-F-]+)\.jsonl$/;

function sessionCandidateHash(sessionId: string): string {
  return `sessions/${createHash("sha256").update(sessionId).digest("hex").slice(0, 24)}`;
}

function scanBlobReferences(
  text: string,
  protectedBlobs: Set<string>,
  manifestBlobs: Set<string>,
): void {
  if (text.includes('"blob"')) {
    BLOB_JSON_RE.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = BLOB_JSON_RE.exec(text)) !== null) {
      protectedBlobs.add(match[1]!);
    }
  }
  for (const [regex, needle] of [
    [MANIFEST_BLOB_JSON_RE, '"manifestBlob"'],
    [FILE_GUARDS_BLOB_JSON_RE, '"fileGuardsBlob"'],
  ] as const) {
    if (text.includes(needle)) {
      regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = regex.exec(text)) !== null) {
        protectedBlobs.add(match[1]!);
        manifestBlobs.add(match[1]!);
      }
    }
  }
}

function collectSessionProtectedBlobs(
  sessionsDir: string,
  leased: ReadonlySet<string>,
  now: number,
  retentionMs: number,
  protectedBlobs: Set<string>,
  manifestBlobs: Set<string>,
  onlyRollbackCustomEntries = false,
): void {
  const rootStat = tryLstat(sessionsDir);
  if (!rootStat) return;
  // Never follow session links or mistake an incomplete scan for an empty live set.
  if (rootStat.isSymbolicLink()) throw new Error(`Session directory is a symlink: ${sessionsDir}`);
  if (!rootStat.isDirectory()) throw new Error(`Expected session directory: ${sessionsDir}`);
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isSymbolicLink()) throw new Error(`Cannot scan session symlink: ${full}`);
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      if (!entry.isFile() || !entry.name.endsWith(".jsonl")) continue;
      const st = lstatSync(full);
      if (st.size === 0) continue;
      const idMatch = SESSION_ID_FILE_RE.exec(entry.name);
      const isLeased = Boolean(idMatch && leased.has(sessionCandidateHash(idMatch[1]!)));
      const isRecent = st.mtimeMs + retentionMs > now;
      if (!isLeased && !isRecent) continue;
      const text = readFileSync(full, "utf8");
      if (!onlyRollbackCustomEntries) {
        scanBlobReferences(text, protectedBlobs, manifestBlobs);
        continue;
      }
      if (!text.includes("pi-rollback-")) continue;
      for (const line of text.split("\n")) {
        if (
          !line.includes("pi-rollback-")
          || (!line.includes('"blob"') && !line.includes('"manifestBlob"') && !line.includes('"fileGuardsBlob"'))
        ) {
          continue;
        }
        let parsed: unknown;
        try {
          parsed = JSON.parse(line);
        } catch {
          continue;
        }
        if (!parsed || typeof parsed !== "object") continue;
        const rec = parsed as Record<string, unknown>;
        if (rec.type !== "custom" || typeof rec.customType !== "string" || !rec.customType.startsWith("pi-rollback-")) {
          continue;
        }
        scanBlobReferences(JSON.stringify(rec.data ?? ""), protectedBlobs, manifestBlobs);
      }
    }
  };
  walk(sessionsDir);
}

function expandManifestProtectedBlobs(
  blobRoot: string,
  manifestBlobs: ReadonlySet<string>,
  protectedBlobs: Set<string>,
): void {
  for (const digest of manifestBlobs) {
    const raw = packReadBlobIfPresentSync(blobRoot, digest);
    if (raw === null) continue;
    const text = raw.toString("utf8");
    BLOB_JSON_RE.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = BLOB_JSON_RE.exec(text)) !== null) {
      protectedBlobs.add(match[1]!);
    }
  }
}

function measurePackBytes(blobRoot: string): number {
  const packsDir = join(blobRoot, "packs");
  if (!tryLstat(packsDir)?.isDirectory()) return 0;
  let total = 0;
  for (const entry of readdirSync(packsDir, { withFileTypes: true })) {
    if (!entry.isFile() || !/^pack-\d+\.dat$/.test(entry.name)) continue;
    const st = tryLstat(join(packsDir, entry.name));
    if (st?.isFile()) total += st.size;
  }
  return total;
}

function pruneBlobs(
  layoutRoot: string,
  options: PruneOptions,
  leased: ReadonlySet<string>,
  now: number,
  report: PruneReport,
): void {
  if (options.mode !== "normal") return;
  const blobRoot = options.blobRoot ? resolve(options.blobRoot) : join(layoutRoot, "blobs");
  const rootStat = tryLstat(blobRoot);
  if (!rootStat) return;
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    report.errors.push(`Unsafe rollback blob directory: ${blobRoot}`);
    return;
  }
  assertSafeLayoutRoot(blobRoot);
  if (!existsSync(join(blobRoot, "packs", "index.log"))) return;

  const packBytes = measurePackBytes(blobRoot);
  const dependencies = options.dependencies ?? {};
  try {
    const currentLeases = activeLeases(layoutRoot, options.mode, dependencies);
    const otherActive = [...currentLeases].some((item) => item !== options.currentCandidate);
    if (otherActive) {
      report.remainingBlobBytes = packBytes;
      report.remainingBytes += packBytes;
      return;
    }
  } catch (error) {
    report.errors.push(`Could not check active rollback leases before blob GC (skipping blob GC): ${String(error)}`);
    report.remainingBlobBytes = packBytes;
    report.remainingBytes += packBytes;
    return;
  }

  const protectedBlobs = new Set<string>(options.protectedBlobs ?? []);
  const manifestBlobs = new Set<string>();
  // Background pre-images may exist for hours before any Pi process
  // can append their mutations. Protect retained task journals during GC.
  try {
    const sessions = join(layoutRoot, "sessions");
    if (tryLstat(sessions)?.isDirectory()) {
      for (const session of readdirSync(sessions, { withFileTypes: true })) {
        if (!session.isDirectory() || !HASH.test(session.name)) continue;
        const dir = join(sessions, session.name, "background");
        if (tryLstat(dir)?.isDirectory()) {
          collectSessionProtectedBlobs(dir, leased, 0, 0, protectedBlobs, manifestBlobs, false);
        }
      }
    }
    if (options.sessionsDir) {
      collectSessionProtectedBlobs(resolve(options.sessionsDir), leased, now, options.config.retentionMs, protectedBlobs, manifestBlobs, true);
    }
    expandManifestProtectedBlobs(blobRoot, manifestBlobs, protectedBlobs);
  } catch (error) {
    report.errors.push(`Could not scan session blob references (skipping blob GC): ${String(error)}`);
    report.remainingBlobBytes = packBytes;
    report.remainingBytes += packBytes;
    return;
  }

  const totalBefore = report.remainingBytes + packBytes;
  const minWasteRatio = options.config.maxBytes > 0 && totalBefore >= options.config.maxBytes ? 0.01 : 0.25;
  const gc = packGcCompactSync(blobRoot, [...protectedBlobs], minWasteRatio);
  if (!gc.ok) {
    report.errors.push(`Packfile GC failed: ${gc.error ?? "unknown error"}`);
    report.remainingBlobBytes = packBytes;
    report.remainingBytes += packBytes;
    return;
  }

  clearFileStateCache();
  report.blobsRemoved = gc.removed_objs;
  report.blobBytesRemoved = gc.removed_bytes;
  report.remainingBlobBytes = Math.max(0, gc.remaining_bytes);
  report.bytesRemoved += gc.removed_bytes;
  report.remainingBytes += Math.max(0, gc.remaining_bytes);
}

export function pruneSnapshots(options: PruneOptions): PruneReport {
  const report: PruneReport = { planned: [], removed: [], bytesRemoved: 0, remainingBytes: 0, skipped: [], protected: [], errors: [] };
  if (!options.config.enabled) {
    if (options.config.warning) report.errors.push(options.config.warning);
    return report;
  }
  const layoutRoot = resolve(options.layoutRoot);
  const dependencies = options.dependencies ?? {};
  const rt = runtime(dependencies);
  try {
    assertSafeLayoutRoot(layoutRoot, options.containmentRoot);
    ensureDirectory(layoutRoot);
    const lock = acquireLock(layoutRoot, dependencies);
    if (!lock) {
      report.errors.push("Rollback pruning skipped because another live process owns the prune lock");
      return report;
    }
    try {
      sweepStaleTempFiles(layoutRoot, rt.now());
      const leased = activeLeases(layoutRoot, options.mode, dependencies);
      const trashPlan = inspectTrash(layoutRoot, options.mode, report);
      if (options.currentCandidate) {
        if (!validCandidateRelative(options.mode, options.currentCandidate)) throw new Error(`Invalid current rollback candidate: ${options.currentCandidate}`);
        leased.add(options.currentCandidate);
      }
      const candidates: Candidate[] = [];
      let incompletePlan = false;
      for (const item of enumerateCandidates(layoutRoot, options.mode, report.skipped)) {
        try {
          const candidate = inspectCandidate(item.path, item.relativePath, rt.now(), options.config.migrationGraceMs, rt.token);
          candidates.push(candidate);
          if (leased.has(item.relativePath)) report.protected.push(item.relativePath);
        } catch (error) {
          incompletePlan = true;
          report.protected.push(item.relativePath);
          report.errors.push(`Could not safely inspect ${item.path}: ${String(error)}`);
        }
      }
      report.remainingBytes = candidates.reduce((sum, item) => sum + item.bytes, 0);
      if (incompletePlan) return report;
      const inactive = candidates.filter((item) => !leased.has(item.relativePath));
      const expired = inactive
        .filter((item) => !item.migrationProtected && item.activity.lastUsedAt + options.config.retentionMs <= rt.now())
        .sort((a, b) => a.activity.lastUsedAt - b.activity.lastUsedAt || a.relativePath.localeCompare(b.relativePath));
      const planned = new Set(expired.map((item) => item.relativePath));
      let projected = report.remainingBytes - expired.reduce((sum, item) => sum + item.bytes, 0);
      if (options.config.maxBytes > 0 && projected > options.config.maxBytes) {
        const oldest = inactive
          .filter((item) => !item.migrationProtected && !planned.has(item.relativePath))
          .sort((a, b) => a.activity.lastUsedAt - b.activity.lastUsedAt || a.relativePath.localeCompare(b.relativePath));
        for (const item of oldest) {
          if (projected <= options.config.maxBytes) break;
          planned.add(item.relativePath);
          projected -= item.bytes;
        }
      }
      const byRelative = new Map(candidates.map((item) => [item.relativePath, item]));
      const candidatePlan = [...planned];
      report.planned = [...trashPlan.map((item) => item.relativePath), ...candidatePlan];
      for (const item of trashPlan) {
        try {
          const stat = lstatSync(item.path);
          if (!stat.isDirectory() || stat.isSymbolicLink() || !isWithin(layoutRoot, item.path, false)) throw new Error("quarantine path changed or became unsafe");
          rmSync(item.path, { recursive: true, force: true });
          report.removed.push(item.relativePath);
          report.bytesRemoved += item.bytes;
        } catch (error) {
          report.errors.push(`Could not remove quarantined snapshot ${item.path}: ${String(error)}`);
        }
      }
      for (const relativePath of candidatePlan) {
        const candidate = byRelative.get(relativePath)!;
        let currentLeases: Set<string>;
        try {
          currentLeases = activeLeases(layoutRoot, options.mode, dependencies);
        } catch (error) {
          report.errors.push(`Could not revalidate rollback leases: ${String(error)}`);
          break;
        }
        if (options.currentCandidate) currentLeases.add(options.currentCandidate);
        if (currentLeases.has(relativePath)) {
          report.protected.push(relativePath);
          continue;
        }
        try {
          const stat = lstatSync(candidate.path);
          if (!stat.isDirectory() || stat.isSymbolicLink() || !isWithin(layoutRoot, candidate.path, false)) throw new Error("candidate path changed or became unsafe");
          const activity = readActivity(candidate.path);
          if (!sameActivity(activity, candidate.activity)) {
            report.protected.push(relativePath);
            continue;
          }
          const trash = join(layoutRoot, ".trash");
          ensureDirectory(trash);
          const owner = rt.token();
          if (!TOKEN.test(owner)) throw new Error("Invalid generated rollback quarantine token");
          const quarantined = join(trash, `${owner}-${basename(candidate.path)}`);
          renameSync(candidate.path, quarantined);
          atomicJson(join(quarantined, DELETE_INTENT_FILE), {
            owner,
            candidate: relativePath,
            mode: options.mode,
            createdAt: rt.now(),
          } satisfies DeleteIntentRecord, rt.token());
          rmSync(quarantined, { recursive: true, force: true });
          report.removed.push(relativePath);
          report.bytesRemoved += candidate.bytes;
          report.remainingBytes -= candidate.bytes;
        } catch (error) {
          report.errors.push(`Could not remove rollback snapshot ${candidate.path}: ${String(error)}`);
        }
      }
      pruneBlobs(layoutRoot, options, leased, rt.now(), report);
    } finally {
      releaseLock(lock);
    }
  } catch (error) {
    report.errors.push(error instanceof Error ? error.message : String(error));
  }
  return report;
}
