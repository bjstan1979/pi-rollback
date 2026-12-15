/**
 * Transactional OverlayFS execution layer for `bash` on Linux.
 *
 * Supports two Linux backends (auto-negotiated via `probeOverlaySupport`):
 *   1. `host-mntns` (preferred when passwordless `sudo -n` + `unshare -m` + `setpriv`
 *      are available, or when already running as root): creates ONLY a private mount
 *      namespace (`CLONE_NEWNS`, NO user namespace), mounts OverlayFS directly over
 *      `cwd`, and drops privileges back to the real host uid/gid + supplementary groups
 *      via `setpriv --init-groups` with exact environment restoration. Host uid 0 files,
 *      `sudo`, `/etc/ssh/ssh_config.d`, and supplementary groups (e.g. `docker`) all
 *      behave 100% natively without `uid 65534 (nobody)` mapping artifacts.
 *   2. `userns` (unprivileged fallback): runs inside a two-layer user namespace
 *      (`unshare -rm` + inner `unshare --user --map-user=<uid> --map-group=<gid>`)
 *      with zero host root requirement.
 *
 * In both modes:
 * - On normal completion: only the paths actually touched in `upperdir` are
 *   committed back to `cwd`, with each modified/deleted original file stored as a
 *   content-addressed blob in `BLOB_ROOT` (`FileMutation`). Disk usage is strictly
 *   O(changed bytes), even inside `$HOME/.pi/agent` with dozens of nested repos.
 * - On abort (`signal.aborted`): `upperdir` is discarded untouched — true
 *   transactional abort with zero partial writes on disk.
 * - On unsupported hosts (macOS, Windows, restricted containers): cleanly reports
 *   unsupported so `pi-rollback` falls back to its whitelist + blob path.
 */
import { spawn, spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
  type Stats,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";
import {
  captureFileState,
  defaultBlobRoot,
  type FileState,
  isUnsafeRootContainer,
  isWithin,
  removeEmptyDirSafe,
  restoreFileState,
  sameFileState,
  storeBlob,
  writeAtomicFile,
} from "./journal.js";

const SAFE_SUDO_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function withoutBashEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const copy: NodeJS.ProcessEnv = { ...env };
  delete copy.BASH_ENV;
  return copy;
}

function safeSudoEnv(): NodeJS.ProcessEnv {
  return {
    PATH: SAFE_SUDO_PATH,
    ...(process.env.HOME !== undefined ? { HOME: process.env.HOME } : {}),
    ...(process.env.USER !== undefined ? { USER: process.env.USER } : {}),
    ...(process.env.LOGNAME !== undefined ? { LOGNAME: process.env.LOGNAME } : {}),
    ...(process.env.LANG !== undefined ? { LANG: process.env.LANG } : {}),
    ...(process.env.LC_ALL !== undefined ? { LC_ALL: process.env.LC_ALL } : {}),
  };
}

export interface OverlayFileChange {
  path: string;
  before: FileState;
  after: FileState;
}

export type OverlayBackend = "host-mntns" | "userns";
export type OverlayBackendPreference = "auto" | OverlayBackend;

export interface OverlayExecOptions {
  onData: (data: Buffer) => void;
  signal?: AbortSignal;
  timeout?: number;
  env?: NodeJS.ProcessEnv;
  shellPath?: string;
  backend?: OverlayBackendPreference;
  sshConfigSourceDir?: string;
}

export type SshConfigBindStatus =
  | "not-needed"
  | "skipped-empty"
  | "bound"
  | "rejected"
  | "bind-failed"
  | "remount-ro-failed";

export interface SshConfigPrepResult {
  status: "skipped-empty" | "staged" | "rejected";
  count: number;
  stagingDir?: string;
  reason?: string;
}

export interface OverlayExecResult {
  exitCode: number | null;
  backend: OverlayBackend;
  mounted: boolean;
  aborted: boolean;
  timedOut: boolean;
  baseDir: string;
  upperDir: string;
  deletedRelPaths: string[];
  sshConfigStatus?: SshConfigBindStatus;
  sshConfigDetail?: string;
  cleanup: () => void;
}

export type OverlayProbeReason =
  | "ok"
  | "non-linux"
  | "no-host-uid-gid"
  | "host-sudo-denied"
  | "host-mount-failed"
  | "host-setpriv-failed"
  | "outer-unshare-denied"
  | "outer-mount-failed"
  | "inner-unshare-unsupported-flag"
  | "inner-unshare-denied"
  | "inner-write-failed"
  | "probe-error";

export interface OverlayProbeResult {
  supported: boolean;
  backend?: OverlayBackend;
  reason: OverlayProbeReason;
  detail?: string;
}

const cachedProbeResults = new Map<OverlayBackendPreference, OverlayProbeResult>();

function getHostUidGid(): { uid: number; gid: number } | undefined {
  const uid = process.getuid?.();
  const gid = process.getgid?.();
  if (typeof uid !== "number" || typeof gid !== "number") return undefined;
  return { uid, gid };
}

/** Recursively restore write/search bits on `work/` (OverlayFS creates `work/work` with mode 0000). */
function makeRemovable(dir: string): void {
  if (!existsSync(dir)) return;
  try {
    const st = lstatSync(dir);
    if (st.isSymbolicLink()) return;
    if (st.isDirectory()) {
      chmodSync(dir, 0o700);
      for (const name of readdirSync(dir)) makeRemovable(join(dir, name));
    }
  } catch {}
}

function safeLstat(path: string): Stats | undefined {
  try {
    return lstatSync(path);
  } catch {
    return undefined;
  }
}

function getSafeOverlayTempDir(baseDir: string): string | undefined {
  try {
    const resolved = resolve(baseDir);
    const lst = safeLstat(resolved);
    if (!lst || lst.isSymbolicLink()) return undefined;
    const parent = dirname(resolved);
    const canonicalTmp = existsSync(tmpdir()) ? realpathSync(tmpdir()) : resolve(tmpdir());
    const canonicalParent = existsSync(parent) ? realpathSync(parent) : parent;
    if (canonicalParent === canonicalTmp && basename(resolved).startsWith("pi-rb-ovl-")) {
      return resolved;
    }
  } catch {}
  return undefined;
}

export function cleanupOverlayDir(baseDir: string, allowSudoFallback = false): void {
  const safeBase = getSafeOverlayTempDir(baseDir) ?? resolve(baseDir);
  if (safeLstat(safeBase)?.isSymbolicLink()) return;
  try {
    makeRemovable(join(safeBase, "work"));
    makeRemovable(join(safeBase, "upper"));
    makeRemovable(join(safeBase, "w"));
    makeRemovable(join(safeBase, "u"));
  } catch {}
  try {
    rmSync(safeBase, { recursive: true, force: true });
  } catch {}
  if (allowSudoFallback && safeLstat(safeBase)) {
    const verified = getSafeOverlayTempDir(safeBase);
    if (verified) {
      try {
        spawnSync("sudo", ["-n", "rm", "-rf", "--", verified], {
          timeout: 5_000,
          stdio: "ignore",
          env: safeSudoEnv(),
        });
      } catch {}
    }
  }
}

function isUsernsPermissionError(stderr: string): boolean {
  return /uid_map|gid_map|operation not permitted|permission denied|不允许的操作|权限不够/i.test(stderr);
}

function isSudoAuthError(stderr: string): boolean {
  return /password is required|a password is required|not in the sudoers|需要密码|不在 sudoers|no tty present|askpass/i.test(stderr);
}

/**
 * Probe host mount-only namespace backend (`sudo -n unshare -m` + `setpriv`):
 * creates only `CLONE_NEWNS` in the host `init_user_ns` (no user namespace), mounts
 * OverlayFS over `lower`, and drops back to the real host uid/gid + supplementary groups.
 */
function probeHostMntns(host: { uid: number; gid: number }): OverlayProbeResult {
  const base = mkdtempSync(join(tmpdir(), "pi-rb-ovl-probe-"));
  const needsSudo = host.uid !== 0;
  try {
    const lower = join(base, "l");
    const upper = join(base, "u");
    const work = join(base, "w");
    const mountedFlag = join(base, "mounted");
    mkdirSync(lower, { recursive: true });
    mkdirSync(upper, { recursive: true });
    mkdirSync(work, { recursive: true });
    writeFileSync(join(lower, "a"), "ok\n");
    const opts = `lowerdir=${lower},upperdir=${upper},workdir=${work}`;
    const probeScript = [
      `PATH=${SAFE_SUDO_PATH}; export PATH`,
      'mount -t overlay overlay -o "$1" "$2" || exit 121',
      'cd -P "$2" || exit 121',
      ': > "$3"',
      'if [ "$4" = "0" ] && [ "$5" = "0" ]; then',
      '  sh -c \'[ "$(id -u)" = "$1" ] && [ "$(id -g)" = "$2" ] && echo new > a\' _ "$4" "$5"',
      'else',
      '  setpriv --reuid="$4" --regid="$5" --init-groups -- sh -c \'[ "$(id -u)" = "$1" ] && [ "$(id -g)" = "$2" ] && echo new > a\' _ "$4" "$5"',
      'fi',
      'ec=$?',
      'cd / 2>/dev/null || true',
      'umount "$2" 2>/dev/null || umount -l "$2" 2>/dev/null || true',
      'rm -rf "$6" 2>/dev/null || true',
      'if [ "$4" != "0" ] || [ "$5" != "0" ]; then chown -hR "$4:$5" "$7" 2>/dev/null || true; fi',
      'exit "$ec"',
    ].join("\n");
    const unshareArgs = [
      "-m",
      "--propagation",
      "slave",
      "--",
      "bash",
      "-c",
      probeScript,
      "_",
      opts,
      lower,
      mountedFlag,
      String(host.uid),
      String(host.gid),
      work,
      upper,
    ];
    const cmd = needsSudo ? "sudo" : "unshare";
    const args = needsSudo ? ["-n", "unshare", ...unshareArgs] : unshareArgs;
    const res = spawnSync(cmd, args, {
      timeout: 5_000,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      env: needsSudo ? safeSudoEnv() : withoutBashEnv(process.env),
    });
    const stderr = (res.stderr ?? "").trim();
    if (res.error) {
      return { supported: false, reason: "probe-error", detail: res.error.message };
    }
    const mounted = existsSync(mountedFlag);
    if (!mounted) {
      if (needsSudo && isSudoAuthError(stderr)) {
        return { supported: false, reason: "host-sudo-denied", detail: stderr || undefined };
      }
      if (res.status === 121) {
        return { supported: false, reason: "host-mount-failed", detail: stderr || undefined };
      }
      return {
        supported: false,
        reason: needsSudo ? "host-sudo-denied" : "host-mount-failed",
        detail: stderr || undefined,
      };
    }
    if (res.status !== 0) {
      if (/setpriv|unrecognized option|invalid option|not found|未找到/i.test(stderr)) {
        return { supported: false, reason: "host-setpriv-failed", detail: stderr || undefined };
      }
      return { supported: false, reason: "inner-write-failed", detail: stderr || undefined };
    }
    const upperFile = join(upper, "a");
    const ok = existsSync(upperFile)
      && readFileSync(upperFile, "utf8").trim() === "new"
      && readFileSync(join(lower, "a"), "utf8").trim() === "ok"
      && lstatSync(upperFile).uid === host.uid
      && lstatSync(upperFile).gid === host.gid;
    return ok
      ? { supported: true, backend: "host-mntns", reason: "ok" }
      : { supported: false, reason: "inner-write-failed", detail: "upper file missing, content mismatch, or host uid/gid mismatch" };
  } catch (error) {
    return {
      supported: false,
      reason: "probe-error",
      detail: error instanceof Error ? error.message : String(error),
    };
  } finally {
    cleanupOverlayDir(base, needsSudo);
  }
}

/**
 * Probe two-layer unprivileged OverlayFS backend (`unshare -rm` + inner `unshare --user`):
 *   1. Outer `unshare -rm` mounts OverlayFS (userns#1 uid 0 owns mntns#1).
 *   2. Inner `unshare --user --map-user=<uid> --map-group=<gid>` inherits mntns#1
 *      and writes as the real host uid/gid with zero root privileges.
 * Distinguishes AppArmor/userns denial from kernel mount failure or old util-linux (< 2.38).
 */
function probeUserns(host: { uid: number; gid: number }): OverlayProbeResult {
  const base = mkdtempSync(join(tmpdir(), "pi-rb-ovl-probe-"));
  try {
    const lower = join(base, "l");
    const upper = join(base, "u");
    const work = join(base, "w");
    const mountedFlag = join(base, "mounted");
    mkdirSync(lower, { recursive: true });
    mkdirSync(upper, { recursive: true });
    mkdirSync(work, { recursive: true });
    writeFileSync(join(lower, "a"), "ok\n");
    const opts = `lowerdir=${lower},upperdir=${upper},workdir=${work},userxattr`;
    const probeScript = [
      'mount -t overlay overlay -o "$1" "$2" || exit 121',
      'cd -P "$2" || exit 121',
      ': > "$3"',
      `unshare --user --map-user="$4" --map-group="$5" -- sh -c '[ "$(id -u)" = "$1" ] && [ "$(id -g)" = "$2" ] && echo new > a' _ "$4" "$5"`,
    ].join("; ");
    const res = spawnSync(
      "unshare",
      ["-rm", "sh", "-c", probeScript, "_", opts, lower, mountedFlag, String(host.uid), String(host.gid)],
      { timeout: 5_000, encoding: "utf8", env: withoutBashEnv(process.env) },
    );
    const stderr = (res.stderr ?? "").trim();
    if (res.error) {
      return { supported: false, reason: "probe-error", detail: res.error.message };
    }
    const outerMounted = existsSync(mountedFlag);
    if (!outerMounted) {
      if (res.status === 121) {
        return { supported: false, reason: "outer-mount-failed", detail: stderr || undefined };
      }
      return {
        supported: false,
        reason: isUsernsPermissionError(stderr) ? "outer-unshare-denied" : "outer-mount-failed",
        detail: stderr || undefined,
      };
    }
    if (res.status !== 0) {
      if (/unrecognized option|invalid option|--map-user|--map-group/i.test(stderr)) {
        return { supported: false, reason: "inner-unshare-unsupported-flag", detail: stderr };
      }
      if (isUsernsPermissionError(stderr)) {
        return { supported: false, reason: "inner-unshare-denied", detail: stderr };
      }
      return { supported: false, reason: "inner-write-failed", detail: stderr || undefined };
    }
    const upperFile = join(upper, "a");
    const ok = existsSync(upperFile)
      && readFileSync(upperFile, "utf8").trim() === "new"
      && readFileSync(join(lower, "a"), "utf8").trim() === "ok"
      && lstatSync(upperFile).uid === host.uid
      && lstatSync(upperFile).gid === host.gid;
    return ok
      ? { supported: true, backend: "userns", reason: "ok" }
      : { supported: false, reason: "inner-write-failed", detail: "upper file missing, content mismatch, or host uid/gid mismatch" };
  } catch (error) {
    return {
      supported: false,
      reason: "probe-error",
      detail: error instanceof Error ? error.message : String(error),
    };
  } finally {
    cleanupOverlayDir(base);
  }
}

/**
 * Probe once per process/preference whether OverlayFS execution works on this host.
 * In `"auto"` mode, prefers `host-mntns` (mount-only namespace, no userns) and
 * cleanly falls back to two-layer unprivileged `userns` when passwordless sudo is unavailable.
 */
export function probeOverlaySupport(
  forceReprobe = false,
  preference: OverlayBackendPreference = "auto",
): OverlayProbeResult {
  if (!forceReprobe) {
    const cached = cachedProbeResults.get(preference);
    if (cached !== undefined) return cached;
  }
  let result: OverlayProbeResult;
  if (process.platform !== "linux") {
    result = { supported: false, reason: "non-linux" };
  } else {
    const host = getHostUidGid();
    if (!host) {
      result = { supported: false, reason: "no-host-uid-gid" };
    } else if (preference === "host-mntns") {
      result = probeHostMntns(host);
    } else if (preference === "userns") {
      result = probeUserns(host);
    } else {
      const hostRes = probeHostMntns(host);
      result = hostRes.supported ? hostRes : probeUserns(host);
    }
  }
  cachedProbeResults.set(preference, result);
  return result;
}

/** Probe once per process whether OverlayFS works on this kernel for the given backend preference. */
export function isOverlaySupported(
  forceReprobe = false,
  preference: OverlayBackendPreference = "auto",
): boolean {
  return probeOverlaySupport(forceReprobe, preference).supported;
}

/**
 * Resolve PI_ROLLBACK_OVERLAY_BACKEND from env (precedence) or settings.json.
 * Accepts `"auto"` (default), `"host-mntns"`, or `"userns"`.
 */
export function parseOverlayBackend(
  settingsPath: string,
  env: NodeJS.ProcessEnv = process.env,
): OverlayBackendPreference {
  const parsePref = (value: unknown): OverlayBackendPreference | undefined => {
    if (typeof value !== "string") return undefined;
    const norm = value.trim().toLowerCase();
    if (norm === "auto" || norm === "host-mntns" || norm === "userns") return norm;
    return undefined;
  };
  if (env.PI_ROLLBACK_OVERLAY_BACKEND !== undefined) {
    return parsePref(env.PI_ROLLBACK_OVERLAY_BACKEND) ?? "auto";
  }
  if (existsSync(settingsPath)) {
    try {
      const parsed: unknown = JSON.parse(readFileSync(settingsPath, "utf8").replace(/^\uFEFF/, ""));
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const val = parsePref((parsed as Record<string, unknown>).PI_ROLLBACK_OVERLAY_BACKEND);
        if (val !== undefined) return val;
      }
    } catch {}
  }
  return "auto";
}

/**
 * Resolve PI_ROLLBACK_OVERLAY_BASH from env (precedence) or settings.json.
 * Defaults to `true` on Linux and `false` on non-Linux platforms.
 */
export function parseOverlayEnabled(settingsPath: string, env: NodeJS.ProcessEnv = process.env): boolean {
  const parseBool = (value: unknown): boolean | undefined => {
    if (value === true || value === 1) return true;
    if (value === false || value === 0) return false;
    if (typeof value === "string") {
      const norm = value.trim().toLowerCase();
      if (norm === "1" || norm === "true") return true;
      if (norm === "0" || norm === "false") return false;
    }
    return undefined;
  };
  if (env.PI_ROLLBACK_OVERLAY_BASH !== undefined) {
    return parseBool(env.PI_ROLLBACK_OVERLAY_BASH) ?? (process.platform === "linux");
  }
  if (existsSync(settingsPath)) {
    try {
      const parsed: unknown = JSON.parse(readFileSync(settingsPath, "utf8").replace(/^\uFEFF/, ""));
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const val = parseBool((parsed as Record<string, unknown>).PI_ROLLBACK_OVERLAY_BASH);
        if (val !== undefined) return val;
      }
    } catch {}
  }
  return process.platform === "linux";
}

export const DEFAULT_MAX_OVERLAY_FILES = 50_000;
export const DEFAULT_MAX_OVERLAY_BYTES = 2 * 1024 * 1024 * 1024;
const BULK_FSYNC_SKIP_THRESHOLD = 32;

export interface OverlayLimits {
  maxFiles: number;
  maxBytes: number;
}

export interface OverlaySkippedBulk {
  reason: "files" | "bytes";
  files: number;
  bytes: number;
  limit: number;
}

export interface CommitOverlayOptions {
  maxFiles?: number;
  maxBytes?: number;
  fsync?: boolean;
}

export interface CommitOverlayResult {
  changes: OverlayFileChange[];
  touchedPaths: string[];
  /** Newly created directories (canonical paths) recorded for safe empty-dir cleanup on rollback. */
  createdDirs: string[];
  skippedBulk?: OverlaySkippedBulk;
}

/**
 * Resolve PI_ROLLBACK_MAX_OVERLAY_FILES and PI_ROLLBACK_MAX_OVERLAY_BYTES from env (precedence) or settings.json.
 * `0` disables the respective cap; negative or invalid values fall back to defaults.
 */
export function parseOverlayLimits(
  settingsPath: string,
  env: NodeJS.ProcessEnv = process.env,
): OverlayLimits {
  const parseNonNegInt = (value: unknown): number | undefined => {
    if (typeof value === "number") return Number.isSafeInteger(value) && value >= 0 ? value : undefined;
    if (typeof value === "string" && value.trim() !== "") {
      const parsed = Number(value.trim());
      return Number.isSafeInteger(parsed) && parsed >= 0 ? parsed : undefined;
    }
    return undefined;
  };
  let settingsRecord: Record<string, unknown> | undefined;
  if (existsSync(settingsPath)) {
    try {
      const parsed: unknown = JSON.parse(readFileSync(settingsPath, "utf8").replace(/^\uFEFF/, ""));
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        settingsRecord = parsed as Record<string, unknown>;
      }
    } catch {}
  }
  const filesRaw = env.PI_ROLLBACK_MAX_OVERLAY_FILES !== undefined
    ? env.PI_ROLLBACK_MAX_OVERLAY_FILES
    : settingsRecord?.PI_ROLLBACK_MAX_OVERLAY_FILES;
  const bytesRaw = env.PI_ROLLBACK_MAX_OVERLAY_BYTES !== undefined
    ? env.PI_ROLLBACK_MAX_OVERLAY_BYTES
    : settingsRecord?.PI_ROLLBACK_MAX_OVERLAY_BYTES;
  return {
    maxFiles: parseNonNegInt(filesRaw) ?? DEFAULT_MAX_OVERLAY_FILES,
    maxBytes: parseNonNegInt(bytesRaw) ?? DEFAULT_MAX_OVERLAY_BYTES,
  };
}

/** Whether `cwd` is a valid, safe OverlayFS `lowerdir` (cannot be `/`, pseudo-fs, or contain tmpdir). */
export function canUseOverlayForCwd(cwd: string, tempParent: string = tmpdir()): boolean {
  if (process.platform !== "linux") return false;
  if (!existsSync(cwd)) return false;
  let canonical: string;
  try {
    const st = lstatSync(cwd);
    if (!st.isDirectory()) return false;
    canonical = realpathSync(cwd);
  } catch {
    return false;
  }
  if (dirname(canonical) === canonical) return false;
  if (isUnsafeRootContainer(canonical)) return false;
  // OverlayFS forbids commas/colons in unescaped lowerdir/upperdir/workdir mount options; fall back cleanly if present.
  if (canonical.includes(",") || canonical.includes(":")) return false;
  // upperdir/workdir live in tempParent and must never sit inside lowerdir or contain commas/colons.
  const canonicalTmp = existsSync(tempParent) ? realpathSync(tempParent) : resolve(tempParent);
  if (canonicalTmp.includes(",") || canonicalTmp.includes(":")) return false;
  if (isWithin(canonical, canonicalTmp)) return false;
  return true;
}

const MAX_SSH_DROPIN_BYTES = 256 * 1024;
const DEFAULT_ALLOWED_SSH_SYMLINK_PREFIXES = [
  "/etc/ssh",
  "/usr/lib/systemd/ssh_config.d",
  "/lib/systemd/ssh_config.d",
  "/usr/share/openssh",
  "/run/ssh",
  "/run/systemd",
];

function isPathUnderPrefix(target: string, prefix: string): boolean {
  const rel = relative(prefix, target);
  return rel === "" || (!rel.startsWith("..") && !rel.startsWith("/"));
}

/**
 * Stage `/etc/ssh/ssh_config.d/*.conf` as user-owned 0644 copies for read-only
 * bind-mounting inside the overlay mount namespace.
 *
 * Security invariants (fail-closed):
 * - Empty or missing source dir -> `skipped-empty` (zero mount overhead on WSL).
 * - Every `*.conf` entry must validate and copy cleanly; if ANY entry is unreadable,
 *   non-regular (FIFO/device/dir), oversized (>256 KiB), a broken symlink, or a
 *   symlink escaping trusted system prefixes, staging is aborted and removed so ssh
 *   never runs against a silently truncated policy set.
 */
export function prepareSshConfigDropins(
  sourceDir: string,
  stagingDir: string,
  allowedSymlinkPrefixes: readonly string[] = DEFAULT_ALLOWED_SSH_SYMLINK_PREFIXES,
): SshConfigPrepResult {
  if (!existsSync(sourceDir)) return { status: "skipped-empty", count: 0 };
  let srcStat: ReturnType<typeof lstatSync>;
  try {
    srcStat = statSync(sourceDir);
  } catch (error) {
    return { status: "rejected", count: 0, reason: `stat sourceDir failed: ${error instanceof Error ? error.message : String(error)}` };
  }
  if (!srcStat.isDirectory()) return { status: "skipped-empty", count: 0 };

  let names: string[];
  try {
    names = readdirSync(sourceDir).filter((name) => name.endsWith(".conf")).sort();
  } catch (error) {
    return { status: "rejected", count: 0, reason: `readdir failed: ${error instanceof Error ? error.message : String(error)}` };
  }
  if (names.length === 0) return { status: "skipped-empty", count: 0 };

  const canonicalSource = realpathSync(sourceDir);
  const canonicalPrefixes = new Set<string>([canonicalSource]);
  for (const prefix of allowedSymlinkPrefixes) {
    try {
      canonicalPrefixes.add(existsSync(prefix) ? realpathSync(prefix) : resolve(prefix));
    } catch {
      canonicalPrefixes.add(resolve(prefix));
    }
  }

  const stagedFiles: Array<{ name: string; content: Buffer }> = [];
  for (const name of names) {
    const entryPath = join(sourceDir, name);
    let lst: ReturnType<typeof lstatSync>;
    try {
      lst = lstatSync(entryPath);
    } catch (error) {
      return { status: "rejected", count: 0, reason: `lstat failed on ${name}: ${error instanceof Error ? error.message : String(error)}` };
    }

    let resolvedPath = entryPath;
    if (lst.isSymbolicLink()) {
      try {
        resolvedPath = realpathSync(entryPath);
      } catch {
        return { status: "rejected", count: 0, reason: `broken symlink: ${name}` };
      }
      const allowed = [...canonicalPrefixes].some((prefix) => isPathUnderPrefix(resolvedPath, prefix));
      if (!allowed) {
        return { status: "rejected", count: 0, reason: `symlink target outside allowed prefixes: ${name} -> ${resolvedPath}` };
      }
    } else if (!lst.isFile()) {
      return { status: "rejected", count: 0, reason: `non-regular drop-in entry: ${name}` };
    }

    let targetStat: ReturnType<typeof statSync>;
    try {
      targetStat = statSync(resolvedPath);
    } catch (error) {
      return { status: "rejected", count: 0, reason: `stat target failed on ${name}: ${error instanceof Error ? error.message : String(error)}` };
    }
    if (!targetStat.isFile()) {
      return { status: "rejected", count: 0, reason: `target is not a regular file: ${name} -> ${resolvedPath}` };
    }
    if (targetStat.size > MAX_SSH_DROPIN_BYTES) {
      return { status: "rejected", count: 0, reason: `drop-in exceeds ${MAX_SSH_DROPIN_BYTES} bytes: ${name} (${targetStat.size})` };
    }

    try {
      const content = readFileSync(resolvedPath);
      if (content.length > MAX_SSH_DROPIN_BYTES) {
        return { status: "rejected", count: 0, reason: `drop-in read exceeds ${MAX_SSH_DROPIN_BYTES} bytes: ${name}` };
      }
      stagedFiles.push({ name, content });
    } catch (error) {
      return { status: "rejected", count: 0, reason: `read failed on ${name}: ${error instanceof Error ? error.message : String(error)}` };
    }
  }

  try {
    mkdirSync(stagingDir, { recursive: true, mode: 0o755 });
    chmodSync(stagingDir, 0o755);
    for (const file of stagedFiles) {
      const dest = join(stagingDir, file.name);
      writeFileSync(dest, file.content, { mode: 0o644 });
      chmodSync(dest, 0o644);
    }
    return { status: "staged", count: stagedFiles.length, stagingDir };
  } catch (error) {
    try { rmSync(stagingDir, { recursive: true, force: true }); } catch {}
    return { status: "rejected", count: 0, reason: `stage write failed: ${error instanceof Error ? error.message : String(error)}` };
  }
}

// Shared post-exit scanner for both overlay bootstraps: walks upper directories
// (including opaque dirs) while refusing any symlinked directory component under
// $origBind ($3), so replacing a symlinked dir in upper never enumerates outside files.
// Requires $2=lower, $3=origBind, $4=upper, $5=deletedList.
const SCAN_DELETED_SCRIPT = `
if [ ! -L "$5" ]; then
  : > "$5" 2>/dev/null || true
  find "$4" -type d -print0 2>/dev/null | while IFS= read -r -d '' udir; do
    rel="\${udir#"$4"}"
    rel="\${rel#/}"
    if [ -n "$rel" ]; then
      orig_dir="$3/$rel"
      merged_dir="$2/$rel"
    else
      orig_dir="$3"
      merged_dir="$2"
    fi
    _p="$3"; _safe=1; _rem="$rel"
    while [ -n "$_rem" ]; do
      _seg="\${_rem%%/*}"
      if [ "$_seg" = "$_rem" ]; then _rem=""; else _rem="\${_rem#*/}"; fi
      [ -n "$_seg" ] || continue
      _p="$_p/$_seg"
      if [ -L "$_p" ] || [ ! -d "$_p" ]; then _safe=0; break; fi
    done
    [ "$_safe" = 1 ] || continue
    [ -d "$orig_dir" ] && [ ! -L "$orig_dir" ] || continue
    for entry in "$orig_dir"/* "$orig_dir"/.[!.]* "$orig_dir"/..?*; do
      [ -e "$entry" ] || [ -L "$entry" ] || continue
      name="\${entry##*/}"
      if [ ! -e "$merged_dir/$name" ] && [ ! -L "$merged_dir/$name" ]; then
        if [ -n "$rel" ]; then
          printf '%s/%s\\0' "$rel" "$name" >> "$5"
        else
          printf '%s\\0' "$name" >> "$5"
        fi
      fi
    done
  done
fi
`;

// Bootstrap script executed inside outer `unshare -rm` (userns#1 uid 0 owning mntns#1).
// Args: $1=mountOpts $2=lower $3=origBind $4=upper $5=deletedList $6=mountedMarker $7=shellPath $8=command $9=hostUid ${10}=hostGid ${11}=sshStagedDir ${12}=sshDiagFile
const OVERLAY_BOOTSTRAP = `
mount --bind "$2" "$3" || exit 125
mount -t overlay overlay -o "$1" "$2" || exit 125
cd -P "$2" || exit 125
export PWD="$2"
if [ -n "\${11}" ] && [ -d /etc/ssh/ssh_config.d ]; then
  if ssh_err=$(mount --bind "\${11}" /etc/ssh/ssh_config.d 2>&1); then
    if ! ssh_ro_err=$(mount -o remount,ro,bind /etc/ssh/ssh_config.d 2>&1); then
      printf 'remount-ro-failed:%s\n' "$ssh_ro_err" > "\${12}"
      umount /etc/ssh/ssh_config.d 2>/dev/null || umount -l /etc/ssh/ssh_config.d 2>/dev/null || true
      exit 125
    fi
  else
    printf 'bind-failed:%s\n' "$ssh_err" > "\${12}"
    exit 125
  fi
fi
unset BASH_ENV
unshare --user --map-user="$9" --map-group="\${10}" -- sh -c ': > "$1" || exit 125; exec "$2" -c "$3"' _ "$6" "$7" "$8"
ec=$?
${SCAN_DELETED_SCRIPT}
exit "$ec"
`;

// Bootstrap script executed inside `sudo -n unshare -m --propagation slave` (host init_user_ns,
// mount-only namespace). Seals baseDir & ctlDir as root:hostGid (0750) before execution, loads
// targetEnv over an inherited FD via `env -i` so no secrets touch /proc/<pid>/cmdline, and
// verifies non-symlink control paths while scanning deleted entries.
// Args: $1=mountOpts $2=lower $3=origBind $4=upper $5=deletedList $6=mountedMarker $7=shellPath
//       $8=command $9=hostUid ${10}=hostGid ${11}=envFile ${12}=workDir ${13}=pgidFile ${14}=baseDir ${15}=ctlDir
const HOST_MNTNS_BOOTSTRAP = `
PATH="${SAFE_SUDO_PATH}"
export PATH
umask 077
if [ -L "\${14}" ] || [ ! -d "\${14}" ]; then exit 125; fi
chown 0:"\${10}" "\${14}" 2>/dev/null || chown 0:0 "\${14}" || exit 125
chmod 0750 "\${14}" || exit 125
mkdir -m 0750 "\${15}" || exit 125
chown 0:"\${10}" "\${15}" 2>/dev/null || true
if read -r _stat < /proc/$$/stat 2>/dev/null; then
  read -r _ _ _pgrp _ <<< "\${_stat#*) }"
  : > "\${13}" || exit 125
  chown 0:"\${10}" "\${13}" 2>/dev/null || true
  chmod 0640 "\${13}" || exit 125
  printf '%s\n' "$_pgrp" > "\${13}" 2>/dev/null || true
fi
mount --bind "$2" "$3" || exit 125
mount -t overlay overlay -o "$1" "$2" || exit 125
cd -P "$2" || exit 125
if [ -f "\${11}" ] && [ ! -L "\${11}" ]; then
  exec 3<"\${11}"
  rm -f "\${11}" 2>/dev/null || true
else
  rm -f "\${11}" 2>/dev/null || true
  exec 3</dev/null
fi
: > "$6" || exit 125
chown 0:"\${10}" "$6" 2>/dev/null || true
chmod 0640 "$6" || exit 125
env_bin=$(command -v env || printf '/usr/bin/env')
bash_bin=$(command -v bash || printf '/bin/bash')
inner_loader='
  while IFS= read -r -d "" _kv; do
    _k="\${_kv%%=*}"
    _v="\${_kv#*=}"
    case "$_k" in
      ""|*[!A-Za-z0-9_]*|[0-9]*) ;;
      *)
        printf -v "$_k" "%s" "$_v" 2>/dev/null && export "$_k" 2>/dev/null || true
        ;;
    esac
  done <&3
  exec 3<&-
  unset BASH_ENV
  exec "$1" -c "$2"
'
if [ "$9" = "0" ] && [ "\${10}" = "0" ]; then
  "$env_bin" -i "$bash_bin" -c "$inner_loader" _ "$7" "$8"
else
  setpriv --reuid="$9" --regid="\${10}" --init-groups -- "$env_bin" -i "$bash_bin" -c "$inner_loader" _ "$7" "$8"
fi
ec=$?
exec 3<&-
${SCAN_DELETED_SCRIPT}
chmod 0640 "$5" 2>/dev/null || true
chown 0:"\${10}" "$5" 2>/dev/null || true
cd / 2>/dev/null || true
umount "$2" 2>/dev/null || umount -l "$2" 2>/dev/null || true
umount "$3" 2>/dev/null || umount -l "$3" 2>/dev/null || true
rm -rf "\${12}" 2>/dev/null || true
if [ "$9" != "0" ] || [ "\${10}" != "0" ]; then
  chown -hR "$9:\${10}" "$4" 2>/dev/null || true
fi
exit "$ec"
`;

function writeEnvNulFile(envFile: string, env: NodeJS.ProcessEnv): void {
  const entries: string[] = [];
  for (const [k, v] of Object.entries(env)) {
    if (v === undefined || !ENV_KEY_RE.test(k) || k.includes("\0") || v.includes("\0")) continue;
    entries.push(`${k}=${v}`);
  }
  writeFileSync(envFile, entries.length > 0 ? `${entries.join("\0")}\0` : "", { mode: 0o600 });
}

interface ProcStatEntry {
  pid: number;
  ppid: number;
  pgrp: number;
  session: number;
}

function parseProcStat(pid: number): ProcStatEntry | undefined {
  try {
    const raw = readFileSync(`/proc/${pid}/stat`, "utf8");
    const rparen = raw.lastIndexOf(")");
    if (rparen === -1) return undefined;
    const fields = raw.slice(rparen + 2).trim().split(/\s+/);
    // After ") ": state ppid pgrp session ...
    const ppid = Number(fields[1]);
    const pgrp = Number(fields[2]);
    const session = Number(fields[3]);
    if (!Number.isSafeInteger(ppid) || !Number.isSafeInteger(pgrp) || !Number.isSafeInteger(session)) return undefined;
    return { pid, ppid, pgrp, session };
  } catch {
    return undefined;
  }
}

function isDescendantPgid(candidatePgid: number, ancestorPid: number): boolean {
  if (candidatePgid === ancestorPid) return true;
  if (process.platform !== "linux") return false;
  let entries: string[];
  try {
    entries = readdirSync("/proc");
  } catch {
    return false;
  }
  const procs = new Map<number, ProcStatEntry>();
  for (const name of entries) {
    if (!/^\d+$/.test(name)) continue;
    const pid = Number(name);
    const parsed = parseProcStat(pid);
    if (parsed) procs.set(pid, parsed);
  }
  const rootStat = procs.get(ancestorPid);
  for (const proc of procs.values()) {
    if (proc.pgrp !== candidatePgid) continue;
    if (rootStat && proc.session === rootStat.session) return true;
    let cur: number | undefined = proc.pid;
    const visited = new Set<number>();
    while (cur && cur > 1 && !visited.has(cur)) {
      if (cur === ancestorPid) return true;
      visited.add(cur);
      cur = procs.get(cur)?.ppid;
    }
  }
  return false;
}

function isTrustedControlPath(path: string, expectRootOwned: boolean): boolean {
  const st = safeLstat(path);
  if (!st || st.isSymbolicLink() || !st.isFile()) return false;
  if (expectRootOwned && st.uid !== 0) return false;
  return true;
}

function isTrustedControlDir(path: string, expectRootOwned: boolean): boolean {
  const st = safeLstat(path);
  if (!st || st.isSymbolicLink() || !st.isDirectory()) return false;
  if (expectRootOwned && st.uid !== 0) return false;
  return true;
}

function readRecordedPgid(pgidFile: string, expectRootOwned: boolean, ancestorPid: number): number | undefined {
  if (!isTrustedControlPath(pgidFile, expectRootOwned)) return undefined;
  try {
    const raw = readFileSync(pgidFile, "utf8").trim();
    if (!/^\d+$/.test(raw)) return undefined;
    const n = Number(raw);
    if (!Number.isSafeInteger(n) || n <= 1) return undefined;
    return isDescendantPgid(n, ancestorPid) ? n : undefined;
  } catch {
    return undefined;
  }
}

/** Execute `command` inside an isolated OverlayFS mounted over `cwd`. */
export async function execInOverlay(
  command: string,
  cwd: string,
  options: OverlayExecOptions,
): Promise<OverlayExecResult> {
  const lower = realpathSync(cwd);
  const host = getHostUidGid();
  if (!host) {
    throw new Error("Host uid/gid unavailable for OverlayFS execution");
  }

  const preference: OverlayBackendPreference = options.backend ?? "auto";
  const resolvedBackend: OverlayBackend = preference === "auto"
    ? (probeOverlaySupport(false, "auto").backend ?? "userns")
    : preference;

  const res = await execWithBackend(command, lower, host, resolvedBackend, options);
  // If auto-mode cached host-mntns earlier (e.g. cached sudo ticket) and sudo later
  // expired before mounting, re-probe and fall back cleanly to userns rather than
  // dropping all the way to unisolated localOps.exec.
  if (
    preference === "auto"
    && resolvedBackend === "host-mntns"
    && !res.mounted
    && !res.aborted
    && !res.timedOut
  ) {
    cachedProbeResults.delete("auto");
    cachedProbeResults.delete("host-mntns");
    res.cleanup();
    if (probeOverlaySupport(true, "userns").supported) {
      cachedProbeResults.set("auto", { supported: true, backend: "userns", reason: "ok" });
      return execWithBackend(command, lower, host, "userns", options);
    }
  }
  return res;
}

async function execWithBackend(
  command: string,
  lower: string,
  host: { uid: number; gid: number },
  resolvedBackend: OverlayBackend,
  options: OverlayExecOptions,
): Promise<OverlayExecResult> {
  const useHostMntns = resolvedBackend === "host-mntns";
  const needsSudo = useHostMntns && host.uid !== 0;

  const baseDir = mkdtempSync(join(tmpdir(), "pi-rb-ovl-"));
  const upperDir = join(baseDir, "upper");
  const workDir = join(baseDir, "work");
  const origDir = join(baseDir, "orig");
  const ctlDir = useHostMntns ? join(baseDir, "ctl") : baseDir;
  const deletedList = join(ctlDir, "deleted.nul");
  const mountedMarker = join(ctlDir, "mounted");
  const envFile = join(baseDir, "env.nul");
  const pgidFile = join(ctlDir, "pgid");
  const sshConfigDir = join(baseDir, "ssh_config.d");
  const sshDiagFile = join(baseDir, "ssh-bind.diag");
  const sshPrep: SshConfigPrepResult | undefined = useHostMntns
    ? undefined
    : prepareSshConfigDropins(options.sshConfigSourceDir ?? "/etc/ssh/ssh_config.d", sshConfigDir);
  if (!useHostMntns && sshPrep?.status === "rejected") {
    return {
      exitCode: 125,
      backend: resolvedBackend,
      mounted: false,
      aborted: false,
      timedOut: false,
      baseDir,
      upperDir,
      deletedRelPaths: [],
      sshConfigStatus: "rejected",
      sshConfigDetail: sshPrep.reason,
      cleanup: () => cleanupOverlayDir(baseDir, false),
    };
  }
  const sshBindArg = sshPrep?.status === "staged" ? sshConfigDir : "";
  mkdirSync(upperDir, { recursive: true });
  mkdirSync(workDir, { recursive: true });
  mkdirSync(origDir, { recursive: true });

  const targetEnv: NodeJS.ProcessEnv = withoutBashEnv({ ...(options.env ?? process.env), PWD: lower });
  if (useHostMntns) {
    writeEnvNulFile(envFile, targetEnv);
  }

  const mountOpts = useHostMntns
    ? `lowerdir=${lower},upperdir=${upperDir},workdir=${workDir}`
    : `lowerdir=${lower},upperdir=${upperDir},workdir=${workDir},userxattr`;
  const shellPath = options.shellPath || process.env.SHELL || "/bin/bash";
  const actualShell = existsSync(shellPath) ? shellPath : "/bin/sh";

  let aborted = false;
  let timedOut = false;

  const spawnCmd = useHostMntns
    ? (needsSudo ? "sudo" : "unshare")
    : "unshare";
  const spawnArgs = useHostMntns
    ? [
      ...(needsSudo ? ["-n", "unshare"] : []),
      "-m",
      "--propagation",
      "slave",
      "--",
      "bash",
      "-c",
      HOST_MNTNS_BOOTSTRAP,
      "_",
      mountOpts,
      lower,
      origDir,
      upperDir,
      deletedList,
      mountedMarker,
      actualShell,
      command,
      String(host.uid),
      String(host.gid),
      envFile,
      workDir,
      pgidFile,
      baseDir,
      ctlDir,
    ]
    : [
      "-rm",
      "bash",
      "-c",
      OVERLAY_BOOTSTRAP,
      "_",
      mountOpts,
      lower,
      origDir,
      upperDir,
      deletedList,
      mountedMarker,
      actualShell,
      command,
      String(host.uid),
      String(host.gid),
      sshBindArg,
      sshDiagFile,
    ];

  let exitCode: number | null;
  try {
    exitCode = await new Promise<number | null>((resolvePromise, rejectPromise) => {
      const child = spawn(spawnCmd, spawnArgs, {
        cwd: lower,
        env: needsSudo ? safeSudoEnv() : targetEnv,
        detached: true,
        stdio: ["ignore", "pipe", "pipe"],
      });

      const sendGroupSignal = (sig: "SIGTERM" | "SIGKILL") => {
        if (child.pid === undefined) return;
        const pgids = new Set<number>([child.pid]);
        if (useHostMntns && isTrustedControlDir(baseDir, needsSudo) && isTrustedControlDir(ctlDir, needsSudo)) {
          const innerPgid = readRecordedPgid(pgidFile, needsSudo, child.pid);
          if (innerPgid !== undefined) pgids.add(innerPgid);
        }
        if (needsSudo) {
          const sigArg = sig === "SIGTERM" ? "-TERM" : "-KILL";
          const targets = [...pgids].map((p) => `-${p}`);
          try {
            const killer = spawn("sudo", ["-n", "kill", sigArg, "--", ...targets], {
              stdio: "ignore",
              env: safeSudoEnv(),
            });
            killer.on("error", () => {});
            killer.unref();
          } catch {}
        } else {
          for (const p of pgids) {
            try { process.kill(-p, sig); } catch {}
          }
        }
      };

      let killTimer: NodeJS.Timeout | undefined;
      const killGroup = () => {
        if (child.pid === undefined) return;
        sendGroupSignal("SIGTERM");
        if (killTimer) clearTimeout(killTimer);
        killTimer = setTimeout(() => {
          sendGroupSignal("SIGKILL");
        }, 200);
        killTimer.unref();
      };

      const onAbort = () => {
        aborted = true;
        killGroup();
      };

      if (options.signal?.aborted) {
        aborted = true;
        killGroup();
      } else {
        options.signal?.addEventListener("abort", onAbort, { once: true });
      }

      let timer: NodeJS.Timeout | undefined;
      if (options.timeout && options.timeout > 0) {
        timer = setTimeout(() => {
          timedOut = true;
          killGroup();
        }, options.timeout * 1000);
        timer.unref();
      }

      child.stdout?.on("data", (chunk: Buffer) => options.onData(chunk));
      child.stderr?.on("data", (chunk: Buffer) => options.onData(chunk));

      child.on("error", (err) => {
        if (timer) clearTimeout(timer);
        if (killTimer) clearTimeout(killTimer);
        options.signal?.removeEventListener("abort", onAbort);
        rejectPromise(err);
      });

      child.on("close", (code, sig) => {
        if (timer) clearTimeout(timer);
        if (killTimer) clearTimeout(killTimer);
        options.signal?.removeEventListener("abort", onAbort);
        if (code !== null) resolvePromise(code);
        else if (sig) resolvePromise(128 + (sig === "SIGKILL" ? 9 : sig === "SIGTERM" ? 15 : 1));
        else resolvePromise(null);
      });
    });
  } catch (error) {
    cleanupOverlayDir(baseDir, needsSudo);
    throw error;
  }

  const ctlTrusted = !useHostMntns || (isTrustedControlDir(baseDir, needsSudo) && isTrustedControlDir(ctlDir, needsSudo));
  let deletedRelPaths: string[] = [];
  if (ctlTrusted && (!useHostMntns || isTrustedControlPath(deletedList, needsSudo))) {
    if (existsSync(deletedList)) {
      try {
        const raw = readFileSync(deletedList, "utf8");
        deletedRelPaths = raw.split("\0").filter(Boolean);
      } catch {}
    }
  }

  let sshConfigStatus: SshConfigBindStatus;
  let sshConfigDetail: string | undefined;
  if (useHostMntns) {
    sshConfigStatus = "not-needed";
  } else if (sshPrep?.status === "skipped-empty") {
    sshConfigStatus = "skipped-empty";
  } else if (existsSync(sshDiagFile)) {
    const diag = readFileSync(sshDiagFile, "utf8").trim();
    if (diag.startsWith("remount-ro-failed:")) {
      sshConfigStatus = "remount-ro-failed";
      sshConfigDetail = diag.slice("remount-ro-failed:".length).trim();
    } else {
      sshConfigStatus = "bind-failed";
      sshConfigDetail = diag.replace(/^bind-failed:/, "").trim();
    }
  } else {
    sshConfigStatus = "bound";
  }

  const mounted = ctlTrusted && (useHostMntns ? isTrustedControlPath(mountedMarker, needsSudo) : existsSync(mountedMarker));
  return {
    exitCode,
    backend: resolvedBackend,
    mounted,
    aborted,
    timedOut,
    baseDir,
    upperDir,
    deletedRelPaths,
    sshConfigStatus,
    sshConfigDetail,
    cleanup: () => cleanupOverlayDir(baseDir, needsSudo),
  };
}

function isRollbackStoreRel(relPath: string): boolean {
  const norm = relPath.replaceAll("\\", "/");
  return /(?:^|\/)\.pi\/(?:\.rollback-snapshots|agent\/rollback-snapshots)(?:\/|$)/.test(norm);
}

/** Recursively collect every file and symlink inside `dir` before removing it, so deletions are rollback-able. */
function captureDirectoryFilesAsDeleted(
  dir: string,
  blobRoot: string,
  changes: Map<string, OverlayFileChange>,
  blobOptions: { fsync?: boolean },
): void {
  let entries: string[];
  try {
    entries = readdirSync(dir);
  } catch {
    return;
  }
  for (const name of entries) {
    const full = join(dir, name);
    const st = lstatSync(full);
    if (st.isDirectory()) {
      captureDirectoryFilesAsDeleted(full, blobRoot, changes, blobOptions);
    } else if (st.isFile() || st.isSymbolicLink()) {
      if (!changes.has(full)) {
        const before = captureFileState(full, blobRoot, blobOptions);
        changes.set(full, { path: full, before, after: { kind: "missing" } });
      }
    }
  }
}

function deleteLowerPath(
  lowerPath: string,
  blobRoot: string,
  changes: Map<string, OverlayFileChange>,
  blobOptions: { fsync?: boolean },
): void {
  let st: ReturnType<typeof lstatSync> | undefined;
  try {
    st = lstatSync(lowerPath);
  } catch {
    return;
  }
  if (st.isDirectory()) {
    captureDirectoryFilesAsDeleted(lowerPath, blobRoot, changes, blobOptions);
    rmSync(lowerPath, { recursive: true, force: true });
  } else if (st.isFile() || st.isSymbolicLink()) {
    if (!changes.has(lowerPath)) {
      const before = captureFileState(lowerPath, blobRoot, blobOptions);
      changes.set(lowerPath, { path: lowerPath, before, after: { kind: "missing" } });
    }
    rmSync(lowerPath, { force: true });
  } else {
    rmSync(lowerPath, { force: true });
  }
}

function estimateOverlayCommit(
  canonicalLower: string,
  upperDir: string,
  deletedRelPaths: readonly string[],
  maxFiles: number,
  maxBytes: number,
): { files: number; bytes: number; exceeded?: OverlaySkippedBulk } {
  let files = 0;
  let bytes = 0;
  let exceeded: OverlaySkippedBulk | undefined;
  const unlimited = maxFiles === 0 && maxBytes === 0;
  const shouldStop = (): boolean => {
    if (exceeded) return true;
    return unlimited && files > BULK_FSYNC_SKIP_THRESHOLD;
  };
  const record = (fileBytes: number): boolean => {
    files += 1;
    bytes += fileBytes;
    if (maxFiles > 0 && files > maxFiles) {
      exceeded = { reason: "files", files, bytes, limit: maxFiles };
      return true;
    }
    if (maxBytes > 0 && bytes > maxBytes) {
      exceeded = { reason: "bytes", files, bytes, limit: maxBytes };
      return true;
    }
    return shouldStop();
  };
  const countLowerTree = (targetPath: string): boolean => {
    const st = safeLstat(targetPath);
    if (!st) return false;
    if (st.isDirectory()) {
      let entries: string[];
      try {
        entries = readdirSync(targetPath);
      } catch {
        return false;
      }
      for (const name of entries) {
        if (countLowerTree(join(targetPath, name))) return true;
      }
      return false;
    }
    if (st.isFile()) return record(st.size);
    if (st.isSymbolicLink()) return record(0);
    return false;
  };

  for (const rel of deletedRelPaths) {
    if (shouldStop()) break;
    if (!rel || isRollbackStoreRel(rel)) continue;
    const lowerPath = resolve(canonicalLower, rel);
    if (!isWithin(canonicalLower, lowerPath, false)) continue;
    const upperPath = resolve(upperDir, rel);
    const ust = safeLstat(upperPath);
    if (ust && !(ust.isCharacterDevice() && ust.rdev === 0)) continue;
    if (countLowerTree(lowerPath)) break;
  }

  const walkUpper = (curUpper: string, curRel: string): boolean => {
    if (shouldStop()) return true;
    let entries: string[];
    try {
      entries = readdirSync(curUpper);
    } catch {
      return false;
    }
    for (const name of entries) {
      if (shouldStop()) return true;
      const rel = curRel ? join(curRel, name) : name;
      if (isRollbackStoreRel(rel)) continue;
      const upperPath = join(curUpper, name);
      const lowerPath = resolve(canonicalLower, rel);
      if (!isWithin(canonicalLower, lowerPath, false)) continue;
      const ust = safeLstat(upperPath);
      if (!ust) continue;
      if (ust.isCharacterDevice() && ust.rdev === 0) {
        if (countLowerTree(lowerPath)) return true;
        continue;
      }
      if (ust.isDirectory()) {
        const lst = safeLstat(lowerPath);
        if (lst && !lst.isDirectory()) {
          if (record(lst.isFile() ? lst.size : 0)) return true;
        }
        if (walkUpper(upperPath, rel)) return true;
        continue;
      }
      if (ust.isSymbolicLink()) {
        const lst = safeLstat(lowerPath);
        if (lst?.isDirectory()) {
          if (countLowerTree(lowerPath)) return true;
        } else if (lst) {
          if (record(lst.isFile() ? lst.size : 0)) return true;
        }
        if (record(0)) return true;
        continue;
      }
      if (ust.isFile()) {
        const lst = safeLstat(lowerPath);
        if (lst?.isDirectory()) {
          if (countLowerTree(lowerPath)) return true;
        } else if (lst?.isFile()) {
          if (record(lst.size)) return true;
        }
        if (record(ust.size)) return true;
      }
    }
    return shouldStop();
  };

  if (!shouldStop() && existsSync(upperDir)) walkUpper(upperDir, "");
  return { files, bytes, exceeded };
}

const ASYNC_YIELD_BATCH = 32;

function yieldEventLoop(): Promise<void> {
  return new Promise((resolveTick) => setImmediate(resolveTick));
}

function isRenameFallbackError(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | undefined)?.code;
  return code === "EXDEV" || code === "EPERM" || code === "EACCES" || code === "EROFS";
}

/**
 * Commit a regular file from `upperPath` to `lowerPath`.
 * When `useFsync` is false (bulk commits), attempts same-filesystem atomic `renameSync`
 * to eliminate a redundant full-file write; falls back to `writeAtomicFile` on cross-device mounts.
 */
function commitRegularFileToLower(
  upperPath: string,
  lowerPath: string,
  fileMode: number,
  content: Buffer,
  useFsync: boolean,
): void {
  if (!useFsync) {
    try {
      chmodSync(upperPath, fileMode);
      mkdirSync(dirname(lowerPath), { recursive: true });
      renameSync(upperPath, lowerPath);
      return;
    } catch (err) {
      if (!isRenameFallbackError(err)) throw err;
    }
  }
  writeAtomicFile(lowerPath, content, { mode: fileMode, tempPrefix: `.${basename(lowerPath)}.pi-ovl-`, fsync: useFsync });
}

/**
 * Apply a single non-directory leaf entry in `applyOverlayDirect`.
 * Uses same-filesystem atomic `renameSync` for regular files to avoid reading/copying bytes entirely.
 */
function applyDirectFileLeaf(upperPath: string, lowerPath: string, ust: Stats, touched: Set<string>): void {
  if (ust.isCharacterDevice() && ust.rdev === 0) {
    rmSync(lowerPath, { recursive: true, force: true });
    touched.add(lowerPath);
    return;
  }
  if (ust.isSymbolicLink()) {
    const target = readlinkSync(upperPath);
    if (safeLstat(lowerPath)) rmSync(lowerPath, { recursive: true, force: true });
    mkdirSync(dirname(lowerPath), { recursive: true });
    symlinkSync(target, lowerPath);
    touched.add(lowerPath);
    return;
  }
  if (ust.isFile()) {
    const fileMode = ust.mode & 0o777;
    const lst = safeLstat(lowerPath);
    if (lst && !lst.isFile()) rmSync(lowerPath, { recursive: true, force: true });
    try {
      mkdirSync(dirname(lowerPath), { recursive: true });
      renameSync(upperPath, lowerPath);
      chmodSync(lowerPath, fileMode);
      touched.add(lowerPath);
      return;
    } catch (err) {
      if (!isRenameFallbackError(err)) throw err;
    }
    if ((fileMode & 0o400) === 0) chmodSync(upperPath, fileMode | 0o400);
    const content = readFileSync(upperPath);
    writeAtomicFile(lowerPath, content, { mode: fileMode, tempPrefix: `.${basename(lowerPath)}.pi-ovl-`, fsync: false });
    touched.add(lowerPath);
  }
}

/** Apply overlay mutations directly to `canonicalLower` without blob journaling (used when bulk caps trigger). */
function applyOverlayDirect(
  canonicalLower: string,
  upperDir: string,
  deletedRelPaths: readonly string[],
): string[] {
  const touched = new Set<string>();
  for (const rel of deletedRelPaths) {
    if (!rel || isRollbackStoreRel(rel)) continue;
    const lowerPath = resolve(canonicalLower, rel);
    if (!isWithin(canonicalLower, lowerPath, false)) continue;
    const upperPath = resolve(upperDir, rel);
    const ust = safeLstat(upperPath);
    if (ust && !(ust.isCharacterDevice() && ust.rdev === 0)) continue;
    if (safeLstat(lowerPath)) {
      rmSync(lowerPath, { recursive: true, force: true });
      touched.add(lowerPath);
    }
  }
  const walkUpper = (curUpper: string, curRel: string): void => {
    for (const name of readdirSync(curUpper)) {
      const rel = curRel ? join(curRel, name) : name;
      if (isRollbackStoreRel(rel)) continue;
      const upperPath = join(curUpper, name);
      const lowerPath = resolve(canonicalLower, rel);
      if (!isWithin(canonicalLower, lowerPath, false)) continue;
      const ust = lstatSync(upperPath);
      if (ust.isDirectory()) {
        const dirMode = ust.mode & 0o777;
        if ((dirMode & 0o700) !== 0o700) chmodSync(upperPath, dirMode | 0o700);
        let lst = safeLstat(lowerPath);
        if (lst && !lst.isDirectory()) {
          rmSync(lowerPath, { recursive: true, force: true });
          lst = undefined;
        }
        const created = !lst;
        const origLowerMode = lst ? (lst.mode & 0o777) : undefined;
        if (created) {
          mkdirSync(lowerPath, { recursive: true, mode: dirMode | 0o700 });
        } else if (origLowerMode !== undefined && (origLowerMode & 0o700) !== 0o700) {
          chmodSync(lowerPath, origLowerMode | 0o700);
        }
        try {
          walkUpper(upperPath, rel);
        } finally {
          if (created && (dirMode & 0o700) !== 0o700) {
            chmodSync(lowerPath, dirMode);
          } else if (!created && origLowerMode !== undefined && dirMode !== origLowerMode) {
            chmodSync(lowerPath, dirMode);
          } else if (!created && origLowerMode !== undefined && (origLowerMode & 0o700) !== 0o700) {
            chmodSync(lowerPath, origLowerMode);
          }
        }
        continue;
      }
      applyDirectFileLeaf(upperPath, lowerPath, ust, touched);
    }
  };
  if (existsSync(upperDir)) walkUpper(upperDir, "");
  return [...touched];
}

async function applyOverlayDirectAsync(
  canonicalLower: string,
  upperDir: string,
  deletedRelPaths: readonly string[],
): Promise<string[]> {
  const touched = new Set<string>();
  let ops = 0;
  for (const rel of deletedRelPaths) {
    if (!rel || isRollbackStoreRel(rel)) continue;
    const lowerPath = resolve(canonicalLower, rel);
    if (!isWithin(canonicalLower, lowerPath, false)) continue;
    const upperPath = resolve(upperDir, rel);
    const ust = safeLstat(upperPath);
    if (ust && !(ust.isCharacterDevice() && ust.rdev === 0)) continue;
    if (safeLstat(lowerPath)) {
      rmSync(lowerPath, { recursive: true, force: true });
      touched.add(lowerPath);
    }
    if ((ops += 1) % ASYNC_YIELD_BATCH === 0) await yieldEventLoop();
  }
  const walkUpper = async (curUpper: string, curRel: string): Promise<void> => {
    for (const name of readdirSync(curUpper)) {
      const rel = curRel ? join(curRel, name) : name;
      if (isRollbackStoreRel(rel)) continue;
      const upperPath = join(curUpper, name);
      const lowerPath = resolve(canonicalLower, rel);
      if (!isWithin(canonicalLower, lowerPath, false)) continue;
      const ust = lstatSync(upperPath);
      if (ust.isDirectory()) {
        const dirMode = ust.mode & 0o777;
        if ((dirMode & 0o700) !== 0o700) chmodSync(upperPath, dirMode | 0o700);
        let lst = safeLstat(lowerPath);
        if (lst && !lst.isDirectory()) {
          rmSync(lowerPath, { recursive: true, force: true });
          lst = undefined;
        }
        const created = !lst;
        const origLowerMode = lst ? (lst.mode & 0o777) : undefined;
        if (created) {
          mkdirSync(lowerPath, { recursive: true, mode: dirMode | 0o700 });
        } else if (origLowerMode !== undefined && (origLowerMode & 0o700) !== 0o700) {
          chmodSync(lowerPath, origLowerMode | 0o700);
        }
        try {
          await walkUpper(upperPath, rel);
        } finally {
          if (created && (dirMode & 0o700) !== 0o700) {
            chmodSync(lowerPath, dirMode);
          } else if (!created && origLowerMode !== undefined && dirMode !== origLowerMode) {
            chmodSync(lowerPath, dirMode);
          } else if (!created && origLowerMode !== undefined && (origLowerMode & 0o700) !== 0o700) {
            chmodSync(lowerPath, origLowerMode);
          }
        }
        continue;
      }
      applyDirectFileLeaf(upperPath, lowerPath, ust, touched);
      if ((ops += 1) % ASYNC_YIELD_BATCH === 0) await yieldEventLoop();
    }
  };
  if (existsSync(upperDir)) await walkUpper(upperDir, "");
  return [...touched];
}

function commitUpperLeaf(
  upperPath: string,
  lowerPath: string,
  ust: Stats,
  blobRoot: string,
  changes: Map<string, OverlayFileChange>,
  touched: Set<string>,
  blobOptions: { fsync?: boolean },
  useFsync: boolean,
): void {
  // OverlayFS whiteout (char device 0:0): path was deleted.
  if (ust.isCharacterDevice() && ust.rdev === 0) {
    deleteLowerPath(lowerPath, blobRoot, changes, blobOptions);
    touched.add(lowerPath);
    return;
  }

  if (ust.isSymbolicLink()) {
    const target = readlinkSync(upperPath);
    let lst: Stats | undefined;
    try { lst = lstatSync(lowerPath); } catch {}
    let before: FileState;
    if (lst?.isDirectory()) {
      captureDirectoryFilesAsDeleted(lowerPath, blobRoot, changes, blobOptions);
      rmSync(lowerPath, { recursive: true, force: true });
      before = { kind: "missing" };
    } else if (lst) {
      before = changes.get(lowerPath)?.before ?? captureFileState(lowerPath, blobRoot, blobOptions);
      changes.set(lowerPath, { path: lowerPath, before, after: { kind: "missing" } });
      rmSync(lowerPath, { force: true });
    } else {
      before = changes.get(lowerPath)?.before ?? { kind: "missing" };
      changes.set(lowerPath, { path: lowerPath, before, after: { kind: "missing" } });
    }
    mkdirSync(dirname(lowerPath), { recursive: true });
    symlinkSync(target, lowerPath);
    touched.add(lowerPath);
    const after: FileState = { kind: "symlink", target };
    if (!sameFileState(before, after)) changes.set(lowerPath, { path: lowerPath, before, after });
    else changes.delete(lowerPath);
    return;
  }

  if (ust.isFile()) {
    const fileMode = ust.mode & 0o777;
    if ((fileMode & 0o400) === 0) {
      chmodSync(upperPath, fileMode | 0o400);
    }
    let lst: Stats | undefined;
    try { lst = lstatSync(lowerPath); } catch {}
    let before: FileState;
    if (lst?.isDirectory()) {
      captureDirectoryFilesAsDeleted(lowerPath, blobRoot, changes, blobOptions);
      rmSync(lowerPath, { recursive: true, force: true });
      before = { kind: "missing" };
      changes.set(lowerPath, { path: lowerPath, before, after: { kind: "missing" } });
    } else if (lst?.isFile() || lst?.isSymbolicLink()) {
      before = changes.get(lowerPath)?.before ?? captureFileState(lowerPath, blobRoot, blobOptions);
      changes.set(lowerPath, { path: lowerPath, before, after: { kind: "missing" } });
      if (lst.isSymbolicLink()) rmSync(lowerPath, { force: true });
    } else {
      before = changes.get(lowerPath)?.before ?? { kind: "missing" };
      changes.set(lowerPath, { path: lowerPath, before, after: { kind: "missing" } });
      if (lst) rmSync(lowerPath, { force: true });
    }
    const content = readFileSync(upperPath);
    const afterBlob = storeBlob(content, blobRoot, blobOptions);
    commitRegularFileToLower(upperPath, lowerPath, fileMode, content, useFsync);
    const after: FileState = { kind: "file", blob: afterBlob, mode: fileMode };
    touched.add(lowerPath);
    if (!sameFileState(before, after)) {
      changes.set(lowerPath, { path: lowerPath, before, after });
    } else {
      changes.delete(lowerPath);
    }
  }
}

function rollbackPartialOverlayCommit(
  changes: Map<string, OverlayFileChange>,
  createdDirs: Set<string>,
  blobRoot: string,
): void {
  for (const dir of [...createdDirs].sort((a, b) => a.length - b.length)) {
    try {
      const st = lstatSync(dir);
      if (st.isDirectory() && (st.mode & 0o700) !== 0o700) chmodSync(dir, (st.mode & 0o777) | 0o700);
    } catch {}
  }
  const recorded = [...changes.values()].reverse();
  for (const change of recorded) {
    if (change.before.kind !== "missing") continue;
    try {
      restoreFileState(change.path, change.before, blobRoot);
    } catch {
      // Best-effort recovery; never mask the original commit failure.
    }
  }
  for (const dir of [...createdDirs].sort((a, b) => b.length - a.length)) {
    removeEmptyDirSafe(dir);
  }
  for (const change of recorded) {
    if (change.before.kind === "missing") continue;
    try {
      restoreFileState(change.path, change.before, blobRoot);
    } catch {
      // Best-effort recovery; never mask the original commit failure.
    }
  }
}

/**
 * Commit all changes recorded in `upperDir` (plus `deletedRelPaths` from opaque
 * directories) back to `lowerDir`, returning exact per-file `before`/`after`
 * `FileState` diffs backed by `BLOB_ROOT` plus newly created directories.
 */
export function commitOverlay(
  lowerDir: string,
  upperDir: string,
  deletedRelPaths: readonly string[],
  blobRoot = defaultBlobRoot(),
  options: CommitOverlayOptions = {},
): CommitOverlayResult {
  const canonicalLower = realpathSync(lowerDir);
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_OVERLAY_FILES;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_OVERLAY_BYTES;
  const estimate = estimateOverlayCommit(canonicalLower, upperDir, deletedRelPaths, maxFiles, maxBytes);
  if (estimate.exceeded) {
    const touchedPaths = applyOverlayDirect(canonicalLower, upperDir, deletedRelPaths);
    return { changes: [], touchedPaths, createdDirs: [], skippedBulk: estimate.exceeded };
  }
  const useFsync = options.fsync ?? (estimate.files <= BULK_FSYNC_SKIP_THRESHOLD);
  const blobOptions = { fsync: useFsync };
  const changes = new Map<string, OverlayFileChange>();
  const touched = new Set<string>();
  const createdDirs = new Set<string>();

  try {
    for (const rel of deletedRelPaths) {
      if (!rel || isRollbackStoreRel(rel)) continue;
      const lowerPath = resolve(canonicalLower, rel);
      if (!isWithin(canonicalLower, lowerPath, false)) continue;
      const upperPath = resolve(upperDir, rel);
      let upperExists = false;
      try {
        const ust = lstatSync(upperPath);
        upperExists = !(ust.isCharacterDevice() && ust.rdev === 0);
      } catch {}
      if (upperExists) continue;
      deleteLowerPath(lowerPath, blobRoot, changes, blobOptions);
      touched.add(lowerPath);
    }

    const walkUpper = (curUpper: string, curRel: string): void => {
      for (const name of readdirSync(curUpper)) {
        const rel = curRel ? join(curRel, name) : name;
        if (isRollbackStoreRel(rel)) continue;
        const upperPath = join(curUpper, name);
        const lowerPath = resolve(canonicalLower, rel);
        if (!isWithin(canonicalLower, lowerPath, false)) continue;

        const ust = lstatSync(upperPath);
        if (ust.isDirectory()) {
          const dirMode = ust.mode & 0o777;
          if ((dirMode & 0o700) !== 0o700) chmodSync(upperPath, dirMode | 0o700);
          let lst: Stats | undefined;
          try { lst = lstatSync(lowerPath); } catch {}
          if (lst && !lst.isDirectory()) {
            deleteLowerPath(lowerPath, blobRoot, changes, blobOptions);
            lst = undefined;
          }
          const created = !lst;
          const origLowerMode = lst ? (lst.mode & 0o777) : undefined;
          if (created) {
            mkdirSync(lowerPath, { recursive: true, mode: dirMode | 0o700 });
            createdDirs.add(lowerPath);
          } else if (origLowerMode !== undefined && (origLowerMode & 0o700) !== 0o700) {
            chmodSync(lowerPath, origLowerMode | 0o700);
          }
          try {
            walkUpper(upperPath, rel);
          } finally {
            if (created && (dirMode & 0o700) !== 0o700) {
              chmodSync(lowerPath, dirMode);
            } else if (!created && origLowerMode !== undefined && dirMode !== origLowerMode) {
              chmodSync(lowerPath, dirMode);
            } else if (!created && origLowerMode !== undefined && (origLowerMode & 0o700) !== 0o700) {
              chmodSync(lowerPath, origLowerMode);
            }
          }
          continue;
        }
        commitUpperLeaf(upperPath, lowerPath, ust, blobRoot, changes, touched, blobOptions, useFsync);
      }
    };

    if (existsSync(upperDir)) walkUpper(upperDir, "");
  } catch (error) {
    rollbackPartialOverlayCommit(changes, createdDirs, blobRoot);
    throw error;
  }

  return {
    changes: [...changes.values()],
    touchedPaths: [...touched],
    createdDirs: [...createdDirs],
  };
}

/**
 * Asynchronous event-loop-friendly variant of `commitOverlay` used by live `bash` tool execution.
 * Yields to the Node event loop every `ASYNC_YIELD_BATCH` entries so large commits never freeze the TUI.
 */
export async function commitOverlayAsync(
  lowerDir: string,
  upperDir: string,
  deletedRelPaths: readonly string[],
  blobRoot = defaultBlobRoot(),
  options: CommitOverlayOptions = {},
): Promise<CommitOverlayResult> {
  const canonicalLower = realpathSync(lowerDir);
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_OVERLAY_FILES;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_OVERLAY_BYTES;
  const estimate = estimateOverlayCommit(canonicalLower, upperDir, deletedRelPaths, maxFiles, maxBytes);
  if (estimate.exceeded) {
    const touchedPaths = await applyOverlayDirectAsync(canonicalLower, upperDir, deletedRelPaths);
    return { changes: [], touchedPaths, createdDirs: [], skippedBulk: estimate.exceeded };
  }
  const useFsync = options.fsync ?? (estimate.files <= BULK_FSYNC_SKIP_THRESHOLD);
  const blobOptions = { fsync: useFsync };
  const changes = new Map<string, OverlayFileChange>();
  const touched = new Set<string>();
  const createdDirs = new Set<string>();
  let ops = 0;

  try {
    for (const rel of deletedRelPaths) {
      if (!rel || isRollbackStoreRel(rel)) continue;
      const lowerPath = resolve(canonicalLower, rel);
      if (!isWithin(canonicalLower, lowerPath, false)) continue;
      const upperPath = resolve(upperDir, rel);
      let upperExists = false;
      try {
        const ust = lstatSync(upperPath);
        upperExists = !(ust.isCharacterDevice() && ust.rdev === 0);
      } catch {}
      if (upperExists) continue;
      deleteLowerPath(lowerPath, blobRoot, changes, blobOptions);
      touched.add(lowerPath);
      if ((ops += 1) % ASYNC_YIELD_BATCH === 0) await yieldEventLoop();
    }

    const walkUpper = async (curUpper: string, curRel: string): Promise<void> => {
      for (const name of readdirSync(curUpper)) {
        const rel = curRel ? join(curRel, name) : name;
        if (isRollbackStoreRel(rel)) continue;
        const upperPath = join(curUpper, name);
        const lowerPath = resolve(canonicalLower, rel);
        if (!isWithin(canonicalLower, lowerPath, false)) continue;

        const ust = lstatSync(upperPath);
        if (ust.isDirectory()) {
          const dirMode = ust.mode & 0o777;
          if ((dirMode & 0o700) !== 0o700) chmodSync(upperPath, dirMode | 0o700);
          let lst: Stats | undefined;
          try { lst = lstatSync(lowerPath); } catch {}
          if (lst && !lst.isDirectory()) {
            deleteLowerPath(lowerPath, blobRoot, changes, blobOptions);
            lst = undefined;
          }
          const created = !lst;
          const origLowerMode = lst ? (lst.mode & 0o777) : undefined;
          if (created) {
            mkdirSync(lowerPath, { recursive: true, mode: dirMode | 0o700 });
            createdDirs.add(lowerPath);
          } else if (origLowerMode !== undefined && (origLowerMode & 0o700) !== 0o700) {
            chmodSync(lowerPath, origLowerMode | 0o700);
          }
          try {
            await walkUpper(upperPath, rel);
          } finally {
            if (created && (dirMode & 0o700) !== 0o700) {
              chmodSync(lowerPath, dirMode);
            } else if (!created && origLowerMode !== undefined && dirMode !== origLowerMode) {
              chmodSync(lowerPath, dirMode);
            } else if (!created && origLowerMode !== undefined && (origLowerMode & 0o700) !== 0o700) {
              chmodSync(lowerPath, origLowerMode);
            }
          }
          continue;
        }
        commitUpperLeaf(upperPath, lowerPath, ust, blobRoot, changes, touched, blobOptions, useFsync);
        if ((ops += 1) % ASYNC_YIELD_BATCH === 0) await yieldEventLoop();
      }
    };

    if (existsSync(upperDir)) await walkUpper(upperDir, "");
  } catch (error) {
    rollbackPartialOverlayCommit(changes, createdDirs, blobRoot);
    throw error;
  }

  return {
    changes: [...changes.values()],
    touchedPaths: [...touched],
    createdDirs: [...createdDirs],
  };
}
