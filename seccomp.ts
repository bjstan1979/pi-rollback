/**
 * Kernel-level Pre-Write Copy-on-Write (`seccomp-unotify`) unified bash engine for pi-rollback.
 *
 * Wraps the entire bash process tree in `native/pi-rb-cow` (Linux `SECCOMP_RET_USER_NOTIF`):
 * - Read-only syscalls execute at 100% native kernel speed with zero traps.
 * - Every mutating filesystem syscall anywhere on the host (`cwd`, sibling repos,
 *   `~/.config`, `/mnt/pi-data`, `/tmp`, WSL `/mnt/c`, even `sudo` children in
 *   privileged mode) is intercepted BEFORE disk modification and snapshotted once
 *   per path into content-addressed `blobs/`.
 * - Network mounts (NFS / SMB / CIFS / Ceph / FUSE sshfs/rclone) are detected via
 *   kernel `statfs(2)` and skipped with zero network readback + explicit gap record.
 * - Single files exceeding `PI_ROLLBACK_MAX_FILE_BYTES` (default 256 MiB) are skipped
 *   individually with an explicit gap record while other files in the same command
 *   remain 100% protected.
 * - Bulk commands exceeding `maxFiles` (default 50000) or `maxBytes` (default 2 GiB)
 *   trip an instant bypass fuse + explicit `bulk-cap` gap record.
 * - Aborted/timed-out commands automatically revert all captured pre-write states.
 */
import { createHash, randomUUID } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  captureFileState,
  defaultAgentDir,
  defaultBlobRoot,
  defaultSnapshotRoot,
  expandHomePrefix,
  removeEmptyDirSafe,
  restoreFileState,
  sameFileState,
  type FileState,
} from "./journal.js";
import { DEFAULT_MAX_OVERLAY_BYTES, DEFAULT_MAX_OVERLAY_FILES, type OverlayFileChange, type OverlaySkippedBulk } from "./overlay.js";
import type { RollbackGapRecord } from "./types.js";

export const DEFAULT_MAX_FILE_BYTES = 256 * 1024 * 1024; // 256 MiB per file
export const DEFAULT_BACKGROUND_DRAIN_MS = 3_000;

const SAFE_SUDO_PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const ASYNC_YIELD_BATCH = 32;

export type SeccompMode = "privileged" | "unprivileged";
export type SeccompBackend = "unotify" | "trace";

export type SeccompProbeReason =
  | "ok"
  | "non-linux"
  | "unsupported-arch"
  | "source-missing"
  | "compile-failed"
  | "seccomp-unavailable";

export interface SeccompProbeResult {
  supported: boolean;
  mode?: SeccompMode;
  backend?: SeccompBackend;
  binaryPath?: string;
  reason: SeccompProbeReason;
  detail?: string;
}

export interface SeccompGapInfo {
  reason: RollbackGapRecord["reason"];
  detail: string;
}

export interface SeccompExecOptions {
  onData: (data: Buffer) => void;
  backgroundDrainMs?: number;
  signal?: AbortSignal;
  timeout?: number;
  env?: NodeJS.ProcessEnv;
  shellPath?: string;
  blobRoot?: string;
  maxFileBytes?: number;
  maxFiles?: number;
  maxBytes?: number;
  ignorePaths?: readonly string[];
  binaryPath?: string;
  mode?: SeccompMode;
  backend?: SeccompBackend;
}

export interface SeccompExecResult {
  exitCode: number | null;
  backgroundCleanup?: boolean;
  aborted: boolean;
  timedOut: boolean;
  changes: OverlayFileChange[];
  createdDirs: string[];
  touchedPaths: string[];
  gaps: SeccompGapInfo[];
  skippedBulk?: OverlaySkippedBulk;
}

interface RawCowReportEntry {
  path: string;
  before: FileState;
  after?: FileState;
  afterSkipped?: boolean;
}

interface RawCowReport {
  version: number;
  backgroundCleanup?: boolean;
  entries?: RawCowReportEntry[];
  createdDirs?: string[];
  gaps?: Array<{ reason?: string; detail?: string }>;
  skippedBulk?: OverlaySkippedBulk;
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

function readSettingsRecord(settingsPath: string): Record<string, unknown> {
  if (!existsSync(settingsPath)) return {};
  try {
    const parsed = JSON.parse(readFileSync(settingsPath, "utf8").replace(/^\uFEFF/, ""));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    return {};
  }
}

function parseBoolFlag(raw: unknown): boolean | undefined {
  if (typeof raw === "boolean") return raw;
  if (typeof raw === "number") return raw !== 0;
  if (typeof raw === "string") {
    const v = raw.trim().toLowerCase();
    if (v === "1" || v === "true" || v === "yes" || v === "on") return true;
    if (v === "0" || v === "false" || v === "no" || v === "off") return false;
  }
  return undefined;
}

function parseNonNegativeInt(raw: unknown): number | undefined {
  if (typeof raw === "number" && Number.isSafeInteger(raw) && raw >= 0) return raw;
  if (typeof raw === "string" && /^\d+$/.test(raw.trim())) {
    const n = Number(raw.trim());
    if (Number.isSafeInteger(n) && n >= 0) return n;
  }
  return undefined;
}

export function parseSeccompEnabled(
  settingsPath: string,
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  const fromEnv = parseBoolFlag(env.PI_ROLLBACK_SECCOMP_BASH);
  if (fromEnv !== undefined) return fromEnv;
  const settings = readSettingsRecord(settingsPath);
  const fromSettings = parseBoolFlag(settings.PI_ROLLBACK_SECCOMP_BASH);
  if (fromSettings !== undefined) return fromSettings;
  return process.platform === "linux";
}

function validDrainMs(raw: unknown): number | undefined {
  const value = parseNonNegativeInt(raw);
  return value !== undefined && value <= 60_000 ? value : undefined;
}

export function parseBackgroundDrainMs(
  settingsPath: string,
  env: NodeJS.ProcessEnv = process.env,
): number {
  return validDrainMs(env.PI_ROLLBACK_BACKGROUND_DRAIN_MS)
    ?? validDrainMs(readSettingsRecord(settingsPath).PI_ROLLBACK_BACKGROUND_DRAIN_MS)
    ?? DEFAULT_BACKGROUND_DRAIN_MS;
}

export function parseMaxFileBytes(
  settingsPath: string,
  env: NodeJS.ProcessEnv = process.env,
): number {
  const fromEnv = parseNonNegativeInt(env.PI_ROLLBACK_MAX_FILE_BYTES);
  if (fromEnv !== undefined) return fromEnv;
  const settings = readSettingsRecord(settingsPath);
  const fromSettings = parseNonNegativeInt(settings.PI_ROLLBACK_MAX_FILE_BYTES);
  if (fromSettings !== undefined) return fromSettings;
  return DEFAULT_MAX_FILE_BYTES;
}

export function parseIgnorePaths(
  settingsPath: string,
  env: NodeJS.ProcessEnv = process.env,
): string[] {
  let raw: unknown = env.PI_ROLLBACK_IGNORE_PATHS;
  if (raw === undefined) {
    raw = readSettingsRecord(settingsPath).PI_ROLLBACK_IGNORE_PATHS;
  }
  let items: string[] = [];
  if (Array.isArray(raw)) {
    items = raw.filter((v): v is string => typeof v === "string");
  } else if (typeof raw === "string") {
    items = raw.split(/[:,\n]+/);
  }
  const result = new Set<string>();
  for (const item of items) {
    const trimmed = item.trim();
    if (!trimmed) continue;
    const expanded = expandHomePrefix(trimmed);
    if (!isAbsolute(expanded)) continue;
    result.add(resolve(expanded));
  }
  return [...result];
}

export function defaultSeccompIgnorePaths(extraIgnores: readonly string[] = []): string[] {
  const home = homedir();
  const agentDir = defaultAgentDir();
  const list = [
    "/proc",
    "/sys",
    "/dev",
    "/run",
    defaultSnapshotRoot(),
    join(agentDir, "sessions"),
    join(home, ".cache"),
    join(home, ".npm"),
    join(home, ".bun", "install", "cache"),
    join(home, ".cargo", "registry"),
    join(home, ".pip"),
    join(home, ".local", "share", "zoxide"),
    join(home, ".bash_history"),
    join(home, ".zsh_history"),
    join(home, ".python_history"),
    join(home, ".lesshst"),
    join(home, ".viminfo"),
    join(home, ".node_repl_history"),
    ...extraIgnores,
  ];
  return [...new Set(list.map((p) => resolve(p)))];
}

function nativeSourceFiles(): string[] {
  const dir = join(dirname(fileURLToPath(import.meta.url)), "native");
  return [
    join(dir, "pi-rb-cow.c"),
    join(dir, "pi-rb-pack.h"),
    join(dir, "pi-rb-daemon.h"),
    join(dir, "pi-rb-blake3.h"),
    join(dir, "pi-rb-lz4.h"),
  ];
}

function sourcePath(): string {
  return nativeSourceFiles()[0]!;
}

function formatByteSize(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${Math.round(bytes / (1024 * 1024))} MiB`;
  if (bytes >= 1024) return `${Math.round(bytes / 1024)} KiB`;
  return `${bytes} B`;
}

/**
 * Compile (once per source content hash + CPU arch) and cache the native `pi-rb-cow` helper binary.
 */
export function ensureSeccompHelperBinary(
  cacheDir = join(defaultSnapshotRoot(), "bin"),
): { ok: true; binaryPath: string } | { ok: false; reason: SeccompProbeReason; detail: string } {
  if (process.platform !== "linux") {
    return { ok: false, reason: "non-linux", detail: `platform=${process.platform}` };
  }
  if (process.arch !== "x64" && process.arch !== "arm64") {
    return { ok: false, reason: "unsupported-arch", detail: `arch=${process.arch}` };
  }
  const src = sourcePath();
  if (!existsSync(src)) {
    return { ok: false, reason: "source-missing", detail: `missing ${src}` };
  }
  const hasher = createHash("sha256");
  for (const file of nativeSourceFiles()) {
    if (existsSync(file)) hasher.update(file).update("\0").update(readFileSync(file));
  }
  const srcHash = hasher.digest("hex").slice(0, 16);
  const binName = `pi-rb-cow-${process.arch}-${srcHash}`;
  const dest = join(cacheDir, binName);
  if (existsSync(dest)) {
    return { ok: true, binaryPath: dest };
  }
  mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
  const tmpOut = join(cacheDir, `.${binName}.${process.pid}.${randomUUID()}`);
  const compiler = spawnSync("gcc", ["-O3", "-pthread", "-Wall", "-Wextra", src, "-o", tmpOut, "-ldl"], {
    encoding: "utf8",
    timeout: 30_000,
  });
  if (compiler.error || compiler.status !== 0) {
    try { rmSync(tmpOut, { force: true }); } catch {}
    const detail = compiler.error
      ? compiler.error.message
      : (compiler.stderr?.trim() || `gcc exited ${compiler.status}`);
    return { ok: false, reason: "compile-failed", detail };
  }
  try {
    chmodSync(tmpOut, 0o755);
    renameSync(tmpOut, dest);
  } catch (error) {
    try { rmSync(tmpOut, { force: true }); } catch {}
    if (existsSync(dest)) return { ok: true, binaryPath: dest };
    return { ok: false, reason: "compile-failed", detail: String(error) };
  }
  return { ok: true, binaryPath: dest };
}

function parseProbeBackend(stdout: string | null | undefined): SeccompBackend | undefined {
  const m = /PI_RB_COW_OK(?:\s+(unotify|trace))?/.exec(stdout ?? "");
  if (!m) return undefined;
  return (m[1] as SeccompBackend | undefined) ?? "unotify";
}

export function formatSeccompEngineStatus(probe: SeccompProbeResult | undefined): string {
  const backend = probe?.backend ?? "auto";
  const mode = probe?.mode ?? "auto";
  if (mode === "unprivileged") {
    return `seccomp-cow (${backend}/unprivileged; no_new_privs: inner sudo/setuid disabled without outer passwordless sudo)`;
  }
  return `seccomp-cow (${backend}/${mode})`;
}

let cachedProbe: SeccompProbeResult | undefined;

export function probeSeccompSupport(force = false, cacheDir?: string): SeccompProbeResult {
  if (!force && cachedProbe && !cacheDir) return cachedProbe;
  const built = ensureSeccompHelperBinary(cacheDir);
  if (!built.ok) {
    const res: SeccompProbeResult = { supported: false, reason: built.reason, detail: built.detail };
    if (!cacheDir) cachedProbe = res;
    return res;
  }

  const uid = process.getuid?.();
  if (uid === 0) {
    const p = spawnSync(built.binaryPath, ["--probe"], { encoding: "utf8", timeout: 5_000 });
    const backend = p.status === 0 ? parseProbeBackend(p.stdout) : undefined;
    if (backend) {
      const res: SeccompProbeResult = { supported: true, mode: "privileged", backend, binaryPath: built.binaryPath, reason: "ok" };
      if (!cacheDir) cachedProbe = res;
      return res;
    }
  } else {
    // Prefer privileged mode via passwordless sudo -n so `sudo` inside bash continues working natively.
    const priv = spawnSync("sudo", ["-n", built.binaryPath, "--probe"], {
      encoding: "utf8",
      env: safeSudoEnv(),
      timeout: 5_000,
    });
    const privBackend = priv.status === 0 ? parseProbeBackend(priv.stdout) : undefined;
    if (privBackend) {
      const res: SeccompProbeResult = { supported: true, mode: "privileged", backend: privBackend, binaryPath: built.binaryPath, reason: "ok" };
      if (!cacheDir) cachedProbe = res;
      return res;
    }
    const unpriv = spawnSync(built.binaryPath, ["--probe"], { encoding: "utf8", timeout: 5_000 });
    const unprivBackend = unpriv.status === 0 ? parseProbeBackend(unpriv.stdout) : undefined;
    if (unprivBackend) {
      const res: SeccompProbeResult = { supported: true, mode: "unprivileged", backend: unprivBackend, binaryPath: built.binaryPath, reason: "ok" };
      if (!cacheDir) cachedProbe = res;
      return res;
    }
    const detail = (unpriv.stderr || priv.stderr || `exit=${unpriv.status}`).trim();
    const res: SeccompProbeResult = { supported: false, reason: "seccomp-unavailable", detail };
    if (!cacheDir) cachedProbe = res;
    return res;
  }

  const res: SeccompProbeResult = { supported: false, reason: "seccomp-unavailable", detail: "probe failed" };
  if (!cacheDir) cachedProbe = res;
  return res;
}

function serializeEnvNul(env: NodeJS.ProcessEnv): Buffer {
  const chunks: Buffer[] = [];
  for (const [key, val] of Object.entries(env)) {
    if (val === undefined || key === "BASH_ENV") continue;
    chunks.push(Buffer.from(`${key}=${val}\0`, "utf8"));
  }
  return Buffer.concat(chunks);
}

function yieldEventLoop(): Promise<void> {
  return new Promise((r) => setImmediate(r));
}

function normalizeGapReason(raw: string | undefined): RollbackGapRecord["reason"] {
  if (raw === "bulk-cap" || raw === "network-mount" || raw === "large-file" || raw === "disabled" || raw === "tracee-read-denied") {
    return raw;
  }
  return "bulk-cap";
}

function parseReportFile(reportPath: string): RawCowReport | undefined {
  if (!existsSync(reportPath)) return undefined;
  try {
    const parsed = JSON.parse(readFileSync(reportPath, "utf8")) as RawCowReport;
    if (parsed && parsed.version === 1) return parsed;
  } catch {}
  return undefined;
}

/**
 * Revert every captured `before` state in reverse order when a command is aborted or times out,
 * delivering transactional zero-dirty-write semantics across the entire filesystem.
 */
function revertAbortedCowReport(report: RawCowReport | undefined, blobRoot: string): void {
  if (!report) return;
  const entries = report.entries ?? [];
  for (let i = entries.length - 1; i >= 0; i -= 1) {
    const entry = entries[i]!;
    try {
      restoreFileState(entry.path, entry.before, blobRoot, { fsync: false });
    } catch {}
  }
  const dirs = [...new Set(report.createdDirs ?? [])].sort((a, b) => b.length - a.length);
  for (const dir of dirs) {
    removeEmptyDirSafe(dir);
  }
}

/**
 * Finalize a completed `pi-rb-cow` report into exact `before`/`after` FileState diffs,
 * filtering out transient no-ops (e.g. temp files created and deleted within the same command)
 * and enforcing the single-file `after` size cap so huge newly-created files never bloat `blobs/`.
 */
export async function finalizeSeccompReport(
  report: RawCowReport | undefined,
  blobRoot: string,
  maxFileBytes: number,
): Promise<{
  changes: OverlayFileChange[];
  createdDirs: string[];
  touchedPaths: string[];
  gaps: SeccompGapInfo[];
  skippedBulk?: OverlaySkippedBulk;
}> {
  if (!report) {
    return { changes: [], createdDirs: [], touchedPaths: [], gaps: [] };
  }
  const rawEntries = report.entries ?? [];
  const useFsync = false;
  const changes: OverlayFileChange[] = [];
  const touchedPaths: string[] = [];
  const gapDedup = new Set<string>();
  const gaps: SeccompGapInfo[] = [];

  const pushGap = (reason: RollbackGapRecord["reason"], detail: string): void => {
    const key = `${reason}:${detail}`;
    if (gapDedup.has(key)) return;
    gapDedup.add(key);
    gaps.push({ reason, detail });
  };

  for (const g of report.gaps ?? []) {
    if (g?.detail) pushGap(normalizeGapReason(g.reason), g.detail);
  }

  for (let i = 0; i < rawEntries.length; i += 1) {
    const entry = rawEntries[i]!;
    touchedPaths.push(entry.path);
    if (entry.afterSkipped) continue;
    let after: FileState;
    if (entry.after !== undefined) {
      after = entry.after;
    } else {
      let st: ReturnType<typeof lstatSync> | undefined;
      try {
        st = lstatSync(entry.path, { throwIfNoEntry: false });
      } catch {}
      if (st && !st.isFile() && !st.isSymbolicLink()) {
        // Path is now a directory/fifo/socket; skip silently.
        continue;
      }
      if (st && st.isFile() && maxFileBytes > 0 && st.size > maxFileBytes) {
        pushGap("large-file", `large file >${formatByteSize(maxFileBytes)} (${basename(entry.path)})`);
        continue;
      }
      try {
        after = captureFileState(entry.path, blobRoot, { fsync: useFsync });
      } catch {
        continue;
      }
    }
    if (!sameFileState(entry.before, after)) {
      changes.push({ path: entry.path, before: entry.before, after });
    }
    if ((i + 1) % ASYNC_YIELD_BATCH === 0) await yieldEventLoop();
  }

  const createdDirs: string[] = [];
  for (const dir of [...new Set(report.createdDirs ?? [])]) {
    let dst: ReturnType<typeof lstatSync> | undefined;
    try {
      dst = lstatSync(dir, { throwIfNoEntry: false });
    } catch {}
    if (dst && dst.isDirectory() && !dst.isSymbolicLink()) {
      createdDirs.push(dir);
    }
  }

  return {
    changes,
    createdDirs,
    touchedPaths,
    gaps,
    ...(report.skippedBulk ? { skippedBulk: report.skippedBulk } : {}),
  };
}

/**
 * Execute a bash command under `pi-rb-cow` (`seccomp-unotify` Pre-Write COW).
 */
export async function execWithSeccompCow(
  command: string,
  cwd: string,
  options: SeccompExecOptions,
): Promise<SeccompExecResult> {
  const probe = options.binaryPath && options.mode
    ? { supported: true, binaryPath: options.binaryPath, mode: options.mode, backend: options.backend, reason: "ok" as const }
    : probeSeccompSupport();
  if (!probe.supported || !probe.binaryPath || !probe.mode) {
    throw new Error(`seccomp-unotify unavailable: ${probe.reason}${probe.detail ? ` (${probe.detail})` : ""}`);
  }

  const blobRoot = options.blobRoot ?? defaultBlobRoot();
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_OVERLAY_FILES;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_OVERLAY_BYTES;
  const shellPath = options.shellPath ?? "/bin/bash";

  const stageDir = mkdtempSync(join(tmpdir(), "pi-rb-cow-"));
  const reportPath = join(stageDir, "report.json");
  const envPath = join(stageDir, "env.nul");

  const usePrivilegedSudo = probe.mode === "privileged" && process.getuid?.() !== 0;
  const mergedEnv: NodeJS.ProcessEnv = { ...process.env, ...(options.env ?? {}) };
  delete mergedEnv.BASH_ENV;

  const cowArgs: string[] = [
    "--backend", probe.backend ?? "auto",
    "--background-drain-ms", String(validDrainMs(options.backgroundDrainMs) ?? DEFAULT_BACKGROUND_DRAIN_MS),
    "--blob-root", blobRoot,
    "--report", reportPath,
    "--max-file-bytes", String(maxFileBytes),
    "--max-files", String(maxFiles),
    "--max-bytes", String(maxBytes),
    "--cwd", resolve(cwd),
  ];

  if (usePrivilegedSudo) {
    const uid = process.getuid?.();
    const gid = process.getgid?.();
    if (uid === undefined || gid === undefined) {
      rmSync(stageDir, { recursive: true, force: true });
      throw new Error("Cannot determine host uid/gid for privileged seccomp mode");
    }
    writeFileSync(envPath, serializeEnvNul(mergedEnv), { mode: 0o600 });
    cowArgs.push("--env-file", envPath, "--drop-uid", String(uid), "--drop-gid", String(gid));
  }

  const ignores = defaultSeccompIgnorePaths([
    ...(options.ignorePaths ?? []),
    stageDir,
  ]);
  for (const ig of ignores) cowArgs.push("--ignore", ig);

  cowArgs.push("--", shellPath, "-c", command);

  let aborted = false;
  let timedOut = false;

  try {
    const exitCode = await new Promise<number | null>((resolveExit, rejectExit) => {
      const child = usePrivilegedSudo
        ? spawn("sudo", ["-n", probe.binaryPath!, ...cowArgs], {
            cwd,
            env: safeSudoEnv(),
            detached: true,
            stdio: ["ignore", "pipe", "pipe"],
          })
        : spawn(probe.binaryPath!, cowArgs, {
            cwd,
            env: mergedEnv,
            detached: true,
            stdio: ["ignore", "pipe", "pipe"],
          });

      child.stdout.on("data", (chunk: Buffer) => options.onData(chunk));
      child.stderr.on("data", (chunk: Buffer) => options.onData(chunk));

      let killTimer: ReturnType<typeof setTimeout> | undefined;
      let timeoutTimer: ReturnType<typeof setTimeout> | undefined;

      const sendSignal = (sig: "SIGTERM" | "SIGKILL"): void => {
        if (child.pid === undefined) return;
        if (usePrivilegedSudo) {
          const sigArg = sig === "SIGTERM" ? "-TERM" : "-KILL";
          try {
            const killer = spawn("sudo", ["-n", "kill", sigArg, "--", `-${child.pid}`], {
              stdio: "ignore",
              env: safeSudoEnv(),
            });
            killer.on("error", () => {});
            killer.unref();
          } catch {}
          return;
        }
        try {
          process.kill(-child.pid, sig);
        } catch {
          try { child.kill(sig); } catch {}
        }
      };

      const terminate = (): void => {
        sendSignal("SIGTERM");
        if (killTimer) clearTimeout(killTimer);
        killTimer = setTimeout(() => {
          sendSignal("SIGKILL");
        }, 1500);
        killTimer.unref?.();
      };

      const onAbort = (): void => {
        aborted = true;
        terminate();
      };

      if (options.signal) {
        if (options.signal.aborted) {
          onAbort();
        } else {
          options.signal.addEventListener("abort", onAbort, { once: true });
        }
      }

      if (options.timeout && options.timeout > 0) {
        timeoutTimer = setTimeout(() => {
          timedOut = true;
          terminate();
        }, options.timeout * 1000);
        timeoutTimer.unref?.();
      }

      const cleanupListeners = (): void => {
        if (timeoutTimer) clearTimeout(timeoutTimer);
        if (killTimer) clearTimeout(killTimer);
        options.signal?.removeEventListener("abort", onAbort);
      };

      child.on("error", (err) => {
        cleanupListeners();
        rejectExit(err);
      });

      child.on("close", (code) => {
        cleanupListeners();
        resolveExit(code);
      });
    });

    const report = parseReportFile(reportPath);
    if (aborted || timedOut) {
      revertAbortedCowReport(report, blobRoot);
      return {
        exitCode,
        aborted,
        timedOut,
        changes: [],
        createdDirs: [],
        touchedPaths: [],
        gaps: [],
      };
    }

    const finalized = await finalizeSeccompReport(report, blobRoot, maxFileBytes);
    return {
      exitCode,
      aborted,
      timedOut,
      backgroundCleanup: report?.backgroundCleanup === true,
      ...finalized,
    };
  } finally {
    try {
      rmSync(stageDir, { recursive: true, force: true });
    } catch {}
  }
}
