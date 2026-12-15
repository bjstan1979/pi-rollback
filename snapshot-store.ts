import { createHash } from "node:crypto";
import { existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { defaultSnapshotRoot } from "./journal.js";
import { acquireDirectoryLock, releaseDirectoryLock, touchActivity, type ProcessLockHandle } from "./prune.js";

const CHECKOUT_BATCH = 200;
const GIT_LOCK_RETRY_MS = 25;
const GIT_LOCK_TIMEOUT_MS = 15_000;
const storeQueues = new Map<string, Promise<void>>();

export function safeHash(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 24);
}

export function snapshotDir(cwd: string, storeBase = defaultSnapshotRoot()): string {
  return join(storeBase, safeHash(cwd));
}

export function sessionStore(sessionId: string, layoutRoot = defaultSnapshotRoot()): string {
  return join(layoutRoot, "sessions", safeHash(sessionId));
}

export function withStoreLock<T>(storeBase: string, fn: () => Promise<T>): Promise<T> {
  const prev = storeQueues.get(storeBase) ?? Promise.resolve();
  let release: () => void;
  const barrier = new Promise<void>((r) => { release = r; });
  storeQueues.set(storeBase, barrier);

  return prev
    .catch(() => {})
    .then(fn)
    .finally(() => {
      release();
      if (storeQueues.get(storeBase) === barrier) {
        storeQueues.delete(storeBase);
      }
    });
}

async function acquireGitStoreLock(gitDir: string): Promise<ProcessLockHandle> {
  mkdirSync(gitDir, { recursive: true, mode: 0o700 });
  const lockPath = join(gitDir, ".snapshot-lock");
  const deadline = Date.now() + GIT_LOCK_TIMEOUT_MS;
  for (;;) {
    const handle = acquireDirectoryLock(lockPath, {}, "Rollback git store lock");
    if (handle) return handle;
    if (Date.now() >= deadline) {
      throw new Error(`Timed out waiting for rollback git store lock: ${lockPath}`);
    }
    await new Promise((r) => setTimeout(r, GIT_LOCK_RETRY_MS));
  }
}

async function git(pi: ExtensionAPI, cwd: string, args: string[], trim = true): Promise<string> {
  const result = await pi.exec("git", args, { cwd, timeout: 30_000 });
  if (result.code !== 0) throw new Error(result.stderr.trim() || `git ${args[0]} failed`);
  return trim ? result.stdout.trim() : result.stdout;
}

export function nestedStorePaths(root: string, gitDir: string, extraStores: readonly string[] = []): string[] {
  const candidates = [
    gitDir,
    dirname(gitDir),
    dirname(dirname(gitDir)),
    defaultSnapshotRoot(),
    ...extraStores,
  ];
  return [...new Set(
    candidates
      .map((candidate) => relative(root, candidate))
      .filter((path) => path && path !== ".." && !path.startsWith(`..${sep}`) && !isAbsolute(path))
      .map((path) => path.split(sep).join("/")),
  )];
}

/** Validate raw `git ls-files -z` output, without trimming literal file names. */
export function validateStagedPaths(
  output: string,
  root: string,
  gitDir: string,
  extraStores: readonly string[] = [],
): void {
  if (output && !output.endsWith("\0")) throw new Error("Snapshot refused: malformed staged-path listing (expected NUL termination)");
  const stores = nestedStorePaths(root, gitDir, extraStores);
  for (const path of output ? output.slice(0, -1).split("\0") : []) {
    if (!path || path.startsWith("/") || path.split("/").some((part) => part === ".." || part === ".")) {
      throw new Error(`Snapshot refused: invalid staged path ${JSON.stringify(path)}`);
    }
    if (/(?:^|\/)\.pi\/(?:\.rollback-snapshots|agent\/rollback-snapshots)(?:\/|$)/.test(path)
      || stores.some((store) => path === store || path.startsWith(`${store}/`))) {
      throw new Error(`Snapshot refused: staged rollback snapshot store path ${JSON.stringify(path)}; no snapshot ref was created`);
    }
  }
}

function excludeNestedStore(root: string, gitDir: string, extraStores: readonly string[] = []): void {
  const exclusions = ["**/.pi/.rollback-snapshots/", "**/.pi/agent/rollback-snapshots/",
    // Gitignore patterns are not literal paths: quote metacharacters and spaces.
    ...nestedStorePaths(root, gitDir, extraStores).map((path) => `/${path.replace(/[\\*?\[\]!# ]/g, "\\$&")}/`)];
  const unique = [...new Set(exclusions)];
  mkdirSync(join(gitDir, "info"), { recursive: true, mode: 0o700 });
  writeFileSync(join(gitDir, "info", "exclude"), `${unique.join("\n")}\n`, { mode: 0o600 });
}

async function stageSnapshot(pi: ExtensionAPI, cwd: string, gitDir: string, extraStores: readonly string[] = []): Promise<void> {
  // Only reached while holding both in-process store queue and cross-process .snapshot-lock,
  // so any pre-existing index.lock belonged to an exited/crashed holder.
  try {
    rmSync(join(gitDir, "index.lock"), { force: true });
  } catch {}
  // Preserve .git/index stat cache across captures, but reset if a dirty pre-existing
  // index already tracked reserved rollback-store paths.
  try {
    const existing = await git(pi, cwd, ["--git-dir", gitDir, "ls-files", "-z"], false);
    if (existing) validateStagedPaths(existing, cwd, gitDir, extraStores);
  } catch {
    await git(pi, cwd, ["--git-dir", gitDir, "read-tree", "--empty"]);
  }
  const result = await pi.exec("git", ["--git-dir", gitDir, "--work-tree", cwd, "add", "--all", "--ignore-errors", "--", "."], { cwd, timeout: 30_000 });
  if (result.code !== 0 && result.code !== 1) throw new Error(result.stderr.trim() || "git add failed");
}

async function ensureGitStoreInitialized(pi: ExtensionAPI, cwd: string, gitDir: string): Promise<void> {
  if (!existsSync(gitDir) || !existsSync(join(gitDir, "HEAD"))) {
    mkdirSync(gitDir, { recursive: true, mode: 0o700 });
    await git(pi, cwd, ["--git-dir", gitDir, "--work-tree", cwd, "init"]);
  }
}

async function captureUnlocked(
  pi: ExtensionAPI,
  cwd: string,
  storeBase: string,
  extraStores: readonly string[] = [],
): Promise<string> {
  const gitDir = snapshotDir(cwd, storeBase);
  await ensureGitStoreInitialized(pi, cwd, gitDir);
  excludeNestedStore(cwd, gitDir, extraStores);
  await stageSnapshot(pi, cwd, gitDir, extraStores);
  validateStagedPaths(await git(pi, cwd, ["--git-dir", gitDir, "--work-tree", cwd, "ls-files", "-z"], false), cwd, gitDir, extraStores);
  const tree = await git(pi, cwd, ["--git-dir", gitDir, "write-tree"]);
  await git(pi, cwd, ["--git-dir", gitDir, "update-ref", `refs/pi-rollback/trees/${tree}`, tree]);
  touchActivity(/^[0-9a-f]{24}$/.test(storeBase.split(/[\\/]/).at(-1) ?? "") ? storeBase : gitDir);
  return tree;
}

export async function capture(
  pi: ExtensionAPI,
  cwd: string,
  storeBase = defaultSnapshotRoot(),
  extraStores: readonly string[] = [],
): Promise<string> {
  return withStoreLock(storeBase, async () => {
    const gitDir = snapshotDir(cwd, storeBase);
    const lock = await acquireGitStoreLock(gitDir);
    try {
      return await captureUnlocked(pi, cwd, storeBase, extraStores);
    } finally {
      releaseDirectoryLock(lock);
    }
  });
}

/**
 * Paths that differ between two snapshot trees, split by what restoring `target`
 * must do with them. One `diff --name-status` replaces the previous per-path
 * `ls-tree` probe (2 Git processes per changed file).
 */
async function changedPaths(
  pi: ExtensionAPI,
  cwd: string,
  target: string,
  from: string,
  storeBase: string,
): Promise<{ checkout: string[]; remove: string[] }> {
  const gitDir = snapshotDir(cwd, storeBase);
  const output = await git(pi, cwd, ["--literal-pathspecs", "--git-dir", gitDir, "diff", "--name-status", "-z", "--no-renames", target, from, "--", "."]);
  const fields = output.split("\0").filter(Boolean);
  const checkout: string[] = [];
  const remove: string[] = [];
  for (let index = 0; index + 1 < fields.length; index += 2) {
    const status = fields[index]!;
    const path = fields[index + 1]!;
    // diff <target> <from>: "A" exists only in the current tree → delete it;
    // anything else (M, D, T) must be checked out from the target tree.
    (status.startsWith("A") ? remove : checkout).push(path);
  }
  return { checkout, remove };
}

async function restoreTree(pi: ExtensionAPI, cwd: string, target: string, from: string, storeBase: string): Promise<number> {
  const { checkout, remove } = await changedPaths(pi, cwd, target, from, storeBase);
  const gitDir = snapshotDir(cwd, storeBase);
  for (const path of [...checkout, ...remove]) {
    const scoped = relative(cwd, resolve(cwd, path));
    if (scoped === ".." || scoped.startsWith(`..${sep}`) || isAbsolute(scoped)) throw new Error(`Snapshot path escapes workspace: ${path}`);
  }
  for (const path of remove) rmSync(resolve(cwd, path), { recursive: true, force: true });
  // --literal-pathspecs: file names containing `*`, `?`, `[` or a leading `:`
  // were previously interpreted as globs / pathspec magic by `git checkout`.
  for (let index = 0; index < checkout.length; index += CHECKOUT_BATCH) {
    await git(pi, cwd, ["--literal-pathspecs", "--git-dir", gitDir, "--work-tree", cwd, "checkout", target, "--", ...checkout.slice(index, index + CHECKOUT_BATCH)]);
  }
  await git(pi, cwd, ["--git-dir", gitDir, "read-tree", target]);
  return checkout.length + remove.length;
}

export async function restore(
  pi: ExtensionAPI,
  cwd: string,
  target: string,
  storeBase = defaultSnapshotRoot(),
  extraStores: readonly string[] = [],
): Promise<{ files: number; before: string }> {
  return withStoreLock(storeBase, async () => {
    const gitDir = snapshotDir(cwd, storeBase);
    const lock = await acquireGitStoreLock(gitDir);
    try {
      const current = await captureUnlocked(pi, cwd, storeBase, extraStores);
      try {
        return { files: await restoreTree(pi, cwd, target, current, storeBase), before: current };
      } catch (restoreError) {
        try {
          await restoreTree(pi, cwd, current, target, storeBase);
        } catch (recoveryError) {
          throw new AggregateError([restoreError, recoveryError], "Rollback failed and the original workspace state could not be restored");
        }
        throw restoreError;
      }
    } finally {
      releaseDirectoryLock(lock);
    }
  });
}
