import { existsSync, readFileSync, realpathSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, dirname, isAbsolute, join, resolve } from "node:path";
import { getAgentDir, type ExtensionAPI } from "@earendil-works/pi-coding-agent";
import {
  defaultSnapshotRoot,
  expandHomePrefix,
  isCanonicalWithinPath,
  isUnsafeRootContainer,
  isWithin,
} from "./journal.js";

/**
 * Directory git can use as cwd. One `dirname` is not enough for
 * `mkdir -p /proj/newdir/sub && > /proj/newdir/sub/out.txt`: the parent still
 * does not exist, and `posix_spawn` ENOENT aborts the whole preflight before
 * `ctx.cwd` is snapshotted. Walk up to the nearest existing directory.
 */
function rootDirectory(path: string): string {
  let current = path;
  for (;;) {
    if (existsSync(current)) return statSync(current).isDirectory() ? current : dirname(current);
    const parent = dirname(current);
    if (parent === current) return current;
    current = parent;
  }
}

export async function projectRoot(pi: ExtensionAPI, path: string): Promise<string> {
  const directory = rootDirectory(path);
  const result = await pi.exec("git", ["-C", directory, "rev-parse", "--show-toplevel"], { cwd: directory, timeout: 5_000 });
  if (result.code === 0 && result.stdout.trim()) return result.stdout.trim();
  if (existsSync(path) && statSync(path).isDirectory()) return path;
  // The walk above only exists so `git -C` has a real cwd. If that ancestor is
  // not a git toplevel, snapshotting it would cover /tmp or another tree far
  // broader than `mkdir -p a/b`. Keep the immediate parent and let addRoot skip
  // it when it does not exist yet.
  return dirname(path);
}

export function canonicalizePath(path: string): string {
  const absolute = resolve(path);
  return existsSync(absolute) ? realpathSync(absolute) : absolute;
}

/**
 * Hard-forbidden snapshot roots. These can NEVER be opted in via
 * PI_ROLLBACK_WORKSPACE_ROOTS: `/`, `$HOME` itself, system/mount containers,
 * and the Pi agent directory (which is full of nested git repos and snapshots).
 */
function isForbiddenSnapshotRoot(canonical: string, home: string): boolean {
  if (dirname(canonical) === canonical) return true;
  if (canonical === home) return true;
  if (isUnsafeRootContainer(canonical)) return true;
  const protectedDirs = new Set<string>([
    canonicalizePath(join(homedir(), ".pi", "agent")),
    canonicalizePath(defaultSnapshotRoot()),
  ]);
  try {
    const activeAgentDir = getAgentDir();
    if (activeAgentDir) protectedDirs.add(canonicalizePath(activeAgentDir));
  } catch {}
  if (process.env.PI_CODING_AGENT_DIR) {
    const expanded = expandHomePrefix(process.env.PI_CODING_AGENT_DIR);
    if (expanded && isAbsolute(expanded)) protectedDirs.add(canonicalizePath(expanded));
  }
  for (const dir of protectedDirs) {
    // Reject the agent/snapshot dir itself, any descendant inside it, AND any
    // ancestor that would swallow it (e.g. ~/.pi). Pure path check avoids ENOENT.
    if (isCanonicalWithinPath(dir, canonical) || isCanonicalWithinPath(canonical, dir)) return true;
  }
  return false;
}

export function parseWorkspaceRoots(raw: unknown): string[] {
  let items: string[] = [];
  if (Array.isArray(raw)) {
    items = raw.filter((v): v is string => typeof v === "string");
  } else if (typeof raw === "string") {
    items = raw.split(new RegExp(`[${delimiter === ";" ? ";," : ":,"}\\n]+`));
  } else {
    return [];
  }
  const home = canonicalizePath(homedir());
  const result = new Set<string>();
  for (const item of items) {
    const expanded = expandHomePrefix(item.trim());
    if (!expanded || !isAbsolute(expanded)) continue;
    const canonical = canonicalizePath(expanded);
    if (isForbiddenSnapshotRoot(canonical, home)) continue;
    result.add(canonical);
  }
  return [...result];
}

export function readWorkspaceRoots(settingsPath: string, env: NodeJS.ProcessEnv = process.env): string[] {
  if (env.PI_ROLLBACK_WORKSPACE_ROOTS !== undefined) {
    return parseWorkspaceRoots(env.PI_ROLLBACK_WORKSPACE_ROOTS);
  }
  if (!existsSync(settingsPath)) return [];
  try {
    const parsed: unknown = JSON.parse(readFileSync(settingsPath, "utf8").replace(/^\uFEFF/, ""));
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return [];
    return parseWorkspaceRoots((parsed as Record<string, unknown>).PI_ROLLBACK_WORKSPACE_ROOTS);
  } catch {
    return [];
  }
}

/**
 * Roots a shell tree snapshot must never cover (`git add --all` of / or ~).
 * Paths strictly under $HOME are rejected by default, unless explicitly covered
 * by a declared clean workspace root in PI_ROLLBACK_WORKSPACE_ROOTS.
 */
export function unsafeSnapshotRoot(root: string, workspaceRoots: readonly string[] = []): boolean {
  const absolute = canonicalizePath(root);
  const home = canonicalizePath(homedir());
  // agentDir and the other forbidden roots stay unsafe even if (incorrectly)
  // handed in through workspaceRoots, so a misconfiguration can never
  // re-enable a full `git add --all` of the home/agent tree.
  if (isForbiddenSnapshotRoot(absolute, home)) return true;
  if (isWithin(home, absolute)) {
    return !workspaceRoots.some((allowed) => {
      const canonical = canonicalizePath(allowed);
      if (isForbiddenSnapshotRoot(canonical, home)) return false;
      if (!existsSync(canonical)) return false;
      return isWithin(canonical, absolute);
    });
  }
  return false;
}

export function addRoot(roots: Set<string>, root: string, workspaceRoots: readonly string[] = []): void {
  const absolute = resolve(root);
  if (!existsSync(absolute) || unsafeSnapshotRoot(absolute, workspaceRoots)) return;
  for (const existing of roots) if (isWithin(existing, absolute)) return;
  for (const existing of [...roots]) if (isWithin(absolute, existing)) roots.delete(existing);
  roots.add(absolute);
}
