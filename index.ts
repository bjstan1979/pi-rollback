import { existsSync, lstatSync, mkdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import * as piCodingAgent from "@earendil-works/pi-coding-agent";
import { getAgentDir, type BashOperations, type ExtensionAPI, type ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import {
  bashFileMutationHints,
  bashPathHints,
  canonicalMutationPath,
  captureFileState,
  clearFileStateCache,
  defaultBlobRoot,
  defaultSnapshotRoot,
  type FileState,
  isDestructiveCommand,
  isWithin,
  mutationPaths,
  readFileGuards,
  removeEmptyDirSafe,
  restoreFileState,
  sameFileState,
  seedStatMemo,
  storeBatchManifest,
  storeFileGuards,
  verifyBlobIntegrity,
  verifyRestoreFileState,
} from "./journal.js";
import {
  packCaptureBatchAsync,
  packPreflightAndRestoreAsync,
  packWatchDrainAsync,
  packWatchRegisterAsync,
  type RestoreOpInput,
} from "./native-store.js";
import {
  assertSafeLayoutRoot,
  createLease,
  parsePruneConfig,
  pruneSnapshots,
  readLastPruneAt,
  readPruneSettings,
  refreshLease,
  releaseLease,
  touchActivity,
  touchLastPruneAt,
  validCandidateRelative,
  type LeaseHandle,
  type PruneConfig,
  type PruneDependencies,
  type PruneMode,
  type PruneReport,
} from "./prune.js";
import {
  canUseOverlayForCwd,
  commitOverlayAsync,
  execInOverlay,
  parseOverlayBackend,
  parseOverlayEnabled,
  parseOverlayLimits,
  probeOverlaySupport,
  type OverlayBackendPreference,
} from "./overlay.js";
import {
  execWithSeccompCow,
  formatSeccompEngineStatus,
  parseBackgroundDrainMs,
  parseIgnorePaths,
  parseMaxFileBytes,
  parseSeccompEnabled,
  probeSeccompSupport,
} from "./seccomp.js";
import {
  CHECKPOINT_TYPE,
  CONTEXT_MESSAGE_TYPE,
  GAP_TYPE,
  GENERATED_LABEL,
  MUTATION_TYPE,
  REDO_TYPE,
  RESULT_TYPE,
  ROLLBACK_RESULT_EVENT,
  STATE_TYPE,
  TURN_END_LABEL,
  VERSION,
  isRunStartLabel,
  type BatchFileChange,
  type BatchMutation,
  type BranchContext,
  type Checkpoint,
  type CheckpointContext,
  type FileMutation,
  type Mutation,
  type PendingFile,
  type PendingRoot,
  type RedoRecord,
  type ResolvedCheckpoint,
  type RollbackArgs,
  type RollbackGapRecord,
  type RollbackResult,
  type RollbackStateRecord,
  type RootMutation,
  type RootState,
  type SessionEntry,
} from "./types.js";
import {
  capture,
  restore,
  safeHash,
  sessionStore,
  snapshotDir,
  validateStagedPaths,
} from "./snapshot-store.js";
import {
  addRoot,
  parseWorkspaceRoots,
  projectRoot,
  readWorkspaceRoots,
  unsafeSnapshotRoot,
} from "./workspace-roots.js";
import {
  activeEntries,
  activeRedo,
  checkpoints,
  compactTimestamp,
  currentSeq,
  describeCheckpoint,
  fileEditFailureStreak,
  findCheckpoint,
  latestRollbackResult,
  mutations,
  parseRollbackArgs,
  parseRollbackControlCommand,
  parseRollbackPickerRequest,
  resolveBatchChanges,
  resolveLabelQuery,
  resolvedCheckpoints,
  rollbackEnabledState,
} from "./targets.js";
import { createBackgroundTracking } from "./background.js";
import { openRollbackPicker } from "./picker.js";

export {
  ROLLBACK_RESULT_EVENT,
  capture,
  fileEditFailureStreak,
  parseRollbackArgs,
  parseWorkspaceRoots,
  resolveLabelQuery,
  restore,
  safeHash,
  sessionStore,
  snapshotDir,
  unsafeSnapshotRoot,
  validateStagedPaths,
  type Checkpoint,
  type RollbackArgs,
  type RollbackResult,
};

function notify(ctx: CheckpointContext, message: string): void {
  if (ctx.hasUI) ctx.ui.notify(message, "warning");
}

async function saveCheckpoint(
  pi: ExtensionAPI,
  ctx: CheckpointContext,
  label: string,
  labeledEntries: Set<string> = new Set(),
): Promise<Checkpoint | undefined> {
  const entryId = ctx.sessionManager.getLeafId();
  if (!entryId) return undefined;
  const checkpoint: Checkpoint = {
    version: VERSION,
    entryId,
    seq: currentSeq(ctx),
    label,
    createdAt: Date.now(),
    mode: "normal",
  };
  // Keep the first label a session entry receives (e.g. the run-boundary label
  // from turn_start) instead of overwriting it with later checkpoints that
  // share the same leaf.
  if (!labeledEntries.has(entryId)) {
    pi.setLabel(entryId, label);
    labeledEntries.add(entryId);
  }
  pi.appendEntry(CHECKPOINT_TYPE, checkpoint);
  return checkpoint;
}

type AppliedState =
  | { kind: "file"; path: string; state: FileState }
  | { kind: "root"; root: string; tree: string; storeBase: string }
  | { kind: "mkdir"; path: string }
  | { kind: "rmdir"; path: string };

const BATCH_INLINE_LIMIT = 32;
const INLINE_REDO_FILE_GUARDS_MAX = 64;
const GAP_MUTATING_TOOLS = new Set(["write", "edit", "ts_morph", "bash", "powershell"]);

function ensureDirsForRedo(
  dirs: readonly string[] | undefined,
  applied: AppliedState[],
): void {
  if (!dirs?.length) return;
  const sorted = [...new Set(dirs)].sort((a, b) => a.length - b.length);
  for (const dir of sorted) {
    let st: ReturnType<typeof lstatSync> | undefined;
    try { st = lstatSync(dir, { throwIfNoEntry: false }); } catch {}
    if (!st) {
      mkdirSync(dir, { recursive: true });
      applied.push({ kind: "rmdir", path: dir });
    }
  }
}

function pruneCreatedDirsForRollback(
  dirs: readonly string[] | undefined,
  applied: AppliedState[],
  knownDirs?: Set<string>,
): void {
  if (!dirs?.length) return;
  const sorted = [...new Set(dirs)].sort((a, b) => b.length - a.length);
  for (const dir of sorted) {
    if (removeEmptyDirSafe(dir)) {
      knownDirs?.delete(dir);
      applied.push({ kind: "mkdir", path: dir });
    }
  }
}

/**
 * Preflight mutations in their exact replay order. When an earlier root restore
 * in that same replay sequence already covers a subsequent file path (e.g. a tree
 * snapshot turns a directory back into a file), skip the pre-root disk
 * directory-collision check on that path while still checking blob integrity.
 */
function preflightFileMutations(
  selected: readonly Mutation[],
  side: "before" | "after",
  blobRoot?: string,
): void {
  const priorRoots: string[] = [];
  const createdDirs = new Set<string>();
  if (side === "before") {
    for (const mutation of selected) {
      if (mutation.kind !== "root" && mutation.createdDirs?.length) {
        for (const dir of mutation.createdDirs) createdDirs.add(dir);
      }
    }
  }
  const verifiedBlobs = new Set<string>();
  const checkFile = (path: string, state: FileState): void => {
    if ((side === "before" && createdDirs.has(path)) || priorRoots.some((root) => isWithin(root, path))) {
      verifyBlobIntegrity(state, blobRoot, verifiedBlobs);
    } else {
      verifyRestoreFileState(path, state, blobRoot, verifiedBlobs);
    }
  };
  for (const mutation of selected) {
    if (mutation.kind === "root") {
      priorRoots.push(mutation.root);
      continue;
    }
    if (mutation.kind === "file") {
      checkFile(mutation.path, mutation[side]);
      continue;
    }
    const changes = resolveBatchChanges(mutation, blobRoot);
    if (side === "before") {
      for (let i = changes.length - 1; i >= 0; i -= 1) checkFile(changes[i]!.path, changes[i]!.before);
    } else {
      for (let i = 0; i < changes.length; i += 1) checkFile(changes[i]!.path, changes[i]!.after);
    }
  }
}

async function applyMutation(
  pi: ExtensionAPI,
  mutation: Mutation,
  side: "before" | "after",
  blobRoot: string | undefined,
  extraStores: readonly string[],
  applied: AppliedState[],
  ioOptions: { fsync?: boolean; preverified?: boolean; knownDirs?: Set<string> } = {},
): Promise<{ files: number }> {
  if (mutation.kind === "file") {
    if (side === "after") ensureDirsForRedo(mutation.createdDirs, applied);
    const undo: AppliedState = { kind: "file", path: mutation.path, state: captureFileState(mutation.path, blobRoot, ioOptions) };
    restoreFileState(mutation.path, mutation[side], blobRoot, ioOptions);
    applied.push(undo);
    if (side === "before") pruneCreatedDirsForRollback(mutation.createdDirs, applied, ioOptions.knownDirs);
    return { files: 1 };
  }
  if (mutation.kind === "batch") {
    const changes = resolveBatchChanges(mutation, blobRoot);
    let count = 0;
    if (side === "after") {
      ensureDirsForRedo(mutation.createdDirs, applied);
      for (let i = 0; i < changes.length; i += 1) {
        const ch = changes[i]!;
        const undo: AppliedState = { kind: "file", path: ch.path, state: captureFileState(ch.path, blobRoot, ioOptions) };
        restoreFileState(ch.path, ch.after, blobRoot, ioOptions);
        applied.push(undo);
        count += 1;
      }
    } else if (mutation.createdDirs?.length) {
      for (let i = changes.length - 1; i >= 0; i -= 1) {
        const ch = changes[i]!;
        if (ch.before.kind !== "missing") continue;
        const undo: AppliedState = { kind: "file", path: ch.path, state: captureFileState(ch.path, blobRoot, ioOptions) };
        restoreFileState(ch.path, ch.before, blobRoot, ioOptions);
        applied.push(undo);
        count += 1;
      }
      pruneCreatedDirsForRollback(mutation.createdDirs, applied, ioOptions.knownDirs);
      for (let i = changes.length - 1; i >= 0; i -= 1) {
        const ch = changes[i]!;
        if (ch.before.kind === "missing") continue;
        const undo: AppliedState = { kind: "file", path: ch.path, state: captureFileState(ch.path, blobRoot, ioOptions) };
        restoreFileState(ch.path, ch.before, blobRoot, ioOptions);
        applied.push(undo);
        count += 1;
      }
    } else {
      for (let i = changes.length - 1; i >= 0; i -= 1) {
        const ch = changes[i]!;
        const undo: AppliedState = { kind: "file", path: ch.path, state: captureFileState(ch.path, blobRoot, ioOptions) };
        restoreFileState(ch.path, ch.before, blobRoot, ioOptions);
        applied.push(undo);
        count += 1;
      }
    }
    return { files: count };
  }
  const restored = await restore(pi, mutation.root, mutation[side], mutation.storeBase, extraStores);
  ioOptions.knownDirs?.clear();
  applied.push({ kind: "root", root: mutation.root, tree: restored.before, storeBase: mutation.storeBase });
  return { files: restored.files };
}

async function undoApplied(
  pi: ExtensionAPI,
  applied: AppliedState[],
  blobRoot: string | undefined,
  extraStores: readonly string[],
  onError: (message: string) => void,
): Promise<number> {
  let failures = 0;
  for (const state of [...applied].reverse()) {
    try {
      if (state.kind === "file") restoreFileState(state.path, state.state, blobRoot);
      else if (state.kind === "mkdir") mkdirSync(state.path, { recursive: true });
      else if (state.kind === "rmdir") removeEmptyDirSafe(state.path);
      else await restore(pi, state.root, state.tree, state.storeBase, extraStores);
    } catch (error) {
      failures += 1;
      onError(`Rollback recovery could not restore ${state.kind === "root" ? state.root : state.path}: ${String(error)}`);
    }
  }
  return failures;
}

async function restoreAfterNavigateAbort(
  pi: ExtensionAPI,
  ctx: CheckpointContext,
  applied: AppliedState[],
  blobRoot: string | undefined,
  extraStores: readonly string[],
): Promise<void> {
  await undoApplied(pi, applied, blobRoot, extraStores, (message) => notify(ctx, message));
}

async function captureRedoGuards(
  pi: ExtensionAPI,
  selected: Mutation[],
  blobRoot: string | undefined,
  extraStores: readonly string[],
): Promise<Pick<RedoRecord, "fileGuards" | "rootGuards">> {
  const files = new Map<string, FileState>();
  const roots = new Map<string, RootState>();
  for (const mutation of selected) {
    if (mutation.kind === "file") {
      if (!files.has(mutation.path)) files.set(mutation.path, captureFileState(mutation.path, blobRoot));
    } else if (mutation.kind === "batch") {
      for (const ch of resolveBatchChanges(mutation, blobRoot)) {
        if (!files.has(ch.path)) files.set(ch.path, captureFileState(ch.path, blobRoot));
      }
    } else {
      const key = `${resolve(mutation.root)}\0${resolve(mutation.storeBase)}`;
      if (!roots.has(key)) {
        roots.set(key, { root: mutation.root, tree: await capture(pi, mutation.root, mutation.storeBase, extraStores), storeBase: mutation.storeBase });
      }
    }
  }
  return {
    fileGuards: [...files].map(([path, state]) => ({ path, state })),
    rootGuards: [...roots.values()],
  };
}

async function assertRedoGuards(
  pi: ExtensionAPI,
  redo: RedoRecord,
  blobRoot: string | undefined,
  extraStores: readonly string[],
): Promise<void> {
  const resolvedBlobRoot = blobRoot ?? defaultBlobRoot();
  const fileGuards = typeof redo.fileGuardsBlob === "string"
    ? readFileGuards(redo.fileGuardsBlob, resolvedBlobRoot)
    : (redo.fileGuards ?? []);
  if (fileGuards.length > 0) {
    const states = await packCaptureBatchAsync(resolvedBlobRoot, fileGuards.map((g) => g.path));
    for (let i = 0; i < fileGuards.length; i += 1) {
      const guard = fileGuards[i]!;
      const item = states[i];
      if (!item || !item.ok || !item.state || !sameFileState(item.state, guard.state)) {
        throw new Error(`Redo unavailable because ${guard.path} changed after rollback`);
      }
    }
  }
  for (const guard of redo.rootGuards ?? []) {
    if (await capture(pi, guard.root, guard.storeBase, extraStores) !== guard.tree) throw new Error(`Redo unavailable because ${guard.root} changed after rollback`);
  }
}

function toRestoreOp(path: string, state: FileState): RestoreOpInput {
  if (state.kind === "missing") return { path, kind: "missing" };
  if (state.kind === "symlink") return { path, kind: "symlink", target: state.target };
  return { path, kind: "file", blob: state.blob, mode: state.mode };
}

async function applyMutationsFast(
  pi: ExtensionAPI,
  selected: readonly Mutation[],
  side: "before" | "after",
  blobRoot: string | undefined,
  extraStores: readonly string[],
  applied: AppliedState[],
): Promise<{ files: number; fileGuards?: Array<{ path: string; state: FileState }>; rootGuards?: RootState[] }> {
  const hasRoot = selected.some((m) => m.kind === "root");
  if (hasRoot) {
    let files = 0;
    const restoreIo = { fsync: false, preverified: true, knownDirs: new Set<string>() };
    preflightFileMutations(selected, side, blobRoot);
    for (const mutation of selected) {
      const outcome = await applyMutation(pi, mutation, side, blobRoot, extraStores, applied, restoreIo);
      files += outcome.files;
    }
    const guards = side === "before" ? await captureRedoGuards(pi, [...selected], blobRoot, extraStores) : {};
    return { files, ...guards };
  }

  const resolvedBlobRoot = blobRoot ?? defaultBlobRoot();
  const finalOps = new Map<string, FileState>();
  const allDirs: string[] = [];
  let files = 0;

  for (const mutation of selected) {
    if (mutation.kind !== "root" && mutation.createdDirs?.length) allDirs.push(...mutation.createdDirs);
    if (mutation.kind === "file") {
      finalOps.set(mutation.path, mutation[side]);
      files += 1;
      continue;
    }
    if (mutation.kind === "batch") {
      const changes = resolveBatchChanges(mutation, blobRoot);
      if (side === "before") {
        for (let i = changes.length - 1; i >= 0; i -= 1) {
          const ch = changes[i]!;
          finalOps.set(ch.path, ch.before);
          files += 1;
        }
      } else {
        for (let i = 0; i < changes.length; i += 1) {
          const ch = changes[i]!;
          finalOps.set(ch.path, ch.after);
          files += 1;
        }
      }
    }
  }

  if (side === "after") ensureDirsForRedo(allDirs, applied);

  const opsList: RestoreOpInput[] = [];
  const fileGuards: Array<{ path: string; state: FileState }> = [];
  for (const [path, state] of finalOps) {
    opsList.push(toRestoreOp(path, state));
    if (side === "before") fileGuards.push({ path, state });
  }

  const applyRestoreOps = async (ops: RestoreOpInput[]): Promise<void> => {
    if (ops.length === 0) return;
    const res = await packPreflightAndRestoreAsync(resolvedBlobRoot, ops, true);
    if (!res.ok) {
      throw new Error(res.error ?? "Rollback restore failed");
    }
    const now = Date.now();
    for (let i = 0; i < (res.results?.length ?? 0); i += 1) {
      const r = res.results![i]!;
      if (r.undo) applied.push({ kind: "file", path: r.path, state: r.undo });
      const targetState = finalOps.get(r.path);
      if (targetState?.kind === "file" && r.dev !== undefined && r.ino !== undefined && r.size !== undefined) {
        seedStatMemo(r.path, resolvedBlobRoot, {
          dev: r.dev,
          ino: r.ino,
          size: r.size,
          mode: targetState.mode,
          mtimeMs: r.mtime_ms ?? 0,
          ctimeMs: r.ctime_ms ?? 0,
          blob: targetState.blob,
        }, now);
      }
    }
  };

  if (side === "before" && allDirs.length > 0) {
    const missingOps = opsList.filter((op) => op.kind === "missing");
    const restoreOps = opsList.filter((op) => op.kind !== "missing");
    await applyRestoreOps(missingOps);
    pruneCreatedDirsForRollback(allDirs, applied);
    await applyRestoreOps(restoreOps);
  } else {
    await applyRestoreOps(opsList);
    if (side === "before") pruneCreatedDirsForRollback(allDirs, applied);
  }

  return side === "before"
    ? { files, fileGuards, rootGuards: [] }
    : { files };
}

export interface RollbackExtensionOptions {
  normalLayoutRoot?: string;
  pruneDependencies?: PruneDependencies;
  blobRoot?: string;
  pruneSettingsPath?: string;
  pruneEnv?: NodeJS.ProcessEnv;
  workspaceRoots?: string[];
  seccompBash?: boolean;
  seccompExecutor?: typeof execWithSeccompCow;
  maxFileBytes?: number;
  ignorePaths?: string[];
  overlayBash?: boolean;
  overlayBackend?: OverlayBackendPreference;
  maxOverlayFiles?: number;
  maxOverlayBytes?: number;
  sessionsDir?: string;
}

export default function rollbackExtension(pi: ExtensionAPI, options: RollbackExtensionOptions = {}): void {
  const deepTracking = process.env.PI_ROLLBACK_DEEP_TRACKING === "1";
  const guardDestructive = process.env.PI_ROLLBACK_GUARD_DESTRUCTIVE !== "0" && process.env.PI_ROLLBACK_GUARD_DESTRUCTIVE !== "false";
  const normalLayoutRoot = options.normalLayoutRoot ?? defaultSnapshotRoot();
  const extraStores = [normalLayoutRoot];
  const settingsPath = options.pruneSettingsPath ?? join(getAgentDir(), "settings.json");
  const workspaceRoots = options.workspaceRoots
    ? parseWorkspaceRoots(options.workspaceRoots)
    : readWorkspaceRoots(settingsPath, options.pruneEnv?.PI_ROLLBACK_WORKSPACE_ROOTS !== undefined ? options.pruneEnv : process.env);
  const seccompEnabled = options.seccompBash !== undefined
    ? options.seccompBash
    : (options.overlayBash === false
      ? false
      : parseSeccompEnabled(settingsPath, options.pruneEnv?.PI_ROLLBACK_SECCOMP_BASH !== undefined ? options.pruneEnv : process.env));
  const maxFileBytes = options.maxFileBytes
    ?? parseMaxFileBytes(settingsPath, options.pruneEnv ?? process.env);
  const backgroundDrainMs = parseBackgroundDrainMs(settingsPath, options.pruneEnv ?? process.env);
  const ignorePaths = options.ignorePaths
    ?? parseIgnorePaths(settingsPath, options.pruneEnv ?? process.env);
  const seccompProbe = seccompEnabled
    ? probeSeccompSupport(false)
    : undefined;
  const seccompActive = Boolean(seccompProbe?.supported);

  const overlayEnabled = options.overlayBash !== undefined
    ? options.overlayBash
    : parseOverlayEnabled(settingsPath, options.pruneEnv?.PI_ROLLBACK_OVERLAY_BASH !== undefined ? options.pruneEnv : process.env);
  const overlayBackendPref = options.overlayBackend !== undefined
    ? options.overlayBackend
    : parseOverlayBackend(settingsPath, options.pruneEnv?.PI_ROLLBACK_OVERLAY_BACKEND !== undefined ? options.pruneEnv : process.env);
  const parsedOverlayLimits = parseOverlayLimits(settingsPath, options.pruneEnv ?? process.env);
  const overlayLimits = {
    maxFiles: options.maxOverlayFiles ?? parsedOverlayLimits.maxFiles,
    maxBytes: options.maxOverlayBytes ?? parsedOverlayLimits.maxBytes,
  };
  const overlayProbe = !seccompActive && overlayEnabled
    ? probeOverlaySupport(false, overlayBackendPref)
    : undefined;
  const overlayActive = Boolean(overlayProbe?.supported);
  const pruneSettings = readPruneSettings(settingsPath);
  const pruneConfig: PruneConfig = pruneSettings.warning
    ? { ...parsePruneConfig({ PI_ROLLBACK_PRUNE: "0" }), warning: pruneSettings.warning }
    : parsePruneConfig(options.pruneEnv ?? process.env, pruneSettings.settings);
  let pruneWarningShown = false;
  let lastPruneAt: number | undefined;
  const leases = new Map<string, LeaseHandle>();
  let agentRun = 0;
  let currentTurnIndex = 0;
  let rollbackDisabled = false;
  let disabledGapRecorded = false;
  let activeNavOp: "rollback" | "redo" | undefined;
  let pendingToolRollback: { targetLabel: string; targetEntryId: string; run: number } | undefined;
  let guardedTurn: string | undefined;
  let unsafeRootWarned = false;
  const emittedResultKeys = new Set<string>();
  let emittedPointsSignature: string | undefined;
  let emittedNudgePath: string | undefined;
  let emittedUsernsNote = false;
  const labeledEntries = new Set<string>();
  let recentNamedLabels: string[] = [];
  const pendingFiles = new Map<string, PendingFile>();
  const pendingRoots = new Map<string, PendingRoot>();
  const watchedPaths = new Set<string>();
  const resolvedBlobRoot = options.blobRoot ?? defaultBlobRoot();

  const refreshNamedLabels = (ctx: BranchContext): void => {
    try {
      const names = checkpoints(ctx)
        .map((cp) => cp.label)
        .filter((label) => !GENERATED_LABEL.test(label));
      recentNamedLabels = [...new Set(names.reverse())];
    } catch {}
  };

  const layoutFor = (ctx: CheckpointContext): { root: string; mode: PruneMode; candidate: string } => {
    const sessionHash = safeHash(ctx.sessionManager.getSessionId());
    assertSafeLayoutRoot(normalLayoutRoot);
    return { root: normalLayoutRoot, mode: "normal", candidate: `sessions/${sessionHash}` };
  };

  const syncRollbackUiStatus = (ctx: CheckpointContext): void => {
    if (!ctx.hasUI || typeof ctx.ui?.setStatus !== "function") return;
    if (!rollbackDisabled) {
      ctx.ui.setStatus("pi-rollback", undefined);
      return;
    }
    const uiWithTheme = ctx.ui as { theme?: { fg?: (color: string, text: string) => string } };
    const badge = typeof uiWithTheme.theme?.fg === "function"
      ? uiWithTheme.theme.fg("warning", "rollback: OFF")
      : "rollback: OFF";
    ctx.ui.setStatus("pi-rollback", badge);
  };

  let referencedMemo: { key: string; entries: number; value: Set<string> } | undefined;
  const referencedCandidates = (ctx: CheckpointContext, layout: ReturnType<typeof layoutFor>): Set<string> => {
    const memoKey = `${layout.root}\0${layout.candidate}`;
    const mgr = ctx.sessionManager as { getEntryCount?: () => number; getEntries(): unknown[] };
    if (referencedMemo && referencedMemo.key === memoKey && typeof mgr.getEntryCount === "function") {
      if (referencedMemo.entries === mgr.getEntryCount()) return new Set(referencedMemo.value);
    }
    const entries = ctx.sessionManager.getEntries() as SessionEntry[];
    if (referencedMemo && referencedMemo.key === memoKey && referencedMemo.entries === entries.length) return new Set(referencedMemo.value);
    const referenced = new Set<string>([layout.candidate]);
    const addStore = (storeBase: unknown, root?: unknown): void => {
      if (typeof storeBase !== "string") return;
      const absoluteStore = resolve(storeBase);
      let candidate = relativeSafe(layout.root, absoluteStore);
      if (layout.mode === "normal" && candidate === "" && typeof root === "string") candidate = safeHash(root);
      if (validCandidateRelative(layout.mode, candidate)) referenced.add(candidate);
    };
    for (const entry of entries) {
      if (entry.type !== "custom" || !entry.data || typeof entry.data !== "object") continue;
      if (entry.customType === MUTATION_TYPE) {
        const mutation = entry.data as Partial<RootMutation>;
        if (mutation.kind === "root") addStore(mutation.storeBase, mutation.root);
      } else if (entry.customType === REDO_TYPE) {
        const redo = entry.data as Partial<RedoRecord>;
        for (const guard of redo.rootGuards ?? []) addStore(guard.storeBase, guard.root);
        for (const mutation of redo.mutations ?? []) if (mutation.kind === "root") addStore(mutation.storeBase, mutation.root);
      }
    }
    referencedMemo = { key: memoKey, entries: entries.length, value: new Set(referenced) };
    return referenced;
  };

  const protectCurrent = (ctx: CheckpointContext): void => {
    const layout = layoutFor(ctx);
    const desired = referencedCandidates(ctx, layout);
    for (const [candidate, handle] of [...leases]) {
      if (handle.layoutRoot === layout.root && desired.has(candidate)) continue;
      releaseLease(handle);
      leases.delete(candidate);
    }
    for (const candidate of desired) {
      const handle = leases.get(candidate);
      leases.set(candidate, handle && handle.layoutRoot === layout.root
        ? refreshLease(handle, layout.mode, options.pruneDependencies)
        : createLease(layout.root, layout.mode, candidate, options.pruneDependencies));
    }
  };

  const protectCurrentWithRetry = async (ctx: CheckpointContext): Promise<void> => {
    const delays = [150, 300, 600];
    for (let attempt = 0; ; attempt += 1) {
      try {
        protectCurrent(ctx);
        return;
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error);
        if (!msg.includes("overlapped active pruning") || attempt >= delays.length) throw error;
        await new Promise((resolveDelay) => setTimeout(resolveDelay, delays[attempt]));
      }
    }
  };

  const touchSessionActivityIfPresent = (ctx: CheckpointContext): void => {
    try {
      const sessionDir = sessionStore(ctx.sessionManager.getSessionId(), normalLayoutRoot);
      const st = existsSync(sessionDir) ? lstatSync(sessionDir) : undefined;
      if (st && st.isDirectory() && !st.isSymbolicLink()) {
        touchActivity(sessionDir, options.pruneDependencies?.now?.() ?? Date.now());
      }
    } catch {}
  };

  type PendingMutationRecord =
    | Omit<FileMutation, "version" | "seq" | "createdAt">
    | Omit<RootMutation, "version" | "seq" | "createdAt">
    | Omit<BatchMutation, "version" | "seq" | "createdAt">;

  const appendMutationRecords = (
    ctx: CheckpointContext,
    records: readonly PendingMutationRecord[],
  ): Mutation[] => {
    if (!records.length) return [];
    let seq = currentSeq(ctx);
    const createdAt = Date.now();
    let hasFileOrBatch = false;
    const appended: Mutation[] = [];
    for (const mutation of records) {
      seq += 1;
      const entry = { ...mutation, version: VERSION, seq, createdAt } as Mutation;
      pi.appendEntry(MUTATION_TYPE, entry);
      if (entry.kind === "file" || entry.kind === "batch") hasFileOrBatch = true;
      appended.push(entry);
    }
    if (hasFileOrBatch) touchSessionActivityIfPresent(ctx);
    return appended;
  };

  /**
   * Append 1+ file changes and/or newly created directories compactly:
   * - Single file: classic `kind: "file"` entry (with optional `createdDirs`).
   * - 2..32 files (or dir-only): single `kind: "batch"` entry with inline `changes`.
   * - > 32 files: single `kind: "batch"` entry backed by a content-addressed manifest blob
   *   so bulk commits append O(1) bytes to the session JSONL.
   */
  const appendFileBatch = (
    ctx: CheckpointContext,
    changes: readonly BatchFileChange[],
    createdDirs: readonly string[],
    source: "tool" | "external",
  ): Mutation[] => {
    const dirs = [...new Set(createdDirs)].sort((a, b) => a.length - b.length);
    if (!changes.length && !dirs.length) return [];
    if (changes.length === 1) {
      const only = changes[0]!;
      return appendMutationRecords(ctx, [{
        kind: "file",
        path: only.path,
        before: only.before,
        after: only.after,
        ...(dirs.length ? { createdDirs: dirs } : {}),
        source,
      }]);
    }
    if (changes.length <= BATCH_INLINE_LIMIT) {
      return appendMutationRecords(ctx, [{
        kind: "batch",
        changes: [...changes],
        changeCount: changes.length,
        ...(dirs.length ? { createdDirs: dirs } : {}),
        source,
      }]);
    }
    const manifestBlob = storeBatchManifest(changes, options.blobRoot, { fsync: false });
    return appendMutationRecords(ctx, [{
      kind: "batch",
      manifestBlob,
      changeCount: changes.length,
      ...(dirs.length ? { createdDirs: dirs } : {}),
      source,
    }]);
  };

  const background = createBackgroundTracking(pi, {
    root: normalLayoutRoot, blobRoot: options.blobRoot, binary: seccompProbe?.binaryPath,
    ...overlayLimits, maxFileBytes, drainMs: backgroundDrainMs, ignorePaths,
    enabled: () => !rollbackDisabled && seccompEnabled,
    navigating: () => !!activeNavOp,
    append: (ctx, changes, dirs) => { appendFileBatch(ctx, changes, dirs, "tool"); },
  });

  const recordGap = (ctx: CheckpointContext, reason: RollbackGapRecord["reason"], detail: string): void => {
    pi.appendEntry(GAP_TYPE, {
      version: 1,
      seq: currentSeq(ctx),
      reason,
      detail,
      createdAt: Date.now(),
    } satisfies RollbackGapRecord);
  };

  const collectActiveSessionBlobs = (ctx: CheckpointContext): Set<string> => {
    const blobs = new Set<string>();
    const addState = (state: FileState | undefined): void => {
      if (state?.kind === "file" && typeof state.blob === "string") blobs.add(state.blob);
    };
    const addBatch = (batch: Partial<BatchMutation>): void => {
      if (typeof batch.manifestBlob === "string") blobs.add(batch.manifestBlob);
      try {
        for (const ch of resolveBatchChanges(batch as BatchMutation, options.blobRoot)) {
          addState(ch.before);
          addState(ch.after);
        }
      } catch {}
    };
    for (const item of pendingFiles.values()) addState(item.before);
    const entries = typeof ctx.sessionManager.getEntries === "function"
      ? (ctx.sessionManager.getEntries() as SessionEntry[])
      : activeEntries(ctx);
    for (const entry of entries) {
      if (entry.type !== "custom" || !entry.data || typeof entry.data !== "object") continue;
      if (entry.customType === MUTATION_TYPE) {
        const mutation = entry.data as Partial<Mutation>;
        if (mutation.kind === "file") {
          addState(mutation.before);
          addState(mutation.after);
        } else if (mutation.kind === "batch") {
          addBatch(mutation);
        }
      } else if (entry.customType === REDO_TYPE) {
        const redo = entry.data as Partial<RedoRecord>;
        if (typeof redo.fileGuardsBlob === "string") {
          blobs.add(redo.fileGuardsBlob);
          try {
            for (const guard of readFileGuards(redo.fileGuardsBlob, options.blobRoot)) addState(guard.state);
          } catch {}
        }
        for (const guard of redo.fileGuards ?? []) addState(guard.state);
        for (const mutation of redo.mutations ?? []) {
          if (mutation.kind === "file") {
            addState(mutation.before);
            addState(mutation.after);
          } else if (mutation.kind === "batch") {
            addBatch(mutation);
          }
        }
      }
    }
    return blobs;
  };

  const executePrune = async (ctx: CheckpointContext, honorInterval: boolean, notifyResult = true): Promise<PruneReport | undefined> => {
    await protectCurrentWithRetry(ctx);
    if (pruneConfig.warning && !pruneWarningShown) {
      pruneWarningShown = true;
      notify(ctx, pruneConfig.warning);
    }
    if (!pruneConfig.enabled) return undefined;
    const now = options.pruneDependencies?.now?.() ?? Date.now();
    const layout = layoutFor(ctx);
    if (honorInterval) {
      const previous = Math.max(lastPruneAt ?? 0, readLastPruneAt(layout.root) ?? 0);
      if (previous > 0 && now - previous < pruneConfig.intervalMs) return undefined;
    }
    const sessionsDir = options.sessionsDir !== undefined
      ? options.sessionsDir
      : (options.normalLayoutRoot === undefined ? join(getAgentDir(), "sessions") : undefined);
    const report = pruneSnapshots({
      layoutRoot: layout.root,
      mode: layout.mode,
      currentCandidate: layout.candidate,
      config: pruneConfig,
      dependencies: options.pruneDependencies,
      blobRoot: options.blobRoot,
      protectedBlobs: collectActiveSessionBlobs(ctx),
      sessionsDir,
    });
    if (!report.errors.length) {
      lastPruneAt = now;
      try {
        touchLastPruneAt(layout.root, now);
      } catch (error) {
        report.errors.push(`Could not record rollback prune completion: ${String(error)}`);
      }
    }
    if (notifyResult && report.bytesRemoved > 0 && ctx.hasUI) {
      ctx.ui.notify(`Rollback pruning reclaimed ${report.bytesRemoved} byte(s); ${report.remainingBytes} byte(s) remain`, "info");
    }
    if (notifyResult && report.errors.length) notify(ctx, `Rollback pruning warning: ${report.errors.join("; ")}`);
    return report;
  };

  const flushPendingFiles = (ctx: CheckpointContext, onlyOrigin?: "tool" | "bash"): void => {
    const changes: BatchFileChange[] = [];
    const createdDirs: string[] = [];
    for (const [key, item] of [...pendingFiles.entries()]) {
      if (onlyOrigin && item.origin !== onlyOrigin) continue;
      pendingFiles.delete(key);
      // Best-effort bash hints can pre-record a non-existent path that the command then creates as a directory (e.g. `rm -rf dir && git clone ... dir`).
      if (item.origin === "bash" && item.before.kind === "missing") {
        let st: ReturnType<typeof lstatSync> | undefined;
        try { st = lstatSync(item.path, { throwIfNoEntry: false }); } catch {}
        if (st && !st.isFile() && !st.isSymbolicLink()) continue;
      }
      try {
        const after = captureFileState(item.path, options.blobRoot);
        if (!sameFileState(item.before, after)) {
          changes.push({ path: item.path, before: item.before, after });
          if (item.missingDirs?.length && after.kind !== "missing") {
            for (const dir of item.missingDirs) {
              let dst: ReturnType<typeof lstatSync> | undefined;
              try { dst = lstatSync(dir, { throwIfNoEntry: false }); } catch {}
              if (dst && dst.isDirectory() && !dst.isSymbolicLink()) createdDirs.push(dir);
            }
          }
        }
      } catch (error) {
        notify(ctx, `Rollback could not record ${item.path}: ${String(error)}`);
      }
    }
    appendFileBatch(ctx, changes, createdDirs, "tool");
  };

  const flushPendingFilesAsync = async (ctx: CheckpointContext, onlyOrigin?: "tool" | "bash"): Promise<void> => {
    const items: PendingFile[] = [];
    for (const [key, item] of [...pendingFiles.entries()]) {
      if (onlyOrigin && item.origin !== onlyOrigin) continue;
      pendingFiles.delete(key);
      if (item.origin === "bash" && item.before.kind === "missing") {
        let st: ReturnType<typeof lstatSync> | undefined;
        try { st = lstatSync(item.path, { throwIfNoEntry: false }); } catch {}
        if (st && !st.isFile() && !st.isSymbolicLink()) continue;
      }
      items.push(item);
    }
    if (items.length === 0) return;
    if (items.length === 1) {
      pendingFiles.set(items[0]!.path, items[0]!);
      flushPendingFiles(ctx, onlyOrigin);
      const onlyPath = items[0]!.path;
      if (!watchedPaths.has(onlyPath)) {
        try {
          await packWatchRegisterAsync(resolvedBlobRoot, ctx.sessionManager.getSessionId(), [onlyPath]);
          watchedPaths.add(onlyPath);
        } catch {}
      }
      return;
    }

    const changes: BatchFileChange[] = [];
    const createdDirs: string[] = [];
    const newWatchPaths: string[] = [];
    try {
      const captured = await packCaptureBatchAsync(resolvedBlobRoot, items.map((it) => it.path));
      const now = Date.now();
      for (let i = 0; i < items.length; i += 1) {
        const item = items[i]!;
        const cap = captured[i];
        if (!cap || !cap.ok || !cap.state) {
          notify(ctx, `Rollback could not record ${item.path}: ${cap?.error ?? "capture failed"}`);
          continue;
        }
        const after = cap.state as FileState;
        if (after.kind === "file" && cap.dev !== undefined && cap.ino !== undefined && cap.size !== undefined) {
          seedStatMemo(item.path, resolvedBlobRoot, {
            dev: cap.dev,
            ino: cap.ino,
            size: cap.size,
            mode: after.mode,
            mtimeMs: cap.mtime_ms ?? 0,
            ctimeMs: cap.ctime_ms ?? 0,
            blob: after.blob,
          }, now);
        }
        if (!sameFileState(item.before, after)) {
          changes.push({ path: item.path, before: item.before, after });
          if (item.missingDirs?.length && after.kind !== "missing") {
            for (const dir of item.missingDirs) {
              let dst: ReturnType<typeof lstatSync> | undefined;
              try { dst = lstatSync(dir, { throwIfNoEntry: false }); } catch {}
              if (dst && dst.isDirectory() && !dst.isSymbolicLink()) createdDirs.push(dir);
            }
          }
        }
        if (!watchedPaths.has(item.path)) {
          newWatchPaths.push(item.path);
        }
      }
    } catch (error) {
      for (const item of items) pendingFiles.set(item.path, item);
      flushPendingFiles(ctx, onlyOrigin);
      return;
    }
    appendFileBatch(ctx, changes, createdDirs, "tool");
    if (newWatchPaths.length > 0) {
      try {
        await packWatchRegisterAsync(resolvedBlobRoot, ctx.sessionManager.getSessionId(), newWatchPaths);
        for (const p of newWatchPaths) watchedPaths.add(p);
      } catch {}
    }
  };

  const flushPending = async (ctx: CheckpointContext): Promise<void> => {
    await flushPendingFilesAsync(ctx);
    const batch: PendingMutationRecord[] = [];
    for (const item of pendingRoots.values()) {
      try {
        const after = await capture(pi, item.root, item.storeBase, extraStores);
        if (item.before !== after) batch.push({ kind: "root", root: item.root, before: item.before, after, storeBase: item.storeBase, source: "bash" });
      } catch (error) {
        notify(ctx, `Rollback could not record bash root ${item.root}: ${String(error)}`);
      }
    }
    appendMutationRecords(ctx, batch);
    pendingRoots.clear();
    if (!activeNavOp) await background.sync(ctx);
  };

  const captureBashFileHints = (
    command: string,
    cwd: string,
    skipRoot?: string,
    coveredRoots?: ReadonlySet<string>,
  ): number => {
    let added = 0;
    for (const hint of bashFileMutationHints(command, cwd)) {
      const target = canonicalMutationPath(hint, cwd);
      if (skipRoot && isWithin(skipRoot, target)) continue;
      if (coveredRoots && [...coveredRoots].some((root) => existsSync(root) && isWithin(root, target))) continue;
      let st: ReturnType<typeof lstatSync> | undefined;
      try { st = lstatSync(target); } catch {}
      if (st && !st.isFile() && !st.isSymbolicLink()) continue;
      if (!pendingFiles.has(target)) {
        pendingFiles.set(target, { path: target, before: captureFileState(target, options.blobRoot), origin: "bash" });
      }
      added += 1;
    }
    return added;
  };

  const EXTERNAL_MISSING_SKIP_THRESHOLD = 2_048;

  const captureExternalChanges = async (ctx: CheckpointContext, full = false): Promise<void> => {
    const latestFiles = new Map<string, FileState>();
    for (const item of mutations(ctx)) {
      if (item.kind === "file") {
        latestFiles.set(item.path, item.after);
      } else if (item.kind === "batch") {
        try {
          for (const ch of resolveBatchChanges(item, options.blobRoot)) {
            latestFiles.set(ch.path, ch.after);
          }
        } catch {}
      }
    }
    if (latestFiles.size === 0) return;

    const sessionId = ctx.sessionManager.getSessionId();
    let drain: { overflow: boolean; dirty: string[] } = { overflow: true, dirty: [] };
    try {
      drain = await packWatchDrainAsync(resolvedBlobRoot, sessionId);
    } catch {
      drain = { overflow: true, dirty: [] };
    }
    if (drain.overflow) {
      watchedPaths.clear();
    }

    const unwatched: string[] = [];
    for (const path of latestFiles.keys()) {
      if (!watchedPaths.has(path)) {
        unwatched.push(path);
      }
    }
    if (unwatched.length > 0) {
      try {
        await packWatchRegisterAsync(resolvedBlobRoot, sessionId, unwatched);
        for (const path of unwatched) watchedPaths.add(path);
      } catch {}
    }

    const skipMissing = !full && latestFiles.size > EXTERNAL_MISSING_SKIP_THRESHOLD;
    let inspectPaths: string[];
    if (full || drain.overflow) {
      inspectPaths = [];
      for (const [path, before] of latestFiles) {
        if (skipMissing && before.kind === "missing") continue;
        inspectPaths.push(path);
      }
    } else {
      const set = new Set<string>();
      for (const p of drain.dirty) if (latestFiles.has(p)) set.add(p);
      for (const p of unwatched) {
        const st = latestFiles.get(p);
        if (st && !(skipMissing && st.kind === "missing")) set.add(p);
      }
      inspectPaths = [...set];
    }

    if (inspectPaths.length === 0) return;

    const changes: BatchFileChange[] = [];
    try {
      const captured = await packCaptureBatchAsync(resolvedBlobRoot, inspectPaths);
      const now = Date.now();
      for (let i = 0; i < inspectPaths.length; i += 1) {
        const path = inspectPaths[i]!;
        const before = latestFiles.get(path)!;
        const cap = captured[i];
        if (!cap || !cap.ok || !cap.state) {
          notify(ctx, `Rollback could not inspect ${path}: ${cap?.error ?? "capture failed"}`);
          continue;
        }
        const after = cap.state as FileState;
        if (after.kind === "file" && cap.dev !== undefined && cap.ino !== undefined && cap.size !== undefined) {
          seedStatMemo(path, resolvedBlobRoot, {
            dev: cap.dev,
            ino: cap.ino,
            size: cap.size,
            mode: after.mode,
            mtimeMs: cap.mtime_ms ?? 0,
            ctimeMs: cap.ctime_ms ?? 0,
            blob: after.blob,
          }, now);
        }
        if (!sameFileState(before, after)) changes.push({ path, before, after });
      }
    } catch (error) {
      notify(ctx, `Rollback external inspection failed: ${String(error)}`);
      return;
    }
    appendFileBatch(ctx, changes, [], "external");
  };

  pi.on("tool_call", async (event, ctx) => {
    if (pendingToolRollback && pendingToolRollback.run === agentRun) {
      return {
        block: true,
        terminate: true,
        reason: `A rollback to "${pendingToolRollback.targetLabel}" is already queued and waiting for this response to finish. Do NOT call any more tools — end your response now so the rollback executes immediately.`,
      };
    }
    const bgInput = event.input as { action?: string; ssh?: unknown } | undefined;
    const bgLaunch = event.toolName === "bg_task_spawn" || event.toolName === "bg_task_watch" ||
      (event.toolName === "bg_task" && (bgInput?.action === "spawn" || bgInput?.action === "watch"));
    if (!rollbackDisabled && seccompEnabled && bgLaunch && !bgInput?.ssh && !background.available()) {
      return { block: true, reason: "Background rollback adapter missing. Use foreground bash for tracked writes." };
    }
    if (rollbackDisabled) {
      if (!disabledGapRecorded && (bgLaunch || GAP_MUTATING_TOOLS.has(event.toolName))) {
        disabledGapRecorded = true;
        try {
          recordGap(ctx, "disabled", "rollback disabled");
        } catch {}
      }
      return;
    }
    try {
      // Inside the try: a lease error (e.g. a concurrent prune holding the lock)
      // must degrade to a warning, never escape the hook and block the tool.
      protectCurrent(ctx);
      if ((bgLaunch || GAP_MUTATING_TOOLS.has(event.toolName)) && background.count(ctx)) {
        flushPendingFiles(ctx);
        await background.sync(ctx);
      }
      const canonicalCwdForTool = existsSync(ctx.cwd) ? canonicalMutationPath(ctx.cwd, ctx.cwd) : resolve(ctx.cwd);
      for (const path of mutationPaths(event.toolName, event.input, ctx.cwd)) {
        if (!pendingFiles.has(path)) {
          const before = captureFileState(path, options.blobRoot);
          let missingDirs: string[] | undefined;
          if (before.kind === "missing") {
            const dirs: string[] = [];
            let cur = dirname(path);
            while (cur && cur !== canonicalCwdForTool && isWithin(canonicalCwdForTool, cur, false) && !existsSync(cur)) {
              dirs.push(cur);
              const parent = dirname(cur);
              if (parent === cur) break;
              cur = parent;
            }
            if (dirs.length) missingDirs = dirs.reverse();
          }
          pendingFiles.set(path, { path, before, origin: "tool", ...(missingDirs ? { missingDirs } : {}) });
        }
      }
      const isShell = event.toolName === "bash" || event.toolName === "powershell";
      if (!isShell) return;
      // Flush prior file-tool writes before capturing this bash command's pre-snapshots,
      // so bash hints capture the true post-edit baseline as "bash" origin entries.
      flushPendingFiles(ctx, "tool");
      const input = event.input && typeof event.input === "object" ? event.input as Record<string, unknown> : {};
      const command = typeof input.command === "string" ? input.command : "";
      const seccompHandlesBash = event.toolName === "bash" && seccompActive;
      const overlayHandlesCwd = !seccompHandlesBash && event.toolName === "bash" && overlayActive && canUseOverlayForCwd(ctx.cwd);
      const turnKey = `${agentRun}:${currentTurnIndex}`;
      const cwdRoot = resolve(ctx.cwd);
      const canonicalCwd = existsSync(ctx.cwd) ? canonicalMutationPath(ctx.cwd, ctx.cwd) : cwdRoot;

      if (guardDestructive && command && isDestructiveCommand(command)) {
        const needsCheckpoint = guardedTurn !== turnKey;
        try {
          if (needsCheckpoint) {
            await flushPending(ctx);
            await saveCheckpoint(pi, ctx, `auto-before-destructive-${agentRun}-${currentTurnIndex}`, labeledEntries);
          }
          if (seccompHandlesBash) {
            // seccomp-unotify intercepts all local filesystem mutations across the entire process tree;
            // no eager git tree snapshot or static bash hint guessing is needed.
          } else if (unsafeSnapshotRoot(cwdRoot, workspaceRoots)) {
            const blobTargets = captureBashFileHints(command, ctx.cwd);
            if (needsCheckpoint && !unsafeRootWarned) {
              unsafeRootWarned = true;
              const detail = blobTargets > 0
                ? `a conversation checkpoint was saved and ${blobTargets} statically resolvable file target${blobTargets === 1 ? " was" : "s were"} pre-snapshotted as single-file blob${blobTargets === 1 ? "" : "s"}`
                : "no workspace tree snapshot was taken and no file targets were statically resolvable; a conversation checkpoint was saved";
              notify(ctx, `Rollback destructive guard: ${cwdRoot} is too broad for a workspace snapshot; ${detail}`);
            }
          } else if (overlayHandlesCwd) {
            // OverlayFS captures cwd itself without needing an eager full git snapshot;
            // still keep statically resolved file targets warm in pendingFiles.
            captureBashFileHints(command, ctx.cwd);
          } else if (!pendingRoots.has(cwdRoot)) {
            const storeBase = sessionStore(ctx.sessionManager.getSessionId(), normalLayoutRoot);
            pendingRoots.set(cwdRoot, { root: cwdRoot, before: await capture(pi, cwdRoot, storeBase, extraStores), storeBase });
          }
          if (needsCheckpoint) guardedTurn = turnKey;
        } catch (guardError) {
          notify(ctx, `Rollback destructive guard skipped: ${String(guardError)}`);
        }
      }

      if (seccompHandlesBash || !deepTracking) return;
      const roots = new Set<string>();
      if (!overlayHandlesCwd) addRoot(roots, ctx.cwd, workspaceRoots);
      for (const hint of bashPathHints(command, ctx.cwd)) {
        const r = await projectRoot(pi, canonicalMutationPath(hint, ctx.cwd));
        if (overlayHandlesCwd && isWithin(canonicalCwd, r) && isWithin(r, canonicalCwd)) continue;
        addRoot(roots, r, workspaceRoots);
      }
      for (const root of roots) {
        if (pendingRoots.has(root)) continue;
        const storeBase = sessionStore(ctx.sessionManager.getSessionId(), normalLayoutRoot);
        pendingRoots.set(root, { root, before: await capture(pi, root, storeBase, extraStores), storeBase });
      }
      const coveredRoots = new Set([...roots, ...pendingRoots.keys()]);
      captureBashFileHints(command, ctx.cwd, undefined, coveredRoots);
    } catch (error) {
      notify(ctx, `Rollback preflight skipped: ${String(error)}`);
    }
  });

  pi.on("session_start", async (_event, ctx) => {
    currentTurnIndex = 0;
    guardedTurn = undefined;
    unsafeRootWarned = false;
    emittedPointsSignature = undefined;
    emittedNudgePath = undefined;
    emittedUsernsNote = false;
    labeledEntries.clear();
    watchedPaths.clear();
    clearFileStateCache();
    referencedMemo = undefined;
    agentRun = 0;
    rollbackDisabled = false;
    disabledGapRecorded = false;
    activeNavOp = undefined;
    pendingToolRollback = undefined;
    emittedResultKeys.clear();
    try {
      rollbackDisabled = !rollbackEnabledState(ctx);
      const existing = checkpoints(ctx);
      recentNamedLabels = [...new Set(existing.map((cp) => cp.label).filter((label) => !GENERATED_LABEL.test(label)).reverse())];
      for (const checkpoint of existing) {
        labeledEntries.add(checkpoint.entryId);
        const run = /^(?:rollback-(?:before|after)|auto-before-destructive)-(\d+)-\d+$/.exec(checkpoint.label);
        if (run) agentRun = Math.max(agentRun, Number(run[1]));
      }
      const sessionEntries = typeof ctx.sessionManager.getEntries === "function"
        ? ctx.sessionManager.getEntries()
        : activeEntries(ctx);
      for (const entry of sessionEntries) {
        if (entry.type !== "custom" || entry.customType !== RESULT_TYPE) continue;
        const data = entry.data as RollbackResult | undefined;
        if (data?.version === 1) emittedResultKeys.add(resultKey(entry.id, data));
      }
    } catch {}
    if (pendingFiles.size || pendingRoots.size) {
      notify(ctx, `Rollback dropped ${pendingFiles.size + pendingRoots.size} unflushed capture(s) from the previous session`);
      pendingFiles.clear();
      pendingRoots.clear();
    }
    syncRollbackUiStatus(ctx);
    try {
      if (background.count(ctx)) {
        protectCurrent(ctx);
        await background.sync(ctx);
      }
    } catch (error) {
      notify(ctx, String(error));
    }
    try {
      await executePrune(ctx, true);
    } catch (error) {
      notify(ctx, `Rollback pruning warning: ${String(error)}`);
    }
  });

  pi.on("session_shutdown", async (_event, ctx) => {
    try {
      if (pendingFiles.size || pendingRoots.size) await flushPending(ctx);
    } finally {
      for (const handle of leases.values()) releaseLease(handle);
      leases.clear();
    }
  });

  pi.on("agent_start", async () => {
    agentRun += 1;
    pendingToolRollback = undefined;
  });

  pi.on("turn_start", async (event, ctx) => {
    if (typeof event.turnIndex === "number") currentTurnIndex = event.turnIndex;
    if (rollbackDisabled) return;
    try {
      protectCurrent(ctx);
      await flushPending(ctx);
      await captureExternalChanges(ctx, false);
      await saveCheckpoint(pi, ctx, `rollback-before-${agentRun}-${currentTurnIndex}`, labeledEntries);
    } catch (error) {
      notify(ctx, `Rollback checkpoint skipped: ${String(error)}`);
    }
  });

  pi.on("turn_end", async (_event, ctx) => {
    if (rollbackDisabled) return;
    try {
      protectCurrent(ctx);
      await flushPending(ctx);
      await saveCheckpoint(pi, ctx, `rollback-after-${agentRun}-${currentTurnIndex}`, labeledEntries);
    } catch (error) {
      notify(ctx, `Rollback checkpoint skipped: ${String(error)}`);
    }
  });

  const clip = (value: string, max = 80): string => (value.length > max ? `${value.slice(0, max)}…` : value);
  const resultKey = (entryId: string, result: RollbackResult): string => `${entryId}:${result.createdAt}:${result.ok ? "ok" : "failed"}:${result.files ?? 0}`;

  const rollbackContextNote = (ctx: BranchContext): string | undefined => {
    if (rollbackDisabled) return undefined;
    const entries = activeEntries(ctx);
    const branch: BranchContext = { sessionManager: { getBranch: () => entries } };
    const latest = latestRollbackResult(entries);
    const lines: string[] = [];
    if (latest) {
      const key = resultKey(latest.entryId, latest.data);
      if (!emittedResultKeys.has(key)) {
        emittedResultKeys.add(key);
        lines.push(latest.data.ok
          ? `Rollback ok: restored ${latest.data.files ?? 0} file(s) to "${clip(latest.data.targetLabel ?? latest.data.targetEntryId ?? "unknown")}".`
          : `Rollback failed: ${clip(latest.data.error ?? "unknown error", 200)}`);
      }
    }
    const all = checkpoints(branch);
    const named = all.filter((checkpoint) => !GENERATED_LABEL.test(checkpoint.label));
    const signature = named.map((checkpoint) => `${checkpoint.entryId}:${checkpoint.label}`).join("|");
    if (named.length && signature !== emittedPointsSignature) {
      emittedPointsSignature = signature;
      const recent = named.slice(-5).map((checkpoint) => `"${clip(checkpoint.label, 60)}"`).join(", ");
      lines.push(`Restore points: ${recent}. Save with checkpoint({label}); restore with rollback({targetLabel}).`);
    }
    if (!named.length) emittedPointsSignature = undefined;
    const streak = fileEditFailureStreak(entries);
    if (streak && streak.path !== emittedNudgePath) {
      emittedNudgePath = streak.path;
      const canRollback = all.some((checkpoint) => TURN_END_LABEL.test(checkpoint.label));
      lines.push(`${streak.failures} consecutive failed edits on ${clip(streak.path, 120)} — ${
        canRollback
          ? "fix precisely or rollback({turns:1}) instead of stacking another patch"
          : "fix precisely instead of stacking another patch"
      }.`);
    }
    if (!streak) emittedNudgePath = undefined;
    if (overlayActive && overlayProbe?.backend === "userns" && !emittedUsernsNote) {
      emittedUsernsNote = true;
      lines.push(
        "OverlayFS bash is running in unprivileged userns fallback mode: host uid 0 files appear as uid 65534 (nobody) and setuid binaries like sudo cannot elevate privileges inside bash; this is a namespace mapping artifact, not host corruption.",
      );
    }
    return lines.length ? lines.join("\n") : undefined;
  };

  pi.on("context", (event, ctx) => {
    let note: string | undefined;
    try {
      note = rollbackContextNote(ctx as BranchContext);
    } catch {
      return undefined;
    }
    const kept = event.messages.filter(
      (message) => (message as { customType?: string } | null)?.customType !== CONTEXT_MESSAGE_TYPE,
    );
    if (!note) return kept.length === event.messages.length ? undefined : { messages: kept as typeof event.messages };
    return {
      messages: [
        ...kept,
        {
          role: "custom",
          customType: CONTEXT_MESSAGE_TYPE,
          content: `[pi-rollback] automatic note, not a user message:\n${note}`,
          display: false,
          timestamp: 0,
        },
      ] as typeof event.messages,
    };
  });

  const publishRollbackResult = (result: Omit<RollbackResult, "version" | "createdAt">): RollbackResult => {
    const published: RollbackResult = { ...result, version: 1, createdAt: Date.now() };
    pi.appendEntry(RESULT_TYPE, published);
    pi.events.emit(ROLLBACK_RESULT_EVENT, published);
    return published;
  };

  const runRollback = async (args: RollbackArgs, ctx: ExtensionCommandContext): Promise<void> => {
    let target: ResolvedCheckpoint | undefined;
    let acquiredLock = false;
    try {
      if (args.requestId !== undefined && (!args.requestId.trim() || Buffer.byteLength(args.requestId, "utf8") > 128)) {
        throw new Error("Rollback requestId must be 1-128 bytes");
      }
      if (activeNavOp) {
        const msg = `Rollback skipped because another ${activeNavOp} is already in progress`;
        if (args.requestId !== undefined) publishRollbackResult({ requestId: args.requestId, ok: false, error: msg });
        if (ctx.hasUI) ctx.ui.notify(msg, "warning");
        return;
      }
      await protectCurrentWithRetry(ctx);
      await ctx.waitForIdle();
      if (activeNavOp) {
        const msg = `Rollback skipped because another ${activeNavOp} is already in progress`;
        if (args.requestId !== undefined) publishRollbackResult({ requestId: args.requestId, ok: false, error: msg });
        if (ctx.hasUI) ctx.ui.notify(msg, "warning");
        return;
      }
      activeNavOp = "rollback";
      acquiredLock = true;
      pendingToolRollback = undefined;
      target = findCheckpoint(ctx, args);
      background.assertCovered(ctx, target.resolvedEntryId);
      await flushPending(ctx);
      await background.sync(ctx, true);
      background.assertCovered(ctx, target.resolvedEntryId);
      await captureExternalChanges(ctx, true);
      const sourceEntryId = ctx.sessionManager.getLeafId();
      if (!sourceEntryId) throw new Error("No active session entry to redo");
      let files = 0;
      let redo: RedoRecord;
      const applied: AppliedState[] = [];
      const selected = mutations(ctx).filter((item) => item.seq > target!.seq).sort((a, b) => b.seq - a.seq);

      try {
        const outcome = await applyMutationsFast(pi, selected, "before", options.blobRoot, extraStores, applied);
        files = outcome.files;
        const fileGuards = outcome.fileGuards ?? [];
        redo = {
          version: 1,
          sourceEntryId,
          targetEntryId: target.resolvedEntryId,
          targetLabel: target.label,
          mode: "normal",
          mutations: [...selected].reverse(),
          ...(fileGuards.length > INLINE_REDO_FILE_GUARDS_MAX
            ? { fileGuardsBlob: storeFileGuards(fileGuards, options.blobRoot, { fsync: false }) }
            : { fileGuards }),
          rootGuards: outcome.rootGuards ?? [],
          createdAt: Date.now(),
        };
      } catch (error) {
        await undoApplied(pi, applied, options.blobRoot, extraStores, (message) => notify(ctx, message));
        throw error;
      }

      let result;
      try {
        result = await ctx.navigateTree(target.resolvedEntryId, {
          summarize: args.summarize !== false,
          customInstructions: "Keep only validated findings from the abandoned rollback branch.",
          label: `rollback-${target.label}`,
        });
      } catch (error) {
        await restoreAfterNavigateAbort(pi, ctx, applied, options.blobRoot, extraStores);
        throw error;
      }
      if (result.cancelled) {
        await restoreAfterNavigateAbort(pi, ctx, applied, options.blobRoot, extraStores);
        publishRollbackResult({
          requestId: args.requestId,
          ok: false,
          targetEntryId: target.resolvedEntryId,
          targetLabel: target.label,
          error: "Rollback cancelled",
        });
        return;
      }
      background.afterRestore(ctx);
      try { await packWatchDrainAsync(resolvedBlobRoot, ctx.sessionManager.getSessionId()); } catch {}
      publishRollbackResult({
        requestId: args.requestId,
        ok: true,
        targetEntryId: target.resolvedEntryId,
        targetLabel: target.label,
        files,
      });
      try {
        pi.appendEntry(REDO_TYPE, redo);
      } catch (error) {
        notify(ctx, `Rollback succeeded, but redo could not be recorded: ${String(error)}`);
      }
      rollbackDisabled = !rollbackEnabledState(ctx);
      disabledGapRecorded = false;
      syncRollbackUiStatus(ctx);
      refreshNamedLabels(ctx);
      if (args.continuePrompt?.trim()) {
        try {
          await pi.sendUserMessage(args.continuePrompt.trim());
        } catch (error) {
          notify(ctx, `Rollback succeeded, but the continuation could not be queued: ${String(error)}`);
        }
      }
      if (ctx.hasUI) ctx.ui.notify(`Restored ${files} file(s) and checkpoint ${target.label}`, "info");
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      publishRollbackResult({
        requestId: args.requestId,
        ok: false,
        targetEntryId: target?.resolvedEntryId,
        targetLabel: target?.label,
        error: message,
      });
      if (ctx.hasUI) ctx.ui.notify(message, "error");
    } finally {
      if (acquiredLock) activeNavOp = undefined;
    }
  };

  const runRedo = async (ctx: ExtensionCommandContext): Promise<void> => {
    let acquiredLock = false;
    try {
      if (activeNavOp) {
        if (ctx.hasUI) ctx.ui.notify(`Redo skipped because another ${activeNavOp} is already in progress`, "warning");
        return;
      }
      await ctx.waitForIdle();
      if (activeNavOp) {
        if (ctx.hasUI) ctx.ui.notify(`Redo skipped because another ${activeNavOp} is already in progress`, "warning");
        return;
      }
      activeNavOp = "redo";
      acquiredLock = true;
      const active = activeRedo(ctx);
      if (!active || ctx.sessionManager.getLeafId() !== active.entryId) throw new Error("Nothing to redo, or the rollback branch has advanced");
      await flushPending(ctx);
      if (background.count(ctx)) throw new Error("Redo unavailable while background journals are pending");
      if (ctx.sessionManager.getLeafId() !== active.entryId) throw new Error("Redo unavailable because files changed after rollback");
      const redo = active.data;
      let files = 0;
      const applied: AppliedState[] = [];

      await assertRedoGuards(pi, redo, options.blobRoot, extraStores);
      const redoMutations = redo.mutations ?? [];
      try {
        const outcome = await applyMutationsFast(pi, redoMutations, "after", options.blobRoot, extraStores, applied);
        files = outcome.files;
      } catch (error) {
        await undoApplied(pi, applied, options.blobRoot, extraStores, (message) => notify(ctx, message));
        throw error;
      }
      try { await packWatchDrainAsync(resolvedBlobRoot, ctx.sessionManager.getSessionId()); } catch {}

      let result;
      try {
        result = await ctx.navigateTree(redo.sourceEntryId, { summarize: false });
      } catch (error) {
        await restoreAfterNavigateAbort(pi, ctx, applied, options.blobRoot, extraStores);
        throw error;
      }
      if (result.cancelled) {
        await restoreAfterNavigateAbort(pi, ctx, applied, options.blobRoot, extraStores);
        throw new Error("Redo cancelled");
      }
      const restoredResult = latestRollbackResult(activeEntries(ctx));
      if (restoredResult) emittedResultKeys.add(resultKey(restoredResult.entryId, restoredResult.data));
      rollbackDisabled = !rollbackEnabledState(ctx);
      disabledGapRecorded = false;
      syncRollbackUiStatus(ctx);
      refreshNamedLabels(ctx);
      if (ctx.hasUI) ctx.ui.notify(`Redid ${files} file(s) and restored checkpoint branch ${redo.targetLabel}`, "info");
    } catch (error) {
      if (ctx.hasUI) ctx.ui.notify(error instanceof Error ? error.message : String(error), "error");
    } finally {
      if (acquiredLock) activeNavOp = undefined;
    }
  };

  pi.on("agent_settled", async (_event, ctx) => {
    pendingToolRollback = undefined;
    if (rollbackDisabled) return;
    try {
      protectCurrent(ctx);
      if (pendingFiles.size || pendingRoots.size || background.count(ctx)) await flushPending(ctx);
      await executePrune(ctx, true);
    } catch (error) {
      notify(ctx, `Rollback pruning warning: ${String(error)}`);
    }
  });

  pi.registerCommand("checkpoint", {
    description: "Save a rollback checkpoint (label is free-form text)",
    handler: async (args, ctx) => {
      try {
        if (rollbackDisabled) {
          if (ctx.hasUI) ctx.ui.notify("Rollback tracking is disabled for this session. Run /rollback enable first.", "warning");
          return;
        }
        protectCurrent(ctx);
        let label = args.trim();
        if (!label && ctx.hasUI && typeof ctx.ui.input === "function") {
          const typed = await ctx.ui.input("Checkpoint label (optional)", "free-form, e.g. before the big refactor");
          if (typed === undefined) {
            ctx.ui.notify("Checkpoint cancelled", "info");
            return;
          }
          label = typed.trim();
        }
        await ctx.waitForIdle();
        await flushPending(ctx);
        await captureExternalChanges(ctx, true);
        const finalLabel = label || `checkpoint-${compactTimestamp()}`;
        const checkpoint = await saveCheckpoint(pi, ctx, finalLabel, labeledEntries);
        refreshNamedLabels(ctx);
        if (ctx.hasUI) ctx.ui.notify(checkpoint ? `Checkpoint saved: ${finalLabel}` : "No session entry to checkpoint", checkpoint ? "info" : "warning");
      } catch (error) {
        if (ctx.hasUI) ctx.ui.notify(`Checkpoint failed: ${error instanceof Error ? error.message : String(error)}`, "error");
      }
    },
  });

  pi.registerCommand("rollback-prune", {
    description: "Run rollback snapshot retention policy now",
    handler: async (_args, ctx) => {
      try {
        const report = await executePrune(ctx, false, false);
        const message = report
          ? `Rollback pruning reclaimed ${report.bytesRemoved} byte(s); ${report.remainingBytes} byte(s) remain${report.errors.length ? `; warnings: ${report.errors.join("; ")}` : ""}`
          : pruneConfig.warning ? undefined : "Rollback pruning is disabled by PI_ROLLBACK_PRUNE=0";
        if (message && ctx.hasUI) ctx.ui.notify(message, report?.errors.length ? "warning" : "info");
      } catch (error) {
        notify(ctx, `Rollback pruning warning: ${String(error)}`);
      }
    },
  });

  const ROLLBACK_COMPLETIONS: ReadonlyArray<{ value: string; label: string; description: string }> = [
    { value: "last", label: "last", description: "Undo your last message & its file changes" },
    { value: "disable", label: "disable", description: "Pause rollback tracking for this session" },
    { value: "enable", label: "enable", description: "Resume rollback tracking for this session" },
    { value: "status", label: "status", description: "Show rollback status, overlay mode, and limits" },
    { value: "help", label: "help", description: "Show /rollback usage guide" },
  ];

  const ROLLBACK_HELP_TEXT = [
    "/rollback — interactive restore-point picker (↑/↓ move, Tab filter messages/checkpoints/steps, type to search, Enter rollback)",
    "/rollback last [n] — undo your last message (or last n messages)",
    "/rollback <label> — restore a named /checkpoint (fuzzy match; use label:<name> to disambiguate)",
    "/rollback [<target>] -- <prompt> — roll back and immediately continue with a new prompt",
    "/rollback disable | enable | status — pause/resume tracking for this session (e.g. before bulk cleanup)",
    "/redo — undo the most recent /rollback",
  ].join("\n");

  pi.registerCommand("rollback", {
    description: "Interactive restore-point picker (Tab filters messages/checkpoints/steps) or direct rollback: /rollback [last | <label> | disable | enable | status | help] [-- <continue prompt>]",
    getArgumentCompletions: (prefix: string) => {
      const needle = prefix.trim().toLowerCase();
      const dynamicLabels = recentNamedLabels.map((name) => ({
        value: name,
        label: name,
        description: "Named checkpoint",
      }));
      const all = [...ROLLBACK_COMPLETIONS, ...dynamicLabels];
      const matched = needle
        ? all.filter((item) => item.value.toLowerCase().includes(needle) || item.description.toLowerCase().includes(needle))
        : all;
      return matched.length ? matched : null;
    },
    handler: async (raw, ctx) => {
      try {
        const control = parseRollbackControlCommand(raw);
        if (control === "help") {
          if (ctx.hasUI) ctx.ui.notify(ROLLBACK_HELP_TEXT, "info");
          return;
        }
        if (control === "disable") {
          if (rollbackDisabled) {
            syncRollbackUiStatus(ctx);
            if (ctx.hasUI) ctx.ui.notify("Rollback tracking is already disabled for this session.", "info");
            return;
          }
          await ctx.waitForIdle();
          await flushPending(ctx);
          pendingFiles.clear();
          pendingRoots.clear();
          rollbackDisabled = true;
          disabledGapRecorded = false;
          pi.appendEntry(STATE_TYPE, { version: 1, enabled: false, updatedAt: Date.now() } satisfies RollbackStateRecord);
          syncRollbackUiStatus(ctx);
          if (ctx.hasUI) {
            ctx.ui.notify("Rollback tracking disabled for this session (bash runs directly without OverlayFS/blobs). Run /rollback enable to turn it back on.", "info");
          }
          return;
        }
        if (control === "enable") {
          if (!rollbackDisabled) {
            syncRollbackUiStatus(ctx);
            if (ctx.hasUI) ctx.ui.notify("Rollback tracking is already enabled for this session.", "info");
            return;
          }
          rollbackDisabled = false;
          disabledGapRecorded = false;
          pi.appendEntry(STATE_TYPE, { version: 1, enabled: true, updatedAt: Date.now() } satisfies RollbackStateRecord);
          syncRollbackUiStatus(ctx);
          if (ctx.hasUI) ctx.ui.notify("Rollback tracking re-enabled for this session.", "info");
          return;
        }
        if (control === "status") {
          syncRollbackUiStatus(ctx);
          const count = checkpoints(ctx).length;
          const engineDesc = seccompActive
            ? `${formatSeccompEngineStatus(seccompProbe)} · background drain: ${backgroundDrainMs} ms · bg_task: ${background.available() ? "adapter ready" : "unavailable"} (${background.count(ctx)} pending)`
            : overlayActive
              ? `overlay (${overlayProbe?.backend ?? "auto"})`
              : "journal-only";
          const fileCapDesc = maxFileBytes === 0 ? "unlimited" : `${Math.round(maxFileBytes / (1024 * 1024))} MiB`;
          const limitDesc = `${overlayLimits.maxFiles === 0 ? "unlimited" : overlayLimits.maxFiles} files / ${
            overlayLimits.maxBytes === 0 ? "unlimited" : `${Math.round(overlayLimits.maxBytes / (1024 * 1024))} MiB`
          }`;
          if (ctx.hasUI) {
            ctx.ui.notify(
              `Rollback tracking: ${rollbackDisabled ? "DISABLED" : "ENABLED"} · engine: ${engineDesc} · file cap: ${fileCapDesc} · bulk cap: ${limitDesc} · checkpoints: ${count}`,
              "info",
            );
          }
          return;
        }
        protectCurrent(ctx);
        const pickerRequest = parseRollbackPickerRequest(raw);
        if (pickerRequest && ctx.hasUI && (typeof ctx.ui.custom === "function" || typeof ctx.ui.select === "function")) {
          if (!resolvedCheckpoints(ctx).length) {
            ctx.ui.notify("No restore points yet — save one with /checkpoint <label>.", "info");
            return;
          }
          const picked = await openRollbackPicker(ctx, {
            initialFilter: pickerRequest.filter,
            continuePrompt: pickerRequest.continuePrompt,
            blobRoot: options.blobRoot,
            cwd: ctx.cwd,
          });
          if (!picked) {
            ctx.ui.notify("Rollback cancelled", "info");
            return;
          }
          const nextArgs: RollbackArgs = { ...picked.args };
          if (pickerRequest.continuePrompt !== undefined) nextArgs.continuePrompt = pickerRequest.continuePrompt;
          await runRollback(nextArgs, ctx);
          return;
        }
        if (pickerRequest && raw.trim()) {
          throw new Error("Interactive picker requires TUI; use /rollback last or /rollback <label>.");
        }
        const args = parseRollbackArgs(raw);
        if (args.labelQuery !== undefined) {
          args.targetLabel = resolveLabelQuery(checkpoints(ctx), args.labelQuery);
          delete args.labelQuery;
        }
        await runRollback(args, ctx);
      } catch (error) {
        if (ctx.hasUI) ctx.ui.notify(error instanceof Error ? error.message : String(error), "error");
      }
    },
  });

  pi.registerCommand("redo", {
    description: "Redo the most recent rollback if its branch has not advanced",
    handler: async (_raw, ctx) => {
      try {
        protectCurrent(ctx);
      } catch (error) {
        notify(ctx, `Rollback lease warning: ${String(error)}`);
      }
      await runRedo(ctx);
    },
  });

  pi.registerTool({
    name: "checkpoint",
    label: "Checkpoint",
    description: "Save a rollback checkpoint of the conversation and journaled workspace files. Cheap and safe; call it before risky or hard-to-reverse steps so the rollback tool can restore this point later.",
    promptSnippet: "Save a named rollback checkpoint before risky or hard-to-reverse steps",
    promptGuidelines: [
      "Call checkpoint before risky or hard-to-reverse work — bulk edits across many files, destructive shell commands, dependency or schema migrations, large refactors — and when you reach a stable verified state worth keeping.",
      "Labels are free-form and may contain spaces (for example 'before db migration'); keep them short and descriptive. Roll back to a checkpoint later with the rollback tool's targetLabel, or tell the user to run /rollback <label>.",
    ],
    parameters: Type.Object({
      label: Type.Optional(Type.String({ description: "Short free-form label, e.g. 'before db migration'. Defaults to a timestamp." })),
    }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      if (rollbackDisabled) {
        return {
          content: [{ type: "text", text: "Rollback tracking is currently disabled for this session (user ran /rollback disable). Run /rollback enable before saving checkpoints." }],
          details: { saved: false, disabled: true },
        };
      }
      protectCurrent(ctx);
      await flushPending(ctx);
      await captureExternalChanges(ctx, true);
      const label = (params.label ?? "").trim() || `checkpoint-${compactTimestamp()}`;
      const checkpoint = await saveCheckpoint(pi, ctx, label, labeledEntries);
      refreshNamedLabels(ctx);
      if (!checkpoint) return { content: [{ type: "text", text: "No session entry to checkpoint." }], details: { saved: false } };
      return {
        content: [{ type: "text", text: `Checkpoint saved: ${label}\n\nInstant: /rollback opens an interactive picker (or restore directly with /rollback ${label}).` }],
        details: { saved: true, label },
      };
    },
  });

  pi.registerTool({
    name: "rollback",
    label: "Rollback",
    description: "Queue a rollback: turns=N undoes the last N completed turns, runs=N returns to the start of the Nth agent run back, count=N counts checkpoints back, targetLabel restores a named checkpoint. With no target it returns to the start of the current agent run.",
    promptSnippet: "Roll back conversation and journaled workspace files to an earlier turn, run, or checkpoint",
    promptGuidelines: [
      "Call checkpoint with a short label before risky or hard-to-reverse work (bulk edits, migrations, destructive shell commands); it is cheap and makes an exact restore possible later. Automatic checkpoints already bracket every turn, and destructive shell commands are auto-guarded (label prefix auto-before-destructive).",
      "rollback targets: turns=N undoes the last N completed turns (the useful default for a failed repair), runs=N returns to the start of the Nth agent run back, count=N counts checkpoints back like /rollback <n>, and targetLabel/targetEntryId restore an explicit checkpoint. With no target it returns to the start of the current run. The rollback executes only after your current assistant response finishes (not between tool calls); after calling rollback, do NOT call any more tools — end your response immediately with a brief text message.",
      "Roll back proactively, without waiting for the user, when the same failure repeats, when two consecutive attempts to change the same file both fail, when fixes start spreading across files or overwriting earlier work, or when the evidence shows the approach is wrong. Prefer rollback over stacking another speculative patch.",
      "For an isolated mistake with a clear local fix, use edit instead. Before rolling back proactively, avoid discarding validated work from the current run; use a precise edit or an explicit checkpoint when only part of the run is wrong. Slash commands available to the user are /checkpoint <label>, /rollback (opens an interactive picker; direct forms last [n] | <label> | <n> [-- <continue prompt>]), and /redo.",
    ],
    parameters: Type.Object({
      targetLabel: Type.Optional(Type.String({ description: "Exact or fuzzy (case-insensitive, unique substring) label of a named checkpoint." })),
      targetEntryId: Type.Optional(Type.String()),
      count: Type.Optional(Type.Integer({ minimum: 1, description: "Number of checkpoints back, same as /rollback <n>." })),
      turns: Type.Optional(Type.Integer({ minimum: 1, description: "Undo the last N completed turns." })),
      runs: Type.Optional(Type.Integer({ minimum: 1, description: "Number of agent runs back, landing at the start of that run." })),
      continuePrompt: Type.Optional(Type.String()),
      summarize: Type.Optional(Type.Boolean()),
    }),
    async execute(_id, params, _signal, _onUpdate, ctx) {
      if (params.continuePrompt !== undefined && params.continuePrompt.trim().startsWith("/")) {
        throw new Error("continuePrompt cannot start with '/'");
      }
      const query: RollbackArgs = {};
      if (params.targetLabel !== undefined) query.targetLabel = resolveLabelQuery(checkpoints(ctx), params.targetLabel);
      if (params.targetEntryId !== undefined) query.targetEntryId = params.targetEntryId;
      if (params.count !== undefined) query.count = params.count;
      if (params.turns !== undefined) query.turnCount = params.turns;
      if (params.runs !== undefined) query.runCount = params.runs;
      let target: ResolvedCheckpoint;
      if (
        query.count === undefined && query.runCount === undefined && query.turnCount === undefined
        && query.targetLabel === undefined && query.targetEntryId === undefined
      ) {
        const starts = resolvedCheckpoints(ctx).filter((checkpoint) => isRunStartLabel(checkpoint.label));
        const latest = starts.at(-1);
        if (!latest) throw new Error("No agent run checkpoint to roll back to yet");
        target = latest;
      } else {
        target = findCheckpoint(ctx, query);
      }
      const forwarded: RollbackArgs = { targetEntryId: target.resolvedEntryId };
      if (params.continuePrompt !== undefined) forwarded.continuePrompt = params.continuePrompt;
      if (params.summarize !== undefined) forwarded.summarize = params.summarize;
      const previousPending = pendingToolRollback;
      pendingToolRollback = {
        targetLabel: describeCheckpoint(target),
        targetEntryId: target.resolvedEntryId,
        run: agentRun,
      };
      try {
        await pi.sendUserMessage(`/rollback ${JSON.stringify(forwarded)}`, { deliverAs: "followUp", expandPromptTemplates: true });
      } catch (error) {
        pendingToolRollback = previousPending;
        throw error;
      }
      return {
        content: [{ type: "text", text: `Queued rollback to "${describeCheckpoint(target)}". It executes ONLY after your current response finishes (not between tool calls). Do NOT call any more tools — end your response with a brief text message now so the rollback runs immediately.` }],
        details: { ...forwarded, targetLabel: target.label },
      };
    },
  });

  // Both seccomp backends supervise the command tree until the journal is finalized.
  const createBashDef = (piCodingAgent as Record<string, unknown>).createBashToolDefinition as
    | typeof piCodingAgent.createBashToolDefinition
    | undefined;
  const createLocalBashOps = (piCodingAgent as Record<string, unknown>).createLocalBashOperations as
    | typeof piCodingAgent.createLocalBashOperations
    | undefined;
  if (seccompActive && typeof createBashDef === "function" && typeof createLocalBashOps === "function") {
    const bashDef = createBashDef(process.cwd());
    const backgroundAdvice = 'For long-running background work use bg_task(action="spawn", command=...) when available, or run in the foreground and wait.';
    pi.registerTool({
      ...bashDef,
      description: `${bashDef.description} ${backgroundAdvice}`,
      promptGuidelines: [
        ...(bashDef.promptGuidelines ?? []),
        `With pi-rollback tracking, bash starts cleaning up remaining processes ${backgroundDrainMs} ms after shell exit, even with nohup, setsid, disown or &. ${backgroundAdvice} Run the command directly in bg_task without a trailing &. Local bg_task spawn and watch use independent rollback monitors when the adapter is active. Remote writes are outside rollback.`,
      ],
      async execute(toolCallId: string, params: any, signal: AbortSignal | undefined, onUpdate: any, ctx: any) {
        const effectiveCwd = ctx.cwd || process.cwd();
        if (rollbackDisabled) {
          return createBashDef(effectiveCwd).execute(toolCallId, params, signal, onUpdate, ctx);
        }
        const localOps = createLocalBashOps();
        const prepareSeccompFallbackSnapshots = async (command: string, execCwd: string): Promise<{ roots: number; files: number }> => {
          const execRoot = resolve(execCwd);
          let rootsCaptured = 0;
          let filesCaptured = 0;
          try {
            if (guardDestructive && command && isDestructiveCommand(command)) {
              if (!unsafeSnapshotRoot(execRoot, workspaceRoots) && !pendingRoots.has(execRoot)) {
                const storeBase = sessionStore(ctx.sessionManager.getSessionId(), normalLayoutRoot);
                pendingRoots.set(execRoot, { root: execRoot, before: await capture(pi, execRoot, storeBase, extraStores), storeBase });
                rootsCaptured += 1;
              }
            }
            if (deepTracking) {
              const roots = new Set<string>();
              addRoot(roots, execCwd, workspaceRoots);
              for (const hint of bashPathHints(command, execCwd)) {
                const r = await projectRoot(pi, canonicalMutationPath(hint, execCwd));
                addRoot(roots, r, workspaceRoots);
              }
              for (const root of roots) {
                if (pendingRoots.has(root)) continue;
                const storeBase = sessionStore(ctx.sessionManager.getSessionId(), normalLayoutRoot);
                pendingRoots.set(root, { root, before: await capture(pi, root, storeBase, extraStores), storeBase });
                rootsCaptured += 1;
              }
            }
            const coveredRoots = new Set(pendingRoots.keys());
            filesCaptured += captureBashFileHints(command, execCwd, undefined, coveredRoots);
          } catch (fallbackErr) {
            notify(ctx, `Rollback fallback pre-snapshot warning: ${String(fallbackErr)}`);
          }
          return { roots: rootsCaptured, files: filesCaptured };
        };
        const seccompOps: BashOperations = {
          exec: async (command, execCwd, execOpts) => {
            flushPendingFiles(ctx, "tool");
            let res;
            try {
              const runSeccomp = options.seccompExecutor ?? execWithSeccompCow;
              res = await runSeccomp(command, execCwd, {
                onData: execOpts.onData,
                signal: execOpts.signal,
                timeout: execOpts.timeout,
                env: execOpts.env,
                backgroundDrainMs,
                blobRoot: options.blobRoot,
                maxFileBytes,
                maxFiles: overlayLimits.maxFiles,
                maxBytes: overlayLimits.maxBytes,
                ignorePaths,
                binaryPath: seccompProbe?.binaryPath,
                mode: seccompProbe?.mode,
                backend: seccompProbe?.backend,
              });
            } catch (error) {
              const fallback = await prepareSeccompFallbackSnapshots(command, execCwd);
              const summaryParts: string[] = [];
              if (fallback.roots > 0) summaryParts.push(`${fallback.roots} root snapshot${fallback.roots === 1 ? "" : "s"}`);
              if (fallback.files > 0) summaryParts.push(`${fallback.files} file hint${fallback.files === 1 ? "" : "s"}`);
              const summary = summaryParts.length > 0 ? `captured ${summaryParts.join(" and ")}` : "no static fallback targets captured";
              notify(ctx, `Rollback seccomp-cow execution failed (${String(error)}); fell back to local bash (${summary}).`);
              return localOps.exec(command, execCwd, execOpts);
            }
            if (res.aborted) throw new Error("aborted");
            if (res.timedOut) throw new Error(`timeout:${execOpts.timeout}`);
            if (res.backgroundCleanup) {
              // Include this in the tool result even when there is no interactive UI.
              const warning = `pi-rollback started background process cleanup ${backgroundDrainMs} ms after bash exited. Check task state before retrying. ${backgroundAdvice}`;
              execOpts.onData(Buffer.from(`\n[${warning}]\n`));
              notify(ctx, warning);
            }
            for (const p of res.touchedPaths) pendingFiles.delete(p);
            for (const gap of res.gaps) {
              recordGap(ctx, gap.reason, gap.detail);
            }
            if (res.skippedBulk) {
              const limitText = res.skippedBulk.reason === "files"
                ? `>${res.skippedBulk.limit} files`
                : `>${Math.round(res.skippedBulk.limit / (1024 * 1024))} MiB`;
              notify(
                ctx,
                `Rollback skipped journaling bulk bash command (${limitText}): changes were applied to disk without blob backups. Use /rollback disable for intentional bulk cleanup, or adjust PI_ROLLBACK_MAX_OVERLAY_FILES / PI_ROLLBACK_MAX_OVERLAY_BYTES.`,
              );
            } else {
              appendFileBatch(ctx, res.changes, res.createdDirs, "tool");
              const nonBulkGaps = res.gaps.filter(
                (g) => g.reason === "network-mount" || g.reason === "large-file" || g.reason === "tracee-read-denied",
              );
              if (nonBulkGaps.length && ctx.hasUI) {
                const details = nonBulkGaps.slice(0, 3).map((g) => g.detail).join(", ");
                const more = nonBulkGaps.length > 3 ? ` (+${nonBulkGaps.length - 3} more)` : "";
                ctx.ui.notify(`Rollback skipped ${details}${more} (other files tracked normally)`, "info");
              }
            }
            return { exitCode: res.exitCode };
          },
        };
        return createBashDef(effectiveCwd, { operations: seccompOps }).execute(toolCallId, params, signal, onUpdate, ctx);
      },
    });
  } else if (overlayActive && typeof createBashDef === "function" && typeof createLocalBashOps === "function") {
    pi.registerTool({
      ...createBashDef(process.cwd()),
      async execute(toolCallId: string, params: any, signal: AbortSignal | undefined, onUpdate: any, ctx: any) {
        const effectiveCwd = ctx.cwd || process.cwd();
        if (rollbackDisabled || !canUseOverlayForCwd(effectiveCwd)) {
          return createBashDef(effectiveCwd).execute(toolCallId, params, signal, onUpdate, ctx);
        }
        const localOps = createLocalBashOps();
        const prepareFallbackRootSnapshot = async (command: string, execCwd: string): Promise<void> => {
          const execRoot = resolve(execCwd);
          if (unsafeSnapshotRoot(execRoot, workspaceRoots) || pendingRoots.has(execRoot)) return;
          const needsRoot = deepTracking || (guardDestructive && isDestructiveCommand(command));
          if (!needsRoot) return;
          try {
            const storeBase = sessionStore(ctx.sessionManager.getSessionId(), normalLayoutRoot);
            pendingRoots.set(execRoot, { root: execRoot, before: await capture(pi, execRoot, storeBase, extraStores), storeBase });
          } catch {}
        };
        const overlayOps: BashOperations = {
          exec: async (command, execCwd, execOpts) => {
            if (!canUseOverlayForCwd(execCwd)) return localOps.exec(command, execCwd, execOpts);
            // Flush only prior file-tool writes; keep this command's "bash" pre-snapshots
            // in pendingFiles in case overlay falls back or bash mutates files outside cwd.
            flushPendingFiles(ctx, "tool");
            let ovl;
            try {
              ovl = await execInOverlay(command, execCwd, {
                onData: execOpts.onData,
                signal: execOpts.signal,
                timeout: execOpts.timeout,
                env: execOpts.env,
                backend: overlayProbe?.backend,
              });
            } catch {
              await prepareFallbackRootSnapshot(command, execCwd);
              return localOps.exec(command, execCwd, execOpts);
            }
            try {
              if (ovl.sshConfigStatus === "rejected" || ovl.sshConfigStatus === "bind-failed" || ovl.sshConfigStatus === "remount-ro-failed") {
                const msg = `OverlayFS refused execution (${ovl.sshConfigStatus}): ${ovl.sshConfigDetail ?? "ssh_config.d staging/bind failed"}\n`;
                execOpts.onData(Buffer.from(msg, "utf8"));
                return { exitCode: ovl.exitCode ?? 125 };
              }
              if (!ovl.mounted && !ovl.aborted && !ovl.timedOut) {
                await prepareFallbackRootSnapshot(command, execCwd);
                return localOps.exec(command, execCwd, execOpts);
              }
              if (ovl.aborted || ovl.timedOut) {
                return { exitCode: ovl.exitCode };
              }
              const resolvedCwd = resolve(execCwd);
              const canonicalCwd = canonicalMutationPath(execCwd, execCwd);
              pendingRoots.delete(resolvedCwd);
              pendingRoots.delete(canonicalCwd);
              const { changes, touchedPaths, createdDirs, skippedBulk } = await commitOverlayAsync(
                canonicalCwd,
                ovl.upperDir,
                ovl.deletedRelPaths,
                options.blobRoot,
                { maxFiles: overlayLimits.maxFiles, maxBytes: overlayLimits.maxBytes },
              );
              for (const p of touchedPaths) pendingFiles.delete(p);
              if (skippedBulk) {
                for (const key of [...pendingFiles.keys()]) {
                  if (touchedPaths.some((t) => key === t || isWithin(t, key))) pendingFiles.delete(key);
                }
                const limitText = skippedBulk.reason === "files"
                  ? `>${skippedBulk.limit} files`
                  : `>${Math.round(skippedBulk.limit / (1024 * 1024))} MiB`;
                recordGap(ctx, "bulk-cap", `bulk bash (${limitText})`);
                notify(
                  ctx,
                  `Rollback skipped journaling bulk bash command (${limitText}): changes were applied to disk without blob backups. Use /rollback disable for intentional bulk cleanup, or adjust PI_ROLLBACK_MAX_OVERLAY_FILES / PI_ROLLBACK_MAX_OVERLAY_BYTES.`,
                );
              } else {
                appendFileBatch(ctx, changes, createdDirs, "tool");
              }
              return { exitCode: ovl.exitCode };
            } finally {
              ovl.cleanup();
            }
          },
        };
        return createBashDef(effectiveCwd, { operations: overlayOps }).execute(toolCallId, params, signal, onUpdate, ctx);
      },
    });
  }
}

function relativeSafe(layoutRoot: string, absoluteStore: string): string {
  const rel = resolve(absoluteStore);
  const root = resolve(layoutRoot);
  if (rel === root) return "";
  const prefix = root.endsWith("/") || root.endsWith("\\") ? root : `${root}${process.platform === "win32" ? "\\" : "/"}`;
  if (!rel.startsWith(prefix)) return "..";
  return rel.slice(prefix.length).replaceAll("\\", "/");
}
