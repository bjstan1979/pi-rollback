import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, lstatSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { captureFileState, defaultBlobRoot, sameFileState, type FileState } from "./journal.js";
import { defaultSeccompIgnorePaths } from "./seccomp.js";
import { assertSafeLayoutRoot, createLease } from "./prune.js";
import { safeHash, sessionStore } from "./snapshot-store.js";
import { activeEntries, currentSeq, resolveBatchChanges, rollbackGaps } from "./targets.js";
import { GAP_TYPE, MUTATION_TYPE, type BatchFileChange, type CheckpointContext, type Mutation } from "./types.js";

const OPEN = "pi-rollback-background";
const PROGRESS = "pi-rollback-background-progress";
const CLOSED = "pi-rollback-background-closed";
const CONTROL = "pi-rollback:background-control-v1";
const ID = /^bg_[a-z0-9_]+$/;
const TOKEN = /^[0-9a-f-]{36}$/;

interface Task {
  id: string;
  token: string;
  owner: string;
  watch: boolean;
}
interface Launch {
  id: string;
  sessionId: string;
  phase: "spawn" | "watch" | "poll";
  token?: string;
  prefix?: string[];
  error?: string;
}
interface Control {
  op: "probe" | "status" | "stop";
  available?: boolean;
  running?: boolean;
  stopped?: Promise<void>;
  error?: string;
}
interface Settings {
  root: string;
  blobRoot?: string;
  binary?: string;
  maxFiles: number;
  maxBytes: number;
  maxFileBytes: number;
  drainMs: number;
  ignorePaths: string[];
  enabled(): boolean;
  navigating(): boolean;
  append(ctx: CheckpointContext, changes: BatchFileChange[], dirs: string[]): void;
}

function pending(ctx: CheckpointContext) {
  const tasks = new Map<string, Task & { index: number; through: number }>();
  const entries = activeEntries(ctx);
  const owner = safeHash(ctx.sessionManager.getSessionId());
  for (const [index, entry] of entries.entries()) {
    if (entry.type !== "custom") continue;
    if (entry.customType === OPEN) {
      const task = entry.data as Task;
      if (task?.owner !== owner) continue; // A fork must never stop its parent session's tasks.
      if (!ID.test(task.id) || !TOKEN.test(task.token)) throw new Error("Invalid rollback task identity");
      tasks.set(task.token, { ...task, index, through: 0 });
    }
    if (entry.customType === PROGRESS) {
      const { token, through } = entry.data as { token: string; through: number };
      const task = tasks.get(token);
      if (task && Number.isSafeInteger(through) && through > task.through) task.through = through;
    }
    if (entry.customType === CLOSED) tasks.delete((entry.data as Task).token);
  }
  return [...tasks.values()];
}

function checkState(value: FileState): void {
  if (value?.kind === "missing" || (value?.kind === "symlink" && typeof value.target === "string")) return;
  if (value?.kind === "file" && /^[a-f0-9]{64}$/.test(value.blob) &&
      Number.isInteger(value.mode) && value.mode >= 0 && value.mode <= 0o777) return;
  throw new Error("Malformed background file state");
}

interface Touch {
  us: number;
  path: string;
  before: FileState;
  after?: FileState;
}
interface Report {
  version: number;
  entries: Touch[];
  createdDirs: string[];
  gaps: { detail: string }[];
  skippedBulk?: unknown;
  journalBytes: number;
}

function readRun(base: string, incomplete: boolean, touches: Touch[], dirs: Set<string>): void {
  // The report is published by rename after the last tracee exits. During
  // execution the final line may still be in flight and precedes its syscall.
  const final = existsSync(base + ".json")
    ? JSON.parse(readFileSync(base + ".json", "utf8")) as Report : undefined;
  if (!final && !incomplete) throw new Error("missing final monitor report");
  const bytes = readFileSync(base + ".jsonl");
  const lines = bytes.subarray(0, bytes.lastIndexOf(10) + 1).toString("utf8").split("\n");
  lines.pop();
  if (final && (final.version !== 1 || final.journalBytes !== bytes.length || !lines.length ||
      final.skippedBulk || final.gaps.length)) {
    throw new Error(final.gaps?.[0]?.detail ?? "incomplete monitor report");
  }
  let index = 0;
  for (const [i, line] of lines.entries()) {
    const row = JSON.parse(line);
    if (!Number.isSafeInteger(row.us)) throw new Error("invalid journal timestamp");
    if (i === 0 && row.ready === "trace") continue;
    if (row.gap) throw new Error("monitor gap: " + row.gap);
    const path = row.dir ?? row.path;
    if (!isAbsolute(path) || resolve(path) !== path || path === "/" || path.includes("\0")) {
      throw new Error("invalid monitored path");
    }
    if (row.dir) {
      dirs.add(path);
      continue;
    }
    checkState(row.before);
    const record = final?.entries[index++];
    if (final) {
      if (!record || record.path !== path || !sameFileState(row.before, record.before)) {
        throw new Error("journal and report disagree");
      }
      if (!record.after) throw new Error("missing final state for " + path);
      checkState(record.after);
    }
    touches.push({ us: row.us, path, before: row.before, after: record?.after });
  }
  if (final && index !== final.entries.length) throw new Error("incomplete pre-write journal");
}

function countRuns(dir: string, task: Task): number {
  const state = JSON.parse(readFileSync(join(dir, "task.json"), "utf8"));
  if (state.id !== task.id || state.owner !== task.owner || state.watch !== task.watch ||
      !Number.isSafeInteger(state.runs) || state.runs < 0 || state.runs > 1_000_000) {
    throw new Error("Invalid background journal metadata");
  }
  return state.runs;
}

export function createBackgroundTracking(pi: ExtensionAPI, settings: Settings) {
  const blobs = settings.blobRoot ?? defaultBlobRoot();
  const taskDir = (sessionId: string, token: string) => {
    const dir = join(sessionStore(sessionId, settings.root), "background", token);
    assertSafeLayoutRoot(settings.root);
    assertSafeLayoutRoot(dir, settings.root);
    return dir;
  };
  let traceAvailable: boolean | undefined;

  // A detached runner can outlive Pi. The ordinary lease reaper verifies
  // Linux process start identity and drops this lease once the runner exits.
  pi.events?.on?.("pi-rollback:background-runner-v1", (data) => {
    const task = data as Task & { pid: number; sessionId: string };
    if (!task?.sessionId || !TOKEN.test(task.token) || !Number.isSafeInteger(task.pid) || task.pid < 1) return;
    const owner = safeHash(task.sessionId);
    countRuns(taskDir(task.sessionId, task.token), { ...task, owner, watch: false });
    createLease(settings.root, "normal", "sessions/" + owner, { pid: task.pid });
  });

  // The event bus runs subscribers synchronously and catches exceptions.
  // Explicitly return any preparation error so the runner cannot fall back.
  pi.events?.on?.("pi-rollback:background-v1", (data) => {
    const req = data as Launch;
    if (!req || (req.phase !== "poll" && !settings.enabled())) return;
    try {
      if (!req.sessionId || !ID.test(req.id) || settings.navigating()) throw new Error("Invalid or busy rollback session");
      const binary = settings.binary;
      if (!binary || !(traceAvailable ??= spawnSync(binary, ["--probe", "--backend", "trace"],
        { stdio: "ignore", timeout: 5000 }).status === 0)) {
        throw new Error("Local background rollback requires the Linux trace monitor");
      }
      const token = req.phase === "poll" ? req.token : randomUUID();
      if (!token || !TOKEN.test(token)) throw new Error("Missing background journal identity");
      const task: Task = { id: req.id, owner: safeHash(req.sessionId), token, watch: req.phase !== "spawn" };
      const dir = taskDir(req.sessionId, token);
      let runs = 0;
      if (req.phase === "poll") {
        runs = countRuns(dir, task);
        // Reuse an empty poll slot. A read-only watch should not accumulate
        // thousands of identical reports during a long wait.
        if (runs) {
          const last = join(dir, String(runs - 1));
          if (existsSync(last + ".json")) {
            const report = JSON.parse(readFileSync(last + ".json", "utf8")) as Report;
            if (report.version === 1 && !report.entries.length && !report.createdDirs.length &&
                !report.gaps.length && !report.skippedBulk && report.journalBytes === lstatSync(last + ".jsonl").size) {
              unlinkSync(last + ".json");
              unlinkSync(last + ".jsonl");
              runs--;
            }
          }
        }
      } else {
        mkdirSync(dir, { recursive: true, mode: 0o700 });
      }
      if (req.phase !== "watch") {
        const base = join(dir, String(runs++));
        writeFileSync(base + ".jsonl", "", { mode: 0o600, flag: "wx" });
        const args = [binary, "--backend", "trace", "--blob-root", blobs,
          "--report", base + ".json", "--journal", base + ".jsonl",
          "--max-file-bytes", String(settings.maxFileBytes), "--max-files", String(settings.maxFiles),
          "--max-bytes", String(settings.maxBytes), "--background-drain-ms", String(settings.drainMs)];
        for (const path of defaultSeccompIgnorePaths([...settings.ignorePaths, settings.root])) args.push("--ignore", path);
        req.prefix = [...args, "--"];
      }
      const tmp = join(dir, randomUUID());
      writeFileSync(tmp, JSON.stringify({ ...task, runs }), { mode: 0o600, flag: "wx" });
      renameSync(tmp, join(dir, "task.json"));
      if (req.phase !== "poll") pi.appendEntry(OPEN, task);
      req.token = token;
    } catch (error) {
      req.error = "pi-rollback refused untracked background launch: " + String(error);
    }
  });

  function control(op: Control["op"], sessionId?: string, task?: Task): Control {
    const request = { ...task, sessionId, op } as Control;
    pi.events.emit(CONTROL, request);
    if (request.error) throw new Error(request.error);
    return request;
  }

  async function sync(ctx: CheckpointContext, stop = false): Promise<void> {
    const tasks = pending(ctx);
    if (!tasks.length) return;
    const sessionId = ctx.sessionManager.getSessionId();
    const entries = activeEntries(ctx);
    const latest = new Map<string, { index: number; state: FileState }>();
    const knownDirs = new Set<string>();
    for (let i = tasks[0]!.index + 1; i < entries.length; ++i) {
      const entry = entries[i]!;
      if (entry.customType !== MUTATION_TYPE) continue;
      const mutation = entry.data as Mutation;
      if (mutation.kind === "root") continue;
      for (const dir of mutation.createdDirs ?? []) knownDirs.add(dir);
      const changes = mutation.kind === "file" ? [mutation] : resolveBatchChanges(mutation, blobs);
      for (const c of changes) latest.set(c.path, { index: i, state: c.after });
    }
    const touches: (Touch & { task: typeof tasks[number] })[] = [];
    const dirs = new Set<string>();
    const closed: Task[] = [];
    const progress: { token: string; through: number }[] = [];
    // Retire known terminal failures so later checkpoints can still work.
    // The gap permanently prevents reporting success across the lost interval.
    function markGap(detail: string, affected: Task[]) {
      pi.appendEntry(GAP_TYPE, { version: 1, seq: currentSeq(ctx), reason: "background", detail, createdAt: Date.now() });
      for (const { token } of affected) pi.appendEntry(CLOSED, { token });
    }
    for (const task of tasks) {
      try {
        const dir = taskDir(sessionId, task.token);
        const runs = countRuns(dir, task);
        const status = control("status", sessionId, task);
        const reportReady = () => !runs || existsSync(join(dir, (runs - 1) + ".json"));
        if (stop && status.running && (task.watch || !reportReady())) {
          const stopRequest = control("stop", sessionId, task);
          if (stopRequest.running && !stopRequest.stopped) throw new Error("cannot stop task");
          await stopRequest.stopped;
          if (ctx.hasUI) ctx.ui.notify("Rollback stopped background task " + task.id, "info");
        }
        if (stop) {
          if (task.watch && !status.available) throw new Error("watch controller unavailable");
          const deadline = Date.now() + 4000;
          while (!reportReady() && Date.now() < deadline) await delay(25);
        }
        const running = !stop && (task.watch ? status.running !== false : !reportReady() && status.running === true);
        const rows: Touch[] = [];
        try {
          if (!task.watch && runs !== 1) throw new Error("missing launch journal");
          if (task.through > runs) throw new Error("missing watch journals");
          for (let i = task.through; i < runs; ++i) {
            readRun(join(dir, String(i)), running && i === runs - 1, rows, dirs);
          }
        } catch (error) {
          if (!running && (reportReady() || stop || (status.available && status.running !== true))) {
            markGap(task.id + ": " + String(error), [task]);
          }
          throw error;
        }
        for (const row of rows) touches.push({ ...row, task });
        if (!running) closed.push(task);
        // The most recent poll may still be writing, or its empty slot reused.
        else if (task.watch && runs - 1 > task.through) {
          progress.push({ token: task.token, through: runs - 1 });
        }
      } catch (error) {
        throw new Error(`Background rollback incomplete for ${task.id}: ${String(error)}`);
      }
    }

    // Merge by first intercepted write, not by completion order. An already
    // journaled path uses its last checkpoint image for the next interval.
    touches.sort((a, b) => a.us - b.us);
    const first = new Map<string, typeof touches[number]>();
    const last = new Map<string, typeof touches[number]>();
    for (const row of touches) {
      const prior = last.get(row.path);
      if (prior && prior.task.token !== row.task.token && !sameFileState(prior.before, row.before) &&
          (!prior.after || !sameFileState(prior.after, row.before))) {
        const error = `Conflicting background writes by ${prior.task.id} and ${row.task.id}: ${row.path}`;
        if (closed.includes(prior.task) && closed.includes(row.task)) markGap(error, [prior.task, row.task]);
        throw new Error(error);
      }
      if (!prior) first.set(row.path, row);
      last.set(row.path, row);
    }
    const changes: BatchFileChange[] = [];
    for (const [path, row] of first) {
      const previous = latest.get(path);
      const before = previous && previous.index > row.task.index ? previous.state : row.before;
      const stat = lstatSync(path, { throwIfNoEntry: false });
      if (stat?.isFile() && settings.maxFileBytes && stat.size > settings.maxFileBytes) {
        throw new Error("Oversized background output: " + path);
      }
      if (stat && !stat.isFile() && !stat.isSymbolicLink() && before.kind === "missing") continue;
      const after = captureFileState(path, blobs, { fsync: false });
      const end = last.get(path)!.after;
      if (end && !sameFileState(end, after) && !sameFileState(before, after)) {
        throw new Error("Background output changed after completion: " + path);
      }
      if (!sameFileState(before, after)) changes.push({ path, before, after });
    }
    settings.append(ctx, changes, [...dirs].filter((dir) =>
      !knownDirs.has(dir) && lstatSync(dir, { throwIfNoEntry: false })?.isDirectory()));
    for (const cursor of progress) pi.appendEntry(PROGRESS, cursor);
    for (const task of closed) pi.appendEntry(CLOSED, { token: task.token });
  }

  return {
    sync,
    assertCovered(ctx: CheckpointContext, target: string) {
      const index = activeEntries(ctx).findIndex((e) => e.id === target);
      const gap = rollbackGaps(ctx).find((g) => g.index > index && g.data.reason === "background");
      if (gap) throw new Error("Background rollback incomplete: " + gap.data.detail);
    },
    available: () => Boolean(control("probe").available),
    count: (ctx: CheckpointContext) => pending(ctx).length,
    // A checkpoint inside a task still contains its OPEN entry. Navigating
    // there restores files, never a process or its later journal.
    afterRestore(ctx: CheckpointContext) {
      for (const task of pending(ctx)) pi.appendEntry(CLOSED, { token: task.token });
    },
  };
}
