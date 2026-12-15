import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, symlinkSync, utimesSync, writeFileSync, writeSync, closeSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, win32 } from "node:path";
import { getAgentDir, type ExtensionAPI } from "@earendil-works/pi-coding-agent";
import rollbackExtension, {
  capture as captureSnapshot,
  parseRollbackArgs,
  fileEditFailureStreak,
  resolveLabelQuery,
  restore as restoreSnapshot,
  ROLLBACK_RESULT_EVENT,
  safeHash,
  validateStagedPaths,
  sessionStore as sessionSnapshotStore,
  snapshotDir as snapshotDirectory,
  parseWorkspaceRoots,
  unsafeSnapshotRoot,
} from "./index.js";
import {
  bashFileMutationHints,
  bashPathHints,
  captureFileState as captureState,
  isDestructiveCommand,
  mutationPaths,
  restoreFileState as restoreState,
  seedStatMemo,
  storeBlob,
  verifyBlobIntegrity,
  type FileState,
} from "./journal.js";
import {
  daemonSocketPath,
  nativeRpcAsync,
  packGcCompactSync,
  packReadBlobSync,
  packVerifyBlobSync,
  packWatchDrainAsync,
  packWatchRegisterAsync,
  shutdownAllDaemonsSync,
  shutdownDaemonSync,
} from "./native-store.js";
import { currentSeq, mutations, parseRollbackControlCommand, parseRollbackPickerRequest, rollbackGaps } from "./targets.js";
import { buildRollbackPickerItems, buildRollbackPreview, filterRollbackPickerItems, truncateAnsi } from "./picker.js";
import { createBackgroundTracking } from "./background.js";
import { canonicalizePath } from "./workspace-roots.js";
import { GAP_TYPE } from "./types.js";

const cleanup: string[] = [];
const testLayouts = new Map<string, string>();

function testLayout(name = "default"): string {
  let path = testLayouts.get(name);
  if (!path) {
    path = mkdtempSync(join(tmpdir(), "pi-rollback-test-store-"));
    testLayouts.set(name, path);
    cleanup.push(path);
  }
  return path;
}

function snapshotDir(cwd: string, storeBase = testLayout()): string {
  return snapshotDirectory(cwd, storeBase);
}

function sessionStore(sessionId: string): string {
  return sessionSnapshotStore(sessionId, testLayout("sessions"));
}

function capture(pi: ExtensionAPI, cwd: string, storeBase = testLayout()): Promise<string> {
  return captureSnapshot(pi, cwd, storeBase);
}

function restore(pi: ExtensionAPI, cwd: string, target: string, storeBase = testLayout()): Promise<{ files: number; before: string }> {
  return restoreSnapshot(pi, cwd, target, storeBase);
}

function captureFileState(path: string): FileState {
  return captureState(path, testLayout("blobs"));
}

function restoreFileState(path: string, state: FileState): void {
  restoreState(path, state, testLayout("blobs"));
}

afterEach(() => {
  shutdownAllDaemonsSync();
  for (const path of cleanup.splice(0)) rmSync(path, { recursive: true, force: true });
  testLayouts.clear();
});
test("parses last/checkpoint/entry targets in both human and JSON forms", () => {
  assert.deepEqual(parseRollbackArgs("last"), { runCount: 1 });
  assert.deepEqual(parseRollbackArgs("last 3 -- retry"), { runCount: 3, continuePrompt: "retry" });
  assert.deepEqual(parseRollbackArgs("4"), { count: 4 });
  assert.deepEqual(parseRollbackArgs('{"turnCount":1}'), { turnCount: 1 });
  assert.deepEqual(parseRollbackArgs('{"runCount":2,"count":1}'), { runCount: 2, count: 1 });
  assert.throws(() => parseRollbackArgs('{"turnCount":0}'), /turnCount must be a positive integer/);
  // Legacy run/turn prefixes are no longer reserved, so free-form labels work naturally.
  assert.deepEqual(parseRollbackArgs("turn 1"), { labelQuery: "turn 1" });
  assert.deepEqual(parseRollbackArgs("run 2"), { labelQuery: "run 2" });
  assert.deepEqual(parseRollbackArgs("label:turn 1"), { labelQuery: "turn 1" });
});

test("parses human-friendly rollback commands and retains JSON compatibility", () => {
  assert.deepEqual(parseRollbackArgs("before-refactor"), { labelQuery: "before-refactor" });
  assert.deepEqual(parseRollbackArgs("before the big refactor"), { labelQuery: "before the big refactor" });
  assert.deepEqual(parseRollbackArgs("label:last"), { labelQuery: "last" });
  assert.deepEqual(parseRollbackArgs("before-refactor -- Try the smaller fix."), {
    labelQuery: "before-refactor",
    continuePrompt: "Try the smaller fix.",
  });
  assert.deepEqual(parseRollbackArgs("entry:message-42"), { targetEntryId: "message-42" });
  assert.deepEqual(parseRollbackArgs("2 -- Retry carefully."), { count: 2, continuePrompt: "Retry carefully." });
  assert.deepEqual(parseRollbackArgs("Last -- Start over"), { runCount: 1, continuePrompt: "Start over" });
  assert.deepEqual(parseRollbackArgs('{"runCount":1,"requestId":"remote"}'), { runCount: 1, requestId: "remote" });
  assert.deepEqual(parseRollbackArgs('{"targetLabel":"before-refactor"}'), { targetLabel: "before-refactor" });
  assert.throws(() => parseRollbackArgs("before-refactor --"), /Missing continuation prompt/);
  assert.throws(() => parseRollbackArgs('{"continuePrompt":1}'), /continuePrompt must be a string/);
  assert.throws(() => parseRollbackArgs('{"count":0}'), /count must be a positive integer/);
  assert.throws(() => parseRollbackArgs('{"typo":1}'), /Unknown rollback option/);
});

test("resolves free-form checkpoint label queries", () => {
  const base = { version: 2 as const, entryId: "e", seq: 0, createdAt: 0, mode: "normal" as const };
  const all = [
    { ...base, label: "before refactor" },
    { ...base, label: "Before Migration" },
    { ...base, label: "rollback-before-1-0" },
  ];
  assert.equal(resolveLabelQuery(all, "before refactor"), "before refactor");
  assert.equal(resolveLabelQuery(all, "before migration"), "Before Migration");
  assert.equal(resolveLabelQuery(all, "refactor"), "before refactor");
  assert.equal(resolveLabelQuery([{ ...base, label: "run 2" }], "run 2"), "run 2");
  assert.throws(() => resolveLabelQuery(all, "before"), /Ambiguous/);
  assert.throws(() => resolveLabelQuery(all, "missing"), /No checkpoint matching/);
});

test("destructive command detection stays conservative", () => {
  assert.equal(isDestructiveCommand("rm -rf build"), true);
  assert.equal(isDestructiveCommand("cd /repo && git reset --hard HEAD~1"), true);
  assert.equal(isDestructiveCommand("git clean -fdx"), true);
  assert.equal(isDestructiveCommand("git checkout -- ."), true);
  assert.equal(isDestructiveCommand("git restore src/"), true);
  assert.equal(isDestructiveCommand("find . -name '*.log' -delete"), true);
  assert.equal(isDestructiveCommand("echo 'DROP TABLE users' | psql"), true);
  assert.equal(isDestructiveCommand("Remove-Item -Recurse tmp"), true);
  assert.equal(isDestructiveCommand("dd if=img.iso of=/dev/sda"), true);
  assert.equal(isDestructiveCommand("printf changed > demo.txt"), false);
  assert.equal(isDestructiveCommand("git status"), false);
  assert.equal(isDestructiveCommand("git checkout -b feature"), false);
  assert.equal(isDestructiveCommand("npm install"), false);
  assert.equal(isDestructiveCommand("echo firmware-update"), false);
});

function exec(command: string, args: string[], options?: { cwd?: string }) {
  const process = spawnSync(command, args, { cwd: options?.cwd, encoding: "utf8" });
  return Promise.resolve({ stdout: process.stdout, stderr: process.stderr, code: process.status ?? 1, killed: false });
}

function mockPi(): ExtensionAPI {
  return { exec } as ExtensionAPI;
}

function harness(cwd: string, options: { deepTracking?: boolean; guardDestructive?: boolean; seccompBash?: boolean; seccompExecutor?: any; overlayBash?: boolean; maxFileBytes?: number; ignorePaths?: string[]; maxOverlayFiles?: number; maxOverlayBytes?: number; workspaceRoots?: string[]; sendUserMessageError?: Error; pruneSettings?: Record<string, unknown>; selectChoice?: string | undefined; selectResolver?: (choices: string[]) => string | undefined; confirmValue?: boolean; inputValue?: string | undefined; noUI?: boolean; execImpl?: typeof exec } = {}) {
  cleanup.push(sessionStore("session-test"));
  const handlers: Record<string, (event: any, ctx: any) => Promise<any>> = {};
  const commands: Record<string, (args: string, ctx: any) => Promise<void>> = {};
  const commandDefs: Record<string, { handler: (args: string, ctx: any) => Promise<void>; getArgumentCompletions?: (prefix: string) => any }> = {};
  const tools: string[] = [];
  const toolDefs: Record<string, any> = {};
  const entries: any[] = [{ id: "message-0", type: "message", parentId: null, message: { role: "user", content: [{ type: "text", text: "first user message" }] } }];
  let leaf = "message-0";
  const branch = () => {
    const active: any[] = [];
    let current: string | null = leaf;
    while (current) {
      const entry = entries.find((item) => item.id === current);
      if (!entry) break;
      active.unshift(entry);
      current = entry.parentId;
    }
    return active;
  };
  let next = 0;
  let msgCount = 0;
  const pushUser = (text: string) => {
    const entry = { id: `user-msg-${++msgCount}`, type: "message", parentId: leaf, message: { role: "user", content: [{ type: "text", text }] } };
    entries.push(entry);
    leaf = entry.id;
    return entry;
  };
  let navigatedTo: string | undefined;
  const notifications: string[] = [];
  const statuses = new Map<string, string | undefined>();
  const sentMessages: Array<{ content: string; options: unknown }> = [];
  const emitted: Array<{ event: string; data: unknown }> = [];
  const pi = {
    exec: options.execImpl ?? exec,
    events: { emit(event: string, data: unknown) { emitted.push({ event, data }); } },
    on(name: string, handler: (event: any, ctx: any) => Promise<any>) { handlers[name] = handler; },
    registerCommand(name: string, cmdOpts: { handler: (args: string, ctx: any) => Promise<void>; getArgumentCompletions?: (prefix: string) => any }) {
      commands[name] = cmdOpts.handler;
      commandDefs[name] = cmdOpts;
    },
    registerTool(tool: { name: string }) { tools.push(tool.name); toolDefs[tool.name] = tool; },
    setLabel() {},
    appendEntry(customType: string, data: unknown) {
      const entry = { id: `custom-${++next}`, type: "custom", customType, data, parentId: leaf };
      entries.push(entry);
      leaf = entry.id;
    },
    async sendUserMessage(content: string, sendOptions: unknown) {
      if (options.sendUserMessageError) throw options.sendUserMessageError;
      sentMessages.push({ content, options: sendOptions });
    },
  } as unknown as ExtensionAPI;
  const ctx = {
    cwd,
    hasUI: !options.noUI,
    ui: {
      notify(message: string) { notifications.push(message); },
      setStatus(key: string, text: string | undefined) { statuses.set(key, text); },
      async select(_title: string, choices: string[]) {
        if (options.selectResolver) return options.selectResolver(choices);
        return options.selectChoice !== undefined && choices.includes(options.selectChoice) ? options.selectChoice : undefined;
      },
      async input(_title: string, _placeholder?: string) { return options.inputValue; },
      async confirm(_title: string, _message: string) { return options.confirmValue ?? true; },
    },
    sessionManager: {
      getLeafId: () => leaf,
      getSessionId: () => "session-test",
      getSessionFile: () => undefined,
      getBranch: branch,
      getEntries: () => entries,
    },
    async waitForIdle() {},
    async navigateTree(target: string) {
      assert.ok(entries.some((entry) => entry.id === target), `missing navigation target ${target}`);
      navigatedTo = target;
      leaf = target;
      return { cancelled: false };
    },
  };
  const oldDeepTracking = process.env.PI_ROLLBACK_DEEP_TRACKING;
  const oldGuardDestructive = process.env.PI_ROLLBACK_GUARD_DESTRUCTIVE;
  const pruneRoot = mkdtempSync(join(tmpdir(), "pi-rollback-harness-store-"));
  cleanup.push(pruneRoot);
  if (options.pruneSettings) writeFileSync(join(pruneRoot, "settings.json"), JSON.stringify(options.pruneSettings));
  const pruneEnvNames = [
    "PI_ROLLBACK_PRUNE",
    "PI_ROLLBACK_RETENTION_DAYS",
    "PI_ROLLBACK_MAX_STORE_GB",
    "PI_ROLLBACK_PRUNE_INTERVAL_HOURS",
    "PI_ROLLBACK_MIGRATION_GRACE_DAYS",
  ] as const;
  const oldPruneEnv = new Map(pruneEnvNames.map((name) => [name, process.env[name]]));
  for (const name of pruneEnvNames) delete process.env[name];
  if (options.deepTracking) process.env.PI_ROLLBACK_DEEP_TRACKING = "1";
  else delete process.env.PI_ROLLBACK_DEEP_TRACKING;
  if (options.guardDestructive === false) process.env.PI_ROLLBACK_GUARD_DESTRUCTIVE = "0";
  else delete process.env.PI_ROLLBACK_GUARD_DESTRUCTIVE;
  try {
    rollbackExtension(pi, {
      normalLayoutRoot: pruneRoot,
      blobRoot: testLayout("blobs"),
      pruneSettingsPath: join(pruneRoot, "settings.json"),
      workspaceRoots: options.workspaceRoots,
      seccompBash: options.seccompBash ?? false,
      seccompExecutor: options.seccompExecutor,
      maxFileBytes: options.maxFileBytes,
      ignorePaths: options.ignorePaths,
      overlayBash: options.overlayBash,
      maxOverlayFiles: options.maxOverlayFiles,
      maxOverlayBytes: options.maxOverlayBytes,
    });
  } finally {
    if (oldDeepTracking === undefined) delete process.env.PI_ROLLBACK_DEEP_TRACKING; else process.env.PI_ROLLBACK_DEEP_TRACKING = oldDeepTracking;
    if (oldGuardDestructive === undefined) delete process.env.PI_ROLLBACK_GUARD_DESTRUCTIVE; else process.env.PI_ROLLBACK_GUARD_DESTRUCTIVE = oldGuardDestructive;
    for (const name of pruneEnvNames) {
      const value = oldPruneEnv.get(name);
      if (value === undefined) delete process.env[name]; else process.env[name] = value;
    }
  }
  return { handlers, commands, commandDefs, tools, toolDefs, entries, ctx, notifications, statuses, sentMessages, emitted, pruneRoot, pushUser, navigatedTo: () => navigatedTo, activeEntries: branch };
}

test("root snapshot restores files without touching the project git index", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-root-"));
  cleanup.push(cwd, snapshotDir(cwd));
  writeFileSync(join(cwd, "kept.txt"), "before\n");
  assert.equal(spawnSync("git", ["init"], { cwd }).status, 0);
  assert.equal(spawnSync("git", ["add", "kept.txt"], { cwd }).status, 0);
  const projectIndex = readFileSync(join(cwd, ".git", "index"));
  const pi = mockPi();
  const target = await capture(pi, cwd);
  assert.deepEqual(readFileSync(join(cwd, ".git", "index")), projectIndex);
  writeFileSync(join(cwd, "kept.txt"), "after\n");
  writeFileSync(join(cwd, "created.txt"), "new\n");

  assert.equal((await restore(pi, cwd, target)).files, 2);
  assert.equal(readFileSync(join(cwd, "kept.txt"), "utf8"), "before\n");
  assert.equal(existsSync(join(cwd, "created.txt")), false);
});

test("staged-path validator checks component boundaries and literal NUL-delimited names", () => {
  const root = "/workspace";
  const gitDir = "/workspace/custom [store]/sessions/id/repo";
  for (const path of [".pi/.rollback-snapshots/x", "deep/work/.pi/agent/rollback-snapshots/x", "custom [store]/sessions/id/repo/index", "custom [store]/sessions/x", ".pi/.rollback-snapshots"]) {
    assert.throws(() => validateStagedPaths(`${path}\0`, root, gitDir), /Snapshot refused.*snapshot store/);
  }
  validateStagedPaths("", root, gitDir);
  validateStagedPaths(" sessions/user.json\0.pi/agent/sessions/user.json\0deep/.pi/sessions/x\0.pi/.rollback-snapshots-copy/x\0custom s/sessions/x\0name\\with-backslash\0newline\nfile \0", root, gitDir);
  assert.throws(() => validateStagedPaths("unterminated", root, gitDir), /NUL termination/);
});

for (const scope of ["ancestor", "agent"] as const) {
  test(`nested stores stay out of repeated normal captures from ${scope}, including a dirty old index`, async () => {
    const base = mkdtempSync(join(tmpdir(), "pi-rollback-nested-"));
    cleanup.push(base);
    const agent = join(base, ".pi", "agent");
    mkdirSync(agent, { recursive: true });
    const cwd = scope === "agent" ? agent : base;
    const storeBase = sessionSnapshotStore("nested-test", join(agent, "rollback-snapshots"));
      const gitDir = snapshotDirectory(cwd, storeBase);
      const reserved = [".pi/.rollback-snapshots/old/index", ".pi/agent/rollback-snapshots/old/objects/blob",
        "arbitrary/deep/worktree/.pi/.rollback-snapshots/old/objects/blob",
        "arbitrary/deep/worktree/.pi/agent/rollback-snapshots/old/index"];
      const ordinary = ["kept.txt", "sessions/user.json", ".pi/sessions/user.json", ".pi/agent/sessions/user.json",
        "arbitrary/deep/worktree/.pi/sessions/user.json", "literal[*]? file\n.txt", " leading and trailing "];
      for (const path of [...reserved, ...ordinary]) {
        mkdirSync(join(cwd, path, ".."), { recursive: true });
        writeFileSync(join(cwd, path), "before\n");
      }
      mkdirSync(join(cwd, "empty/.pi/.rollback-snapshots"), { recursive: true });
      mkdirSync(gitDir, { recursive: true });
      const initialized = spawnSync("git", ["--git-dir", gitDir, "--work-tree", cwd, "init"], { cwd, encoding: "utf8" });
      assert.equal(initialized.status, 0, initialized.stderr);
      // Simulate an old shadow index that already tracked a reserved path.
      assert.equal(spawnSync("git", ["--git-dir", gitDir, "--work-tree", cwd, "add", "-f", "--", reserved[0]!], { cwd }).status, 0);
      const target = await captureSnapshot(mockPi(), cwd, storeBase);
      const list = spawnSync("git", ["--git-dir", gitDir, "ls-tree", "-rz", "--name-only", target], { encoding: "utf8" });
      assert.equal(list.status, 0);
      assert.deepEqual(list.stdout.split("\0").filter(Boolean).sort(), [...ordinary].sort());
      const rules = readFileSync(join(gitDir, "info/exclude"), "utf8");
      assert.ok(rules.includes("**/.pi/.rollback-snapshots/\n"));
      assert.ok(rules.includes("**/.pi/agent/rollback-snapshots/\n"));
      assert.equal(await captureSnapshot(mockPi(), cwd, storeBase), target);
      for (const path of ordinary) writeFileSync(join(cwd, path), "after\n");
      assert.equal((await restoreSnapshot(mockPi(), cwd, target, storeBase)).files, ordinary.length);
      for (const path of [...ordinary, ...reserved]) assert.equal(readFileSync(join(cwd, path), "utf8"), "before\n");
    assert.equal(await captureSnapshot(mockPi(), cwd, storeBase), target);
  });
}

test("dynamic snapshot store exclusions escape literal glob characters without hiding user sessions", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-literal-store-"));
  cleanup.push(cwd);
  const storeBase = sessionSnapshotStore("literal", join(cwd, "custom [store]*? #!", "snapshots"));
  mkdirSync(join(cwd, "sessions"));
  writeFileSync(join(cwd, "sessions/user.json"), "user data\n");
  const tree = await captureSnapshot(mockPi(), cwd, storeBase);
  assert.equal(await captureSnapshot(mockPi(), cwd, storeBase), tree);
  const listed = spawnSync("git", ["--git-dir", snapshotDirectory(cwd, storeBase), "ls-tree", "-rz", "--name-only", tree], { encoding: "utf8" });
  assert.equal(listed.status, 0);
  assert.equal(listed.stdout, "sessions/user.json\0");
});

for (const injected of ["nested/.pi/.rollback-snapshots/old/blob", "nested/.pi/agent/rollback-snapshots/old/blob", "custom-store/sessions/old/blob"]) {
  test(`capture fails closed before write-tree/ref if ignore rules fail: ${injected}`, async () => {
    const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-reject-store-"));
    cleanup.push(cwd);
    const storeBase = sessionSnapshotStore("injection", join(cwd, "custom-store"));
    const gitDir = snapshotDirectory(cwd, storeBase);
    mkdirSync(join(cwd, injected, ".."), { recursive: true });
    writeFileSync(join(cwd, injected), "must not snapshot\n");
    const calls: string[][] = [];
    const pi = {
      async exec(command: string, args: string[], options?: { cwd?: string }) {
        calls.push(args);
        if (args.includes("add")) writeFileSync(join(gitDir, "info/exclude"), "");
        return exec(command, args, options);
      },
    } as ExtensionAPI;
    await assert.rejects(captureSnapshot(pi, cwd, storeBase), /Snapshot refused: staged rollback snapshot store path/);
    assert.equal(calls.some((args) => args.includes("write-tree") || args.includes("update-ref")), false);
    assert.ok(calls.some((args) => args.includes("ls-files") && args.includes("-z")));
    const refs = spawnSync("git", ["--git-dir", gitDir, "for-each-ref"], { encoding: "utf8" });
    assert.equal(refs.status, 0);
    assert.equal(refs.stdout, "");
  });
}

test("empty workspaces capture and repeat successfully", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-empty-"));
  cleanup.push(cwd);
  const target = await capture(mockPi(), cwd);
  assert.equal(await capture(mockPi(), cwd), target);
  assert.equal((await restore(mockPi(), cwd, target)).files, 0);
});

test("snapshot keeps readable files when Git skips an unindexable path", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-unreadable-"));
  const gitDir = snapshotDir(cwd);
  cleanup.push(cwd, gitDir);
  writeFileSync(join(cwd, "kept.txt"), "kept\n");
  writeFileSync(join(cwd, "runtime.lock"), "unreadable\n");
  let fatal = false;
  const pi = {
    async exec(command: string, args: string[], options?: { cwd?: string }) {
      if (args.includes("--ignore-errors")) {
        if (fatal) return { stdout: "", stderr: "fatal storage failure", code: 128, killed: false };
        const staged = await exec(command, [...args.slice(0, -1), "kept.txt"], options);
        return { ...staged, stderr: 'error: open("runtime.lock"): Permission denied', code: 1 };
      }
      return exec(command, args, options);
    },
  } as ExtensionAPI;

  const tree = await capture(pi, cwd);
  const listed = spawnSync("git", ["--git-dir", gitDir, "ls-tree", "-r", "--name-only", tree], { encoding: "utf8" });
  assert.equal(listed.status, 0);
  assert.equal(listed.stdout, "kept.txt\n");
  fatal = true;
  await assert.rejects(capture(pi, cwd), /fatal storage failure/);
});

test("snapshot repositories are isolated by session", () => {
  assert.notEqual(snapshotDir("/work", sessionStore("session-a")), snapshotDir("/work", sessionStore("session-b")));
});

test("concurrent sessions cannot overwrite each other's capture index", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-concurrent-sessions-"));
  const storeA = sessionStore("concurrent-a");
  const storeB = sessionStore("concurrent-b");
  cleanup.push(cwd, storeA, storeB);
  const file = join(cwd, "demo.txt");
  let release!: () => void;
  const gate = new Promise<void>((resolve) => { release = resolve; });
  let reachedWriteTree!: () => void;
  const paused = new Promise<void>((resolve) => { reachedWriteTree = resolve; });
  const delayedPi = {
    async exec(command: string, args: string[], options?: { cwd?: string }) {
      if (args.includes("write-tree")) {
        reachedWriteTree();
        await gate;
      }
      return exec(command, args, options);
    },
  } as ExtensionAPI;

  writeFileSync(file, "snapshot A\n");
  const captureA = capture(delayedPi, cwd, storeA);
  await paused;
  writeFileSync(file, "snapshot B\n");
  const treeB = await capture(mockPi(), cwd, storeB);
  release();
  const treeA = await captureA;
  assert.notEqual(treeA, treeB);
});

test("captured trees remain reachable after later captures and Git pruning", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-pinned-tree-"));
  const gitDir = snapshotDir(cwd);
  cleanup.push(cwd, gitDir);
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "snapshot A\n");
  const treeA = await capture(mockPi(), cwd);
  writeFileSync(file, "snapshot B\n");
  await capture(mockPi(), cwd);
  assert.equal(spawnSync("git", ["--git-dir", gitDir, "prune", "--expire", "now"]).status, 0);
  assert.equal(spawnSync("git", ["--git-dir", gitDir, "cat-file", "-e", treeA]).status, 0);
});

test("restore never deletes files when Git cannot inspect the target tree", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-inspection-failure-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "target\n");
  const target = await capture(mockPi(), cwd);
  writeFileSync(file, "current\n");
  const pi = {
    async exec(command: string, args: string[], options?: { cwd?: string }) {
      if (args.includes("diff")) return { stdout: "", stderr: "repository I/O failure", code: 128, killed: false };
      return exec(command, args, options);
    },
  } as ExtensionAPI;

  await assert.rejects(restore(pi, cwd, target), /original workspace state could not be restored/);
  assert.equal(readFileSync(file, "utf8"), "current\n");
});

test("restore reverses files already changed when a later checkout fails", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-partial-failure-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const first = join(cwd, "a.txt");
  const second = join(cwd, "b.txt");
  writeFileSync(first, "target\n");
  writeFileSync(second, "target\n");
  const target = await capture(mockPi(), cwd);
  writeFileSync(first, "current\n");
  writeFileSync(second, "current\n");
  let checkouts = 0;
  const pi = {
    async exec(command: string, args: string[], options?: { cwd?: string }) {
      if (args.includes("checkout") && ++checkouts === 1) {
        // Simulate Git changing part of a batch before returning an error.
        writeFileSync(first, "target\n");
        return { stdout: "", stderr: "injected checkout failure", code: 1, killed: false };
      }
      return exec(command, args, options);
    },
  } as ExtensionAPI;

  await assert.rejects(restore(pi, cwd, target), /injected checkout failure/);
  assert.equal(readFileSync(first, "utf8"), "current\n");
  assert.equal(readFileSync(second, "utf8"), "current\n");
});

test("normal mode rollback and redo restore files plus the original checkpoint branch", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-cwd-"));
  const external = mkdtempSync(join(tmpdir(), "pi-rollback-external-"));
  cleanup.push(cwd, external, snapshotDir(cwd), snapshotDir(external));
  const file = join(external, "demo.txt");
  writeFileSync(file, "original\n");
  const run = harness(cwd);

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "modified outside cwd\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);
  assert.equal(readFileSync(file, "utf8"), "modified outside cwd\n");
  const originalLeaf = run.ctx.sessionManager.getLeafId();
  const originalLabels = run.activeEntries().flatMap((entry) => entry.data?.label ? [entry.data.label] : []);

  await run.commands.rollback!("1", run.ctx);
  assert.equal(readFileSync(file, "utf8"), "original\n");
  // The rollback lands on the checkpoint entry itself, so the restore point it
  // used stays available instead of truncating itself away.
  const restorePoint = run.activeEntries().find((entry) => entry.customType === "pi-rollback-checkpoint" && entry.data?.label === "rollback-before-1-0");
  assert.ok(restorePoint);
  assert.equal(run.navigatedTo(), restorePoint.id);

  await run.commands.redo!("", run.ctx);
  assert.equal(readFileSync(file, "utf8"), "modified outside cwd\n");
  assert.equal(run.navigatedTo(), originalLeaf);
  assert.deepEqual(run.activeEntries().flatMap((entry) => entry.data?.label ? [entry.data.label] : []), originalLabels);
});

test("externalizes large redo fileGuards (>64) to fileGuardsBlob, rejects modified guard, and redoes cleanly", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-ext-guards-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const files: string[] = [];
  for (let i = 0; i < 80; i += 1) {
    const p = join(cwd, `f_${i}.txt`);
    writeFileSync(p, `orig-${i}\n`);
    files.push(p);
  }
  const run = harness(cwd);
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  for (let i = 0; i < files.length; i += 1) {
    await run.handlers.tool_call!({ toolName: "write", input: { path: files[i]! } }, run.ctx);
    writeFileSync(files[i]!, `mod-${i}\n`);
  }
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.commands.rollback!('{"runCount":1}', run.ctx);
  const redoEntry = run.activeEntries().findLast((entry) => entry.customType === "pi-rollback-redo");
  assert.ok(redoEntry);
  assert.equal(typeof redoEntry.data?.fileGuardsBlob, "string");
  assert.match(redoEntry.data.fileGuardsBlob, /^[0-9a-f]{64}$/);
  assert.equal(redoEntry.data?.fileGuards, undefined);
  for (let i = 0; i < files.length; i += 1) {
    assert.equal(readFileSync(files[i]!, "utf8"), `orig-${i}\n`);
  }

  // Tampering one guarded file must block redo; reverting it allows full redo of all 80 files.
  writeFileSync(files[42]!, "tampered\n");
  await run.commands.redo!("", run.ctx);
  assert.match(run.notifications.at(-1)!, /Redo unavailable because/);
  writeFileSync(files[42]!, "orig-42\n");

  await run.commands.redo!("", run.ctx);
  for (let i = 0; i < files.length; i += 1) {
    assert.equal(readFileSync(files[i]!, "utf8"), `mod-${i}\n`);
  }
});

test("announces the last rollback outcome and named restore points exactly once per change", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-context-note-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "original\n");
  const run = harness(cwd);
  const noteOf = (result: any) => (result?.messages as any[] | undefined)?.find((message) => message.customType === "pi-rollback-context");

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("before edits", run.ctx);

  // The model has no other way to learn that named restore points exist.
  const first = await run.handlers.context!({ messages: [{ role: "user", content: "continue" }] }, run.ctx);
  assert.match(noteOf(first).content, /automatic note, not a user message/);
  assert.match(noteOf(first).content, /Restore points/);
  assert.match(noteOf(first).content, /"before edits"/);
  assert.match(noteOf(first).content, /targetLabel/);

  // The hook runs once per request, so an unchanged state must stay silent:
  // re-emitting here repeated the note in ~119 requests of one real session.
  for (let request = 0; request < 5; request++) {
    const repeat = await run.handlers.context!({ messages: [{ role: "user", content: "continue" }] }, run.ctx);
    assert.equal(noteOf(repeat), undefined);
  }

  // A new named restore point changes the set once, and is announced once.
  await run.commands.checkpoint!("after first edit", run.ctx);
  const changed = await run.handlers.context!({ messages: [] }, run.ctx);
  assert.match(noteOf(changed).content, /"after first edit"/);
  const afterChanged = await run.handlers.context!({ messages: [] }, run.ctx);
  assert.equal(noteOf(afterChanged), undefined);

  // A rollback truncates the branch, so the outcome is invisible without this.
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "changed\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);
  await run.commands.rollback!("before edits", run.ctx);
  await run.handlers.turn_start!({ turnIndex: 1 }, run.ctx);
  const third = await run.handlers.context!({ messages: [] }, run.ctx);
  assert.match(noteOf(third).content, /Rollback ok: restored 1 file\(s\) to "before edits"/);
  // Truncating the branch removed the "after first edit" point, so the current
  // set is announced again (once) — the model must not act on a stale set.
  assert.match(noteOf(third).content, /Restore points: "before edits"\./);
  assert.doesNotMatch(noteOf(third).content, /after first edit/);
  assert.equal(readFileSync(file, "utf8"), "original\n");

  // The checkpoint itself survives the rollback (it is the navigation target).
  assert.equal(run.activeEntries().some((entry) => entry.data?.label === "before edits"), true);

  // ... and nothing lingers afterwards: later requests stay note-free until
  // something actually changes.
  await run.handlers.turn_start!({ turnIndex: 2 }, run.ctx);
  const fourth = await run.handlers.context!({ messages: [] }, run.ctx);
  assert.equal(noteOf(fourth), undefined);
});

test("redo refuses to overwrite changes made after rollback", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-redo-guard-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "original\n");
  const run = harness(cwd);

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "agent change\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);
  await run.commands.rollback!("1", run.ctx);

  writeFileSync(file, "new work after rollback\n");
  await run.commands.redo!("", run.ctx);
  assert.equal(readFileSync(file, "utf8"), "new work after rollback\n");
  assert.match(run.notifications.at(-1)!, /changed after rollback/);
});

test("preserves the agent-written checkpoint when an external edit happens later", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-cwd-"));
  const external = mkdtempSync(join(tmpdir(), "pi-rollback-external-"));
  cleanup.push(cwd, external, snapshotDir(cwd), snapshotDir(external));
  const file = join(external, "demo.txt");
  writeFileSync(file, "original\n");
  const run = harness(cwd, { deepTracking: true });

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "modified by agent write\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);
  writeFileSync(file, "broken by later external edit\n");
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);

  await run.commands.rollback!('{"targetLabel":"rollback-after-1-0"}', run.ctx);
  assert.equal(readFileSync(file, "utf8"), "modified by agent write\n");
});

test("tracks a bash mutation in another project root", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-bash-cwd-"));
  const external = mkdtempSync(join(tmpdir(), "pi-rollback-bash-external-"));
  cleanup.push(cwd, external, snapshotDir(cwd), snapshotDir(external));
  const file = join(external, "demo.txt");
  writeFileSync(file, "bash original\n");
  const run = harness(cwd, { deepTracking: true });

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: `cd ${external} && printf changed > demo.txt` } }, run.ctx);
  writeFileSync(file, "bash changed\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.commands.rollback!("1", run.ctx);
  assert.equal(readFileSync(file, "utf8"), "bash original\n");
});

test("deep tracking walks to an existing directory before git cwd", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-missing-sub-"));
  const external = mkdtempSync(join(tmpdir(), "pi-rollback-missing-sub-ext-"));
  const broad = mkdtempSync(join(tmpdir(), "pi-rollback-missing-sub-broad-"));
  cleanup.push(cwd, external, broad, snapshotDir(cwd), snapshotDir(external));
  assert.equal(spawnSync("git", ["init"], { cwd: external }).status, 0);
  const remote = join(external, "demo.txt");
  const broadFile = join(broad, "demo.txt");
  writeFileSync(remote, "remote original\n");
  writeFileSync(broadFile, "broad original\n");
  const missing = join(external, "newdir", "sub", "out.txt");
  const broadMissing = join(broad, "newdir", "sub", "out.txt");
  const throwingExec: typeof exec = (command, args, options) => {
    if (options?.cwd && !existsSync(options.cwd)) {
      const error = new Error(`spawn ${command} ENOENT`) as NodeJS.ErrnoException;
      error.code = "ENOENT";
      throw error;
    }
    return exec(command, args, options);
  };
  const run = harness(cwd, { deepTracking: true, execImpl: throwingExec });

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({
    toolName: "bash",
    input: { command: `mkdir -p ${join(external, "newdir", "sub")} && echo hi > ${missing}` },
  }, run.ctx);
  writeFileSync(remote, "remote changed\n");
  assert.equal(run.notifications.some((message) => message.includes("preflight skipped")), false);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);
  await run.commands.rollback!("1", run.ctx);
  assert.equal(readFileSync(remote, "utf8"), "remote original\n");

  const unscoped = harness(cwd, { deepTracking: true, execImpl: throwingExec });
  await unscoped.handlers.agent_start!({}, unscoped.ctx);
  await unscoped.handlers.turn_start!({ turnIndex: 0 }, unscoped.ctx);
  await unscoped.handlers.tool_call!({
    toolName: "bash",
    input: { command: `mkdir -p ${join(broad, "newdir", "sub")} && echo hi > ${broadMissing}` },
  }, unscoped.ctx);
  writeFileSync(broadFile, "broad changed\n");
  assert.equal(unscoped.notifications.some((message) => message.includes("preflight skipped")), false);
  await unscoped.handlers.turn_end!({ turnIndex: 0 }, unscoped.ctx);
  await unscoped.commands.rollback!("1", unscoped.ctx);
  assert.equal(readFileSync(broadFile, "utf8"), "broad changed\n");
});

test("turn start never rescans historical shell roots", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-turn-cwd-"));
  const external = mkdtempSync(join(tmpdir(), "pi-rollback-turn-external-"));
  cleanup.push(cwd, external, snapshotDir(cwd), snapshotDir(external));
  const file = join(external, "demo.txt");
  writeFileSync(file, "original\n");
  const run = harness(cwd, { deepTracking: true });

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: `cd ${external} && printf changed > demo.txt` } }, run.ctx);
  writeFileSync(file, "changed\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);
  const rootCount = run.entries.filter((entry) => entry.data?.kind === "root").length;

  writeFileSync(file, "external\n");
  await run.handlers.turn_start!({ turnIndex: 1 }, run.ctx);
  assert.equal(run.entries.filter((entry) => entry.data?.kind === "root").length, rootCount);
});

test("shell snapshots are disabled by default", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-shell-default-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "original\n");
  const run = harness(cwd);

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "printf changed > demo.txt" } }, run.ctx);
  writeFileSync(file, "changed\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);
  await run.commands.rollback!("1", run.ctx);

  assert.equal(readFileSync(file, "utf8"), "changed\n");
  assert.equal(run.entries.some((entry) => entry.data?.kind === "root"), false);
});

test("write and edit journal @ mentions and ~/ paths the way Pi resolves them", () => {
  const cwd = realpathSync(mkdtempSync(join(tmpdir(), "pi-rollback-at-home-")));
  cleanup.push(cwd);
  const home = realpathSync(homedir());
  const mention = join(cwd, "src", "app.ts");
  assert.deepEqual(mutationPaths("write", { path: "@src/app.ts" }, cwd), [mention]);
  assert.deepEqual(mutationPaths("edit", { path: "@src/app.ts" }, cwd), [mention]);
  assert.deepEqual(mutationPaths("write", { path: "~/pi-rollback-home-probe.txt" }, cwd), [join(home, "pi-rollback-home-probe.txt")]);
  assert.deepEqual(mutationPaths("edit", { path: "@~/pi-rollback-home-probe.txt" }, cwd), [join(home, "pi-rollback-home-probe.txt")]);

  const literal = join(cwd, "@literal.txt");
  writeFileSync(literal, "keep the at sign\n");
  assert.deepEqual(mutationPaths("edit", { path: "@literal.txt" }, cwd), [literal]);
  // ts_morph is not a Pi write/edit path and must keep the literal spelling.
  assert.deepEqual(mutationPaths("ts_morph", { filePath: "@src/app.ts" }, cwd), [join(cwd, "@src", "app.ts")]);
});

test("snapshot guard rejects the home directory and every subtree under it", () => {
  const home = realpathSync(homedir());
  const agentDir = realpathSync(getAgentDir());
  assert.equal(unsafeSnapshotRoot(home), true, "home itself must never be a snapshot root");
  assert.equal(unsafeSnapshotRoot(join(home, ".pi", "agent")), true, "a home subtree must also be rejected");
  assert.equal(unsafeSnapshotRoot(agentDir), true, "the Pi agent directory must never be a snapshot root");
  assert.equal(
    unsafeSnapshotRoot(agentDir, [agentDir]),
    true,
    "agentDir must stay unsafe even if explicitly allowlisted",
  );
  assert.deepEqual(
    parseWorkspaceRoots([agentDir, join(agentDir, "extensions")]),
    [],
    "agentDir entries must be dropped from the whitelist",
  );
  assert.equal(unsafeSnapshotRoot(join(home, "projects", "demo")), true, "a project under home must be rejected");
  const cwd = realpathSync(mkdtempSync(join(tmpdir(), "pi-rollback-safe-root-")));
  cleanup.push(cwd);
  assert.equal(unsafeSnapshotRoot(cwd), false, "a normal workspace outside home stays snapshot-eligible");
});

test("path hints include quoted POSIX and Windows absolute arguments", () => {
  assert.ok(bashPathHints('printf changed > "/outside root/demo.txt"', "/work", "linux").includes("/outside root/demo.txt"));
  const windowsPath = win32.normalize("C:\\outside root\\demo.txt");
  assert.ok(bashPathHints('Set-Content -Path "C:\\outside root\\demo.txt" -Value changed', "/work", "win32").includes(windowsPath));
  assert.equal(bashPathHints('Set-Content -Path "C:\\outside root\\demo.txt" -Value changed', "/work", "linux").includes(windowsPath), false);
});
test("rolling back to a named checkpoint keeps that restore point available", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-keep-checkpoint-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const file = join(cwd, "a.txt");
  writeFileSync(file, "v1\n");
  const run = harness(cwd);

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("base", run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "v2\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.commands.rollback!("base", run.ctx);
  assert.equal(readFileSync(file, "utf8"), "v1\n");
  // The checkpoint is the navigation target, so it is not truncated away.
  assert.equal(
    run.activeEntries().some((entry) => entry.customType === "pi-rollback-checkpoint" && entry.data?.label === "base"),
    true,
  );

  // A second rollback to the same label still resolves and succeeds.
  await run.commands.rollback!("base", run.ctx);
  assert.equal(readFileSync(file, "utf8"), "v1\n");
  assert.equal(run.entries.filter((entry) => entry.customType === "pi-rollback-result").at(-1)!.data.ok, true);
});

test("turn target undoes the last N completed turns", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-turn-target-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const file = join(cwd, "state.txt");
  writeFileSync(file, "start\n");
  const run = harness(cwd);

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "turn-0\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 1 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "turn-1\n");
  await run.handlers.turn_end!({ turnIndex: 1 }, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 2 }, run.ctx);

  // Undo only the last completed turn; the earlier turn's work stays. The JSON
  // form is what the rollback tool forwards for turns=N.
  await run.commands.rollback!('{"turnCount":1}', run.ctx);
  assert.equal(readFileSync(file, "utf8"), "turn-0\n");
  const turnEnd = run.activeEntries().find(
    (entry) => entry.customType === "pi-rollback-checkpoint" && entry.data?.label === "rollback-after-1-0",
  );
  assert.ok(turnEnd);
  assert.equal(run.navigatedTo(), turnEnd.id);

  // Asking for more turns than have completed fails loudly (the command handler
  // reports through the UI) instead of guessing.
  await run.commands.rollback!('{"turnCount":2}', run.ctx);
  assert.equal(run.notifications.some((message) => /Can roll back at most \d+ turn\(s\)/.test(message)), true);
});

test("fileEditFailureStreak flags only repeated failures on the same file", async () => {
  const call = (id: string, toolName: string, args: Record<string, unknown>) => ({
    type: "message",
    id: `${id}-call`,
    parentId: null,
    message: { role: "assistant", content: [{ type: "toolCall", id, name: toolName, arguments: args }] },
  });
  const result = (id: string, toolName: string, isError: boolean) => ({
    type: "message",
    id: `${id}-result`,
    parentId: null,
    message: { role: "toolResult", toolCallId: id, toolName, isError, content: [] },
  });

  // Two consecutive failures on the same path.
  assert.deepEqual(
    fileEditFailureStreak([call("a", "edit", { path: "/x.ts" }), result("a", "edit", true)]),
    undefined,
    "one failure is not a streak",
  );
  assert.deepEqual(
    fileEditFailureStreak([call("a", "edit", { path: "/x.ts" }), result("a", "edit", true), call("b", "edit", { path: "/x.ts" }), result("b", "edit", true)]),
    { path: "/x.ts", failures: 2 },
  );
  // A success resets the streak; failures on other tools do not count.
  assert.equal(
    fileEditFailureStreak([call("a", "edit", { path: "/x.ts" }), result("a", "edit", true), call("b", "edit", { path: "/x.ts" }), result("b", "edit", false)]),
    undefined,
  );
  assert.equal(
    fileEditFailureStreak([call("a", "bash", {}), result("a", "bash", true), call("b", "bash", {}), result("b", "bash", true)]),
    undefined,
    "shell failures are not edit failures",
  );
  // Interleaved successes on another file still leave the streak to be detected.
  assert.equal(
    fileEditFailureStreak([
      call("a", "write", { path: "/x.ts" }), result("a", "write", true),
      call("b", "write", { path: "/y.ts" }), result("b", "write", false),
      call("c", "write", { path: "/x.ts" }), result("c", "write", true),
    ])?.path,
    "/x.ts",
  );
  // ... and a success on the same file clears it, even when older failures for
  // that file are still inside the window.
  assert.equal(
    fileEditFailureStreak([
      call("a", "write", { path: "/x.ts" }), result("a", "write", true),
      call("b", "write", { path: "/x.ts" }), result("b", "write", true),
      call("c", "write", { path: "/x.ts" }), result("c", "write", false),
    ]),
    undefined,
  );
});

test("run-count rollback crosses intervening automatic turn checkpoints and publishes a result", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-entry-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "original\n");
  const run = harness(cwd);

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "changed\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 1 }, run.ctx);
  await run.handlers.turn_end!({ turnIndex: 1 }, run.ctx);

  await run.commands.rollback!('{"runCount":1,"requestId":"supervisor-request-1"}', run.ctx);
  assert.equal(readFileSync(file, "utf8"), "original\n");
  const runStart = run.activeEntries().find((entry) => entry.customType === "pi-rollback-checkpoint" && entry.data?.label === "rollback-before-1-0");
  assert.ok(runStart);
  assert.equal(run.navigatedTo(), runStart.id);
  assert.equal(run.emitted.length, 1);
  assert.equal(run.emitted[0]!.event, ROLLBACK_RESULT_EVENT);
  assert.deepEqual(run.emitted[0]!.data, {
    version: 1,
    requestId: "supervisor-request-1",
    ok: true,
    targetEntryId: runStart.id,
    targetLabel: "rollback-before-1-0",
    files: 1,
    createdAt: (run.emitted[0]!.data as { createdAt: number }).createdAt,
  });
});

test("consecutive runCount=1 rollbacks step back across prior runs without overwriting redo", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-consec-run-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const fileA = join(cwd, "a.txt");
  const fileB = join(cwd, "b.txt");
  writeFileSync(fileA, "orig-a\n");
  writeFileSync(fileB, "orig-b\n");
  const run = harness(cwd);

  // Run 1 modifies a.txt
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: fileA } }, run.ctx);
  writeFileSync(fileA, "mod-a\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  // Run 2 modifies b.txt
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: fileB } }, run.ctx);
  writeFileSync(fileB, "mod-b\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  // First runCount=1 rolls back Run 2
  await run.commands.rollback!('{"runCount":1,"requestId":"rb-1"}', run.ctx);
  assert.equal(readFileSync(fileB, "utf8"), "orig-b\n");
  assert.equal(readFileSync(fileA, "utf8"), "mod-a\n");

  // Second consecutive runCount=1 steps back to Run 1
  await run.commands.rollback!('{"runCount":1,"requestId":"rb-2"}', run.ctx);
  assert.equal(readFileSync(fileA, "utf8"), "orig-a\n");
  assert.equal(readFileSync(fileB, "utf8"), "orig-b\n");
  const run1Start = run.activeEntries().find((entry) => entry.customType === "pi-rollback-checkpoint" && entry.data?.label === "rollback-before-1-0");
  assert.ok(run1Start);
  assert.equal(run.navigatedTo(), run1Start.id);

  const redoBeforeThird = run.activeEntries().findLast((entry) => entry.customType === "pi-rollback-redo");
  assert.ok(redoBeforeThird);

  // Third runCount=1 fails cleanly and preserves the existing redo record
  await run.commands.rollback!('{"runCount":1,"requestId":"rb-3"}', run.ctx);
  const thirdResult = run.emitted.at(-1)!.data as { requestId: string; ok: boolean; error: string };
  assert.equal(thirdResult.requestId, "rb-3");
  assert.equal(thirdResult.ok, false);
  assert.match(thirdResult.error, /Can roll back at most 0 agent run/);
  const redoAfterThird = run.activeEntries().findLast((entry) => entry.customType === "pi-rollback-redo");
  assert.equal(redoAfterThird?.id, redoBeforeThird.id);
});
test("failed requested rollback publishes a machine-readable result", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-result-"));
  cleanup.push(cwd);
  const run = harness(cwd);

  await run.commands.rollback!('{"runCount":1,"requestId":"missing-target"}', run.ctx);
  const result = run.emitted[0]!.data as { requestId: string; ok: boolean; error: string };
  assert.equal(result.requestId, "missing-target");
  assert.equal(result.ok, false);
  assert.match(result.error, /Can roll back at most 0 agent run/);
  assert.equal(run.navigatedTo(), undefined);
});

test("continuation queue failure does not publish a contradictory rollback failure", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-continuation-result-"));
  cleanup.push(cwd);
  const run = harness(cwd, { sendUserMessageError: new Error("queue unavailable") });
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.commands.rollback!('{"count":1,"requestId":"same","continuePrompt":"continue"}', run.ctx);
  assert.equal(run.emitted.length, 1);
  assert.equal((run.emitted[0]!.data as { ok: boolean }).ok, true);
  assert.match(run.notifications.join("\n"), /continuation could not be queued/);
});

test("LLM rollback tool freezes turn/run/checkpoint targets and defaults to the current run", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-tool-"));
  cleanup.push(cwd);
  const run = harness(cwd);
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  const execute = (params: any) => run.toolDefs.rollback.execute("tool-1", params, undefined, undefined, run.ctx);
  const sent = () => run.sentMessages.at(-1)!.content;

  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);
  await execute({ turns: 1, summarize: true });
  assert.deepEqual(JSON.parse(sent().slice("/rollback ".length)), { targetEntryId: "custom-1", summarize: true });

  await execute({ runs: 1 });
  assert.equal(sent(), '/rollback {"targetEntryId":"custom-1"}');

  // All relative targets are frozen before the follow-up turn runs.
  await execute({ count: 1 });
  assert.equal(sent(), '/rollback {"targetEntryId":"custom-1"}');

  // No target: the start of the current run, resolved to a stable entry id.
  await execute({});
  assert.equal(sent(), '/rollback {"targetEntryId":"custom-1"}');

  const guidelines = run.toolDefs.rollback.promptGuidelines.join("\n");
  assert.match(run.toolDefs.rollback.promptSnippet, /earlier turn, run, or checkpoint/);
  assert.match(guidelines, /turns=N undoes the last N completed turns/);
  assert.match(guidelines, /count=N counts checkpoints back/);
  assert.match(guidelines, /Roll back proactively, without waiting for the user/);
  assert.match(guidelines, /two consecutive attempts to change the same file both fail/);
  assert.match(guidelines, /isolated mistake with a clear local fix/);
});

test("registers mutation hooks and commands", () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-register-"));
  cleanup.push(cwd);
  const run = harness(cwd);
  assert.deepEqual(Object.keys(run.handlers), ["tool_call", "session_start", "session_shutdown", "agent_start", "turn_start", "turn_end", "context", "agent_settled"]);
  assert.deepEqual(Object.keys(run.commands), ["checkpoint", "rollback-prune", "rollback", "redo"]);
  assert.deepEqual(run.tools, ["checkpoint", "rollback", "bash"]);
});
test("global settings can disable pruning without environment variables", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-settings-"));
  cleanup.push(cwd);
  const run = harness(cwd, { pruneSettings: { PI_ROLLBACK_PRUNE: false } });
  await run.handlers.session_start!({}, run.ctx);
  await run.commands["rollback-prune"]!("", run.ctx);
  assert.match(run.notifications.at(-1)!, /disabled by PI_ROLLBACK_PRUNE=0/);
  assert.equal(existsSync(join(run.pruneRoot, ".last-prune.json")), false);
});


test("normal lifecycle protects its session and exposes immediate pruning", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-lifecycle-"));
  cleanup.push(cwd);
  const run = harness(cwd);
  await run.handlers.session_start!({}, run.ctx);
  const leaseDir = join(run.pruneRoot, ".leases");
  const leases = readdirSync(leaseDir);
  assert.equal(leases.length, 1);
  const lease = JSON.parse(readFileSync(join(leaseDir, leases[0]!), "utf8"));
  assert.equal(lease.candidate, `sessions/${safeHash("session-test")}`);

  await run.commands["rollback-prune"]!("", run.ctx);
  assert.match(run.notifications.at(-1)!, /reclaimed 0 byte\(s\)/);
  await run.handlers.session_shutdown!({}, run.ctx);
  assert.deepEqual(readdirSync(leaseDir), []);
});

test("lifecycle leases every snapshot store referenced anywhere in the session", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-referenced-store-"));
  cleanup.push(cwd);
  const run = harness(cwd);
  const parentStore = join(run.pruneRoot, "sessions", "a".repeat(24));
  const legacyRoot = "/legacy/project";
  run.entries.push({
    id: "parent-root-mutation",
    type: "custom",
    customType: "pi-rollback-mutation",
    parentId: null,
    data: { version: 2, kind: "root", seq: 1, root: "/parent/project", before: "a", after: "b", storeBase: parentStore, source: "bash", createdAt: 0 },
  });
  run.entries.push({
    id: "legacy-root-mutation",
    type: "custom",
    customType: "pi-rollback-mutation",
    parentId: null,
    data: { version: 2, kind: "root", seq: 2, root: legacyRoot, before: "a", after: "b", storeBase: run.pruneRoot, source: "bash", createdAt: 0 },
  });

  await run.handlers.session_start!({}, run.ctx);
  const candidates = readdirSync(join(run.pruneRoot, ".leases"))
    .map((name) => JSON.parse(readFileSync(join(run.pruneRoot, ".leases", name), "utf8")).candidate)
    .sort();
  assert.deepEqual(candidates, [
    safeHash(legacyRoot),
    `sessions/${"a".repeat(24)}`,
    `sessions/${safeHash("session-test")}`,
  ].sort());
});

test("tool calls warn without accessing snapshots when protection cannot be established", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-protection-failure-"));
  cleanup.push(cwd);
  const run = harness(cwd);
  mkdirSync(join(run.pruneRoot, ".prune-lock"));
  writeFileSync(join(run.pruneRoot, ".prune-lock", "owner.json"), "{}\n");
  await run.handlers.tool_call!({ toolName: "write", input: { path: join(cwd, "demo.txt") } }, run.ctx);
  assert.match(run.notifications.join("\n"), /refusing snapshot access/);
  assert.equal(run.entries.some((entry) => entry.data?.kind === "file"), false);
});

test("capture succeeds even when a stale index.lock exists", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-lock-"));
  const gitDir = snapshotDir(cwd);
  cleanup.push(cwd, gitDir);
  mkdirSync(gitDir, { recursive: true });
  writeFileSync(join(gitDir, "index.lock"), "stale lock\n");
  writeFileSync(join(cwd, "demo.txt"), "hello\n");
  const pi = mockPi();
  const tree = await capture(pi, cwd);
  assert.ok(typeof tree === "string" && tree.length > 0);
  assert.equal(existsSync(join(gitDir, "index.lock")), false);
});

test("concurrent capture calls on the same storeBase serialize cleanly", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-concurrent-"));
  const gitDir = snapshotDir(cwd);
  cleanup.push(cwd, gitDir);
  writeFileSync(join(cwd, "demo.txt"), "hello\n");
  const pi = mockPi();
  const [tree1, tree2] = await Promise.all([
    capture(pi, cwd),
    capture(pi, cwd),
  ]);
  assert.equal(tree1, tree2);
  assert.ok(tree1.length > 0);
});

test("restoreFileState refuses to recursively delete a directory for missing state", () => {
  const base = mkdtempSync(join(tmpdir(), "pi-rollback-missing-dir-"));
  const dir = join(base, "untracked-dir");
  mkdirSync(dir);
  writeFileSync(join(dir, "critical.txt"), "precious data\n");
  cleanup.push(base);

  assert.throws(() => restoreFileState(dir, { kind: "missing" }), /Refusing to remove directory/);
  assert.equal(readFileSync(join(dir, "critical.txt"), "utf8"), "precious data\n");
});

test("restoreFileState refuses to replace a directory with a restored file", () => {
  const base = mkdtempSync(join(tmpdir(), "pi-rollback-file-over-dir-"));
  const target = join(base, "path");
  writeFileSync(target, "journaled file\n");
  const state = captureFileState(target);
  rmSync(target);
  mkdirSync(join(target, "nested"), { recursive: true });
  writeFileSync(join(target, "nested", "unrelated.txt"), "unrelated work\n");
  cleanup.push(base);

  // A directory that took the file's place may hold unjournaled work, so the
  // restore must fail closed instead of deleting it recursively.
  assert.throws(() => restoreFileState(target, state), /Refusing to replace directory with a restored file/);
  assert.equal(readFileSync(join(target, "nested", "unrelated.txt"), "utf8"), "unrelated work\n");
});

test("restoreFileState cleans up temporary file when operation fails", () => {
  const base = mkdtempSync(join(tmpdir(), "pi-rollback-temp-cleanup-"));
  cleanup.push(base);
  const source = join(base, "source.txt");
  writeFileSync(source, "content\n");
  const state = captureFileState(source);

  const targetDir = join(base, "as-file");
  writeFileSync(targetDir, "i-am-a-file\n");
  const invalidPath = join(targetDir, "nested", "file.txt");
  assert.throws(() => restoreFileState(invalidPath, state));

  const files = readdirSync(base);
  assert.equal(files.some((f) => f.includes("pi-rollback")), false);
});

test("rollback accepts multi-word labels through fuzzy resolution", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-multiword-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "original\n");
  const run = harness(cwd);

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("before the big refactor", run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "changed\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.commands.rollback!("before the big refactor", run.ctx);
  assert.equal(readFileSync(file, "utf8"), "original\n");
});

test("human run syntax rolls back to the previous agent run", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-runsyntax-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "original\n");
  const run = harness(cwd);

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "run one\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "run two\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.commands.rollback!("last", run.ctx);
  assert.equal(readFileSync(file, "utf8"), "run one\n");
});

test("destructive shell commands are auto-guarded and revertible by default", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-guard-"));
  cleanup.push(cwd, sessionStore("session-test"), snapshotDir(cwd, sessionStore("session-test")));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "precious\n");
  const run = harness(cwd, { overlayBash: false });

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "rm -rf demo.txt" } }, run.ctx);
  rmSync(file);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  assert.equal(run.entries.some((entry) => entry.data?.label === "auto-before-destructive-1-0"), true);
  assert.equal(run.entries.some((entry) => entry.data?.kind === "root"), true);
  await run.commands.rollback!("destructive", run.ctx);
  assert.equal(readFileSync(file, "utf8"), "precious\n");
});

test("cancelled rollback restores the exact pre-rollback tree instead of the journaled after-state", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-cancel-exact-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "v1\n");
  const run = harness(cwd, { deepTracking: true, overlayBash: false });
  // A shell write is journaled as a workspace tree snapshot.
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "echo v2 > demo.txt" } }, run.ctx);
  writeFileSync(file, "v2\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);
  assert.equal(run.entries.filter((entry) => entry.data?.kind === "root").length, 1);

  // An out-of-band edit nothing reconciles, made after the last capture.
  writeFileSync(file, "external\n");
  run.ctx.navigateTree = async () => ({ cancelled: true });
  await run.commands.rollback!("base", run.ctx);

  assert.equal(readFileSync(file, "utf8"), "external\n");
  assert.equal(run.entries.some((entry) => entry.customType === "pi-rollback-redo"), false);
});

test("session resume continues run counters and drops unflushed captures", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-session-switch-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const file = join(cwd, "s.txt");
  writeFileSync(file, "one\n");
  const run = harness(cwd);

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  const checkpointLabels = () => run.entries.map((entry) => entry.data?.label).filter(Boolean);
  assert.equal(checkpointLabels().at(-1), "rollback-before-1-0");

  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "two\n");
  const journaledFiles = () => run.entries.filter((entry) => entry.data?.kind === "file").length;
  const before = journaledFiles();

  // Abrupt switch: no session_shutdown, so the capture is still pending.
  await run.handlers.session_start!({}, run.ctx);
  assert.equal(run.notifications.some((message) => message.includes("dropped 1 unflushed capture")), true);
  assert.equal(journaledFiles(), before, "the new session journal must not absorb the old capture");

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  assert.equal(checkpointLabels().at(-1), "rollback-before-2-0", "run counters continue from the loaded branch");
});

test("destructive guard can be disabled via PI_ROLLBACK_GUARD_DESTRUCTIVE", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-guard-off-"));
  cleanup.push(cwd);
  const run = harness(cwd, { guardDestructive: false });

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "rm -rf demo.txt" } }, run.ctx);

  assert.equal(run.entries.some((entry) => entry.data?.label?.toString().startsWith("auto-before-destructive")), false);
});

test("LLM checkpoint tool saves a labeled checkpoint and lists recent ones", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-cptool-"));
  cleanup.push(cwd);
  const run = harness(cwd);

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  const result = await run.toolDefs.checkpoint.execute("tool-1", { label: "before risky step" }, undefined, undefined, run.ctx);

  assert.match(result.content[0].text, /Checkpoint saved: before risky step/);
  assert.match(result.content[0].text, /Instant: \/rollback opens an interactive picker/);
  assert.equal(run.entries.some((entry) => entry.data?.label === "before risky step"), true);
});

test("destructive guard checkpoint does not revert earlier same-turn file writes", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-guard-seq-"));
  cleanup.push(cwd, sessionStore("session-test"), snapshotDir(cwd, sessionStore("session-test")));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "original\n");
  const run = harness(cwd);

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "kept write\n");
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "rm -rf other.txt" } }, run.ctx);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.commands.rollback!("destructive", run.ctx);
  assert.equal(readFileSync(file, "utf8"), "kept write\n");
});

test("unified picker items mark guards and current message, and /checkpoints command is retired", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-menu-"));
  cleanup.push(cwd);
  const run = harness(cwd);
  assert.equal(run.commandDefs.checkpoints, undefined);

  run.pushUser("fix the bug");
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  run.pushUser("now optimize it");
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "rm -rf temp" } }, run.ctx);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  const items = filterRollbackPickerItems(buildRollbackPickerItems(run.ctx as any), "default");
  assert.equal(items.length, 3);
  assert.equal(items[0]!.kind, "message");
  assert.match(items[0]!.title, /fix the bug/);
  assert.equal(items[1]!.kind, "message");
  assert.match(items[1]!.title, /now optimize it/);
  assert.equal(items[1]!.isCurrent, true);
  assert.equal(items[2]!.kind, "guard");
  assert.match(items[2]!.fallbackDisplay, /! rm -rf temp|! before destructive command/);
});

test("bare rollback opens an interactive picker and restores the chosen point", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-picker-"));
  cleanup.push(cwd, sessionStore("session-test"), snapshotDir(cwd, sessionStore("session-test")));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "original\n");

  const cancelled = harness(cwd);
  await cancelled.handlers.agent_start!({}, cancelled.ctx);
  await cancelled.handlers.turn_start!({ turnIndex: 0 }, cancelled.ctx);
  await cancelled.commands.rollback!("", cancelled.ctx);
  assert.match(cancelled.notifications.join("\n"), /Rollback cancelled/);
  assert.equal(cancelled.navigatedTo(), undefined);

  const run = harness(cwd, { selectResolver: (choices) => choices.find((choice) => choice.includes("edit the file")) });
  run.pushUser("edit the file");
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "changed\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.commands.rollback!("", run.ctx);
  assert.equal(readFileSync(file, "utf8"), "original\n");
  assert.equal((run.emitted.at(-1)!.data as { targetLabel?: string }).targetLabel, "rollback-before-1-0");
});

test("bare rollback keeps count-1 behavior without dialog UI", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-nodialog-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "original\n");
  const run = harness(cwd, { noUI: true });

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "changed\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.commands.rollback!("", run.ctx);
  assert.equal(readFileSync(file, "utf8"), "original\n");
});

for (const directoryFirst of [false, true]) {
  test(`tree restore handles file/directory transitions (${directoryFirst}) and literal names`, async () => {
    const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-transitions-"));
    cleanup.push(cwd);
    const path = join(cwd, "item");
    const names = ["*.txt", "what?.txt", "[abc]", ":literal", " white space ", "line\nbreak"];
    if (directoryFirst) {
      mkdirSync(path);
      writeFileSync(join(path, "child"), "target");
    } else writeFileSync(path, "target");
    for (const name of names) writeFileSync(join(cwd, name), "target");
    const target = await capture(mockPi(), cwd);
    rmSync(path, { recursive: true });
    if (directoryFirst) writeFileSync(path, "current");
    else {
      mkdirSync(path);
      writeFileSync(join(path, "child"), "current");
    }
    for (const name of names) writeFileSync(join(cwd, name), "current");
    const { before } = await restore(mockPi(), cwd, target);
    assert.equal(readFileSync(directoryFirst ? join(path, "child") : path, "utf8"), "target");
    for (const name of names) assert.equal(readFileSync(join(cwd, name), "utf8"), "target");
    await restore(mockPi(), cwd, before);
    assert.equal(readFileSync(directoryFirst ? path : join(path, "child"), "utf8"), "current");
  });
}

test("file-state memo captures same-size rewrites with preserved mtime and empty files", () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-memo-"));
  cleanup.push(cwd);
  const file = join(cwd, "file");
  writeFileSync(file, "first");
  const time = statSync(file).mtime;
  const first = captureFileState(file);
  writeFileSync(file, "other");
  utimesSync(file, time, time);
  const other = captureFileState(file);
  assert.notDeepEqual(other, first);
  restoreFileState(file, other);
  assert.equal(readFileSync(file, "utf8"), "other");
  writeFileSync(file, "");
  const empty = captureFileState(file);
  writeFileSync(file, "changed");
  restoreFileState(file, empty);
  assert.equal(readFileSync(file, "utf8"), "");
});

test("picker restores the selected older checkpoint when multiple checkpoints share a label", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-dup-label-"));
  cleanup.push(cwd, sessionStore("session-test"), snapshotDir(cwd, sessionStore("session-test")));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "original\n");

  const run = harness(cwd, {
    selectResolver: (choices) => choices.filter((choice) => choice.includes("[before refactor]"))[1],
  });
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "state-A\n");
  await run.commands.checkpoint!("before refactor", run.ctx);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.handlers.turn_start!({ turnIndex: 1 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "state-B\n");
  await run.commands.checkpoint!("before refactor", run.ctx);
  await run.handlers.turn_end!({ turnIndex: 1 }, run.ctx);

  const dups = run.entries.filter((entry) => entry.customType === "pi-rollback-checkpoint" && (entry.data as { label?: string }).label === "before refactor");
  assert.equal(dups.length, 2);
  (dups[0]!.data as { createdAt: number }).createdAt = (dups[1]!.data as { createdAt: number }).createdAt;
  writeFileSync(file, "state-C\n");

  await run.commands.rollback!("", run.ctx);
  assert.equal(run.navigatedTo(), dups[0]!.id);
  assert.equal(readFileSync(file, "utf8"), "state-A\n");
});

test("rollback rejects conflicting targetEntryId and targetLabel as ambiguous", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-ambiguous-"));
  cleanup.push(cwd, sessionStore("session-test"), snapshotDir(cwd, sessionStore("session-test")));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "state-A\n");

  const run = harness(cwd);
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("AAA", run.ctx);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.handlers.turn_start!({ turnIndex: 1 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "state-B\n");
  await run.handlers.turn_end!({ turnIndex: 1 }, run.ctx);

  const second = run.entries.find((entry) => entry.customType === "pi-rollback-checkpoint" && (entry.data as { label?: string }).label === "rollback-before-1-1");
  assert.ok(second);
  await run.commands.rollback!(JSON.stringify({ targetEntryId: second!.id, targetLabel: "AAA" }), run.ctx);
  const result = run.emitted.at(-1)!.data as { ok: boolean; error?: string };
  assert.equal(result.ok, false);
  assert.match(result.error ?? "", /ambiguous/i);
  assert.equal(readFileSync(file, "utf8"), "state-B\n");
  assert.notEqual(run.navigatedTo(), second!.id);
});

test("empty rollback selectors are rejected instead of restoring the previous checkpoint", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-empty-selector-"));
  cleanup.push(cwd, snapshotDir(cwd));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "original\n");
  const run = harness(cwd);
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  writeFileSync(file, "changed\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  for (const raw of ['{"targetEntryId":""}', '{"targetLabel":"  "}']) {
    await run.commands.rollback!(raw, run.ctx);
    assert.equal(run.navigatedTo(), undefined);
    assert.equal(readFileSync(file, "utf8"), "changed\n");
    assert.match(run.notifications.at(-1) ?? "", /Rollback target(?:EntryId|Label) is empty/);
  }

  const execute = (params: Record<string, unknown>) => run.toolDefs.rollback.execute("tool-1", params, undefined, undefined, run.ctx);
  await assert.rejects(() => execute({ targetEntryId: "" }), /Rollback targetEntryId is empty/);
  await assert.rejects(() => execute({ targetLabel: "  " }), /Missing rollback target/);
  assert.equal(run.sentMessages.length, 0);
  await execute({ targetEntryId: "custom-1" });
  assert.equal(run.sentMessages.at(-1)?.content, '/rollback {"targetEntryId":"custom-1"}');
});

test("redo does not replay a stale rollback ok note from before the redone rollback", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-redo-note-"));
  cleanup.push(cwd, sessionStore("session-test"), snapshotDir(cwd, sessionStore("session-test")));
  const file = join(cwd, "demo.txt");
  writeFileSync(file, "initial\n");

  const run = harness(cwd);
  const contextNote = () => {
    const result = run.handlers.context!({ messages: [] }, run.ctx) as { messages?: Array<{ customType?: string; content?: string }> } | undefined;
    return result?.messages?.find((message) => message.customType === "pi-rollback-context")?.content;
  };

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("before 1", run.ctx);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.commands.rollback!("before 1", run.ctx);
  assert.match(contextNote() ?? "", /Rollback ok:.*before 1/);

  await run.handlers.turn_start!({ turnIndex: 1 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: file } }, run.ctx);
  writeFileSync(file, "changed\n");
  await run.commands.checkpoint!("before 2", run.ctx);
  await run.handlers.turn_end!({ turnIndex: 1 }, run.ctx);

  await run.commands.rollback!("before 2", run.ctx);
  assert.match(contextNote() ?? "", /Rollback ok:.*before 2/);

  await run.commands.redo!("", run.ctx);
  const afterRedo = contextNote();
  assert.equal(afterRedo === undefined || !/Rollback ok/.test(afterRedo), true);
});

test("bashPathHints and bashFileMutationHints parse relative targets for sed -i, rm, mv, tee, and redirections conservatively", () => {
  const cwd = "/work/proj";
  assert.deepEqual(
    bashPathHints("sed -i 's/foo/bar/g' src/a.ts sub/b.ts", cwd, "linux"),
    ["/work/proj/src/a.ts", "/work/proj/sub/b.ts"],
  );
  assert.deepEqual(
    bashFileMutationHints("sed -i '' -e 's/a/b/' config.json", cwd, "linux"),
    ["/work/proj/config.json"],
  );
  assert.deepEqual(
    bashPathHints("rm -rf build/ old.txt", cwd, "linux"),
    ["/work/proj/build", "/work/proj/old.txt"],
  );
  assert.deepEqual(
    bashFileMutationHints("mv a.txt renamed.txt", cwd, "linux"),
    ["/work/proj/a.txt", "/work/proj/renamed.txt"],
  );
  assert.deepEqual(
    bashFileMutationHints("printf hi > out.log && cat out.log | tee -a copy.log", cwd, "linux"),
    ["/work/proj/out.log", "/work/proj/copy.log"],
  );
  assert.deepEqual(
    bashFileMutationHints("truncate -s 0 data.json && dd if=/dev/zero of=img.bin bs=1k count=1", cwd, "linux"),
    ["/work/proj/data.json", "/work/proj/img.bin"],
  );
  // Conservative: dynamic variables, globs, flags, non-mutating subcommands, and /dev/null are ignored.
  assert.deepEqual(bashPathHints("rm -f $TARGET *.tmp && echo ok > /dev/null 2>&1", cwd, "linux"), []);
  assert.deepEqual(bashPathHints("sed 's/a/b/' read-only.txt", cwd, "linux"), []);
});

test("workspace root whitelist allows declared subtrees under $HOME while always rejecting $HOME itself and unwhitelisted subtrees", () => {
  const home = realpathSync(homedir());
  const project = mkdtempSync(join(home, ".pi-rollback-ws-test-"));
  const messy = mkdtempSync(join(home, ".pi-rollback-messy-test-"));
  cleanup.push(project, messy);

  // Even if $HOME or / is passed in PI_ROLLBACK_WORKSPACE_ROOTS, parseWorkspaceRoots and unsafeSnapshotRoot reject them.
  const parsed = parseWorkspaceRoots([home, "/", "/dev", "relative/path", project]);
  assert.deepEqual(parsed, [realpathSync(project)]);
  assert.equal(unsafeSnapshotRoot(home, [home, project]), true, "$HOME itself must never be allowed");
  assert.equal(unsafeSnapshotRoot("/", ["/", project]), true, "filesystem root must never be allowed");
  assert.equal(
    unsafeSnapshotRoot(realpathSync(getAgentDir()), [realpathSync(getAgentDir()), project]),
    true,
    "agentDir must stay unsafe even when allowlisted",
  );
  assert.equal(unsafeSnapshotRoot(project, parsed), false, "whitelisted workspace root under $HOME is allowed");
  assert.equal(unsafeSnapshotRoot(join(project, "src"), parsed), false, "subdirectory of whitelisted workspace root is allowed");
  assert.equal(unsafeSnapshotRoot(messy, parsed), true, "unwhitelisted $HOME subtree stays rejected");
});

test("whitelisted workspace root under $HOME restores bash mutations byte-for-byte on rollback", async () => {
  const home = realpathSync(homedir());
  const project = mkdtempSync(join(home, ".pi-rollback-ws-e2e-"));
  cleanup.push(project);
  const file = join(project, "app.ts");
  const generated = join(project, "generated.txt");
  writeFileSync(file, "export const version = 1;\n");

  const run = harness(project, { deepTracking: true, overlayBash: false, workspaceRoots: [project] });
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "python3 gen.py" } }, run.ctx);
  writeFileSync(file, "export const version = 999;\n");
  writeFileSync(generated, "script output\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  assert.equal(run.entries.some((entry) => entry.data?.kind === "root"), true);
  await run.commands.rollback!('{"turnCount":1}', run.ctx);
  assert.equal(readFileSync(file, "utf8"), "export const version = 1;\n");
  assert.equal(existsSync(generated), false);
});

test("unwhitelisted $HOME subtree creates zero git tree snapshots while still recovering statically resolved file mutations via blobs", async () => {
  const home = realpathSync(homedir());
  const messy = mkdtempSync(join(home, ".pi-rollback-home-mixed-"));
  cleanup.push(messy);
  const fileA = join(messy, "config.json");
  const fileB = join(messy, "remove-me.txt");
  const created = join(messy, "out.log");
  writeFileSync(fileA, "{\"mode\":\"safe\"}\n");
  writeFileSync(fileB, "precious\n");

  const run = harness(messy, { deepTracking: true });
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "sed -i 's/safe/broken/' config.json && echo hi > out.log" } }, run.ctx);
  writeFileSync(fileA, "{\"mode\":\"broken\"}\n");
  writeFileSync(created, "hi\n");
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "rm -f remove-me.txt" } }, run.ctx);
  rmSync(fileB);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  // Bounded size guarantee: NO git tree snapshot (and no git objects dir) created for unwhitelisted $HOME subtree.
  assert.equal(run.entries.some((entry) => entry.data?.kind === "root"), false);
  const storeForSession = sessionSnapshotStore("session-test", run.pruneRoot);
  assert.equal(existsSync(join(snapshotDir(messy, storeForSession), "objects")), false);

  // Yet statically resolved file targets are recovered byte-for-byte via lightweight per-file blobs.
  await run.commands.rollback!('{"turnCount":1}', run.ctx);
  assert.equal(readFileSync(fileA, "utf8"), "{\"mode\":\"safe\"}\n");
  assert.equal(readFileSync(fileB, "utf8"), "precious\n");
  assert.equal(existsSync(created), false);
});

test("destructive guard in an unwhitelisted $HOME subtree recovers statically resolved file deletions without a git tree snapshot", async () => {
  const home = realpathSync(homedir());
  const messy = mkdtempSync(join(home, ".pi-rollback-guard-home-"));
  cleanup.push(messy);
  const precious = join(messy, "notes.md");
  writeFileSync(precious, "keep me\n");

  const run = harness(messy); // default: deepTracking OFF, guardDestructive ON
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "rm -f notes.md" } }, run.ctx);
  rmSync(precious);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  // Guard warning must state the real protection: tree snapshot skipped, but the
  // statically resolved rm target was pre-snapshotted as a single-file blob.
  const guardNote = run.notifications.find((n) => n.includes("too broad for a workspace snapshot"));
  assert.ok(guardNote, "expected the unsafe-root guard warning");
  assert.match(guardNote, /1 statically resolvable file target was pre-snapshotted as single-file blob/);
  assert.doesNotMatch(guardNote, /only the conversation checkpoint/);

  assert.equal(run.entries.some((entry) => entry.data?.kind === "root"), false);
  const storeForSession = sessionSnapshotStore("session-test", run.pruneRoot);
  assert.equal(existsSync(join(snapshotDir(messy, storeForSession), "objects")), false);

  await run.commands.rollback!("destructive", run.ctx);
  assert.equal(readFileSync(precious, "utf8"), "keep me\n");
});

test("restoreFileState removes broken symlinks for missing state and detects corrupt Packfile v2 frames", async () => {
  const { openSync, writeSync, closeSync, symlinkSync } = await import("node:fs");
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-reliability-"));
  const blobRoot = mkdtempSync(join(tmpdir(), "pi-rollback-blobs-heal-"));
  cleanup.push(cwd, blobRoot);

  // 1. Broken symlink is removed when restoring missing state.
  const broken = join(cwd, "dangling-link");
  symlinkSync(join(cwd, "does-not-exist"), broken);
  restoreState(broken, { kind: "missing" }, blobRoot);
  assert.throws(() => statSync(broken));
  assert.equal(existsSync(broken), false);

  // 2. Packfile v2 integrity check fails closed when pack payload/CRC is corrupted.
  const file = join(cwd, "important.txt");
  writeFileSync(file, "critical data\n");
  const first = captureState(file, blobRoot);
  assert.equal(first.kind, "file");
  verifyBlobIntegrity(first, blobRoot);
  writeFileSync(file, "modified\n");
  restoreState(file, first, blobRoot);
  assert.equal(readFileSync(file, "utf8"), "critical data\n");

  const packFile = join(blobRoot, "packs", "pack-000001.dat");
  const pfd = openSync(packFile, "r+");
  const psize = statSync(packFile).size;
  writeSync(pfd, Buffer.from([0xff]), 0, 1, psize - 1);
  closeSync(pfd);
  assert.throws(() => verifyBlobIntegrity(first, blobRoot), /Corrupt/);
  assert.throws(() => restoreState(file, first, blobRoot), /Corrupt/);
});

test("rollback preflight aborts before touching any file when a later mutation target is a directory", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-preflight-"));
  cleanup.push(cwd, sessionStore("session-test"), snapshotDir(cwd, sessionStore("session-test")));
  const fileA = join(cwd, "a.txt");
  const fileB = join(cwd, "b.txt");
  writeFileSync(fileA, "A-v0\n");
  writeFileSync(fileB, "B-v0\n");

  const run = harness(cwd);
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: "a.txt" } }, run.ctx);
  writeFileSync(fileA, "A-v1\n");
  await run.handlers.tool_call!({ toolName: "write", input: { path: "b.txt" } }, run.ctx);
  writeFileSync(fileB, "B-v1\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  // Replace fileA with a directory before rolling back; preflight must fail before fileB is touched.
  rmSync(fileA);
  mkdirSync(fileA);
  await run.commands.rollback!('{"turnCount":1}', run.ctx);
  const res = run.emitted.at(-1)!.data as { ok: boolean; error?: string };
  assert.equal(res.ok, false);
  assert.match(res.error ?? "", /Refusing to replace directory/);
  assert.equal(readFileSync(fileB, "utf8"), "B-v1\n");
});

test("bashFileMutationHints tracks cd before file commands and mv/cp into existing directories", () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rollback-cd-mv-"));
  cleanup.push(cwd);
  const sub = join(cwd, "sub");
  const backup = join(cwd, "backup");
  mkdirSync(sub, { recursive: true });
  mkdirSync(backup, { recursive: true });

  assert.deepEqual(
    bashFileMutationHints("cd sub && sed -i 's/a/b/' target.ts", cwd, "linux"),
    [join(cwd, "sub", "target.ts")],
  );
  // A failed `cd` (||) leaves sed running in the ORIGINAL cwd; never predict sub/t.ts.
  assert.deepEqual(
    bashFileMutationHints("cd sub || sed -i 's/a/b/' target.ts", cwd, "linux"),
    [join(cwd, "target.ts")],
    "cd must not propagate across || (sed runs in cwd when cd fails)",
  );
  assert.deepEqual(
    bashFileMutationHints("cd sub && git -C inner rm -f x.txt", cwd, "linux"),
    [join(cwd, "sub", "inner", "x.txt")],
    "git -C operands must resolve against the effective cwd",
  );
  assert.deepEqual(
    bashFileMutationHints("mv a.txt backup", cwd, "linux"),
    [join(cwd, "a.txt"), join(cwd, "backup", "a.txt")],
  );
  assert.deepEqual(
    bashFileMutationHints("cp a.txt backup", cwd, "linux"),
    [join(cwd, "backup", "a.txt")],
  );
});

test("audit regressions: ~/.pi ancestor rejected, non-existent agentDir safe, and git rm/mv subcommand parsing stays exact", () => {
  const root = mkdtempSync(join(tmpdir(), "pi-rb-audit-"));
  try {
    mkdirSync(join(root, "a", "b"), { recursive: true });
    // ~/.pi is an ancestor of agentDir and must be hard-rejected from whitelist.
    const piDir = join(homedir(), ".pi");
    assert.deepEqual(parseWorkspaceRoots([piDir]), []);
    assert.equal(unsafeSnapshotRoot(piDir, [piDir]), true);

    // Non-existent PI_CODING_AGENT_DIR must not throw ENOENT in isForbiddenSnapshotRoot.
    const missingAgent = join(root, "nonexistent-agent-dir");
    const prevAgent = process.env.PI_CODING_AGENT_DIR;
    process.env.PI_CODING_AGENT_DIR = missingAgent;
    try {
      assert.deepEqual(parseWorkspaceRoots([missingAgent]), []);
      assert.equal(unsafeSnapshotRoot(missingAgent, [missingAgent]), true);
      assert.equal(unsafeSnapshotRoot(join(root, "a"), []), false);
    } finally {
      if (prevAgent === undefined) delete process.env.PI_CODING_AGENT_DIR;
      else process.env.PI_CODING_AGENT_DIR = prevAgent;
    }

    // Plain `git rm`, chained `git -C a -C b rm`, and non-mutating `git commit -m mv` / `git rm --cached`.
    assert.deepEqual(bashFileMutationHints("git rm -f x.txt", root, "linux"), [join(root, "x.txt")]);
    assert.deepEqual(bashFileMutationHints("git -C a -C b rm -f x.txt", root, "linux"), [join(root, "a", "b", "x.txt")]);
    assert.deepEqual(bashFileMutationHints("git -C a commit -m mv foo.txt", root, "linux"), []);
    assert.deepEqual(bashFileMutationHints("git -C a rm --cached x.txt", root, "linux"), []);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});


test("regression: overlayOps preserves bash pendingFiles on fallback and captures external file writes", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-c3-"));
  const outside = mkdtempSync(join(tmpdir(), "pi-rb-c3-out-"));
  cleanup.push(cwd, outside);
  const extFile = join(outside, "external.txt");
  writeFileSync(join(cwd, "in.txt"), "before-in\n");
  writeFileSync(extFile, "before-ext\n");

  // Enable deepTracking + destructive guard; point PI_ROLLBACK_WORKSPACE_ROOTS=none.
  const run = harness(cwd, { deepTracking: true, overlayBash: true });
  if (!run.toolDefs.bash) return; // Non-Linux or overlay disabled.

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  // Prior tool edit in same turn must flush separately without wiping bash pre-snapshots.
  await run.handlers.tool_call!({ toolName: "write", input: { path: join(cwd, "in.txt") } }, run.ctx);
  writeFileSync(join(cwd, "in.txt"), "edited-by-tool\n");

  const hintedCmd = `echo overlay-in > in.txt && echo mutated-ext > ${extFile}`;
  await run.handlers.tool_call!({ toolName: "bash", input: { command: hintedCmd } }, run.ctx);
  await run.toolDefs.bash.execute("call-1", { command: hintedCmd }, undefined, undefined, run.ctx);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  assert.equal(readFileSync(join(cwd, "in.txt"), "utf8"), "overlay-in\n");
  assert.equal(readFileSync(extFile, "utf8"), "mutated-ext\n");

  await run.commands.rollback!('{"turnCount":1}', run.ctx);
  assert.equal(readFileSync(join(cwd, "in.txt"), "utf8"), "before-in\n");
  assert.equal(readFileSync(extFile, "utf8"), "before-ext\n");
});

test("regression: preflightFileMutations allows mixed file->dir rollback when a prior root restore clears the directory", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-r8-mixed-"));
  cleanup.push(cwd, sessionStore("session-test"));
  const filePath = join(cwd, "target.txt");
  writeFileSync(filePath, "v1\n");

  const run = harness(cwd, { deepTracking: true, overlayBash: false });
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("start", run.ctx);

  // seq 1: normal file write v1 -> v2
  await run.handlers.tool_call!({ toolName: "write", input: { path: filePath } }, run.ctx);
  writeFileSync(filePath, "v2\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  // seq 2: shell root snapshot replaces file `target.txt` with a directory `target.txt/sub.txt`
  await run.handlers.turn_start!({ turnIndex: 1 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "rm target.txt && mkdir target.txt && echo dir > target.txt/sub.txt" } }, run.ctx);
  rmSync(filePath);
  mkdirSync(filePath);
  writeFileSync(join(filePath, "sub.txt"), "dir\n");
  await run.handlers.turn_end!({ turnIndex: 1 }, run.ctx);

  // Descending rollback runs seq 2 (root restore) BEFORE seq 1 (file restore v2 -> v1);
  // preflight must not falsely fail on current disk's target.txt directory!
  await run.commands.rollback!("start", run.ctx);
  assert.equal(statSync(filePath).isFile(), true);
  assert.equal(readFileSync(filePath, "utf8"), "v1\n");
});

test("regression: checkpoint ordering follows branch order regardless of createdAt clock skew", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-r9-clock-"));
  cleanup.push(cwd);
  const run = harness(cwd, { overlayBash: false });

  await run.commands.checkpoint!("first", run.ctx);
  await run.commands.checkpoint!("second", run.ctx);
  const cps = run.entries.filter((e) => e.customType === "pi-rollback-checkpoint");
  assert.equal(cps.length, 2);
  // Simulate backward NTP jump on second checkpoint.
  cps[0].data.createdAt = 2_000_000;
  cps[1].data.createdAt = 1_000_000;

  // `count: 1` walks back 1 from newest (`second` -> `first`), NOT from `first` -> error.
  await run.commands.rollback!("1", run.ctx);
  const res = run.entries.filter((e) => e.customType === "pi-rollback-result").at(-1);
  assert.equal(res.data.ok, true);
  assert.equal(res.data.targetLabel, "first");
});

test("regression: 2nd destructive command in same turn still pre-snapshots blobs in $HOME and session_start resets unsafeRootWarned", async () => {
  const home = realpathSync(homedir());
  const messy = mkdtempSync(join(home, ".pi-rb-r10-multi-"));
  cleanup.push(messy);
  const a = join(messy, "a.txt");
  const b = join(messy, "b.txt");
  writeFileSync(a, "alpha\n");
  writeFileSync(b, "beta\n");

  const run = harness(messy);
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "rm -f a.txt" } }, run.ctx);
  rmSync(a);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "rm -f b.txt" } }, run.ctx);
  rmSync(b);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.commands.rollback!("destructive", run.ctx);
  assert.equal(readFileSync(a, "utf8"), "alpha\n");
  assert.equal(readFileSync(b, "utf8"), "beta\n");

  // Starting a new session resets unsafeRootWarned so user gets warned again in the new session.
  await run.handlers.session_start!({}, run.ctx);
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  const beforeWarnCount = run.notifications.filter((n) => n.includes("too broad for a workspace snapshot")).length;
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "rm -f a.txt" } }, run.ctx);
  const afterWarnCount = run.notifications.filter((n) => n.includes("too broad for a workspace snapshot")).length;
  assert.equal(afterWarnCount, beforeWarnCount + 1);
});

test("regression: blobPath validates 64-hex digest, non-workspace containers are blocked, and {label} parses safely", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-r11-"));
  cleanup.push(cwd);

  // 1. Invalid blob digest throws before reading arbitrary path.
  assert.throws(
    () => restoreState(join(cwd, "out.txt"), { kind: "file", blob: "../../etc/passwd", mode: 0o644 }, testLayout("blobs")),
    /Invalid rollback blob digest/,
  );

  // 2. Non-workspace root containers rejected as snapshot roots while subdir in /tmp allowed.
  assert.equal(unsafeSnapshotRoot("/tmp"), true);
  assert.equal(unsafeSnapshotRoot("/var/tmp"), true);
  assert.equal(unsafeSnapshotRoot("/mnt/c"), true);
  assert.equal(unsafeSnapshotRoot("/etc/ssh"), true);
  assert.equal(unsafeSnapshotRoot(cwd), false);

  // 3. Human label starting with `{` falls back cleanly while valid JSON with unknown keys still throws.
  assert.deepEqual(parseRollbackArgs("{wip} milestone"), { labelQuery: "{wip} milestone" });
  assert.throws(() => parseRollbackArgs('{"typo":1}'), /Unknown rollback option/);

  // 4. OverlayActive skips redundant eager git capture on tool_call when bash tool is wrapped.
  if (process.platform === "linux") {
    const deepDir = mkdtempSync(join(tmpdir(), "pi-rb-r12-nogit-"));
    cleanup.push(deepDir);
    writeFileSync(join(deepDir, "x.txt"), "hi\n");
    const run = harness(deepDir, { deepTracking: true, overlayBash: true });
    if (run.toolDefs.bash) {
      await run.handlers.agent_start!({}, run.ctx);
      await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
      await run.handlers.tool_call!({ toolName: "bash", input: { command: "python3 gen.py" } }, run.ctx);
      assert.equal(existsSync(join(run.pruneRoot, "sessions")), false, "overlayActive must not run eager git capture during tool_call");
    }
  }
});

test("regression: isDestructiveCommand handles escaped/quoted rm and git -C reset; bashPathHints updates cd ~; nestedStorePaths excludes custom root in cwd", async () => {
  assert.equal(isDestructiveCommand("\\rm -f a.txt"), true);
  assert.equal(isDestructiveCommand("'rm' -rf build"), true);
  assert.equal(isDestructiveCommand("git -C repo reset --hard"), true);

  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-opt-"));
  cleanup.push(cwd);
  assert.deepEqual(
    bashFileMutationHints("cd ~ && rm -f .pi-rb-dummy-nonexistent", cwd, "linux"),
    [join(realpathSync(homedir()), ".pi-rb-dummy-nonexistent")],
  );

  // Custom normalLayoutRoot inside cwd stays excluded when passed as extraStore.
  const customRoot = join(cwd, "custom-layout");
  const storeBase = sessionSnapshotStore("opt-sess", join(customRoot, "sessions", "dummy"));
  mkdirSync(join(customRoot, ".leases"), { recursive: true });
  writeFileSync(join(customRoot, ".leases", "x.json"), "{}\n");
  writeFileSync(join(cwd, "app.txt"), "ok\n");
  const tree = await captureSnapshot(mockPi(), cwd, storeBase, [customRoot]);
  const gitDir = snapshotDirectory(cwd, storeBase);
  const listed = spawnSync("git", ["--git-dir", gitDir, "ls-tree", "-rz", "--name-only", tree], { encoding: "utf8" });
  assert.equal(listed.status, 0);
  const paths = listed.stdout.split("\0").filter(Boolean);
  assert.equal(paths.includes("app.txt"), true);
  assert.equal(paths.some((p) => p.startsWith("custom-layout/")), false);
});

test("regression: currentSeq scans without sorting and bulk overlay mutations append in O(1) branch scans", async () => {
  // 1. currentSeq and mutations handle out-of-order entries without mutating or losing max seq.
  const outOfOrderCtx = {
    sessionManager: {
      getBranch: () => [
        { id: "e1", type: "custom", parentId: null, customType: "pi-rollback-mutation", data: { version: 2, kind: "file", seq: 7, path: "/a", before: { kind: "missing" }, after: { kind: "missing" }, source: "tool", createdAt: 0 } },
        { id: "e2", type: "custom", parentId: "e1", customType: "pi-rollback-mutation", data: { version: 2, kind: "file", seq: 3, path: "/b", before: { kind: "missing" }, after: { kind: "missing" }, source: "tool", createdAt: 0 } },
      ],
    },
  };
  assert.equal(currentSeq(outOfOrderCtx as any), 7);
  assert.deepEqual(mutations(outOfOrderCtx as any).map((item) => item.seq), [3, 7]);

  // 2. Bulk OverlayFS deletion scans branch once for the whole batch instead of O(N) times.
  if (process.platform === "linux") {
    const cwd = mkdtempSync(join(tmpdir(), "pi-rb-bulk-seq-"));
    cleanup.push(cwd);
    const bulkDir = join(cwd, "bulk");
    mkdirSync(bulkDir, { recursive: true });
    const total = 400;
    for (let i = 0; i < total; i += 1) writeFileSync(join(bulkDir, `f-${i}.txt`), `payload-${i}\n`);

    const run = harness(cwd, { overlayBash: true });
    if (run.toolDefs.bash) {
      await run.handlers.agent_start!({}, run.ctx);
      await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
      await run.handlers.tool_call!({ toolName: "bash", input: { command: "rm -rf bulk" } }, run.ctx);

      const origGetBranch = run.ctx.sessionManager.getBranch;
      let branchCalls = 0;
      run.ctx.sessionManager.getBranch = () => {
        branchCalls += 1;
        return origGetBranch();
      };

      await run.toolDefs.bash.execute("call-bulk", { command: "rm -rf bulk" }, undefined, undefined, run.ctx);

      assert.equal(existsSync(bulkDir), false);
      assert.ok(branchCalls <= 5, `expected O(1) getBranch scans during bulk overlay commit, got ${branchCalls}`);
      const recordedMutations = run.entries
        .filter((entry) => entry.customType === "pi-rollback-mutation")
        .map((entry) => entry.data as { kind: string; seq: number; changeCount?: number; manifestBlob?: string; changes?: unknown[] });
      // 400 files are compacted into a single manifest-backed BatchMutation entry.
      assert.equal(recordedMutations.length, 1);
      assert.equal(recordedMutations[0]!.kind, "batch");
      assert.equal(recordedMutations[0]!.seq, 1);
      assert.equal(recordedMutations[0]!.changeCount, total);
      assert.match(recordedMutations[0]!.manifestBlob ?? "", /^[0-9a-f]{64}$/);
      assert.equal(recordedMutations[0]!.changes, undefined);

      await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);
      await run.commands.rollback!('{"turnCount":1}', run.ctx);
      assert.equal(readFileSync(join(bulkDir, "f-0.txt"), "utf8"), "payload-0\n");
      assert.equal(readFileSync(join(bulkDir, `f-${total - 1}.txt`), "utf8"), `payload-${total - 1}\n`);

      // Redo replays the manifest-backed batch cleanly in forward order.
      await run.commands.redo!("", run.ctx);
      assert.equal(existsSync(join(bulkDir, "f-0.txt")), false);
      assert.equal(existsSync(join(bulkDir, `f-${total - 1}.txt`)), false);
    }
  }
});

test("/rollback disable, status, and enable toggle tracking, TUI status, persistence, and label:disable disambiguation", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-toggle-"));
  cleanup.push(cwd);
  const file = join(cwd, "note.txt");
  writeFileSync(file, "v1\n");

  const run = harness(cwd, { overlayBash: true });
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("disable", run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: "note.txt" } }, run.ctx);
  writeFileSync(file, "v2\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  // Disable rollback tracking via slash command
  await run.commands.rollback!("disable", run.ctx);
  assert.equal(run.statuses.get("pi-rollback"), "rollback: OFF");
  assert.match(run.notifications.at(-1)!, /disabled for this session/i);

  // Status command reports disabled state
  await run.commands.rollback!("status", run.ctx);
  assert.match(run.notifications.at(-1)!, /DISABLED/);

  // While disabled: turns, tool calls, overlay bash, and checkpoint tool skip journaling/blobs
  const mutationsBefore = run.entries.filter((e) => e.customType === "pi-rollback-mutation").length;
  const checkpointsBefore = run.entries.filter((e) => e.customType === "pi-rollback-checkpoint").length;
  await run.handlers.turn_start!({ turnIndex: 1 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: "note.txt" } }, run.ctx);
  writeFileSync(file, "v3-untracked\n");
  if (run.toolDefs.bash) {
    await run.toolDefs.bash.execute("call-untracked", { command: "echo extra > untracked.txt" }, undefined, undefined, run.ctx);
    assert.equal(readFileSync(join(cwd, "untracked.txt"), "utf8"), "extra\n");
  }
  await run.handlers.turn_end!({ turnIndex: 1 }, run.ctx);
  assert.equal(run.entries.filter((e) => e.customType === "pi-rollback-mutation").length, mutationsBefore);
  assert.equal(run.entries.filter((e) => e.customType === "pi-rollback-checkpoint").length, checkpointsBefore);

  const cpToolRes = await run.toolDefs.checkpoint.execute("cp-1", { label: "blocked" }, undefined, undefined, run.ctx);
  assert.equal(cpToolRes.details.disabled, true);

  // Disabled state persists across session_start reload
  await run.handlers.session_start!({}, run.ctx);
  assert.equal(run.statuses.get("pi-rollback"), "rollback: OFF");

  // Re-enable via `on` alias clears TUI status and resumes tracking
  await run.commands.rollback!("on", run.ctx);
  assert.equal(run.statuses.get("pi-rollback"), undefined);
  await run.handlers.turn_start!({ turnIndex: 2 }, run.ctx);
  assert.ok(run.entries.filter((e) => e.customType === "pi-rollback-checkpoint").length > checkpointsBefore);

  // Explicit `label:disable` still resolves a checkpoint literally named "disable"
  await run.commands.rollback!("label:disable", run.ctx);
  assert.equal(readFileSync(file, "utf8"), "v1\n");
});

test("bulk overlay cap applies changes to disk without journaling blobs or mutations and notifies user", async () => {
  if (process.platform !== "linux") return;
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-bulk-cap-"));
  cleanup.push(cwd);
  const bulkDir = join(cwd, "big");
  mkdirSync(bulkDir, { recursive: true });
  for (let i = 0; i < 40; i += 1) writeFileSync(join(bulkDir, `f-${i}.txt`), `data-${i}\n`);

  const run = harness(cwd, { overlayBash: true, maxOverlayFiles: 25 });
  if (!run.toolDefs.bash) return;

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "rm -rf big" } }, run.ctx);
  await run.toolDefs.bash.execute("call-cap", { command: "rm -rf big" }, undefined, undefined, run.ctx);

  assert.equal(existsSync(bulkDir), false);
  assert.equal(run.entries.filter((e) => e.customType === "pi-rollback-mutation").length, 0);
  assert.ok(
    run.notifications.some((msg) => /skipped journaling bulk bash command/i.test(msg) && />25 files/.test(msg)),
    `expected bulk skip warning, got: ${JSON.stringify(run.notifications)}`,
  );
});

test("unified /rollback picker request parsing, last alias, and Pi 1.8+ user-message lookahead", () => {
  assert.deepEqual(parseRollbackArgs("last"), { runCount: 1 });
  assert.deepEqual(parseRollbackArgs("last 2"), { runCount: 2 });
  assert.deepEqual(parseRollbackArgs("last -- 换种方案"), { runCount: 1, continuePrompt: "换种方案" });
  assert.deepEqual(parseRollbackArgs("label:last"), { labelQuery: "last" });
  assert.equal(parseRollbackControlCommand("help"), "help");
  assert.equal(parseRollbackControlCommand("?"), "help");

  // Only bare /rollback or /rollback -- <prompt> opens the unified picker.
  assert.deepEqual(parseRollbackPickerRequest(""), { filter: "default" });
  assert.deepEqual(parseRollbackPickerRequest("-- 重试一下"), { filter: "default", continuePrompt: "重试一下" });
  assert.equal(parseRollbackPickerRequest("run"), undefined);
  assert.equal(parseRollbackPickerRequest("turn"), undefined);
  assert.equal(parseRollbackPickerRequest("step"), undefined);
  assert.equal(parseRollbackPickerRequest("checkpoints"), undefined);
  assert.equal(parseRollbackPickerRequest("run 1"), undefined);
  assert.equal(parseRollbackPickerRequest("step 2"), undefined);
  assert.equal(parseRollbackPickerRequest("last"), undefined);
  assert.equal(parseRollbackPickerRequest("label:run"), undefined);
  assert.equal(parseRollbackPickerRequest("--"), undefined);

  // CJK-safe ANSI truncation
  assert.equal(truncateAnsi("你好世界测试", 6), "你好…");

  // Pi 1.8+ ordering: rollback-before-1-0 sits right BEFORE the user message entry
  const pi18Branch = [
    { id: "e0", type: "custom", customType: "init" },
    { id: "cp1", type: "custom", customType: "pi-rollback-checkpoint", data: { version: 2, entryId: "e0", seq: 0, label: "rollback-before-1-0", createdAt: 1000, mode: "normal" } },
    { id: "u1", type: "message", message: { role: "user", content: [{ type: "text", text: "查一下大文件" }] } },
    { id: "m1", type: "custom", customType: "pi-rollback-mutation", data: { version: 2, kind: "file", seq: 1, path: "/tmp/a.txt", before: { kind: "missing" }, after: { kind: "missing" }, source: "tool", createdAt: 1500 } },
    { id: "cp2", type: "custom", customType: "pi-rollback-checkpoint", data: { version: 2, entryId: "m1", seq: 1, label: "rollback-before-2-0", createdAt: 2000, mode: "normal" } },
    { id: "u2", type: "message", message: { role: "user", content: [{ type: "text", text: "帮我重构 auth 模块" }] } },
    { id: "m2", type: "custom", customType: "pi-rollback-mutation", data: { version: 2, kind: "file", seq: 2, path: "/tmp/b.txt", before: { kind: "missing" }, after: { kind: "missing" }, source: "tool", createdAt: 2500 } },
  ];
  const fakeCtx = { sessionManager: { getBranch: () => pi18Branch } };
  const items = buildRollbackPickerItems(fakeCtx as any, 3000);
  const messages = filterRollbackPickerItems(items, "messages");
  assert.equal(messages.length, 2);
  assert.equal(messages[0]!.title, "查一下大文件");
  assert.equal(messages[0]!.filesAffected, 2);
  assert.equal(messages[1]!.title, "帮我重构 auth 模块");
  assert.equal(messages[1]!.filesAffected, 1);
  assert.equal(messages[1]!.isCurrent, true);
});

test("unified /rollback custom picker supports Tab filtering and -- continue prompt, with simplified completions & help", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-picker-"));
  cleanup.push(cwd);
  const file = join(cwd, "app.txt");
  writeFileSync(file, "v0\n");

  const run = harness(cwd);
  assert.equal(run.commandDefs.checkpoints, undefined);
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("重构前", run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: "app.txt" } }, run.ctx);
  writeFileSync(file, "v1\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  run.pushUser("第二句需求：修改登录逻辑");
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: "app.txt" } }, run.ctx);
  writeFileSync(file, "v2\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  // Completions include last + control commands + dynamic Chinese label, without run/turn/checkpoints
  const completions = run.commandDefs.rollback!.getArgumentCompletions!("");
  assert.ok(completions.some((c: any) => c.value === "last"));
  assert.ok(completions.some((c: any) => c.value === "重构前"));
  assert.equal(completions.some((c: any) => c.value === "run" || c.value === "turn" || c.value === "step" || c.value === "checkpoints"), false);

  // /rollback help prints unified guide without /rollback run
  await run.commands.rollback!("help", run.ctx);
  assert.match(run.notifications.at(-1)!, /\/rollback last/);
  assert.doesNotMatch(run.notifications.at(-1)!, /\/rollback run/);

  // Simulate Pi TUI ctx.ui.custom: starts in [default], Tab switches to [messages], Up selects first message, Enter confirms
  let renderedAfterTab: string[] = [];
  (run.ctx.ui as any).custom = async (factory: any) => {
    return await new Promise((resolveDone) => {
      const tui = { terminal: { rows: 24 }, requestRender() {} };
      const theme = { fg: (_c: string, s: string) => s, bg: (_c: string, s: string) => s, bold: (s: string) => s };
      const keybindings = {
        matches(data: string, id: string) {
          return (data === "\x1b[A" && id === "tui.select.up")
            || (data === "\x1b[B" && id === "tui.select.down")
            || (data === "\r" && id === "tui.select.confirm")
            || (data === "\x1b" && id === "tui.select.cancel");
        },
      };
      const component = factory(tui, theme, keybindings, resolveDone);
      const defaultLines = component.render(80);
      assert.ok(defaultLines.some((l: string) => l.includes("[default]")), "expected [default] initial filter badge");
      component.handleInput("\t"); // Tab -> [messages]
      renderedAfterTab = component.render(80);
      assert.ok(renderedAfterTab.some((l) => l.includes("[messages]")), "expected [messages] filter badge after Tab");
      assert.ok(renderedAfterTab.some((l) => l.includes("第二句需求：修改登录逻辑")), "expected second user message in picker");
      component.handleInput("\x1b[A"); // move up to first message
      component.handleInput("\r");     // confirm
    });
  };

  await run.commands.rollback!("-- 换种方案重做", run.ctx);
  assert.equal(readFileSync(file, "utf8"), "v0\n");
  assert.equal(run.sentMessages.at(-1)?.content, "换种方案重做");
});

test("regression: concurrent rollbacks waking from waitForIdle cannot clobber restored files, and tool_call blocks follow-up tools once rollback is queued", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-race-"));
  cleanup.push(cwd);
  const file = join(cwd, "rollback-test.txt");
  writeFileSync(file, "FINAL-TEST-A\n");

  const run = harness(cwd);
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: "rollback-test.txt" } }, run.ctx);
  writeFileSync(file, "FINAL-TEST-A\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.commands.checkpoint!("cp-a", run.ctx);
  await run.handlers.turn_start!({ turnIndex: 1 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: "rollback-test.txt" } }, run.ctx);
  writeFileSync(file, "FINAL-TEST-B\n");
  await run.handlers.turn_end!({ turnIndex: 1 }, run.ctx);

  // 1. After LLM calls rollback tool, any further tool_call in the same run is blocked with terminate:true.
  const toolRes = await run.toolDefs.rollback.execute("rb-1", { targetLabel: "cp-a" }, undefined, undefined, run.ctx);
  assert.match(toolRes.content[0].text, /Do NOT call any more tools/i);
  const blocked = await run.handlers.tool_call!({ toolName: "bash", input: { command: "cat rollback-test.txt" } }, run.ctx);
  assert.equal(blocked?.block, true);
  assert.equal(blocked?.terminate, true);
  assert.match(blocked?.reason ?? "", /already queued/i);

  // 2. Simulate two overlapping /rollback commands waking up together from waitForIdle() while navigateTree is async.
  let releaseIdle!: () => void;
  const idleGate = new Promise<void>((resolveGate) => { releaseIdle = resolveGate; });
  run.ctx.waitForIdle = () => idleGate;

  let navActive = false;
  const origNav = run.ctx.navigateTree;
  run.ctx.navigateTree = async (target: string) => {
    if (navActive) throw new Error("Wait for the current compaction or tree navigation to finish before navigating the session tree.");
    navActive = true;
    await new Promise((r) => setTimeout(r, 30));
    try {
      return await origNav(target);
    } finally {
      navActive = false;
    }
  };

  const p1 = run.commands.rollback!("cp-a", run.ctx);
  const p2 = run.commands.rollback!('{"turnCount":1}', run.ctx);
  releaseIdle();
  await Promise.all([p1, p2]);

  // Restored file MUST stay FINAL-TEST-A (not clobbered back to FINAL-TEST-B by the losing rollback's abort handler).
  assert.equal(readFileSync(file, "utf8"), "FINAL-TEST-A\n");
  assert.ok(
    run.notifications.some((msg) => /Rollback skipped because another rollback is already in progress/.test(msg)),
    `expected concurrent skip warning, got: ${JSON.stringify(run.notifications)}`,
  );

  // After rollback completes, tool_call is unblocked again.
  const afterBlocked = await run.handlers.tool_call!({ toolName: "bash", input: { command: "echo ok" } }, run.ctx);
  assert.equal(afterBlocked, undefined);
});

test("regression: bash hint for missing path later created as a directory skips silently without warning", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-bash-dir-"));
  const extParent = mkdtempSync(join(tmpdir(), "pi-rb-ext-dir-"));
  cleanup.push(cwd, extParent);
  const createdDir = join(extParent, "cockpit-src");

  const run = harness(cwd, { overlayBash: false });
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!(
    { toolName: "bash", input: { command: `cd ${extParent} && rm -rf cockpit-src && mkdir cockpit-src` } },
    run.ctx,
  );
  mkdirSync(createdDir, { recursive: true });
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  assert.equal(
    run.notifications.some((msg) => /Rollback could not record/.test(msg)),
    false,
    `expected no warning for bash-created directory, got: ${JSON.stringify(run.notifications)}`,
  );
  assert.equal(run.entries.filter((e) => e.customType === "pi-rollback-mutation").length, 0);
});

test("picker preview shows net file changes (+/-/~) and warns on disabled and bulk-cap untracked gaps", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-preview-"));
  cleanup.push(cwd);
  const keepFile = join(cwd, "keep.txt");
  const delFile = join(cwd, "deleted.txt");
  const newFile = join(cwd, "added.txt");
  writeFileSync(keepFile, "v1\n");
  writeFileSync(delFile, "will-delete\n");

  const run = harness(cwd, { overlayBash: false, guardDestructive: false });
  run.pushUser("第一轮：改文件和删文件");
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("before-all", run.ctx);

  // Modify keep.txt, create added.txt, delete deleted.txt (tracked via write/edit/external)
  await run.handlers.tool_call!({ toolName: "edit", input: { path: "keep.txt" } }, run.ctx);
  writeFileSync(keepFile, "v2\n");
  await run.handlers.tool_call!({ toolName: "write", input: { path: "added.txt" } }, run.ctx);
  writeFileSync(newFile, "brand-new\n");
  await run.handlers.tool_call!({ toolName: "edit", input: { path: "deleted.txt" } }, run.ctx);
  rmSync(delFile);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  // Pause tracking, mutate a file while disabled -> records disabled gap
  await run.commands.rollback!("disable", run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: "untracked.txt" } }, run.ctx);
  writeFileSync(join(cwd, "untracked.txt"), "gap\n");
  await run.commands.rollback!("enable", run.ctx);

  // Second run AFTER re-enabling -> rolling back to this checkpoint does NOT cross the gap
  run.pushUser("第二轮：启用后继续编辑");
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("after-gap", run.ctx);
  await run.handlers.tool_call!({ toolName: "edit", input: { path: "keep.txt" } }, run.ctx);
  writeFileSync(keepFile, "v3\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  const blobRoot = testLayout("blobs");
  const items = buildRollbackPickerItems(run.ctx as any, Date.now(), blobRoot);
  const beforeAll = items.find((i) => i.kind === "checkpoint" && i.title === "before-all")!;
  const afterGap = items.find((i) => i.kind === "checkpoint" && i.title === "after-gap")!;
  assert.ok(beforeAll && afterGap);
  assert.equal(beforeAll.gapsCrossed, 1, "checkpoint before disabled period must report 1 gap");
  assert.equal(afterGap.gapsCrossed, 0, "checkpoint after re-enable must report 0 gaps");

  // Render via ctx.ui.custom and inspect preview lines for both items
  let renderedAfterGap: string[] = [];
  let renderedBeforeAll: string[] = [];
  (run.ctx.ui as any).custom = async (factory: any) => {
    return await new Promise((resolveDone) => {
      const tui = { terminal: { rows: 30 }, requestRender() {} };
      const theme = { fg: (_c: string, s: string) => s, bg: (_c: string, s: string) => s, bold: (s: string) => s };
      const keybindings = {
        matches(data: string, id: string) {
          return (data === "\x1b[A" && id === "tui.select.up")
            || (data === "\x1b[B" && id === "tui.select.down")
            || (data === "\r" && id === "tui.select.confirm")
            || (data === "\x1b" && id === "tui.select.cancel");
        },
      };
      const component = factory(tui, theme, keybindings, resolveDone);
      // Initially on newest item (`after-gap`), preview shows ~ keep.txt and no gap warning
      renderedAfterGap = component.render(100);
      // Move up to `before-all` (in default filter: user1, before-all, user2, after-gap)
      component.handleInput("\x1b[A");
      component.handleInput("\x1b[A");
      renderedBeforeAll = component.render(100);
      component.handleInput("\x1b");
    });
  };

  await run.commands.rollback!("", run.ctx);

  assert.ok(renderedAfterGap.some((l) => l.includes("~ keep.txt")), `expected ~ keep.txt in preview: ${renderedAfterGap.join("\n")}`);
  assert.equal(renderedAfterGap.some((l) => l.includes("Crosses untracked gap")), false);

  const beforeText = renderedBeforeAll.join("\n");
  assert.ok(beforeText.includes("+ deleted.txt"), `expected + deleted.txt in preview: ${beforeText}`);
  assert.ok(beforeText.includes("~ keep.txt"), `expected ~ keep.txt in preview: ${beforeText}`);
  assert.ok(beforeText.includes("- added.txt"), `expected - added.txt in preview: ${beforeText}`);
  assert.ok(beforeText.includes("Crosses untracked gap (rollback disabled)"), `expected gap warning in preview: ${beforeText}`);

  // Direct buildRollbackPreview sanity check
  const directPreview = buildRollbackPreview(
    mutations(run.ctx as any),
    [{ index: beforeAll.branchIndex + 1, data: { version: 1, seq: 1, reason: "bulk-cap", detail: "bulk bash (>5000 files)", createdAt: 0 } }],
    beforeAll,
    { blobRoot, cwd },
  );
  assert.equal(directPreview.restoredCount, 1);
  assert.equal(directPreview.revertedCount, 1);
  assert.equal(directPreview.deletedCount, 1);
  assert.equal(directPreview.gaps.length, 1);
  assert.equal(directPreview.gaps[0]!.reason, "bulk-cap");
});

test("rollback removes newly created empty directories cleanly and preserves non-empty directories, with redo recreation", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-emptydir-"));
  cleanup.push(cwd);

  // 1. write tool creates nested newdir/sub/file.txt -> rollback deletes file AND removes empty newdir/sub + newdir; redo recreates them
  const run = harness(cwd, { overlayBash: true });
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("clean", run.ctx);

  const nestedFile = join(cwd, "newdir", "sub", "file.txt");
  await run.handlers.tool_call!({ toolName: "write", input: { path: "newdir/sub/file.txt" } }, run.ctx);
  mkdirSync(join(cwd, "newdir", "sub"), { recursive: true });
  writeFileSync(nestedFile, "hello\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  await run.commands.rollback!("clean", run.ctx);
  assert.equal(existsSync(nestedFile), false);
  assert.equal(existsSync(join(cwd, "newdir", "sub")), false);
  assert.equal(existsSync(join(cwd, "newdir")), false);

  await run.commands.redo!("", run.ctx);
  assert.equal(readFileSync(nestedFile, "utf8"), "hello\n");

  // 2. Non-empty directory guard: if user puts an untracked file inside newdir, rollback removes file.txt and empty sub/ but preserves newdir!
  writeFileSync(join(cwd, "newdir", "keep-me.txt"), "precious\n");
  await run.commands.rollback!("clean", run.ctx);
  assert.equal(existsSync(nestedFile), false);
  assert.equal(existsSync(join(cwd, "newdir", "sub")), false);
  assert.equal(existsSync(join(cwd, "newdir")), true);
  assert.equal(readFileSync(join(cwd, "newdir", "keep-me.txt"), "utf8"), "precious\n");

  // 3. OverlayFS bash creating empty directories (`mkdir -p ovl-empty/a/b`) and nested files
  if (process.platform === "linux" && run.toolDefs.bash) {
    await run.handlers.turn_start!({ turnIndex: 1 }, run.ctx);
    await run.commands.checkpoint!("before-ovl-dir", run.ctx);
    await run.handlers.tool_call!({ toolName: "bash", input: { command: "mkdir -p ovl-empty/a/b ovl-files/x && echo ok > ovl-files/x/f.txt" } }, run.ctx);
    await run.toolDefs.bash.execute("call-mkdir", { command: "mkdir -p ovl-empty/a/b ovl-files/x && echo ok > ovl-files/x/f.txt" }, undefined, undefined, run.ctx);
    await run.handlers.turn_end!({ turnIndex: 1 }, run.ctx);

    assert.equal(existsSync(join(cwd, "ovl-empty", "a", "b")), true);
    assert.equal(readFileSync(join(cwd, "ovl-files", "x", "f.txt"), "utf8"), "ok\n");

    await run.commands.rollback!("before-ovl-dir", run.ctx);
    assert.equal(existsSync(join(cwd, "ovl-files")), false);
    assert.equal(existsSync(join(cwd, "ovl-empty")), false);

    await run.commands.redo!("", run.ctx);
    assert.equal(existsSync(join(cwd, "ovl-empty", "a", "b")), true);
    assert.equal(readFileSync(join(cwd, "ovl-files", "x", "f.txt"), "utf8"), "ok\n");
  }
});

test("seccompOps.exec catch fallback captures pre-snapshots and notifies user before running local bash", async () => {
  if (process.platform !== "linux") return;
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-sec-fallback-"));
  cleanup.push(cwd);
  const target = join(cwd, "precious.txt");
  writeFileSync(target, "keep-me\n");

  const run = harness(cwd, {
    seccompBash: true,
    overlayBash: false,
    seccompExecutor: async () => {
      throw new Error("simulated seccomp helper failure");
    },
  });
  if (!run.toolDefs.bash) return; // host lacks seccomp support

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("before-rm", run.ctx);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "rm -f precious.txt" } }, run.ctx);
  await run.toolDefs.bash.execute("call-sec-fallback", { command: "rm -f precious.txt" }, undefined, undefined, run.ctx);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  // Local bash ran and deleted the file
  assert.equal(existsSync(target), false);
  // User must have been notified of the fallback
  assert.equal(
    run.notifications.some((n) => /seccomp-cow.*fell back to local bash/i.test(n)),
    true,
    `expected fallback notification, got: ${JSON.stringify(run.notifications)}`,
  );
  // Fallback snapshot must allow full rollback of the deleted file
  await run.commands.rollback!("before-rm", run.ctx);
  assert.equal(existsSync(target), true, "deleted file must be restored from fallback snapshot");
  assert.equal(readFileSync(target, "utf8"), "keep-me\n");
});

test("rollback invalidates knownDirs when pruning empty createdDirs before restoring another file in same dir, and redo succeeds", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-knowndirs-"));
  cleanup.push(cwd);
  const sub = join(cwd, "sub");
  const fileA = join(sub, "a.txt");
  const fileB = join(sub, "b.txt");
  mkdirSync(sub, { recursive: true });
  writeFileSync(fileA, "orig-a\n");

  const run = harness(cwd, { seccompBash: false, overlayBash: false });
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("start", run.ctx);

  // Step 1: delete fileA (leaves sub/ empty; will be restored LAST during rollback)
  await run.handlers.tool_call!({ toolName: "write", input: { path: "sub/a.txt" } }, run.ctx);
  rmSync(fileA);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  // Step 2: remove sub/ and recreate it via a new mutation that records createdDirs: [sub] with fileB
  await run.handlers.turn_start!({ turnIndex: 1 }, run.ctx);
  rmSync(sub, { recursive: true, force: true });
  await run.handlers.tool_call!({ toolName: "write", input: { path: "sub/b.txt" } }, run.ctx);
  mkdirSync(sub, { recursive: true });
  writeFileSync(fileB, "v1-b\n");
  await run.handlers.turn_end!({ turnIndex: 1 }, run.ctx);

  // Step 3: overwrite fileB (will be restored FIRST during rollback -> populates knownDirs with `sub`,
  // then Step 2 rollback deletes fileB AND prunes `sub` via createdDirs,
  // then Step 1 rollback restores fileA inside `sub` -> must recreate `sub` despite prior knownDirs hit!)
  await run.handlers.turn_start!({ turnIndex: 2 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: "sub/b.txt" } }, run.ctx);
  writeFileSync(fileB, "v2-b\n");
  await run.handlers.turn_end!({ turnIndex: 2 }, run.ctx);

  await run.commands.rollback!("start", run.ctx);
  assert.equal(existsSync(fileB), false);
  assert.equal(existsSync(fileA), true);
  assert.equal(readFileSync(fileA, "utf8"), "orig-a\n");

  // Also verify /redo fast path restores final state cleanly
  await run.commands.redo!("", run.ctx);
  assert.equal(existsSync(fileA), false);
  assert.equal(existsSync(fileB), true);
  assert.equal(readFileSync(fileB, "utf8"), "v2-b\n");
});

test("external manual edits made after daemon idle-exit are NOT erased by /rollback on subsequent turns", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-idle-watch-"));
  cleanup.push(cwd);
  const appFile = join(cwd, "app.ts");
  const otherFile = join(cwd, "other.ts");
  writeFileSync(appFile, "v0\n");

  const run = harness(cwd, { seccompBash: false, overlayBash: false });
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: "app.ts" } }, run.ctx);
  writeFileSync(appFile, "v1-turn1\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  // Simulate daemon idle-exit clearing in-memory inotify session state
  shutdownDaemonSync(testLayout("blobs"));

  // User manually edits app.ts while daemon is gone, before Turn 2 begins
  writeFileSync(appFile, "v2-user-manual\n");

  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.handlers.tool_call!({ toolName: "write", input: { path: "other.ts" } }, run.ctx);
  writeFileSync(otherFile, "from-turn2\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  // Roll back Turn 2: other.ts must be undone, user's manual v2-user-manual edit must remain intact!
  await run.commands.rollback!("last", run.ctx);
  assert.equal(existsSync(otherFile), false);
  assert.equal(readFileSync(appFile, "utf8"), "v2-user-manual\n");
});

test("statMemo invalidates automatically when cross-process or direct Packfile GC replaces index.log", () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-statmemo-gc-"));
  const blobRoot = mkdtempSync(join(tmpdir(), "pi-rb-statmemo-blobs-"));
  cleanup.push(cwd, blobRoot);
  const file = join(cwd, "unchanged.txt");
  writeFileSync(file, "precious-content\n");

  const st1 = captureState(file, blobRoot);
  assert.equal(st1.kind, "file");
  const lstat = lstatSync(file);
  seedStatMemo(file, blobRoot, {
    dev: lstat.dev,
    ino: lstat.ino,
    size: lstat.size,
    mode: lstat.mode & 0o777,
    mtimeMs: lstat.mtimeMs,
    ctimeMs: lstat.ctimeMs,
    blob: st1.blob,
  }, Date.now() - 10_000);

  // Simulate another process running GC and collecting all blobs (inode of index.log changes)
  const gc = packGcCompactSync(blobRoot, []);
  assert.equal(gc.ok, true);
  assert.throws(() => packVerifyBlobSync(blobRoot, st1.blob), /Corrupt or missing/);

  // Capturing the unchanged file again must miss stale statMemo and re-store its blob
  const st2 = captureState(file, blobRoot);
  assert.equal(st2.kind, "file");
  assert.equal(st2.blob, st1.blob);
  assert.equal(packReadBlobSync(blobRoot, st2.blob).toString("utf8"), "precious-content\n");
});

test("daemonSecurity: rejects invalid/missing restore kinds safely, defends index.log integer wraparound, uses 0700 socket dir, and handles 15B trailing LZ4 literals", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-sec-hardening-"));
  const blobRoot = mkdtempSync(join(tmpdir(), "pi-rb-sec-blobs-"));
  cleanup.push(cwd, blobRoot);

  // 1. Secure 0700 socket directory owned by current UID
  const sockPath = daemonSocketPath(blobRoot);
  const sockDirSt = lstatSync(dirname(sockPath));
  assert.equal(sockDirSt.isDirectory(), true);
  assert.equal(sockDirSt.mode & 0o077, 0);
  if (process.getuid) assert.equal(sockDirSt.uid, process.getuid());

  // 2. preflight_and_restore rejects unknown or omitted kind without deleting existing files
  const keepFile = join(cwd, "keep.txt");
  writeFileSync(keepFile, "must-survive\n");
  const badKindRes = await nativeRpcAsync<{ ok: boolean; error?: string }>(blobRoot, {
    op: "preflight_and_restore",
    ops: [{ path: keepFile, kind: "bogus" }],
  });
  assert.equal(badKindRes.ok, false);
  assert.match(badKindRes.error ?? "", /Invalid kind/i);
  assert.equal(readFileSync(keepFile, "utf8"), "must-survive\n");

  const missingKindRes = await nativeRpcAsync<{ ok: boolean; error?: string }>(blobRoot, {
    op: "preflight_and_restore",
    ops: [{ path: keepFile }],
  });
  assert.equal(missingKindRes.ok, false);
  assert.match(missingKindRes.error ?? "", /Invalid kind/i);
  assert.equal(readFileSync(keepFile, "utf8"), "must-survive\n");

  // 3. LZ4 trailing literal of exact 15 bytes (last_lit % 255 == 15) round-trips cleanly
  const prefix = Buffer.from("ABCD".repeat(30), "utf8"); // compressible match prefix
  const tail15 = Buffer.from("0123456789abcde", "utf8"); // 15 trailing literal bytes
  const payload = Buffer.concat([prefix, tail15]);
  const lzDigest = storeBlob(payload, blobRoot);
  assert.equal(Buffer.compare(packReadBlobSync(blobRoot, lzDigest), payload), 0);

  // 4. Corrupt index.log record with stored_len near UINT64_MAX (wraparound attack) fails closed
  shutdownDaemonSync(blobRoot);
  const idxPath = join(blobRoot, "packs", "index.log");
  const evilRec = Buffer.alloc(64);
  const fakeDigest = Buffer.from("aa".repeat(32), "hex");
  fakeDigest.copy(evilRec, 0); // digest
  evilRec.writeUInt32LE(1, 32); // pack_id = 1
  evilRec.writeUInt8(1, 36); // kind = WHOLE
  evilRec.writeUInt8(0, 37); // codec = RAW
  evilRec.writeBigUInt64LE(0n, 40); // offset
  evilRec.writeBigUInt64LE(10n, 48); // raw_len
  evilRec.writeBigUInt64LE(0xffffffffffffffcen, 56); // stored_len = UINT64_MAX - 49 (total_frame wraps to 10)
  const idxFd = openSync(idxPath, "a");
  try {
    writeSync(idxFd, evilRec);
  } finally {
    closeSync(idxFd);
  }
  assert.throws(() => packVerifyBlobSync(blobRoot, fakeDigest.toString("hex")), /Corrupt or missing/);
});

test("rollback restores a file replaced by a directory (createdDirs + nested files) across fast and fallback paths, and redo reapplies cleanly", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-file-to-dir-"));
  cleanup.push(cwd);
  const fooPath = join(cwd, "foo");
  writeFileSync(fooPath, "original-file-content\n");

  const run = harness(cwd, { seccompBash: false, overlayBash: false });
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("before-dir-swap", run.ctx);
  await run.handlers.tool_call!({ toolName: "bash", input: { command: "rm -f foo && mkdir foo && echo nested > foo/bar.txt" } }, run.ctx);
  rmSync(fooPath, { force: true });
  mkdirSync(fooPath, { recursive: true });
  writeFileSync(join(fooPath, "bar.txt"), "nested\n");
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);

  // Reconcile foo/bar.txt created inside foo
  assert.equal(lstatSync(fooPath).isDirectory(), true);

  await run.commands.rollback!("before-dir-swap", run.ctx);
  assert.equal(lstatSync(fooPath).isFile(), true, "foo must be restored back to a regular file");
  assert.equal(readFileSync(fooPath, "utf8"), "original-file-content\n");

  await run.commands.redo!("", run.ctx);
  assert.equal(lstatSync(fooPath).isDirectory(), true);
  assert.equal(readFileSync(join(fooPath, "bar.txt"), "utf8"), "nested\n");
});

test("rollbackGaps recognizes tracee-read-denied, background retires dead missing-report tasks cleanly, and canonicalizePath resolves symlink ancestors", async () => {
  const base = mkdtempSync(join(tmpdir(), "pi-rb-misc-fixes-"));
  cleanup.push(base);

  // 1. tracee-read-denied appears in rollbackGaps
  const mockCtx = {
    sessionManager: {
      getBranch: () => [
        { id: "e1", type: "custom", customType: GAP_TYPE, data: { version: 1, seq: 1, reason: "tracee-read-denied", detail: "EPERM", createdAt: 1 } },
      ],
    },
  };
  const gaps = rollbackGaps(mockCtx);
  assert.equal(gaps.length, 1);
  assert.equal(gaps[0]!.data.reason, "tracee-read-denied");

  // 2. canonicalizePath resolves symlink ancestors even when leaf does not exist yet
  const realRoot = join(base, "real-root");
  const linkRoot = join(base, "link-root");
  mkdirSync(realRoot, { recursive: true });
  symlinkSync(realRoot, linkRoot);
  assert.equal(canonicalizePath(join(linkRoot, "future", "dir")), join(realpathSync(realRoot), "future", "dir"));

  // 3. background tracking retires a dead task missing its final .json report via markGap instead of wedging forever
  const bgRoot = join(base, "bg-store");
  const sessionId = "bg-dead-session";
  const token = "11111111-2222-4333-8444-555555555555";
  const owner = safeHash(sessionId);
  const taskDir = join(bgRoot, "sessions", owner, "background", token);
  mkdirSync(taskDir, { recursive: true });
  writeFileSync(join(taskDir, "task.json"), JSON.stringify({ id: "bg_dead", owner, token, watch: false, runs: 1 }));
  writeFileSync(join(taskDir, "0.jsonl"), JSON.stringify({ us: 1, path: join(base, "f.txt"), before: { kind: "missing" } }) + "\n");

  const listeners = new Map<string, Array<(data: unknown) => void>>();
  const appended: Array<{ customType: string; data: unknown }> = [];
  const entries = [
    { id: "open-1", type: "custom", customType: "pi-rollback-background", data: { id: "bg_dead", owner, token, watch: false } },
  ];
  const mockPi = {
    appendEntry: (customType: string, data: unknown) => {
      appended.push({ customType, data });
      entries.push({ id: `e-${entries.length}`, type: "custom", customType, data } as typeof entries[number]);
    },
    events: {
      on: (ev: string, fn: (data: unknown) => void) => {
        const list = listeners.get(ev) ?? [];
        list.push(fn);
        listeners.set(ev, list);
      },
      emit: (ev: string, data: unknown) => {
        for (const fn of listeners.get(ev) ?? []) fn(data);
      },
    },
  } as unknown as ExtensionAPI;

  mockPi.events.on("pi-rollback:background-control-v1", (raw) => {
    const req = raw as { available?: boolean; running?: boolean };
    req.available = true;
    req.running = false;
  });

  const bg = createBackgroundTracking(mockPi, {
    root: bgRoot,
    maxFiles: 1000,
    maxBytes: 1024 * 1024,
    maxFileBytes: 1024 * 1024,
    drainMs: 100,
    ignorePaths: [],
    enabled: () => true,
    navigating: () => false,
    append: () => {},
  });
  const bgCtx = {
    hasUI: false,
    ui: { notify() {}, setStatus() {}, setWidget() {}, setFooter() {} },
    cwd: base,
    sessionManager: {
      getSessionId: () => sessionId,
      getBranch: () => entries,
    },
  } as unknown as Parameters<typeof bg.sync>[0];

  await assert.rejects(() => bg.sync(bgCtx), /missing final monitor report/);
  assert.equal(appended.some((e) => e.customType === GAP_TYPE), true, "dead task without .json must record a gap");
  assert.equal(appended.some((e) => e.customType === "pi-rollback-background-closed"), true, "dead task without .json must be closed");
  // Next sync succeeds cleanly instead of wedging every future turn
  await bg.sync(bgCtx);
});

test("rollback tool blocks concurrent duplicate calls, rejects slash continuePrompt, snapshot-store allows ..foo, and daemon watches 6000 paths in O(N)", async () => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-opt-fixes-"));
  const store = mkdtempSync(join(tmpdir(), "pi-rb-opt-store-"));
  const blobs = mkdtempSync(join(tmpdir(), "pi-rb-opt-blobs-"));
  cleanup.push(cwd, store, blobs);

  // 1. snapshot-store allows legitimate ..foo filenames
  const dotdotFile = join(cwd, "..foo");
  writeFileSync(dotdotFile, "v1\n");
  const piMock = mockPi();
  const snap1 = await captureSnapshot(piMock, cwd, store);
  writeFileSync(dotdotFile, "v2\n");
  await restoreSnapshot(piMock, cwd, snap1, store);
  assert.equal(readFileSync(dotdotFile, "utf8"), "v1\n");

  // 2. rollback tool sets pendingToolRollback synchronously before sendUserMessage resolves and rejects slash continuePrompt
  const run = harness(cwd, { seccompBash: false, overlayBash: false });
  await run.handlers.agent_start!({}, run.ctx);
  await run.handlers.turn_start!({ turnIndex: 0 }, run.ctx);
  await run.commands.checkpoint!("cp1", run.ctx);
  await run.handlers.turn_end!({ turnIndex: 0 }, run.ctx);
  await assert.rejects(
    () => run.toolDefs.rollback.execute("c0", { targetLabel: "cp1", continuePrompt: "/rollback last" }, undefined, undefined, run.ctx),
    /cannot start with '\/'/,
  );
  const first = run.toolDefs.rollback.execute("c1", { targetLabel: "cp1" }, undefined, undefined, run.ctx);
  const blocked = await run.handlers.tool_call!({ toolName: "rollback", input: { targetLabel: "cp1" } }, run.ctx);
  assert.equal(blocked?.block, true);
  assert.equal(blocked?.terminate, true);
  await first;

  // 3. Daemon watch_register + watch_drain with 6,000 files uses O(1) hash set
  const watchDir = join(cwd, "many");
  mkdirSync(watchDir, { recursive: true });
  const paths: string[] = [];
  for (let i = 0; i < 6000; i += 1) {
    paths.push(join(watchDir, `f-${i}.txt`));
  }
  writeFileSync(paths[42]!, "initial\n");
  const t0 = Date.now();
  await packWatchRegisterAsync(blobs, "s-hash-6k", paths);
  writeFileSync(paths[42]!, "modified\n");
  const drain = await packWatchDrainAsync(blobs, "s-hash-6k");
  assert.equal(drain.ok, true);
  assert.equal(Date.now() - t0 < 5000, true, "6,000-file watch_register/drain must run quickly without O(N^2) scan");
  assert.equal(drain.overflow || drain.dirty.includes(paths[42]!), true);
});
