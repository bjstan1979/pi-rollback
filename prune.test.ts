import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  assertSafeLayoutRoot,
  acquireDirectoryLock,
  createLease,
  parsePruneConfig,
  readPruneSettings,
  pruneSnapshots,
  releaseDirectoryLock,
  releaseLease,
  type PruneConfig,
  type PruneDependencies,
  type ProcessLiveness,
} from "./prune.js";
import { storeBatchManifest, storeBlob, storeFileGuards } from "./journal.js";
import { packReadBlobSync, packVerifyBlobSync, readPackIndexDigestCount, shutdownAllDaemonsSync } from "./native-store.js";

const DAY = 24 * 60 * 60 * 1_000;
const cleanup: string[] = [];

afterEach(() => {
  shutdownAllDaemonsSync();
  for (const path of cleanup.splice(0)) rmSync(path, { recursive: true, force: true });
});

function root(): string {
  const path = mkdtempSync(join(tmpdir(), "pi-rollback-prune-"));
  cleanup.push(path);
  return path;
}

function tokens(): () => string {
  let value = 0;
  return () => (++value).toString(16).padStart(32, "0");
}

function deps(now: () => number, states: Record<number, ProcessLiveness> = {}): PruneDependencies {
  return {
    now,
    pid: 100,
    token: tokens(),
    processStartIdentity: () => "process-start",
    processLiveness: (pid) => states[pid] ?? "alive",
  };
}

function config(overrides: Partial<PruneConfig> = {}): PruneConfig {
  return {
    enabled: true,
    retentionMs: 7 * DAY,
    maxBytes: 0,
    intervalMs: 0,
    migrationGraceMs: 0,
    ...overrides,
  };
}

function candidate(layoutRoot: string, relativePath: string, lastUsedAt: number, bytes = 8192): string {
  const path = join(layoutRoot, ...relativePath.split("/"));
  mkdirSync(path, { recursive: true });
  writeFileSync(join(path, "payload"), Buffer.alloc(bytes, relativePath));
  writeFileSync(join(path, ".activity.json"), `${JSON.stringify({ lastUsedAt })}\n`);
  return path;
}

const A = "aaaaaaaaaaaaaaaaaaaaaaaa";
const B = "bbbbbbbbbbbbbbbbbbbbbbbb";
const C = "cccccccccccccccccccccccc";

test("prune config accepts defaults and zero while invalid values disable with one warning value", () => {
  const defaults = parsePruneConfig({});
  assert.equal(defaults.enabled, true);
  assert.equal(defaults.retentionMs, 7 * DAY);
  assert.equal(defaults.maxBytes, 10 * 1024 ** 3);
  assert.equal(defaults.intervalMs, 6 * 60 * 60 * 1_000);
  assert.equal(defaults.migrationGraceMs, 7 * DAY);

  const zero = parsePruneConfig({
    PI_ROLLBACK_RETENTION_DAYS: "0",
    PI_ROLLBACK_MAX_STORE_GB: "0",
    PI_ROLLBACK_PRUNE_INTERVAL_HOURS: "0",
    PI_ROLLBACK_MIGRATION_GRACE_DAYS: "0",
  });
  assert.equal(zero.enabled, true);
  assert.deepEqual([zero.retentionMs, zero.maxBytes, zero.intervalMs, zero.migrationGraceMs], [0, 0, 0, 0]);
  assert.equal(parsePruneConfig({ PI_ROLLBACK_PRUNE: "0" }).warning, undefined);
  assert.equal(parsePruneConfig({ PI_ROLLBACK_PRUNE: "true" }).enabled, true);
  assert.equal(parsePruneConfig({ PI_ROLLBACK_PRUNE: "true" }).warning, undefined);
  assert.equal(parsePruneConfig({ PI_ROLLBACK_PRUNE: " TRUE " }).enabled, true);
  assert.equal(parsePruneConfig({ PI_ROLLBACK_PRUNE: "false" }).enabled, false);
  assert.equal(parsePruneConfig({ PI_ROLLBACK_PRUNE: "false" }).warning, undefined);
  assert.equal(parsePruneConfig({ PI_ROLLBACK_PRUNE: " False " }).enabled, false);

  for (const env of [
    { PI_ROLLBACK_PRUNE: "yes" },
    { PI_ROLLBACK_RETENTION_DAYS: "-1" },
    { PI_ROLLBACK_MAX_STORE_GB: "NaN" },
    { PI_ROLLBACK_PRUNE_INTERVAL_HOURS: "Infinity" },
    { PI_ROLLBACK_MIGRATION_GRACE_DAYS: "" },
  ]) {
    const parsed = parsePruneConfig(env);
    assert.equal(parsed.enabled, false);
    assert.match(parsed.warning!, /disabled/);
  }
});
test("prune config loads global settings and environment values take precedence", () => {
  const settingsPath = join(root(), "settings.json");
  writeFileSync(settingsPath, `\uFEFF${JSON.stringify({
    unrelated: "preserved",
    PI_ROLLBACK_PRUNE: true,
    PI_ROLLBACK_RETENTION_DAYS: 14,
    PI_ROLLBACK_MAX_STORE_GB: 20,
    PI_ROLLBACK_PRUNE_INTERVAL_HOURS: 12,
    PI_ROLLBACK_MIGRATION_GRACE_DAYS: 3,
  })}`);

  const loaded = readPruneSettings(settingsPath);
  assert.equal(loaded.warning, undefined);
  assert.deepEqual(Object.keys(loaded.settings).sort(), [
    "PI_ROLLBACK_MAX_STORE_GB",
    "PI_ROLLBACK_MIGRATION_GRACE_DAYS",
    "PI_ROLLBACK_PRUNE",
    "PI_ROLLBACK_PRUNE_INTERVAL_HOURS",
    "PI_ROLLBACK_RETENTION_DAYS",
  ]);
  const fromSettings = parsePruneConfig({}, loaded.settings);
  assert.deepEqual(
    [fromSettings.enabled, fromSettings.retentionMs, fromSettings.maxBytes, fromSettings.intervalMs, fromSettings.migrationGraceMs],
    [true, 14 * DAY, 20 * 1024 ** 3, 12 * 60 * 60 * 1_000, 3 * DAY],
  );

  const withEnvironmentOverride = parsePruneConfig({ PI_ROLLBACK_MAX_STORE_GB: "4" }, loaded.settings);
  assert.equal(withEnvironmentOverride.maxBytes, 4 * 1024 ** 3);
  assert.equal(parsePruneConfig({ PI_ROLLBACK_PRUNE: "0" }, loaded.settings).enabled, false);
});

test("settings read and validation failures disable pruning safely", () => {
  const settingsPath = join(root(), "settings.json");
  writeFileSync(settingsPath, "{invalid");
  const malformed = readPruneSettings(settingsPath);
  assert.match(malformed.warning!, /disabled/);
  assert.deepEqual(malformed.settings, {});

  const invalidValue = parsePruneConfig({}, { PI_ROLLBACK_RETENTION_DAYS: false });
  assert.equal(invalidValue.enabled, false);
  assert.match(invalidValue.warning!, /PI_ROLLBACK_RETENTION_DAYS/);
  assert.equal(readPruneSettings(join(root(), "missing.json")).warning, undefined);
});


test("multiple live leases protect a candidate until every owner releases", () => {
  const layoutRoot = root();
  candidate(layoutRoot, A, 0);
  const dependencies = deps(() => DAY);
  const first = createLease(layoutRoot, "sandbox", A, dependencies);
  const second = createLease(layoutRoot, "sandbox", A, dependencies);

  let report = pruneSnapshots({ layoutRoot, mode: "sandbox", config: config({ retentionMs: 0 }), dependencies });
  assert.equal(existsSync(join(layoutRoot, A)), true);
  assert.ok(report.protected.includes(A));
  releaseLease(first);
  report = pruneSnapshots({ layoutRoot, mode: "sandbox", config: config({ retentionMs: 0 }), dependencies });
  assert.equal(existsSync(join(layoutRoot, A)), true);
  releaseLease(second);
  report = pruneSnapshots({ layoutRoot, mode: "sandbox", config: config({ retentionMs: 0 }), dependencies });
  assert.deepEqual(report.removed, [A]);
});

test("a provably dead stale lease is removed and no longer protects its store", () => {
  const layoutRoot = root();
  candidate(layoutRoot, A, 0);
  const dependencies = deps(() => DAY, { 200: "dead" });
  const stale = createLease(layoutRoot, "sandbox", A, { ...dependencies, pid: 200 });
  const report = pruneSnapshots({ layoutRoot, mode: "sandbox", config: config({ retentionMs: 0 }), dependencies });
  assert.deepEqual(report.removed, [A]);
  assert.equal(existsSync(stale.path), false);
});

test("age cleanup handles normal session and legacy candidates", () => {
  const layoutRoot = root();
  const now = 20 * DAY;
  candidate(layoutRoot, `sessions/${A}`, now - 10 * DAY);
  candidate(layoutRoot, B, now - 8 * DAY);
  candidate(layoutRoot, `sessions/${C}`, now - DAY);
  const report = pruneSnapshots({ layoutRoot, mode: "normal", config: config(), dependencies: deps(() => now) });
  assert.deepEqual(report.removed, [`sessions/${A}`, B]);
  assert.equal(existsSync(join(layoutRoot, "sessions", C)), true);
});

test("size pruning removes oldest eligible stores first and treats the cap as soft", () => {
  const layoutRoot = root();
  const now = 10 * DAY;
  candidate(layoutRoot, A, 1, 16_384);
  candidate(layoutRoot, B, 2, 16_384);
  candidate(layoutRoot, C, 3, 16_384);
  const dependencies = deps(() => now);
  const initial = pruneSnapshots({
    layoutRoot,
    mode: "sandbox",
    config: config({ retentionMs: 100 * DAY, maxBytes: 0 }),
    dependencies,
  });
  const cap = initial.remainingBytes - 1;
  const report = pruneSnapshots({
    layoutRoot,
    mode: "sandbox",
    config: config({ retentionMs: 100 * DAY, maxBytes: cap }),
    dependencies,
  });
  assert.deepEqual(report.removed, [A]);

  const protectedRoot = root();
  candidate(protectedRoot, A, 1, 32_768);
  candidate(protectedRoot, B, 2, 8192);
  const soft = pruneSnapshots({
    layoutRoot: protectedRoot,
    mode: "sandbox",
    currentCandidate: A,
    config: config({ retentionMs: 100 * DAY, maxBytes: 1 }),
    dependencies: deps(() => now),
  });
  assert.deepEqual(soft.removed, [B]);
  assert.equal(existsSync(join(protectedRoot, A)), true);
  assert.ok(soft.remainingBytes > 1);
});

test("pre-feature candidates receive a marker and migration grace before deletion", () => {
  const layoutRoot = root();
  const path = join(layoutRoot, A);
  mkdirSync(path);
  writeFileSync(join(path, "payload"), "old");
  utimesSync(path, new Date(0), new Date(0));
  utimesSync(join(path, "payload"), new Date(0), new Date(0));
  let now = 10 * DAY;
  const dependencies = deps(() => now);
  let report = pruneSnapshots({
    layoutRoot,
    mode: "sandbox",
    config: config({ retentionMs: 2 * DAY, migrationGraceMs: 2 * DAY }),
    dependencies,
  });
  assert.deepEqual(report.removed, []);
  const marker = JSON.parse(readFileSync(join(path, ".activity.json"), "utf8"));
  assert.equal(marker.discoveredAt, now);
  utimesSync(join(path, "payload"), new Date(now + DAY), new Date(now + DAY));
  now += 2 * DAY;
  report = pruneSnapshots({
    layoutRoot,
    mode: "sandbox",
    config: config({ retentionMs: 2 * DAY, migrationGraceMs: 2 * DAY }),
    dependencies,
  });
  assert.deepEqual(report.removed, []);
  assert.equal(JSON.parse(readFileSync(join(path, ".activity.json"), "utf8")).lastUsedAt, 11 * DAY);

  now += DAY;
  report = pruneSnapshots({
    layoutRoot,
    mode: "sandbox",
    config: config({ retentionMs: 2 * DAY, migrationGraceMs: 2 * DAY }),
    dependencies,
  });
  assert.deepEqual(report.removed, [A]);
});

test("candidate discovery refuses symlinks, files, and unknown names", () => {
  const layoutRoot = root();
  const outside = root();
  writeFileSync(join(outside, "precious"), "keep");
  symlinkSync(outside, join(layoutRoot, A), "dir");
  writeFileSync(join(layoutRoot, B), "not a directory");
  mkdirSync(join(layoutRoot, "unknown-name"));
  writeFileSync(join(layoutRoot, "random-file"), "keep");

  const report = pruneSnapshots({
    layoutRoot,
    mode: "sandbox",
    config: config({ retentionMs: 0 }),
    dependencies: deps(() => DAY),
  });
  assert.deepEqual(report.removed, []);
  assert.equal(readFileSync(join(outside, "precious"), "utf8"), "keep");
  assert.ok(report.skipped.includes(A));
  assert.ok(report.skipped.includes(B));
  assert.ok(report.skipped.includes("unknown-name"));
  assert.ok(report.skipped.includes("random-file"));
});

test("sandbox layout refuses a symlinked ancestor", () => {
  const workspace = root();
  const outside = root();
  symlinkSync(outside, join(workspace, ".pi"), "dir");
  const layoutRoot = join(workspace, ".pi", ".rollback-snapshots");
  assert.throws(() => assertSafeLayoutRoot(layoutRoot, workspace), /symbolic-link rollback layout ancestor/);
  const report = pruneSnapshots({
    layoutRoot,
    containmentRoot: workspace,
    mode: "sandbox",
    config: config({ retentionMs: 0 }),
    dependencies: deps(() => DAY),
  });
  assert.deepEqual(report.removed, []);
  assert.match(report.errors.join("\n"), /symbolic-link rollback layout ancestor/);
});

test("later prune runs finish valid quarantined deletion and leave unknown trash alone", () => {
  const layoutRoot = root();
  const trash = join(layoutRoot, ".trash");
  const owner = "f".repeat(32);
  const quarantined = `${owner}-${A}`;
  mkdirSync(join(trash, quarantined), { recursive: true });
  writeFileSync(join(trash, quarantined, "payload"), "old");
  writeFileSync(join(trash, quarantined, ".delete-intent.json"), `${JSON.stringify({ owner, candidate: A, mode: "sandbox", createdAt: 0 })}\n`);
  const unauthenticated = `${"e".repeat(32)}-${C}`;
  mkdirSync(join(trash, unauthenticated));
  mkdirSync(join(trash, "unknown"));
  const report = pruneSnapshots({ layoutRoot, mode: "sandbox", config: config(), dependencies: deps(() => DAY) });
  assert.equal(existsSync(join(trash, quarantined)), false);
  assert.equal(existsSync(join(trash, "unknown")), true);
  assert.equal(existsSync(join(trash, unauthenticated)), true);
  assert.ok(report.removed.includes(`.trash/${quarantined}`));
  assert.ok(report.bytesRemoved > 0);
});

test("a prune lock is reclaimed only when its owner is provably dead", () => {
  const layoutRoot = root();
  candidate(layoutRoot, A, 0);
  const lock = join(layoutRoot, ".prune-lock");
  mkdirSync(lock);
  writeFileSync(join(lock, "owner.json"), `${JSON.stringify({
    owner: "e".repeat(32),
    pid: 200,
    startIdentity: "old-start",
    createdAt: 0,
  })}\n`);
  const report = pruneSnapshots({
    layoutRoot,
    mode: "sandbox",
    config: config({ retentionMs: 0 }),
    dependencies: deps(() => DAY, { 200: "dead" }),
  });
  assert.deepEqual(report.removed, [A]);
  assert.equal(existsSync(lock), false);
});

test("malformed lease and lock metadata fail closed", () => {
  const leaseRoot = root();
  candidate(leaseRoot, A, 0);
  mkdirSync(join(leaseRoot, ".leases"));
  writeFileSync(join(leaseRoot, ".leases", `${"a".repeat(32)}.json`), "not-json");
  const leaseReport = pruneSnapshots({
    layoutRoot: leaseRoot,
    mode: "sandbox",
    config: config({ retentionMs: 0 }),
    dependencies: deps(() => DAY),
  });
  assert.equal(existsSync(join(leaseRoot, A)), true);
  assert.match(leaseReport.errors.join("\n"), /Unreadable rollback lease/);

  const lockRoot = root();
  candidate(lockRoot, A, 0);
  mkdirSync(join(lockRoot, ".prune-lock"));
  writeFileSync(join(lockRoot, ".prune-lock", "owner.json"), "{}");
  const lockReport = pruneSnapshots({
    layoutRoot: lockRoot,
    mode: "sandbox",
    config: config({ retentionMs: 0 }),
    dependencies: deps(() => DAY),
  });
  assert.equal(existsSync(join(lockRoot, A)), true);
  assert.match(lockReport.errors.join("\n"), /lock is unreadable/);
});


test("createLease stages temps outside .leases and activeLeases survives leftover .tmp files", () => {
  const layoutRoot = root();
  candidate(layoutRoot, A, 0);
  const now = 20 * DAY;
  const dependencies = deps(() => now);
  const handle = createLease(layoutRoot, "sandbox", A, dependencies);
  try {
    // Staging directory lives in layoutRoot/.tmp, never inside .leases/.
    assert.equal(readdirSync(join(layoutRoot, ".leases")).every((n) => /^[0-9a-f]{32}\.json$/.test(n)), true);
    assert.equal(existsSync(join(layoutRoot, ".tmp")), true);

    // Even if a legacy/crashed .tmp-<32hex> regular file sits in .leases, prune proceeds and sweeps stale ones.
    const staleTmp = join(layoutRoot, ".leases", `.tmp-${"b".repeat(32)}-999`);
    writeFileSync(staleTmp, "{partial");
    utimesSync(staleTmp, new Date(0), new Date(0));
    const report = pruneSnapshots({ layoutRoot, mode: "sandbox", config: config({ retentionMs: 0 }), dependencies });
    assert.deepEqual(report.errors, []);
    assert.ok(report.protected.includes(A));
    assert.equal(existsSync(staleTmp), false, "stale leftover .tmp file must be swept");
  } finally {
    releaseLease(handle);
  }
});

test("empty .prune-lock recovers cleanly after grace window via injected now() and protects within window", () => {
  const layoutRoot = root();
  candidate(layoutRoot, A, 0);
  const lock = join(layoutRoot, ".prune-lock");
  mkdirSync(lock);
  utimesSync(lock, new Date(1_000), new Date(1_000));

  // Within 5s grace window (now=2000, mtime=1000): treated as active empty lock without throwing unreadable.
  const activeReport = pruneSnapshots({
    layoutRoot,
    mode: "sandbox",
    config: config({ retentionMs: 0 }),
    dependencies: deps(() => 2_000),
  });
  assert.match(activeReport.errors.join("\n"), /another live process owns the prune lock/);
  assert.equal(existsSync(join(layoutRoot, A)), true);

  // Past 5s grace window (now=10000, mtime=1000): stale empty lock is atomically reclaimed and prune succeeds.
  const reclaimedReport = pruneSnapshots({
    layoutRoot,
    mode: "sandbox",
    config: config({ retentionMs: 0 }),
    dependencies: deps(() => 10_000),
  });
  assert.deepEqual(reclaimedReport.removed, [A]);
  assert.equal(existsSync(lock), false);
});

test("acquireDirectoryLock refuses overwriting a freshly replaced live lock", () => {
  const layoutRoot = root();
  const lockDir = join(layoutRoot, ".snapshot-lock");
  const first = acquireDirectoryLock(lockDir, deps(() => 1_000));
  assert.ok(first);
  const second = acquireDirectoryLock(lockDir, deps(() => 1_000));
  assert.equal(second, undefined, "live directory lock must block concurrent acquisition");
  releaseDirectoryLock(first);
  const third = acquireDirectoryLock(lockDir, deps(() => 1_000));
  assert.ok(third);
  releaseDirectoryLock(third);
});

test("assertSafeLayoutRoot rejects dangling symlinks at target and ancestor", () => {
  const workspace = root();
  const missingTarget = join(workspace, "does-not-exist");

  // 1. Dangling symlink directly at layoutRoot (uncontained).
  const directLink = join(workspace, "dangling-layout");
  symlinkSync(missingTarget, directLink);
  assert.throws(() => assertSafeLayoutRoot(directLink), /Unsafe symbolic-link rollback layout/);

  // 2. Dangling symlink at ancestor .pi inside contained workspace.
  symlinkSync(missingTarget, join(workspace, ".pi"));
  assert.throws(() => assertSafeLayoutRoot(join(workspace, ".pi", ".rollback-snapshots"), workspace), /symbolic-link rollback layout ancestor/);
});

test("pruneSnapshots compacts unreferenced Packfile v2 blobs while protecting active and recent-session blobs", () => {
  const dir = root();
  const layoutRoot = join(dir, "rollback-snapshots");
  const blobRoot = join(layoutRoot, "blobs");
  const sessionsDir = join(dir, "sessions");
  mkdirSync(sessionsDir, { recursive: true });

  const now = 1_800_000_000_000;
  const freshSec = (now - 5 * 60 * 1000) / 1000;

  const expiredDigest = storeBlob(Buffer.from("expired-blob-payload"), blobRoot);
  const protectedActiveDigest = storeBlob(Buffer.from("active-session-old-blob"), blobRoot);
  const recentSessionDigest = storeBlob(Buffer.from("recent-session-reused-old-blob"), blobRoot);
  const overCapOldDigest = storeBlob(Buffer.from("x".repeat(4000)), blobRoot);

  // Recent session referencing recentSessionDigest protects it
  const recentSess = join(sessionsDir, "2026-12-07_recent-1.jsonl");
  writeFileSync(recentSess, `${JSON.stringify({ type: "custom", customType: "pi-rollback-mutation", data: { before: { kind: "file", blob: recentSessionDigest } } })}\n`);
  utimesSync(recentSess, freshSec, freshSec);

  const report = pruneSnapshots({
    layoutRoot,
    mode: "normal",
    blobRoot,
    sessionsDir,
    protectedBlobs: new Set([protectedActiveDigest]),
    config: { enabled: true, retentionMs: 7 * DAY, maxBytes: 4500, intervalMs: 0, migrationGraceMs: 0 },
    dependencies: { now: () => now },
  });

  assert.deepEqual(report.errors, []);
  assert.throws(() => packVerifyBlobSync(blobRoot, expiredDigest), /Corrupt or missing/);
  assert.throws(() => packVerifyBlobSync(blobRoot, overCapOldDigest), /Corrupt or missing/);
  assert.equal(packReadBlobSync(blobRoot, protectedActiveDigest).toString(), "active-session-old-blob");
  assert.equal(packReadBlobSync(blobRoot, recentSessionDigest).toString(), "recent-session-reused-old-blob");
  assert.equal(report.blobsRemoved, 2);
});

test("storeBlob deduplicates identical payloads in Packfile v2 without extra pack bytes", () => {
  const dir = root();
  const payload = Buffer.from("shared-empty-or-common-file");
  const digest = storeBlob(payload, dir);
  const count1 = readPackIndexDigestCount(dir);
  const pack1Size = lstatSync(join(dir, "packs", "pack-000001.dat")).size;

  const reused = storeBlob(payload, dir);
  assert.equal(reused, digest);
  assert.equal(readPackIndexDigestCount(dir), count1);
  assert.equal(lstatSync(join(dir, "packs", "pack-000001.dat")).size, pack1Size);
});

test("pruneSnapshots protects manifestBlob and all inner file blobs referenced inside recent sessions", () => {
  const dir = root();
  const layoutRoot = join(dir, "rollback-snapshots");
  const blobRoot = join(layoutRoot, "blobs");
  const sessionsDir = join(dir, "sessions");
  mkdirSync(sessionsDir, { recursive: true });

  const now = 1_800_000_000_000;
  const freshSec = (now - 5 * 60 * 1000) / 1000;

  const innerBefore = storeBlob(Buffer.from("inner-before-payload"), blobRoot);
  const innerAfter = storeBlob(Buffer.from("inner-after-payload"), blobRoot);
  const orphanInner = storeBlob(Buffer.from("orphan-inner-payload"), blobRoot);
  const manifestDigest = storeBatchManifest(
    [{ path: "/tmp/a.txt", before: { kind: "file", blob: innerBefore, mode: 0o644 }, after: { kind: "file", blob: innerAfter, mode: 0o644 } }],
    blobRoot,
  );
  const expiredManifest = storeBatchManifest(
    [{ path: "/tmp/b.txt", before: { kind: "file", blob: orphanInner, mode: 0o644 }, after: { kind: "missing" } }],
    blobRoot,
  );

  // Recent session references ONLY manifestDigest (not innerBefore/innerAfter directly)
  const recentSess = join(sessionsDir, "2026-12-08_batch-1.jsonl");
  writeFileSync(
    recentSess,
    `${JSON.stringify({ type: "custom", customType: "pi-rollback-mutation", data: { version: 2, kind: "batch", seq: 1, manifestBlob: manifestDigest, changeCount: 1 } })}\n`,
  );
  utimesSync(recentSess, freshSec, freshSec);

  const report = pruneSnapshots({
    layoutRoot,
    mode: "normal",
    blobRoot,
    sessionsDir,
    config: { enabled: true, retentionMs: 7 * DAY, maxBytes: 0, intervalMs: 0, migrationGraceMs: 0 },
    dependencies: { now: () => now },
  });

  assert.deepEqual(report.errors, []);
  packVerifyBlobSync(blobRoot, manifestDigest);
  assert.equal(packReadBlobSync(blobRoot, innerBefore).toString(), "inner-before-payload");
  assert.equal(packReadBlobSync(blobRoot, innerAfter).toString(), "inner-after-payload");
  assert.throws(() => packVerifyBlobSync(blobRoot, expiredManifest), /Corrupt or missing/);
  assert.throws(() => packVerifyBlobSync(blobRoot, orphanInner), /Corrupt or missing/);
});

test("pruneSnapshots protects fileGuardsBlob and inner guard blobs referenced in recent sessions", () => {
  const dir = root();
  const layoutRoot = join(dir, "rollback-snapshots");
  const blobRoot = join(layoutRoot, "blobs");
  const sessionsDir = join(dir, "sessions");
  mkdirSync(sessionsDir, { recursive: true });

  const now = 1_800_000_000_000;
  const freshSec = (now - 5 * 60 * 1000) / 1000;

  const guardedBlob = storeBlob(Buffer.from("guarded-file-pre-rollback"), blobRoot);
  const expiredGuardBlob = storeBlob(Buffer.from("expired-guard-blob-payload"), blobRoot);
  const guardsDigest = storeFileGuards(
    [{ path: "/tmp/guarded.txt", state: { kind: "file", blob: guardedBlob, mode: 0o644 } }],
    blobRoot,
  );
  const expiredGuardsDigest = storeFileGuards(
    [{ path: "/tmp/expired.txt", state: { kind: "file", blob: expiredGuardBlob, mode: 0o644 } }],
    blobRoot,
  );

  const recentSess = join(sessionsDir, "2026-12-15_redo-guards.jsonl");
  writeFileSync(
    recentSess,
    `${JSON.stringify({ type: "custom", customType: "pi-rollback-redo", data: { version: 1, sourceEntryId: "a", targetEntryId: "b", targetLabel: "x", mode: "normal", fileGuardsBlob: guardsDigest, createdAt: now } })}\n`,
  );
  utimesSync(recentSess, freshSec, freshSec);

  const report = pruneSnapshots({
    layoutRoot,
    mode: "normal",
    blobRoot,
    sessionsDir,
    config: { enabled: true, retentionMs: 7 * DAY, maxBytes: 0, intervalMs: 0, migrationGraceMs: 0 },
    dependencies: { now: () => now },
  });

  assert.deepEqual(report.errors, []);
  packVerifyBlobSync(blobRoot, guardsDigest);
  assert.equal(packReadBlobSync(blobRoot, guardedBlob).toString(), "guarded-file-pre-rollback");
  assert.throws(() => packVerifyBlobSync(blobRoot, expiredGuardsDigest), /Corrupt or missing/);
  assert.throws(() => packVerifyBlobSync(blobRoot, expiredGuardBlob), /Corrupt or missing/);
});

test("a detached background journal protects old pre-images until the session store expires", () => {
  const layoutRoot = root();
  const now = 1_800_000_000_000;
  const candidate = "sessions/" + "b".repeat(24);
  const dir = join(layoutRoot, candidate, "background", "task");
  mkdirSync(dir, { recursive: true });
  const blobRoot = join(layoutRoot, "blobs");
  const digest = storeBlob(Buffer.from("background pre-image"), blobRoot);
  const decoy = storeBlob(Buffer.from("unreferenced-decoy-blob-for-compaction"), blobRoot);
  writeFileSync(join(dir, "0.jsonl"), JSON.stringify({ before: { kind: "file", blob: digest } }) + "\n");
  const report = pruneSnapshots({
    layoutRoot, currentCandidate: candidate, mode: "normal",
    config: { enabled: true, retentionMs: DAY, maxBytes: 1, intervalMs: 0, migrationGraceMs: 0 },
    dependencies: { now: () => now },
  });
  assert.deepEqual(report.errors, []);
  assert.equal(packReadBlobSync(blobRoot, digest).toString(), "background pre-image");
  assert.throws(() => packVerifyBlobSync(blobRoot, decoy), /Corrupt or missing/);
});

test("pruneBlobs skips Packfile GC when another active session lease exists", () => {
  const layoutRoot = root();
  const blobRoot = join(layoutRoot, "blobs");
  const unreferenced = storeBlob(Buffer.from("decoy-in-use-by-active-sibling-cow"), blobRoot);
  const otherCandidate = "sessions/" + "c".repeat(24);
  const lease = createLease(layoutRoot, "normal", otherCandidate, { pid: process.pid });
  try {
    const report = pruneSnapshots({
      layoutRoot,
      mode: "normal",
      currentCandidate: "sessions/" + "d".repeat(24),
      blobRoot,
      config: { enabled: true, retentionMs: DAY, maxBytes: 1, intervalMs: 0, migrationGraceMs: 0 },
    });
    assert.deepEqual(report.errors, []);
    assert.equal(report.blobsRemoved, undefined);
    assert.equal(packReadBlobSync(blobRoot, unreferenced).toString(), "decoy-in-use-by-active-sibling-cow");
  } finally {
    releaseLease(lease);
  }
});

test("pruneBlobs skips missing manifestBlob, fails closed on corrupt manifestBlob, ignores chat text, and enforces minWasteRatio", () => {
  const dir = root();
  const layoutRoot = join(dir, "rollback-snapshots");
  const blobRoot = join(layoutRoot, "blobs");
  const sessionsDir = join(dir, "sessions");
  mkdirSync(sessionsDir, { recursive: true });

  const now = 1_800_000_000_000;
  const freshSec = (now - 5 * 60 * 1000) / 1000;

  // 1. Missing manifestBlob (absent from packs/index.log, e.g. cleared blobs/) does NOT block GC
  const liveBlob = storeBlob(Buffer.from("still-referenced-live-blob"), blobRoot);
  const reclaimable = storeBlob(Buffer.from("stale-unreferenced-blob-after-blob-reset"), blobRoot);
  const missingSess = join(sessionsDir, "2026-12-15_missing-manifest.jsonl");
  writeFileSync(
    missingSess,
    `${JSON.stringify({ type: "custom", customType: "pi-rollback-mutation", data: { before: { kind: "file", blob: liveBlob }, manifestBlob: "f".repeat(64) } })}\n`,
  );
  utimesSync(missingSess, freshSec, freshSec);

  const missingReport = pruneSnapshots({
    layoutRoot,
    mode: "normal",
    blobRoot,
    sessionsDir,
    config: { enabled: true, retentionMs: 7 * DAY, maxBytes: 1, intervalMs: 0, migrationGraceMs: 0 },
    dependencies: { now: () => now },
  });
  assert.deepEqual(missingReport.errors, []);
  assert.equal(packReadBlobSync(blobRoot, liveBlob).toString(), "still-referenced-live-blob");
  assert.throws(() => packVerifyBlobSync(blobRoot, reclaimable), /Corrupt or missing/);

  // 2. Non-rollback chat message mentioning blobs/manifestBlob is ignored -> GC proceeds and does not protect noiseBlob
  const noiseBlob = storeBlob(Buffer.from("chat-noise-only-unprotected-blob"), blobRoot);
  const chatSess = join(sessionsDir, "2026-12-15_chat-noise.jsonl");
  writeFileSync(
    chatSess,
    `${JSON.stringify({
      type: "message",
      message: {
        role: "assistant",
        content: [{ type: "text", text: `debug json: {"manifestBlob":"${"e".repeat(64)}","blob":"${noiseBlob}"}` }],
      },
    })}\n`,
  );
  utimesSync(chatSess, freshSec, freshSec);

  const chatNoiseReport = pruneSnapshots({
    layoutRoot,
    mode: "normal",
    blobRoot,
    sessionsDir,
    config: { enabled: true, retentionMs: 7 * DAY, maxBytes: 1, intervalMs: 0, migrationGraceMs: 0 },
    dependencies: { now: () => now },
  });
  assert.deepEqual(chatNoiseReport.errors, []);
  assert.throws(() => packVerifyBlobSync(blobRoot, noiseBlob), /Corrupt or missing/);

  // 3. Real corrupt manifestBlob (present in index.log, corrupted CRC/payload in active pack-*.dat) MUST fail closed
  rmSync(chatSess);
  const unreferenced = storeBlob(Buffer.from("must-survive-corrupt-manifest-scan"), blobRoot);
  const corruptManifest = storeBatchManifest(
    [{ path: "/tmp/corrupt.txt", before: { kind: "missing" }, after: { kind: "file", blob: liveBlob, mode: 0o644 } }],
    blobRoot,
  );
  shutdownAllDaemonsSync();
  const packsDir = join(blobRoot, "packs");
  const packFiles = readdirSync(packsDir).filter((name) => /^pack-\d+\.dat$/.test(name)).sort();
  assert.ok(packFiles.length > 0);
  const packPath = join(packsDir, packFiles[packFiles.length - 1]!);
  const packBytes = Buffer.from(readFileSync(packPath));
  assert.ok(packBytes.length > 0);
  packBytes[packBytes.length - 1] ^= 0xff;
  writeFileSync(packPath, packBytes);

  const corruptSess = join(sessionsDir, "2026-12-15_corrupt-manifest.jsonl");
  writeFileSync(
    corruptSess,
    `${JSON.stringify({ type: "custom", customType: "pi-rollback-mutation", data: { manifestBlob: corruptManifest } })}\n`,
  );
  utimesSync(corruptSess, freshSec, freshSec);

  const corruptReport = pruneSnapshots({
    layoutRoot,
    mode: "normal",
    blobRoot,
    sessionsDir,
    config: { enabled: true, retentionMs: 7 * DAY, maxBytes: 1, intervalMs: 0, migrationGraceMs: 0 },
    dependencies: { now: () => now },
  });
  assert.match(corruptReport.errors.join("\n"), /Could not scan session blob references/);
  assert.equal(packReadBlobSync(blobRoot, unreferenced).toString(), "must-survive-corrupt-manifest-scan");

  // 4. minWasteRatio threshold: below maxBytes -> 0.25 (small ~10% waste NOT compacted); above maxBytes -> 0.01 (compacted)
  const ratioDir = root();
  const ratioLayout = join(ratioDir, "rollback-snapshots");
  const ratioBlobRoot = join(ratioLayout, "blobs");
  const ratioSessionsDir = join(ratioDir, "sessions");
  mkdirSync(ratioSessionsDir, { recursive: true });
  const bigKeep = storeBlob(Buffer.from(Array.from({ length: 1024 }, (_, i) => (0x42 + i * 17) & 0xff)), ratioBlobRoot);
  const smallWaste = storeBlob(Buffer.from("tiny-waste-1"), ratioBlobRoot);
  const liveSess = join(ratioSessionsDir, "2026-12-15_live-only.jsonl");
  writeFileSync(liveSess, `${JSON.stringify({ type: "custom", customType: "pi-rollback-mutation", data: { before: { kind: "file", blob: bigKeep } } })}\n`);
  utimesSync(liveSess, freshSec, freshSec);

  // Under huge maxBytes: waste ratio < 25% -> compaction skipped (smallWaste stays)
  const underCap = pruneSnapshots({
    layoutRoot: ratioLayout,
    mode: "normal",
    blobRoot: ratioBlobRoot,
    sessionsDir: ratioSessionsDir,
    config: { enabled: true, retentionMs: 7 * DAY, maxBytes: 100 * 1024 * 1024, intervalMs: 0, migrationGraceMs: 0 },
    dependencies: { now: () => now },
  });
  assert.deepEqual(underCap.errors, []);
  assert.equal(underCap.blobBytesRemoved, 0);
  assert.equal(packReadBlobSync(ratioBlobRoot, smallWaste).toString(), "tiny-waste-1");

  // Over small maxBytes (1 byte): waste ratio >= 1% -> compaction runs (smallWaste reclaimed)
  const overCap = pruneSnapshots({
    layoutRoot: ratioLayout,
    mode: "normal",
    blobRoot: ratioBlobRoot,
    sessionsDir: ratioSessionsDir,
    config: { enabled: true, retentionMs: 7 * DAY, maxBytes: 1, intervalMs: 0, migrationGraceMs: 0 },
    dependencies: { now: () => now },
  });
  assert.deepEqual(overCap.errors, []);
  assert.throws(() => packVerifyBlobSync(ratioBlobRoot, smallWaste), /Corrupt or missing/);
});

test("pruneSnapshots treats native bin directory as reserved without reporting it in skipped", () => {
  const layoutRoot = root();
  mkdirSync(join(layoutRoot, "bin"), { recursive: true });
  writeFileSync(join(layoutRoot, "bin", "pi-rb-cow-test"), "binary");
  const report = pruneSnapshots({
    layoutRoot,
    mode: "normal",
    config: { enabled: true, retentionMs: DAY, maxBytes: 0, intervalMs: 0, migrationGraceMs: 0 },
  });
  assert.deepEqual(report.errors, []);
  assert.equal(report.skipped.includes("bin"), false);
  assert.equal(existsSync(join(layoutRoot, "bin", "pi-rb-cow-test")), true);
});

for (const location of ["root", "subdirectory", "file"]) {
  test(`blob GC preserves recent snapshots behind a session ${location} symlink`, () => {
    const dir = root();
    const layoutRoot = join(dir, "rollback-snapshots");
    const blobRoot = join(layoutRoot, "blobs");
    const sessionsDir = join(dir, "sessions");
    const actual = join(dir, "actual");
    mkdirSync(actual);
    const blob = storeBlob(Buffer.from("recent snapshot"), blobRoot);
    const session = join(actual, "recent.jsonl");
    writeFileSync(session, JSON.stringify({
      type: "custom", customType: "pi-rollback-mutation", data: { before: { kind: "file", blob } },
    }) + "\n");
    if (location === "root") {
      symlinkSync(actual, sessionsDir, "dir");
    } else {
      mkdirSync(sessionsDir);
      if (location === "file") symlinkSync(session, join(sessionsDir, "linked.jsonl"));
      else symlinkSync(actual, join(sessionsDir, "project"), "dir");
    }

    const report = pruneSnapshots({
      layoutRoot, mode: "normal", blobRoot, sessionsDir,
      config: { enabled: true, retentionMs: DAY, maxBytes: 1, intervalMs: 0, migrationGraceMs: 0 },
    });
    assert.equal(packReadBlobSync(blobRoot, blob).toString(), "recent snapshot");
    assert.match(report.errors.join("\n"), /skipping blob GC.*symlink/i);
  });
}
