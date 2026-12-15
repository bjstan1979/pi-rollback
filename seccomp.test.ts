import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import {
  DEFAULT_MAX_FILE_BYTES,
  defaultSeccompIgnorePaths,
  ensureSeccompHelperBinary,
  execWithSeccompCow,
  finalizeSeccompReport,
  formatSeccompEngineStatus,
  parseBackgroundDrainMs,
  parseIgnorePaths,
  parseMaxFileBytes,
  parseSeccompEnabled,
  probeSeccompSupport,
} from "./seccomp.js";
import { removeEmptyDirSafe, restoreFileState, storeBlob } from "./journal.js";
import { shutdownAllDaemonsSync } from "./native-store.js";

const cleanup: string[] = [];
afterEach(() => {
  shutdownAllDaemonsSync();
  while (cleanup.length) {
    const dir = cleanup.pop()!;
    try { rmSync(dir, { recursive: true, force: true }); } catch {}
  }
});

test("seccomp config parsers honor env > settings > defaults and expand ~ paths", () => {
  const dir = mkdtempSync(join(tmpdir(), "pi-rb-sec-cfg-"));
  cleanup.push(dir);
  const settings = join(dir, "settings.json");

  assert.equal(parseSeccompEnabled(settings, {}), process.platform === "linux");
  assert.equal(parseBackgroundDrainMs(settings, {}), 3000);
  assert.equal(parseMaxFileBytes(settings, {}), DEFAULT_MAX_FILE_BYTES);
  assert.deepEqual(parseIgnorePaths(settings, {}), []);

  writeFileSync(settings, JSON.stringify({
    PI_ROLLBACK_SECCOMP_BASH: false,
    PI_ROLLBACK_BACKGROUND_DRAIN_MS: 1250,
    PI_ROLLBACK_MAX_FILE_BYTES: 8 * 1024 * 1024,
    PI_ROLLBACK_IGNORE_PATHS: ["/mnt/nas", "~/datasets"],
  }));

  assert.equal(parseSeccompEnabled(settings, {}), false);
  assert.equal(parseBackgroundDrainMs(settings, {}), 1250);
  assert.equal(parseBackgroundDrainMs(settings, { PI_ROLLBACK_BACKGROUND_DRAIN_MS: "0" }), 0);
  assert.equal(parseBackgroundDrainMs(settings, { PI_ROLLBACK_BACKGROUND_DRAIN_MS: "60000" }), 60000);
  for (const invalid of ["-1", "100ms", "0.5", "60001"]) {
    assert.equal(parseBackgroundDrainMs(settings, { PI_ROLLBACK_BACKGROUND_DRAIN_MS: invalid }), 1250);
  }
  assert.equal(parseSeccompEnabled(settings, { PI_ROLLBACK_SECCOMP_BASH: "1" }), true);
  assert.equal(parseMaxFileBytes(settings, {}), 8 * 1024 * 1024);
  assert.equal(parseMaxFileBytes(settings, { PI_ROLLBACK_MAX_FILE_BYTES: "0" }), 0);
  assert.deepEqual(parseIgnorePaths(settings, {}), ["/mnt/nas", join(homedir(), "datasets")]);
  assert.deepEqual(
    parseIgnorePaths(settings, { PI_ROLLBACK_IGNORE_PATHS: "/mnt/nas/AI:~/media" }),
    ["/mnt/nas/AI", join(homedir(), "media")],
  );

  const defaults = defaultSeccompIgnorePaths(["/mnt/nas"]);
  assert.equal(defaults.includes("/proc"), true);
  assert.equal(defaults.includes("/mnt/nas"), true);
  assert.equal(defaults.includes(join(homedir(), ".cache")), true);

  assert.equal(
    formatSeccompEngineStatus({ supported: true, mode: "privileged", backend: "unotify", reason: "ok" }),
    "seccomp-cow (unotify/privileged)",
  );
  assert.match(
    formatSeccompEngineStatus({ supported: true, mode: "unprivileged", backend: "trace", reason: "ok" }),
    /seccomp-cow \(trace\/unprivileged; no_new_privs: inner sudo\/setuid disabled/,
  );
});

test("ensureSeccompHelperBinary compiles native/pi-rb-cow.c cleanly and caches by content hash", () => {
  if (process.platform !== "linux") return;
  const cacheDir = mkdtempSync(join(tmpdir(), "pi-rb-cow-bin-"));
  cleanup.push(cacheDir);
  const first = ensureSeccompHelperBinary(cacheDir);
  assert.equal(first.ok, true, `expected compile success, got ${JSON.stringify(first)}`);
  if (!first.ok) return;
  assert.equal(existsSync(first.binaryPath), true);
  const second = ensureSeccompHelperBinary(cacheDir);
  assert.equal(second.ok, true);
  if (second.ok) assert.equal(second.binaryPath, first.binaryPath);
});

test("finalizeSeccompReport filters transient no-ops, enforces after large-file cap, and preserves createdDirs & gaps", async () => {
  const dir = mkdtempSync(join(tmpdir(), "pi-rb-sec-fin-"));
  cleanup.push(dir);
  const blobs = join(dir, "blobs");
  const modified = join(dir, "mod.txt");
  const transient = join(dir, "tmp-gone.txt");
  const createdHuge = join(dir, "huge-new.bin");
  const keptDir = join(dir, "kept-dir");
  const goneDir = join(dir, "gone-dir");

  const beforeDigest = storeBlob(Buffer.from("v1\n"), blobs);
  writeFileSync(modified, "v2\n");
  writeFileSync(createdHuge, Buffer.alloc(10_000, 0x41));
  mkdirSync(keptDir, { recursive: true });

  const finalized = await finalizeSeccompReport(
    {
      version: 1,
      entries: [
        { path: modified, before: { kind: "file", blob: beforeDigest, mode: 0o644 } },
        { path: transient, before: { kind: "missing" } },
        { path: createdHuge, before: { kind: "missing" } },
      ],
      createdDirs: [keptDir, goneDir],
      gaps: [
        { reason: "network-mount", detail: "network mount (/mnt/nas/AI)" },
        { reason: "network-mount", detail: "network mount (/mnt/nas/AI)" },
        { reason: "tracee-read-denied", detail: "seccomp tracee memory read denied (EPERM/YAMA)" },
      ],
    },
    blobs,
    4096,
  );

  assert.equal(finalized.changes.length, 1);
  assert.equal(finalized.changes[0]!.path, modified);
  assert.deepEqual(finalized.createdDirs, [keptDir]);
  assert.equal(finalized.gaps.length, 3);
  assert.equal(finalized.gaps.some((g) => g.reason === "network-mount"), true);
  assert.equal(finalized.gaps.some((g) => g.reason === "large-file" && g.detail.includes("huge-new.bin")), true);
  assert.equal(finalized.gaps.some((g) => g.reason === "tracee-read-denied"), true);
});

test("execWithSeccompCow captures cross-directory writes, dir rename, symlinks, large-file cap, ignores, and transactional abort", async () => {
  if (process.platform !== "linux") return;
  const probe = probeSeccompSupport();
  if (!probe.supported) {
    // Nested seccomp-unotify containers (e.g. outer agent sandbox) return EBUSY; live kernel E2E runs on hosts with Seccomp:0.
    return;
  }

  const base = mkdtempSync(join(tmpdir(), "pi-rb-sec-e2e-"));
  cleanup.push(base);
  const cwd = join(base, "cwd");
  const outside = join(base, "outside-repo");
  const ignored = join(base, "ignored-nas");
  const blobs = join(base, "blobs");
  mkdirSync(join(cwd, "dirA", "sub"), { recursive: true });
  mkdirSync(outside, { recursive: true });
  mkdirSync(ignored, { recursive: true });

  const outSecret = join(outside, "secret.txt");
  const outNew = join(outside, "created.txt");
  const linkPath = join(outside, "sym.txt");
  const hugePath = join(cwd, "huge.bin");
  const ignPath = join(ignored, "skip.txt");
  writeFileSync(outSecret, "orig-outside\n");
  writeFileSync(join(cwd, "dirA", "sub", "f.txt"), "orig-a\n");
  symlinkSync("target-old", linkPath);
  writeFileSync(hugePath, Buffer.alloc(12_000, 0x5a));
  writeFileSync(ignPath, "nas-orig\n");

  const pyScript = join(cwd, "run.py");
  writeFileSync(
    pyScript,
    [
      "from pathlib import Path",
      `Path(${JSON.stringify(outSecret)}).write_text("mutated-outside\\n")`,
      `Path(${JSON.stringify(outNew)}).write_text("new-outside\\n")`,
      `Path(${JSON.stringify(hugePath)}).write_bytes(b"Y" * 12000)`,
      `Path(${JSON.stringify(ignPath)}).write_text("nas-new\\n")`,
    ].join("\n"),
  );

  const chunks: string[] = [];
  const res = await execWithSeccompCow(
    `python3 run.py && mv dirA dirB && ln -sfn target-new ${JSON.stringify(linkPath)} && mkdir -p empty/nested`,
    cwd,
    {
      onData: (b) => chunks.push(b.toString("utf8")),
      blobRoot: blobs,
      maxFileBytes: 4096,
      ignorePaths: [ignored],
    },
  );

  assert.equal(res.exitCode, 0, chunks.join(""));
  assert.equal(readFileSync(outSecret, "utf8"), "mutated-outside\n");
  assert.equal(readFileSync(outNew, "utf8"), "new-outside\n");
  assert.equal(readlinkSync(linkPath), "target-new");
  assert.equal(existsSync(join(cwd, "empty", "nested")), true);

  // Ignored dir not tracked; huge file produced a large-file gap without breaking other files
  assert.equal(res.changes.some((c) => c.path === realpathSync(ignPath)), false);
  assert.equal(res.gaps.some((g) => g.reason === "large-file" && g.detail.includes("huge.bin")), true);

  // Reverse replay restores ALL captured cross-dir + cwd files and removes created empty dirs
  for (let i = res.changes.length - 1; i >= 0; i -= 1) {
    restoreFileState(res.changes[i]!.path, res.changes[i]!.before, blobs);
  }
  for (const d of [...res.createdDirs].sort((a, b) => b.length - a.length)) {
    removeEmptyDirSafe(d);
  }

  assert.equal(readFileSync(outSecret, "utf8"), "orig-outside\n");
  assert.equal(existsSync(outNew), false);
  assert.equal(readlinkSync(linkPath), "target-old");
  assert.equal(readFileSync(join(cwd, "dirA", "sub", "f.txt"), "utf8"), "orig-a\n");
  assert.equal(existsSync(join(cwd, "dirB")), false);
  assert.equal(existsSync(join(cwd, "empty")), false);

  // Transactional abort reverts partial writes automatically
  const ac = new AbortController();
  const abortFile = join(outside, "abort-target.txt");
  writeFileSync(abortFile, "before-abort\n");
  const abortRes = await execWithSeccompCow(
    `echo dirty > ${JSON.stringify(abortFile)} && echo READY && sleep 10`,
    cwd,
    {
      onData: (b) => {
        if (b.toString("utf8").includes("READY")) ac.abort();
      },
      signal: ac.signal,
      blobRoot: blobs,
    },
  );
  assert.equal(abortRes.aborted, true);
  assert.equal(readFileSync(abortFile, "utf8"), "before-abort\n");

  // Privileged sudo check (when host supports passwordless sudo)
  if (probe.mode === "privileged") {
    const privBlobs = join(base, "priv-blobs");
    const rootExisting = join(outside, "root-existing.txt");
    writeFileSync(rootExisting, "existing-before-sudo\n");
    const rootOut = join(outside, "root-written.txt");
    const sudoRes = await execWithSeccompCow(
      `sudo -n sh -c 'echo mutated-by-sudo > ${rootExisting} && echo from-sudo > ${rootOut}'`,
      cwd,
      { onData: () => {}, blobRoot: privBlobs },
    );
    assert.equal(sudoRes.exitCode, 0);
    const existingChange = sudoRes.changes.find((c) => c.path === realpathSync(rootExisting));
    assert.ok(existingChange, "expected existing file mutation to be recorded in privileged mode");
    assert.equal(sudoRes.changes.some((c) => c.path === realpathSync(rootOut)), true);
    const uid = process.getuid?.();
    const gid = process.getgid?.();
    if (uid !== undefined && gid !== undefined && existingChange?.before.kind === "file") {
      const rootStat = lstatSync(privBlobs);
      const packsStat = lstatSync(join(privBlobs, "packs"));
      const idxStat = lstatSync(join(privBlobs, "packs", "index.log"));
      const packStat = lstatSync(join(privBlobs, "packs", "pack-000001.dat"));
      assert.equal(rootStat.uid, uid, "blobRoot created in privileged mode must be owned by real user");
      assert.equal(rootStat.gid, gid, "blobRoot created in privileged mode must match real gid");
      assert.equal(packsStat.uid, uid, "packs dir created in privileged mode must be owned by real user");
      assert.equal(packsStat.gid, gid, "packs dir created in privileged mode must match real gid");
      assert.equal(idxStat.uid, uid, "pack index created by root pi-rb-cow must be owned by real user");
      assert.equal(idxStat.gid, gid, "pack index created by root pi-rb-cow must match real gid");
      assert.equal(packStat.uid, uid, "pack data created by root pi-rb-cow must be owned by real user");
      assert.equal(packStat.gid, gid, "pack data created by root pi-rb-cow must match real gid");
    }
  }
});

test("execWithSeccompCow drains fast background grandchildren without ENOSYS and terminates lingering daemons", async () => {
  if (process.platform !== "linux") return;
  const probe = probeSeccompSupport();
  if (!probe.supported) return;

  const base = mkdtempSync(join(tmpdir(), "pi-rb-sec-bg-"));
  cleanup.push(base);
  const cwd = join(base, "cwd");
  const blobs = join(base, "blobs");
  mkdirSync(cwd, { recursive: true });

  // 1. Short-lived background grandchild that writes slightly after main bash exits:
  // must complete cleanly without ENOSYS/SIGKILL and be captured in COW report.
  const bgFile = join(cwd, "bg-done.txt");
  const bgErr = join(cwd, "bg-err.txt");
  const fastRes = await execWithSeccompCow(
    `(sleep 0.65; echo from-grandchild > ${JSON.stringify(bgFile)} 2> ${JSON.stringify(bgErr)}) >/dev/null 2>&1 & disown`,
    cwd,
    { onData: () => {}, blobRoot: blobs },
  );
  assert.equal(fastRes.exitCode, 0);
  assert.equal(fastRes.backgroundCleanup, false);
  assert.equal(existsSync(bgFile), true, "fast background grandchild write must succeed without ENOSYS or premature SIGKILL");
  assert.equal(readFileSync(bgFile, "utf8"), "from-grandchild\n");
  assert.equal(readFileSync(bgErr, "utf8"), "");
  assert.equal(
    fastRes.changes.some((c) => c.path === realpathSync(bgFile)),
    true,
    "fast background grandchild write must be captured in COW report",
  );
  for (let i = fastRes.changes.length - 1; i >= 0; i -= 1) {
    restoreFileState(fastRes.changes[i]!.path, fastRes.changes[i]!.before, blobs);
  }
  assert.equal(existsSync(bgFile), false);

  // 2. Long-lived background grandchild must be terminated cleanly after bounded drain/grace
  // instead of hanging or staying alive with broken ENOSYS seccomp filter.
  const pidFile = join(cwd, "daemon.pid");
  const startedAt = Date.now();
  const slowRes = await execWithSeccompCow(
    `sleep 30 >/dev/null 2>&1 & echo $! > ${JSON.stringify(pidFile)}`,
    cwd,
    { onData: () => {}, blobRoot: blobs, backgroundDrainMs: 150 },
  );
  const elapsedMs = Date.now() - startedAt;
  assert.equal(slowRes.exitCode, 0);
  assert.equal(slowRes.backgroundCleanup, true);
  assert.ok(elapsedMs >= 140 && elapsedMs < 2500, `expected configured drain, took ${elapsedMs}ms`);
  const daemonPid = Number(readFileSync(pidFile, "utf8").trim());
  assert.ok(Number.isInteger(daemonPid) && daemonPid > 0, `expected valid daemon pid, got ${daemonPid}`);
  let stillAlive = false;
  try {
    process.kill(daemonPid, 0);
    stillAlive = true;
  } catch {
    stillAlive = false;
  }
  assert.equal(stillAlive, false, `lingering background grandchild pid ${daemonPid} must be terminated on supervisor exit`);

  // 3. Explicitly verify unprivileged mode under YAMA ptrace_scope=1 (PR_SET_CHILD_SUBREAPER):
  // orphaned background grandchild must remain readable via process_vm_readv and /proc/<pid>
  // even after main bash exits without CAP_SYS_PTRACE.
  if (process.getuid?.() !== 0 && probe.binaryPath) {
    const unprivBgFile = join(cwd, "unpriv-bg.txt");
    const unprivRes = await execWithSeccompCow(
      `(sleep 0.06; echo from-unpriv-bg > unpriv-bg.txt) >/dev/null 2>&1 &`,
      cwd,
      {
        onData: () => {},
        blobRoot: blobs,
        binaryPath: probe.binaryPath,
        mode: "unprivileged",
        backend: probe.backend,
      },
    );
    assert.equal(unprivRes.exitCode, 0);
    assert.equal(existsSync(unprivBgFile), true, "unprivileged background grandchild write must succeed");
    assert.equal(readFileSync(unprivBgFile, "utf8"), "from-unpriv-bg\n");
    assert.equal(
      unprivRes.changes.some((c) => c.path === realpathSync(unprivBgFile)),
      true,
      "unprivileged background grandchild write must be captured under YAMA ptrace_scope=1",
    );
    assert.equal(
      unprivRes.gaps.some((g) => g.reason === "tracee-read-denied"),
      false,
      `unexpected tracee-read-denied gap in unprivileged mode: ${JSON.stringify(unprivRes.gaps)}`,
    );
    for (let i = unprivRes.changes.length - 1; i >= 0; i -= 1) {
      restoreFileState(unprivRes.changes[i]!.path, unprivRes.changes[i]!.before, blobs);
    }
    assert.equal(existsSync(unprivBgFile), false);

    // Also verify unprivileged lingering daemon is terminated AND fully reaped (no zombie left for PID 1)
    const unprivPidFile = join(cwd, "unpriv-daemon.pid");
    const unprivSlowRes = await execWithSeccompCow(
      `sleep 30 >/dev/null 2>&1 & echo $! > ${JSON.stringify(unprivPidFile)}`,
      cwd,
      {
        onData: () => {},
        backgroundDrainMs: 100,
        blobRoot: blobs,
        binaryPath: probe.binaryPath,
        mode: "unprivileged",
        backend: probe.backend,
      },
    );
    assert.equal(unprivSlowRes.exitCode, 0);
    assert.equal(unprivSlowRes.backgroundCleanup, true);
    const unprivDaemonPid = Number(readFileSync(unprivPidFile, "utf8").trim());
    assert.ok(Number.isInteger(unprivDaemonPid) && unprivDaemonPid > 0);
    let unprivStillAlive = false;
    try {
      process.kill(unprivDaemonPid, 0);
      unprivStillAlive = true;
    } catch {
      unprivStillAlive = false;
    }
    assert.equal(unprivStillAlive, false, `unprivileged lingering daemon pid ${unprivDaemonPid} must be terminated and reaped`);
  }
});

test("background drain does not delay foreground exit or prevent timeout rollback", async () => {
  if (process.platform !== "linux" || !probeSeccompSupport().supported) return;
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-sec-drain-"));
  cleanup.push(cwd);
  const options = { onData: () => {}, blobRoot: join(cwd, "blobs") };
  const foreground = await execWithSeccompCow("exit 7", cwd, { ...options, backgroundDrainMs: 0 });
  assert.equal(foreground.exitCode, 7);
  assert.equal(foreground.backgroundCleanup, false);

  const target = join(cwd, "target");
  writeFileSync(target, "original");
  let output = "";
  const start = Date.now();
  const result = await execWithSeccompCow("echo changed > target; sleep 10 & echo $!", cwd, {
    ...options,
    onData: (data) => { output += data.toString(); },
    backgroundDrainMs: 60_000,
    timeout: 0.6,
  });
  assert.equal(result.timedOut, true);
  assert.ok(Date.now() - start < 3500, "timeout must interrupt the drain");
  assert.match(output.trim(), /^[1-9]\d*$/);
  assert.throws(() => process.kill(Number(output.trim()), 0), { code: "ESRCH" });
  assert.equal(readFileSync(target, "utf8"), "original");
});

test("finalizeSeccompReport consumes C-side after/afterSkipped directly and preserves legacy fallback", async () => {
  const dir = mkdtempSync(join(tmpdir(), "pi-rb-sec-after-"));
  const blobs = mkdtempSync(join(tmpdir(), "pi-rb-sec-after-blobs-"));
  cleanup.push(dir, blobs);

  const legacyFile = join(dir, "legacy.txt");
  writeFileSync(legacyFile, "legacy-after\n");
  const precomputedBlob = storeBlob(Buffer.from("c-after\n"), blobs);
  const unchangedBlob = storeBlob(Buffer.from("same\n"), blobs);

  const res = await finalizeSeccompReport(
    {
      version: 1,
      entries: [
        // C-side precomputed after (does not even touch disk)
        {
          path: join(dir, "virtual-c-after.txt"),
          before: { kind: "missing" },
          after: { kind: "file", blob: precomputedBlob, mode: 0o644 },
        },
        // C-side unchanged entry should still be filtered out of changes, kept in touchedPaths
        {
          path: join(dir, "virtual-unchanged.txt"),
          before: { kind: "file", blob: unchangedBlob, mode: 0o644 },
          after: { kind: "file", blob: unchangedBlob, mode: 0o644 },
        },
        // C-side afterSkipped entry should be skipped silently
        {
          path: join(dir, "virtual-skipped.txt"),
          before: { kind: "missing" },
          afterSkipped: true,
        },
        // Legacy entry without after field falls back to JS captureFileState
        {
          path: legacyFile,
          before: { kind: "missing" },
        },
      ],
      createdDirs: [],
      gaps: [],
    },
    blobs,
    DEFAULT_MAX_FILE_BYTES,
  );

  assert.equal(res.touchedPaths.length, 4);
  assert.equal(res.changes.length, 2);
  assert.equal(res.changes[0]!.path, join(dir, "virtual-c-after.txt"));
  assert.deepEqual(res.changes[0]!.after, { kind: "file", blob: precomputedBlob, mode: 0o644 });
  assert.equal(res.changes[1]!.path, legacyFile);
  assert.equal(res.changes[1]!.after.kind, "file");
});

test("seccomp-cow invalidates seen_abs_raw on rename/link and handles >=64KiB hardware-hashed blobs", async () => {
  if (process.platform !== "linux") return;
  const probe = probeSeccompSupport(true);
  if (!probe.supported) return;

  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-sec-cache-"));
  const blobs = mkdtempSync(join(tmpdir(), "pi-rb-sec-cache-blobs-"));
  cleanup.push(cwd, blobs);

  const target = join(cwd, "target.txt");
  const target2 = join(cwd, "target2.txt");
  const victim = join(cwd, "victim.txt");
  const victim2 = join(cwd, "victim2.txt");
  const evilLink = join(cwd, "evil-link");
  const bigFile = join(cwd, "big.bin");
  writeFileSync(target, "orig-target\n");
  writeFileSync(target2, "orig-target2\n");
  writeFileSync(victim, "precious-victim\n");
  writeFileSync(victim2, "precious-victim2\n");
  symlinkSync(victim, evilLink);
  const bigBefore = Buffer.alloc(128 * 1024, 0x41);
  writeFileSync(bigFile, bigBefore);

  // 1. Repeatedly write target via absolute path (populates seen_abs_raw),
  //    then rename pre-existing symlink over target (no unlink/symlink syscall!),
  //    then write through target -> must invalidate cache and snapshot victim before overwrite.
  // 2. Repeatedly write target2, then rm + ln -s victim2 target2 -> unlink/symlink must not
  //    re-poison seen_abs_raw before kernel executes, so writing through target2 snapshots victim2.
  // 3. Also mutate a 128 KiB file (>= 64 KiB FICLONE/hardware-SHA256 threshold).
  const cmd = [
    `printf 'a\\n' >> ${JSON.stringify(target)}`,
    `printf 'b\\n' >> ${JSON.stringify(target)}`,
    `mv -f ${JSON.stringify(evilLink)} ${JSON.stringify(target)}`,
    `printf 'pwned\\n' > ${JSON.stringify(target)}`,
    `printf 'a\\n' >> ${JSON.stringify(target2)}`,
    `printf 'b\\n' >> ${JSON.stringify(target2)}`,
    `rm -f ${JSON.stringify(target2)}`,
    `ln -s ${JSON.stringify(victim2)} ${JSON.stringify(target2)}`,
    `printf 'pwned2\\n' > ${JSON.stringify(target2)}`,
    `printf 'Z' >> ${JSON.stringify(bigFile)}`,
  ].join(" && ");

  const res = await execWithSeccompCow(cmd, cwd, {
    onData: () => {},
    blobRoot: blobs,
  });
  assert.equal(res.exitCode, 0);
  assert.equal(readFileSync(victim, "utf8"), "pwned\n");
  assert.equal(readFileSync(victim2, "utf8"), "pwned2\n");
  assert.equal(readFileSync(bigFile).length, 128 * 1024 + 1);

  const victimReal = realpathSync(victim);
  const victim2Real = realpathSync(victim2);
  assert.equal(
    res.changes.some((c) => c.path === victimReal),
    true,
    "rename over cached absolute path must invalidate seen_abs_raw and snapshot symlink target",
  );
  assert.equal(
    res.changes.some((c) => c.path === victim2Real),
    true,
    "unlink+symlink over cached absolute path must not re-poison seen_abs_raw",
  );

  // Restore all changes and verify victim, victim2, target, target2, evilLink, and 128 KiB file are intact
  for (let i = res.changes.length - 1; i >= 0; i -= 1) {
    restoreFileState(res.changes[i]!.path, res.changes[i]!.before, blobs);
  }
  assert.equal(readFileSync(victim, "utf8"), "precious-victim\n");
  assert.equal(readFileSync(victim2, "utf8"), "precious-victim2\n");
  assert.equal(readFileSync(target, "utf8"), "orig-target\n");
  assert.equal(readFileSync(target2, "utf8"), "orig-target2\n");
  assert.equal(lstatSync(evilLink).isSymbolicLink(), true);
  assert.equal(Buffer.compare(readFileSync(bigFile), bigBefore), 0);
});

test("execWithSeccompCow intercepts fallocate, aborts cleanly, and validates --drop-uid", async () => {
  if (process.platform !== "linux") return;
  const probe = probeSeccompSupport();
  if (!probe.supported) return;

  const base = mkdtempSync(join(tmpdir(), "pi-rb-sec-reg-"));
  const blobs = mkdtempSync(join(tmpdir(), "pi-rb-sec-reg-blobs-"));
  cleanup.push(base, blobs);

  // 1. --drop-uid rejects non-numeric strings instead of parsing as UID 0
  const dropCheck = spawnSync(probe.binaryPath!, ["--drop-uid", "notanumber", "--probe"], { encoding: "utf8" });
  assert.notEqual(dropCheck.status, 0);

  // 2. fallocate extends file from 5 bytes to 1024 bytes -> pre-image captured and rolled back cleanly
  const allocFile = join(base, "alloc.bin");
  writeFileSync(allocFile, "hello");
  const allocRes = await execWithSeccompCow(
    `python3 -c 'import os; fd=os.open(${JSON.stringify(allocFile)}, os.O_RDWR); os.posix_fallocate(fd, 0, 1024); os.close(fd)'`,
    base,
    { onData: () => {}, blobRoot: blobs },
  );
  assert.equal(allocRes.exitCode, 0);
  assert.equal(lstatSync(allocFile).size, 1024);
  const allocChange = allocRes.changes.find((c) => c.path === realpathSync(allocFile));
  assert.ok(allocChange, "fallocate must trigger pre-write snapshot");
  restoreFileState(allocChange.path, allocChange.before, blobs);
  assert.equal(readFileSync(allocFile, "utf8"), "hello");

  // 3. AbortController terminates running command group and reverts changes
  const ac = new AbortController();
  const abortFile = join(base, "abort.txt");
  writeFileSync(abortFile, "before-abort\n");
  setTimeout(() => ac.abort(), 120);
  const abortedRes = await execWithSeccompCow(
    `echo modified > ${JSON.stringify(abortFile)}; sleep 5`,
    base,
    { onData: () => {}, blobRoot: blobs, signal: ac.signal },
  );
  assert.equal(abortedRes.aborted, true);
  assert.equal(readFileSync(abortFile, "utf8"), "before-abort\n");
});
