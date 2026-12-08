import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import {
  DEFAULT_MAX_FILE_BYTES,
  defaultSeccompIgnorePaths,
  ensureSeccompHelperBinary,
  execWithSeccompCow,
  finalizeSeccompReport,
  parseIgnorePaths,
  parseMaxFileBytes,
  parseSeccompEnabled,
  probeSeccompSupport,
} from "./seccomp.js";
import { removeEmptyDirSafe, restoreFileState, storeBlob } from "./journal.js";

const cleanup: string[] = [];
afterEach(() => {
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
  assert.equal(parseMaxFileBytes(settings, {}), DEFAULT_MAX_FILE_BYTES);
  assert.deepEqual(parseIgnorePaths(settings, {}), []);

  writeFileSync(settings, JSON.stringify({
    PI_ROLLBACK_SECCOMP_BASH: false,
    PI_ROLLBACK_MAX_FILE_BYTES: 8 * 1024 * 1024,
    PI_ROLLBACK_IGNORE_PATHS: ["/mnt/nas", "~/datasets"],
  }));

  assert.equal(parseSeccompEnabled(settings, {}), false);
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
      ],
    },
    blobs,
    4096,
  );

  assert.equal(finalized.changes.length, 1);
  assert.equal(finalized.changes[0]!.path, modified);
  assert.deepEqual(finalized.createdDirs, [keptDir]);
  assert.equal(finalized.gaps.length, 2);
  assert.equal(finalized.gaps.some((g) => g.reason === "network-mount"), true);
  assert.equal(finalized.gaps.some((g) => g.reason === "large-file" && g.detail.includes("huge-new.bin")), true);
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
    const rootOut = join(outside, "root-written.txt");
    const sudoRes = await execWithSeccompCow(
      `sudo -n sh -c 'echo from-sudo > ${rootOut}'`,
      cwd,
      { onData: () => {}, blobRoot: blobs },
    );
    assert.equal(sudoRes.exitCode, 0);
    assert.equal(sudoRes.changes.some((c) => c.path === realpathSync(rootOut)), true);
    const uid = process.getuid?.();
    if (uid !== undefined && sudoRes.changes[0]?.after.kind === "file") {
      const digest = sudoRes.changes[0].after.blob;
      const bstat = lstatSync(join(blobs, digest.slice(0, 2), digest.slice(2)));
      assert.equal(bstat.uid, uid, "blob created in privileged mode must be owned by real user");
    }
  }
});
