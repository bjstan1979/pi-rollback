import { afterEach, test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import {
  canUseOverlayForCwd,
  commitOverlay,
  commitOverlayAsync,
  execInOverlay,
  isOverlaySupported,
  parseOverlayBackend,
  parseOverlayEnabled,
  parseOverlayLimits,
  prepareSshConfigDropins,
  probeOverlaySupport,
  DEFAULT_MAX_OVERLAY_BYTES,
  DEFAULT_MAX_OVERLAY_FILES,
} from "./overlay.js";
import { captureFileState, restoreFileState } from "./journal.js";

const readlinkSafe = (p: string): string => readlinkSync(p);

const cleanup: string[] = [];
afterEach(() => {
  while (cleanup.length) {
    const dir = cleanup.pop()!;
    try { rmSync(dir, { recursive: true, force: true }); } catch {}
  }
});

test("parseOverlayEnabled defaults to true on Linux and honors env > settings", () => {
  const dir = mkdtempSync(join(tmpdir(), "pi-rb-ovl-cfg-"));
  cleanup.push(dir);
  const settings = join(dir, "settings.json");
  assert.equal(parseOverlayEnabled(settings, {}), process.platform === "linux");
  writeFileSync(settings, JSON.stringify({ PI_ROLLBACK_OVERLAY_BASH: false }));
  assert.equal(parseOverlayEnabled(settings, {}), false);
  assert.equal(parseOverlayEnabled(settings, { PI_ROLLBACK_OVERLAY_BASH: "1" }), true);
  assert.equal(parseOverlayEnabled(settings, { PI_ROLLBACK_OVERLAY_BASH: "0" }), false);
});

test("probeOverlaySupport reports structured diagnostic for two-namespace OverlayFS", () => {
  const result = probeOverlaySupport(true);
  if (result.supported) {
    assert.equal(result.reason, "ok");
  } else {
    assert.notEqual(result.reason, "ok");
  }
  assert.equal(isOverlaySupported(), result.supported);
});

test("OverlayFS two-namespace execution preserves real host uid/gid, zero CapEff, passwd home, upper ownership, and opaque rollback", async (t) => {
  if (!isOverlaySupported()) {
    t.skip("unprivileged two-namespace OverlayFS not supported on this host");
    return;
  }
  const hostUid = process.getuid?.();
  const hostGid = process.getgid?.();
  assert.equal(typeof hostUid, "number");
  assert.equal(typeof hostGid, "number");

  const home = realpathSync(homedir());
  const cwd = mkdtempSync(join(home, ".pi-rb-ovl-twons-"));
  const blobRoot = mkdtempSync(join(tmpdir(), "pi-rb-ovl-twons-blobs-"));
  cleanup.push(cwd, blobRoot);

  mkdirSync(join(cwd, "sub"), { recursive: true });
  writeFileSync(join(cwd, "a.txt"), "before\n");
  writeFileSync(join(cwd, "sub", "old.txt"), "old-sub\n");

  const chunks: string[] = [];
  const res = await execInOverlay(
    [
      'echo "UID=$(id -u)"',
      'echo "GID=$(id -g)"',
      `echo "CAPEFF=$(awk '/^CapEff:/{print $2}' /proc/self/status)"`,
      'echo "PW_HOME=$(getent passwd "$(id -u)" | cut -d: -f6)"',
      'echo "after" > a.txt',
      'rm -rf sub && mkdir sub && echo "fresh" > sub/new.txt',
    ].join(" && "),
    cwd,
    { onData: (b) => chunks.push(b.toString("utf8")), env: { ...process.env, BASH_ENV: "" } },
  );
  try {
    assert.equal(res.mounted, true);
    assert.equal(res.aborted, false);
    assert.equal(res.timedOut, false);
    assert.equal(res.exitCode, 0);

    const out = Object.fromEntries(
      chunks.join("").trim().split("\n").map((line) => {
        const i = line.indexOf("=");
        return [line.slice(0, i), line.slice(i + 1)];
      }),
    );
    assert.equal(out.UID, String(hostUid), "inner process must run as real host uid, not uid 0");
    assert.equal(out.GID, String(hostGid), "inner process must run as real host gid");
    assert.equal(out.CAPEFF, "0000000000000000", "inner process must have zero effective capabilities");
    assert.equal(out.PW_HOME, homedir(), "getent passwd $(id -u) must resolve to real user home");
    if (hostUid !== 0) assert.notEqual(out.PW_HOME, "/root");

    // Host upperdir files must be owned by real host uid/gid, while lowerdir stays untouched pre-commit.
    const upperStat = lstatSync(join(res.upperDir, "a.txt"));
    assert.equal(upperStat.uid, hostUid);
    assert.equal(upperStat.gid, hostGid);
    assert.equal(readFileSync(join(cwd, "a.txt"), "utf8"), "before\n");
    assert.equal(readFileSync(join(cwd, "sub", "old.txt"), "utf8"), "old-sub\n");

    // Commit and verify byte-for-byte rollback including opaque directory replacement.
    const { changes } = commitOverlay(cwd, res.upperDir, res.deletedRelPaths, blobRoot);
    assert.equal(readFileSync(join(cwd, "a.txt"), "utf8"), "after\n");
    assert.equal(existsSync(join(cwd, "sub", "old.txt")), false);
    assert.equal(readFileSync(join(cwd, "sub", "new.txt"), "utf8"), "fresh\n");

    for (const change of [...changes].reverse()) {
      restoreFileState(change.path, change.before, blobRoot);
    }
    assert.equal(readFileSync(join(cwd, "a.txt"), "utf8"), "before\n");
    assert.equal(readFileSync(join(cwd, "sub", "old.txt"), "utf8"), "old-sub\n");
    assert.equal(existsSync(join(cwd, "sub", "new.txt")), false);
  } finally {
    res.cleanup();
  }
});

test("canUseOverlayForCwd rejects /, system paths, and directories containing tmpdir", () => {
  assert.equal(canUseOverlayForCwd("/"), false);
  assert.equal(canUseOverlayForCwd("/dev"), false);
  assert.equal(canUseOverlayForCwd(tmpdir()), false);
  const work = mkdtempSync(join(tmpdir(), "pi-rb-ovl-cwd-"));
  cleanup.push(work);
  assert.equal(canUseOverlayForCwd(work), process.platform === "linux");
});

test("OverlayFS captures opaque script writes, rm -rf, and opaque directory replacement and rolls back byte-for-byte", async (t) => {
  if (!isOverlaySupported()) {
    t.skip("unprivileged OverlayFS not supported on this host");
    return;
  }
  const home = realpathSync(homedir());
  const cwd = mkdtempSync(join(home, ".pi-rb-ovl-home-"));
  const blobRoot = mkdtempSync(join(tmpdir(), "pi-rb-ovl-blobs-"));
  cleanup.push(cwd, blobRoot);

  mkdirSync(join(cwd, "sub"), { recursive: true });
  mkdirSync(join(cwd, "gone"), { recursive: true });
  writeFileSync(join(cwd, "a.txt"), "orig-a\n");
  writeFileSync(join(cwd, "sub", "old.txt"), "orig-old\n");
  writeFileSync(join(cwd, "gone", "keep.txt"), "orig-keep\n");

  const chunks: string[] = [];
  const res = await execInOverlay(
    `python3 -c '
import pathlib
pathlib.Path("a.txt").write_text("edited-by-python\\n")
pathlib.Path("created.txt").write_text("brand-new\\n")
' && rm -rf gone && rm -rf sub && mkdir sub && echo fresh > sub/new.txt && pwd`,
    cwd,
    { onData: (b) => chunks.push(b.toString("utf8")), env: { ...process.env, BASH_ENV: "" } },
  );
  try {
    assert.equal(res.mounted, true);
    assert.equal(res.aborted, false);
    assert.equal(res.exitCode, 0);
    // Command saw the REAL cwd path, not a temp mount path.
    assert.equal(chunks.join("").trim(), realpathSync(cwd));
    // Before commit, host lowerdir is still completely untouched!
    assert.equal(readFileSync(join(cwd, "a.txt"), "utf8"), "orig-a\n");
    assert.equal(existsSync(join(cwd, "created.txt")), false);
    assert.equal(existsSync(join(cwd, "gone", "keep.txt")), true);

    const { changes } = commitOverlay(cwd, res.upperDir, res.deletedRelPaths, blobRoot);
    assert.equal(readFileSync(join(cwd, "a.txt"), "utf8"), "edited-by-python\n");
    assert.equal(readFileSync(join(cwd, "created.txt"), "utf8"), "brand-new\n");
    assert.equal(existsSync(join(cwd, "gone", "keep.txt")), false);
    assert.equal(existsSync(join(cwd, "sub", "old.txt")), false);
    assert.equal(readFileSync(join(cwd, "sub", "new.txt"), "utf8"), "fresh\n");

    // Roll back every recorded FileMutation in reverse order -> byte-for-byte original!
    for (const change of [...changes].reverse()) {
      restoreFileState(change.path, change.before, blobRoot);
    }
    assert.equal(readFileSync(join(cwd, "a.txt"), "utf8"), "orig-a\n");
    assert.equal(existsSync(join(cwd, "created.txt")), false);
    assert.equal(readFileSync(join(cwd, "gone", "keep.txt"), "utf8"), "orig-keep\n");
    assert.equal(readFileSync(join(cwd, "sub", "old.txt"), "utf8"), "orig-old\n");
    assert.equal(existsSync(join(cwd, "sub", "new.txt")), false);
  } finally {
    res.cleanup();
    assert.equal(existsSync(res.baseDir), false, "overlay temp dir must be cleaned up including 0000 work/work");
  }
});

test("captureFileState handles symlinks and broken symlinks without misreporting missing", () => {
  const dir = mkdtempSync(join(tmpdir(), "pi-rb-ovl-symlink-state-"));
  cleanup.push(dir);
  const target = join(dir, "target.txt");
  writeFileSync(target, "hello\n");
  const link = join(dir, "link");
  symlinkSync(target, link);
  assert.deepEqual(captureFileState(link), { kind: "symlink", target });
  const broken = join(dir, "broken");
  symlinkSync(join(dir, "nope"), broken);
  assert.deepEqual(captureFileState(broken), { kind: "symlink", target: join(dir, "nope") });
  // Round-trip: restore a symlink state onto a regular file.
  rmSync(link);
  writeFileSync(link, "was a file\n");
  restoreFileState(link, { kind: "symlink", target });
  assert.equal(lstatSync(link).isSymbolicLink(), true);
  assert.equal(readFileSync(link, "utf8"), "hello\n");
});

test("OverlayFS symlink delete and replace are journaled and roll back byte-for-byte", async (t) => {
  if (!isOverlaySupported()) {
    t.skip("unprivileged OverlayFS not supported on this host");
    return;
  }
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-ovl-symlink-"));
  const blobRoot = mkdtempSync(join(tmpdir(), "pi-rb-ovl-symlink-blobs-"));
  cleanup.push(cwd, blobRoot);
  const keptTarget = join(cwd, "kept.txt");
  writeFileSync(keptTarget, "kept\n");
  const deletedLink = join(cwd, "deleted-link");
  symlinkSync(keptTarget, deletedLink);
  const replacedLink = join(cwd, "replaced-link");
  const oldTarget = join(cwd, "old-target.txt");
  writeFileSync(oldTarget, "old\n");
  symlinkSync(oldTarget, replacedLink);
  const newTarget = join(cwd, "new-target.txt");

  const res = await execInOverlay(
    `rm deleted-link && rm replaced-link && ln -s ${newTarget} replaced-link`,
    cwd,
    { onData: () => {}, env: { ...process.env, BASH_ENV: "" } },
  );
  try {
    assert.equal(res.mounted, true);
    assert.equal(res.exitCode, 0);
    const { changes } = commitOverlay(cwd, res.upperDir, res.deletedRelPaths, blobRoot);
    assert.equal(existsSync(deletedLink), false);
    assert.equal(lstatSync(replacedLink).isSymbolicLink(), true);
    assert.equal(readlinkSafe(replacedLink), newTarget);
    assert.ok(changes.some((c) => c.path === deletedLink && c.before.kind === "symlink"));
    assert.ok(changes.some((c) => c.path === replacedLink && c.before.kind === "symlink"));
    for (const change of [...changes].reverse()) restoreFileState(change.path, change.before, blobRoot);
    assert.equal(lstatSync(deletedLink).isSymbolicLink(), true);
    assert.equal(readlinkSafe(deletedLink), keptTarget);
    assert.equal(readlinkSafe(replacedLink), oldTarget);
    assert.equal(readFileSync(replacedLink, "utf8"), "old\n");
  } finally {
    res.cleanup();
  }
});

test("OverlayFS transactional abort discards upperdir and leaves host files untouched", async (t) => {
  if (!isOverlaySupported()) {
    t.skip("unprivileged OverlayFS not supported on this host");
    return;
  }
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-ovl-abort-"));
  cleanup.push(cwd);
  writeFileSync(join(cwd, "precious.txt"), "untouched\n");

  const controller = new AbortController();
  const promise = execInOverlay(
    "echo corrupted > precious.txt && sleep 10",
    cwd,
    {
      signal: controller.signal,
      onData: () => {},
    },
  );
  setTimeout(() => controller.abort(), 150);
  const res = await promise;
  try {
    assert.equal(res.aborted, true);
    // Host file was never touched because upperdir is discarded on abort.
    assert.equal(readFileSync(join(cwd, "precious.txt"), "utf8"), "untouched\n");
  } finally {
    res.cleanup();
  }
});

test("OverlayFS replacing a symlink with a regular file captures the symlink and rolls back byte-for-byte", async () => {
  if (!isOverlaySupported()) return;
  const dir = mkdtempSync(join(tmpdir(), "pi-rb-ovl-sym2file-"));
  const blobs = mkdtempSync(join(tmpdir(), "pi-rb-ovl-sym2file-blobs-"));
  try {
    writeFileSync(join(dir, "target.txt"), "real target\n");
    symlinkSync("target.txt", join(dir, "link.txt"));

    const res = await execInOverlay("rm link.txt && printf 'plain file\\n' > link.txt", dir, {
      onData: () => {},
      env: { ...process.env, BASH_ENV: "" },
    });
    assert.equal(res.exitCode, 0);
    assert.equal(res.mounted, true);

    const { changes } = commitOverlay(dir, res.upperDir, res.deletedRelPaths, blobs);
    res.cleanup();

    // On disk: now a regular file.
    assert.equal(lstatSync(join(dir, "link.txt")).isFile(), true);
    assert.equal(readFileSync(join(dir, "link.txt"), "utf8"), "plain file\n");

    const linkChange = changes.find((c) => c.path.endsWith("/link.txt"));
    assert.ok(linkChange, "symlink->file change must be recorded");
    assert.deepEqual(linkChange.before, { kind: "symlink", target: "target.txt" });
    assert.equal(linkChange.after.kind, "file");

    // Roll back: must restore the original symlink, NOT delete it!
    restoreFileState(linkChange.path, linkChange.before, blobs);
    assert.equal(lstatSync(join(dir, "link.txt")).isSymbolicLink(), true);
    assert.equal(readlinkSync(join(dir, "link.txt")), "target.txt");
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(blobs, { recursive: true, force: true });
  }
});

test("parseOverlayBackend defaults to auto and honors env > settings", () => {
  const dir = mkdtempSync(join(tmpdir(), "pi-rb-ovl-backend-"));
  cleanup.push(dir);
  const settings = join(dir, "settings.json");
  assert.equal(parseOverlayBackend(settings, {}), "auto");
  writeFileSync(settings, JSON.stringify({ PI_ROLLBACK_OVERLAY_BACKEND: "userns" }));
  assert.equal(parseOverlayBackend(settings, {}), "userns");
  assert.equal(parseOverlayBackend(settings, { PI_ROLLBACK_OVERLAY_BACKEND: "host-mntns" }), "host-mntns");
  assert.equal(parseOverlayBackend(settings, { PI_ROLLBACK_OVERLAY_BACKEND: "invalid" }), "auto");
});

test("OverlayFS host-mntns backend preserves native uid 0 ownership, sudo, groups, env, and rollback", async (t) => {
  const probe = probeOverlaySupport(true, "host-mntns");
  if (!probe.supported) {
    t.skip(`host-mntns OverlayFS not available on this host (${probe.reason})`);
    return;
  }
  const hostUid = process.getuid?.();
  const hostGid = process.getgid?.();
  assert.equal(typeof hostUid, "number");
  assert.equal(typeof hostGid, "number");

  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-ovl-hostmnt-"));
  const blobRoot = mkdtempSync(join(tmpdir(), "pi-rb-ovl-hostmnt-blobs-"));
  cleanup.push(cwd, blobRoot);
  writeFileSync(join(cwd, "a.txt"), "before\n");

  const chunks: string[] = [];
  const res = await execInOverlay(
    [
      'echo "UID=$(id -u)"',
      'echo "GID=$(id -g)"',
      'echo "UID_MAP=$(tr -s " " < /proc/self/uid_map | sed "s/^ //")"',
      'echo "SUDO_UID=$(sudo -n id -u)"',
      'echo "STAT_SUDO=$(stat -L -c "%u %g %a" /usr/bin/sudo)"',
      'echo "PATH_HEAD=${PATH%%:*}"',
      'echo "SUDO_LEAK=${SUDO_USER:-NONE}"',
      'printf "MULTI=%s\\n" "$TEST_MULTI"',
      'echo "after" > a.txt',
      'sudo -n sh -c \'echo "root-wrote" > sudo-file.txt && chmod 600 sudo-file.txt\'',
    ].join(" && "),
    cwd,
    {
      backend: "host-mntns",
      env: {
        PATH: `/custom/hostmnt/bin:${process.env.PATH ?? "/usr/bin:/bin"}`,
        HOME: homedir(),
        USER: process.env.USER ?? "",
        TEST_MULTI: "line1-ok",
        BASH_ENV: "",
      },
      onData: (b) => chunks.push(b.toString("utf8")),
    },
  );
  try {
    assert.equal(res.backend, "host-mntns");
    assert.equal(res.mounted, true);
    assert.equal(res.exitCode, 0);
    assert.equal(res.sshConfigStatus, "not-needed");

    const output = chunks.join("");
    assert.match(output, new RegExp(`^UID=${hostUid}$`, "m"));
    assert.match(output, new RegExp(`^GID=${hostGid}$`, "m"));
    assert.match(output, /^UID_MAP=0 0 4294967295$/m);
    assert.match(output, /^SUDO_UID=0$/m);
    assert.match(output, /^STAT_SUDO=0 0 4755$/m);
    assert.match(output, /^PATH_HEAD=\/custom\/hostmnt\/bin$/m);
    assert.match(output, /^SUDO_LEAK=NONE$/m);
    assert.match(output, /^MULTI=line1-ok$/m);

    assert.equal(readFileSync(join(cwd, "a.txt"), "utf8"), "before\n");
    assert.equal(existsSync(join(cwd, "sudo-file.txt")), false);

    const { changes } = commitOverlay(cwd, res.upperDir, res.deletedRelPaths, blobRoot);
    assert.equal(readFileSync(join(cwd, "a.txt"), "utf8"), "after\n");
    assert.equal(readFileSync(join(cwd, "sudo-file.txt"), "utf8"), "root-wrote\n");

    for (const change of [...changes].reverse()) {
      restoreFileState(change.path, change.before, blobRoot);
    }
    assert.equal(readFileSync(join(cwd, "a.txt"), "utf8"), "before\n");
    assert.equal(existsSync(join(cwd, "sudo-file.txt")), false);
  } finally {
    res.cleanup();
    assert.equal(existsSync(res.baseDir), false);
  }
});

test("OverlayFS two-namespace ssh -G succeeds with real known_hosts and user-owned ssh_config.d drop-ins", async (t) => {
  if (!isOverlaySupported(false, "userns")) {
    t.skip("unprivileged two-namespace OverlayFS not supported on this host");
    return;
  }
  if (!existsSync("/usr/bin/ssh")) {
    t.skip("/usr/bin/ssh not installed on this host");
    return;
  }
  const hostUid = process.getuid?.();
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-ovl-ssh-"));
  cleanup.push(cwd);
  const chunks: string[] = [];
  const res = await execInOverlay(
    '/usr/bin/ssh -G localhost && for f in /etc/ssh/ssh_config.d/*.conf; do [ -e "$f" ] && stat -L -c "DROPIN_UID=%u" "$f"; done; true',
    cwd,
    { backend: "userns", onData: (b) => chunks.push(b.toString("utf8")), env: { ...process.env, BASH_ENV: "" } },
  );
  try {
    assert.equal(res.mounted, true);
    assert.equal(res.exitCode, 0);
    const output = chunks.join("");
    assert.equal(/Bad owner or permissions/i.test(output), false);
    assert.match(output, new RegExp(`userknownhostsfile\\s+${homedir().replace(/[.*+?^${}()|[\\]\\\\]/g, "\\\\$&")}/\\.ssh/known_hosts`));
    for (const line of output.split("\n")) {
      if (line.startsWith("DROPIN_UID=")) {
        assert.equal(line.slice("DROPIN_UID=".length).trim(), String(hostUid));
      }
    }
  } finally {
    res.cleanup();
    assert.equal(existsSync(res.baseDir), false);
  }
});

test("prepareSshConfigDropins fails closed when any drop-in is unreadable (never binds partial config)", () => {
  const dir = mkdtempSync(join(tmpdir(), "pi-rb-ssh-fc-"));
  cleanup.push(dir);
  const src = join(dir, "ssh_config.d");
  const staged = join(dir, "staged");
  mkdirSync(src, { recursive: true });
  writeFileSync(join(src, "10-good.conf"), "SendEnv LANG\n", { mode: 0o644 });
  const bad = join(src, "20-unreadable.conf");
  writeFileSync(bad, "StrictHostKeyChecking yes\n", { mode: 0o600 });
  chmodSync(bad, 0o000);
  try {
    // Only enforceable when not running as real root (root bypasses 0000 DAC checks).
    if (process.getuid?.() === 0) return;
    const res = prepareSshConfigDropins(src, staged);
    assert.equal(res.status, "rejected");
    assert.equal(res.count, 0);
    assert.match(res.reason ?? "", /read failed/i);
    assert.equal(existsSync(staged), false, "staging dir must not exist after fail-closed rejection");
  } finally {
    chmodSync(bad, 0o600);
  }
});

test("prepareSshConfigDropins allows trusted symlinks, skips empty dir, and rejects escaping symlinks, devices, and oversized files", () => {
  const dir = mkdtempSync(join(tmpdir(), "pi-rb-ssh-sym-"));
  cleanup.push(dir);

  // 1. Empty directory (WSL scenario): skipped-empty with zero staging overhead.
  const emptySrc = join(dir, "empty");
  const emptyStaged = join(dir, "empty-staged");
  mkdirSync(emptySrc, { recursive: true });
  assert.deepEqual(prepareSshConfigDropins(emptySrc, emptyStaged), { status: "skipped-empty", count: 0 });
  assert.equal(existsSync(emptyStaged), false);

  // 2. Trusted symlink (simulating 20-systemd-ssh-proxy.conf -> /usr/lib/systemd/ssh_config.d/...).
  const trustedTargetDir = join(dir, "trusted-systemd");
  const untrustedTargetDir = join(dir, "untrusted");
  mkdirSync(trustedTargetDir, { recursive: true });
  mkdirSync(untrustedTargetDir, { recursive: true });
  const trustedConf = join(trustedTargetDir, "20-systemd-ssh-proxy.conf");
  writeFileSync(trustedConf, "Host machine/*\n  ProxyCommand none\n", { mode: 0o644 });
  const untrustedConf = join(untrustedTargetDir, "evil.conf");
  writeFileSync(untrustedConf, "ProxyCommand evil\n", { mode: 0o644 });

  const okSrc = join(dir, "ok-src");
  const okStaged = join(dir, "ok-staged");
  mkdirSync(okSrc, { recursive: true });
  symlinkSync(trustedConf, join(okSrc, "20-systemd-ssh-proxy.conf"));
  const okRes = prepareSshConfigDropins(okSrc, okStaged, [trustedTargetDir]);
  assert.equal(okRes.status, "staged");
  assert.equal(okRes.count, 1);
  assert.equal(readFileSync(join(okStaged, "20-systemd-ssh-proxy.conf"), "utf8"), "Host machine/*\n  ProxyCommand none\n");
  assert.equal(lstatSync(join(okStaged, "20-systemd-ssh-proxy.conf")).mode & 0o777, 0o644);

  // 3. Escaping symlink outside allowed prefixes -> rejected (fail-closed).
  const escSrc = join(dir, "esc-src");
  const escStaged = join(dir, "esc-staged");
  mkdirSync(escSrc, { recursive: true });
  symlinkSync(trustedConf, join(escSrc, "10-ok.conf"));
  symlinkSync(untrustedConf, join(escSrc, "20-evil.conf"));
  const escRes = prepareSshConfigDropins(escSrc, escStaged, [trustedTargetDir]);
  assert.equal(escRes.status, "rejected");
  assert.match(escRes.reason ?? "", /outside allowed prefixes/i);
  assert.equal(existsSync(escStaged), false);

  // 4. Symlink to /dev/zero (non-regular device) -> rejected immediately without hanging.
  const devSrc = join(dir, "dev-src");
  const devStaged = join(dir, "dev-staged");
  mkdirSync(devSrc, { recursive: true });
  symlinkSync("/dev/zero", join(devSrc, "99-zero.conf"));
  const devRes = prepareSshConfigDropins(devSrc, devStaged, ["/dev"]);
  assert.equal(devRes.status, "rejected");
  assert.match(devRes.reason ?? "", /not a regular file/i);
  assert.equal(existsSync(devStaged), false);

  // 5. Oversized file (>256 KiB) -> rejected.
  const bigSrc = join(dir, "big-src");
  const bigStaged = join(dir, "big-staged");
  mkdirSync(bigSrc, { recursive: true });
  writeFileSync(join(bigSrc, "huge.conf"), "a".repeat(300 * 1024));
  const bigRes = prepareSshConfigDropins(bigSrc, bigStaged);
  assert.equal(bigRes.status, "rejected");
  assert.match(bigRes.reason ?? "", /exceeds/i);
  assert.equal(existsSync(bigStaged), false);
});


test("host-mntns seals control files from uid tampering and hides env secrets from /proc/<pid>/cmdline", async (t) => {
  const probe = probeOverlaySupport(true, "host-mntns");
  if (!probe.supported || process.getuid?.() === 0) {
    t.skip(`non-root host-mntns unavailable (${probe.reason})`);
    return;
  }
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-ovl-seal-"));
  cleanup.push(cwd);
  writeFileSync(join(cwd, "file.txt"), "ok\n");

  const secret = "sk-secret-token-never-in-cmdline-98765";
  const chunks: string[] = [];
  const res = await execInOverlay(
    [
      'base=$(awk \'$5 == "\'$(pwd -P)\'" && $9 == "overlay" { for (i=1;i<=NF;i++) if ($i ~ /upperdir=/) { sub(/.*upperdir=/, "", $i); sub(/,.*$/, "", $i); sub(/\\/upper$/, "", $i); print $i; exit } }\' /proc/self/mountinfo)',
      'echo "BASE_FOUND=$([ -n "$base" ] && echo yes || echo no)"',
      // Unprivileged user must NOT be able to delete mounted, overwrite pgid, or plant deleted.nul symlink.
      'rm -f "$base/ctl/mounted" 2>/dev/null ; [ -e "$base/ctl/mounted" ] && echo "RM_MOUNTED=denied" || echo "RM_MOUNTED=ok"',
      'echo 999999 > "$base/ctl/pgid" 2>/dev/null && echo "WRITE_PGID=ok" || echo "WRITE_PGID=denied"',
      'ln -sf /etc/passwd "$base/ctl/deleted.nul" 2>/dev/null && echo "LINK_DEL=ok" || echo "LINK_DEL=denied"',
      // Secrets must arrive in env without appearing in cmdline or leaking SUDO_* vars.
      'echo "ENV_SECRET=$MY_TOP_SECRET"',
      'echo "BAD_OPT_SKIPPED=$(printenv -- -badopt 2>/dev/null || echo none)"',
      // Build search token dynamically so the command string itself doesn't contain the literal secret.
      'needle="sk-secret-token-""never-in-cmdline-98765"',
      'CMDLINE=$(tr "\\0" " " < /proc/$$/cmdline) ; case "$CMDLINE" in *"$needle"*) echo "IN_CMDLINE=yes" ;; *) echo "IN_CMDLINE=no" ;; esac',
      'PARENT_CMDLINE=$(tr "\\0" " " < /proc/$PPID/cmdline 2>/dev/null || true) ; case "$PARENT_CMDLINE" in *"$needle"*) echo "IN_PARENT_CMDLINE=yes" ;; *) echo "IN_PARENT_CMDLINE=no" ;; esac',
      'echo "FD0=$(readlink /proc/self/fd/0 2>/dev/null || true)"',
      'if { : <&3; } 2>/dev/null; then echo "FD3_CLOSED=no"; else echo "FD3_CLOSED=yes"; fi',
    ].join(" ; "),
    cwd,
    {
      backend: "host-mntns",
      env: {
        PATH: process.env.PATH ?? "/usr/bin:/bin",
        HOME: homedir(),
        MY_TOP_SECRET: secret,
        "-badopt": "ignored",
        BASH_ENV: "",
      },
      onData: (b) => chunks.push(b.toString("utf8")),
    },
  );
  try {
    assert.equal(res.mounted, true);
    const out = chunks.join("");
    assert.match(out, /^BASE_FOUND=yes$/m);
    assert.match(out, /^RM_MOUNTED=denied$/m);
    assert.match(out, /^WRITE_PGID=denied$/m);
    assert.match(out, /^LINK_DEL=denied$/m);
    assert.match(out, new RegExp(`^ENV_SECRET=${secret}$`, "m"));
    assert.match(out, /^IN_CMDLINE=no$/m);
    assert.match(out, /^IN_PARENT_CMDLINE=no$/m);
    assert.match(out, /^FD0=\/dev\/null$/m);
    assert.match(out, /^FD3_CLOSED=yes$/m);
  } finally {
    res.cleanup();
  }
});

test("commitOverlay and overlay bootstrap refuse symlinked-directory escapes outside workspace", async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-ovl-symesc-"));
  const outside = mkdtempSync(join(tmpdir(), "pi-rb-ovl-outside-"));
  const blobs = mkdtempSync(join(tmpdir(), "pi-rb-ovl-symesc-blobs-"));
  cleanup.push(cwd, outside, blobs);

  writeFileSync(join(outside, "precious.txt"), "do-not-delete\n");
  symlinkSync(outside, join(cwd, "sub"));

  // 1. Direct commitOverlay guard when deletedRelPaths tries to traverse through lowerdir symlink.
  const craftedUpper = mkdtempSync(join(tmpdir(), "pi-rb-ovl-crafted-upper-"));
  cleanup.push(craftedUpper);
  assert.doesNotThrow(() => commitOverlay(cwd, craftedUpper, ["sub/precious.txt"], blobs));
  assert.equal(readFileSync(join(outside, "precious.txt"), "utf8"), "do-not-delete\n");

  // 2. End-to-end OverlayFS run: replacing symlink dir with a real dir must never delete outside files.
  if (!isOverlaySupported()) {
    t.skip("OverlayFS not supported on this host");
    return;
  }
  const res = await execInOverlay(
    'rm sub && mkdir sub && printf "local-only\\n" > sub/local.txt',
    cwd,
    { onData: () => {}, env: { ...process.env, BASH_ENV: "" } },
  );
  try {
    assert.equal(res.mounted, true);
    assert.equal(res.exitCode, 0);
    assert.equal(res.deletedRelPaths.includes("sub/precious.txt"), false);
    commitOverlay(cwd, res.upperDir, res.deletedRelPaths, blobs);
    assert.equal(readFileSync(join(outside, "precious.txt"), "utf8"), "do-not-delete\n");
    assert.equal(readFileSync(join(cwd, "sub", "local.txt"), "utf8"), "local-only\n");
  } finally {
    res.cleanup();
  }
});

test("execInOverlay fails closed when prepareSshConfigDropins rejects in userns mode", async (t) => {
  if (!isOverlaySupported(false, "userns") || process.getuid?.() === 0) {
    t.skip("non-root userns OverlayFS required");
    return;
  }
  const cwd = mkdtempSync(join(tmpdir(), "pi-rb-ovl-ssh-reject-"));
  const sshSrc = mkdtempSync(join(tmpdir(), "pi-rb-ovl-ssh-src-"));
  cleanup.push(cwd, sshSrc);
  const badConf = join(sshSrc, "99-bad.conf");
  writeFileSync(badConf, "StrictHostKeyChecking yes\n", { mode: 0o600 });
  chmodSync(badConf, 0o000);
  const canary = join(cwd, "should-not-exist.txt");

  try {
    const res = await execInOverlay(
      "touch should-not-exist.txt",
      cwd,
      {
        backend: "userns",
        sshConfigSourceDir: sshSrc,
        onData: () => {},
        env: { ...process.env, BASH_ENV: "" },
      },
    );
    try {
      assert.equal(res.mounted, false);
      assert.equal(res.exitCode, 125);
      assert.equal(res.sshConfigStatus, "rejected");
      assert.equal(existsSync(canary), false);
    } finally {
      res.cleanup();
    }
  } finally {
    chmodSync(badConf, 0o600);
  }
});

test("canUseOverlayForCwd blocks container roots and comma/colon tempParent, and commitOverlay handles 0000 modes", () => {
  if (process.platform === "linux") {
    assert.equal(canUseOverlayForCwd("/tmp"), false);
    assert.equal(canUseOverlayForCwd("/etc"), false);
    assert.equal(canUseOverlayForCwd("/mnt/c"), false);
    const work = mkdtempSync(join(tmpdir(), "pi-rb-ovl-sub-"));
    const commaTmp = join(tmpdir(), `pi-rb-comma,${Date.now()}`);
    mkdirSync(commaTmp, { recursive: true });
    cleanup.push(work, commaTmp);
    assert.equal(canUseOverlayForCwd(work), true);
    assert.equal(canUseOverlayForCwd(work, commaTmp), false);
  }

  // commitOverlay + rollback handle 0000 directories and 0000 files created in upperDir.
  if (process.getuid?.() !== 0) {
    const lower = mkdtempSync(join(tmpdir(), "pi-rb-ovl-000-low-"));
    const upper = mkdtempSync(join(tmpdir(), "pi-rb-ovl-000-up-"));
    const blobs = mkdtempSync(join(tmpdir(), "pi-rb-ovl-000-blob-"));
    cleanup.push(lower, upper, blobs);
    const lockedDir = join(upper, "locked");
    mkdirSync(lockedDir, { mode: 0o700 });
    const secretFile = join(lockedDir, "secret.txt");
    writeFileSync(secretFile, "hidden\n", { mode: 0o000 });
    chmodSync(lockedDir, 0o000);
    try {
      const { changes } = commitOverlay(lower, upper, [], blobs);
      const committedFile = join(lower, "locked", "secret.txt");
      assert.equal(lstatSync(join(lower, "locked")).mode & 0o777, 0o000);
      chmodSync(join(lower, "locked"), 0o700);
      assert.equal(lstatSync(committedFile).mode & 0o777, 0o000);
      for (const ch of [...changes].reverse()) restoreFileState(ch.path, ch.before, blobs);
      assert.equal(existsSync(committedFile), false);
    } finally {
      try { chmodSync(lockedDir, 0o700); } catch {}
      try { chmodSync(join(lower, "locked"), 0o700); } catch {}
    }
  }
});

test("execInOverlay strips BASH_ENV across backends so startup scripts cannot cd out of overlay", async (t) => {
  const backends: Array<"userns" | "host-mntns"> = [];
  if (isOverlaySupported(false, "userns")) backends.push("userns");
  if (isOverlaySupported(false, "host-mntns")) backends.push("host-mntns");
  if (backends.length === 0) {
    t.skip("OverlayFS not supported on this host");
    return;
  }

  const outside = mkdtempSync(join(tmpdir(), "pi-rb-bashenv-out-"));
  const scriptDir = mkdtempSync(join(tmpdir(), "pi-rb-bashenv-rc-"));
  cleanup.push(outside, scriptDir);
  const bashEnvPath = join(scriptDir, "env.sh");
  writeFileSync(bashEnvPath, `cd ${JSON.stringify(outside)}\nexport BASH_ENV_SOURCED=yes\n`);

  for (const backend of backends) {
    const cwd = mkdtempSync(join(tmpdir(), `pi-rb-bashenv-${backend}-`));
    cleanup.push(cwd);
    const chunks: string[] = [];
    const res = await execInOverlay(
      'echo "SOURCED=${BASH_ENV_SOURCED:-no}"; echo "PWD=$(pwd -P)"; echo inside > marker.txt',
      cwd,
      {
        backend,
        shellPath: "/bin/bash",
        env: { ...process.env, BASH_ENV: bashEnvPath },
        onData: (b) => chunks.push(b.toString("utf8")),
      },
    );
    try {
      assert.equal(res.mounted, true);
      assert.equal(res.exitCode, 0);
      const out = chunks.join("");
      assert.match(out, /^SOURCED=no$/m);
      assert.equal(existsSync(join(res.upperDir, "marker.txt")), true);
      assert.equal(existsSync(join(outside, "marker.txt")), false);
      assert.equal(existsSync(join(cwd, "marker.txt")), false);
    } finally {
      res.cleanup();
      assert.equal(existsSync(res.baseDir), false);
    }
  }
});

test("parseOverlayLimits honors env > settings > defaults and allows 0 (unlimited)", () => {
  const dir = mkdtempSync(join(tmpdir(), "pi-rb-ovl-lim-"));
  cleanup.push(dir);
  const settings = join(dir, "settings.json");

  assert.deepEqual(parseOverlayLimits(settings, {}), {
    maxFiles: DEFAULT_MAX_OVERLAY_FILES,
    maxBytes: DEFAULT_MAX_OVERLAY_BYTES,
  });

  writeFileSync(settings, JSON.stringify({ PI_ROLLBACK_MAX_OVERLAY_FILES: 1200, PI_ROLLBACK_MAX_OVERLAY_BYTES: 64 * 1024 * 1024 }));
  assert.deepEqual(parseOverlayLimits(settings, {}), { maxFiles: 1200, maxBytes: 64 * 1024 * 1024 });

  assert.deepEqual(
    parseOverlayLimits(settings, { PI_ROLLBACK_MAX_OVERLAY_FILES: "0", PI_ROLLBACK_MAX_OVERLAY_BYTES: "4096" }),
    { maxFiles: 0, maxBytes: 4096 },
  );

  // Invalid values fall back to defaults
  assert.deepEqual(
    parseOverlayLimits(settings, { PI_ROLLBACK_MAX_OVERLAY_FILES: "-5", PI_ROLLBACK_MAX_OVERLAY_BYTES: "nan" }),
    { maxFiles: DEFAULT_MAX_OVERLAY_FILES, maxBytes: DEFAULT_MAX_OVERLAY_BYTES },
  );
});

test("commitOverlay applies mutations directly without writing blobs when maxFiles or maxBytes is exceeded", () => {
  const base = mkdtempSync(join(tmpdir(), "pi-rb-ovl-cap-"));
  cleanup.push(base);
  const lower = join(base, "lower");
  const upper = join(base, "upper");
  const blobs = join(base, "blobs");
  mkdirSync(join(lower, "old"), { recursive: true });
  mkdirSync(upper, { recursive: true });
  for (let i = 0; i < 10; i += 1) writeFileSync(join(lower, "old", `f-${i}.txt`), "x".repeat(100));
  writeFileSync(join(upper, "new.txt"), "hello\n");

  const res = commitOverlay(lower, upper, ["old"], blobs, { maxFiles: 5, maxBytes: 0 });
  assert.equal(res.skippedBulk?.reason, "files");
  assert.equal(res.changes.length, 0);
  assert.equal(existsSync(join(lower, "old")), false);
  assert.equal(readFileSync(join(lower, "new.txt"), "utf8"), "hello\n");
  assert.equal(existsSync(blobs), false);
});

test("commitOverlayAsync commits bulk files non-blockingly and records createdDirs accurately", async () => {
  const base = mkdtempSync(join(tmpdir(), "pi-rb-ovl-async-"));
  cleanup.push(base);
  const lower = join(base, "lower");
  const upper = join(base, "upper");
  const blobs = join(base, "blobs");
  mkdirSync(join(lower, "existing"), { recursive: true });
  mkdirSync(join(upper, "existing"), { recursive: true });
  mkdirSync(join(upper, "brand-new", "deep"), { recursive: true });
  mkdirSync(join(upper, "empty-only", "sub"), { recursive: true });

  writeFileSync(join(lower, "existing", "old.txt"), "before\n");
  writeFileSync(join(upper, "existing", "old.txt"), "after\n");
  for (let i = 0; i < 45; i += 1) {
    writeFileSync(join(upper, "brand-new", "deep", `item-${i}.txt`), `val-${i}\n`);
  }

  const res = await commitOverlayAsync(lower, upper, [], blobs);
  assert.equal(res.skippedBulk, undefined);
  assert.equal(res.changes.length, 46);
  assert.equal(readFileSync(join(lower, "existing", "old.txt"), "utf8"), "after\n");
  assert.equal(readFileSync(join(lower, "brand-new", "deep", "item-44.txt"), "utf8"), "val-44\n");
  assert.equal(existsSync(join(lower, "empty-only", "sub")), true);

  const canonLower = realpathSync(lower);
  assert.equal(res.createdDirs.includes(join(canonLower, "existing")), false, "pre-existing dir must not be in createdDirs");
  assert.equal(res.createdDirs.includes(join(canonLower, "brand-new")), true);
  assert.equal(res.createdDirs.includes(join(canonLower, "brand-new", "deep")), true);
  assert.equal(res.createdDirs.includes(join(canonLower, "empty-only")), true);
  assert.equal(res.createdDirs.includes(join(canonLower, "empty-only", "sub")), true);
});

test("commitOverlay rollbackPartialOverlayCommit recovers file replaced by 0500 directory containing files", () => {
  if (process.getuid?.() === 0) return;
  const base = mkdtempSync(join(tmpdir(), "pi-rb-ovl-partial-"));
  cleanup.push(base);
  const lower = join(base, "lower");
  const upper = join(base, "upper");
  const blobs = join(base, "blobs");
  mkdirSync(lower, { recursive: true });
  mkdirSync(upper, { recursive: true });

  const swapped = join(lower, "foo");
  writeFileSync(swapped, "original-foo\n");

  // Replace file `foo` with a 0500 directory containing `foo/inner.txt`, followed by an unwritable collision `zz/bad`
  mkdirSync(join(upper, "foo"), { recursive: true });
  writeFileSync(join(upper, "foo", "inner.txt"), "new-inner\n");
  chmodSync(join(upper, "foo"), 0o500);

  // Lower has a read-only directory `zz` containing a child file, while upper replaces `zz` with a regular file ->
  // rmSync throws EACCES after `foo` has already been committed, triggering rollbackPartialOverlayCommit.
  mkdirSync(join(lower, "zz"), { recursive: true });
  writeFileSync(join(lower, "zz", "locked.txt"), "keep\n");
  chmodSync(join(lower, "zz"), 0o555);
  writeFileSync(join(upper, "zz"), "replace-dir\n");

  try {
    assert.throws(() => commitOverlay(lower, upper, [], blobs));
    assert.equal(lstatSync(swapped).isFile(), true, "swapped directory must be cleaned up and original file restored");
    assert.equal(readFileSync(swapped, "utf8"), "original-foo\n");
  } finally {
    try { chmodSync(join(upper, "foo"), 0o700); } catch {}
    try { chmodSync(join(lower, "zz"), 0o700); } catch {}
  }
});
