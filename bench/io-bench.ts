import { execSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import rollbackExtension from "../index.js";
import { shutdownAllDaemonsSync } from "../native-store.js";
import { execWithSeccompCow, probeSeccompSupport } from "../seccomp.js";

interface BenchResult {
  name: string;
  durationMs: number;
  filesProcessed: number;
  filesPerSec: number;
  bytesProcessed: number;
  mbPerSec: number;
  storeBytes: number;
  gaps: number;
  extra?: Record<string, unknown>;
}

function dirSize(dir: string): number {
  if (!existsSync(dir)) return 0;
  let total = 0;
  const stack = [dir];
  while (stack.length) {
    const cur = stack.pop()!;
    for (const ent of readdirSync(cur, { withFileTypes: true })) {
      const p = join(cur, ent.name);
      if (ent.isDirectory()) stack.push(p);
      else if (ent.isFile()) total += statSync(p).size;
    }
  }
  return total;
}

function createHarness(cwd: string, layoutRoot: string, blobRoot: string) {
  const handlers: Record<string, (event: any, ctx: any) => Promise<any>> = {};
  const commands: Record<string, (args: string, ctx: any) => Promise<void>> = {};
  const entries: Array<{ id: string; type: string; customType?: string; data?: unknown; parentId?: string | null }> = [];
  let leaf: string | null = null;
  let next = 0;

  const branch = () => {
    if (!leaf) return [];
    const byId = new Map(entries.map((e) => [e.id, e]));
    const chain: typeof entries = [];
    let cur: string | null | undefined = leaf;
    while (cur) {
      const item = byId.get(cur);
      if (!item) break;
      chain.push(item);
      cur = item.parentId;
    }
    return chain.reverse();
  };

  const pi = {
    exec: async (cmd: string, args: string[], opts: { cwd?: string } = {}) => {
      try {
        const out = execSync([cmd, ...args].map((a) => JSON.stringify(a)).join(" "), { cwd: opts.cwd ?? cwd, encoding: "utf8" });
        return { code: 0, stdout: out, stderr: "" };
      } catch (err: any) {
        return { code: err?.status ?? 1, stdout: err?.stdout ?? "", stderr: err?.stderr ?? "" };
      }
    },
    events: { emit() {} },
    on(name: string, fn: any) { handlers[name] = fn; },
    registerCommand(name: string, opts: { handler: any }) { commands[name] = opts.handler; },
    registerTool() {},
    setLabel() {},
    appendEntry(customType: string, data: unknown) {
      const entry = { id: `e-${++next}`, type: "custom", customType, data, parentId: leaf };
      entries.push(entry);
      leaf = entry.id;
    },
    async sendUserMessage() {},
  } as unknown as ExtensionAPI;

  const pushUser = (text: string) => {
    const entry = { id: `u-${++next}`, type: "message", message: { role: "user", content: text }, parentId: leaf };
    entries.push(entry);
    leaf = entry.id;
  };

  const ctx = {
    cwd,
    hasUI: false,
    ui: {
      notify() {},
      setStatus() {},
      async select() { return undefined; },
      async input() { return undefined; },
      async confirm() { return true; },
    },
    sessionManager: {
      getLeafId: () => leaf,
      getSessionId: () => "bench-session",
      getSessionFile: () => undefined,
      getBranch: branch,
      getEntries: () => entries,
    },
    async waitForIdle() {},
    async navigateTree(target: string) {
      leaf = target;
      return { cancelled: false };
    },
  };

  rollbackExtension(pi, {
    normalLayoutRoot: layoutRoot,
    blobRoot,
    pruneSettingsPath: join(layoutRoot, "settings.json"),
    seccompBash: false,
    overlayBash: false,
    pruneEnv: { PI_ROLLBACK_PRUNE: "0" },
  });

  return { handlers, commands, ctx, pushUser };
}

async function bench1SmallFiles(probe: ReturnType<typeof probeSeccompSupport>): Promise<BenchResult[]> {
  const results: BenchResult[] = [];
  for (const count of [4000, 8000]) {
    const root = mkdtempSync(join(tmpdir(), `pi-rb-b1-${count}-`));
    const work = join(root, "work");
    const blobs = join(root, "blobs");
    mkdirSync(work, { recursive: true });
    mkdirSync(blobs, { recursive: true });
    try {
      // Pre-populate files cleanly
      for (let i = 0; i < count; i += 1) {
        const sub = join(work, `d${i % 32}`);
        if (i < 32) mkdirSync(sub, { recursive: true });
        writeFileSync(join(sub, `f_${i}.txt`), `initial-content-${i}-` + "x".repeat(4000));
      }

      const cmd = `python3 -c '
import os
root = ${JSON.stringify(work)}
for i in range(${count}):
    p = os.path.join(root, f"d{i % 32}", f"f_{i}.txt")
    tmp = p + ".tmp"
    with open(tmp, "wb") as f:
        f.write(b"modified-" + str(i).encode() + b"y" * 4000)
    os.replace(tmp, p)
'`;
      const t0 = performance.now();
      const res = await execWithSeccompCow(cmd, work, {
        onData: () => {},
        blobRoot: blobs,
        binaryPath: probe.binaryPath,
        mode: probe.mode,
        backend: probe.backend,
      });
      const durationMs = performance.now() - t0;
      const bytesProcessed = count * 4096;
      const storeBytes = dirSize(blobs);
      results.push({
        name: `bench1_seccomp_modify_${count}_x_4k`,
        durationMs,
        filesProcessed: res.changes.length,
        filesPerSec: (res.changes.length / durationMs) * 1000,
        bytesProcessed,
        mbPerSec: (bytesProcessed / (1024 * 1024)) / (durationMs / 1000),
        storeBytes,
        gaps: res.gaps.length,
        extra: { exitCode: res.exitCode, gapDetails: res.gaps.map((g) => g.reason) },
      });
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }
  return results;
}

async function bench2LargeFiles(probe: ReturnType<typeof probeSeccompSupport>): Promise<BenchResult> {
  const root = mkdtempSync(join(tmpdir(), "pi-rb-b2-"));
  const work = join(root, "work");
  const blobs = join(root, "blobs");
  mkdirSync(work, { recursive: true });
  mkdirSync(blobs, { recursive: true });
  try {
    const fileSize = 64 * 1024 * 1024;
    const chunk = Buffer.alloc(1024 * 1024, 0x41);
    for (let f = 0; f < 3; f += 1) {
      const p = join(work, `big_${f}.bin`);
      const parts: Buffer[] = [];
      for (let m = 0; m < 64; m += 1) parts.push(chunk);
      writeFileSync(p, Buffer.concat(parts));
    }

    const cmd = `python3 -c '
import os
root = ${JSON.stringify(work)}
patch = b"Z" * (1024 * 1024)
for f in range(3):
    p = os.path.join(root, f"big_{f}.bin")
    with open(p, "r+b") as fp:
        fp.seek(16 * 1024 * 1024 + f * 4096)
        fp.write(patch)
'`;
    const t0 = performance.now();
    const res = await execWithSeccompCow(cmd, work, {
      onData: () => {},
      blobRoot: blobs,
      binaryPath: probe.binaryPath,
      mode: probe.mode,
      backend: probe.backend,
    });
    const durationMs = performance.now() - t0;
    const bytesProcessed = 3 * fileSize;
    return {
      name: "bench2_seccomp_3x64M_1M_patch",
      durationMs,
      filesProcessed: res.changes.length,
      filesPerSec: (res.changes.length / durationMs) * 1000,
      bytesProcessed,
      mbPerSec: (bytesProcessed / (1024 * 1024)) / (durationMs / 1000),
      storeBytes: dirSize(blobs),
      gaps: res.gaps.length,
      extra: { exitCode: res.exitCode, gapDetails: res.gaps.map((g) => `${g.reason}:${g.detail}`) },
    };
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

async function bench3And4ExtensionHooks(): Promise<BenchResult[]> {
  const count = 2000;
  const root = mkdtempSync(join(tmpdir(), "pi-rb-b34-"));
  const work = join(root, "work");
  const layout = join(root, "layout");
  const blobs = join(layout, "blobs");
  mkdirSync(work, { recursive: true });
  mkdirSync(blobs, { recursive: true });

  try {
    const h = createHarness(work, layout, blobs);
    await h.handlers.session_start?.({}, h.ctx);
    h.pushUser("bulk edit");
    await h.handlers.agent_start?.({}, h.ctx);
    await h.handlers.turn_start?.({ turnIndex: 0 }, h.ctx);

    for (let i = 0; i < count; i += 1) {
      const p = join(work, `d${i % 20}`, `file_${i}.ts`);
      if (i < 20) mkdirSync(join(work, `d${i % 20}`), { recursive: true });
      writeFileSync(p, `export const v${i} = "before-${"a".repeat(2048)}";\n`);
      await h.handlers.tool_call?.({ toolName: "write", input: { path: p } }, h.ctx);
      writeFileSync(p, `export const v${i} = "after-${"b".repeat(2048)}";\n`);
    }
    await h.handlers.turn_end?.({}, h.ctx);
    await h.handlers.agent_settled?.({}, h.ctx);

    // Bench 4a: turn_start with 0 external changes (after > 2s racy window wait)
    await new Promise((r) => setTimeout(r, 2100));
    const t4a = performance.now();
    await h.handlers.turn_start?.({ turnIndex: 1 }, h.ctx);
    const d4a = performance.now() - t4a;
    await h.handlers.turn_end?.({}, h.ctx);

    // Bench 4b: turn_start with 5 external changes
    for (let i = 0; i < 5; i += 1) {
      writeFileSync(join(work, `d${i}`, `file_${i}.ts`), `export const ext = ${Date.now()}_${i};\n`);
    }
    const t4b = performance.now();
    await h.handlers.turn_start?.({ turnIndex: 2 }, h.ctx);
    const d4b = performance.now() - t4b;
    await h.handlers.turn_end?.({}, h.ctx);

    // Bench 3a: Rollback to first turn start
    const tRb = performance.now();
    await h.commands.rollback?.("rollback-before-1-0", h.ctx);
    const dRb = performance.now() - tRb;

    // Bench 3b: Redo
    const tRedo = performance.now();
    await h.commands.redo?.("", h.ctx);
    const dRedo = performance.now() - tRedo;

    const bytes = count * 2048;
    const storeBytes = dirSize(layout);
    return [
      {
        name: `bench3a_rollback_${count}_files`,
        durationMs: dRb,
        filesProcessed: count,
        filesPerSec: (count / dRb) * 1000,
        bytesProcessed: bytes,
        mbPerSec: (bytes / (1024 * 1024)) / (dRb / 1000),
        storeBytes,
        gaps: 0,
      },
      {
        name: `bench3b_redo_${count}_files`,
        durationMs: dRedo,
        filesProcessed: count,
        filesPerSec: (count / dRedo) * 1000,
        bytesProcessed: bytes,
        mbPerSec: (bytes / (1024 * 1024)) / (dRedo / 1000),
        storeBytes,
        gaps: 0,
      },
      {
        name: `bench4a_turn_reconcile_${count}_0_dirty`,
        durationMs: d4a,
        filesProcessed: count,
        filesPerSec: (count / d4a) * 1000,
        bytesProcessed: 0,
        mbPerSec: 0,
        storeBytes,
        gaps: 0,
      },
      {
        name: `bench4b_turn_reconcile_${count}_5_dirty`,
        durationMs: d4b,
        filesProcessed: count,
        filesPerSec: (count / d4b) * 1000,
        bytesProcessed: 5 * 2048,
        mbPerSec: 0,
        storeBytes,
        gaps: 0,
      },
    ];
  } finally {
    await Promise.resolve();
    shutdownAllDaemonsSync();
    rmSync(root, { recursive: true, force: true });
  }
}

async function main() {
  const args = process.argv.slice(2);
  const saveIdx = args.indexOf("--save");
  const compareIdx = args.indexOf("--compare");
  const savePath = saveIdx >= 0 ? args[saveIdx + 1] : undefined;
  const comparePath = compareIdx >= 0 ? args[compareIdx + 1] : undefined;

  const probe = probeSeccompSupport(true);
  if (!probe.supported) {
    console.error("seccomp-cow unavailable:", probe);
    process.exit(1);
  }
  console.log(`Host seccomp probe: mode=${probe.mode} backend=${probe.backend}`);

  const results: BenchResult[] = [];
  results.push(...await bench1SmallFiles(probe));
  results.push(await bench2LargeFiles(probe));
  results.push(...await bench3And4ExtensionHooks());

  let baseline: Record<string, BenchResult> | undefined;
  if (comparePath && existsSync(comparePath)) {
    const raw = JSON.parse(readFileSync(comparePath, "utf8")) as BenchResult[];
    baseline = Object.fromEntries(raw.map((r) => [r.name, r]));
  }

  console.log("\n=== pi-rollback I/O Benchmark ===");
  for (const r of results) {
    const base = baseline?.[r.name];
    const speedup = base ? ` (${(base.durationMs / r.durationMs).toFixed(2)}x vs baseline ${base.durationMs.toFixed(1)}ms)` : "";
    console.log(
      `${r.name.padEnd(38)} | ${r.durationMs.toFixed(1).padStart(8)} ms | ` +
      `files=${String(r.filesProcessed).padStart(5)} (${r.filesPerSec.toFixed(0).padStart(6)}/s) | ` +
      `store=${(r.storeBytes / (1024 * 1024)).toFixed(2).padStart(7)} MiB | gaps=${r.gaps}${speedup}`,
    );
    if (r.extra?.gapDetails && (r.extra.gapDetails as string[]).length > 0) {
      console.log(`   gaps: ${(r.extra.gapDetails as string[]).join(", ")}`);
    }
  }

  if (savePath) {
    writeFileSync(savePath, JSON.stringify(results, null, 2));
    console.log(`\nSaved baseline to ${savePath}`);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
