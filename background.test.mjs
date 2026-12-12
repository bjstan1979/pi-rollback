// Run with PI_BACKGROUND_TASKS_DIR pointing to the adapter package.
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";

const packages = process.env.PI_BACKGROUND_TASKS_DIR;
const runtime = process.env.PI_RUNTIME_DIR
  ? join(process.env.PI_RUNTIME_DIR, "dist")
  : dirname(fileURLToPath(import.meta.resolve("@earendil-works/pi-coding-agent")));
const { createExtensionRuntime, loadExtensions } = await import(join(runtime, "core/extensions/loader.js"));
const { createEventBus } = await import(join(runtime, "core/event-bus.js"));
const rollback = process.env.PI_ROLLBACK_PACKAGE_DIR ?? dirname(fileURLToPath(import.meta.url));

async function until(predicate) {
  for (let i = 0; i < 150; i++) {
    if (predicate()) return;
    await delay(40);
  }
  assert.fail("Background condition did not become true");
}

async function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "pi-rb-integration-"));
  const env = {
    PI_BETTER_BACKGROUND_TASKS_DIR: join(dir, "tasks"),
    PI_CODING_AGENT_DIR: join(dir, "agent"),
    PI_ROLLBACK_PRUNE: "0",
  };
  const old = new Map(Object.keys(env).map((key) => [key, process.env[key]]));
  Object.assign(process.env, env);
  const entries = [{ type: "message", id: "root", message: { role: "user", content: [] } }];
  let branch = entries.slice();
  const rt = createExtensionRuntime();
  rt.setLabel = () => {};
  rt.appendEntry = (customType, data) => {
    const entry = { type: "custom", customType, data, id: String(entries.length), parent: branch.at(-1).id };
    branch.push(entry);
    entries.push(entry);
  };
  const ctx = {
    cwd: dir, hasUI: false, mode: "print", isIdle: () => true, waitForIdle: async () => {},
    ui: { setWidget() {}, setStatus() {} },
    sessionManager: {
      getSessionId: () => "background-test", getLeafId: () => branch.at(-1).id,
      getBranch: () => branch.slice(), getEntries: () => entries, getSessionFile: () => undefined,
    },
    navigateTree: async (id) => {
      branch = [];
      while (id) {
        const entry = entries.find((e) => e.id === id);
        branch.unshift(entry);
        id = entry.parent;
      }
      return { cancelled: false };
    },
  };
  let extensions = [];
  const emit = async (name, event = {}) => {
    for (const ext of extensions) {
      for (const handler of ext.handlers.get(name) ?? []) {
        const res = await handler(event, ctx);
        if (res?.block) throw new Error(res.reason);
      }
    }
  };
  const reload = async () => {
    await emit("session_shutdown", { reason: "reload" });
    const loaded = await loadExtensions([resolve(packages, "src/index.ts"), join(rollback, "index.ts")], dir, createEventBus(), rt);
    assert.deepEqual(loaded.errors, []);
    extensions = loaded.extensions;
    await emit("session_start", { reason: "resume" });
  };
  const tool = async (toolName, input) => {
    await emit("tool_call", { toolName, input });
    const def = extensions.find((e) => e.tools.has(toolName)).tools.get(toolName).definition;
    const result = await def.execute("test", input, undefined, undefined, ctx);
    return result.content.map((c) => c.text).join("\n");
  };
  const cmd = async (name, args = "") => extensions[1].commands.get(name).handler(args, ctx);
  const spawn = async (command, standalone = false) => {
    const text = await tool(standalone ? "bg_task_spawn" : "bg_task", { action: "spawn", command, callback: false });
    assert.match(text, /pi-rollback/);
    return text.match(/bg_[a-z0-9_]+/)[0];
  };
  const status = (id) => JSON.parse(readFileSync(join(dir, "tasks/tasks", id, "meta.json"))).status;
  const read = (file) => existsSync(join(dir, file)) ? readFileSync(join(dir, file), "utf8").trim() : undefined;
  const write = (file, text) => writeFileSync(join(dir, file), text);
  const result = () => entries.findLast((e) => e.customType === "pi-rollback-result")?.data;
  t.after(async () => {
    await emit("session_shutdown", { reason: "quit" });
    for (const [key, value] of old) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    rmSync(dir, { force: true, recursive: true });
  });
  await reload();
  await cmd("checkpoint", "start");
  return { dir, read, write, spawn, status, cmd, tool, emit, reload, entries, result };
}

const integration = (name, fn) => test(name, { skip: !packages || process.platform !== "linux" }, fn);

integration("foreground and delayed background edits roll back and redo together", async (t) => {
  const h = await fixture(t);
  h.write("fg", "old");
  h.write("bg", "old");
  await h.tool("bash", { command: "echo changed > fg; touch from-fg" });
  const id = await h.spawn("sleep 0.3; echo changed > bg; mkdir out; touch out/added");
  await h.emit("turn_end", { turnIndex: 0 });
  await until(() => h.status(id) === "succeeded");
  await h.cmd("rollback", "start");
  assert.equal(h.result().ok, true, h.result().error);
  assert.deepEqual(["fg", "bg", "from-fg", "out/added"].map(h.read), ["old", "old", undefined, undefined]);
  assert.equal(existsSync(join(h.dir, "out")), false);
  await h.cmd("redo");
  assert.deepEqual(["fg", "bg", "from-fg", "out/added"].map(h.read), ["changed", "changed", "", ""]);
});

integration("live snapshots survive reload and rollback stops the writer before restoring a mid-task checkpoint", async (t) => {
  const h = await fixture(t);
  const id = await h.spawn("trap '' TERM; echo one > a; for i in {1..120}; do test -e go && break; sleep .05; done; echo two > a; sleep 12", true);
  await until(() => h.read("a") === "one");
  await h.cmd("checkpoint", "middle");
  h.write("go", "");
  await until(() => h.read("a") === "two");
  await h.reload();
  await h.cmd("rollback", "middle");
  assert.equal(h.result().ok, true, h.result().error);
  assert.equal(h.status(id), "cancelled");
  assert.equal(h.read("a"), "one");
  await h.cmd("redo");
  assert.equal(h.read("a"), "two");
  await h.cmd("rollback", "start");
  assert.equal(h.read("a"), undefined);
});

integration("watch polls preserve shell:false argv and rollback repeated writes", async (t) => {
  const h = await fixture(t);
  const text = await h.tool("bg_task_watch", {
    argv: ["/bin/bash", "-c", "if test -e count; then echo two > count; echo ready; else echo one > count; fi"],
    shell: false, callback: false, interval_seconds: 1, timeout_seconds: 6,
    success_when: { type: "stdout_contains", value: "ready" },
  });
  const id = text.match(/bg_[a-z0-9_]+/)[0];
  await until(() => h.status(id) === "succeeded");
  assert.equal(h.read("count"), "two");
  await h.cmd("rollback", "start");
  assert.equal(h.result().ok, true, h.result().error);
  assert.equal(h.read("count"), undefined);
});

integration("corrupt background journal cannot produce successful partial rollback", async (t) => {
  const h = await fixture(t);
  const id = await h.spawn("echo changed > protected");
  await until(() => h.status(id) === "succeeded");
  const { owner, token } = h.entries.find((e) => e.customType === "pi-rollback-background").data;
  h.write(join("agent/rollback-snapshots/sessions", owner, "background", token, "0.jsonl"), "truncated");
  await h.cmd("rollback", "start");
  assert.equal(h.result().ok, false);
  assert.match(h.result().error, /Background rollback incomplete/);
  assert.equal(h.read("protected"), "changed");
  await h.cmd("checkpoint", "later");
  await h.cmd("rollback", "start");
  assert.equal(h.result().ok, false);
  await h.tool("bash", { command: "echo later > later" });
  await h.cmd("rollback", "later");
  assert.equal(h.result().ok, true);
  assert.equal(h.read("later"), undefined);
});

integration("concurrent writers roll back independently and a failed command keeps its pre-image", async (t) => {
  const h = await fixture(t);
  h.write("source", "keep");
  const a = await h.spawn("sleep .3; echo a > a");
  const b = await h.spawn("rm source; echo b > b; exit 3");
  await until(() => h.status(a) === "succeeded" && h.status(b) === "failed");
  await h.cmd("rollback", "start");
  assert.equal(h.result().ok, true, h.result().error);
  assert.deepEqual(["a", "b", "source"].map(h.read), [undefined, undefined, "keep"]);
});

integration("overlapping conflicting writers are reported without overwriting the live file", async (t) => {
  const h = await fixture(t);
  const a = await h.spawn("echo first > shared; sleep 1");
  await until(() => h.read("shared") === "first");
  const b = await h.spawn("echo second > shared");
  await until(() => h.status(a) === "succeeded" && h.status(b) === "succeeded");
  await h.cmd("rollback", "start");
  assert.equal(h.result().ok, false);
  assert.match(h.result().error, /Conflicting background writes/);
  assert.equal(h.read("shared"), "second");
});

integration("a long background task survives the Bash drain and remains reversible", async (t) => {
  const h = await fixture(t);
  const id = await h.spawn("sleep 3.5; echo finished > long");
  await h.emit("turn_end", { turnIndex: 0 });
  await h.tool("bash", { command: "echo foreground > fg" });
  assert.equal(h.status(id), "running");
  await until(() => h.status(id) === "succeeded");
  assert.equal(h.read("long"), "finished");
  await h.cmd("rollback", "start");
  assert.equal(h.result().ok, true, h.result().error);
  assert.deepEqual(["long", "fg"].map(h.read), [undefined, undefined]);
});
