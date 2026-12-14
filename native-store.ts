import { createHash } from "node:crypto";
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import * as net from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { Worker } from "node:worker_threads";
import { ensureSeccompHelperBinary } from "./seccomp.js";

export interface NativeFileStateMissing { kind: "missing" }
export interface NativeFileStateSymlink { kind: "symlink"; target: string }
export interface NativeFileStateFile { kind: "file"; blob: string; mode: number }
export type NativeFileState = NativeFileStateMissing | NativeFileStateSymlink | NativeFileStateFile;

export interface CaptureBatchItem {
  path: string;
  ok: boolean;
  error?: string;
  state?: NativeFileState;
  dev?: number;
  ino?: number;
  size?: number;
  mtime_ms?: number;
  ctime_ms?: number;
}

export interface RestoreOpInput {
  path: string;
  kind: "missing" | "symlink" | "file";
  blob?: string;
  mode?: number;
  target?: string;
}

export interface RestoreResultItem {
  path: string;
  undo?: NativeFileState;
  dev?: number;
  ino?: number;
  size?: number;
  mtime_ms?: number;
  ctime_ms?: number;
}

export interface PreflightRestoreResponse {
  ok: boolean;
  error?: string;
  restored?: number;
  results?: RestoreResultItem[];
}

export interface WatchDrainResponse {
  ok: boolean;
  overflow: boolean;
  dirty: string[];
}

export interface GcCompactResponse {
  ok: boolean;
  removed_objs: number;
  removed_bytes: number;
  remaining_bytes: number;
  error?: string;
}

const DEFAULT_IDLE_SEC = 180;
const SYNC_SAB_BYTES = 8 * 1024 * 1024; // 8 MiB shared transfer buffer
const SYNC_CTRL_INTS = 4; // [0]=seq, [1]=status(0=idle,1=req,2=done,3=err), [2]=reqLen, [3]=respLen

let cachedBinary: string | undefined;

function getNativeBinary(): string {
  if (cachedBinary && existsSync(cachedBinary)) return cachedBinary;
  const built = ensureSeccompHelperBinary();
  if (!built.ok) {
    throw new Error(`Native helper unavailable: ${built.reason} (${built.detail})`);
  }
  cachedBinary = built.binaryPath;
  return cachedBinary;
}

export function daemonSocketPath(blobRoot: string): string {
  const hash = createHash("sha256").update(resolve(blobRoot)).digest("hex").slice(0, 16);
  const uid = process.getuid?.() ?? 0;
  return join(tmpdir(), `pi-rb-d-${uid}-${hash}.sock`);
}

function ensurePackDir(blobRoot: string): string {
  const resolved = resolve(blobRoot);
  mkdirSync(join(resolved, "packs"), { recursive: true, mode: 0o700 });
  return resolved;
}

/* -------------------- Async UDS Connection Pool -------------------- */

interface PendingFrame {
  resolve: (data: any) => void;
  reject: (err: Error) => void;
}

class UdsClient {
  private socket: net.Socket | undefined;
  private connecting: Promise<void> | undefined;
  private rxBuf: Buffer<ArrayBufferLike> = Buffer.alloc(0);
  private queue: PendingFrame[] = [];

  constructor(private readonly sockPath: string) {}

  private failAll(err: Error): void {
    const items = this.queue.splice(0);
    for (const item of items) item.reject(err);
    this.socket?.destroy();
    this.socket = undefined;
    this.rxBuf = Buffer.alloc(0);
  }

  private async ensureConnected(): Promise<net.Socket> {
    if (this.socket && !this.socket.destroyed) return this.socket;
    if (this.connecting) {
      await this.connecting;
      if (this.socket && !this.socket.destroyed) return this.socket;
    }
    this.connecting = new Promise<void>((resolveConn, rejectConn) => {
      const sock = net.createConnection(this.sockPath);
      const onErr = (err: Error) => {
        sock.destroy();
        rejectConn(err);
      };
      sock.once("error", onErr);
      sock.once("connect", () => {
        sock.removeListener("error", onErr);
        this.socket = sock;
        sock.on("data", (chunk: Buffer) => this.onData(chunk));
        sock.on("error", (err: Error) => this.failAll(err));
        sock.on("close", () => this.failAll(new Error("Daemon connection closed")));
        queueMicrotask(() => {
          if (this.socket === sock && this.queue.length === 0) sock.unref?.();
        });
        resolveConn();
      });
    });
    try {
      await this.connecting;
    } finally {
      this.connecting = undefined;
    }
    return this.socket!;
  }

  private onData(chunk: Buffer): void {
    this.rxBuf = this.rxBuf.length ? Buffer.concat([this.rxBuf, chunk]) : chunk;
    while (this.rxBuf.length >= 4) {
      const len = this.rxBuf.readUInt32LE(0);
      if (this.rxBuf.length < 4 + len) break;
      const payload = this.rxBuf.subarray(4, 4 + len).toString("utf8");
      this.rxBuf = this.rxBuf.subarray(4 + len);
      const pending = this.queue.shift();
      if (pending) {
        try {
          pending.resolve(JSON.parse(payload));
        } catch (err) {
          pending.reject(err instanceof Error ? err : new Error(String(err)));
        }
      }
    }
    if (this.queue.length === 0 && this.socket) {
      const s = this.socket;
      queueMicrotask(() => {
        if (this.socket === s && this.queue.length === 0) s.unref?.();
      });
    }
  }

  async send(req: unknown): Promise<any> {
    const sock = await this.ensureConnected();
    const jsonBuf = Buffer.from(JSON.stringify(req), "utf8");
    const hdr = Buffer.allocUnsafe(4);
    hdr.writeUInt32LE(jsonBuf.length, 0);
    return new Promise((resolveReq, rejectReq) => {
      sock.ref?.();
      this.queue.push({ resolve: resolveReq, reject: rejectReq });
      sock.write(Buffer.concat([hdr, jsonBuf]), (err) => {
        if (err) this.failAll(err);
      });
    });
  }

  close(): void {
    this.failAll(new Error("Client closed"));
  }
}

const clients = new Map<string, UdsClient>();
const spawnedDaemons = new Map<string, { sockPath: string; pid?: number }>();

async function ensureDaemonAsync(blobRoot: string): Promise<UdsClient> {
  const root = ensurePackDir(blobRoot);
  const sockPath = daemonSocketPath(root);
  let client = clients.get(root);
  if (client) {
    try {
      const pong = await client.send({ op: "ping" });
      if (pong?.ok) return client;
    } catch {
      client.close();
      clients.delete(root);
    }
  }

  // Try connecting to an already-running daemon first
  if (existsSync(sockPath)) {
    const existing = new UdsClient(sockPath);
    try {
      const pong = await existing.send({ op: "ping" });
      if (pong?.ok) {
        clients.set(root, existing);
        return existing;
      }
    } catch {
      existing.close();
    }
  }

  const bin = getNativeBinary();
  const child = spawn(
    bin,
    ["--daemon", "--blob-root", root, "--sock", sockPath, "--idle-sec", String(DEFAULT_IDLE_SEC)],
    { stdio: "ignore", detached: true },
  );
  child.unref();
  spawnedDaemons.set(root, { sockPath, pid: child.pid });

  const deadline = Date.now() + 3000;
  while (Date.now() < deadline) {
    if (existsSync(sockPath)) {
      const c = new UdsClient(sockPath);
      try {
        const pong = await c.send({ op: "ping" });
        if (pong?.ok) {
          clients.set(root, c);
          return c;
        }
      } catch {
        c.close();
      }
    }
    await new Promise((r) => setTimeout(r, 10));
  }
  throw new Error(`Timed out starting pi-rb-cow daemon for ${root}`);
}

export async function nativeRpcAsync<T = any>(blobRoot: string, req: Record<string, unknown>): Promise<T> {
  const client = await ensureDaemonAsync(blobRoot);
  try {
    return (await client.send(req)) as T;
  } catch {
    clients.delete(resolve(blobRoot));
    const retryClient = await ensureDaemonAsync(blobRoot);
    return (await retryClient.send(req)) as T;
  }
}

/* -------------------- Synchronous Worker UDS Bridge + CLI Fallback -------------------- */

const WORKER_SCRIPT = `
const { workerData } = require("node:worker_threads");
const net = require("node:net");
const { ctrl, buf } = workerData;
const ctrlArr = new Int32Array(ctrl);
const dataBuf = Buffer.from(buf);
const pool = new Map();

function sendOverSock(sockPath, payloadBuf) {
  return new Promise((resolve, reject) => {
    let sock = pool.get(sockPath);
    const run = (s) => {
      let rx = Buffer.alloc(0);
      const onData = (chunk) => {
        rx = rx.length ? Buffer.concat([rx, chunk]) : chunk;
        if (rx.length >= 4) {
          const len = rx.readUInt32LE(0);
          if (rx.length >= 4 + len) {
            cleanup();
            resolve(rx.subarray(4, 4 + len));
          }
        }
      };
      const onErr = (e) => {
        cleanup();
        pool.delete(sockPath);
        try { s.destroy(); } catch {}
        reject(e);
      };
      const cleanup = () => {
        s.off("data", onData);
        s.off("error", onErr);
        s.off("close", onErr);
      };
      s.on("data", onData);
      s.on("error", onErr);
      s.on("close", onErr);
      const hdr = Buffer.allocUnsafe(4);
      hdr.writeUInt32LE(payloadBuf.length, 0);
      s.write(Buffer.concat([hdr, payloadBuf]));
    };
    if (sock && !sock.destroyed) {
      run(sock);
      return;
    }
    sock = net.createConnection(sockPath);
    sock.once("error", (e) => reject(e));
    sock.once("connect", () => {
      pool.set(sockPath, sock);
      run(sock);
    });
  });
}

let lastSeq = 0;
(async function loop() {
  for (;;) {
    Atomics.wait(ctrlArr, 0, lastSeq);
    const curSeq = Atomics.load(ctrlArr, 0);
    if (curSeq === lastSeq) continue;
    lastSeq = curSeq;
    const status = Atomics.load(ctrlArr, 1);
    if (status === -1) break;
    if (status !== 1) continue;
    try {
      const reqLen = Atomics.load(ctrlArr, 2);
      const env = JSON.parse(dataBuf.subarray(0, reqLen).toString("utf8"));
      if (env.op === "__close") {
        const s = pool.get(env.sockPath);
        if (s) { pool.delete(env.sockPath); try { s.destroy(); } catch {} }
        const ok = Buffer.from('{"ok":true}', "utf8");
        ok.copy(dataBuf, 0);
        Atomics.store(ctrlArr, 3, ok.length);
        Atomics.store(ctrlArr, 1, 2);
        Atomics.notify(ctrlArr, 1);
        continue;
      }
      const respBuf = await sendOverSock(env.sockPath, Buffer.from(JSON.stringify(env.req), "utf8"));
      if (respBuf.length > dataBuf.length) {
        const err = Buffer.from(JSON.stringify({ ok: false, error: "__OVERSIZE__" }), "utf8");
        err.copy(dataBuf, 0);
        Atomics.store(ctrlArr, 3, err.length);
        Atomics.store(ctrlArr, 1, 2);
      } else {
        respBuf.copy(dataBuf, 0);
        Atomics.store(ctrlArr, 3, respBuf.length);
        Atomics.store(ctrlArr, 1, 2);
      }
    } catch (e) {
      const err = Buffer.from(JSON.stringify({ ok: false, error: String(e && e.message || e) }), "utf8");
      err.copy(dataBuf, 0);
      Atomics.store(ctrlArr, 3, err.length);
      Atomics.store(ctrlArr, 1, 3);
    }
    Atomics.notify(ctrlArr, 1);
  }
})();
`;

let syncBridge: {
  worker: Worker;
  ctrlArr: Int32Array;
  dataBuf: Buffer;
} | undefined;
let syncBridgeFailed = false;

function getSyncBridge() {
  if (syncBridgeFailed) return undefined;
  if (syncBridge) return syncBridge;
  try {
    const ctrl = new SharedArrayBuffer(SYNC_CTRL_INTS * 4);
    const buf = new SharedArrayBuffer(SYNC_SAB_BYTES);
    const worker = new Worker(WORKER_SCRIPT, {
      eval: true,
      workerData: { ctrl, buf },
    });
    worker.unref();
    worker.on("error", () => {
      syncBridge = undefined;
      syncBridgeFailed = true;
    });
    syncBridge = {
      worker,
      ctrlArr: new Int32Array(ctrl),
      dataBuf: Buffer.from(buf),
    };
    return syncBridge;
  } catch {
    syncBridgeFailed = true;
    return undefined;
  }
}

function packOpCliSync<T>(blobRoot: string, req: Record<string, unknown>): T {
  const root = ensurePackDir(blobRoot);
  const bin = getNativeBinary();
  const res = spawnSync(bin, ["--pack-op", "--blob-root", root], {
    input: JSON.stringify(req),
    encoding: "utf8",
    maxBuffer: 128 * 1024 * 1024,
  });
  if (res.error || res.status !== 0) {
    throw new Error(res.stderr?.trim() || res.error?.message || `pi-rb-cow --pack-op failed (${res.status})`);
  }
  return JSON.parse(res.stdout) as T;
}

function ensureDaemonSync(blobRoot: string): string {
  const root = ensurePackDir(blobRoot);
  const sockPath = daemonSocketPath(root);
  if (existsSync(sockPath)) return sockPath;
  const bin = getNativeBinary();
  const child = spawn(
    bin,
    ["--daemon", "--blob-root", root, "--sock", sockPath, "--idle-sec", String(DEFAULT_IDLE_SEC)],
    { stdio: "ignore", detached: true },
  );
  child.unref();
  spawnedDaemons.set(root, { sockPath, pid: child.pid });

  const sab = new Int32Array(new SharedArrayBuffer(4));
  const deadline = Date.now() + 2000;
  while (Date.now() < deadline) {
    if (existsSync(sockPath)) return sockPath;
    Atomics.wait(sab, 0, 0, 5);
  }
  return sockPath;
}

export function nativeRpcSync<T = any>(blobRoot: string, req: Record<string, unknown>): T {
  const root = ensurePackDir(blobRoot);
  const bridge = getSyncBridge();
  if (!bridge) return packOpCliSync<T>(root, req);

  const sockPath = ensureDaemonSync(root);
  for (let attempt = 0; attempt < 2; attempt += 1) {
    const envelope = Buffer.from(JSON.stringify({ sockPath, req }), "utf8");
    if (envelope.length > bridge.dataBuf.length - 64) {
      return packOpCliSync<T>(root, req);
    }
    envelope.copy(bridge.dataBuf, 0);
    Atomics.store(bridge.ctrlArr, 2, envelope.length);
    Atomics.store(bridge.ctrlArr, 1, 1);
    Atomics.add(bridge.ctrlArr, 0, 1);
    Atomics.notify(bridge.ctrlArr, 0);
    Atomics.wait(bridge.ctrlArr, 1, 1, 15_000);
    const status = Atomics.load(bridge.ctrlArr, 1);
    const rlen = Atomics.load(bridge.ctrlArr, 3);
    Atomics.store(bridge.ctrlArr, 1, 0);
    if (status === 2) {
      const parsed = JSON.parse(bridge.dataBuf.subarray(0, rlen).toString("utf8"));
      if (parsed?.error === "__OVERSIZE__") return packOpCliSync<T>(root, req);
      return parsed as T;
    }
    // Stale socket or daemon exited: remove stale sock file and respawn once
    if (attempt === 0) {
      try { rmSync(sockPath, { force: true }); } catch {}
      ensureDaemonSync(root);
      continue;
    }
  }
  return packOpCliSync<T>(root, req);
}

/* -------------------- High-Level Store APIs -------------------- */

export function packStoreBlobSync(blobRoot: string, content: Buffer): string {
  const res = nativeRpcSync<{ ok: boolean; digest?: string; error?: string }>(blobRoot, {
    op: "store_blob",
    data_b64: content.toString("base64"),
  });
  if (!res.ok || !res.digest) throw new Error(res.error ?? "store_blob failed");
  return res.digest;
}

export function packReadBlobSync(blobRoot: string, digest: string): Buffer {
  const res = nativeRpcSync<{ ok: boolean; data_b64?: string; error?: string }>(blobRoot, {
    op: "read_blob",
    digest,
  });
  if (!res.ok || res.data_b64 === undefined) throw new Error(res.error ?? `Corrupt rollback blob: ${digest}`);
  return Buffer.from(res.data_b64, "base64");
}

export function packVerifyBlobSync(blobRoot: string, digest: string): number {
  const res = nativeRpcSync<{ ok: boolean; bytes?: number; error?: string }>(blobRoot, {
    op: "verify_blob",
    digest,
  });
  if (!res.ok) throw new Error(res.error ?? `Corrupt rollback blob: ${digest}`);
  return res.bytes ?? 0;
}

export function packCaptureBatchSync(blobRoot: string, paths: string[], maxFileBytes = 0): CaptureBatchItem[] {
  const res = nativeRpcSync<{ ok: boolean; states?: CaptureBatchItem[]; error?: string }>(blobRoot, {
    op: "capture_batch",
    paths,
    max_file_bytes: maxFileBytes,
  });
  if (!res.ok || !res.states) throw new Error(res.error ?? "capture_batch failed");
  return res.states;
}

export function packPreflightAndRestoreSync(
  blobRoot: string,
  ops: RestoreOpInput[],
  captureUndo = true,
): PreflightRestoreResponse {
  return nativeRpcSync<PreflightRestoreResponse>(blobRoot, {
    op: "preflight_and_restore",
    ops,
    capture_undo: captureUndo,
  });
}

export function packGcCompactSync(
  blobRoot: string,
  liveDigests: string[],
  minWasteRatio = 0.3,
): GcCompactResponse {
  return nativeRpcSync<GcCompactResponse>(blobRoot, {
    op: "gc_compact",
    live_digests: liveDigests,
    min_waste_ratio: minWasteRatio,
  });
}

export async function packCaptureBatchAsync(blobRoot: string, paths: string[], maxFileBytes = 0): Promise<CaptureBatchItem[]> {
  if (paths.length === 0) return [];
  const res = await nativeRpcAsync<{ ok: boolean; states?: CaptureBatchItem[]; error?: string }>(blobRoot, {
    op: "capture_batch",
    paths,
    max_file_bytes: maxFileBytes,
  });
  if (!res.ok || !res.states) throw new Error(res.error ?? "capture_batch failed");
  return res.states;
}

export async function packPreflightAndRestoreAsync(
  blobRoot: string,
  ops: RestoreOpInput[],
  captureUndo = true,
): Promise<PreflightRestoreResponse> {
  if (ops.length === 0) return { ok: true, restored: 0, results: [] };
  return nativeRpcAsync<PreflightRestoreResponse>(blobRoot, {
    op: "preflight_and_restore",
    ops,
    capture_undo: captureUndo,
  });
}

export async function packWatchRegisterAsync(blobRoot: string, session: string, paths: string[]): Promise<void> {
  if (paths.length === 0) return;
  await nativeRpcAsync(blobRoot, { op: "watch_register", session, paths });
}

export async function packWatchDrainAsync(blobRoot: string, session: string): Promise<WatchDrainResponse> {
  return nativeRpcAsync<WatchDrainResponse>(blobRoot, { op: "watch_drain", session });
}

export async function packGcCompactAsync(
  blobRoot: string,
  liveDigests: string[],
  minWasteRatio = 0.3,
): Promise<GcCompactResponse> {
  return nativeRpcAsync<GcCompactResponse>(blobRoot, {
    op: "gc_compact",
    live_digests: liveDigests,
    min_waste_ratio: minWasteRatio,
  });
}

export function shutdownDaemonSync(blobRoot: string): void {
  const root = resolve(blobRoot);
  const client = clients.get(root);
  if (client) {
    client.close();
    clients.delete(root);
  }
  const sockPath = daemonSocketPath(root);
  if (existsSync(sockPath)) {
    try {
      nativeRpcSync(root, { op: "shutdown" });
    } catch {}
  }
  spawnedDaemons.delete(root);
}

export function shutdownAllDaemonsSync(): void {
  for (const root of [...clients.keys(), ...spawnedDaemons.keys()]) {
    shutdownDaemonSync(root);
  }
}

/* Re-export helper for tests that inspect pack index or file existence */
export function hasPackData(blobRoot: string): boolean {
  return existsSync(join(resolve(blobRoot), "packs", "index.log"));
}

export function readPackIndexDigestCount(blobRoot: string): number {
  const idxPath = join(resolve(blobRoot), "packs", "index.log");
  if (!existsSync(idxPath)) return 0;
  return Math.floor(readFileSync(idxPath).length / 64);
}
