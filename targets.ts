import {
  AUTO_TURN_LABEL,
  CHECKPOINT_TYPE,
  GENERATED_LABEL,
  MUTATION_TYPE,
  REDO_TYPE,
  RESULT_TYPE,
  RUN_START_LABEL,
  STATE_TYPE,
  TURN_END_LABEL,
  VERSION,
  isRunStartLabel,
  type ActiveRedo,
  type BranchContext,
  type Checkpoint,
  type CheckpointContext,
  type Mutation,
  type RedoRecord,
  type ResolvedCheckpoint,
  type RestoreOption,
  type RollbackArgs,
  type RollbackResult,
  type RollbackStateRecord,
  type SessionEntry,
} from "./types.js";

export function activeEntries(ctx: BranchContext): SessionEntry[] {
  return ctx.sessionManager.getBranch() as SessionEntry[];
}

function dataEntries<T>(ctx: BranchContext, customType: string): T[] {
  return activeEntries(ctx)
    .filter((entry) => entry.type === "custom" && entry.customType === customType)
    .map((entry) => entry.data as T);
}

export function mutations(ctx: BranchContext): Mutation[] {
  const result: Mutation[] = [];
  let prevSeq = -Infinity;
  let sorted = true;
  for (const entry of activeEntries(ctx)) {
    if (entry.type !== "custom" || entry.customType !== MUTATION_TYPE) continue;
    const item = entry.data as Partial<Mutation> | undefined;
    if (item?.version !== VERSION || (item.kind !== "file" && item.kind !== "root")) continue;
    const mutation = item as Mutation;
    if (mutation.seq < prevSeq) sorted = false;
    prevSeq = mutation.seq;
    result.push(mutation);
  }
  return sorted ? result : result.sort((a, b) => a.seq - b.seq);
}

/** Return checkpoints in causal session-branch order (immune to wall-clock skew). */
export function checkpoints(ctx: BranchContext): Checkpoint[] {
  return dataEntries<Checkpoint>(ctx, CHECKPOINT_TYPE)
    .filter((item) => item?.version === VERSION);
}

/** Checkpoints paired with the branch entry that stores them (navigation target). */
export function resolvedCheckpoints(ctx: BranchContext): ResolvedCheckpoint[] {
  return activeEntries(ctx)
    .filter((entry) => entry.type === "custom" && entry.customType === CHECKPOINT_TYPE)
    .filter((entry) => (entry.data as Partial<Checkpoint> | undefined)?.version === VERSION)
    .map((entry) => ({ ...(entry.data as Checkpoint), resolvedEntryId: entry.id }));
}

export function activeRedo(ctx: BranchContext): ActiveRedo | undefined {
  const entry = activeEntries(ctx).findLast((item) =>
    item.type === "custom"
    && item.customType === REDO_TYPE
    && (item.data as RedoRecord | undefined)?.version === 1
  );
  return entry ? { entryId: entry.id, data: entry.data as RedoRecord } : undefined;
}

export function rollbackEnabledState(ctx: BranchContext): boolean {
  const entries = activeEntries(ctx);
  for (let i = entries.length - 1; i >= 0; i -= 1) {
    const item = entries[i];
    if (item?.type !== "custom" || item.customType !== STATE_TYPE) continue;
    const data = item.data as Partial<RollbackStateRecord> | undefined;
    if (data?.version === 1 && typeof data.enabled === "boolean") return data.enabled;
  }
  return true;
}

export type RollbackControlCommand = "disable" | "enable" | "status" | "help";

/** Match bare control subcommands (/rollback disable|off|enable|on|status|help); `label:<name>` bypasses this. */
export function parseRollbackControlCommand(raw: string): RollbackControlCommand | undefined {
  const input = raw.trim().toLowerCase();
  if (input === "disable" || input === "off") return "disable";
  if (input === "enable" || input === "on") return "enable";
  if (input === "status") return "status";
  if (input === "help" || input === "?") return "help";
  return undefined;
}

export type RollbackPickerFilter = "default" | "messages" | "checkpoints" | "steps";

export interface RollbackPickerRequest {
  filter: RollbackPickerFilter;
  continuePrompt?: string;
}

/**
 * Match interactive picker invocations:
 * - bare `/rollback` (or `/rollback -- <prompt>`) -> default picker
 * - `/rollback run` / `runs` / `msg` / `messages` -> message picker (like Pi /tree user-only)
 * - `/rollback turn` / `turns` / `step` / `steps` -> step/turn picker
 * - `/rollback checkpoint` / `checkpoints` / `label` / `labels` -> named checkpoint picker
 * Use `label:<name>` to bypass this for a checkpoint literally named e.g. `run`.
 */
export function parseRollbackPickerRequest(raw: string): RollbackPickerRequest | undefined {
  const input = raw.trim();
  if (!input) return { filter: "default" };
  let target = input;
  let continuePrompt: string | undefined;
  const delimiter = input.match(/(?:^|\s+)--(?:\s+|$)/);
  if (delimiter && delimiter.index !== undefined) {
    target = input.slice(0, delimiter.index).trim();
    const rest = input.slice(delimiter.index + delimiter[0].length).trim();
    if (!rest) return undefined; // Let parseRollbackArgs report Missing continuation prompt
    continuePrompt = rest;
  }
  const key = target.toLowerCase();
  let filter: RollbackPickerFilter | undefined;
  if (key === "") filter = "default";
  else if (key === "run" || key === "runs" || key === "msg" || key === "msgs" || key === "message" || key === "messages") filter = "messages";
  else if (key === "turn" || key === "turns" || key === "step" || key === "steps") filter = "steps";
  else if (key === "checkpoint" || key === "checkpoints" || key === "label" || key === "labels") filter = "checkpoints";
  if (!filter) return undefined;
  return continuePrompt !== undefined ? { filter, continuePrompt } : { filter };
}

export function currentSeq(ctx: BranchContext): number {
  let max = 0;
  for (const entry of activeEntries(ctx)) {
    if (entry.type !== "custom" || entry.customType !== MUTATION_TYPE) continue;
    const item = entry.data as Partial<Mutation> | undefined;
    if (
      item?.version === VERSION
      && (item.kind === "file" || item.kind === "root")
      && typeof item.seq === "number"
      && item.seq > max
    ) {
      max = item.seq;
    }
  }
  return max;
}

export function latestRollbackResult(entries: readonly SessionEntry[]): { entryId: string; data: RollbackResult } | undefined {
  return entries.reduce<{ entryId: string; data: RollbackResult } | undefined>((latest, entry) => {
    if (entry.type !== "custom" || entry.customType !== RESULT_TYPE) return latest;
    const data = entry.data as RollbackResult | undefined;
    return data?.version === 1 ? { entryId: entry.id, data } : latest;
  }, undefined);
}

const MUTATION_TOOL_NAMES = new Set(["write", "edit", "ts_morph"]);

/** Walk back from a tool result to the assistant call that produced it. */
function findToolCall(
  entries: readonly SessionEntry[],
  resultIndex: number,
  toolCallId: string | undefined,
  toolName: string | undefined,
): { name: string; args: Record<string, unknown> } | undefined {
  for (let index = resultIndex - 1; index >= 0; index -= 1) {
    const message = entries[index]?.message;
    if (!message || message.role !== "assistant") continue;
    const content = Array.isArray(message.content) ? message.content : [];
    for (const block of content) {
      if (!block || typeof block !== "object") continue;
      const call = block as { type?: string; id?: string; name?: string; arguments?: unknown };
      if (call.type !== "toolCall" && call.type !== "tool_call") continue;
      const matches = toolCallId ? call.id === toolCallId : (!toolName || call.name === toolName);
      if (!matches) continue;
      return { name: call.name ?? toolName ?? "tool", args: (call.arguments ?? {}) as Record<string, unknown> };
    }
  }
  return undefined;
}

function toolResultFailed(message: NonNullable<SessionEntry["message"]>): boolean {
  return Boolean(message.isError || message.is_error || message.details?.isError || message.details?.error);
}

/**
 * Detect repeated failed file mutations: two consecutive failed attempts on the
 * same path (a successful mutation resets that path's streak). Used to nudge the
 * model toward a precise edit or rollback instead of stacking another patch.
 */
export function fileEditFailureStreak(
  entries: readonly SessionEntry[],
  window = 24,
): { path: string; failures: number } | undefined {
  const streaks = new Map<string, number>();
  // A success settles that target: older failures belong to a previous episode
  // and must not resurface on the next scan.
  const settled = new Set<string>();
  let inspected = 0;
  for (let index = entries.length - 1; index >= 0 && inspected < window; index -= 1) {
    const message = entries[index]?.message;
    if (!message || (message.role !== "toolResult" && message.role !== "tool_result")) continue;
    const toolName = message.toolName ?? message.tool_name;
    if (!toolName || !MUTATION_TOOL_NAMES.has(toolName)) continue;
    const call = findToolCall(entries, index, message.toolCallId, toolName);
    const target = typeof call?.args.path === "string"
      ? call.args.path
      : typeof call?.args.filePath === "string"
        ? call.args.filePath
        : toolName;
    inspected += 1;
    if (!toolResultFailed(message)) {
      streaks.delete(target);
      settled.add(target);
      continue;
    }
    if (settled.has(target)) continue;
    const failures = (streaks.get(target) ?? 0) + 1;
    streaks.set(target, failures);
    if (failures >= 2) return { path: target, failures };
  }
  return undefined;
}

function humanTarget(value: string): Pick<RollbackArgs, "count" | "targetEntryId" | "targetLabel" | "runCount" | "turnCount" | "labelQuery"> {
  const input = value.trim();
  if (!input) return { count: 1 };
  if (/^\d+$/.test(input)) return { count: Number(input) };
  if (input.startsWith("entry:")) {
    const targetEntryId = input.slice("entry:".length).trim();
    if (!targetEntryId) throw new Error("Missing entry id after entry:");
    return { targetEntryId };
  }
  const lastMatch = /^last(?:\s+(\d+))?$/i.exec(input);
  if (lastMatch) return { runCount: lastMatch[1] ? Number(lastMatch[1]) : 1 };
  const runMatch = /^runs?\s+(\d+)$/i.exec(input);
  if (runMatch) return { runCount: Number(runMatch[1]) };
  const turnMatch = /^(?:turns?|steps?)\s+(\d+)$/i.exec(input);
  if (turnMatch) return { turnCount: Number(turnMatch[1]) };
  // Free-form label, spaces allowed. Use the explicit `label:` prefix only to
  // disambiguate a label that itself looks like another target form.
  const targetLabel = input.startsWith("label:") ? input.slice("label:".length).trim() : input;
  if (!targetLabel) throw new Error("Missing rollback target");
  return { labelQuery: targetLabel };
}

/** Resolve a free-form label query to an exact active checkpoint label. */
export function resolveLabelQuery(all: Checkpoint[], query: string): string {
  const trimmed = query.trim();
  if (!trimmed) throw new Error("Missing rollback target");
  const exact = all.findLast((checkpoint) => checkpoint.label === trimmed);
  if (exact) return exact.label;
  const lower = trimmed.toLowerCase();
  const caseInsensitive = all.findLast((checkpoint) => checkpoint.label.toLowerCase() === lower);
  if (caseInsensitive) return caseInsensitive.label;
  const matches = [...new Set(all.filter((checkpoint) => checkpoint.label.toLowerCase().includes(lower)).map((checkpoint) => checkpoint.label))];
  if (matches.length === 1) return matches[0]!;
  if (matches.length > 1) throw new Error(`Ambiguous checkpoint "${trimmed}" — candidates: ${matches.slice(-5).join(", ")}`);
  throw new Error(`No checkpoint matching "${trimmed}". Run /checkpoints to list available checkpoints.`);
}

export function relativeTime(from: number, now = Date.now()): string {
  const seconds = Math.max(0, Math.round((now - from) / 1000));
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}

export function compactTimestamp(now = new Date()): string {
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
}

export function describeCheckpoint(checkpoint: Checkpoint): string {
  const turn = /^rollback-(before|after)-(\d+)-(\d+)$/.exec(checkpoint.label);
  if (turn) return `run ${turn[2]} turn ${turn[3]} ${turn[1] === "before" ? "start" : "end"} · auto`;
  if (checkpoint.label.startsWith("auto-before-destructive")) return "before destructive command · auto";
  return checkpoint.label;
}

export { GENERATED_LABEL, TURN_END_LABEL };

function firstUserText(entry: SessionEntry): string {
  const message = entry.message;
  if (!message || message.role !== "user") return "";
  const content = Array.isArray(message.content) ? message.content : [];
  for (const block of content) {
    if (block && typeof block === "object" && (block as { type?: string }).type === "text") {
      const text = String((block as { text?: unknown }).text ?? "").trim();
      if (text) return text;
    }
  }
  return "";
}

function snippet(text: string, max = 48): string {
  const collapsed = text.replaceAll(/\s+/g, " ").trim();
  return collapsed.length > max ? `${collapsed.slice(0, max)}…` : collapsed;
}

/**
 * Build the human-facing restore menu: one entry per user message (run start),
 * plus named checkpoints and destructive guards. Turn-level auto checkpoints
 * are deliberately collapsed — they carry no information a human can act on.
 */
export function buildRestoreMenu(ctx: BranchContext, limit = 20): RestoreOption[] {
  const entries = activeEntries(ctx);
  const all = resolvedCheckpoints(ctx);
  const snippets = new Map<string, string>();
  const indexById = new Map<string, number>();
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i]!;
    indexById.set(entry.id, i);
    const text = firstUserText(entry);
    if (text) snippets.set(entry.id, snippet(text));
  }
  const runMessageText = (cpIndex: number): string | undefined => {
    const cp = all[cpIndex]!;
    const direct = snippets.get(cp.entryId);
    if (direct) return direct;
    // In Pi 1.8+, rollback-before-N-0 is written just before the user message entry.
    const startPos = indexById.get(cp.resolvedEntryId) ?? indexById.get(cp.entryId) ?? -1;
    if (startPos < 0) return undefined;
    let endPos = entries.length;
    for (let next = cpIndex + 1; next < all.length; next += 1) {
      if (isRunStartLabel(all[next]!.label)) {
        const nextPos = indexById.get(all[next]!.resolvedEntryId);
        if (nextPos !== undefined) {
          endPos = nextPos;
          break;
        }
      }
    }
    for (let i = startPos + 1; i < endPos; i += 1) {
      const text = snippets.get(entries[i]!.id);
      if (text) return text;
    }
    return undefined;
  };
  const starts = all.filter((checkpoint) => isRunStartLabel(checkpoint.label));
  const latestRun = starts.length ? Number(RUN_START_LABEL.exec(starts.at(-1)!.label)![1]) : 0;
  const options: RestoreOption[] = [];
  for (let i = all.length - 1; i >= 0; i -= 1) {
    const checkpoint = all[i]!;
    const runStart = RUN_START_LABEL.exec(checkpoint.label);
    if (runStart) {
      const runNo = Number(runStart[1]);
      const runCount = starts.length - starts.indexOf(checkpoint);
      const message = runMessageText(i);
      const ago = relativeTime(checkpoint.createdAt);
      const current = runNo === latestRun ? " · current run" : "";
      const display = message ? `“${message}” · ${ago}${current}` : `start of run ${runNo} · ${ago}${current}`;
      options.push({ display, args: { targetEntryId: checkpoint.resolvedEntryId }, command: `/rollback run ${runCount}`, message });
      continue;
    }
    if (checkpoint.label.startsWith("auto-before-destructive")) {
      options.push({ display: `! before destructive command · ${relativeTime(checkpoint.createdAt)}`, args: { targetEntryId: checkpoint.resolvedEntryId }, command: `/rollback ${checkpoint.label}` });
      continue;
    }
    if (AUTO_TURN_LABEL.test(checkpoint.label)) continue;
    options.push({ display: `${checkpoint.label} · ${relativeTime(checkpoint.createdAt)}`, args: { targetEntryId: checkpoint.resolvedEntryId }, command: `/rollback ${checkpoint.label}` });
  }
  const visible = limit > 0 ? options.slice(0, limit) : options;
  // The picker returns the chosen display string, so displays must be unique:
  // two runs started with the same message ("continue") in the same minute
  // previously both mapped to the first (newer) option.
  const seen = new Map<string, number>();
  for (const option of visible) {
    const count = (seen.get(option.display) ?? 0) + 1;
    seen.set(option.display, count);
    if (count > 1) option.display = `${option.display} (#${count})`;
  }
  return visible;
}

/** Map a picker choice back to its option (displays are unique per menu). */
export function pickOption(menu: RestoreOption[], choice: string | undefined): RestoreOption | undefined {
  return choice === undefined ? undefined : menu.find((item) => item.display === choice);
}

export function formatRestoreMenu(ctx: BranchContext, filter?: string): string {
  // Filter across the full history first, then cap; filtering the already
  // truncated top-20 silently missed every older matching message or label.
  let options = buildRestoreMenu(ctx, filter ? 0 : 20);
  if (filter) {
    const needle = filter.toLowerCase();
    options = options.filter((option) => option.display.toLowerCase().includes(needle)).slice(0, 20);
    if (!options.length) return `No restore points matching "${filter}".`;
  }
  if (!options.length) return "No restore points yet — save one with /checkpoint <label>.";
  const lines = options.map((option, index) => `${String(index + 1).padStart(2)}. ${option.display}   (${option.command})`);
  const parts = ["Restore points (newest first — one per message you sent):", ...lines.map((line) => `  ${line}`)];
  parts.push("Instant: /rollback opens an interactive picker · /checkpoints all lists raw turn-level checkpoints");
  return parts.join("\n");
}

export function formatCheckpointList(ctx: CheckpointContext, now = Date.now(), view: { limit?: number; filter?: string } = {}): string {
  const all = checkpoints(ctx);
  if (!all.length) return "No rollback checkpoints yet — save one with /checkpoint <label>.";
  let indexed = all.map((checkpoint, index) => ({ checkpoint, index }));
  if (view.filter) {
    const needle = view.filter.toLowerCase();
    indexed = indexed.filter((item) => item.checkpoint.label.toLowerCase().includes(needle));
    if (!indexed.length) return `No rollback checkpoints matching "${view.filter}".`;
  }
  const limit = view.limit ?? 20;
  const visible = limit <= 0 ? indexed : indexed.slice(-limit);
  const hidden = indexed.length - visible.length;
  const starts = all.filter((item) => isRunStartLabel(item.label));
  const lines = visible.map(({ checkpoint, index }) => {
    const back = all.length - 1 - index;
    const hints: string[] = [];
    if (back >= 1) hints.push(`/rollback ${back}`);
    if (isRunStartLabel(checkpoint.label)) {
      const runCount = starts.length - starts.indexOf(checkpoint);
      if (runCount >= 1) hints.push(`/rollback run ${runCount}`);
    }
    const hint = hints.length ? `   (${hints.join(" · ")})` : "";
    return `${String(index + 1).padStart(2)}. ${describeCheckpoint(checkpoint)} · ${relativeTime(checkpoint.createdAt, now)}` + hint;
  });
  const header = view.filter ? `Rollback checkpoints matching "${view.filter}" (oldest → newest):` : "Rollback checkpoints (oldest → newest):";
  const parts = [header, ...lines.map((line) => `  ${line}`)];
  if (hidden > 0) parts.push(`  … ${hidden} older hidden — /checkpoints <n> shows the last n, /checkpoints all shows every entry, /checkpoints <text> filters by label`);
  parts.push("Restore with: /rollback <label> · /rollback <n> (checkpoints back) · /rollback run <n> · /rollback turn <n> · /redo");
  return parts.join("\n");
}

function jsonRollbackArgs(value: unknown): RollbackArgs {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("Rollback JSON must be an object");
  const args = value as Record<string, unknown>;
  const allowed = new Set(["targetLabel", "targetEntryId", "count", "turnCount", "runCount", "requestId", "continuePrompt", "summarize"]);
  for (const key of Object.keys(args)) if (!allowed.has(key)) throw new Error(`Unknown rollback option: ${key}`);
  for (const key of ["targetLabel", "targetEntryId", "requestId", "continuePrompt"]) {
    if (args[key] !== undefined && typeof args[key] !== "string") throw new Error(`Rollback ${key} must be a string`);
  }
  for (const key of ["count", "turnCount", "runCount"]) {
    if (args[key] !== undefined && (!Number.isSafeInteger(args[key]) || (args[key] as number) < 1)) {
      throw new Error(`Rollback ${key} must be a positive integer`);
    }
  }
  if (args.summarize !== undefined && typeof args.summarize !== "boolean") throw new Error("Rollback summarize must be a boolean");
  return args as RollbackArgs;
}

export function parseRollbackArgs(raw: string): RollbackArgs {
  const input = raw.trim();
  if (!input) return { count: 1 };
  if (input.startsWith("{")) {
    let parsed: unknown;
    let validJson = false;
    try {
      parsed = JSON.parse(input);
      validJson = true;
    } catch (error) {
      // Allow free-form labels starting with `{` (e.g. `{draft}`) to fall back
      // to human target resolution when the input is not valid JSON.
      if (!(error instanceof SyntaxError)) throw error;
    }
    if (validJson) return jsonRollbackArgs(parsed);
  }
  const delimiter = input.match(/(?:^|\s+)--(?:\s+|$)/);
  if (!delimiter || delimiter.index === undefined) return humanTarget(input);
  const target = input.slice(0, delimiter.index).trim();
  const continuePrompt = input.slice(delimiter.index + delimiter[0].length).trim();
  if (!continuePrompt) throw new Error("Missing continuation prompt after --");
  return { ...humanTarget(target), continuePrompt };
}

/** An explicit selector that is blank after trim is invalid, not "no selector". */
function presentSelector(value: string | undefined, name: "targetEntryId" | "targetLabel"): string | undefined {
  if (value === undefined) return undefined;
  if (!value.trim()) throw new Error(`Rollback ${name} is empty`);
  return value;
}

export function findCheckpoint(ctx: CheckpointContext, args: RollbackArgs): ResolvedCheckpoint {
  const all = resolvedCheckpoints(ctx);
  // Presence is `!== undefined`, not truthiness. `""` / `"  "` must be rejected
  // here; a truthy check fell through to `count = 1` and silently restored the
  // previous checkpoint.
  const targetEntryId = presentSelector(args.targetEntryId, "targetEntryId");
  const targetLabel = presentSelector(args.targetLabel, "targetLabel");
  const counts = [args.count, args.runCount, args.turnCount].filter((value) => value !== undefined);
  const selectors = (targetEntryId !== undefined ? 1 : 0) + (targetLabel !== undefined ? 1 : 0) + counts.length;
  if (selectors > 1) throw new Error("Rollback target is ambiguous");
  if (targetEntryId !== undefined) {
    const found =
      all.findLast((checkpoint) => checkpoint.resolvedEntryId === targetEntryId) ??
      all.findLast((checkpoint) => checkpoint.entryId === targetEntryId);
    if (found) return found;
    throw new Error(`No active checkpoint for entry ${targetEntryId}`);
  }
  if (targetLabel !== undefined) {
    const found = all.findLast((checkpoint) => checkpoint.label === targetLabel);
    if (found) return found;
    throw new Error(`No active checkpoint labelled ${targetLabel}`);
  }
  if (args.runCount !== undefined) {
    const starts = all.filter((checkpoint) => isRunStartLabel(checkpoint.label));
    const target = starts.length - args.runCount;
    if (!Number.isInteger(args.runCount) || args.runCount < 1 || target < 0) {
      throw new Error(`Can roll back at most ${starts.length} agent run(s)`);
    }
    return starts[target]!;
  }
  if (args.turnCount !== undefined) {
    // turns=N undoes the last N completed turns: land at the end of the turn
    // before them. The current turn has not ended yet, so `ends` holds the
    // completed turns only.
    const ends = all.filter((checkpoint) => TURN_END_LABEL.test(checkpoint.label));
    const target = ends.length - 1 - args.turnCount;
    // Undoing every completed turn has no "end of the turn before" to land on;
    // the start checkpoint that precedes the first turn is the right target.
    // Previously `/rollback turn 1` was refused after the session's first turn.
    // Positional, not by createdAt: consecutive checkpoints often share a millisecond.
    const firstEndIndex = ends.length ? all.indexOf(ends[0]!) : -1;
    const firstStart = firstEndIndex > 0 ? all.slice(0, firstEndIndex).findLast((checkpoint) => isRunStartLabel(checkpoint.label)) : undefined;
    const maxTurns = ends.length - (firstStart ? 0 : 1);
    if (!Number.isInteger(args.turnCount) || args.turnCount < 1 || args.turnCount > maxTurns) {
      throw new Error(`Can roll back at most ${Math.max(0, maxTurns)} turn(s)`);
    }
    return target >= 0 ? ends[target]! : firstStart!;
  }
  const count = args.count ?? 1;
  const target = all.length - 1 - count;
  if (!Number.isInteger(count) || count < 1 || target < 0) throw new Error(`Can roll back at most ${Math.max(0, all.length - 1)} checkpoint(s)`);
  return all[target]!;
}
