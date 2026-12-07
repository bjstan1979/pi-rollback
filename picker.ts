import type { ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import {
  activeEntries,
  describeCheckpoint,
  mutations,
  relativeTime,
  resolvedCheckpoints,
} from "./targets.js";
import {
  AUTO_TURN_LABEL,
  RUN_START_LABEL,
  TURN_END_LABEL,
  isRunStartLabel,
  type BranchContext,
  type RollbackArgs,
  type SessionEntry,
} from "./types.js";

export type PickerFilterMode = "default" | "messages" | "checkpoints" | "steps";

export interface RollbackPickerItem {
  resolvedEntryId: string;
  entryId: string;
  label: string;
  seq: number;
  createdAt: number;
  kind: "message" | "checkpoint" | "guard" | "step";
  title: string;
  detail?: string;
  filesAffected: number;
  isCurrent?: boolean;
  args: Pick<RollbackArgs, "targetEntryId">;
  /** Plain fallback text used when ctx.ui.select is used instead of ctx.ui.custom. */
  fallbackDisplay: string;
  searchable: string;
}

const FILTER_ORDER: readonly PickerFilterMode[] = ["default", "messages", "checkpoints", "steps"];

function collapseText(text: string, max = 72): string {
  const collapsed = text.replaceAll(/\s+/g, " ").trim();
  return collapsed.length > max ? `${collapsed.slice(0, max)}…` : collapsed;
}

function extractUserText(entry: SessionEntry): string {
  const message = entry.message;
  if (!message || message.role !== "user") return "";
  if (typeof message.content === "string") return message.content.trim();
  const content = Array.isArray(message.content) ? message.content : [];
  for (const block of content) {
    if (block && typeof block === "object" && (block as { type?: string }).type === "text") {
      const text = String((block as { text?: unknown }).text ?? "").trim();
      if (text) return text;
    }
  }
  return "";
}

function extractAssistantSummary(entry: SessionEntry): string {
  const message = entry.message;
  if (!message || message.role !== "assistant") return "";
  if (typeof message.content === "string") return message.content.trim();
  const content = Array.isArray(message.content) ? message.content : [];
  const tools: string[] = [];
  for (const block of content) {
    if (!block || typeof block !== "object") continue;
    const item = block as { type?: string; text?: unknown; name?: unknown; arguments?: Record<string, unknown> };
    if (item.type === "text") {
      const text = String(item.text ?? "").trim();
      if (text) return text;
    }
    if ((item.type === "toolCall" || item.type === "tool_call") && typeof item.name === "string") {
      if (item.name === "bash" && typeof item.arguments?.command === "string") {
        tools.push(`bash: ${collapseText(item.arguments.command, 44)}`);
      } else if (typeof item.arguments?.path === "string") {
        tools.push(`${item.name} ${collapseText(item.arguments.path, 36)}`);
      } else {
        tools.push(item.name);
      }
    }
  }
  return tools.join(", ");
}

function extractDestructiveCommand(entry: SessionEntry | undefined): string {
  const message = entry?.message;
  if (!message || message.role !== "assistant") return "";
  const content = Array.isArray(message.content) ? message.content : [];
  for (const block of content) {
    if (!block || typeof block !== "object") continue;
    const item = block as { type?: string; name?: unknown; arguments?: Record<string, unknown> };
    if ((item.type === "toolCall" || item.type === "tool_call") && (item.name === "bash" || item.name === "powershell")) {
      if (typeof item.arguments?.command === "string") return collapseText(item.arguments.command, 60);
    }
  }
  return "";
}

/**
 * Count how many distinct tracked files/roots mutated AFTER each checkpoint seq in O(M log M + C log M).
 */
function buildAffectedFileCounter(ctx: BranchContext): (seq: number) => number {
  const lastSeqByTarget = new Map<string, number>();
  for (const item of mutations(ctx)) {
    const key = item.kind === "file" ? `f:${item.path}` : `r:${item.root}`;
    const prev = lastSeqByTarget.get(key) ?? 0;
    if (item.seq > prev) lastSeqByTarget.set(key, item.seq);
  }
  const sortedMaxSeqs = [...lastSeqByTarget.values()].sort((a, b) => a - b);
  return (seq: number): number => {
    // Upper bound binary search for first element > seq.
    let lo = 0;
    let hi = sortedMaxSeqs.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (sortedMaxSeqs[mid]! <= seq) lo = mid + 1;
      else hi = mid;
    }
    return sortedMaxSeqs.length - lo;
  };
}

/**
 * Build chronological (oldest → newest) restore points for the Pi-/tree-style picker.
 * Resolves the user's actual message text even when `turn_start` checkpoint sits just before
 * the user message entry (Pi 1.8+ ordering).
 */
export function buildRollbackPickerItems(ctx: BranchContext, now = Date.now()): RollbackPickerItem[] {
  const entries = activeEntries(ctx);
  const indexById = new Map<string, number>();
  const entryById = new Map<string, SessionEntry>();
  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i]!;
    indexById.set(entry.id, i);
    entryById.set(entry.id, entry);
  }

  const all = resolvedCheckpoints(ctx);
  if (!all.length) return [];

  const countFilesAfter = buildAffectedFileCounter(ctx);
  const runStarts = all.filter((cp) => isRunStartLabel(cp.label));
  const latestRunNo = runStarts.length ? Number(RUN_START_LABEL.exec(runStarts.at(-1)!.label)![1]) : 0;

  const findUserTextForRunStart = (cpIndex: number): string => {
    const cp = all[cpIndex]!;
    const direct = entryById.get(cp.entryId);
    if (direct) {
      const text = extractUserText(direct);
      if (text) return collapseText(text, 76);
    }
    // Pi 1.8+ writes rollback-before-N-0 just before appending the user message entry.
    const startPos = indexById.get(cp.resolvedEntryId) ?? indexById.get(cp.entryId) ?? -1;
    if (startPos < 0) return "";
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
      const text = extractUserText(entries[i]!);
      if (text) return collapseText(text, 76);
    }
    return "";
  };

  const findStepSummary = (cpIndex: number): string => {
    const cp = all[cpIndex]!;
    const pos = indexById.get(cp.resolvedEntryId) ?? indexById.get(cp.entryId) ?? -1;
    if (pos < 0) return "";
    const floorPos = cpIndex > 0 ? (indexById.get(all[cpIndex - 1]!.resolvedEntryId) ?? -1) : -1;
    for (let i = pos; i > floorPos; i -= 1) {
      const text = extractAssistantSummary(entries[i]!);
      if (text) return collapseText(text, 72);
    }
    return "";
  };

  const items: RollbackPickerItem[] = [];
  for (let i = 0; i < all.length; i += 1) {
    const cp = all[i]!;
    const filesAffected = countFilesAfter(cp.seq);
    const ago = relativeTime(cp.createdAt, now);
    const filesLabel = filesAffected > 0 ? `${filesAffected} file${filesAffected === 1 ? "" : "s"}` : "0 files";

    const runMatch = RUN_START_LABEL.exec(cp.label);
    if (runMatch) {
      const runNo = Number(runMatch[1]);
      const userText = findUserTextForRunStart(i);
      const isCurrent = runNo === latestRunNo;
      const title = userText || `message #${runNo}`;
      const suffix = `${ago} · ${filesLabel}${isCurrent ? " · current" : ""}`;
      items.push({
        resolvedEntryId: cp.resolvedEntryId,
        entryId: cp.entryId,
        label: cp.label,
        seq: cp.seq,
        createdAt: cp.createdAt,
        kind: "message",
        title,
        filesAffected,
        isCurrent,
        args: { targetEntryId: cp.resolvedEntryId },
        fallbackDisplay: `user: ${title} · ${suffix}`,
        searchable: `${title} ${cp.label} user message run ${runNo}`.toLowerCase(),
      });
      continue;
    }

    if (cp.label.startsWith("auto-before-destructive")) {
      const cmd = extractDestructiveCommand(entryById.get(cp.entryId));
      const title = cmd || "before destructive command";
      items.push({
        resolvedEntryId: cp.resolvedEntryId,
        entryId: cp.entryId,
        label: cp.label,
        seq: cp.seq,
        createdAt: cp.createdAt,
        kind: "guard",
        title,
        filesAffected,
        args: { targetEntryId: cp.resolvedEntryId },
        fallbackDisplay: `! ${title} · ${ago} · ${filesLabel}`,
        searchable: `${title} ${cp.label} destructive guard`.toLowerCase(),
      });
      continue;
    }

    if (TURN_END_LABEL.test(cp.label)) {
      const summary = findStepSummary(i);
      const title = summary || describeCheckpoint(cp);
      items.push({
        resolvedEntryId: cp.resolvedEntryId,
        entryId: cp.entryId,
        label: cp.label,
        seq: cp.seq,
        createdAt: cp.createdAt,
        kind: "step",
        title,
        filesAffected,
        args: { targetEntryId: cp.resolvedEntryId },
        fallbackDisplay: `step: ${title} · ${ago} · ${filesLabel}`,
        searchable: `${title} ${cp.label} step turn`.toLowerCase(),
      });
      continue;
    }

    if (AUTO_TURN_LABEL.test(cp.label)) continue;

    items.push({
      resolvedEntryId: cp.resolvedEntryId,
      entryId: cp.entryId,
      label: cp.label,
      seq: cp.seq,
      createdAt: cp.createdAt,
      kind: "checkpoint",
      title: cp.label,
      filesAffected,
      args: { targetEntryId: cp.resolvedEntryId },
      fallbackDisplay: `[${cp.label}] · ${ago} · ${filesLabel}`,
      searchable: `${cp.label} checkpoint label`.toLowerCase(),
    });
  }

  // Ensure unique fallbackDisplay strings for ctx.ui.select fallback (newest keeps bare text, older colliding items get (#2), (#3)...).
  const seen = new Map<string, number>();
  for (let i = items.length - 1; i >= 0; i -= 1) {
    const item = items[i]!;
    const count = (seen.get(item.fallbackDisplay) ?? 0) + 1;
    seen.set(item.fallbackDisplay, count);
    if (count > 1) item.fallbackDisplay = `${item.fallbackDisplay} (#${count})`;
  }
  return items;
}

export function filterRollbackPickerItems(
  items: readonly RollbackPickerItem[],
  mode: PickerFilterMode,
  query = "",
): RollbackPickerItem[] {
  const tokens = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  return items.filter((item) => {
    let modeOk = true;
    switch (mode) {
      case "default":
        modeOk = item.kind !== "step";
        break;
      case "messages":
        modeOk = item.kind === "message";
        break;
      case "checkpoints":
        modeOk = item.kind === "checkpoint" || item.kind === "guard";
        break;
      case "steps":
        modeOk = true;
        break;
    }
    if (!modeOk) return false;
    if (!tokens.length) return true;
    return tokens.every((token) => item.searchable.includes(token));
  });
}

function isWideCodePoint(cp: number): boolean {
  return (
    cp >= 0x1100 && (
      cp <= 0x115f
      || cp === 0x2329 || cp === 0x232a
      || (cp >= 0x2e80 && cp <= 0xa4cf && cp !== 0x303f)
      || (cp >= 0xac00 && cp <= 0xd7a3)
      || (cp >= 0xf900 && cp <= 0xfaff)
      || (cp >= 0xfe10 && cp <= 0xfe19)
      || (cp >= 0xfe30 && cp <= 0xfe6f)
      || (cp >= 0xff00 && cp <= 0xff60)
      || (cp >= 0xffe0 && cp <= 0xffe6)
      || (cp >= 0x1f300 && cp <= 0x1faff)
      || (cp >= 0x20000 && cp <= 0x3fffd)
    )
  );
}

/** Truncate an ANSI-styled line to at most `maxWidth` terminal columns (CJK-safe). */
export function truncateAnsi(line: string, maxWidth: number): string {
  if (maxWidth <= 0) return "";
  if (visibleColumns(line) <= maxWidth) return line;
  const budget = maxWidth >= 2 ? maxWidth - 1 : maxWidth;
  let width = 0;
  let out = "";
  let hasAnsi = false;
  let i = 0;
  while (i < line.length) {
    if (line.charCodeAt(i) === 0x1b && line[i + 1] === "[") {
      const end = line.indexOf("m", i + 2);
      if (end !== -1) {
        out += line.slice(i, end + 1);
        hasAnsi = true;
        i = end + 1;
        continue;
      }
    }
    const cp = line.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    const chWidth = cp < 0x20 || cp === 0x7f ? 0 : (isWideCodePoint(cp) ? 2 : 1);
    if (width + chWidth > budget) {
      if (maxWidth >= 2) out += "…";
      if (hasAnsi) out += "\x1b[0m";
      return out;
    }
    out += line.slice(i, i + step);
    width += chWidth;
    i += step;
  }
  return out;
}

function visibleColumns(line: string): number {
  let width = 0;
  let i = 0;
  while (i < line.length) {
    if (line.charCodeAt(i) === 0x1b && line[i + 1] === "[") {
      const end = line.indexOf("m", i + 2);
      if (end !== -1) {
        i = end + 1;
        continue;
      }
    }
    const cp = line.codePointAt(i)!;
    width += cp < 0x20 || cp === 0x7f ? 0 : (isWideCodePoint(cp) ? 2 : 1);
    i += cp > 0xffff ? 2 : 1;
  }
  return width;
}

function isPrintableInput(data: string): boolean {
  if (!data) return false;
  if (data.startsWith("\x1b")) return false;
  for (let i = 0; i < data.length; i += 1) {
    const code = data.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return false;
  }
  return true;
}

function filterBadge(mode: PickerFilterMode): string {
  switch (mode) {
    case "default": return "[default]";
    case "messages": return "[messages]";
    case "checkpoints": return "[checkpoints]";
    case "steps": return "[steps]";
  }
}

export interface OpenPickerOptions {
  initialFilter?: PickerFilterMode;
  continuePrompt?: string;
  now?: number;
}

/**
 * Open a Pi-/tree-style interactive restore point selector via `ctx.ui.custom`,
 * falling back cleanly to `ctx.ui.select` when custom TUI components are unavailable.
 */
export async function openRollbackPicker(
  ctx: Pick<ExtensionCommandContext, "sessionManager" | "hasUI" | "ui">,
  options: OpenPickerOptions = {},
): Promise<RollbackPickerItem | undefined> {
  const now = options.now ?? Date.now();
  const allItems = buildRollbackPickerItems(ctx as BranchContext, now);
  if (!allItems.length) return undefined;

  const initialMode: PickerFilterMode = options.initialFilter ?? "default";
  const initialFiltered = filterRollbackPickerItems(allItems, initialMode);
  const startMode: PickerFilterMode = initialFiltered.length ? initialMode : "steps";

  // Fallback for RPC mode or test harnesses without ctx.ui.custom.
  if (typeof ctx.ui.custom !== "function") {
    if (typeof ctx.ui.select !== "function") return undefined;
    const visible = [...filterRollbackPickerItems(allItems, startMode)].reverse();
    if (!visible.length) return undefined;
    const title = startMode === "messages"
      ? "Roll back to which message?"
      : startMode === "checkpoints"
        ? "Roll back to which checkpoint?"
        : startMode === "steps"
          ? "Roll back to which step?"
          : "Roll back to…";
    const choice = await ctx.ui.select(title, visible.map((item) => item.fallbackDisplay));
    if (choice === undefined) return undefined;
    return visible.find((item) => item.fallbackDisplay === choice);
  }

  return ctx.ui.custom<RollbackPickerItem | undefined>((tui, theme, keybindings, done) => {
    let filterMode: PickerFilterMode = startMode;
    let searchQuery = "";
    let filtered = filterRollbackPickerItems(allItems, filterMode, searchQuery);
    let selectedIndex = Math.max(0, filtered.length - 1);

    const refresh = (keepSelectedId?: string): void => {
      filtered = filterRollbackPickerItems(allItems, filterMode, searchQuery);
      if (!filtered.length) {
        selectedIndex = 0;
        return;
      }
      if (keepSelectedId) {
        const idx = filtered.findIndex((item) => item.resolvedEntryId === keepSelectedId);
        if (idx >= 0) {
          selectedIndex = idx;
          return;
        }
      }
      selectedIndex = Math.min(selectedIndex, filtered.length - 1);
      if (selectedIndex < 0) selectedIndex = filtered.length - 1;
    };

    const setFilter = (next: PickerFilterMode): void => {
      const currentId = filtered[selectedIndex]?.resolvedEntryId;
      filterMode = next;
      refresh(currentId);
      if (!currentId || !filtered.some((item) => item.resolvedEntryId === currentId)) {
        selectedIndex = Math.max(0, filtered.length - 1);
      }
      tui.requestRender();
    };

    const cycleFilter = (delta: 1 | -1): void => {
      const idx = FILTER_ORDER.indexOf(filterMode);
      const next = FILTER_ORDER[(idx + delta + FILTER_ORDER.length) % FILTER_ORDER.length]!;
      setFilter(next);
    };

    const fg = (color: Parameters<typeof theme.fg>[0], text: string): string =>
      typeof theme?.fg === "function" ? theme.fg(color, text) : text;
    const bg = (color: Parameters<typeof theme.bg>[0], text: string): string =>
      typeof theme?.bg === "function" ? theme.bg(color, text) : text;
    const bold = (text: string): string =>
      typeof theme?.bold === "function" ? theme.bold(text) : text;

    const maxVisibleLines = (): number => {
      const rows = (tui as { terminal?: { rows?: number } }).terminal?.rows ?? 30;
      return Math.max(5, Math.min(18, Math.floor(rows / 2)));
    };

    return {
      invalidate() {},
      render(width: number): string[] {
        const safeWidth = Math.max(20, width);
        const border = fg("borderMuted", "─".repeat(safeWidth));
        const lines: string[] = [];

        const countText = filtered.length ? `(${selectedIndex + 1}/${filtered.length})` : "(0/0)";
        const headerSuffix = options.continuePrompt
          ? `  ${fg("accent", `then: "${collapseText(options.continuePrompt, 32)}"`)}`
          : "";
        lines.push("");
        lines.push(border);
        lines.push(
          truncateAnsi(
            `  ${bold("Rollback Restore Points")}  ${fg("accent", filterBadge(filterMode))}  ${fg("muted", countText)}${headerSuffix}`,
            safeWidth,
          ),
        );
        lines.push(
          truncateAnsi(
            fg("muted", "  ↑/↓ move · ←/→ page · Tab filter (default/messages/checkpoints/steps) · type to search · Enter rollback · Esc cancel"),
            safeWidth,
          ),
        );
        const searchDisplay = searchQuery
          ? `${fg("muted", "  Search: ")}${searchQuery}${fg("accent", "▏")}`
          : fg("muted", "  Search: (type to filter)");
        lines.push(truncateAnsi(searchDisplay, safeWidth));
        lines.push(border);
        lines.push("");

        if (!filtered.length) {
          lines.push(truncateAnsi(fg("muted", "  No matching restore points — press Tab to switch filter or Backspace to clear search"), safeWidth));
        } else {
          const maxRows = maxVisibleLines();
          const startIndex = Math.max(
            0,
            Math.min(selectedIndex - Math.floor(maxRows / 2), filtered.length - maxRows),
          );
          const endIndex = Math.min(startIndex + maxRows, filtered.length);

          for (let i = startIndex; i < endIndex; i += 1) {
            const item = filtered[i]!;
            const isSelected = i === selectedIndex;
            const cursor = isSelected ? fg("accent", "› ") : "  ";
            const rail = filtered.length === 1
              ? "── "
              : i === 0
                ? "┌─ "
                : i === filtered.length - 1
                  ? "└─ "
                  : "├─ ";
            const prefix = fg("dim", rail) + fg("accent", "• ");

            let mainText: string;
            if (item.kind === "message") {
              mainText = fg("accent", "user: ") + item.title;
            } else if (item.kind === "checkpoint") {
              mainText = fg("warning", `[${item.title}]`);
            } else if (item.kind === "guard") {
              mainText = fg("warning", "! ") + item.title;
            } else {
              mainText = fg("success", "step: ") + item.title;
            }

            const ago = relativeTime(item.createdAt, now);
            const filesMeta = item.filesAffected > 0
              ? fg("warning", `Δ ${item.filesAffected} file${item.filesAffected === 1 ? "" : "s"}`)
              : fg("muted", "0 files");
            const currentTag = item.isCurrent ? fg("accent", " · current") : "";
            const meta = `  ${fg("muted", `· ${ago} · `)}${filesMeta}${currentTag}`;

            const rawRow = `${cursor}${prefix}${mainText}${meta}`;
            const clipped = truncateAnsi(rawRow, safeWidth);
            if (isSelected) {
              const pad = Math.max(0, safeWidth - visibleColumns(clipped));
              lines.push(bg("selectedBg", `${clipped}${" ".repeat(pad)}`));
            } else {
              lines.push(clipped);
            }
          }
        }

        lines.push("");
        lines.push(border);
        return lines;
      },
      handleInput(data: string): void {
        if (keybindings.matches(data, "tui.select.cancel")) {
          done(undefined);
          return;
        }
        if (keybindings.matches(data, "tui.select.confirm")) {
          done(filtered[selectedIndex]);
          return;
        }
        if (keybindings.matches(data, "tui.select.up")) {
          if (filtered.length > 0 && selectedIndex > 0) {
            selectedIndex -= 1;
            tui.requestRender();
          }
          return;
        }
        if (keybindings.matches(data, "tui.select.down")) {
          if (filtered.length > 0 && selectedIndex < filtered.length - 1) {
            selectedIndex += 1;
            tui.requestRender();
          }
          return;
        }
        if (keybindings.matches(data, "tui.select.pageUp") || keybindings.matches(data, "tui.editor.cursorLeft")) {
          if (filtered.length > 0) {
            selectedIndex = Math.max(0, selectedIndex - maxVisibleLines());
            tui.requestRender();
          }
          return;
        }
        if (keybindings.matches(data, "tui.select.pageDown") || keybindings.matches(data, "tui.editor.cursorRight")) {
          if (filtered.length > 0) {
            selectedIndex = Math.min(filtered.length - 1, selectedIndex + maxVisibleLines());
            tui.requestRender();
          }
          return;
        }
        // Tab / Shift+Tab cycle filters; Ctrl+D/U/L/A mirror Pi /tree direct filter shortcuts.
        if (data === "\t") {
          cycleFilter(1);
          return;
        }
        if (data === "\x1b[Z") {
          cycleFilter(-1);
          return;
        }
        if (data === "\x04") { setFilter("default"); return; }     // Ctrl+D
        if (data === "\x15") { setFilter("messages"); return; }    // Ctrl+U
        if (data === "\x0c") { setFilter("checkpoints"); return; } // Ctrl+L
        if (data === "\x01") { setFilter("steps"); return; }       // Ctrl+A
        if (data === "\x17" || data === "\x0b") {                  // Ctrl+W / Ctrl+K clears search
          if (searchQuery) {
            searchQuery = "";
            refresh();
            selectedIndex = Math.max(0, filtered.length - 1);
            tui.requestRender();
          }
          return;
        }
        if (data === "\x7f" || data === "\x08") {                  // Backspace
          if (searchQuery) {
            const chars = [...searchQuery];
            chars.pop();
            searchQuery = chars.join("");
            refresh();
            selectedIndex = Math.max(0, filtered.length - 1);
            tui.requestRender();
          }
          return;
        }
        if (isPrintableInput(data)) {
          searchQuery += data;
          refresh();
          selectedIndex = Math.max(0, filtered.length - 1);
          tui.requestRender();
        }
      },
    };
  });
}
