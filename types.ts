import type { ExtensionCommandContext } from "@earendil-works/pi-coding-agent";
import type { FileState } from "./journal.js";

export const CHECKPOINT_TYPE = "pi-rollback-checkpoint";
export const MUTATION_TYPE = "pi-rollback-mutation";
export const RESULT_TYPE = "pi-rollback-result";
export const REDO_TYPE = "pi-rollback-redo";
export const STATE_TYPE = "pi-rollback-state";
export const GAP_TYPE = "pi-rollback-gap";
export const CONTEXT_MESSAGE_TYPE = "pi-rollback-context";
export const ROLLBACK_RESULT_EVENT = "pi-rollback:result";
export const VERSION = 2;

export const RUN_START_LABEL = /^rollback-before-(\d+)-0$/;
export const AUTO_TURN_LABEL = /^rollback-(before|after)-\d+-\d+$/;
export const TURN_END_LABEL = /^rollback-after-\d+-\d+$/;
// Labels the extension generates itself; they carry no human/agent-meaningful name.
export const GENERATED_LABEL = /^(?:rollback-(?:before|after)-\d+-\d+|auto-before-destructive-\d+-\d+|checkpoint-\d{8}-\d{6})$/;
export const isRunStartLabel = (label: string): boolean => RUN_START_LABEL.test(label);

export type RootState = { root: string; tree: string; storeBase: string };
export type Mutation = FileMutation | RootMutation | BatchMutation;

export interface BatchFileChange {
  path: string;
  before: FileState;
  after: FileState;
}

export interface Checkpoint {
  version: typeof VERSION;
  entryId: string;
  seq: number;
  label: string;
  createdAt: number;
  mode: "normal";
}

export interface FileMutation {
  version: typeof VERSION;
  kind: "file";
  seq: number;
  path: string;
  before: FileState;
  after: FileState;
  /** Newly created ancestor directories to safely rmdir if empty on rollback. */
  createdDirs?: string[];
  source: "tool" | "external";
  createdAt: number;
}

export interface BatchMutation {
  version: typeof VERSION;
  kind: "batch";
  seq: number;
  /** Inline file changes for small/medium batches (<= 32 files). */
  changes?: BatchFileChange[];
  /** Content-addressed JSON manifest blob digest when change count exceeds inline threshold. */
  manifestBlob?: string;
  /** Total file change count (available without loading manifestBlob). */
  changeCount: number;
  /** Newly created directories (canonical paths) to safely rmdir if empty on rollback. */
  createdDirs?: string[];
  source: "tool" | "external";
  createdAt: number;
}

export interface RootMutation {
  version: typeof VERSION;
  kind: "root";
  seq: number;
  root: string;
  before: string;
  after: string;
  storeBase: string;
  source: "bash" | "external";
  createdAt: number;
}

export interface RollbackArgs {
  targetLabel?: string;
  /** Free-form label query resolved against active checkpoints before rollback. */
  labelQuery?: string;
  targetEntryId?: string;
  count?: number;
  /** N turns back, landing at the end of the turn N back. */
  turnCount?: number;
  /** N agent runs back, landing at the start of that run. */
  runCount?: number;
  requestId?: string;
  continuePrompt?: string;
  summarize?: boolean;
}

export interface RollbackResult {
  version: 1;
  requestId?: string;
  ok: boolean;
  targetEntryId?: string;
  targetLabel?: string;
  files?: number;
  error?: string;
  createdAt: number;
}

export interface RedoRecord {
  version: 1;
  sourceEntryId: string;
  targetEntryId: string;
  targetLabel: string;
  mode: "normal";
  mutations?: Mutation[];
  fileGuards?: Array<{ path: string; state: FileState }>;
  fileGuardsBlob?: string;
  rootGuards?: RootState[];
  createdAt: number;
}

export interface ActiveRedo {
  entryId: string;
  data: RedoRecord;
}

export interface RollbackStateRecord {
  version: 1;
  enabled: boolean;
  updatedAt: number;
}

export const GAP_REASONS = [
  "background",
  "disabled",
  "bulk-cap",
  "network-mount",
  "large-file",
  "tracee-read-denied",
] as const;

export type RollbackGapReason = (typeof GAP_REASONS)[number];

export interface RollbackGapRecord {
  version: 1;
  seq: number;
  reason: RollbackGapReason;
  detail: string;
  createdAt: number;
}

export interface SessionEntry {
  id: string;
  type: string;
  customType?: string;
  data?: unknown;
  message?: {
    role?: string;
    content?: unknown;
    toolCallId?: string;
    tool_name?: string;
    toolName?: string;
    isError?: boolean;
    is_error?: boolean;
    details?: { isError?: boolean; error?: unknown; [key: string]: unknown };
  };
}

// Helpers only require the local entry projection, including cached branch adapters.
export type BranchContext = {
  sessionManager: {
    getBranch(): ReturnType<ExtensionCommandContext["sessionManager"]["getBranch"]> | SessionEntry[];
  };
};

export type CheckpointContext = Pick<ExtensionCommandContext, "sessionManager" | "cwd" | "hasUI" | "ui">;
export type PendingFile = { path: string; before: FileState; origin: "tool" | "bash"; missingDirs?: string[] };
export type PendingRoot = { root: string; before: string; storeBase: string };

export type ResolvedCheckpoint = Checkpoint & {
  /** The session entry that holds this checkpoint; navigating here keeps it. */
  resolvedEntryId: string;
};
