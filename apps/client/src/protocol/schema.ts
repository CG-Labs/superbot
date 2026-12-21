// The protocol v1 types, generated from protocol/v1/openapi.yaml (ADR 0360) and committed in
// protocol/v1/generated/typescript/schema.d.ts. Import them from here, never by path, and never
// redeclare one by hand: the generated file is types only, so every import of it is `import type`.
import type {
  CardRejection,
  Change,
  Command,
  CommandRejection,
  Compatibility,
  ErrorCode,
  ResnapshotRequired,
  SseRecord,
  UpdateAction,
  UpdateRequired,
} from "@superbot/protocol-v1";

export type {
  AlreadyResolved,
  BasicError,
  BotArrangement,
  BotSummary,
  Capabilities,
  Card,
  CardDecideCommand,
  CardRejection,
  CaughtUp,
  CaughtUpRecord,
  Challenge,
  ChallengeRequest,
  Change,
  Command,
  CommandId,
  CommandRejection,
  CommitRecord,
  Compatibility,
  Counter,
  Cursor,
  DeltaRecord,
  Draft,
  Envelope,
  ErrorCode,
  HistoryPage,
  Id,
  Message,
  ProtocolInfo,
  ProtocolVersion,
  ReadMarker,
  Receipt,
  ReplyDelta,
  ReplyState,
  ResetRecord,
  ResnapshotRequired,
  RevisionConflict,
  Run,
  Scope,
  Snapshot,
  SseRecord,
  StaleReview,
  Step,
  Thread,
  UnreadCounts,
  UpdateAction,
  UpdateRequired,
  UpdateRequiredRecord,
  WorkflowDisabled,
  operations,
  paths,
} from "@superbot/protocol-v1";

/** The Protocol Version this build implements: `info.version` of openapi.yaml, matched exactly (Q21). */
export const PROTOCOL_VERSION = "1.0";
export const VERSION_HEADER = "SuperBot-Protocol-Version";
export const BUILD_HEADER = "SuperBot-Client-Build";
export const LAST_EVENT_ID_HEADER = "Last-Event-ID";

/** A list of every member of the union `T`, checked at compile time: leaving one out fails `tsc`. */
const every =
  <T extends string>() =>
  <const L extends readonly T[]>(list: L & ([Exclude<T, L[number]>] extends [never] ? unknown : never)): L =>
    list;

export const SSE_EVENTS = every<SseRecord["event"]>()(["commit", "delta", "caught_up", "reset", "update_required"]);
export const CHANGE_KINDS = every<Change["kind"]>()([
  "bots.arranged",
  "thread.upserted",
  "message.created",
  "message.updated",
  "message.deleted",
  "run.updated",
  "step.updated",
  "reply.opened",
  "reply.closed",
  "draft.updated",
  "read.advanced",
  "unread.updated",
  "card.upserted",
  "card.closed",
  "capabilities.changed",
]);
export const COMMAND_KINDS = every<Command["kind"]>()(["draft.save", "message.send", "read.advance", "card.decide", "bots.arrange"]);
export const ERROR_CODES = every<ErrorCode>()([
  "invalid_request",
  "invalid_target",
  "unauthorized",
  "forbidden",
  "not_found",
  "unknown_command",
  "page_expired",
  "update_required",
  "resnapshot_required",
  "workflow_disabled",
  "revision_conflict",
  "already_resolved",
  "stale_review",
  "challenge_invalid",
  "command_id_reused",
]);
export const REJECTION_CODES = every<CommandRejection["code"]>()([
  "revision_conflict",
  "already_resolved",
  "stale_review",
  "challenge_invalid",
  "command_id_reused",
]);
export const CARD_REJECTION_CODES = every<CardRejection["code"]>()(["already_resolved", "stale_review"]);
export const DIRECTIONS = every<UpdateRequired["direction"]>()(["client_older", "client_newer", "missing"]);
export const MATCHES = every<Compatibility["match"]>()(["exact", "client_older", "client_newer"]);
export const UPDATE_ACTIONS = every<UpdateAction>()(["update_client", "contact_server_admin"]);
export const RESNAPSHOT_REASONS = every<ResnapshotRequired["reason"]>()([
  "cursor_expired",
  "cursor_invalid",
  "foreign_cursor",
  "epoch_changed",
  "access_changed",
  "lagged",
]);
