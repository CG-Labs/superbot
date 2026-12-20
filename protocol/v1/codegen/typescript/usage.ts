// Compile-time checks that the generated types keep the shapes clients rely on.
import type { Change, Command, Envelope, SseRecord, UpdateRequired, paths } from "../../generated/typescript/schema";

export function describe(change: Change): string {
  switch (change.kind) {
    case "message.created":
      return change.message.text;
    case "card.closed":
      return change.resolution.outcome;
    case "read.advanced":
      return change.marker.seq;
    default:
      return change.kind;
  }
}

export function lastSeq(envelope: Envelope): string {
  return envelope.seq;
}

export function isCommit(record: SseRecord): boolean {
  return record.event === "commit" && record.id.length > 0;
}

export const save: Command = {
  protocolVersion: "1.0",
  commandId: "cmd_web_draft_0001",
  kind: "draft.save",
  threadId: "th_1",
  baseRev: "2",
  text: "hello",
};

export type SnapshotResponse = paths["/api/v1/snapshot"]["get"]["responses"][200]["content"]["application/json"];
export type MismatchResponse = paths["/api/v1/snapshot"]["get"]["responses"][426]["content"]["application/json"];
export const mismatch = (body: MismatchResponse): UpdateRequired["direction"] => body.direction;
