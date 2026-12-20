// An incremental Server-Sent Events parser for `GET /api/v1/events` (ADR 0365), following the
// WHATWG event-stream rules. Lines are split on bytes: CR and LF never occur inside a UTF-8
// sequence, so a character split across reads is whole by the time its line is decoded.

export interface SseMessage {
  /** The `event:` field, or "message" when the record had none. */
  event: string;
  /** Every `data:` line of the record, joined by LF. */
  data: string;
  /** The `id:` this record itself carried, if any. Only `commit` records may carry one. */
  id?: string;
  /** The stream's last event ID after this record, which persists across records. */
  lastEventId: string;
}

export type SseItem = { kind: "message"; message: SseMessage } | { kind: "comment"; text: string };

/** A longer line or record means the stream is broken or hostile; the parser stops. */
export const MAX_LINE_BYTES = 8 * 1024 * 1024;
export const MAX_RECORD_BYTES = 16 * 1024 * 1024;

export class SseError extends Error {}

const LF = 0x0a;
const CR = 0x0d;
const NO_BYTES = new Uint8Array(0);

const nativeDecoder = typeof TextDecoder === "function" ? new TextDecoder("utf-8", { ignoreBOM: true }) : null;

/** UTF-8 decode with replacement characters, as the event-stream rules require. */
export function decodeUtf8(bytes: Uint8Array): string {
  return nativeDecoder ? nativeDecoder.decode(bytes) : decodeUtf8Portable(bytes);
}

/** The WHATWG UTF-8 decoder, for runtimes without `TextDecoder`. */
export function decodeUtf8Portable(bytes: Uint8Array): string {
  const out: string[] = [];
  let units: number[] = [];
  const emit = (cp: number) => {
    if (cp > 0xffff) {
      cp -= 0x10000;
      units.push(0xd800 + (cp >> 10), 0xdc00 + (cp & 0x3ff));
    } else {
      units.push(cp);
    }
    if (units.length >= 4096) {
      out.push(String.fromCharCode(...units));
      units = [];
    }
  };
  let cp = 0;
  let needed = 0;
  let seen = 0;
  let lower = 0x80;
  let upper = 0xbf;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (needed === 0) {
      if (b <= 0x7f) emit(b);
      else if (b >= 0xc2 && b <= 0xdf) [needed, cp] = [1, b & 0x1f];
      else if (b >= 0xe0 && b <= 0xef) {
        if (b === 0xe0) lower = 0xa0;
        if (b === 0xed) upper = 0x9f;
        [needed, cp] = [2, b & 0xf];
      } else if (b >= 0xf0 && b <= 0xf4) {
        if (b === 0xf0) lower = 0x90;
        if (b === 0xf4) upper = 0x8f;
        [needed, cp] = [3, b & 0x7];
      } else emit(0xfffd);
      continue;
    }
    if (b < lower || b > upper) {
      [cp, needed, seen, lower, upper] = [0, 0, 0, 0x80, 0xbf];
      emit(0xfffd);
      i--;
      continue;
    }
    [lower, upper] = [0x80, 0xbf];
    cp = (cp << 6) | (b & 0x3f);
    if (++seen === needed) {
      emit(cp);
      [cp, needed, seen] = [0, 0, 0];
    }
  }
  if (needed !== 0) emit(0xfffd);
  out.push(String.fromCharCode(...units));
  return out.join("");
}

export class SseParser {
  private pending: Uint8Array[] = [];
  private pendingBytes = 0;
  private afterCr = false;
  private firstLine = true;
  private data: string[] = [];
  private dataBytes = 0;
  private event = "";
  private id: string | undefined;
  private lastEventId: string;

  /** `lastEventId` starts at the cursor the stream resumed from, as `EventSource` does. */
  constructor(lastEventId = "") {
    this.lastEventId = lastEventId;
  }

  /** Feeds one read of the response body and returns every record and comment it completed. */
  push(chunk: Uint8Array): SseItem[] {
    const out: SseItem[] = [];
    let start = 0;
    for (let i = 0; i < chunk.length; i++) {
      const b = chunk[i];
      if (this.afterCr) {
        this.afterCr = false;
        if (b === LF) {
          start = i + 1;
          continue;
        }
      }
      if (b !== CR && b !== LF) continue;
      this.keep(chunk.subarray(start, i));
      this.line(this.take(), out);
      this.afterCr = b === CR;
      start = i + 1;
    }
    this.keep(chunk.subarray(start));
    return out;
  }

  /** The body ended. An unterminated record is dropped, as the event-stream rules say. */
  end(): void {
    this.pending = [];
    this.pendingBytes = 0;
    this.data = [];
    this.dataBytes = 0;
    this.event = "";
    this.id = undefined;
  }

  private keep(bytes: Uint8Array) {
    if (bytes.length === 0) return;
    this.pendingBytes += bytes.length;
    if (this.pendingBytes > MAX_LINE_BYTES) throw new SseError("event stream line is too long");
    this.pending.push(bytes.slice());
  }

  private take(): Uint8Array {
    const parts = this.pending;
    const size = this.pendingBytes;
    this.pending = [];
    this.pendingBytes = 0;
    if (parts.length === 0) return NO_BYTES;
    if (parts.length === 1) return parts[0];
    const joined = new Uint8Array(size);
    let at = 0;
    for (const p of parts) {
      joined.set(p, at);
      at += p.length;
    }
    return joined;
  }

  private line(bytes: Uint8Array, out: SseItem[]) {
    let line = decodeUtf8(bytes);
    if (this.firstLine) {
      this.firstLine = false;
      if (line.charCodeAt(0) === 0xfeff) line = line.slice(1);
    }
    if (line === "") return this.dispatch(out);
    if (line.startsWith(":")) {
      out.push({ kind: "comment", text: line.slice(1).replace(/^ /, "") });
      return;
    }
    const colon = line.indexOf(":");
    const field = colon < 0 ? line : line.slice(0, colon);
    const value = colon < 0 ? "" : line.slice(colon + 1).replace(/^ /, "");
    switch (field) {
      case "event":
        this.event = value;
        break;
      case "data":
        this.dataBytes += bytes.length;
        if (this.dataBytes > MAX_RECORD_BYTES) throw new SseError("event stream record is too long");
        this.data.push(value);
        break;
      case "id":
        if (!value.includes("\0")) {
          this.id = value;
          this.lastEventId = value;
        }
        break;
      default:
        // `retry` and unknown fields: botd's reconnect timing is the client's own.
        break;
    }
  }

  private dispatch(out: SseItem[]) {
    const { data, event, id } = this;
    this.data = [];
    this.dataBytes = 0;
    this.event = "";
    this.id = undefined;
    if (data.length === 0) return;
    const message: SseMessage = { event: event || "message", data: data.join("\n"), lastEventId: this.lastEventId };
    if (id !== undefined) message.id = id;
    out.push({ kind: "message", message });
  }
}
