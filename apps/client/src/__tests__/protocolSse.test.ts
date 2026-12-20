import { decodeUtf8Portable, MAX_LINE_BYTES, SseError, SseParser, type SseItem, type SseMessage } from "../protocol/sse";

const enc = new TextEncoder();

function bytes(s: string): Uint8Array {
  return enc.encode(s);
}

/** Splits `data` at every given offset. */
function splitAt(data: Uint8Array, cuts: number[]): Uint8Array[] {
  const out: Uint8Array[] = [];
  let at = 0;
  for (const c of [...cuts].sort((a, b) => a - b)) {
    out.push(data.subarray(at, c));
    at = c;
  }
  out.push(data.subarray(at));
  return out;
}

function feed(chunks: Uint8Array[], lastEventId = ""): SseItem[] {
  const p = new SseParser(lastEventId);
  return chunks.flatMap((c) => p.push(c));
}

function messages(items: SseItem[]): SseMessage[] {
  return items.flatMap((i) => (i.kind === "message" ? [i.message] : []));
}

const stream =
  ": keep-alive\n" +
  "event: commit\nid: cur_1_41\ndata: {\"seq\":\"41\",\"text\":\"What’s on 🗓️ today?\"}\n\n" +
  "event: delta\ndata: {\"text\":\"Grüße — ’\"}\n\n" +
  ":\n" +
  "event: caught_up\ndata: {\"seq\":\"41\"}\n\n";

const expected: SseMessage[] = [
  { event: "commit", id: "cur_1_41", lastEventId: "cur_1_41", data: '{"seq":"41","text":"What’s on 🗓️ today?"}' },
  { event: "delta", lastEventId: "cur_1_41", data: '{"text":"Grüße — ’"}' },
  { event: "caught_up", lastEventId: "cur_1_41", data: '{"seq":"41"}' },
];

describe("SseParser", () => {
  it("parses records, ids and heartbeats in one read", () => {
    const items = feed([bytes(stream)]);
    expect(messages(items)).toEqual(expected);
    expect(items.filter((i) => i.kind === "comment")).toEqual([
      { kind: "comment", text: "keep-alive" },
      { kind: "comment", text: "" },
    ]);
  });

  it("gives the same records when every byte arrives on its own", () => {
    const all = bytes(stream);
    const chunks = Array.from(all, (_, i) => all.subarray(i, i + 1));
    expect(messages(feed(chunks))).toEqual(expected);
  });

  it("gives the same records for every two-way split, including inside multi-byte characters", () => {
    const all = bytes(stream);
    for (let cut = 0; cut <= all.length; cut++) {
      expect(messages(feed(splitAt(all, [cut])))).toEqual(expected);
    }
  });

  it("reassembles 2-, 3- and 4-byte UTF-8 split at each inner byte", () => {
    for (const ch of ["é", "’", "€", "🗓", "👩‍💻"]) {
      const all = bytes(`data: ${ch}\n\n`);
      const start = "data: ".length;
      for (let cut = start + 1; cut < start + bytes(ch).length; cut++) {
        expect(messages(feed(splitAt(all, [cut])))).toEqual([{ event: "message", data: ch, lastEventId: "" }]);
      }
    }
  });

  it.each([
    ["LF", "\n"],
    ["CRLF", "\r\n"],
    ["CR", "\r"],
  ])("accepts %s line endings, even split between CR and LF", (_name, eol) => {
    const text = stream.replace(/\n/g, eol);
    expect(messages(feed([bytes(text)]))).toEqual(expected);
    const all = bytes(text);
    expect(messages(feed(Array.from(all, (_, i) => all.subarray(i, i + 1))))).toEqual(expected);
  });

  it("joins multi-line data with LF", () => {
    const items = feed([bytes('event: commit\nid: c1\ndata: {\ndata: "a": 1\ndata:}\n\n')]);
    expect(messages(items)).toEqual([{ event: "commit", id: "c1", lastEventId: "c1", data: '{\n"a": 1\n}' }]);
    expect(JSON.parse(messages(items)[0].data)).toEqual({ a: 1 });
  });

  it("strips one leading space only, and treats a line without a colon as a field name", () => {
    expect(messages(feed([bytes("data:  two\ndata\n\n")]))).toEqual([{ event: "message", data: " two\n", lastEventId: "" }]);
  });

  it("keeps the last event ID across records, but reports each record's own id", () => {
    const items = messages(feed([bytes("id: a\ndata: 1\n\ndata: 2\n\nid: b\ndata: 3\n\n")]));
    expect(items.map((m) => [m.id, m.lastEventId])).toEqual([
      ["a", "a"],
      [undefined, "a"],
      ["b", "b"],
    ]);
  });

  it("starts from the cursor it resumed after, as EventSource's Last-Event-ID does", () => {
    expect(messages(feed([bytes("data: x\n\n")], "cur_1_42"))[0].lastEventId).toBe("cur_1_42");
  });

  it("ignores an id containing NUL, and retry and unknown fields", () => {
    const items = messages(feed([bytes("id: a\0b\nretry: 10\nfoo: bar\ndata: x\n\n")], "cur_0"));
    expect(items).toEqual([{ event: "message", data: "x", lastEventId: "cur_0" }]);
  });

  it("dispatches nothing for a record without data", () => {
    expect(messages(feed([bytes("event: commit\nid: c1\n\n\n\n")]))).toEqual([]);
  });

  it("strips a byte order mark at the start of the stream, even split across reads", () => {
    const all = bytes("\uFEFFdata: x\n\n");
    expect(messages(feed(splitAt(all, [1, 2])))).toEqual([{ event: "message", data: "x", lastEventId: "" }]);
  });

  it("drops an unterminated record when the body ends", () => {
    const p = new SseParser();
    expect(p.push(bytes("event: commit\ndata: {}\n"))).toEqual([]);
    p.end();
    expect(p.push(bytes("\n"))).toEqual([]);
  });

  it("decodes invalid UTF-8 to replacement characters rather than failing", () => {
    const bad = new Uint8Array([...bytes("data: a"), 0xff, 0xe2, 0x80, ...bytes("b\n\n")]);
    expect(messages(feed([bad]))[0].data).toBe("a\uFFFD\uFFFDb");
  });

  it("refuses a line longer than the limit", () => {
    const p = new SseParser();
    const chunk = new Uint8Array(1024 * 1024).fill(0x61);
    expect(() => {
      for (let i = 0; i <= MAX_LINE_BYTES / chunk.length; i++) p.push(chunk);
    }).toThrow(SseError);
  });
});

describe("decodeUtf8Portable", () => {
  it("matches TextDecoder on valid and invalid input", () => {
    const native = new TextDecoder("utf-8", { ignoreBOM: true });
    const samples = [
      bytes("plain ascii"),
      bytes("Grüße — What’s on 🗓️ today? 👩‍💻"),
      new Uint8Array([0xc0, 0x80, 0xed, 0xa0, 0x80, 0xf4, 0x90, 0x80, 0x80, 0xe2, 0x82]),
      new Uint8Array([0xef, 0xbb, 0xbf, 0x41]),
    ];
    let seed = 7;
    for (let n = 0; n < 200; n++) {
      const len = n % 32;
      const b = new Uint8Array(len);
      for (let i = 0; i < len; i++) {
        seed = (seed * 1103515245 + 12345) & 0x7fffffff;
        b[i] = seed & 0xff;
      }
      samples.push(b);
    }
    for (const s of samples) expect(decodeUtf8Portable(s)).toBe(native.decode(s));
  });
});
