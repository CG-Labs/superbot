// C4, the candidate gate (ADR 0392): a `node --test` reporter that writes one JSON line per
// test with its full name (describe titles and its own, joined by " > ") and its outcome, so
// botd's bundle can check that each test the manifest names ran and passed.
//
// A test's pass or fail comes after its subtests', so each finished test waits at its depth
// until its parent finishes and prefixes it.
export default async function* candidateReporter(source) {
  const pending = new Map();
  for await (const event of source) {
    if (event.type !== "test:pass" && event.type !== "test:fail") continue;
    const { name, nesting = 0, file = "", details = {}, skip, todo } = event.data;
    const levels = pending.get(file) ?? [];
    pending.set(file, levels);
    const children = levels[nesting + 1] ?? [];
    levels.length = nesting + 1;
    // Older Node versions report each file as a test of its own, named by its path.
    const wrapper = nesting === 0 && file !== "" && (name === file || file.endsWith(name));
    const prefix = (entry) => (wrapper ? entry : { ...entry, name: `${name} > ${entry.name}` });
    const done = children.map(prefix);
    if (details.type !== "suite" && !wrapper) {
      const outcome = event.type === "test:fail" ? "failed" : skip || todo ? "skipped" : "passed";
      done.push({ name, outcome });
    } else if (event.type === "test:fail" && children.every((c) => c.outcome !== "failed")) {
      // A hook or the file itself failed: no test of it counts as passed.
      done.push({ name: `${name} (suite)`, outcome: "failed" });
    }
    if (nesting === 0) {
      for (const entry of done) yield `${JSON.stringify({ file, ...entry })}\n`;
    } else {
      levels[nesting] = [...(levels[nesting] ?? []), ...done];
    }
  }
}
