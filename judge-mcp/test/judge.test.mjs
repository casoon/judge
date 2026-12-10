// Lightweight tests for the cargo-judge subprocess wrapper (node:test, no extra
// dependencies). Run via `npm test` (builds first). JUDGE_BINARY is read when
// dist/judge.js is first imported, so each scenario runs in a child process.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const judgeModule = resolve(here, "../dist/judge.js");
const scratch = mkdtempSync(join(tmpdir(), "judge-mcp-test-"));

/** Runs `runJudgeJson` against `binary` in a fresh node process. */
function call(binary, args = ["health"]) {
  const script = `
    import { runJudgeJson } from ${JSON.stringify(judgeModule)};
    try {
      console.log(JSON.stringify({ ok: await runJudgeJson({ args: ${JSON.stringify(args)} }) }));
    } catch (err) {
      console.log(JSON.stringify({ error: err.constructor.name + ": " + err.message }));
    }`;
  const run = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    env: { ...process.env, JUDGE_BINARY: binary },
    encoding: "utf8",
  });
  assert.equal(run.status, 0, run.stderr);
  return JSON.parse(run.stdout);
}

/** A fake cargo-judge that writes `json` to its `--output` file and exits `code`. */
function fake(name, code, json, stderr = "") {
  const path = join(scratch, name);
  writeFileSync(
    path,
    `#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = "--output" ] && out="$2"; shift; done
[ -n "${json}" ] && printf '%s' '${json}' > "$out"
[ -n "${stderr}" ] && echo "${stderr}" >&2
exit ${code}
`,
  );
  chmodSync(path, 0o755);
  return path;
}

const payload = '{"header":{"x":1},"findings":[]}';

test("exit code 0 is success and the header is dropped", () => {
  assert.deepEqual(call(fake("ok0", 0, payload)), { ok: { findings: [] } });
});

test("exit code 1 (findings present) is success, not an error", () => {
  assert.deepEqual(call(fake("ok1", 1, payload)), { ok: { findings: [] } });
});

test("exit code 2 is a tool error carrying stderr", () => {
  const { error } = call(fake("err2", 2, "", "bad config"));
  assert.match(error, /JudgeExecutionError.*exit 2.*bad config/);
});

test("unexpected exit codes are tool errors", () => {
  assert.match(call(fake("err3", 3, "")).error, /unexpected code 3/);
});

test("missing binary (ENOENT) gives a clear message", () => {
  const { error } = call(join(scratch, "does-not-exist"));
  assert.match(error, /not found.*JUDGE_BINARY/s);
});

const realBinary =
  process.env.JUDGE_REAL_BINARY ??
  [resolve(here, "../../target/debug/cargo-judge"), resolve(here, "../../target/release/cargo-judge")].find(existsSync);

test(
  "smoke: explain-rule against a real cargo-judge binary",
  { skip: realBinary ? false : "set JUDGE_REAL_BINARY (or build cargo-judge) to run" },
  () => {
    const result = call(realBinary, ["explain-rule", "swallowed-result", "--format", "json"]);
    assert.ok(result.ok, JSON.stringify(result));
    assert.ok(JSON.stringify(result.ok).includes("swallowed-result"));
  },
);
