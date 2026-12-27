// Lightweight tests for the cargo-judge subprocess wrapper (node:test, no extra
// dependencies). Run via `npm test` (builds first). JUDGE_BINARY is read when
// dist/judge.js is first imported, so each scenario runs in a child process.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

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
[ -n '${json}' ] && printf '%s' '${json}' > "$out"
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

test("exit code 2 falls back to the errors in the artifact", () => {
  const artifact = '{"header":{},"errors":["src/a.rs: failed to parse"]}';
  const { error } = call(fake("err2artifact", 2, artifact));
  assert.match(error, /exit 2.*src\/a\.rs: failed to parse/);
});

test("a run that only prints a status line returns that line", () => {
  const path = join(scratch, "status");
  writeFileSync(path, "#!/bin/sh\necho 'baseline saved: x (0 findings)'\n");
  chmodSync(path, 0o755);
  assert.deepEqual(call(path), { ok: { status: "baseline saved: x (0 findings)" } });
});

test("no artifact and no output is a tool error", () => {
  assert.match(call(fake("silent", 0, "")).error, /wrote no JSON artifact/);
});

test("unexpected exit codes are tool errors", () => {
  assert.match(call(fake("err3", 3, "")).error, /unexpected code 3/);
});

test("missing binary (ENOENT) gives a clear message", () => {
  const { error } = call(join(scratch, "does-not-exist"));
  assert.match(error, /not found.*JUDGE_BINARY/s);
});

function discoverBuiltBinary() {
  const repoRoot = resolve(here, "../..");
  const candidates = [
    resolve(repoRoot, "target/debug/cargo-judge"),
    resolve(repoRoot, "target/release/cargo-judge"),
  ];
  const meta = spawnSync("cargo", ["metadata", "--format-version", "1", "--no-deps"], {
    cwd: repoRoot,
    encoding: "utf8",
  });
  if (meta.status === 0 && meta.stdout) {
    try {
      const { target_directory } = JSON.parse(meta.stdout);
      if (target_directory) {
        candidates.push(
          join(target_directory, "debug/cargo-judge"),
          join(target_directory, "release/cargo-judge"),
        );
      }
    } catch {
      // Fall back to default target/ paths.
    }
  }
  return candidates.find(existsSync);
}

const realBinary = process.env.JUDGE_REAL_BINARY ?? discoverBuiltBinary();

test(
  "smoke: explain-rule against a real cargo-judge binary",
  { skip: realBinary ? false : "set JUDGE_REAL_BINARY (or build cargo-judge) to run" },
  () => {
    const result = call(realBinary, ["explain-rule", "swallowed-result", "--format", "json"]);
    assert.ok(result.ok, JSON.stringify(result));
    assert.ok(JSON.stringify(result.ok).includes("swallowed-result"));
  },
);

test("only tools that write or can run workspace code are not marked read-only", async () => {
  const client = new Client({ name: "judge-mcp-test", version: "0.0.0" });
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [resolve(here, "../dist/index.js")],
      stderr: "ignore",
    }),
  );
  try {
    const { tools } = await client.listTools();
    const notReadOnly = tools.filter((tool) => !tool.annotations.readOnlyHint);
    assert.deepEqual(notReadOnly.map((tool) => tool.name).sort(), [
      "dead_code",
      "inspect_symbol",
      "save_baseline",
    ]);
    assert.ok(notReadOnly.every((tool) => tool.annotations.destructiveHint));
  } finally {
    await client.close();
  }
});

test(
  "smoke: every Fast Tier tool passes arguments the real CLI accepts",
  { skip: realBinary ? false : "set JUDGE_REAL_BINARY (or build cargo-judge) to run" },
  async () => {
    const workspace = join(scratch, "workspace");
    mkdirSync(join(workspace, "src"), { recursive: true });
    writeFileSync(
      join(workspace, "Cargo.toml"),
      '[package]\nname = "fixture"\nversion = "0.1.0"\nedition = "2021"\n\n[workspace]\n',
    );
    writeFileSync(join(workspace, "src/lib.rs"), "pub fn hello() {}\n");

    const client = new Client({ name: "judge-mcp-test", version: "0.0.0" });
    await client.connect(
      new StdioClientTransport({
        command: process.execPath,
        args: [resolve(here, "../dist/index.js")],
        env: { ...process.env, JUDGE_BINARY: realBinary },
        stderr: "ignore",
      }),
    );
    try {
      const run = async (name, args = {}) => {
        const result = await client.callTool({
          name,
          arguments: { workspace_root: workspace, ...args },
        });
        assert.ok(!result.isError, `${name}: ${result.content[0].text}`);
        return JSON.parse(result.content[0].text);
      };

      assert.match((await run("save_baseline", { scope: "all" })).status, /^baseline saved:/);
      const delta = await run("compare", { baseline: ".judge/baseline.json" });
      assert.equal(delta.verdict, "pass");
      await run("analyze", { baseline: ".judge/baseline.json" });
      await run("health", { score: true, show_cascades: true, include_generated: true });
      await run("dupes", {
        mode: "weak",
        min_tokens: 30,
        include_generated: true,
        include_tests: true,
      });
      await run("explain_finding", { rule_id: "swallowed-result" });
      await run("review", { command: "inspect" });
      await run("review", { command: "structure" });
      await run("review", { command: "patterns" });
      await run("review", { command: "principles" });
      assert.match((await run("review", { command: "boundaries" })).status, /no judge\.toml/);
    } finally {
      await client.close();
    }
  },
);
