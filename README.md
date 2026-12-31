# judge

> Deterministic post-refactoring analysis for Rust workspaces.

**Website and documentation:** [casoon.github.io/judge](https://casoon.github.io/judge/)

## Overview

`judge` analyzes the current Rust source tree, workspace structure, public APIs,
and dependency graph. It turns repeatable post-refactoring checks into
deterministic, evidence-backed findings. It is built as a Cargo subcommand
(binary `cargo-judge`), runnable both as `cargo judge` and standalone as
`cargo-judge`.

The guiding rule: anything the compiler or Clippy already tells you, `judge`
doesn't repeat. It covers structural and cross-file concerns that only become
visible across a workspace.

judge does not inspect authorship, commit history, telemetry, or code
provenance. Its results apply equally to human-written, generated, and
agent-refactored code.

Human-readable TTY reports use [runemark](https://github.com/casoon/runemark)
for consistent verdicts, evidence groups, source locations, color policy, and
next steps. JSON, SARIF, and Markdown remain explicit machine or handoff
contracts owned by judge.

See [MIGRATION.md](MIGRATION.md) for breaking changes and CLI migration details.

<p align="center">
  <img src=".github/readme/cargo-judge.svg" alt="cargo judge run on its own source tree: a summary with the evidence-backed and advisory finding counts, the top issue rules by count, the first findings with their source locations, and next steps." width="900">
</p>

## Status

Pre-1.0 (v0.8.0): interfaces and rules may still change between minor versions; see [CHANGELOG.md](CHANGELOG.md). The Fast Tier (no build required, `syn`-, Cargo-metadata-, and manifest-based) and the Deep Tier (rust-analyzer-based, behind the `deep` Cargo feature) are implemented:

- `cargo judge` — combined findings from every detector that does not require opt-in configuration; the default view is grouped for triage and `--details` lists every finding
- `cargo judge inspect` — crates, source files, and entry points detected via `cargo metadata`, plus the effective release profile of workspaces that build binaries
- `cargo judge structure` — crates, targets, internal dependency edges, and measured structural concentration
- `cargo judge complexity` — current production/test complexity rankings from the checked-out source tree
- `cargo judge map` — compact workspace facts for refactoring plans: crates and
  files ordered by measured aggregate cyclomatic complexity; production and
  test-only code stay separate, and `--include-tests` opts tests into the
  ranking; it also lists the highest-volume clone families as inspection
  candidates; JSON is versioned for tooling, not an automatic recommendation
- `cargo judge impact PATH` — deterministic change context for one discovered
  Rust source file: crate targets and judge commands that read it directly;
  it does not predict individual findings or reachability
- `cargo judge health [--score]` — current-state complexity, syntax-level slop signals, and an optional health score (see below)
- `cargo judge dupes --mode strict|mild|weak|semantic [--include-tests]` — duplicated token spans grouped into clone families; test-only code is opt-in
- `cargo judge deps [--check-crates-io] [--check-rustc-lints] [--audit-json PATH] [--why CRATE]` — dependency-kind hygiene plus local name-collision checks; the crates.io lookups (`phantom-crate`, `phantom-version`, `fresh-low-reputation-dep`, `yanked-dependency`, `dep-single-maintainer`) are opt-in because judge makes no network calls otherwise; `--audit-json` cross-references an already-generated `cargo audit --json` report against the resolved dependency graph (`known-vulnerability`) — this command never runs `cargo-audit` itself; `--why CRATE` shows one dependency's source usages, enabled features, dependency kind, and resolved graph paths instead of running the hygiene checks
- `cargo judge api` — focused public API surface analysis (the existing `api-surface` name remains available during migration); with `--features deep`, `internal_crates` in `judge.toml` adds a check for internal types in public signatures (see [Crate boundaries](docs/guides/boundaries.md#internal-crates-in-public-signatures))
- `cargo judge boundaries` — opt-in crate boundaries from `judge.toml`, plus dependency cycles; `--graph dot|mermaid` prints the crate dependency graph itself instead of checking rules
- `cargo judge assurance` — which correctness checks a workspace has (toolchain, lints, `unsafe` policy, overflow checks, dependency policy, mutation testing, property tests, fuzzing, Kani), which are missing, and which functions would gain most; `--harness ITEM` prints a [Kani](https://model-checking.github.io/kani/) harness for one of them
- `cargo judge assurance run` — runs the installed ones of these tools (cargo-deny or cargo-audit, Kani, cargo-fuzz, cargo-mutants) and sums up the results; the only command that starts them, and it installs nothing (see [Assurance](#assurance))
- `cargo judge publish-check [-p CRATE]` — what stands between the publishable crates and a release on crates.io: what the registry refuses, what a visitor misses (metadata, README, license text, archive size, benchmarks), and code to read again before others depend on it (see [Publish check](docs/guides/publish-check.md))
- `cargo judge skill install [--dir DIR]` — installs the audit skill for coding agents that ships with judge: how to turn the leads of `publish-check` into reproduced defects, compare the state before and after a large rewrite, and look up search ranks on crates.io (see [The audit skill](docs/guides/publish-check.md#the-audit-skill))
- `cargo judge errors`, `tests`, `unsafe`, `slop` — focused current-state projections with concrete locations and stated Fast-Tier limits
- `cargo judge refactor [PATH]` — deterministic, evidence-backed refactoring review queue; `--format json` includes a ranked `next_actions` summary (top 10, derived from the same candidate ranking) alongside the full candidate list; it never invents a patch
- `cargo judge module-graph` — `unlinked-file` and `orphan-module` findings from each crate's real `mod` tree
- `cargo judge coverage` — imports an existing `cargo-llvm-cov` LCOV report and flags `untested-hotspot` functions; judge never measures coverage itself
- `cargo judge patterns`, `principles` — advisory design-pattern and design-principle readings; they never affect the verdict or exit code. `explain-pattern`, `explain-principle` show one candidate's full evidence, and `fix-preview` its migration plan and affected call sites (deliberately no patch)
- `cargo judge explain-rule ID` — documentation of one rule from the static rule registry (80 rules); a pure lookup that never runs an analysis
- `cargo judge compare BASELINE` — compares the current project state with a saved findings artifact; works without Git
- `cargo judge dead-code [--include-tests]` — Deep Tier, needs `--features deep` (see below)
- `cargo judge explain <item-path> --why-live` — Deep Tier, needs `--features deep` (see below)
- `--format json|sarif|markdown` — versioned JSON on every report command (written by default to `.judge/<command>.json`, or to `--output PATH`), SARIF 2.1.0 on the report-producing commands, and Markdown for the combined review summary and baseline delta
- `--save-baseline` / `--baseline PATH` — save or compare findings against a baseline

Every written JSON artifact starts with a `header`, followed by the command payload. It
records the working directory, output path, generation timestamp, a short
command description, and an assessment (`informational`, `review_recommended`,
`analysis_incomplete`, or `blocking_findings`). The assessment is a triage
hint, not an automatic refactoring instruction.

An MCP server adapter is available separately in [`judge-mcp/`](judge-mcp/) — a thin stdio adapter that shells out to an already-built `cargo-judge` binary and returns its `--format json` output as MCP tool calls; it computes nothing itself and is not a build or install requirement of judge.

## Health Score

`cargo judge health --score` prints a score from 0–100 plus a letter grade (A ≥90, B ≥80, C ≥70, D ≥60, F below). Deductions are severity-weighted and normalized by authored-LOC density; per-crate weighting profiles are opt-in via `judge.toml`.

Honest limits:

- The score is a configurable trend index, not an objective quality ranking. The delta against a baseline is the message, not the absolute number.
- A trend is only shown with `--baseline PATH`, and only when the baseline was produced with the same score formula version and the same crate profiles. Anything else is explicitly reported as not comparable instead of showing a false delta.
- When there is no basis to compute a score (e.g. no authored lines of code), the score is reported as unavailable and judge exits with code 2 — never a fake perfect score.

## Assurance

The compiler rules out memory errors in safe code. Whether a sum overflows, a parser survives any input or a test would notice a broken safeguard needs other tools. `cargo judge assurance` leads there in small steps:

```bash
cargo judge assurance                 # what is there, what is missing, where to start
cargo judge assurance --harness ITEM  # a Kani harness for one function
cargo judge assurance run             # run the tools that are installed, except mutation testing
```

judge picks the technique from the function itself: integers and fixed arrays go to a proof with Kani, parsers to fuzzing, functions that delete files to mutation testing. `[assurance]` in `judge.toml` then states which functions must keep their proof or test, and `cargo judge assurance` exits with 1 when one is gone:

```toml
[assurance]
checks = ["dependency-policy", "unsafe-policy"]
kani = ["civil_date_from_days"]
```

`assurance run` builds and runs workspace code, and the tools may use the network. Mutation testing can delete real files when a test touches them, so it starts only with `--only mutation-testing` or `--mutants-file`. Every other default command only reads. Details and limits: [Assurance guide](docs/guides/assurance.md).

## Deep Tier (`--features deep`)

The Deep Tier loads the workspace into rust-analyzer (`ra_ap_ide`, `ra_ap_load-cargo`) to work with real reference data instead of syntax-level guesses. Building it compiles the `ra_ap_*` crates, which takes noticeably longer than the default build.

- `cargo judge dead-code [--include-tests]` — reports `unused-pub-workspace`: `pub` items with no reference from another workspace crate **and** no reachability from a recognized entry point of their own crate. This means "no use found in the examined view", not proven dead. `--include-tests` counts `#[test]`-only references as usage (off by default). Findings carry evidence (root-set size, searched crates, confidence reason) so you can judge the confidence yourself. `[feature_matrix] combinations` in `judge.toml` additionally checks reachability under the feature sets you ship (see [Feature combinations](docs/guides/deep-tier.md#feature-combinations)).
- `cargo judge explain <item-path> --why-live` — the shortest evidenced call path from a recognized entry point (`fn main` in bins/examples; tests and benches with `--include-tests`; `#[no_mangle]`/`#[export_name]`/`#[wasm_bindgen]` always) to the item. Each edge is classified as `static`/`dynamic`/`macro`/`generated`/`unknown`.

Known limits: by default the workspace is loaded without a proc-macro server and without running build scripts, so code produced by proc macros or `build.rs` is invisible to the analysis. `--expand` (or `[deep] expand = true` in `judge.toml`) loads both; see the [Deep Tier guide](docs/guides/deep-tier.md). Generic registration macros are not recognized either — an item that is only reached through one can be reported as unused.

## Why judge

- Deterministic findings, meant to be as readable for coding agents as for humans
- No linter, no formatter, no security scanner — it complements Clippy/cargo-audit, not replaces them
- No SaaS, no telemetry, no account

## Install

Requires Rust 1.95+ (edition 2024).

### Build from source

```bash
git clone https://github.com/casoon/judge.git
cd judge
cargo build --release
./target/release/cargo-judge --help
```

### crates.io

```bash
cargo install cargo-judge
```

### cargo install (local path)

```bash
cargo install --path . --force
```

## Usage

```bash
cargo judge                    # compact, structured combined triage report
cargo judge --color always     # force terminal colors (even with NO_COLOR set)
cargo judge --details          # every combined finding and source location
cargo judge --format markdown  # review report, written to .judge/judge.md
cargo judge --renderreport | renderreport render - -o judge.pdf  # the same report as a PDF (needs renderreport)
cargo judge inspect            # crates, entry points, detected tiers
cargo judge structure          # current workspace architecture
cargo judge complexity         # measured complexity concentrations
cargo judge refactor           # ranked evidence-backed review queue
cargo judge map --format json  # writes compact facts to .judge/map.json
cargo judge dupes --format json --output reports/dupes.json
cargo judge map --include-tests # include test-only code in map ranking
cargo judge impact src/lib.rs  # direct analysis and Cargo-target context
cargo judge --progress judge-progress.jsonl  # live, versioned JSONL phases
cargo judge dupes --mode mild  # production duplicate spans (test code: --include-tests)
cargo judge deps --format json # dependency findings as JSON
cargo judge assurance          # correctness checks: present, missing, where to start
cargo judge publish-check      # is a crate ready for crates.io
cargo judge skill install      # the audit skill for coding agents, to ~/.claude/skills
cargo judge assurance run --dry-run  # the verifier, fuzzer and test commands that would run
cargo judge deps --why syn      # one dependency's usages, features, kind, and graph paths
cargo judge health --score     # health score, 0-100 + letter grade
cargo judge --save-baseline    # save .judge/baseline.json
cargo judge --baseline .judge/baseline.json
cargo judge compare .judge/baseline.json  # current project state versus saved baseline
cargo judge dead-code          # Deep Tier — binary must be built with --features deep
```

`cargo judge --progress PATH` is available for the bare combined run. It
writes a flushed JSON Lines event stream to `PATH`; JSON reports are written
to `.judge/judge.json` by default (or `--output PATH`), while TTY/SARIF stay
on stdout. Each record has `schema_version`, `sequence`,
`event` (`phase_started`/`phase_completed`, and a final `run_completed` or `run_failed` with
phase `run`), and `phase`; it reports analysis
lifecycle only, never provisional findings.

The normal `cargo judge` terminal view is deliberately compact: it groups
evidence-backed findings and advisory heuristics by rule and shows a
representative location for each group. Use `cargo judge --details` for every
location, or `cargo judge --format json` for the complete versioned artifact.
Its TTY view uses color only on an interactive terminal and honours `NO_COLOR`;
use `--color always` or `--color never` to override that policy.

`cargo judge --format markdown` renders the same grouped summary as Markdown
for pull-request descriptions, issue comments, or other review handoffs: an
executive summary, evidence-backed and advisory groups with counts and
representative locations, and a next-steps section — never a raw per-finding
dump. It is written to `.judge/judge.md` by default, or to `--output PATH`.

## Suppressing a Finding

To accept a single finding, name the rule and the reason in a comment at the end of the reported
line or directly before it:

```rust
// judge-ignore: panic-in-lib — the caller checked that the value is present
value.unwrap()
```

The finding is dropped before the baseline, the verdict and the score, and the combined report
counts it as an inline suppression. A comment without a reason is an error (exit 2). To turn a
rule off for the whole workspace, set its level in `judge.toml`; see
[Rules](docs/reference/rules.md#suppress-a-single-finding) for both.

## Intentional Duplicate Code

For a clearly intentional duplicate — for example an externally specified
protocol adapter or a deliberately parallel implementation — put a reasoned
comment immediately before each affected function:

```rust
// judge-dupe-ignore: required external protocol shape; keeping variants parallel
fn encode_v2(/* … */) { /* … */ }
```

The directive suppresses only that next function body. It requires a
non-empty reason and fails if it is not directly followed by a function, so a
stale comment cannot silently suppress unrelated code. Use it sparingly: it
documents an intentional exception; it is not a replacement for extracting a
shared abstraction. `// judge-dupe-off: <reason>` … `// judge-dupe-on` remains
available for a deliberately scoped multi-item range.

`dupes` treats a brace-delimited macro call with named fields (for example
`candidate! { evidence: ..., migration: ... }`) as declarative configuration,
not duplicated executable code. Ordinary macro calls remain part of the token
analysis.

The `map`, `impact`, and progress JSON contracts are covered by CLI tests, so
tooling can rely on their schema versions and their separation from stdout.

## Development

```bash
cargo build
cargo test
cargo test --features deep   # includes the Deep Tier (slow first build)
```

Optional Cargo feature:

| Feature | What it adds | Build command |
|---|---|---|
| `deep` | rust-analyzer-based deep tier (`ra_ap_ide`, `ra_ap_load-cargo`) | `cargo build --features deep` |
| `network` | opt-in crates.io lookups for `deps --check-crates-io` (`ureq`) | `cargo build --features network` |

## License

Business Source License 1.1, see [LICENSE](LICENSE). Free for any use,
including production, except offering `cargo-judge` (or a modified version)
to third parties as a hosted/managed service or a competing product.
Converts to Apache License 2.0 four years after each version's release.
