# judge

> Workspace-wide static analysis, CI baselines, correctness assurance, and `crates.io` publish checks for Rust.

**Website & Docs:** [casoon.github.io/judge](https://casoon.github.io/judge/) ·
**Live Examples:** [Showcase](https://casoon.github.io/judge/showcase/) ·
**Rule Registry:** [All 80 Rules](docs/reference/rules.md) ·
**Changelog:** [CHANGELOG.md](CHANGELOG.md)

<p align="center">
  <img src=".github/readme/cargo-judge.svg" alt="cargo judge run on its own source tree: a summary with the evidence-backed and advisory finding counts, the top issue rules by count, the first findings with their source locations, and next steps." width="900">
</p>

## Why judge?

`rustc` proves memory safety and types. Clippy lints individual items. Neither checks what happens **across files and crates** after a refactoring, a crate split, or an AI-agent rewrite:

- A helper gets **copied into a new module** instead of moved — both compile, and the next bugfix only lands in one copy.
- A `pub` item **loses its last caller** across the workspace, but the compiler stays silent because it is `pub`.
- One dispatcher function **absorbs all the complexity** while the diff looks small.
- A `[profile.release]` leftover ships an unoptimized binary or aborts on panic while the code relies on `catch_unwind`.
- Critical functions have **no Kani proof, fuzz target, or mutation test** — or a proof gets silently deleted later.
- A crate compiles cleanly, yet **`crates.io` would reject it** or real users hit a multi-byte string-slicing panic on day one.

`judge` (Cargo subcommand `cargo judge`, binary `cargo-judge`) catches these **structural, workspace-wide, and release-readiness issues** deterministically — without repeating anything `rustc` or Clippy already tells you.

| Question | `rustc` | Clippy | `judge` |
| --- | --- | --- | --- |
| Type, borrow & lifetime errors | Yes | — | Left to the compiler |
| Single-item style & correctness lints | Some | Yes | Left to Clippy |
| Copy-pasted code across files & crates | — | — | **Clone families (`dupes`)** |
| Unused `pub` APIs across a workspace | — | — | **Deep Tier (`dead-code`, `explain --why-live`)** |
| Complexity hotspots & refactoring priority | — | Basic | **Complexity, maintainability & `refactor` queue** |
| Crate boundaries, cycles & orphan modules | — | — | **`boundaries`, `module-graph`, `structure`** |
| Did this PR make the workspace worse? | — | — | **Baseline `compare` (exit `1` only on new evidence)** |
| Missing Kani proofs, fuzzers & mutation tests | — | — | **`assurance`, `--harness`, `assurance run`** |
| Ready to publish to `crates.io`? | — | — | **`publish-check` + agent audit skill** |

### Core principles

- **Offline & deterministic:** Zero network calls by default (crates.io checks are opt-in), no Git history, no authorship, no telemetry, no SaaS. Human-written and agent-refactored code get identical findings.
- **Honest evidence classes:** Every one of the **80 rules** declares its evidence class. **51 gating rules** (derived facts & bounded semantic results) can fail CI; **29 advisory heuristics** are listed separately and never fail a build.
- **Never rewrites your code:** `judge` ranks hotspots, traces call paths, and prints starter Kani harnesses — editing the code always stays with you.

---

## 60-Second Quickstart

Requires Rust 1.95+ (edition 2024).

```bash
# Install from crates.io
cargo install cargo-judge

# Or with the rust-analyzer Deep Tier (dead-code & why-live; slower first build)
cargo install cargo-judge --features deep
```

Run from any Rust workspace root:

```bash
cargo judge                              # 1. Compact triage report grouped by rule
cargo judge --details                    # 2. Every finding with file & line number
cargo judge --save-baseline              # 3. Accept current state -> .judge/baseline.json
cargo judge compare .judge/baseline.json # 4. CI gate: exit 1 only on NEW gating findings
```

> **Adopt on any existing codebase on day one:** Save a baseline of your current tree. Every subsequent `cargo judge compare` sorts findings into *unchanged*, *resolved*, and *introduced* — failing CI only when **new** evidence-backed findings appear.

---

## What `judge` Can Do

### 1. Code Health, Clone Families & Refactoring Queue

Find structural residue across the whole workspace without compiling it (Fast Tier):

- **Cross-file duplicate code (`cargo judge dupes`):** Groups repeated token spans into prioritized clone families across files and crates (`--mode strict|mild|weak|semantic`). Production code and tests stay separate (`--include-tests` opts tests in).
- **Complexity & Health Score (`cargo judge health --score`, `complexity`, `map`):** Measures cyclomatic & cognitive complexity, maintainability index, and syntax-level slop signals. Prints an optional 0–100 trend score + letter grade (A–F), normalized by authored LOC. Trends are only shown when compared against a compatible baseline — never a fake delta or fake perfect score.
- **Prioritized Refactoring Queue (`cargo judge refactor [PATH]`):** Ranks files by the evidence pointing at them so you know where to look first. With `--format json`, includes a ranked `next_actions` top-10 list.
- **Focused Projections & Coverage (`errors`, `tests`, `unsafe`, `slop`, `coverage`):** Drill into error handling, test quality, `unsafe` blocks, or import an existing `cargo-llvm-cov` LCOV report to flag `untested-hotspot` functions.

### 2. Workspace Architecture, Public API & Dead Code

- **Boundaries & Dependency Graph (`cargo judge boundaries`, `structure`, `module-graph`, `inspect`, `api`):**
  - Enforce allowed/forbidden crate dependencies via `judge.toml` and detect cycles.
  - Export your workspace crate graph directly: `cargo judge boundaries --graph mermaid` (or `dot`).
  - Find `unlinked-file` and `orphan-module` leftovers from each crate's real `mod` tree (`module-graph`).
  - Audit effective `[profile.release]` settings (`inspect`) for debugging leftovers or panic-strategy conflicts.
  - Check change impact for a single file: `cargo judge impact src/lib.rs`.
- **Deep Tier Dead Code (`--features deep`):** Loads the workspace into `rust-analyzer` (`ra_ap_ide`, `ra_ap_load-cargo`) for real reference resolution:
  - `cargo judge dead-code [--include-tests] [--expand]` reports `unused-pub-workspace` items with no cross-crate references and no reachability from recognized entry points, plus evidence and optional `[feature_matrix]` combinations.
  - `cargo judge explain <item-path> --why-live` prints the shortest evidenced call path from `main`, tests, or FFI (`#[no_mangle]`, `#[export_name]`, `#[wasm_bindgen]`), classifying every edge as `static`, `dynamic`, `macro`, `generated`, or `unknown`.
  - Use `--expand` (or `[deep] expand = true` in `judge.toml`) to include proc-macro expansions and `build.rs` outputs. See the [Deep Tier guide](docs/guides/deep-tier.md).

### 3. Dependency & Supply-Chain Hygiene

```bash
cargo judge deps                         # Dependency-kind hygiene & local name collisions (offline)
cargo judge deps --why syn               # Exact usages, enabled features, kind & graph paths
cargo judge deps --audit-json audit.json # Cross-reference an existing cargo-audit JSON report
cargo judge deps --check-crates-io       # Opt-in crates.io checks (requires --features network)
```

- Explains *why* any dependency is in your workspace (`--why CRATE`) without running full hygiene checks.
- With `--features network` and `--check-crates-io`, detects `phantom-crate`, `phantom-version`, `yanked-dependency`, `fresh-low-reputation-dep`, and `dep-single-maintainer`.

### 4. Correctness Assurance & Formal Verification (`assurance`)

The compiler rules out memory errors in safe code — not integer overflows in release builds, parsers that panic on hostile input, or deleted safeguards. `cargo judge assurance` guides your workspace from "tested" to "proved" in small steps:

```bash
cargo judge assurance                        # Audit 9 correctness checks & rank candidate functions
cargo judge assurance --harness fn_name      # Generate a starter Kani proof harness for one function
cargo judge assurance run                    # Run installed tools (deny/audit, Kani, fuzz; mutants opt-in)
cargo judge assurance run --dry-run          # Preview exact commands without running them
```

- **Audits 9 safeguards:** pinned toolchain, lint policy, `unsafe` policy, release overflow checks, dependency policy, mutation testing, property tests, fuzzing, and Kani model checking.
- **Matches functions to techniques:** pure integer/array functions → [Kani](https://model-checking.github.io/kani/) proofs; parsers returning `Result`/`Option` → fuzzing; string/collection builders → property tests; file-deleting functions → mutation testing.
- **Lock proofs in CI:** Declare required checks and functions in `judge.toml` so `cargo judge assurance` exits with `1` if a human or coding agent removes a proof:

```toml
[assurance]
checks = ["dependency-policy", "unsafe-policy"]
kani = ["civil_date_from_days"]
```

> `assurance run` is the only command that builds/runs workspace code or invokes external tools (it installs nothing). Mutation testing is opt-in (`--only mutation-testing` or `--mutants-file`) because mutated tests can execute real file deletions if tests are not isolated. See the [Assurance guide](docs/guides/assurance.md).

### 5. Pre-Release Crate Audit (`crates.io`) & Coding-Agent Integration

Before running `cargo publish`, see your crate the way `crates.io` and a first-time user will:

```bash
cargo judge publish-check                # Check all publishable crates (offline, no build)
cargo judge publish-check -p my-crate    # Check one specific crate
cargo judge skill install                # Install the crate-publish-audit skill for coding agents
```

- **Release blockers (`blocked`, exit `1`):** Missing description/license, invalid keywords/categories, unpublished path dependencies — anything `crates.io` would reject.
- **Crate-page gaps (`gap`):** Missing README doctests, outdated install snippets, missing `[package.metadata.docs.rs]`, missing license file in archive, bloated package content (>500 KiB of tests/benches), missing benchmarks, MSRV mismatches.
- **Bug-pattern reading list (`leads`):** Surfaces syntax leads for classic Rust traps — multi-byte `str` slicing panics, unbounded recursion, `NaN`/`inf` float parsing, silent truncation limits, WASM/FFI boundary panics, Unicode case-folding mismatches, and unnecessary `chars().collect::<Vec<char>>()`. See the [Publish check guide](docs/guides/publish-check.md).
- **Coding agents & MCP:**
  - `cargo judge skill install [--dir DIR]` installs the built-in `crate-publish-audit` agent skill (default `~/.claude/skills`) to reproduce leads, compare before/after rewrites, and check `crates.io` search ranks.
  - [`judge-mcp/`](judge-mcp/) provides an optional standalone stdio MCP server that wraps `cargo-judge --format json` for AI coding agents.

### 6. Multi-Format Reports & CI Integration

Every report command supports machine and human handoff formats:

- **Terminal (TTY):** Compact grouped reports powered by [runemark](https://github.com/casoon/runemark), honouring `NO_COLOR` (`--color auto|always|never`).
- **JSON (`--format json`):** Versioned schema written to `.judge/<command>.json` (or `--output PATH`) with a top-level `header` and triage `assessment` (`informational`, `review_recommended`, `analysis_incomplete`, `blocking_findings`).
- **SARIF 2.1.0 (`--format sarif`):** Ready for GitHub Code Scanning and IDE integrations.
- **Markdown (`--format markdown`):** Grouped executive summary written to `.judge/judge.md` for PR descriptions and review comments.
- **PDF & Live Progress:** Pipe `--renderreport` to `renderreport render - -o judge.pdf`, or stream lifecycle phases as JSON Lines with `cargo judge --progress judge-progress.jsonl`.

---

## Command Reference

### Triage, Health & Baselines

| Command | Purpose |
| --- | --- |
| `cargo judge` | Combined triage report from all default detectors (`--details` for every location) |
| `cargo judge --save-baseline` | Save current findings to `.judge/baseline.json` |
| `cargo judge compare <BASELINE>` | Compare current tree against a baseline (`exit 1` on new gating findings) |
| `cargo judge health [--score]` | Complexity hotspots, slop signals, and optional 0–100 trend score |
| `cargo judge dupes [--mode mild]` | Cross-file clone families (`strict`, `mild`, `weak`, `semantic`; `--include-tests`) |
| `cargo judge refactor [PATH]` | Evidence-backed refactoring review queue (`--format json` includes top-10 `next_actions`) |
| `cargo judge explain-rule <ID>` | Pure lookup of any of the 80 rules: evidence class, preconditions, verdict effect |

### Architecture, Structure & Deep Tier

| Command | Purpose |
| --- | --- |
| `cargo judge inspect` | Crates, source files, entry points, detected tiers, and effective release profile |
| `cargo judge structure` | Crates, targets, internal dependency edges, and structural concentration |
| `cargo judge map` | Compact workspace facts: files by aggregate complexity & largest clone families |
| `cargo judge impact <PATH>` | Crate targets and `judge` commands affected by one Rust source file |
| `cargo judge boundaries` | Enforce `judge.toml` crate boundaries & detect cycles (`--graph mermaid\|dot`) |
| `cargo judge module-graph` | Detect `unlinked-file` and `orphan-module` issues from the real `mod` tree |
| `cargo judge api` | Public API surface analysis (+ internal types in public signatures with `--features deep`) |
| `cargo judge dead-code` | **Deep Tier:** `unused-pub-workspace` items (`--include-tests`, `--expand`) |
| `cargo judge explain <ITEM> --why-live` | **Deep Tier:** shortest call path from an entry point to `<ITEM>` |

### Dependencies, Assurance, Publishing & Advisory

| Command | Purpose |
| --- | --- |
| `cargo judge deps` | Dependency-kind hygiene, collisions, `--why CRATE`, `--audit-json`, `--check-crates-io` |
| `cargo judge assurance` | Audit 9 correctness checks, rank candidates, `--harness ITEM`, or `assurance run` |
| `cargo judge publish-check [-p CRATE]` | Pre-release `crates.io` blockers, page gaps, and defect-pattern leads |
| `cargo judge skill install\|show` | Install or inspect the bundled `crate-publish-audit` coding-agent skill |
| `cargo judge errors\|tests\|unsafe\|slop` | Focused current-state projections with concrete locations |
| `cargo judge coverage` | Import `cargo-llvm-cov` LCOV or `cargo-mutants` outcomes to flag untested hotspots |
| `cargo judge patterns\|principles` | Advisory design-pattern/principle readings (`explain-pattern`, `fix-preview`) |
| `cargo judge init` | Generate a commented starter `judge.toml` in the workspace root |

Full option list and exit codes: [Commands reference](docs/reference/commands.md).

---

## Configuration & Suppressions

### Workspace configuration (`judge.toml`)

Run `cargo judge init` to generate a starter `judge.toml`. You can adjust any rule's level (`off`, `advisory`, or `gating`), configure crate boundaries, set `[assurance]` requirements, or configure Deep Tier options. Every report names active rule overrides in its header so verdicts are never relaxed silently.

### Suppressing a single finding

Name the rule and a mandatory reason at the end of the line or directly above it (a comment without a reason is an error, exit `2`):

```rust
// judge-ignore: panic-in-lib — the caller verified that the value is present
value.unwrap()
```

### Intentional duplicate code

For an intentionally parallel implementation (e.g. a protocol adapter), place a reasoned directive immediately before the function:

```rust
// judge-dupe-ignore: required external protocol shape; keeping variants parallel
fn encode_v2(/* … */) { /* … */ }
```

Use `// judge-dupe-off: <reason>` … `// judge-dupe-on` for a scoped multi-item range. Brace-delimited macros with named fields (declarative configuration) are automatically excluded from duplicate detection.

---

## Installation & Development

### Install

```bash
# From crates.io
cargo install cargo-judge

# From a local checkout
git clone https://github.com/casoon/judge.git
cd judge
cargo install --path . --force
```

### Optional Cargo features

| Feature | What it adds | Build command |
| --- | --- | --- |
| `deep` | `rust-analyzer`-based Deep Tier (`dead-code`, `explain --why-live`, internal-type leaks) | `cargo build --features deep` |
| `network` | Opt-in `crates.io` lookups for `deps --check-crates-io` (`ureq`) | `cargo build --features network` |

### Running tests

```bash
cargo build
cargo test
cargo test --features deep   # includes the Deep Tier (slower first build)
```

> **Pre-1.0 status (v0.9.0):** Interfaces and rules may still evolve between minor versions. See [MIGRATION.md](MIGRATION.md) and [CHANGELOG.md](CHANGELOG.md).

## License

Business Source License 1.1 — see [LICENSE](LICENSE). Free for any use, including production, except offering `cargo-judge` (or a modified version) to third parties as a hosted/managed service or a competing product. Converts to Apache License 2.0 four years after each version's release.
