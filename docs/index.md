---
title: Overview
description: What judge analyses, how its Fast and Deep tiers work, what it deliberately leaves out, and how this documentation is organised.
order: 0
---

`judge` is a Cargo subcommand (binary `cargo-judge`) for Rust workspaces. It reads the checked-out
source tree, the workspace structure from `cargo metadata`, the public APIs, and the dependency
graph, turning repeatable post-refactoring, correctness, and release checks into deterministic,
evidence-backed findings. It runs as `cargo judge` or standalone as `cargo-judge`.

The guiding rule: anything the compiler or Clippy already tells you, `judge` does not repeat. It
covers structural, cross-file, and release-readiness concerns that only become visible across a
workspace.

## What judge checks at a glance

| Area | Key commands | What you get |
| --- | --- | --- |
| **Triage & code health** | `cargo judge`, `dupes`, `health --score`, `refactor`, `map` | Cross-file clone families, complexity hotspots, maintainability index, optional 0–100 trend score, and a ranked refactoring queue. |
| **Architecture & boundaries** | `structure`, `boundaries`, `module-graph`, `api`, `inspect`, `impact` | Crate boundary enforcement, dependency cycles, Mermaid/DOT graphs, unlinked files, orphan modules, public API surface, and release-profile checks. |
| **Deep Tier dead code** | `dead-code`, `explain <item> --why-live` (`--features deep`) | `rust-analyzer`-backed cross-crate reachability for `unused-pub-workspace` items and shortest call paths from entry points. |
| **CI baselines & reports** | `--save-baseline`, `compare`, `--format json\|sarif\|markdown` | Snapshot today's state and fail CI (`exit 1`) only on *new* gating findings. Heuristics never block merges. |
| **Dependencies** | `deps`, `deps --why CRATE`, `--audit-json`, `--check-crates-io` | Dependency-kind hygiene, local name collisions, exact usages/features/paths for any crate, and opt-in crates.io checks. |
| **Correctness assurance** | `assurance`, `assurance --harness`, `assurance run` | Audit 9 workspace safeguards (toolchain, lints, unsafe, overflow checks, deny/audit, proptest, fuzzing, mutants, Kani), generate starter Kani harnesses, run installed tools, and lock required proofs in `judge.toml`. |
| **Pre-release & coding agents** | `publish-check`, `skill install`, `judge-mcp` | `crates.io` release blockers, crate-page gaps, a reading list of subtle Rust bug patterns, a bundled agent audit skill, and a local MCP stdio adapter. |

## What it does not do

- **No Git history or authorship:** Results apply equally to human-written, generated, and
  agent-refactored code, and work in archives, CI artifacts, and vendored trees.
- **No compiler/Clippy duplication:** It complements Clippy and `cargo-audit`; an existing
  `cargo audit --json` report can be cross-referenced. Only
  [`cargo judge assurance run`](guides/assurance/#run-the-tools) starts other tools, when you
  explicitly invoke it.
- **Offline by default:** `judge` makes no network calls unless built with `--features network` and
  asked for crates.io lookups. There is no SaaS, account, or telemetry.
- **No automatic patches:** `refactor` and `fix-preview` rank candidates and describe migrations;
  changing the code stays with you.

## Two tiers

- **Fast Tier** — no build required. Based on `syn`, Cargo metadata, and manifests. This is what
  `cargo judge` and almost every subcommand runs.
- **Deep Tier** — loads the workspace into `rust-analyzer`. Compiled only with `--features deep`;
  powers `dead-code`, `explain --why-live`, and internal-type leak checks in `api`. See
  [Deep Tier](guides/deep-tier/).

### Fast Tier limits

- Every `#[cfg(..)]` branch is read; `judge` evaluates no condition against the host or enabled
  features. A finding inside code gated by an item-level `#[cfg(..)]` carries that condition as
  written (`"cfg": "<predicate>"` in its evidence), including a condition on a `mod foo;`
  declaration, which applies to the whole module file. Output is identical on every platform.
- Duplicate-code detection skips pairs whose conditions can never hold in the same build:
  different `target_os`, `target_arch`, or `target_pointer_width` values, `unix` and `windows`,
  or `X` and `not(X)`. Any other combination counts as compatible.
- Expression-level `cfg!()`, `#[cfg_attr]`, statement- or expression-level `#[cfg]`, and feature
  resolution are not considered. Macros are not expanded.

## How the docs are organised

- **Getting started:** [Installation](getting-started/installation/) and
  [Quickstart](getting-started/quickstart/) — get your first report and baseline in minutes.
- **Guides:** [Baselines and CI](guides/baselines-and-ci/), [Output formats](guides/output-formats/),
  [Crate boundaries](guides/boundaries/), [Duplicate code](guides/duplicate-code/),
  [Deep Tier](guides/deep-tier/), [Assurance](guides/assurance/),
  [Publish check & audit skill](guides/publish-check/), and the [MCP adapter](guides/mcp/).
- **Reference:** [Commands](reference/commands/), all 80 [Rules](reference/rules/), and
  [Migration](reference/migration/). Item-level library docs live on
  [docs.rs](https://docs.rs/cargo-judge).
