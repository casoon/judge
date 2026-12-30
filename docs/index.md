---
title: Overview
description: What judge analyses, what it deliberately leaves out, and how this documentation is organised.
order: 0
---

judge is a Cargo subcommand (binary `cargo-judge`) for Rust workspaces. It reads the checked-out
source tree, the workspace structure from `cargo metadata`, the public APIs and the dependency
graph, and turns repeatable post-refactoring checks into deterministic, evidence-backed findings.
It runs as `cargo judge` or standalone as `cargo-judge`.

The guiding rule: anything the compiler or Clippy already tells you, judge does not repeat. It
covers structural and cross-file concerns that only become visible across a workspace:
duplication, complexity concentration, dependency hygiene, crate boundaries, public API surface,
error handling, unsafe structure and mechanical code smells.

## What it does not do

- It does not read Git history, authorship, churn or code provenance. Results apply equally to
  code written by people, generated or refactored by agents, and it works in archives, CI
  artifacts and vendored code.
- It is not a linter, formatter or security scanner. It complements Clippy and cargo-audit; an
  existing `cargo audit --json` report can be cross-referenced. Only
  [`cargo judge assurance run`](guides/assurance/#run-the-tools) starts other tools, when you call it.
- judge itself makes no network calls unless it is built with the `network` feature and asked for
  crates.io lookups. There is no SaaS, account or telemetry.
- It never writes a patch. `refactor` and `fix-preview` rank candidates and describe migrations;
  changing the code stays with you.

## Two tiers

- **Fast Tier** — no build required. Based on `syn`, Cargo metadata and the manifests. This is
  what `cargo judge` and most subcommands run.
- **Deep Tier** — loads the workspace into rust-analyzer. Compiled only with `--features deep`;
  it powers `dead-code` and `explain --why-live`. See [Deep Tier](guides/deep-tier/).

### Fast Tier limits

- Every `#[cfg(..)]` branch is read; judge evaluates no condition against the host or the
  enabled features. A finding inside code gated by an item-level `#[cfg(..)]` carries that
  condition as written (`"cfg": "<predicate>"` in its evidence), including a condition on a
  `mod foo;` declaration, which applies to the whole module file. The output is the same on
  every platform.
- Duplicate-code detection skips pairs whose conditions can never hold in the same build:
  different `target_os`, `target_arch` or `target_pointer_width` values, `unix` and `windows`,
  or `X` and `not(X)`. Any other combination counts as compatible.
- Expression-level `cfg!()`, `#[cfg_attr]`, statement- or expression-level `#[cfg]` and feature
  resolution are not considered. Macros are not expanded.

## Status

judge is early-stage software. Module-level boundaries exist only in a first form, and several
planned maintainability and dependency-hygiene rules are not implemented yet.

## How the docs are organised

- **Getting started**: install judge and run a first analysis.
- **Guides**: baselines and CI, output formats, crate boundaries, duplicate code, the Deep Tier
  and the MCP adapter.
- **Reference**: commands, the rule registry and the 0.6.0 migration. Item-level documentation
  of the library crate lives on [docs.rs](https://docs.rs/cargo-judge).
