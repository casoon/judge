# Changelog

All notable changes to this project are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Release dates are the dates the
versions were published on crates.io.

## [Unreleased]

## [0.9.0] - 2026-12-31

### Added

- **assurance:** `cargo judge assurance` shows which correctness checks a workspace has (toolchain, lints, `unsafe` policy, overflow checks, dependency policy, mutation testing, property tests, fuzzing, Kani), which are missing, and which functions would gain most; `--harness ITEM` prints a Kani harness. Also available through judge-mcp `review`. Details: [Assurance](https://casoon.github.io/judge/docs/guides/assurance/).
- **assurance:** `cargo judge assurance run` runs cargo-deny or cargo-audit, Kani, cargo-fuzz and cargo-mutants where they are installed and set up, and sums up the results. It is the only command that starts these tools; mutation testing runs only when named, because changed code can delete real files. Details: [Run the tools](https://casoon.github.io/judge/docs/guides/assurance/#run-the-tools).
- **assurance:** `[assurance]` in `judge.toml` names checks and functions that must keep their proof or test; `cargo judge assurance` exits with 1 when one is gone. Details: [Require a proof or test](https://casoon.github.io/judge/docs/guides/assurance/#require-a-proof-or-test).
- **publish-check:** `cargo judge publish-check` shows for every publishable crate what crates.io would refuse, what is missing on its page (metadata, README, license text, archive size, benchmarks), and places in the code where a known trap is possible. Also available through judge-mcp `review`. Details: [Publish check](https://casoon.github.io/judge/docs/guides/publish-check/).
- **publish-check:** three new kinds of places to read again: text cut from its end (`v[v.len() - 9..]`), address and length of a text as a cache key, and a limit that ends the work with an empty result. A new `msrv` gap appears when a library uses let chains but `rust-version` is below 1.88. Details: [Leads](https://casoon.github.io/judge/docs/guides/publish-check/#leads).
- **skill:** `cargo judge skill install` installs the audit skill for coding agents that now ships with judge; `skill show` prints it. Details: [The audit skill](https://casoon.github.io/judge/docs/guides/publish-check/#the-audit-skill).

### Changed

- **Contributors:** the crate is published to crates.io from a tag workflow (`release-crates.yml`) through Trusted Publishing, after approval in the `crates-io` environment.
- **health, patterns, principles, map, structure, complexity, dead-code:** each source file is now read and parsed once per run (about 3–4× faster on this repository); output is unchanged.
- **judge-mcp:** `dupes` accepts `include_tests`, `dead_code` and `inspect_symbol` accept `expand` and are no longer marked read-only, because `expand` runs workspace code, and `review` also covers `inspect`, `patterns` and `principles`.
- **Manifest findings:** a finding about a dependency or feature points to the `Cargo.toml` line that declares it instead of line 1, in a workspace also in the member's manifest, so a `judge-ignore` comment can drop a single one. A comment on line 1 has to move there, and code scanning may list findings from a member as new once. Details: [Rules](https://casoon.github.io/judge/docs/reference/rules/#suppress-a-single-finding).
- **Pages:** the documentation covers `judge-ignore` comments ([Rules](https://casoon.github.io/judge/docs/reference/rules/#suppress-a-single-finding)), `internal_crates` ([Crate boundaries](https://casoon.github.io/judge/docs/guides/boundaries/#internal-crates-in-public-signatures)) and `[feature_matrix] combinations` ([Deep Tier](https://casoon.github.io/judge/docs/guides/deep-tier/#feature-combinations)).
- **Pages:** the project site uses the current shared theme (0.30.4).
- **Pages:** the footer links the matching CASOON service page.
- **Project site:** examples and the start-page terminal scene show judge 0.8.0 output on its own source tree.

### Fixed

- **api:** the terminal report prints separate `undocumented public items` and `semver hazards` counts and includes the rule id on every finding line; out-of-line `#[cfg(test)] mod` files are no longer counted as public API.
- **assertion-free-test:** a `#[test]` function delegating to an intra-file helper that itself contains an assertion path is no longer reported.
- **Baselines:** a new finding is reported as introduced even when another finding of the same rule and file was fixed in the same change; it used to count as unchanged and pass the verdict. Baselines saved from now on also record the item of each finding (`item_path`). Details: [Compare](https://casoon.github.io/judge/docs/guides/baselines-and-ci/#compare).
- **boundaries:** `--config` with a path that does not exist exits with 2 instead of reporting that there is nothing to check, and `--graph` rejects `--format`, `--output` and baseline flags instead of ignoring them.
- **CLI:** `--save-baseline` together with `--baseline` (and `--save-pattern-baseline` with `--pattern-baseline`) is a usage error; it used to skip the comparison, overwrite the baseline and exit with 0.
- **dead-code:** a `pub` type, const or static used inside its own crate is no longer reported as unused, and private helpers called only from trait impls are no longer reported in binaries and unpublished crates.
- **dead-code, explain:** a function called through a renamed import (`use health::run as run_health`) or from inside a `macro_rules!` macro counts as used, together with the functions it calls; `--why-live` shows the path. Helpers in test files and functions switched off by `#[cfg]` are no longer reported by `unreachable-from-entry`.
- **dead-trait-impl:** calls inside macros such as `println!`, calls by path (`Type::method()`) and calls through `dyn Trait` count as use of an impl.
- **deps:** a dependency used only in macro or attribute arguments (`#[derive(serde::Serialize)]`, `#[serde(with = "…")]`, `println!("{}", dep::x())`) or through `extern crate` counts as used, also in `deps --why`; a feature named in `required-features` or read as `CARGO_FEATURE_*` no longer counts as unused.
- **Determinism:** `duplicate-code` findings keep the same order in every run, and saving a baseline of an unchanged tree writes an identical file.
- **dupes:** `--mode strict` no longer crashes on, or compares the wrong text of, a file that starts with a byte order mark or a shebang.
- **dupes:** clones between functions of one name in the same file, such as several `impl From<_>` blocks of one type, are found.
- **dupes, patterns:** `level = "off"` in `judge.toml` also hides the clone families in `dupes` and the candidates in `patterns`.
- **dupes, map:** out-of-line `#[cfg(test)] mod` files are treated as test code like inline `#[cfg(test)]` modules.
- **explain:** `--why-live` finds a function in a file module by its full path (`my_crate::parser::parse`, `crate::parser::parse`); it used to report that no such function exists.
- **feature-gated-dead-code:** types, traits, consts and statics are reported only when nothing refers to them; every one of them used to be reported. The public API of a publishable library, trait methods, proc macros and functions in a `const` or `static` table are reported only when no combination compiles them in, and test code only with `--include-tests`. A combination with an unknown feature is a configuration error (exit 2); it used to be checked without any features.
- **health:** `--score` exits with 2 when a source file cannot be parsed. Such a file used to count as clean code and could raise the score to 100.
- **internal-leak:** crates in `internal_crates` with a hyphen in their name or a custom `[lib] name` are matched; they were accepted but never reported.
- **judge-mcp:** `compare` works again, `save_baseline` no longer reports an error after saving, and an incomplete analysis returns the list of errors.
- **mutation-survivor:** `--mutants-json` also reads reports whose mutants have no `name`, and a survivor in a file that no longer exists is listed as an analysis error instead of ending the run with 2.
- **panic-in-lib, unsafe-surface, unsafe-density, integer-cast-risk, api-surface, hardcoded-secret:** `#[test]` functions, inline `#[cfg(test)]` items and files under `tests/` or `benches/` are excluded consistently across security rules; for `panic-in-lib` and `api-surface` the same holds for `examples/` and `build.rs`.
- **principles:** calling a function of the same name on another type (`HashMap::new()` in `Cache::new`, `self.map.len()` in `len`) is no longer reported as unbounded recursion, and `parse-dont-validate` checks every parameter instead of stopping at the first non-primitive one.
- **unlinked-file:** a module next to a target root (`mod common;` in `tests/it.rs`, `mod args;` in `src/bin/tool.rs`) is resolved instead of reported.
- **unsafe-surface:** a `// SAFETY:` comment that wraps over several lines is recognized, and `/*` or `//` inside a string literal no longer hides or invents comments (also for the comment rules and `swallowed-result`).
- **Workspace scan:** files of a nested package with its own `Cargo.toml`, such as an excluded `fuzz/` directory, are no longer attributed to the enclosing crate.
- **workspace-dep-drift:** several requirements for one dependency within a single crate are no longer reported as drift.
- **yanked-dependency:** path, git and alternate-registry packages are no longer looked up, so `deps --check-crates-io` does not send their names to crates.io.

### Security

- **Dependencies:** `Cargo.lock` uses `serde_json` and `url` versions without the known advisories (RUSTSEC-2026-0650, -0649, -0659, -0592), so `cargo install cargo-judge --locked` gets them.

## [0.8.0] - 2026-11-24

### Added

- **release-profile-hazard:** reports `opt-level = 0` or `debug-assertions = true` in the
  effective release profile of a workspace that builds binaries, at the manifest or
  `.cargo/config.toml` line. Details:
  [Release profile](https://casoon.github.io/judge/docs/reference/rules/#release-profile).
- **panic-strategy-conflict:** reports `panic = "abort"` in the release profile when non-test
  code calls `std::panic::catch_unwind`.
- **`inspect`:** prints the effective release profile and the custom profiles that inherit from
  it, and gains `--format json`.
- **Deep tier:** `--expand` on `dead-code` and `explain --why-live` expands proc macros and
  runs build scripts, so references from generated code count. Details:
  [Deep Tier](https://casoon.github.io/judge/docs/guides/deep-tier/#--expand).
- **`--renderreport`:** the bare `cargo judge` run prints its review report as a request for [renderreport](https://github.com/casoon/renderreport) instead of text (`cargo judge --renderreport | renderreport render - -o judge.pdf`). Same sections as `--format markdown`; judge itself gets no new dependency.
- **`cfg` conditions:** a finding in code gated by an item-level `#[cfg(..)]` (including a gated
  `mod foo;` and everything in its file) carries the condition as written in its evidence
  (`"cfg": "<predicate>"`); `--details`, Markdown and SARIF show it as well. Nothing is evaluated
  against the host, so the output is the same on every platform.
- **SARIF:** every result carries a position-independent `partialFingerprints` entry, so code
  scanning keeps matching a finding after an edit above it moves its line. Analysis errors appear
  as tool notifications and mark the invocation as unsuccessful.

- **Report:** the combined `cargo judge` run lists the source files that syntax-based rules could
  not read or parse, with reason, line and column, in every format (JSON
  `analysis_universe.unparsed_files`). Exit codes are unchanged. Details:
  [Output formats](https://casoon.github.io/judge/docs/guides/output-formats/#json).

- **`init`:** `cargo judge init` writes a commented starter `judge.toml` and refuses to overwrite
  an existing one. It used to print a notice only.
- **`--progress`:** the event stream ends with a `run_completed` or `run_failed` record (phase
  `run`), so a consumer can tell a finished run from an aborted one.
- **judge.toml:** `[rules.<id>] level = "off" | "advisory" | "gating"` switches any rule off or
  changes whether it gates the verdict; every report lists the active overrides. Details:
  [Rule levels](https://casoon.github.io/judge/docs/reference/rules/#rule-levels).
- **judge-mcp:** tools `review` (focused views such as `structure`, `slop`, `deps`), `compare`
  and `save_baseline`; `JUDGE_TIMEOUT_MS` kills a run that hangs.

### Changed

- **Pages:** the start page opens with the problem judge solves (what a refactoring leaves
  behind, what rustc and Clippy do not see) and links a new Use cases page.
- **`--color auto`:** an empty `NO_COLOR` counts as unset, as no-color.org specifies, and
  `TERM=dumb` turns colour off. The terminal output uses runemark 0.10.
- **`duplicate-code`:** copies whose `#[cfg(..)]` conditions exclude each other (such as
  `cfg(unix)` and `cfg(windows)`, or `feature = "a"` and `not(feature = "a")`) no longer form a
  clone family. Rule revision 3.
- **Pages:** the project site uses the current shared theme (0.17.0).
- **Combined run:** each source file is read and parsed once per run and shared by all
  syntax-based rules, instead of once per rule.
- **Library API:** `AnalysisUniverse` gains `unparsed_files` and `with_unparsed_files`; the new
  `judge::parse` module exposes `with_parse_session`, `ParseSummary` and `UnparsedFile`.
- **`dead-code` (deep tier):** the command loads rust-analyzer once for `dead-code`,
  `dead-trait-impl` and the structural checks instead of three times.
- **Library API:** `dead_code`, `dead_trait_impl` and `slop_structural_deep` gain
  `analyze_workspace_with`, which takes an already loaded `DeepContext`.
- **judge-mcp:** `save_baseline` is its own tool, marked as writing; the analysis tools no
  longer take `save_baseline` and are read-only for real.
- **Dependency cycles:** at most 1000 cycles are reported per graph, and the search skips
  branches that cannot lead back to the start, so a dense graph no longer takes exponential time.
- **Test-code detection:** one shared `#[cfg(..)]` check now decides what is test-only code in
  every rule. `cfg(all(test, ..))` counts, while `cfg(not(test))` and `cfg(any(test, ..))` no
  longer do; items behind them are analysed as production code.
- **`untested-hotspot`:** flags high-complexity, mostly uncovered functions without a churn
  criterion (judge reads no Git history). Before, `cargo judge coverage` could never report it.

### Removed

- **Library API:** `Delta::code_introduced`, `Delta::rule_introduced`, `Delta::tri_verdict` and
  `TriVerdict`; `Baseline::new` lost its unused commit argument and `baseline::diff` its two
  ignored arguments (`touched_files`, `current_rule_revisions`).
- **Library API:** `judge::rules::slop_structural::churn_hotspots` and the `CHURN_HOTSPOT_*`
  constants; the rule had no caller since judge stopped reading Git history.

### Fixed

- **`panic-in-lib`:** a full-range reborrow `v[..]` is no longer reported; it cannot panic.
- **`panic-in-lib`, `unsafe-surface`, `integer-cast-risk`:** files reached only through a
  `#[cfg(test)] mod` declaration are test code and no longer analyzed as library code.
- **`swallowed-result`:** a `let _ = ...;` with a comment on the same line or directly above
  it is no longer reported; the comment documents the discard as intentional.
- **`conversational-artifact`:** "here is"/"here's" only counts when it opens the comment, so
  rationale comments like "a send failure here is expected" are no longer reported.
- **`panic-in-lib`:** `v[x % v.len()]` is no longer reported after an early-return guard
  `if v.is_empty() { return ..; }` (or `v.len() == 0`) in the same function that leaves `v`
  unchanged afterwards.
- **`deps --check-rustc-lints`:** `unused-dependency` finds nothing on cargo 1.100 and newer, where cargo reports unused dependencies itself (`cargo::unused_dependencies`) and rustc's lint no longer appears in the JSON messages. The rule now also reads cargo's warning from its stderr; a dependency that only tests or examples use is still not reported.
- **`dead-enum-variant` (deep tier):** findings state that construction sites inside macro
  invocations are not scanned.
- **`deps`:** a dependency used only from a file declared by `#[cfg(test)] mod x;` is a
  dev-only usage, like one inside an inline `#[cfg(test)]` module.
- **`coverage`:** a merged LCOV report that lists a file in several records adds the hit counts
  up instead of keeping only the last record.
- **`health`:** the slop block lists `silent-default`, `context-free-propagation` and
  `debug-format-leak`, and no longer the never-emitted `churn-hotspot`.
- **Baselines:** a finding that only moved because of an edit above it is no longer reported as
  resolved plus introduced; `--baseline` matches the rest per rule and file.
- **`dupes --mode strict`:** no longer panics on a doc comment inside a duplicated body.
- **`dupes`:** a checkout below a `tests/` or `benches/` directory is no longer skipped; only
  directories inside the package count.
- **`panic-in-lib`:** detects `panic!(..);` written as a statement.
- **JSON output:** `--format json --save-baseline` and `boundaries --format json` without a
  `judge.toml` print their status line instead of failing with exit 2.
- **JSON header:** the assessment counts findings of `slop`, `errors`, `tests` and `unsafe`, and
  the `analysis_errors` of `map`, `structure`, `complexity` and `refactor`.
- **`unreachable-from-entry` (deep tier):** no longer reports non-`pub` types, trait-impl methods,
  tests, proc-macro or build-script functions and functions named in a same-file `const`/`static`;
  a publishable library's public API counts as entry points. Findings state the macro limit.
- **`connectivity-drop` (deep tier):** no longer reports `fn main`, test helpers, FFI exports and
  proc-macro entry points.
- **`deps --check-crates-io`:** path, git and alternate-registry dependencies are no longer looked
  up on crates.io, so internal crates are not reported as phantom crates and their names are not
  sent out.
- **Dependencies:** a renamed dependency (`package = ".."`) with a `-` in its alias is matched
  against its `_` identifier in code.
- **`deps --audit-json`:** a file that is not a `cargo audit --json` report is an error instead of
  "no vulnerabilities".
- **`judge.toml`:** a misspelled key in `[[boundary]]` or `[[module_boundary]]` is rejected, and a
  `[[boundary]]` with neither `forbidden` nor `required` is an error instead of a rule that never
  fires.
- **CLI help and README:** removed remaining `todo.md` references and the outdated note that
  module-level boundaries are missing.
- **`module-graph`:** `mod x;` inside an inline `mod { .. }` resolves below it, and
  `pub use self::x::Y` counts as a reference to `x`; a bare `use x::Y;` inside an inline module
  does too.
- **`slop`, `errors`, `tests`, `unsafe`:** honour `// judge-ignore` comments like the other
  commands.

## [0.7.1] - 2026-10-31

### Changed

- **CLI help and `explain-rule`:** removed references to the internal, unpublished `todo.md`.
- **README:** lists every subcommand and the `network` feature.
- **Project site:** the start page shows an animated terminal scene from real judge output and
  a diagram of the baseline-to-verdict flow; install variants, `judge.toml`, the CI step and the
  deep tier are covered in the [documentation](https://casoon.github.io/judge/docs/).
- **Docs:** the [Baselines and CI](https://casoon.github.io/judge/docs/guides/baselines-and-ci/)
  guide shows how `cargo judge compare` reaches its verdict and exit code as a diagram.
- **Project site:** the start page now carries a release teaser and an FAQ (theme 0.11.1).

### Fixed

- **Docs:** the library API docs build without warnings, with and without `--all-features`;
  links to private, feature-gated or removed items are now plain code spans.

## [0.7.0] - 2026-08-29

### Added

- `cargo judge deps --why CRATE` shows one dependency's source usages, enabled features,
  dependency kind and resolved graph paths.
- `cargo judge refactor --format json` includes a ranked `next_actions` summary (top 10),
  derived from the same candidate ranking as the full list.

### Changed

- Source reorganised into `rules/`, `advisory/` and `commands/`. Library paths moved from
  `judge::X` to `judge::rules::X` and `judge::advisory::X`.

### Removed

- The dead `audit` tool of judge-mcp.

### Fixed

- `cargo judge dupes --format json` no longer truncates the family list to 5.
- Four false positives in the slop and structural rules, found by running judge on itself.

## [0.6.0] - 2026-07-29

### Breaking

- judge is now a purely deterministic current-state analyzer. It no longer reads Git history,
  authorship or churn.
- Removed `cargo judge distribution`, `cargo judge provenance` and `cargo judge audit --since`.
  Use `structure`, `slop` and `compare` instead; see MIGRATION.md.
- Baselines no longer record a commit hash; they are artifact-based JSON snapshots.

### Changed

- The `gix` dependency is gone, so judge works in archives, CI artifacts and vendored code.
- HTTP lookups against crates.io are compiled only with `--features network`.

## [0.5.2] - 2026-07-29

### Added

- `structure`, `complexity`, `refactor`, `api`, `errors`, `tests`, `unsafe` and `slop` as
  focused views of the current project state.
- `cargo judge compare` compares a saved baseline artifact with the current workspace.
- The bare `cargo judge` report groups findings by rule with a representative location;
  `--details` keeps the complete list.
- `cargo judge --format markdown` writes a review-ready summary to `.judge/judge.md`.

### Changed

- Terminal reports use a shared renderer for verdicts, evidence groups, source locations,
  colour policy and next steps.

## [0.2.0] - 2026-07-29

### Added

- JSON reports are written to `.judge/<command>.json` by default (`--output PATH` to override).
  Every artifact starts with a header and a non-binding triage assessment.
- `map` and `impact` expose workspace and change context for refactoring work.
- Duplicate-code output includes a prioritised refactoring summary.

## [0.1.0] - 2026-07-16

### Added

- First release: Fast Tier with `inspect`, `health` and `dupes`.
