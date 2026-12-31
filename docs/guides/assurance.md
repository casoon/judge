---
title: Assurance
description: Which correctness checks a workspace has and which are missing, how to run them, and how to require a proof or test for a function.
order: 7
---

The compiler rules out memory errors in safe code. Whether an index is in range, a sum overflows or
a safeguard before a deletion works is left to other tools: [Kani](https://model-checking.github.io/kani/)
proves a property for every input, fuzzing and property tests search for inputs that break it, and
mutation testing asks whether the tests would notice a mistake.

`assurance` is the way there in small steps:

```sh
cargo judge assurance                 # 1. what is there, what is missing, where to start
cargo judge assurance --harness ITEM  # 2. a Kani harness for one function
cargo judge assurance run             # 3. run the tools that are installed
```

A fourth step, the `[assurance]` table in `judge.toml`, makes sure the result is not lost again.

## Checks

| Check | In place when |
| --- | --- |
| `pinned-toolchain` | `rust-toolchain.toml` names a version. `stable` counts as partial, because it moves. |
| `lint-policy` | Every crate sets lints; declaring `unexpected_cfgs` alone does not count. A member that does not inherit `[workspace.lints]` is named. Cargo warns about it since 1.100, but the build stays green, and there is no warning for an empty `[lints]` table or a `rust-version` below 1.79. |
| `unsafe-policy` | Every crate without `unsafe` code forbids or denies it, through lints or `#![forbid(unsafe_code)]`. |
| `release-overflow-checks` | The effective release profile sets `overflow-checks = true`. Only for workspaces that build binaries. |
| `dependency-policy` | There is a cargo-deny or cargo-audit configuration, or a workflow names one of them or `osv-scanner`. |
| `mutation-testing` | There is `.cargo/mutants.toml` or `mutants.out`, or a workflow names cargo-mutants. |
| `property-tests` | A crate depends on proptest, quickcheck, bolero, hegeltest or arbtest. |
| `fuzzing` | There is a `fuzz/` package made by cargo-fuzz. |
| `model-checking` | There are Kani harnesses, and every Kani contract has a `proof_for_contract` harness. |

Not every workspace needs every check. `n/a` means that judge found nothing the check would apply to.
This overview reads manifests, configuration files and source, and starts none of the tools.

## Candidates

A function is listed when its inputs can be generated from its parameter types and its body
contains an operation that can fail: arithmetic, indexing, slicing, an integer cast or a panicking
call. The types decide which technique fits:

| Parameters and body | Technique |
| --- | --- |
| integers, `bool`, `char`, fixed arrays | Kani, for every possible value |
| integer slices | Kani, up to a fixed length |
| text or bytes, returning `Result` or `Option` | fuzzing |
| other text, a body that builds a `String`, `Vec` or map, or a slice together with floating point | property test |
| the function deletes files | mutation testing of its file |

Functions that already appear in a harness, property test or fuzz target move to the end of the
JSON list and are left out of the terminal view. That comparison uses the function name only.

## A harness for Kani

```sh
cargo judge assurance --harness civil_date_from_days
```

prints a module to paste into the source file. As generated, it asks whether any input makes the
function panic, overflow or read out of bounds. Expect it to fail at first: `kani::any()` also
tries inputs no caller passes, such as an offset beyond the slice. Replace it with
`kani::any_where(..)` for the valid range, and add what the result has to satisfy. For a function
that builds heap data the harness carries a warning, because Kani may run out of memory.

judge uses this itself: a harness in `src/main.rs` proves that the calendar dates in report headers
are right for every day from 1970 until the end of 9999.

## Run the tools

```sh
cargo judge assurance run --dry-run                     # show the commands only
cargo judge assurance run                               # all but mutation testing
cargo judge assurance run --only model-checking,fuzzing
cargo judge assurance run --only mutation-testing --mutants-file src/parser.rs
```

| Check | Command | Runs when |
| --- | --- | --- |
| `dependency-policy` | `cargo deny check`, without `deny.toml` `cargo audit` | the tool is installed |
| `model-checking` | `cargo kani` for each crate with a harness, with the features its binaries require | there is a harness and `cargo kani setup` was run |
| `fuzzing` | `cargo fuzz run` per target, `--fuzz-seconds` each (default 60) | there is a fuzz target and a nightly toolchain |
| `mutation-testing` | `cargo mutants` for files with functions that delete files, or the `--mutants-file` globs | it is named with `--only` or `--mutants-file`, and cargo-mutants is installed |

Property tests are part of `cargo test` and are not run again here.

This is the only place where judge starts these tools, and only when you call it. It installs
nothing: what is missing is skipped with the reason. Unlike the rest of judge it builds and runs
workspace code, the tools may use the network (advisory databases, dependencies), and they write
where they usually do, such as `target/` and `fuzz/`; mutation results go to
`.judge/mutants.out/`. Mutation testing and fuzzing can take long; Ctrl-C stops them.

**Mutation testing can delete real files.** It runs your tests against changed code. If a test only
previews a deletion on real files, a mutant without the `dry_run` condition carries it out. Before
the first run, make sure that every test works in a temporary directory, including `HOME` and
`CARGO_HOME`, or run it in a sandbox or container.

The tools' own output goes to stderr, the summary to stdout or, with `--format json`, to
`.judge/assurance-run.json`. The exit code is

- **0** when every tool that ran passed,
- **1** when a tool found something: a failed proof, a crash, a missed mutant, an advisory,
- **2** when there is no result: a build error, a run that checked nothing, or a check named with
  `--only` or required in `judge.toml` that could not run.

To read mutation results into judge's findings, use
`cargo judge coverage --mutants-json .judge/mutants.out/outcomes.json`.

## Require a proof or test

A proof only helps as long as it exists. In `judge.toml` a workspace states what it must not lose:

```toml
[assurance]
# Checks that have to be in place.
checks = ["dependency-policy", "unsafe-policy"]
# Functions that have to appear in a Kani harness, a property test or a fuzz target.
kani = ["civil_date_from_days"]
property-tests = ["parse_range"]
fuzzing = ["decode_base64"]
```

`cargo judge assurance` then lists each requirement and exits with 1 when one is not met, without
running a tool. Use it in CI on every change, and `assurance run` where there is time for it.

This also helps with coding agents: an agent that deletes an inconvenient proof fails the check. It
does not notice a proof that was weakened, for example by a narrower input range. Review changes to
harnesses and to `judge.toml` yourself.

## Limits

judge sees syntax, not types. Methods with a `self` receiver, generic functions and parameters of
your own types are counted, not listed. Functions that only calculate with floating point are
counted separately, because verifiers over-approximate much of that arithmetic. A candidate is a place to look, not a
defect. A Kani proof holds for the inputs and lengths in its harness, and only for the property
stated there.
