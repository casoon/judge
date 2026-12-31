---
title: Publish check
description: What crates.io would refuse, what a visitor of the crate page misses, and which code to read again before others depend on it.
order: 8
---

A crate that compiles can still fail at `cargo publish`, show an empty page on crates.io or panic on
the first input its author never tried. `publish-check` looks at every crate of the workspace that
can be published:

```bash
cargo judge publish-check               # every crate without publish = false
cargo judge publish-check -p my-crate   # only this one, repeatable
cargo judge publish-check --format json # .judge/publish-check.json, with all leads
```

It reads manifests, files and source, and asks `cargo package --list` for the content of the archive.
It builds nothing and makes no network calls.

## Checks

| Check | What it looks at |
| --- | --- |
| `accepted` | What cargo or crates.io refuses: no description or license, too many or invalid keywords, more than five categories, a path dependency without a version or on a crate with `publish = false`. |
| `metadata` | Keywords, categories, repository and `rust-version`; categories crates.io does not know; unused keyword slots. |
| `readme` | A README is there and its install snippet matches the current version. Libraries: it has a Rust example, and the example is compiled as a doctest. |
| `docs-rs` | Libraries with optional features: `[package.metadata.docs.rs]` says which ones docs.rs builds. |
| `license-file` | The archive contains the license text. |
| `package-content` | Number and size of the files; a gap from 500 KiB of tests, benches or hidden files on. |
| `benchmarks` | Libraries: there is a bench target. |
| `msrv` | Only shown as a gap: the library uses `if let … && …`, which needs Rust 1.88, and `rust-version` promises an older one. |

`blocked` means that the release would fail, and only that makes the exit code 1. `gap` means that
something users look for is missing; whether you close it is your decision. When cargo cannot list
the files of a crate, there is no verdict and the exit code is 2.

To compile the README as a doctest, add this to `src/lib.rs`:

```rust
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;
```

## Leads

Below the checks, judge lists places where a known trap is possible, each kind with the question that
settles it:

| Lead | The trap |
| --- | --- |
| `str_slice` | `name[..prefix.len()]` and `value[value.len() - 9..]` panic when the cut falls inside a multi-byte character. Checking the length does not help. |
| `address_key` | `(text.as_ptr(), text.len())` as a cache key: the address of a temporary text is used again, and the cache returns the wrong entry. |
| `boundary_panic` | A `#[wasm_bindgen]` or `extern` function indexes, unwraps or asserts. In WebAssembly a panic is a trap, not an error. |
| `recursion` | A function calls itself and names no depth or limit. Nested input can exhaust the stack. |
| `silent_limit` | `if n > MAX_CELLS { return Vec::new(); }`: above the limit the result reads as "nothing found". |
| `float_parse` | `"inf".parse::<f64>()` and `"nan"` succeed. CSS, JSON and most other formats do not allow them. |
| `placeholder_replace` | `text.replace("$x", …)` also changes `$x_total`. |
| `chars_collected` | `chars().collect::<Vec<char>>()` copies the whole text at four bytes per character. |
| `unicode_case` | `to_lowercase()` turns the Kelvin sign into `k`. Web and network formats compare ASCII only. |

Leads come from syntax alone, and most of them are harmless. They are a reading list, never a
finding, and they do not affect the exit code. The terminal shows three per kind, JSON all of them.

## The audit skill

judge finds the places; whether one is a defect takes an input that triggers it. For that part judge
ships a skill for coding agents, `crate-publish-audit`. It tells the agent how to reproduce a suspicion,
how to compare the state before and after a large rewrite, how to look up search ranks on crates.io, and
what the report must contain. It changes no code.

```bash
cargo judge skill install             # to ~/.claude/skills
cargo judge skill install --dir DIR   # to the skill folder of another agent
cargo judge skill show                # print the instructions
```

The files come from the installed judge, so the skill always matches its commands. After an update of
judge, `install` refuses to replace files that differ; `--force` overwrites them, including your own
changes. The search ranks need Python 3 and ask crates.io; judge itself makes no network calls here.

## Limits

judge does not ask crates.io. Whether the name is free, how the crate ranks for a search term and what
comparable crates offer is outside its view, and so is the quality of a README. An indirect recursion
over several functions is not found, nor is a float whose type comes from a struct field, and a lead disappears as soon as the function names a guard such
as `is_finite` or `depth`, whether or not the guard is right.
