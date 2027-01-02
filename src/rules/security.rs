//! Fast-tier security-shaped signals (see todo.md §F "Security-Candidates").
//! Five syntax-only detectors live here: `unsafe-surface` (an `unsafe { .. }`
//! expression block with no adjacent `// SAFETY:` comment), `unsafe-density`
//! (a whole-file companion metric: how much of a file's lines live inside
//! `unsafe { .. }` blocks, and how large the single largest block is — see
//! "`unsafe-density` scope" below), `integer-cast-risk` (an `as` cast whose
//! target type is a narrow integer type — a syntax-only proxy for a possible
//! truncation, not a proof), `panic-in-lib` (`.unwrap()`/`.expect(..)`/
//! `panic!(..)`/indexing reachable from a `pub` item — a syntax-only proxy
//! for an unhandled panic, not a proof), and `hardcoded-secret` (a string
//! literal matching a known secret-provider pattern, or bound to a
//! suspiciously-named `let`/`const`/`static` with high Shannon entropy — a
//! syntax-only proxy for a real secret, not a proof).
//!
//! None fits an existing home: `complexity.rs`/`functions.rs` have no prior
//! `unsafe`-block handling, and `slop_structural.rs`'s G4 scope (structural
//! slop — churn, boilerplate, abstraction shape) is deliberately kept
//! unblurred rather than absorbing security-shaped checks. `unsafe-surface`,
//! `integer-cast-risk`, and `panic-in-lib` reuse
//! `crate::functions::walk_functions` for the per-function-body traversal,
//! exactly like [`crate::rules::complexity`] and [`crate::rules::duplication`] already do;
//! `hardcoded-secret` and `unsafe-density` each need their own whole-file
//! traversal instead (see their own scope sections below), since a
//! module-level `const`/`static` item — which `walk_functions` never
//! visits — can itself contain both a hardcoded secret and an `unsafe { .. }`
//! block.
//!
//! `unsafe-surface` additionally needs `crate::rules::slop_text::extract_comments`:
//! `syn` discards plain `//`/`/* */` comments entirely during parsing (only
//! `///`/`//!` doc comments survive, desugared to `#[doc = "..."]`
//! attributes — see that module's own doc comment), so a `// SAFETY:`
//! comment is invisible to a pure `syn::visit::Visit` pass. This module runs
//! that same raw-source-text scanner alongside its `syn` pass, rather than
//! duplicating the comment-extraction logic.
//!
//! ## `unsafe-density` scope
//!
//! A whole-file companion metric to `unsafe-surface`, not a replacement for
//! it: `unsafe-surface` flags one `unsafe { .. }` block per *site* (missing
//! a `SAFETY:` comment); `unsafe-density` instead aggregates every `unsafe {
//! .. }` block found anywhere in the file into two measures — `unsafe_density`
//! (the sum of every block's own line count, divided by the file's total
//! lines of code) and `max_unsafe_block_size` (the single largest block's own
//! line count) — and fires if either crosses its threshold (see
//! [`UNSAFE_DENSITY_THRESHOLD`]/[`MAX_UNSAFE_BLOCK_SIZE_THRESHOLD`]). Files
//! with zero `unsafe` blocks are skipped entirely — a density of `0.0` is not
//! itself a finding. Runs its own whole-file [`syn::visit::Visit`] pass (see
//! `UnsafeBlockSizeVisitor`) — deliberately separate from `unsafe-surface`'s
//! own `UnsafeVisitor` rather than extending it, so this rule's aggregation
//! can never risk disturbing `unsafe-surface`'s existing per-site detection
//! or its tests. A lexically nested `unsafe { .. }` block found inside
//! another one (rare, and itself a target of rustc's own "unnecessary
//! `unsafe`" lint) is not descended into and so not separately counted —
//! otherwise the same source lines would be counted twice. Neither measure is
//! itself a defect: an FFI wrapper, a `no_std` allocator, or SIMD code can
//! legitimately need a high, necessary `unsafe` density (see this rule's
//! `crate::rule_registry` entry).
//!
//! `integer-cast-risk` is an honestly-labeled proxy, not a truncation proof:
//! knowing whether a cast can really lose precision needs the *source*
//! expression's real type (a type checker), which isn't available at the
//! Fast Tier — the same underlying limitation `silent-default`/
//! `context-free-propagation` document in [`crate::rules::slop`]'s module doc,
//! where each is narrowed to a syntax-only special case instead, rather than
//! attempting the general (Deep-Tier) problem. This detector only ever looks
//! at the cast's written target type — with one syntax-only exemption: a
//! cast whose direct inner expression is itself a call to
//! `clamp`/`min`/`max`/one of the `saturating_*` methods (see
//! `is_clamped_immediately`) is not
//! flagged, since the value is already bounded to a safe range immediately
//! before the cast. Added after a 2026-07-24 precision audit against a real
//! 135k-LOC corpus (`auditmysite`) found this the single largest
//! false-positive source: 311 of 312 findings, nearly all bounded
//! scoring/percentage arithmetic already guarded this way (see todo.md §F
//! "Praxisbeleg", GitHub issue #9).
//!
//! ## `panic-in-lib` scope
//!
//! Flags four panic-shaped constructs — `.unwrap()`, `.expect(..)`, a
//! `panic!(..)` macro invocation, and an indexing expression (`expr[i]`) —
//! but only inside a function whose own written visibility is `pub` (same
//! "item-level visibility only" simplification as `undocumented-public-item`,
//! see [`crate::rules::api_surface`] module docs: a `pub fn` inside a private `mod`
//! is still checked here as if it were reachable). `#[test]`-attributed
//! functions and functions/items nested in `#[cfg(test)]` scopes are excluded,
//! as are files under `tests/`/`benches/` and files reached only through a
//! `#[cfg(test)] mod` declaration. A trait's default method
//! (no visibility of its own) is never in scope — there is nothing to check
//! it against.
//!
//! The claim itself is a syntax fact, matching `swallowed-result`'s `.ok()`
//! name match in [`crate::rules::slop`] (same `derived_fact` class, not
//! `integer-cast-risk`'s `heuristic`): a `.unwrap()`/`.expect(..)` call, a
//! `panic!(..)` invocation, or an indexing expression exists at this exact
//! location on a `pub` path — never a claim that it *will* panic at runtime,
//! which depends on values this Fast Tier does not evaluate. A type that
//! happens to define its own non-panicking method or index operator of the
//! same name is not distinguished from the standard, panicking one — the
//! same accepted name-match imprecision `swallowed-result` already carries.
//! An indexing expression's `evidence.kind` further distinguishes the index
//! operand's shape (see `classify_index_kind`), added after the same
//! 2026-07-24 precision audit (todo.md §F "Praxisbeleg", GitHub issue #10)
//! found ~100 of 116 `panic-in-lib` findings in `auditmysite` were
//! `parsed["key"]`-style string-literal indexing into `serde_json::Value` —
//! whose `Index<&str>` impl returns `Value::Null` for a missing key or
//! wrong variant rather than panicking — while the only real bug in that
//! same audit was a range-slice (`expr[a..b]`), the genuinely dangerous
//! shape (bounds *and* UTF-8 char-boundary risk). A string-literal index is
//! reported as `"string_key_indexing"`, a range index as `"range_slice"`,
//! anything else stays plain `"indexing"` — still three shapes of the same
//! rule, not three rules, since none of this is proof either way without a
//! type checker (a `HashMap<String, _>` genuinely panics on a missing key
//! and looks identical to a `serde_json::Value` at this syntax level).
//! Also does not distinguish a `[lib]` target's public API surface from a
//! `[[bin]]`-only crate's `pub` items (which, for a binary, are never
//! actually reachable by another crate) — judge's Fast Tier has no
//! per-target source-file mapping to draw that line; see the module doc's
//! `pub`-scoping note above for the same simplification applied elsewhere.
//!
//! One guarded index shape is exempt (GitHub issue #42): `v[x % v.len()]`
//! after a top-level early-return emptiness guard on `v` that nothing later
//! in the function undoes (see `nonempty_guards`) — always in bounds, and
//! the modulo never divides by zero. A syntactic shape match, not dataflow.
//!
//! ## `hardcoded-secret` scope
//!
//! Two independent lanes, both reported under the same rule id
//! (`evidence.kind` distinguishes them, same bundling
//! [`crate::rules::slop_structural::ABSTRACTION_INFLATION_RULE`] uses for its own
//! sub-patterns):
//!
//! - **Pattern lane** (`known_pattern`): every string literal in the file,
//!   regardless of where it appears, checked against a small, publicly
//!   documented list of secret-provider formats (AWS access key ids, GitHub
//!   tokens, Slack tokens, Google API keys, PEM private key headers). Not
//!   exhaustive — several providers issue plain random tokens with no fixed,
//!   recognizable prefix at all, which this lane cannot catch.
//! - **Entropy lane** (`high_entropy_assignment`): a string literal that is
//!   the direct initializer of a `let`/`const`/`static` whose own name
//!   contains a suspicious marker (`secret`, `token`, `password`, `api_key`,
//!   …; see `SUSPICIOUS_NAME_MARKERS`), is at least `MIN_SECRET_LENGTH`
//!   characters long, and has a Shannon entropy of at least
//!   `MIN_SECRET_ENTROPY` bits/char. Both thresholds are first-cut,
//!   adjustable constants, not calibrated against a corpus (mirrors
//!   `crate::git::SIZE_DISTRIBUTION_GINI_THRESHOLD`'s same honest style).
//!   Gating the entropy lane on a suspicious *name* (rather than checking
//!   every literal's entropy) is deliberate: plenty of ordinary strings
//!   (hashes, UUIDs, encoded binary blobs) are legitimately high-entropy, and
//!   without a name signal those would dominate the findings.
//!
//! Neither lane proves a *live* secret: a matched pattern is frequently a
//! provider's own publicly documented example value (AWS's own docs use
//! `AKIAIOSFODNN7EXAMPLE`), and a high-entropy named literal could be a
//! placeholder, a rotated/revoked credential, or a hash — hence
//! `heuristic`, not `derived_fact` (unlike `unsafe-surface`/`panic-in-lib`,
//! whose underlying construct is unambiguous). The finding's `evidence`
//! never includes the literal's actual text — only its kind, matched
//! pattern name (if any), and length — so a saved baseline or JSON report
//! does not itself become a place the secret is now written down in plain
//! text.
//!
//! This detector runs its own [`syn::visit::Visit`] pass over the whole
//! file rather than `crate::functions::walk_functions` (see the module
//! doc above), so it can see `const`/`static` items outside any function
//! body — a common real-world location for a hardcoded secret. It tracks
//! `mod`/`fn` nesting only (not `impl`/`trait` type names, unlike
//! `crate::functions::Walker`) for a finding's `item_path` — a deliberately
//! coarser location hint than the other three rules in this module, kept
//! simple since it is supplementary context, not the finding's evidence.
//! `#[test]`-attributed functions and any item nested under `#[cfg(test)]`
//! (checked on `mod`/`fn`/`impl` — a crude, conservative raw-token parse
//! mirroring `crate::rules::api_surface`'s own local `attrs_have_cfg_test`, kept
//! local for the same reason `crate::functions::type_name` is) are
//! excluded from both lanes: real secrets don't belong in test fixtures
//! either, but a *placeholder* test credential is the single most common
//! false-positive source this detector would otherwise have.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, BinOp, Block, Expr, ExprAssign, ExprCast, ExprIndex, ExprLit, ExprMacro,
    ExprMethodCall, ExprReference, ExprUnsafe, ImplItemFn, ItemConst, ItemFn, ItemImpl, ItemMod,
    ItemStatic, ItemTrait, Lit, Local, Pat, PatIdent, Stmt, StmtMacro, TraitItemFn, Type,
    Visibility,
};

use crate::finding::{EvidenceClass, Finding, Location, OneBasedLine, Origin, Severity};
use crate::functions::{
    attrs_have_cfg_test, has_test_attr, qualified_item_path, read_and_parse_source, type_name,
    walk_functions,
};
use crate::ingest::SourceFile;
use crate::rules::deps::{UsageDomain, classify_domain};
use crate::rules::duplication::{is_test_source_path, package_relative_path};
use crate::rules::slop_text::{CommentSpan, extract_comments, has_adjacent_safety_comment};

/// Rule id for an `unsafe { .. }` expression block with no `// SAFETY:`
/// comment found adjacent to it (see todo.md §F). Scoped to `unsafe`
/// expression blocks only — `unsafe fn`/`unsafe impl`/`unsafe trait`
/// declarations are out of scope (see the module doc and this rule's
/// [`crate::rule_registry`] entry).
pub const UNSAFE_SURFACE_RULE: &str = "unsafe-surface";
/// Bump when the unsafe-surface rule's logic changes (see todo.md §5
/// "Regelversions-Schutz").
pub const UNSAFE_SURFACE_RULE_REVISION: u32 = 3;

/// Rule id for a whole file's `unsafe`-block density/size (see todo.md §3.C
/// "`unsafe`-Blockdichte/-Größe", module doc "`unsafe-density` scope"). A
/// companion metric to [`UNSAFE_SURFACE_RULE`] (per-site), not a replacement
/// for it.
pub const UNSAFE_DENSITY_RULE: &str = "unsafe-density";
/// Bump when the unsafe-density rule's logic changes (see todo.md §5
/// "Regelversions-Schutz").
pub const UNSAFE_DENSITY_RULE_REVISION: u32 = 2;

/// `unsafe_density` (sum of every `unsafe { .. }` block's own line count,
/// divided by the file's total lines of code) above which `unsafe-density`
/// fires (see module doc). `0.1` (10%): a first-cut, adjustable constant, not
/// calibrated against a corpus — same honest style as
/// `crate::git::SIZE_DISTRIBUTION_GINI_THRESHOLD`.
pub const UNSAFE_DENSITY_THRESHOLD: f64 = 0.1;

/// A single `unsafe { .. }` block's own line count above which
/// `unsafe-density` fires, independent of the file-wide density (see module
/// doc). `30`: the same order of magnitude as
/// `crate::rules::slop_structural`'s `MIN_LOC_FOR_INFLATION` (`40`) — a single block
/// this long is large enough that reviewing it as one unaudited unit, rather
/// than several smaller purpose-scoped blocks, becomes its own concern.
pub const MAX_UNSAFE_BLOCK_SIZE_THRESHOLD: u32 = 30;

/// Rule id for an `as` cast whose target type is a narrow integer type (see
/// todo.md §F). A syntax-only proxy for a possible truncation, not a proof —
/// see the module doc.
pub const INTEGER_CAST_RISK_RULE: &str = "integer-cast-risk";
/// Bump when the integer-cast-risk rule's logic changes (see todo.md §5
/// "Regelversions-Schutz"). v2 (2026-07-24, GitHub issue #9): added the
/// clamp-guard exemption (see module doc and `is_clamped_immediately`).
pub const INTEGER_CAST_RISK_RULE_REVISION: u32 = 3;

/// Rule id for a panic-shaped construct (`.unwrap()`, `.expect(..)`,
/// `panic!(..)`, or an indexing expression) on a `pub` path (see todo.md §F,
/// module doc "`panic-in-lib` scope").
pub const PANIC_IN_LIB_RULE: &str = "panic-in-lib";
/// Bump when the panic-in-lib rule's logic changes (see todo.md §5
/// "Regelversions-Schutz"). v2 (2026-07-24, GitHub issue #10): split
/// indexing's `evidence.kind` by index-operand shape (see module doc and
/// `classify_index_kind`). v3 (GitHub issue #42): `v[x % v.len()]` after an
/// early-return emptiness guard is exempt (see `nonempty_guards`).
pub const PANIC_IN_LIB_RULE_REVISION: u32 = 5;

/// Rule id for a string literal matching a known secret-provider pattern, or
/// bound to a suspiciously-named `let`/`const`/`static` with high entropy
/// (see todo.md §F, module doc "`hardcoded-secret` scope").
pub const HARDCODED_SECRET_RULE: &str = "hardcoded-secret";
/// Bump when the hardcoded-secret rule's logic changes (see todo.md §5
/// "Regelversions-Schutz").
pub const HARDCODED_SECRET_RULE_REVISION: u32 = 2;

/// Identifier substrings (case-insensitive) `hardcoded-secret`'s entropy
/// lane requires the enclosing `let`/`const`/`static` name to contain (see
/// module doc). First-cut, adjustable list.
const SUSPICIOUS_NAME_MARKERS: &[&str] = &[
    "secret",
    "password",
    "passwd",
    "token",
    "apikey",
    "api_key",
    "access_key",
    "private_key",
    "client_secret",
    "auth_token",
    "credential",
];

/// Minimum character length `hardcoded-secret`'s entropy lane requires (see
/// module doc) — shorter strings can't carry meaningfully high entropy
/// anyway. First-cut, adjustable constant.
const MIN_SECRET_LENGTH: usize = 16;

/// Minimum Shannon entropy, in bits per character, `hardcoded-secret`'s
/// entropy lane requires (see module doc and [`shannon_entropy`]). First-cut,
/// adjustable constant.
const MIN_SECRET_ENTROPY: f64 = 3.5;

/// Cast target type names `integer-cast-risk` flags (see module doc):
/// int-to-int narrowing targets, plus the pointer-sized integers (whose
/// width is platform-dependent and therefore also a narrowing risk on some
/// targets). Deliberately does not include `u64`/`i64`/`u128`/`i128` — a
/// float cast to one of those can still truncate a fractional value, but
/// telling a float source from an int source apart needs type information
/// this Fast Tier pass doesn't have (see module doc), so v1 stays scoped to
/// target types that are always a narrowing risk regardless of source.
const RISKY_CAST_TARGETS: &[&str] = &["u8", "i8", "u16", "i16", "u32", "i32", "usize", "isize"];

/// Method names that, when one of them is the outermost method call of an
/// `as` cast's direct inner expression, are treated as evidence the value is
/// already bounded to a safe range immediately before the cast — see
/// [`is_clamped_immediately`] and the module doc's `integer-cast-risk`
/// section. Added after a 2026-07-24 precision audit (todo.md §F
/// "Praxisbeleg", GitHub issue #9) found this the single largest
/// `integer-cast-risk` false-positive source in a real 135k-LOC corpus:
/// score/percentage arithmetic normalized to a fixed range before
/// narrowing.
const CLAMP_GUARD_METHODS: &[&str] = &[
    "clamp",
    "min",
    "max",
    "saturating_add",
    "saturating_sub",
    "saturating_mul",
    "saturating_div",
    "saturating_pow",
    "saturating_abs",
    "saturating_neg",
];

#[derive(Debug)]
pub enum SecurityError {
    Io(PathBuf, std::io::Error),
    Parse(PathBuf, syn::Error),
}

impl std::fmt::Display for SecurityError {
    // judge-dupe-ignore: explicit per-domain error rendering; variants and messages are intentionally distinct
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(path, err) => write!(f, "{}: failed to read file: {err}", path.display()),
            Self::Parse(path, err) => write!(f, "{}: failed to parse: {err}", path.display()),
        }
    }
}

impl std::error::Error for SecurityError {
    // judge-dupe-ignore: explicit per-domain error rendering; variants and messages are intentionally distinct
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(_, err) => Some(err),
            Self::Parse(_, err) => Some(err),
        }
    }
}

/// Aggregated security findings across a set of files, keeping analyzable
/// files separate from files that could not be parsed (same shape as
/// [`crate::rules::slop::WorkspaceSlop`]).
#[derive(Debug, Default)]
pub struct WorkspaceSecurity {
    pub findings: Vec<Finding>,
    pub errors: Vec<SecurityError>,
    /// Generated files skipped because `include_generated` was `false` (see
    /// todo.md §3.A "Generated-Code-Policy").
    pub excluded_generated: usize,
}

/// Parses a single Rust source file and returns every `unsafe-surface`/
/// `unsafe-density`/`integer-cast-risk`/`panic-in-lib`/`hardcoded-secret`
/// finding in it.
pub fn analyze_file(path: &Path) -> Result<Vec<Finding>, SecurityError> {
    let parsed = read_and_parse_source(
        path,
        |err| SecurityError::Io(path.to_path_buf(), err),
        |err| SecurityError::Parse(path.to_path_buf(), err),
    )?;
    let (source, ast) = (&parsed.source, &parsed.ast);
    let comments = extract_comments(source);
    let safe_unsafe_impls = documented_unsafe_impl_ranges(ast, &comments);

    let mut findings = Vec::new();
    walk_functions(ast, |site| {
        if site.is_test_context {
            return;
        }
        let mut unsafe_visitor = UnsafeVisitor {
            file: path,
            item_path: &site.qualified_name,
            comments: &comments,
            safe_unsafe_impls: &safe_unsafe_impls,
            findings: Vec::new(),
        };
        unsafe_visitor.visit_block(site.block);
        findings.append(&mut unsafe_visitor.findings);

        let mut cast_visitor = CastVisitor {
            file: path,
            item_path: &site.qualified_name,
            findings: Vec::new(),
        };
        cast_visitor.visit_block(site.block);
        findings.append(&mut cast_visitor.findings);

        if matches!(site.vis, Some(Visibility::Public(_))) {
            let mut panic_visitor = PanicVisitor {
                file: path,
                item_path: &site.qualified_name,
                nonempty_guards: nonempty_guards(site.block),
                findings: Vec::new(),
            };
            panic_visitor.visit_block(site.block);
            findings.append(&mut panic_visitor.findings);
        }
    });

    let mut secret_visitor = SecretVisitor {
        file: path,
        path: Vec::new(),
        cfg_test_depth: 0,
        binding_name: None,
        findings: Vec::new(),
    };
    secret_visitor.visit_file(ast);
    findings.append(&mut secret_visitor.findings);

    if let Some(finding) = unsafe_density_finding_for_file(path, ast, source) {
        findings.push(finding);
    }

    Ok(findings)
}

/// Runs [`analyze_file`] over every file in `source_files` and aggregates the
/// results. Generated files are skipped unless `include_generated` is set
/// (see todo.md §3.A), matching [`crate::rules::slop::analyze_workspace`]'s
/// convention.
pub fn analyze_workspace<'a>(
    source_files: impl IntoIterator<Item = &'a SourceFile>,
    include_generated: bool,
) -> WorkspaceSecurity {
    let mut report = WorkspaceSecurity::default();
    let source_files: Vec<&SourceFile> = source_files.into_iter().collect();
    // A file reached only through a `#[cfg(test)] mod` is test code as a
    // whole, just like a test-scoped item inside a file.
    let paths: Vec<PathBuf> = source_files.iter().map(|file| file.path.clone()).collect();
    let test_only = crate::rules::module_graph::cfg_test_module_files(&paths);
    for file in source_files {
        if !include_generated && !file.kind.is_locally_reportable() {
            report.excluded_generated += 1;
            continue;
        }
        if test_only.contains(&file.path) || is_test_source_path(&file.path) {
            continue;
        }
        match analyze_file(&file.path) {
            Ok(mut findings) => {
                // Integration tests and benches were skipped above; examples and
                // `build.rs` are still scanned for secrets/unsafe/casts, but are
                // not library code for `panic-in-lib`.
                let is_library_code =
                    classify_domain(package_relative_path(&file.path)) == UsageDomain::Normal;
                findings.retain(|finding| is_library_code || finding.rule != PANIC_IN_LIB_RULE);
                report.findings.append(&mut findings);
            }
            Err(err) => report.errors.push(err),
        }
    }
    report
}

/// Whether `ty`'s written name is one of [`RISKY_CAST_TARGETS`].
fn is_risky_cast_target(ty: &Type) -> bool {
    RISKY_CAST_TARGETS.contains(&type_name(ty).as_str())
}

/// Whether `expr` — an `as` cast's direct inner expression — is itself a
/// call to one of [`CLAMP_GUARD_METHODS`], meaning the value has already
/// been bounded to a safe range immediately before the cast. Deliberately
/// shallow: only the cast's immediate child is checked (after unwrapping
/// any enclosing parentheses), not a binary expression's operands or a
/// deeper nesting — `x.clamp(0, 100) as u32` is recognized, `(a.min(50) +
/// b.min(50)) as u32` is not (no type information to reason about the sum's
/// bound). A syntax-only heuristic, same spirit as the rest of this
/// detector: it narrows false positives, it does not eliminate them (see
/// module doc).
fn is_clamped_immediately(expr: &Expr) -> bool {
    let mut expr = expr;
    while let Expr::Paren(inner) = expr {
        expr = &inner.expr;
    }
    matches!(
        expr,
        Expr::MethodCall(call) if CLAMP_GUARD_METHODS.contains(&call.method.to_string().as_str())
    )
}

/// Whether `index` is the full range `..`: `v[..]` reborrows the whole
/// collection and cannot panic.
fn is_full_range(index: &Expr) -> bool {
    matches!(index, Expr::Range(range) if range.start.is_none() && range.end.is_none())
}

/// Classifies an indexing expression's `[..]` operand shape into one of
/// three `panic-in-lib` `evidence.kind` values (see module doc
/// "`panic-in-lib` scope") — syntax-only, no type resolution:
///  - a range (`expr[a..b]`, `expr[..b]`, `expr[a..]`) is `"range_slice"`:
///    real bounds risk, and for a `str` receiver, a char-boundary risk too.
///  - a string literal (`expr["key"]`) is `"string_key_indexing"`: in
///    practice almost always a map-like `Index<&str>` receiver
///    (`serde_json::Value`, `toml::Value`, ...) whose accessor returns a
///    null/default value for a missing key rather than panicking — still
///    reported, since a `HashMap`/`BTreeMap<String, _>` genuinely does
///    panic on a missing key and this Fast Tier cannot tell the two apart,
///    just under a distinguishable, separately-triageable kind.
///  - anything else (an integer literal, a variable, an arithmetic
///    expression, ...) stays `"indexing"`, unchanged: the classic
///    `Vec`/array/slice out-of-bounds panic risk.
fn classify_index_kind(index: &Expr) -> &'static str {
    match index {
        Expr::Range(_) => "range_slice",
        Expr::Lit(ExprLit {
            lit: Lit::Str(_), ..
        }) => "string_key_indexing",
        _ => "indexing",
    }
}

/// Builds an `unsafe-surface` finding. Its evidence class is `derived_fact`
/// (see [`crate::finding::evidence_class_for_rule`]): both halves of the
/// claim — the unsafe block's span, and the absence of a `// SAFETY:`
/// comment adjacent to it in the examined source text — are read directly
/// from the parsed file, not interpreted.
fn unsafe_surface_finding(file: &Path, span: proc_macro2::Span, item_path: &str) -> Finding {
    Finding::at_span(
        UNSAFE_SURFACE_RULE,
        file,
        span,
        item_path,
        Severity::Warn,
        EvidenceClass::DerivedFact,
        Some(serde_json::json!({
            "reason": "no `SAFETY:` comment found adjacent to this unsafe block",
        })),
    )
}

/// Builds an `integer-cast-risk` finding. Its evidence class is `heuristic`
/// (see [`crate::finding::evidence_class_for_rule`]'s catch-all, same as
/// `heavy-dependency`): the cast's target type is an exact syntax fact, but
/// whether it actually truncates depends on the source expression's real
/// type, which this Fast Tier pass does not resolve (see module doc) — so
/// the finding is a possible-candidate hint, never a truncation claim.
fn integer_cast_risk_finding(
    file: &Path,
    span: proc_macro2::Span,
    item_path: &str,
    target_type: &str,
) -> Finding {
    Finding::at_span(
        INTEGER_CAST_RISK_RULE,
        file,
        span,
        item_path,
        Severity::Warn,
        EvidenceClass::Heuristic,
        Some(serde_json::json!({
            "target_type": target_type,
            "reason": "a possible truncation candidate based on the cast's target type; the \
                source expression's real type is not resolved at the Fast Tier, so this is a \
                syntax-only proxy, not a truncation proof",
        })),
    )
}

/// Builds a `panic-in-lib` finding. Its evidence class is `derived_fact`
/// (see [`crate::finding::evidence_class_for_rule`], module doc "`panic-in-lib`
/// scope"): the construct's kind and span, and the enclosing function's
/// `pub` visibility, are both read directly from the parsed file — only the
/// claim that it *will* panic at runtime is an interpretation, and this
/// finding never makes that claim.
fn panic_in_lib_finding(
    file: &Path,
    span: proc_macro2::Span,
    item_path: &str,
    kind: &str,
) -> Finding {
    Finding::at_span(
        PANIC_IN_LIB_RULE,
        file,
        span,
        item_path,
        Severity::Warn,
        EvidenceClass::DerivedFact,
        Some(serde_json::json!({
            "kind": kind,
            "reason": "a panicking construct reachable from a `pub` path; not a claim that it \
                will panic at runtime",
        })),
    )
}

/// Visits a single function body for `unsafe { .. }` expression blocks (see
/// [`UNSAFE_SURFACE_RULE`]). Overrides `visit_item_fn` to a no-op, same
/// convention as `crate::rules::complexity::ComplexityVisitor`: a local `fn` item
/// nested inside this body is a separate function that
/// [`crate::functions::walk_functions`] already visits (and checks) on its
/// own, so descending into it here would double-count its unsafe blocks.
/// Line ranges of `unsafe impl` blocks that carry an adjacent `// SAFETY:`
/// comment directly above the `unsafe` keyword. An `unsafe { .. }` block inside
/// such an `impl` inherits that documented safety rationale.
fn documented_unsafe_impl_ranges(
    ast: &syn::File,
    comments: &[CommentSpan],
) -> Vec<std::ops::RangeInclusive<usize>> {
    struct Visitor<'a> {
        comments: &'a [CommentSpan],
        ranges: Vec<std::ops::RangeInclusive<usize>>,
    }
    impl<'ast> Visit<'ast> for Visitor<'_> {
        fn visit_item_impl(&mut self, node: &'ast syn::ItemImpl) {
            if let Some(unsafe_token) = node.unsafety {
                let start = unsafe_token.span.start().line;
                if has_adjacent_safety_comment(self.comments, start) {
                    let end = node.brace_token.span.close().end().line;
                    self.ranges.push(start..=end);
                }
            }
            visit::visit_item_impl(self, node);
        }
    }
    let mut visitor = Visitor {
        comments,
        ranges: Vec::new(),
    };
    visitor.visit_file(ast);
    visitor.ranges
}

struct UnsafeVisitor<'a> {
    file: &'a Path,
    item_path: &'a str,
    comments: &'a [CommentSpan],
    safe_unsafe_impls: &'a [std::ops::RangeInclusive<usize>],
    findings: Vec<Finding>,
}

impl<'ast> Visit<'ast> for UnsafeVisitor<'_> {
    fn visit_expr_unsafe(&mut self, node: &'ast ExprUnsafe) {
        let start_line = node.span().start().line;
        let covered_by_impl = self
            .safe_unsafe_impls
            .iter()
            .any(|range| range.contains(&start_line));
        if !covered_by_impl && !has_adjacent_safety_comment(self.comments, start_line) {
            self.findings.push(unsafe_surface_finding(
                self.file,
                node.span(),
                self.item_path,
            ));
        }
        visit::visit_expr_unsafe(self, node);
    }

    fn visit_item_fn(&mut self, _node: &'ast ItemFn) {}
}

/// Whole-file visitor collecting every `unsafe { .. }` block's own line count
/// (see [`UNSAFE_DENSITY_RULE`], module doc "`unsafe-density` scope").
/// Deliberately separate from [`UnsafeVisitor`] (`unsafe-surface`'s own
/// per-function-body visitor) rather than extending it, and driven directly
/// over the whole [`syn::File`] rather than per-function via
/// [`walk_functions`] (same reason [`SecretVisitor`] is), so it also sees an
/// `unsafe { .. }` block outside any function body — e.g. a `const`/`static`
/// initializer.
#[derive(Default)]
struct UnsafeBlockSizeVisitor {
    block_line_counts: Vec<u32>,
}

impl<'ast> Visit<'ast> for UnsafeBlockSizeVisitor {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if !attrs_have_cfg_test(&node.attrs) {
            visit::visit_item_mod(self, node);
        }
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if !attrs_have_cfg_test(&node.attrs) {
            visit::visit_item_impl(self, node);
        }
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        if !attrs_have_cfg_test(&node.attrs) {
            visit::visit_item_trait(self, node);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if !attrs_have_cfg_test(&node.attrs) && !has_test_attr(&node.attrs) {
            visit::visit_item_fn(self, node);
        }
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        if !attrs_have_cfg_test(&node.attrs) && !has_test_attr(&node.attrs) {
            visit::visit_impl_item_fn(self, node);
        }
    }

    fn visit_trait_item_fn(&mut self, node: &'ast TraitItemFn) {
        if !attrs_have_cfg_test(&node.attrs) && !has_test_attr(&node.attrs) {
            visit::visit_trait_item_fn(self, node);
        }
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        if !attrs_have_cfg_test(&node.attrs) {
            visit::visit_item_const(self, node);
        }
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        if !attrs_have_cfg_test(&node.attrs) {
            visit::visit_item_static(self, node);
        }
    }

    /// Records this block's own line count but does not descend into it — a
    /// lexically nested `unsafe { .. }` block found inside another one would
    /// otherwise have its lines counted twice (see module doc).
    fn visit_expr_unsafe(&mut self, node: &'ast ExprUnsafe) {
        let span = node.span();
        let line_count = (span.end().line - span.start().line + 1) as u32;
        self.block_line_counts.push(line_count);
    }
}

/// Builds this file's `unsafe-density` finding, if any (see
/// [`UNSAFE_DENSITY_RULE`], module doc "`unsafe-density` scope"). `None` if
/// the file has no `unsafe` block at all, or if neither threshold is
/// crossed. `file_lines_of_code` is the file's raw physical line count
/// (`source.lines().count()`) rather than a fold of per-function
/// `crate::rules::complexity::FunctionInfo::lines_of_code` (unlike
/// `maintainability-index`'s own per-file fold): that fold sums each
/// function's own span, which double-counts a nested local `fn`'s lines (its
/// own `FunctionInfo` entry, plus again as part of its enclosing function's
/// span) — harmless for a Maintainability Index's logarithm, but would skew a
/// ratio.
fn unsafe_density_finding_for_file(path: &Path, ast: &syn::File, source: &str) -> Option<Finding> {
    let mut visitor = UnsafeBlockSizeVisitor::default();
    visitor.visit_file(ast);
    if visitor.block_line_counts.is_empty() {
        return None;
    }

    let unsafe_lines_total: u32 = visitor.block_line_counts.iter().sum();
    let max_unsafe_block_size = visitor.block_line_counts.iter().copied().max()?;
    let file_lines_of_code = source.lines().count();
    if file_lines_of_code == 0 {
        return None;
    }
    let unsafe_density = f64::from(unsafe_lines_total) / file_lines_of_code as f64;

    if unsafe_density <= UNSAFE_DENSITY_THRESHOLD
        && max_unsafe_block_size <= MAX_UNSAFE_BLOCK_SIZE_THRESHOLD
    {
        return None;
    }

    Some(Finding {
        id: format!("{UNSAFE_DENSITY_RULE}:{}", path.display()).into(),
        rule: UNSAFE_DENSITY_RULE.into(),
        severity: Severity::Warn,
        location: Location {
            file: path.to_path_buf(),
            line: OneBasedLine::FIRST,
            item_path: path.display().to_string(),
        },
        evidence_class: EvidenceClass::DerivedFact,
        origin: Origin::Code,
        evidence: Some(serde_json::json!({
            "file": path.display().to_string(),
            "unsafe_density": unsafe_density,
            "unsafe_lines_total": unsafe_lines_total,
            "file_lines_of_code": file_lines_of_code,
            "max_unsafe_block_size": max_unsafe_block_size,
            "unsafe_block_count": visitor.block_line_counts.len(),
        })),
        limitations: None,
        rule_level: None,
        caused_by: Vec::new(),
        causes: Vec::new(),
    })
}

/// Visits a single function body for `as` casts to a narrow integer type
/// (see [`INTEGER_CAST_RISK_RULE`]). Same nested-`fn`-item exclusion as
/// [`UnsafeVisitor`].
struct CastVisitor<'a> {
    file: &'a Path,
    item_path: &'a str,
    findings: Vec<Finding>,
}

impl<'ast> Visit<'ast> for CastVisitor<'_> {
    fn visit_expr_cast(&mut self, node: &'ast ExprCast) {
        if is_risky_cast_target(&node.ty) && !is_clamped_immediately(&node.expr) {
            self.findings.push(integer_cast_risk_finding(
                self.file,
                node.span(),
                self.item_path,
                &type_name(&node.ty),
            ));
        }
        visit::visit_expr_cast(self, node);
    }

    fn visit_item_fn(&mut self, _node: &'ast ItemFn) {}
}

/// Visits a single `pub` function body for panic-shaped constructs — a
/// `.unwrap()`/`.expect(..)` call, a `panic!(..)` invocation, or an indexing
/// expression (see [`PANIC_IN_LIB_RULE`]). Same nested-`fn`-item exclusion as
/// [`UnsafeVisitor`]/[`CastVisitor`]; only constructed for functions that
/// pass [`is_public_and_not_test`] (see [`analyze_file`]).
struct PanicVisitor<'a> {
    file: &'a Path,
    item_path: &'a str,
    /// See [`nonempty_guards`].
    nonempty_guards: HashMap<String, usize>,
    findings: Vec<Finding>,
}

/// `expr` with any enclosing parentheses removed.
fn unparen(mut expr: &Expr) -> &Expr {
    while let Expr::Paren(inner) = expr {
        expr = &inner.expr;
    }
    expr
}

/// The identifier `expr` names, if it is a bare single-segment path.
fn plain_ident(expr: &Expr) -> Option<String> {
    match unparen(expr) {
        Expr::Path(path) if path.qself.is_none() => path.path.get_ident().map(ToString::to_string),
        _ => None,
    }
}

/// `v` for a `v.len()` call.
fn len_call_receiver(expr: &Expr) -> Option<String> {
    match unparen(expr) {
        Expr::MethodCall(call) if call.method == "len" && call.args.is_empty() => {
            plain_ident(&call.receiver)
        }
        _ => None,
    }
}

/// `v` for an emptiness test `v.is_empty()`, `v.len() == 0` or `0 == v.len()`.
fn emptiness_test_ident(cond: &Expr) -> Option<String> {
    let is_zero = |expr: &Expr| matches!(unparen(expr), Expr::Lit(ExprLit { lit: Lit::Int(int), .. }) if int.base10_digits() == "0");
    match unparen(cond) {
        Expr::MethodCall(call) if call.method == "is_empty" && call.args.is_empty() => {
            plain_ident(&call.receiver)
        }
        Expr::Binary(bin) if matches!(bin.op, BinOp::Eq(_)) => {
            if is_zero(&bin.right) {
                len_call_receiver(&bin.left)
            } else if is_zero(&bin.left) {
                len_call_receiver(&bin.right)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Methods that can empty a collection in place; calling one on a guarded
/// identifier voids its guard (see [`nonempty_guards`]).
const SHRINKING_METHODS: &[&str] = &[
    "clear",
    "truncate",
    "drain",
    "retain",
    "retain_mut",
    "pop",
    "remove",
    "swap_remove",
    "split_off",
];

/// Finds any syntactic chance for `name` to change after its guard: an
/// assignment to it, a rebinding pattern, a `&mut name` borrow, or a
/// [`SHRINKING_METHODS`] call on it.
struct MutationVisitor<'a> {
    name: &'a str,
    found: bool,
}

impl<'ast> Visit<'ast> for MutationVisitor<'_> {
    fn visit_expr_assign(&mut self, node: &'ast ExprAssign) {
        self.found |= plain_ident(&node.left).as_deref() == Some(self.name);
        visit::visit_expr_assign(self, node);
    }

    fn visit_expr_reference(&mut self, node: &'ast ExprReference) {
        self.found |=
            node.mutability.is_some() && plain_ident(&node.expr).as_deref() == Some(self.name);
        visit::visit_expr_reference(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        self.found |= SHRINKING_METHODS.contains(&node.method.to_string().as_str())
            && plain_ident(&node.receiver).as_deref() == Some(self.name);
        visit::visit_expr_method_call(self, node);
    }

    fn visit_pat_ident(&mut self, node: &'ast PatIdent) {
        self.found |= node.ident == self.name;
        visit::visit_pat_ident(self, node);
    }
}

/// Identifiers proven non-empty for the rest of a function body by a simple
/// syntactic guard (GitHub issue #42), mapped to the guard's last line: a
/// top-level statement `if v.is_empty() { ..; return ..; }` (or
/// `v.len() == 0`), with no `else` and a `return` as its final statement,
/// after which `v` is never reassigned, rebound, mutably borrowed, or
/// shrunk (see [`MutationVisitor`]). Not dataflow: anything outside this
/// exact shape is not a guard.
fn nonempty_guards(block: &Block) -> HashMap<String, usize> {
    let mut guards = HashMap::new();
    for (i, stmt) in block.stmts.iter().enumerate() {
        let Stmt::Expr(Expr::If(if_expr), _) = stmt else {
            continue;
        };
        if if_expr.else_branch.is_some()
            || !matches!(
                if_expr.then_branch.stmts.last(),
                Some(Stmt::Expr(Expr::Return(_), _))
            )
        {
            continue;
        }
        let Some(name) = emptiness_test_ident(&if_expr.cond) else {
            continue;
        };
        let mut mutation = MutationVisitor {
            name: &name,
            found: false,
        };
        for later in &block.stmts[i + 1..] {
            mutation.visit_stmt(later);
        }
        if !mutation.found {
            guards.insert(name, if_expr.span().end().line);
        }
    }
    guards
}

impl PanicVisitor<'_> {
    /// Whether `node` is `v[x % v.len()]` after a [`nonempty_guards`] guard
    /// for `v`: the index is then always in bounds, and the modulo never
    /// divides by zero.
    fn is_guarded_modulo_index(&self, node: &ExprIndex) -> bool {
        let Some(name) = plain_ident(&node.expr) else {
            return false;
        };
        let Expr::Binary(bin) = unparen(&node.index) else {
            return false;
        };
        matches!(bin.op, BinOp::Rem(_))
            && len_call_receiver(&bin.right).as_deref() == Some(name.as_str())
            && self
                .nonempty_guards
                .get(&name)
                .is_some_and(|&guard_line| node.span().start().line > guard_line)
    }

    /// Records a `panic-in-lib` finding at `span` — shared by every
    /// `visit_expr_*` method below, which differ only in how they classify
    /// `kind` and which expression they attach the finding to.
    fn push_panic_finding(&mut self, span: proc_macro2::Span, kind: &str) {
        self.findings
            .push(panic_in_lib_finding(self.file, span, self.item_path, kind));
    }
}

impl<'ast> Visit<'ast> for PanicVisitor<'_> {
    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        let kind = match node.method.to_string().as_str() {
            "unwrap" => Some("unwrap"),
            "expect" => Some("expect"),
            _ => None,
        };
        if let Some(kind) = kind {
            self.push_panic_finding(node.span(), kind);
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_macro(&mut self, node: &'ast ExprMacro) {
        if node.mac.path.is_ident("panic") {
            self.push_panic_finding(node.span(), "panic_macro");
        }
        visit::visit_expr_macro(self, node);
    }

    /// `panic!(..);` with a trailing semicolon is a statement macro in syn 2,
    /// not an `ExprMacro`.
    fn visit_stmt_macro(&mut self, node: &'ast StmtMacro) {
        if node.mac.path.is_ident("panic") {
            self.push_panic_finding(node.span(), "panic_macro");
        }
        visit::visit_stmt_macro(self, node);
    }

    fn visit_expr_index(&mut self, node: &'ast ExprIndex) {
        if !is_full_range(&node.index) && !self.is_guarded_modulo_index(node) {
            self.push_panic_finding(node.span(), classify_index_kind(&node.index));
        }
        visit::visit_expr_index(self, node);
    }

    fn visit_item_fn(&mut self, _node: &'ast ItemFn) {}
}

/// Whether `value` matches a known secret-provider format (see module doc
/// "`hardcoded-secret` scope", pattern lane) — a small, publicly documented
/// list, not exhaustive. Returns the matched pattern's name for
/// `evidence.pattern`.
fn matches_known_secret_pattern(value: &str) -> Option<&'static str> {
    if value.len() == 20
        && value.starts_with("AKIA")
        && value[4..]
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return Some("aws_access_key_id");
    }

    const GITHUB_TOKEN_PREFIXES: &[&str] = &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"];
    if value.len() == 40
        && GITHUB_TOKEN_PREFIXES
            .iter()
            .any(|prefix| value.starts_with(prefix))
        && value[4..].chars().all(|c| c.is_ascii_alphanumeric())
    {
        return Some("github_token");
    }

    const SLACK_TOKEN_PREFIXES: &[&str] = &["xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"];
    if value.len() >= 20
        && SLACK_TOKEN_PREFIXES
            .iter()
            .any(|prefix| value.starts_with(prefix))
    {
        return Some("slack_token");
    }

    if value.len() == 39
        && value.starts_with("AIza")
        && value[4..]
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Some("google_api_key");
    }

    if value.contains("-----BEGIN") && value.contains("PRIVATE KEY-----") {
        return Some("pem_private_key");
    }

    None
}

/// Shannon entropy, in bits per character, of `value` (`0.0` for an empty
/// string) — see module doc "`hardcoded-secret` scope", entropy lane.
fn shannon_entropy(value: &str) -> f64 {
    let mut counts: HashMap<char, u32> = HashMap::new();
    let mut total = 0u32;
    for c in value.chars() {
        *counts.entry(c).or_insert(0) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    counts.values().fold(0.0, |acc, &count| {
        let p = f64::from(count) / f64::from(total);
        acc - p * p.log2()
    })
}

/// Whether `name` contains one of [`SUSPICIOUS_NAME_MARKERS`] (see module
/// doc, entropy lane), case-insensitively.
/// Lowercases `name` and splits it into underscore-delimited words (both on
/// literal `_`/`-` and on camelCase boundaries), joined back with `_` and
/// wrapped in a leading/trailing `_` — e.g. `"authToken"` and `"AUTH_TOKEN"`
/// both become `"_auth_token_"`. Used by [`is_suspicious_name`] so a marker
/// only matches a whole word, not an arbitrary substring: `"token"` must not
/// match `"MIN_TOKENS"` (a lexical-token count, not a secret) just because
/// it's a prefix of the plural.
fn normalized_words(name: &str) -> String {
    let mut result = String::from("_");
    let mut prev_lower_or_digit = false;
    for c in name.chars() {
        if c == '_' || c == '-' {
            if !result.ends_with('_') {
                result.push('_');
            }
            prev_lower_or_digit = false;
            continue;
        }
        if c.is_uppercase() && prev_lower_or_digit {
            result.push('_');
        }
        result.extend(c.to_lowercase());
        prev_lower_or_digit = c.is_lowercase() || c.is_numeric();
    }
    if !result.ends_with('_') {
        result.push('_');
    }
    result
}

fn is_suspicious_name(name: &str) -> bool {
    let normalized = normalized_words(name);
    SUSPICIOUS_NAME_MARKERS
        .iter()
        .any(|marker| normalized.contains(&format!("_{marker}_")))
}

/// Whether an item with these attributes is out of scope for
/// `hardcoded-secret` (see module doc): itself `#[cfg(test)]`-gated,
/// nested under one (`cfg_test_depth > 0`), or itself `#[test]`-attributed.
fn is_test_scoped(cfg_test_depth: usize, attrs: &[Attribute]) -> bool {
    cfg_test_depth > 0 || attrs_have_cfg_test(attrs) || has_test_attr(attrs)
}

/// Builds a `hardcoded-secret` finding. Its evidence class is `heuristic`
/// (see [`crate::finding::evidence_class_for_rule`]'s catch-all, module doc
/// "`hardcoded-secret` scope"): neither lane proves a *live* secret. The
/// evidence deliberately never includes the literal's own text — only its
/// kind, matched pattern name (if any), and length — so a saved baseline or
/// JSON report does not itself leak the secret it just found.
fn hardcoded_secret_finding(
    file: &Path,
    span: proc_macro2::Span,
    item_path: &str,
    kind: &str,
    pattern: Option<&str>,
    length: usize,
) -> Finding {
    let mut evidence = serde_json::json!({
        "kind": kind,
        "length": length,
    });
    if let Some(pattern) = pattern {
        evidence["pattern"] = serde_json::Value::String(pattern.to_string());
    }
    Finding::at_span(
        HARDCODED_SECRET_RULE,
        file,
        span,
        item_path,
        Severity::Warn,
        EvidenceClass::Heuristic,
        Some(evidence),
    )
}

/// Whole-file `hardcoded-secret` visitor (see module doc "`hardcoded-secret`
/// scope") — unlike [`UnsafeVisitor`]/[`CastVisitor`]/[`PanicVisitor`], this
/// one is driven directly over the parsed [`syn::File`] (see [`analyze_file`]),
/// not per-function via [`walk_functions`], so it can also see module-level
/// `const`/`static` items.
struct SecretVisitor<'a> {
    file: &'a Path,
    /// `mod`/`fn` name stack, joined with `::` for a finding's `item_path`
    /// (coarser than [`crate::functions::Walker`]'s — see module doc).
    path: Vec<String>,
    /// Depth of nesting inside an item gated by `#[cfg(test)]` (on itself or
    /// an ancestor) — see [`attrs_have_cfg_test`]/[`is_test_scoped`].
    cfg_test_depth: usize,
    /// The name of the innermost enclosing `let`/`const`/`static` binding
    /// whose initializer expression is currently being visited — `None`
    /// everywhere else. Consulted by the entropy lane only; the pattern
    /// lane runs regardless (see module doc).
    binding_name: Option<String>,
    findings: Vec<Finding>,
}

impl<'a> SecretVisitor<'a> {
    fn current_path(&self) -> String {
        qualified_item_path(self.file, &self.path)
    }

    fn item_path_for(&self) -> String {
        match &self.binding_name {
            Some(name) if self.path.is_empty() => name.clone(),
            Some(name) => format!("{}::{name}", self.path.join("::")),
            None => self.current_path(),
        }
    }

    /// Skips test-scoped functions (see [`is_test_scoped`]), otherwise pushes
    /// `ident` onto `path` for the duration of `visit` — shared by every
    /// function-like `Visit` method (`fn`, impl method, trait default method).
    fn visit_fn_scoped(
        &mut self,
        attrs: &[Attribute],
        ident: &syn::Ident,
        visit: impl FnOnce(&mut Self),
    ) {
        if is_test_scoped(self.cfg_test_depth, attrs) {
            return;
        }
        self.path.push(ident.to_string());
        visit(self);
        self.path.pop();
    }

    /// Skips test-scoped bindings (see [`is_test_scoped`]), otherwise records
    /// `ident` as the current `binding_name` for the duration of `visit` —
    /// shared by `visit_item_const` and `visit_item_static`.
    fn visit_binding_scoped(
        &mut self,
        attrs: &[Attribute],
        ident: &syn::Ident,
        visit: impl FnOnce(&mut Self),
    ) {
        if is_test_scoped(self.cfg_test_depth, attrs) {
            return;
        }
        let previous = self.binding_name.take();
        self.binding_name = Some(ident.to_string());
        visit(self);
        self.binding_name = previous;
    }
}

/// Extracts a `Local`'s simple binding name — `x` from `let x = ..;` or
/// `let x: T = ..;` — or `None` for any other pattern (tuple/struct
/// destructuring, wildcards, …), which the entropy lane then never applies
/// to (see module doc).
fn local_binding_name(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(pat_ident) => Some(pat_ident.ident.to_string()),
        Pat::Type(pat_type) => local_binding_name(&pat_type.pat),
        _ => None,
    }
}

impl<'ast> Visit<'ast> for SecretVisitor<'_> {
    /// Never descends into an attribute at all — in particular, never into a
    /// `#[doc = "..."]` attribute's string literal (`syn` desugars every
    /// `///`/`//!` doc comment into exactly that attribute shape). Without
    /// this override, `syn`'s default field-order traversal (`attrs` visited
    /// *before* `expr` on `ItemConst`/`ItemStatic`) would run doc-comment
    /// prose through both lanes while `binding_name` is already set to the
    /// *following* item's name — misattributing unrelated documentation text
    /// as if it were that item's own initializer.
    fn visit_attribute(&mut self, _node: &'ast Attribute) {}

    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        let gated = attrs_have_cfg_test(&node.attrs);
        if gated {
            self.cfg_test_depth += 1;
        }
        if node.content.is_some() {
            self.path.push(node.ident.to_string());
            visit::visit_item_mod(self, node);
            self.path.pop();
        } else {
            visit::visit_item_mod(self, node);
        }
        if gated {
            self.cfg_test_depth -= 1;
        }
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if is_test_scoped(self.cfg_test_depth, &node.attrs) {
            return;
        }
        visit::visit_item_impl(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.visit_fn_scoped(&node.attrs, &node.sig.ident, |w| {
            visit::visit_item_fn(w, node)
        });
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        self.visit_fn_scoped(&node.attrs, &node.sig.ident, |w| {
            visit::visit_impl_item_fn(w, node)
        });
    }

    fn visit_trait_item_fn(&mut self, node: &'ast TraitItemFn) {
        self.visit_fn_scoped(&node.attrs, &node.sig.ident, |w| {
            visit::visit_trait_item_fn(w, node)
        });
    }

    fn visit_item_const(&mut self, node: &'ast ItemConst) {
        self.visit_binding_scoped(&node.attrs, &node.ident, |w| {
            visit::visit_item_const(w, node)
        });
    }

    fn visit_item_static(&mut self, node: &'ast ItemStatic) {
        self.visit_binding_scoped(&node.attrs, &node.ident, |w| {
            visit::visit_item_static(w, node)
        });
    }

    fn visit_local(&mut self, node: &'ast Local) {
        let previous = self.binding_name.take();
        self.binding_name = local_binding_name(&node.pat);
        visit::visit_local(self, node);
        self.binding_name = previous;
    }

    fn visit_expr_lit(&mut self, node: &'ast ExprLit) {
        if self.cfg_test_depth == 0
            && let Lit::Str(lit_str) = &node.lit
        {
            let value = lit_str.value();
            if let Some(pattern) = matches_known_secret_pattern(&value) {
                self.findings.push(hardcoded_secret_finding(
                    self.file,
                    node.span(),
                    &self.item_path_for(),
                    "known_pattern",
                    Some(pattern),
                    value.len(),
                ));
            } else if self.binding_name.as_deref().is_some_and(is_suspicious_name)
                && value.len() >= MIN_SECRET_LENGTH
                && shannon_entropy(&value) >= MIN_SECRET_ENTROPY
            {
                self.findings.push(hardcoded_secret_finding(
                    self.file,
                    node.span(),
                    &self.item_path_for(),
                    "high_entropy_assignment",
                    None,
                    value.len(),
                ));
            }
        }
        visit::visit_expr_lit(self, node);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempDir;

    fn findings_for(source: &str, name: &str) -> Vec<Finding> {
        let dir = TempDir::new(name);
        let file = dir.join("lib.rs");
        std::fs::write(&file, source).unwrap();
        analyze_file(&file).unwrap()
    }

    fn rule_findings<'a>(findings: &'a [Finding], rule: &str) -> Vec<&'a Finding> {
        findings.iter().filter(|f| f.rule == rule).collect()
    }

    /// A file reached only through `#[cfg(test)] mod helpers;` is test code,
    /// so its panicking helpers are not `panic-in-lib`.
    #[test]
    fn files_behind_a_cfg_test_mod_declaration_are_not_analyzed() {
        let dir = TempDir::new("security-cfg-test-module-file");
        let lib = dir.join("lib.rs");
        let helpers = dir.join("helpers.rs");
        std::fs::write(
            &lib,
            "#[cfg(test)]\nmod helpers;\n\npub fn f(x: Option<u8>) -> u8 {\n    x.unwrap()\n}\n",
        )
        .unwrap();
        std::fs::write(
            &helpers,
            "pub fn g(x: Option<u8>) -> u8 {\n    x.unwrap()\n}\n",
        )
        .unwrap();
        let files = [&lib, &helpers].map(|path| SourceFile {
            path: path.clone(),
            kind: crate::ingest::SourceKind::Authored,
        });
        let report = analyze_workspace(&files, false);
        let hits = rule_findings(&report.findings, PANIC_IN_LIB_RULE);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].location.file, lib);
    }

    #[test]
    fn files_outside_the_library_are_no_library_code() {
        let dir = TempDir::new("security-non-library-files");
        std::fs::write(dir.join("Cargo.toml"), "[package]\n").unwrap();
        let source = "pub fn g(x: Option<u8>) -> u8 {\n    validate(\"AKIAIOSFODNN7EXAMPLE\");\n    x.unwrap()\n}\n";
        let files = ["src/lib.rs", "tests/common/mod.rs", "examples/demo.rs"].map(|name| {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, source).unwrap();
            SourceFile {
                path,
                kind: crate::ingest::SourceKind::Authored,
            }
        });
        let report = analyze_workspace(&files, false);
        let files_with = |rule: &str| -> Vec<PathBuf> {
            rule_findings(&report.findings, rule)
                .iter()
                .map(|finding| finding.location.file.clone())
                .collect()
        };
        assert_eq!(files_with(PANIC_IN_LIB_RULE), [files[0].path.clone()]);
        assert_eq!(
            files_with(HARDCODED_SECRET_RULE),
            [files[0].path.clone(), files[2].path.clone()]
        );
    }

    #[test]
    fn unsafe_block_without_safety_comment_is_flagged() {
        let findings = findings_for(
            "fn f() {\n    unsafe {\n        std::hint::unreachable_unchecked();\n    }\n}\n",
            "security-unsafe-no-comment",
        );
        let hits = rule_findings(&findings, UNSAFE_SURFACE_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Warn);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
        assert!(hits[0].is_gating());
    }

    #[test]
    fn unsafe_block_with_preceding_safety_comment_is_not_flagged() {
        let findings = findings_for(
            "fn f() {\n    // SAFETY: caller guarantees the pointer is valid\n    unsafe {\n        std::hint::unreachable_unchecked();\n    }\n}\n",
            "security-unsafe-preceding-comment",
        );
        assert!(rule_findings(&findings, UNSAFE_SURFACE_RULE).is_empty());
    }

    #[test]
    fn unsafe_block_inside_documented_unsafe_impl_is_not_flagged() {
        let findings = findings_for(
            "// SAFETY: invariants uphold the unsafe trait contract\nunsafe impl Marker for Foo {\n    fn f(&self) {\n        unsafe {\n            std::hint::unreachable_unchecked();\n        }\n    }\n}\n",
            "security-unsafe-impl-comment",
        );
        assert!(rule_findings(&findings, UNSAFE_SURFACE_RULE).is_empty());

        let undocumented = findings_for(
            "unsafe impl Marker for Foo {\n    fn f(&self) {\n        unsafe {\n            std::hint::unreachable_unchecked();\n        }\n    }\n}\n",
            "security-unsafe-impl-no-comment",
        );
        assert_eq!(rule_findings(&undocumented, UNSAFE_SURFACE_RULE).len(), 1);
    }

    #[test]
    fn a_safety_comment_may_wrap_over_several_lines() {
        let source = |gap: &str| {
            format!(
                "fn f() {{\n    // SAFETY: the caller guarantees that the pointer\n    // is valid.\n{gap}    unsafe {{\n        std::hint::unreachable_unchecked();\n    }}\n}}\n"
            )
        };
        let wrapped = findings_for(&source(""), "unsafe-wrapped-safety");
        assert!(rule_findings(&wrapped, UNSAFE_SURFACE_RULE).is_empty());
        let detached = findings_for(&source("    g();\n"), "unsafe-detached-safety");
        assert_eq!(rule_findings(&detached, UNSAFE_SURFACE_RULE).len(), 1);
    }

    #[test]
    fn a_comment_marker_in_a_multi_line_string_does_not_hide_a_safety_comment() {
        let findings = findings_for(
            "const IGNORE: &str = \"\ntarget/*\n\";\nfn f() {\n    // SAFETY: never called\n    unsafe { std::hint::unreachable_unchecked() }\n}\n",
            "unsafe-string-marker",
        );
        assert!(rule_findings(&findings, UNSAFE_SURFACE_RULE).is_empty());
    }

    #[test]
    fn unsafe_block_with_inner_safety_comment_is_not_flagged() {
        let findings = findings_for(
            "fn f() {\n    unsafe {\n        // SAFETY: caller guarantees the pointer is valid\n        std::hint::unreachable_unchecked();\n    }\n}\n",
            "security-unsafe-inner-comment",
        );
        assert!(rule_findings(&findings, UNSAFE_SURFACE_RULE).is_empty());
    }

    #[test]
    fn unsafe_fn_declaration_alone_is_not_flagged() {
        // Scope check: `unsafe fn` is a function-level declaration, not an
        // `unsafe { .. }` expression block, and this rule is deliberately
        // scoped to the latter only (see module doc/exclusions).
        let findings = findings_for(
            "unsafe fn f() {\n    std::hint::unreachable_unchecked();\n}\n",
            "security-unsafe-fn-decl",
        );
        assert!(rule_findings(&findings, UNSAFE_SURFACE_RULE).is_empty());
    }

    #[test]
    fn nested_local_fn_unsafe_block_is_not_double_counted() {
        let findings = findings_for(
            "fn outer() {\n    fn inner() {\n        unsafe {\n            std::hint::unreachable_unchecked();\n        }\n    }\n    inner();\n}\n",
            "security-unsafe-nested-fn",
        );
        assert_eq!(rule_findings(&findings, UNSAFE_SURFACE_RULE).len(), 1);
    }

    /// The registry's curated `example.before` for this rule (see
    /// `rule_registry::RULE_REGISTRY`) must itself still trigger the rule —
    /// this is what keeps a landing-page-facing example from silently
    /// drifting away from what judge actually flags.
    #[test]
    fn unsafe_surface_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(UNSAFE_SURFACE_RULE)
            .expect("unsafe-surface has a registry entry")
            .example
            .expect("unsafe-surface has a curated example")
            .before;
        let findings = findings_for(example, "unsafe-surface-registry-example");
        assert_eq!(rule_findings(&findings, UNSAFE_SURFACE_RULE).len(), 1);
    }

    /// A single `unsafe { .. }` block spanning 31 lines (over
    /// [`MAX_UNSAFE_BLOCK_SIZE_THRESHOLD`]) fires `unsafe-density`, even
    /// though 300 lines of unrelated padding keep the file-wide density well
    /// under [`UNSAFE_DENSITY_THRESHOLD`] (31 / 336 ≈ 9.2%) — isolating the
    /// size arm of the OR-gate.
    #[test]
    fn a_single_large_unsafe_block_fires_via_the_size_arm() {
        let mut source = String::from("fn padding() {\n");
        for i in 0..300 {
            source.push_str(&format!("    let _ = {i};\n"));
        }
        source.push_str("}\n\nfn big_unsafe() {\n    unsafe {\n");
        for _ in 0..29 {
            source.push_str("        std::hint::unreachable_unchecked();\n");
        }
        source.push_str("    }\n}\n");

        let findings = findings_for(&source, "security-unsafe-density-large-block");
        let hits = rule_findings(&findings, UNSAFE_DENSITY_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
        assert!(hits[0].is_gating());
        let evidence = hits[0].evidence.as_ref().unwrap();
        assert_eq!(evidence["max_unsafe_block_size"], 31);
        assert!(evidence["unsafe_density"].as_f64().unwrap() <= UNSAFE_DENSITY_THRESHOLD);
    }

    /// Five small (3-line) `unsafe { .. }` blocks summing to half of a
    /// 30-line file fire `unsafe-density` via the density arm — no single
    /// block itself crosses [`MAX_UNSAFE_BLOCK_SIZE_THRESHOLD`].
    #[test]
    fn several_small_unsafe_blocks_fire_via_the_density_arm() {
        let mut source = String::new();
        for i in 0..5 {
            source.push_str(&format!(
                "fn f{i}() {{\n    unsafe {{\n        std::hint::unreachable_unchecked();\n    }}\n}}\n\n"
            ));
        }

        let findings = findings_for(&source, "security-unsafe-density-many-small-blocks");
        let hits = rule_findings(&findings, UNSAFE_DENSITY_RULE);
        assert_eq!(hits.len(), 1);
        let evidence = hits[0].evidence.as_ref().unwrap();
        assert_eq!(evidence["unsafe_block_count"], 5);
        assert!(evidence["unsafe_density"].as_f64().unwrap() > UNSAFE_DENSITY_THRESHOLD);
        assert!(
            evidence["max_unsafe_block_size"].as_u64().unwrap()
                <= u64::from(MAX_UNSAFE_BLOCK_SIZE_THRESHOLD)
        );
    }

    /// A small, isolated 3-line `unsafe { .. }` block in an otherwise-long
    /// file stays well under both thresholds and does not fire.
    #[test]
    fn a_small_isolated_unsafe_block_is_not_flagged() {
        let mut source = String::from("fn padding() {\n");
        for i in 0..60 {
            source.push_str(&format!("    let _ = {i};\n"));
        }
        source.push_str(
            "}\n\nfn f() {\n    unsafe {\n        std::hint::unreachable_unchecked();\n    }\n}\n",
        );

        let findings = findings_for(&source, "security-unsafe-density-small-isolated");
        assert!(rule_findings(&findings, UNSAFE_DENSITY_RULE).is_empty());
    }

    /// A file with zero `unsafe` blocks is skipped entirely — no "0%
    /// unsafe" finding.
    #[test]
    fn a_file_with_no_unsafe_blocks_is_not_flagged() {
        let findings = findings_for(
            "fn f(x: i32) -> i32 {\n    x + 1\n}\n",
            "security-unsafe-density-none",
        );
        assert!(rule_findings(&findings, UNSAFE_DENSITY_RULE).is_empty());
    }

    /// The registry's curated `example.before` for this rule (see
    /// `rule_registry::RULE_REGISTRY`) must itself still trigger the rule —
    /// this is what keeps a landing-page-facing example from silently
    /// drifting away from what judge actually flags.
    #[test]
    fn unsafe_density_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(UNSAFE_DENSITY_RULE)
            .expect("unsafe-density has a registry entry")
            .example
            .expect("unsafe-density has a curated example")
            .before;
        let findings = findings_for(example, "unsafe-density-registry-example");
        assert_eq!(rule_findings(&findings, UNSAFE_DENSITY_RULE).len(), 1);
    }

    #[test]
    fn cast_to_narrow_int_type_is_flagged() {
        let findings = findings_for(
            "fn f(x: i64) -> i32 {\n    x as i32\n}\n",
            "security-cast-narrow",
        );
        let hits = rule_findings(&findings, INTEGER_CAST_RISK_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Warn);
        assert_eq!(hits[0].evidence_class, EvidenceClass::Heuristic);
        assert!(!hits[0].is_gating());
        assert_eq!(hits[0].evidence.as_ref().unwrap()["target_type"], "i32");
    }

    #[test]
    fn cast_to_wide_int_type_is_not_flagged() {
        let findings = findings_for(
            "fn f(x: i32) -> i64 {\n    x as i64\n}\n",
            "security-cast-wide",
        );
        assert!(rule_findings(&findings, INTEGER_CAST_RISK_RULE).is_empty());
    }

    #[test]
    fn cast_to_a_type_outside_the_risky_list_is_not_flagged() {
        let findings = findings_for(
            "fn f(x: i32) -> f64 {\n    x as f64\n}\n",
            "security-cast-other",
        );
        assert!(rule_findings(&findings, INTEGER_CAST_RISK_RULE).is_empty());
    }

    /// See todo.md §F "Praxisbeleg" (GitHub issue #9): a cast whose direct
    /// input is already bounded by `.clamp(..)` is not a truncation
    /// candidate and should not be flagged.
    #[test]
    fn cast_of_a_clamped_value_is_not_flagged() {
        let findings = findings_for(
            "fn f(x: i64) -> i32 {\n    x.clamp(0, 100) as i32\n}\n",
            "security-cast-clamped",
        );
        assert!(rule_findings(&findings, INTEGER_CAST_RISK_RULE).is_empty());
    }

    /// Same exemption via `.min`/`.max`/`saturating_sub`, and unwrapped
    /// through parentheses — mirrors the real-world shapes found in the
    /// audit (`cv.signal_count.saturating_sub(cv.problem_count) as u32`,
    /// `score.round().max(1.0) as u32`).
    #[test]
    fn cast_of_a_saturating_sub_result_is_not_flagged() {
        let findings = findings_for(
            "fn f(a: usize, b: usize) -> u32 {\n    a.saturating_sub(b) as u32\n}\n",
            "security-cast-saturating-sub",
        );
        assert!(rule_findings(&findings, INTEGER_CAST_RISK_RULE).is_empty());
    }

    #[test]
    fn cast_of_a_parenthesized_clamped_value_is_not_flagged() {
        let findings = findings_for(
            "fn f(x: i64) -> i32 {\n    (x.max(0)) as i32\n}\n",
            "security-cast-paren-clamped",
        );
        assert!(rule_findings(&findings, INTEGER_CAST_RISK_RULE).is_empty());
    }

    /// The clamp-guard exemption only looks at the cast's immediate child —
    /// a clamped operand buried inside a binary expression is not
    /// recognized (documented limitation, see `is_clamped_immediately`), so
    /// this still fires.
    #[test]
    fn cast_of_a_sum_of_clamped_values_is_still_flagged() {
        let findings = findings_for(
            "fn f(a: i64, b: i64) -> i32 {\n    (a.max(0) + b.max(0)) as i32\n}\n",
            "security-cast-sum-of-clamped",
        );
        assert_eq!(rule_findings(&findings, INTEGER_CAST_RISK_RULE).len(), 1);
    }

    /// The registry's curated `example.before` for this rule (see
    /// `rule_registry::RULE_REGISTRY`) must itself still trigger the rule —
    /// this is what keeps a landing-page-facing example from silently
    /// drifting away from what judge actually flags.
    #[test]
    fn integer_cast_risk_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(INTEGER_CAST_RISK_RULE)
            .expect("integer-cast-risk has a registry entry")
            .example
            .expect("integer-cast-risk has a curated example")
            .before;
        let findings = findings_for(example, "integer-cast-risk-registry-example");
        assert_eq!(rule_findings(&findings, INTEGER_CAST_RISK_RULE).len(), 1);
    }

    #[test]
    fn is_risky_cast_target_matches_exactly_the_documented_list() {
        for name in RISKY_CAST_TARGETS {
            let ty: Type = syn::parse_str(name).unwrap();
            assert!(is_risky_cast_target(&ty), "{name} should be risky");
        }
        for name in ["u64", "i64", "u128", "i128", "bool", "f32", "f64"] {
            let ty: Type = syn::parse_str(name).unwrap();
            assert!(!is_risky_cast_target(&ty), "{name} should not be risky");
        }
    }

    #[test]
    fn unwrap_in_a_pub_fn_is_flagged() {
        let findings = findings_for(
            "pub fn f(x: Option<i32>) -> i32 {\n    x.unwrap()\n}\n",
            "security-panic-unwrap-pub",
        );
        let hits = rule_findings(&findings, PANIC_IN_LIB_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Warn);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
        assert!(hits[0].is_gating());
        assert_eq!(hits[0].evidence.as_ref().unwrap()["kind"], "unwrap");
    }

    /// The registry's curated `example.before` for this rule (see
    /// `rule_registry::RULE_REGISTRY`) must itself still trigger the rule —
    /// this is what keeps a landing-page-facing example from silently
    /// drifting away from what judge actually flags.
    #[test]
    fn panic_in_lib_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(PANIC_IN_LIB_RULE)
            .expect("panic-in-lib has a registry entry")
            .example
            .expect("panic-in-lib has a curated example")
            .before;
        let findings = findings_for(example, "security-panic-in-lib-registry-example");
        assert_eq!(rule_findings(&findings, PANIC_IN_LIB_RULE).len(), 1);
    }

    #[test]
    fn expect_in_a_pub_fn_is_flagged() {
        let findings = findings_for(
            "pub fn f(x: Option<i32>) -> i32 {\n    x.expect(\"missing\")\n}\n",
            "security-panic-expect-pub",
        );
        let hits = rule_findings(&findings, PANIC_IN_LIB_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence.as_ref().unwrap()["kind"], "expect");
    }

    #[test]
    fn panic_macro_in_a_pub_fn_is_flagged() {
        let findings = findings_for(
            "pub fn f() {\n    panic!(\"unreachable\")\n}\n",
            "security-panic-macro-pub",
        );
        let hits = rule_findings(&findings, PANIC_IN_LIB_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence.as_ref().unwrap()["kind"], "panic_macro");
    }

    #[test]
    fn panic_macro_statement_with_semicolon_is_flagged() {
        let findings = findings_for(
            "pub fn f(x: u32) {\n    if x > 1 {\n        panic!(\"too big\");\n    }\n}\n",
            "security-panic-macro-stmt-pub",
        );
        let hits = rule_findings(&findings, PANIC_IN_LIB_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence.as_ref().unwrap()["kind"], "panic_macro");
    }

    #[test]
    fn indexing_in_a_pub_fn_is_flagged() {
        let findings = findings_for(
            "pub fn f(xs: &[i32]) -> i32 {\n    xs[0]\n}\n",
            "security-panic-indexing-pub",
        );
        let hits = rule_findings(&findings, PANIC_IN_LIB_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence.as_ref().unwrap()["kind"], "indexing");
    }

    /// See todo.md §F "Praxisbeleg" (GitHub issue #10): a range index
    /// (`expr[a..b]`) is the genuinely dangerous shape — real bounds *and*
    /// UTF-8 char-boundary risk — and gets its own `evidence.kind`.
    #[test]
    fn range_indexing_in_a_pub_fn_is_flagged_as_range_slice() {
        let findings = findings_for(
            "pub fn f(s: &str, end: usize) -> &str {\n    &s[1..end]\n}\n",
            "security-panic-indexing-range",
        );
        let hits = rule_findings(&findings, PANIC_IN_LIB_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence.as_ref().unwrap()["kind"], "range_slice");
    }

    /// `v[..]` reborrows the whole collection and cannot panic.
    #[test]
    fn full_range_indexing_is_not_flagged() {
        let findings = findings_for(
            "pub fn f(v: &Vec<u8>) -> &[u8] {\n    &v[..]\n}\n",
            "security-panic-indexing-full-range",
        );
        assert!(rule_findings(&findings, PANIC_IN_LIB_RULE).is_empty());
    }

    /// A string-literal index is almost always a `serde_json::Value`/
    /// `toml::Value`-style non-panicking accessor in practice — reported
    /// under a separate, lower-signal `evidence.kind` instead of being
    /// indistinguishable from classic `Vec`/array indexing.
    #[test]
    fn string_key_indexing_in_a_pub_fn_is_flagged_as_string_key_indexing() {
        let findings = findings_for(
            "pub fn f(v: &serde_json::Value) -> &serde_json::Value {\n    &v[\"key\"]\n}\n",
            "security-panic-indexing-string-key",
        );
        let hits = rule_findings(&findings, PANIC_IN_LIB_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].evidence.as_ref().unwrap()["kind"],
            "string_key_indexing"
        );
    }

    /// GitHub issue #42: `v[x % v.len()]` after an early-return emptiness
    /// guard on `v` is always in bounds.
    #[test]
    fn modulo_len_indexing_after_is_empty_guard_is_not_flagged() {
        let findings = findings_for(
            "pub fn f(step: u64, vars: Vec<u32>) -> u32 {\n    if vars.is_empty() {\n        // Nothing to pick from.\n        return 0;\n    }\n    let offset = (step as usize) % vars.len();\n    let mut sum = 0;\n    for i in 0..vars.len() {\n        sum += vars[(i + offset) % vars.len()];\n    }\n    sum\n}\n",
            "security-panic-indexing-guarded-is-empty",
        );
        assert!(rule_findings(&findings, PANIC_IN_LIB_RULE).is_empty());
    }

    #[test]
    fn modulo_len_indexing_after_len_eq_zero_guard_is_not_flagged() {
        let findings = findings_for(
            "pub fn f(i: usize, v: &[u32]) -> u32 {\n    if v.len() == 0 {\n        return 0;\n    }\n    v[i % v.len()]\n}\n",
            "security-panic-indexing-guarded-len-zero",
        );
        assert!(rule_findings(&findings, PANIC_IN_LIB_RULE).is_empty());
    }

    /// Without a guard, or with the guarded identifier changed after the
    /// guard, `v[x % v.len()]` is still flagged.
    #[test]
    fn modulo_len_indexing_unguarded_or_mutated_after_guard_is_flagged() {
        let unguarded = findings_for(
            "pub fn f(i: usize, v: &[u32]) -> u32 {\n    v[i % v.len()]\n}\n",
            "security-panic-indexing-unguarded",
        );
        assert_eq!(rule_findings(&unguarded, PANIC_IN_LIB_RULE).len(), 1);

        let mutated = findings_for(
            "pub fn f(i: usize, mut v: Vec<u32>) -> u32 {\n    if v.is_empty() {\n        return 0;\n    }\n    v.clear();\n    v[i % v.len()]\n}\n",
            "security-panic-indexing-guard-then-clear",
        );
        assert_eq!(rule_findings(&mutated, PANIC_IN_LIB_RULE).len(), 1);

        let rebound = findings_for(
            "pub fn f(i: usize, v: Vec<u32>) -> u32 {\n    if v.is_empty() {\n        return 0;\n    }\n    let v: Vec<u32> = Vec::new();\n    v[i % v.len()]\n}\n",
            "security-panic-indexing-guard-then-rebind",
        );
        assert_eq!(rule_findings(&rebound, PANIC_IN_LIB_RULE).len(), 1);

        let no_return = findings_for(
            "pub fn f(i: usize, v: &[u32]) -> u32 {\n    if v.is_empty() {\n        eprintln!(\"empty\");\n    }\n    v[i % v.len()]\n}\n",
            "security-panic-indexing-guard-without-return",
        );
        assert_eq!(rule_findings(&no_return, PANIC_IN_LIB_RULE).len(), 1);
    }

    #[test]
    fn unwrap_in_a_private_fn_is_not_flagged() {
        let findings = findings_for(
            "fn f(x: Option<i32>) -> i32 {\n    x.unwrap()\n}\n",
            "security-panic-unwrap-private",
        );
        assert!(rule_findings(&findings, PANIC_IN_LIB_RULE).is_empty());
    }

    #[test]
    fn unwrap_in_a_pub_test_fn_is_not_flagged() {
        let findings = findings_for(
            "#[test]\npub fn f() {\n    Some(1).unwrap();\n}\n",
            "security-panic-unwrap-pub-test",
        );
        assert!(rule_findings(&findings, PANIC_IN_LIB_RULE).is_empty());
    }

    #[test]
    fn unwrap_in_a_pub_trait_default_method_is_not_flagged() {
        // A trait default method has no visibility of its own (`vis` is
        // `None`) — see module doc "no visibility of its own" and
        // `is_public_and_not_test`'s doc comment.
        let findings = findings_for(
            "pub trait T {\n    fn f(x: Option<i32>) -> i32 {\n        x.unwrap()\n    }\n}\n",
            "security-panic-unwrap-trait-default",
        );
        assert!(rule_findings(&findings, PANIC_IN_LIB_RULE).is_empty());
    }

    #[test]
    fn unwrap_on_ok_method_named_call_in_a_pub_fn_is_not_flagged() {
        // `.ok()` is not one of the panic-shaped names this rule matches.
        let findings = findings_for(
            "pub fn f(x: Result<i32, ()>) -> Option<i32> {\n    x.ok()\n}\n",
            "security-panic-ok-pub",
        );
        assert!(rule_findings(&findings, PANIC_IN_LIB_RULE).is_empty());
    }

    #[test]
    fn nested_local_fn_pub_unwrap_is_not_double_counted() {
        let findings = findings_for(
            "pub fn outer() {\n    pub fn inner(x: Option<i32>) -> i32 {\n        x.unwrap()\n    }\n    inner(Some(1));\n}\n",
            "security-panic-nested-fn",
        );
        assert_eq!(rule_findings(&findings, PANIC_IN_LIB_RULE).len(), 1);
    }

    #[test]
    fn aws_access_key_id_pattern_is_flagged_as_a_bare_function_argument() {
        // The pattern lane runs regardless of binding context — no `let`/
        // `const`/`static` involved here at all.
        let findings = findings_for(
            "pub fn f() {\n    validate(\"AKIAIOSFODNN7EXAMPLE\");\n}\n",
            "security-secret-aws-key",
        );
        let hits = rule_findings(&findings, HARDCODED_SECRET_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Warn);
        assert_eq!(hits[0].evidence_class, EvidenceClass::Heuristic);
        assert!(!hits[0].is_gating());
        let evidence = hits[0].evidence.as_ref().unwrap();
        assert_eq!(evidence["kind"], "known_pattern");
        assert_eq!(evidence["pattern"], "aws_access_key_id");
        assert!(
            evidence.get("value").is_none(),
            "must not leak the literal's text"
        );
    }

    #[test]
    fn github_token_pattern_is_flagged() {
        let findings = findings_for(
            "const TOKEN: &str = \"ghp_1234567890abcdefghijklmnopqrstuvwxyz\";\n",
            "security-secret-github-token",
        );
        let hits = rule_findings(&findings, HARDCODED_SECRET_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].evidence.as_ref().unwrap()["pattern"],
            "github_token"
        );
    }

    #[test]
    fn slack_token_pattern_is_flagged() {
        let findings = findings_for(
            "const TOKEN: &str = \"xoxb-123456789012345\";\n",
            "security-secret-slack-token",
        );
        let hits = rule_findings(&findings, HARDCODED_SECRET_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence.as_ref().unwrap()["pattern"], "slack_token");
    }

    #[test]
    fn google_api_key_pattern_is_flagged() {
        // The literal is assembled at test-runtime from two halves rather
        // than written out contiguously — a real Google API key has no
        // checksum, so any 39-char `AIza`-prefixed alphanumeric string
        // written verbatim here would also trip GitHub's own secret
        // scanning on this file. Assembling it keeps the fixture source
        // (what `findings_for` actually parses) byte-identical to the
        // literal case, without the full pattern ever appearing contiguous
        // in `security.rs` itself.
        let source = format!(
            "const KEY: &str = \"{}{}\";\n",
            "AIzaSyD1234567890abcdefg", "hijklmnopqrstuv"
        );
        let findings = findings_for(&source, "security-secret-google-key");
        let hits = rule_findings(&findings, HARDCODED_SECRET_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].evidence.as_ref().unwrap()["pattern"],
            "google_api_key"
        );
    }

    #[test]
    fn pem_private_key_header_is_flagged() {
        let findings = findings_for(
            "const KEY: &str = \"-----BEGIN RSA PRIVATE KEY-----\";\n",
            "security-secret-pem",
        );
        let hits = rule_findings(&findings, HARDCODED_SECRET_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].evidence.as_ref().unwrap()["pattern"],
            "pem_private_key"
        );
    }

    #[test]
    fn high_entropy_literal_with_a_suspicious_module_level_const_name_is_flagged() {
        // Exercises the reason `hardcoded-secret` needs its own whole-file
        // visitor instead of `walk_functions`: this `const` sits outside any
        // function body.
        let findings = findings_for(
            "const API_SECRET: &str = \"Kx7$mQ2#Lp9@Rn4^Wz6&Tb3!\";\n",
            "security-secret-entropy-const",
        );
        let hits = rule_findings(&findings, HARDCODED_SECRET_RULE);
        assert_eq!(hits.len(), 1);
        let evidence = hits[0].evidence.as_ref().unwrap();
        assert_eq!(evidence["kind"], "high_entropy_assignment");
        assert!(evidence.get("pattern").is_none());
    }

    /// The registry's curated `example.before` for this rule (see
    /// `rule_registry::RULE_REGISTRY`) must itself still trigger the rule —
    /// this is what keeps a landing-page-facing example from silently
    /// drifting away from what judge actually flags. The registry entry
    /// deliberately uses the entropy lane, not a real provider key shape —
    /// see the comment at that call site.
    #[test]
    fn hardcoded_secret_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(HARDCODED_SECRET_RULE)
            .expect("hardcoded-secret has a registry entry")
            .example
            .expect("hardcoded-secret has a curated example")
            .before;
        let findings = findings_for(example, "security-secret-registry-example");
        assert_eq!(rule_findings(&findings, HARDCODED_SECRET_RULE).len(), 1);
    }

    #[test]
    fn high_entropy_literal_with_a_suspicious_let_name_inside_a_fn_is_flagged() {
        let findings = findings_for(
            "fn f() {\n    let auth_token = \"Kx7$mQ2#Lp9@Rn4^Wz6&Tb3!\";\n    use_token(auth_token);\n}\n",
            "security-secret-entropy-let",
        );
        assert_eq!(rule_findings(&findings, HARDCODED_SECRET_RULE).len(), 1);
    }

    #[test]
    fn high_entropy_literal_without_a_suspicious_name_is_not_flagged() {
        let findings = findings_for(
            "const DATA: &str = \"Kx7$mQ2#Lp9@Rn4^Wz6&Tb3!\";\n",
            "security-secret-entropy-non-suspicious-name",
        );
        assert!(rule_findings(&findings, HARDCODED_SECRET_RULE).is_empty());
    }

    #[test]
    fn low_entropy_literal_with_a_suspicious_name_is_not_flagged() {
        let findings = findings_for(
            "const PASSWORD: &str = \"aaaaaaaaaaaaaaaa\";\n",
            "security-secret-low-entropy",
        );
        assert!(rule_findings(&findings, HARDCODED_SECRET_RULE).is_empty());
    }

    #[test]
    fn short_high_entropy_literal_with_a_suspicious_name_is_not_flagged() {
        // Below `MIN_SECRET_LENGTH` regardless of entropy.
        let findings = findings_for(
            "const SECRET: &str = \"Kx7$mQ2#\";\n",
            "security-secret-too-short",
        );
        assert!(rule_findings(&findings, HARDCODED_SECRET_RULE).is_empty());
    }

    #[test]
    fn known_pattern_inside_a_test_attributed_fn_is_not_flagged() {
        let findings = findings_for(
            "#[test]\nfn t() {\n    validate(\"AKIAIOSFODNN7EXAMPLE\");\n}\n",
            "security-secret-test-fn",
        );
        assert!(rule_findings(&findings, HARDCODED_SECRET_RULE).is_empty());
    }

    #[test]
    fn entropy_literal_inside_a_cfg_test_mod_is_not_flagged() {
        let findings = findings_for(
            "#[cfg(test)]\nmod tests {\n    const API_SECRET: &str = \"Kx7$mQ2#Lp9@Rn4^Wz6&Tb3!\";\n}\n",
            "security-secret-cfg-test-mod",
        );
        assert!(rule_findings(&findings, HARDCODED_SECRET_RULE).is_empty());
    }

    #[test]
    fn shannon_entropy_is_zero_for_an_empty_string() {
        assert_eq!(shannon_entropy(""), 0.0);
    }

    #[test]
    fn shannon_entropy_is_zero_for_a_single_repeated_character() {
        assert_eq!(shannon_entropy("aaaaaaaa"), 0.0);
    }

    #[test]
    fn shannon_entropy_matches_log2_of_the_alphabet_size_when_every_character_is_distinct() {
        let entropy = shannon_entropy("abcdefgh");
        assert!((entropy - 8.0_f64.log2()).abs() < 1e-9, "got {entropy}");
    }

    #[test]
    fn is_suspicious_name_matches_common_secret_markers_case_insensitively() {
        for name in ["API_SECRET", "authToken", "client_secret", "PASSWORD"] {
            assert!(is_suspicious_name(name), "{name} should be suspicious");
        }
        for name in ["data", "message", "counter"] {
            assert!(!is_suspicious_name(name), "{name} should not be suspicious");
        }
    }

    #[test]
    fn is_suspicious_name_does_not_match_a_marker_as_a_mere_substring() {
        // Regression test (found dogfooding this rule against judge's own
        // codebase): "token" must not match "MIN_TOKENS" — a lexical-token
        // count, unrelated to authentication tokens — just because it's a
        // prefix of the plural.
        for name in ["DEFAULT_MIN_TOKENS", "TOKENIZER", "PASSWORDLESS"] {
            assert!(!is_suspicious_name(name), "{name} should not be suspicious");
        }
    }

    #[test]
    fn high_entropy_doc_comment_before_a_const_is_not_attributed_to_that_const() {
        // Regression test (found dogfooding this rule): `syn` desugars a
        // `///` doc comment into a `#[doc = "..."]` attribute, and its
        // default traversal order visits an item's `attrs` before its
        // `expr`. Without `visit_attribute`'s no-op override, this doc
        // comment's high-entropy-looking prose would have been checked
        // against `API_SECRET`'s name, which follows it.
        let findings = findings_for(
            "/// Kx7$mQ2#Lp9@Rn4^Wz6&Tb3! see the design doc for details.\nconst API_SECRET: &str = \"short\";\n",
            "security-secret-doc-comment-not-leaked",
        );
        assert!(rule_findings(&findings, HARDCODED_SECRET_RULE).is_empty());
    }

    #[test]
    fn inline_cfg_test_items_are_excluded_from_all_security_rules() {
        let findings = findings_for(
            r#"
#[cfg(test)]
mod tests {
    pub fn helper(x: Option<i64>) -> i32 {
        unsafe { std::hint::unreachable_unchecked(); }
        x.unwrap() as i32
    }

    #[test]
    fn check() {
        let _ = helper(Some(1)) as u8;
    }
}
"#,
            "security-inline-cfg-test-excluded",
        );
        assert!(findings.is_empty(), "unexpected findings: {findings:?}");
    }
}
