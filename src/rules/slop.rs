//! Fast-tier AI-slop signal detection (see todo.md §G "AI-Slop-Signale", §G1
//! "Error-Masking", §G2 "Stub- und Theater-Code"). The six `G1` rules and
//! five of the six `G2` rules that are detectable from syntax alone via
//! `syn` are implemented here.
//!
//! `silent-default` and `context-free-propagation` (G1) were originally
//! deferred: a *complete* version of either needs real type information (is
//! this expression's type actually a `Result`? does this opaque error type
//! really erase a meaningful distinction?) that isn't available without a
//! type checker (Deep Tier, not built yet). Both are implemented here anyway,
//! each as a narrow, high-precision special case that sidesteps needing a
//! type checker rather than attempting the general problem — the same
//! "proxy, not proof" precedent as `integer-cast-risk`/`panic-in-lib` (see
//! `crate::rules::security`): `silent-default` only matches the two call shapes
//! (`.unwrap_or_default()`/`.unwrap_or_else(|_| ..default())`) that are
//! inherently `Option<T>`/`Result<T, E>`-only methods in std, so no receiver
//! type check is needed; `context-free-propagation` only matches a function's
//! own *written* return type against a fixed list of syntactically
//! recognizable opaque-error idioms (`anyhow::Error`/`anyhow::Result`,
//! `eyre::Report`/`eyre::Result`, `Box<dyn std::error::Error ..>`), never a
//! type-checker-resolved type. See [`SILENT_DEFAULT_RULE`] and
//! [`CONTEXT_FREE_PROPAGATION_RULE`] for the exact matched shapes.
//!
//! `mock-of-sut` (G2) is intentionally skipped too, for a different reason:
//! there is no structural signal in Rust that identifies "the system under
//! test" for a given test function, so this isn't solvable syntactically —
//! and it isn't solvable with type information either, since it requires
//! knowing test *intent*, not types.
//!
//! `debug-format-leak` (§K2) was also originally deferred as needing a
//! general "Sink-Tainting-Heuristik" (cross-function value-flow tracking,
//! which this crate has no module for). It doesn't actually need one: a
//! manual `impl std::fmt::Display for T` block *is* the sink, by Rust's own
//! type-class convention (`Display`/`{}`/`.to_string()` is the user-facing
//! representation; `Debug`/`{:?}` is the diagnostic one) — so the sink is
//! identified by the `impl Display` block boundary alone, not by tracing a
//! value's flow into it. See [`DEBUG_FORMAT_LEAK_RULE`].
//!
//! Per todo.md §12 "Entscheidungen": "Der Slop-Block ist Teil von `health`,
//! kein eigener Sub-Command" — this module has no CLI command of its own;
//! `cargo judge health` merges its findings into its own report.
//!
//! `suppression-debt` and `ignored-test-accumulation` are emitted here as
//! `Severity::Info` findings for the *current* state only — the "trend
//! against baseline" that todo.md calls for is already handled by the
//! existing baseline/delta system (see [`crate::baseline`]); this module
//! just reports what exists today.
//!
//! `assertion-free-test` and `ignored-test-accumulation` only match the
//! literal `#[test]`/`#[ignore]` attributes, not third-party test-framework
//! attributes (`#[tokio::test]`, `#[rstest]`, ...) — accepted v1 scope.
//!
//! `G3` ("Sprachliche Marker", see todo.md §3.G) splits across two modules.
//! `generic-naming` and `doc-restates-signature` are structural/lexical
//! checks over identifiers and `#[doc = ...]` attributes, so they extend
//! `SlopVisitor` here exactly like the `G1`/`G2` rules above. The other
//! three — `conversational-artifact`, `restating-comment`,
//! `step-comment-inflation` — target plain `//`/`/* */` prose, which `syn`
//! discards entirely during parsing (only `///`/`//!` doc comments survive,
//! desugared to `#[doc = "..."]` attributes); there is no AST node for a
//! regular comment, so those three live in `crate::rules::slop_text`, a
//! raw-source-text scanner run alongside this visitor.

use std::path::{Path, PathBuf};

use quote::quote;
use syn::punctuated::Punctuated;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, Block, Expr, ExprLit, ExprMethodCall, GenericArgument, ImplItemFn, ItemFn,
    ItemImpl, ItemMod, ItemTrait, Lit, Local, Macro, Meta, Pat, Path as SynPath, PathArguments,
    ReturnType, Stmt, Token, TraitItemFn, Type, TypeParamBound, Visibility,
};

use crate::finding::{Finding, Severity};
use crate::functions::{has_test_attr, qualified_item_path, read_and_parse_source, type_name};
use crate::ingest::SourceFile;
use crate::rules::api_surface::{build_finding, has_doc_comment};

/// Rule id for a discarded fallible result: `let _ = fallible();` or a bare
/// `.ok();` statement (see todo.md §G1).
pub const SWALLOWED_RESULT_RULE: &str = "swallowed-result";
/// Bump when the swallowed-result rule's logic changes (see todo.md §5
/// "Regelversions-Schutz").
pub const SWALLOWED_RESULT_RULE_REVISION: u32 = 3;

/// Rule id for an empty `Err(_)`/`Err(..)` match arm, or an `if let Err(_) =
/// ... { }` with no `else` (see todo.md §G1).
pub const EMPTY_ERROR_ARM_RULE: &str = "empty-error-arm";
pub const EMPTY_ERROR_ARM_RULE_REVISION: u32 = 1;

/// Rule id for a `pub fn` whose error type is erased (`Box<dyn Error>` /
/// `anyhow::Error`) at a public API boundary *and* whose body discards the
/// original error via a wildcard-parameter `.map_err(|_| ..)` (see todo.md
/// §G1, `discards_error_via_map_err`).
pub const CATCH_ALL_ERROR_RULE: &str = "catch-all-error";
/// Bump when the catch-all-error rule's logic changes (see todo.md §5
/// "Regelversions-Schutz"). v2 (2026-07-24, GitHub issue #11): added the
/// `discards_error_via_map_err` body check — a type-erased return type
/// alone no longer fires; plain `?`/`anyhow!(..)` propagation is idiomatic,
/// not evidence of discarded error information.
pub const CATCH_ALL_ERROR_RULE_REVISION: u32 = 2;

/// Rule id for an `#[allow(...)]`/`#[expect(...)]` attribute occurrence — the
/// "wichtigster Rust-Slop-Marker" per todo.md §G1.
pub const SUPPRESSION_DEBT_RULE: &str = "suppression-debt";
pub const SUPPRESSION_DEBT_RULE_REVISION: u32 = 1;

/// Rule id for `todo!()`/`unimplemented!()` outside a `#[cfg(feature =
/// ...)]`-gated scope (see todo.md §G2).
pub const MERGED_STUB_RULE: &str = "merged-stub";
pub const MERGED_STUB_RULE_REVISION: u32 = 1;

/// Rule id for a function/method/trait-default with a doc comment and a
/// literally empty body (see todo.md §G2).
pub const EMPTY_IMPL_RULE: &str = "empty-impl";
pub const EMPTY_IMPL_RULE_REVISION: u32 = 1;

/// Rule id for a `#[test]` fn (without `#[should_panic]`) whose body has no
/// visible assertion path (see todo.md §G2).
pub const ASSERTION_FREE_TEST_RULE: &str = "assertion-free-test";
pub const ASSERTION_FREE_TEST_RULE_REVISION: u32 = 2;

/// Rule id for `assert!(true)` / `assert_eq!(x, x)` (see todo.md §G2).
pub const TAUTOLOGICAL_TEST_RULE: &str = "tautological-test";
pub const TAUTOLOGICAL_TEST_RULE_REVISION: u32 = 1;

/// Rule id for an `#[ignore]`/`#[ignore = "..."]` attribute occurrence (see
/// todo.md §G2).
pub const IGNORED_TEST_ACCUMULATION_RULE: &str = "ignored-test-accumulation";
pub const IGNORED_TEST_ACCUMULATION_RULE_REVISION: u32 = 1;

/// Rule id for a phrase leaking AI-assistant framing into a plain comment
/// (see todo.md §G3). Implemented in `crate::rules::slop_text`.
pub const CONVERSATIONAL_ARTIFACT_RULE: &str = "conversational-artifact";
pub const CONVERSATIONAL_ARTIFACT_RULE_REVISION: u32 = 3;

/// Rule id for a comment that only paraphrases the code line it precedes
/// (see todo.md §G3). Implemented in `crate::rules::slop_text`.
pub const RESTATING_COMMENT_RULE: &str = "restating-comment";
pub const RESTATING_COMMENT_RULE_REVISION: u32 = 2;

/// Rule id for a `// Step N:` comment chain of three or more (see todo.md
/// §G3). Implemented in `crate::rules::slop_text`.
pub const STEP_COMMENT_INFLATION_RULE: &str = "step-comment-inflation";
pub const STEP_COMMENT_INFLATION_RULE_REVISION: u32 = 2;

/// Rule id for an identifier that is exactly a generic placeholder word
/// (`data`, `temp`, `handler`, ...), see todo.md §G3.
pub const GENERIC_NAMING_RULE: &str = "generic-naming";
pub const GENERIC_NAMING_RULE_REVISION: u32 = 1;

/// Rule id for a doc comment that is a pure signature echo (see todo.md
/// §G3).
pub const DOC_RESTATES_SIGNATURE_RULE: &str = "doc-restates-signature";
pub const DOC_RESTATES_SIGNATURE_RULE_REVISION: u32 = 1;

/// Rule id for `.unwrap_or_default()` / `.unwrap_or_else(|_| ..default())`
/// on a function whose body has no error-observing call anywhere (see
/// todo.md §G1). A narrow syntax-only proxy, not a taint proof — see
/// `check_silent_default` and the module doc comment above.
pub const SILENT_DEFAULT_RULE: &str = "silent-default";
pub const SILENT_DEFAULT_RULE_REVISION: u32 = 1;

/// Rule id for a function whose written return type is a recognized opaque
/// error idiom (`anyhow::Error`/`anyhow::Result`, `eyre::Report`/
/// `eyre::Result`, `Box<dyn std::error::Error ..>`) and whose body has 2+
/// distinct `?`-sites but zero `.context(`/`.with_context(` calls (see
/// todo.md §G1). See `check_context_free_propagation` and the module doc
/// comment above.
pub const CONTEXT_FREE_PROPAGATION_RULE: &str = "context-free-propagation";
pub const CONTEXT_FREE_PROPAGATION_RULE_REVISION: u32 = 1;

/// Rule id for a `{:?}`/`{:#?}` placeholder inside a `write!`/`format!` call
/// within a manual `impl std::fmt::Display for T` block's body (see todo.md
/// §K2). See `SlopVisitor::visit_item_impl` and the module doc comment
/// above.
pub const DEBUG_FORMAT_LEAK_RULE: &str = "debug-format-leak";
pub const DEBUG_FORMAT_LEAK_RULE_REVISION: u32 = 1;

#[derive(Debug)]
pub enum SlopError {
    Io(PathBuf, std::io::Error),
    Parse(PathBuf, syn::Error),
}

impl std::fmt::Display for SlopError {
    // judge-dupe-ignore: explicit per-domain error rendering; variants and messages are intentionally distinct
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(path, err) => write!(f, "{}: failed to read file: {err}", path.display()),
            Self::Parse(path, err) => write!(f, "{}: failed to parse: {err}", path.display()),
        }
    }
}

impl std::error::Error for SlopError {}

/// Aggregated slop findings across a set of files, keeping findings separate
/// from files that could not be parsed.
#[derive(Debug, Default)]
pub struct WorkspaceSlop {
    pub findings: Vec<Finding>,
    pub errors: Vec<SlopError>,
    /// Generated files skipped because `include_generated` was `false` (see
    /// todo.md §3.A "Generated-Code-Policy").
    pub excluded_generated: usize,
}

/// Parses a single Rust source file and returns every slop finding in it.
/// See `contains_catch_all_error` for `allow_anyhow_at_boundary`.
pub fn analyze_file(
    path: &Path,
    allow_anyhow_at_boundary: bool,
) -> Result<Vec<Finding>, SlopError> {
    let parsed = read_and_parse_source(
        path,
        |err| SlopError::Io(path.to_path_buf(), err),
        |err| SlopError::Parse(path.to_path_buf(), err),
    )?;
    let (source, ast) = (&parsed.source, &parsed.ast);

    let (known_fns, asserting_fns) = intra_file_asserting_functions(ast);
    let mut visitor = SlopVisitor {
        file: path,
        path: Vec::new(),
        findings: Vec::new(),
        feature_gated_depth: 0,
        item_spans: Vec::new(),
        allow_anyhow_at_boundary,
        display_impl_type_stack: Vec::new(),
        visitor_trait_impl_stack: Vec::new(),
        drop_impl_stack: Vec::new(),
        in_drop_drop_body: false,
        in_deleting_fn: false,
        kani_depth: 0,
        documented_lines: documented_lines(source),
        known_fns,
        asserting_fns,
    };
    visitor.visit_file(ast);
    let mut findings = visitor.findings;
    findings.extend(crate::rules::slop_text::scan_comments(
        source,
        &visitor.item_spans,
        path,
    ));
    Ok(findings)
}

/// Lines on which a `let _ = ...;` statement counts as documented for
/// `swallowed-result` (GitHub issue #42): the line of any comment (a
/// trailing `let _ = f(); // why`), and the line directly below a comment
/// that stands on its own line(s) (`// why` above `let _ = f();`). The
/// comment's content is not interpreted — an adjacent comment is taken as
/// the author's documented intent to discard — except that a `judge-ignore`
/// marker comment is left to [`crate::suppression`], which validates its
/// reason.
fn documented_lines(source: &str) -> std::collections::HashSet<usize> {
    let source_lines: Vec<&str> = source.lines().collect();
    let mut lines = std::collections::HashSet::new();
    for comment in crate::rules::slop_text::extract_comments(source) {
        if comment.text.contains(crate::suppression::MARKER) {
            continue;
        }
        lines.insert(comment.start_line);
        let own_line = source_lines
            .get(comment.start_line - 1)
            .is_some_and(|line| line.trim_start().starts_with('/'));
        if own_line {
            lines.insert(comment.end_line + 1);
        }
    }
    lines
}

/// Runs [`analyze_file`] over every file in `source_files` and aggregates the
/// results. Generated files are skipped unless `include_generated` is set
/// (see todo.md §3.A) — slop signals on generated code aren't actionable the
/// way they are on authored code. See `contains_catch_all_error` for
/// `allow_anyhow_at_boundary`.
pub fn analyze_workspace<'a>(
    source_files: impl IntoIterator<Item = &'a SourceFile>,
    include_generated: bool,
    allow_anyhow_at_boundary: bool,
) -> WorkspaceSlop {
    let mut report = WorkspaceSlop::default();
    for file in source_files {
        if !include_generated && !file.kind.is_locally_reportable() {
            report.excluded_generated += 1;
            continue;
        }
        match analyze_file(&file.path, allow_anyhow_at_boundary) {
            Ok(mut findings) => report.findings.append(&mut findings),
            Err(err) => report.errors.push(err),
        }
    }
    report
}

/// The line range and qualified item path of one `fn`/method, indexed so
/// [`crate::rules::slop_text`]'s raw-text findings (which have no `syn` span to
/// derive an item path from) can attribute a comment to its nearest
/// enclosing function (see todo.md §3.G G3).
pub(crate) struct ItemSpan {
    pub start_line: usize,
    pub end_line: usize,
    pub item_path: String,
}

/// Walks a whole parsed file (not just function bodies — attributes and
/// public fn signatures can appear anywhere at item level), tracking the
/// enclosing `mod`/`impl`/`trait`/`fn` path for a finding's `item_path` (same
/// idea as [`crate::functions::walk_functions`], but broader: this visitor
/// doesn't stop at function boundaries since `suppression-debt` attributes
/// can sit on any item, statement, or expression).
struct SlopVisitor<'a> {
    file: &'a Path,
    path: Vec<String>,
    findings: Vec<Finding>,
    /// Depth of nesting inside a `#[cfg(feature = ...)]`-gated `mod`/`impl`/
    /// `fn` — `merged-stub` doesn't flag `todo!()`/`unimplemented!()` while
    /// this is non-zero (see [`has_feature_cfg`]).
    feature_gated_depth: usize,
    /// Every `fn`/method's line range and item path, collected while
    /// walking — feeds [`crate::rules::slop_text::scan_comments`]'s attribution of
    /// raw-text findings (see [`ItemSpan`]).
    pub(crate) item_spans: Vec<ItemSpan>,
    /// Whether `catch-all-error` exempts `anyhow::Result`/`anyhow::Error`
    /// return types (see [`contains_catch_all_error`], GitHub issue #5).
    allow_anyhow_at_boundary: bool,
    /// The `T` in `impl std::fmt::Display for T`, pushed while walking such
    /// an impl block's body — `debug-format-leak` consults the top of this
    /// stack from `visit_macro` (see todo.md §K2). A trait impl only ever
    /// contains that trait's own items, so any `write!`/`format!` call
    /// inside a `Display` impl block is inside its `fmt` method by
    /// construction; no separate "are we inside `fmt`" tracking is needed.
    display_impl_type_stack: Vec<String>,
    /// Whether the innermost currently-entered `impl` block implements one of
    /// the standard `syn` AST-visitor traits (`Visit`/`VisitMut`/`Fold`) —
    /// pushed/popped once per `impl` block, unlike
    /// [`Self::display_impl_type_stack`], so a nested non-matching `impl`
    /// correctly shadows an outer matching one. `empty-impl` consults the
    /// top of this stack from `visit_impl_item_fn` (see todo.md §G2
    /// `empty-impl`, [`is_ast_visitor_trait_impl`]).
    visitor_trait_impl_stack: Vec<bool>,
    /// Whether the innermost currently-entered `impl` block is `impl Drop for
    /// _` — same push/pop-per-`impl` shape as
    /// [`Self::visitor_trait_impl_stack`]. `swallowed-result` consults this,
    /// combined with the method name, from `visit_impl_item_fn` to detect
    /// `Drop::drop`'s body (see [`is_drop_trait_impl`]).
    drop_impl_stack: Vec<bool>,
    /// Whether the body currently being walked is `Drop::drop`'s own — set
    /// while visiting an `impl Drop for _ { fn drop(&mut self) { .. } }`
    /// method body, consulted by `visit_local`/`visit_stmt` to exempt the
    /// idiomatic `let _ = ...;` there (see todo.md §G1 `swallowed-result`:
    /// `drop` cannot return a `Result`, so discarding is the only option).
    in_drop_drop_body: bool,
    /// Whether the current function body calls a file/directory deletion API
    /// (`remove_file`, `remove_dir`, `remove_dir_all`), enabling stricter
    /// swallowed-read-error detection (`if let Ok(..)` without `else`,
    /// `.filter_map(Result::ok)`).
    in_deleting_fn: bool,
    /// Nesting depth inside `#[cfg(kani)]` modules/functions or `#[kani::proof*]`
    /// harnesses. Discarding results there is proof-harness plumbing, not a
    /// swallowed production error.
    kani_depth: usize,
    /// Lines a `let _ = ...;` starting on them counts as documented for
    /// `swallowed-result` (see [`documented_lines`]).
    documented_lines: std::collections::HashSet<usize>,
    /// All function/method qualified names discovered in this file, plus the
    /// subset that syntactically contain (directly or transitively within
    /// this file) an assertion path.
    known_fns: std::collections::HashSet<String>,
    asserting_fns: std::collections::HashSet<String>,
}

impl SlopVisitor<'_> {
    /// The qualified name of the innermost enclosing named item, or the file
    /// path if there is none.
    fn current_item_path(&self) -> String {
        qualified_item_path(self.file, &self.path)
    }

    fn record(
        &mut self,
        rule: &'static str,
        span: proc_macro2::Span,
        severity: Severity,
        item_path: String,
    ) {
        self.record_with_evidence(rule, span, severity, item_path, None);
    }

    fn record_with_evidence(
        &mut self,
        rule: &'static str,
        span: proc_macro2::Span,
        severity: Severity,
        item_path: String,
        evidence: Option<serde_json::Value>,
    ) {
        self.findings.push(build_finding(
            self.file, rule, span, severity, item_path, evidence,
        ));
    }

    /// Whether `attrs` gate their item on `#[cfg(feature = ...)]`,
    /// incrementing [`Self::feature_gated_depth`] when they do — pairs with
    /// [`Self::exit_feature_gated`], called once per visited item so
    /// `merged-stub` can tell whether it's currently inside such a scope
    /// (see [`has_feature_cfg`]).
    fn enter_feature_gated(&mut self, attrs: &[Attribute]) -> bool {
        let gated = has_feature_cfg(attrs);
        if gated {
            self.feature_gated_depth += 1;
        }
        gated
    }

    /// Undoes [`Self::enter_feature_gated`]'s increment, if any.
    fn exit_feature_gated(&mut self, gated: bool) {
        if gated {
            self.feature_gated_depth -= 1;
        }
    }

    /// Bookkeeping shared verbatim by `visit_item_fn` and
    /// `visit_impl_item_fn`: records this fn/method's [`ItemSpan`] and runs
    /// the checks whose call shape doesn't differ between a free fn and a
    /// method (see [`Self::check_catch_all_error`],
    /// [`Self::check_doc_restates_signature`], [`Self::check_silent_default`],
    /// [`Self::check_context_free_propagation`]). Returns whether `attrs` is
    /// `#[cfg(feature = ...)]`-gated (see [`Self::enter_feature_gated`]).
    fn enter_fn(
        &mut self,
        vis: &Visibility,
        attrs: &[Attribute],
        sig: &syn::Signature,
        block: &Block,
        span: proc_macro2::Span,
    ) -> bool {
        self.item_spans.push(ItemSpan {
            start_line: span.start().line,
            end_line: span.end().line,
            item_path: self.current_item_path(),
        });
        self.check_catch_all_error(vis, sig, block, span);
        self.check_doc_restates_signature(attrs, sig, span);
        self.check_silent_default(block);
        self.check_context_free_propagation(sig, block, span);
        self.enter_feature_gated(attrs)
    }

    fn check_catch_all_error(
        &mut self,
        vis: &Visibility,
        sig: &syn::Signature,
        block: &Block,
        span: proc_macro2::Span,
    ) {
        if !matches!(vis, Visibility::Public(_)) {
            return;
        }
        let Some(ty) = return_type(&sig.output) else {
            return;
        };
        if !contains_catch_all_error(ty, self.allow_anyhow_at_boundary) {
            return;
        }
        if !discards_error_via_map_err(block) {
            return;
        }
        let item_path = self.current_item_path();
        self.record(CATCH_ALL_ERROR_RULE, span, Severity::Warn, item_path);
    }

    /// A doc-commented function/method/trait-default with a literally empty
    /// body (see todo.md §G2 `empty-impl`). Restricted to a *literally*
    /// empty block deliberately — a one-liner like `{ Config::default() }`
    /// never matches, since that's a legitimate (if terse) implementation,
    /// not a stub.
    fn check_empty_impl(&mut self, attrs: &[Attribute], block: &Block, span: proc_macro2::Span) {
        if has_doc_comment(attrs) && block.stmts.is_empty() {
            let item_path = self.current_item_path();
            self.record(EMPTY_IMPL_RULE, span, Severity::Warn, item_path);
        }
    }

    /// A `#[test]` fn (without `#[should_panic]`) whose body has no visible
    /// assertion path, either directly or through an intra-file helper
    /// function that itself contains one (see todo.md §G2 `assertion-free-test`).
    fn check_assertion_free_test(&mut self, node: &ItemFn) {
        if !has_test_attr(&node.attrs)
            || node
                .attrs
                .iter()
                .any(|attr| attr.path().is_ident("should_panic"))
        {
            return;
        }
        let scope = &self.path[..self.path.len().saturating_sub(1)];
        if !fn_body_asserts(
            &node.sig,
            &node.block,
            scope,
            &self.known_fns,
            &self.asserting_fns,
        ) {
            let item_path = self.current_item_path();
            self.record(
                ASSERTION_FREE_TEST_RULE,
                node.span(),
                Severity::Warn,
                item_path,
            );
        }
    }

    /// `let data1 = ...;` / `let temp2 = ...;` — a `let` binding whose name
    /// is a generic placeholder word plus a numeric suffix (see todo.md §G3
    /// `generic-naming`). Deliberately does NOT check the bare
    /// (non-suffixed) local name — `let result = do_thing()?;` is completely
    /// idiomatic Rust, and flagging every private local named `data` or
    /// `result` would be pure noise. The numeric-suffix shape (`data1`,
    /// `data2`, ...) is a distinctive enough signal on its own that it
    /// doesn't need that mitigation.
    fn check_generic_naming_local(&mut self, pat: &Pat, span: proc_macro2::Span) {
        let Pat::Ident(pat_ident) = pat else {
            return;
        };
        let name = pat_ident.ident.to_string();
        let stripped = strip_trailing_digits(&name);
        if stripped.len() == name.len() {
            return;
        }
        if is_generic_word(stripped) {
            let item_path = self.current_item_path();
            self.record(GENERIC_NAMING_RULE, span, Severity::Info, item_path);
        }
    }

    /// A `pub` named item (fn, struct, or enum) whose own name is exactly a
    /// generic placeholder word (see todo.md §G3 `generic-naming`) — the
    /// identical "is this `pub` name generic" check shared by
    /// [`check_generic_naming_item_fn`](Self::check_generic_naming_item_fn),
    /// [`check_generic_naming_item_struct`](Self::check_generic_naming_item_struct),
    /// and [`check_generic_naming_item_enum`](Self::check_generic_naming_item_enum).
    fn check_generic_naming_named_item(
        &mut self,
        vis: &Visibility,
        ident: &syn::Ident,
        span: proc_macro2::Span,
    ) {
        if matches!(vis, Visibility::Public(_)) && is_generic_word(&ident.to_string()) {
            let item_path = self.current_item_path();
            self.record(GENERIC_NAMING_RULE, span, Severity::Info, item_path);
        }
    }

    /// A top-level `pub fn` whose name is exactly a generic placeholder word
    /// (see todo.md §G3 `generic-naming`). Scoped to free `pub fn`s only —
    /// not called from `visit_impl_item_fn`, since a method's name reads
    /// very differently in context of its receiver type (`Cache::get` isn't
    /// generic the way a free function named `get` would be); the public,
    /// free-standing API surface is where a generic name is the clearest
    /// naming problem.
    fn check_generic_naming_item_fn(&mut self, node: &ItemFn) {
        self.check_generic_naming_named_item(&node.vis, &node.sig.ident, node.span());
    }

    /// A `pub struct` whose name, or one of whose `pub` field names, is
    /// exactly a generic placeholder word (see todo.md §G3 `generic-naming`).
    fn check_generic_naming_item_struct(&mut self, node: &syn::ItemStruct) {
        self.check_generic_naming_named_item(&node.vis, &node.ident, node.span());
        for field in &node.fields {
            if let Some(ident) = &field.ident {
                self.check_generic_naming_named_item(&field.vis, ident, field.span());
            }
        }
    }

    /// A `pub enum` whose name is exactly a generic placeholder word (see
    /// todo.md §G3 `generic-naming`).
    fn check_generic_naming_item_enum(&mut self, node: &syn::ItemEnum) {
        self.check_generic_naming_named_item(&node.vis, &node.ident, node.span());
    }

    /// A doc comment that is a pure echo of the fn's signature — e.g.
    /// `/// Returns the result.` over `fn f() -> Result<...>` (see todo.md
    /// §G3 `doc-restates-signature`). Deliberately narrow: only fires when
    /// the whole doc text is short (≤6 tokens) AND every content word in it
    /// also appears in the signature, so real prose describing *what* or
    /// *why* never matches.
    fn check_doc_restates_signature(
        &mut self,
        attrs: &[Attribute],
        sig: &syn::Signature,
        span: proc_macro2::Span,
    ) {
        let doc_text = doc_comment_text(attrs);
        let Some(doc_text) = doc_text else {
            return;
        };
        let doc_tokens = tokenize(&doc_text);
        if doc_tokens.is_empty() || doc_tokens.len() > 6 {
            return;
        }
        const STOPWORDS: &[&str] = &[
            "returns", "return", "get", "gets", "the", "a", "an", "of", "for",
        ];
        let content_tokens: Vec<&String> = doc_tokens
            .iter()
            .filter(|token| !STOPWORDS.contains(&token.as_str()))
            .collect();
        if content_tokens.is_empty() {
            return;
        }
        let sig_tokens = signature_tokens(sig);
        if content_tokens
            .iter()
            .all(|token| sig_tokens.contains(token.as_str()))
        {
            let item_path = self.current_item_path();
            self.record(DOC_RESTATES_SIGNATURE_RULE, span, Severity::Info, item_path);
        }
    }

    /// `.unwrap_or_default()` / `.unwrap_or_else(|_| ..default())` calls
    /// (see [`SilentDefaultVisitor`]), corroborated by a function-wide
    /// absence of any error-observing call (see [`error_observation_present`]
    /// — see todo.md §G1 `silent-default`). Both signals are required: the
    /// structural call shape alone doesn't distinguish "the error was never
    /// worth observing" from "it's observed elsewhere in this function, just
    /// not at this call site" — the absence check is function-granularity,
    /// not proof this specific call site is unobserved (see
    /// [`SILENT_DEFAULT_RULE`]'s registry `exclusions`).
    fn check_silent_default(&mut self, block: &Block) {
        let mut collector = SilentDefaultVisitor { sites: Vec::new() };
        collector.visit_block(block);
        if collector.sites.is_empty() || error_observation_present(block) {
            return;
        }
        let item_path = self.current_item_path();
        for (span, method) in collector.sites {
            self.record_with_evidence(
                SILENT_DEFAULT_RULE,
                span,
                Severity::Warn,
                item_path.clone(),
                Some(serde_json::json!({
                    "file": self.file.display().to_string(),
                    "line": span.start().line,
                    "method": method,
                })),
            );
        }
    }

    /// A function whose written return type is a recognized opaque-error
    /// idiom, with 2+ distinct `?`-sites and zero `.context(`/
    /// `.with_context(` calls anywhere in its body (see todo.md §G1
    /// `context-free-propagation`, [`is_opaque_error_return_type`]). Fires
    /// only when this function's own body contains not a single
    /// `.context(`/`.with_context(` call — a function that already uses
    /// `.context()` for *some* of its `?`-sites but not all of them is not
    /// flagged, since the author is clearly already following that practice
    /// in this function (see [`CONTEXT_FREE_PROPAGATION_RULE`]'s registry
    /// `exclusions` for the precise semantics chosen here).
    fn check_context_free_propagation(
        &mut self,
        sig: &syn::Signature,
        block: &Block,
        span: proc_macro2::Span,
    ) {
        let Some(ty) = return_type(&sig.output) else {
            return;
        };
        if !is_opaque_error_return_type(ty) {
            return;
        }
        let mut scanner = TrySiteScanner {
            try_site_keys: std::collections::HashSet::new(),
            has_context_call: false,
        };
        scanner.visit_block(block);
        if scanner.try_site_keys.len() < 2 || scanner.has_context_call {
            return;
        }
        let item_path = self.current_item_path();
        self.record_with_evidence(
            CONTEXT_FREE_PROPAGATION_RULE,
            span,
            Severity::Warn,
            item_path,
            Some(serde_json::json!({
                "file": self.file.display().to_string(),
                "function": sig.ident.to_string(),
                "line": span.start().line,
                "try_site_count": scanner.try_site_keys.len(),
            })),
        );
    }
}

impl<'ast> Visit<'ast> for SlopVisitor<'_> {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        let gated = self.enter_feature_gated(&node.attrs);
        let kani = is_kani_scope(&node.attrs);
        if kani {
            self.kani_depth += 1;
        }
        if node.content.is_some() {
            self.path.push(node.ident.to_string());
            visit::visit_item_mod(self, node);
            self.path.pop();
        } else {
            visit::visit_item_mod(self, node);
        }
        if kani {
            self.kani_depth -= 1;
        }
        self.exit_feature_gated(gated);
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        let gated = self.enter_feature_gated(&node.attrs);
        let type_ident = type_name(&node.self_ty);
        self.path.push(type_ident.clone());
        let is_display_impl = is_display_trait_impl(node);
        if is_display_impl {
            self.display_impl_type_stack.push(type_ident);
        }
        self.visitor_trait_impl_stack
            .push(is_ast_visitor_trait_impl(node));
        self.drop_impl_stack.push(is_drop_trait_impl(node));
        visit::visit_item_impl(self, node);
        self.drop_impl_stack.pop();
        self.visitor_trait_impl_stack.pop();
        if is_display_impl {
            self.display_impl_type_stack.pop();
        }
        self.path.pop();
        self.exit_feature_gated(gated);
    }

    fn visit_item_trait(&mut self, node: &'ast ItemTrait) {
        self.path.push(node.ident.to_string());
        visit::visit_item_trait(self, node);
        self.path.pop();
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        self.path.push(node.ident.to_string());
        self.check_generic_naming_item_struct(node);
        visit::visit_item_struct(self, node);
        self.path.pop();
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        self.path.push(node.ident.to_string());
        self.check_generic_naming_item_enum(node);
        visit::visit_item_enum(self, node);
        self.path.pop();
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        self.path.push(node.sig.ident.to_string());
        self.check_empty_impl(&node.attrs, &node.block, node.span());
        self.check_assertion_free_test(node);
        self.check_generic_naming_item_fn(node);
        let gated = self.enter_fn(&node.vis, &node.attrs, &node.sig, &node.block, node.span());
        let kani = is_kani_scope(&node.attrs);
        if kani {
            self.kani_depth += 1;
        }
        let prev_deleting = self.in_deleting_fn;
        self.in_deleting_fn = block_deletes_files(&node.block);
        visit::visit_item_fn(self, node);
        self.in_deleting_fn = prev_deleting;
        if kani {
            self.kani_depth -= 1;
        }
        self.exit_feature_gated(gated);
        self.path.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast ImplItemFn) {
        self.path.push(node.sig.ident.to_string());
        let is_visitor_trait_override = self
            .visitor_trait_impl_stack
            .last()
            .copied()
            .unwrap_or(false);
        if !is_visitor_trait_override {
            self.check_empty_impl(&node.attrs, &node.block, node.span());
        }
        let gated = self.enter_fn(&node.vis, &node.attrs, &node.sig, &node.block, node.span());
        let is_drop_drop =
            self.drop_impl_stack.last().copied().unwrap_or(false) && node.sig.ident == "drop";
        let prev_in_drop_drop_body = self.in_drop_drop_body;
        self.in_drop_drop_body = is_drop_drop;
        let prev_deleting = self.in_deleting_fn;
        self.in_deleting_fn = block_deletes_files(&node.block);
        visit::visit_impl_item_fn(self, node);
        self.in_deleting_fn = prev_deleting;
        self.in_drop_drop_body = prev_in_drop_drop_body;
        self.exit_feature_gated(gated);
        self.path.pop();
    }

    fn visit_trait_item_fn(&mut self, node: &'ast TraitItemFn) {
        self.path.push(node.sig.ident.to_string());
        if let Some(default) = &node.default {
            self.check_empty_impl(&node.attrs, default, node.span());
        }
        visit::visit_trait_item_fn(self, node);
        self.path.pop();
    }

    /// `let _ = <call-expression>;` — a call whose result is explicitly bound
    /// to `_` rather than a real name (see todo.md §G1 `swallowed-result`).
    /// Exempt inside `Drop::drop`'s own body (see [`Self::in_drop_drop_body`]):
    /// `drop` cannot return a `Result`, so `let _ = fallible();` is the only
    /// correct idiom there, not a discarded error. Also exempt when an
    /// adjacent comment documents the discard (see [`documented_lines`]).
    fn visit_local(&mut self, node: &'ast Local) {
        if !self.in_drop_drop_body
            && self.kani_depth == 0
            && matches!(node.pat, Pat::Wild(_))
            && !self.documented_lines.contains(&node.span().start().line)
            && let Some(init) = &node.init
            && matches!(init.expr.as_ref(), Expr::Call(_) | Expr::MethodCall(_))
        {
            let item_path = self.current_item_path();
            self.record(
                SWALLOWED_RESULT_RULE,
                node.span(),
                Severity::Warn,
                item_path,
            );
        }
        self.check_generic_naming_local(&node.pat, node.span());
        visit::visit_local(self, node);
    }

    /// A bare expression-statement ending in `.ok()` — converts a `Result` to
    /// an `Option` and immediately discards it (see todo.md §G1
    /// `swallowed-result`). Only statements with a trailing `;` count: a tail
    /// expression's value isn't discarded. Exempt inside `Drop::drop`'s own
    /// body, same rationale as [`Self::visit_local`] above.
    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        if !self.in_drop_drop_body
            && self.kani_depth == 0
            && let Stmt::Expr(Expr::MethodCall(call), Some(_)) = stmt
            && call.method == "ok"
        {
            let item_path = self.current_item_path();
            self.record(
                SWALLOWED_RESULT_RULE,
                call.span(),
                Severity::Warn,
                item_path,
            );
        }
        visit::visit_stmt(self, stmt);
    }

    /// `match ... { Err(_) => {}, ... }` — an empty error-handling arm (see
    /// todo.md §G1 `empty-error-arm`).
    fn visit_arm(&mut self, arm: &'ast Arm) {
        if is_err_wildcard_pat(&arm.pat) && is_empty_block_expr(&arm.body) {
            let item_path = self.current_item_path();
            self.record(EMPTY_ERROR_ARM_RULE, arm.span(), Severity::Warn, item_path);
        }
        visit::visit_arm(self, arm);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if self.in_deleting_fn
            && !self.in_drop_drop_body
            && self.kani_depth == 0
            && node.method == "filter_map"
            && node.args.len() == 1
        {
            let args = &node.args;
            if quote!(#args).to_string().contains("Result :: ok") {
                let item_path = self.current_item_path();
                self.record(
                    SWALLOWED_RESULT_RULE,
                    node.span(),
                    Severity::Warn,
                    item_path,
                );
            }
        }
        visit::visit_expr_method_call(self, node);
    }

    /// `if let Err(_) = ... { }` with no `else` — the `if let` sibling of
    /// `empty-error-arm`. Inside a deleting function, `if let Ok(..) = ... { }`
    /// with no `else` is also flagged as `swallowed-result` (silently dropping
    /// read errors before deletion).
    fn visit_expr(&mut self, expr: &'ast Expr) {
        if self.in_deleting_fn
            && !self.in_drop_drop_body
            && self.kani_depth == 0
            && let Some((if_expr, pat)) = if_let_cond_pat(expr)
            && if_expr.else_branch.is_none()
            && is_ok_pat(pat)
        {
            let item_path = self.current_item_path();
            self.record(
                SWALLOWED_RESULT_RULE,
                if_expr.span(),
                Severity::Warn,
                item_path,
            );
        }
        if let Some((if_expr, pat)) = if_let_cond_pat(expr)
            && if_expr.else_branch.is_none()
            && if_expr.then_branch.stmts.is_empty()
            && is_err_wildcard_pat(pat)
        {
            let item_path = self.current_item_path();
            self.record(
                EMPTY_ERROR_ARM_RULE,
                if_expr.span(),
                Severity::Warn,
                item_path,
            );
        }
        visit::visit_expr(self, expr);
    }

    /// Every `#[allow(...)]`/`#[expect(...)]` attribute, anywhere (see
    /// todo.md §G1 `suppression-debt`), and every `#[ignore]`/`#[ignore =
    /// "..."]` attribute, anywhere (see todo.md §G2
    /// `ignored-test-accumulation`).
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if attr.path().is_ident("allow") || attr.path().is_ident("expect") {
            let item_path = attr
                .parse_args_with(Punctuated::<SynPath, Token![,]>::parse_terminated)
                .ok()
                .map(|paths| {
                    paths
                        .iter()
                        .map(path_to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .filter(|names| !names.is_empty())
                .unwrap_or_else(|| self.file.display().to_string());
            self.record(
                SUPPRESSION_DEBT_RULE,
                attr.span(),
                Severity::Info,
                item_path,
            );
        } else if attr.path().is_ident("ignore") {
            let reason = meta_name_value_str(&attr.meta);
            let item_path = self.current_item_path();
            self.record_with_evidence(
                IGNORED_TEST_ACCUMULATION_RULE,
                attr.span(),
                Severity::Info,
                item_path,
                reason.map(|reason| serde_json::json!({ "reason": reason })),
            );
        }
        visit::visit_attribute(self, attr);
    }

    /// `todo!()`/`unimplemented!()` outside a `#[cfg(feature = ...)]`-gated
    /// scope (see todo.md §G2 `merged-stub`), and tautological `assert!`s
    /// (see todo.md §G2 `tautological-test`).
    fn visit_macro(&mut self, mac: &'ast Macro) {
        if (mac.path.is_ident("todo") || mac.path.is_ident("unimplemented"))
            && self.feature_gated_depth == 0
        {
            let item_path = self.current_item_path();
            self.record(MERGED_STUB_RULE, mac.span(), Severity::Warn, item_path);
        } else if mac.path.is_ident("assert") {
            if let Some(args) = parse_macro_expr_args(mac)
                && let Some(Expr::Lit(ExprLit {
                    lit: Lit::Bool(value),
                    ..
                })) = args.first()
                && value.value
            {
                let item_path = self.current_item_path();
                self.record(
                    TAUTOLOGICAL_TEST_RULE,
                    mac.span(),
                    Severity::Warn,
                    item_path,
                );
            }
        } else if mac.path.is_ident("assert_eq")
            && let Some(args) = parse_macro_expr_args(mac)
            && let (Some(lhs), Some(rhs)) = (args.first(), args.get(1))
            // Token-string comparison, not `Expr: PartialEq` (`syn`'s
            // `extra-traits` feature isn't enabled here). This is an
            // accepted false-positive trap: two expressions with identical
            // source text can still differ at runtime if they have side
            // effects — an accepted, documented imprecision of this syntax fact.
            && quote!(#lhs).to_string() == quote!(#rhs).to_string()
        {
            let item_path = self.current_item_path();
            self.record(
                TAUTOLOGICAL_TEST_RULE,
                mac.span(),
                Severity::Warn,
                item_path,
            );
        } else if (mac.path.is_ident("write") || mac.path.is_ident("format"))
            && let Some(type_name) = self.display_impl_type_stack.last()
            && macro_format_string_has_debug_placeholder(mac)
        {
            let item_path = self.current_item_path();
            self.record_with_evidence(
                DEBUG_FORMAT_LEAK_RULE,
                mac.span(),
                Severity::Warn,
                item_path,
                Some(serde_json::json!({
                    "file": self.file.display().to_string(),
                    "type_name": type_name,
                    "line": mac.span().start().line,
                })),
            );
        }
        visit::visit_macro(self, mac);
    }
}

fn path_to_string(path: &SynPath) -> String {
    path.segments
        .iter()
        .map(|segment| segment.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

/// Whether `pat` is any `Err(..)` tuple-struct pattern, regardless of the
/// inner pattern — the shared match both [`is_err_wildcard_pat`] (which
/// additionally requires a wildcard/rest inner pattern) and [`is_err_pat`]
/// build on.
fn as_err_tuple_struct(pat: &Pat) -> Option<&syn::PatTupleStruct> {
    match pat {
        Pat::TupleStruct(tuple_struct)
            if tuple_struct
                .path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "Err") =>
        {
            Some(tuple_struct)
        }
        _ => None,
    }
}

/// Whether `pat` is `Err(_)` or `Err(..)`.
fn is_err_wildcard_pat(pat: &Pat) -> bool {
    as_err_tuple_struct(pat).is_some_and(|tuple_struct| {
        tuple_struct.elems.len() == 1
            && matches!(tuple_struct.elems[0], Pat::Wild(_) | Pat::Rest(_))
    })
}

/// Whether `expr` is a literally empty block (`{}`).
fn is_empty_block_expr(expr: &Expr) -> bool {
    matches!(expr, Expr::Block(block) if block.block.stmts.is_empty())
}

/// Whether `expr` is `if let <pat> = .. { .. }`, returning the `if`'s own
/// `Expr::If` node and the condition's pattern when it matches — the shared
/// `if let` destructuring both `SlopVisitor::visit_expr`'s `empty-error-arm`
/// check and [`error_observation_present`]'s `ErrorObservationScanner::visit_expr`
/// check start from.
fn if_let_cond_pat(expr: &Expr) -> Option<(&syn::ExprIf, &Pat)> {
    let Expr::If(if_expr) = expr else {
        return None;
    };
    let Expr::Let(let_expr) = if_expr.cond.as_ref() else {
        return None;
    };
    Some((if_expr, &let_expr.pat))
}

/// Whether `ty`, written syntactically, is or contains `Box<dyn ... Error
/// ...>` or a path ending in `anyhow::Error`/`anyhow::Result` (see todo.md
/// §G1 `catch-all-error`). Recurses into generic arguments so both a bare
/// `Box<dyn Error>` return type and `Result<_, Box<dyn Error>>` match. When
/// `allow_anyhow_at_boundary` is set, `anyhow::Error`/`anyhow::Result` no
/// longer match — but `Box<dyn Error>` still does (see GitHub issue #5:
/// anyhow is the documented propagation convention, `Box<dyn Error>` has no
/// comparable exemption).
fn contains_catch_all_error(ty: &Type, allow_anyhow_at_boundary: bool) -> bool {
    match ty {
        Type::TraitObject(trait_object) => is_error_trait_object(trait_object),
        Type::Path(type_path) => {
            let segments = &type_path.path.segments;
            if !allow_anyhow_at_boundary && segments.len() >= 2 {
                let last = segments.last().unwrap();
                let prev = &segments[segments.len() - 2];
                if prev.ident == "anyhow" && (last.ident == "Error" || last.ident == "Result") {
                    return true;
                }
            }
            segments.iter().any(|segment| {
                let PathArguments::AngleBracketed(args) = &segment.arguments else {
                    return false;
                };
                args.args.iter().any(|arg| match arg {
                    GenericArgument::Type(inner) => {
                        contains_catch_all_error(inner, allow_anyhow_at_boundary)
                    }
                    _ => false,
                })
            })
        }
        _ => false,
    }
}

/// Whether a `dyn Trait [+ Trait ...]` object has a bound ending in `Error`
/// (`dyn Error`, `dyn std::error::Error`, `dyn Error + Send + Sync`, ...).
fn is_error_trait_object(trait_object: &syn::TypeTraitObject) -> bool {
    trait_object.bounds.iter().any(|bound| {
        if let TypeParamBound::Trait(trait_bound) = bound {
            trait_bound
                .path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "Error")
        } else {
            false
        }
    })
}

/// Whether `block` contains a `.map_err(|_| ..)` call whose closure takes
/// exactly one wildcard parameter (`_` or `_: T`) — the body-level signal
/// `check_catch_all_error` requires alongside a type-erased return type
/// (see todo.md §F "Praxisbeleg", auditmysite 2026-07-24, GitHub issue #11):
/// a closure that never binds the original error value discards it, rather
/// than merely converting or propagating it. Plain `?`/`anyhow!(..)`
/// propagation — which preserves the source error chain
/// (`std::error::Error::source()`) — does not match this and is not
/// flagged; that precision audit found 0 of 8 `catch-all-error` findings
/// real in a codebase that only ever used exactly that idiomatic style
/// through a type-erased boundary. A syntax-only proxy, not a completeness
/// proof: a `.map_err` closure that *does* bind its parameter but never
/// uses it, or some other information-discarding shape (e.g. a `match`
/// collapsing distinct arms to the same message), is not distinguished
/// either way.
fn discards_error_via_map_err(block: &Block) -> bool {
    struct MapErrDiscardVisitor {
        found: bool,
    }

    impl<'ast> Visit<'ast> for MapErrDiscardVisitor {
        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            if node.method == "map_err" && first_arg_is_wildcard_closure(&node.args).is_some() {
                self.found = true;
            }
            visit::visit_expr_method_call(self, node);
        }

        fn visit_item_fn(&mut self, _node: &'ast ItemFn) {}
    }

    let mut visitor = MapErrDiscardVisitor { found: false };
    visitor.visit_block(block);
    visitor.found
}

/// Whether `pat` is a wildcard (`_`) or a type-ascribed wildcard (`_: T`) —
/// shared by [`discards_error_via_map_err`]'s `.map_err(|_| ..)` match and
/// [`SilentDefaultVisitor`]'s `.unwrap_or_else(|_| ..)` match: both need "the
/// closure never binds the original error value" as their signal.
fn pat_is_wildcard(pat: &Pat) -> bool {
    match pat {
        Pat::Wild(_) => true,
        Pat::Type(pat_type) => pat_is_wildcard(&pat_type.pat),
        _ => false,
    }
}

/// Whether `args`' first argument is a closure taking exactly one wildcard
/// parameter (`_` or `_: T`) — the "closure discards the bound value" call
/// shape shared by [`discards_error_via_map_err`]'s `.map_err(|_| ..)` match
/// and [`SilentDefaultVisitor`]'s `.unwrap_or_else(|_| ..)` match.
fn first_arg_is_wildcard_closure(args: &Punctuated<Expr, Token![,]>) -> Option<&syn::ExprClosure> {
    let Some(Expr::Closure(closure)) = args.first() else {
        return None;
    };
    if closure.inputs.len() == 1 && pat_is_wildcard(&closure.inputs[0]) {
        Some(closure)
    } else {
        None
    }
}

/// Whether `expr` is (optionally through a single-tail-expression block) a
/// call to `Default::default()` or `<SomeType>::default()` with zero
/// arguments — the fallback shape [`SilentDefaultVisitor`] requires for
/// `.unwrap_or_else(|_| ..)` to count as `silent-default` (see todo.md §G1).
fn is_default_call(expr: &Expr) -> bool {
    let expr = match expr {
        Expr::Block(block) if block.block.stmts.len() == 1 => match &block.block.stmts[0] {
            Stmt::Expr(inner, None) => inner,
            _ => return false,
        },
        other => other,
    };
    let Expr::Call(call) = expr else {
        return false;
    };
    if !call.args.is_empty() {
        return false;
    }
    let Expr::Path(path) = call.func.as_ref() else {
        return false;
    };
    path.path
        .segments
        .last()
        .is_some_and(|segment| segment.ident == "default")
}

/// Collects every `.unwrap_or_default()` / `.unwrap_or_else(|_| ..default())`
/// call site in a function body (see todo.md §G1 `silent-default`,
/// [`SlopVisitor::check_silent_default`]). Does not descend into nested `fn`
/// items — same scoping as [`discards_error_via_map_err`]'s
/// `MapErrDiscardVisitor`.
struct SilentDefaultVisitor {
    /// `(call span, matched method name)` per call site.
    sites: Vec<(proc_macro2::Span, &'static str)>,
}

impl<'ast> Visit<'ast> for SilentDefaultVisitor {
    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if node.method == "unwrap_or_default" && node.args.is_empty() {
            self.sites.push((node.span(), "unwrap_or_default"));
        } else if node.method == "unwrap_or_else"
            && let Some(closure) = first_arg_is_wildcard_closure(&node.args)
            && is_default_call(&closure.body)
        {
            self.sites.push((node.span(), "unwrap_or_else"));
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_item_fn(&mut self, _node: &'ast ItemFn) {}
}

/// Whether `block` contains, anywhere, a call shape that observes/surfaces an
/// error — the corroborating absence signal for `silent-default` (see
/// [`SlopVisitor::check_silent_default`], todo.md §G1). A function-wide
/// check, not scoped to any one call site: `.inspect_err(`, a `log::`/
/// `tracing::`-qualified macro or path call, an unqualified `eprintln!`/
/// `warn!`/`error!` macro call, or an `if let Err(..) = ..` pattern. Does not
/// descend into nested `fn` items.
fn error_observation_present(block: &Block) -> bool {
    struct ErrorObservationScanner {
        found: bool,
    }

    impl<'ast> Visit<'ast> for ErrorObservationScanner {
        fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
            if node.method == "inspect_err" {
                self.found = true;
            }
            visit::visit_expr_method_call(self, node);
        }

        fn visit_macro(&mut self, mac: &'ast Macro) {
            let first_segment = mac.path.segments.first().map(|s| s.ident.to_string());
            let last_segment = mac.path.segments.last().map(|s| s.ident.to_string());
            let is_log_or_tracing_qualified =
                matches!(first_segment.as_deref(), Some("log") | Some("tracing"))
                    && mac.path.segments.len() >= 2;
            let is_direct_observation_macro = matches!(
                last_segment.as_deref(),
                Some("eprintln") | Some("warn") | Some("error")
            );
            if is_log_or_tracing_qualified || is_direct_observation_macro {
                self.found = true;
            }
            visit::visit_macro(self, mac);
        }

        fn visit_expr(&mut self, expr: &'ast Expr) {
            if let Some((_, pat)) = if_let_cond_pat(expr)
                && is_err_pat(pat)
            {
                self.found = true;
            }
            visit::visit_expr(self, expr);
        }

        fn visit_item_fn(&mut self, _node: &'ast ItemFn) {}
    }

    let mut scanner = ErrorObservationScanner { found: false };
    scanner.visit_block(block);
    scanner.found
}

/// Whether `pat` is `Err(..)` with any inner pattern — broader than
/// [`is_err_wildcard_pat`] (which requires a wildcard/rest inner pattern):
/// [`error_observation_present`] counts an `if let Err(e) = ..` that binds
/// and uses the error as an observation attempt too, not just the
/// `empty-error-arm`-shaped wildcard case.
fn is_err_pat(pat: &Pat) -> bool {
    as_err_tuple_struct(pat).is_some()
}

/// Whether `ty`, written syntactically, is a recognized opaque-error return
/// type — `anyhow::Result<_>`/`eyre::Result<_>` sugar, or `Result<_, E>`
/// where `E` is `anyhow::Error`, `eyre::Report`, or `Box<dyn
/// std::error::Error ..>` (see todo.md §G1 `context-free-propagation`,
/// [`SlopVisitor::check_context_free_propagation`]). A syntax-only match
/// against the function's own written return type, never a type-checker-
/// resolved type — a type alias that resolves to one of these shapes without
/// spelling it out is not recognized.
fn is_opaque_error_return_type(ty: &Type) -> bool {
    let Type::Path(type_path) = ty else {
        return false;
    };
    let segments = &type_path.path.segments;
    let Some(last) = segments.last() else {
        return false;
    };
    if last.ident != "Result" {
        return false;
    }
    if segments.len() >= 2 {
        let prev = &segments[segments.len() - 2];
        if prev.ident == "anyhow" || prev.ident == "eyre" {
            return true;
        }
    }
    let PathArguments::AngleBracketed(args) = &last.arguments else {
        return false;
    };
    args.args
        .iter()
        .filter_map(|arg| match arg {
            GenericArgument::Type(inner) => Some(inner),
            _ => None,
        })
        .nth(1)
        .is_some_and(is_opaque_error_type)
}

/// Whether `ty` is `anyhow::Error`, `eyre::Report`, or `Box<dyn
/// std::error::Error ..>` — the `E` shapes [`is_opaque_error_return_type`]
/// recognizes inside `Result<_, E>`.
fn is_opaque_error_type(ty: &Type) -> bool {
    match ty {
        Type::TraitObject(trait_object) => is_error_trait_object(trait_object),
        Type::Path(type_path) => {
            let segments = &type_path.path.segments;
            let Some(last) = segments.last() else {
                return false;
            };
            if last.ident == "Box" {
                let PathArguments::AngleBracketed(args) = &last.arguments else {
                    return false;
                };
                return args.args.iter().any(|arg| match arg {
                    GenericArgument::Type(Type::TraitObject(trait_object)) => {
                        is_error_trait_object(trait_object)
                    }
                    _ => false,
                });
            }
            if segments.len() >= 2 {
                let prev = &segments[segments.len() - 2];
                return (prev.ident == "anyhow" && last.ident == "Error")
                    || (prev.ident == "eyre" && last.ident == "Report");
            }
            false
        }
        _ => false,
    }
}

/// Collects every distinct `?`-site's dedup key (the underlying expression's
/// token string — same idiom as `tautological-test`'s
/// `quote!(#lhs).to_string()` comparison above) and whether `.context(`/
/// `.with_context(` is called anywhere in the block (see todo.md §G1
/// `context-free-propagation`, [`SlopVisitor::check_context_free_propagation`]).
/// Does not descend into nested `fn` items.
struct TrySiteScanner {
    try_site_keys: std::collections::HashSet<String>,
    has_context_call: bool,
}

impl<'ast> Visit<'ast> for TrySiteScanner {
    fn visit_expr(&mut self, expr: &'ast Expr) {
        if let Expr::Try(try_expr) = expr {
            self.try_site_keys.insert(quote!(#try_expr).to_string());
        }
        visit::visit_expr(self, expr);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if node.method == "context" || node.method == "with_context" {
            self.has_context_call = true;
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_item_fn(&mut self, _node: &'ast ItemFn) {}
}

/// Whether `node`'s trait path's last segment satisfies `predicate` (and the
/// impl isn't a negative `impl !Trait for T`) — the shared "is this impl a
/// `impl SomeTrait for T`" check behind [`is_display_trait_impl`],
/// [`is_ast_visitor_trait_impl`], and [`is_drop_trait_impl`].
fn impl_trait_ident_matches(node: &ItemImpl, predicate: impl Fn(&str) -> bool) -> bool {
    node.trait_.as_ref().is_some_and(|(bang, path, _)| {
        bang.is_none()
            && path
                .segments
                .last()
                .is_some_and(|segment| predicate(&segment.ident.to_string()))
    })
}

/// Whether `node` is a manual `impl std::fmt::Display for T` block (matched
/// on the trait path's last segment, so both `impl Display for T` and `impl
/// std::fmt::Display for T` match; `impl Debug for T` never does) — see
/// todo.md §K2 `debug-format-leak`.
fn is_display_trait_impl(node: &ItemImpl) -> bool {
    impl_trait_ident_matches(node, |ident| ident == "Display")
}

/// Whether `node` implements one of the standard `syn` AST-visitor traits
/// (`Visit`, `VisitMut`, `Fold`) — matched on the trait path's last segment
/// only, like [`is_display_trait_impl`]. An empty, doc-commented override of
/// one of these traits' methods (e.g. `fn visit_attribute(&mut self, _node:
/// &Attribute) {}`) is a deliberate "skip descending into this AST node
/// type" choice constrained by the trait's own contract, not a stub — see
/// todo.md §G2 `empty-impl`'s registry `exclusions`.
fn is_ast_visitor_trait_impl(node: &ItemImpl) -> bool {
    impl_trait_ident_matches(node, |ident| matches!(ident, "Visit" | "VisitMut" | "Fold"))
}

/// Whether `node` is `impl Drop for _` — matched on the trait path's last
/// segment only, like [`is_display_trait_impl`]. Consulted together with the
/// method name (`drop`) to detect `Drop::drop`'s body, where `let _ =
/// fallible();` is the only correct idiom since `drop` cannot return a
/// `Result` (see todo.md §G1 `swallowed-result`'s registry `exclusions`).
fn is_drop_trait_impl(node: &ItemImpl) -> bool {
    impl_trait_ident_matches(node, |ident| ident == "Drop")
}

/// Parses `mac`'s body as a comma-separated expression list — the
/// `assert!(..)`/`assert_eq!(..)`/`write!`/`format!` argument-list shape
/// [`SlopVisitor::visit_macro`] and [`macro_format_string_has_debug_placeholder`]
/// both parse identically.
fn parse_macro_expr_args(mac: &Macro) -> Option<Punctuated<Expr, Token![,]>> {
    mac.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated)
        .ok()
}

/// Whether `expr` is a string-literal expression, returning its value —
/// shared by [`macro_format_string_has_debug_placeholder`]'s search for a
/// macro's string-literal format-string argument and
/// [`meta_name_value_str`]'s `#[name = "..."]` attribute-value extraction.
fn expr_str_lit(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Lit(ExprLit {
            lit: Lit::Str(text),
            ..
        }) => Some(text.value()),
        _ => None,
    }
}

/// Extracts the string-literal value from a `#[name = "value"]` attribute
/// (a `Meta::NameValue` whose value is a string-literal expression) — shared
/// by `#[ignore = "..."]`'s reason extraction in `visit_attribute` and
/// [`doc_comment_text`]'s `#[doc = "..."]` extraction.
fn meta_name_value_str(meta: &Meta) -> Option<String> {
    match meta {
        Meta::NameValue(name_value) => expr_str_lit(&name_value.value),
        _ => None,
    }
}

/// Whether `mac`'s first string-literal argument (the format string, for
/// both `write!(f, "..")` and `format!("..")`) contains a `{:?}`/`{:#?}`
/// placeholder — a plain substring match, per todo.md §K2
/// `debug-format-leak`: a captured/positional debug placeholder written as
/// `{value:?}`/`{0:?}` is not recognized, only the literal `{:?}`/`{:#?}`
/// tokens are.
fn macro_format_string_has_debug_placeholder(mac: &Macro) -> bool {
    let Some(args) = parse_macro_expr_args(mac) else {
        return false;
    };
    args.iter()
        .find_map(expr_str_lit)
        .is_some_and(|text| text.contains("{:?}") || text.contains("{:#?}"))
}

/// Whether any attribute in `attrs` is a `#[cfg(...)]` whose contents
/// mention `feature` (see todo.md §G2 `merged-stub`). Only recognizes
/// `cfg(feature = ...)`, not `cfg(test)` — a `todo!()` inside `#[cfg(test)]`
/// is still flagged, matching the literal "Nicht-Feature-Branches" wording.
fn has_feature_cfg(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|attr| attr.path().is_ident("cfg") && quote!(#attr).to_string().contains("feature"))
}

/// Whether `attrs` mark a `#[cfg(kani)]` item or a `#[kani::proof*]` harness.
fn is_kani_scope(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        if attr.path().is_ident("cfg") {
            attr.parse_args::<syn::Meta>()
                .is_ok_and(|meta| matches!(meta, syn::Meta::Path(path) if path.is_ident("kani")))
        } else {
            let mut segments = attr.path().segments.iter();
            matches!(
                (segments.next(), segments.next()),
                (Some(first), Some(second))
                    if first.ident == "kani"
                        && matches!(
                            second.ident.to_string().as_str(),
                            "proof" | "proof_for_contract"
                        )
            )
        }
    })
}

/// Whether `block` mentions a file/directory deletion function.
fn block_deletes_files(block: &Block) -> bool {
    struct Deletes(bool);
    impl<'ast> Visit<'ast> for Deletes {
        fn visit_path(&mut self, path: &'ast syn::Path) {
            if self.0 {
                return;
            }
            if let Some(last) = path.segments.last()
                && matches!(
                    last.ident.to_string().as_str(),
                    "remove_file" | "remove_dir" | "remove_dir_all"
                )
            {
                self.0 = true;
            }
            visit::visit_path(self, path);
        }
    }
    let mut visitor = Deletes(false);
    visitor.visit_block(block);
    visitor.0
}

fn is_ok_pat(pat: &Pat) -> bool {
    matches!(
        pat,
        Pat::TupleStruct(ts) if ts.path.segments.last().is_some_and(|s| s.ident == "Ok")
    )
}

/// The `T` in a fn's `-> T` return type, or `None` for `-> ()` (no arrow) —
/// shared by [`SlopVisitor::check_catch_all_error`],
/// [`SlopVisitor::check_context_free_propagation`], and
/// [`returns_result_type`].
fn return_type(output: &ReturnType) -> Option<&Type> {
    match output {
        ReturnType::Type(_, ty) => Some(ty.as_ref()),
        ReturnType::Default => None,
    }
}

/// Whether a fn's return type's last path segment is `Result` (mirrors how
/// [`contains_catch_all_error`] inspects types, but shallow — no need to
/// recurse into generic arguments here).
fn returns_result_type(output: &ReturnType) -> bool {
    let Some(ty) = return_type(output) else {
        return false;
    };
    let Type::Path(type_path) = ty else {
        return false;
    };
    type_path
        .path
        .segments
        .last()
        .is_some_and(|segment| segment.ident == "Result")
}

/// Placeholder words common in template/boilerplate naming (see todo.md §G3
/// `generic-naming`). Matched as an exact, case-insensitive, whole-identifier
/// comparison everywhere this list is used — never a substring match, so
/// `ConnectionManager` never matches `manager`.
const GENERIC_WORDS: &[&str] = &[
    "data",
    "result",
    "temp",
    "handler",
    "manager",
    "processor",
    "helper",
    "utils",
];

/// Whether `word`, lowercased, exactly equals one of [`GENERIC_WORDS`].
fn is_generic_word(word: &str) -> bool {
    let lower = word.to_lowercase();
    GENERIC_WORDS.contains(&lower.as_str())
}

/// Strips a trailing run of ASCII digits from `name`, if any (`"data1"` ->
/// `"data"`, `"data"` -> `"data"`).
fn strip_trailing_digits(name: &str) -> &str {
    name.trim_end_matches(|c: char| c.is_ascii_digit())
}

/// Collects every `#[doc = "..."]` attribute's string literal (covers both
/// `///` doc comments and explicit `#[doc]` attributes, which `syn` desugars
/// the same way — see [`has_doc_comment`]), joins them with spaces, and
/// trims. `None` if there's no doc comment at all. Reuses
/// [`meta_name_value_str`], the same extraction already used for
/// `#[ignore = "..."]` in `visit_attribute`.
fn doc_comment_text(attrs: &[Attribute]) -> Option<String> {
    let parts: Vec<String> = attrs
        .iter()
        .filter(|attr| attr.path().is_ident("doc"))
        .filter_map(|attr| meta_name_value_str(&attr.meta))
        .collect();
    if parts.is_empty() {
        return None;
    }
    let joined = parts.join(" ").trim().to_string();
    if joined.is_empty() {
        None
    } else {
        Some(joined)
    }
}

/// Lowercases `text` and splits it on non-alphanumeric boundaries (used by
/// [`SlopVisitor::check_doc_restates_signature`]; `crate::rules::slop_text` has its
/// own copy since it has no reason to depend on this module for a
/// three-line helper).
fn tokenize(text: &str) -> Vec<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_string)
        .collect()
}

/// The token set a doc comment is compared against in
/// [`SlopVisitor::check_doc_restates_signature`]: the fn's own name, its
/// return type's last path segment name, and — if there's exactly one
/// non-`self` parameter — that parameter's identifier and its type's last
/// path segment, all lowercased.
fn signature_tokens(sig: &syn::Signature) -> std::collections::HashSet<String> {
    let mut tokens = std::collections::HashSet::new();
    tokens.insert(sig.ident.to_string().to_lowercase());
    if let ReturnType::Type(_, ty) = &sig.output {
        tokens.insert(type_name(ty).to_lowercase());
    }
    let non_self_params: Vec<&syn::PatType> = sig
        .inputs
        .iter()
        .filter_map(|arg| match arg {
            syn::FnArg::Typed(pat_type) => Some(pat_type),
            syn::FnArg::Receiver(_) => None,
        })
        .collect();
    if let [pat_type] = non_self_params.as_slice() {
        if let Pat::Ident(pat_ident) = pat_type.pat.as_ref() {
            tokens.insert(pat_ident.ident.to_string().to_lowercase());
        }
        tokens.insert(type_name(&pat_type.ty).to_lowercase());
    }
    tokens
}

/// Computes `(known_fns, asserting_fns)` across all function-like items in
/// `ast`: `asserting_fns` is the transitive closure of intra-file functions
/// that execute a visible assertion (an assertion macro, `.unwrap()`/`.expect()`,
/// `?` on a `Result`-returning signature, or a call to another intra-file
/// function in `asserting_fns`).
fn intra_file_asserting_functions(
    ast: &syn::File,
) -> (
    std::collections::HashSet<String>,
    std::collections::HashSet<String>,
) {
    struct FnEntry {
        qualified_name: String,
        scope: Vec<String>,
        direct_assert: bool,
        raw_calls: Vec<Vec<String>>,
    }

    let mut entries = Vec::new();
    let mut known_fns = std::collections::HashSet::new();
    crate::functions::walk_functions(ast, |site| {
        let mut parts: Vec<String> = site
            .qualified_name
            .split("::")
            .map(str::to_string)
            .collect();
        parts.pop();
        let mut scanner = AssertionScanner::new(returns_result_type(&site.sig.output));
        scanner.collect_param_locals(site.sig);
        scanner.visit_block(site.block);
        known_fns.insert(site.qualified_name.clone());
        entries.push(FnEntry {
            qualified_name: site.qualified_name,
            scope: parts,
            direct_assert: scanner.found,
            raw_calls: scanner.raw_calls,
        });
    });

    let mut asserting = std::collections::HashSet::new();
    for entry in &entries {
        if entry.direct_assert {
            asserting.insert(entry.qualified_name.clone());
        }
    }

    loop {
        let mut changed = false;
        for entry in &entries {
            if asserting.contains(&entry.qualified_name) {
                continue;
            }
            let calls_asserting = entry.raw_calls.iter().any(|segs| {
                resolve_intra_file_callee(&entry.scope, segs, &known_fns)
                    .is_some_and(|target| asserting.contains(&target))
            });
            if calls_asserting {
                asserting.insert(entry.qualified_name.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    (known_fns, asserting)
}

fn resolve_intra_file_callee(
    scope: &[String],
    segs: &[String],
    known_fns: &std::collections::HashSet<String>,
) -> Option<String> {
    if segs.is_empty() {
        return None;
    }
    let join_with = |prefix: &[String], tail: &[String]| -> Option<String> {
        if tail.is_empty() {
            return None;
        }
        let candidate = if prefix.is_empty() {
            tail.join("::")
        } else {
            format!("{}::{}", prefix.join("::"), tail.join("::"))
        };
        known_fns.contains(&candidate).then_some(candidate)
    };

    if segs[0] == "self" {
        return join_with(scope, &segs[1..]);
    }
    if segs[0] == "crate" {
        return join_with(&[], &segs[1..]);
    }
    let super_count = segs.iter().take_while(|seg| *seg == "super").count();
    if super_count > 0 {
        if super_count > scope.len() {
            return None;
        }
        return join_with(&scope[..scope.len() - super_count], &segs[super_count..]);
    }

    join_with(scope, segs).or_else(|| join_with(&[], segs))
}

fn fn_body_asserts(
    sig: &syn::Signature,
    block: &Block,
    scope: &[String],
    known_fns: &std::collections::HashSet<String>,
    asserting_fns: &std::collections::HashSet<String>,
) -> bool {
    let mut scanner = AssertionScanner::new(returns_result_type(&sig.output));
    scanner.collect_param_locals(sig);
    scanner.visit_block(block);
    scanner.found
        || scanner.raw_calls.iter().any(|segs| {
            resolve_intra_file_callee(scope, segs, known_fns)
                .is_some_and(|target| asserting_fns.contains(&target))
        })
}

/// Nested scanner run over a function body to find a visible assertion path
/// (see todo.md §G2 `assertion-free-test`). Recurses into closures like any
/// other `Visit` implementation, so an assert-free closure body still counts
/// as "no assertion found" rather than being skipped, while skipping nested
/// `fn` item declarations (which only execute if called).
struct AssertionScanner {
    found: bool,
    /// Whether the enclosing fn's return type is `Result<..>` — a bare `?`
    /// only counts as "the assertion" when the fn can actually propagate an
    /// `Err` out as a test failure.
    returns_result: bool,
    /// Local variable/parameter names bound so far, so a local closure call
    /// `closure()` never resolves to an outer `fn closure()`.
    locals: std::collections::HashSet<String>,
    /// Unshadowed path calls (`foo()`, `super::check()`, `Helper::assert_ok()`)
    /// collected for intra-file helper resolution.
    raw_calls: Vec<Vec<String>>,
}

impl AssertionScanner {
    fn new(returns_result: bool) -> Self {
        Self {
            found: false,
            returns_result,
            locals: std::collections::HashSet::new(),
            raw_calls: Vec::new(),
        }
    }

    fn collect_param_locals(&mut self, sig: &syn::Signature) {
        for input in &sig.inputs {
            if let syn::FnArg::Typed(pat_type) = input {
                self.visit_pat(&pat_type.pat);
            }
        }
    }
}

impl<'ast> Visit<'ast> for AssertionScanner {
    fn visit_item_fn(&mut self, _node: &'ast ItemFn) {}

    fn visit_pat_ident(&mut self, node: &'ast syn::PatIdent) {
        self.locals.insert(node.ident.to_string());
        visit::visit_pat_ident(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let Expr::Path(expr_path) = node.func.as_ref()
            && expr_path.qself.is_none()
        {
            let segs: Vec<String> = expr_path
                .path
                .segments
                .iter()
                .map(|seg| seg.ident.to_string())
                .collect();
            let shadowed_by_local = segs.len() == 1 && self.locals.contains(&segs[0]);
            if !segs.is_empty() && !shadowed_by_local {
                self.raw_calls.push(segs);
            }
        }
        visit::visit_expr_call(self, node);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        const ASSERT_MACROS: [&str; 16] = [
            "assert",
            "assert_eq",
            "assert_ne",
            "debug_assert",
            "debug_assert_eq",
            "debug_assert_ne",
            "panic",
            "unreachable",
            "assert_snapshot",
            "assert_json_snapshot",
            "assert_debug_snapshot",
            "assert_display_snapshot",
            "assert_yaml_snapshot",
            "assert_ron_snapshot",
            "assert_csv_snapshot",
            "assert_toml_snapshot",
        ];
        // Matches the last path segment, not just single-segment paths via
        // `is_ident` — otherwise a qualified call like
        // `insta::assert_snapshot!(...)` or `pretty_assertions::assert_eq!`
        // is invisible to this scanner (see GitHub issue #6).
        if mac
            .path
            .segments
            .last()
            .is_some_and(|segment| ASSERT_MACROS.contains(&segment.ident.to_string().as_str()))
        {
            self.found = true;
        }
        visit::visit_macro(self, mac);
    }

    fn visit_expr_method_call(&mut self, node: &'ast ExprMethodCall) {
        if matches!(
            node.method.to_string().as_str(),
            "unwrap" | "expect" | "unwrap_err" | "expect_err"
        ) {
            self.found = true;
        }
        visit::visit_expr_method_call(self, node);
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if let Expr::Try(_) = expr
            && self.returns_result
        {
            self.found = true;
        }
        visit::visit_expr(self, expr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::EvidenceClass;
    use crate::ingest::SourceKind;
    use crate::test_util::TempDir;

    fn authored(path: PathBuf) -> SourceFile {
        SourceFile {
            path,
            kind: SourceKind::Authored,
        }
    }

    fn findings_for(source: &str, name: &str) -> Vec<Finding> {
        findings_for_with_config(source, name, false)
    }

    fn findings_for_with_config(
        source: &str,
        name: &str,
        allow_anyhow_at_boundary: bool,
    ) -> Vec<Finding> {
        let dir = TempDir::new(name);
        let file = dir.join("lib.rs");
        std::fs::write(&file, source).unwrap();
        analyze_file(&file, allow_anyhow_at_boundary).unwrap()
    }

    fn rule_findings<'a>(findings: &'a [Finding], rule: &str) -> Vec<&'a Finding> {
        findings.iter().filter(|f| f.rule == rule).collect()
    }

    #[test]
    fn let_underscore_call_is_flagged() {
        let findings = findings_for(
            "fn f() { let _ = some_call(); }\nfn some_call() -> i32 { 1 }\n",
            "slop-let-underscore",
        );
        let hits = rule_findings(&findings, SWALLOWED_RESULT_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Warn);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
    }

    /// The registry's curated `example.before` for this rule (see
    /// `rule_registry::RULE_REGISTRY`) must itself still trigger the rule —
    /// this is what keeps a landing-page-facing example from silently
    /// drifting away from what judge actually flags.
    #[test]
    fn swallowed_result_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(SWALLOWED_RESULT_RULE)
            .expect("swallowed-result has a registry entry")
            .example
            .expect("swallowed-result has a curated example")
            .before;
        let findings = findings_for(example, "slop-swallowed-result-registry-example");
        assert_eq!(rule_findings(&findings, SWALLOWED_RESULT_RULE).len(), 1);
    }

    #[test]
    fn let_bound_to_a_real_name_is_not_flagged() {
        let findings = findings_for(
            "fn f() { let x = some_call(); let _ = x; }\nfn some_call() -> i32 { 1 }\n",
            "slop-let-real-name",
        );
        assert!(rule_findings(&findings, SWALLOWED_RESULT_RULE).is_empty());
    }

    /// `let _ = fallible();` inside `Drop::drop` is the only correct idiom —
    /// `drop` cannot return a `Result`, so discarding it here is not
    /// evidence of a swallowed error. Must not fire.
    #[test]
    fn let_underscore_inside_drop_drop_is_not_flagged() {
        let findings = findings_for(
            "struct S(String);\nimpl Drop for S {\n    fn drop(&mut self) {\n        let _ = std::fs::remove_dir_all(&self.0);\n    }\n}\n",
            "slop-swallowed-result-drop-drop",
        );
        assert!(rule_findings(&findings, SWALLOWED_RESULT_RULE).is_empty());
    }

    /// The same `let _ = ...;` pattern in a normal (non-`Drop::drop`)
    /// function must still be flagged — the exclusion is scoped to
    /// `Drop::drop` only.
    #[test]
    fn let_underscore_inside_normal_fn_still_flagged() {
        let findings = findings_for(
            "fn cleanup() {\n    let _ = std::fs::remove_dir_all(\"/tmp/x\");\n}\n",
            "slop-swallowed-result-normal-fn",
        );
        let hits = rule_findings(&findings, SWALLOWED_RESULT_RULE);
        assert_eq!(hits.len(), 1);
    }

    /// GitHub issue #42: an intentional discard documented by a comment on
    /// the line(s) directly above is not flagged.
    #[test]
    fn let_underscore_with_explanatory_comment_above_is_not_flagged() {
        let findings = findings_for(
            "fn spawn(tx: std::sync::mpsc::Sender<i32>) {\n    // The receiver may already be dropped if another worker's\n    // result was accepted first; a send failure here is expected.\n    let _ = tx.send(1);\n}\n",
            "slop-swallowed-result-comment-above",
        );
        assert!(rule_findings(&findings, SWALLOWED_RESULT_RULE).is_empty());
    }

    #[test]
    fn let_underscore_with_trailing_comment_is_not_flagged() {
        let findings = findings_for(
            "fn join(handle: std::thread::JoinHandle<()>) {\n    let _ = handle.join(); // cleanup only, failure not actionable\n}\n",
            "slop-swallowed-result-comment-trailing",
        );
        assert!(rule_findings(&findings, SWALLOWED_RESULT_RULE).is_empty());
    }

    /// A comment separated by a blank line, or one trailing a previous
    /// statement, does not document the `let _ = ...;` below it.
    #[test]
    fn let_underscore_without_adjacent_own_line_comment_is_still_flagged() {
        let findings = findings_for(
            "fn f(tx: std::sync::mpsc::Sender<i32>) {\n    // unrelated note\n\n    let _ = tx.send(1);\n    let n = 2; // trailing note\n    let _ = tx.send(n);\n}\n",
            "slop-swallowed-result-comment-not-adjacent",
        );
        assert_eq!(rule_findings(&findings, SWALLOWED_RESULT_RULE).len(), 2);
    }

    #[test]
    fn bare_dot_ok_statement_is_flagged() {
        let findings = findings_for(
            "fn f() -> Result<i32, ()> { Ok(1) }\nfn g() { f().ok(); }\n",
            "slop-dot-ok",
        );
        let hits = rule_findings(&findings, SWALLOWED_RESULT_RULE);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn dot_ok_bound_to_a_name_is_not_flagged() {
        let findings = findings_for(
            "fn f() -> Result<i32, ()> { Ok(1) }\nfn g() { let x = f().ok(); let _ = x; }\n",
            "slop-dot-ok-bound",
        );
        assert!(rule_findings(&findings, SWALLOWED_RESULT_RULE).is_empty());
    }

    /// `swallowed-result` — unentscheidbar (same mechanism as
    /// `stringly-error-boundary`'s cfg-gated golden test in `pattern.rs`):
    /// the `let _ = ...;` sits inside a `#[cfg(feature =
    /// "not-enabled-by-default")]`-gated fn. `syn::parse_file` has no cfg
    /// resolution and parses every `cfg` branch regardless of actual
    /// feature activation, so a real build without that feature would never
    /// contain this statement at all — yet it is still flagged.
    /// `feature_gated_depth` exists in `SlopVisitor` but `visit_local`
    /// never consults it (only `merged-stub`'s `visit_macro` does), so this
    /// is consistent, documented Fast-Tier behavior, not a bug: making
    /// `swallowed-result` respect cfg-gating while `catch-all-error` (see
    /// below) doesn't would be the inconsistent choice, and todo.md's G1
    /// entry promises nothing about cfg resolution ("rein syntaktisch").
    #[test]
    fn swallowed_result_inside_cfg_gated_fn_still_flagged() {
        let findings = findings_for(
            "#[cfg(feature = \"not-enabled-by-default\")]\nfn f() { let _ = some_call(); }\nfn some_call() -> i32 { 1 }\n",
            "slop-swallowed-result-cfg-gated",
        );
        let hits = rule_findings(&findings, SWALLOWED_RESULT_RULE);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn swallowed_result_inside_kani_harness_is_not_flagged() {
        let findings = findings_for(
            r#"
fn fallible() -> Result<i32, ()> { Ok(1) }
#[cfg(kani)]
mod proofs {
    #[kani::proof]
    fn check() {
        let _ = super::fallible();
        super::fallible().ok();
    }
}
#[kani::proof]
fn standalone_proof() {
    let _ = fallible();
}
fn prod() {
    let _ = fallible();
}
"#,
            "slop-swallowed-result-kani",
        );
        let hits = rule_findings(&findings, SWALLOWED_RESULT_RULE);
        assert_eq!(hits.len(), 1);
        assert!(
            hits[0].location.item_path.ends_with("prod"),
            "{}",
            hits[0].location.item_path
        );
    }

    #[test]
    fn swallowed_read_errors_in_deleting_fn_are_flagged() {
        let findings = findings_for(
            r#"
fn cleanup(path: &std::path::Path, items: Vec<Result<&std::path::Path, ()>>) {
    if let Ok(meta) = std::fs::metadata(path) {
        let _ = meta;
    }
    let _: Vec<_> = items.into_iter().filter_map(Result::ok).collect();
    std::fs::remove_file(path).unwrap();
}
fn non_deleting(path: &std::path::Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        let _ = meta;
    }
}
"#,
            "slop-swallowed-read-error-delete",
        );
        let hits = rule_findings(&findings, SWALLOWED_RESULT_RULE);
        assert!(
            hits.iter()
                .all(|hit| hit.location.item_path.ends_with("cleanup")),
            "{hits:?}"
        );
        assert!(hits.len() >= 2, "{hits:?}");
    }

    #[test]
    fn empty_err_arm_is_flagged() {
        let findings = findings_for(
            r#"
fn f(r: Result<i32, ()>) {
    match r {
        Err(_) => {}
        Ok(_) => {}
    }
}
"#,
            "slop-empty-err-arm",
        );
        let hits = rule_findings(&findings, EMPTY_ERROR_ARM_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
    }

    #[test]
    fn non_empty_err_arm_is_not_flagged() {
        let findings = findings_for(
            r#"
fn f(r: Result<i32, ()>) {
    match r {
        Err(e) => log::warn!("{:?}", e),
        Ok(_) => {}
    }
}
"#,
            "slop-non-empty-err-arm",
        );
        assert!(rule_findings(&findings, EMPTY_ERROR_ARM_RULE).is_empty());
    }

    #[test]
    fn empty_if_let_err_is_flagged() {
        let findings = findings_for(
            "fn f() -> Result<(), ()> { Ok(()) }\nfn g() { if let Err(_) = f() { } }\n",
            "slop-if-let-empty",
        );
        let hits = rule_findings(&findings, EMPTY_ERROR_ARM_RULE);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn non_empty_if_let_err_is_not_flagged() {
        let findings = findings_for(
            "fn f() -> Result<(), ()> { Ok(()) }\nfn g() { if let Err(_) = f() { return; } }\n",
            "slop-if-let-non-empty",
        );
        assert!(rule_findings(&findings, EMPTY_ERROR_ARM_RULE).is_empty());
    }

    /// `empty-error-arm` — unentscheidbar, same class as `boolean-state-
    /// cluster`'s `macro_rules!` golden test in `pattern.rs`: the actual
    /// empty `Err(_) => {}` arm only exists inside a `macro_rules!` body,
    /// never written out as source `syn` parses into an AST. `syn` treats a
    /// macro definition's body as an opaque token stream, and the
    /// invocation `handle_it!(r);` is an opaque `Stmt::Macro` too — neither
    /// is expanded, so `visit_arm` never sees the `match` this rule would
    /// otherwise flag. A real build would 100% contain the empty arm this
    /// rule targets, but it is structurally invisible to a syntax-only
    /// scanner: the rule stays silent rather than guessing at an
    /// unexpanded macro body's contents.
    #[test]
    fn empty_error_arm_inside_macro_body_produces_no_finding() {
        let findings = findings_for(
            r#"
macro_rules! handle_it {
    ($r:expr) => {
        match $r {
            Err(_) => {}
            Ok(_) => {}
        }
    };
}
fn f(r: Result<i32, ()>) {
    handle_it!(r);
}
"#,
            "slop-empty-error-arm-macro-body",
        );
        assert!(rule_findings(&findings, EMPTY_ERROR_ARM_RULE).is_empty());
    }

    #[test]
    fn pub_fn_with_boxed_dyn_error_is_flagged() {
        let findings = findings_for(
            "pub fn f() -> Result<(), Box<dyn std::error::Error>> {\n    std::fs::read_to_string(\"x\").map_err(|_| \"failed\".into())?;\n    Ok(())\n}\n",
            "slop-catch-all-boxed",
        );
        let hits = rule_findings(&findings, CATCH_ALL_ERROR_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
    }

    /// See todo.md §F "Praxisbeleg" (GitHub issue #11): a type-erased return
    /// type alone is not enough — plain `?` propagation preserves the
    /// source error chain and is idiomatic `anyhow`/`thiserror` style, not
    /// evidence of discarded error information.
    #[test]
    fn pub_fn_with_boxed_dyn_error_and_plain_propagation_is_not_flagged() {
        let findings = findings_for(
            "pub fn f() -> Result<(), Box<dyn std::error::Error>> {\n    std::fs::read_to_string(\"x\")?;\n    Ok(())\n}\n",
            "slop-catch-all-boxed-plain-propagation",
        );
        assert!(rule_findings(&findings, CATCH_ALL_ERROR_RULE).is_empty());
    }

    /// A `.map_err` closure that binds and uses its parameter converts the
    /// error but does not discard it — still not flagged.
    #[test]
    fn map_err_with_a_bound_parameter_is_not_flagged() {
        let findings = findings_for(
            "pub fn f() -> Result<(), Box<dyn std::error::Error>> {\n    std::fs::read_to_string(\"x\").map_err(|e| format!(\"failed: {e}\").into())?;\n    Ok(())\n}\n",
            "slop-catch-all-boxed-bound-map-err",
        );
        assert!(rule_findings(&findings, CATCH_ALL_ERROR_RULE).is_empty());
    }

    #[test]
    fn pub_fn_with_concrete_error_type_is_not_flagged() {
        let findings = findings_for(
            "struct MyError;\npub fn f() -> Result<(), MyError> { Ok(()) }\n",
            "slop-catch-all-concrete",
        );
        assert!(rule_findings(&findings, CATCH_ALL_ERROR_RULE).is_empty());
    }

    #[test]
    fn private_fn_with_boxed_dyn_error_is_not_flagged() {
        let findings = findings_for(
            "fn f() -> Result<(), Box<dyn std::error::Error>> { Ok(()) }\n",
            "slop-catch-all-private",
        );
        assert!(rule_findings(&findings, CATCH_ALL_ERROR_RULE).is_empty());
    }

    #[test]
    fn anyhow_result_is_flagged() {
        let findings = findings_for(
            "pub fn f() -> anyhow::Result<()> {\n    std::fs::read_to_string(\"x\").map_err(|_| anyhow::anyhow!(\"failed\"))?;\n    Ok(())\n}\n",
            "slop-catch-all-anyhow",
        );
        let hits = rule_findings(&findings, CATCH_ALL_ERROR_RULE);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn anyhow_result_is_not_flagged_when_allowed_at_boundary() {
        let findings = findings_for_with_config(
            "pub fn f() -> anyhow::Result<()> {\n    std::fs::read_to_string(\"x\").map_err(|_| anyhow::anyhow!(\"failed\"))?;\n    Ok(())\n}\n",
            "slop-catch-all-anyhow-allowed",
            true,
        );
        assert!(rule_findings(&findings, CATCH_ALL_ERROR_RULE).is_empty());
    }

    #[test]
    fn boxed_dyn_error_is_still_flagged_when_anyhow_allowed_at_boundary() {
        let findings = findings_for_with_config(
            "pub fn f() -> Result<(), Box<dyn std::error::Error>> {\n    std::fs::read_to_string(\"x\").map_err(|_| \"failed\".into())?;\n    Ok(())\n}\n",
            "slop-catch-all-boxed-allowed",
            true,
        );
        let hits = rule_findings(&findings, CATCH_ALL_ERROR_RULE);
        assert_eq!(hits.len(), 1);
    }

    /// `catch-all-error` — unentscheidbar, same mechanism as
    /// `stringly-error-boundary`'s cfg-gated golden test in `pattern.rs`:
    /// the `pub fn` itself sits behind `#[cfg(feature =
    /// "not-enabled-by-default")]`, so a real build without that feature
    /// would never expose this boundary at all. `check_catch_all_error` is
    /// called unconditionally from `visit_item_fn` — `feature_gated_depth`
    /// is tracked but only `merged-stub` consults it — so the finding still
    /// fires. Documented, honest Fast-Tier limitation (`syn::parse_file`
    /// has no cfg resolution), not a bug.
    #[test]
    fn catch_all_error_inside_cfg_gated_pub_fn_still_flagged() {
        let findings = findings_for(
            "#[cfg(feature = \"not-enabled-by-default\")]\npub fn f() -> Result<(), Box<dyn std::error::Error>> {\n    std::fs::read_to_string(\"x\").map_err(|_| \"failed\".into())?;\n    Ok(())\n}\n",
            "slop-catch-all-error-cfg-gated",
        );
        let hits = rule_findings(&findings, CATCH_ALL_ERROR_RULE);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn allow_and_expect_each_produce_one_finding() {
        let findings = findings_for(
            "#[allow(dead_code)]\nfn f() {}\n\n#[expect(clippy::foo)]\nfn g() {}\n",
            "slop-suppression-debt",
        );
        let hits = rule_findings(&findings, SUPPRESSION_DEBT_RULE);
        assert_eq!(hits.len(), 2);
        for hit in &hits {
            assert_eq!(hit.severity, Severity::Info);
            assert_eq!(hit.evidence_class, EvidenceClass::DerivedFact);
        }
        let item_paths: Vec<_> = hits.iter().map(|f| f.location.item_path.as_str()).collect();
        assert!(item_paths.contains(&"dead_code"));
        assert!(item_paths.contains(&"clippy::foo"));
    }

    #[test]
    fn no_suppressions_produces_zero_findings() {
        let findings = findings_for("fn f() {}\n", "slop-no-suppression-debt");
        assert!(rule_findings(&findings, SUPPRESSION_DEBT_RULE).is_empty());
    }

    /// `suppression-debt` — unentscheidbar, but the inverse of the other
    /// three rules' cfg/macro blind spots: here macro-blindness
    /// *undercounts* rather than overcounts. The `#[allow(dead_code)]`
    /// exists only inside a `macro_rules!` body, which `syn` treats as an
    /// opaque token stream, never expanded into a real `Item::Fn` with a
    /// visible `Attribute` — and the invocation `define_it!();` is itself
    /// an opaque `Item::Macro`. A real build's expanded code would contain
    /// this `#[allow(...)]` and count against the suppression-debt trend,
    /// but `visit_attribute` never sees it, so it silently doesn't count.
    /// Documented, honest Fast-Tier limitation (no macro expansion
    /// available without a real compiler), not a bug: undercounting a
    /// trend metric is a materially different (and here, unavoidable)
    /// failure mode than misreporting a specific finding's location.
    #[test]
    fn suppression_debt_inside_macro_body_is_not_counted() {
        let findings = findings_for(
            "macro_rules! define_it {\n    () => {\n        #[allow(dead_code)]\n        fn generated() {}\n    };\n}\ndefine_it!();\n",
            "slop-suppression-debt-macro-body",
        );
        assert!(rule_findings(&findings, SUPPRESSION_DEBT_RULE).is_empty());
    }

    #[test]
    fn generated_files_are_excluded_unless_included() {
        let dir = TempDir::new("slop-generated");
        let file = dir.join("schema.rs");
        std::fs::write(
            &file,
            "fn f() { let _ = some_call(); }\nfn some_call() -> i32 { 1 }\n",
        )
        .unwrap();

        let files = [SourceFile {
            path: file,
            kind: SourceKind::Generated,
        }];

        let excluded = analyze_workspace(files.iter(), false, false);
        assert!(excluded.findings.is_empty());
        assert_eq!(excluded.excluded_generated, 1);

        let included = analyze_workspace(files.iter(), true, false);
        assert_eq!(included.findings.len(), 1);
        assert_eq!(included.excluded_generated, 0);
    }

    #[test]
    fn analyze_workspace_reports_parse_errors() {
        let dir = TempDir::new("slop-parse-error");
        let file = dir.join("broken.rs");
        std::fs::write(&file, "fn broken( {").unwrap();

        let files = [authored(file)];
        let report = analyze_workspace(files.iter(), false, false);

        assert_eq!(report.errors.len(), 1);
        assert!(report.findings.is_empty());
    }

    #[test]
    fn ignored_test_is_flagged() {
        let findings = findings_for(
            "#[test]\n#[ignore]\nfn f() { assert_eq!(1 + 1, 2); }\n",
            "slop-ignored-test",
        );
        let hits = rule_findings(&findings, IGNORED_TEST_ACCUMULATION_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Info);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
        assert_eq!(hits[0].evidence, None);
    }

    #[test]
    fn ignored_test_with_reason_captures_evidence() {
        let findings = findings_for(
            "#[test]\n#[ignore = \"slow\"]\nfn f() { assert_eq!(1 + 1, 2); }\n",
            "slop-ignored-test-reason",
        );
        let hits = rule_findings(&findings, IGNORED_TEST_ACCUMULATION_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].evidence,
            Some(serde_json::json!({ "reason": "slow" }))
        );
    }

    #[test]
    fn test_without_ignore_is_not_flagged() {
        let findings = findings_for(
            "#[test]\nfn f() { assert_eq!(1 + 1, 2); }\n",
            "slop-not-ignored-test",
        );
        assert!(rule_findings(&findings, IGNORED_TEST_ACCUMULATION_RULE).is_empty());
    }

    #[test]
    fn assert_true_is_flagged() {
        let findings = findings_for("fn f() { assert!(true); }\n", "slop-assert-true");
        let hits = rule_findings(&findings, TAUTOLOGICAL_TEST_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
    }

    #[test]
    fn assert_condition_is_not_flagged() {
        let findings = findings_for(
            "fn f() { assert!(condition()); }\nfn condition() -> bool { true }\n",
            "slop-assert-condition",
        );
        assert!(rule_findings(&findings, TAUTOLOGICAL_TEST_RULE).is_empty());
    }

    #[test]
    fn assert_eq_same_expr_is_flagged() {
        let findings = findings_for(
            "fn f(x: i32) { assert_eq!(x, x); }\n",
            "slop-assert-eq-same",
        );
        let hits = rule_findings(&findings, TAUTOLOGICAL_TEST_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
    }

    #[test]
    fn assert_eq_different_exprs_is_not_flagged() {
        let findings = findings_for(
            "fn f(a: i32, b: i32) { assert_eq!(a, b); }\n",
            "slop-assert-eq-different",
        );
        assert!(rule_findings(&findings, TAUTOLOGICAL_TEST_RULE).is_empty());
    }

    #[test]
    fn doc_commented_empty_fn_is_flagged() {
        let findings = findings_for("/// Does nothing yet.\nfn f() {}\n", "slop-empty-impl-fn");
        let hits = rule_findings(&findings, EMPTY_IMPL_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Warn);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
    }

    #[test]
    fn doc_commented_nonempty_fn_is_not_flagged() {
        let findings = findings_for(
            "/// Returns a default.\nfn f() -> i32 { some_default() }\nfn some_default() -> i32 { 1 }\n",
            "slop-empty-impl-nonempty",
        );
        assert!(rule_findings(&findings, EMPTY_IMPL_RULE).is_empty());
    }

    #[test]
    fn empty_fn_without_doc_comment_is_not_flagged() {
        let findings = findings_for("fn f() {}\n", "slop-empty-impl-no-doc");
        assert!(rule_findings(&findings, EMPTY_IMPL_RULE).is_empty());
    }

    #[test]
    fn doc_commented_empty_impl_method_is_flagged() {
        let findings = findings_for(
            "struct S;\nimpl S {\n    /// Does nothing yet.\n    fn f(&self) {}\n}\n",
            "slop-empty-impl-method",
        );
        let hits = rule_findings(&findings, EMPTY_IMPL_RULE);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn doc_commented_empty_trait_default_is_flagged() {
        let findings = findings_for(
            "trait T {\n    /// Does nothing yet.\n    fn f(&self) {}\n}\n",
            "slop-empty-impl-trait-default",
        );
        let hits = rule_findings(&findings, EMPTY_IMPL_RULE);
        assert_eq!(hits.len(), 1);
    }

    /// A doc-commented empty override of `syn::visit::Visit` (matched by the
    /// trait path's last segment, `Visit`) is a deliberate "skip descending
    /// into this AST node type" choice, not a stub — must not fire.
    #[test]
    fn doc_commented_empty_visit_trait_override_is_not_flagged() {
        let findings = findings_for(
            "struct V;\nimpl Visit for V {\n    /// Never descends into an attribute.\n    fn visit_attribute(&mut self, _node: &Attribute) {}\n}\n",
            "slop-empty-impl-visit-override",
        );
        assert!(rule_findings(&findings, EMPTY_IMPL_RULE).is_empty());
    }

    /// A doc-commented empty override of a non-visitor trait must still be
    /// flagged — the exclusion is narrowly scoped to `Visit`/`VisitMut`/
    /// `Fold` only, not every trait-impl override.
    #[test]
    fn doc_commented_empty_non_visitor_trait_override_is_flagged() {
        let findings = findings_for(
            "trait Handler {\n    fn handle(&self);\n}\nstruct S;\nimpl Handler for S {\n    /// Does nothing yet.\n    fn handle(&self) {}\n}\n",
            "slop-empty-impl-non-visitor-override",
        );
        let hits = rule_findings(&findings, EMPTY_IMPL_RULE);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn todo_macro_is_flagged() {
        let findings = findings_for("fn f() { todo!() }\n", "slop-merged-stub-todo");
        let hits = rule_findings(&findings, MERGED_STUB_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
    }

    #[test]
    fn unimplemented_macro_is_flagged() {
        let findings = findings_for(
            "fn f() { unimplemented!() }\n",
            "slop-merged-stub-unimplemented",
        );
        assert_eq!(rule_findings(&findings, MERGED_STUB_RULE).len(), 1);
    }

    #[test]
    fn feature_gated_fn_todo_is_not_flagged() {
        let findings = findings_for(
            "#[cfg(feature = \"wip\")]\nfn f() { todo!() }\n",
            "slop-merged-stub-gated-fn",
        );
        assert!(rule_findings(&findings, MERGED_STUB_RULE).is_empty());
    }

    #[test]
    fn feature_gated_mod_todo_is_not_flagged() {
        let findings = findings_for(
            "#[cfg(feature = \"wip\")]\nmod m {\n    fn f() { todo!() }\n}\n",
            "slop-merged-stub-gated-mod",
        );
        assert!(rule_findings(&findings, MERGED_STUB_RULE).is_empty());
    }

    #[test]
    fn test_without_assertion_is_flagged() {
        let findings = findings_for(
            "#[test]\nfn f() { let x = 1 + 1; }\n",
            "slop-assertion-free-test",
        );
        let hits = rule_findings(&findings, ASSERTION_FREE_TEST_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
    }

    #[test]
    fn test_with_assert_eq_is_not_flagged() {
        let findings = findings_for(
            "#[test]\nfn f() { assert_eq!(1 + 1, 2); }\n",
            "slop-assertion-free-with-assert",
        );
        assert!(rule_findings(&findings, ASSERTION_FREE_TEST_RULE).is_empty());
    }

    #[test]
    fn test_with_unwrap_only_is_not_flagged() {
        let findings = findings_for(
            "#[test]\nfn f() { let x: Option<i32> = Some(1); x.unwrap(); }\n",
            "slop-assertion-free-unwrap",
        );
        assert!(rule_findings(&findings, ASSERTION_FREE_TEST_RULE).is_empty());
    }

    #[test]
    fn test_returning_result_with_try_is_not_flagged() {
        let findings = findings_for(
            "#[test]\nfn f() -> Result<(), String> { might_fail()?; Ok(()) }\nfn might_fail() -> Result<(), String> { Ok(()) }\n",
            "slop-assertion-free-try",
        );
        assert!(rule_findings(&findings, ASSERTION_FREE_TEST_RULE).is_empty());
    }

    #[test]
    fn should_panic_test_without_assertion_is_not_flagged() {
        let findings = findings_for(
            "#[test]\n#[should_panic]\nfn f() { let x = 1 + 1; }\n",
            "slop-assertion-free-should-panic",
        );
        assert!(rule_findings(&findings, ASSERTION_FREE_TEST_RULE).is_empty());
    }

    #[test]
    fn test_with_assert_free_closure_is_flagged() {
        let findings = findings_for(
            "#[test]\nfn f() { let closure = || { let y = 1 + 1; }; closure(); }\n",
            "slop-assertion-free-closure",
        );
        assert_eq!(rule_findings(&findings, ASSERTION_FREE_TEST_RULE).len(), 1);
    }

    #[test]
    fn test_with_qualified_insta_snapshot_macro_is_not_flagged() {
        let findings = findings_for(
            "#[test]\nfn f() { insta::assert_snapshot!(\"value\"); }\n",
            "slop-assertion-free-insta-snapshot",
        );
        assert!(rule_findings(&findings, ASSERTION_FREE_TEST_RULE).is_empty());
    }

    #[test]
    fn test_with_qualified_insta_json_snapshot_macro_is_not_flagged() {
        let findings = findings_for(
            "#[test]\nfn f() { insta::assert_json_snapshot!(value); }\n",
            "slop-assertion-free-insta-json-snapshot",
        );
        assert!(rule_findings(&findings, ASSERTION_FREE_TEST_RULE).is_empty());
    }

    #[test]
    fn test_with_qualified_pretty_assertions_assert_eq_is_not_flagged() {
        let findings = findings_for(
            "#[test]\nfn f() { pretty_assertions::assert_eq!(1 + 1, 2); }\n",
            "slop-assertion-free-pretty-assertions",
        );
        assert!(rule_findings(&findings, ASSERTION_FREE_TEST_RULE).is_empty());
    }

    #[test]
    fn test_delegating_to_intra_file_asserting_helper_is_not_flagged() {
        let findings = findings_for(
            r#"
fn root_helper(x: i32) {
    assert_eq!(x, 2);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_case(x: i32) {
        root_helper(x);
    }

    fn setup_only(x: i32) -> i32 {
        x + 1
    }

    #[test]
    fn delegates_to_asserting_helper() {
        check_case(setup_only(1));
    }

    #[test]
    fn calls_only_non_asserting_helper() {
        let _ = setup_only(1);
    }
}
"#,
            "slop-assertion-free-intra-file-helper",
        );
        let hits = rule_findings(&findings, ASSERTION_FREE_TEST_RULE);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(
            hits[0].location.item_path,
            "tests::calls_only_non_asserting_helper"
        );
    }

    #[test]
    fn generic_naming_numeric_suffix_locals_are_flagged() {
        let findings = findings_for(
            "fn f() { let data1 = 1; let data2 = 2; }\n",
            "slop-generic-naming-numeric-suffix",
        );
        let hits = rule_findings(&findings, GENERIC_NAMING_RULE);
        assert_eq!(hits.len(), 2);
        for hit in &hits {
            assert_eq!(hit.evidence_class, EvidenceClass::DerivedFact);
        }
    }

    #[test]
    fn generic_naming_private_bare_local_is_not_flagged() {
        let findings = findings_for(
            "fn g() -> Result<i32, String> { let result = do_thing()?; Ok(result) }\nfn do_thing() -> Result<i32, String> { Ok(1) }\n",
            "slop-generic-naming-private-result",
        );
        assert!(rule_findings(&findings, GENERIC_NAMING_RULE).is_empty());
    }

    #[test]
    fn generic_naming_pub_struct_exact_word_is_flagged() {
        let findings = findings_for("pub struct Manager;\n", "slop-generic-naming-struct");
        let hits = rule_findings(&findings, GENERIC_NAMING_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
    }

    #[test]
    fn generic_naming_pub_struct_substring_is_not_flagged() {
        let findings = findings_for(
            "pub struct ConnectionManager;\n",
            "slop-generic-naming-struct-substring",
        );
        assert!(rule_findings(&findings, GENERIC_NAMING_RULE).is_empty());
    }

    #[test]
    fn generic_naming_pub_fn_exact_word_is_flagged() {
        let findings = findings_for("pub fn helper() {}\n", "slop-generic-naming-fn");
        let hits = rule_findings(&findings, GENERIC_NAMING_RULE);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn generic_naming_pub_impl_method_is_not_flagged() {
        let findings = findings_for(
            "struct S;\nimpl S {\n    pub fn helper(&self) {}\n}\n",
            "slop-generic-naming-impl-method",
        );
        assert!(rule_findings(&findings, GENERIC_NAMING_RULE).is_empty());
    }

    #[test]
    fn doc_restates_signature_pure_echo_is_flagged() {
        let findings = findings_for(
            "/// Returns the result.\npub fn f() -> Result<(), String> { Ok(()) }\n",
            "slop-doc-restates-signature-echo",
        );
        let hits = rule_findings(&findings, DOC_RESTATES_SIGNATURE_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
    }

    #[test]
    fn doc_restates_signature_real_prose_is_not_flagged() {
        let findings = findings_for(
            "/// Parses the config file and validates required fields.\nfn f() {}\n",
            "slop-doc-restates-signature-prose",
        );
        assert!(rule_findings(&findings, DOC_RESTATES_SIGNATURE_RULE).is_empty());
    }

    #[test]
    fn conversational_artifact_tier1_phrase_is_flagged() {
        let findings = findings_for(
            "fn f() {\n    // As an AI, I can't do that.\n}\n",
            "slop-conversational-artifact-tier1",
        );
        let hits = rule_findings(&findings, CONVERSATIONAL_ARTIFACT_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Warn);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
    }

    #[test]
    fn conversational_artifact_doc_comment_is_excluded() {
        let findings = findings_for(
            "/// In a real implementation, this would also validate input.\nfn f() {}\n",
            "slop-conversational-artifact-doc",
        );
        assert!(rule_findings(&findings, CONVERSATIONAL_ARTIFACT_RULE).is_empty());
    }

    #[test]
    fn conversational_artifact_tier2_phrase_past_word_eight_is_not_flagged() {
        let findings = findings_for(
            "fn f() {\n    // This example function shows some basic arithmetic logic in a real implementation context.\n    let _ = 1;\n}\n",
            "slop-conversational-artifact-tier2-position",
        );
        assert!(rule_findings(&findings, CONVERSATIONAL_ARTIFACT_RULE).is_empty());
    }

    #[test]
    fn conversational_artifact_tier2_phrase_is_not_flagged_inside_an_unrelated_word() {
        // Two of CONVERSATIONAL_TIER2's short entries are a raw substring of
        // this sentence's opening word — a plain `.contains()` would
        // misclassify ordinary prose as AI-assistant leakage.
        let findings = findings_for(
            "fn f() {\n    // There is no other way to express this invariant.\n}\n",
            "slop-conversational-artifact-tier2-word-boundary",
        );
        assert!(rule_findings(&findings, CONVERSATIONAL_ARTIFACT_RULE).is_empty());
    }

    /// GitHub issue #42: mid-sentence "here is" in a rationale comment is an
    /// ordinary adverb, not assistant framing.
    #[test]
    fn conversational_artifact_mid_sentence_here_is_is_not_flagged() {
        let findings = findings_for(
            "fn f() {\n    // The receiver may already be dropped if `solve` returned after another worker's\n    // result was accepted first; a send failure here is expected, not an error.\n}\n",
            "slop-conversational-artifact-here-is-mid-sentence",
        );
        assert!(rule_findings(&findings, CONVERSATIONAL_ARTIFACT_RULE).is_empty());
    }

    #[test]
    fn conversational_artifact_here_is_opening_the_comment_is_flagged() {
        let findings = findings_for(
            "fn f() {\n    // Here is the updated function with error handling.\n}\n",
            "slop-conversational-artifact-here-is-opener",
        );
        let hits = rule_findings(&findings, CONVERSATIONAL_ARTIFACT_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Info);
    }

    #[test]
    fn step_comment_inflation_three_step_chain_is_flagged() {
        let findings = findings_for(
            "fn f() {\n    // Step 1: initialize\n    let x = 1;\n    // Step 2: compute\n    let y = x + 1;\n    // Step 3: finish\n    let _ = y;\n}\n",
            "slop-step-comment-inflation-chain",
        );
        let hits = rule_findings(&findings, STEP_COMMENT_INFLATION_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].evidence,
            Some(serde_json::json!({ "chain_length": 3, "lines": [2, 4, 6] }))
        );
    }

    #[test]
    fn step_comment_inflation_single_step_is_not_flagged() {
        let findings = findings_for(
            "fn f() {\n    // Step 1: initialize\n    let x = 1;\n    let _ = x;\n}\n",
            "slop-step-comment-inflation-single",
        );
        assert!(rule_findings(&findings, STEP_COMMENT_INFLATION_RULE).is_empty());
    }

    #[test]
    fn restating_comment_short_comment_is_not_flagged() {
        let findings = findings_for(
            "fn f(counter: &mut i32) {\n    // increment counter\n    *counter += 1;\n}\n",
            "slop-restating-comment-short",
        );
        assert!(rule_findings(&findings, RESTATING_COMMENT_RULE).is_empty());
    }

    #[test]
    fn restating_comment_verbose_paraphrase_is_flagged() {
        let findings = findings_for(
            "struct S { user_name_field: String }\nimpl S {\n    fn set(&mut self, given_value: String) {\n        // set the user name field to the given value\n        self.user_name_field = given_value;\n    }\n}\n",
            "slop-restating-comment-verbose",
        );
        let hits = rule_findings(&findings, RESTATING_COMMENT_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].evidence_class, EvidenceClass::DerivedFact);
    }

    /// `merged-stub` — unentscheidbar, macro-blindness (companion to the
    /// existing `feature_gated_fn_todo_is_not_flagged` cfg-blindness tests
    /// above, which already confirm `feature_gated_depth` suppresses a
    /// cfg-gated `todo!()`): here the `todo!()` exists only inside a
    /// `macro_rules!` body. `syn` treats a macro definition's body as an
    /// opaque token stream — `visit_macro` never sees the inner `todo!()`
    /// as a real `Macro` node — and the invocation `define_it!();` is
    /// itself an opaque `Item::Macro`, never expanded. A real build's
    /// expanded code would contain this `todo!()`, but it's structurally
    /// invisible to a syntax-only scanner: an undercount, not a bug.
    #[test]
    fn merged_stub_inside_macro_body_produces_no_finding() {
        let findings = findings_for(
            "macro_rules! define_it {\n    () => {\n        fn generated() { todo!() }\n    };\n}\ndefine_it!();\n",
            "slop-merged-stub-macro-body",
        );
        assert!(rule_findings(&findings, MERGED_STUB_RULE).is_empty());
    }

    /// `empty-impl` — unentscheidbar, macro-blindness: the doc-commented,
    /// literally-empty fn only exists inside a `macro_rules!` body. `syn`
    /// parses the macro definition's body as an opaque token stream, never
    /// as a real `ItemFn` — `check_empty_impl` is never called on it — and
    /// the invocation `define_stub!();` is itself an opaque `Item::Macro`,
    /// never expanded into the real stub it produces. Same undercount class
    /// as `merged_stub_inside_macro_body_produces_no_finding` above.
    #[test]
    fn empty_impl_inside_macro_body_produces_no_finding() {
        let findings = findings_for(
            "macro_rules! define_stub {\n    () => {\n        /// Does nothing yet.\n        fn generated() {}\n    };\n}\ndefine_stub!();\n",
            "slop-empty-impl-macro-body",
        );
        assert!(rule_findings(&findings, EMPTY_IMPL_RULE).is_empty());
    }

    /// `assertion-free-test` — unentscheidbar: the test's only assertion
    /// goes through a local `macro_rules! check { ... }` wrapper that
    /// itself calls `assert!` internally. `AssertionScanner::visit_macro`
    /// only recognizes a fixed list of assertion-macro names (plus
    /// qualified paths ending in one of them, per the `insta`/
    /// `pretty_assertions` fix) — `check` isn't on that list, and `syn`
    /// never expands the wrapper to see the `assert!` inside it, so the
    /// scanner finds nothing and flags a test that does, in fact, assert.
    /// Documented false positive, not a bug: recognizing arbitrary
    /// user-defined wrapper macros isn't solvable without macro expansion.
    #[test]
    fn test_using_custom_assertion_wrapper_macro_is_still_flagged() {
        let findings = findings_for(
            "macro_rules! check {\n    ($cond:expr) => {\n        assert!($cond);\n    };\n}\n#[test]\nfn f() { check!(1 + 1 == 2); }\n",
            "slop-assertion-free-custom-wrapper",
        );
        let hits = rule_findings(&findings, ASSERTION_FREE_TEST_RULE);
        assert_eq!(hits.len(), 1);
    }

    /// `tautological-test` — confirms the rule is purely syntactic (token
    /// comparison), not semantic: `VALUE` is a `const` whose value is
    /// produced by a `macro_rules!` invocation, not written out literally,
    /// yet `assert_eq!(VALUE, VALUE)` is flagged exactly the same as
    /// `assert_eq!(x, x)` would be. The rule never looks at how `VALUE` was
    /// defined — it only compares the two macro arguments' token strings —
    /// so a macro-generated definition changes nothing about detectability
    /// here (unlike the other rules in this block, this one has no blind
    /// spot to demonstrate; the golden test documents that fact).
    #[test]
    fn assert_eq_macro_generated_const_is_flagged_syntactically() {
        let findings = findings_for(
            "macro_rules! define_const {\n    ($name:ident, $val:expr) => {\n        const $name: i32 = $val;\n    };\n}\ndefine_const!(VALUE, 42);\nfn f() { assert_eq!(VALUE, VALUE); }\n",
            "slop-tautological-macro-const",
        );
        let hits = rule_findings(&findings, TAUTOLOGICAL_TEST_RULE);
        assert_eq!(hits.len(), 1);
    }

    /// `ignored-test-accumulation` — unentscheidbar, macro-blindness
    /// (undercount, same class as `suppression_debt_inside_macro_body_is_
    /// not_counted` above): the `#[ignore]` attribute exists only inside a
    /// `macro_rules!` body. `visit_attribute` never sees it — the macro
    /// definition's body is an opaque token stream, and the invocation
    /// `define_ignored_test!();` is itself an opaque `Item::Macro`, never
    /// expanded — so a real build's ignored test doesn't count toward this
    /// rule's total.
    #[test]
    fn ignored_test_inside_macro_body_is_not_counted() {
        let findings = findings_for(
            "macro_rules! define_ignored_test {\n    () => {\n        #[test]\n        #[ignore]\n        fn generated() { assert!(true); }\n    };\n}\ndefine_ignored_test!();\n",
            "slop-ignored-test-macro-body",
        );
        assert!(rule_findings(&findings, IGNORED_TEST_ACCUMULATION_RULE).is_empty());
    }

    /// `generic-naming` — unentscheidbar, cfg-blindness: `check_generic_
    /// naming_item_fn` is called unconditionally from `visit_item_fn`, the
    /// same as `check_catch_all_error` — `feature_gated_depth` is tracked
    /// but this check never consults it. A `pub fn` named `manager` behind
    /// `#[cfg(feature = "wip")]` is still flagged even though a build
    /// without that feature would never compile it in. Same class as
    /// `catch_all_error_inside_cfg_gated_pub_fn_still_flagged` above.
    #[test]
    fn generic_naming_pub_fn_inside_cfg_gated_mod_still_flagged() {
        let findings = findings_for(
            "#[cfg(feature = \"wip\")]\nmod m {\n    pub fn manager() {}\n}\n",
            "slop-generic-naming-cfg-gated",
        );
        let hits = rule_findings(&findings, GENERIC_NAMING_RULE);
        assert_eq!(hits.len(), 1);
    }

    /// `doc-restates-signature` — unentscheidbar, macro-blindness
    /// (undercount): the pure-echo doc comment and its fn signature exist
    /// only inside a `macro_rules!` body. `check_doc_restates_signature` is
    /// never called on it — the macro definition's body is an opaque token
    /// stream, and the invocation `define_getter!();` is itself an opaque
    /// `Item::Macro`, never expanded into the real, matching fn it
    /// produces.
    #[test]
    fn doc_restates_signature_inside_macro_body_produces_no_finding() {
        let findings = findings_for(
            "macro_rules! define_getter {\n    () => {\n        /// Returns the result.\n        pub fn f() -> Result<(), String> { Ok(()) }\n    };\n}\ndefine_getter!();\n",
            "slop-doc-restates-signature-macro-body",
        );
        assert!(rule_findings(&findings, DOC_RESTATES_SIGNATURE_RULE).is_empty());
    }

    /// The registry's curated `example.before` for this rule (see
    /// `rule_registry::RULE_REGISTRY`) must itself still trigger the rule —
    /// this is what keeps a landing-page-facing example from silently
    /// drifting away from what judge actually flags.
    #[test]
    fn empty_error_arm_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(EMPTY_ERROR_ARM_RULE)
            .expect("empty-error-arm has a registry entry")
            .example
            .expect("empty-error-arm has a curated example")
            .before;
        let findings = findings_for(example, "slop-empty-error-arm-registry-example");
        assert_eq!(rule_findings(&findings, EMPTY_ERROR_ARM_RULE).len(), 1);
    }

    #[test]
    fn catch_all_error_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(CATCH_ALL_ERROR_RULE)
            .expect("catch-all-error has a registry entry")
            .example
            .expect("catch-all-error has a curated example")
            .before;
        let findings = findings_for(example, "slop-catch-all-error-registry-example");
        assert_eq!(rule_findings(&findings, CATCH_ALL_ERROR_RULE).len(), 1);
    }

    #[test]
    fn suppression_debt_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(SUPPRESSION_DEBT_RULE)
            .expect("suppression-debt has a registry entry")
            .example
            .expect("suppression-debt has a curated example")
            .before;
        let findings = findings_for(example, "slop-suppression-debt-registry-example");
        assert_eq!(rule_findings(&findings, SUPPRESSION_DEBT_RULE).len(), 1);
    }

    #[test]
    fn merged_stub_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(MERGED_STUB_RULE)
            .expect("merged-stub has a registry entry")
            .example
            .expect("merged-stub has a curated example")
            .before;
        let findings = findings_for(example, "slop-merged-stub-registry-example");
        assert_eq!(rule_findings(&findings, MERGED_STUB_RULE).len(), 1);
    }

    #[test]
    fn empty_impl_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(EMPTY_IMPL_RULE)
            .expect("empty-impl has a registry entry")
            .example
            .expect("empty-impl has a curated example")
            .before;
        let findings = findings_for(example, "slop-empty-impl-registry-example");
        assert_eq!(rule_findings(&findings, EMPTY_IMPL_RULE).len(), 1);
    }

    #[test]
    fn assertion_free_test_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(ASSERTION_FREE_TEST_RULE)
            .expect("assertion-free-test has a registry entry")
            .example
            .expect("assertion-free-test has a curated example")
            .before;
        let findings = findings_for(example, "slop-assertion-free-test-registry-example");
        assert_eq!(rule_findings(&findings, ASSERTION_FREE_TEST_RULE).len(), 1);
    }

    #[test]
    fn tautological_test_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(TAUTOLOGICAL_TEST_RULE)
            .expect("tautological-test has a registry entry")
            .example
            .expect("tautological-test has a curated example")
            .before;
        let findings = findings_for(example, "slop-tautological-test-registry-example");
        assert_eq!(rule_findings(&findings, TAUTOLOGICAL_TEST_RULE).len(), 1);
    }

    #[test]
    fn ignored_test_accumulation_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(IGNORED_TEST_ACCUMULATION_RULE)
            .expect("ignored-test-accumulation has a registry entry")
            .example
            .expect("ignored-test-accumulation has a curated example")
            .before;
        let findings = findings_for(example, "slop-ignored-test-accumulation-registry-example");
        assert_eq!(
            rule_findings(&findings, IGNORED_TEST_ACCUMULATION_RULE).len(),
            1
        );
    }

    #[test]
    fn conversational_artifact_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(CONVERSATIONAL_ARTIFACT_RULE)
            .expect("conversational-artifact has a registry entry")
            .example
            .expect("conversational-artifact has a curated example")
            .before;
        let findings = findings_for(example, "slop-conversational-artifact-registry-example");
        assert_eq!(
            rule_findings(&findings, CONVERSATIONAL_ARTIFACT_RULE).len(),
            1
        );
    }

    #[test]
    fn restating_comment_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(RESTATING_COMMENT_RULE)
            .expect("restating-comment has a registry entry")
            .example
            .expect("restating-comment has a curated example")
            .before;
        let findings = findings_for(example, "slop-restating-comment-registry-example");
        assert_eq!(rule_findings(&findings, RESTATING_COMMENT_RULE).len(), 1);
    }

    #[test]
    fn step_comment_inflation_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(STEP_COMMENT_INFLATION_RULE)
            .expect("step-comment-inflation has a registry entry")
            .example
            .expect("step-comment-inflation has a curated example")
            .before;
        let findings = findings_for(example, "slop-step-comment-inflation-registry-example");
        assert_eq!(
            rule_findings(&findings, STEP_COMMENT_INFLATION_RULE).len(),
            1
        );
    }

    #[test]
    fn generic_naming_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(GENERIC_NAMING_RULE)
            .expect("generic-naming has a registry entry")
            .example
            .expect("generic-naming has a curated example")
            .before;
        let findings = findings_for(example, "slop-generic-naming-registry-example");
        assert_eq!(rule_findings(&findings, GENERIC_NAMING_RULE).len(), 1);
    }

    #[test]
    fn doc_restates_signature_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(DOC_RESTATES_SIGNATURE_RULE)
            .expect("doc-restates-signature has a registry entry")
            .example
            .expect("doc-restates-signature has a curated example")
            .before;
        let findings = findings_for(example, "slop-doc-restates-signature-registry-example");
        assert_eq!(
            rule_findings(&findings, DOC_RESTATES_SIGNATURE_RULE).len(),
            1
        );
    }

    #[test]
    fn unwrap_or_default_without_error_observation_is_flagged() {
        let findings = findings_for(
            "fn f(input: Option<i32>) -> i32 {\n    input.unwrap_or_default()\n}\n",
            "slop-silent-default-unwrap-or-default",
        );
        let hits = rule_findings(&findings, SILENT_DEFAULT_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Warn);
        assert_eq!(hits[0].evidence_class, EvidenceClass::Heuristic);
        assert_eq!(
            hits[0].evidence.as_ref().unwrap()["method"],
            "unwrap_or_default"
        );
    }

    #[test]
    fn unwrap_or_else_default_closure_without_error_observation_is_flagged() {
        let findings = findings_for(
            "fn f(input: Result<i32, String>) -> i32 {\n    input.unwrap_or_else(|_| Default::default())\n}\n",
            "slop-silent-default-unwrap-or-else",
        );
        let hits = rule_findings(&findings, SILENT_DEFAULT_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(
            hits[0].evidence.as_ref().unwrap()["method"],
            "unwrap_or_else"
        );
    }

    #[test]
    fn unwrap_or_else_non_default_closure_is_not_flagged() {
        let findings = findings_for(
            "fn f(input: Result<i32, String>) -> i32 {\n    input.unwrap_or_else(|_| 0)\n}\n",
            "slop-silent-default-unwrap-or-else-non-default",
        );
        assert!(rule_findings(&findings, SILENT_DEFAULT_RULE).is_empty());
    }

    /// The absence signal is function-granularity: an error-observation call
    /// anywhere in the function suppresses `silent-default` even though it
    /// doesn't observe *this* call's error (see the rule's registry
    /// `exclusions`).
    #[test]
    fn unwrap_or_default_with_error_observation_elsewhere_in_function_is_not_flagged() {
        let findings = findings_for(
            "fn f(input: Option<i32>, other: Result<i32, String>) -> i32 {\n    if let Err(e) = other {\n        tracing::warn!(\"failed: {:?}\", e);\n    }\n    input.unwrap_or_default()\n}\n",
            "slop-silent-default-observed-elsewhere",
        );
        assert!(rule_findings(&findings, SILENT_DEFAULT_RULE).is_empty());
    }

    #[test]
    fn silent_default_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(SILENT_DEFAULT_RULE)
            .expect("silent-default has a registry entry")
            .example
            .expect("silent-default has a curated example")
            .before;
        let findings = findings_for(example, "slop-silent-default-registry-example");
        assert_eq!(rule_findings(&findings, SILENT_DEFAULT_RULE).len(), 1);
    }

    #[test]
    fn two_distinct_try_sites_with_no_context_calls_on_anyhow_result_is_flagged() {
        let findings = findings_for(
            "pub fn load(path: &str) -> anyhow::Result<String> {\n    let raw = std::fs::read_to_string(path)?;\n    let parsed = raw.parse::<i32>()?;\n    Ok(parsed.to_string())\n}\n",
            "slop-context-free-propagation-anyhow",
        );
        let hits = rule_findings(&findings, CONTEXT_FREE_PROPAGATION_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Warn);
        assert_eq!(hits[0].evidence_class, EvidenceClass::Heuristic);
        assert_eq!(hits[0].evidence.as_ref().unwrap()["try_site_count"], 2);
    }

    #[test]
    fn single_try_site_is_not_flagged() {
        let findings = findings_for(
            "pub fn load(path: &str) -> anyhow::Result<String> {\n    let raw = std::fs::read_to_string(path)?;\n    Ok(raw)\n}\n",
            "slop-context-free-propagation-single-site",
        );
        assert!(rule_findings(&findings, CONTEXT_FREE_PROPAGATION_RULE).is_empty());
    }

    /// The "zero `.context()`/`.with_context()` calls anywhere in the
    /// function" semantics chosen for this rule: a function that already
    /// calls `.context()` for *some* of its `?`-sites but not all of them is
    /// not flagged, since the author is clearly already following that
    /// practice in this function (see the rule's registry `exclusions`).
    #[test]
    fn two_distinct_try_sites_with_a_context_call_on_only_one_is_not_flagged() {
        let findings = findings_for(
            "pub fn load(path: &str) -> anyhow::Result<String> {\n    let raw = std::fs::read_to_string(path).context(\"failed to read\")?;\n    let parsed = raw.parse::<i32>()?;\n    Ok(parsed.to_string())\n}\n",
            "slop-context-free-propagation-partial-context",
        );
        assert!(rule_findings(&findings, CONTEXT_FREE_PROPAGATION_RULE).is_empty());
    }

    /// Dedup key is the underlying call's token text: the exact same call
    /// written twice counts as one distinct `?`-site, not two.
    #[test]
    fn same_call_site_twice_counts_as_one_distinct_try_site_and_is_not_flagged() {
        let findings = findings_for(
            "pub fn load(path: &str) -> anyhow::Result<String> {\n    let a = std::fs::read_to_string(path)?;\n    let b = std::fs::read_to_string(path)?;\n    Ok(a + &b)\n}\n",
            "slop-context-free-propagation-duplicate-call",
        );
        assert!(rule_findings(&findings, CONTEXT_FREE_PROPAGATION_RULE).is_empty());
    }

    #[test]
    fn two_distinct_try_sites_on_boxed_dyn_error_return_is_flagged() {
        let findings = findings_for(
            "fn load(path: &str) -> Result<String, Box<dyn std::error::Error>> {\n    let raw = std::fs::read_to_string(path)?;\n    let parsed = raw.parse::<i32>()?;\n    Ok(parsed.to_string())\n}\n",
            "slop-context-free-propagation-boxed",
        );
        let hits = rule_findings(&findings, CONTEXT_FREE_PROPAGATION_RULE);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn two_distinct_try_sites_on_concrete_error_return_is_not_flagged() {
        let findings = findings_for(
            "struct MyError;\nfn load(path: &str) -> Result<String, MyError> {\n    let raw = std::fs::read_to_string(path)?;\n    let parsed = raw.parse::<i32>()?;\n    Ok(parsed.to_string())\n}\n",
            "slop-context-free-propagation-concrete",
        );
        assert!(rule_findings(&findings, CONTEXT_FREE_PROPAGATION_RULE).is_empty());
    }

    #[test]
    fn context_free_propagation_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(CONTEXT_FREE_PROPAGATION_RULE)
            .expect("context-free-propagation has a registry entry")
            .example
            .expect("context-free-propagation has a curated example")
            .before;
        let findings = findings_for(example, "slop-context-free-propagation-registry-example");
        assert_eq!(
            rule_findings(&findings, CONTEXT_FREE_PROPAGATION_RULE).len(),
            1
        );
    }

    #[test]
    fn debug_placeholder_inside_display_write_is_flagged() {
        let findings = findings_for(
            "struct Money(i64);\nimpl std::fmt::Display for Money {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        write!(f, \"{:?}\", self.0)\n    }\n}\n",
            "slop-debug-format-leak-write",
        );
        let hits = rule_findings(&findings, DEBUG_FORMAT_LEAK_RULE);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].severity, Severity::Warn);
        assert_eq!(hits[0].evidence_class, EvidenceClass::Heuristic);
        assert_eq!(hits[0].evidence.as_ref().unwrap()["type_name"], "Money");
    }

    #[test]
    fn debug_placeholder_inside_display_format_macro_is_flagged() {
        let findings = findings_for(
            "struct Money(i64);\nimpl std::fmt::Display for Money {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        f.write_str(&format!(\"{:#?}\", self.0))\n    }\n}\n",
            "slop-debug-format-leak-format-macro",
        );
        let hits = rule_findings(&findings, DEBUG_FORMAT_LEAK_RULE);
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn debug_placeholder_inside_debug_impl_is_not_flagged() {
        let findings = findings_for(
            "struct Money(i64);\nimpl std::fmt::Debug for Money {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        write!(f, \"{:?}\", self.0)\n    }\n}\n",
            "slop-debug-format-leak-debug-impl",
        );
        assert!(rule_findings(&findings, DEBUG_FORMAT_LEAK_RULE).is_empty());
    }

    #[test]
    fn display_impl_without_debug_placeholder_is_not_flagged() {
        let findings = findings_for(
            "struct Money(i64);\nimpl std::fmt::Display for Money {\n    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {\n        write!(f, \"{}\", self.0)\n    }\n}\n",
            "slop-debug-format-leak-no-placeholder",
        );
        assert!(rule_findings(&findings, DEBUG_FORMAT_LEAK_RULE).is_empty());
    }

    #[test]
    fn debug_format_leak_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(DEBUG_FORMAT_LEAK_RULE)
            .expect("debug-format-leak has a registry entry")
            .example
            .expect("debug-format-leak has a curated example")
            .before;
        let findings = findings_for(example, "slop-debug-format-leak-registry-example");
        assert_eq!(rule_findings(&findings, DEBUG_FORMAT_LEAK_RULE).len(), 1);
    }
}
