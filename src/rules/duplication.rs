//! Fast-tier duplication detection: finds maximal duplicated *token spans*
//! across function bodies and groups them into clone families (see
//! todo.md §3.D, §14.2). A duplicated block need not be a whole function
//! body — a repeated chunk inside an otherwise unique function is detected
//! too, at a granularity of `min_tokens` tokens.
//!
//! Four modes are implemented here, from most to least literal (see
//! [`DupeMode`] for the evidence class each one gets):
//! - [`DupeMode::Strict`]: byte-identical source for the matched span,
//!   including whitespace and comments.
//! - [`DupeMode::Mild`] (default): normalized token stream — whitespace and
//!   comments between tokens are ignored, since tokenizing discards them.
//! - [`DupeMode::Weak`]: like `Mild`, plus literal values are normalized to a
//!   type-specific placeholder, so a span differing only in a literal's
//!   value still matches.
//! - [`DupeMode::Semantic`]: like `Weak`, plus bare local variable/parameter
//!   identifiers are normalized to positional placeholders, so a
//!   renamed-but-otherwise-identical clone still matches. See
//!   `assign_semantic_text` for the identifier-role heuristic and its
//!   known recall/precision limitations.
//!
//! ## Approach
//!
//! Each function body is flattened into a linear sequence of tokens (nested
//! `{}`/`()`/`[]` groups are unwrapped into explicit open/close tokens so a
//! window can cross brace boundaries). Token texts are interned to integer
//! ids per mode (`Strict` fingerprints raw source bytes instead, since its
//! matches include inter-token whitespace/comments), and every window of
//! exactly `min_tokens` tokens is fingerprinted with an O(1) polynomial
//! rolling hash into a shared table — no per-window `String` is ever built
//! (see `build_fingerprints`). Windows from *different* functions that
//! land in the same bucket are seed matches; a hash bucket can contain
//! collisions, so every seed pair is verified with an exact slice comparison
//! before use. Seed pairs that can be extended one token backward are
//! skipped: the pair one position to the left lands in the same bucket and
//! extends to the identical maximal span, so only the leftmost seed of each
//! alignment does the work. Each surviving seed is extended one token at a
//! time, forward and backward, for as long as the two sides keep matching —
//! which yields the maximal duplicated span for that particular alignment.
//! This is the "fingerprint all `min_tokens`-windows, then extend/merge per
//! function pair" strategy: simpler than a cross-function suffix automaton,
//! and sufficient at fast-tier scale.
//!
//! Maximal spans that share identical content are grouped into one clone
//! family (bucketed by span fingerprint and length, then verified exactly —
//! same idea as the old whole-body digest grouping, now applied to spans).
//! Spans fully contained in a larger reported span for the same function are
//! dropped — only the maximal match is worth reporting.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use quote::ToTokens;
use serde::Serialize;
use syn::spanned::Spanned;
use syn::visit::Visit;

use crate::cfg::{CfgExpr, CfgIndexBuilder, mutually_exclusive};
use crate::finding::{EvidenceClass, Finding, Location, OneBasedLine, Origin, Severity};
use crate::functions::{read_and_parse_source, walk_functions};
use crate::ingest::SourceFile;

/// Rule id used for duplicate-code findings (see todo.md §3.D).
pub const DUPLICATE_RULE: &str = "duplicate-code";
/// Bump when the duplication rule's logic changes (see todo.md §5
/// "Regelversions-Schutz").
pub const DUPLICATE_RULE_REVISION: u32 = 5;

/// How aggressively two token spans must match to count as duplicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DupeMode {
    Strict,
    Mild,
    /// Like [`DupeMode::Mild`], but literal values (`1`, `"x"`, `'c'`, `true`,
    /// …) are normalized to a type-specific placeholder, so two spans that
    /// differ only in a literal's value still match. Non-literal tokens are
    /// compared exactly as in `Mild`. Confidence `0.85`.
    Weak,
    /// Like [`DupeMode::Weak`], plus bare local variable/parameter
    /// identifiers are normalized to positional placeholders (`__ID_0__`,
    /// `__ID_1__`, …) so a renamed-but-otherwise-identical clone still
    /// matches. See `assign_semantic_text` for the identifier-role
    /// heuristic and its known precision/recall limitations. Confidence
    /// `0.55`.
    Semantic,
}

/// Coarse literal category, used to pick a type-specific placeholder text at
/// [`DupeMode::Weak`]/[`DupeMode::Semantic`] (see [`flatten_tokens`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LiteralKind {
    Str,
    ByteStr,
    Byte,
    Char,
    Int,
    Float,
    /// Anything `syn::Lit` doesn't recognize as one of the above — falls back
    /// to a generic placeholder.
    Verbatim,
}

/// Default minimum span length, in tokens. Chosen so a small multi-statement
/// block (roughly what `MIN_LINES_OF_CODE = 5` used to select for whole
/// bodies) still qualifies, while a trivial one-liner (`fn new() -> Self {
/// Self }`, 3 tokens) does not.
pub const DEFAULT_MIN_TOKENS: usize = 20;

/// One member of a clone family: a duplicated token span within a function.
#[derive(Debug, Clone)]
pub struct CloneMember {
    pub qualified_name: String,
    pub file: PathBuf,
    /// First source line covered by the span.
    pub start_line: usize,
    /// Last source line covered by the span.
    pub end_line: usize,
    /// Index (within the function's flattened token stream) of the first
    /// token in the span.
    pub start_token: usize,
    /// Index (within the function's flattened token stream) of the last
    /// token in the span, inclusive.
    pub end_token: usize,
    pub token_count: usize,
    /// Mode this member was matched under; drives [`CloneMember::to_finding`]'s
    /// evidence class.
    pub mode: DupeMode,
    /// Deduplicated placeholder → original-identifier pairs, in
    /// first-occurrence order, for identifiers positionally normalized
    /// within this member's span. Only populated for [`DupeMode::Semantic`]
    /// — empty for `Strict`/`Mild`/`Weak`.
    pub identifier_mapping: Vec<(String, String)>,
    /// Deduplicated literal-kind names (e.g. `"int"`, `"str"`) actually
    /// normalized within this member's span. Only populated for
    /// [`DupeMode::Weak`]/[`DupeMode::Semantic`] — empty for
    /// `Strict`/`Mild`.
    pub normalized_literal_kinds: Vec<String>,
    /// The `#[cfg(..)]` condition of the enclosing function (see
    /// [`crate::cfg`]); `None` for unconditional code. Two members whose
    /// conditions are mutually exclusive are never paired.
    pub cfg: Option<CfgExpr>,
}

impl CloneMember {
    /// Renders this member as a [`Finding`]. The evidence class reflects how
    /// aggressively [`Self::mode`] normalized the matched tokens: `Strict`/
    /// `Mild` are deterministic, exact-token matches (`derived_fact`); `Weak`
    /// and `Semantic` are heuristic normalizations (`heuristic` — see
    /// todo.md §17.3).
    pub fn to_finding(&self) -> Finding {
        let evidence_class = match self.mode {
            DupeMode::Strict | DupeMode::Mild => EvidenceClass::DerivedFact,
            DupeMode::Weak | DupeMode::Semantic => EvidenceClass::Heuristic,
        };
        let mut evidence = serde_json::json!({ "token_count": self.token_count });
        if !self.identifier_mapping.is_empty() {
            let mapping: Vec<_> = self
                .identifier_mapping
                .iter()
                .map(|(placeholder, identifier)| {
                    serde_json::json!({ "placeholder": placeholder, "identifier": identifier })
                })
                .collect();
            evidence["identifier_mapping"] = serde_json::Value::Array(mapping);
        }
        if !self.normalized_literal_kinds.is_empty() {
            evidence["normalized_literal_kinds"] = serde_json::Value::Array(
                self.normalized_literal_kinds
                    .iter()
                    .map(|kind| serde_json::Value::String(kind.clone()))
                    .collect(),
            );
        }
        let mut id = format!(
            "{DUPLICATE_RULE}:{}:{}:{}-{}",
            self.file.display(),
            self.qualified_name,
            self.start_token,
            self.end_token
        );
        // Same-named `cfg` variants of one function (`#[cfg(unix)] fn f` /
        // `#[cfg(windows)] fn f`) share file, name and token range; the
        // condition keeps their ids distinct.
        if let Some(cfg) = &self.cfg {
            evidence[crate::cfg::EVIDENCE_KEY] = serde_json::Value::String(cfg.to_string());
            id = format!("{id}:cfg({cfg})");
        }
        Finding {
            id: id.into(),
            rule: DUPLICATE_RULE.into(),
            severity: Severity::Warn,
            location: Location {
                file: self.file.clone(),
                line: OneBasedLine::new(self.start_line)
                    .expect("proc-macro2 span lines are 1-based"),
                item_path: self.qualified_name.clone(),
            },
            evidence_class,
            origin: Origin::Code,
            // Carries the span's token count through to a `Finding` so a
            // ratio gate (e.g. `audit --since`'s duplication gate, see
            // todo.md §6) can use duplicated-token density as its numerator
            // instead of a raw finding count, once findings have been
            // diffed against a baseline and only the `Finding` survives.
            evidence: Some(evidence),
            limitations: None,
            rule_level: None,
            caused_by: Vec::new(),
            causes: Vec::new(),
        }
    }
}

/// A group of token spans considered duplicates of each other.
#[derive(Debug)]
pub struct CloneFamily {
    pub members: Vec<CloneMember>,
}

/// Compact, deterministic duplication facts for refactoring triage. A clone
/// family is evidence of repeated tokens, not a prescription to merge code:
/// callers still need to judge whether the repeated shape has one shared
/// responsibility.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct RefactoringSummary {
    pub schema_version: u32,
    pub clone_families: usize,
    pub clone_members: usize,
    pub top_families: Vec<CloneFamilySummary>,
}

/// One highest-volume clone family in [`RefactoringSummary`].
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct CloneFamilySummary {
    /// One-based rank by member count, then duplicated-token mass.
    pub rank: usize,
    pub members: usize,
    /// Token span length shared by the family members.
    pub tokens_per_member: usize,
    /// Exact repeated-token volume (`members × tokens_per_member`), not a
    /// quality score or an estimate of refactoring benefit.
    pub duplicated_token_mass: usize,
    /// Workspace-relative files participating in this family.
    pub files: Vec<PathBuf>,
    /// Up to three representative function paths; the complete membership
    /// remains available through the regular findings report.
    pub representative_items: Vec<String>,
}

#[derive(Debug)]
pub enum DuplicationError {
    Io(PathBuf, std::io::Error),
    Parse(PathBuf, syn::Error),
    /// A duplication-suppression comment with no reason after the colon. An
    /// unjustified suppression is itself a slop signal (see todo.md §3.D),
    /// so this is a hard error rather than a silently ignored range.
    MissingSuppressionReason(PathBuf, usize),
    /// An item-level suppression must immediately precede a function-like
    /// item. Otherwise it may be a stale or misspelled directive and must
    /// not silently hide future code.
    DanglingItemSuppression(PathBuf, usize),
}

impl std::fmt::Display for DuplicationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(path, err) => write!(f, "{}: failed to read file: {err}", path.display()),
            Self::Parse(path, err) => write!(f, "{}: failed to parse: {err}", path.display()),
            Self::MissingSuppressionReason(path, line) => write!(
                f,
                "{}:{line}: duplication suppression requires a reason (`judge-dupe-ignore: <why>`)",
                path.display()
            ),
            Self::DanglingItemSuppression(path, line) => write!(
                f,
                "{}:{line}: `judge-dupe-ignore` must immediately precede a function item",
                path.display()
            ),
        }
    }
}

impl std::error::Error for DuplicationError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(_, err) => Some(err),
            Self::Parse(_, err) => Some(err),
            Self::MissingSuppressionReason(_, _) | Self::DanglingItemSuppression(_, _) => None,
        }
    }
}

/// Aggregated duplication results across a set of files, keeping clone
/// families separate from files that could not be parsed.
#[derive(Debug, Default)]
pub struct WorkspaceDuplication {
    pub families: Vec<CloneFamily>,
    pub errors: Vec<DuplicationError>,
    /// Generated files skipped because `include_generated` was `false` (see
    /// todo.md §3.A "Generated-Code-Policy").
    pub excluded_generated: usize,
}

impl WorkspaceDuplication {
    /// One [`Finding`] per clone-family member (see [`CloneMember::to_finding`]).
    /// Functions of one name in one file (several `impl From<_> for T`) can
    /// share a token range; all but the first in source order get a counter
    /// appended to keep ids unique.
    pub fn to_findings(&self) -> Vec<Finding> {
        let mut findings: Vec<Finding> = self
            .families
            .iter()
            .flat_map(|family| family.members.iter().map(CloneMember::to_finding))
            .collect();
        let mut by_line: Vec<usize> = (0..findings.len()).collect();
        by_line.sort_by_key(|&index| findings[index].location.line);
        let mut seen: HashMap<String, usize> = HashMap::new();
        for index in by_line {
            let id = findings[index].id.as_str().to_string();
            let count = seen.entry(id.clone()).or_default();
            *count += 1;
            if *count > 1 {
                findings[index].id = format!("{id}:{count}").into();
            }
        }
        findings
    }

    /// Summarizes the highest-volume clone families without losing the full
    /// per-member findings contract. This is deliberately a separate view:
    /// it helps choose where to inspect first while avoiding a claim that a
    /// clone family should automatically become one abstraction.
    pub fn refactoring_summary(&self, workspace_root: &Path, limit: usize) -> RefactoringSummary {
        let mut families: Vec<CloneFamilySummary> = self
            .families
            .iter()
            .map(|family| family_summary(family, workspace_root))
            .collect();
        families.sort_by(compare_refactoring_priority);
        for (index, family) in families.iter_mut().enumerate() {
            family.rank = index + 1;
        }
        let clone_members = self
            .families
            .iter()
            .map(|family| family.members.len())
            .sum();
        families.truncate(limit);
        RefactoringSummary {
            schema_version: 1,
            clone_families: self.families.len(),
            clone_members,
            top_families: families,
        }
    }

    /// Returns every family in the same deterministic priority order as
    /// [`Self::refactoring_summary`]. TTY detail output uses this so its
    /// `family #N` labels always refer to the summary's `#N` candidates.
    pub fn refactoring_order(&self, workspace_root: &Path) -> Vec<&CloneFamily> {
        let mut families: Vec<&CloneFamily> = self.families.iter().collect();
        families.sort_by(|left, right| {
            compare_refactoring_priority(
                &family_summary(left, workspace_root),
                &family_summary(right, workspace_root),
            )
        });
        families
    }
}

fn family_summary(family: &CloneFamily, workspace_root: &Path) -> CloneFamilySummary {
    let tokens_per_member = family
        .members
        .first()
        .map_or(0, |member| member.token_count);
    let files = family
        .members
        .iter()
        .map(|member| relative_path(workspace_root, &member.file))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let representative_items = family
        .members
        .iter()
        .take(3)
        .map(|member| member.qualified_name.clone())
        .collect();
    CloneFamilySummary {
        rank: 0,
        members: family.members.len(),
        tokens_per_member,
        duplicated_token_mass: family.members.len() * tokens_per_member,
        files,
        representative_items,
    }
}

fn compare_refactoring_priority(
    left: &CloneFamilySummary,
    right: &CloneFamilySummary,
) -> std::cmp::Ordering {
    right
        .members
        .cmp(&left.members)
        .then_with(|| right.duplicated_token_mass.cmp(&left.duplicated_token_mass))
        .then_with(|| left.files.cmp(&right.files))
        .then_with(|| left.representative_items.cmp(&right.representative_items))
}

fn relative_path(root: &Path, path: &Path) -> PathBuf {
    path.strip_prefix(root).unwrap_or(path).to_path_buf()
}

/// A single token in a function's flattened body stream.
struct TokenUnit {
    byte_start: usize,
    byte_end: usize,
    /// Normalized text used by [`DupeMode::Mild`] (identifier/literal/punct
    /// text, or a synthetic bracket character for group delimiters).
    mild_text: String,
    /// Text used by [`DupeMode::Weak`]: same as `mild_text`, except literal
    /// tokens (and the `true`/`false` bool idents) are replaced with a
    /// type-specific placeholder.
    weak_text: String,
    /// Text used by [`DupeMode::Semantic`]: same as `weak_text`, except bare
    /// local variable/parameter identifiers are replaced with a positional
    /// placeholder (see [`assign_semantic_text`]).
    semantic_text: String,
    /// Set only for tokens built from `TokenTree::Literal` (never for the
    /// `true`/`false` bool special case, which isn't a `Literal` token at
    /// this layer — see [`flatten_tokens`]).
    literal_kind: Option<LiteralKind>,
    /// True only for tokens built from `TokenTree::Ident`, excluding the
    /// `true`/`false` bool special case.
    is_ident: bool,
    /// Set only for tokens whose `semantic_text` was positionally renamed:
    /// `(placeholder_text, original_identifier_text)`.
    semantic_identifier_mapping: Option<(String, String)>,
    start_line: usize,
    end_line: usize,
}

impl TokenUnit {
    fn new(span: proc_macro2::Span, mild_text: String) -> Self {
        let range = span.byte_range();
        Self {
            byte_start: range.start,
            byte_end: range.end,
            weak_text: mild_text.clone(),
            semantic_text: mild_text.clone(),
            mild_text,
            literal_kind: None,
            is_ident: false,
            semantic_identifier_mapping: None,
            start_line: span.start().line,
            end_line: span.end().line,
        }
    }
}

/// A function body's flattened tokens, plus everything needed to compute
/// span digests: the file's own source (for [`DupeMode::Strict`] slicing)
/// and its `judge-dupe-off`/`judge-dupe-on` suppression ranges.
struct FuncTokens {
    qualified_name: String,
    file: PathBuf,
    source: Rc<str>,
    tokens: Vec<TokenUnit>,
    suppressed: Rc<[(usize, usize)]>,
    item_suppressed: bool,
    /// First and last source line of the whole function item.
    item_lines: (usize, usize),
    /// Condition of the function, resolved once every file is read.
    cfg: Option<CfgExpr>,
}

/// Runs duplication detection over `source_files` in the given `mode`,
/// reporting only spans of at least `min_tokens` tokens, and groups matching
/// spans into clone families (families with a single member are dropped —
/// they're not duplicates of anything). Generated files are skipped unless
/// `include_generated` is set (see todo.md §3.A "Generated-Code-Policy").
pub fn analyze_workspace<'a>(
    source_files: impl IntoIterator<Item = &'a SourceFile>,
    mode: DupeMode,
    min_tokens: usize,
    include_generated: bool,
) -> WorkspaceDuplication {
    analyze_workspace_with_options(source_files, mode, min_tokens, include_generated, true)
}

/// Like [`analyze_workspace`], with explicit control over test-only code.
/// The compatibility wrapper above keeps the library's historical behavior;
/// CLI callers opt in to test duplication because fixture bodies otherwise
/// dominate production refactoring signals.
pub fn analyze_workspace_with_options<'a>(
    source_files: impl IntoIterator<Item = &'a SourceFile>,
    mode: DupeMode,
    min_tokens: usize,
    include_generated: bool,
    include_tests: bool,
) -> WorkspaceDuplication {
    let min_tokens = min_tokens.max(1);
    let source_files: Vec<&SourceFile> = source_files.into_iter().collect();
    let test_only = if include_tests {
        HashSet::new()
    } else {
        let paths: Vec<PathBuf> = source_files.iter().map(|file| file.path.clone()).collect();
        crate::rules::module_graph::cfg_test_module_files(&paths)
    };
    let mut functions = Vec::new();
    let mut errors = Vec::new();
    let mut excluded_generated = 0;
    let mut cfg_builder = CfgIndexBuilder::default();

    for file in source_files {
        if !include_generated && !file.kind.is_locally_reportable() {
            excluded_generated += 1;
            continue;
        }
        if !include_tests && (is_test_source_path(&file.path) || test_only.contains(&file.path)) {
            continue;
        }
        match collect_function_tokens(&file.path, min_tokens, include_tests, &mut cfg_builder) {
            Ok(mut found) => functions.append(&mut found),
            Err(err) => errors.push(err),
        }
    }

    let cfg_index = cfg_builder.build();
    for func in &mut functions {
        let (start, end) = func.item_lines;
        func.cfg = cfg_index.condition_for_lines(&func.file, start, end);
    }

    let families = find_clone_families(&functions, mode, min_tokens);
    WorkspaceDuplication {
        families,
        errors,
        excluded_generated,
    }
}

fn collect_function_tokens(
    path: &Path,
    min_tokens: usize,
    include_tests: bool,
    cfg_builder: &mut CfgIndexBuilder,
) -> Result<Vec<FuncTokens>, DuplicationError> {
    let parsed = read_and_parse_source(
        path,
        |err| DuplicationError::Io(path.to_path_buf(), err),
        |err| DuplicationError::Parse(path.to_path_buf(), err),
    )?;
    let ast = &parsed.ast;
    let suppressed = Rc::from(suppressed_ranges(path, &parsed.source)?);
    let mut item_suppressions = item_suppression_lines(path, &parsed.source)?;
    let source: Rc<str> = Rc::from(parsed.source.as_str());
    cfg_builder.add_file(path, ast);

    let mut functions = Vec::new();
    walk_functions(ast, |site| {
        let item_suppressed = item_suppressions.remove(&site.span.start().line).is_some();
        if !include_tests && site.is_test_context {
            return;
        }
        let mut nested_functions = NestedFunctionRanges::default();
        nested_functions.visit_block(site.block);
        let mut tokens = Vec::new();
        flatten_tokens(
            site.block.to_token_stream(),
            &mut tokens,
            &nested_functions.ranges,
        );
        assign_semantic_text(&mut tokens);
        if tokens.len() < min_tokens {
            return;
        }
        functions.push(FuncTokens {
            qualified_name: site.qualified_name,
            file: path.to_path_buf(),
            source: Rc::clone(&source),
            tokens,
            suppressed: Rc::clone(&suppressed),
            item_suppressed,
            item_lines: (site.span.start().line, site.span.end().line),
            cfg: None,
        });
    });
    if let Some((&_, &directive_line)) = item_suppressions.iter().next() {
        return Err(DuplicationError::DanglingItemSuppression(
            path.to_path_buf(),
            directive_line,
        ));
    }
    Ok(functions)
}

/// `path` relative to the nearest directory with a `Cargo.toml`, or `path`
/// itself if there is none.
pub(crate) fn package_relative_path(path: &Path) -> &Path {
    path.ancestors()
        .skip(1)
        .find(|dir| dir.join("Cargo.toml").is_file())
        .and_then(|dir| path.strip_prefix(dir).ok())
        .unwrap_or(path)
}

/// Whether `path` lies under a `tests/` or `benches/` directory *of its own
/// package*. Only the part below the nearest `Cargo.toml` directory counts, so
/// a checkout that happens to live under `~/tests/` is not skipped wholesale.
pub(crate) fn is_test_source_path(path: &Path) -> bool {
    package_relative_path(path).components().any(|component| {
        matches!(component, std::path::Component::Normal(name) if name == "tests" || name == "benches")
    })
}

/// Whether the source text between two byte ranges is identical. A range that
/// is inverted or out of bounds (a doc comment's `#` and `[` tokens share
/// spans oddly) never matches instead of panicking.
fn same_source_gap(
    a: &str,
    a_range: std::ops::Range<usize>,
    b: &str,
    b_range: std::ops::Range<usize>,
) -> bool {
    match (a.get(a_range), b.get(b_range)) {
        (Some(left), Some(right)) => left == right,
        _ => false,
    }
}

/// Flattens a token stream into a linear sequence, unwrapping `{}`/`()`/`[]`
/// groups into explicit open/close tokens so windows can cross brace
/// boundaries. Invisible (`Delimiter::None`) groups are transparent.
///
/// A brace-delimited macro invocation whose top-level input starts with a
/// named field is omitted as declarative configuration rather than executable
/// duplicate code. This covers builder/DSL calls such as `candidate! { value:
/// ..., migration: ... }`; ordinary macro calls keep their existing token
/// treatment (including the documented semantic-mode limitation).
#[derive(Default)]
struct NestedFunctionRanges {
    ranges: Vec<std::ops::Range<usize>>,
}

impl<'ast> Visit<'ast> for NestedFunctionRanges {
    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.ranges.push(node.span().byte_range());
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        self.ranges.push(node.span().byte_range());
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if node.default.is_some() {
            self.ranges.push(node.span().byte_range());
        }
    }
}

fn flatten_tokens(
    stream: proc_macro2::TokenStream,
    out: &mut Vec<TokenUnit>,
    excluded_ranges: &[std::ops::Range<usize>],
) {
    let tokens: Vec<_> = stream.into_iter().collect();
    let mut index = 0;
    while index < tokens.len() {
        if named_macro_argument_count(&tokens, index).is_some() {
            index += 3;
            continue;
        }
        let tt = tokens[index].clone();
        index += 1;
        let token_range = tt.span().byte_range();
        if excluded_ranges
            .iter()
            .any(|excluded| excluded.start <= token_range.start && token_range.end <= excluded.end)
        {
            continue;
        }
        match tt {
            proc_macro2::TokenTree::Group(group) => match group.delimiter() {
                proc_macro2::Delimiter::None => {
                    flatten_tokens(group.stream(), out, excluded_ranges)
                }
                delimiter => {
                    let (open, close) = delimiter_chars(delimiter);
                    out.push(TokenUnit::new(group.span_open(), open.to_string()));
                    flatten_tokens(group.stream(), out, excluded_ranges);
                    out.push(TokenUnit::new(group.span_close(), close.to_string()));
                }
            },
            proc_macro2::TokenTree::Ident(ident) => {
                let mild_text = ident.to_string();
                let mut token = TokenUnit::new(ident.span(), mild_text.clone());
                if mild_text == "true" || mild_text == "false" {
                    token.weak_text = BOOL_LIT_PLACEHOLDER.to_string();
                    token.semantic_text = BOOL_LIT_PLACEHOLDER.to_string();
                } else {
                    token.is_ident = true;
                }
                out.push(token);
            }
            proc_macro2::TokenTree::Punct(punct) => {
                out.push(TokenUnit::new(punct.span(), punct.to_string()));
            }
            proc_macro2::TokenTree::Literal(lit) => {
                let mild_text = lit.to_string();
                let mut token = TokenUnit::new(lit.span(), mild_text);
                let kind = literal_kind(&lit);
                let placeholder = literal_placeholder(kind);
                token.weak_text = placeholder.to_string();
                token.semantic_text = placeholder.to_string();
                token.literal_kind = Some(kind);
                out.push(token);
            }
        }
    }
}

/// Returns the number of token trees in a simple `name! { field: value }`
/// invocation. These named brace inputs are declarative macro configuration,
/// not a source-level copy of the implementation the macro expands to.
fn named_macro_argument_count(tokens: &[proc_macro2::TokenTree], index: usize) -> Option<usize> {
    let [
        proc_macro2::TokenTree::Ident(_),
        proc_macro2::TokenTree::Punct(bang),
        proc_macro2::TokenTree::Group(group),
    ] = tokens.get(index..index + 3)?
    else {
        return None;
    };
    if bang.as_char() != '!' || group.delimiter() != proc_macro2::Delimiter::Brace {
        return None;
    }
    let mut input = group.stream().into_iter();
    matches!(
        (input.next(), input.next()),
        (
            Some(proc_macro2::TokenTree::Ident(_)),
            Some(proc_macro2::TokenTree::Punct(colon))
        ) if colon.as_char() == ':'
    )
    .then_some(3)
}

fn delimiter_chars(delimiter: proc_macro2::Delimiter) -> (&'static str, &'static str) {
    match delimiter {
        proc_macro2::Delimiter::Parenthesis => ("(", ")"),
        proc_macro2::Delimiter::Brace => ("{", "}"),
        proc_macro2::Delimiter::Bracket => ("[", "]"),
        proc_macro2::Delimiter::None => ("", ""),
    }
}

/// Placeholder for the `true`/`false` bool idents (see [`flatten_tokens`] —
/// these arrive as `TokenTree::Ident`, not `TokenTree::Literal`, so they
/// can't carry a [`LiteralKind`], but should still be treated as a literal
/// rather than sent through positional identifier numbering).
const BOOL_LIT_PLACEHOLDER: &str = "__BOOL_LIT__";

/// Classifies a raw literal token via `syn::Lit::new` (never produces
/// `Lit::Bool` — see [`BOOL_LIT_PLACEHOLDER`]).
fn literal_kind(lit: &proc_macro2::Literal) -> LiteralKind {
    match syn::Lit::new(lit.clone()) {
        syn::Lit::Str(_) => LiteralKind::Str,
        syn::Lit::ByteStr(_) => LiteralKind::ByteStr,
        syn::Lit::Byte(_) => LiteralKind::Byte,
        syn::Lit::Char(_) => LiteralKind::Char,
        syn::Lit::Int(_) => LiteralKind::Int,
        syn::Lit::Float(_) => LiteralKind::Float,
        _ => LiteralKind::Verbatim,
    }
}

/// Type-specific placeholder text for a literal, used by
/// [`DupeMode::Weak`]/[`DupeMode::Semantic`].
fn literal_placeholder(kind: LiteralKind) -> &'static str {
    match kind {
        LiteralKind::Str => "__STR_LIT__",
        LiteralKind::ByteStr => "__BYTESTR_LIT__",
        LiteralKind::Byte => "__BYTE_LIT__",
        LiteralKind::Char => "__CHAR_LIT__",
        LiteralKind::Int => "__INT_LIT__",
        LiteralKind::Float => "__FLOAT_LIT__",
        LiteralKind::Verbatim => "__LIT__",
    }
}

/// Short name for a [`LiteralKind`], used in a [`CloneMember`]'s
/// `normalized_literal_kinds` evidence.
fn literal_kind_name(kind: LiteralKind) -> &'static str {
    match kind {
        LiteralKind::Str => "str",
        LiteralKind::ByteStr => "bytestr",
        LiteralKind::Byte => "byte",
        LiteralKind::Char => "char",
        LiteralKind::Int => "int",
        LiteralKind::Float => "float",
        LiteralKind::Verbatim => "verbatim",
    }
}

/// Computes `semantic_text` for every ident token in one function's flattened
/// token stream (called once per function, right after [`flatten_tokens`]).
/// Literal tokens and the bool special case already have their
/// `semantic_text` set to the same placeholder as `weak_text` by
/// [`flatten_tokens`]; non-ident, non-literal tokens already have
/// `semantic_text == mild_text` from [`TokenUnit::new`] — operators and
/// delimiters are never normalized in any mode. This function only decides,
/// for each `is_ident` token, whether it looks like a bare local
/// variable/parameter (get a positional `__ID_n__` placeholder) or something
/// else — a call/macro name, a path segment, a field/method access target, a
/// keyword-like ident, or a probable type/const (`self`, `Self`, `crate`,
/// `super`, or an uppercase-first-letter ident) — which stays literal.
///
/// The heuristic looks only at neighboring tokens' `mild_text`, never
/// re-parses or consults the AST, so it can misclassify: a local closure
/// variable called as `callback(x)` is indistinguishable at the token level
/// from a real function call and is kept literal (under-normalization, a
/// safe failure direction — it can only cost recall, never cause a false
/// match). Likewise, struct-literal/pattern field names (`Foo { field: value
/// }`) look identical to a local variable at this layer, so `field` gets
/// normalized as if it were one — a bounded precision risk, consistent with
/// `Semantic` mode's `heuristic` evidence class.
///
/// Numbering is positional within the *whole function body*, assigned in
/// first-occurrence order while scanning left-to-right — not re-numbered
/// per matched window, since window boundaries aren't known yet at this
/// point in the pipeline. This means a duplicated inner block embedded at
/// different relative positions in two otherwise-different functions can
/// get different placeholder numbers for identifiers introduced before the
/// block starts, and fail to match even though the block itself is a
/// genuine renamed clone — `Semantic` mode's recall is effectively scoped to
/// near-whole-function clones, not the same sub-span granularity
/// `Strict`/`Mild` have.
/// Rust keywords (strict and reserved, 2018+). At the raw `TokenTree` layer
/// keywords and identifiers are indistinguishable — both are just
/// `TokenTree::Ident` — so without this list a keyword like `let`/`for`/`in`
/// would otherwise look like a normalizable local-variable candidate.
/// `self`/`Self`/`crate`/`super` are handled separately (see
/// [`assign_semantic_text`]); `true`/`false` never reach this check (see the
/// bool special case in [`flatten_tokens`]).
const RUST_KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "dyn", "else", "enum", "extern", "fn",
    "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref",
    "return", "static", "struct", "trait", "type", "unsafe", "use", "where", "while", "abstract",
    "become", "box", "do", "final", "macro", "override", "priv", "try", "typeof", "unsized",
    "virtual", "yield", "union",
];

fn is_rust_keyword(name: &str) -> bool {
    RUST_KEYWORDS.contains(&name)
}

fn assign_semantic_text(tokens: &mut [TokenUnit]) {
    let mut numbering: HashMap<String, usize> = HashMap::new();
    for index in 0..tokens.len() {
        if !tokens[index].is_ident {
            continue;
        }

        let next = tokens.get(index + 1).map(|t| t.mild_text.as_str());
        let next2 = tokens.get(index + 2).map(|t| t.mild_text.as_str());
        let prev = index
            .checked_sub(1)
            .and_then(|i| tokens.get(i))
            .map(|t| t.mild_text.as_str());
        let prev2 = index
            .checked_sub(2)
            .and_then(|i| tokens.get(i))
            .map(|t| t.mild_text.as_str());

        let name = tokens[index].mild_text.as_str();
        let keep_literal = next == Some("(")
            || next == Some("!")
            || (prev == Some(":") && prev2 == Some(":"))
            || (next == Some(":") && next2 == Some(":"))
            || prev == Some(".")
            || matches!(name, "self" | "Self" | "crate" | "super")
            || name.chars().next().is_some_and(char::is_uppercase)
            || is_rust_keyword(name);

        if keep_literal {
            continue;
        }

        let name = tokens[index].mild_text.clone();
        let next_n = numbering.len();
        let n = *numbering.entry(name.clone()).or_insert(next_n);
        let placeholder = format!("__ID_{n}__");
        tokens[index].semantic_text = placeholder.clone();
        tokens[index].semantic_identifier_mapping = Some((placeholder, name));
    }
}

/// Scans `source` for `// judge-dupe-off: <reason>` … `// judge-dupe-on`
/// ranges (by source line). A span that falls *fully* inside such a range is
/// excluded from detection later on; a span only partially overlapping one
/// is still reported, since it isn't wholly what the suppression justified.
/// An unterminated `judge-dupe-off` suppresses to the end of the file.
fn suppressed_ranges(path: &Path, source: &str) -> Result<Vec<(usize, usize)>, DuplicationError> {
    const OFF: &str = "// judge-dupe-off:";
    const ON: &str = "// judge-dupe-on";

    let mut ranges = Vec::new();
    let mut open: Option<usize> = None;
    for (index, line) in source.lines().enumerate() {
        let line_number = index + 1;
        if let Some(at) = line.find(OFF) {
            require_suppression_reason(path, line, at + OFF.len(), line_number)?;
            open.get_or_insert(line_number);
        } else if line.contains(ON)
            && let Some(start) = open.take()
        {
            ranges.push((start, line_number));
        }
    }
    if let Some(start) = open {
        ranges.push((start, usize::MAX));
    }
    Ok(ranges)
}

/// Validates that a `judge-dupe-off`/`judge-dupe-ignore` directive on `line`
/// carries a non-empty reason after its marker (ending at `marker_end`) —
/// both raw-text scanners below require one so a bare suppression can't
/// silently swallow future duplicates.
fn require_suppression_reason(
    path: &Path,
    line: &str,
    marker_end: usize,
    line_number: usize,
) -> Result<(), DuplicationError> {
    if line[marker_end..].trim().is_empty() {
        return Err(DuplicationError::MissingSuppressionReason(
            path.to_path_buf(),
            line_number,
        ));
    }
    Ok(())
}

/// Returns the function-start line targeted by every narrowly scoped
/// `judge-dupe-ignore` comment. The directive is deliberately line-adjacent:
/// it can suppress only the following function-like item, never an arbitrary
/// trailing source range. The caller rejects every target line that no walked
/// function consumes.
fn item_suppression_lines(
    path: &Path,
    source: &str,
) -> Result<HashMap<usize, usize>, DuplicationError> {
    // Keep the literal directive out of this source file: this module's own
    // raw-text scanner must not treat its parser implementation as a user
    // suppression.
    let ignore = ["// judge", "-dupe-ignore:"].concat();

    let mut targets = HashMap::new();
    for (index, line) in source.lines().enumerate() {
        let line_number = index + 1;
        let Some(at) = line.find(&ignore) else {
            continue;
        };
        require_suppression_reason(path, line, at + ignore.len(), line_number)?;
        targets.insert(line_number + 1, line_number);
    }
    Ok(targets)
}

/// Multiplier for the polynomial rolling hash (an odd 64-bit constant, the
/// FNV-64 prime); arithmetic wraps mod 2^64. Hash equality is only a bucket
/// key — exact equality is always re-verified via [`Fingerprints::spans_equal`],
/// so collisions cost time, never correctness.
const FINGERPRINT_BASE: u64 = 0x0000_0100_0000_01b3;

/// Per-function fingerprint data: the replacement for the old per-window
/// digest `String`s. Building it costs O(tokens) (or O(source bytes) for
/// [`DupeMode::Strict`]) per function, after which any window's fingerprint
/// is an O(1) prefix-hash difference.
struct FuncFingerprint {
    /// Interned id per token for the run's mode. Empty for
    /// [`DupeMode::Strict`], which fingerprints the raw source bytes instead
    /// (a strict match includes inter-token whitespace and comments, so
    /// per-token ids can't represent it).
    ids: Vec<u64>,
    /// `prefix[i]` = polynomial hash of the first `i` units, where a unit is
    /// a token id (`Mild`/`Weak`/`Semantic`) or a byte of the function's
    /// source slice (`Strict`).
    prefix: Vec<u64>,
    /// [`DupeMode::Strict`] only: byte offset of the function's first token
    /// in `source`, the origin of `prefix`'s byte indexing.
    byte_base: usize,
}

struct Fingerprints {
    per_func: Vec<FuncFingerprint>,
    /// `pow[k]` = [`FINGERPRINT_BASE`]^k (wrapping), sized to the longest
    /// unit sequence of any function.
    pow: Vec<u64>,
}

/// Interns each token's mode-normalized text into an integer id (shared
/// across all functions, so equal texts get equal ids workspace-wide) and
/// precomputes per-function prefix hashes over the id sequence. `Strict`
/// instead prefix-hashes the raw bytes of each function's source slice, so a
/// window fingerprint covers inter-token whitespace/comments exactly like
/// the old raw-source digest did.
fn build_fingerprints(functions: &[FuncTokens], mode: DupeMode) -> Fingerprints {
    fn prefix_hashes(units: impl Iterator<Item = u64>, capacity: usize) -> Vec<u64> {
        let mut prefix = Vec::with_capacity(capacity + 1);
        let mut hash = 0u64;
        prefix.push(hash);
        for unit in units {
            hash = hash.wrapping_mul(FINGERPRINT_BASE).wrapping_add(unit);
            prefix.push(hash);
        }
        prefix
    }

    let mut interner: HashMap<String, u64> = HashMap::new();
    let mut per_func = Vec::with_capacity(functions.len());
    for func in functions {
        let fingerprint = if mode == DupeMode::Strict {
            let byte_base = func.tokens[0].byte_start;
            let byte_end = func.tokens[func.tokens.len() - 1].byte_end;
            let bytes = func.source[byte_base..byte_end].as_bytes();
            FuncFingerprint {
                ids: Vec::new(),
                prefix: prefix_hashes(bytes.iter().map(|&b| u64::from(b) + 1), bytes.len()),
                byte_base,
            }
        } else {
            let mut ids = Vec::with_capacity(func.tokens.len());
            for token in &func.tokens {
                let text = match mode {
                    DupeMode::Strict => unreachable!(),
                    DupeMode::Mild => &token.mild_text,
                    DupeMode::Weak => &token.weak_text,
                    DupeMode::Semantic => &token.semantic_text,
                };
                let id = match interner.get(text.as_str()) {
                    Some(&id) => id,
                    None => {
                        let id = interner.len() as u64 + 1;
                        interner.insert(text.clone(), id);
                        id
                    }
                };
                ids.push(id);
            }
            let prefix = prefix_hashes(ids.iter().copied(), ids.len());
            FuncFingerprint {
                ids,
                prefix,
                byte_base: 0,
            }
        };
        per_func.push(fingerprint);
    }

    let max_units = per_func
        .iter()
        .map(|fingerprint| fingerprint.prefix.len())
        .max()
        .unwrap_or(1);
    let mut pow = Vec::with_capacity(max_units);
    pow.push(1u64);
    for k in 1..max_units {
        pow.push(pow[k - 1].wrapping_mul(FINGERPRINT_BASE));
    }
    Fingerprints { per_func, pow }
}

impl Fingerprints {
    /// O(1) rolling-hash fingerprint of the token window `[start, end)` of
    /// function `func`. Equal window contents (per `mode`'s equality — raw
    /// source bytes for `Strict`, normalized token texts otherwise) always
    /// fingerprint equal; the converse is enforced by [`Self::spans_equal`].
    fn window_hash(
        &self,
        functions: &[FuncTokens],
        mode: DupeMode,
        func: usize,
        start: usize,
        end: usize,
    ) -> u64 {
        let fingerprint = &self.per_func[func];
        let (from, to) = match mode {
            DupeMode::Strict => {
                let tokens = &functions[func].tokens;
                (
                    tokens[start].byte_start - fingerprint.byte_base,
                    tokens[end - 1].byte_end - fingerprint.byte_base,
                )
            }
            DupeMode::Mild | DupeMode::Weak | DupeMode::Semantic => (start, end),
        };
        fingerprint.prefix[to]
            .wrapping_sub(fingerprint.prefix[from].wrapping_mul(self.pow[to - from]))
    }

    /// Exact equality of two token spans under `mode` — the verification
    /// step behind every fingerprint bucket hit, which is what keeps hash
    /// collisions harmless. A raw slice comparison, no allocation.
    #[allow(clippy::too_many_arguments)]
    fn spans_equal(
        &self,
        functions: &[FuncTokens],
        mode: DupeMode,
        func_a: usize,
        start_a: usize,
        end_a: usize,
        func_b: usize,
        start_b: usize,
        end_b: usize,
    ) -> bool {
        match mode {
            DupeMode::Strict => {
                let a = &functions[func_a];
                let b = &functions[func_b];
                a.source[a.tokens[start_a].byte_start..a.tokens[end_a - 1].byte_end]
                    == b.source[b.tokens[start_b].byte_start..b.tokens[end_b - 1].byte_end]
            }
            DupeMode::Mild | DupeMode::Weak | DupeMode::Semantic => {
                end_a - start_a == end_b - start_b
                    && self.per_func[func_a].ids[start_a..end_a]
                        == self.per_func[func_b].ids[start_b..end_b]
            }
        }
    }
}

/// Finds every maximal duplicated span between different functions in
/// `functions` and groups spans with identical content into clone families.
fn find_clone_families(
    functions: &[FuncTokens],
    mode: DupeMode,
    min_tokens: usize,
) -> Vec<CloneFamily> {
    let fingerprints = build_fingerprints(functions, mode);

    let mut seeds: HashMap<u64, Vec<(usize, usize)>> = HashMap::new();
    for (func_index, func) in functions.iter().enumerate() {
        let n = func.tokens.len();
        if n < min_tokens {
            continue;
        }
        for start in 0..=(n - min_tokens) {
            let hash =
                fingerprints.window_hash(functions, mode, func_index, start, start + min_tokens);
            seeds.entry(hash).or_default().push((func_index, start));
        }
    }

    let mut exclusive_pairs: HashMap<(usize, usize), bool> = HashMap::new();
    let mut matches: HashSet<(usize, usize, usize, usize, usize, usize)> = HashSet::new();
    for occurrences in seeds.values() {
        if occurrences.len() < 2 {
            continue;
        }
        for i in 0..occurrences.len() {
            let (func_a, start_a) = occurrences[i];
            for &(func_b, start_b) in &occurrences[i + 1..] {
                if func_a == func_b
                    || *exclusive_pairs
                        .entry((func_a.min(func_b), func_a.max(func_b)))
                        .or_insert_with(|| {
                            cfgs_exclusive(&functions[func_a].cfg, &functions[func_b].cfg)
                        })
                {
                    continue;
                }
                // Leftmost-seed filter: if this pair extends one token
                // backward, then the windows one to the left are also equal
                // (drop the last token from the equal windows, prepend the
                // matching predecessor), land in the same bucket, and extend
                // to the identical maximal span — so this pair is redundant.
                // On a hash-collision pair the skip is also safe: it would
                // have produced nothing anyway. This turns repetitive code
                // from O(pairs × span) extension work into one extension per
                // alignment.
                if start_a > 0
                    && start_b > 0
                    && backward_step_matches(
                        &functions[func_a],
                        &functions[func_b],
                        start_a,
                        start_b,
                        0,
                        mode,
                    )
                {
                    continue;
                }
                // Buckets are keyed by rolling hash, so verify the windows
                // really match before extending.
                if !fingerprints.spans_equal(
                    functions,
                    mode,
                    func_a,
                    start_a,
                    start_a + min_tokens,
                    func_b,
                    start_b,
                    start_b + min_tokens,
                ) {
                    continue;
                }
                let (sa, ea, sb, eb) = extend_match(
                    functions, func_a, start_a, func_b, start_b, min_tokens, mode,
                );
                matches.insert((func_a, sa, ea, func_b, sb, eb));
            }
        }
    }

    // Hash order differs between runs; everything below, including the order
    // of equally sized families, follows the order of `matches`.
    let mut matches: Vec<_> = matches.into_iter().collect();
    matches.sort_unstable();

    // Group maximal spans with identical content: bucket by (fingerprint,
    // token length), then verify candidates exactly against each group's
    // representative span — same content-equality grouping as the old
    // digest-string keying, without materializing the span text.
    let mut group_members: Vec<Vec<CloneMember>> = Vec::new();
    let mut group_reps: Vec<(usize, usize, usize)> = Vec::new();
    let mut group_index: HashMap<(u64, usize), Vec<usize>> = HashMap::new();
    for (func_a, sa, ea, func_b, sb, eb) in matches {
        let a = &functions[func_a];
        let b = &functions[func_b];
        if is_suppressed(a, sa, ea) || is_suppressed(b, sb, eb) {
            continue;
        }
        let hash = fingerprints.window_hash(functions, mode, func_a, sa, ea);
        let candidates = group_index.entry((hash, ea - sa)).or_default();
        let group = candidates
            .iter()
            .copied()
            .find(|&group| {
                let (rep_func, rep_start, rep_end) = group_reps[group];
                fingerprints.spans_equal(
                    functions, mode, rep_func, rep_start, rep_end, func_a, sa, ea,
                )
            })
            .unwrap_or_else(|| {
                let group = group_members.len();
                group_members.push(Vec::new());
                group_reps.push((func_a, sa, ea));
                candidates.push(group);
                group
            });
        let members = &mut group_members[group];
        push_unique(members, member_from(a, sa, ea, mode));
        push_unique(members, member_from(b, sb, eb, mode));
    }

    let mut families: Vec<CloneFamily> = group_members
        .into_iter()
        .filter(|members| members.len() > 1)
        .map(|mut members| {
            members.sort_by(|x, y| x.file.cmp(&y.file).then(x.start_line.cmp(&y.start_line)));
            CloneFamily { members }
        })
        .collect();

    dedupe_contained_spans(&mut families);
    families.retain(|family| family.members.len() > 1);
    families.sort_by_key(|family| std::cmp::Reverse(family.members.len()));
    families
}

/// Whether two functions can never be compiled into the same build, so a
/// shared span between them is not a duplicate (see [`crate::cfg`]).
fn cfgs_exclusive(a: &Option<CfgExpr>, b: &Option<CfgExpr>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => mutually_exclusive(a, b),
        _ => false,
    }
}

/// Extends a `min_tokens`-long seed match at `(func_a, start_a)` /
/// `(func_b, start_b)` as far as possible in both directions, returning the
/// maximal `(start_a, end_a, start_b, end_b)` span (end exclusive).
fn extend_match(
    functions: &[FuncTokens],
    func_a: usize,
    start_a: usize,
    func_b: usize,
    start_b: usize,
    seed_len: usize,
    mode: DupeMode,
) -> (usize, usize, usize, usize) {
    let a = &functions[func_a];
    let b = &functions[func_b];

    let mut back = 0;
    while start_a > back
        && start_b > back
        && backward_step_matches(a, b, start_a, start_b, back, mode)
    {
        back += 1;
    }

    let mut fwd = seed_len;
    while start_a + fwd < a.tokens.len()
        && start_b + fwd < b.tokens.len()
        && forward_step_matches(a, b, start_a, start_b, fwd, mode)
    {
        fwd += 1;
    }

    (start_a - back, start_a + fwd, start_b - back, start_b + fwd)
}

/// Whether the token at `start + fwd` — together with everything between it
/// and the previously last-included token — still matches on both sides.
fn forward_step_matches(
    a: &FuncTokens,
    b: &FuncTokens,
    start_a: usize,
    start_b: usize,
    fwd: usize,
    mode: DupeMode,
) -> bool {
    match mode {
        DupeMode::Strict => {
            let prev_a = a.tokens[start_a + fwd - 1].byte_end;
            let prev_b = b.tokens[start_b + fwd - 1].byte_end;
            let next_a = a.tokens[start_a + fwd].byte_end;
            let next_b = b.tokens[start_b + fwd].byte_end;
            same_source_gap(&a.source, prev_a..next_a, &b.source, prev_b..next_b)
        }
        DupeMode::Mild => a.tokens[start_a + fwd].mild_text == b.tokens[start_b + fwd].mild_text,
        DupeMode::Weak => a.tokens[start_a + fwd].weak_text == b.tokens[start_b + fwd].weak_text,
        DupeMode::Semantic => {
            a.tokens[start_a + fwd].semantic_text == b.tokens[start_b + fwd].semantic_text
        }
    }
}

/// Mirror of [`forward_step_matches`] for extending backward: whether the
/// token at `start - back - 1`, plus the gap up to the window's previous
/// first token, still matches on both sides.
fn backward_step_matches(
    a: &FuncTokens,
    b: &FuncTokens,
    start_a: usize,
    start_b: usize,
    back: usize,
    mode: DupeMode,
) -> bool {
    match mode {
        DupeMode::Strict => {
            let new_a = a.tokens[start_a - back - 1].byte_start;
            let new_b = b.tokens[start_b - back - 1].byte_start;
            let old_a = a.tokens[start_a - back].byte_start;
            let old_b = b.tokens[start_b - back].byte_start;
            same_source_gap(&a.source, new_a..old_a, &b.source, new_b..old_b)
        }
        DupeMode::Mild => {
            a.tokens[start_a - back - 1].mild_text == b.tokens[start_b - back - 1].mild_text
        }
        DupeMode::Weak => {
            a.tokens[start_a - back - 1].weak_text == b.tokens[start_b - back - 1].weak_text
        }
        DupeMode::Semantic => {
            a.tokens[start_a - back - 1].semantic_text == b.tokens[start_b - back - 1].semantic_text
        }
    }
}

fn is_suppressed(func: &FuncTokens, start: usize, end: usize) -> bool {
    if func.item_suppressed {
        return true;
    }
    let start_line = func.tokens[start].start_line;
    let end_line = func.tokens[end - 1].end_line;
    func.suppressed
        .iter()
        .any(|&(off, on)| off <= start_line && end_line <= on)
}

fn member_from(func: &FuncTokens, start: usize, end: usize, mode: DupeMode) -> CloneMember {
    let mut identifier_mapping = Vec::new();
    let mut normalized_literal_kinds = Vec::new();
    // Only `Weak`/`Semantic` actually normalize literals/identifiers — leave
    // this evidence empty for `Strict`/`Mild`, even though the underlying
    // per-token data is always computed (see `flatten_tokens`/
    // `assign_semantic_text`).
    if matches!(mode, DupeMode::Weak | DupeMode::Semantic) {
        for token in &func.tokens[start..end] {
            if let Some(kind) = token.literal_kind {
                let name = literal_kind_name(kind).to_string();
                if !normalized_literal_kinds.contains(&name) {
                    normalized_literal_kinds.push(name);
                }
            }
        }
    }
    if mode == DupeMode::Semantic {
        for token in &func.tokens[start..end] {
            if let Some(mapping) = &token.semantic_identifier_mapping
                && !identifier_mapping.contains(mapping)
            {
                identifier_mapping.push(mapping.clone());
            }
        }
    }
    CloneMember {
        qualified_name: func.qualified_name.clone(),
        file: func.file.clone(),
        start_line: func.tokens[start].start_line,
        end_line: func.tokens[end - 1].end_line,
        start_token: start,
        end_token: end - 1,
        token_count: end - start,
        mode,
        identifier_mapping,
        normalized_literal_kinds,
        cfg: func.cfg.clone(),
    }
}

fn push_unique(members: &mut Vec<CloneMember>, member: CloneMember) {
    let already_present = members.iter().any(|existing| {
        existing.file == member.file
            && existing.qualified_name == member.qualified_name
            && existing.cfg == member.cfg
            && existing.start_line == member.start_line
            && existing.start_token == member.start_token
            && existing.end_token == member.end_token
    });
    if !already_present {
        members.push(member);
    }
}

/// Drops family members whose span is fully contained in a larger reported
/// span for the same function — e.g. a short match against one partner that
/// happens to be a strict subset of a longer match found against another
/// partner. Only the maximal span is worth reporting; families that shrink
/// to a single member afterward are removed by the caller.
fn dedupe_contained_spans(families: &mut [CloneFamily]) {
    let mut locations = Vec::new();
    for (family_index, family) in families.iter().enumerate() {
        for (member_index, member) in family.members.iter().enumerate() {
            locations.push((
                family_index,
                member_index,
                member.file.clone(),
                member.qualified_name.clone(),
                &member.cfg,
                member.start_token..=member.end_token,
                member.start_line..=member.end_line,
            ));
        }
    }

    let mut drop: HashSet<(usize, usize)> = HashSet::new();
    for (fi_a, mi_a, file_a, name_a, cfg_a, tokens_a, lines_a) in &locations {
        for (fi_b, mi_b, file_b, name_b, cfg_b, tokens_b, lines_b) in &locations {
            if (fi_a, mi_a) == (fi_b, mi_b)
                || file_a != file_b
                || name_a != name_b
                || cfg_a != cfg_b
            {
                continue;
            }
            // The lines tell same-named functions of one file apart.
            let contained = |inner: &RangeInclusive<usize>, outer: &RangeInclusive<usize>| {
                outer.contains(inner.start()) && outer.contains(inner.end())
            };
            if contained(tokens_a, tokens_b) && contained(lines_a, lines_b) {
                drop.insert((*fi_a, *mi_a));
            }
        }
    }

    for (family_index, family) in families.iter_mut().enumerate() {
        let mut member_index = 0;
        family.members.retain(|_| {
            let keep = !drop.contains(&(family_index, member_index));
            member_index += 1;
            keep
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::SourceKind;
    use crate::test_util::TempDir;

    fn authored(paths: impl IntoIterator<Item = PathBuf>) -> Vec<SourceFile> {
        paths
            .into_iter()
            .map(|path| SourceFile {
                path,
                kind: SourceKind::Authored,
            })
            .collect()
    }

    fn write_duplicate_fixtures(dir: &TempDir) -> (PathBuf, PathBuf) {
        let file_a = dir.join("a.rs");
        let file_b = dir.join("b.rs");
        std::fs::write(
            &file_a,
            r#"
fn dup_one(x: i32) -> i32 {
    let mut total = 0;
    for i in 0..x {
        total += i;
    }
    total
}

fn unique_one() -> i32 {
    let mut total = 0;
    for i in 0..3 {
        total += i * 2;
    }
    total
}
"#,
        )
        .unwrap();
        std::fs::write(
            &file_b,
            r#"
fn dup_two(x: i32) -> i32 {
    // reformatted duplicate of dup_one
    let mut total = 0;
    for i in 0..x {
        total += i;
    }
    total
}
"#,
        )
        .unwrap();
        (file_a, file_b)
    }

    #[test]
    fn mild_mode_ignores_whitespace_and_comments() {
        let dir = TempDir::new("dup-mild");
        let (file_a, file_b) = write_duplicate_fixtures(&dir);

        let files = authored([file_a, file_b]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);

        assert_eq!(report.families.len(), 1);
        let members = &report.families[0].members;
        let names: Vec<_> = members.iter().map(|m| m.qualified_name.as_str()).collect();
        assert_eq!(names, ["dup_one", "dup_two"]);
    }

    #[test]
    fn refactoring_summary_is_compact_and_workspace_relative() {
        let dir = TempDir::new("dup-summary");
        let (file_a, file_b) = write_duplicate_fixtures(&dir);
        let files = authored([file_a, file_b]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);

        let summary = report.refactoring_summary(&dir, 5);

        assert_eq!(summary.schema_version, 1);
        assert_eq!(summary.clone_families, 1);
        assert_eq!(summary.clone_members, 2);
        assert_eq!(summary.top_families.len(), 1);
        assert_eq!(summary.top_families[0].rank, 1);
        assert_eq!(
            summary.top_families[0].files,
            vec![PathBuf::from("a.rs"), PathBuf::from("b.rs")]
        );
        assert_eq!(
            summary.top_families[0].representative_items,
            vec!["dup_one", "dup_two"]
        );
    }

    #[test]
    fn test_only_functions_are_excluded_unless_requested() {
        let dir = TempDir::new("dup-test-context");
        let file = dir.join("lib.rs");
        std::fs::write(
            &file,
            r#"
fn production() {}

#[cfg(test)]
mod tests {
    fn first() {
        let mut total = 0;
        for value in 0..10 { total += value; }
        if total > 0 { total -= 1; }
        let _ = total;
    }

    fn second() {
        let mut total = 0;
        for value in 0..10 { total += value; }
        if total > 0 { total -= 1; }
        let _ = total;
    }
}
"#,
        )
        .unwrap();

        let files = authored([file]);
        let excluded = analyze_workspace_with_options(
            files.iter(),
            DupeMode::Mild,
            DEFAULT_MIN_TOKENS,
            false,
            false,
        );
        let included = analyze_workspace_with_options(
            files.iter(),
            DupeMode::Mild,
            DEFAULT_MIN_TOKENS,
            false,
            true,
        );

        assert!(excluded.families.is_empty());
        assert_eq!(included.families.len(), 1);
    }

    /// Regression: a doc comment inside a duplicated body gives proc-macro2
    /// inverted byte ranges for its `#`/`[` tokens; strict mode used to panic
    /// slicing the gap between them.
    #[test]
    fn strict_mode_does_not_panic_on_doc_comments_inside_bodies() {
        let dir = TempDir::new("dup-strict-doc-comment");
        let body = "    let mut total = 0;\n    for x in v.iter() {\n        if *x > 3 { total += x * 2; } else { total += x + 1; }\n    }\n    /// note\n    let y = total + 1;\n    y\n";
        let file_a = dir.join("a.rs");
        let file_b = dir.join("b.rs");
        std::fs::write(&file_a, format!("fn one(v: &[u32]) -> u32 {{\n{body}}}\n")).unwrap();
        std::fs::write(&file_b, format!("fn two(v: &[u32]) -> u32 {{\n{body}}}\n")).unwrap();

        let files = authored([file_a, file_b]);
        let report = analyze_workspace(files.iter(), DupeMode::Strict, DEFAULT_MIN_TOKENS, false);

        assert_eq!(report.families.len(), 1);
    }

    /// Regression: only `tests/`/`benches/` below the package's own
    /// `Cargo.toml` count, not an enclosing checkout directory.
    #[test]
    fn test_path_check_ignores_directories_above_the_package() {
        let dir = TempDir::new("dup-test-path");
        std::fs::create_dir_all(dir.join("tests/proj/src")).unwrap();
        std::fs::create_dir_all(dir.join("tests/proj/tests")).unwrap();
        std::fs::write(dir.join("tests/proj/Cargo.toml"), "[package]\n").unwrap();

        assert!(!is_test_source_path(&dir.join("tests/proj/src/lib.rs")));
        assert!(is_test_source_path(&dir.join("tests/proj/tests/it.rs")));
    }

    #[test]
    fn strict_mode_requires_byte_identical_spans() {
        let dir = TempDir::new("dup-strict");
        let (file_a, file_b) = write_duplicate_fixtures(&dir);

        let files = authored([file_a, file_b]);
        let report = analyze_workspace(files.iter(), DupeMode::Strict, DEFAULT_MIN_TOKENS, false);

        // The extra comment in dup_two breaks byte-identity for the whole
        // body, but strict mode should still find the exact matching tail
        // (the `for` loop and final `total`) as a shorter span.
        assert_eq!(report.families.len(), 1);
        let members = &report.families[0].members;
        let names: Vec<_> = members.iter().map(|m| m.qualified_name.as_str()).collect();
        assert_eq!(names, ["dup_one", "dup_two"]);
        for member in members {
            assert!(member.token_count < DEFAULT_MIN_TOKENS + 5);
        }
    }

    #[test]
    fn spans_shorter_than_the_minimum_are_excluded() {
        let dir = TempDir::new("dup-too-short");
        let file = dir.join("short.rs");
        std::fs::write(
            &file,
            "fn short_one() -> i32 { 1 }\nfn short_two() -> i32 { 1 }\n",
        )
        .unwrap();

        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);

        assert!(report.families.is_empty());
    }

    #[test]
    fn analyze_workspace_reports_parse_errors() {
        let dir = TempDir::new("dup-parse-error");
        let file = dir.join("broken.rs");
        std::fs::write(&file, "fn broken( {").unwrap();

        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);

        assert_eq!(report.errors.len(), 1);
    }

    #[test]
    fn finds_a_duplicated_span_nested_inside_a_larger_unique_function() {
        let dir = TempDir::new("dup-nested-span");
        let file = dir.join("nested.rs");
        std::fs::write(
            &file,
            r#"
fn contains_dup_block(n: i32) -> i32 {
    let a = 1;
    let b = 2;
    let mut total = 0;
    for i in 0..n {
        total += i;
    }

    let c = a + b;
    c + total
}

fn other_contains_dup_block(n: i32) -> i32 {
    let unrelated = 7;
    let mut total = 0;
    for i in 0..n {
        total += i;
    }
    unrelated * total
}
"#,
        )
        .unwrap();

        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, 10, false);

        assert_eq!(report.families.len(), 1);
        let members = &report.families[0].members;
        assert_eq!(members.len(), 2);
        let names: Vec<_> = members.iter().map(|m| m.qualified_name.as_str()).collect();
        assert_eq!(names, ["contains_dup_block", "other_contains_dup_block"]);

        // The matched span is the inner loop block, not the whole body: it
        // must start after the preceding, non-matching statements.
        let contains = members
            .iter()
            .find(|m| m.qualified_name == "contains_dup_block")
            .unwrap();
        assert!(contains.start_token > 0);
    }

    #[test]
    fn nested_function_is_not_reported_as_a_duplicate_of_its_parent() {
        let dir = TempDir::new("dup-nested-function");
        let file = dir.join("nested.rs");
        std::fs::write(
            &file,
            r#"
fn outer() {
    fn inner() {
        let mut total = 0;
        total += 1;
        total += 2;
        total += 3;
        total += 4;
        println!("{total}");
    }
    inner();
}
"#,
        )
        .unwrap();

        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, 8, false);

        assert!(report.families.is_empty());
    }

    #[test]
    fn contained_spans_are_deduped_to_the_maximal_match() {
        let dir = TempDir::new("dup-contained-span");
        let file = dir.join("contained.rs");
        std::fs::write(
            &file,
            r#"
fn fn_big(x: i32) -> i32 {
    let mut total = 0;
    total += x;
    total += x * 2;
    total
}

fn fn_partner_one(x: i32) -> i32 {
    let mut total = 0;
    total += x;
    total += x * 2;
    total
}

fn fn_partner_two(x: i32) -> i32 {
    let mut total = 0;
    total += x;
}
"#,
        )
        .unwrap();

        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, 10, false);

        // fn_big/fn_partner_two would otherwise form their own family over
        // the shared prefix — but that span is fully contained in the
        // larger fn_big/fn_partner_one match, so it must be dropped.
        assert_eq!(report.families.len(), 1);
        let members = &report.families[0].members;
        let names: Vec<_> = members.iter().map(|m| m.qualified_name.as_str()).collect();
        assert_eq!(names, ["fn_big", "fn_partner_one"]);
    }

    #[test]
    fn judge_dupe_off_suppresses_a_fully_contained_span() {
        let dir = TempDir::new("dup-suppressed");
        let file_a = dir.join("a.rs");
        let file_b = dir.join("b.rs");
        std::fs::write(
            &file_a,
            r#"
// judge-dupe-off: intentional protocol table duplication
fn dup_one(x: i32) -> i32 {
    let mut total = 0;
    for i in 0..x {
        total += i;
    }
    total
}
// judge-dupe-on
"#,
        )
        .unwrap();
        std::fs::write(
            &file_b,
            r#"
fn dup_two(x: i32) -> i32 {
    let mut total = 0;
    for i in 0..x {
        total += i;
    }
    total
}
"#,
        )
        .unwrap();

        let files = authored([file_a, file_b]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);

        assert!(report.families.is_empty());
    }

    #[test]
    fn judge_dupe_off_without_a_reason_is_a_hard_error() {
        let dir = TempDir::new("dup-missing-reason");
        let file = dir.join("bad_suppression.rs");
        // Keep the intentionally malformed directive out of this source
        // file's own text: the fixture must exercise the parser, while a
        // self-analysis of judge must not mistake a test input for a live
        // suppression directive.
        let missing_reason_marker = ["// judge", "-dupe-off:"].concat();
        std::fs::write(
            &file,
            (r#"
fn dup_one(x: i32) -> i32 {
    MISSING_REASON_MARKER
    let mut total = 0;
    for i in 0..x {
        total += i;
    }
    total
    // judge-dupe-on
}
"#)
            .replace("MISSING_REASON_MARKER", &missing_reason_marker),
        )
        .unwrap();

        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);

        assert_eq!(report.errors.len(), 1);
        match &report.errors[0] {
            DuplicationError::MissingSuppressionReason(_, line) => assert_eq!(*line, 3),
            other => panic!("expected a missing-reason error, got {other:?}"),
        }
    }

    #[test]
    fn judge_dupe_ignore_suppresses_only_the_immediately_following_function() {
        let dir = TempDir::new("dup-item-suppressed");
        let file_a = dir.join("a.rs");
        let file_b = dir.join("b.rs");
        // Build the directive dynamically so judge's own raw-text scanner
        // does not mistake this fixture for a live suppression.
        let item_suppression_marker =
            ["// judge", "-dupe-ignore: required external protocol shape"].concat();
        std::fs::write(
            &file_a,
            r#"
ITEM_SUPPRESSION_MARKER
fn protocol_one(x: i32) -> i32 {
    let mut total = 0;
    for i in 0..x {
        total += i;
    }
    total
}
"#
            .replace("ITEM_SUPPRESSION_MARKER", &item_suppression_marker),
        )
        .unwrap();
        std::fs::write(
            &file_b,
            r#"
fn protocol_two(x: i32) -> i32 {
    let mut total = 0;
    for i in 0..x {
        total += i;
    }
    total
}
"#,
        )
        .unwrap();

        let files = authored([file_a, file_b]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);

        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(report.families.is_empty());
    }

    #[test]
    fn judge_dupe_ignore_without_a_reason_is_a_hard_error() {
        let dir = TempDir::new("dup-item-missing-reason");
        let file = dir.join("bad_item_suppression.rs");
        let missing_reason_marker = ["// judge", "-dupe-ignore:"].concat();
        std::fs::write(
            &file,
            (r#"
MISSING_REASON_MARKER
fn dup_one() {}
"#)
            .replace("MISSING_REASON_MARKER", &missing_reason_marker),
        )
        .unwrap();

        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);

        assert!(matches!(
            report.errors.as_slice(),
            [DuplicationError::MissingSuppressionReason(_, 2)]
        ));
    }

    #[test]
    fn judge_dupe_ignore_requires_an_immediately_following_function() {
        let dir = TempDir::new("dup-item-dangling");
        let file = dir.join("dangling_item_suppression.rs");
        let item_suppression_marker = ["// judge", "-dupe-ignore: protocol shape"].concat();
        std::fs::write(
            &file,
            r#"
ITEM_SUPPRESSION_MARKER

fn dup_one() {}
"#
            .replace("ITEM_SUPPRESSION_MARKER", &item_suppression_marker),
        )
        .unwrap();

        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);

        assert!(matches!(
            report.errors.as_slice(),
            [DuplicationError::DanglingItemSuppression(_, 2)]
        ));
    }

    #[test]
    fn judge_dupe_ignore_before_a_test_function_is_valid_when_tests_are_excluded() {
        let dir = TempDir::new("dup-item-test-suppression");
        let file = dir.join("test_suppression.rs");
        let item_suppression_marker = ["// judge", "-dupe-ignore: fixture protocol shape"].concat();
        std::fs::write(
            &file,
            r#"
#[cfg(test)]
mod tests {
    ITEM_SUPPRESSION_MARKER
    fn fixture_helper() {}
}
"#
            .replace("ITEM_SUPPRESSION_MARKER", &item_suppression_marker),
        )
        .unwrap();

        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);

        assert!(report.errors.is_empty(), "{:?}", report.errors);
    }

    #[test]
    fn families_of_equal_size_keep_a_stable_order() {
        let dir = TempDir::new("dup-order");
        let file = dir.join("pairs.rs");
        let source: String = (0..6)
            .map(|pair| {
                let body = format!(
                    "(v: &[i32]) -> i32 {{ let mut t = {pair}; for i in v {{ if *i > {pair} {{ t += *i; }} }} t * {pair} + 1 }}\n"
                );
                format!("fn a{pair}{body}fn b{pair}{body}")
            })
            .collect();
        std::fs::write(&file, source).unwrap();
        let files = authored([file]);
        let names = || -> Vec<String> {
            analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false)
                .families
                .iter()
                .map(|family| family.members[0].qualified_name.clone())
                .collect()
        };

        let first = names();
        assert_eq!(first.len(), 6);
        for _ in 0..5 {
            assert_eq!(names(), first);
        }
    }

    #[test]
    fn to_findings_emits_one_warn_finding_per_member() {
        let dir = TempDir::new("dup-findings");
        let (file_a, file_b) = write_duplicate_fixtures(&dir);

        let files = authored([file_a, file_b]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);
        let findings = report.to_findings();

        assert_eq!(findings.len(), 2);
        for finding in &findings {
            assert_eq!(finding.rule, DUPLICATE_RULE);
            assert_eq!(finding.severity, Severity::Warn);
            assert_eq!(finding.origin, Origin::Code);
        }
        let ids: HashSet<_> = findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids.len(), 2, "each member must get a distinct id");
    }

    /// The registry's curated `example.before` for this rule (see
    /// `rule_registry::RULE_REGISTRY`) must itself still trigger the rule —
    /// this is what keeps a landing-page-facing example from silently
    /// drifting away from what judge actually flags. A clone family has (at
    /// least) two members, so — same as
    /// `to_findings_emits_one_warn_finding_per_member` above — the expected
    /// finding count is 2, not 1.
    #[test]
    fn duplicate_code_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(DUPLICATE_RULE)
            .expect("duplicate-code has a registry entry")
            .example
            .expect("duplicate-code has a curated example")
            .before;
        let dir = TempDir::new("dup-registry-example");
        let file = dir.join("shipping.rs");
        std::fs::write(&file, example).unwrap();

        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);
        let findings = report.to_findings();

        assert_eq!(
            findings.iter().filter(|f| f.rule == DUPLICATE_RULE).count(),
            2
        );
    }

    #[test]
    fn generated_files_are_excluded_unless_included() {
        let dir = TempDir::new("dup-generated");
        let (file_a, file_b) = write_duplicate_fixtures(&dir);

        let files = [
            SourceFile {
                path: file_a,
                kind: SourceKind::Authored,
            },
            SourceFile {
                path: file_b,
                kind: SourceKind::Generated,
            },
        ];

        let excluded = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);
        assert!(excluded.families.is_empty());
        assert_eq!(excluded.excluded_generated, 1);

        let included = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, true);
        assert_eq!(included.families.len(), 1);
        assert_eq!(included.excluded_generated, 0);
    }

    #[test]
    fn weak_mode_normalizes_literals() {
        let dir = TempDir::new("dup-weak-literal");
        let file = dir.join("lit.rs");
        std::fs::write(
            &file,
            r#"
fn lit_one(x: i32) -> i32 {
    let a = 1;
    let b = 2;
    let c = 3;
    a + b + c + x
}

fn lit_two(x: i32) -> i32 {
    let a = 1;
    let b = 2;
    let c = 99;
    a + b + c + x
}
"#,
        )
        .unwrap();

        let files = authored([file]);

        let mild = analyze_workspace(files.iter(), DupeMode::Mild, 15, false);
        assert!(mild.families.is_empty());

        let weak = analyze_workspace(files.iter(), DupeMode::Weak, 15, false);
        assert_eq!(weak.families.len(), 1);
        let names: Vec<_> = weak.families[0]
            .members
            .iter()
            .map(|m| m.qualified_name.as_str())
            .collect();
        assert_eq!(names, ["lit_one", "lit_two"]);
    }

    #[test]
    fn semantic_mode_matches_renamed_clone() {
        let dir = TempDir::new("dup-semantic-rename");
        let file = dir.join("rename.rs");
        std::fs::write(
            &file,
            r#"
fn semantic_one(x: i32) -> i32 {
    let mut total = 0;
    for i in 0..x {
        total += i;
    }
    total
}

fn semantic_two(x: i32) -> i32 {
    let mut sum = 0;
    for idx in 0..x {
        sum += idx;
    }
    sum
}
"#,
        )
        .unwrap();

        let files = authored([file]);

        let mild = analyze_workspace(files.iter(), DupeMode::Mild, 15, false);
        assert!(mild.families.is_empty());

        let semantic = analyze_workspace(files.iter(), DupeMode::Semantic, 15, false);
        assert_eq!(semantic.families.len(), 1);
        let members = &semantic.families[0].members;
        let names: Vec<_> = members.iter().map(|m| m.qualified_name.as_str()).collect();
        assert_eq!(names, ["semantic_one", "semantic_two"]);

        let findings = WorkspaceDuplication {
            families: semantic.families,
            errors: Vec::new(),
            excluded_generated: 0,
        }
        .to_findings();

        let one_evidence = findings
            .iter()
            .find(|f| f.location.item_path == "semantic_one")
            .unwrap()
            .evidence
            .clone()
            .unwrap();
        let one_mapping = one_evidence["identifier_mapping"].as_array().unwrap();
        assert!(one_mapping.contains(&serde_json::json!({
            "placeholder": "__ID_0__",
            "identifier": "total"
        })));
        assert!(one_mapping.contains(&serde_json::json!({
            "placeholder": "__ID_1__",
            "identifier": "i"
        })));

        let two_evidence = findings
            .iter()
            .find(|f| f.location.item_path == "semantic_two")
            .unwrap()
            .evidence
            .clone()
            .unwrap();
        let two_mapping = two_evidence["identifier_mapping"].as_array().unwrap();
        assert!(two_mapping.contains(&serde_json::json!({
            "placeholder": "__ID_0__",
            "identifier": "sum"
        })));
        assert!(two_mapping.contains(&serde_json::json!({
            "placeholder": "__ID_1__",
            "identifier": "idx"
        })));
    }

    #[test]
    fn semantic_mode_does_not_collapse_different_identifier_reuse_patterns() {
        let dir = TempDir::new("dup-semantic-reuse-pattern");
        let file = dir.join("reuse.rs");
        std::fs::write(
            &file,
            r#"
fn distinct_params(a: i32, b: i32) -> i32 {
    let x = 1;
    let y = 2;
    let z = 3;
    a + b + x + y + z
}

fn reused_param(a: i32) -> i32 {
    let x = 1;
    let y = 2;
    let z = 3;
    a + a + x + y + z
}
"#,
        )
        .unwrap();

        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Semantic, 19, false);

        assert!(
            report.families.is_empty(),
            "a distinct a+b vs reused a+a pattern must not collapse into one family, got: {:?}",
            report.families
        );
    }

    #[test]
    fn semantic_mode_keeps_call_names_literal() {
        let dir = TempDir::new("dup-semantic-call-names");
        let file = dir.join("calls.rs");
        std::fs::write(
            &file,
            r#"
fn calls_helper_one(x: i32) -> i32 {
    let y = 1;
    let z = 2;
    helper_one(x) + y + z
}

fn calls_helper_two(x: i32) -> i32 {
    let y = 1;
    let z = 2;
    helper_two(x) + y + z
}
"#,
        )
        .unwrap();

        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Semantic, 12, false);

        assert!(
            report.families.is_empty(),
            "calls to different helper functions must not collapse under Semantic mode, got: {:?}",
            report.families
        );
    }

    /// Two functions whose bodies are `reps` repetitions of the same small
    /// two-line block — the pathological input for duplication detection.
    fn write_repetitive_fixture(dir: &TempDir, reps: usize) -> PathBuf {
        let file = dir.join("repetitive.rs");
        let mut source = String::new();
        for name in ["rep_one", "rep_two"] {
            source.push_str(&format!("fn {name}(x: i32) -> i32 {{\n"));
            source.push_str("    let mut total = 0;\n");
            for _ in 0..reps {
                source.push_str("    total += x * 3 + 1;\n");
                source.push_str("    total -= x / 2;\n");
            }
            source.push_str("    total\n}\n");
        }
        std::fs::write(&file, source).unwrap();
        file
    }

    /// Perf guard for the fingerprint pipeline (todo.md §15.3): a strongly
    /// repetitive file — two functions, each 1000× the same small block —
    /// must terminate in reasonable time.
    ///
    /// Measured on this fixture (release build, single run, Apple Silicon):
    /// - Old per-window-`String` + extend-every-seed-pair detector:
    ///   50 reps 78 ms, 100 reps 519 ms, 200 reps 4.26 s (≈×8 per doubling,
    ///   i.e. ~cubic in repetitions); 1000 reps aborted after 150 s.
    /// - Fingerprint pipeline (interning → rolling hash → exact-slice
    ///   verification, leftmost-seed extension): 50 reps 2.6 ms, 100 reps
    ///   6.3 ms, 200 reps 17.8 ms; 1000 reps 304 ms (1.7 s debug).
    ///
    /// Complexity of the new pipeline, with T total tokens, W windows, P
    /// bucket pairs, and A distinct match alignments of span length S:
    /// O(T) interning/prefix-hash memory and time, O(W) window fingerprints
    /// (O(1) each, no per-window allocation), O(P) constant-time bucket-pair
    /// checks, and O(A·S) extension — instead of O(W·min_tokens) digest
    /// strings and O(P·S) extension before.
    #[test]
    fn strongly_repetitive_file_terminates_in_reasonable_time() {
        let dir = TempDir::new("dup-repetitive");
        let file = write_repetitive_fixture(&dir, 1000);

        let files = authored([file]);
        let started = std::time::Instant::now();
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);
        let elapsed = started.elapsed();

        // The two identical bodies collapse into one whole-body family; every
        // shifted alignment is strictly contained in it and deduped away.
        assert_eq!(report.families.len(), 1);
        let members = &report.families[0].members;
        let names: Vec<_> = members.iter().map(|m| m.qualified_name.as_str()).collect();
        assert_eq!(names, ["rep_one", "rep_two"]);
        assert!(members.iter().all(|m| m.token_count > 16_000));
        assert!(
            elapsed < std::time::Duration::from_secs(30),
            "repetitive file took {elapsed:?}"
        );
    }

    #[test]
    fn weak_and_semantic_are_heuristic_while_strict_and_mild_are_derived_facts() {
        let dir = TempDir::new("dup-evidence-class");
        let (file_a, file_b) = write_duplicate_fixtures(&dir);
        let files = authored([file_a, file_b]);

        for (mode, expected) in [
            (DupeMode::Strict, EvidenceClass::DerivedFact),
            (DupeMode::Mild, EvidenceClass::DerivedFact),
            (DupeMode::Weak, EvidenceClass::Heuristic),
            (DupeMode::Semantic, EvidenceClass::Heuristic),
        ] {
            let report = analyze_workspace(files.iter(), mode, DEFAULT_MIN_TOKENS, false);
            let findings = report.to_findings();
            assert!(
                !findings.is_empty(),
                "{mode:?} should find the fixture duplicate"
            );
            for finding in &findings {
                assert_eq!(finding.evidence_class, expected, "{mode:?}");
            }
        }
    }

    /// The clone families of `source` (one file), as member names per family.
    fn cfg_fixture_families(name: &str, source: &str) -> Vec<Vec<String>> {
        let dir = TempDir::new(name);
        let file = dir.join("cfg.rs");
        std::fs::write(&file, source).unwrap();
        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);
        report
            .families
            .iter()
            .map(|family| {
                family
                    .members
                    .iter()
                    .map(|member| member.qualified_name.clone())
                    .collect()
            })
            .collect()
    }

    /// Two copies of the same body, each preceded by `first`/`second`
    /// (`#[cfg(..)]` lines, or empty for an unconditional function).
    fn gated_pair(first: &str, second: &str) -> String {
        let body = "(x: i32) -> i32 {\n    let mut total = 0;\n    for i in 0..x {\n        total += i;\n    }\n    total\n}\n";
        format!("{first}\nfn dup_first{body}\n{second}\nfn dup_second{body}")
    }

    #[test]
    fn platform_variants_of_one_function_are_not_duplicates() {
        let families = cfg_fixture_families(
            "dup-cfg-platform",
            r#"
#[cfg(unix)]
fn config_dir() -> std::path::PathBuf {
    let base = std::env::var_os("HOME").unwrap_or_default();
    std::path::PathBuf::from(base).join(".config").join("judge")
}

#[cfg(windows)]
fn config_dir() -> std::path::PathBuf {
    let base = std::env::var_os("HOME").unwrap_or_default();
    std::path::PathBuf::from(base).join(".config").join("judge")
}
"#,
        );
        assert!(families.is_empty(), "{families:?}");
    }

    #[test]
    fn mutually_exclusive_conditions_never_pair() {
        for (first, second) in [
            (
                r#"#[cfg(target_os = "linux")]"#,
                r#"#[cfg(target_os = "macos")]"#,
            ),
            (r#"#[cfg(feature = "a")]"#, r#"#[cfg(not(feature = "a"))]"#),
            ("#[cfg(unix)]", r#"#[cfg(all(windows, feature = "x"))]"#),
        ] {
            let families = cfg_fixture_families("dup-cfg-exclusive", &gated_pair(first, second));
            assert!(families.is_empty(), "{first} / {second}: {families:?}");
        }
    }

    #[test]
    fn compatible_conditions_are_still_duplicates() {
        for (first, second) in [
            ("#[cfg(unix)]", "#[cfg(unix)]"),
            ("#[cfg(unix)]", ""),
            (r#"#[cfg(feature = "a")]"#, r#"#[cfg(feature = "b")]"#),
            ("#[cfg(unix)]", r#"#[cfg(target_os = "linux")]"#),
        ] {
            let families = cfg_fixture_families("dup-cfg-compatible", &gated_pair(first, second));
            assert_eq!(
                families,
                [["dup_first", "dup_second"]],
                "{first} / {second}"
            );
        }
    }

    /// An unconditional copy pairs with both platform variants, so the
    /// family keeps all three members even though the variants never pair
    /// with each other.
    #[test]
    fn exclusive_variants_stay_in_a_family_through_a_shared_partner() {
        let body = "(x: i32) -> i32 {\n    let mut total = 0;\n    for i in 0..x {\n        total += i;\n    }\n    total\n}\n";
        let dir = TempDir::new("dup-cfg-partner");
        let file = dir.join("cfg.rs");
        std::fs::write(
            &file,
            format!(
                "#[cfg(unix)]\nfn sum{body}\n#[cfg(windows)]\nfn sum{body}\nfn portable_sum{body}"
            ),
        )
        .unwrap();
        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);

        assert_eq!(report.families.len(), 1, "{:?}", report.families);
        let findings = report.to_findings();
        let conditions: Vec<_> = findings.iter().map(Finding::cfg).collect();
        assert_eq!(conditions, [Some("unix"), Some("windows"), None]);
        let ids: BTreeSet<_> = findings.iter().map(|finding| finding.id.clone()).collect();
        assert_eq!(ids.len(), 3, "same-named variants need distinct ids");
    }

    /// `#[cfg(..)] mod foo;` applies its condition to the module file.
    #[test]
    fn condition_on_a_mod_declaration_reaches_the_module_file() {
        let body = "(x: i32) -> i32 {\n    let mut total = 0;\n    for i in 0..x {\n        total += i;\n    }\n    total\n}\n";
        let dir = TempDir::new("dup-cfg-mod");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("src/lib.rs"),
            "#[cfg(unix)]\nmod unix_impl;\n#[cfg(windows)]\nmod windows_impl;\n",
        )
        .unwrap();
        std::fs::write(dir.join("src/unix_impl.rs"), format!("fn sum{body}")).unwrap();
        std::fs::write(dir.join("src/windows_impl.rs"), format!("fn sum{body}")).unwrap();
        std::fs::write(dir.join("src/other.rs"), format!("fn other_sum{body}")).unwrap();

        let files = authored(
            ["lib.rs", "unix_impl.rs", "windows_impl.rs"].map(|name| dir.join("src").join(name)),
        );
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);
        assert!(report.families.is_empty(), "{:?}", report.families);

        let files =
            authored(["lib.rs", "unix_impl.rs", "other.rs"].map(|name| dir.join("src").join(name)));
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);
        let conditions: Vec<_> = report
            .to_findings()
            .iter()
            .map(|finding| finding.cfg().map(str::to_string))
            .collect();
        assert_eq!(conditions, [None, Some("unix".to_string())]);
    }

    /// Undecidable fixture (todo.md §17.5): two call sites of the same macro
    /// name, with different arguments, that happen to have identical
    /// call-site *syntax* (`ident ! ( ident , ident )`). Under
    /// [`DupeMode::Semantic`], bare local-variable-shaped identifiers are
    /// positionally normalized (see [`assign_semantic_text`]) — and macro
    /// arguments look exactly like bare locals at the token layer, since the
    /// scanner never expands the macro and has no idea what the arguments
    /// mean inside it. So two calls with different but same-shaped
    /// arguments collapse into one placeholder pattern and get reported as
    /// duplicates, even though the two calls could expand to completely
    /// different code — this is macro-blindness compounding with `Semantic`
    /// mode's identifier normalization. `Mild`/`Weak` do not have this
    /// problem here: they compare the literal argument tokens, which
    /// differ, so no match. Documented, not fixed — expanding macros before
    /// scanning is out of scope for a token-level Fast Tier detector.
    #[test]
    fn semantic_mode_matches_different_macro_call_arguments_with_identical_shape() {
        let dir = TempDir::new("dup-macro-blind");
        let file = dir.join("macro_calls.rs");
        std::fs::write(
            &file,
            r#"
macro_rules! foo {
    ($a:expr, $b:expr) => { $a + $b };
}

fn calls_foo_one(a: i32, b: i32) -> i32 {
    foo!(a, b) + a + b + a + b + a + b
}

fn calls_foo_two(c: i32, d: i32) -> i32 {
    foo!(c, d) + c + d + c + d + c + d
}
"#,
        )
        .unwrap();

        let files = authored([file]);

        // Mild sees the literal argument tokens (`a`/`b` vs. `c`/`d`)
        // repeated throughout the body, so every min-length window contains
        // at least one differing token and no match is found.
        let mild = analyze_workspace(files.iter(), DupeMode::Mild, 10, false);
        assert!(mild.families.is_empty(), "{:?}", mild.families);

        // Semantic normalizes the bare-looking macro arguments to the same
        // positional placeholders and matches — despite never seeing what
        // the macro actually does with them.
        let semantic = analyze_workspace(files.iter(), DupeMode::Semantic, 10, false);
        assert_eq!(semantic.families.len(), 1, "{:?}", semantic.families);
        let names: Vec<_> = semantic.families[0]
            .members
            .iter()
            .map(|m| m.qualified_name.as_str())
            .collect();
        assert_eq!(names, ["calls_foo_one", "calls_foo_two"]);
    }

    #[test]
    fn named_brace_macro_arguments_are_treated_as_declarative_configuration() {
        let dir = TempDir::new("dup-named-macro-arguments");
        let file = dir.join("macro_calls.rs");
        std::fs::write(
            &file,
            r#"
macro_rules! candidate {
    ($($input:tt)*) => { () };
}

fn first() {
    candidate! {
        evidence: make_evidence(alpha, beta, gamma),
        migration: vec![one, two, three],
    }
}

fn second() {
    candidate! {
        evidence: make_evidence(delta, epsilon, zeta),
        migration: vec![four, five, six],
    }
}
"#,
        )
        .unwrap();

        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, 10, false);

        assert!(report.families.is_empty(), "{:?}", report.families);
    }

    /// Undecidable fixture (todo.md §17.5): `judge-dupe-off`/`-on` markers
    /// that sit inside an inactive `#[cfg(feature = "off")]` function, while
    /// the *duplicated* code the comment brackets also lives entirely
    /// inside that same inactive function. [`suppressed_ranges`] is a pure
    /// line-number text scan over the raw source — it never consults `syn`
    /// or evaluates `cfg` attributes at all — so it works identically
    /// whether the bracketed lines are cfg-active or not. Confirms
    /// suppression is exactly as cfg-blind as detection itself: the
    /// off/on markers behave the same regardless of the enclosing cfg
    /// attribute, so an inactive cfg block's suppression comment still
    /// suppresses that block's (cfg-blindly detected) duplicate. Documented
    /// behavior, not a bug.
    #[test]
    fn suppression_markers_inside_an_inactive_cfg_block_still_apply() {
        let dir = TempDir::new("dup-suppress-cfg");
        let file_a = dir.join("a.rs");
        let file_b = dir.join("b.rs");
        std::fs::write(
            &file_a,
            r#"
#[cfg(feature = "off")]
// judge-dupe-off: intentional protocol table duplication
fn dup_one(x: i32) -> i32 {
    let mut total = 0;
    for i in 0..x {
        total += i;
    }
    total
}
// judge-dupe-on
"#,
        )
        .unwrap();
        std::fs::write(
            &file_b,
            r#"
fn dup_two(x: i32) -> i32 {
    let mut total = 0;
    for i in 0..x {
        total += i;
    }
    total
}
"#,
        )
        .unwrap();

        let files = authored([file_a, file_b]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);

        assert!(report.families.is_empty(), "{:?}", report.families);
    }

    #[test]
    fn clones_between_impls_of_one_type_are_found() {
        let dir = TempDir::new("dup-same-type-impls");
        let file = dir.join("lib.rs");
        let from_impl = |source: &str| {
            format!(
                "impl From<{source}> for AppError {{\n    fn from(err: {source}) -> Self {{\n        let mut total = 0;\n        for i in 0..err.count() {{\n            total += i;\n        }}\n        Self {{ total }}\n    }}\n}}\n"
            )
        };
        std::fs::write(&file, ["A", "B", "C"].map(from_impl).concat()).unwrap();

        let files = authored([file]);
        let report = analyze_workspace(files.iter(), DupeMode::Mild, DEFAULT_MIN_TOKENS, false);

        assert_eq!(report.families.len(), 1);
        let findings = report.to_findings();
        let lines: Vec<usize> = findings.iter().map(|f| f.location.line.get()).collect();
        assert_eq!(lines, [2, 11, 20]);
        let ids: HashSet<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids.len(), 3, "{ids:?}");
    }

    #[test]
    fn duplication_error_source_preserves_the_underlying_error() {
        let err = DuplicationError::Io(PathBuf::from("src/lib.rs"), std::io::Error::other("boom"));
        let source = std::error::Error::source(&err).expect("Io must carry a source");
        assert!(source.downcast_ref::<std::io::Error>().is_some());
        assert_eq!(err.to_string(), "src/lib.rs: failed to read file: boom");
        let no_reason = DuplicationError::MissingSuppressionReason(PathBuf::from("a.rs"), 1);
        assert!(std::error::Error::source(&no_reason).is_none());
    }

    #[test]
    fn out_of_line_cfg_test_module_files_are_excluded_unless_include_tests() {
        let dir = TempDir::new("dup-cfg-test-mod-file");
        let lib = dir.join("lib.rs");
        let helper = dir.join("test_util.rs");
        let body = "let mut total = 0;\nfor i in 0..10 {\n    total += i;\n}\nif total > 0 {\n    total -= 1;\n}\ntotal";
        std::fs::write(
            &lib,
            format!("#[cfg(test)]\nmod test_util;\n\npub fn prod() -> i32 {{\n{body}\n}}\n"),
        )
        .unwrap();
        std::fs::write(&helper, format!("pub fn fixture() -> i32 {{\n{body}\n}}\n")).unwrap();

        let files = authored([lib, helper]);
        let without_tests = analyze_workspace_with_options(
            files.iter(),
            DupeMode::Mild,
            DEFAULT_MIN_TOKENS,
            false,
            false,
        );
        assert!(without_tests.families.is_empty());

        let with_tests = analyze_workspace_with_options(
            files.iter(),
            DupeMode::Mild,
            DEFAULT_MIN_TOKENS,
            false,
            true,
        );
        assert_eq!(with_tests.families.len(), 1);
    }
}
