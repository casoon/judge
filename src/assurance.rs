//! Which correctness checks a workspace has, which are missing, and which
//! functions would gain most from one.
//!
//! This analysis runs none of these tools. It reads manifests, configuration
//! files and source, and names the tool that covers a gap. Starting the tools
//! is a separate, explicit step: see [`crate::assurance_run`]. Every check states a declared fact ("no fuzz target found in the
//! workspace"), never a quality judgment.
//!
//! ## Candidates
//!
//! A function is listed when it is written in safe reach of a tool (its
//! parameters can be generated from their types alone) and contains at least
//! one operation that can fail at run time: arithmetic, indexing, slicing, an
//! integer cast or a panicking call. The parameter types pick the technique:
//!
//! - scalars and fixed arrays → [Kani](https://model-checking.github.io/kani/),
//!   which covers every value
//! - integer slices → Kani with a bounded length
//! - text or bytes with a `Result`/`Option` result → fuzzing (a parser)
//! - other text, and every function that builds heap data → a property test
//!
//! Functions that delete files are listed for mutation testing: a surviving
//! mutant in their file is a safeguard no test would miss.
//!
//! ## Known limits
//!
//! The Fast Tier sees syntax, not types. Methods with a `self` receiver,
//! generic functions and parameters of workspace types are counted but not
//! listed, because their inputs cannot be derived from the signature.
//! Functions that visibly use floating point are counted separately: the
//! verifiers over-approximate much of float arithmetic. "Named in a test"
//! compares the function name only, so an unrelated function of the same name
//! counts as well.

use crate::functions::{FunctionSite, walk_functions};
use crate::ingest::{CrateInfo, EntryPointKind, SourceFile, Workspace};
use proc_macro2::{TokenStream, TokenTree};
use quote::ToTokens;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use syn::visit::{self, Visit};

/// Bump when the JSON shape changes.
pub const ASSURANCE_SCHEMA_VERSION: u32 = 1;

/// Longest slice a generated Kani harness builds.
const HARNESS_SLICE_LEN: usize = 8;

const PROPERTY_TEST_CRATES: &[&str] = &["proptest", "quickcheck", "bolero", "hegeltest", "arbtest"];
const INTEGER_TYPES: &[&str] = &[
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize",
];

/// Calls and types that build heap data. Kani tracks every allocation, so a
/// function that builds a `String` can exhaust its memory where the same
/// arithmetic on integers is proved in seconds.
const ALLOCATING_METHODS: &[&str] = &[
    "collect",
    "into_bytes",
    "join",
    "push",
    "push_str",
    "repeat",
    "replace",
    "to_owned",
    "to_string",
    "to_vec",
];
const ALLOCATING_TYPES: &[&str] = &["String", "Vec", "Box", "HashMap", "BTreeMap", "HashSet"];

/// Whether a correctness check is set up in the workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Present,
    /// Set up, but not for everything it could cover.
    Partial,
    Missing,
    /// Nothing in the workspace the check would apply to.
    NotApplicable,
}

impl CheckStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Present => "ok",
            Self::Partial => "partial",
            Self::Missing => "missing",
            Self::NotApplicable => "n/a",
        }
    }
}

/// One correctness check with what was found and, if there is a gap, the next step.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub id: &'static str,
    pub status: CheckStatus,
    pub evidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_step: Option<String>,
}

/// The technique a candidate's parameter types point to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Technique {
    MutationTesting,
    Kani,
    KaniBounded,
    Fuzzing,
    PropertyTest,
}

impl Technique {
    pub const fn label(self) -> &'static str {
        match self {
            Self::MutationTesting => "mutation testing",
            Self::Kani => "kani",
            Self::KaniBounded => "kani (bounded)",
            Self::Fuzzing => "fuzzing",
            Self::PropertyTest => "property test",
        }
    }
}

/// A function one of the techniques fits.
#[derive(Debug, Clone, Serialize)]
pub struct Candidate {
    pub technique: Technique,
    pub item: String,
    pub file: PathBuf,
    pub line: usize,
    /// Operations found in the body, with their count.
    pub operations: BTreeMap<&'static str, usize>,
    /// Kinds of tests that already name this function.
    pub named_in: BTreeSet<&'static str>,
    #[serde(skip)]
    inputs: Vec<(String, Input)>,
    #[serde(skip)]
    has_loop: bool,
}

/// Functions with failing operations that are not listed, by reason.
#[derive(Debug, Default, Clone, Serialize)]
pub struct NotListed {
    pub floating_point: usize,
    pub needs_constructed_input: usize,
    pub side_effects: usize,
}

/// The `judge.toml` `[assurance]` table: what this workspace must not lose.
/// Everything is optional; without the table nothing is required.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct AssuranceConfig {
    /// Ids of checks that have to be in place.
    #[serde(default)]
    pub checks: Vec<String>,
    /// Functions that have to be named in a Kani harness.
    #[serde(default)]
    pub kani: Vec<String>,
    /// Functions that have to be named in a property test.
    #[serde(default)]
    pub property_tests: Vec<String>,
    /// Functions that have to be named in a fuzz target.
    #[serde(default)]
    pub fuzzing: Vec<String>,
}

/// One requirement from `judge.toml` and whether the workspace meets it.
#[derive(Debug, Clone, Serialize)]
pub struct Requirement {
    pub requirement: String,
    pub met: bool,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct AssuranceReport {
    pub schema_version: u32,
    /// Filled by [`AssuranceReport::require`]; empty without `[assurance]`.
    pub requirements: Vec<Requirement>,
    pub checks: Vec<Check>,
    pub candidates: Vec<Candidate>,
    pub not_listed: NotListed,
    pub analysis_errors: Vec<String>,
    /// For [`crate::assurance_run`], which decides from these what to start.
    #[serde(skip)]
    pub(crate) crates_with_harnesses: BTreeMap<String, Vec<String>>,
    #[serde(skip)]
    pub(crate) harness_names: BTreeSet<String>,
    #[serde(skip)]
    pub(crate) kani_contracts: usize,
    /// Directory of the fuzzed package and the target's name.
    #[serde(skip)]
    pub(crate) fuzz_targets: Vec<(PathBuf, String)>,
    /// Names used per kind of test, by label.
    #[serde(skip)]
    named_in: [(&'static str, BTreeSet<String>); 3],
}

impl AssuranceReport {
    /// Compares the workspace with the `[assurance]` table. An unknown check
    /// id is a configuration error.
    pub fn require(&mut self, config: &AssuranceConfig) -> Result<(), String> {
        let mut requirements = Vec::new();
        for id in &config.checks {
            let Some(check) = self.checks.iter().find(|check| check.id == id) else {
                let known: Vec<&str> = self.checks.iter().map(|check| check.id).collect();
                return Err(format!(
                    "[assurance] checks: unknown check `{id}`; known are {}",
                    known.join(", ")
                ));
            };
            requirements.push(Requirement {
                requirement: format!("check {id}"),
                met: check.status == CheckStatus::Present,
                detail: check.evidence.clone(),
            });
        }
        let functions = [&config.kani, &config.property_tests, &config.fuzzing];
        for ((label, names), functions) in self.named_in.iter().zip(functions) {
            for function in functions {
                let met = names.contains(last_segment(function));
                requirements.push(Requirement {
                    requirement: format!("{label} for {function}"),
                    met,
                    detail: format!("{} in a {label}", if met { "named" } else { "not named" }),
                });
            }
        }
        self.requirements = requirements;
        Ok(())
    }
}

/// What a parameter needs to be generated from its type alone.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Input {
    Scalar(String),
    IntegerSlice { element: String, owned: bool },
    Text { owned: bool },
    Float,
    Other,
}

/// Everything the source scan collects before checks and candidates are built.
#[derive(Default)]
struct Scan {
    candidates: Vec<Candidate>,
    not_listed: NotListed,
    kani_harnesses: usize,
    crates_with_harnesses: BTreeMap<String, Vec<String>>,
    harness_names: BTreeSet<String>,
    /// Functions with a `kani::requires`/`ensures` clause: name → location.
    kani_contracts: BTreeMap<String, String>,
    kani_checked_contracts: BTreeSet<String>,
    named_in_kani: BTreeSet<String>,
    named_in_property_test: BTreeSet<String>,
    named_in_fuzz_target: BTreeSet<String>,
    crates_with_unsafe: BTreeSet<String>,
    /// Only in `tests`, `benches`, `examples` or `build.rs`: crates of their
    /// own, which `#![forbid(unsafe_code)]` in the library does not reach.
    crates_with_unsafe_elsewhere: BTreeSet<String>,
    crates_forbidding_unsafe: BTreeSet<String>,
    crates_denying_unsafe: BTreeSet<String>,
    errors: Vec<String>,
}

/// Builds the report. Reads files below the workspace root only.
pub fn analyze(workspace: &Workspace) -> AssuranceReport {
    let mut scan = Scan::default();
    for krate in &workspace.crates {
        scan_crate(workspace, krate, &mut scan);
    }
    let fuzz_dirs = fuzz_packages(workspace);
    for dir in &fuzz_dirs {
        scan_fuzz_targets(dir, &mut scan);
    }
    let named_in = [
        ("kani harness", std::mem::take(&mut scan.named_in_kani)),
        (
            "property test",
            std::mem::take(&mut scan.named_in_property_test),
        ),
        (
            "fuzz target",
            std::mem::take(&mut scan.named_in_fuzz_target),
        ),
    ];
    let mut candidates = std::mem::take(&mut scan.candidates);
    for candidate in &mut candidates {
        let name = last_segment(&candidate.item);
        for (label, names) in &named_in {
            if names.contains(name) {
                candidate.named_in.insert(*label);
            }
        }
    }
    candidates.sort_by(|left, right| {
        (!left.named_in.is_empty())
            .cmp(&!right.named_in.is_empty())
            .then(left.technique.cmp(&right.technique))
            .then(operation_count(right).cmp(&operation_count(left)))
            .then(left.file.cmp(&right.file))
            .then(left.line.cmp(&right.line))
    });
    let checks = checks(workspace, &scan, &candidates, &fuzz_dirs);
    AssuranceReport {
        schema_version: ASSURANCE_SCHEMA_VERSION,
        requirements: Vec::new(),
        checks,
        candidates,
        not_listed: scan.not_listed,
        analysis_errors: scan.errors,
        named_in,
        crates_with_harnesses: scan.crates_with_harnesses,
        harness_names: scan.harness_names,
        kani_contracts: scan.kani_contracts.len(),
        fuzz_targets: fuzz_dirs.iter().flat_map(|dir| fuzz_targets(dir)).collect(),
    }
}

fn operation_count(candidate: &Candidate) -> usize {
    candidate.operations.values().sum()
}

fn last_segment(path: &str) -> &str {
    path.rsplit("::").next().unwrap_or(path)
}

// -- source scan --------------------------------------------------------------

/// The features the binaries of a crate require. Kani builds every binary and
/// stops when one of these is off.
fn features_binaries_need(krate: &CrateInfo) -> Vec<String> {
    let manifest = std::fs::read_to_string(&krate.manifest_path)
        .ok()
        .and_then(|text| toml::from_str::<toml::Value>(&text).ok());
    let features: BTreeSet<String> = manifest
        .as_ref()
        .and_then(|manifest| manifest.get("bin")?.as_array())
        .into_iter()
        .flatten()
        .filter_map(|bin| bin.get("required-features")?.as_array())
        .flatten()
        .filter_map(|feature| feature.as_str().map(str::to_string))
        .collect();
    features.into_iter().collect()
}

/// Tests, benches, examples and the build script are compiled as crates of
/// their own.
fn is_crate_of_its_own(krate: &CrateInfo, file: &SourceFile) -> bool {
    ["tests", "benches", "examples", "build.rs"]
        .iter()
        .any(|path| file.path.starts_with(krate.root.join(path)))
}

/// Authored code of the library or a binary. Files that only `#[cfg(test)]`
/// declares have to be left out separately.
pub(crate) fn is_library_file(krate: &CrateInfo, file: &SourceFile) -> bool {
    file.kind.is_locally_reportable() && !is_crate_of_its_own(krate, file)
}

fn scan_crate(workspace: &Workspace, krate: &CrateInfo, scan: &mut Scan) {
    // A set: `crate-type = ["cdylib", "rlib"]` lists the same root twice.
    let roots: BTreeSet<&Path> = krate
        .entry_points
        .iter()
        .filter(|entry| matches!(entry.kind, EntryPointKind::Lib | EntryPointKind::Bin))
        .map(|entry| entry.path.as_path())
        .collect();
    let mut forbidding_roots = 0;
    let mut denying_roots = 0;
    let harnesses_before = scan.kani_harnesses;
    let test_files = crate::rules::api_surface::cfg_test_files(krate);
    for file in &krate.source_files {
        let shown = file
            .path
            .strip_prefix(&workspace.root)
            .unwrap_or(&file.path)
            .to_path_buf();
        let parsed = match crate::functions::read_and_parse_source(
            &file.path,
            |err| err.to_string(),
            |err| err.to_string(),
        ) {
            Ok(parsed) => parsed,
            Err(err) => {
                scan.errors.push(format!("{}: {err}", shown.display()));
                continue;
            }
        };
        if roots.contains(file.path.as_path()) {
            match unsafe_attr_policy(&parsed.ast.attrs) {
                UnsafePolicy::Forbid => forbidding_roots += 1,
                UnsafePolicy::Deny => denying_roots += 1,
                UnsafePolicy::None => {}
            }
        }
        let is_own_crate = is_crate_of_its_own(krate, file);
        if contains_ident(parsed.ast.to_token_stream(), "unsafe") {
            if is_own_crate {
                &mut scan.crates_with_unsafe_elsewhere
            } else {
                &mut scan.crates_with_unsafe
            }
            .insert(krate.name.clone());
        }
        PropertyTests(&mut scan.named_in_property_test).visit_file(&parsed.ast);
        let is_library_code = is_library_file(krate, file) && !test_files.contains(&file.path);
        let scalar_structs = scalar_structs_in_file(&parsed.ast);
        walk_functions(&parsed.ast, |site| {
            scan_kani(&site, &shown, scan);
            if is_library_code && !site.is_test_context {
                scan_function(&site, &shown, &scalar_structs, scan);
            }
        });
    }
    if scan.kani_harnesses > harnesses_before {
        scan.crates_with_harnesses
            .insert(krate.name.clone(), features_binaries_need(krate));
    }
    if !roots.is_empty() && forbidding_roots == roots.len() {
        scan.crates_forbidding_unsafe.insert(krate.name.clone());
    } else if !roots.is_empty() && forbidding_roots + denying_roots == roots.len() {
        scan.crates_denying_unsafe.insert(krate.name.clone());
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UnsafePolicy {
    None,
    Deny,
    Forbid,
}

impl UnsafePolicy {
    fn stronger(self, other: Self) -> Self {
        match (self, other) {
            (Self::Forbid, _) | (_, Self::Forbid) => Self::Forbid,
            (Self::Deny, _) | (_, Self::Deny) => Self::Deny,
            _ => Self::None,
        }
    }
}

/// `#![forbid(unsafe_code)]` or `#![deny(unsafe_code)]`.
fn unsafe_attr_policy(attrs: &[syn::Attribute]) -> UnsafePolicy {
    attrs.iter().fold(UnsafePolicy::None, |policy, attr| {
        if !contains_ident(attr.meta.to_token_stream(), "unsafe_code") {
            return policy;
        }
        if attr.path().is_ident("forbid") {
            policy.stronger(UnsafePolicy::Forbid)
        } else if attr.path().is_ident("deny") {
            policy.stronger(UnsafePolicy::Deny)
        } else {
            policy
        }
    })
}

fn contains_ident(tokens: TokenStream, name: &str) -> bool {
    tokens.into_iter().any(|token| match token {
        TokenTree::Ident(ident) => ident == name,
        TokenTree::Group(group) => contains_ident(group.stream(), name),
        TokenTree::Punct(_) | TokenTree::Literal(_) => false,
    })
}

pub(crate) fn collect_idents(tokens: TokenStream, names: &mut BTreeSet<String>) {
    for token in tokens {
        match token {
            TokenTree::Ident(ident) => {
                names.insert(ident.to_string());
            }
            TokenTree::Group(group) => collect_idents(group.stream(), names),
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
}

/// Collects the names used inside property tests: `proptest!`, `quickcheck!`,
/// `bolero::check!` and `#[quickcheck]` functions.
struct PropertyTests<'a>(&'a mut BTreeSet<String>);

impl<'ast> Visit<'ast> for PropertyTests<'_> {
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let name = mac
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string());
        if matches!(name.as_deref(), Some("proptest" | "quickcheck" | "check")) {
            collect_idents(mac.tokens.clone(), self.0);
        }
        visit::visit_macro(self, mac);
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        let uses_bolero = contains_ident(item.block.to_token_stream(), "bolero");
        if uses_bolero
            || item
                .attrs
                .iter()
                .any(|attr| attr.path().is_ident("quickcheck"))
        {
            collect_idents(item.block.to_token_stream(), self.0);
        }
        visit::visit_item_fn(self, item);
    }
}

fn scan_kani(site: &FunctionSite<'_>, file: &Path, scan: &mut Scan) {
    let mut harness = false;
    for attr in site.attrs {
        // Covers both `#[kani::proof]` and `#[cfg_attr(kani, kani::requires(..))]`.
        let mut idents = BTreeSet::new();
        collect_idents(attr.meta.to_token_stream(), &mut idents);
        if !idents.contains("kani") {
            continue;
        }
        if idents.contains("requires") || idents.contains("ensures") {
            scan.kani_contracts.insert(
                site.qualified_name.clone(),
                format!("{}:{}", file.display(), site.span.start().line),
            );
        }
        if idents.contains("proof_for_contract") {
            harness = true;
            scan.kani_checked_contracts.extend(idents);
        } else if idents.contains("proof") {
            harness = true;
        }
    }
    if harness {
        scan.kani_harnesses += 1;
        scan.harness_names.insert(site.qualified_name.clone());
        collect_idents(site.block.to_token_stream(), &mut scan.named_in_kani);
    }
}

fn scan_function(
    site: &FunctionSite<'_>,
    file: &Path,
    scalar_structs: &BTreeSet<String>,
    scan: &mut Scan,
) {
    let mut body = BodyScan::default();
    body.visit_block(site.block);

    let candidate = |technique, operations, inputs| Candidate {
        technique,
        item: site.qualified_name.clone(),
        file: file.to_path_buf(),
        line: site.ident_span.start().line,
        operations,
        named_in: BTreeSet::new(),
        inputs,
        has_loop: body.has_loop,
    };
    if body.deletes > 0 {
        let operations = BTreeMap::from([("file deletion", body.deletes)]);
        scan.candidates.push(candidate(
            Technique::MutationTesting,
            operations,
            Vec::new(),
        ));
        return;
    }
    if body.operations.is_empty() || site.sig.inputs.is_empty() {
        return;
    }
    if body.side_effects || site.sig.asyncness.is_some() {
        scan.not_listed.side_effects += 1;
        return;
    }
    let owner = site
        .qualified_name
        .rsplit_once("::")
        .map(|(prefix, _)| prefix.rsplit("::").next().unwrap_or(prefix));
    let inputs: Vec<(String, Input)> = site
        .sig
        .inputs
        .iter()
        .map(|arg| parameter(arg, owner, scalar_structs))
        .collect();
    let is_generic = site.sig.generics.type_params().next().is_some()
        || site.sig.generics.const_params().next().is_some();
    if is_generic || inputs.iter().any(|(_, input)| *input == Input::Other) {
        scan.not_listed.needs_constructed_input += 1;
        return;
    }
    let has_text = inputs
        .iter()
        .any(|(_, input)| matches!(input, Input::Text { .. }));
    let has_slice = inputs
        .iter()
        .any(|(_, input)| matches!(input, Input::IntegerSlice { .. }));
    let reads_bytes = inputs
        .iter()
        .any(|(_, input)| matches!(input, Input::IntegerSlice { element, .. } if element == "u8"));
    // Floating point rules out a proof, not a search for failing inputs: a
    // function that also reads text or a slice stays in the list.
    let uses_floats = body.uses_floats || inputs.iter().any(|(_, input)| *input == Input::Float);
    if uses_floats && !has_text && !has_slice {
        scan.not_listed.floating_point += 1;
        return;
    }
    let technique = if (has_text || reads_bytes) && returns_result_or_option(&site.sig.output) {
        Technique::Fuzzing
    } else if has_text || body.allocates || uses_floats {
        Technique::PropertyTest
    } else if has_slice {
        Technique::KaniBounded
    } else {
        Technique::Kani
    };
    scan.candidates
        .push(candidate(technique, body.operations, inputs));
}

fn returns_result_or_option(output: &syn::ReturnType) -> bool {
    let syn::ReturnType::Type(_, ty) = output else {
        return false;
    };
    matches!(type_name(ty).as_deref(), Some("Result" | "Option"))
}

fn type_name(ty: &syn::Type) -> Option<String> {
    match ty {
        syn::Type::Path(path) => path.path.segments.last().map(|last| last.ident.to_string()),
        _ => None,
    }
}

/// Collects structs in a file whose fields are all scalars (integers, `bool`,
/// `char`, `Duration`, fixed arrays/options of those), so methods taking `self`
/// or an options struct become Kani candidates (e.g. `Date::days`, `decide_coarse`).
fn scalar_structs_in_file(file: &syn::File) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for item in &file.items {
        if let syn::Item::Struct(item_struct) = item
            && item_struct.generics.type_params().next().is_none()
            && item_struct.generics.const_params().next().is_none()
            && matches!(&item_struct.fields, syn::Fields::Named(fields) if !fields.named.is_empty())
            && item_struct
                .fields
                .iter()
                .all(|field| is_scalar_field_type(&field.ty))
        {
            names.insert(item_struct.ident.to_string());
        }
    }
    names
}

fn is_scalar_field_type(ty: &syn::Type) -> bool {
    if matches!(classify(ty), Input::Scalar(_)) {
        return true;
    }
    match ty {
        syn::Type::Path(path) => {
            let Some(last) = path.path.segments.last() else {
                return false;
            };
            match last.ident.to_string().as_str() {
                "Duration" => true,
                "Option" => match &last.arguments {
                    syn::PathArguments::AngleBracketed(args) => args.args.iter().any(|arg| {
                        matches!(arg, syn::GenericArgument::Type(inner) if is_scalar_field_type(inner))
                    }),
                    _ => false,
                },
                _ => false,
            }
        }
        _ => false,
    }
}

fn parameter(
    argument: &syn::FnArg,
    owner: Option<&str>,
    scalar_structs: &BTreeSet<String>,
) -> (String, Input) {
    match argument {
        syn::FnArg::Receiver(_) => {
            let input = owner
                .filter(|name| scalar_structs.contains(*name))
                .map_or(Input::Other, |name| Input::Scalar(name.to_string()));
            ("self".to_string(), input)
        }
        syn::FnArg::Typed(typed) => {
            let name = match typed.pat.as_ref() {
                syn::Pat::Ident(pat) => pat.ident.to_string(),
                _ => "input".to_string(),
            };
            let classified = classify(&typed.ty);
            let input = if classified == Input::Other {
                let inner = match typed.ty.as_ref() {
                    syn::Type::Reference(reference) if reference.mutability.is_none() => {
                        &reference.elem
                    }
                    other => other,
                };
                type_name(inner)
                    .filter(|ty_name| scalar_structs.contains(ty_name))
                    .map_or(Input::Other, Input::Scalar)
            } else {
                classified
            };
            (name, input)
        }
    }
}

fn classify(ty: &syn::Type) -> Input {
    match ty {
        syn::Type::Reference(reference) if reference.mutability.is_none() => {
            match reference.elem.as_ref() {
                syn::Type::Slice(slice) => integer_element(&slice.elem, false),
                inner => match (classify(inner), type_name(inner).as_deref()) {
                    (_, Some("str")) => Input::Text { owned: false },
                    (Input::Float, _) => Input::Float,
                    // A reference to a scalar would need a borrow in the harness.
                    _ => Input::Other,
                },
            }
        }
        syn::Type::Slice(slice) => integer_element(&slice.elem, false),
        syn::Type::Array(array) => match classify(&array.elem) {
            Input::Scalar(_) => Input::Scalar(render(ty)),
            other => other,
        },
        syn::Type::Path(path) => classify_path(ty, path),
        // `impl AsRef<[u8]>`, `impl Into<Arc<[u8]>>`, `impl AsRef<str>`
        syn::Type::ImplTrait(bounds) if reads_text_or_bytes(bounds) => Input::Text { owned: false },
        _ => Input::Other,
    }
}

fn reads_text_or_bytes(bounds: &syn::TypeImplTrait) -> bool {
    let bounds = bounds.to_token_stream();
    let converts = ["AsRef", "Into"]
        .iter()
        .any(|name| contains_ident(bounds.clone(), name));
    converts
        && ["u8", "str", "String"]
            .iter()
            .any(|name| contains_ident(bounds.clone(), name))
}

fn classify_path(ty: &syn::Type, path: &syn::TypePath) -> Input {
    let Some(last) = path.path.segments.last() else {
        return Input::Other;
    };
    let name = last.ident.to_string();
    let argument = match &last.arguments {
        syn::PathArguments::AngleBracketed(arguments) => {
            arguments.args.iter().find_map(|argument| match argument {
                syn::GenericArgument::Type(ty) => Some(ty),
                _ => None,
            })
        }
        _ => None,
    };
    match (name.as_str(), argument) {
        ("f32" | "f64", None) => Input::Float,
        ("bool" | "char", None) => Input::Scalar(name),
        ("String", None) => Input::Text { owned: true },
        (integer, None) if INTEGER_TYPES.contains(&integer) => Input::Scalar(name),
        ("Vec", Some(element)) => integer_element(element, true),
        ("Option", Some(inner)) => match classify(inner) {
            Input::Scalar(_) => Input::Scalar(render(ty)),
            Input::Float => Input::Float,
            _ => Input::Other,
        },
        _ => Input::Other,
    }
}

fn integer_element(element: &syn::Type, owned: bool) -> Input {
    match (classify(element), type_name(element)) {
        (Input::Float, _) => Input::Float,
        (Input::Scalar(_), Some(name)) if INTEGER_TYPES.contains(&name.as_str()) => {
            Input::IntegerSlice {
                element: name,
                owned,
            }
        }
        _ => Input::Other,
    }
}

fn render(ty: &syn::Type) -> String {
    ty.to_token_stream()
        .to_string()
        .replace(" < ", "<")
        .replace(" >", ">")
        .replace(" ;", ";")
}

#[derive(Default)]
struct BodyScan {
    operations: BTreeMap<&'static str, usize>,
    deletes: usize,
    side_effects: bool,
    uses_floats: bool,
    has_loop: bool,
    allocates: bool,
}

impl BodyScan {
    fn count(&mut self, operation: &'static str) {
        *self.operations.entry(operation).or_default() += 1;
    }
}

impl<'ast> Visit<'ast> for BodyScan {
    // A nested `fn` is visited as a function of its own.
    fn visit_item_fn(&mut self, _: &'ast syn::ItemFn) {}

    fn visit_expr_binary(&mut self, expr: &'ast syn::ExprBinary) {
        use syn::BinOp;
        let is_string = |side: &syn::Expr| matches!(side, syn::Expr::Lit(lit) if matches!(lit.lit, syn::Lit::Str(_)));
        match expr.op {
            BinOp::Div(_) | BinOp::Rem(_) | BinOp::DivAssign(_) | BinOp::RemAssign(_) => {
                // Dividing by a literal cannot fail.
                if !matches!(expr.right.as_ref(), syn::Expr::Lit(_)) {
                    self.count("division");
                }
            }
            BinOp::Add(_)
            | BinOp::Sub(_)
            | BinOp::Mul(_)
            | BinOp::Shl(_)
            | BinOp::AddAssign(_)
            | BinOp::SubAssign(_)
            | BinOp::MulAssign(_)
            | BinOp::ShlAssign(_)
                if !is_string(&expr.left) && !is_string(&expr.right) =>
            {
                self.count("arithmetic");
            }
            _ => {}
        }
        visit::visit_expr_binary(self, expr);
    }

    fn visit_expr_index(&mut self, expr: &'ast syn::ExprIndex) {
        if matches!(expr.index.as_ref(), syn::Expr::Range(_)) {
            self.count("slicing");
        } else {
            self.count("indexing");
        }
        visit::visit_expr_index(self, expr);
    }

    fn visit_expr_cast(&mut self, expr: &'ast syn::ExprCast) {
        if type_name(&expr.ty).is_some_and(|name| INTEGER_TYPES.contains(&name.as_str())) {
            self.count("integer cast");
        } else if matches!(type_name(&expr.ty).as_deref(), Some("f32" | "f64")) {
            self.uses_floats = true;
        }
        visit::visit_expr_cast(self, expr);
    }

    fn visit_expr_while(&mut self, expr: &'ast syn::ExprWhile) {
        self.has_loop = true;
        visit::visit_expr_while(self, expr);
    }

    fn visit_expr_loop(&mut self, expr: &'ast syn::ExprLoop) {
        self.has_loop = true;
        visit::visit_expr_loop(self, expr);
    }

    fn visit_expr_for_loop(&mut self, expr: &'ast syn::ExprForLoop) {
        self.has_loop = true;
        visit::visit_expr_for_loop(self, expr);
    }

    fn visit_lit_float(&mut self, _: &'ast syn::LitFloat) {
        self.uses_floats = true;
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let method = call.method.to_string();
        if method == "unwrap" || method == "expect" {
            self.count("unwrap");
        }
        self.allocates |= ALLOCATING_METHODS.contains(&method.as_str());
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_await(&mut self, expr: &'ast syn::ExprAwait) {
        self.side_effects = true;
        visit::visit_expr_await(self, expr);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let name = mac
            .path
            .segments
            .last()
            .map(|segment| segment.ident.to_string());
        match name.as_deref() {
            Some("panic" | "unreachable" | "todo" | "unimplemented") => self.count("panic"),
            Some("print" | "println" | "eprint" | "eprintln") => self.side_effects = true,
            Some("format" | "vec") => self.allocates = true,
            _ => {}
        }
        visit::visit_macro(self, mac);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let segments: Vec<String> = path
            .segments
            .iter()
            .map(|segment| segment.ident.to_string())
            .collect();
        self.allocates |= segments
            .iter()
            .any(|segment| ALLOCATING_TYPES.contains(&segment.as_str()));
        let last = segments.last().map(String::as_str);
        if matches!(last, Some("remove_dir_all" | "remove_file" | "remove_dir"))
            || segments.ends_with(&["trash".to_string(), "delete".to_string()])
        {
            self.deletes += 1;
        }
        if segments.iter().any(|segment| {
            matches!(
                segment.as_str(),
                "fs" | "File" | "Command" | "SystemTime" | "Instant" | "TcpStream" | "stdin"
            )
        }) || segments.first().is_some_and(|first| first == "env")
            || segments.starts_with(&["std".to_string(), "env".to_string()])
        {
            self.side_effects = true;
        }
        visit::visit_path(self, path);
    }
}

// -- fuzz packages ------------------------------------------------------------

/// `fuzz/` packages next to the workspace root or a member, recognized by
/// `[package.metadata] cargo-fuzz = true`. They are packages of their own and
/// therefore not part of the ingested workspace.
fn fuzz_packages(workspace: &Workspace) -> BTreeSet<PathBuf> {
    std::iter::once(workspace.root.as_path())
        .chain(workspace.crates.iter().map(|krate| krate.root.as_path()))
        .map(|root| root.join("fuzz"))
        .filter(|dir| {
            read_toml(&dir.join("Cargo.toml")).is_some_and(|manifest| {
                lookup(&manifest, &["package", "metadata", "cargo-fuzz"])
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false)
            })
        })
        .collect()
}

/// The `[[bin]]` targets of a cargo-fuzz package.
fn fuzz_targets(dir: &Path) -> Vec<(PathBuf, String)> {
    let package = dir.parent().unwrap_or(dir);
    read_toml(&dir.join("Cargo.toml"))
        .as_ref()
        .and_then(|manifest| manifest.get("bin")?.as_array())
        .into_iter()
        .flatten()
        .filter_map(|bin| bin.get("name")?.as_str())
        .map(|name| (package.to_path_buf(), name.to_string()))
        .collect()
}

fn scan_fuzz_targets(dir: &Path, scan: &mut Scan) {
    let Ok(entries) = std::fs::read_dir(dir.join("fuzz_targets")) else {
        return;
    };
    for path in entries.flatten().map(|entry| entry.path()) {
        if path.extension().is_some_and(|extension| extension == "rs")
            && let Ok(source) = std::fs::read_to_string(&path)
            && let Ok(tokens) = source.parse::<TokenStream>()
        {
            collect_idents(tokens, &mut scan.named_in_fuzz_target);
        }
    }
}

// -- checks -------------------------------------------------------------------

fn read_toml(path: &Path) -> Option<toml::Value> {
    toml::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

fn lookup<'v>(value: &'v toml::Value, path: &[&str]) -> Option<&'v toml::Value> {
    path.iter().try_fold(value, |value, key| value.get(key))
}

fn checks(
    workspace: &Workspace,
    scan: &Scan,
    candidates: &[Candidate],
    fuzz_dirs: &BTreeSet<PathBuf>,
) -> Vec<Check> {
    let root_manifest = read_toml(&workspace.root.join("Cargo.toml"));
    let manifests: Vec<(&CrateInfo, Option<toml::Value>)> = workspace
        .crates
        .iter()
        .map(|krate| (krate, read_toml(&krate.manifest_path)))
        .collect();
    let workflows = workflow_text(&workspace.root);
    vec![
        toolchain_check(&workspace.root),
        lints_check(root_manifest.as_ref(), &manifests),
        unsafe_check(root_manifest.as_ref(), &manifests, scan),
        overflow_check(workspace),
        dependency_policy_check(&workspace.root, &workflows),
        mutation_check(&workspace.root, &workflows, candidates),
        property_test_check(workspace, candidates),
        fuzzing_check(&workspace.root, fuzz_dirs, candidates),
        kani_check(scan, candidates),
    ]
}

fn check(id: &'static str, status: CheckStatus, evidence: impl Into<String>) -> Check {
    Check {
        id,
        status,
        evidence: evidence.into(),
        next_step: None,
    }
}

fn gap(
    id: &'static str,
    status: CheckStatus,
    evidence: impl Into<String>,
    next_step: impl Into<String>,
) -> Check {
    Check {
        next_step: Some(next_step.into()),
        ..check(id, status, evidence)
    }
}

fn toolchain_check(root: &Path) -> Check {
    const ID: &str = "pinned-toolchain";
    let channel = read_toml(&root.join("rust-toolchain.toml"))
        .or_else(|| read_toml(&root.join("rust-toolchain")))
        .and_then(|file| {
            lookup(&file, &["toolchain", "channel"])
                .and_then(toml::Value::as_str)
                .map(str::to_string)
        })
        .or_else(|| {
            // The legacy file may hold the bare channel name.
            let text = std::fs::read_to_string(root.join("rust-toolchain")).ok()?;
            let line = text.trim();
            (!line.is_empty() && !line.contains('\n')).then(|| line.to_string())
        });
    let pin = "set an exact version (channel = \"1.xx.y\") in rust-toolchain.toml";
    match channel {
        None => gap(ID, CheckStatus::Missing, "no rust-toolchain.toml", pin),
        Some(channel) if channel.chars().any(|c| c.is_ascii_digit()) => {
            check(ID, CheckStatus::Present, format!("channel {channel}"))
        }
        Some(channel) => gap(
            ID,
            CheckStatus::Partial,
            format!("channel \"{channel}\" moves with every release"),
            pin,
        ),
    }
}

fn inherits_workspace_lints(manifest: Option<&toml::Value>) -> bool {
    manifest
        .and_then(|manifest| lookup(manifest, &["lints", "workspace"]))
        .and_then(toml::Value::as_bool)
        .unwrap_or(false)
}

/// Whether a `[lints]` table decides anything about the code. Declaring
/// `cfg(kani)` in `unexpected_cfgs` does not.
fn sets_a_lint(lints: &toml::Value) -> bool {
    lints.as_table().is_some_and(|lints| {
        lints.values().any(|tool| match tool {
            toml::Value::Table(tool) => tool.keys().any(|lint| lint != "unexpected_cfgs"),
            workspace => workspace.as_bool() == Some(true),
        })
    })
}

fn lints_check(
    root: Option<&toml::Value>,
    manifests: &[(&CrateInfo, Option<toml::Value>)],
) -> Check {
    const ID: &str = "lint-policy";
    let shared = root
        .and_then(|root| lookup(root, &["workspace", "lints"]))
        .is_some_and(sets_a_lint);
    let without: Vec<&str> = manifests
        .iter()
        .filter(|(_, manifest)| {
            let own = manifest
                .as_ref()
                .and_then(|manifest| manifest.get("lints"))
                .is_some_and(sets_a_lint);
            !own || (!shared && inherits_workspace_lints(manifest.as_ref()))
        })
        .map(|(krate, _)| krate.name.as_str())
        .collect();
    if without.is_empty() {
        return check(ID, CheckStatus::Present, "every crate sets lints");
    }
    if shared {
        return gap(
            ID,
            CheckStatus::Partial,
            format!("[workspace.lints] is not inherited by {}", list(&without)),
            "add [lints] workspace = true to these crates; Cargo at most warns about it, since 1.100",
        );
    }
    let status = if without.len() == manifests.len() {
        CheckStatus::Missing
    } else {
        CheckStatus::Partial
    };
    gap(
        ID,
        status,
        format!("no lints set in {}", list(&without)),
        "declare [workspace.lints] once and inherit it in every crate",
    )
}

/// `unsafe_code = "forbid"`/`"deny"`, plain or as `{ level = ".." }`.
fn lint_table_unsafe_policy(lints: Option<&toml::Value>) -> UnsafePolicy {
    match lints
        .and_then(|lints| lookup(lints, &["rust", "unsafe_code"]))
        .and_then(|lint| lint.as_str().or_else(|| lint.get("level")?.as_str()))
    {
        Some("forbid") => UnsafePolicy::Forbid,
        Some("deny") => UnsafePolicy::Deny,
        _ => UnsafePolicy::None,
    }
}

fn unsafe_check(
    root: Option<&toml::Value>,
    manifests: &[(&CrateInfo, Option<toml::Value>)],
    scan: &Scan,
) -> Check {
    const ID: &str = "unsafe-policy";
    let shared = lint_table_unsafe_policy(root.and_then(|r| lookup(r, &["workspace", "lints"])));
    let mut open = Vec::new();
    let mut denying = Vec::new();
    for (krate, manifest) in manifests {
        if scan.crates_with_unsafe.contains(&krate.name) {
            continue;
        }
        let own = manifest.as_ref().and_then(|manifest| manifest.get("lints"));
        let crate_attr = if scan.crates_forbidding_unsafe.contains(&krate.name) {
            UnsafePolicy::Forbid
        } else if scan.crates_denying_unsafe.contains(&krate.name) {
            UnsafePolicy::Deny
        } else {
            UnsafePolicy::None
        };
        let inherited = if inherits_workspace_lints(manifest.as_ref()) {
            shared
        } else {
            UnsafePolicy::None
        };
        let effective = crate_attr
            .stronger(lint_table_unsafe_policy(own))
            .stronger(inherited);
        match effective {
            UnsafePolicy::Forbid => {}
            UnsafePolicy::Deny => denying.push(krate.name.as_str()),
            UnsafePolicy::None => open.push(krate.name.as_str()),
        }
    }
    let with_unsafe: Vec<&str> = scan.crates_with_unsafe.iter().map(String::as_str).collect();
    let suffix = if with_unsafe.is_empty() {
        String::new()
    } else {
        format!("; unsafe code in {}", list(&with_unsafe))
    };
    if open.is_empty() && denying.is_empty() {
        return check(
            ID,
            CheckStatus::Present,
            if with_unsafe.is_empty() {
                "unsafe code is ruled out in every crate".to_string()
            } else {
                format!(
                    "unsafe code in {}; every other crate rules it out",
                    list(&with_unsafe)
                )
            },
        );
    }
    if open.is_empty() {
        let suggestion = if denying
            .iter()
            .any(|name| scan.crates_with_unsafe_elsewhere.contains(*name))
        {
            "use #![forbid(unsafe_code)] instead of deny so #[allow(unsafe_code)] cannot override it"
        } else {
            "set unsafe_code = \"forbid\" instead of \"deny\" under [workspace.lints.rust]"
        };
        return gap(
            ID,
            CheckStatus::Partial,
            format!(
                "{} uses deny(unsafe_code), which #[allow(unsafe_code)] can override{suffix}",
                list(&denying)
            ),
            suggestion,
        );
    }
    let status = if open.len() == manifests.len() {
        CheckStatus::Missing
    } else {
        CheckStatus::Partial
    };
    // The lint table also covers tests and examples, the attribute does not.
    let suggestion = if open
        .iter()
        .any(|name| scan.crates_with_unsafe_elsewhere.contains(*name))
    {
        "add #![forbid(unsafe_code)] to the library and binary roots; the unsafe code in tests, examples or build.rs stays possible"
    } else {
        "set unsafe_code = \"forbid\" under [workspace.lints.rust]"
    };
    let detail = if denying.is_empty() {
        format!(
            "no unsafe code in {}, but nothing rules it out{suffix}",
            list(&open)
        )
    } else {
        format!(
            "no unsafe code in {}, but nothing rules it out; {} uses deny instead of forbid{suffix}",
            list(&open),
            list(&denying)
        )
    };
    gap(ID, status, detail, suggestion)
}

fn overflow_check(workspace: &Workspace) -> Check {
    const ID: &str = "release-overflow-checks";
    if !crate::rules::release_profile::workspace_builds_binaries(workspace) {
        return check(
            ID,
            CheckStatus::NotApplicable,
            "no binary target; the profile of the final binary decides",
        );
    }
    match crate::rules::release_profile::resolve(&workspace.root) {
        Err(err) => check(ID, CheckStatus::Missing, err.to_string()),
        Ok(profiles) => {
            let enabled = profiles
                .release
                .setting("overflow-checks")
                .and_then(|setting| setting.value.as_bool())
                .unwrap_or(false);
            if enabled {
                check(
                    ID,
                    CheckStatus::Present,
                    "overflow-checks = true in the release profile",
                )
            } else {
                gap(
                    ID,
                    CheckStatus::Missing,
                    "integer overflow wraps silently in release builds",
                    "set overflow-checks = true under [profile.release]; measure first where speed or WebAssembly size matters",
                )
            }
        }
    }
}

/// The text of every GitHub workflow, for "does CI name this tool" lookups.
fn workflow_text(root: &Path) -> String {
    let Ok(entries) = std::fs::read_dir(root.join(".github/workflows")) else {
        return String::new();
    };
    entries
        .flatten()
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .collect()
}

fn first_existing<'p>(root: &Path, paths: &[&'p str]) -> Option<&'p str> {
    paths.iter().copied().find(|path| root.join(path).exists())
}

fn dependency_policy_check(root: &Path, workflows: &str) -> Check {
    const ID: &str = "dependency-policy";
    let config = [
        "deny.toml",
        ".deny.toml",
        ".cargo/deny.toml",
        ".cargo/audit.toml",
    ];
    if let Some(path) = first_existing(root, &config) {
        return check(ID, CheckStatus::Present, path);
    }
    let named = [
        "cargo-deny",
        "cargo deny",
        "cargo-audit",
        "cargo audit",
        "osv-scanner",
    ]
    .into_iter()
    .find(|tool| workflows.contains(tool));
    match named {
        Some(tool) => check(ID, CheckStatus::Present, format!("a workflow names {tool}")),
        None => gap(
            ID,
            CheckStatus::Missing,
            "no cargo-deny or cargo-audit configuration or workflow step",
            "cargo deny init",
        ),
    }
}

fn count(candidates: &[Candidate], techniques: &[Technique]) -> usize {
    candidates
        .iter()
        .filter(|candidate| techniques.contains(&candidate.technique))
        .count()
}

fn mutation_check(root: &Path, workflows: &str, candidates: &[Candidate]) -> Check {
    const ID: &str = "mutation-testing";
    if let Some(path) = first_existing(
        root,
        &[".cargo/mutants.toml", "mutants.out", ".judge/mutants.out"],
    ) {
        return check(ID, CheckStatus::Present, path);
    }
    if workflows.contains("cargo mutants") || workflows.contains("cargo-mutants") {
        return check(ID, CheckStatus::Present, "a workflow names cargo-mutants");
    }
    // Start where a missed safeguard costs most, else at any other candidate.
    let start = candidates.first().map_or(String::new(), |first| {
        format!(" --mutants-file {}", first.file.display())
    });
    gap(
        ID,
        CheckStatus::Missing,
        "no cargo-mutants configuration, report or workflow step",
        format!(
            "check that the tests only touch temporary directories, then cargo judge assurance run{start}"
        ),
    )
}

fn property_test_check(workspace: &Workspace, candidates: &[Candidate]) -> Check {
    const ID: &str = "property-tests";
    let using: BTreeSet<&str> = workspace
        .crates
        .iter()
        .flat_map(|krate| &krate.dependencies)
        .filter(|dependency| PROPERTY_TEST_CRATES.contains(&dependency.name.as_str()))
        .map(|dependency| dependency.name.as_str())
        .collect();
    let fitting = candidates.len() - count(candidates, &[Technique::MutationTesting]);
    if !using.is_empty() {
        let using: Vec<&str> = using.into_iter().collect();
        check(ID, CheckStatus::Present, format!("uses {}", list(&using)))
    } else if fitting == 0 {
        check(
            ID,
            CheckStatus::NotApplicable,
            "no function with generatable inputs found",
        )
    } else {
        gap(
            ID,
            CheckStatus::Missing,
            format!("no property-test crate; {fitting} functions have generatable inputs"),
            "cargo add --dev proptest",
        )
    }
}

fn fuzzing_check(root: &Path, fuzz_dirs: &BTreeSet<PathBuf>, candidates: &[Candidate]) -> Check {
    const ID: &str = "fuzzing";
    let parsers = count(candidates, &[Technique::Fuzzing]);
    if !fuzz_dirs.is_empty() {
        let shown: Vec<String> = fuzz_dirs
            .iter()
            .map(|dir| dir.strip_prefix(root).unwrap_or(dir).display().to_string())
            .collect();
        let shown: Vec<&str> = shown.iter().map(String::as_str).collect();
        check(ID, CheckStatus::Present, list(&shown))
    } else if parsers == 0 {
        check(
            ID,
            CheckStatus::NotApplicable,
            "no parser-like function found",
        )
    } else {
        gap(
            ID,
            CheckStatus::Missing,
            format!(
                "no cargo-fuzz package; {parsers} functions turn text or bytes into a Result or Option"
            ),
            "cargo fuzz init (needs a nightly toolchain)",
        )
    }
}

fn kani_check(scan: &Scan, candidates: &[Candidate]) -> Check {
    const ID: &str = "model-checking";
    let unchecked: Vec<&str> = scan
        .kani_contracts
        .iter()
        .filter(|(name, _)| !scan.kani_checked_contracts.contains(last_segment(name)))
        .map(|(_, location)| location.as_str())
        .collect();
    if !unchecked.is_empty() {
        return gap(
            ID,
            CheckStatus::Partial,
            format!(
                "kani contract without a proof_for_contract harness: {}",
                list(&unchecked)
            ),
            "add #[kani::proof_for_contract(..)], or run cargo kani autoharness",
        );
    }
    if scan.kani_harnesses > 0 {
        return check(
            ID,
            CheckStatus::Present,
            format!("{} kani harnesses", scan.kani_harnesses),
        );
    }
    let fitting = count(candidates, &[Technique::Kani, Technique::KaniBounded]);
    if fitting == 0 {
        return check(
            ID,
            CheckStatus::NotApplicable,
            "no function with bounded inputs found",
        );
    }
    gap(
        ID,
        CheckStatus::Missing,
        format!("no kani harness; {fitting} functions take integers or integer slices only"),
        "cargo judge assurance --harness <item> prints a starting point",
    )
}

/// Up to three names, then the number of the rest.
fn list(names: &[&str]) -> String {
    const SHOWN: usize = 3;
    let shown = names[..names.len().min(SHOWN)].join(", ");
    match names.len().saturating_sub(SHOWN) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

// -- harness ------------------------------------------------------------------

/// The Kani harness for `item`, or why there is none. The harness proves the
/// absence of panics, overflow and out-of-bounds access; the property itself
/// has to come from someone who knows what the function promises.
pub fn kani_harness(report: &AssuranceReport, item: &str) -> Result<String, String> {
    let matches: Vec<&Candidate> = report
        .candidates
        .iter()
        .filter(|candidate| {
            candidate.technique != Technique::MutationTesting
                && (candidate.item == item || candidate.item.ends_with(&format!("::{item}")))
        })
        .collect();
    let candidate = match matches.as_slice() {
        [] => {
            return Err(format!(
                "no candidate named `{item}`; cargo judge assurance --format json lists them"
            ));
        }
        [candidate] => candidate,
        several => {
            let places: Vec<String> = several
                .iter()
                .map(|found| format!("{} ({}:{})", found.item, found.file.display(), found.line))
                .collect();
            return Err(format!("`{item}` is ambiguous: {}", places.join(", ")));
        }
    };
    let provable = candidate
        .inputs
        .iter()
        .all(|(_, input)| matches!(input, Input::Scalar(_) | Input::IntegerSlice { .. }));
    if !provable {
        return Err(format!(
            "`{}` takes text or floating point, which Kani does not cover well; the fitting technique is {}",
            candidate.item,
            candidate.technique.label()
        ));
    }
    let costly = if matches!(
        candidate.technique,
        Technique::Kani | Technique::KaniBounded
    ) {
        String::new()
    } else {
        format!(
            "// Kani may run out of memory here (heap data, parsing); {} is the usual technique.\n",
            candidate.technique.label()
        )
    };

    let name = last_segment(&candidate.item);
    let mut setup = String::new();
    let mut arguments = Vec::new();
    let mut bounded = false;
    for (parameter, input) in &candidate.inputs {
        match input {
            Input::IntegerSlice { element, owned } => {
                bounded = true;
                setup.push_str(&format!(
                    "        let {parameter}: [{element}; {HARNESS_SLICE_LEN}] = kani::any();\n        \
                     let {parameter}_len: usize = kani::any_where(|len| *len <= {HARNESS_SLICE_LEN});\n"
                ));
                arguments.push(if *owned {
                    format!("{parameter}[..{parameter}_len].to_vec()")
                } else {
                    format!("&{parameter}[..{parameter}_len]")
                });
            }
            Input::Scalar(ty) => {
                setup.push_str(&format!("        let {parameter}: {ty} = kani::any();\n"));
                arguments.push(parameter.clone());
            }
            Input::Text { .. } | Input::Float | Input::Other => {}
        }
    }
    let unwind = if bounded || candidate.has_loop {
        format!(
            "    #[kani::unwind({})] // raise it if Kani reports an unwinding assertion\n",
            HARNESS_SLICE_LEN + 1
        )
    } else {
        String::new()
    };
    Ok(format!(
        "{costly}// Paste into {file}, then run: cargo kani --harness {name}_never_fails\n\
         // Once per workspace, in the [lints.rust] table that applies to the crate:\n\
         // unexpected_cfgs = {{ level = \"warn\", check-cfg = ['cfg(kani)'] }}\n\
         #[cfg(kani)]\n\
         mod {name}_proofs {{\n    \
             use super::*;\n\n    \
             #[kani::proof]\n{unwind}    \
             fn {name}_never_fails() {{\n        \
                 // kani::any() also tries inputs no caller passes. Where callers guarantee\n        \
                 // more, such as an offset within a slice, use kani::any_where(..).\n{setup}        \
                 let _result = {item}({arguments});\n        \
                 // Covers panics, overflow and bounds. Add what the result must satisfy:\n        \
                 // assert!(..);\n    \
             }}\n\
         }}\n",
        file = candidate.file.display(),
        item = candidate.item,
        arguments = arguments.join(", "),
    ))
}

#[cfg(test)]
#[path = "assurance_tests.rs"]
mod tests;
