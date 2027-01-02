//! What stands between the crates of a workspace and a good release on
//! crates.io: what the registry refuses, what a visitor misses, and which code
//! deserves a second look before others depend on it.
//!
//! Only crates that can be published are examined; a README example, benchmarks
//! and docs.rs settings are asked of libraries only. Everything is read from
//! manifests, files and source; the package content comes from `cargo package
//! --list`, which builds nothing. The registry itself is never asked.
//!
//! ## Checks and leads
//!
//! A *check* states a fact. `Blocked` means that cargo or crates.io refuses the
//! crate as it is; only that fails the command. `Gap` means that something
//! users look for is missing.
//!
//! A *lead* is a place where a known trap is possible, found by syntax alone:
//! `"inf".parse::<f64>()` succeeds, `&s[..n]` panics inside a character. Most
//! leads turn out harmless, so they never fail the command. Each kind comes with
//! the question that settles it.

use crate::functions::{FunctionSite, type_name, walk_functions};
use crate::ingest::{CrateInfo, Workspace};
use cargo_metadata::{DependencyKind, MetadataCommand, Package};
use quote::ToTokens;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;
use syn::visit::{self, Visit};

/// Bump when the JSON shape changes.
pub const PUBLISH_SCHEMA_VERSION: u32 = 1;

/// Category slugs of crates.io, from `src/boot/categories.toml` in its
/// repository (2026-12-31). crates.io drops an unknown slug with a warning.
const CATEGORIES: &str = include_str!("data/crates_io_categories.txt");

// Limits from crates.io, `src/controllers/krate/publish.rs`.
const MAX_DESCRIPTION_BYTES: usize = 1000;
const MAX_KEYWORDS: usize = 5;
const MAX_KEYWORD_BYTES: usize = 20;
const MAX_CATEGORIES: usize = 5;

/// Test data and similar files are worth a mention from this size on.
const LARGE_EXTRAS_BYTES: u64 = 500 * 1024;
const LARGEST_FILES_SHOWN: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PublishStatus {
    Ok,
    /// Something users look for is missing.
    Gap,
    /// cargo or crates.io refuses the crate.
    Blocked,
}

impl PublishStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Gap => "gap",
            Self::Blocked => "blocked",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct PublishCheck {
    pub id: &'static str,
    pub status: PublishStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PackagedFile {
    pub path: String,
    pub bytes: u64,
}

/// What `cargo package` would put into the archive, before compression.
#[derive(Debug, Clone, Serialize)]
pub struct PackageContent {
    pub files: usize,
    pub bytes: u64,
    pub largest: Vec<PackagedFile>,
}

#[derive(Debug, Serialize)]
pub struct CrateReadiness {
    pub name: String,
    pub version: String,
    pub checks: Vec<PublishCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<PackageContent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeadKind {
    StrSlice,
    AddressKey,
    BoundaryPanic,
    Recursion,
    SilentLimit,
    FloatParse,
    PlaceholderReplace,
    SilentDefault,
    ShiftInLoop,
    CharsCollected,
    UnicodeCase,
}

impl LeadKind {
    pub const fn label(self) -> &'static str {
        match self {
            Self::StrSlice => "text cut at a computed length",
            Self::AddressKey => "address and length used as a key",
            Self::BoundaryPanic => "exported function that can panic",
            Self::Recursion => "recursion without a visible limit",
            Self::SilentLimit => "limit that ends the work without a word",
            Self::FloatParse => "float parsed without a finite check",
            Self::PlaceholderReplace => "placeholder replaced as plain text",
            Self::SilentDefault => "default value that may hide a failure",
            Self::ShiftInLoop => "variable bit shift inside a loop",
            Self::CharsCollected => "whole text collected as chars",
            Self::UnicodeCase => "Unicode case folding",
        }
    }

    /// What decides whether a lead of this kind is a defect.
    pub const fn question(self) -> &'static str {
        match self {
            Self::StrSlice => {
                "Can the cut fall inside a multi-byte character? `get(..n)` or `strip_prefix` cannot panic."
            }
            Self::AddressKey => {
                "Does the text outlive the key? A freed address is used again, and a cache then returns the wrong entry."
            }
            Self::BoundaryPanic => {
                "Can the caller pass a length or index that panics? In WebAssembly that is a trap, not an error."
            }
            Self::Recursion => {
                "How deep can hostile input nest? A thread has 2 MiB of stack by default."
            }
            Self::SilentLimit => {
                "Does the caller learn that the limit was reached? An empty result reads as \"nothing found\"."
            }
            Self::FloatParse => {
                "Does the format allow `inf`, `nan` and `1.`? `str::parse` accepts them."
            }
            Self::PlaceholderReplace => {
                "Can one name be the start of another (`$x` in `$x_total`), or stand inside a string?"
            }
            Self::SilentDefault => {
                "Does this turn an error or missing value into an empty/default value that looks valid?"
            }
            Self::ShiftInLoop => {
                "Can the shift distance reach the type width? In release builds it wraps and can loop forever."
            }
            Self::CharsCollected => {
                "Can large input get here? This takes four bytes per character; `char_indices` reads in place."
            }
            Self::UnicodeCase => {
                "Does the specification compare ASCII only? Then `K` (Kelvin sign) must not equal `k`."
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Lead {
    pub kind: LeadKind,
    #[serde(rename = "crate")]
    pub krate: String,
    pub item: String,
    pub file: PathBuf,
    pub line: usize,
}

#[derive(Debug, Serialize)]
pub struct PublishReport {
    pub schema_version: u32,
    pub crates: Vec<CrateReadiness>,
    /// Workspace crates with `publish = false`.
    pub not_published: Vec<String>,
    pub leads: Vec<Lead>,
    /// The question that settles each kind of lead that occurs.
    pub questions: BTreeMap<LeadKind, &'static str>,
    pub analysis_errors: Vec<String>,
}

impl PublishReport {
    pub fn is_blocked(&self) -> bool {
        self.crates
            .iter()
            .flat_map(|krate| &krate.checks)
            .any(|check| check.status == PublishStatus::Blocked)
    }
}

/// Examines every crate of the workspace that can be published, or only those
/// named in `only`.
pub fn analyze(
    workspace: &Workspace,
    only: &[String],
) -> Result<PublishReport, cargo_metadata::Error> {
    let metadata = MetadataCommand::new()
        .manifest_path(workspace.root.join("Cargo.toml"))
        .no_deps()
        .exec()?;
    let mut packages: Vec<&Package> = metadata.packages.iter().collect();
    packages.sort_by(|left, right| left.name.cmp(&right.name));
    let (published, internal): (Vec<&Package>, Vec<&Package>) = packages
        .into_iter()
        .partition(|package| package.publish.as_ref().is_none_or(|to| !to.is_empty()));
    let not_published: Vec<String> = internal.iter().map(|p| p.name.to_string()).collect();

    let mut errors = Vec::new();
    let mut crates = Vec::new();
    let mut leads = Vec::new();
    for package in published {
        if !only.is_empty() && !only.iter().any(|name| *name == *package.name) {
            continue;
        }
        let Some(krate) = workspace.crates.iter().find(|k| *k.name == *package.name) else {
            continue;
        };
        let files = match packaged_files(package, krate) {
            Ok(files) => Some(files),
            Err(err) => {
                errors.push(format!("{}: {err}", package.name));
                None
            }
        };
        let mut checks = vec![
            accepted_check(package, &not_published),
            metadata_check(package),
            readme_check(package, krate),
        ];
        checks.extend(docs_rs_check(package));
        if let Some(files) = &files {
            checks.push(license_file_check(files));
            checks.push(content_check(files));
        }
        checks.extend(benchmark_check(package));
        let let_chain = find_leads(workspace, krate, &mut leads, &mut errors);
        checks.extend(let_chain.and_then(|place| let_chain_check(package, &place)));
        crates.push(CrateReadiness {
            name: package.name.to_string(),
            version: package.version.to_string(),
            checks,
            package: files.map(summarize),
        });
    }
    leads.sort_by(|left: &Lead, right: &Lead| {
        (left.kind, &left.file, left.line).cmp(&(right.kind, &right.file, right.line))
    });
    let questions = leads
        .iter()
        .map(|lead| (lead.kind, lead.kind.question()))
        .collect();
    Ok(PublishReport {
        schema_version: PUBLISH_SCHEMA_VERSION,
        crates,
        not_published,
        leads,
        questions,
        analysis_errors: errors,
    })
}

fn check(id: &'static str, status: PublishStatus, detail: impl Into<String>) -> PublishCheck {
    PublishCheck {
        id,
        status,
        detail: detail.into(),
    }
}

/// `problems` joined as one finding of the given status, or `fine`.
fn verdict(
    id: &'static str,
    status: PublishStatus,
    problems: &[String],
    fine: impl Into<String>,
) -> PublishCheck {
    if problems.is_empty() {
        check(id, PublishStatus::Ok, fine)
    } else {
        check(id, status, problems.join("; "))
    }
}

/// A library others build on. A crate whose program is built by default is used
/// as a program, even when it has a library target as well.
fn is_library(package: &Package) -> bool {
    let has_program = package
        .targets
        .iter()
        .any(|target| target.is_bin() && target.required_features.is_empty());
    package.targets.iter().any(|target| target.is_lib()) && !has_program
}

fn is_blank(text: Option<&String>) -> bool {
    text.is_none_or(|text| text.trim().is_empty())
}

/// What makes `cargo publish` fail.
fn accepted_check(package: &Package, not_published: &[String]) -> PublishCheck {
    let mut problems = Vec::new();
    if is_blank(package.description.as_ref()) {
        problems.push("no description".to_string());
    }
    if package
        .description
        .as_ref()
        .is_some_and(|text| text.len() > MAX_DESCRIPTION_BYTES)
    {
        problems.push(format!("description over {MAX_DESCRIPTION_BYTES} bytes"));
    }
    if is_blank(package.license.as_ref()) && package.license_file.is_none() {
        problems.push("neither license nor license-file".to_string());
    }
    if package.keywords.len() > MAX_KEYWORDS {
        problems.push(format!(
            "{} keywords, {MAX_KEYWORDS} are allowed",
            package.keywords.len()
        ));
    }
    for keyword in &package.keywords {
        if !is_valid_keyword(keyword) {
            problems.push(format!(
                "keyword \"{keyword}\" (at most {MAX_KEYWORD_BYTES} ASCII letters, digits, _, - or +, no space)"
            ));
        }
    }
    if package.categories.len() > MAX_CATEGORIES {
        problems.push(format!(
            "{} categories, {MAX_CATEGORIES} are allowed",
            package.categories.len()
        ));
    }
    // cargo drops the path of a dev-dependency without a version.
    for dependency in package
        .dependencies
        .iter()
        .filter(|dependency| dependency.path.is_some())
        .filter(|dependency| dependency.kind != DependencyKind::Development)
    {
        if not_published.contains(&dependency.name) {
            problems.push(format!(
                "depends on {}, which has publish = false",
                dependency.name
            ));
        } else if dependency.req.comparators.is_empty() {
            problems.push(format!(
                "path dependency {} has no version",
                dependency.name
            ));
        }
    }
    verdict(
        "accepted",
        PublishStatus::Blocked,
        &problems,
        "nothing cargo or crates.io would refuse",
    )
}

fn is_valid_keyword(keyword: &str) -> bool {
    keyword.len() <= MAX_KEYWORD_BYTES
        && keyword.starts_with(|c: char| c.is_ascii_alphanumeric())
        && keyword
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-+".contains(c))
}

fn metadata_check(package: &Package) -> PublishCheck {
    let mut problems = Vec::new();
    let missing: Vec<&str> = [
        ("keywords", package.keywords.is_empty()),
        ("categories", package.categories.is_empty()),
        ("repository", is_blank(package.repository.as_ref())),
        ("rust-version", package.rust_version.is_none()),
    ]
    .into_iter()
    .filter_map(|(field, missing)| missing.then_some(field))
    .collect();
    if !missing.is_empty() {
        problems.push(format!("no {}", missing.join(", ")));
    }
    for category in &package.categories {
        if !CATEGORIES.lines().any(|known| known == category) {
            problems.push(format!("crates.io has no category \"{category}\""));
        }
    }
    let unused = MAX_KEYWORDS.saturating_sub(package.keywords.len());
    if !package.keywords.is_empty() && unused > 0 {
        problems.push(format!("{unused} of {MAX_KEYWORDS} keywords unused"));
    }
    verdict(
        "metadata",
        PublishStatus::Gap,
        &problems,
        "keywords, categories, repository and rust-version are set",
    )
}

fn readme_check(package: &Package, krate: &CrateInfo) -> PublishCheck {
    const ID: &str = "readme";
    let text = package
        .readme
        .as_ref()
        .and_then(|path| std::fs::read_to_string(krate.root.join(path)).ok());
    let Some(text) = text else {
        return check(
            ID,
            PublishStatus::Gap,
            "no README: the crate page stays empty",
        );
    };
    let mut problems = Vec::new();
    for requirement in outdated_requirements(&text, package) {
        problems.push(format!(
            "says {} = \"{requirement}\", which does not match {}",
            package.name, package.version
        ));
    }
    if is_library(package) {
        let has_example = ["```rust", "```rs"]
            .iter()
            .any(|fence| text.contains(fence));
        if !has_example {
            problems.push("no Rust example".to_string());
        } else if !readme_is_tested(krate) {
            problems.push("examples are not compiled as doctests".to_string());
        }
    }
    verdict(ID, PublishStatus::Gap, &problems, "present and up to date")
}

/// Version requirements for the crate itself in the README's TOML snippets that
/// the current version does not satisfy.
fn outdated_requirements(readme: &str, package: &Package) -> BTreeSet<String> {
    readme
        .lines()
        .filter_map(|line| {
            let (key, value) = line.split_once('=')?;
            if key.trim().trim_matches('"') != package.name.as_str() {
                return None;
            }
            let value = match value.split_once("version") {
                Some((_, version)) => version,
                None if value.contains('{') => return None,
                None => value,
            };
            let requirement = value.split('"').nth(1)?;
            let parsed = cargo_metadata::semver::VersionReq::parse(requirement).ok()?;
            (!parsed.matches(&package.version)).then(|| requirement.to_string())
        })
        .collect()
}

fn readme_is_tested(krate: &CrateInfo) -> bool {
    krate.source_files.iter().any(|file| {
        std::fs::read_to_string(&file.path)
            .is_ok_and(|text| text.contains("include_str!") && text.contains("README.md"))
    })
}

/// docs.rs builds the default features unless the manifest says otherwise.
fn docs_rs_check(package: &Package) -> Option<PublishCheck> {
    const ID: &str = "docs-rs";
    let default = package.features.get("default");
    let hidden: Vec<&str> = package
        .features
        .keys()
        .map(String::as_str)
        .filter(|feature| *feature != "default")
        .filter(|feature| !default.is_some_and(|on| on.iter().any(|name| name == feature)))
        .collect();
    if !is_library(package) || hidden.is_empty() {
        return None;
    }
    let configured = package
        .metadata
        .pointer("/docs/rs")
        .is_some_and(|table| table.is_object());
    Some(if configured {
        check(ID, PublishStatus::Ok, "[package.metadata.docs.rs] is set")
    } else {
        check(
            ID,
            PublishStatus::Gap,
            format!(
                "docs.rs leaves out what needs {}; add [package.metadata.docs.rs] all-features = true",
                hidden.join(", ")
            ),
        )
    })
}

/// Asks cargo for the files of the archive and reads their sizes.
fn packaged_files(package: &Package, krate: &CrateInfo) -> Result<Vec<PackagedFile>, String> {
    let output = Command::new(std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .args(["package", "--list", "--allow-dirty", "--offline"])
        .arg("--manifest-path")
        .arg(&package.manifest_path)
        .output()
        .map_err(|err| format!("could not start cargo package: {err}"))?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stderr);
        let message = message.lines().find(|line| line.starts_with("error"));
        return Err(format!(
            "cargo package --list failed: {}",
            message.unwrap_or("no message")
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|path| PackagedFile {
            path: path.replace('\\', "/"),
            // Cargo.toml.orig and a generated Cargo.lock are not on disk.
            bytes: std::fs::metadata(krate.root.join(path)).map_or(0, |file| file.len()),
        })
        .collect())
}

fn summarize(mut files: Vec<PackagedFile>) -> PackageContent {
    let bytes = files.iter().map(|file| file.bytes).sum();
    let count = files.len();
    files.sort_by(|left, right| {
        right
            .bytes
            .cmp(&left.bytes)
            .then(left.path.cmp(&right.path))
    });
    files.truncate(LARGEST_FILES_SHOWN);
    PackageContent {
        files: count,
        bytes,
        largest: files,
    }
}

fn license_file_check(files: &[PackagedFile]) -> PublishCheck {
    let found = files.iter().find(|file| {
        let path = file.path.to_ascii_uppercase();
        !path.contains('/')
            && ["LICENSE", "LICENCE", "COPYING", "UNLICENSE"]
                .iter()
                .any(|name| path.starts_with(name))
    });
    match found {
        Some(file) => check("license-file", PublishStatus::Ok, file.path.clone()),
        None => check(
            "license-file",
            PublishStatus::Gap,
            "the archive has no license text; MIT, Apache-2.0 and BSD ask for a copy",
        ),
    }
}

/// Directories nobody needs to use the crate.
fn is_extra(path: &str) -> bool {
    path.split('/').rev().skip(1).any(|dir| {
        matches!(
            dir,
            "tests" | "benches" | "fuzz" | "corpus" | "fixtures" | "testdata" | "snapshots"
        ) || dir.starts_with('.')
    })
}

fn content_check(files: &[PackagedFile]) -> PublishCheck {
    let total: u64 = files.iter().map(|file| file.bytes).sum();
    let extras: u64 = files
        .iter()
        .filter(|file| is_extra(&file.path))
        .map(|file| file.bytes)
        .sum();
    let summary = format!("{} files, {} uncompressed", files.len(), size(total));
    if extras < LARGE_EXTRAS_BYTES {
        return check("package-content", PublishStatus::Ok, summary);
    }
    check(
        "package-content",
        PublishStatus::Gap,
        format!(
            "{summary}, {} of it tests, benches or hidden files; exclude them in [package]",
            size(extras)
        ),
    )
}

pub fn size(bytes: u64) -> String {
    match bytes {
        0..1024 => format!("{bytes} B"),
        1024..1_048_576 => format!("{} KiB", bytes / 1024),
        _ => format!(
            "{}.{} MiB",
            bytes / 1_048_576,
            bytes % 1_048_576 * 10 / 1_048_576
        ),
    }
}

fn benchmark_check(package: &Package) -> Option<PublishCheck> {
    if !is_library(package) {
        return None;
    }
    Some(if package.targets.iter().any(|target| target.is_bench()) {
        check("benchmarks", PublishStatus::Ok, "has a bench target")
    } else {
        check("benchmarks", PublishStatus::Gap, "no bench target")
    })
}

/// `if let .. && ..` needs Rust 1.88, whatever `rust-version` promises.
fn let_chain_check(package: &Package, place: &str) -> Option<PublishCheck> {
    let stated = package.rust_version.as_ref()?;
    ((stated.major, stated.minor) < (1, 88)).then(|| {
        check(
            "msrv",
            PublishStatus::Gap,
            format!("rust-version is {stated}, but the let chain in {place} needs 1.88"),
        )
    })
}

#[derive(Default)]
struct LetChains(Option<usize>);

impl<'ast> Visit<'ast> for LetChains {
    fn visit_expr_binary(&mut self, expr: &'ast syn::ExprBinary) {
        use syn::spanned::Spanned;
        if matches!(expr.op, syn::BinOp::And(_))
            && [&expr.left, &expr.right]
                .iter()
                .any(|side| matches!(***side, syn::Expr::Let(_)))
        {
            self.0.get_or_insert(expr.op.span().start().line);
        }
        visit::visit_expr_binary(self, expr);
    }
}

/// Collects the leads and returns the place of the first let chain.
fn find_leads(
    workspace: &Workspace,
    krate: &CrateInfo,
    leads: &mut Vec<Lead>,
    errors: &mut Vec<String>,
) -> Option<String> {
    let mut let_chain = None;
    let test_files = crate::rules::api_surface::cfg_test_files(krate);
    for file in &krate.source_files {
        if !crate::assurance::is_library_file(krate, file) || test_files.contains(&file.path) {
            continue;
        }
        let shown = file
            .path
            .strip_prefix(&workspace.root)
            .unwrap_or(&file.path);
        let parsed = match crate::functions::read_and_parse_source(
            &file.path,
            |err| err.to_string(),
            |err| err.to_string(),
        ) {
            Ok(parsed) => parsed,
            Err(err) => {
                errors.push(format!("{}: {err}", shown.display()));
                continue;
            }
        };
        let exported = exported_impl_lines(&parsed.ast);
        let mut call_nodes: Vec<CallNode> = Vec::new();
        walk_functions(&parsed.ast, |site| {
            if site.is_test_context {
                return;
            }
            if let_chain.is_none() {
                let mut chains = LetChains::default();
                chains.visit_block(site.block);
                let_chain = chains.0.map(|line| format!("{}:{line}", shown.display()));
            }
            let start = site.ident_span.start().line;
            let is_exported = is_foreign_boundary(&site)
                || (matches!(site.vis, Some(syn::Visibility::Public(_)))
                    && exported.iter().any(|lines| lines.contains(&start)));
            let (found, node) = function_leads(&site, is_exported);
            call_nodes.push(node);
            leads.extend(found.into_iter().map(|(kind, line)| Lead {
                kind,
                krate: krate.name.clone(),
                item: site.qualified_name.clone(),
                file: shown.to_path_buf(),
                line,
            }));
        });
        for (item, line) in mutual_recursion_leads(&call_nodes) {
            let already = leads.iter().any(|lead| {
                lead.kind == LeadKind::Recursion
                    && lead.krate == krate.name
                    && lead.file == shown
                    && lead.item == item
            });
            if !already {
                leads.push(Lead {
                    kind: LeadKind::Recursion,
                    krate: krate.name.clone(),
                    item,
                    file: shown.to_path_buf(),
                    line,
                });
            }
        }
        for (item, line) in transitive_boundary_panic_leads(&call_nodes) {
            let already = leads.iter().any(|lead| {
                lead.kind == LeadKind::BoundaryPanic
                    && lead.krate == krate.name
                    && lead.file == shown
                    && lead.item == item
            });
            if !already {
                leads.push(Lead {
                    kind: LeadKind::BoundaryPanic,
                    krate: krate.name.clone(),
                    item,
                    file: shown.to_path_buf(),
                    line,
                });
            }
        }
    }
    let_chain
}

fn has_wasm_bindgen(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path()
            .segments
            .last()
            .is_some_and(|segment| segment.ident == "wasm_bindgen")
    })
}

/// Called from outside Rust: `#[wasm_bindgen]` or `extern "C"`.
fn is_foreign_boundary(site: &FunctionSite<'_>) -> bool {
    has_wasm_bindgen(site.attrs) || site.sig.abi.is_some()
}

/// The lines of every `#[wasm_bindgen] impl`: its public methods are exported.
fn exported_impl_lines(file: &syn::File) -> Vec<std::ops::RangeInclusive<usize>> {
    use syn::spanned::Spanned;
    struct Impls(Vec<std::ops::RangeInclusive<usize>>);
    impl<'ast> Visit<'ast> for Impls {
        fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
            if has_wasm_bindgen(&item.attrs) {
                let span = item.span();
                self.0.push(span.start().line..=span.end().line);
            }
        }
    }
    let mut impls = Impls(Vec::new());
    impls.visit_file(file);
    impls.0
}

/// Lightweight per-function call summary for intra-file mutual recursion and
/// transitive boundary-panic detection.
struct CallNode {
    name: String,
    qualified_name: String,
    is_method: bool,
    is_exported: bool,
    first_panic: Option<usize>,
    has_limit: bool,
    /// `(callee_name, call_line)` for unqualified free-fn calls, `Self::` calls, or `self.` calls.
    callees: Vec<(String, usize)>,
}

/// Finds exported functions that transitively call a function in the same file
/// that can panic.
fn transitive_boundary_panic_leads(nodes: &[CallNode]) -> Vec<(String, usize)> {
    let mut by_key: BTreeMap<(bool, &str), Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        by_key
            .entry((node.is_method, node.name.as_str()))
            .or_default()
            .push(idx);
    }

    let mut result = Vec::new();
    for (start, node) in nodes.iter().enumerate() {
        if !node.is_exported || node.first_panic.is_some() {
            continue;
        }
        let mut hit_line = None;
        for (callee, line) in &node.callees {
            let Some(targets) = by_key.get(&(node.is_method, callee.as_str())) else {
                continue;
            };
            if targets
                .iter()
                .any(|&target| target != start && reaches_panic(nodes, &by_key, target))
            {
                hit_line = Some(*line);
                break;
            }
        }
        if let Some(line) = hit_line {
            result.push((node.qualified_name.clone(), line));
        }
    }
    result
}

fn reaches_panic(
    nodes: &[CallNode],
    by_key: &BTreeMap<(bool, &str), Vec<usize>>,
    from: usize,
) -> bool {
    let mut stack = vec![from];
    let mut visited = BTreeSet::from([from]);
    while let Some(current) = stack.pop() {
        if nodes[current].first_panic.is_some() {
            return true;
        }
        for (callee, _) in &nodes[current].callees {
            let Some(targets) = by_key.get(&(nodes[current].is_method, callee.as_str())) else {
                continue;
            };
            for &next in targets {
                if visited.insert(next) {
                    stack.push(next);
                }
            }
        }
    }
    false
}

/// Finds functions participating in an intra-file mutual recursion cycle (length >= 2)
/// where none of the functions along the cycle mention a depth/limit guard.
fn mutual_recursion_leads(nodes: &[CallNode]) -> Vec<(String, usize)> {
    let mut by_key: BTreeMap<(bool, &str), Vec<usize>> = BTreeMap::new();
    for (idx, node) in nodes.iter().enumerate() {
        by_key
            .entry((node.is_method, node.name.as_str()))
            .or_default()
            .push(idx);
    }

    let mut result = Vec::new();
    for start in 0..nodes.len() {
        if nodes[start].has_limit {
            continue;
        }
        let mut first_line = None;
        for (callee, line) in &nodes[start].callees {
            let Some(targets) = by_key.get(&(nodes[start].is_method, callee.as_str())) else {
                continue;
            };
            if targets.iter().any(|&target| {
                target != start
                    && !nodes[target].has_limit
                    && reaches(nodes, &by_key, target, start)
            }) {
                first_line = Some(*line);
                break;
            }
        }
        if let Some(line) = first_line {
            result.push((nodes[start].qualified_name.clone(), line));
        }
    }
    result
}

fn reaches(
    nodes: &[CallNode],
    by_key: &BTreeMap<(bool, &str), Vec<usize>>,
    from: usize,
    goal: usize,
) -> bool {
    let mut stack = vec![from];
    let mut visited = BTreeSet::from([from]);
    while let Some(current) = stack.pop() {
        for (callee, _) in &nodes[current].callees {
            let Some(targets) = by_key.get(&(nodes[current].is_method, callee.as_str())) else {
                continue;
            };
            for &next in targets {
                if next == goal {
                    return true;
                }
                if !nodes[next].has_limit && visited.insert(next) {
                    stack.push(next);
                }
            }
        }
    }
    false
}

/// At most one lead per kind and function: the first place.
fn function_leads(
    site: &FunctionSite<'_>,
    is_exported: bool,
) -> (BTreeMap<LeadKind, usize>, CallNode) {
    let text_params = site
        .sig
        .inputs
        .iter()
        .filter_map(|input| match input {
            syn::FnArg::Typed(typed) => Some((&*typed.pat, &*typed.ty)),
            syn::FnArg::Receiver(_) => None,
        })
        .filter(|(_, ty)| is_text(ty))
        .map(|(pat, _)| binding_name(pat))
        .collect();
    let mut scan = LeadScan {
        name: site.sig.ident.to_string(),
        is_method: site.sig.receiver().is_some(),
        returns_float: matches!(&site.sig.output, syn::ReturnType::Type(_, ty)
            if FLOAT_TYPES.iter().any(|float| compact(ty).contains(float))),
        text_params,
        ..LeadScan::default()
    };
    scan.visit_block(site.block);

    let mut identifiers = BTreeSet::new();
    crate::assurance::collect_idents(site.sig.to_token_stream(), &mut identifiers);
    crate::assurance::collect_idents(site.block.to_token_stream(), &mut identifiers);
    let mentions = |names: &[&str]| {
        identifiers.iter().any(|identifier| {
            let identifier = identifier.to_ascii_lowercase();
            names.iter().any(|name| identifier.contains(name))
        })
    };
    let mut found = scan.found;
    if mentions(&["is_finite", "is_nan", "is_infinite"]) {
        found.remove(&LeadKind::FloatParse);
    }
    if scan.cut_is_checked
        || mentions(&["is_char_boundary", "starts_with", "ends_with", "is_ascii"])
    {
        found.remove(&LeadKind::StrSlice);
    }
    let has_limit = mentions(&[
        "depth",
        "level",
        "limit",
        "budget",
        "remaining",
        "fuel",
        "tiefe",
        "max_",
    ]);
    if has_limit {
        found.remove(&LeadKind::Recursion);
    }
    if let (true, Some(line)) = (is_exported, scan.first_panic) {
        found.insert(LeadKind::BoundaryPanic, line);
    }
    let node = CallNode {
        name: scan.name,
        qualified_name: site.qualified_name.clone(),
        is_method: scan.is_method,
        is_exported,
        first_panic: scan.first_panic,
        has_limit,
        callees: scan.callees,
    };
    (found, node)
}

/// `&str` or `String`, also behind a reference.
fn is_text(ty: &syn::Type) -> bool {
    match ty {
        syn::Type::Reference(reference) => is_text(&reference.elem),
        syn::Type::Path(_) => matches!(type_name(ty).as_str(), "str" | "String"),
        _ => false,
    }
}

fn binding_name(pat: &syn::Pat) -> String {
    match pat {
        syn::Pat::Ident(ident) => ident.ident.to_string(),
        syn::Pat::Type(typed) => binding_name(&typed.pat),
        _ => String::new(),
    }
}

#[derive(Default)]
struct LeadScan {
    name: String,
    is_method: bool,
    /// The signature returns a float, which gives `text.parse().ok()` its type.
    returns_float: bool,
    /// Names that hold text: parameters of the function and its closures, and
    /// locals bound to the result of a text method.
    text_params: BTreeSet<String>,
    found: BTreeMap<LeadKind, usize>,
    first_panic: Option<usize>,
    cut_is_checked: bool,
    loop_depth: usize,
    callees: Vec<(String, usize)>,
}

impl LeadScan {
    fn lead(&mut self, kind: LeadKind, span: proc_macro2::Span) {
        self.found.entry(kind).or_insert(span.start().line);
    }

    fn can_panic(&mut self, span: proc_macro2::Span) {
        self.first_panic.get_or_insert(span.start().line);
    }
}

/// `base.len() - n`: the length was checked, the character boundary was not.
fn is_cut_from_the_end(bound: Option<&syn::Expr>, base: &str) -> bool {
    matches!(bound, Some(syn::Expr::Binary(binary))
        if matches!(binary.op, syn::BinOp::Sub(_))
            && length_owner(Some(&binary.left)).as_deref() == Some(base))
}

/// Methods that return text whatever they are called on.
const TEXT_METHODS: [&str; 5] = ["trim", "trim_start", "trim_end", "as_str", "to_string"];

/// `MAX_DEPTH`, `LIMIT`: a constant that names a limit.
fn names_a_limit(condition: &syn::Expr) -> bool {
    let mut identifiers = BTreeSet::new();
    crate::assurance::collect_idents(condition.to_token_stream(), &mut identifiers);
    identifiers.iter().any(|identifier| {
        !identifier.contains(|c: char| c.is_ascii_lowercase())
            && ["MAX", "LIMIT", "BUDGET"]
                .iter()
                .any(|word| identifier.contains(word))
    })
}

/// The block does nothing but return without a result.
fn returns_nothing(block: &syn::Block) -> bool {
    let [syn::Stmt::Expr(syn::Expr::Return(ret), _)] = block.stmts.as_slice() else {
        return false;
    };
    ret.expr.as_ref().is_none_or(|value| {
        [
            "()",
            "Vec::new()",
            "vec![]",
            "String::new()",
            "Default::default()",
        ]
        .iter()
        .any(|empty| {
            let value = compact(value);
            value == *empty || value == format!("Ok({empty})")
        })
    })
}

/// `X` in `X.len()` at a range end, for a plain name `X`.
fn length_owner(bound: Option<&syn::Expr>) -> Option<String> {
    match bound? {
        syn::Expr::MethodCall(call) if call.method == "len" && call.args.is_empty() => {
            name_of(&call.receiver)
        }
        _ => None,
    }
}

fn name_of(expr: &syn::Expr) -> Option<String> {
    match expr {
        syn::Expr::Path(path) => path.path.get_ident().map(ToString::to_string),
        _ => None,
    }
}

/// The type arguments of `parse::<..>()` or `collect::<..>()` as text.
fn type_arguments(call: &syn::ExprMethodCall) -> String {
    call.turbofish
        .as_ref()
        .map_or(String::new(), |generics| compact(&generics.args))
}

fn compact(tokens: &impl ToTokens) -> String {
    tokens.to_token_stream().to_string().replace(' ', "")
}

const FLOAT_TYPES: [&str; 2] = ["f32", "f64"];

fn collects_chars(expr: &syn::Expr) -> Option<&syn::ExprMethodCall> {
    match expr {
        syn::Expr::MethodCall(collect) if collect.method == "collect" => {
            match collect.receiver.as_ref() {
                syn::Expr::MethodCall(source)
                    if source.method == "chars" || source.method == "char_indices" =>
                {
                    Some(collect)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

impl<'ast> Visit<'ast> for LeadScan {
    // A nested `fn` is visited as a function of its own.
    fn visit_item_fn(&mut self, _: &'ast syn::ItemFn) {}

    fn visit_expr_closure(&mut self, closure: &'ast syn::ExprClosure) {
        for input in &closure.inputs {
            if let syn::Pat::Type(typed) = input
                && is_text(&typed.ty)
            {
                self.text_params.insert(binding_name(&typed.pat));
            }
        }
        visit::visit_expr_closure(self, closure);
    }

    fn visit_expr_index(&mut self, expr: &'ast syn::ExprIndex) {
        let span = expr.bracket_token.span.join();
        self.can_panic(span);
        if let syn::Expr::Range(range) = expr.index.as_ref() {
            let base = name_of(&expr.expr);
            if let Some(base) = &base
                && self.text_params.contains(base)
                && (is_cut_from_the_end(range.start.as_deref(), base)
                    || is_cut_from_the_end(range.end.as_deref(), base))
            {
                self.lead(LeadKind::StrSlice, span);
            }
            let owner =
                length_owner(range.end.as_deref()).or_else(|| length_owner(range.start.as_deref()));
            if let Some(owner) = owner
                && base.as_ref() != Some(&owner)
                && (self.text_params.contains(&owner)
                    || base.is_some_and(|base| self.text_params.contains(&base)))
            {
                self.lead(LeadKind::StrSlice, span);
            }
        }
        visit::visit_expr_index(self, expr);
    }

    fn visit_expr_tuple(&mut self, tuple: &'ast syn::ExprTuple) {
        let has = |call: &str| tuple.elems.iter().any(|elem| compact(elem).contains(call));
        if has(".as_ptr()") && has(".len()") {
            self.lead(LeadKind::AddressKey, tuple.paren_token.span.join());
        }
        visit::visit_expr_tuple(self, tuple);
    }

    fn visit_expr_while(&mut self, expr: &'ast syn::ExprWhile) {
        self.loop_depth += 1;
        visit::visit_expr_while(self, expr);
        self.loop_depth -= 1;
    }

    fn visit_expr_loop(&mut self, expr: &'ast syn::ExprLoop) {
        self.loop_depth += 1;
        visit::visit_expr_loop(self, expr);
        self.loop_depth -= 1;
    }

    fn visit_expr_for_loop(&mut self, expr: &'ast syn::ExprForLoop) {
        self.loop_depth += 1;
        visit::visit_expr_for_loop(self, expr);
        self.loop_depth -= 1;
    }

    fn visit_expr_binary(&mut self, expr: &'ast syn::ExprBinary) {
        use syn::spanned::Spanned;
        if self.loop_depth > 0
            && matches!(expr.op, syn::BinOp::Shl(_) | syn::BinOp::ShlAssign(_))
            && !matches!(expr.right.as_ref(), syn::Expr::Lit(_))
        {
            self.lead(LeadKind::ShiftInLoop, expr.left.span());
        }
        visit::visit_expr_binary(self, expr);
    }

    fn visit_expr_if(&mut self, expr: &'ast syn::ExprIf) {
        if names_a_limit(&expr.cond) && returns_nothing(&expr.then_branch) {
            self.lead(LeadKind::SilentLimit, expr.if_token.span);
        }
        visit::visit_expr_if(self, expr);
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        if let (syn::Pat::Ident(name), Some(init)) = (&local.pat, &local.init)
            && let syn::Expr::MethodCall(call) = init.expr.as_ref()
            && TEXT_METHODS.iter().any(|method| call.method == method)
        {
            self.text_params.insert(name.ident.to_string());
        }
        // `let x: f64 = text.parse()?;` and `let c: Vec<char> = ..collect();`
        if let (syn::Pat::Type(typed), Some(init)) = (&local.pat, &local.init) {
            let declared = compact(&typed.ty);
            if FLOAT_TYPES.contains(&declared.as_str())
                && let Some(call) = find_untyped_parse(&init.expr)
            {
                self.lead(LeadKind::FloatParse, call.method.span());
            }
            if declared.starts_with("Vec<")
                && let Some(call) = collects_chars(&init.expr)
            {
                self.lead(LeadKind::CharsCollected, call.method.span());
            }
        }
        visit::visit_local(self, local);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        let span = call.method.span();
        match call.method.to_string().as_str() {
            "unwrap" | "expect" => self.can_panic(span),
            "parse"
                if FLOAT_TYPES.contains(&type_arguments(call).as_str())
                    || (self.returns_float && call.turbofish.is_none()) =>
            {
                self.lead(LeadKind::FloatParse, span);
            }
            "to_lowercase" | "to_uppercase" if call.args.is_empty() => {
                self.lead(LeadKind::UnicodeCase, span);
            }
            // `name.get(..prefix.len())` checked the cut.
            "get" if matches!(call.args.first(), Some(syn::Expr::Range(_))) => {
                self.cut_is_checked = true;
            }
            "replace" if call.args.len() == 2 && is_placeholder(&call.args[0]) => {
                self.lead(LeadKind::PlaceholderReplace, span);
            }
            "unwrap_or_default" if call.args.is_empty() => {
                self.lead(LeadKind::SilentDefault, span);
            }
            "unwrap_or_else"
                if call.args.len() == 1 && compact(&call.args[0]).contains("default()") =>
            {
                self.lead(LeadKind::SilentDefault, span);
            }
            _ => {}
        }
        if type_arguments(call).starts_with("Vec<") {
            let expr = syn::Expr::MethodCall(call.clone());
            if collects_chars(&expr).is_some() {
                self.lead(LeadKind::CharsCollected, span);
            }
        }
        if self.is_method && name_of(&call.receiver).is_some_and(|receiver| receiver == "self") {
            if call.method == self.name {
                self.lead(LeadKind::Recursion, span);
            } else {
                self.callees
                    .push((call.method.to_string(), span.start().line));
            }
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = call.func.as_ref() {
            let segments: Vec<String> = path
                .path
                .segments
                .iter()
                .map(|segment| segment.ident.to_string())
                .collect();
            let span = call.paren_token.span.join();
            match segments.as_slice() {
                [name] if !self.is_method => {
                    if *name == self.name {
                        self.lead(LeadKind::Recursion, span);
                    } else {
                        self.callees.push((name.clone(), span.start().line));
                    }
                }
                [owner, name] if owner == "Self" => {
                    if *name == self.name {
                        self.lead(LeadKind::Recursion, span);
                    } else {
                        self.callees.push((name.clone(), span.start().line));
                    }
                }
                [.., ty, name] if name == "from_str" && FLOAT_TYPES.contains(&ty.as_str()) => {
                    self.lead(LeadKind::FloatParse, span);
                }
                _ => {}
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if let Some(name) = mac.path.segments.last()
            && [
                "panic",
                "unreachable",
                "todo",
                "unimplemented",
                "assert",
                "assert_eq",
            ]
            .iter()
            .any(|panicking| name.ident == panicking)
        {
            self.can_panic(name.ident.span());
        }
        visit::visit_macro(self, mac);
    }
}

/// The `parse()` without a type of its own that `let x: f64 = ..` infers.
fn find_untyped_parse(expr: &syn::Expr) -> Option<&syn::ExprMethodCall> {
    match expr {
        syn::Expr::Try(inner) => find_untyped_parse(&inner.expr),
        syn::Expr::MethodCall(call) if call.method == "parse" && call.turbofish.is_none() => {
            Some(call)
        }
        // `.parse().ok()?`, `.parse().unwrap_or(0.0)`, `.parse().map_err(..)?`
        syn::Expr::MethodCall(call) => find_untyped_parse(&call.receiver),
        _ => None,
    }
}

/// `"$name"` or a `format!` that builds one. A closing delimiter, as in
/// `{{name}}`, rules out that one name is the start of another.
fn is_placeholder(pattern: &syn::Expr) -> bool {
    let text = match pattern {
        syn::Expr::Reference(reference) => return is_placeholder(&reference.expr),
        syn::Expr::Lit(lit) => match &lit.lit {
            syn::Lit::Str(text) => text.value(),
            _ => return false,
        },
        syn::Expr::Macro(mac) if mac.mac.path.is_ident("format") => mac.mac.tokens.to_string(),
        _ => return false,
    };
    text.trim_start_matches('"')
        .strip_prefix('$')
        .is_some_and(|name| name.starts_with(|c: char| c.is_alphanumeric() || c == '_' || c == '{'))
}

#[cfg(test)]
#[path = "publish_tests.rs"]
mod tests;
