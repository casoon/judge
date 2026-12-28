//! `feature-gated-dead-code`: reachability under a user-configured, finite
//! Cargo feature matrix (see todo.md §A "Reachability & Dead Code", `judge.toml`
//! `[feature_matrix]`). Requires the `deep` feature — semantic reachability
//! isn't available at the Fast Tier.
//!
//! **Opt-in, and deliberately cautious.** [`crate::deep::DeepContext::load`]
//! (used by every other Deep-Tier reachability rule in
//! [`crate::rules::dead_code`]/[`crate::reachability`]) always loads with
//! `CargoFeatures::All` — every feature active at once — which is the right
//! default for "is this reachable under *some* real build" but cannot answer
//! "is this reachable under one of *these specific* feature combinations", the
//! question a project shipping several supported feature configurations
//! actually needs answered (e.g. a library published with `default`, a
//! `minimal` build, and an `extended` build, each with a distinct real
//! audience). This module answers that instead: it re-loads the workspace
//! once per configured combination — a real, accepted cost, not a shortcut —
//! via [`crate::deep::DeepContext::load_with_features`] with
//! `CargoFeatures::Selected { features: combination.clone(),
//! no_default_features: true }`, so a combination's meaning is fully explicit
//! (a combination wanting Cargo's own default features must list `"default"`
//! itself, matching `cargo build --no-default-features --features default`).
//!
//! **Correctness depends entirely on the configured matrix being
//! representative.** A combination not listed in `judge.toml` is never
//! checked — an item reachable only under an unconfigured combination (e.g.
//! one a downstream consumer of this crate actually builds with, but the
//! matrix omits) is indistinguishable from genuinely dead code to this rule.
//! That is why [`FEATURE_GATED_DEAD_CODE_RULE`] is classified
//! [`crate::finding::EvidenceClass::Heuristic`] (never gating) rather than
//! the `bounded_semantic` classification `unreachable-from-entry`'s
//! single-load reachability check uses — see the registry entry in
//! `crate::rule_registry` for the full wording constraint.
//!
//! Candidate items are collected once, via `crate::functions::walk_functions`
//! and `crate::rules::dead_code::walk_type_items` (the same Fast-Tier `syn` walkers
//! `crate::rules::dead_code` itself uses) — independent of any single combination's
//! active `#[cfg]` state, and scoped to both `pub` and non-`pub` items alike:
//! unlike `unreachable-from-entry`'s pub/non-pub split (which exists to avoid
//! duplicating `unused-pub-workspace`'s cross-crate reference check), this
//! rule checks reachability only, a different axis visibility does not
//! affect.
//!
//! **Types, traits, consts and statics are judged by references, not by
//! calls**, as in [`crate::rules::dead_code`]: the call hierarchy only follows
//! functions, so for these items any reference counts as use, including one
//! from code that a combination switches off.
//!
//! **Not every use is visible.** Trait methods and items, the public API of a
//! publishable library, proc-macro entries and functions named in a `const` or
//! `static` can be used without a call or reference in the workspace. As in
//! `unreachable-from-entry`, they count as used and as entry points for the
//! functions they call — but only where a combination compiles them in.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use cargo_metadata::CargoOpt;
use ra_ap_ide::FilePosition;

use crate::deep::{self, CargoFeatures, DeepContext, DeepError};
use crate::finding::{EvidenceClass, Finding, Location, OneBasedLine, Origin, Severity};
use crate::functions::walk_functions;
use crate::ingest::{EntryPointKind, Workspace};
use crate::reachability::{self, ReachabilityError};
use crate::rules::dead_code::{
    DeadCodeError, for_each_parsed_file, idents_used_in_const_initializers, is_called_invisibly,
    publishable_crates, reachability_error, walk_type_items,
};
use crate::rules::duplication::is_test_source_path;

/// A non-absolute claim: only that no reachability was found under any of the
/// *configured* combinations, in the examined view — never that the item is
/// dead under every possible real-world feature combination (todo.md §17.3,
/// §17.4; see the module docs' "Correctness depends..." section).
pub const FEATURE_GATED_DEAD_CODE_RULE: &str = "feature-gated-dead-code";
/// Bump when the feature-gated-dead-code rule's logic changes (see todo.md §5
/// "Regelversions-Schutz").
pub const FEATURE_GATED_DEAD_CODE_RULE_REVISION: u32 = 2;

const FEATURE_GATED_DEAD_CODE_REASON: &str = "not reachable from any recognized entry point \
    under any of the configured [feature_matrix] combinations, in the examined reachability view";
const UNREFERENCED_TYPE_ITEM_REASON: &str = "no reference found under any of the configured \
    [feature_matrix] combinations, in the examined view";

#[derive(Debug, Default)]
pub struct FeatureMatrixReport {
    pub findings: Vec<Finding>,
    pub errors: Vec<DeadCodeError>,
    /// Number of (candidate item, configured combination) reachability
    /// queries actually attempted — evidence for how thorough the run was,
    /// not just its findings (see todo.md §7), mirroring
    /// [`crate::rules::dead_code::WorkspaceDeadCode::checked`]'s same intent.
    pub checked: usize,
}

/// One function-like or type-level item discovered by the Fast-Tier walkers,
/// independent of any single combination's `#[cfg]` state — see the module
/// docs.
struct Candidate {
    file_path: PathBuf,
    qualified_name: String,
    /// `false` for a type, trait, const or static — see the module docs.
    is_function: bool,
    /// Used without a use judge can see — by consumers of a published library,
    /// through a trait, by Cargo or through a table — so only an item that no
    /// combination compiles in is reported.
    used_if_compiled: bool,
    offset: u32,
    line: usize,
}

/// Collects every candidate item once, via the same [`walk_functions`]/
/// [`walk_type_items`] walkers `crate::rules::dead_code::analyze_workspace` uses,
/// scoped to both `pub` and non-`pub` items alike (see module docs), reading
/// and parsing each file via [`crate::rules::dead_code::for_each_parsed_file`] — the
/// same shared walk [`crate::rules::dead_trait_impl::collect_candidates`] uses for
/// its own candidate collection. A per-file read/parse failure is a
/// non-fatal, reported error, not a hard stop for the whole run.
///
/// Without `include_tests`, test code is left out: nothing outside the tests
/// is supposed to use it. Build scripts are left out always, Cargo runs them.
fn collect_candidates(
    workspace: &Workspace,
    publishable: &HashSet<String>,
    include_tests: bool,
) -> (Vec<Candidate>, Vec<DeadCodeError>) {
    let mut candidates = Vec::new();
    let mut errors = Vec::new();
    let test_files: HashSet<PathBuf> = workspace
        .crates
        .iter()
        .flat_map(crate::rules::api_surface::cfg_test_files)
        .collect();

    for_each_parsed_file(workspace, &mut errors, |krate, file, ast| {
        let is_test_file = test_files.contains(&file.path) || is_test_source_path(&file.path);
        if file.path.file_name().is_some_and(|name| name == "build.rs")
            || (is_test_file && !include_tests)
        {
            return;
        }
        let has_public_api = publishable.contains(&krate.name)
            && krate
                .entry_points
                .iter()
                .any(|entry| entry.kind == EntryPointKind::Lib);
        let is_public_api =
            |vis: &syn::Visibility| has_public_api && matches!(vis, syn::Visibility::Public(_));
        let const_referenced = idents_used_in_const_initializers(ast);

        walk_functions(ast, |site| {
            if site.is_test_context && !include_tests {
                return;
            }
            candidates.push(Candidate {
                file_path: file.path.clone(),
                is_function: true,
                // A trait's default method has no visibility of its own.
                used_if_compiled: site.vis.is_none_or(is_public_api)
                    || is_called_invisibly(&site, &const_referenced),
                offset: site.ident_span.byte_range().start as u32,
                line: site.ident_span.start().line,
                qualified_name: site.qualified_name,
            });
        });
        walk_type_items(ast, |site| {
            if site.is_test_context && !include_tests {
                return;
            }
            candidates.push(Candidate {
                file_path: file.path.clone(),
                qualified_name: site.qualified_name,
                is_function: false,
                used_if_compiled: site.in_trait_impl || is_public_api(site.vis),
                offset: site.ident_span.byte_range().start as u32,
                line: site.ident_span.start().line,
            });
        });
    });

    (candidates, errors)
}

fn finding_for(candidate: &Candidate, combinations: &[Vec<String>]) -> Finding {
    let reason = if candidate.is_function {
        FEATURE_GATED_DEAD_CODE_REASON
    } else {
        UNREFERENCED_TYPE_ITEM_REASON
    };
    let evidence = serde_json::json!({
        "tier": "deep",
        "file": candidate.file_path,
        "item_path": candidate.qualified_name,
        "combinations_checked": combinations,
        "line": candidate.line,
        "reason": reason,
    });
    Finding::new(
        format!(
            "{FEATURE_GATED_DEAD_CODE_RULE}:{}:{}",
            candidate.file_path.display(),
            candidate.qualified_name
        ),
        FEATURE_GATED_DEAD_CODE_RULE,
        Severity::Warn,
        Location {
            file: candidate.file_path.clone(),
            line: OneBasedLine::new(candidate.line).expect("source line numbers are 1-based"),
            item_path: candidate.qualified_name.clone(),
        },
        EvidenceClass::Heuristic,
        Origin::Code,
        Some(evidence),
    )
}

/// Checks that Cargo accepts every configured combination. rust-analyzer loads
/// a combination with an unknown feature without any features instead of
/// failing, so callers must check before [`analyze_workspace`].
pub fn validate_combinations(
    workspace_root: &Path,
    combinations: &[Vec<String>],
) -> Result<(), DeadCodeError> {
    for combination in combinations {
        cargo_metadata::MetadataCommand::new()
            .manifest_path(workspace_root.join("Cargo.toml"))
            .features(CargoOpt::NoDefaultFeatures)
            .features(CargoOpt::SomeFeatures(combination.clone()))
            .exec()
            .map_err(|err| DeadCodeError::FeatureCombination(combination.clone(), err))?;
    }
    Ok(())
}

/// Checks every candidate item's reachability under every configured
/// `combinations` entry — see the module docs for the full algorithm and its
/// cost/precision trade-offs.
///
/// `combinations` empty (whether `[feature_matrix]` is absent from
/// `judge.toml` entirely, or present with an empty `combinations` list) skips
/// analysis outright: zero findings, zero errors, no `DeepContext::load` at
/// all — never to be read as "no feature-gated dead code found" (see
/// `crate::rules::boundaries::FeatureMatrixConfig`).
pub fn analyze_workspace(
    workspace: &Workspace,
    combinations: &[Vec<String>],
    include_tests: bool,
) -> Result<FeatureMatrixReport, DeadCodeError> {
    analyze_workspace_with_expand(workspace, combinations, include_tests, false)
}

/// Same as [`analyze_workspace`], with each combination's workspace load
/// expanded (`--expand`, see [`DeepContext::load_with`]) when `expand` is
/// set.
pub fn analyze_workspace_with_expand(
    workspace: &Workspace,
    combinations: &[Vec<String>],
    include_tests: bool,
    expand: bool,
) -> Result<FeatureMatrixReport, DeadCodeError> {
    let mut report = FeatureMatrixReport::default();
    if combinations.is_empty() {
        return Ok(report);
    }

    let publishable = publishable_crates(&workspace.root).map_err(DeadCodeError::Metadata)?;
    let (candidates, collect_errors) = collect_candidates(workspace, &publishable, include_tests);
    report.errors.extend(collect_errors);

    // Whether each candidate (by index) was found present-and-reachable
    // under at least one configured combination — flagged only if this stays
    // `false` across every combination (see module docs).
    let mut reachable_anywhere = vec![false; candidates.len()];

    for combination in combinations {
        let features = CargoFeatures::Selected {
            features: combination.clone(),
            no_default_features: true,
        };
        let ctx = match DeepContext::load_with(&workspace.root, features, expand) {
            Ok(ctx) => ctx,
            Err(err) => {
                report.errors.push(DeadCodeError::Deep(err));
                continue;
            }
        };
        let analysis = ctx.analysis();
        let graph = reachability::CallGraph::new(&analysis, &ctx);

        let entries = match reachability::entry_point_positions(workspace, &ctx, include_tests) {
            Ok(entries) => entries,
            Err(err) => {
                report.errors.push(reachability_error(err));
                continue;
            }
        };
        let mut entry_keys = reachability::entry_keys_from(&entries);
        match reachability::implicit_root_keys(workspace, &ctx, &publishable) {
            Ok(implicit_roots) => entry_keys.extend(implicit_roots),
            Err(err) => {
                report.errors.push(reachability_error(err));
                continue;
            }
        }

        for candidate in &candidates {
            if candidate.is_function
                && candidate.used_if_compiled
                && let Ok(Some(file_id)) = ctx.file_id(&candidate.file_path)
            {
                entry_keys.insert((file_id, candidate.offset));
            }
        }

        for (index, candidate) in candidates.iter().enumerate() {
            report.checked += 1;
            // Not indexed by this load's vfs at all — rust-analyzer's own
            // `#[cfg]` evaluation excluded this file under this combination.
            // Expected signal that the item isn't compiled in here, not an
            // error.
            let file_id = match ctx.file_id(&candidate.file_path) {
                Ok(Some(file_id)) => file_id,
                Ok(None) => continue,
                Err(err) => {
                    report.errors.push(DeadCodeError::Deep(err));
                    continue;
                }
            };
            let position = FilePosition {
                file_id,
                offset: candidate.offset.into(),
            };
            let used = if candidate.used_if_compiled {
                deep::is_compiled_in(&analysis, position).map_err(ReachabilityError::Deep)
            } else if candidate.is_function {
                reachability::is_reachable_from_entry(&graph, &entry_keys, position, include_tests)
            } else {
                deep::reference_count(&analysis, position, include_tests)
                    .map(|count| count > 0)
                    .map_err(ReachabilityError::Deep)
            };
            match used {
                Ok(true) => reachable_anywhere[index] = true,
                Ok(false) => {}
                // The file resolved, but this specific position didn't — the
                // item itself is `#[cfg]`-inactive under this combination
                // (e.g. `#[cfg(feature = "x")] fn ...` with `x` not in this
                // combination). Same "not present here" signal as an
                // unresolved file id above, just caught one step later.
                Err(ReachabilityError::Deep(DeepError::UnresolvedSymbol(_))) => {}
                Err(err) => report.errors.push(reachability_error(err)),
            }
        }
    }

    for (index, candidate) in candidates.iter().enumerate() {
        if !reachable_anywhere[index] {
            report.findings.push(finding_for(candidate, combinations));
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempDir;

    fn load_single_crate_workspace(dir: &TempDir, lib_source: &str) -> Workspace {
        std::fs::write(
            dir.join("Cargo.toml"),
            r#"
[package]
name = "feature-matrix-fixture"
version = "0.1.0"
edition = "2021"

[features]
default = []
x = []
"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/lib.rs"), lib_source).unwrap();

        crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap()
    }

    /// No `[feature_matrix]` config at all (an empty `combinations` slice,
    /// the same shape `main.rs` passes when `judge.toml` doesn't declare the
    /// table) must skip analysis entirely: zero findings, zero errors, zero
    /// checked — not "clean".
    #[test]
    fn empty_combinations_skips_analysis_entirely() {
        let dir = TempDir::new("feature-matrix-no-config");
        let workspace = load_single_crate_workspace(
            &dir,
            r#"#[cfg(feature = "x")]
pub fn only_under_x() -> i32 {
    1
}
"#,
        );

        let report = analyze_workspace(&workspace, &[], true).unwrap();
        assert!(report.findings.is_empty());
        assert!(report.errors.is_empty());
        assert_eq!(report.checked, 0);
    }

    /// A function gated behind a feature that is in *none* of the configured
    /// combinations, and unreachable — must fire.
    #[test]
    fn item_gated_behind_an_unconfigured_feature_fires() {
        let dir = TempDir::new("feature-matrix-unconfigured-feature-fires");
        let workspace = load_single_crate_workspace(
            &dir,
            r#"#[cfg(feature = "x")]
pub fn only_under_x() -> i32 {
    1
}
"#,
        );

        let combinations = vec![vec![], vec!["default".to_string()]];
        let report = analyze_workspace(&workspace, &combinations, true).unwrap();

        assert_eq!(
            report
                .findings
                .iter()
                .filter(|f| f.rule == FEATURE_GATED_DEAD_CODE_RULE
                    && f.location.item_path == "only_under_x")
                .count(),
            1,
            "expected exactly one feature-gated-dead-code finding for only_under_x: {:?}",
            report.findings
        );
    }

    /// A function gated behind a feature that *is* one of the configured
    /// combinations, and reachable from `main` under that combination — must
    /// not fire.
    #[test]
    fn item_reachable_under_a_configured_combination_does_not_fire() {
        let dir = TempDir::new("feature-matrix-configured-and-reachable");
        std::fs::write(
            dir.join("Cargo.toml"),
            r#"
[package]
name = "feature-matrix-fixture"
version = "0.1.0"
edition = "2021"

[features]
default = []
x = []

[[bin]]
name = "tool"
path = "src/bin/tool.rs"
"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("src/bin")).unwrap();
        std::fs::write(
            dir.join("src/lib.rs"),
            r#"#[cfg(feature = "x")]
pub fn only_under_x() -> i32 {
    1
}
"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("src/bin/tool.rs"),
            r#"#[cfg(feature = "x")]
fn main() {
    feature_matrix_fixture::only_under_x();
}

#[cfg(not(feature = "x"))]
fn main() {}
"#,
        )
        .unwrap();
        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let combinations = vec![vec!["x".to_string()]];
        let report = analyze_workspace(&workspace, &combinations, true).unwrap();

        assert!(
            report
                .findings
                .iter()
                .all(|f| f.location.item_path != "only_under_x"),
            "only_under_x is reachable under the configured `x` combination and must not fire: \
             {:?}",
            report.findings
        );
    }

    /// An ungated (always-compiled) function, reachable under at least one
    /// combination, must not fire — proves the "at least one combination"
    /// logic, not "all combinations".
    #[test]
    fn ungated_reachable_item_does_not_fire() {
        let dir = TempDir::new("feature-matrix-ungated-reachable");
        std::fs::write(
            dir.join("Cargo.toml"),
            r#"
[package]
name = "feature-matrix-fixture"
version = "0.1.0"
edition = "2021"

[features]
default = []
x = []

[[bin]]
name = "tool"
path = "src/bin/tool.rs"
"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("src/bin")).unwrap();
        std::fs::write(
            dir.join("src/lib.rs"),
            "pub fn always_here() -> i32 {\n    1\n}\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("src/bin/tool.rs"),
            "fn main() {\n    feature_matrix_fixture::always_here();\n}\n",
        )
        .unwrap();
        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let combinations = vec![vec![], vec!["x".to_string()]];
        let report = analyze_workspace(&workspace, &combinations, true).unwrap();

        assert!(
            report
                .findings
                .iter()
                .all(|f| f.location.item_path != "always_here"),
            "always_here is reachable under every combination and must not fire: {:?}",
            report.findings
        );
    }

    /// Types, traits, consts and statics have no callers: any reference counts
    /// as use, and an item no combination compiles in is reported.
    #[test]
    fn types_and_consts_are_judged_by_references() {
        let dir = TempDir::new("feature-matrix-types");
        let workspace = load_single_crate_workspace(
            &dir,
            r#"const LIMIT: u8 = 1;
const UNUSED_LIMIT: u8 = 2;
struct Named;
struct Unused;
trait Speak {
    type Out;
    const LOUD: bool;
    fn speak(&self) -> u8;
}
impl Speak for Named {
    type Out = u8;
    const LOUD: bool = true;
    fn speak(&self) -> u8 {
        LIMIT
    }
}
#[cfg(feature = "x")]
struct GatedByX;
#[cfg(feature = "x")]
pub fn under_x() -> GatedByX {
    GatedByX
}
"#,
        );
        let type_items = |combinations: &[Vec<String>]| -> Vec<String> {
            let report = analyze_workspace(&workspace, combinations, true).unwrap();
            assert!(report.errors.is_empty(), "{:?}", report.errors);
            report
                .findings
                .iter()
                .filter(|f| f.evidence.as_ref().unwrap()["reason"] == UNREFERENCED_TYPE_ITEM_REASON)
                .map(|f| f.location.item_path.clone())
                .collect()
        };

        assert_eq!(
            type_items(&[vec![]]),
            ["UNUSED_LIMIT", "Unused", "GatedByX"]
        );
        assert_eq!(
            type_items(&[vec!["x".to_string()]]),
            ["UNUSED_LIMIT", "Unused"]
        );
    }

    /// Uses judge cannot see: a trait method called through `println!`, the
    /// public API of a publishable library, a function in a table. Each counts
    /// as used where it is compiled in, and test code is not judged at all.
    #[test]
    fn implicitly_used_items_are_reported_only_when_no_combination_compiles_them() {
        let dir = TempDir::new("feature-matrix-implicit-use");
        std::fs::write(
            dir.join("Cargo.toml"),
            "[workspace]\nmembers = [\"library\", \"internal\"]\nresolver = \"2\"\n",
        )
        .unwrap();
        for (name, publish, source) in [
            (
                "library",
                true,
                r#"pub struct Shown;
impl std::fmt::Display for Shown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(fmt_helper())
    }
}
fn fmt_helper() -> &'static str {
    "shown"
}
pub fn api() -> u8 {
    api_helper()
}
fn api_helper() -> u8 {
    1
}
pub const API_CONST: u8 = 1;
static TABLE: [fn(); 1] = [handler];
fn handler() {
    handler_helper();
}
fn handler_helper() {}
pub fn run_table() {
    TABLE[0]();
}
fn never_called() {}

#[cfg(feature = "x")]
pub fn gated_api() {}
#[cfg(feature = "x")]
pub struct GatedType;
#[cfg(feature = "x")]
impl Clone for Shown {
    fn clone(&self) -> Self {
        Shown
    }
}

#[cfg(test)]
mod tests {
    const EXPECTED: u8 = 1;
    fn test_helper() {}
    #[test]
    fn works() {
        test_helper();
        assert_eq!(super::api(), EXPECTED);
    }
}
"#,
            ),
            ("internal", false, "pub fn without_caller() {}\n"),
        ] {
            std::fs::create_dir_all(dir.join(name).join("src")).unwrap();
            std::fs::write(
                dir.join(name).join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\npublish = {publish}\n\n[features]\nx = []\n"
                ),
            )
            .unwrap();
            std::fs::write(dir.join(name).join("src/lib.rs"), source).unwrap();
        }
        std::fs::create_dir_all(dir.join("library/tests")).unwrap();
        std::fs::write(
            dir.join("library/tests/it.rs"),
            "fn it_helper() {}\n#[test]\nfn it() {\n    it_helper();\n}\n",
        )
        .unwrap();
        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let report = analyze_workspace(&workspace, &[vec![]], false).unwrap();

        assert!(report.errors.is_empty(), "{:?}", report.errors);
        let names: Vec<&str> = report
            .findings
            .iter()
            .map(|f| f.location.item_path.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "without_caller",
                "never_called",
                "gated_api",
                "Shown::clone",
                "GatedType"
            ]
        );
    }

    #[test]
    fn a_combination_with_an_unknown_feature_is_rejected() {
        let dir = TempDir::new("feature-matrix-unknown-feature");
        let workspace = load_single_crate_workspace(&dir, "");
        let validate = |combination: &[&str]| {
            let combination = combination.iter().map(ToString::to_string).collect();
            validate_combinations(&workspace.root, &[combination])
        };

        assert!(validate(&[]).is_ok());
        assert!(validate(&["default", "x"]).is_ok());
        let message = validate(&["x", "nope"]).unwrap_err().to_string();
        assert!(message.contains(r#"["x", "nope"]"#), "{message}");
        assert!(message.contains("feature: nope"), "{message}");
    }
}
