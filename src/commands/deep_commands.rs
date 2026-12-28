//! Commands that optionally use judge's rust-analyzer-backed Deep Tier.

#[cfg(feature = "deep")]
use crate::BaselineArgs;
#[cfg(feature = "deep")]
use crate::BaselineInput;
#[cfg(feature = "deep")]
use crate::BaselineRequest;
use crate::CliError;
use crate::CommandOutcome;
#[cfg(feature = "deep")]
use crate::DEFAULT_BASELINE_DEAD_CODE;
use crate::DeadCodeOptions;
use crate::ExplainOptions;
use crate::OutputFormat;
#[cfg(feature = "deep")]
use crate::analysis_errors;
#[cfg(feature = "deep")]
use crate::append_analysis_errors;
#[cfg(feature = "deep")]
use crate::load_judge_toml;
#[cfg(feature = "deep")]
use crate::severity_label;
use crate::unsupported_format;
#[cfg(feature = "deep")]
use crate::write_json;
#[cfg(feature = "deep")]
use crate::write_sarif;
#[cfg(feature = "deep")]
use judge::finding::Finding;
#[cfg(feature = "deep")]
use judge::finding::Report;
#[cfg(feature = "deep")]
use judge::rules::duplication::DupeMode;
use std::io::Write;
#[cfg(feature = "deep")]
use std::path::Path;

#[cfg_attr(not(feature = "deep"), allow(unused_variables))]
pub(crate) fn run_dead_code(
    options: DeadCodeOptions,
    out: &mut dyn Write,
) -> Result<CommandOutcome, CliError> {
    require_deep_tier("dead-code analysis")?;

    #[cfg(feature = "deep")]
    {
        judge::parse::with_parse_session(|| run_dead_code_deep(options, out)).0
    }
    #[cfg(not(feature = "deep"))]
    {
        super::analysis_commands::deep_tier_unreachable()
    }
}

/// Every Deep-Tier-only command rejects the same way when built without
/// `--features deep` (see todo.md §2.1) — only the leading clause naming
/// what needs the Deep Tier differs between `run_dead_code` and `run_explain`.
fn require_deep_tier(what: &str) -> Result<(), CliError> {
    if judge::AnalysisTier::Deep.is_available() {
        return Ok(());
    }
    Err(CliError::Analyzer(format!(
        "{what} needs the Deep Tier — rebuild with `cargo install --path . --features deep`"
    )))
}

#[cfg(feature = "deep")]
fn run_dead_code_deep(
    options: DeadCodeOptions,
    out: &mut dyn Write,
) -> Result<CommandOutcome, CliError> {
    let DeadCodeOptions {
        include_tests,
        expand,
        baseline_args:
            BaselineArgs {
                format,
                save_baseline,
                baseline,
            },
    } = options;
    let workspace = judge::ingest::load(None)?;
    let judge_toml = load_judge_toml(&workspace.root)?;
    let expand = expand || judge_toml.deep.expand;
    judge::rules::feature_matrix::validate_combinations(
        &workspace.root,
        &judge_toml.feature_matrix.combinations,
    )
    .map_err(|err| CliError::Config(err.to_string()))?;

    // One rust-analyzer load serves every detector below that analyses the
    // default feature set.
    let ctx = judge::deep::DeepContext::load_with(
        &workspace.root,
        judge::deep::CargoFeatures::All,
        expand,
    )
    .map_err(judge::rules::dead_code::DeadCodeError::Deep)?;
    let dead_code_report =
        judge::rules::dead_code::analyze_workspace_with(&ctx, &workspace, include_tests)?;

    // `feature-gated-dead-code` is opt-in via `judge.toml` `[feature_matrix]`
    // — with `combinations` absent or empty (the default), this performs no
    // analysis at all (see `judge::rules::feature_matrix` module docs).
    let feature_matrix_report = judge::rules::feature_matrix::analyze_workspace_with_expand(
        &workspace,
        &judge_toml.feature_matrix.combinations,
        include_tests,
        expand,
    )?;

    let dead_trait_impl_report =
        judge::rules::dead_trait_impl::analyze_workspace_with(&ctx, &workspace)?;

    // `duplicative-reinvention` needs clone-family membership — cheap,
    // Fast Tier, same defaults `cargo judge health`/`dupes` already use.
    let dupes_source_files = super::analysis_commands::workspace_source_files(&workspace);
    let dupes = judge::rules::duplication::analyze_workspace(
        dupes_source_files,
        DupeMode::Mild,
        judge::rules::duplication::DEFAULT_MIN_TOKENS,
        false,
    );

    // `monomorphization-load` needs each function's `generic_param_count` —
    // cheap, Fast Tier, the same `Vec<FunctionInfo>` `signature-complexity`
    // already computes.
    let monomorphization_source_files =
        super::analysis_commands::workspace_source_files(&workspace);
    let complexity =
        judge::rules::complexity::analyze_workspace(monomorphization_source_files, false);

    let structural_report = judge::rules::slop_structural_deep::analyze_workspace_with(
        &ctx,
        &workspace,
        &dupes,
        include_tests,
        &complexity.functions,
    )?;

    let mut findings = dead_code_report.findings;
    findings.extend(feature_matrix_report.findings);
    findings.extend(dead_trait_impl_report.findings);
    findings.extend(structural_report.findings);

    let mut analysis_errors = analysis_errors(&dead_code_report.errors);
    append_analysis_errors(&mut analysis_errors, &feature_matrix_report.errors);
    append_analysis_errors(&mut analysis_errors, &dead_trait_impl_report.errors);
    append_analysis_errors(&mut analysis_errors, &dupes.errors);
    append_analysis_errors(&mut analysis_errors, &complexity.errors);
    append_analysis_errors(&mut analysis_errors, &structural_report.errors);

    // Inline `judge-ignore` suppression (todo.md §5).
    let (mut findings, suppressed_inline) =
        crate::apply_rule_levels_and_suppressions(findings, &workspace.root)?;
    judge::cfg::annotate_findings(&mut findings, &workspace);

    let baseline_request = BaselineRequest::new(save_baseline, baseline.as_deref(), format);
    if baseline_request.is_requested() {
        let rule_revisions = std::collections::HashMap::from([
            (
                judge::rules::dead_code::UNUSED_PUB_WORKSPACE_RULE.to_string(),
                judge::rules::dead_code::UNUSED_PUB_WORKSPACE_RULE_REVISION,
            ),
            (
                judge::rules::dead_code::UNUSED_PUB_API_RULE.to_string(),
                judge::rules::dead_code::UNUSED_PUB_API_RULE_REVISION,
            ),
            (
                judge::rules::dead_code::DEAD_ENUM_VARIANT_RULE.to_string(),
                judge::rules::dead_code::DEAD_ENUM_VARIANT_RULE_REVISION,
            ),
            (
                judge::rules::dead_code::TEST_ONLY_PUB_RULE.to_string(),
                judge::rules::dead_code::TEST_ONLY_PUB_RULE_REVISION,
            ),
            (
                judge::rules::dead_code::UNREACHABLE_FROM_ENTRY_RULE.to_string(),
                judge::rules::dead_code::UNREACHABLE_FROM_ENTRY_RULE_REVISION,
            ),
            (
                judge::rules::dead_code::CRATE_COUPLING_RULE.to_string(),
                judge::rules::dead_code::CRATE_COUPLING_RULE_REVISION,
            ),
            (
                judge::rules::dead_code::MODULE_COUPLING_RULE.to_string(),
                judge::rules::dead_code::MODULE_COUPLING_RULE_REVISION,
            ),
            (
                judge::rules::feature_matrix::FEATURE_GATED_DEAD_CODE_RULE.to_string(),
                judge::rules::feature_matrix::FEATURE_GATED_DEAD_CODE_RULE_REVISION,
            ),
            (
                judge::rules::dead_trait_impl::DEAD_TRAIT_IMPL_RULE.to_string(),
                judge::rules::dead_trait_impl::DEAD_TRAIT_IMPL_RULE_REVISION,
            ),
            (
                judge::rules::slop_structural_deep::CONNECTIVITY_DROP_RULE.to_string(),
                judge::rules::slop_structural_deep::CONNECTIVITY_DROP_RULE_REVISION,
            ),
            (
                judge::rules::slop_structural_deep::DUPLICATIVE_REINVENTION_RULE.to_string(),
                judge::rules::slop_structural_deep::DUPLICATIVE_REINVENTION_RULE_REVISION,
            ),
            (
                judge::rules::slop_structural_deep::MONOMORPHIZATION_LOAD_RULE.to_string(),
                judge::rules::slop_structural_deep::MONOMORPHIZATION_LOAD_RULE_REVISION,
            ),
        ]);
        return baseline_request
            .handle(
                BaselineInput {
                    workspace_root: &workspace.root,
                    findings: &findings,
                    analysis_errors: &analysis_errors,
                    rule_revisions,
                    default_save_path: Path::new(DEFAULT_BASELINE_DEAD_CODE),
                    total_loc: judge::health_score::total_authored_loc(&workspace),
                },
                out,
            )
            .expect("baseline request was checked above");
    }

    // §0 demands the Deep Tier fully describes what its claims are
    // about — JSON carries the structured universe, TTY a compact echo.
    let universe = deep_universe(&workspace, include_tests, expand);
    match format {
        OutputFormat::Json => {
            let report = Report::with_errors(findings, analysis_errors)
                .with_universe(universe)
                .with_suppressed_inline(suppressed_inline)
                .with_rule_overrides(crate::rule_overrides(&workspace.root)?);
            write_json(out, &report)?;
        }
        OutputFormat::Sarif => {
            write_sarif(
                out,
                &workspace.root,
                findings,
                analysis_errors,
                Some(universe),
            )?;
        }
        OutputFormat::Markdown => {
            return Err(unsupported_format(
                "`dead-code`",
                format,
                "tty, json, sarif",
            ));
        }
        OutputFormat::Tty => {
            crate::write_rule_overrides_line(out, &workspace.root)?;
            print_universe_tty(out, &universe)?;
            writeln!(out, "pub items checked: {}", dead_code_report.checked)?;
            writeln!(
                out,
                "functions checked (connectivity-drop): {}",
                structural_report.checked
            )?;
            super::analysis_commands::write_error_list(out, "analysis errors", &analysis_errors)?;
            super::analysis_commands::write_suppressed_inline_line(out, suppressed_inline)?;
            for rule in [
                judge::rules::dead_code::UNUSED_PUB_WORKSPACE_RULE,
                judge::rules::dead_code::UNUSED_PUB_API_RULE,
                judge::rules::dead_code::DEAD_ENUM_VARIANT_RULE,
                judge::rules::dead_code::TEST_ONLY_PUB_RULE,
                judge::rules::dead_code::UNREACHABLE_FROM_ENTRY_RULE,
                judge::rules::dead_code::CRATE_COUPLING_RULE,
                judge::rules::dead_code::MODULE_COUPLING_RULE,
                judge::rules::feature_matrix::FEATURE_GATED_DEAD_CODE_RULE,
                judge::rules::dead_trait_impl::DEAD_TRAIT_IMPL_RULE,
                judge::rules::slop_structural_deep::CONNECTIVITY_DROP_RULE,
                judge::rules::slop_structural_deep::DUPLICATIVE_REINVENTION_RULE,
                judge::rules::slop_structural_deep::MONOMORPHIZATION_LOAD_RULE,
            ] {
                let rule_findings: Vec<&Finding> = findings
                    .iter()
                    .filter(|finding| finding.rule == rule)
                    .collect();
                writeln!(out, "{rule} findings: {}", rule_findings.len())?;
                for finding in rule_findings {
                    writeln!(
                        out,
                        "  [{}] {}:{}  {}",
                        severity_label(finding.severity),
                        finding.location.file.display(),
                        finding.location.line,
                        finding.location.item_path
                    )?;
                    if let Some(limitations) = &finding.limitations {
                        writeln!(out, "    limitations: {limitations:?}")?;
                    }
                }
            }
        }
    }
    Ok(CommandOutcome::Clean)
}

/// Compact TTY rendering of the deep analysis universe. JSON carries the
/// same facts structurally; this keeps the terminal report equally explicit.
#[cfg(feature = "deep")]
fn print_universe_tty(
    out: &mut dyn Write,
    universe: &judge::finding::AnalysisUniverse,
) -> std::io::Result<()> {
    writeln!(
        out,
        "analysis universe: {} tier, judge {}, {}, commit {}",
        universe.tier,
        universe.judge_version,
        universe.platform,
        universe
            .commit
            .as_deref()
            .unwrap_or("none (no git repository)")
    )?;
    writeln!(
        out,
        "  targets: {}; features: {}; entry points: {}",
        universe.targets.join(", "),
        universe.features.join(", "),
        universe.entry_points.join(", ")
    )?;
    writeln!(
        out,
        "  include tests: {}; include generated: {}; {}",
        universe.include_tests,
        universe.include_generated,
        universe
            .load_fidelity
            .expect("the deep universe always states its load fidelity")
    )
}

/// The deep analysis universe for an unexpanded or `--expand` load.
#[cfg(feature = "deep")]
fn deep_universe(
    workspace: &judge::ingest::Workspace,
    include_tests: bool,
    expand: bool,
) -> judge::finding::AnalysisUniverse {
    if expand {
        judge::finding::AnalysisUniverse::deep_expanded(workspace, include_tests)
    } else {
        judge::finding::AnalysisUniverse::deep(workspace, include_tests)
    }
}

/// `judge explain <item-path> --why-live` (see todo.md §7, §14.2 P1).
/// Only `--why-live` is implemented; other explain modes (e.g. explaining a
/// finding id) don't exist yet.
#[cfg_attr(not(feature = "deep"), allow(unused_variables))]
pub(crate) fn run_explain(
    options: ExplainOptions,
    out: &mut dyn Write,
) -> Result<CommandOutcome, CliError> {
    // Checked before the tier/mode gates so `explain --format sarif` is the
    // same clean config error (exit 2) in Fast and Deep Tier builds alike.
    if matches!(options.format, OutputFormat::Sarif | OutputFormat::Markdown) {
        return Err(unsupported_format("`explain`", options.format, "tty, json"));
    }
    if !options.why_live {
        return Err(CliError::Analyzer(
            "`judge explain` currently only supports `--why-live`".to_string(),
        ));
    }
    require_deep_tier("--why-live")?;

    #[cfg(feature = "deep")]
    {
        run_explain_deep(options, out)
    }
    #[cfg(not(feature = "deep"))]
    {
        super::analysis_commands::deep_tier_unreachable()
    }
}

#[cfg(feature = "deep")]
fn run_explain_deep(
    options: ExplainOptions,
    out: &mut dyn Write,
) -> Result<CommandOutcome, CliError> {
    let ExplainOptions {
        item_path,
        why_live: _,
        include_tests,
        expand,
        format,
    } = options;
    let workspace = judge::ingest::load(None)?;
    let expand = expand || load_judge_toml(&workspace.root)?.deep.expand;

    let ctx = judge::deep::DeepContext::load_with(
        &workspace.root,
        judge::deep::CargoFeatures::All,
        expand,
    )
    .map_err(judge::reachability::ReachabilityError::Deep)?;
    let result = judge::reachability::why_live_in(&ctx, &workspace, &item_path, include_tests)?;
    let universe = deep_universe(&workspace, include_tests, expand);

    match format {
        OutputFormat::Json => {
            // Not a `Report` (no findings), but the same §0 obligation
            // applies: a Deep Tier answer states what it is a claim
            // about (see `judge::finding::AnalysisUniverse`).
            let json = match &result {
                judge::reachability::WhyLive::Path(path) => serde_json::json!({
                    "item_path": item_path,
                    "reachable": true,
                    "path": path.iter().map(|step| serde_json::json!({
                        "qualified_name": step.qualified_name,
                        "file": step.file,
                        "line": step.line,
                        "call_kind": step.kind.map(|kind| kind.as_str()),
                    })).collect::<Vec<_>>(),
                    "analysis_universe": universe,
                }),
                judge::reachability::WhyLive::NotReachable => serde_json::json!({
                    "item_path": item_path,
                    "reachable": false,
                    "path": [],
                    "analysis_universe": universe,
                }),
            };
            write_json(out, &json)?;
        }
        OutputFormat::Sarif | OutputFormat::Markdown => {
            unreachable!("rejected in run_explain before the Deep Tier runs")
        }
        OutputFormat::Tty => {
            writeln!(out, "{}", judge::finding::LoadFidelity::new(expand))?;
            match &result {
                judge::reachability::WhyLive::Path(path) => {
                    writeln!(out, "{item_path} is live:")?;
                    for (index, step) in path.iter().enumerate() {
                        let prefix = if index == 0 { "  " } else { "  called by " };
                        let kind_suffix =
                            step.kind.map_or(String::new(), |kind| format!(" [{kind}]"));
                        writeln!(
                            out,
                            "{prefix}{} ({}:{}){kind_suffix}",
                            step.qualified_name,
                            step.file.display(),
                            step.line
                        )?;
                    }
                }
                judge::reachability::WhyLive::NotReachable => {
                    writeln!(
                        out,
                        "{item_path}: not reachable from any recognized entry point (`fn main` in a [[bin]]/[[example]] target, #[test]/#[bench] with --include-tests, or #[no_mangle]/#[export_name]/#[wasm_bindgen])"
                    )?;
                }
            }
        }
    }
    Ok(CommandOutcome::Clean)
}
