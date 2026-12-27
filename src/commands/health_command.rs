//! `cargo judge health`: health aggregation, score, and report selection.

use crate::BaselineArgs;
use crate::BaselineOptions;
use crate::CliError;
use crate::CommandOutcome;
use crate::DEFAULT_BASELINE_HEALTH;
use crate::HealthOptions;
use crate::OutputFormat;
use crate::analysis_errors;
use crate::append_analysis_errors;
use crate::compute_score_trend;
use crate::handle_baseline_with_trend;
use crate::load_judge_toml;
use crate::print_score_trend;
use crate::print_slop;
use crate::require_score;
use crate::unsupported_format;
use crate::write_json;
use crate::write_sarif;
use judge::finding::Report;
use std::io::Write;
use std::path::Path;

/// Runs inside a parse session so `complexity`, `slop`, `slop_structural` and
/// `security` read and parse each source file once between them. The
/// `ParseSummary` is deliberately not surfaced: `health` reports no
/// `analysis_universe.parse` field today, and adding one would change the
/// JSON/SARIF contract.
pub(crate) fn run(options: HealthOptions, out: &mut dyn Write) -> Result<CommandOutcome, CliError> {
    judge::parse::with_parse_session(|| run_inner(options, out)).0
}

struct CollectedHealth {
    functions: Vec<judge::rules::complexity::FunctionInfo>,
    findings: Vec<judge::finding::Finding>,
    analysis_errors: Vec<String>,
    excluded_generated: usize,
    suppressed_inline: usize,
}

fn collect_health(
    workspace: &judge::ingest::Workspace,
    include_generated: bool,
) -> Result<CollectedHealth, CliError> {
    let source_files = super::analysis_commands::workspace_source_files(workspace);
    let report = judge::rules::complexity::analyze_workspace(source_files, include_generated);
    let mut analysis_errors = analysis_errors(&report.errors);
    let mut functions = report.functions;
    functions.sort_by_key(|function| std::cmp::Reverse(function.cyclomatic));

    let mut findings = Vec::new();

    // AI-slop signals (see todo.md §G "AI-Slop-Signale", §12 "Entscheidungen":
    // "Der Slop-Block ist Teil von `health`, kein eigener Sub-Command") — a
    // second, fresh iterator over the same source files, since the first one
    // was consumed by `complexity::analyze_workspace` above.
    let slop = super::analysis_commands::analyze_slop_workspace(workspace, include_generated)?;
    append_analysis_errors(&mut analysis_errors, &slop.errors);
    findings.extend(slop.findings);

    // G4 structural slop (see todo.md §3.G): same whole-workspace scope as
    // the analyzers above, so it's wired in here too rather than left
    // `health`-only-missing.
    findings.extend(judge::rules::slop_structural::complexity_inflation(
        &functions,
    ));
    findings.extend(judge::rules::complexity::signature_complexity(&functions));
    findings.extend(judge::rules::complexity::maintainability_index(&functions));
    super::combined_analysis::collect_structural(workspace, &mut findings);

    let security_excluded_generated = super::combined_analysis::collect_security(
        workspace,
        &mut findings,
        &mut analysis_errors,
        include_generated,
    );

    // Inline `judge-ignore` suppression (todo.md §5): applied after every
    // detector above has merged its findings in, so a suppressed finding
    // never reaches score, baseline diff, or verdict below.
    let (mut findings, suppressed_inline) =
        crate::apply_rule_levels_and_suppressions(findings, &workspace.root)?;
    judge::cfg::annotate_findings(&mut findings, workspace);

    let excluded_generated =
        report.excluded_generated + slop.excluded_generated + security_excluded_generated;

    Ok(CollectedHealth {
        functions,
        findings,
        analysis_errors,
        excluded_generated,
        suppressed_inline,
    })
}

fn run_inner(options: HealthOptions, out: &mut dyn Write) -> Result<CommandOutcome, CliError> {
    let HealthOptions {
        score: show_score,
        show_cascades,
        baseline_args:
            BaselineArgs {
                format,
                save_baseline,
                baseline,
            },
        include_generated,
    } = options;
    let workspace = crate::load_workspace()?;
    let collected = collect_health(&workspace, include_generated)?;

    // The LOC denominator is only computed — and an unreadable file only
    // fatal — where a score or a saved baseline depends on it (see todo.md
    // §15.1: no score on an incomplete basis). Plain `health` keeps
    // reporting per-file read problems as analysis errors instead.
    let total_loc = if show_score || save_baseline || baseline.is_some() {
        judge::health_score::total_authored_loc_checked(&workspace)?
    } else {
        0 // unused: every consumer below sits behind one of the flags above
    };

    // A file that could not be parsed contributes lines but no findings, so it
    // would raise the score. No score on an incomplete basis.
    if show_score && !collected.analysis_errors.is_empty() {
        if matches!(format, OutputFormat::Json) {
            write_json(
                out,
                &Report::with_errors(collected.findings, collected.analysis_errors),
            )?;
            return Err(CliError::Reported);
        }
        return Err(CliError::AnalysisIncomplete {
            context: "no health score was computed",
            errors: collected.analysis_errors,
        });
    }

    // Compute the score trend before `handle_baseline` runs below, since a
    // failing verdict there ends the run before reaching any code after it
    // (see todo.md §4 point 4, "Trend vor Absolutwert" — the score is
    // never shown without this). Written here for TTY; JSON gets it embedded
    // in the delta envelope by `handle_baseline_with_trend`.
    let score_trend = if show_score
        && !save_baseline
        && let Some(path) = &baseline
    {
        Some(compute_score_trend(
            &workspace,
            &collected.findings,
            total_loc,
            path,
        )?)
    } else {
        None
    };
    if matches!(format, OutputFormat::Tty)
        && let Some(trend) = &score_trend
    {
        print_score_trend(out, trend)?;
    }

    if save_baseline || baseline.is_some() {
        let rule_revisions = super::combined_analysis::slop_structural_security_rule_revisions();
        return handle_baseline_with_trend(
            &workspace.root,
            &collected.findings,
            &collected.analysis_errors,
            BaselineOptions {
                rule_revisions,
                save: save_baseline,
                compare_path: baseline.as_deref(),
                default_save_path: Path::new(DEFAULT_BASELINE_HEALTH),
                format,
                total_loc,
            },
            score_trend.as_ref(),
            None,
            out,
        );
    }

    render_health(
        &workspace,
        collected,
        HealthRenderOptions {
            format,
            show_score,
            show_cascades,
            include_generated,
            total_loc,
        },
        out,
    )
}

struct HealthRenderOptions {
    format: OutputFormat,
    show_score: bool,
    show_cascades: bool,
    include_generated: bool,
    total_loc: usize,
}

fn compute_health_score(
    workspace: &judge::ingest::Workspace,
    findings: &[judge::finding::Finding],
    total_loc: usize,
) -> Result<judge::health_score::HealthScore, CliError> {
    let config = load_judge_toml(&workspace.root)?;
    require_score(judge::health_score::compute(
        findings,
        total_loc,
        workspace,
        &config.crate_profiles,
    ))
}

fn render_health(
    workspace: &judge::ingest::Workspace,
    collected: CollectedHealth,
    opts: HealthRenderOptions,
    out: &mut dyn Write,
) -> Result<CommandOutcome, CliError> {
    match opts.format {
        OutputFormat::Json => {
            // With `--score`, the score is embedded next to the report
            // fields (additive, so the plain report shape stays intact) —
            // an unavailable score is already an error above instead of
            // being silently omitted (see todo.md §15.1).
            let score = if opts.show_score {
                Some(compute_health_score(
                    workspace,
                    &collected.findings,
                    opts.total_loc,
                )?)
            } else {
                None
            };
            let report = Report::with_errors(collected.findings, collected.analysis_errors)
                .with_universe(judge::finding::AnalysisUniverse::fast(
                    workspace,
                    opts.include_generated,
                ))
                .with_suppressed_inline(collected.suppressed_inline)
                .with_rule_overrides(crate::rule_overrides(&workspace.root)?);
            let mut value = serde_json::to_value(&report).unwrap();
            if let Some(score) = score {
                value["score"] = serde_json::to_value(&score).unwrap();
            }
            write_json(out, &value)?;
        }
        OutputFormat::Sarif => {
            if opts.show_score {
                // SARIF has no result slot a numeric score would surface in
                // — rejected rather than silently dropped.
                return Err(CliError::Config(
                    "--score is not supported with --format sarif; use --format json".to_string(),
                ));
            }
            write_sarif(
                out,
                &workspace.root,
                collected.findings,
                collected.analysis_errors,
                Some(judge::finding::AnalysisUniverse::fast(
                    workspace,
                    opts.include_generated,
                )),
            )?;
        }
        OutputFormat::Markdown => {
            return Err(unsupported_format(
                "`health`",
                opts.format,
                "tty, json, sarif",
            ));
        }
        OutputFormat::Tty => {
            write_health_tty(workspace, &collected, &opts, out)?;
        }
    }
    Ok(CommandOutcome::Clean)
}

fn write_health_tty(
    workspace: &judge::ingest::Workspace,
    collected: &CollectedHealth,
    opts: &HealthRenderOptions,
    out: &mut dyn Write,
) -> Result<(), CliError> {
    crate::write_rule_overrides_line(out, &workspace.root)?;
    writeln!(out, "functions analyzed: {}", collected.functions.len())?;
    super::analysis_commands::write_error_list(out, "analysis errors", &collected.analysis_errors)?;
    super::analysis_commands::write_excluded_and_suppressed_lines(
        out,
        collected.excluded_generated,
        collected.suppressed_inline,
    )?;

    writeln!(out)?;
    writeln!(out, "top complexity (cyclomatic):")?;
    for function in collected.functions.iter().take(15) {
        writeln!(
            out,
            "  {:>3}  {}:{}  {}",
            function.cyclomatic,
            function.file.display(),
            function.line,
            function.qualified_name
        )?;
    }

    writeln!(out)?;
    print_slop(out, &collected.findings, opts.show_cascades)?;

    if opts.show_score {
        writeln!(out)?;
        let score = compute_health_score(workspace, &collected.findings, opts.total_loc)?;
        let advisory_count = collected
            .findings
            .iter()
            .filter(|finding| !finding.is_gating())
            .count();
        writeln!(
            out,
            "health score: {:.1} ({}) — {} authored LOC, {} fail, {} warn, {} advisory (not scored)",
            score.score,
            score.grade.label(),
            score.total_loc,
            score.fail_count,
            score.warn_count,
            advisory_count,
        )?;
    }
    Ok(())
}
