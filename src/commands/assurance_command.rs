//! `cargo judge assurance`: which correctness checks exist, which are missing.

use crate::{
    AssuranceAction, AssuranceOptions, AssuranceRunOptions, CliError, CommandOutcome, OutputFormat,
    unsupported_format, write_json,
};
use judge::assurance::{AssuranceReport, Candidate, CheckStatus, analyze, kani_harness};
use judge::assurance_run::{
    AssuranceRunReport, Installed, RunOptions, RunStatus, execute, plan, required_checks,
};
use std::io::Write;

/// Candidates shown per technique in the terminal; JSON lists all of them.
const SHOWN_PER_TECHNIQUE: usize = 3;

pub(crate) fn run_assurance(
    options: AssuranceOptions,
    out: &mut dyn Write,
) -> Result<CommandOutcome, CliError> {
    if let Some(AssuranceAction::Run(run)) = options.action {
        return run_tools(run, out);
    }
    let workspace = crate::load_workspace()?;
    let mut report = analyze(&workspace);
    let config = crate::load_judge_toml(&workspace.root)?.assurance;
    report.require(&config).map_err(CliError::Config)?;
    if let Some(item) = &options.harness {
        let harness = kani_harness(&report, item).map_err(CliError::Config)?;
        write!(out, "{harness}")?;
        return Ok(CommandOutcome::Clean);
    }
    match options.format {
        OutputFormat::Json => write_json(out, &report)?,
        OutputFormat::Tty => print_tty(&report, out)?,
        OutputFormat::Sarif | OutputFormat::Markdown => {
            return Err(unsupported_format(
                "`assurance`",
                options.format,
                "tty, json",
            ));
        }
    }
    Ok(verdict(report.requirements.iter().any(|item| !item.met)))
}

fn verdict(failed: bool) -> CommandOutcome {
    if failed {
        CommandOutcome::FindingsFound
    } else {
        CommandOutcome::Clean
    }
}

fn run_tools(
    options: AssuranceRunOptions,
    out: &mut dyn Write,
) -> Result<CommandOutcome, CliError> {
    // Checked first: the tools may run for a long time.
    if matches!(options.format, OutputFormat::Sarif | OutputFormat::Markdown) {
        return Err(unsupported_format(
            "`assurance run`",
            options.format,
            "tty, json",
        ));
    }
    let workspace = crate::load_workspace()?;
    let selection = RunOptions {
        only: options.only,
        mutants_files: options.mutants_file,
        fuzz_seconds: options.fuzz_seconds,
        required: required_checks(&crate::load_judge_toml(&workspace.root)?.assurance),
    };
    let planned = plan(
        &workspace,
        &analyze(&workspace),
        &Installed::detect(),
        &selection,
    );
    let report = execute(planned, &selection, options.dry_run);
    match options.format {
        OutputFormat::Json => write_json(out, &report)?,
        _ => print_run_tty(&report, out)?,
    }
    if !report.errors.is_empty() {
        return Err(CliError::Analyzer(format!(
            "no result for {}",
            report.errors.join("; ")
        )));
    }
    Ok(verdict(
        report
            .runs
            .iter()
            .any(|run| run.status == RunStatus::Failed),
    ))
}

fn print_run_tty(report: &AssuranceRunReport, out: &mut dyn Write) -> std::io::Result<()> {
    let counts: Vec<String> = [
        RunStatus::Planned,
        RunStatus::Passed,
        RunStatus::Failed,
        RunStatus::Error,
        RunStatus::Skipped,
    ]
    .into_iter()
    .filter_map(|status| {
        let count = report
            .runs
            .iter()
            .filter(|run| run.status == status)
            .count();
        (count > 0).then(|| format!("{count} {}", status.label()))
    })
    .collect();
    writeln!(out, "assurance run: {}", counts.join(", "))?;
    writeln!(out)?;
    for run in &report.runs {
        writeln!(
            out,
            "  {:<8} {:<18} {}",
            run.status.label(),
            run.check,
            run.detail
        )?;
        if let Some(command) = &run.command {
            let duration = run
                .duration_seconds
                .map_or(String::new(), |seconds| format!(" ({seconds} s)"));
            writeln!(out, "  {:<8} {:<18} $ {command}{duration}", "", "")?;
        }
    }
    Ok(())
}

fn print_tty(report: &AssuranceReport, out: &mut dyn Write) -> std::io::Result<()> {
    let with_status = |status| {
        report
            .checks
            .iter()
            .filter(|check| check.status == status)
            .count()
    };
    writeln!(
        out,
        "assurance: {} in place, {} partial, {} missing, {} not applicable",
        with_status(CheckStatus::Present),
        with_status(CheckStatus::Partial),
        with_status(CheckStatus::Missing),
        with_status(CheckStatus::NotApplicable),
    )?;
    writeln!(out)?;
    for check in &report.checks {
        writeln!(
            out,
            "  {:<8} {:<24} {}",
            check.status.label(),
            check.id,
            check.evidence
        )?;
        if let Some(next_step) = &check.next_step {
            writeln!(out, "  {:<8} {:<24} -> {next_step}", "", "")?;
        }
    }

    if !report.requirements.is_empty() {
        writeln!(out)?;
        writeln!(out, "required in judge.toml:")?;
        for item in &report.requirements {
            let label = if item.met { "met" } else { "NOT MET" };
            writeln!(out, "  {label:<8} {:<24} {}", item.requirement, item.detail)?;
        }
    }

    let open: Vec<&Candidate> = report
        .candidates
        .iter()
        .filter(|candidate| candidate.named_in.is_empty())
        .collect();
    writeln!(out)?;
    writeln!(
        out,
        "candidates: {} functions, {} of them not named in a harness, property test or fuzz target",
        report.candidates.len(),
        open.len()
    )?;
    // Candidates of one technique are adjacent: the report sorts by technique.
    for group in open.chunk_by(|left, right| left.technique == right.technique) {
        writeln!(out, "  {} ({})", group[0].technique.label(), group.len())?;
        for candidate in group.iter().take(SHOWN_PER_TECHNIQUE) {
            print_candidate_tty(candidate, out)?;
        }
    }
    let skipped = &report.not_listed;
    writeln!(
        out,
        "not listed: {} functions need constructed input, {} use floating point, {} have side effects",
        skipped.needs_constructed_input, skipped.floating_point, skipped.side_effects
    )?;
    if !report.analysis_errors.is_empty() {
        writeln!(out, "analysis errors:")?;
        for error in &report.analysis_errors {
            writeln!(out, "  {error}")?;
        }
    }
    Ok(())
}

fn print_candidate_tty(candidate: &Candidate, out: &mut dyn Write) -> std::io::Result<()> {
    let operations: Vec<String> = candidate
        .operations
        .iter()
        .map(|(operation, count)| format!("{count} {operation}"))
        .collect();
    writeln!(
        out,
        "    {} — {}:{} ({})",
        candidate.item,
        candidate.file.display(),
        candidate.line,
        operations.join(", ")
    )
}
