//! `cargo judge publish-check`: what stands between the crates and a release.

use crate::{
    CliError, CommandOutcome, OutputFormat, PublishCheckOptions, unsupported_format, write_json,
};
use judge::publish::{CrateReadiness, PublishReport, PublishStatus, analyze, size};
use std::io::Write;

/// Leads shown per kind in the terminal; JSON lists all of them.
const SHOWN_PER_KIND: usize = 3;

pub(crate) fn run_publish_check(
    options: PublishCheckOptions,
    out: &mut dyn Write,
) -> Result<CommandOutcome, CliError> {
    if matches!(options.format, OutputFormat::Sarif | OutputFormat::Markdown) {
        return Err(unsupported_format(
            "`publish-check`",
            options.format,
            "tty, json",
        ));
    }
    let workspace = crate::load_workspace()?;
    let report =
        analyze(&workspace, &options.package).map_err(|err| CliError::Analyzer(err.to_string()))?;
    let unknown: Vec<&str> = options
        .package
        .iter()
        .filter(|name| !report.crates.iter().any(|krate| krate.name == **name))
        .map(String::as_str)
        .collect();
    if !unknown.is_empty() {
        return Err(CliError::Config(format!(
            "no publishable crate named {}",
            unknown.join(", ")
        )));
    }
    match options.format {
        OutputFormat::Json => write_json(out, &report)?,
        _ => print_tty(&report, out)?,
    }
    // Without the file list a check is missing, so there is no verdict.
    if !report.analysis_errors.is_empty() {
        return Err(CliError::Analyzer(report.analysis_errors.join("; ")));
    }
    Ok(if report.is_blocked() {
        CommandOutcome::FindingsFound
    } else {
        CommandOutcome::Clean
    })
}

fn print_tty(report: &PublishReport, out: &mut dyn Write) -> std::io::Result<()> {
    let has = |krate: &CrateReadiness, status| krate.checks.iter().any(|c| c.status == status);
    let blocked = report
        .crates
        .iter()
        .filter(|krate| has(krate, PublishStatus::Blocked))
        .count();
    writeln!(
        out,
        "publish-check: {} publishable {}, {blocked} blocked, {} not published",
        report.crates.len(),
        if report.crates.len() == 1 {
            "crate"
        } else {
            "crates"
        },
        report.not_published.len()
    )?;
    for krate in &report.crates {
        writeln!(out)?;
        let content = krate.package.as_ref().map_or(String::new(), |package| {
            format!(" ({} files, {})", package.files, size(package.bytes))
        });
        writeln!(out, "{} {}{content}", krate.name, krate.version)?;
        let open: Vec<_> = krate
            .checks
            .iter()
            .filter(|check| check.status != PublishStatus::Ok)
            .collect();
        if open.is_empty() {
            writeln!(out, "  ok       all {} checks", krate.checks.len())?;
        }
        for check in open {
            writeln!(
                out,
                "  {:<8} {:<16} {}",
                check.status.label(),
                check.id,
                check.detail
            )?;
        }
    }
    if report.leads.is_empty() {
        return Ok(());
    }
    writeln!(out)?;
    writeln!(
        out,
        "leads: {} places to read, not findings",
        report.leads.len()
    )?;
    // Leads of one kind are adjacent: the report sorts by kind.
    for group in report.leads.chunk_by(|left, right| left.kind == right.kind) {
        let kind = group[0].kind;
        writeln!(out, "  {} ({})", kind.label(), group.len())?;
        writeln!(out, "    {}", kind.question())?;
        for lead in group.iter().take(SHOWN_PER_KIND) {
            writeln!(
                out,
                "    {} — {}:{}",
                lead.item,
                lead.file.display(),
                lead.line
            )?;
        }
    }
    Ok(())
}
