use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use judge::finding::{Finding, Report};
use judge::rules::duplication::DupeMode;
use serde::Serialize;
use serde::ser::SerializeMap;

mod commands;

use commands::advisory_commands::{
    run_explain_pattern, run_explain_principle, run_explain_rule, run_fix_preview, run_patterns,
    run_principles,
};
use commands::analysis_commands::{
    run_api_surface, run_boundaries, run_coverage, run_deps, run_dupes, run_errors,
    run_module_graph, run_slop, run_tests, run_unsafe,
};
use commands::assurance_command::run_assurance;
use commands::baseline_output::{
    BaselineInput, BaselineOptions, BaselineRequest, analysis_errors, append_analysis_errors,
    handle_baseline_with_trend, print_pattern_delta_tty, write_json,
};
use commands::cli::{BaselineArgs, Command};
#[cfg(test)]
use commands::combined_analysis::collect_findings;
use commands::combined_analysis::collect_findings_with_progress;
use commands::deep_commands::{run_dead_code, run_explain};
use commands::health_command::run as run_health;
use commands::publish_command::run_publish_check;
use commands::skill_command::run_skill;
use commands::workspace_commands::{
    run_complexity, run_impact, run_inspect, run_map, run_refactor, run_structure,
};

const DEFAULT_BASELINE_HEALTH: &str = ".judge/baseline-health.json";
const DEFAULT_BASELINE_DUPES: &str = ".judge/baseline-dupes.json";
const DEFAULT_BASELINE_DEPS: &str = ".judge/baseline-deps.json";
const DEFAULT_BASELINE_BOUNDARIES: &str = ".judge/baseline-boundaries.json";
const DEFAULT_BASELINE_ALL: &str = ".judge/baseline.json";
const DEFAULT_BASELINE_COVERAGE: &str = ".judge/baseline-coverage.json";
const DEFAULT_BASELINE_API_SURFACE: &str = ".judge/baseline-api-surface.json";
const DEFAULT_BASELINE_MODULE_GRAPH: &str = ".judge/baseline-module-graph.json";
const DEFAULT_PATTERN_BASELINE: &str = ".judge/baseline-patterns.json";
#[cfg(feature = "deep")]
const DEFAULT_BASELINE_DEAD_CODE: &str = ".judge/baseline-dead-code.json";

/// `cargo judge dupes`'s TTY view prints at most this many clone families
/// (GitHub issue #7: on a large workspace the unindicated truncation reads
/// as a complete list — grepping the TTY output for a just-touched file and
/// finding nothing looked like "no duplication" when the full graph, only
/// visible via `--format json`, told a different story). The header's
/// `clone families: N` line already gives the true total; the loop below
/// additionally prints an explicit "... and N more" trailer whenever the
/// list is actually truncated, so the TTY view can't be mistaken for the
/// full picture on its own.
const DUPE_FAMILY_TTY_LIMIT: usize = 15;

#[derive(Debug, Parser)]
#[command(
    name = "cargo judge",
    version,
    about = "Deterministic post-refactoring analysis for Rust workspaces",
    long_about = "Deterministic post-refactoring analysis for Rust workspaces. Analyses the current source tree, workspace structure, public APIs, and dependency graph without Git history or code provenance."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    /// Output format (bare `cargo judge` only — a combined run across every
    /// detector).
    #[command(flatten)]
    baseline_args: BaselineArgs,
    /// Write versioned JSON Lines progress events for a bare combined run.
    /// The final report remains on stdout; this separate file is flushed
    /// after every phase event so agents can observe long-running analysis.
    #[arg(long, value_name = "PATH")]
    progress: Option<PathBuf>,
    /// Show every finding in the bare combined TTY report instead of the
    /// default rule-grouped decision summary.
    #[arg(long)]
    details: bool,
    /// Terminal color policy for the bare combined report. `auto` uses color
    /// only on a terminal and honours `NO_COLOR` and `TERM=dumb`; use `always` to force it.
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto)]
    color: ColorChoice,
    /// Print the bare combined report as a request for `renderreport render`
    /// instead of text, to make a PDF: `cargo judge --renderreport |
    /// renderreport render - -o judge.pdf`. Same content as `--format markdown`.
    #[arg(long)]
    renderreport: bool,
    /// Write the artifact to this path. With `--format json`, the default is
    /// `.judge/<command>.json`; with the bare `cargo judge --format
    /// markdown`, the default is `.judge/judge.md`. This option selects a
    /// different artifact path.
    #[arg(long, global = true, value_name = "PATH")]
    output: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct DupesOptions {
    /// How aggressively token spans must match to count as duplicates.
    #[arg(long, value_enum, default_value = "mild")]
    mode: DupeModeArg,
    /// Minimum span length, in tokens — spans shorter than this are
    /// ignored so trivial one-liners don't dominate every family.
    #[arg(long, default_value_t = judge::rules::duplication::DEFAULT_MIN_TOKENS)]
    min_tokens: usize,
    #[command(flatten)]
    baseline_args: BaselineArgs,
    /// Analyze generated files too Off by default —
    /// duplication in generated code isn't actionable the way it is in
    /// authored code.
    #[arg(long)]
    include_generated: bool,
    /// Include test-only functions and integration-test targets. Off by
    /// default so fixture duplication does not dominate refactoring signals.
    #[arg(long)]
    include_tests: bool,
}

#[derive(Debug, Args)]
struct HealthOptions {
    /// Include the numeric health score.
    #[arg(long)]
    score: bool,
    /// Show findings caused by another finding, not just root findings.
    #[arg(long)]
    show_cascades: bool,
    #[command(flatten)]
    baseline_args: BaselineArgs,
    /// Analyze generated files too.
    #[arg(long)]
    include_generated: bool,
}

#[derive(Debug, Args)]
struct DepsOptions {
    #[command(flatten)]
    baseline_args: BaselineArgs,
    /// Opt-in: also check declared dependencies against the real
    /// crates.io sparse index and REST API (`phantom-crate`,
    /// `phantom-version`, `fresh-low-reputation-dep`). Off by default —
    /// judge makes no network calls unless explicitly asked to.
    /// `name-collision-risk` always runs; it's fully local.
    #[arg(long)]
    check_crates_io: bool,
    /// Opt-in: also run a full `cargo check --workspace --all-targets` with
    /// rustc's stable `unused_crate_dependencies` lint enabled and import
    /// its result as `unused-dependency` findings. Off by default — unlike
    /// this command's other detectors, a full compile is a different order
    /// of cost (see `judge::rules::deps` module docs "Importing rustc's
    /// `unused_crate_dependencies` lint").
    #[arg(long)]
    check_rustc_lints: bool,
    /// Opt-in: cross-reference an already-generated `cargo audit --json`
    /// report against the resolved dependency graph (`known-vulnerability`).
    /// This command never runs `cargo-audit` itself — generate the report with
    /// `cargo audit --json > PATH` first (see `judge::advisory::advisories` module
    /// docs).
    #[arg(long, value_name = "PATH")]
    audit_json: Option<PathBuf>,
    /// Explain one dependency instead of running the checks above: every
    /// workspace crate's declaration of it (kind, features, `default-features
    /// = true`?, and every source location its code identifier is referenced
    /// from), its resolved dependency-graph path(s) from this workspace's own
    /// crate(s), and an explicit statement of what judge cannot determine
    /// about its public API exposure (see `judge::rules::deps` module docs
    /// "`cargo judge deps --why <crate>`", GitHub issue #22). Ignores every
    /// other flag above and does not run any of the checks they gate; prints
    /// and exits. Only `tty`/`json` are supported.
    #[arg(long, value_name = "CRATE")]
    why: Option<String>,
}

#[derive(Debug, Args)]
struct BoundariesOptions {
    /// Path to the boundary config. Defaults to `judge.toml` in the
    /// workspace root.
    #[arg(long, value_name = "PATH")]
    config: Option<PathBuf>,
    #[command(flatten)]
    baseline_args: BaselineArgs,
    /// Print the workspace's crate dependency graph in this format instead
    /// of checking boundary rules, and exit — a pure projection of the
    /// existing architecture graph, not a new rule engine.
    /// Does not require `judge.toml`; cannot be combined with `--format`,
    /// `--output`, `--save-baseline`, or `--baseline`.
    #[arg(long, value_enum)]
    graph: Option<GraphFormat>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum GraphFormat {
    /// Graphviz DOT (see `judge::rules::boundaries::CrateGraph::to_dot`).
    Dot,
    /// Mermaid `flowchart` (see `judge::rules::boundaries::CrateGraph::to_mermaid`).
    Mermaid,
}

#[derive(Debug, Args)]
struct DeadCodeOptions {
    /// Count a `#[test]`-only reference as usage. Off by default: a
    /// `pub` item only reachable from tests is still dead in production.
    #[arg(long)]
    include_tests: bool,
    /// Expand proc macros and load build-script outputs (also
    /// `[deep] expand = true` in judge.toml). Runs the workspace's build
    /// scripts, i.e. executes workspace code.
    #[arg(long)]
    expand: bool,
    #[command(flatten)]
    baseline_args: BaselineArgs,
}

#[derive(Debug, Args)]
struct CoverageOptions {
    /// Path to a `cargo-llvm-cov` LCOV report. judge never
    /// measures coverage itself, only imports an already-generated snapshot.
    #[arg(long, value_name = "PATH")]
    lcov: PathBuf,
    /// Opt-in: also import an externally generated `cargo-mutants`
    /// `outcomes.json` report and flag `mutation-survivor` findings (see
    /// `judge::advisory::mutants` module docs). This command never runs `cargo-mutants`
    /// itself — generate the report with `cargo mutants` first (writes
    /// `mutants.out/outcomes.json`), then pass that path here.
    #[arg(long, value_name = "PATH")]
    mutants_json: Option<PathBuf>,
    #[command(flatten)]
    baseline_args: BaselineArgs,
}

#[derive(Debug, Args)]
struct ExplainOptions {
    /// The qualified item path (e.g. `core::retry::backoff`) to explain.
    item_path: String,
    /// Show the shortest evidenced call path from a recognized entry
    /// point. Needs the Deep Tier — build with `--features deep`.
    #[arg(long)]
    why_live: bool,
    /// Count a `#[test]`-only call as reaching the item.
    #[arg(long)]
    include_tests: bool,
    /// Expand proc macros and load build-script outputs (also
    /// `[deep] expand = true` in judge.toml). Runs the workspace's build
    /// scripts, i.e. executes workspace code.
    #[arg(long)]
    expand: bool,
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct CompareOptions {
    /// Baseline artifact produced by `cargo judge --save-baseline`.
    baseline: PathBuf,
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct PatternsOptions {
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
    /// Opt-in: cross-reference an already-generated `cargo clippy
    /// --message-format=json` report, strengthening `boolean-state-cluster`
    /// candidates with a third, cross-call-site corroborating evidence
    /// signal (`clippy::fn_params_excessive_bools`) when clippy
    /// independently flags the same function. judge never runs `cargo
    /// clippy` itself — generate the report with `cargo clippy
    /// --message-format=json > PATH` first (see `judge::advisory::clippy_import`
    /// module docs).
    #[arg(long, value_name = "PATH")]
    clippy_json: Option<PathBuf>,
    /// Save the current pattern candidates as a pattern baseline — a
    /// separate, simpler mechanism from `Finding` baselines (see
    /// `judge::pattern_baseline`: pattern candidates never gate, so their
    /// baseline carries no rule revisions, LOC, or score context).
    #[arg(long, conflicts_with = "pattern_baseline")]
    save_pattern_baseline: bool,
    /// Compare pattern candidates against a previously saved pattern
    /// baseline.
    #[arg(long, value_name = "PATH")]
    pattern_baseline: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct PrinciplesOptions {
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct ExplainPatternOptions {
    /// The pattern candidate id (see `cargo judge patterns`).
    id: String,
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct ExplainPrincipleOptions {
    /// The principle heuristic id (see `cargo judge principles`).
    id: String,
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct FixPreviewOptions {
    /// The pattern candidate id (see `cargo judge patterns`).
    id: String,
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct ExplainRuleOptions {
    /// The rule id (e.g. `catch-all-error`) — see `judge::rule_registry`.
    id: String,
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct ApiSurfaceOptions {
    #[command(flatten)]
    baseline_args: BaselineArgs,
    /// Analyze generated files too Off by default —
    /// documentation completeness on generated code isn't actionable the way
    /// it is on authored code.
    #[arg(long)]
    include_generated: bool,
}

#[derive(Debug, Args)]
struct ModuleGraphOptions {
    #[command(flatten)]
    baseline_args: BaselineArgs,
    /// Analyze generated files too Off by default — an
    /// unlinked/orphaned generated file isn't actionable the way it is in
    /// authored code.
    #[arg(long)]
    include_generated: bool,
}

#[derive(Debug, Args)]
struct MapOptions {
    /// Output format. JSON is intended for tooling; TTY shows the highest
    /// complexity-ranked authored files with their measured facts.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
    /// Include test-only functions in the complexity attention ranking.
    /// Production and test metrics remain separate in every output format.
    #[arg(long)]
    include_tests: bool,
}

#[derive(Debug, Args)]
struct ImpactOptions {
    /// Workspace-relative or absolute path to a discovered Rust source file.
    target: PathBuf,
    /// Output format. JSON is intended for deterministic agent tooling.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct InspectOptions {
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
struct AssuranceOptions {
    #[command(subcommand)]
    action: Option<AssuranceAction>,
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
    /// Print a Kani harness for one candidate to stdout instead of the report.
    #[arg(long, value_name = "ITEM", conflicts_with = "format")]
    harness: Option<String>,
}

#[derive(Debug, Subcommand)]
enum AssuranceAction {
    /// Run the installed tools the workspace is set up for: cargo-deny or
    /// cargo-audit, Kani, cargo-fuzz, cargo-mutants. Installs nothing. Unlike
    /// every other command, this builds and runs workspace code, and the
    /// tools may use the network.
    Run(AssuranceRunOptions),
}

#[derive(Debug, Args)]
struct PublishCheckOptions {
    /// Examine this crate only (repeatable). Default: every crate of the
    /// workspace that can be published.
    #[arg(short, long, value_name = "CRATE")]
    package: Vec<String>,
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
}

#[derive(Debug, Subcommand)]
enum SkillAction {
    /// Print the instructions.
    Show,
    /// Write the skill into an agent's skill folder. Files that differ are
    /// kept unless `--force` is given.
    Install(SkillInstallOptions),
}

#[derive(Debug, Args)]
struct SkillInstallOptions {
    /// Skill folder of the agent. Default: `~/.claude/skills`.
    #[arg(long, value_name = "DIR")]
    dir: Option<PathBuf>,
    /// Overwrite files that differ, for example after an update of judge.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
struct AssuranceRunOptions {
    /// Run these checks only (comma-separated). A check named here that cannot
    /// run is an error instead of being skipped.
    #[arg(
        long,
        value_name = "CHECK",
        value_delimiter = ',',
        value_parser = clap::builder::PossibleValuesParser::new(judge::assurance_run::RUNNABLE_CHECKS)
    )]
    only: Vec<String>,
    /// Files for mutation testing, as globs relative to the workspace root.
    /// Mutation testing runs only with this option or when --only names it;
    /// the default is then the files with functions that delete files.
    #[arg(long, value_name = "GLOB")]
    mutants_file: Vec<String>,
    /// Seconds per fuzz target.
    #[arg(long, value_name = "SECONDS", default_value_t = 60, value_parser = clap::value_parser!(u32).range(1..))]
    fuzz_seconds: u32,
    /// Show the commands without running them.
    #[arg(long)]
    dry_run: bool,
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct StructureOptions {
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct ComplexityOptions {
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
    /// Include test-only functions in the ranking while keeping their metrics separate.
    #[arg(long)]
    include_tests: bool,
}

#[derive(Debug, Args)]
struct RefactorOptions {
    /// Optional workspace-relative source file to focus the queue on.
    target: Option<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
}

#[derive(Debug, Args)]
struct FocusedAnalysisOptions {
    /// Output format.
    #[arg(long, value_enum, default_value = "tty")]
    format: OutputFormat,
    /// Include generated source files in the analysis.
    #[arg(long)]
    include_generated: bool,
}

/// Output format shared by commands that emit findings.
/// Not every command supports every format: SARIF exists for the
/// report-producing commands; Markdown exists for the baseline delta
/// and the bare `cargo judge` review report (the PR-comment use cases) —
/// anything else is rejected as a config error instead of producing
/// half-baked output.
#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    /// Human-readable, reduced to root findings by default.
    Tty,
    /// Versioned JSON, always the full finding graph.
    Json,
    /// SARIF 2.1.0 (report-producing commands only — see `judge::sarif`).
    Sarif,
    /// Markdown: a delta table for baseline comparisons
    /// (see `judge::markdown`), or the shared-model review report for the
    /// bare `cargo judge` combined run (see `judge::report`).
    Markdown,
}

/// Color policy for the bare human-readable combined report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ColorChoice {
    Auto,
    Always,
    Never,
}

impl ColorChoice {
    fn is_enabled(self) -> bool {
        match self {
            Self::Auto => runemark::ColorMode::Auto.enabled(std::io::stdout().is_terminal()),
            Self::Always => true,
            Self::Never => false,
        }
    }
}

impl OutputFormat {
    fn label(self) -> &'static str {
        match self {
            Self::Tty => "tty",
            Self::Json => "json",
            Self::Sarif => "sarif",
            Self::Markdown => "markdown",
        }
    }
}

/// The config error (exit 2) for a format a command has no meaningful
/// rendering for (see todo.md §7: no half-baked outputs).
fn unsupported_format(context: &str, format: OutputFormat, supported: &str) -> CliError {
    CliError::Config(format!(
        "--format {} is not supported for {context}; supported formats: {supported}",
        format.label()
    ))
}

/// Renders `findings` as a SARIF 2.1.0 log (see `judge::sarif`). Findings
/// are relativized to the workspace root first — SARIF artifact URIs are
/// relative, forward-slash paths.
fn write_sarif(
    out: &mut dyn Write,
    workspace_root: &Path,
    mut findings: Vec<Finding>,
    analysis_errors: Vec<String>,
    universe: Option<judge::finding::AnalysisUniverse>,
) -> Result<(), CliError> {
    judge::finding::relativize_paths(&mut findings, workspace_root);
    let mut report = Report::with_errors(findings, analysis_errors)
        .with_rule_overrides(load_judge_toml(workspace_root)?.rules.levels.overrides());
    if let Some(universe) = universe {
        report = report.with_universe(universe);
    }
    writeln!(
        out,
        "{}",
        serde_json::to_string_pretty(&judge::sarif::render(&report)).unwrap()
    )?;
    Ok(())
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum DupeModeArg {
    Strict,
    Mild,
    Weak,
    Semantic,
}

impl From<DupeModeArg> for DupeMode {
    fn from(value: DupeModeArg) -> Self {
        match value {
            DupeModeArg::Strict => Self::Strict,
            DupeModeArg::Mild => Self::Mild,
            DupeModeArg::Weak => Self::Weak,
            DupeModeArg::Semantic => Self::Semantic,
        }
    }
}

/// What a successfully executed command concluded — [`main`] translates this
/// (and [`CliError`]) into the documented exit-code convention: `0` clean,
/// `1` a failing findings verdict, `2` a real error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommandOutcome {
    /// No verdict-failing findings: exit 0. Commands without a verdict
    /// (plain reports, `inspect`, …) are always `Clean`.
    Clean,
    /// A baseline verdict failed on introduced findings: exit 1.
    FindingsFound,
}

/// A real error — always exit 2, never a findings verdict (see todo.md §5).
#[derive(Debug)]
enum CliError {
    /// A configuration input is broken: `judge.toml`, a baseline file
    /// (including an unsupported `schema_version`), or a stale baseline.
    Config(String),
    /// An analyzer/toolchain failure: cargo metadata, git, the Deep Tier,
    /// an unavailable score, or an unsupported invocation.
    Analyzer(String),
    /// Analysis produced errors, so a baseline verdict was withheld
    /// (see todo.md §15.1: no verdict on an incomplete basis).
    AnalysisIncomplete {
        context: &'static str,
        errors: Vec<String>,
    },
    /// The error was already fully rendered to the output stream (the JSON
    /// error envelope) — nothing further goes to stderr.
    Reported,
    /// Writing to the output stream failed. `BrokenPipe` gets special
    /// treatment in [`exit_code`].
    Io(std::io::Error),
}

impl From<std::io::Error> for CliError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<judge::ingest::IngestError> for CliError {
    fn from(err: judge::ingest::IngestError) -> Self {
        Self::Analyzer(err.to_string())
    }
}

impl From<serde_json::Error> for CliError {
    fn from(err: serde_json::Error) -> Self {
        Self::Analyzer(err.to_string())
    }
}

impl From<judge::health_score::LocError> for CliError {
    fn from(err: judge::health_score::LocError) -> Self {
        Self::Analyzer(err.to_string())
    }
}

impl From<judge::baseline::BaselineError> for CliError {
    fn from(err: judge::baseline::BaselineError) -> Self {
        Self::Config(err.to_string())
    }
}

impl From<judge::pattern_baseline::PatternBaselineError> for CliError {
    fn from(err: judge::pattern_baseline::PatternBaselineError) -> Self {
        Self::Config(err.to_string())
    }
}

impl From<judge::rules::boundaries::BoundaryConfigError> for CliError {
    fn from(err: judge::rules::boundaries::BoundaryConfigError) -> Self {
        Self::Config(err.to_string())
    }
}

impl From<judge::advisory::coverage::LcovError> for CliError {
    fn from(err: judge::advisory::coverage::LcovError) -> Self {
        Self::Config(err.to_string())
    }
}

impl From<judge::advisory::advisories::AuditImportError> for CliError {
    fn from(err: judge::advisory::advisories::AuditImportError) -> Self {
        Self::Config(err.to_string())
    }
}

impl From<judge::advisory::clippy_import::ClippyImportError> for CliError {
    fn from(err: judge::advisory::clippy_import::ClippyImportError) -> Self {
        Self::Config(err.to_string())
    }
}

impl From<judge::advisory::mutants::MutantsImportError> for CliError {
    fn from(err: judge::advisory::mutants::MutantsImportError) -> Self {
        Self::Config(err.to_string())
    }
}

impl From<judge::suppression::SuppressionError> for CliError {
    fn from(err: judge::suppression::SuppressionError) -> Self {
        Self::Config(err.to_string())
    }
}

#[cfg(feature = "deep")]
impl From<judge::rules::dead_code::DeadCodeError> for CliError {
    fn from(err: judge::rules::dead_code::DeadCodeError) -> Self {
        Self::Analyzer(err.to_string())
    }
}

#[cfg(feature = "deep")]
impl From<judge::rules::slop_structural_deep::SlopStructuralDeepError> for CliError {
    fn from(err: judge::rules::slop_structural_deep::SlopStructuralDeepError) -> Self {
        Self::Analyzer(err.to_string())
    }
}

#[cfg(feature = "deep")]
impl From<judge::reachability::ReachabilityError> for CliError {
    fn from(err: judge::reachability::ReachabilityError) -> Self {
        Self::Analyzer(err.to_string())
    }
}

/// Renders `err` to stderr, matching the exact shapes the pre-refactor
/// `eprintln!`-then-`exit(2)` call sites produced.
fn report_error(err: &CliError) {
    match err {
        CliError::Config(message) | CliError::Analyzer(message) => eprintln!("error: {message}"),
        CliError::AnalysisIncomplete { context, errors } => {
            eprintln!("error: analysis incomplete; {context}");
            for error in errors {
                eprintln!("  {error}");
            }
        }
        CliError::Reported => {}
        CliError::Io(err) => eprintln!("error: {err}"),
    }
}

/// The documented exit-code convention: `0` clean, `1` findings verdict
/// failed, `2` real error. Broken pipe is the deliberate exception: before
/// this refactor a closed stdout (e.g. `cargo judge health --format json |
/// head`) made `println!` panic (exit 101); now it is a silent exit 0 — the
/// consumer chose to stop reading, and the verdict for the aborted render
/// was never delivered, so neither 1 nor 2 would be truthful.
fn exit_code(result: &Result<CommandOutcome, CliError>) -> u8 {
    match result {
        Ok(CommandOutcome::Clean) => 0,
        Ok(CommandOutcome::FindingsFound) => 1,
        Err(CliError::Io(err)) if err.kind() == std::io::ErrorKind::BrokenPipe => 0,
        Err(_) => 2,
    }
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().collect::<Vec<_>>();
    if args.get(1).is_some_and(|arg| arg == "judge") {
        args.remove(1);
    }
    let cli = Cli::parse_from(args);

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let result = run_with_artifact_output(cli, &mut out).and_then(|outcome| {
        out.flush()?;
        Ok(outcome)
    });
    if let Err(err) = &result {
        report_error(err);
    }
    ExitCode::from(exit_code(&result))
}

/// The functional core's entry: executes the parsed command, writing every
/// report to `out` and returning an outcome/error instead of exiting — only
/// [`main`] translates the result into a process exit code.
fn run(cli: Cli, out: &mut dyn Write) -> Result<CommandOutcome, CliError> {
    match cli.command {
        None if cli.renderreport && !matches!(cli.baseline_args.format, OutputFormat::Tty) => {
            Err(CliError::Config(
                "--renderreport replaces --format; use it without --format".to_string(),
            ))
        }
        None => commands::combined::run(
            commands::combined::CombinedOptions {
                format: cli.baseline_args.format,
                save_baseline: cli.baseline_args.save_baseline,
                baseline: cli.baseline_args.baseline,
                progress_path: cli.progress.as_deref(),
                details: cli.details,
                color: cli.color.is_enabled(),
                renderreport: cli.renderreport,
            },
            out,
        ),
        Some(command) => {
            if cli.progress.is_some() {
                return Err(CliError::Config(
                    "--progress is available only for the bare `cargo judge` combined run"
                        .to_string(),
                ));
            }
            if cli.details {
                return Err(CliError::Config(
                    "--details is available only for the bare `cargo judge` combined run"
                        .to_string(),
                ));
            }
            if cli.renderreport {
                return Err(CliError::Config(
                    "--renderreport is available only for the bare `cargo judge` combined run"
                        .to_string(),
                ));
            }
            if cli.color != ColorChoice::Auto {
                return Err(CliError::Config(
                    "--color is available only for the bare `cargo judge` combined run".to_string(),
                ));
            }
            command.run(out)
        }
    }
}

/// Runs a JSON-formatted command, or the bare `cargo judge --format
/// markdown` review report (issue #14), into its artifact file while
/// keeping the internal command handlers stream-oriented. Every other
/// format/command combination keeps its existing stdout behavior;
/// `--output` is deliberately rejected for them so a file extension never
/// silently changes a rendering contract.
fn run_with_artifact_output(cli: Cli, out: &mut dyn Write) -> Result<CommandOutcome, CliError> {
    let Some((path, command, format)) = cli.output_artifact()? else {
        return run(cli, out);
    };

    let saving_baseline = cli.command.is_none() && cli.baseline_args.save_baseline;
    let mut rendered = Vec::new();
    let result = run(cli, &mut rendered);
    if !rendered.is_empty() {
        // A run that only reports a plain status line (`baseline saved: ...`,
        // "no judge.toml found") produced no report to wrap: print it as is
        // instead of failing to parse it as an artifact.
        let is_status_text = match format {
            OutputFormat::Json => !rendered.starts_with(b"{"),
            OutputFormat::Markdown => saving_baseline,
            OutputFormat::Tty | OutputFormat::Sarif => false,
        };
        if is_status_text {
            out.write_all(&rendered)?;
            return result;
        }
        match format {
            OutputFormat::Json => {
                let artifact = add_json_header(&rendered, &path, command, &result)?;
                write_artifact_file(&path, &artifact)?;
                writeln!(out, "JSON written to {}", path.display())?;
            }
            OutputFormat::Markdown => {
                write_artifact_file(&path, &rendered)?;
                writeln!(out, "Markdown written to {}", path.display())?;
            }
            OutputFormat::Tty | OutputFormat::Sarif => {
                unreachable!("output_artifact only returns Json or Markdown")
            }
        }
    }
    result
}

impl Cli {
    /// The command's default output-artifact naming for `--format json`, or
    /// (bare command only) `--format markdown` — the two formats that
    /// support `--output` and a default `.judge/` artifact path.
    fn output_artifact(&self) -> Result<Option<(PathBuf, &'static str, OutputFormat)>, CliError> {
        let format_and_name = match &self.command {
            Some(command) => command.json_artifact(),
            None => Some((self.baseline_args.format, "judge")),
        };
        let supports_artifact = matches!(
            (&self.command, format_and_name),
            (_, Some((OutputFormat::Json, _))) | (None, Some((OutputFormat::Markdown, _)))
        );
        if !supports_artifact {
            return self.output.is_none().then_some(None).ok_or_else(|| {
                CliError::Config(
                    "--output requires a command using `--format json`, or the bare `cargo judge --format markdown` run"
                        .to_string(),
                )
            });
        }
        let (format, name) = format_and_name.expect("checked by supports_artifact above");
        let extension = match format {
            OutputFormat::Json => "json",
            OutputFormat::Markdown => "md",
            OutputFormat::Tty | OutputFormat::Sarif => {
                unreachable!("checked by supports_artifact above")
            }
        };
        let path = self
            .output
            .clone()
            .unwrap_or_else(|| PathBuf::from(".judge").join(format!("{name}.{extension}")));
        Ok(Some((path, name, format)))
    }
}

fn write_artifact_file(path: &Path, contents: &[u8]) -> Result<(), CliError> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, contents)?;
    Ok(())
}

/// Adds artifact metadata without moving the command's established JSON
/// payload. Consumers can keep reading existing root fields while people and
/// agents get enough context to decide whether a follow-up is warranted.
fn add_json_header(
    contents: &[u8],
    output_path: &Path,
    command: &str,
    result: &Result<CommandOutcome, CliError>,
) -> Result<Vec<u8>, CliError> {
    let mut document: serde_json::Value = serde_json::from_slice(contents).map_err(|err| {
        CliError::Analyzer(format!("JSON renderer produced an invalid artifact: {err}"))
    })?;
    let Some(root) = document.as_object_mut() else {
        return Err(CliError::Analyzer(
            "JSON renderer produced a non-object artifact".to_string(),
        ));
    };

    // Focused commands (`slop`, `errors`, `tests`, `unsafe`) nest their
    // payload under `report`; the others keep it at the root.
    let body = root
        .get("report")
        .and_then(serde_json::Value::as_object)
        .unwrap_or(root);
    let array_len = |key: &str| {
        body.get(key)
            .and_then(serde_json::Value::as_array)
            .map_or(0, Vec::len)
    };
    let findings = array_len("findings");
    let candidates = array_len("candidates") + array_len("heuristics") + array_len("leads");
    let errors = array_len("errors") + array_len("analysis_errors");
    let blocking = matches!(result, Ok(CommandOutcome::FindingsFound));
    let (assessment, action_required, summary) = if errors > 0 {
        (
            "analysis_incomplete",
            true,
            format!("Resolve {errors} analysis error(s) before relying on this artifact."),
        )
    } else if blocking {
        (
            "blocking_findings",
            true,
            "The command returned a failing verdict; action is required.".to_string(),
        )
    } else if findings + candidates > 0 {
        (
            "review_recommended",
            true,
            format!(
                "Review {findings} finding(s) and {candidates} advisory candidate(s); this is not an automatic refactoring instruction."
            ),
        )
    } else {
        (
            "informational",
            false,
            "No findings or advisory candidates require follow-up.".to_string(),
        )
    };

    let generated_at_unix_seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|err| CliError::Analyzer(format!("system clock is before Unix epoch: {err}")))?
        .as_secs();
    let generated_at_utc = format_utc_timestamp(generated_at_unix_seconds)?;
    let analysis_universe = root
        .get("analysis_universe")
        .cloned()
        .unwrap_or(serde_json::Value::Null);

    let header = serde_json::json!({
        "schema_version": 1,
        "generated_at_utc": generated_at_utc,
        "generated_at_unix_seconds": generated_at_unix_seconds,
        "working_directory": std::env::current_dir()?.display().to_string(),
        "output_path": output_path.display().to_string(),
        "command": command,
        "description": json_artifact_description(command),
        "contains": "The command's normal versioned JSON payload plus this artifact header.",
        "context": {
            "analysis_universe": analysis_universe,
            "evidence_contract": {
                "finding_identity": "id, rule, severity, location, and origin are stable references within this artifact.",
                "evidence": "A finding's evidence and limitations state the observed facts and the boundary of the claim.",
                "recommendations": "Next actions are review order only; they are not automatic refactoring instructions.",
            },
            "next_actions": json_next_actions(command, findings, errors),
        },
        "assessment": {
            "kind": assessment,
            "action_required": action_required,
            "blocking": blocking,
            "findings": findings,
            "advisory_candidates": candidates,
            "analysis_errors": errors,
            "summary": summary,
        },
    });
    serde_json::to_vec_pretty(&HeaderFirstJson {
        header: &header,
        payload: root,
    })
    .map_err(|err| CliError::Analyzer(err.to_string()))
}

/// Small, stable navigation hints for humans and agents. These are derived
/// solely from the selected report and never claim a code change is required.
fn json_next_actions(command: &str, findings: usize, errors: usize) -> Vec<serde_json::Value> {
    if errors > 0 {
        return vec![serde_json::json!({
            "id": "resolve-analysis-errors",
            "reason": "The report is incomplete; inspect the errors array before acting on findings."
        })];
    }
    if findings == 0 {
        return Vec::new();
    }
    let mut actions = vec![serde_json::json!({
        "id": "inspect-findings",
        "reason": "Start with each finding's location, evidence, limitations, and causal links."
    })];
    match command {
        "judge" | "compare" => actions.push(serde_json::json!({
            "id": "refactoring-context",
            "command": "cargo judge dupes --format json",
            "reason": "Inspect duplicate families before deciding whether a shared extraction is justified."
        })),
        "deps" => actions.push(serde_json::json!({
            "id": "dependency-context",
            "command": "cargo judge deps --format json",
            "reason": "Use the dependency findings and their source locations to verify actual usage."
        })),
        _ => {}
    }
    actions
}

/// Serializes an artifact's context before its established command payload.
/// JSON object order is semantically irrelevant, but leading with the header
/// makes the file practical to inspect without scrolling past large findings.
struct HeaderFirstJson<'a> {
    header: &'a serde_json::Value,
    payload: &'a serde_json::Map<String, serde_json::Value>,
}

impl Serialize for HeaderFirstJson<'_> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let has_existing_header = self.payload.contains_key("header");
        let mut object = serializer
            .serialize_map(Some(self.payload.len() + usize::from(!has_existing_header)))?;
        object.serialize_entry("header", self.header)?;
        for (key, value) in self.payload {
            if key != "header" {
                object.serialize_entry(key, value)?;
            }
        }
        object.end()
    }
}

fn format_utc_timestamp(unix_seconds: u64) -> Result<String, CliError> {
    let seconds = i64::try_from(unix_seconds)
        .map_err(|_| CliError::Analyzer("system timestamp exceeds supported range".to_string()))?;
    let days = seconds.div_euclid(86_400);
    let seconds_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_date_from_days(days);
    let hour = seconds_of_day / 3_600;
    let minute = (seconds_of_day % 3_600) / 60;
    let second = seconds_of_day % 60;
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// Gregorian civil date for a Unix-day offset, using the public-domain
/// civil-date algorithm by Howard Hinnant. Kept dependency-free because the
/// artifact header only needs a stable UTC rendering of `SystemTime`.
fn civil_date_from_days(days_since_unix_epoch: i64) -> (i64, i64, i64) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    (if month <= 2 { year + 1 } else { year }, month, day)
}

#[cfg(kani)]
mod civil_date_proofs {
    use super::civil_date_from_days;

    /// Written out from the calendar, independent of the arithmetic under proof.
    fn days_in_month(year: i64, month: i64) -> i64 {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        match month {
            2 if leap => 29,
            2 => 28,
            4 | 6 | 9 | 11 => 30,
            _ => 31,
        }
    }

    /// Day 0 is 1970-01-01, and every later day until 9999-12-31 is the calendar
    /// successor of the day before. Together this fixes every date in the range.
    #[kani::proof]
    fn every_day_until_9999_follows_the_calendar() {
        assert!(civil_date_from_days(0) == (1970, 1, 1));

        let days: i64 = kani::any_where(|days| (0..2_932_896).contains(days));
        let (year, month, day) = civil_date_from_days(days);
        let expected = if day < days_in_month(year, month) {
            (year, month, day + 1)
        } else if month < 12 {
            (year, month + 1, 1)
        } else {
            (year + 1, 1, 1)
        };
        assert!(civil_date_from_days(days + 1) == expected);
    }
}

fn json_artifact_description(command: &str) -> &'static str {
    match command {
        "dupes" => "Duplicated token spans grouped into clone families and refactoring priorities.",
        "map" => "Workspace facts and refactoring attention ranked from measured source metrics.",
        "impact" => "Direct analysis and Cargo-target context for one source file.",
        "patterns" => "Advisory Rust pattern candidates aggregated from project evidence.",
        "principles" => "Advisory design-principle heuristics aggregated from project evidence.",
        "judge" => "Combined Judge findings across the enabled default analyzers.",
        _ => "Versioned Judge analysis output for the selected command.",
    }
}

/// Loads `judge.toml`'s `[[boundary]]`/`[[crate_profile]]` config, if
/// present. Both are opt-in — a missing file is the default (empty) config,
/// not an error.
fn load_judge_toml(
    workspace_root: &Path,
) -> Result<judge::rules::boundaries::BoundaryConfig, CliError> {
    let config_path = workspace_root.join("judge.toml");
    if !config_path.exists() {
        return Ok(judge::rules::boundaries::BoundaryConfig::default());
    }
    parse_boundary_config(&config_path)
}

/// Loads the workspace and validates its `judge.toml`, so a broken config
/// (an unknown `[rules.<id>]`, an unknown level, …) fails with exit 2 before
/// any analyzer runs.
fn load_workspace() -> Result<judge::ingest::Workspace, CliError> {
    let workspace = judge::ingest::load(None)?;
    load_judge_toml(&workspace.root)?;
    Ok(workspace)
}

/// Applies `judge.toml`'s `[rules.<id>] level` overrides, then inline
/// `judge-ignore` suppressions — in that order, so findings of an `off` rule
/// are gone before they could count as suppressed.
fn apply_rule_levels_and_suppressions(
    findings: Vec<Finding>,
    workspace_root: &Path,
) -> Result<(Vec<Finding>, usize), CliError> {
    let levels = load_judge_toml(workspace_root)?.rules.levels;
    Ok(judge::suppression::apply_inline_suppressions(
        levels.apply(findings),
        workspace_root,
    )?)
}

/// The active `judge.toml` `[rules.<id>] level` overrides, for a report's
/// JSON `rule_overrides` field.
fn rule_overrides(
    workspace_root: &Path,
) -> Result<Vec<judge::rule_registry::RuleOverride>, CliError> {
    Ok(load_judge_toml(workspace_root)?.rules.levels.overrides())
}

/// Adds `rule_overrides` to a command's own JSON object when any rule level
/// is overridden — additive, so reports without overrides keep their shape.
fn insert_rule_overrides(
    value: &mut serde_json::Value,
    workspace_root: &Path,
) -> Result<(), CliError> {
    let overrides = rule_overrides(workspace_root)?;
    if !overrides.is_empty() {
        value["rule_overrides"] = serde_json::to_value(overrides)?;
    }
    Ok(())
}

/// Writes the `rule overrides: …` header line of a command's TTY report,
/// or nothing when no rule level is overridden.
fn write_rule_overrides_line(out: &mut dyn Write, workspace_root: &Path) -> Result<(), CliError> {
    if let Some(line) = load_judge_toml(workspace_root)?.rules.levels.summary_line() {
        writeln!(out, "{line}")?;
    }
    Ok(())
}

/// Reads and parses `judge.toml` at `config_path` into a
/// [`judge::rules::boundaries::BoundaryConfig`] — the "read, then parse, name the
/// file in either error" recipe shared by `load_judge_toml`'s
/// default-on-missing wrapper above, `run_boundaries`'s `--config`-overridable
/// path (see `analysis_commands::run_boundaries`), and the bare combined
/// run's own existence check (see `combined_analysis::collect_boundaries`) —
/// all three only differ in how they handle a missing file, not in how they
/// read one that exists.
fn parse_boundary_config(
    config_path: &Path,
) -> Result<judge::rules::boundaries::BoundaryConfig, CliError> {
    let config_text = std::fs::read_to_string(config_path)
        .map_err(|err| CliError::Config(format!("{}: {err}", config_path.display())))?;
    toml::from_str(&config_text).map_err(|err| {
        CliError::Config(format!("{}: failed to parse: {err}", config_path.display()))
    })
}

/// Treats an unavailable score as the analyzer error it is — exit 2,
/// matching `IngestError`/`GitError`/`BaselineError` (see todo.md §15.1).
fn require_score(
    outcome: judge::health_score::ScoreOutcome,
) -> Result<judge::health_score::HealthScore, CliError> {
    match outcome {
        judge::health_score::ScoreOutcome::Available(score) => Ok(score),
        judge::health_score::ScoreOutcome::Unavailable(reason) => Err(CliError::Analyzer(format!(
            "health score unavailable: {reason}"
        ))),
    }
}

/// Computes the current health score and its trend against the baseline at
/// `baseline_path` (see todo.md §4 point 4, "Trend vor Absolutwert").
fn compute_score_trend(
    workspace: &judge::ingest::Workspace,
    findings: &[Finding],
    total_loc: usize,
    baseline_path: &Path,
) -> Result<judge::health_score::Trend, CliError> {
    let baseline = judge::baseline::load(baseline_path)?;
    let config = load_judge_toml(&workspace.root)?;
    let current = require_score(judge::health_score::compute(
        findings,
        total_loc,
        workspace,
        &config.crate_profiles,
    ))?;
    Ok(judge::health_score::trend(
        current,
        &baseline,
        workspace,
        &config.crate_profiles,
        &config.rules.levels,
    ))
}

/// Writes the current health score alongside the score a saved baseline
/// represents — or the explicit reason the two aren't directly comparable
/// (see todo.md §15.1), instead of a delta across different formulas.
fn print_score_trend(
    out: &mut dyn Write,
    trend: &judge::health_score::Trend,
) -> std::io::Result<()> {
    match trend {
        judge::health_score::Trend::Comparable {
            current,
            baseline_score,
            baseline_grade,
        } => writeln!(
            out,
            "health score: {:.1} ({}) — {:+.1} since baseline ({:.1} {})",
            current.score,
            current.grade.label(),
            current.score - baseline_score,
            baseline_score,
            baseline_grade.label(),
        ),
        judge::health_score::Trend::NotComparable { current, reason } => writeln!(
            out,
            "health score: {:.1} ({}) — baseline not directly comparable: {reason}",
            current.score,
            current.grade.label(),
        ),
    }
}

/// The `trend` JSON shape: `comparable` plus either the baseline score and
/// delta, or the explicit reason no delta can be computed.
fn trend_json(trend: &judge::health_score::Trend) -> serde_json::Value {
    match trend {
        judge::health_score::Trend::Comparable {
            current,
            baseline_score,
            baseline_grade,
        } => serde_json::json!({
            "comparable": true,
            "baseline_score": baseline_score,
            "baseline_grade": baseline_grade,
            "delta": current.score - baseline_score,
        }),
        judge::health_score::Trend::NotComparable { reason, .. } => serde_json::json!({
            "comparable": false,
            "reason": reason.code(),
            "message": reason.to_string(),
        }),
    }
}

/// AI-slop signals (see todo.md §G "AI-Slop-Signale", §12 "Entscheidungen":
/// "Der Slop-Block ist Teil von `health`, kein eigener Sub-Command"). Grouped
/// by rule with a per-rule count, then listed root-findings-first unless
/// `show_cascades` is set (see todo.md §14.2 P0#2), same convention as
/// `print_hotspots`.
const SLOP_RULES: [&str; 27] = [
    judge::rules::slop::SWALLOWED_RESULT_RULE,
    judge::rules::slop::EMPTY_ERROR_ARM_RULE,
    judge::rules::slop::CATCH_ALL_ERROR_RULE,
    judge::rules::slop::SUPPRESSION_DEBT_RULE,
    judge::rules::slop::MERGED_STUB_RULE,
    judge::rules::slop::EMPTY_IMPL_RULE,
    judge::rules::slop::ASSERTION_FREE_TEST_RULE,
    judge::rules::slop::TAUTOLOGICAL_TEST_RULE,
    judge::rules::slop::IGNORED_TEST_ACCUMULATION_RULE,
    judge::rules::slop::CONVERSATIONAL_ARTIFACT_RULE,
    judge::rules::slop::RESTATING_COMMENT_RULE,
    judge::rules::slop::STEP_COMMENT_INFLATION_RULE,
    judge::rules::slop::GENERIC_NAMING_RULE,
    judge::rules::slop::DOC_RESTATES_SIGNATURE_RULE,
    judge::rules::slop::SILENT_DEFAULT_RULE,
    judge::rules::slop::CONTEXT_FREE_PROPAGATION_RULE,
    judge::rules::slop::DEBUG_FORMAT_LEAK_RULE,
    judge::rules::slop_structural::COMPLEXITY_INFLATION_RULE,
    judge::rules::complexity::SIGNATURE_COMPLEXITY_RULE,
    judge::rules::complexity::MAINTAINABILITY_INDEX_RULE,
    judge::rules::slop_structural::ABSTRACTION_INFLATION_RULE,
    judge::rules::slop_structural::FRAGILE_SUBSTRING_CLASSIFICATION_RULE,
    judge::rules::security::UNSAFE_SURFACE_RULE,
    judge::rules::security::UNSAFE_DENSITY_RULE,
    judge::rules::security::INTEGER_CAST_RISK_RULE,
    judge::rules::security::PANIC_IN_LIB_RULE,
    judge::rules::security::HARDCODED_SECRET_RULE,
];

fn print_slop(
    out: &mut dyn Write,
    findings: &[judge::finding::Finding],
    show_cascades: bool,
) -> std::io::Result<()> {
    let shown: Vec<&judge::finding::Finding> = if show_cascades {
        findings
            .iter()
            .filter(|finding| SLOP_RULES.contains(&finding.rule.as_str()))
            .collect()
    } else {
        judge::finding::root_findings(findings)
            .into_iter()
            .filter(|finding| SLOP_RULES.contains(&finding.rule.as_str()))
            .collect()
    };

    if shown.is_empty() {
        writeln!(out, "slop signals: none")?;
        return Ok(());
    }

    let (gating, advisory) = judge::baseline::partition_gating(shown.iter().copied());
    writeln!(
        out,
        "slop signals: {} ({} advisory)",
        gating.len(),
        advisory.len()
    )?;
    for rule in SLOP_RULES {
        let count = shown.iter().filter(|finding| finding.rule == rule).count();
        if count > 0 {
            writeln!(out, "  {rule}: {count}")?;
        }
    }
    writeln!(out)?;
    for finding in &gating {
        write_slop_finding(out, finding)?;
    }
    if !advisory.is_empty() {
        writeln!(out)?;
        writeln!(
            out,
            "advisory (heuristic) — no verdict effect: {}",
            advisory.len()
        )?;
        for finding in &advisory {
            write_slop_finding(out, finding)?;
        }
    }
    Ok(())
}

/// One finding line of the slop block in the `health` TTY report.
fn write_slop_finding(out: &mut dyn Write, finding: &Finding) -> std::io::Result<()> {
    writeln!(
        out,
        "  [{}] {:<20} {}:{}  {}",
        severity_label(finding.severity),
        finding.rule,
        finding.location.file.display(),
        finding.location.line,
        finding.location.item_path
    )
}

fn severity_label(severity: judge::finding::Severity) -> &'static str {
    match severity {
        judge::finding::Severity::Fail => "fail",
        judge::finding::Severity::Warn => "warn",
        judge::finding::Severity::Info => "info",
    }
}

#[cfg(test)]
#[path = "main_tests.rs"]
mod tests;
