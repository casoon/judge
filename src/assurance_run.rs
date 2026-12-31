//! Runs the correctness tools a workspace is set up for: the one place where
//! judge starts a verifier, fuzzer or mutation tester.
//!
//! Only `cargo judge assurance run` gets here. It starts nothing that is not
//! installed, installs nothing, and says for every tool it leaves out why. The
//! plan is separate from its execution, so `--dry-run` shows exactly the
//! commands that would run.
//!
//! A result counts as passed or failed only if the tool's own summary says so.
//! A non-zero exit without that summary (a build error, a broken
//! configuration, no network) is an error, and so is a run that checked
//! nothing.

use crate::assurance::{AssuranceConfig, AssuranceReport, Technique};
use crate::ingest::Workspace;
use serde::Serialize;
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Instant;

/// Bump when the JSON shape changes.
pub const ASSURANCE_RUN_SCHEMA_VERSION: u32 = 1;

const DEPENDENCY_POLICY: &str = "dependency-policy";
const MODEL_CHECKING: &str = "model-checking";
const FUZZING: &str = "fuzzing";
const MUTATION_TESTING: &str = "mutation-testing";

/// Keeps `mutants.out` next to judge's own artifacts, not in the root.
const MUTANTS_DIR: &str = ".judge";

/// The checks a tool can be started for, cheapest first.
pub const RUNNABLE_CHECKS: [&str; 4] =
    [DEPENDENCY_POLICY, MODEL_CHECKING, FUZZING, MUTATION_TESTING];

/// Which of the tools this machine has.
#[derive(Debug, Default, Clone)]
pub struct Installed {
    pub cargo_deny: bool,
    pub cargo_audit: bool,
    pub cargo_kani: bool,
    /// Kani downloads its verifier on first use unless this was done before.
    pub kani_set_up: bool,
    pub cargo_fuzz: bool,
    pub cargo_mutants: bool,
    /// Full name of an installed nightly toolchain.
    pub nightly: Option<String>,
}

impl Installed {
    /// Looks at the search path and the rustup toolchain list. Starts none of
    /// the tools: Kani would download its verifier even for `--version`.
    pub fn detect() -> Self {
        let home = std::env::home_dir();
        let cargo_home = std::env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|home| home.join(".cargo")));
        let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|path| std::env::split_paths(&path).collect())
            .unwrap_or_default();
        dirs.extend(cargo_home.map(|dir| dir.join("bin")));
        let find = |tool: &str| {
            let name = format!("{tool}{}", std::env::consts::EXE_SUFFIX);
            dirs.iter().find(|dir| dir.join(&name).is_file())
        };
        let kani_bin = find("cargo-kani");
        let kani_home = std::env::var_os("KANI_HOME")
            .map(PathBuf::from)
            .or_else(|| home.map(|home| home.join(".kani")));
        Self {
            cargo_deny: find("cargo-deny").is_some(),
            cargo_audit: find("cargo-audit").is_some(),
            cargo_kani: kani_bin.is_some(),
            kani_set_up: kani_bin
                .zip(kani_home)
                .is_some_and(|(bin, home)| kani_is_set_up(bin, &home)),
            cargo_fuzz: find("cargo-fuzz").is_some(),
            cargo_mutants: find("cargo-mutants").is_some(),
            nightly: nightly_toolchain(),
        }
    }
}

/// Whether the verifier that belongs to the installed `cargo-kani` is there. An
/// older one does not count: Kani would download the matching release.
fn kani_is_set_up(bin: &Path, kani_home: &Path) -> bool {
    // Cargo records what it installed next to the `bin` directory.
    let version = bin
        .parent()
        .and_then(|root| std::fs::read_to_string(root.join(".crates.toml")).ok())
        .and_then(|text| {
            let (_, rest) = text.split_once("\"kani-verifier ")?;
            rest.split_whitespace().next().map(str::to_string)
        });
    match version {
        Some(version) => kani_home.join(format!("kani-{version}")).is_dir(),
        None => std::fs::read_dir(kani_home).is_ok_and(|entries| {
            entries.flatten().any(|entry| {
                entry.path().is_dir() && entry.file_name().to_string_lossy().starts_with("kani-")
            })
        }),
    }
}

fn nightly_toolchain() -> Option<String> {
    let output = Command::new("rustup")
        .args(["toolchain", "list"])
        .output()
        .ok()?;
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .find(|name| name.starts_with("nightly"))
        .map(str::to_string)
}

/// What the user selected.
#[derive(Debug, Clone)]
pub struct RunOptions {
    /// Check ids from [`RUNNABLE_CHECKS`]; empty selects all of them.
    pub only: Vec<String>,
    /// Globs for `cargo mutants --file`; empty selects the files with functions
    /// that delete files.
    pub mutants_files: Vec<String>,
    /// Time per fuzz target.
    pub fuzz_seconds: u32,
    /// Checks that `judge.toml` requires: leaving one out is an error.
    pub required: Vec<String>,
}

/// The checks the `[assurance]` table asks for, directly or through a function
/// that needs a proof or a fuzz target.
pub fn required_checks(config: &AssuranceConfig) -> Vec<String> {
    let mut checks = config.checks.clone();
    for (functions, check) in [(&config.kani, MODEL_CHECKING), (&config.fuzzing, FUZZING)] {
        if !functions.is_empty() {
            checks.push(check.to_string());
        }
    }
    checks
}

/// One command to run, or the reason why a check has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedRun {
    pub check: &'static str,
    pub step: Step,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    Run(Invocation),
    Skip(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tool {
    Deny,
    Audit,
    Kani,
    Fuzz,
    Mutants,
}

/// A `cargo` call and the directory it runs in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invocation {
    tool: Tool,
    args: Vec<String>,
    dir: PathBuf,
}

impl Invocation {
    fn new(tool: Tool, dir: &Path, args: &[&str]) -> Self {
        Self {
            tool,
            args: args.iter().map(ToString::to_string).collect(),
            dir: dir.to_path_buf(),
        }
    }

    pub fn command_line(&self) -> String {
        let plain = |c: char| c.is_ascii_alphanumeric() || "_-+=./:,".contains(c);
        let args: Vec<String> = self
            .args
            .iter()
            .map(|arg| match arg.chars().all(plain) {
                true => arg.clone(),
                false => format!("'{arg}'"),
            })
            .collect();
        format!("cargo {}", args.join(" "))
    }
}

/// Decides per selected check what would run.
pub fn plan(
    workspace: &Workspace,
    report: &AssuranceReport,
    installed: &Installed,
    options: &RunOptions,
) -> Vec<PlannedRun> {
    RUNNABLE_CHECKS
        .into_iter()
        .filter(|check| options.only.is_empty() || options.only.iter().any(|only| only == check))
        .flat_map(|check| {
            let steps = match check {
                DEPENDENCY_POLICY => dependency_policy(&workspace.root, installed),
                MODEL_CHECKING => model_checking(&workspace.root, report, installed),
                FUZZING => fuzzing(report, installed, options.fuzz_seconds),
                _ => mutation_testing(&workspace.root, report, installed, options),
            };
            match steps {
                Ok(invocations) => invocations.into_iter().map(Step::Run).collect(),
                Err(reason) => vec![Step::Skip(reason)],
            }
            .into_iter()
            .map(move |step| PlannedRun { check, step })
        })
        .collect()
}

fn not_installed(tool: &str) -> String {
    format!("{tool} is not installed")
}

/// cargo-deny where it is configured, else cargo-audit, which needs no
/// configuration.
fn dependency_policy(root: &Path, installed: &Installed) -> Result<Vec<Invocation>, String> {
    let config = ["deny.toml", ".deny.toml", ".cargo/deny.toml"]
        .into_iter()
        .find(|path| root.join(path).is_file());
    if let Some(config) = config {
        return if installed.cargo_deny {
            Ok(vec![Invocation::new(Tool::Deny, root, &["deny", "check"])])
        } else {
            Err(format!("{config} found, but cargo-deny is not installed"))
        };
    }
    if !installed.cargo_audit {
        return Err("no deny.toml, and cargo-audit is not installed".to_string());
    }
    if !root.join("Cargo.lock").is_file() {
        return Err("no Cargo.lock for cargo-audit to read".to_string());
    }
    Ok(vec![Invocation::new(Tool::Audit, root, &["audit"])])
}

fn model_checking(
    root: &Path,
    report: &AssuranceReport,
    installed: &Installed,
) -> Result<Vec<Invocation>, String> {
    if report.crates_with_harnesses.is_empty() {
        return Err("no kani harness; cargo judge assurance --harness ITEM prints one".to_string());
    }
    if !installed.cargo_kani {
        return Err(not_installed("cargo-kani"));
    }
    if !installed.kani_set_up {
        return Err("kani is not set up; cargo kani setup downloads its verifier".to_string());
    }
    // One run per crate: a crate that does not build must not hide the results
    // of the others.
    Ok(report
        .crates_with_harnesses
        .iter()
        .map(|(name, features)| {
            let features = features.join(",");
            let mut args = vec!["kani", "--output-format", "terse", "-p", name];
            if !features.is_empty() {
                args.extend(["--features", &features]);
            }
            if report.kani_contracts > 0 {
                args.extend(["-Z", "function-contracts"]);
            }
            Invocation::new(Tool::Kani, root, &args)
        })
        .collect())
}

fn fuzzing(
    report: &AssuranceReport,
    installed: &Installed,
    seconds: u32,
) -> Result<Vec<Invocation>, String> {
    if report.fuzz_targets.is_empty() {
        return Err("no fuzz target".to_string());
    }
    if !installed.cargo_fuzz {
        return Err(not_installed("cargo-fuzz"));
    }
    let Some(nightly) = &installed.nightly else {
        return Err("cargo-fuzz needs a nightly toolchain, and none is installed".to_string());
    };
    let toolchain = format!("+{nightly}");
    let limit = format!("-max_total_time={seconds}");
    Ok(report
        .fuzz_targets
        .iter()
        .map(|(package, target)| {
            let args = [toolchain.as_str(), "fuzz", "run", target, "--", &limit];
            Invocation::new(Tool::Fuzz, package, &args)
        })
        .collect())
}

/// Starts only when asked for by name: the tests then run against changed code,
/// and by default that is the code that deletes files. A test that merely
/// previews a deletion on real files would carry it out once the mutant drops
/// the `dry_run` condition.
fn mutation_testing(
    root: &Path,
    report: &AssuranceReport,
    installed: &Installed,
    options: &RunOptions,
) -> Result<Vec<Invocation>, String> {
    let selected = &options.mutants_files;
    if selected.is_empty() && !options.only.iter().any(|only| only == MUTATION_TESTING) {
        return Err(format!(
            "changed code can delete real files; check that the tests only touch \
             temporary directories, then add --only {MUTATION_TESTING}"
        ));
    }
    let files: BTreeSet<String> = if selected.is_empty() {
        report
            .candidates
            .iter()
            .filter(|candidate| candidate.technique == Technique::MutationTesting)
            .map(|candidate| candidate.file.display().to_string())
            .collect()
    } else {
        selected.iter().cloned().collect()
    };
    if files.is_empty() {
        return Err("no function deletes files; choose files with --mutants-file".to_string());
    }
    if !installed.cargo_mutants {
        return Err(not_installed("cargo-mutants"));
    }
    let mut args = vec!["mutants", "--workspace", "--output", MUTANTS_DIR];
    for file in &files {
        args.extend(["--file", file]);
    }
    // cargo test does not build the harnesses, so their mutants always survive.
    let harnesses: Vec<&str> = report.harness_names.iter().map(String::as_str).collect();
    let harnesses = format!(r"\b({})\b", harnesses.join("|"));
    if !report.harness_names.is_empty() {
        args.extend(["--exclude-re", &harnesses]);
    }
    Ok(vec![Invocation::new(Tool::Mutants, root, &args)])
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Passed,
    /// The tool found something.
    Failed,
    /// The tool gave no result.
    Error,
    Skipped,
    /// Would run; only with `--dry-run`.
    Planned,
}

impl RunStatus {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Error => "error",
            Self::Skipped => "skipped",
            Self::Planned => "planned",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct RunResult {
    pub check: &'static str,
    pub status: RunStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_seconds: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct AssuranceRunReport {
    pub schema_version: u32,
    pub runs: Vec<RunResult>,
    /// Runs without a result, and checks asked for by name or required in
    /// `judge.toml` that could not run.
    pub errors: Vec<String>,
}

/// Runs the plan in order. The tools' output goes to stderr as it appears, so
/// stdout carries the report only.
pub fn execute(plan: Vec<PlannedRun>, options: &RunOptions, dry_run: bool) -> AssuranceRunReport {
    let runs: Vec<RunResult> = plan
        .into_iter()
        .map(|planned| match planned.step {
            Step::Skip(detail) => RunResult {
                check: planned.check,
                status: RunStatus::Skipped,
                command: None,
                duration_seconds: None,
                detail,
            },
            Step::Run(invocation) if dry_run => RunResult {
                check: planned.check,
                status: RunStatus::Planned,
                command: Some(invocation.command_line()),
                duration_seconds: None,
                detail: format!("in {}", invocation.dir.display()),
            },
            Step::Run(invocation) => run(planned.check, &invocation),
        })
        .collect();
    let errors = runs
        .iter()
        .filter(|run| match run.status {
            RunStatus::Error => true,
            RunStatus::Skipped => {
                !options.only.is_empty() || options.required.iter().any(|id| id == run.check)
            }
            RunStatus::Passed | RunStatus::Failed | RunStatus::Planned => false,
        })
        .map(|run| format!("{}: {}", run.check, run.detail))
        .collect();
    AssuranceRunReport {
        schema_version: ASSURANCE_RUN_SCHEMA_VERSION,
        runs,
        errors,
    }
}

fn run(check: &'static str, invocation: &Invocation) -> RunResult {
    let command = invocation.command_line();
    eprintln!("$ {command}");
    if invocation.tool == Tool::Mutants {
        eprintln!(
            "warning: the tests now run against changed code; a test that touches files outside \
             a temporary directory can delete them (Ctrl-C stops the run)"
        );
    }
    let started = Instant::now();
    let (status, detail) = match stream(invocation) {
        Ok((code, output)) => interpret(invocation.tool, code, &output),
        Err(err) => (RunStatus::Error, format!("could not start cargo: {err}")),
    };
    RunResult {
        check,
        status,
        command: Some(command),
        duration_seconds: Some(started.elapsed().as_secs()),
        detail,
    }
}

/// Runs the command, copies its output to stderr and returns it with the exit
/// code. The process stays in judge's process group: Ctrl-C ends both.
fn stream(invocation: &Invocation) -> std::io::Result<(Option<i32>, String)> {
    let mut child = Command::new("cargo")
        .args(&invocation.args)
        .current_dir(&invocation.dir)
        // rustup would otherwise download a pinned toolchain that is missing.
        .env("RUSTUP_AUTO_INSTALL", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let output = Mutex::new(String::new());
    let streams: [Option<Box<dyn Read + Send>>; 2] = [
        child.stdout.take().map(|pipe| Box::new(pipe) as _),
        child.stderr.take().map(|pipe| Box::new(pipe) as _),
    ];
    std::thread::scope(|scope| {
        for pipe in streams.into_iter().flatten() {
            scope.spawn(|| copy_lines(pipe, &output));
        }
    });
    let status = child.wait()?;
    let output = output
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    Ok((status.code(), output))
}

fn copy_lines(pipe: Box<dyn Read + Send>, output: &Mutex<String>) {
    let mut reader = BufReader::new(pipe);
    let mut line = Vec::new();
    while reader
        .read_until(b'\n', &mut line)
        .is_ok_and(|read| read > 0)
    {
        // A closed stderr must not stop the tool.
        let _ = std::io::stderr().write_all(&line);
        output
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_str(&String::from_utf8_lossy(&line));
        line.clear();
    }
}

/// Reads a tool's own summary. Without one there is no verdict.
fn interpret(tool: Tool, code: Option<i32>, output: &str) -> (RunStatus, String) {
    let line = |matches: &dyn Fn(&str) -> bool| {
        output
            .lines()
            .rev()
            .map(str::trim)
            .find(|line| matches(line))
            .map(str::to_string)
    };
    let success = code == Some(0);
    let verdict = match tool {
        Tool::Deny => line(&|line| line.contains("bans ") && line.contains("sources "))
            .filter(|summary| success || summary.contains("FAILED"))
            .map(|summary| (success, summary)),
        Tool::Audit => {
            // Only a vulnerability has a solution; warnings do not fail the run.
            let found = output
                .lines()
                .filter(|line| line.starts_with("Solution:"))
                .count();
            match (success, found) {
                (true, _) => {
                    let warnings = output
                        .lines()
                        .filter(|line| line.starts_with("Warning:"))
                        .count();
                    let detail = match warnings {
                        0 => "no known vulnerability".to_string(),
                        _ => format!("no known vulnerability; {warnings} warning(s), see above"),
                    };
                    Some((true, detail))
                }
                (false, 0) => None,
                (false, found) => Some((false, format!("{found} known vulnerabilities"))),
            }
        }
        Tool::Kani => line(&|line| line.contains("successfully verified harnesses"))
            .filter(|summary| success || !summary.contains(" 0 failures"))
            .map(|summary| {
                let summary = summary
                    .trim_start_matches("Complete - ")
                    .trim_end_matches('.');
                let failed: Vec<&str> = output
                    .lines()
                    .filter_map(|line| line.trim().strip_prefix("Verification failed for - "))
                    .collect();
                let detail = if failed.is_empty() {
                    summary.to_string()
                } else {
                    format!("{summary}; failed: {}", failed.join(", "))
                };
                (success, detail)
            }),
        Tool::Fuzz if success => Some((true, "no crash found in the given time".to_string())),
        Tool::Fuzz => output
            .split_once("Failing input:")
            .and_then(|(_, rest)| rest.lines().map(str::trim).find(|line| !line.is_empty()))
            .map(|input| (false, format!("crashes on {input}"))),
        // The summary decides, not the exit code: one timeout turns 2 (missed
        // mutants) into 3. A mutant that hangs the tests did not go unnoticed.
        Tool::Mutants if matches!(code, Some(0 | 2 | 3)) => {
            line(&|line| line.contains(" tested in ")).map(|summary| {
                let missed = summary.contains(" missed");
                let detail = if missed {
                    format!("{summary}; see {MUTANTS_DIR}/mutants.out/missed.txt")
                } else {
                    summary
                };
                (!missed, detail)
            })
        }
        Tool::Mutants => None,
    };
    match verdict {
        Some((true, detail)) => (RunStatus::Passed, detail),
        Some((false, detail)) => (RunStatus::Failed, detail),
        None if success => (RunStatus::Error, "the run checked nothing".to_string()),
        None => {
            let code = code.map_or("a signal".to_string(), |code| format!("exit code {code}"));
            let detail = format!("no result, ended with {code}; see the output above");
            (RunStatus::Error, detail)
        }
    }
}

#[cfg(test)]
#[path = "assurance_run_tests.rs"]
mod tests;
