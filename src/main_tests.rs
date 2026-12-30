#[test]
fn json_header_counts_findings_nested_under_report() {
    let payload = br#"{"report":{"findings":[{}],"errors":[]},"schema_version":2}"#;
    let artifact = add_json_header(
        payload,
        Path::new(".judge/slop.json"),
        "slop",
        &Ok(CommandOutcome::Clean),
    )
    .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&artifact).unwrap();
    assert_eq!(value["header"]["assessment"]["kind"], "review_recommended");
    assert_eq!(value["header"]["assessment"]["findings"], 1);
}

#[test]
fn json_header_reports_analysis_errors_key() {
    let payload = br#"{"analysis_errors":["boom"],"files":[]}"#;
    let artifact = add_json_header(
        payload,
        Path::new(".judge/map.json"),
        "map",
        &Ok(CommandOutcome::Clean),
    )
    .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&artifact).unwrap();
    assert_eq!(value["header"]["assessment"]["kind"], "analysis_incomplete");
}
use super::*;

/// A temp directory unique to one test, removed when it goes out of
/// scope. Duplicated from `judge::test_util::TempDir` rather than
/// reused, since that module is private to the `judge` library crate's
/// own test builds and isn't reachable from this binary crate's tests
/// (mirrors how `git.rs`'s tests build their own `git()` fixture helper
/// rather than shelling out to the production code path).
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "judge-main-test-{name}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("failed to create temp dir");
        Self(path)
    }
}

impl std::ops::Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs `git` in `dir` with a fixed test identity — fixture setup only,
/// never the production code path (see `git.rs`'s own tests).
fn git(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=judge-test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .status()
        .expect("failed to run git — required for these fixtures");
    assert!(status.success(), "git {args:?} failed");
}

/// The `judge-ignore` marker text, assembled at runtime rather than
/// written as one literal in this file — a fixture string containing it
/// verbatim (especially the deliberately-malformed, missing-reason
/// cases below) would itself read as a real directive when `judge`
/// analyzes its own `main.rs`, wherever a `duplicate-code`/
/// `churn-hotspot`/etc. finding happens to land on or next to that line.
fn ignore_marker() -> String {
    ["judge", "-ignore:"].concat()
}

fn commit_sha(dir: &Path, rev: &str) -> String {
    let output = std::process::Command::new("git")
        .args(["rev-parse", rev])
        .current_dir(dir)
        .output()
        .expect("failed to run git rev-parse");
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

fn write_fixture_crate(dir: &Path) {
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/lib.rs"), "pub fn hello() {}\n").unwrap();
}

/// A requirement in `judge.toml` turns the assurance report into a verdict.
#[test]
fn assurance_fails_when_a_required_proof_is_missing() {
    let dir = TempDir::new("assurance-required");
    write_fixture_crate(&dir);
    let assurance = || {
        cli_with(Command::Assurance(AssuranceOptions {
            action: None,
            format: OutputFormat::Tty,
            harness: None,
        }))
    };
    let result = run_in_dir(&dir, assurance(), &mut Vec::new());
    assert_eq!(exit_code(&result), 0);

    std::fs::write(dir.join("judge.toml"), "[assurance]\nkani = [\"hello\"]\n").unwrap();
    let mut out = Vec::new();
    let result = run_in_dir(&dir, assurance(), &mut out);
    assert_eq!(exit_code(&result), 1);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("NOT MET"), "{text}");

    std::fs::write(dir.join("judge.toml"), "[assurance]\nchecks = [\"x\"]\n").unwrap();
    let result = run_in_dir(&dir, assurance(), &mut Vec::new());
    assert_eq!(exit_code(&result), 2);
}

/// `cargo judge api-surface` end-to-end: a `pub fn` with a `///` doc
/// comment produces no finding.
#[test]
fn run_api_surface_reports_clean_on_a_documented_fixture() {
    let dir = TempDir::new("api-surface-clean");
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "/// Says hello.\npub fn hello() {}\n",
    )
    .unwrap();

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        api_surface_cli(OutputFormat::Tty, false, None),
        &mut out,
    )
    .expect("clean fixture must not error");
    assert_eq!(outcome, CommandOutcome::Clean);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("undocumented public items: 0"),
        "unexpected output: {text}"
    );
}

/// `cargo judge api-surface` end-to-end: an undocumented `pub fn`
/// produces one `undocumented-public-item` finding, listed in the TTY
/// output.
#[test]
fn run_api_surface_reports_undocumented_public_items() {
    let dir = TempDir::new("api-surface-findings");
    write_fixture_crate(&dir);

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        api_surface_cli(OutputFormat::Tty, false, None),
        &mut out,
    )
    .expect("fixture must not error");
    assert_eq!(outcome, CommandOutcome::Clean);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("undocumented public items: 1"),
        "unexpected output: {text}"
    );
    assert!(
        text.contains("semver hazards: 0"),
        "unexpected output: {text}"
    );
    assert!(
        text.contains("undocumented-public-item"),
        "unexpected output: {text}"
    );
    assert!(text.contains("hello"), "unexpected output: {text}");
}

/// (c) `--save-baseline` records each crate's api-surface-size count; a
/// later run with 2 more `pub fn`s shows the delta against it (see
/// todo.md §I "API-Surface-Größe pro Crate, Trend gegen Baseline").
#[test]
fn api_surface_baseline_shows_a_size_delta() {
    let dir = TempDir::new("api-surface-baseline-delta");
    git(&dir, &["init", "-q", "-b", "main"]);
    write_fixture_crate(&dir);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "initial"]);

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        api_surface_cli(OutputFormat::Tty, true, None),
        &mut out,
    )
    .expect("saving a baseline must not error");
    assert_eq!(outcome, CommandOutcome::Clean);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("api surface: fixture 1 items"),
        "unexpected output: {text}"
    );

    std::fs::write(
        dir.join("src/lib.rs"),
        "pub fn hello() {}\n\npub fn a() {}\n\npub fn b() {}\n",
    )
    .unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "add two more pub fns"]);

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        api_surface_cli(
            OutputFormat::Tty,
            false,
            Some(PathBuf::from(DEFAULT_BASELINE_API_SURFACE)),
        ),
        &mut out,
    )
    .expect("comparing against the baseline must not error");
    // The two new items are `undocumented-public-item` findings, but
    // that rule is `Severity::Info` — informational findings never fail
    // the verdict (see `judge::baseline::Delta::verdict`).
    assert_eq!(outcome, CommandOutcome::Clean);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("api surface: fixture 3 items (\u{394}+2 vs baseline)"),
        "unexpected output: {text}"
    );
}

/// (d) A baseline saved before `api_surface_size` existed — or by some
/// other command's `--save-baseline` — still loads; the trend line says
/// "not comparable" instead of crashing or showing a false delta (see
/// todo.md §I, and `judge::baseline`'s own
/// `baseline_without_api_surface_size_still_loads` unit test for the same
/// backward-compatibility rule at the schema level).
#[test]
fn api_surface_baseline_without_size_field_is_not_comparable() {
    let dir = TempDir::new("api-surface-baseline-old-schema");
    git(&dir, &["init", "-q", "-b", "main"]);
    write_fixture_crate(&dir);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "initial"]);
    let commit = commit_sha(&dir, "HEAD");

    let baseline_path = dir.join("old-baseline.json");
    std::fs::write(
        &baseline_path,
        format!(
            r#"{{
                    "schema_version": 2,
                    "judge_version": "0.1.0",
                    "commit": "{commit}",
                    "rule_revisions": {{}},
                    "total_loc": 1,
                    "findings": []
                }}"#
        ),
    )
    .unwrap();

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        api_surface_cli(OutputFormat::Tty, false, Some(baseline_path)),
        &mut out,
    )
    .expect("comparing against an old-schema baseline must not error");
    assert_eq!(outcome, CommandOutcome::Clean);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("api surface: fixture 1 items (not comparable to baseline)"),
        "unexpected output: {text}"
    );
}

/// A fixture crate with two `catch-all-error` boundary functions and a
/// crate-local typed error — corroborated evidence for exactly one
/// `stringly-error-boundary` pattern candidate (see `judge::rules::pattern`).
fn write_pattern_candidate_fixture_crate(dir: &Path) {
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "pub fn a() -> Result<(), Box<dyn std::error::Error>> {\n\
             \x20   std::fs::read_to_string(\"x\").map_err(|_| \"failed\".into())?;\n\
             \x20   Ok(())\n\
             }\n\
             pub fn b() -> Result<(), Box<dyn std::error::Error>> {\n\
             \x20   std::fs::read_to_string(\"y\").map_err(|_| \"failed\".into())?;\n\
             \x20   Ok(())\n\
             }\n\
             enum FixtureError { Bad }\n",
    )
    .unwrap();
}

/// A fixture crate combining fixtures for all five §16.3 MVP pattern
/// rules at once: `stringly-error-boundary` (two `catch-all-error`
/// boundary functions plus a crate-local typed error),
/// `primitive-domain-value` (two `pub fn` signatures sharing a
/// `threshold: u32` parameter, one of them guarded),
/// `boolean-state-cluster` (a function with three bool parameters, two of
/// which are combined in one condition), `public-invariant-bypass` (a
/// `pub struct` with two `pub` fields and a constructor jointly
/// validating both), and `manual-resource-lifecycle` (a function calling
/// both an acquire- and a release-shaped operation, with no `impl Drop`
/// anywhere in the crate) — corroborated evidence for five candidates of
/// different patterns at once.
fn write_multi_rule_pattern_candidate_fixture_crate(dir: &Path) {
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "pub fn a() -> Result<(), Box<dyn std::error::Error>> {\n\
             \x20   std::fs::read_to_string(\"x\").map_err(|_| \"failed\".into())?;\n\
             \x20   Ok(())\n\
             }\n\
             pub fn b() -> Result<(), Box<dyn std::error::Error>> {\n\
             \x20   std::fs::read_to_string(\"y\").map_err(|_| \"failed\".into())?;\n\
             \x20   Ok(())\n\
             }\n\
             enum FixtureError { Bad }\n\
             pub fn set_a(threshold: u32) {}\n\
             pub fn set_b(threshold: u32) -> Result<(), String> {\n\
             \x20   if threshold > 100 {\n\
             \x20       return Err(\"too big\".to_string());\n\
             \x20   }\n\
             \x20   Ok(())\n\
             }\n\
             pub fn configure(verbose: bool, strict: bool, dry_run: bool) {\n\
             \x20   if verbose && strict {\n\
             \x20       do_thing();\n\
             \x20   }\n\
             \x20   let _ = dry_run;\n\
             }\n\
             fn do_thing() {}\n\
             pub struct Range {\n\
             \x20   pub low: u32,\n\
             \x20   pub high: u32,\n\
             }\n\
             impl Range {\n\
             \x20   pub fn new(low: u32, high: u32) -> Result<Self, String> {\n\
             \x20       if low >= high {\n\
             \x20           return Err(\"low must be less than high\".to_string());\n\
             \x20       }\n\
             \x20       Ok(Self { low, high })\n\
             \x20   }\n\
             }\n\
             pub fn manage(handle: u32) {\n\
             \x20   connect();\n\
             \x20   let _ = handle;\n\
             \x20   disconnect();\n\
             }\n\
             fn connect() {}\n\
             fn disconnect() {}\n",
    )
    .unwrap();
}

/// A fixture crate with one function satisfying both
/// `functional-core-imperative-shell` signals: an `std::fs::read_to_string`
/// call plus nine sequential `if`s (cyclomatic complexity 10, at
/// [`judge::rules::principle::FUNCTIONAL_CORE_COMPLEXITY_THRESHOLD`]).
fn write_principle_heuristic_fixture_crate(dir: &Path) {
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
        dir.join("src/lib.rs"),
        "pub fn read_and_branch(path: &str) -> i32 {\n\
             \x20   let contents = std::fs::read_to_string(path).unwrap();\n\
             \x20   let mut total = contents.len() as i32;\n\
             \x20   if total > 0 { total += 1; }\n\
             \x20   if total > 1 { total += 1; }\n\
             \x20   if total > 2 { total += 1; }\n\
             \x20   if total > 3 { total += 1; }\n\
             \x20   if total > 4 { total += 1; }\n\
             \x20   if total > 5 { total += 1; }\n\
             \x20   if total > 6 { total += 1; }\n\
             \x20   if total > 7 { total += 1; }\n\
             \x20   if total > 8 { total += 1; }\n\
             \x20   total\n\
             }\n",
    )
    .unwrap();
}

/// A pair of duplicated function bodies (well over
/// `judge::rules::duplication::DEFAULT_MIN_TOKENS`), both in one new file — a
/// self-contained introduced duplication finding once that file
/// is committed.
const DUPE_FILE_CONTENT: &str = r#"
fn dup_one(x: i32) -> i32 {
    let mut total = 0;
    for i in 0..x {
        total += i;
    }
    total
}

fn dup_two(x: i32) -> i32 {
    let mut total = 0;
    for i in 0..x {
        total += i;
    }
    total
}
"#;

/// Serializes every test that depends on the process working directory:
/// [`run_in_dir`] points it at a fixture workspace (because
/// `judge::ingest::load(None)` resolves the manifest from the current
/// directory), and any test spawning `cargo metadata` — even with an
/// explicit manifest path — needs it to *exist* while the child process
/// starts. Both are process-global concerns, so they must not interleave.
static CWD_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_cwd() -> std::sync::MutexGuard<'static, ()> {
    CWD_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn run_in_dir(dir: &Path, cli: Cli, out: &mut dyn Write) -> Result<CommandOutcome, CliError> {
    let _guard = lock_cwd();
    run_in_dir_locked(dir, cli, out)
}

/// [`run_in_dir`] for tests that already hold the [`CWD_LOCK`] guard —
/// e.g. because their fixture setup itself spawns `cargo metadata` and
/// must not interleave with another test's cwd change.
fn run_in_dir_locked(
    dir: &Path,
    cli: Cli,
    out: &mut dyn Write,
) -> Result<CommandOutcome, CliError> {
    let original = std::env::current_dir().unwrap();
    std::env::set_current_dir(dir).unwrap();
    let result = run(cli, out);
    std::env::set_current_dir(original).unwrap();
    result
}

fn run_json_in_dir(dir: &Path, cli: Cli, out: &mut dyn Write) -> Result<CommandOutcome, CliError> {
    let _guard = lock_cwd();
    let original = std::env::current_dir().unwrap();
    std::env::set_current_dir(dir).unwrap();
    let result = run_with_artifact_output(cli, out);
    std::env::set_current_dir(original).unwrap();
    result
}

fn cli_with(command: Command) -> Cli {
    Cli {
        command: Some(command),
        baseline_args: baseline_args(OutputFormat::Tty, false, None),
        progress: None,
        details: false,
        renderreport: false,
        color: ColorChoice::Auto,
        output: None,
    }
}

fn baseline_args(
    format: OutputFormat,
    save_baseline: bool,
    baseline: Option<PathBuf>,
) -> BaselineArgs {
    BaselineArgs {
        format,
        save_baseline,
        baseline,
    }
}

fn dupes_cli(format: OutputFormat, save_baseline: bool, baseline: Option<PathBuf>) -> Cli {
    cli_with(Command::Dupes(DupesOptions {
        mode: DupeModeArg::Mild,
        min_tokens: judge::rules::duplication::DEFAULT_MIN_TOKENS,
        baseline_args: baseline_args(format, save_baseline, baseline),
        include_generated: false,
        include_tests: false,
    }))
}

fn api_surface_cli(format: OutputFormat, save_baseline: bool, baseline: Option<PathBuf>) -> Cli {
    cli_with(Command::ApiSurface(ApiSurfaceOptions {
        baseline_args: baseline_args(format, save_baseline, baseline),
        include_generated: false,
    }))
}

/// Bare `cargo judge` (no subcommand — `Cli::command` is `None`).
fn all_cli(save_baseline: bool, baseline: Option<PathBuf>) -> Cli {
    Cli {
        command: None,
        baseline_args: baseline_args(OutputFormat::Tty, save_baseline, baseline),
        progress: None,
        details: false,
        renderreport: false,
        color: ColorChoice::Auto,
        output: None,
    }
}

fn all_cli_markdown() -> Cli {
    Cli {
        baseline_args: baseline_args(OutputFormat::Markdown, false, None),
        ..all_cli(false, None)
    }
}

#[test]
fn compare_works_from_an_artifact_in_a_workspace_without_git() {
    let dir = TempDir::new("compare-without-git");
    write_fixture_crate(&dir);

    let mut save_out = Vec::new();
    run_in_dir(&dir, all_cli(true, None), &mut save_out)
        .expect("saving a baseline must not require Git");
    let baseline_path = dir.join(DEFAULT_BASELINE_ALL);
    let baseline: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&baseline_path).unwrap()).unwrap();
    assert!(baseline.get("commit").is_none(), "baseline: {baseline}");

    let mut compare_out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        cli_with(Command::Compare(CompareOptions {
            baseline: baseline_path,
            format: OutputFormat::Json,
        })),
        &mut compare_out,
    )
    .expect("comparison must not require Git");
    assert_eq!(outcome, CommandOutcome::Clean);
    let compare: serde_json::Value = serde_json::from_slice(&compare_out).unwrap();
    assert_eq!(compare["delta"]["introduced"], serde_json::json!([]));
    assert_eq!(compare["delta"]["resolved"], serde_json::json!([]));

    let mut structure_out = Vec::new();
    run_in_dir(
        &dir,
        cli_with(Command::Structure(StructureOptions {
            format: OutputFormat::Json,
        })),
        &mut structure_out,
    )
    .expect("structure must not require Git");
    assert!(
        serde_json::from_slice::<serde_json::Value>(&structure_out).unwrap()["crates"].is_array()
    );

    let mut refactor_out = Vec::new();
    run_in_dir(
        &dir,
        cli_with(Command::Refactor(RefactorOptions {
            target: None,
            format: OutputFormat::Json,
        })),
        &mut refactor_out,
    )
    .expect("refactor must not require Git");
    let refactor: serde_json::Value = serde_json::from_slice(&refactor_out).unwrap();
    assert!(refactor["candidates"].is_array());
    assert!(refactor["findings"].is_array());
}

#[test]
fn flattened_baseline_arguments_remain_available_to_root_and_subcommands() {
    let root = Cli::try_parse_from(["judge", "--format", "json", "--save-baseline"])
        .expect("root baseline arguments must parse");
    assert!(root.command.is_none());
    assert!(matches!(root.baseline_args.format, OutputFormat::Json));
    assert!(root.baseline_args.save_baseline);

    let cli = Cli::try_parse_from([
        "judge",
        "dupes",
        "--format",
        "sarif",
        "--baseline",
        "saved.json",
    ])
    .expect("subcommand baseline arguments must parse");
    let Some(Command::Dupes(options)) = cli.command else {
        panic!("expected dupes command");
    };
    assert!(matches!(options.baseline_args.format, OutputFormat::Sarif));
    assert_eq!(
        options.baseline_args.baseline,
        Some(PathBuf::from("saved.json"))
    );

    // Saving skips the comparison, so asking for both is a usage error
    // instead of a silent pass that also overwrites the baseline.
    for args in [
        &["judge", "--baseline", "saved.json", "--save-baseline"][..],
        &[
            "judge",
            "dupes",
            "--save-baseline",
            "--baseline",
            "saved.json",
        ],
        &[
            "judge",
            "patterns",
            "--save-pattern-baseline",
            "--pattern-baseline",
            "saved.json",
        ],
    ] {
        let error = Cli::try_parse_from(args).expect_err("save and compare must conflict");
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    let root_details =
        Cli::try_parse_from(["judge", "--details"]).expect("combined details flag must parse");
    assert!(root_details.details);
}

#[test]
fn combined_tty_defaults_to_a_grouped_summary_and_keeps_details_available() {
    let dir = TempDir::new("combined-tty-summary");
    git(&dir, &["init", "-q", "-b", "main"]);
    write_fixture_crate(&dir);
    std::fs::write(dir.join("src/lib.rs"), DUPE_FILE_CONTENT).unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "initial"]);

    let mut summary_out = Vec::new();
    run_in_dir(&dir, all_cli(false, None), &mut summary_out).expect("combined summary must run");
    let summary = String::from_utf8(summary_out).unwrap();
    assert!(
        summary.starts_with("[WARN] Judge summary\n"),
        "unexpected output: {summary}"
    );
    assert!(
        summary.contains("duplicate-code"),
        "unexpected output: {summary}"
    );
    assert!(
        summary.contains("Next steps"),
        "unexpected output: {summary}"
    );
    assert!(
        !summary.contains("[warn] duplicate-code"),
        "the default must not print every clone member: {summary}"
    );

    let mut detailed_cli = all_cli(false, None);
    detailed_cli.details = true;
    let mut details_out = Vec::new();
    run_in_dir(&dir, detailed_cli, &mut details_out).expect("detailed report must run");
    let details = String::from_utf8(details_out).unwrap();
    assert!(
        details.contains("duplicate-code in dup_one"),
        "details must retain the exhaustive list: {details}"
    );
    assert!(
        details.contains("src/lib.rs:2"),
        "details must use workspace-relative paths: {details}"
    );
}

/// Success path: a clean fixture workspace runs through `run` to
/// `CommandOutcome::Clean`, with the TTY report in the writer.
#[test]
fn run_reports_clean_on_a_fixture_without_findings() {
    let dir = TempDir::new("run-clean");
    write_fixture_crate(&dir);

    let mut out = Vec::new();
    let outcome = run_in_dir(&dir, dupes_cli(OutputFormat::Tty, false, None), &mut out)
        .expect("clean fixture must not error");
    assert_eq!(outcome, CommandOutcome::Clean);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("clone families: 0"),
        "unexpected output: {text}"
    );
}

#[test]
fn dupes_json_includes_a_compact_refactoring_summary() {
    let dir = TempDir::new("dupes-refactoring-summary");
    write_fixture_crate(&dir);

    let mut out = Vec::new();
    run_in_dir(&dir, dupes_cli(OutputFormat::Json, false, None), &mut out).expect("dupes must run");
    let json: serde_json::Value = serde_json::from_slice(&out).expect("dupes JSON");

    assert_eq!(json["refactoring_summary"]["schema_version"], 1);
    assert_eq!(json["refactoring_summary"]["clone_families"], 0);
    assert_eq!(json["refactoring_summary"]["clone_members"], 0);
    assert_eq!(
        json["refactoring_summary"]["top_families"],
        serde_json::json!([])
    );
}

/// GitHub issue #7: with more than [`DUPE_FAMILY_TTY_LIMIT`] clone
/// families, the TTY view must say so explicitly instead of silently
/// stopping after the cap — the header count alone isn't enough,
/// grepping the (apparently complete) family list for a touched file
/// and finding nothing must not read as "no duplication".
#[test]
fn run_dupes_tty_reports_a_trailer_when_families_exceed_the_cap() {
    let dir = TempDir::new("dupes-truncation-trailer");
    write_n_duplicate_clone_families(&dir, 16);

    let mut out = Vec::new();
    let outcome = run_in_dir(&dir, dupes_cli(OutputFormat::Tty, false, None), &mut out)
        .expect("fixture must not error");
    assert_eq!(outcome, CommandOutcome::Clean);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("clone families: 16"),
        "unexpected output: {text}"
    );
    assert!(
        text.contains("... and 1 more families (see --format json for the full list)"),
        "missing truncation trailer: {text}"
    );
}

/// The TTY trailer above promises "the full list" in `--format json` —
/// `refactoring_summary.top_families` must actually carry every family in
/// that format, not just the TTY's own top-5 ranked summary slice.
#[test]
fn dupes_json_refactoring_summary_is_not_truncated_to_the_tty_summary_cap() {
    let dir = TempDir::new("dupes-json-full-family-list");
    write_n_duplicate_clone_families(&dir, 16);

    let mut out = Vec::new();
    run_in_dir(&dir, dupes_cli(OutputFormat::Json, false, None), &mut out).expect("dupes must run");
    let json: serde_json::Value = serde_json::from_slice(&out).expect("dupes JSON");

    assert_eq!(json["refactoring_summary"]["clone_families"], 16);
    assert_eq!(
        json["refactoring_summary"]["top_families"]
            .as_array()
            .expect("top_families array")
            .len(),
        16,
        "JSON top_families must list every family, not just the TTY's top 5"
    );
}

/// `count` distinct clone families (each a duplicated pair) — every pair
/// has unique literals so Mild mode doesn't merge them into one family,
/// and each body is well over `DEFAULT_MIN_TOKENS` (20).
fn write_n_duplicate_clone_families(dir: &Path, count: usize) {
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let mut source = String::new();
    for i in 0..count {
        for suffix in ["a", "b"] {
            source.push_str(&format!(
                "pub fn dup_{i}_{suffix}() -> i32 {{ let v0 = {i}; let v1 = {i}; \
                     let v2 = {i}; let v3 = {i}; let v4 = {i}; let v5 = {i}; \
                     let v6 = {i}; v0 + v1 + v2 + v3 + v4 + v5 + v6 }}\n"
            ));
        }
    }
    std::fs::write(dir.join("src/lib.rs"), source).unwrap();
}

/// Findings path: a failing baseline-compare verdict becomes
/// `CommandOutcome::FindingsFound` (exit 1), never an error.
#[test]
fn run_maps_a_failing_baseline_verdict_to_findings_found() {
    let dir = TempDir::new("run-findings-found");
    git(&dir, &["init", "-q", "-b", "main"]);
    write_fixture_crate(&dir);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "initial"]);

    let mut out = Vec::new();
    let outcome = run_in_dir(&dir, dupes_cli(OutputFormat::Tty, true, None), &mut out)
        .expect("saving a baseline must not error");
    assert_eq!(outcome, CommandOutcome::Clean);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("baseline saved:"),
        "unexpected output: {text}"
    );

    std::fs::write(dir.join("src/dupe.rs"), DUPE_FILE_CONTENT).unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "add duplicated code"]);

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        dupes_cli(
            OutputFormat::Tty,
            false,
            Some(PathBuf::from(DEFAULT_BASELINE_DUPES)),
        ),
        &mut out,
    )
    .expect("a failing verdict is an outcome, not an error");
    assert_eq!(outcome, CommandOutcome::FindingsFound);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("verdict: fail"), "unexpected output: {text}");
}

/// (f) End-to-end (todo.md §5): a `// judge-ignore: <rule> — <reason>`
/// comment on an otherwise-`Fail`-triggering finding (`swallowed-result`
/// — `slop.rs`'s own tests cover that it fires without suppression)
/// removes it before the baseline diff, so the verdict is
/// `CommandOutcome::Clean`/`pass` instead of `FindingsFound`/`fail`.
#[test]
fn judge_ignore_suppresses_a_finding_so_it_does_not_fail_the_verdict() {
    let dir = TempDir::new("judge-ignore-verdict");
    git(&dir, &["init", "-q", "-b", "main"]);
    write_fixture_crate(&dir);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "initial"]);

    let mut out = Vec::new();
    let outcome =
        run_in_dir(&dir, all_cli(true, None), &mut out).expect("saving a baseline must not error");
    assert_eq!(outcome, CommandOutcome::Clean);

    std::fs::write(
            dir.join("src/risky.rs"),
            format!(
                "pub fn call_it() {{\n    let _ = std::fs::remove_file(\"x\"); // {} swallowed-result — best-effort cleanup\n}}\n",
                ignore_marker()
            ),
        )
        .unwrap();
    git(&dir, &["add", "."]);
    git(
        &dir,
        &["commit", "-q", "-m", "add suppressed swallowed-result"],
    );

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        all_cli(false, Some(PathBuf::from(DEFAULT_BASELINE_ALL))),
        &mut out,
    )
    .expect("a suppressed finding must not error");
    assert_eq!(outcome, CommandOutcome::Clean);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("verdict: pass"), "unexpected output: {text}");
}

/// (d) End-to-end (todo.md §5): a `judge-ignore` comment with no reason
/// is a hard config error (exit 2), analogous to `judge-dupe-off`
/// without a reason (`duplication::tests::judge_dupe_off_without_a_reason_is_a_hard_error`).
#[test]
fn judge_ignore_without_a_reason_is_a_config_error_end_to_end() {
    let dir = TempDir::new("judge-ignore-missing-reason");
    git(&dir, &["init", "-q", "-b", "main"]);
    write_fixture_crate(&dir);
    std::fs::write(
            dir.join("src/risky.rs"),
            format!(
                "pub fn call_it() {{\n    let _ = std::fs::remove_file(\"x\"); // {} swallowed-result\n}}\n",
                ignore_marker()
            ),
        )
        .unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "initial"]);

    let mut out = Vec::new();
    let err = run_in_dir(&dir, all_cli(false, None), &mut out)
        .expect_err("a judge-ignore comment with no reason must be a config error");
    match err {
        CliError::Config(message) => {
            assert!(message.contains("requires a reason"), "message: {message}");
        }
        other => panic!("expected CliError::Config, got {other:?}"),
    }
}

/// Config-error path: an unparseable `judge.toml` is a `CliError::Config`
/// (exit 2), not a panic or a silent pass.
#[test]
fn run_reports_a_broken_judge_toml_as_a_config_error() {
    let dir = TempDir::new("run-broken-config");
    write_fixture_crate(&dir);
    std::fs::write(dir.join("judge.toml"), "this is { not toml").unwrap();

    let mut out = Vec::new();
    let err = run_in_dir(
        &dir,
        cli_with(Command::Boundaries(BoundariesOptions {
            config: None,
            baseline_args: baseline_args(OutputFormat::Tty, false, None),
            graph: None,
        })),
        &mut out,
    )
    .expect_err("a broken judge.toml must be an error");
    match err {
        CliError::Config(message) => {
            assert!(message.contains("failed to parse"), "message: {message}");
        }
        other => panic!("expected CliError::Config, got {other:?}"),
    }
}

/// `cargo judge boundaries --graph dot` is a pure projection of the
/// crate graph (todo.md §H) — it must work without a `judge.toml`
/// (boundaries proper are opt-in and require one; the graph does not),
/// and must not touch findings/baseline machinery at all.
#[test]
fn run_boundaries_graph_dot_renders_the_crate_graph_without_a_judge_toml() {
    let dir = TempDir::new("boundaries-graph-dot");
    write_fixture_crate(&dir);

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        cli_with(Command::Boundaries(BoundariesOptions {
            config: None,
            baseline_args: baseline_args(OutputFormat::Tty, false, None),
            graph: Some(GraphFormat::Dot),
        })),
        &mut out,
    )
    .expect("graph projection must not require judge.toml");
    assert_eq!(outcome, CommandOutcome::Clean);
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text, "digraph crates {\n  \"fixture\";\n}\n");
}

/// Without `--config` a missing `judge.toml` means "not opted in"; an
/// explicit path that does not exist is a config error.
#[test]
fn run_boundaries_rejects_a_missing_explicit_config() {
    let dir = TempDir::new("boundaries-missing-config");
    write_fixture_crate(&dir);
    let boundaries_cli = |config: Option<PathBuf>| {
        cli_with(Command::Boundaries(BoundariesOptions {
            config,
            baseline_args: baseline_args(OutputFormat::Tty, false, None),
            graph: None,
        }))
    };

    let result = run_in_dir(&dir, boundaries_cli(None), &mut Vec::new());
    assert_eq!(exit_code(&result), 0);

    let missing = Some(PathBuf::from("ci/judge.toml"));
    let result = run_in_dir(&dir, boundaries_cli(missing), &mut Vec::new());
    assert!(matches!(result, Err(CliError::Config(_))), "{result:?}");
}

/// Same fixture, Mermaid format — todo.md §H names both `dot` and
/// `mermaid` as the two graph output formats.
#[test]
fn run_boundaries_graph_mermaid_renders_the_crate_graph() {
    let dir = TempDir::new("boundaries-graph-mermaid");
    write_fixture_crate(&dir);

    let mut out = Vec::new();
    run_in_dir(
        &dir,
        cli_with(Command::Boundaries(BoundariesOptions {
            config: None,
            baseline_args: baseline_args(OutputFormat::Tty, false, None),
            graph: Some(GraphFormat::Mermaid),
        })),
        &mut out,
    )
    .expect("graph projection must not require judge.toml");
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text, "flowchart TD\n  fixture[\"fixture\"]\n");
}

#[test]
fn run_boundaries_graph_rejects_format_output_and_baseline_flags() {
    let dir = TempDir::new("boundaries-graph-rejects-flags");
    write_fixture_crate(&dir);

    let with_json = cli_with(Command::Boundaries(BoundariesOptions {
        config: None,
        baseline_args: baseline_args(OutputFormat::Json, false, None),
        graph: Some(GraphFormat::Dot),
    }));
    assert!(matches!(
        run_in_dir(&dir, with_json, &mut Vec::new()),
        Err(CliError::Config(_))
    ));

    let mut with_output = cli_with(Command::Boundaries(BoundariesOptions {
        config: None,
        baseline_args: baseline_args(OutputFormat::Json, false, None),
        graph: Some(GraphFormat::Dot),
    }));
    with_output.output = Some(dir.join("graph.json"));
    assert!(matches!(
        with_output.output_artifact(),
        Err(CliError::Config(_))
    ));

    let with_save = cli_with(Command::Boundaries(BoundariesOptions {
        config: None,
        baseline_args: baseline_args(OutputFormat::Tty, true, None),
        graph: Some(GraphFormat::Dot),
    }));
    assert!(matches!(
        run_in_dir(&dir, with_save, &mut Vec::new()),
        Err(CliError::Config(_))
    ));
}

/// Config-error path: a baseline with an unknown `schema_version` is a
/// `CliError::Config` (exit 2) with the library's guidance message.
#[test]
fn run_reports_an_unsupported_baseline_schema_version_as_a_config_error() {
    let dir = TempDir::new("run-baseline-schema");
    write_fixture_crate(&dir);
    let baseline_path = dir.join("baseline.json");
    std::fs::write(&baseline_path, r#"{"schema_version": 999}"#).unwrap();

    let mut out = Vec::new();
    let err = run_in_dir(
        &dir,
        dupes_cli(OutputFormat::Tty, false, Some(baseline_path)),
        &mut out,
    )
    .expect_err("an unsupported baseline schema version must be an error");
    match err {
        CliError::Config(message) => {
            assert!(
                message.contains("unsupported baseline schema_version 999"),
                "message: {message}"
            );
        }
        other => panic!("expected CliError::Config, got {other:?}"),
    }
}

/// Analyzer-error path: no workspace at all is a `CliError::Analyzer`
/// (exit 2) — `cargo metadata` cannot run.
#[test]
fn run_reports_a_missing_workspace_as_an_analyzer_error() {
    let dir = TempDir::new("run-no-workspace");

    let mut out = Vec::new();
    let err = run_in_dir(&dir, dupes_cli(OutputFormat::Tty, false, None), &mut out)
        .expect_err("a directory without a Cargo.toml must be an error");
    assert!(
        matches!(err, CliError::Analyzer(_)),
        "expected CliError::Analyzer, got {err:?}"
    );
}

/// JSON rendering goes to the writer handed to `run`, not to a global
/// stream — the report envelope must parse from the captured bytes.
#[test]
fn run_writes_the_json_report_into_the_given_writer() {
    let dir = TempDir::new("run-json-writer");
    write_fixture_crate(&dir);

    let mut out = Vec::new();
    let outcome = run_in_dir(&dir, dupes_cli(OutputFormat::Json, false, None), &mut out)
        .expect("json report must not error");
    assert_eq!(outcome, CommandOutcome::Clean);
    let value: serde_json::Value =
        serde_json::from_slice(&out).expect("writer must contain valid JSON");
    assert_eq!(value["schema_version"], judge::finding::SCHEMA_VERSION);
    assert!(value.get("findings").is_some());
}

/// `--format sarif` renders a SARIF 2.1.0 log with workspace-relative,
/// forward-slash artifact URIs (see `judge::sarif`).
#[test]
fn run_writes_a_sarif_log_into_the_given_writer() {
    let dir = TempDir::new("run-sarif-writer");
    write_fixture_crate(&dir);
    std::fs::write(dir.join("src/dupe.rs"), DUPE_FILE_CONTENT).unwrap();

    let mut out = Vec::new();
    let outcome = run_in_dir(&dir, dupes_cli(OutputFormat::Sarif, false, None), &mut out)
        .expect("sarif report must not error");
    assert_eq!(outcome, CommandOutcome::Clean);
    let value: serde_json::Value =
        serde_json::from_slice(&out).expect("writer must contain valid JSON");
    assert_eq!(value["version"], "2.1.0");
    let run = &value["runs"][0];
    assert_eq!(run["tool"]["driver"]["name"], "judge");
    assert_eq!(run["tool"]["driver"]["rules"][0]["id"], "duplicate-code");
    let result = &run["results"][0];
    assert_eq!(result["ruleId"], "duplicate-code");
    assert_eq!(result["level"], "warning");
    assert_eq!(
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/dupe.rs"
    );
    assert_eq!(result["properties"]["evidence_class"], "derived_fact");
}

/// Markdown is delta-only (see todo.md §7): a plain report command must
/// reject it as a config error (exit 2) instead of printing half-baked
/// output.
#[test]
fn health_format_markdown_is_a_config_error() {
    let dir = TempDir::new("health-format-markdown");
    write_fixture_crate(&dir);

    let mut out = Vec::new();
    let err = run_in_dir(
        &dir,
        cli_with(Command::Health(HealthOptions {
            score: false,
            show_cascades: false,
            baseline_args: baseline_args(OutputFormat::Markdown, false, None),
            include_generated: false,
        })),
        &mut out,
    )
    .expect_err("`health --format markdown` must be a config error");
    match err {
        CliError::Config(message) => {
            assert!(
                message.contains("--format markdown is not supported"),
                "message: {message}"
            );
        }
        other => panic!("expected CliError::Config, got {other:?}"),
    }
}

/// `explain` supports neither SARIF nor Markdown — a clean config error
/// (exit 2) in Fast and Deep Tier builds alike.
#[test]
fn explain_format_sarif_is_a_config_error() {
    // `run` reads judge.toml from the cwd, which other tests change.
    let _guard = lock_cwd();
    let mut out = Vec::new();
    let err = run(
        cli_with(Command::Explain(ExplainOptions {
            item_path: "core::retry::backoff".to_string(),
            why_live: true,
            include_tests: false,
            expand: false,
            format: OutputFormat::Sarif,
        })),
        &mut out,
    )
    .expect_err("`explain --format sarif` must be a config error");
    match err {
        CliError::Config(message) => {
            assert!(
                message.contains("--format sarif is not supported"),
                "message: {message}"
            );
        }
        other => panic!("expected CliError::Config, got {other:?}"),
    }
}

#[cfg(feature = "deep")]
fn dead_code_cli(format: OutputFormat, expand: bool) -> Cli {
    cli_with(Command::DeadCode(DeadCodeOptions {
        include_tests: false,
        expand,
        baseline_args: baseline_args(format, false, None),
    }))
}

#[cfg(feature = "deep")]
fn explain_cli(item_path: &str, format: OutputFormat, expand: bool) -> Cli {
    cli_with(Command::Explain(ExplainOptions {
        item_path: item_path.to_string(),
        why_live: true,
        include_tests: false,
        expand,
        format,
    }))
}

/// A one-package crate with a `build.rs` — failing or not.
#[cfg(feature = "deep")]
fn write_build_rs_crate(dir: &Path, name: &str, build_rs: &str) {
    std::fs::write(
        dir.join("Cargo.toml"),
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
    )
    .unwrap();
    std::fs::write(dir.join("build.rs"), build_rs).unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/lib.rs"), "pub fn item() -> i32 {\n    1\n}\n").unwrap();
}

/// Issue #56: with `--expand` (or `[deep] expand = true`), a failing
/// build script is an analysis error — exit 2, naming the build script —
/// not a silent fallback to the unexpanded load.
#[cfg(feature = "deep")]
#[test]
fn dead_code_expand_with_a_failing_build_script_exits_2_naming_it() {
    let dir = TempDir::new("dead-code-expand-failing-build");
    write_build_rs_crate(
        &dir,
        "failing-build",
        "fn main() {\n    panic!(\"fixture build script fails on purpose\");\n}\n",
    );

    let mut out = Vec::new();
    let result = run_in_dir(&dir, dead_code_cli(OutputFormat::Json, true), &mut out);
    assert_eq!(exit_code(&result), 2);
    match result {
        Err(CliError::Analyzer(message)) => assert!(
            message.contains("build script") && message.contains("failing-build"),
            "message: {message}"
        ),
        other => panic!("expected CliError::Analyzer, got {other:?}"),
    }

    std::fs::write(dir.join("judge.toml"), "[deep]\nexpand = true\n").unwrap();
    let result = run_in_dir(&dir, dead_code_cli(OutputFormat::Json, false), &mut out);
    assert_eq!(
        exit_code(&result),
        2,
        "`[deep] expand = true` in judge.toml opts in like --expand: {result:?}"
    );
}

/// Issue #56: every Deep Tier output format states the load fidelity.
#[cfg(feature = "deep")]
#[test]
fn deep_commands_state_the_load_fidelity_in_every_format() {
    let dir = TempDir::new("deep-load-fidelity");
    write_build_rs_crate(&dir, "fidelity-fixture", "fn main() {}\n");

    for (expand, proc_macros, build_scripts) in [
        (false, "not expanded", "not loaded"),
        (true, "expanded", "loaded"),
    ] {
        let header = format!("proc_macros: {proc_macros}; build_scripts: {build_scripts}");
        let json_fidelity = serde_json::json!({
            "proc_macros": proc_macros,
            "build_scripts": build_scripts,
        });

        let mut out = Vec::new();
        run_in_dir(&dir, dead_code_cli(OutputFormat::Tty, expand), &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains(&header), "dead-code tty: {text}");

        let mut out = Vec::new();
        run_in_dir(&dir, dead_code_cli(OutputFormat::Json, expand), &mut out).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            value["analysis_universe"]["load_fidelity"], json_fidelity,
            "dead-code json"
        );

        let mut out = Vec::new();
        run_in_dir(&dir, dead_code_cli(OutputFormat::Sarif, expand), &mut out).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            value["runs"][0]["properties"]["analysis_universe"]["load_fidelity"], json_fidelity,
            "dead-code sarif"
        );

        let mut out = Vec::new();
        run_in_dir(
            &dir,
            explain_cli("item", OutputFormat::Tty, expand),
            &mut out,
        )
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(
            text.starts_with(&format!("{header}\n")),
            "explain tty: {text}"
        );

        let mut out = Vec::new();
        run_in_dir(
            &dir,
            explain_cli("item", OutputFormat::Json, expand),
            &mut out,
        )
        .unwrap();
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(
            value["analysis_universe"]["load_fidelity"], json_fidelity,
            "explain json"
        );
    }
}

/// (d) `patterns` never fails the verdict, even with a real corroborated
/// candidate (todo.md §16.6: "Kein Pattern-Kandidat allein führt zu
/// Exitcode 1").
#[test]
fn patterns_command_is_clean_even_with_a_real_candidate() {
    let dir = TempDir::new("patterns-clean");
    write_pattern_candidate_fixture_crate(&dir);

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        cli_with(Command::Patterns(PatternsOptions {
            format: OutputFormat::Json,
            clippy_json: None,
            save_pattern_baseline: false,
            pattern_baseline: None,
        })),
        &mut out,
    )
    .expect("`patterns` must not error on a valid fixture");
    assert_eq!(outcome, CommandOutcome::Clean);

    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let candidates = json["candidates"].as_array().expect("candidates array");
    assert_eq!(
        candidates.len(),
        1,
        "expected one corroborated candidate: {json}"
    );
}

/// (d.2) Several pattern rules can produce candidates in the same run —
/// here all five §16.3 MVP rules fire together on one fixture — and
/// `patterns` still stays clean (exit 0).
#[test]
fn patterns_command_reports_candidates_from_multiple_rules_and_stays_clean() {
    let dir = TempDir::new("patterns-multi-rule");
    write_multi_rule_pattern_candidate_fixture_crate(&dir);

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        cli_with(Command::Patterns(PatternsOptions {
            format: OutputFormat::Json,
            clippy_json: None,
            save_pattern_baseline: false,
            pattern_baseline: None,
        })),
        &mut out,
    )
    .expect("`patterns` must not error on a valid fixture");
    assert_eq!(outcome, CommandOutcome::Clean);

    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let candidates = json["candidates"].as_array().expect("candidates array");
    assert_eq!(
        candidates.len(),
        5,
        "expected one candidate per rule: {json}"
    );
    let patterns: std::collections::BTreeSet<&str> = candidates
        .iter()
        .map(|candidate| candidate["pattern"].as_str().unwrap())
        .collect();
    assert_eq!(
        patterns,
        std::collections::BTreeSet::from([
            "domain_error",
            "validated_newtype",
            "options_struct",
            "smart_constructor",
            "raii_guard",
        ]),
        "expected candidates from five different rules: {json}"
    );
}

#[test]
fn a_mutants_report_naming_a_deleted_file_is_an_analysis_error() {
    let dir = TempDir::new("mutants-deleted-file");
    write_fixture_crate(&dir);
    let lcov = dir.join("lcov.info");
    std::fs::write(&lcov, "SF:src/lib.rs\nDA:1,1\nend_of_record\n").unwrap();
    let mutant = |file: &str| {
        format!(
            r#"{{"summary": "MissedMutant", "scenario": {{"Mutant": {{"file": "{file}", "span": {{"start": {{"line": 1, "column": 1}}}}, "replacement": "()", "genre": "FnValue"}}}}}}"#
        )
    };
    let mutants = dir.join("outcomes.json");
    std::fs::write(
        &mutants,
        format!(
            r#"{{"missed": 2, "outcomes": [{}, {}]}}"#,
            mutant("src/lib.rs"),
            mutant("src/gone.rs")
        ),
    )
    .unwrap();

    let text = run_to_string(
        &dir,
        cli_with(Command::Coverage(CoverageOptions {
            lcov,
            mutants_json: Some(mutants),
            baseline_args: baseline_args(OutputFormat::Json, false, None),
        })),
    );
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(findings_of(&json, "mutation-survivor").len(), 1, "{json}");
    assert!(
        json["errors"][0].as_str().unwrap().contains("src/gone.rs"),
        "{json}"
    );
}

#[test]
fn an_off_rule_is_hidden_from_dupes_and_patterns() {
    let dir = TempDir::new("off-rule-families");
    write_n_duplicate_clone_families(&dir, 2);
    std::fs::write(
            dir.join("judge.toml"),
            "[rules.duplicate-code]\nlevel = \"off\"\n\n[rules.boolean-state-cluster]\nlevel = \"off\"\n",
        )
        .unwrap();
    let json: serde_json::Value = serde_json::from_str(&run_to_string(
        &dir,
        dupes_cli(OutputFormat::Json, false, None),
    ))
    .unwrap();
    assert_eq!(json["refactoring_summary"]["clone_families"], 0, "{json}");
    let text = run_to_string(&dir, dupes_cli(OutputFormat::Tty, false, None));
    assert!(text.contains("clone families: 0"), "{text}");

    write_multi_rule_pattern_candidate_fixture_crate(&dir);
    let text = run_to_string(
        &dir,
        cli_with(Command::Patterns(PatternsOptions {
            format: OutputFormat::Json,
            clippy_json: None,
            save_pattern_baseline: false,
            pattern_baseline: None,
        })),
    );
    let json: serde_json::Value = serde_json::from_str(&text).unwrap();
    let candidates = json["candidates"].as_array().unwrap();
    assert_eq!(candidates.len(), 4, "{json}");
    assert!(
        candidates
            .iter()
            .all(|candidate| candidate["pattern"] != "options_struct")
    );
}

/// (d.3) `--save-pattern-baseline` writes a `PatternBaseline` JSON file
/// — a separate mechanism from `Finding` baselines (see
/// `judge::pattern_baseline`) — and `--pattern-baseline` reads it back,
/// classifying candidates into new/resolved/unchanged with no verdict
/// (pattern candidates never gate).
#[test]
fn pattern_baseline_flags_save_and_diff_candidates() {
    let dir = TempDir::new("patterns-baseline-flags");
    write_pattern_candidate_fixture_crate(&dir);

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        cli_with(Command::Patterns(PatternsOptions {
            format: OutputFormat::Tty,
            clippy_json: None,
            save_pattern_baseline: true,
            pattern_baseline: None,
        })),
        &mut out,
    )
    .expect("saving a pattern baseline must not error");
    assert_eq!(outcome, CommandOutcome::Clean);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("pattern baseline saved:") && text.contains("(1 candidates)"),
        "unexpected output: {text}"
    );
    assert!(
        dir.join(DEFAULT_PATTERN_BASELINE).exists(),
        "expected {} to exist",
        DEFAULT_PATTERN_BASELINE
    );

    // The multi-rule fixture keeps `fn a`/`fn b`/`FixtureError` verbatim
    // (see its doc comment) and adds four more pattern-triggering
    // shapes, so the `domain-error` candidate saved above keeps the same
    // id (unchanged) while the other four are new.
    write_multi_rule_pattern_candidate_fixture_crate(&dir);

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        cli_with(Command::Patterns(PatternsOptions {
            format: OutputFormat::Tty,
            clippy_json: None,
            save_pattern_baseline: false,
            pattern_baseline: Some(PathBuf::from(DEFAULT_PATTERN_BASELINE)),
        })),
        &mut out,
    )
    .expect("comparing against a pattern baseline must not error");
    assert_eq!(outcome, CommandOutcome::Clean);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("unchanged: 1"), "unexpected output: {text}");
    assert!(text.contains("resolved: 0"), "unexpected output: {text}");
    assert!(text.contains("new: 4"), "unexpected output: {text}");
}

/// (e) `principles` reports the corroborated `functional-core-
/// imperative-shell` heuristic and never fails the verdict (todo.md
/// §16.7: advisory only, same as `patterns`).
#[test]
fn principles_command_reports_a_heuristic_and_stays_clean() {
    let dir = TempDir::new("principles-clean");
    write_principle_heuristic_fixture_crate(&dir);

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        cli_with(Command::Principles(PrinciplesOptions {
            format: OutputFormat::Json,
        })),
        &mut out,
    )
    .expect("`principles` must not error on a valid fixture");
    assert_eq!(outcome, CommandOutcome::Clean);

    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let heuristics = json["heuristics"].as_array().expect("heuristics array");
    assert_eq!(
        heuristics.len(),
        1,
        "expected one corroborated heuristic: {json}"
    );
    assert_eq!(
        heuristics[0]["principle"].as_str(),
        Some("functional_core_imperative_shell")
    );
}

/// (e) `explain-pattern` with an unknown id is a usage error (exit 2),
/// not a findings verdict.
#[test]
fn explain_pattern_unknown_id_is_an_analyzer_error() {
    let dir = TempDir::new("explain-pattern-unknown");
    write_fixture_crate(&dir);

    let mut out = Vec::new();
    let err = run_in_dir(
        &dir,
        cli_with(Command::ExplainPattern(ExplainPatternOptions {
            id: "pattern:domain-error:doesnotexist".to_string(),
            format: OutputFormat::Tty,
        })),
        &mut out,
    )
    .expect_err("unknown pattern candidate id must be an error");
    match err {
        CliError::Analyzer(message) => {
            assert!(
                message.contains("unknown pattern candidate id"),
                "message: {message}"
            );
        }
        other => panic!("expected CliError::Analyzer, got {other:?}"),
    }
}

/// (e) `explain-principle` with an unknown id is a usage error (exit 2),
/// not a findings verdict — same convention as `explain-pattern`.
#[test]
fn explain_principle_unknown_id_is_an_analyzer_error() {
    let dir = TempDir::new("explain-principle-unknown");
    write_principle_heuristic_fixture_crate(&dir);

    let mut out = Vec::new();
    let err = run_in_dir(
        &dir,
        cli_with(Command::ExplainPrinciple(ExplainPrincipleOptions {
            id: "principle:cohesion:doesnotexist".to_string(),
            format: OutputFormat::Tty,
        })),
        &mut out,
    )
    .expect_err("unknown principle heuristic id must be an error");
    match err {
        CliError::Analyzer(message) => {
            assert!(
                message.contains("unknown principle heuristic id"),
                "message: {message}"
            );
        }
        other => panic!("expected CliError::Analyzer, got {other:?}"),
    }
}

/// (e) `explain-principle` on a known id returns the same heuristic
/// `principles` reports, rendered with its full evidence and
/// interpretation.
#[test]
fn explain_principle_known_id_matches_principles_output() {
    let dir = TempDir::new("explain-principle-known");
    write_principle_heuristic_fixture_crate(&dir);

    let mut json_out = Vec::new();
    run_in_dir(
        &dir,
        cli_with(Command::Principles(PrinciplesOptions {
            format: OutputFormat::Json,
        })),
        &mut json_out,
    )
    .expect("`principles` must not error");
    let json: serde_json::Value = serde_json::from_slice(&json_out).unwrap();
    let id = json["heuristics"][0]["id"]
        .as_str()
        .expect("heuristic id")
        .to_string();

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        cli_with(Command::ExplainPrinciple(ExplainPrincipleOptions {
            id: id.clone(),
            format: OutputFormat::Json,
        })),
        &mut out,
    )
    .expect("`explain-principle` must not error for a known id");
    assert_eq!(outcome, CommandOutcome::Clean);
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(json["id"].as_str(), Some(id.as_str()));
    assert_eq!(
        json["principle"].as_str(),
        Some("functional_core_imperative_shell")
    );

    let mut tty_out = Vec::new();
    run_in_dir(
        &dir,
        cli_with(Command::ExplainPrinciple(ExplainPrincipleOptions {
            id,
            format: OutputFormat::Tty,
        })),
        &mut tty_out,
    )
    .expect("`explain-principle` must not error for a known id");
    let text = String::from_utf8(tty_out).unwrap();
    assert!(text.contains("principle heuristic:"), "output: {text}");
    assert!(text.contains("interpretation:"), "output: {text}");
}

/// `explain-rule` is a pure static lookup — no workspace/cwd needed, so
/// these tests call `run` directly instead of `run_in_dir`.
///
/// (a) A known rule id resolves with every field rendered in TTY output.
#[test]
fn explain_rule_known_id_renders_all_fields_in_tty() {
    // `run` reads judge.toml from the cwd, which other tests change.
    let _guard = lock_cwd();
    let mut out = Vec::new();
    let outcome = run(
        cli_with(Command::ExplainRule(ExplainRuleOptions {
            id: "catch-all-error".to_string(),
            format: OutputFormat::Tty,
        })),
        &mut out,
    )
    .expect("known rule id must not error");
    assert_eq!(outcome, CommandOutcome::Clean);

    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("rule: catch-all-error"), "{text}");
    assert!(text.contains("evidence class: derived_fact"), "{text}");
    assert!(text.contains("verdict effect: gating"), "{text}");
    assert!(text.contains("preconditions:"), "{text}");
    assert!(text.contains("exclusions:"), "{text}");
    assert!(text.contains("allowed wording:"), "{text}");
}

/// (a) Same known rule id, rendered as JSON — same field values, an
/// unambiguous shape.
#[test]
fn explain_rule_known_id_renders_all_fields_in_json() {
    // `run` reads judge.toml from the cwd, which other tests change.
    let _guard = lock_cwd();
    let mut out = Vec::new();
    let outcome = run(
        cli_with(Command::ExplainRule(ExplainRuleOptions {
            id: "catch-all-error".to_string(),
            format: OutputFormat::Json,
        })),
        &mut out,
    )
    .expect("known rule id must not error");
    assert_eq!(outcome, CommandOutcome::Clean);

    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(json["id"], "catch-all-error");
    assert_eq!(json["evidence_class"], "derived_fact");
    assert_eq!(json["verdict_effect"], "gating");
    assert!(
        !json["preconditions"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );
    assert!(!json["exclusions"].as_str().unwrap_or_default().is_empty());
    assert!(
        !json["allowed_wording"]
            .as_str()
            .unwrap_or_default()
            .is_empty()
    );
}

/// (c) A rule id with a curated registry example renders it in both TTY
/// and JSON; a rule id without one (`catch-all-error`, above) omits the
/// section/field entirely rather than printing an empty placeholder.
#[test]
fn explain_rule_with_a_curated_example_renders_it_in_tty_and_json() {
    // `run` reads judge.toml from the cwd, which other tests change.
    let _guard = lock_cwd();
    let mut tty_out = Vec::new();
    run(
        cli_with(Command::ExplainRule(ExplainRuleOptions {
            id: "swallowed-result".to_string(),
            format: OutputFormat::Tty,
        })),
        &mut tty_out,
    )
    .expect("known rule id must not error");
    let tty_text = String::from_utf8(tty_out).unwrap();
    assert!(tty_text.contains("  example:"), "{tty_text}");
    assert!(tty_text.contains("let _ ="), "{tty_text}");
    assert!(tty_text.contains("why it matters:"), "{tty_text}");

    let mut json_out = Vec::new();
    run(
        cli_with(Command::ExplainRule(ExplainRuleOptions {
            id: "swallowed-result".to_string(),
            format: OutputFormat::Json,
        })),
        &mut json_out,
    )
    .expect("known rule id must not error");
    let json: serde_json::Value = serde_json::from_slice(&json_out).unwrap();
    assert!(
        json["example"]["before"]
            .as_str()
            .unwrap()
            .contains("let _ =")
    );
    assert!(
        !json["example"]["why_it_matters"]
            .as_str()
            .unwrap()
            .is_empty()
    );

    let mut no_example_out = Vec::new();
    run(
        cli_with(Command::ExplainRule(ExplainRuleOptions {
            id: "crate-boundary-violation".to_string(),
            format: OutputFormat::Json,
        })),
        &mut no_example_out,
    )
    .expect("known rule id must not error");
    let json: serde_json::Value = serde_json::from_slice(&no_example_out).unwrap();
    assert!(json["example"].is_null());
}

/// (b) An unknown rule id is a usage error (exit 2), not a findings
/// verdict — same convention as `explain-pattern`.
#[test]
fn explain_rule_unknown_id_is_an_analyzer_error() {
    // `run` reads judge.toml from the cwd, which other tests change.
    let _guard = lock_cwd();
    let mut out = Vec::new();
    let err = run(
        cli_with(Command::ExplainRule(ExplainRuleOptions {
            id: "not-a-real-rule".to_string(),
            format: OutputFormat::Tty,
        })),
        &mut out,
    )
    .expect_err("unknown rule id must be an error");
    match &err {
        CliError::Analyzer(message) => {
            assert!(message.contains("unknown rule id"), "message: {message}");
        }
        other => panic!("expected CliError::Analyzer, got {other:?}"),
    }
    assert_eq!(exit_code(&Err(err)), 2);
}

/// (f) `fix-preview` returns only the migration plan and related
/// findings — no patch.
#[test]
fn fix_preview_lists_migration_steps_without_a_patch() {
    let dir = TempDir::new("fix-preview");
    write_pattern_candidate_fixture_crate(&dir);

    let mut json_out = Vec::new();
    run_in_dir(
        &dir,
        cli_with(Command::Patterns(PatternsOptions {
            format: OutputFormat::Json,
            clippy_json: None,
            save_pattern_baseline: false,
            pattern_baseline: None,
        })),
        &mut json_out,
    )
    .expect("`patterns` must not error");
    let json: serde_json::Value = serde_json::from_slice(&json_out).unwrap();
    let id = json["candidates"][0]["id"]
        .as_str()
        .expect("candidate id")
        .to_string();

    let mut out = Vec::new();
    let outcome = run_in_dir(
        &dir,
        cli_with(Command::FixPreview(FixPreviewOptions {
            id,
            format: OutputFormat::Json,
        })),
        &mut out,
    )
    .expect("`fix-preview` must not error for a known id");
    assert_eq!(outcome, CommandOutcome::Clean);

    let preview: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert!(preview["patch"].is_null(), "preview: {preview}");
    assert!(
        !preview["migration"]
            .as_array()
            .expect("migration array")
            .is_empty()
    );
    assert!(
        !preview["related_findings"]
            .as_array()
            .expect("related_findings array")
            .is_empty()
    );
}

/// A writer that fails like a closed pipe (`cargo judge … | head`).
struct BrokenPipeWriter;

impl Write for BrokenPipeWriter {
    fn write(&mut self, _buf: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `inspect` shows the effective release profile and a custom profile
/// that inherits from it, deterministically, in text and JSON; the JSON
/// keeps the fields the text output already had.
#[test]
fn inspect_shows_the_release_profile_and_inheriting_custom_profiles() {
    let dir = TempDir::new("inspect-release-profile");
    std::fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[profile.release]\npanic = \"abort\"\n\n[profile.dist]\ninherits = \"release\"\nlto = true\n",
        )
        .unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("src/main.rs"), "fn main() {}\n").unwrap();
    let inspect = |format| {
        let mut out = Vec::new();
        run_in_dir(
            &dir,
            cli_with(Command::Inspect(InspectOptions { format })),
            &mut out,
        )
        .expect("inspect must succeed");
        String::from_utf8(out).unwrap()
    };

    let text = inspect(OutputFormat::Tty);
    assert_eq!(text, inspect(OutputFormat::Tty), "inspect is deterministic");
    assert!(text.contains("  release\n"));
    assert!(text.contains("    panic             abort      Cargo.toml:7 [profile.release]\n"));
    assert!(text.contains("  dist (inherits release)\n"));
    assert!(text.contains("    lto               true       Cargo.toml:11 [profile.dist]\n"));
    assert!(text.contains("    opt-level         3          default\n"));

    let json_text = inspect(OutputFormat::Json);
    assert_eq!(json_text, inspect(OutputFormat::Json));
    let json: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    for key in ["workspace_root", "crates", "tiers", "cache"] {
        assert!(!json[key].is_null(), "inspect JSON keeps `{key}`");
    }
    let custom = &json["release_profile"]["custom"][0];
    assert_eq!(custom["name"], "dist");
    assert_eq!(custom["inherits"], serde_json::json!(["release"]));
    let panic = custom["settings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|setting| setting["key"] == "panic")
        .unwrap();
    assert_eq!(panic["value"], "abort");
    assert_eq!(panic["source"]["profile"], "release");
}

/// Broken pipe: the render aborts with `CliError::Io(BrokenPipe)`, which
/// [`exit_code`] maps to a silent exit 0 — before the refactor this was
/// a `println!` panic (exit 101).
#[test]
fn a_broken_pipe_while_rendering_maps_to_exit_zero() {
    let dir = TempDir::new("run-broken-pipe");
    write_fixture_crate(&dir);

    let result = run_in_dir(
        &dir,
        cli_with(Command::Inspect(InspectOptions {
            format: OutputFormat::Tty,
        })),
        &mut BrokenPipeWriter,
    );
    let err = result.expect_err("writes to a broken pipe must surface as an error");
    match &err {
        CliError::Io(io_err) => {
            assert_eq!(io_err.kind(), std::io::ErrorKind::BrokenPipe);
        }
        other => panic!("expected CliError::Io, got {other:?}"),
    }
    assert_eq!(exit_code(&Err(err)), 0);
}

/// The exit-code convention `main` applies: 0 clean, 1 findings verdict
/// failed, 2 real error — broken pipe being the documented exception.
#[test]
fn exit_codes_follow_the_documented_convention() {
    assert_eq!(exit_code(&Ok(CommandOutcome::Clean)), 0);
    assert_eq!(exit_code(&Ok(CommandOutcome::FindingsFound)), 1);
    assert_eq!(exit_code(&Err(CliError::Config("x".to_string()))), 2);
    assert_eq!(exit_code(&Err(CliError::Analyzer("x".to_string()))), 2);
    assert_eq!(exit_code(&Err(CliError::Reported)), 2);
    assert_eq!(
        exit_code(&Err(CliError::AnalysisIncomplete {
            context: "x",
            errors: Vec::new(),
        })),
        2
    );
    assert_eq!(
        exit_code(&Err(CliError::Io(std::io::Error::other("disk")))),
        2
    );
}

/// A `#[cfg(..)] mod foo;` condition reaches the findings in the module
/// file, as written and whatever host runs judge: the `windows` module
/// is annotated on every platform. Its copy of the `unix` module is not
/// a duplicate; both still pair with the unconditional copy.
#[test]
fn combined_run_carries_cfg_conditions_from_mod_declarations() {
    let _guard = lock_cwd();
    let dir = TempDir::new("cfg-mod-conditions");
    write_fixture_crate(&dir);
    std::fs::write(
        dir.join("src/lib.rs"),
        "#[cfg(unix)]\nmod nix;\n#[cfg(windows)]\nmod win;\nmod shared;\n",
    )
    .unwrap();
    let body = "fn sum(x: i32) -> i32 {\n    let mut total = 0;\n    for i in 0..x {\n        total += i;\n    }\n    total\n}\n";
    for name in ["nix", "win", "shared"] {
        std::fs::write(dir.join(format!("src/{name}.rs")), body).unwrap();
    }

    let workspace = judge::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();
    let mut collected = collect_findings(&workspace).unwrap();
    assert!(collected.analysis_errors.is_empty());
    judge::finding::relativize_paths(&mut collected.findings, &workspace.root);

    let mut duplicates: Vec<_> = collected
        .findings
        .iter()
        .filter(|finding| finding.rule == judge::rules::duplication::DUPLICATE_RULE)
        .map(|finding| (finding.location.file.clone(), finding.cfg()))
        .collect();
    duplicates.sort();
    assert_eq!(
        duplicates,
        [
            (PathBuf::from("src/nix.rs"), Some("unix")),
            (PathBuf::from("src/shared.rs"), None),
            (PathBuf::from("src/win.rs"), Some("windows")),
        ]
    );
    let json = serde_json::to_string(&Report::with_errors(collected.findings, Vec::new())).unwrap();
    assert!(json.contains(r#""cfg":"windows""#), "{json}");
}

/// Artifact comparison classifies newly added source findings without
/// consulting repository history.
#[test]
fn baseline_diff_classifies_a_new_files_duplication_as_introduced() {
    let _guard = lock_cwd();
    let dir = TempDir::new("audit-code-introduced");
    git(&dir, &["init", "-q", "-b", "main"]);
    write_fixture_crate(&dir);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "initial"]);

    let manifest = dir.join("Cargo.toml");
    let workspace = judge::ingest::load(Some(&manifest)).unwrap();
    let baseline_collected = collect_findings(&workspace).unwrap();
    assert!(baseline_collected.analysis_errors.is_empty());
    let baseline = judge::baseline::Baseline::new(
        &baseline_collected.findings,
        baseline_collected.rule_revisions,
        judge::health_score::total_authored_loc(&workspace),
        judge::health_score::ScoreContext::from_profiles(&[]),
    );

    // `judge::ingest::collect_source_files` walks the directory tree
    // rather than following `mod` declarations, so a new file is picked
    // up without needing to be wired into `lib.rs`.
    std::fs::write(dir.join("src/dupe.rs"), DUPE_FILE_CONTENT).unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "add duplicated code"]);
    // Source file lists are captured at `ingest::load` time, not
    // re-scanned dynamically — reload to see the file added above.
    let workspace = judge::ingest::load(Some(&manifest)).unwrap();
    let mut collected = collect_findings(&workspace).unwrap();
    assert!(collected.analysis_errors.is_empty());
    judge::finding::relativize_paths(&mut collected.findings, &workspace.root);

    let delta = judge::baseline::diff(&collected.findings, &baseline);

    let dupe_introduced: Vec<_> = delta
        .introduced
        .iter()
        .filter(|finding| finding.rule == judge::rules::duplication::DUPLICATE_RULE)
        .collect();
    assert_eq!(dupe_introduced.len(), 2);
    for finding in &dupe_introduced {
        assert_eq!(finding.location.file, PathBuf::from("src/dupe.rs"));
        assert_eq!(finding.severity, judge::finding::Severity::Warn);
    }
}

/// Artifact comparisons retain an identical finding even when the rule
/// revision changed; Git history is irrelevant to the comparison.
#[test]
fn artifact_comparison_keeps_an_identical_finding_unchanged() {
    let dir = TempDir::new("audit-rule-introduced");
    git(&dir, &["init", "-q", "-b", "main"]);
    write_fixture_crate(&dir);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "initial"]);

    // Second commit touches an unrelated file only — `src/lib.rs` (the
    // file the simulated pre-existing finding lives in) is untouched.
    std::fs::write(dir.join("src/other.rs"), "pub fn other() {}\n").unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "unrelated change"]);

    let pre_existing = judge::finding::Finding::new(
        "duplicate-code:src/lib.rs:hello:0-20".to_string(),
        judge::rules::duplication::DUPLICATE_RULE.to_string(),
        judge::finding::Severity::Warn,
        judge::finding::Location {
            file: PathBuf::from("src/lib.rs"),
            line: judge::finding::OneBasedLine::FIRST,
            item_path: "hello".to_string(),
        },
        judge::finding::EvidenceClass::DerivedFact,
        judge::finding::Origin::Code,
        None,
    );
    let baseline = judge::baseline::Baseline::new(
        std::slice::from_ref(&pre_existing),
        std::collections::HashMap::from([(
            judge::rules::duplication::DUPLICATE_RULE.to_string(),
            1,
        )]),
        0,
        judge::health_score::ScoreContext::from_profiles(&[]),
    );
    let delta = judge::baseline::diff(&[pre_existing], &baseline);

    assert_eq!(delta.unchanged_count, 1);
    assert!(delta.introduced.is_empty());
}

/// Tests todo.md §17.2/§17.5's advisory default at the wiring level: a
/// workspace whose only findings are heuristic (here: `churn-hotspot`)
/// (a) scores without deductions and reports an advisory count, and
/// (c) never breaks the delta/audit verdict with newly introduced
/// heuristic findings.
#[test]
fn heuristic_only_findings_pass_the_verdict_and_score_without_deductions() {
    let _guard = lock_cwd();
    let dir = TempDir::new("advisory-heuristics-only");
    git(&dir, &["init", "-q", "-b", "main"]);
    write_fixture_crate(&dir);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "initial"]);

    let manifest = dir.join("Cargo.toml");
    let workspace = judge::ingest::load(Some(&manifest)).unwrap();
    let baseline_collected = collect_findings(&workspace).unwrap();
    assert!(baseline_collected.analysis_errors.is_empty());
    let baseline = judge::baseline::Baseline::new(
        &baseline_collected.findings,
        baseline_collected.rule_revisions,
        judge::health_score::total_authored_loc(&workspace),
        judge::health_score::ScoreContext::from_profiles(&[]),
    );

    // Five more commits to the same file, all inside `churn-hotspot`'s
    // 14-day window — enough churn for the (heuristic) rule to fire,
    // without introducing any derived-fact (G1–G3) pattern.
    for revision in 1..=5 {
        std::fs::write(
            dir.join("src/lib.rs"),
            format!("pub fn hello() -> u32 {{ {revision} }}\n"),
        )
        .unwrap();
        git(&dir, &["add", "."]);
        git(&dir, &["commit", "-q", "-m", &format!("rev {revision}")]);
    }

    let workspace = judge::ingest::load(Some(&manifest)).unwrap();
    let mut collected = collect_findings(&workspace).unwrap();
    assert!(collected.analysis_errors.is_empty());
    judge::finding::relativize_paths(&mut collected.findings, &workspace.root);

    collected.findings.push(judge::finding::Finding::new(
        "synthetic-advisory:src/lib.rs".to_string(),
        "synthetic-advisory".to_string(),
        judge::finding::Severity::Info,
        judge::finding::Location {
            file: PathBuf::from("src/lib.rs"),
            line: judge::finding::OneBasedLine::FIRST,
            item_path: "hello".to_string(),
        },
        judge::finding::EvidenceClass::Heuristic,
        judge::finding::Origin::Code,
        None,
    ));
    let gating_rules: Vec<&judge::finding::RuleId> = collected
        .findings
        .iter()
        .filter(|finding| finding.is_gating())
        .map(|finding| &finding.rule)
        .collect();
    assert!(
        gating_rules.is_empty(),
        "fixture should only produce heuristic (advisory) findings, got gating: {gating_rules:?}"
    );

    // (c) Newly introduced heuristic findings stay visible in the delta
    // but never break the verdict.
    let delta = judge::baseline::diff(&collected.findings, &baseline);
    assert!(!delta.introduced.is_empty());

    // (a) The score takes no deductions from advisory findings, and the
    // report envelope records them as advisory.
    let total_loc = judge::health_score::total_authored_loc(&workspace);
    let score = match judge::health_score::compute(&collected.findings, total_loc, &workspace, &[])
    {
        judge::health_score::ScoreOutcome::Available(score) => score,
        judge::health_score::ScoreOutcome::Unavailable(reason) => {
            panic!("score unavailable: {reason}")
        }
    };
    assert_eq!(score.score, 100.0);
    assert_eq!(score.fail_count, 0);
    assert_eq!(score.warn_count, 0);

    let report = Report::new(collected.findings);
    assert_eq!(report.counts.gating, 0);
    assert!(report.counts.advisory > 0);
}

/// The default current-state pass does not derive historical hotspots,
/// even when its workspace happens to be a Git repository.
#[test]
fn collect_findings_omits_historical_hotspots() {
    let _guard = lock_cwd();
    let dir = TempDir::new("hotspot-limit");
    write_fixture_crate(&dir);

    const FILE_COUNT: usize = 20;
    for branches in 1..=FILE_COUNT {
        let mut body = String::from("pub fn f(x: i32) -> i32 {\n    let mut total = x;\n");
        for i in 0..branches {
            body.push_str(&format!("    if x > {i} {{ total += {i}; }}\n"));
        }
        body.push_str("    total\n}\n");
        std::fs::write(dir.join(format!("src/hotspot_{branches:02}.rs")), body).unwrap();
    }

    let manifest = dir.join("Cargo.toml");
    let workspace = judge::ingest::load(Some(&manifest)).unwrap();
    let mut collected = collect_findings(&workspace).unwrap();
    assert!(collected.analysis_errors.is_empty());
    judge::finding::relativize_paths(&mut collected.findings, &workspace.root);

    let hotspot_files: std::collections::HashSet<&Path> = collected
        .findings
        .iter()
        .filter(|finding| finding.rule == "hotspot")
        .map(|finding| finding.location.file.as_path())
        .collect();
    assert!(hotspot_files.is_empty());
}

/// Issue #57: the combined run reads and parses every source file once,
/// however many rules look at it — including the `judge.toml`-gated
/// module-boundary pass.
#[test]
fn collect_findings_parses_each_source_file_exactly_once() {
    let _guard = lock_cwd();
    let dir = TempDir::new("parse-once");
    write_fixture_crate(&dir);
    std::fs::write(
        dir.join("src/lib.rs"),
        "pub mod domain;\npub mod db;\npub fn hello() {}\n",
    )
    .unwrap();
    std::fs::write(dir.join("src/domain.rs"), DUPE_FILE_CONTENT).unwrap();
    std::fs::write(dir.join("src/db.rs"), "pub fn connect() {}\n").unwrap();
    std::fs::write(
        dir.join("judge.toml"),
        "[[module_boundary]]\nname = \"domain-no-db\"\ncrate = \"fixture\"\n\
             from = \"domain\"\nforbidden = [\"db\"]\n",
    )
    .unwrap();

    let manifest = dir.join("Cargo.toml");
    let workspace = judge::ingest::load(Some(&manifest)).unwrap();
    let collected = collect_findings(&workspace).unwrap();
    assert!(collected.analysis_errors.is_empty());

    let counts = collected.parse_summary.parse_counts();
    let source_files: std::collections::BTreeSet<&Path> = workspace
        .crates
        .iter()
        .flat_map(|krate| &krate.source_files)
        .map(|file| file.path.as_path())
        .collect();
    assert_eq!(
        counts.keys().map(PathBuf::as_path).collect::<Vec<_>>(),
        source_files.into_iter().collect::<Vec<_>>(),
        "every source file must go through the shared parse step"
    );
    assert!(
        counts.values().all(|count| *count == 1),
        "each file must be parsed exactly once: {counts:?}"
    );
    assert!(
        collected
            .parse_summary
            .unparsed_files(&workspace.root)
            .is_empty()
    );
}

/// Writes the fixture for issue #57: a crate with one file `syn` cannot
/// parse (a leftover merge-conflict marker on line 2).
fn write_unparseable_fixture(dir: &Path) {
    write_fixture_crate(dir);
    std::fs::write(dir.join("src/lib.rs"), "mod broken;\npub fn hello() {}\n").unwrap();
    std::fs::write(
        dir.join("src/broken.rs"),
        "pub fn ok() {}\n<<<<<<< HEAD\npub fn other() {}\n",
    )
    .unwrap();
}

/// Issue #57: the unparseable file shows up, with line and column, in
/// every output format of the combined run.
#[test]
fn combined_run_lists_an_unparseable_file_in_every_format() {
    let dir = TempDir::new("unparsed-formats");
    write_unparseable_fixture(&dir);

    let mut tty = Vec::new();
    let mut details_cli = all_cli(false, None);
    details_cli.details = true;
    run_in_dir(&dir, details_cli, &mut tty).unwrap();
    let tty = String::from_utf8(tty).unwrap();
    assert!(tty.contains("Unparsed: 1"), "{tty}");
    assert!(tty.contains("src/broken.rs:2:1: expected"), "{tty}");

    let mut compact = Vec::new();
    run_in_dir(&dir, all_cli(false, None), &mut compact).unwrap();
    let compact = String::from_utf8(compact).unwrap();
    assert!(compact.contains("Unparsed: 1"), "{compact}");
    assert!(!compact.contains("src/broken.rs:2:1"), "{compact}");

    let mut json_cli = all_cli(false, None);
    json_cli.baseline_args.format = OutputFormat::Json;
    let mut json = Vec::new();
    run_in_dir(&dir, json_cli, &mut json).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&json).unwrap();
    assert_eq!(
        json["analysis_universe"]["unparsed_files"],
        serde_json::json!([{
            "path": "src/broken.rs",
            "reason": json["analysis_universe"]["unparsed_files"][0]["reason"],
            "line": 2,
            "column": 1,
        }])
    );
    assert!(
        json["analysis_universe"]["unparsed_files"][0]["reason"]
            .as_str()
            .is_some_and(|reason| reason.starts_with("expected"))
    );

    let mut markdown = Vec::new();
    run_in_dir(&dir, all_cli_markdown(), &mut markdown).unwrap();
    let markdown = String::from_utf8(markdown).unwrap();
    assert!(
        markdown.contains("## Not analyzed by syntax-based rules: 1 unparsed file(s)"),
        "{markdown}"
    );
    assert!(
        markdown.contains("- src/broken.rs:2:1: expected"),
        "{markdown}"
    );

    let mut sarif_cli = all_cli(false, None);
    sarif_cli.baseline_args.format = OutputFormat::Sarif;
    let mut sarif = Vec::new();
    run_in_dir(&dir, sarif_cli, &mut sarif).unwrap();
    let sarif: serde_json::Value = serde_json::from_slice(&sarif).unwrap();
    let notifications = sarif["runs"][0]["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    let unparsed = notifications
        .iter()
        .find(|notification| notification["level"] == "warning")
        .expect("an unparsed-file notification");
    let location = &unparsed["locations"][0]["physicalLocation"];
    assert_eq!(location["artifactLocation"]["uri"], "src/broken.rs");
    assert_eq!(location["region"]["startLine"], 2);
    assert_eq!(location["region"]["startColumn"], 1);
}

/// Issue #57 pins the exit codes on the unparseable fixture to what they
/// were before unparsed files were reported: the bare run stays `0` in
/// every format, and a baseline save stays withheld (`2`) because the
/// complexity, slop, duplication, security and dependency rules still
/// report the parse failure as an analysis error.
#[test]
fn unparseable_fixture_keeps_its_exit_codes() {
    let dir = TempDir::new("unparsed-exit-codes");
    write_unparseable_fixture(&dir);

    for format in [
        OutputFormat::Tty,
        OutputFormat::Json,
        OutputFormat::Markdown,
        OutputFormat::Sarif,
    ] {
        let mut cli = all_cli(false, None);
        cli.baseline_args.format = format;
        let result = run_in_dir(&dir, cli, &mut Vec::new());
        assert_eq!(exit_code(&result), 0, "{format:?}");
    }

    let result = run_in_dir(&dir, all_cli(true, None), &mut Vec::new());
    assert!(matches!(result, Err(CliError::AnalysisIncomplete { .. })));
    assert_eq!(exit_code(&result), 2);
    assert!(!dir.join(DEFAULT_BASELINE_ALL).exists());
}

#[test]
fn refactoring_commands_keep_their_cli_contracts() {
    let map = Cli::try_parse_from(["judge", "map", "--format", "json", "--include-tests"])
        .expect("map arguments must parse");
    let Some(Command::Map(options)) = map.command else {
        panic!("expected map command");
    };
    assert!(matches!(options.format, OutputFormat::Json));
    assert!(options.include_tests);

    let impact = Cli::try_parse_from(["judge", "impact", "src/lib.rs", "--format", "json"])
        .expect("impact arguments must parse");
    let Some(Command::Impact(options)) = impact.command else {
        panic!("expected impact command");
    };
    assert_eq!(options.target, PathBuf::from("src/lib.rs"));
    assert!(matches!(options.format, OutputFormat::Json));

    let structure = Cli::try_parse_from(["judge", "structure", "--format", "json"])
        .expect("structure arguments must parse");
    assert!(matches!(structure.command, Some(Command::Structure(_))));

    let complexity = Cli::try_parse_from(["judge", "complexity", "--include-tests"])
        .expect("complexity arguments must parse");
    let Some(Command::Complexity(options)) = complexity.command else {
        panic!("expected complexity command");
    };
    assert!(options.include_tests);

    let refactor = Cli::try_parse_from(["judge", "refactor", "src/lib.rs", "--format", "json"])
        .expect("refactor arguments must parse");
    let Some(Command::Refactor(options)) = refactor.command else {
        panic!("expected refactor command");
    };
    assert_eq!(options.target, Some(PathBuf::from("src/lib.rs")));

    let combined = Cli::try_parse_from(["judge", "--progress", "progress.jsonl"])
        .expect("combined progress arguments must parse");
    assert_eq!(combined.progress, Some(PathBuf::from("progress.jsonl")));

    let output = Cli::try_parse_from([
        "judge",
        "dupes",
        "--format",
        "json",
        "--output",
        "report.json",
    ])
    .expect("JSON output arguments must parse");
    assert_eq!(output.output, Some(PathBuf::from("report.json")));
}

#[test]
fn json_artifacts_use_a_command_default_or_an_explicit_output_path() {
    let dir = TempDir::new("json-artifacts");
    write_fixture_crate(&dir);

    let mut default_out = Vec::new();
    let outcome = run_json_in_dir(
        &dir,
        dupes_cli(OutputFormat::Json, false, None),
        &mut default_out,
    )
    .expect("default JSON artifact must be written");
    assert_eq!(outcome, CommandOutcome::Clean);
    assert_eq!(
        String::from_utf8(default_out).unwrap(),
        "JSON written to .judge/dupes.json\n"
    );
    let default_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join(".judge/dupes.json")).unwrap())
            .expect("default artifact JSON");
    let default_json_text = std::fs::read_to_string(dir.join(".judge/dupes.json")).unwrap();
    assert!(
        default_json_text.starts_with("{\n  \"header\": "),
        "artifact context must be the first root field"
    );
    assert!(default_json["findings"].is_array());
    assert_eq!(default_json["header"]["schema_version"], 1);
    assert_eq!(default_json["header"]["command"], "dupes");
    assert!(default_json["header"]["context"]["analysis_universe"].is_null());
    assert!(default_json["header"]["context"]["evidence_contract"].is_object());
    assert!(default_json["header"]["context"]["next_actions"].is_array());
    assert!(default_json["header"]["working_directory"].is_string());
    assert!(
        default_json["header"]["generated_at_utc"]
            .as_str()
            .is_some_and(|timestamp| timestamp.ends_with('Z'))
    );
    assert!(default_json["header"]["generated_at_unix_seconds"].is_u64());
    assert_eq!(
        default_json["header"]["assessment"]["kind"],
        "informational"
    );

    let custom_path = dir.join("reports/custom.json");
    let mut custom_cli = dupes_cli(OutputFormat::Json, false, None);
    custom_cli.output = Some(custom_path.clone());
    let mut custom_out = Vec::new();
    run_json_in_dir(&dir, custom_cli, &mut custom_out)
        .expect("explicit JSON artifact must be written");
    assert!(custom_path.is_file());

    let mut invalid_cli = dupes_cli(OutputFormat::Tty, false, None);
    invalid_cli.output = Some(PathBuf::from("report.json"));
    let error = run_with_artifact_output(invalid_cli, &mut Vec::new())
        .expect_err("--output without JSON must be rejected");
    assert!(matches!(error, CliError::Config(message) if message.contains("--format json")));
}

#[test]
fn markdown_review_reports_use_a_default_or_explicit_judge_artifact_path() {
    let dir = TempDir::new("markdown-artifacts");
    git(&dir, &["init", "-q", "-b", "main"]);
    write_fixture_crate(&dir);
    std::fs::write(dir.join("src/lib.rs"), DUPE_FILE_CONTENT).unwrap();
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "initial"]);

    let mut default_out = Vec::new();
    let outcome = run_json_in_dir(&dir, all_cli_markdown(), &mut default_out)
        .expect("default Markdown artifact must be written");
    assert_eq!(outcome, CommandOutcome::Clean);
    assert_eq!(
        String::from_utf8(default_out).unwrap(),
        "Markdown written to .judge/judge.md\n"
    );
    let default_markdown = std::fs::read_to_string(dir.join(".judge/judge.md")).unwrap();
    assert!(
        default_markdown.starts_with("# Judge summary\n"),
        "unexpected artifact: {default_markdown}"
    );
    assert!(
        default_markdown.contains("## Evidence-backed findings"),
        "unexpected artifact: {default_markdown}"
    );
    assert!(
        default_markdown.contains("## Next steps"),
        "unexpected artifact: {default_markdown}"
    );

    let custom_path = dir.join("reports/review.md");
    let mut custom_cli = all_cli_markdown();
    custom_cli.output = Some(custom_path.clone());
    let mut custom_out = Vec::new();
    run_json_in_dir(&dir, custom_cli, &mut custom_out)
        .expect("explicit Markdown artifact must be written");
    assert!(custom_path.is_file());

    let mut invalid_cli = all_cli(false, None);
    invalid_cli.output = Some(PathBuf::from("report.md"));
    let error = run_with_artifact_output(invalid_cli, &mut Vec::new())
        .expect_err("--output on the bare tty run must be rejected");
    assert!(matches!(error, CliError::Config(message) if message.contains("--format json")));
}

#[test]
fn root_help_states_the_post_refactoring_purpose() {
    use clap::CommandFactory;

    let help = Cli::command().render_long_help().to_string();
    assert!(help.contains("Deterministic post-refactoring analysis for Rust workspaces"));
    assert!(help.contains("--progress <PATH>"));
}

#[test]
fn map_and_impact_json_keep_refactoring_facts_machine_readable() {
    let dir = TempDir::new("refactoring-command-contracts");
    write_fixture_crate(&dir);

    let mut map_out = Vec::new();
    let map = cli_with(Command::Map(MapOptions {
        format: OutputFormat::Json,
        include_tests: false,
    }));
    let outcome = run_in_dir(&dir, map, &mut map_out).expect("map must run");
    assert_eq!(outcome, CommandOutcome::Clean);
    let map: serde_json::Value = serde_json::from_slice(&map_out).expect("map JSON");
    assert_eq!(map["schema_version"], judge::refactor_map::SCHEMA_VERSION);
    assert_eq!(map["includes_tests"], false);
    assert_eq!(map["crates"][0]["name"], "fixture");
    assert_eq!(map["files"][0]["production"]["functions"], 1);
    assert_eq!(map["duplication"]["schema_version"], 1);
    assert_eq!(map["duplication"]["clone_families"], 0);

    let mut impact_out = Vec::new();
    let impact = cli_with(Command::Impact(ImpactOptions {
        target: PathBuf::from("src/lib.rs"),
        format: OutputFormat::Json,
    }));
    let outcome = run_in_dir(&dir, impact, &mut impact_out).expect("impact must run");
    assert_eq!(outcome, CommandOutcome::Clean);
    let impact: serde_json::Value = serde_json::from_slice(&impact_out).expect("impact JSON");
    assert_eq!(impact["schema_version"], judge::impact::SCHEMA_VERSION);
    assert_eq!(impact["target"], "src/lib.rs");
    assert_eq!(impact["crate_name"], "fixture");
    assert!(impact["direct_analysis"].as_array().is_some_and(|effects| {
        effects
            .iter()
            .any(|effect| effect["command"] == "cargo judge map")
    }));
}

/// Two files with distinct duplicate-function pairs: `src/a.rs` holds two
/// separate clone families (4 duplication findings), `src/b.rs` holds one
/// (2 findings) — enough of a severity/reason_count spread to prove
/// `refactor`'s `next_actions` mirrors `candidates`' own ranking rather
/// than recomputing one.
fn write_two_file_duplication_fixture(dir: &Path) {
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();

    let dup_fn = |value: usize, suffix: &str| {
        format!(
            "pub fn dup_{value}_{suffix}() -> i32 {{ let v0 = {value}; let v1 = {value}; \
                 let v2 = {value}; let v3 = {value}; let v4 = {value}; let v5 = {value}; \
                 let v6 = {value}; v0 + v1 + v2 + v3 + v4 + v5 + v6 }}\n"
        )
    };

    let mut a = String::new();
    for value in [0, 2] {
        a.push_str(&dup_fn(value, "a"));
        a.push_str(&dup_fn(value, "b"));
    }
    std::fs::write(dir.join("src/a.rs"), a).unwrap();

    let mut b = String::new();
    b.push_str(&dup_fn(1, "a"));
    b.push_str(&dup_fn(1, "b"));
    std::fs::write(dir.join("src/b.rs"), b).unwrap();

    std::fs::write(dir.join("src/lib.rs"), "pub fn hello() {}\n").unwrap();
}

/// GitHub issue #31: `refactor`'s `next_actions` is a ranked, evidence-
/// linked top-N summary of the same `candidates` list already computed —
/// not a separate analysis pass. Every field must mirror the candidate at
/// the same rank, and identical project state must yield byte-identical
/// output.
#[test]
fn refactor_json_next_actions_mirrors_the_ranked_candidates() {
    let dir = TempDir::new("refactor-next-actions");
    write_two_file_duplication_fixture(&dir);

    let refactor_cli = || {
        cli_with(Command::Refactor(RefactorOptions {
            target: None,
            format: OutputFormat::Json,
        }))
    };

    let mut first_out = Vec::new();
    let outcome = run_in_dir(&dir, refactor_cli(), &mut first_out).expect("refactor must run");
    assert_eq!(outcome, CommandOutcome::Clean);

    let mut second_out = Vec::new();
    run_in_dir(&dir, refactor_cli(), &mut second_out).expect("refactor must run again");

    let json: serde_json::Value = serde_json::from_slice(&first_out).expect("refactor JSON");
    let second_json: serde_json::Value =
        serde_json::from_slice(&second_out).expect("refactor JSON (second run)");
    // `next_actions` is derived solely from `candidates`, which sorts
    // deterministically by severity, reason_count, then file; both must
    // be byte-stable across runs regardless of the underlying findings'
    // discovery order (see GitHub issue #31).
    assert_eq!(
        json["candidates"], second_json["candidates"],
        "identical project state must yield byte-identical candidates"
    );
    assert_eq!(
        json["next_actions"], second_json["next_actions"],
        "identical project state must yield byte-identical next_actions"
    );
    let candidates = json["candidates"].as_array().expect("candidates array");
    let next_actions = json["next_actions"].as_array().expect("next_actions array");

    assert_eq!(candidates.len(), 2, "unexpected candidates: {candidates:?}");
    assert_eq!(candidates[0]["file"], "src/a.rs");
    assert_eq!(candidates[0]["reason_count"], 4);
    assert_eq!(candidates[1]["file"], "src/b.rs");
    assert_eq!(candidates[1]["reason_count"], 2);

    assert_eq!(next_actions.len(), candidates.len());
    for (index, (candidate, next_action)) in candidates.iter().zip(next_actions.iter()).enumerate()
    {
        assert_eq!(next_action["rank"], index + 1);
        assert_eq!(next_action["file"], candidate["file"]);
        assert_eq!(next_action["severity"], candidate["severity"]);
        assert_eq!(next_action["reason_count"], candidate["reason_count"]);
        assert_eq!(next_action["rules"], candidate["rules"]);
        assert_eq!(next_action["finding_ids"], candidate["finding_ids"]);
        let action = next_action["action"].as_str().expect("action string");
        assert!(
            action.contains(candidate["file"].as_str().unwrap()),
            "action must reference the candidate's file: {action}"
        );
        assert!(
            action.contains(&candidate["reason_count"].to_string()),
            "action must reference the candidate's reason_count: {action}"
        );
    }
}

#[test]
fn map_include_tests_changes_ranking_scope_without_merging_metrics() {
    let dir = TempDir::new("map-include-tests-contract");
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(
            dir.join("src/lib.rs"),
            "pub fn production() {}\n\n#[cfg(test)]\nmod tests { fn helper(value: bool) { if value {} } }\n",
        )
        .unwrap();

    let mut out = Vec::new();
    let cli = cli_with(Command::Map(MapOptions {
        format: OutputFormat::Json,
        include_tests: true,
    }));
    run_in_dir(&dir, cli, &mut out).expect("map with tests must run");
    let map: serde_json::Value = serde_json::from_slice(&out).expect("map JSON");
    assert_eq!(map["includes_tests"], true);
    let file = map["files"]
        .as_array()
        .and_then(|files| files.iter().find(|file| file["file"] == "src/lib.rs"))
        .expect("lib.rs must appear in the map");
    assert_eq!(file["production"]["functions"], 1);
    assert_eq!(file["tests"]["functions"], 1);
    assert_eq!(file["complexity_rank"], 1);
}

#[test]
fn init_writes_a_starter_config_once_and_never_overwrites() {
    let dir = TempDir::new("init-starter-config");
    write_fixture_crate(&dir);
    let init = || Cli {
        command: Some(Command::Init),
        baseline_args: baseline_args(OutputFormat::Tty, false, None),
        progress: None,
        details: false,
        renderreport: false,
        color: ColorChoice::Auto,
        output: None,
    };

    run_in_dir(&dir, init(), &mut Vec::new()).expect("first init writes the file");
    let written = std::fs::read_to_string(dir.join("judge.toml")).unwrap();
    let config: judge::rules::boundaries::BoundaryConfig = toml::from_str(&written).unwrap();
    assert!(config.boundaries.is_empty());

    let error = run_in_dir(&dir, init(), &mut Vec::new()).expect_err("second init refuses");
    assert!(matches!(error, CliError::Config(_)));
    assert_eq!(
        std::fs::read_to_string(dir.join("judge.toml")).unwrap(),
        written
    );
}

#[test]
fn combined_progress_is_separate_versioned_jsonl_and_subcommands_reject_it() {
    let dir = TempDir::new("combined-progress-contract");
    git(&dir, &["init", "-q", "-b", "main"]);
    write_fixture_crate(&dir);
    git(&dir, &["add", "."]);
    git(&dir, &["commit", "-q", "-m", "initial"]);

    let mut out = Vec::new();
    let mut cli = all_cli(false, None);
    cli.progress = Some(PathBuf::from("judge-progress.jsonl"));
    run_in_dir(&dir, cli, &mut out).expect("combined run with progress must succeed");

    let progress = std::fs::read_to_string(dir.join("judge-progress.jsonl"))
        .expect("progress file must be written");
    let records: Vec<serde_json::Value> = progress
        .lines()
        .map(|line| serde_json::from_str(line).expect("one JSON record per line"))
        .collect();
    assert!(!records.is_empty());
    assert_eq!(records[0]["schema_version"], 1);
    assert_eq!(records[0]["event"], "phase_started");
    assert!(records.iter().all(|record| record["phase"].is_string()));
    let last = records.last().unwrap();
    assert_eq!(last["event"], "run_completed");
    assert_eq!(last["phase"], "run");

    let error = run(
        Cli {
            command: Some(Command::Init),
            baseline_args: baseline_args(OutputFormat::Tty, false, None),
            progress: Some(PathBuf::from("not-allowed.jsonl")),
            details: false,
            renderreport: false,
            color: ColorChoice::Auto,
            output: None,
        },
        &mut Vec::new(),
    )
    .expect_err("subcommands must not share the combined progress channel");
    let CliError::Config(message) = error else {
        panic!("progress misuse must be a configuration error");
    };
    assert!(message.contains("bare `cargo judge` combined run"));
}

/// One gating rule (`swallowed-result`), one advisory rule
/// (`silent-default`), and a second gating rule (`merged-stub`) — the
/// fixture behind the `[rules.<id>] level` tests (GitHub issue #54).
const RULE_LEVEL_SOURCE: &str = "pub fn cleanup() {\n    let _ = std::fs::remove_file(\"x\");\n}\n\npub fn parse_retry_count(raw: Option<&str>) -> u32 {\n    raw.and_then(|s| s.parse().ok()).unwrap_or_default()\n}\n\npub fn later() -> u32 {\n    todo!()\n}\n";

/// Exercises all three levels at once: `off`, an advisory rule promoted
/// to `gating`, and a gating rule demoted to `advisory`.
const THREE_LEVELS_TOML: &str = "[rules.swallowed-result]\nlevel = \"off\"\n\n[rules.silent-default]\nlevel = \"gating\"\n\n[rules.merged-stub]\nlevel = \"advisory\"\n";

const THREE_LEVELS_LINE: &str =
    "rule overrides: merged-stub=advisory, silent-default=gating, swallowed-result=off";

fn write_rule_level_fixture(dir: &Path, judge_toml: Option<&str>) {
    write_fixture_crate(dir);
    std::fs::write(dir.join("src/lib.rs"), RULE_LEVEL_SOURCE).unwrap();
    match judge_toml {
        Some(config) => std::fs::write(dir.join("judge.toml"), config).unwrap(),
        None => {
            // Best effort: the fixture may not have a judge.toml yet.
            let _ = std::fs::remove_file(dir.join("judge.toml"));
        }
    }
}

fn combined_cli(format: OutputFormat) -> Cli {
    Cli {
        baseline_args: baseline_args(format, false, None),
        ..all_cli(false, None)
    }
}

fn slop_cli(format: OutputFormat) -> Cli {
    cli_with(Command::Slop(FocusedAnalysisOptions {
        format,
        include_generated: false,
    }))
}

fn run_to_string(dir: &Path, cli: Cli) -> String {
    let mut out = Vec::new();
    run_in_dir(dir, cli, &mut out).expect("command must run");
    String::from_utf8(out).unwrap()
}

fn findings_of<'a>(report: &'a serde_json::Value, rule: &str) -> Vec<&'a serde_json::Value> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["rule"] == rule)
        .collect()
}

/// Checks one JSON `Report` against [`THREE_LEVELS_TOML`]: the `off`
/// rule is gone (and left no suppression trace), the other two carry
/// their configured level, and the header lists all three overrides.
fn assert_three_levels_applied(report: &serde_json::Value) {
    assert!(findings_of(report, "swallowed-result").is_empty());
    assert!(findings_of(report, "suppression-debt").is_empty());
    assert!(report.get("suppressed_inline").is_none(), "{report}");

    let silent_default = findings_of(report, "silent-default");
    assert_eq!(silent_default.len(), 1, "{report}");
    assert_eq!(silent_default[0]["rule_level"], "gating");
    assert_eq!(silent_default[0]["evidence_class"], "heuristic");
    let merged_stub = findings_of(report, "merged-stub");
    assert_eq!(merged_stub.len(), 1, "{report}");
    assert_eq!(merged_stub[0]["rule_level"], "advisory");
    assert_eq!(merged_stub[0]["evidence_class"], "derived_fact");

    assert_eq!(
        report["rule_overrides"],
        serde_json::json!([
            { "rule": "merged-stub", "level": "advisory", "default": "gating" },
            { "rule": "silent-default", "level": "gating", "default": "advisory" },
            { "rule": "swallowed-result", "level": "off", "default": "gating" },
        ])
    );
}

fn assert_sarif_lists_three_levels(sarif: &str) {
    let sarif: serde_json::Value = serde_json::from_str(sarif).unwrap();
    let overrides = &sarif["runs"][0]["invocations"][0]["ruleConfigurationOverrides"];
    assert_eq!(overrides.as_array().unwrap().len(), 3, "{sarif}");
    assert_eq!(overrides[2]["descriptor"]["id"], "swallowed-result");
    assert_eq!(overrides[2]["configuration"]["enabled"], false);
    assert_eq!(overrides[1]["configuration"]["enabled"], true);
    assert_eq!(
        overrides[1]["configuration"]["properties"]["level"],
        "gating"
    );
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(
        results
            .iter()
            .all(|result| result["ruleId"] != "swallowed-result")
    );
    let silent_default = results
        .iter()
        .find(|result| result["ruleId"] == "silent-default")
        .expect("silent-default result");
    assert_eq!(silent_default["properties"]["gating"], true);
}

#[test]
fn rule_levels_apply_to_the_combined_run_in_every_format() {
    let dir = TempDir::new("rule-levels-combined");
    write_rule_level_fixture(&dir, Some(THREE_LEVELS_TOML));

    let json: serde_json::Value =
        serde_json::from_str(&run_to_string(&dir, combined_cli(OutputFormat::Json))).unwrap();
    assert_three_levels_applied(&json);

    let tty = run_to_string(&dir, combined_cli(OutputFormat::Tty));
    assert!(tty.contains(THREE_LEVELS_LINE), "{tty}");
    assert!(!tty.contains("[swallowed-result]"), "{tty}");

    let markdown = run_to_string(&dir, combined_cli(OutputFormat::Markdown));
    assert!(
        markdown.contains(&format!("- {THREE_LEVELS_LINE}")),
        "{markdown}"
    );

    assert_sarif_lists_three_levels(&run_to_string(&dir, combined_cli(OutputFormat::Sarif)));
}

#[test]
fn rule_levels_apply_to_a_focused_command_in_every_format() {
    let dir = TempDir::new("rule-levels-slop");
    write_rule_level_fixture(&dir, Some(THREE_LEVELS_TOML));

    let json: serde_json::Value =
        serde_json::from_str(&run_to_string(&dir, slop_cli(OutputFormat::Json))).unwrap();
    assert_three_levels_applied(&json["report"]);

    let tty = run_to_string(&dir, slop_cli(OutputFormat::Tty));
    assert!(tty.contains(THREE_LEVELS_LINE), "{tty}");
    assert!(!tty.contains("[swallowed-result]"), "{tty}");

    assert_sarif_lists_three_levels(&run_to_string(&dir, slop_cli(OutputFormat::Sarif)));
}

/// Without a `judge.toml` the same fixture reports every rule at its
/// default level and no override header.
#[test]
fn without_rule_levels_the_fixture_keeps_default_levels() {
    let dir = TempDir::new("rule-levels-default");
    write_rule_level_fixture(&dir, None);

    let json: serde_json::Value =
        serde_json::from_str(&run_to_string(&dir, slop_cli(OutputFormat::Json))).unwrap();
    let report = &json["report"];
    assert_eq!(findings_of(report, "swallowed-result").len(), 1);
    assert!(
        findings_of(report, "silent-default")[0]
            .get("rule_level")
            .is_none()
    );
    assert!(report.get("rule_overrides").is_none(), "{report}");
    let tty = run_to_string(&dir, slop_cli(OutputFormat::Tty));
    assert!(!tty.contains("rule overrides"), "{tty}");
}

/// The exit-code half of the acceptance criteria: a gating rule set to
/// `advisory` no longer fails a baseline comparison, an advisory rule
/// set to `gating` does, and `off` removes a rule from the verdict.
#[test]
fn rule_levels_change_the_baseline_verdict() {
    let dir = TempDir::new("rule-levels-verdict");
    write_fixture_crate(&dir);
    let mut out = Vec::new();
    run_in_dir(&dir, all_cli(true, None), &mut out).expect("baseline must save");
    let outcome = |config: Option<&str>| {
        write_rule_level_fixture(&dir, config);
        let mut out = Vec::new();
        let outcome = run_in_dir(
            &dir,
            all_cli(false, Some(PathBuf::from(DEFAULT_BASELINE_ALL))),
            &mut out,
        )
        .expect("compare must run");
        (outcome, String::from_utf8(out).unwrap())
    };

    // Defaults: `swallowed-result`/`merged-stub` gate, `silent-default` does not.
    let (default, text) = outcome(None);
    assert_eq!(default, CommandOutcome::FindingsFound, "{text}");

    let demoted = "[rules.swallowed-result]\nlevel = \"advisory\"\n\n[rules.merged-stub]\nlevel = \"advisory\"\n";
    let (relaxed, text) = outcome(Some(demoted));
    assert_eq!(relaxed, CommandOutcome::Clean, "{text}");
    assert!(text.contains("verdict: pass"), "{text}");
    assert!(
        text.contains("rule overrides: merged-stub=advisory, swallowed-result=advisory"),
        "{text}"
    );

    let promoted = format!("{demoted}\n[rules.silent-default]\nlevel = \"gating\"\n");
    let (stricter, text) = outcome(Some(&promoted));
    assert_eq!(stricter, CommandOutcome::FindingsFound, "{text}");

    let gating_off =
        "[rules.swallowed-result]\nlevel = \"off\"\n\n[rules.merged-stub]\nlevel = \"off\"\n";
    let (off, text) = outcome(Some(gating_off));
    assert_eq!(off, CommandOutcome::Clean, "{text}");
    assert!(!text.contains("swallowed-result  "), "{text}");
}

/// A baseline saved while a rule was on must not report that rule's
/// findings as resolved once the rule is switched off.
#[test]
fn compare_reports_findings_of_an_off_rule_as_not_evaluated() {
    let dir = TempDir::new("rule-levels-not-evaluated");
    write_rule_level_fixture(&dir, None);
    let mut out = Vec::new();
    run_in_dir(&dir, all_cli(true, None), &mut out).expect("baseline must save");

    std::fs::write(
        dir.join("judge.toml"),
        "[rules.swallowed-result]\nlevel = \"off\"\n",
    )
    .unwrap();
    let compare = |format| {
        cli_with(Command::Compare(CompareOptions {
            baseline: dir.join(DEFAULT_BASELINE_ALL),
            format,
        }))
    };
    let mut out = Vec::new();
    let outcome =
        run_in_dir(&dir, compare(OutputFormat::Json), &mut out).expect("compare must run");
    assert_eq!(outcome, CommandOutcome::Clean);
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(json["delta"]["resolved"], serde_json::json!([]), "{json}");
    let not_evaluated = json["delta"]["not_evaluated"].as_array().unwrap();
    assert_eq!(not_evaluated.len(), 1, "{json}");
    assert_eq!(not_evaluated[0]["rule"], "swallowed-result");
    assert_eq!(json["rule_overrides"][0]["rule"], "swallowed-result");

    let tty = run_to_string(&dir, compare(OutputFormat::Tty));
    assert!(tty.contains("resolved: 0"), "{tty}");
    assert!(
        tty.contains("not evaluated (rule off in judge.toml): 1"),
        "{tty}"
    );
    assert!(
        tty.contains("rule overrides: swallowed-result=off"),
        "{tty}"
    );

    let markdown = run_to_string(&dir, compare(OutputFormat::Markdown));
    assert!(
        markdown.contains("rule overrides: swallowed-result=off"),
        "{markdown}"
    );
    assert!(
        markdown.contains("not evaluated (rule off in judge.toml): 1"),
        "{markdown}"
    );
}

/// An unknown rule id is a config error (exit 2) raised before the
/// first analysis phase: the progress channel is never even opened.
#[test]
fn an_unknown_rule_id_fails_before_any_analyzer_runs() {
    let dir = TempDir::new("rule-levels-unknown-id");
    write_rule_level_fixture(&dir, Some("[rules.no-such-rule]\nlevel = \"off\"\n"));

    let mut cli = all_cli(false, None);
    cli.progress = Some(PathBuf::from("judge-progress.jsonl"));
    let err = run_in_dir(&dir, cli, &mut Vec::new()).expect_err("unknown rule id must fail");
    let CliError::Config(message) = &err else {
        panic!("expected CliError::Config, got {err:?}");
    };
    assert!(message.contains("no-such-rule"), "{message}");
    assert_eq!(exit_code(&Err(err)), 2);
    assert!(!dir.join("judge-progress.jsonl").exists());

    let err = run_in_dir(&dir, slop_cli(OutputFormat::Tty), &mut Vec::new())
        .expect_err("focused commands validate judge.toml too");
    assert!(matches!(err, CliError::Config(message) if message.contains("no-such-rule")));

    std::fs::write(
        dir.join("judge.toml"),
        "[rules.swallowed-result]\nlevel = \"strict\"\n",
    )
    .unwrap();
    let err = run_in_dir(&dir, slop_cli(OutputFormat::Tty), &mut Vec::new())
        .expect_err("unknown level must fail");
    assert!(matches!(err, CliError::Config(message) if message.contains("strict")));
}

#[test]
fn explain_rule_shows_the_effective_level_from_judge_toml() {
    let dir = TempDir::new("rule-levels-explain");
    write_rule_level_fixture(&dir, Some(THREE_LEVELS_TOML));
    let explain = |id: &str, format| {
        cli_with(Command::ExplainRule(ExplainRuleOptions {
            id: id.to_string(),
            format,
        }))
    };

    let tty = run_to_string(&dir, explain("silent-default", OutputFormat::Tty));
    assert!(
        tty.contains("effective level: gating (judge.toml [rules.silent-default])"),
        "{tty}"
    );
    let json: serde_json::Value = serde_json::from_str(&run_to_string(
        &dir,
        explain("swallowed-result", OutputFormat::Json),
    ))
    .unwrap();
    assert_eq!(json["effective_level"], "off");

    let tty = run_to_string(&dir, explain("duplicate-code", OutputFormat::Tty));
    assert!(!tty.contains("effective level"), "{tty}");
}

fn health_cli(format: OutputFormat, score: bool, save: bool, baseline: Option<PathBuf>) -> Cli {
    cli_with(Command::Health(HealthOptions {
        score,
        show_cascades: false,
        baseline_args: baseline_args(format, save, baseline),
        include_generated: false,
    }))
}

#[test]
fn health_lists_rule_overrides_in_its_tty_and_json_header() {
    let dir = TempDir::new("rule-levels-health");
    write_rule_level_fixture(&dir, Some(THREE_LEVELS_TOML));

    let tty = run_to_string(&dir, health_cli(OutputFormat::Tty, false, false, None));
    assert_eq!(tty.lines().next(), Some(THREE_LEVELS_LINE), "{tty}");
    assert_eq!(tty.matches("swallowed-result").count(), 1, "{tty}");

    let json: serde_json::Value = serde_json::from_str(&run_to_string(
        &dir,
        health_cli(OutputFormat::Json, false, false, None),
    ))
    .unwrap();
    assert_three_levels_applied(&json);

    std::fs::remove_file(dir.join("judge.toml")).unwrap();
    let tty = run_to_string(&dir, health_cli(OutputFormat::Tty, false, false, None));
    assert!(!tty.contains("rule overrides"), "{tty}");
    let json: serde_json::Value = serde_json::from_str(&run_to_string(
        &dir,
        health_cli(OutputFormat::Json, false, false, None),
    ))
    .unwrap();
    assert!(json.get("rule_overrides").is_none(), "{json}");
}

/// `health` runs inside one parse session; every output mode keeps its
/// shape (JSON with and without `--score`, SARIF, baseline save/compare).
/// A broken file must not raise the score: its lines count while its
/// findings are missing. Plain `health` keeps reporting the parse error.
#[test]
fn health_score_is_withheld_when_a_file_cannot_be_parsed() {
    let dir = TempDir::new("health-unparsed");
    write_unparseable_fixture(&dir);

    for format in [OutputFormat::Tty, OutputFormat::Json] {
        let mut out = Vec::new();
        let result = run_in_dir(&dir, health_cli(format, true, false, None), &mut out);
        assert_eq!(exit_code(&result), 2, "{format:?}");
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("score"), "{text}");
    }

    let result = run_in_dir(
        &dir,
        health_cli(OutputFormat::Tty, false, false, None),
        &mut Vec::new(),
    );
    assert_eq!(exit_code(&result), 0);
}

#[test]
fn health_output_modes_work_inside_the_parse_session() {
    let dir = TempDir::new("health-modes");
    write_rule_level_fixture(&dir, None);

    let json: serde_json::Value = serde_json::from_str(&run_to_string(
        &dir,
        health_cli(OutputFormat::Json, true, false, None),
    ))
    .unwrap();
    assert!(json.get("findings").is_some(), "{json}");
    assert!(json.get("score").is_some(), "{json}");

    let sarif: serde_json::Value = serde_json::from_str(&run_to_string(
        &dir,
        health_cli(OutputFormat::Sarif, false, false, None),
    ))
    .unwrap();
    assert_eq!(sarif["version"], "2.1.0");

    let mut out = Vec::new();
    run_in_dir(
        &dir,
        health_cli(OutputFormat::Tty, false, true, None),
        &mut out,
    )
    .expect("baseline must save");
    let delta: serde_json::Value = serde_json::from_str(&run_to_string(
        &dir,
        health_cli(
            OutputFormat::Json,
            false,
            false,
            Some(PathBuf::from(DEFAULT_BASELINE_HEALTH)),
        ),
    ))
    .unwrap();
    assert!(delta.is_object(), "{delta}");
}

/// A health score saved under one set of rule levels is not compared
/// with a score computed under another: different findings are scored.
#[test]
fn health_score_trend_is_not_comparable_across_a_rule_level_change() {
    let dir = TempDir::new("rule-levels-health-trend");
    write_rule_level_fixture(&dir, None);
    let mut out = Vec::new();
    run_in_dir(
        &dir,
        health_cli(OutputFormat::Tty, false, true, None),
        &mut out,
    )
    .expect("baseline must save");
    let compare = || {
        health_cli(
            OutputFormat::Tty,
            true,
            false,
            Some(PathBuf::from(DEFAULT_BASELINE_HEALTH)),
        )
    };

    let unchanged = run_to_string(&dir, compare());
    assert!(
        !unchanged.contains("not directly comparable"),
        "{unchanged}"
    );

    std::fs::write(dir.join("judge.toml"), THREE_LEVELS_TOML).unwrap();
    let changed = run_to_string(&dir, compare());
    assert!(
        changed.contains("baseline not directly comparable: judge.toml rule levels changed"),
        "{changed}"
    );

    let mut out = Vec::new();
    run_in_dir(
        &dir,
        health_cli(OutputFormat::Tty, false, true, None),
        &mut out,
    )
    .expect("baseline must save under the new levels");
    let resaved = run_to_string(&dir, compare());
    assert!(!resaved.contains("not directly comparable"), "{resaved}");
}
