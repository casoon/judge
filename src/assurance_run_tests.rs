use super::*;
use crate::test_util::TempDir;

const MANIFEST: &str = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";
const HARNESS: &str = "pub fn add(a: u8, b: u8) -> u8 { a.wrapping_add(b) }\n#[cfg(kani)] mod proofs { #[kani::proof] fn p() { super::add(1, 2); } }\n";
const NIGHTLY: &str = "nightly-2026-12-01-x86_64-unknown-linux-gnu";

fn everything() -> Installed {
    Installed {
        cargo_deny: true,
        cargo_audit: true,
        cargo_kani: true,
        kani_set_up: true,
        cargo_fuzz: true,
        cargo_mutants: true,
        nightly: Some(NIGHTLY.to_string()),
    }
}

fn options() -> RunOptions {
    RunOptions {
        only: Vec::new(),
        mutants_files: Vec::new(),
        fuzz_seconds: 60,
        required: Vec::new(),
    }
}

/// Plans for a crate with the given files; each entry is the check and either
/// the command or the reason for leaving it out.
fn planned(
    name: &str,
    files: &[(&str, &str)],
    installed: &Installed,
    options: &RunOptions,
) -> Vec<(&'static str, String)> {
    let dir = TempDir::new(name);
    for (path, source) in [("Cargo.toml", MANIFEST)].iter().chain(files) {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, source).unwrap();
    }
    let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();
    let report = crate::assurance::analyze(&workspace);
    plan(&workspace, &report, installed, options)
        .into_iter()
        .map(|planned| match planned.step {
            Step::Run(invocation) => (planned.check, invocation.command_line()),
            Step::Skip(reason) => (planned.check, format!("skip: {reason}")),
        })
        .collect()
}

#[test]
fn a_workspace_runs_what_it_is_set_up_for() {
    let source = format!(
        "{HARNESS}pub fn wipe(p: &std::path::Path) {{ let _ = std::fs::remove_file(p); }}\n"
    );
    let runs = planned(
        "assurance-run-all",
        &[
            ("src/lib.rs", source.as_str()),
            ("deny.toml", ""),
            (
                "fuzz/Cargo.toml",
                "[package]\nname = \"fuzz\"\nversion = \"0.0.0\"\n[package.metadata]\ncargo-fuzz = true\n[[bin]]\nname = \"one\"\npath = \"one.rs\"\n[[bin]]\nname = \"two\"\npath = \"two.rs\"\n[workspace]\n",
            ),
        ],
        &everything(),
        &RunOptions {
            only: RUNNABLE_CHECKS.map(str::to_string).to_vec(),
            ..options()
        },
    );

    let fuzz = |target| format!("cargo +{NIGHTLY} fuzz run {target} -- -max_total_time=60");
    assert_eq!(
        runs,
        [
            ("dependency-policy", "cargo deny check".to_string()),
            (
                "model-checking",
                "cargo kani --output-format terse -p app".to_string()
            ),
            ("fuzzing", fuzz("one")),
            ("fuzzing", fuzz("two")),
            (
                "mutation-testing",
                r"cargo mutants --workspace --output .judge --file src/lib.rs --exclude-re '\b(proofs::p)\b'".to_string()
            ),
        ]
    );
}

/// From a cleanup tool: a test previewed a deletion on the real Cargo registry,
/// and a mutant without the `dry_run` condition would have emptied it.
#[test]
fn mutation_testing_starts_only_when_asked_for() {
    let source = "pub fn wipe(p: &std::path::Path) { let _ = std::fs::remove_file(p); }\n";
    let run = |options: &RunOptions| {
        let runs = planned(
            "assurance-run-mutants",
            &[("src/lib.rs", source)],
            &everything(),
            options,
        );
        runs.into_iter()
            .find(|(check, _)| *check == MUTATION_TESTING)
            .unwrap()
            .1
    };

    assert!(run(&options()).contains("--only mutation-testing"));
    let named = RunOptions {
        only: vec![MUTATION_TESTING.to_string()],
        ..options()
    };
    assert!(run(&named).starts_with("cargo mutants "));
    let with_files = RunOptions {
        mutants_files: vec!["src/*.rs".to_string()],
        ..options()
    };
    assert!(run(&with_files).contains("--file 'src/*.rs'"));
}

#[test]
fn nothing_runs_that_is_not_installed() {
    let runs = planned(
        "assurance-run-none",
        &[("src/lib.rs", HARNESS), ("deny.toml", "")],
        &Installed::default(),
        &options(),
    );

    assert!(
        runs.iter().all(|(_, step)| step.starts_with("skip: ")),
        "{runs:?}"
    );
    assert!(runs[0].1.contains("cargo-deny is not installed"));
    assert!(runs[1].1.contains("cargo-kani is not installed"));
}

/// Kani builds the binaries too and stops at one whose features are off.
#[test]
fn kani_gets_the_features_the_binaries_require() {
    let manifest = format!(
        "{MANIFEST}[features]\ncli = []\n[[bin]]\nname = \"tool\"\npath = \"src/tool.rs\"\nrequired-features = [\"cli\"]\n"
    );
    let runs = planned(
        "assurance-run-features",
        &[
            ("src/lib.rs", HARNESS),
            ("src/tool.rs", "fn main() {}\n"),
            ("Cargo.toml", &manifest),
        ],
        &everything(),
        &RunOptions {
            only: vec![MODEL_CHECKING.to_string()],
            ..options()
        },
    );

    assert_eq!(
        runs[0].1,
        "cargo kani --output-format terse -p app --features cli"
    );
}

/// Kani downloads its verifier when it is started without one.
#[test]
fn kani_without_its_verifier_is_not_started() {
    let runs = planned(
        "assurance-run-kani-setup",
        &[("src/lib.rs", HARNESS)],
        &Installed {
            kani_set_up: false,
            ..everything()
        },
        &RunOptions {
            only: vec!["model-checking".to_string()],
            ..options()
        },
    );

    assert_eq!(runs.len(), 1);
    assert!(runs[0].1.contains("not set up"), "{runs:?}");
}

#[test]
fn only_the_verifier_of_the_installed_kani_release_counts() {
    let dir = TempDir::new("assurance-run-kani-version");
    let home = dir.join("home");
    std::fs::create_dir_all(home.join("kani-0.68.0")).unwrap();
    let bin = dir.join("bin");
    assert!(kani_is_set_up(&bin, &home), "no record: any release counts");

    std::fs::write(
        dir.join(".crates.toml"),
        "[v1]\n\"kani-verifier 0.69.0 (registry+x)\" = [\"cargo-kani\", \"kani\"]\n",
    )
    .unwrap();
    assert!(!kani_is_set_up(&bin, &home));

    std::fs::create_dir_all(home.join("kani-0.69.0")).unwrap();
    assert!(kani_is_set_up(&bin, &home));
}

/// The outputs are excerpts of real runs.
#[test]
fn a_verdict_needs_the_summary_of_the_tool() {
    use RunStatus::{Error, Failed, Passed};
    let deny_failed = "advisories ok, bans FAILED, licenses FAILED, sources ok\n";
    let kani_failed = "Complete - 2 successfully verified harnesses, 1 failures, 3 total.\n";
    let kani_ok = "Complete - 1 successfully verified harnesses, 0 failures, 1 total.\n";
    let mutants = "31 mutants tested in 2m: 3 missed, 27 caught, 1 unviable\n";
    let caught = "49 mutants tested in 3m: 41 caught, 5 unviable, 3 timeouts\n";
    let crash = "Failing input:\n\n\tfuzz/artifacts/bad/crash-1\n";
    let build = "error: could not compile\n";
    for (tool, code, output, expected) in [
        (
            Tool::Deny,
            0,
            "advisories ok, bans ok, licenses ok, sources ok\n",
            Passed,
        ),
        (Tool::Deny, 6, deny_failed, Failed),
        (Tool::Deny, 1, "[ERROR] failed to parse config\n", Error),
        (Tool::Audit, 0, "", Passed),
        (
            Tool::Audit,
            1,
            "Crate:     x\nSolution:  Upgrade to >=1.2\n",
            Failed,
        ),
        (
            Tool::Audit,
            1,
            "error: couldn't fetch advisory database\n",
            Error,
        ),
        (Tool::Kani, 0, kani_ok, Passed),
        (Tool::Kani, 1, kani_failed, Failed),
        (Tool::Kani, 1, build, Error),
        (
            Tool::Kani,
            0,
            "No proof harnesses were found to verify.\n",
            Error,
        ),
        (Tool::Fuzz, 0, "Done 100 runs in 5 second(s)\n", Passed),
        (Tool::Fuzz, 1, crash, Failed),
        (Tool::Fuzz, 1, build, Error),
        (Tool::Mutants, 0, caught, Passed),
        (Tool::Mutants, 2, mutants, Failed),
        (Tool::Mutants, 3, caught, Passed),
        // Missed mutants and a timeout in one run also end with 3.
        (Tool::Mutants, 3, mutants, Failed),
        (
            Tool::Mutants,
            4,
            "cargo test failed in an unmutated tree\n",
            Error,
        ),
        (Tool::Mutants, 0, "Found 0 mutants to test\n", Error),
    ] {
        let (status, detail) = interpret(tool, Some(code), output);
        assert_eq!(status, expected, "{tool:?} {code} {output}: {detail}");
    }
    assert_eq!(interpret(Tool::Kani, None, "").0, Error);
}

#[test]
fn a_skipped_check_is_an_error_only_when_it_was_asked_for() {
    let skipped = || {
        vec![PlannedRun {
            check: FUZZING,
            step: Step::Skip("no fuzz target".to_string()),
        }]
    };
    assert!(execute(skipped(), &options(), false).errors.is_empty());

    let only = RunOptions {
        only: vec![FUZZING.to_string()],
        ..options()
    };
    assert_eq!(
        execute(skipped(), &only, false).errors,
        ["fuzzing: no fuzz target"]
    );

    let config: AssuranceConfig = toml::from_str("fuzzing = [\"parse\"]").unwrap();
    let required = RunOptions {
        required: required_checks(&config),
        ..options()
    };
    assert_eq!(execute(skipped(), &required, false).errors.len(), 1);
}

#[test]
fn a_failed_proof_is_named() {
    let output = "Manual Harness Summary:\nVerification failed for - p::bad\nComplete - 2 successfully verified harnesses, 1 failures, 3 total.\n";
    let (_, detail) = interpret(Tool::Kani, Some(1), output);
    assert!(detail.ends_with("failed: p::bad"), "{detail}");
}
