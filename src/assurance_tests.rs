use super::*;
use crate::test_util::TempDir;

const MANIFEST: &str = "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n";

fn report_for(dir: &TempDir, manifest: &str, files: &[(&str, &str)]) -> AssuranceReport {
    std::fs::write(dir.join("Cargo.toml"), manifest).unwrap();
    for (path, source) in files {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, source).unwrap();
    }
    let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();
    analyze(&workspace)
}

fn library(name: &str, source: &str) -> AssuranceReport {
    let dir = TempDir::new(name);
    report_for(&dir, MANIFEST, &[("src/lib.rs", source)])
}

fn status(report: &AssuranceReport, id: &str) -> CheckStatus {
    report
        .checks
        .iter()
        .find(|check| check.id == id)
        .unwrap_or_else(|| panic!("no check {id}"))
        .status
}

fn technique(source: &str) -> Option<Technique> {
    let report = library("assurance-technique", source);
    assert!(report.candidates.len() <= 1, "{:?}", report.candidates);
    report.candidates.first().map(|found| found.technique)
}

#[test]
fn parameter_types_pick_the_technique() {
    for (source, expected) in [
        ("pub fn f(a: u8, b: u8) -> u8 { a + b }", Technique::Kani),
        (
            "pub fn f(a: [u8; 4], i: usize) -> u8 { a[i] }",
            Technique::Kani,
        ),
        (
            "pub fn f(a: &[u32], i: usize) -> u32 { a[i] }",
            Technique::KaniBounded,
        ),
        (
            "pub fn f(a: &[u8]) -> Option<u8> { Some(a[0]) }",
            Technique::Fuzzing,
        ),
        (
            "pub fn f(a: &str) -> Result<&str, ()> { Ok(&a[1..]) }",
            Technique::Fuzzing,
        ),
        (
            "pub fn f(a: &str) -> usize { a.len() - 1 }",
            Technique::PropertyTest,
        ),
        (
            "pub fn f(p: &std::path::Path) { let _ = std::fs::remove_file(p); }",
            Technique::MutationTesting,
        ),
    ] {
        assert_eq!(technique(source), Some(expected), "{source}");
    }
}

/// Proving a function that builds a `String` ran out of memory in practice,
/// although its parameters are plain integers.
#[test]
fn a_function_that_builds_heap_data_is_not_a_kani_candidate() {
    assert_eq!(
        technique(
            "pub fn f(v: u32, w: usize) -> String { let mut d = Vec::new(); while d.len() < w { d.push((v % 62) as u8); } String::from_utf8(d).unwrap() }"
        ),
        Some(Technique::PropertyTest)
    );
}

#[test]
fn functions_without_a_failing_operation_or_generatable_input_are_not_listed() {
    let report = library(
        "assurance-not-listed",
        "pub struct S(u8);\n\
         impl S { pub fn m(&self, a: u8) -> u8 { self.0 + a } }\n\
         pub fn float(a: f64) -> f64 { a * 2.0 }\n\
         pub fn effect(a: u8) -> u8 { println!(\"x\"); a + 1 }\n\
         pub fn plain(a: u8) -> u8 { a }\n",
    );

    assert!(report.candidates.is_empty(), "{:?}", report.candidates);
    assert_eq!(report.not_listed.needs_constructed_input, 1);
    assert_eq!(report.not_listed.floating_point, 1);
    assert_eq!(report.not_listed.side_effects, 1);
}

#[test]
fn test_code_is_no_candidate() {
    let dir = TempDir::new("assurance-test-code");
    let report = report_for(
        &dir,
        MANIFEST,
        &[
            (
                "src/lib.rs",
                "#[cfg(test)]\nmod helpers;\n#[cfg(test)]\nmod inline { fn f(a: u8) -> u8 { a + 1 } }\n",
            ),
            ("src/helpers.rs", "pub fn g(a: u8) -> u8 { a + 1 }\n"),
            ("tests/it.rs", "fn h(a: u8) -> u8 { a + 1 }\n"),
        ],
    );

    assert!(report.candidates.is_empty(), "{:?}", report.candidates);
}

#[test]
fn a_function_named_in_a_harness_or_property_test_is_marked() {
    let report = library(
        "assurance-named-in",
        "pub fn add(a: u8, b: u8) -> u8 { a + b }\n\
         pub fn sub(a: u8, b: u8) -> u8 { a - b }\n\
         pub fn mul(a: u8, b: u8) -> u8 { a * b }\n\
         #[cfg(kani)] mod proofs { #[kani::proof] fn p() { super::add(1, 2); } }\n\
         proptest! { fn q(a: u8) { sub(a, 0); } }\n",
    );

    let named = |item: &str| {
        let found = report.candidates.iter().find(|found| found.item == item);
        found.unwrap().named_in.iter().copied().collect::<Vec<_>>()
    };
    assert_eq!(named("add"), ["kani harness"]);
    assert_eq!(named("sub"), ["property test"]);
    assert!(named("mul").is_empty());
    assert_eq!(
        report.candidates[0].item, "mul",
        "open candidates come first"
    );
    assert_eq!(status(&report, "model-checking"), CheckStatus::Present);
}

#[test]
fn a_kani_contract_without_a_harness_is_reported() {
    let contract =
        "#[cfg_attr(kani, kani::requires(b <= a))]\npub fn sub(a: u8, b: u8) -> u8 { a - b }\n";
    let open = library("assurance-contract-open", contract);
    let check = open
        .checks
        .iter()
        .find(|check| check.id == "model-checking");
    let check = check.unwrap();
    assert_eq!(check.status, CheckStatus::Partial);
    assert!(check.evidence.contains("src/lib.rs:"), "{}", check.evidence);

    let checked = library(
        "assurance-contract-checked",
        &format!(
            "{contract}#[cfg(kani)] mod proofs {{ #[kani::proof_for_contract(super::sub)] fn p() {{ super::sub(kani::any(), kani::any()); }} }}\n"
        ),
    );
    assert_eq!(status(&checked, "model-checking"), CheckStatus::Present);
}

#[test]
fn a_member_that_does_not_inherit_the_workspace_lints_is_named() {
    let dir = TempDir::new("assurance-lints");
    let member = |name: &str, tail: &str| {
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{tail}")
    };
    let covered = member("covered", "[lints]\nworkspace = true\n");
    let forgotten = member("forgotten", "");
    let report = report_for(
        &dir,
        "[workspace]\nmembers = [\"covered\", \"forgotten\"]\nresolver = \"2\"\n[workspace.lints.rust]\nunsafe_code = \"forbid\"\n",
        &[
            ("covered/Cargo.toml", covered.as_str()),
            ("covered/src/lib.rs", ""),
            ("forgotten/Cargo.toml", forgotten.as_str()),
            ("forgotten/src/lib.rs", ""),
        ],
    );

    for id in ["lint-policy", "unsafe-policy"] {
        let check = report.checks.iter().find(|check| check.id == id).unwrap();
        assert_eq!(check.status, CheckStatus::Partial, "{id}");
        assert!(check.evidence.contains("forgotten"), "{}", check.evidence);
        assert!(!check.evidence.contains("covered"), "{}", check.evidence);
    }
}

#[test]
fn an_unsafe_block_is_not_reported_as_a_missing_forbid() {
    let report = library(
        "assurance-unsafe",
        "pub fn f(p: *const u8) -> u8 { unsafe { *p } }\n",
    );

    assert_eq!(status(&report, "unsafe-policy"), CheckStatus::Present);
}

#[test]
fn configuration_files_turn_the_checks_green() {
    let dir = TempDir::new("assurance-configured");
    let manifest = format!(
        "{MANIFEST}[lints.rust]\nunsafe_code = \"forbid\"\n[profile.release]\noverflow-checks = true\n"
    );
    let report = report_for(
        &dir,
        &manifest,
        &[
            (
                "src/main.rs",
                "fn main() {}\npub fn p(a: &str) -> Option<&str> { Some(&a[1..]) }\n",
            ),
            (
                "rust-toolchain.toml",
                "[toolchain]\nchannel = \"1.100.0\"\n",
            ),
            ("deny.toml", ""),
            (".cargo/mutants.toml", ""),
            (
                "fuzz/Cargo.toml",
                "[package]\nname = \"fuzz\"\nversion = \"0.0.0\"\n[package.metadata]\ncargo-fuzz = true\n[workspace]\n",
            ),
            (
                "fuzz/fuzz_targets/p.rs",
                "fuzz_target!(|d: &str| { let _ = p(d); });\n",
            ),
        ],
    );

    for id in [
        "pinned-toolchain",
        "lint-policy",
        "unsafe-policy",
        "release-overflow-checks",
        "dependency-policy",
        "mutation-testing",
        "fuzzing",
    ] {
        assert_eq!(status(&report, id), CheckStatus::Present, "{id}");
    }
    assert!(report.candidates[0].named_in.contains("fuzz target"));
}

#[test]
fn a_moving_toolchain_channel_is_partial() {
    let dir = TempDir::new("assurance-toolchain");
    let toolchain = "[toolchain]\nchannel = \"stable\"\n";
    let report = report_for(
        &dir,
        MANIFEST,
        &[("src/lib.rs", ""), ("rust-toolchain.toml", toolchain)],
    );

    assert_eq!(status(&report, "pinned-toolchain"), CheckStatus::Partial);
}

#[test]
fn the_harness_is_valid_rust_and_bounds_slices() {
    let report = library(
        "assurance-harness",
        "pub fn at(data: &[u16], index: usize) -> u16 { data[index] }\n\
         pub fn text(a: &str) -> usize { a.len() - 1 }\n",
    );

    let harness = kani_harness(&report, "at").unwrap();
    syn::parse_file(&harness).expect("the harness must parse");
    assert!(harness.contains("let data: [u16; 8] = kani::any();"));
    assert!(harness.contains("#[kani::unwind(9)]"));
    assert!(harness.contains("at(&data[..data_len], index)"));

    let refused = kani_harness(&report, "text").unwrap_err();
    assert!(refused.contains("property test"), "{refused}");
    assert!(kani_harness(&report, "nope").is_err());
}

#[test]
fn requirements_name_what_is_missing() {
    let mut report = library(
        "assurance-require",
        "pub fn add(a: u8, b: u8) -> u8 { a + b }\n\
         pub fn sub(a: u8, b: u8) -> u8 { a - b }\n\
         #[cfg(kani)] mod proofs { #[kani::proof] fn p() { super::add(1, 2); } }\n",
    );
    let config: AssuranceConfig = toml::from_str(
        "checks = [\"model-checking\", \"dependency-policy\"]\nkani = [\"crate::add\", \"sub\"]\nfuzzing = [\"add\"]\n",
    )
    .unwrap();

    report.require(&config).unwrap();
    let met: Vec<(&str, bool)> = report
        .requirements
        .iter()
        .map(|item| (item.requirement.as_str(), item.met))
        .collect();
    assert_eq!(
        met,
        [
            ("check model-checking", true),
            ("check dependency-policy", false),
            ("kani harness for crate::add", true),
            ("kani harness for sub", false),
            ("fuzz target for add", false),
        ]
    );
}

#[test]
fn an_unknown_check_or_key_in_the_assurance_table_is_an_error() {
    let mut report = library("assurance-require-unknown", "");
    let config: AssuranceConfig = toml::from_str("checks = [\"kani\"]").unwrap();
    assert!(
        report
            .require(&config)
            .unwrap_err()
            .contains("model-checking")
    );
    assert!(toml::from_str::<AssuranceConfig>("proofs = []").is_err());
}

/// From a font subsetter: the table was shorter than its header claimed, and
/// the `f32` parameter had kept the function off the list.
#[test]
fn a_float_parameter_does_not_hide_a_function_that_reads_a_slice() {
    assert_eq!(
        technique(
            "pub fn f(raw: &[u8], n: u16, upem: f32) -> f32 { f32::from(raw[usize::from(n) * 4]) / upem }"
        ),
        Some(Technique::PropertyTest)
    );
}

#[test]
fn conversion_bounds_on_bytes_and_text_count_as_input() {
    for bound in ["AsRef<[u8]>", "Into<std::sync::Arc<[u8]>>", "AsRef<str>"] {
        assert_eq!(
            technique(&format!(
                "pub fn load(data: impl {bound}) -> Option<usize> {{ size(data).checked_sub(1).map(|n| n * 2) }}"
            )),
            Some(Technique::Fuzzing),
            "{bound}"
        );
    }
}

#[test]
fn a_costly_proof_is_offered_with_a_warning() {
    let report = library(
        "assurance-costly-harness",
        "pub fn parts(raw: &[u8]) -> Vec<u8> { let mut out = Vec::new(); out.push(raw[0]); out }\n",
    );

    let harness = kani_harness(&report, "parts").unwrap();
    assert!(harness.starts_with("// Kani may run out of memory"));
    syn::parse_file(&harness).expect("the harness must parse");
}

#[test]
fn declaring_a_cfg_is_not_a_lint_policy() {
    let dir = TempDir::new("assurance-cfg-lint");
    let manifest = format!(
        "{MANIFEST}[lints.rust]\nunexpected_cfgs = {{ level = \"warn\", check-cfg = ['cfg(kani)'] }}\n"
    );
    let report = report_for(&dir, &manifest, &[("src/lib.rs", "")]);

    assert_eq!(status(&report, "lint-policy"), CheckStatus::Missing);
}

/// Cargo lists the root once per crate type.
#[test]
fn a_root_with_two_crate_types_counts_once() {
    let dir = TempDir::new("assurance-crate-types");
    let manifest = format!("{MANIFEST}[lib]\ncrate-type = [\"cdylib\", \"rlib\"]\n");
    let report = report_for(
        &dir,
        &manifest,
        &[("src/lib.rs", "#![forbid(unsafe_code)]\n")],
    );

    assert_eq!(status(&report, "unsafe-policy"), CheckStatus::Present);
}

#[test]
fn unsafe_code_in_an_example_is_not_blamed_on_the_library() {
    let dir = TempDir::new("assurance-unsafe-example");
    let report = report_for(
        &dir,
        MANIFEST,
        &[
            ("src/lib.rs", ""),
            (
                "examples/e.rs",
                "fn main() { unsafe { std::hint::unreachable_unchecked() } }\n",
            ),
        ],
    );

    let check = report
        .checks
        .iter()
        .find(|check| check.id == "unsafe-policy")
        .unwrap();
    assert_eq!(check.status, CheckStatus::Missing);
    assert!(
        check
            .next_step
            .as_deref()
            .unwrap()
            .contains("#![forbid(unsafe_code)]")
    );
}

#[test]
fn deny_unsafe_code_is_partial_instead_of_present() {
    let dir = TempDir::new("assurance-deny-attr");
    let report = report_for(&dir, MANIFEST, &[("src/lib.rs", "#![deny(unsafe_code)]\n")]);
    let check = report
        .checks
        .iter()
        .find(|check| check.id == "unsafe-policy")
        .unwrap();
    assert_eq!(check.status, CheckStatus::Partial);
    assert!(check.evidence.contains("deny"), "{}", check.evidence);

    let dir = TempDir::new("assurance-deny-lint-table");
    let manifest = format!("{MANIFEST}[lints.rust]\nunsafe_code = \"deny\"\n");
    let report = report_for(&dir, &manifest, &[("src/lib.rs", "")]);
    assert_eq!(status(&report, "unsafe-policy"), CheckStatus::Partial);
}

#[test]
fn scalar_struct_self_and_options_become_kani_candidates() {
    let dir = TempDir::new("assurance-scalar-struct");
    let source = r#"
pub struct Date { year: i32, month: u8, day: u8 }
impl Date {
    pub fn days(&self) -> i64 { self.year as i64 * 365 + self.month as i64 * 30 + self.day as i64 }
}
pub struct Options { max_age: Option<std::time::Duration>, dry_run: bool }
pub fn decide_coarse(opts: Options, count: u32) -> bool {
    opts.dry_run || count + 1 > 0
}
"#;
    let report = report_for(&dir, MANIFEST, &[("src/lib.rs", source)]);
    let items: Vec<&str> = report
        .candidates
        .iter()
        .filter(|candidate| candidate.technique == Technique::Kani)
        .map(|candidate| candidate.item.as_str())
        .collect();
    assert!(
        items.iter().any(|item| item.ends_with("Date::days")),
        "{items:?}"
    );
    assert!(
        items.iter().any(|item| item.ends_with("decide_coarse")),
        "{items:?}"
    );
}
