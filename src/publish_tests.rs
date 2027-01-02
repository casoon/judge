use super::*;
use crate::test_util::TempDir;

const COMPLETE: &str = r#"[package]
name = "demo-crate"
version = "0.3.0"
edition = "2021"
description = "A demo"
license = "MIT"
repository = "https://example.com/demo"
rust-version = "1.80"
keywords = ["one", "two", "three", "four", "five"]
categories = ["command-line-utilities"]
[lib]
path = "src/lib.rs"
[[bench]]
name = "speed"
path = "benches/speed.rs"
"#;
const README: &str =
    "# demo\n```toml\n[dependencies]\ndemo-crate = \"0.3\"\n```\n```rust\ndemo_crate::f();\n```\n";
const LIB: &str = "#[doc = include_str!(\"../README.md\")]\npub struct Readme;\n";

fn report(dir: &TempDir, manifest: &str, files: &[(&str, &str)]) -> PublishReport {
    let all = [
        ("Cargo.toml", manifest),
        ("benches/speed.rs", "fn main() {}\n"),
    ];
    for (path, text) in all.iter().chain(files) {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();
    analyze(&workspace, &[]).unwrap()
}

fn status(report: &PublishReport, id: &str) -> PublishStatus {
    find(report, id).status
}

fn find<'a>(report: &'a PublishReport, id: &str) -> &'a PublishCheck {
    report.crates[0]
        .checks
        .iter()
        .find(|check| check.id == id)
        .unwrap()
}

#[test]
fn a_complete_crate_passes_every_check() {
    let dir = TempDir::new("publish-complete");
    let report = report(
        &dir,
        COMPLETE,
        &[
            ("src/lib.rs", LIB),
            ("README.md", README),
            ("LICENSE", "MIT"),
        ],
    );

    assert_eq!(report.analysis_errors, Vec::<String>::new());
    for check in &report.crates[0].checks {
        assert_eq!(check.status, PublishStatus::Ok, "{check:?}");
    }
    assert!(!report.is_blocked());
}

#[test]
fn what_the_registry_refuses_blocks() {
    let dir = TempDir::new("publish-blocked");
    let manifest = COMPLETE
        .replace("description = \"A demo\"\n", "")
        .replace("\"five\"", "\"five\", \"two words\"");
    let report = report(&dir, &manifest, &[("src/lib.rs", "")]);

    let accepted = find(&report, "accepted");
    assert_eq!(accepted.status, PublishStatus::Blocked);
    for part in ["no description", "6 keywords", "two words"] {
        assert!(accepted.detail.contains(part), "{}", accepted.detail);
    }
    assert!(report.is_blocked());
}

/// cargo strips the path of a dev-dependency, so only the other one counts.
#[test]
fn a_path_dependency_needs_a_version_and_a_published_crate() {
    let dir = TempDir::new("publish-path-deps");
    let member = |name: &str, extra: &str| {
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n{extra}")
    };
    let manifest = format!(
        "{COMPLETE}[dependencies]\nopen = {{ path = \"open\" }}\nclosed = {{ path = \"closed\", version = \"0.1\" }}\n[dev-dependencies]\nhelper = {{ path = \"helper\" }}\n[workspace]\nmembers = [\"open\", \"closed\", \"helper\"]\n"
    );
    let report = report(
        &dir,
        &manifest,
        &[
            ("src/lib.rs", ""),
            ("open/Cargo.toml", &member("open", "")),
            ("open/src/lib.rs", ""),
            ("closed/Cargo.toml", &member("closed", "publish = false\n")),
            ("closed/src/lib.rs", ""),
            ("helper/Cargo.toml", &member("helper", "publish = false\n")),
            ("helper/src/lib.rs", ""),
        ],
    );

    let detail = &find(&report, "accepted").detail;
    assert!(
        detail.contains("path dependency open has no version"),
        "{detail}"
    );
    assert!(detail.contains("depends on closed"), "{detail}");
    assert!(!detail.contains("helper"), "{detail}");
    assert_eq!(report.not_published, ["closed", "helper"]);
}

#[test]
fn an_unknown_category_and_unused_keywords_are_a_gap() {
    let dir = TempDir::new("publish-category");
    let manifest = COMPLETE
        .replace("command-line-utilities", "cli-tools")
        .replace(", \"five\"", "");
    let report = report(&dir, &manifest, &[("src/lib.rs", "")]);

    let metadata = find(&report, "metadata");
    assert_eq!(metadata.status, PublishStatus::Gap);
    assert!(metadata.detail.contains("no category \"cli-tools\""));
    assert!(metadata.detail.contains("1 of 5 keywords unused"));
    assert!(
        CATEGORIES
            .lines()
            .any(|slug| slug == "parsing" || slug == "parser-implementations")
    );
}

#[test]
fn a_readme_with_an_old_version_is_a_gap() {
    let dir = TempDir::new("publish-readme");
    let old = README.replace("\"0.3\"", "{ version = \"0.2\", features = [\"x\"] }");
    let report = report(&dir, COMPLETE, &[("src/lib.rs", ""), ("README.md", &old)]);

    let detail = &find(&report, "readme").detail;
    assert!(detail.contains("demo-crate = \"0.2\""), "{detail}");
    assert!(detail.contains("examples are not compiled"), "{detail}");
    assert_eq!(status(&report, "license-file"), PublishStatus::Gap);
}

/// The page of a program shows how to call it, not Rust code.
#[test]
fn a_program_needs_no_rust_example_and_no_benchmark() {
    let dir = TempDir::new("publish-program");
    let manifest = COMPLETE.split("[[bench]]").next().unwrap();
    let report = report(
        &dir,
        manifest,
        &[
            ("src/lib.rs", ""),
            ("src/main.rs", "fn main() {}"),
            ("README.md", "# demo"),
        ],
    );

    assert_eq!(status(&report, "readme"), PublishStatus::Ok);
    assert!(
        report.crates[0]
            .checks
            .iter()
            .all(|check| check.id != "benchmarks")
    );
}

#[test]
fn features_docs_rs_does_not_build_are_named() {
    let dir = TempDir::new("publish-docs-rs");
    let manifest = format!("{COMPLETE}[features]\ndefault = [\"std\"]\nstd = []\nserde = []\n");
    let without = report(&dir, &manifest, &[("src/lib.rs", "")]);
    let detail = &find(&without, "docs-rs").detail;
    assert!(
        detail.contains("serde") && !detail.contains("std"),
        "{detail}"
    );

    let dir = TempDir::new("publish-docs-rs-set");
    let manifest = format!("{manifest}[package.metadata.docs.rs]\nall-features = true\n");
    let with = report(&dir, &manifest, &[("src/lib.rs", "")]);
    assert_eq!(status(&with, "docs-rs"), PublishStatus::Ok);
}

#[test]
fn large_test_data_in_the_archive_is_a_gap() {
    let dir = TempDir::new("publish-content");
    let corpus = "x".repeat(600 * 1024);
    let report = report(
        &dir,
        COMPLETE,
        &[("src/lib.rs", ""), ("tests/corpus/big.txt", &corpus)],
    );

    let content = find(&report, "package-content");
    assert_eq!(content.status, PublishStatus::Gap);
    assert!(
        content.detail.contains("600 KiB of it"),
        "{}",
        content.detail
    );
    let package = report.crates[0].package.as_ref().unwrap();
    assert_eq!(package.largest[0].path, "tests/corpus/big.txt");
}

/// The kinds of leads in a source snippet (including intra-file mutual recursion).
fn leads(source: &str) -> Vec<LeadKind> {
    let file = syn::parse_file(source).unwrap();
    let exported = exported_impl_lines(&file);
    let mut found = Vec::new();
    let mut seen_recursion = std::collections::BTreeSet::new();
    let mut call_nodes = Vec::new();
    walk_functions(&file, |site| {
        let line = site.ident_span.start().line;
        let is_exported =
            is_foreign_boundary(&site) || exported.iter().any(|lines| lines.contains(&line));
        let (kinds, node) = function_leads(&site, is_exported);
        if kinds.contains_key(&LeadKind::Recursion) {
            seen_recursion.insert(node.qualified_name.clone());
        }
        call_nodes.push(node);
        found.extend(kinds.into_keys());
    });
    for (item, _) in mutual_recursion_leads(&call_nodes) {
        if !seen_recursion.contains(&item) {
            found.push(LeadKind::Recursion);
        }
    }
    let seen_boundary: std::collections::BTreeSet<_> = call_nodes
        .iter()
        .filter(|node| node.is_exported && node.first_panic.is_some())
        .map(|node| node.qualified_name.as_str())
        .collect();
    for (item, _) in transitive_boundary_panic_leads(&call_nodes) {
        if !seen_boundary.contains(item.as_str()) {
            found.push(LeadKind::BoundaryPanic);
        }
    }
    found
}

/// The three panics in BarrierLab had this form.
#[test]
fn text_cut_at_the_length_of_another_text() {
    let cut = "fn f(name: &str, prefix: &str) -> bool { name.len() >= prefix.len() && name[..prefix.len()].eq_ignore_ascii_case(prefix) }";
    let in_closure = "fn f(id: Option<&str>) { let Some(id) = id else { return }; let g = |p: &str| id.len() >= p.len() && id[..p.len()].eq_ignore_ascii_case(p); }";
    assert_eq!(leads(cut), [LeadKind::StrSlice]);
    assert_eq!(leads(in_closure), [LeadKind::StrSlice]);

    for harmless in [
        "fn f(name: &str, p: &str) -> &str { if name.starts_with(p) { &name[p.len()..] } else { name } }",
        "fn f(name: &str, p: &str) -> bool { name.get(..p.len()).is_some_and(|h| h == p) }",
        "fn f(name: &str, p: &str) -> Option<&str> { let h = name.get(..p.len())?; (h == p).then(|| &name[p.len()..]) }",
        "fn f(a: &[u8], b: &[u8]) -> bool { a[..b.len()] == *b }",
    ] {
        assert_eq!(leads(harmless), [], "{harmless}");
    }
}

/// Panicked in BarrierLab on `display:“none”` although the length was checked.
#[test]
fn text_cut_from_its_end() {
    for cut in [
        "fn f(v: &str) -> bool { v.len() >= 9 && v[v.len() - 9..].eq_ignore_ascii_case(\"important\") }",
        "fn f(d: &Decl) -> bool { let v = d.value.trim(); v.len() >= 9 && v[..v.len() - 9].is_empty() }",
    ] {
        assert_eq!(leads(cut), [LeadKind::StrSlice], "{cut}");
    }
    for harmless in [
        "fn f(v: &str) -> &str { if v.ends_with(\"px\") { &v[..v.len() - 2] } else { v } }",
        "fn f(v: &str) -> Option<&str> { v.get(v.len() - 9..) }",
        "fn f(v: &[u8]) -> &[u8] { &v[v.len() - 9..] }",
    ] {
        assert_eq!(leads(harmless), [], "{harmless}");
    }
}

/// Returned the wrong name for the second `<name path>` of a Schematron message.
#[test]
fn an_address_as_a_key() {
    assert_eq!(
        leads("fn f(s: &str) -> (usize, usize) { (s.as_ptr() as usize, s.len()) }"),
        [LeadKind::AddressKey]
    );
    assert_eq!(leads("fn f(s: &str) -> (&str, usize) { (s, s.len()) }"), []);
}

#[test]
fn a_limit_that_ends_the_work_without_a_word() {
    for silent in [
        "fn f(n: usize) -> Vec<u8> { if n > MAX_CELLS { return Vec::new(); } g(n) }",
        "fn f(n: usize) -> Result<Vec<u8>, E> { if n > MAX_CELLS * 4 { return Ok(vec![]); } g(n) }",
        "fn f(&mut self) { if self.refs >= REF_BUDGET { return; } self.g(); }",
    ] {
        assert_eq!(leads(silent), [LeadKind::SilentLimit], "{silent}");
    }
    for harmless in [
        "fn f(n: usize) -> Result<Vec<u8>, E> { if n > MAX_CELLS { return Err(E::TooLarge); } g(n) }",
        "fn f(n: usize) -> Vec<u8> { if n == 0 { return Vec::new(); } g(n) }",
        "fn f(&mut self) { if self.refs >= REF_BUDGET { self.truncated = true; return; } self.g(); }",
    ] {
        assert_eq!(leads(harmless), [], "{harmless}");
    }
}

#[test]
fn a_let_chain_needs_rust_1_88() {
    let lib = |body: &str| format!("{LIB}pub fn f(a: Option<u8>, b: bool) {{ {body} }}\n");
    let chain = lib("if let Some(_) = a && b {}");
    let edition = COMPLETE.replace("2021", "2024");
    let run = |manifest: &str, lib: &str| {
        let dir = TempDir::new("publish-let-chain");
        report(
            &dir,
            manifest,
            &[("README.md", README), ("src/lib.rs", lib)],
        )
    };

    let old = edition.replace("1.80", "1.85");
    let found = run(&old, &chain);
    let msrv = find(&found, "msrv");
    assert_eq!(msrv.status, PublishStatus::Gap);
    assert!(msrv.detail.contains("src/lib.rs:"), "{}", msrv.detail);

    for (manifest, lib) in [
        (edition.replace("1.80", "1.88"), chain),
        (old, lib("if let Some(_) = a { if b {} }")),
    ] {
        let found = run(&manifest, &lib);
        assert!(
            found.crates[0]
                .checks
                .iter()
                .all(|check| check.id != "msrv")
        );
    }
}

#[test]
fn recursion_counts_only_without_a_visible_limit() {
    assert_eq!(
        leads("fn walk(n: &Node) { for c in &n.children { walk(c); } }"),
        [LeadKind::Recursion]
    );
    assert_eq!(
        leads("impl P { fn expr(&mut self) { self.expr(); } }"),
        [LeadKind::Recursion]
    );
    assert_eq!(
        leads("fn a() { b(); }\nfn b() { a(); }"),
        [LeadKind::Recursion, LeadKind::Recursion]
    );
    for harmless in [
        "fn walk(n: &Node, depth: u32) { if depth < 9 { walk(n, depth + 1); } }",
        "fn a(depth: u32) { if depth < 9 { b(depth + 1); } }\nfn b(depth: u32) { a(depth); }",
        // Delegation to another value or type of the same method name.
        "impl P { fn expr(&self) { self.inner.expr(); } }",
        "impl P { fn new() { Q::new(); } }",
        "impl P { fn trim(&self) { trim(self.0); } }",
    ] {
        assert_eq!(leads(harmless), [], "{harmless}");
    }
}

#[test]
fn floats_from_text_need_a_finite_check() {
    for open in [
        "fn f(s: &str) -> Option<f64> { s.parse::<f64>().ok() }",
        "fn f(s: &str) -> Option<f32> { let x: f32 = s.parse().ok()?; Some(x) }",
        "fn f(s: &str) { f64::from_str(s); }",
        "fn f(s: &str) -> Option<f64> { match s { \"INF\" => None, _ => s.parse().ok() } }",
    ] {
        assert_eq!(leads(open), [LeadKind::FloatParse], "{open}");
    }
    assert_eq!(
        leads("fn f(s: &str) -> Option<f64> { s.parse::<f64>().ok().filter(|x| x.is_finite()) }"),
        []
    );
    assert_eq!(leads("fn f(s: &str) { s.parse::<u64>(); }"), []);
}

#[test]
fn a_placeholder_can_be_the_start_of_another() {
    assert_eq!(
        leads("fn f(t: &str, v: &str) -> String { t.replace(\"$x\", v) }"),
        [LeadKind::PlaceholderReplace]
    );
    assert_eq!(
        leads("fn f(t: &str, k: &str, v: &str) -> String { t.replace(&format!(\"${k}\"), v) }"),
        [LeadKind::PlaceholderReplace]
    );
    assert_eq!(
        leads("fn f(t: &str) -> String { t.replace(\"{{x}}\", \"\") }"),
        []
    );
    assert_eq!(
        leads("fn f(t: &str) -> String { t.replace(\"$\", \"\") }"),
        []
    );
}

#[test]
fn exported_functions_that_can_panic() {
    assert_eq!(
        leads("#[wasm_bindgen] pub fn at(d: &[u8], i: usize) -> u8 { d[i] }"),
        [LeadKind::BoundaryPanic]
    );
    assert_eq!(
        leads("#[wasm_bindgen] impl H { pub fn at(&self, i: usize) -> u8 { self.d[i] } }"),
        [LeadKind::BoundaryPanic]
    );
    assert_eq!(
        leads(
            "#[wasm_bindgen] pub fn entry(d: &[u8]) -> u8 { helper(d) }\nfn helper(d: &[u8]) -> u8 { d[0] }"
        ),
        [LeadKind::BoundaryPanic]
    );
    assert_eq!(leads("pub fn at(d: &[u8], i: usize) -> u8 { d[i] }"), []);
}

#[test]
fn silent_default_and_shift_in_loop_leads() {
    assert_eq!(
        leads("fn f(r: Result<String, ()>) -> String { r.unwrap_or_default() }"),
        [LeadKind::SilentDefault]
    );
    assert_eq!(
        leads("fn f(r: Result<Vec<u8>, ()>) -> Vec<u8> { r.unwrap_or_else(|_| Vec::default()) }"),
        [LeadKind::SilentDefault]
    );
    assert_eq!(
        leads(
            "fn f(count: u16) { let mut n = 0u16; while (1u16 << (n + 1)) <= count { n += 1; } }"
        ),
        [LeadKind::ShiftInLoop]
    );
    assert_eq!(leads("fn f(n: u32) -> u32 { 1u32 << n }"), []);
}

#[test]
fn collected_chars_and_unicode_case() {
    assert_eq!(
        leads("fn f(s: &str) { let c: Vec<char> = s.chars().collect(); }"),
        [LeadKind::CharsCollected]
    );
    assert_eq!(
        leads("fn f(s: &str) { let c = s.to_lowercase().chars().collect::<Vec<_>>(); }"),
        [LeadKind::CharsCollected, LeadKind::UnicodeCase]
    );
    assert_eq!(leads("fn f(s: &str) { s.to_ascii_lowercase(); }"), []);
}
