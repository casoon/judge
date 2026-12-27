//! Raw-source-text scanning for the three `G3` rules (see todo.md §3.G G3)
//! that `syn` cannot see: `conversational-artifact`, `restating-comment`,
//! `step-comment-inflation`. `syn` discards regular `//`/`/* */` comments
//! entirely during parsing — only `///`/`//!` doc comments survive, desugared
//! into `#[doc = "..."]` attributes — so there is no AST node a `Visit`
//! implementation could hook into for a plain comment. This module instead
//! runs a small literal-aware scanner over the original source text,
//! independent of `syn::parse_file`, and is invoked once per file from
//! [`crate::rules::slop::analyze_file`] alongside the `syn`-based [`crate::rules::slop`]
//! checks.
//!
//! Accepted limitation: consecutive `//` lines are never joined into one
//! logical comment block — each line is scanned independently.

use std::path::Path;

use crate::finding::{Finding, Location, Origin, Severity};
use crate::rules::slop::ItemSpan;

/// One `//`/`///`/`//!` or `/* */`/`/** */`/`/*! */` comment, as found by
/// [`extract_comments`]. `pub(crate)`: also read by [`crate::rules::security`]'s
/// `unsafe-surface` detector, which needs the same raw-source-text comment
/// spans to find a `// SAFETY:` comment adjacent to an `unsafe { .. }` block
/// — `syn` discards plain comments just as it does here, so that detector
/// reuses this scanner rather than duplicating it.
pub(crate) struct CommentSpan {
    pub(crate) start_line: usize,
    pub(crate) end_line: usize,
    pub(crate) text: String,
    pub(crate) is_doc: bool,
}

/// Byte offset just past the string, raw string or char literal starting at
/// `start`, or `None` if no literal starts there. A lifetime (`'a`) and a raw
/// identifier (`r#fn`) are not literals.
fn literal_end(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let end_of_input = source.len();
    match bytes[start] {
        b'"' => {
            let mut i = start + 1;
            while i < bytes.len() && bytes[i] != b'"' {
                i += if bytes[i] == b'\\' { 2 } else { 1 };
            }
            Some((i + 1).min(end_of_input))
        }
        b'\'' => {
            let mut chars = source[start + 1..].char_indices();
            let (_, first) = chars.next()?;
            if first == '\\' {
                chars.next();
                let (closing, _) = chars.find(|(_, c)| *c == '\'')?;
                return Some(start + 1 + closing + 1);
            }
            let (next, c) = chars.next()?;
            (c == '\'').then_some(start + 1 + next + 1)
        }
        b'r' => {
            // `r` may follow a `b`/`c` prefix, but not end an identifier.
            let word_start = source[..start]
                .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
                .map_or(0, |i| {
                    i + source[i..].chars().next().map_or(1, char::len_utf8)
                });
            if !matches!(&source[word_start..start], "" | "b" | "c") {
                return None;
            }
            let hashes = bytes[start + 1..]
                .iter()
                .take_while(|b| **b == b'#')
                .count();
            let body = start + 1 + hashes + 1;
            if bytes.get(body - 1) != Some(&b'"') {
                return None;
            }
            let closing = format!("\"{}", "#".repeat(hashes));
            Some(
                source[body..]
                    .find(&closing)
                    .map_or(end_of_input, |i| body + i + closing.len()),
            )
        }
        _ => None,
    }
}

/// Byte offset just past the block comment starting at `start`; block
/// comments nest. `None` if it is never closed.
fn block_comment_end(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut i = start;
    while i + 1 < bytes.len() {
        match &bytes[i..i + 2] {
            b"/*" => {
                depth += 1;
                i += 2;
            }
            b"*/" => {
                depth -= 1;
                i += 2;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => i += 1,
        }
    }
    None
}

/// Single left-to-right pass over `source` that skips string, raw string and
/// char literals, including multi-line ones, and returns every comment. A
/// `/* ... */` spanning several lines is one [`CommentSpan`]; every `//` line
/// is its own. `pub(crate)`: see [`CommentSpan`].
pub(crate) fn extract_comments(source: &str) -> Vec<CommentSpan> {
    let bytes = source.as_bytes();
    let mut spans = Vec::new();
    let mut line = 1;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(end) = literal_end(source, i) {
            line += source[i..end].matches('\n').count();
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"//") {
            let end = source[i..].find('\n').map_or(source.len(), |len| i + len);
            let marker = &source[i..end];
            spans.push(CommentSpan {
                start_line: line,
                end_line: line,
                text: marker[2..].trim().to_string(),
                is_doc: (marker.starts_with("///") && !marker.starts_with("////"))
                    || marker.starts_with("//!"),
            });
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            let Some(end) = block_comment_end(source, i) else {
                break;
            };
            let marker = &source[i..end];
            let start_line = line;
            line += marker.matches('\n').count();
            spans.push(CommentSpan {
                start_line,
                end_line: line,
                text: marker[2..marker.len() - 2]
                    .lines()
                    .map(str::trim)
                    .filter(|text| !text.is_empty())
                    .collect::<Vec<_>>()
                    .join(" "),
                is_doc: marker.starts_with("/**") || marker.starts_with("/*!"),
            });
            i = end;
            continue;
        }
        if bytes[i] == b'\n' {
            line += 1;
        }
        i += 1;
    }
    spans
}

/// Whether a comment containing `SAFETY:` is adjacent to an unsafe block
/// starting at `unsafe_start_line`: in the comment that ends on the line
/// directly above it (a run of `//` lines counts as one comment, so the
/// marker may sit on its first line), on the same line, or on the first line
/// inside the block. Shared by `unsafe-surface` and the unsafe-containment
/// heuristic of [`crate::rules::principle`].
pub(crate) fn has_adjacent_safety_comment(
    comments: &[CommentSpan],
    unsafe_start_line: usize,
) -> bool {
    let has_marker = |comment: &CommentSpan| comment.text.contains("SAFETY:");
    if comments.iter().any(|comment| {
        has_marker(comment)
            && (comment.start_line == unsafe_start_line
                || comment.start_line == unsafe_start_line + 1)
    }) {
        return true;
    }
    let mut line_above = unsafe_start_line - 1;
    while let Some(comment) = comments
        .iter()
        .find(|comment| comment.end_line == line_above)
    {
        if has_marker(comment) {
            return true;
        }
        line_above = comment.start_line - 1;
    }
    false
}

/// Returns the innermost item (smallest line span) among `item_spans` whose
/// range contains `line`, or `file`'s path if none contains it.
fn nearest_item_path(item_spans: &[ItemSpan], line: usize, file: &Path) -> String {
    item_spans
        .iter()
        .filter(|span| span.start_line <= line && line <= span.end_line)
        .min_by_key(|span| span.end_line - span.start_line)
        .map(|span| span.item_path.clone())
        .unwrap_or_else(|| file.display().to_string())
}

/// Builds a `Finding` for a raw-text match. There's no `proc_macro2::Span`
/// available here (these findings come from a plain line scan, not `syn`),
/// so the column is hardcoded to `1` — a known simplification, since these
/// are line-based, not token-based, findings.
fn build_finding(
    rule: &'static str,
    line: usize,
    file: &Path,
    item_spans: &[ItemSpan],
    severity: Severity,
    evidence: Option<serde_json::Value>,
) -> Finding {
    let rule = crate::finding::RuleId::from(rule);
    let evidence_class = crate::finding::evidence_class_for_rule(&rule);
    Finding::new(
        format!("{rule}:{}:{line}:1", file.display()),
        rule,
        severity,
        Location {
            file: file.to_path_buf(),
            line: crate::finding::OneBasedLine::new(line)
                .expect("text-scan line numbers are 1-based"),
            item_path: nearest_item_path(item_spans, line, file),
        },
        evidence_class,
        Origin::Code,
        evidence,
    )
}

/// Lowercases `text` and splits it on non-alphanumeric boundaries (naturally
/// splits `snake_case` on `_`, since `_` isn't alphanumeric). Kept local —
/// `crate::rules::slop` has its own copy for `doc-restates-signature`, not shared,
/// since it's a three-line helper and the two modules otherwise have no
/// reason to depend on each other.
fn tokenize(text: &str) -> Vec<String> {
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_string)
        .collect()
}

/// Runs the three raw-text `G3` matchers over every comment in `source` and
/// returns their combined findings.
pub(crate) fn scan_comments(source: &str, item_spans: &[ItemSpan], file: &Path) -> Vec<Finding> {
    let comments = extract_comments(source);
    let source_lines: Vec<&str> = source.lines().collect();

    let mut findings = Vec::new();
    findings.extend(conversational_artifact_findings(
        &comments, item_spans, file,
    ));
    findings.extend(step_comment_inflation_findings(
        &comments,
        &source_lines,
        item_spans,
        file,
    ));
    findings.extend(restating_comment_findings(
        &comments,
        &source_lines,
        item_spans,
        file,
    ));
    findings
}

/// Near-certain AI-assistant framing leaking into a comment (see todo.md
/// §3.G `conversational-artifact`). Fires regardless of where in the comment
/// the phrase appears.
pub(crate) const CONVERSATIONAL_TIER1: &[&str] = &[
    "as an ai",
    "as an ai language model",
    "as a language model",
    "i'm an ai",
    "i cannot browse the internet",
];

/// Plausible but weaker prose habits (see todo.md §3.G
/// `conversational-artifact`). Only counted if the phrase starts within the
/// first 8 whitespace-separated words of the comment — mitigates legitimate
/// mid-sentence technical usage (e.g. "here is" showing up deep in an
/// otherwise unremarkable explanation).
pub(crate) const CONVERSATIONAL_TIER2: &[&str] = &[
    "note that this is a simplified",
    "in a real implementation",
    "in a production implementation",
    "for the purposes of this example",
];

/// Tier-2 phrases that only count when they open the comment (word index
/// 0): "Here is the updated function" is assistant framing, but mid-sentence
/// "here" is an ordinary adverb ("a send failure here is expected"), which
/// the 8-word window of [`CONVERSATIONAL_TIER2`] misread as leakage (GitHub
/// issue #42).
pub(crate) const CONVERSATIONAL_TIER2_OPENERS: &[&str] = &["here is", "here's"];

/// The whitespace-separated word index at which `pos` (a byte offset into
/// `text`) falls — i.e. how many whole words precede it.
fn word_index_at(text: &str, pos: usize) -> usize {
    text[..pos].split_whitespace().count()
}

/// Whether a quote character (`"` or `` ` ``) sits within a couple of
/// characters of the phrase boundary on the side `chars` walks toward,
/// skipping over intervening non-alphanumeric punctuation (e.g. the `(` in
/// `("as an AI")`) — used by [`phrase_at_word_boundary`] to recognize a
/// trigger phrase that is itself the *subject* of a quoting comment (like
/// this rule's own `exclusions` text in `rule_registry.rs`, which quotes
/// `"as an AI"` to explain the rule rather than uttering it as a
/// disclaimer) rather than a live disclaimer. Bails out as soon as it hits
/// an alphanumeric character, since that means no quote mark is adjacent.
fn quote_char_nearby(mut chars: impl Iterator<Item = char>) -> bool {
    for _ in 0..3 {
        match chars.next() {
            Some(c) if c == '"' || c == '`' => return true,
            Some(c) if c.is_alphanumeric() => return false,
            Some(_) => continue,
            None => return false,
        }
    }
    false
}

/// The byte offset of the first occurrence of `phrase` in `haystack` that is
/// bounded by non-alphanumeric characters (or the string's own start/end) on
/// both sides — a plain substring search would also match `"here is"`/
/// `"here's"` inside the common words `"there is"`/`"there's"`/`"where is"`
/// (see `conversational-artifact`, todo.md §3.G G3) — and that is not
/// quoted meta-discussion of the phrase itself (see [`quote_char_nearby`]):
/// a comment that quotes `"as an AI"` to explain why the rule exists is not
/// itself an AI disclaimer, so a match immediately enclosed by matching
/// quote marks on both sides is skipped in favor of the next candidate.
fn phrase_at_word_boundary(haystack: &str, phrase: &str) -> Option<usize> {
    let mut start = 0;
    while let Some(offset) = haystack[start..].find(phrase) {
        let match_start = start + offset;
        let match_end = match_start + phrase.len();
        let before_ok = !haystack[..match_start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric());
        let after_ok = !haystack[match_end..]
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric());
        let quoted = quote_char_nearby(haystack[..match_start].chars().rev())
            && quote_char_nearby(haystack[match_end..].chars());
        if before_ok && after_ok && !quoted {
            return Some(match_start);
        }
        start = match_start + 1;
        if start >= haystack.len() {
            break;
        }
    }
    None
}

/// `conversational-artifact` (see todo.md §3.G): AI-assistant phrase leakage
/// into a plain comment. Only non-doc [`CommentSpan`]s are checked —
/// legitimate stub-limitation prose like "in a real implementation you would
/// also handle X" is common and appropriate in a `///` doc comment
/// explaining a stub, and excluding doc comments entirely sidesteps that
/// false-positive class. A phrase quoted in the comment (see
/// [`quote_char_nearby`]) to meta-discuss the rule itself — rather than
/// utter it as a disclaimer — is also excluded, which is why this rule does
/// not self-trigger on its own `exclusions` text in `rule_registry.rs`. For
/// a multi-line run of consecutive `//` comments, each line is scanned
/// independently — they are deliberately not joined into one logical block
/// (v1 scope-narrowing).
fn conversational_artifact_findings(
    comments: &[CommentSpan],
    item_spans: &[ItemSpan],
    file: &Path,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for comment in comments {
        if comment.is_doc {
            continue;
        }
        let lower = comment.text.to_lowercase();

        if CONVERSATIONAL_TIER1
            .iter()
            .any(|phrase| phrase_at_word_boundary(&lower, phrase).is_some())
        {
            findings.push(build_finding(
                crate::rules::slop::CONVERSATIONAL_ARTIFACT_RULE,
                comment.start_line,
                file,
                item_spans,
                Severity::Warn,
                None,
            ));
            continue;
        }

        let hit = CONVERSATIONAL_TIER2.iter().any(|phrase| {
            phrase_at_word_boundary(&lower, phrase)
                .is_some_and(|pos| word_index_at(&lower, pos) < 8)
        }) || CONVERSATIONAL_TIER2_OPENERS.iter().any(|phrase| {
            phrase_at_word_boundary(&lower, phrase)
                .is_some_and(|pos| word_index_at(&lower, pos) == 0)
        });
        if hit {
            findings.push(build_finding(
                crate::rules::slop::CONVERSATIONAL_ARTIFACT_RULE,
                comment.start_line,
                file,
                item_spans,
                Severity::Info,
                None,
            ));
        }
    }
    findings
}

/// Whether `text`, trimmed, starts with the literal `Step\s*\d+` shape,
/// case-insensitive (`"Step 1:"`, `"Step1"`, `"STEP 2 -"`) — and if so, the
/// step number. Deliberately narrow: bare `1)`/`1.` numbering is not
/// recognized (too generic — would false-positive on legitimate ordered
/// documentation).
fn step_number(text: &str) -> Option<u32> {
    let trimmed = text.trim_start();
    // `get(..4)` instead of `[..4]`: byte 4 may fall inside a multi-byte
    // character (e.g. a comment starting `v1 — …`), which would panic.
    let prefix = trimmed.get(..4)?;
    if !prefix.eq_ignore_ascii_case("step") {
        return None;
    }
    let rest = trimmed[4..].trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse().ok()
}

/// One `// Step N: ...`-shaped comment, as classified by [`step_number`].
struct StepComment {
    number: u32,
    start_line: usize,
    item_path: String,
}

/// Count of non-blank source lines strictly between `from_line` and
/// `to_line` (both 1-indexed, exclusive on both ends).
fn non_blank_lines_between(source_lines: &[&str], from_line: usize, to_line: usize) -> usize {
    if to_line <= from_line + 1 {
        return 0;
    }
    source_lines[from_line..to_line - 1]
        .iter()
        .filter(|line| !line.trim().is_empty())
        .count()
}

/// `step-comment-inflation` (see todo.md §3.G): a `// Step N:` comment chain
/// of three or more, grouped by enclosing item. Only non-doc
/// [`CommentSpan`]s are checked. A run continues as long as the step number
/// increases by exactly 1, the enclosing item stays the same, and at most 2
/// non-blank lines separate consecutive steps; a chain of 1-2 is normal and
/// not flagged.
fn step_comment_inflation_findings(
    comments: &[CommentSpan],
    source_lines: &[&str],
    item_spans: &[ItemSpan],
    file: &Path,
) -> Vec<Finding> {
    let steps: Vec<StepComment> = comments
        .iter()
        .filter(|comment| !comment.is_doc)
        .filter_map(|comment| {
            step_number(&comment.text).map(|number| StepComment {
                number,
                start_line: comment.start_line,
                item_path: nearest_item_path(item_spans, comment.start_line, file),
            })
        })
        .collect();

    let mut findings = Vec::new();
    let mut chain: Vec<&StepComment> = Vec::new();

    for step in &steps {
        let continues_chain = match chain.last() {
            Some(last) => {
                last.item_path == step.item_path
                    && step.number == last.number + 1
                    && non_blank_lines_between(source_lines, last.start_line, step.start_line) <= 2
            }
            None => true,
        };
        if !continues_chain {
            flush_step_chain(&mut chain, &mut findings, file, item_spans);
        }
        chain.push(step);
    }
    flush_step_chain(&mut chain, &mut findings, file, item_spans);

    findings
}

/// Emits one finding for `chain` if it has 3 or more steps, then clears it.
fn flush_step_chain(
    chain: &mut Vec<&StepComment>,
    findings: &mut Vec<Finding>,
    file: &Path,
    item_spans: &[ItemSpan],
) {
    if chain.len() >= 3 {
        let lines: Vec<usize> = chain.iter().map(|step| step.start_line).collect();
        findings.push(build_finding(
            crate::rules::slop::STEP_COMMENT_INFLATION_RULE,
            chain[0].start_line,
            file,
            item_spans,
            Severity::Info,
            Some(serde_json::json!({ "chain_length": chain.len(), "lines": lines })),
        ));
    }
    chain.clear();
}

/// Stopwords dropped before comparing a comment against the code line it
/// precedes (see todo.md §3.G `restating-comment`).
const RESTATING_STOPWORDS: &[&str] = &[
    "the", "a", "an", "to", "of", "and", "this", "is", "let", "mut", "fn", "if", "else", "return",
];

/// Tokenizes `text` and drops [`RESTATING_STOPWORDS`].
fn content_tokens(text: &str) -> std::collections::HashSet<String> {
    tokenize(text)
        .into_iter()
        .filter(|token| !RESTATING_STOPWORDS.contains(&token.as_str()))
        .collect()
}

/// The first non-blank line after 1-indexed `after_line`, if any.
fn next_non_blank_line<'a>(source_lines: &[&'a str], after_line: usize) -> Option<&'a str> {
    source_lines
        .iter()
        .skip(after_line)
        .find(|line| !line.trim().is_empty())
        .copied()
}

/// Item-declaration prefixes that, when the next code line starts with one,
/// exclude that comment from `restating-comment` — keeps the check scoped to
/// statement-level restating inside function bodies, not doc-comment-shaped
/// prose sitting above an item declaration.
const RESTATING_ITEM_KEYWORDS: &[&str] = &[
    "fn ", "pub fn", "struct ", "enum ", "impl ", "trait ", "mod ", "#[",
];

/// `restating-comment` (see todo.md §3.G): a single-line comment that only
/// paraphrases the next line of code. Multi-line block comments are excluded
/// from v1 (scope limitation) — only single-line (`start_line == end_line`),
/// non-doc [`CommentSpan`]s are checked. Requires both a comment-token floor
/// (≥4, post-stopword) and a code-line-token floor (≥3, post-stopword)
/// before scoring at all — the mitigation for short, legitimate comments
/// like `// increment i` above `i += 1;`, which never reach the floor.
fn restating_comment_findings(
    comments: &[CommentSpan],
    source_lines: &[&str],
    item_spans: &[ItemSpan],
    file: &Path,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for comment in comments {
        if comment.is_doc || comment.start_line != comment.end_line {
            continue;
        }
        let Some(code_line) = next_non_blank_line(source_lines, comment.end_line) else {
            continue;
        };
        let trimmed_code = code_line.trim();
        if trimmed_code.starts_with("//")
            || trimmed_code.starts_with("/*")
            || RESTATING_ITEM_KEYWORDS
                .iter()
                .any(|keyword| trimmed_code.starts_with(keyword))
        {
            continue;
        }

        let comment_tokens = content_tokens(&comment.text);
        let code_tokens = content_tokens(trimmed_code);
        if comment_tokens.len() < 4 || code_tokens.len() < 3 {
            continue;
        }

        let intersection = comment_tokens.intersection(&code_tokens).count();
        let union = comment_tokens.union(&code_tokens).count();
        if union == 0 {
            continue;
        }
        let similarity = intersection as f32 / union as f32;
        if similarity >= 0.7 {
            findings.push(build_finding(
                crate::rules::slop::RESTATING_COMMENT_RULE,
                comment.start_line,
                file,
                item_spans,
                Severity::Info,
                None,
            ));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_multibyte_char_at_byte_four_does_not_panic_step_number() {
        // Regression: `trimmed[..4]` panicked when byte 4 fell inside a
        // multi-byte character, aborting the whole analysis run.
        assert_eq!(step_number("v1 — new format"), None);
        assert_eq!(step_number("äöü"), None);
        assert_eq!(step_number("Step 3:"), Some(3));
    }

    #[test]
    fn string_literal_containing_comment_markers_is_not_a_comment() {
        let spans = extract_comments("let url = \"http://example.com\";\n");
        assert!(spans.is_empty());
    }

    #[test]
    fn line_comment_after_a_string_literal_is_still_found() {
        let spans = extract_comments("let url = \"http://example.com\"; // real comment\n");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].text, "real comment");
        assert!(!spans[0].is_doc);
    }

    #[test]
    fn triple_slash_is_doc_quadruple_slash_is_not() {
        let spans = extract_comments("/// doc\n//// not doc\n");
        assert_eq!(spans.len(), 2);
        assert!(spans[0].is_doc);
        assert!(!spans[1].is_doc);
    }

    #[test]
    fn block_comment_spans_multiple_lines() {
        let spans = extract_comments("/* line one\nline two */\ncode();\n");
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].start_line, 1);
        assert_eq!(spans[0].end_line, 2);
        assert!(spans[0].text.contains("line one"));
        assert!(spans[0].text.contains("line two"));
    }

    fn findings_for(source: &str, name: &str) -> Vec<Finding> {
        let dir = crate::test_util::TempDir::new(name);
        let file = dir.join("lib.rs");
        std::fs::write(&file, source).unwrap();
        crate::rules::slop::analyze_file(&file, false).unwrap()
    }

    fn rule_findings<'a>(findings: &'a [Finding], rule: &str) -> Vec<&'a Finding> {
        findings.iter().filter(|f| f.rule == rule).collect()
    }

    #[test]
    fn nested_block_comments_are_one_comment() {
        let spans = extract_comments("/* outer\n/* inner */\nstill \" outer */\nf(); // tail\n");
        assert_eq!(spans.len(), 2);
        assert_eq!((spans[0].start_line, spans[0].end_line), (1, 3));
        assert_eq!(spans[0].text, "outer /* inner */ still \" outer");
        assert_eq!((spans[1].start_line, spans[1].text.as_str()), (4, "tail"));
    }

    #[test]
    fn comment_markers_inside_literals_are_not_comments() {
        for literal in [
            "\"\ntarget/*\n// no\n\"",
            "\"a \\\" // no\"",
            "r\"C:\\\"",
            "r#\"\n\" /* no\n\"#",
            "br##\"\"# // no\"##",
            "'\"'",
            "'\\''",
            "b'\\\\'",
            "'ü'",
        ] {
            let source = format!("let x = {literal};\nlet y: &'a str = r#fn; // real\n");
            let spans = extract_comments(&source);
            assert_eq!(spans.len(), 1, "{literal}");
            assert_eq!(spans[0].text, "real", "{literal}");
            assert_eq!(spans[0].start_line, source.lines().count(), "{literal}");
        }
    }

    /// Documented limitation (see module doc): consecutive `//` lines
    /// are never joined into one logical comment block — each line becomes
    /// its own [`CommentSpan`], scanned independently. Here a Tier-1
    /// `conversational-artifact` phrase ("i'm an ai") is split across two
    /// consecutive `//` lines: `// I'm an` / `// AI assistant explaining
    /// this limitation in detail here.`. Read together, the phrase is
    /// obviously present; scanned line-by-line, neither line's text alone
    /// contains it, so the rule produces zero findings.
    #[test]
    fn consecutive_line_comments_are_never_joined_into_one_block() {
        let findings = findings_for(
            "fn f() {\n    // I'm an\n    // AI assistant explaining this limitation in detail here.\n    let _ = 1;\n}\n",
            "slop-text-consecutive-line-comments",
        );
        assert!(
            rule_findings(&findings, crate::rules::slop::CONVERSATIONAL_ARTIFACT_RULE).is_empty()
        );
    }

    /// A comment that *quotes* a trigger phrase to meta-discuss the rule
    /// itself — the exact shape of `rule_registry.rs`'s own
    /// `conversational-artifact` `exclusions` doc comment, which quotes
    /// `"as an AI"` while explaining why a string literal elsewhere doesn't
    /// self-trigger — must not fire. Without the quote check this comment
    /// used to produce a false-positive finding against judge's own
    /// codebase.
    #[test]
    fn quoted_trigger_phrase_used_for_meta_discussion_does_not_fire() {
        let findings = findings_for(
            "// The trigger phrase (\"as an AI\") lives inside a Rust string literal\n// here, not a real comment, so this can't self-trigger the rule.\nfn f() {}\n",
            "slop-text-quoted-trigger-phrase",
        );
        assert!(
            rule_findings(&findings, crate::rules::slop::CONVERSATIONAL_ARTIFACT_RULE).is_empty()
        );
    }

    /// Regression guard for the fix above: an unquoted, genuine disclaimer
    /// must still fire — the quote exclusion must not weaken real
    /// detection.
    #[test]
    fn unquoted_genuine_disclaimer_still_fires() {
        let findings = findings_for(
            "fn f() {\n    // As an AI, I can't verify this.\n    let _ = 1;\n}\n",
            "slop-text-unquoted-disclaimer",
        );
        assert_eq!(
            rule_findings(&findings, crate::rules::slop::CONVERSATIONAL_ARTIFACT_RULE).len(),
            1
        );
    }
}
