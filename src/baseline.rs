//! Baseline snapshots and delta verdicts (see todo.md §5, §14.2 P0#5).
//!
//! A baseline freezes a previously analysed project state. Comparing a fresh
//! run against it reports findings that were introduced, resolved, or changed
//! in severity. The comparison is deliberately artifact-based: it neither
//! requires nor inspects a Git repository.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize, Serializer};

use crate::finding::{
    EvidenceClass, Finding, FindingId, Origin, RuleId, Severity, evidence_class_for_rule,
};
use crate::health_score::ScoreContext;
use crate::rule_registry::RuleLevels;

/// v3 removes commit identity and the Git-derived code/rule introduction
/// split. v2 introduced `evidence_class` in place of numeric `confidence`.
pub const SCHEMA_VERSION: u32 = 3;

/// The minimal record kept per finding in a baseline file — enough to match
/// it against a later project state and point a reviewer at its prior scope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineFinding {
    pub id: FindingId,
    pub rule: RuleId,
    pub severity: Severity,
    pub evidence_class: EvidenceClass,
    pub origin: Origin,
    pub file: PathBuf,
    /// Item the finding is anchored to, used to recognise a finding that only
    /// moved (see [`diff`]). `None` in baselines saved by older judge
    /// versions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_path: Option<String>,
}

/// Writes a map in key order: a baseline is meant to be committed, so saving
/// an unchanged state again must produce the same bytes.
fn serialize_sorted<V: Serialize, S: Serializer>(
    map: &HashMap<String, V>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    map.iter().collect::<BTreeMap<_, _>>().serialize(serializer)
}

fn serialize_sorted_option<V: Serialize, S: Serializer>(
    map: &Option<HashMap<String, V>>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    map.as_ref()
        .map(|map| map.iter().collect::<BTreeMap<_, _>>())
        .serialize(serializer)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Baseline {
    pub schema_version: u32,
    /// judge version active when this baseline was saved.
    pub judge_version: String,
    /// Revision of every rule active when this baseline was saved.
    #[serde(serialize_with = "serialize_sorted")]
    pub rule_revisions: HashMap<String, u32>,
    /// Authored lines of code analyzed when this baseline was saved (see
    /// [`crate::health_score`]) — lets a later run compute the historical
    /// score density this baseline represents, not just its raw finding
    /// count.
    pub total_loc: usize,
    /// Score-formula conditions at save time (see
    /// [`crate::health_score::ScoreContext`]). `None` for baselines saved by
    /// older judge versions — the score trend then reports "not comparable"
    /// instead of a delta computed under different conditions (see todo.md
    /// §15.1).
    #[serde(default)]
    pub score_context: Option<ScoreContext>,
    /// Per-crate public-API-surface item count at save time (see
    /// [`crate::rules::api_surface::ApiSurfaceSize`]), used by `cargo judge
    /// api-surface`'s trend line. `None` for baselines saved by older judge
    /// versions, and for baselines saved by any command other than
    /// `api-surface` — [`crate::rules::api_surface::size_trend`] then reports "not
    /// comparable" per crate instead of a false delta (see todo.md §I
    /// "API-Surface-Größe pro Crate, Trend gegen Baseline", and
    /// `score_context` above for the same additive-field pattern).
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_sorted_option"
    )]
    pub api_surface_size: Option<HashMap<String, usize>>,
    pub findings: Vec<BaselineFinding>,
}

impl Baseline {
    pub fn new(
        findings: &[Finding],
        rule_revisions: HashMap<String, u32>,
        total_loc: usize,
        score_context: ScoreContext,
    ) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            judge_version: env!("CARGO_PKG_VERSION").to_string(),
            rule_revisions,
            total_loc,
            score_context: Some(score_context),
            api_surface_size: None,
            findings: findings
                .iter()
                .map(|finding| BaselineFinding {
                    id: finding.id.clone(),
                    rule: finding.rule.clone(),
                    severity: finding.severity,
                    evidence_class: finding.evidence_class,
                    origin: finding.origin,
                    file: finding.location.file.clone(),
                    item_path: Some(finding.location.item_path.clone()),
                })
                .collect(),
        }
    }

    /// Attaches a per-crate api-surface-size count to this baseline before
    /// saving (see [`crate::rules::api_surface::ApiSurfaceSize`]) — builder-style,
    /// so only `cargo judge api-surface --save-baseline` opts in and every
    /// other baseline keeps `api_surface_size: None`.
    pub fn with_api_surface_size(mut self, size: HashMap<String, usize>) -> Self {
        self.api_surface_size = Some(size);
        self
    }

    /// Migrates baselines written by older judge versions in the same
    /// checkout, which stored absolute paths in both `file` and `id`.
    pub fn relativize_paths(&mut self, workspace_root: &Path) {
        for finding in &mut self.findings {
            let Ok(relative) = finding.file.strip_prefix(workspace_root) else {
                continue;
            };
            let relative = relative.to_path_buf();
            // Same UTF-8 caveat as [`crate::finding::relativize_paths`]: a
            // non-UTF-8 path can never appear verbatim in the UTF-8 id, so
            // instead of substituting a lossy rendering the id is left
            // untouched and only the structured `file` is rebased.
            if let (Some(absolute_text), Some(relative_text)) =
                (finding.file.to_str(), relative.to_str())
            {
                finding.id =
                    FindingId::from(finding.id.as_str().replace(absolute_text, relative_text));
            }
            finding.file = relative;
        }
    }
}

#[derive(Debug)]
pub enum BaselineError {
    Io(PathBuf, std::io::Error),
    Serialize(serde_json::Error),
    Deserialize(PathBuf, serde_json::Error),
    /// The baseline declares a `schema_version` this judge has no migration
    /// for — typically one written by a newer judge. `found` is `None` when
    /// the field is missing entirely.
    UnsupportedSchemaVersion {
        path: PathBuf,
        found: Option<u64>,
    },
}

/// One arm of the shared Io/Serialize/Deserialize/UnsupportedSchemaVersion
/// error shape (see [`fmt_store_error`]).
pub(crate) enum StoreErrorRef<'a> {
    Io(&'a Path, &'a std::io::Error),
    Serialize(&'a serde_json::Error),
    Deserialize(&'a Path, &'a serde_json::Error),
    UnsupportedSchemaVersion { path: &'a Path, found: Option<u64> },
}

/// Shared `Display` rendering for baseline-family store errors —
/// [`BaselineError`] and [`crate::pattern_baseline::PatternBaselineError`]
/// have the same four-variant shape and differ only in the noun used in
/// messages, the active schema version, and the resave command hint.
pub(crate) fn fmt_store_error(
    f: &mut std::fmt::Formatter<'_>,
    noun: &str,
    schema_version: u32,
    resave_command: &str,
    error: StoreErrorRef<'_>,
) -> std::fmt::Result {
    match error {
        StoreErrorRef::Io(path, err) => write!(f, "{}: {err}", path.display()),
        StoreErrorRef::Serialize(err) => write!(f, "failed to serialize {noun}: {err}"),
        StoreErrorRef::Deserialize(path, err) => {
            write!(f, "{}: failed to parse {noun}: {err}", path.display())
        }
        StoreErrorRef::UnsupportedSchemaVersion { path, found } => {
            match found {
                Some(found) => write!(
                    f,
                    "{}: unsupported {noun} schema_version {found} (this judge supports version {schema_version})",
                    path.display()
                )?,
                None => write!(
                    f,
                    "{}: {noun} has no schema_version (this judge supports version {schema_version})",
                    path.display()
                )?,
            }
            write!(
                f,
                " — re-save it with a matching judge via `{resave_command}`"
            )
        }
    }
}

impl std::fmt::Display for BaselineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let error = match self {
            Self::Io(path, err) => StoreErrorRef::Io(path, err),
            Self::Serialize(err) => StoreErrorRef::Serialize(err),
            Self::Deserialize(path, err) => StoreErrorRef::Deserialize(path, err),
            Self::UnsupportedSchemaVersion { path, found } => {
                StoreErrorRef::UnsupportedSchemaVersion {
                    path,
                    found: *found,
                }
            }
        };
        fmt_store_error(
            f,
            "baseline",
            SCHEMA_VERSION,
            "cargo judge --save-baseline",
            error,
        )
    }
}

impl std::error::Error for BaselineError {}

/// Extracts the `schema_version` field to inspect it before deciding how to
/// deserialize the rest of the document — shared by [`migrate`] and
/// [`crate::pattern_baseline::load`], which both gate deserialization on this
/// same probe.
pub(crate) fn schema_version_of(value: &serde_json::Value) -> Option<u64> {
    value
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
}

/// Reads `path` as UTF-8 text and parses it as JSON, routing I/O and parse
/// failures through the caller's own error type — shared by [`load`] and
/// [`crate::pattern_baseline::load`], which otherwise differ only in their
/// error enum (see `pattern_baseline` module docs for why the two stores
/// don't share a domain type).
pub(crate) fn read_json_value<E>(
    path: &Path,
    io_err: impl FnOnce(PathBuf, std::io::Error) -> E,
    parse_err: impl FnOnce(PathBuf, serde_json::Error) -> E,
) -> Result<serde_json::Value, E> {
    let content = std::fs::read_to_string(path).map_err(|err| io_err(path.to_path_buf(), err))?;
    serde_json::from_str(&content).map_err(|err| parse_err(path.to_path_buf(), err))
}

/// Deserializes an already-parsed JSON value into `T`, routing failures
/// through the caller's own error type — shared by [`migrate`]'s two
/// current-shape arms and [`crate::pattern_baseline::load`].
pub(crate) fn deserialize_value<T, E>(
    path: &Path,
    value: serde_json::Value,
    err: impl FnOnce(PathBuf, serde_json::Error) -> E,
) -> Result<T, E>
where
    T: serde::de::DeserializeOwned,
{
    serde_json::from_value(value).map_err(|inner| err(path.to_path_buf(), inner))
}

/// Writes `value` to `path` as pretty-printed JSON, creating parent
/// directories (e.g. `.judge/`) as needed and routing I/O/serialize failures
/// through the caller's own error type — shared by [`save`] and
/// [`crate::pattern_baseline::save`].
pub(crate) fn write_json_pretty<T, E>(
    path: &Path,
    value: &T,
    io_err: impl Fn(PathBuf, std::io::Error) -> E,
    serialize_err: impl FnOnce(serde_json::Error) -> E,
) -> Result<(), E>
where
    T: Serialize,
{
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|err| io_err(parent.to_path_buf(), err))?;
    }
    let json = serde_json::to_string_pretty(value).map_err(serialize_err)?;
    std::fs::write(path, json).map_err(|err| io_err(path.to_path_buf(), err))
}

/// Writes `baseline` to `path` as pretty-printed JSON, creating parent
/// directories (e.g. `.judge/`) as needed.
pub fn save(path: &Path, baseline: &Baseline) -> Result<(), BaselineError> {
    write_json_pretty(path, baseline, BaselineError::Io, BaselineError::Serialize)
}

pub fn load(path: &Path) -> Result<Baseline, BaselineError> {
    let value = read_json_value(path, BaselineError::Io, BaselineError::Deserialize)?;
    migrate(path, value)
}

/// Deserializes a parsed baseline, migrating explicitly per `schema_version`.
/// Every supported version gets its own arm; anything else — in particular a
/// version written by a newer judge — is rejected instead of being silently
/// processed under wrong assumptions.
///
/// v1 → v2: v1 findings carried a numeric `confidence` and no
/// `evidence_class`. `confidence` is discarded (it was never a calibrated
/// probability — todo.md §17.5) and `evidence_class` is derived
/// deterministically from the stored rule id via
/// [`evidence_class_for_rule`]; unknown rule ids conservatively become
/// `heuristic`.
fn migrate(path: &Path, mut value: serde_json::Value) -> Result<Baseline, BaselineError> {
    let found = schema_version_of(&value);
    match found {
        Some(1) | Some(2) => {
            if let Some(findings) = value
                .get_mut("findings")
                .and_then(serde_json::Value::as_array_mut)
            {
                for finding in findings {
                    let Some(finding) = finding.as_object_mut() else {
                        continue;
                    };
                    if finding.get("evidence_class").is_none() {
                        finding.remove("confidence");
                        let class = finding
                            .get("rule")
                            .and_then(serde_json::Value::as_str)
                            .map_or(EvidenceClass::Heuristic, |rule| {
                                evidence_class_for_rule(&RuleId::from(rule))
                            });
                        finding.insert(
                            "evidence_class".to_string(),
                            serde_json::to_value(class).map_err(BaselineError::Serialize)?,
                        );
                    }
                }
            }
            value
                .as_object_mut()
                .expect("baseline must be an object")
                .remove("commit");
            value["schema_version"] = serde_json::json!(SCHEMA_VERSION);
            deserialize_value(path, value, BaselineError::Deserialize)
        }
        Some(version) if version == u64::from(SCHEMA_VERSION) => {
            deserialize_value(path, value, BaselineError::Deserialize)
        }
        _ => Err(BaselineError::UnsupportedSchemaVersion {
            path: path.to_path_buf(),
            found,
        }),
    }
}

/// The result of comparing a fresh set of findings against a [`Baseline`].
#[derive(Debug, Clone, Serialize)]
pub struct Delta {
    /// Findings absent from the recorded project state.
    pub introduced: Vec<Finding>,
    /// Baseline findings that no longer appear in the current run.
    pub resolved: Vec<BaselineFinding>,
    /// Findings with the same stable identity but a different severity.
    pub severity_changed: Vec<SeverityChange>,
    /// Findings present in both the baseline and the current run.
    pub unchanged_count: usize,
    /// Baseline findings of a rule that is `off` in the current run's
    /// `judge.toml` (see [`Delta::set_aside_off_rules`]): absent because the
    /// rule was not evaluated, not because they were resolved. Additive;
    /// omitted from JSON when empty.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not_evaluated: Vec<BaselineFinding>,
}

/// One stable finding whose severity changed between two analysed states.
#[derive(Debug, Clone, Serialize)]
pub struct SeverityChange {
    pub before: BaselineFinding,
    pub after: Finding,
}

impl SeverityChange {
    /// The rule id plus the severity transition — the fields every delta
    /// renderer (TTY, Markdown) prints identically before appending its own
    /// location column.
    pub fn transition(&self) -> (&RuleId, Severity, Severity) {
        (&self.after.rule, self.before.severity, self.after.severity)
    }
}

/// Splits findings into (gating, advisory) — the shared split behind every
/// "advisory (heuristic) — no verdict effect" section (TTY, Markdown, and the
/// `health` slop block); see [`Finding::is_gating`].
pub fn partition_gating<'a, I>(findings: I) -> (Vec<&'a Finding>, Vec<&'a Finding>)
where
    I: IntoIterator<Item = &'a Finding>,
{
    findings
        .into_iter()
        .partition(|finding| finding.is_gating())
}

/// `id` without its position segments (`:3`, `:3:5`, `:0-20`): what is left
/// identifies the finding independently of where in the file it sits. An id
/// that names its subject instead of a position (a dependency, an advisory, a
/// boundary) is returned unchanged.
fn position_free_id(id: &str) -> String {
    let is_position = |segment: &str| {
        segment
            .split('-')
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
    };
    id.split(':')
        .filter(|segment| !is_position(segment))
        .collect::<Vec<_>>()
        .join(":")
}

/// Compares `current` findings against a recorded project state; the
/// comparison is wholly artifact-based.
pub fn diff(current: &[Finding], baseline: &Baseline) -> Delta {
    let known = baseline
        .findings
        .iter()
        .map(|finding| (finding.id.as_str(), finding))
        .collect::<HashMap<_, _>>();

    let mut introduced = Vec::new();
    let mut severity_changed = Vec::new();
    let mut unchanged_count = 0;
    // Findings whose id (which embeds line/column for syntax-anchored rules)
    // no longer matches: an unrelated edit above them shifts the position.
    let mut unmatched_current = Vec::new();

    for finding in current {
        match known.get(finding.id.as_str()) {
            Some(previous) if previous.severity == finding.severity => unchanged_count += 1,
            Some(previous) => severity_changed.push(SeverityChange {
                before: (*previous).clone(),
                after: finding.clone(),
            }),
            None => unmatched_current.push(finding),
        }
    }

    let current_ids: HashSet<&str> = current.iter().map(|f| f.id.as_str()).collect();
    let mut unmatched_baseline: HashMap<(&Path, String), Vec<&BaselineFinding>> = HashMap::new();
    for finding in baseline
        .findings
        .iter()
        .filter(|finding| !current_ids.contains(finding.id.as_str()))
    {
        unmatched_baseline
            .entry((
                finding.file.as_path(),
                position_free_id(finding.id.as_str()),
            ))
            .or_default()
            .push(finding);
    }

    // Pair the leftovers that differ in nothing but their position: same file,
    // same id apart from line/column/token range (which includes the rule),
    // same item. Those moved; everything else is new. A baseline without item
    // paths pairs on the id alone.
    for finding in unmatched_current {
        let key = (
            finding.location.file.as_path(),
            position_free_id(finding.id.as_str()),
        );
        let moved_from = unmatched_baseline.get_mut(&key).and_then(|left| {
            let index = left.iter().rposition(|previous| {
                previous
                    .item_path
                    .as_ref()
                    .is_none_or(|item| *item == finding.location.item_path)
            })?;
            Some(left.remove(index))
        });
        match moved_from {
            Some(previous) if previous.severity == finding.severity => unchanged_count += 1,
            Some(previous) => severity_changed.push(SeverityChange {
                before: previous.clone(),
                after: finding.clone(),
            }),
            None => introduced.push(finding.clone()),
        }
    }
    let resolved_ids: HashSet<&str> = unmatched_baseline
        .values()
        .flatten()
        .map(|finding| finding.id.as_str())
        .collect();
    let resolved: Vec<BaselineFinding> = baseline
        .findings
        .iter()
        .filter(|finding| resolved_ids.contains(finding.id.as_str()))
        .cloned()
        .collect();

    Delta {
        introduced,
        resolved,
        severity_changed,
        unchanged_count,
        not_evaluated: Vec::new(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    Fail,
}

impl Verdict {
    /// The lower-case label used identically by every human-facing render
    /// (TTY, Markdown) — kept on the type so wording can't drift between
    /// formats.
    pub fn label(self) -> &'static str {
        match self {
            Verdict::Pass => "pass",
            Verdict::Fail => "fail",
        }
    }
}

impl Delta {
    /// Moves every resolved baseline finding whose rule is `off` in
    /// `levels` to [`Delta::not_evaluated`]: the current run never looked
    /// for it, so its absence says nothing about whether it was fixed.
    pub fn set_aside_off_rules(&mut self, levels: &RuleLevels) {
        let (not_evaluated, resolved) = std::mem::take(&mut self.resolved)
            .into_iter()
            .partition(|finding| levels.is_off(finding.rule.as_str()));
        self.resolved = resolved;
        self.not_evaluated = not_evaluated;
    }

    /// Only actionable (`Warn`/`Fail`) *gating* introduced findings can
    /// fail the verdict. `Info` findings remain visible in the delta but are
    /// explicitly descriptive, not pass/fail judgements — and advisory
    /// (heuristic) findings never gate regardless of severity (see
    /// [`crate::finding::EvidenceClass::is_gating`], todo.md §17.2).
    pub fn verdict(&self) -> Verdict {
        if self
            .introduced
            .iter()
            .filter(|finding| finding.is_gating())
            .all(|finding| finding.severity == crate::finding::Severity::Info)
        {
            Verdict::Pass
        } else {
            Verdict::Fail
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::{Location, OneBasedLine, Severity};

    fn finding(id: &str, file: &str) -> Finding {
        Finding {
            id: id.into(),
            rule: "duplicate-code".into(),
            severity: Severity::Warn,
            location: Location {
                file: PathBuf::from(file),
                line: OneBasedLine::FIRST,
                item_path: "f".to_string(),
            },
            evidence_class: EvidenceClass::DerivedFact,
            origin: Origin::Code,
            evidence: None,
            limitations: None,
            rule_level: None,
            caused_by: Vec::new(),
            causes: Vec::new(),
        }
    }

    fn baseline_with(findings: &[Finding]) -> Baseline {
        Baseline::new(
            findings,
            HashMap::from([("duplicate-code".to_string(), 1)]),
            1000,
            ScoreContext::from_profiles(&[]),
        )
    }

    /// Regression: an edit above a finding shifts the line/column embedded in
    /// its id; the finding is still the same one, not resolved plus introduced.
    #[test]
    fn a_finding_that_only_moved_is_unchanged() {
        let baseline = baseline_with(&[finding("swallowed-result:src/a.rs:3:5", "src/a.rs")]);
        let moved = finding("swallowed-result:src/a.rs:4:5", "src/a.rs");

        let delta = diff(&[moved], &baseline);

        assert!(delta.introduced.is_empty());
        assert!(delta.resolved.is_empty());
        assert_eq!(delta.unchanged_count, 1);
    }

    /// Regression: ids on `Cargo.toml` name their subject, not a position. A
    /// fixed finding must not hide a new one of the same rule and file.
    #[test]
    fn a_different_finding_of_the_same_rule_and_file_is_introduced() {
        let baseline = baseline_with(&[finding(
            "crate-boundary-violation:ui-no-db:ui -> db",
            "ui/Cargo.toml",
        )]);
        let current = finding(
            "crate-boundary-violation:ui-no-net:ui -> net",
            "ui/Cargo.toml",
        );

        let delta = diff(&[current], &baseline);

        assert_eq!(delta.introduced.len(), 1);
        assert_eq!(delta.resolved.len(), 1);
        assert_eq!(delta.unchanged_count, 0);
        assert_eq!(delta.verdict(), Verdict::Fail);
    }

    #[test]
    fn a_finding_in_another_item_of_the_same_file_is_introduced() {
        let baseline = baseline_with(&[finding("swallowed-result:src/a.rs:3:5", "src/a.rs")]);
        let mut current = finding("swallowed-result:src/a.rs:9:5", "src/a.rs");
        current.location.item_path = "g".to_string();

        let delta = diff(&[current.clone()], &baseline);
        assert_eq!(delta.introduced.len(), 1);
        assert_eq!(delta.resolved.len(), 1);

        // A baseline saved before item paths were recorded cannot tell.
        let mut old = baseline;
        old.findings[0].item_path = None;
        assert_eq!(diff(&[current], &old).unchanged_count, 1);
    }

    #[test]
    fn position_free_ids_drop_positions_only() {
        for (id, expected) in [
            ("swallowed-result:src/a.rs:3:5", "swallowed-result:src/a.rs"),
            (
                "duplicate-code:src/a.rs:f:0-20",
                "duplicate-code:src/a.rs:f",
            ),
            ("yanked-dependency:foo:1.2.3", "yanked-dependency:foo:1.2.3"),
            (
                "known-vulnerability:foo:RUSTSEC-2024-0001",
                "known-vulnerability:foo:RUSTSEC-2024-0001",
            ),
        ] {
            assert_eq!(position_free_id(id), expected);
        }
    }

    #[test]
    fn an_additional_finding_next_to_a_moved_one_is_introduced() {
        let baseline = baseline_with(&[finding("swallowed-result:src/a.rs:3:5", "src/a.rs")]);
        let current = [
            finding("swallowed-result:src/a.rs:4:5", "src/a.rs"),
            finding("swallowed-result:src/a.rs:9:5", "src/a.rs"),
        ];

        let delta = diff(&current, &baseline);

        assert_eq!(delta.introduced.len(), 1);
        assert_eq!(delta.unchanged_count, 1);
    }

    #[test]
    fn resolved_findings_of_an_off_rule_are_not_evaluated() {
        let baseline = baseline_with(&[
            finding("duplicate-code:src/a.rs:1", "src/a.rs"),
            finding("duplicate-code:src/b.rs:1", "src/b.rs"),
        ]);
        let mut levels = RuleLevels::default();
        levels.insert("duplicate-code", crate::rule_registry::RuleLevel::Off);

        let mut delta = diff(&[], &baseline);
        assert_eq!(delta.resolved.len(), 2);
        delta.set_aside_off_rules(&levels);

        assert!(delta.resolved.is_empty());
        assert_eq!(delta.not_evaluated.len(), 2);
        assert_eq!(delta.verdict(), Verdict::Pass);
    }

    #[test]
    fn save_and_load_round_trips() {
        let dir = crate::test_util::TempDir::new("baseline-round-trip");
        let path = dir.join(".judge/baseline.json");
        let baseline = baseline_with(&[finding("a", "src/a.rs")]);

        save(&path, &baseline).unwrap();
        let loaded = load(&path).unwrap();

        assert_eq!(loaded.findings.len(), 1);
        assert_eq!(loaded.findings[0].id, "a");
        assert_eq!(loaded.score_context, baseline.score_context);
    }

    #[test]
    fn saved_maps_are_written_in_key_order() {
        let names: Vec<String> = (0..20).map(|index| format!("rule-{index:02}")).collect();
        let baseline = Baseline::new(
            &[],
            names.iter().map(|name| (name.clone(), 1)).collect(),
            1000,
            ScoreContext::from_profiles(&[]),
        )
        .with_api_surface_size(names.iter().map(|name| (name.clone(), 1)).collect());

        let json = serde_json::to_string(&baseline).unwrap();

        let entries = names
            .iter()
            .map(|name| format!("\"{name}\":1"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(json.matches(&entries).count(), 2, "{json}");
    }

    fn write_baseline_json(name: &str, json: &str) -> (crate::test_util::TempDir, PathBuf) {
        let dir = crate::test_util::TempDir::new(name);
        let path = dir.join("baseline.json");
        std::fs::write(&path, json).unwrap();
        (dir, path)
    }

    #[test]
    fn baseline_without_score_context_still_loads() {
        // A baseline saved before `score_context` existed (see todo.md
        // §15.1) — `load` must tolerate the missing field and yield `None`,
        // not fail.
        let (_dir, path) = write_baseline_json(
            "baseline-no-score-context",
            r#"{
                "schema_version": 2,
                "judge_version": "0.1.0",
                "commit": "abc123",
                "rule_revisions": {},
                "total_loc": 1000,
                "findings": []
            }"#,
        );

        let baseline = load(&path).unwrap();

        assert!(baseline.score_context.is_none());
    }

    #[test]
    fn baseline_without_api_surface_size_still_loads() {
        // A baseline saved before `api_surface_size` existed — or saved by a
        // command other than `api-surface` — must still load, with the field
        // `None` rather than a parse failure (see todo.md §I "API-Surface-
        // Größe pro Crate, Trend gegen Baseline").
        let (_dir, path) = write_baseline_json(
            "baseline-no-api-surface-size",
            r#"{
                "schema_version": 2,
                "judge_version": "0.1.0",
                "commit": "abc123",
                "rule_revisions": {},
                "total_loc": 1000,
                "findings": []
            }"#,
        );

        let baseline = load(&path).unwrap();

        assert!(baseline.api_surface_size.is_none());
    }

    #[test]
    fn v1_baseline_with_confidence_migrates_to_evidence_classes() {
        // A v1 baseline stored numeric `confidence` per finding and no
        // `evidence_class`. Migration must discard `confidence` and derive
        // the class from the rule id — unknown rules conservatively become
        // `heuristic` (todo.md §17.5).
        let (_dir, path) = write_baseline_json(
            "baseline-v1-migration",
            r#"{
                "schema_version": 1,
                "judge_version": "0.1.0",
                "commit": "abc123",
                "rule_revisions": {},
                "total_loc": 1000,
                "findings": [
                    {
                        "id": "duplicate-code:src/a.rs:f:0-20",
                        "rule": "duplicate-code",
                        "severity": "warn",
                        "origin": "code",
                        "confidence": 1.0,
                        "file": "src/a.rs"
                    },
                    {
                        "id": "unused-pub-workspace:src/b.rs:g",
                        "rule": "unused-pub-workspace",
                        "severity": "warn",
                        "origin": "code",
                        "confidence": 1.0,
                        "file": "src/b.rs"
                    },
                    {
                        "id": "phantom-crate:app:dep",
                        "rule": "phantom-crate",
                        "severity": "fail",
                        "origin": "code",
                        "confidence": 0.9,
                        "file": "Cargo.toml"
                    },
                    {
                        "id": "hotspot:src/c.rs",
                        "rule": "hotspot",
                        "severity": "info",
                        "origin": "code",
                        "confidence": 1.0,
                        "file": "src/c.rs"
                    },
                    {
                        "id": "some-retired-rule:src/d.rs",
                        "rule": "some-retired-rule",
                        "severity": "warn",
                        "origin": "code",
                        "confidence": 0.7,
                        "file": "src/d.rs"
                    }
                ]
            }"#,
        );

        let baseline = load(&path).unwrap();

        assert_eq!(baseline.schema_version, SCHEMA_VERSION);
        let classes: Vec<EvidenceClass> = baseline
            .findings
            .iter()
            .map(|finding| finding.evidence_class)
            .collect();
        assert_eq!(
            classes,
            vec![
                EvidenceClass::DerivedFact,
                EvidenceClass::BoundedSemantic,
                EvidenceClass::ExternalMeasurement,
                EvidenceClass::Heuristic,
                EvidenceClass::Heuristic,
            ]
        );
    }

    #[test]
    fn baseline_with_future_schema_version_is_rejected() {
        let (_dir, path) = write_baseline_json(
            "baseline-future-schema",
            r#"{
                "schema_version": 4,
                "judge_version": "9.9.9",
                "commit": "abc123",
                "rule_revisions": {},
                "total_loc": 1000,
                "findings": []
            }"#,
        );

        let err = load(&path).unwrap_err();

        assert!(matches!(
            err,
            BaselineError::UnsupportedSchemaVersion { found: Some(4), .. }
        ));
        let message = err.to_string();
        assert!(message.contains("schema_version 4"), "{message}");
        assert!(message.contains("supports version 3"), "{message}");
    }

    #[test]
    fn baseline_without_schema_version_is_rejected() {
        let (_dir, path) = write_baseline_json(
            "baseline-missing-schema",
            r#"{
                "judge_version": "0.1.0",
                "commit": "abc123",
                "rule_revisions": {},
                "total_loc": 1000,
                "findings": []
            }"#,
        );

        let err = load(&path).unwrap_err();

        assert!(matches!(
            err,
            BaselineError::UnsupportedSchemaVersion { found: None, .. }
        ));
        assert!(err.to_string().contains("no schema_version"), "{err}");
    }

    #[test]
    fn known_finding_is_unchanged_not_introduced() {
        let baseline = baseline_with(&[finding("a", "src/a.rs")]);
        let current = [finding("a", "src/a.rs")];

        let delta = diff(&current, &baseline);

        assert_eq!(delta.unchanged_count, 1);
        assert_eq!(delta.verdict(), Verdict::Pass);
    }

    #[test]
    fn new_finding_is_introduced_even_when_a_rule_revision_changed() {
        let baseline = baseline_with(&[]);
        let current = [finding("new", "src/a.rs")];

        let delta = diff(&current, &baseline);

        assert_eq!(delta.introduced.len(), 1);
        assert_eq!(delta.verdict(), Verdict::Fail);
    }

    #[test]
    fn finding_missing_from_the_current_run_is_resolved() {
        let baseline = baseline_with(&[finding("gone", "src/a.rs")]);

        let delta = diff(&[], &baseline);

        assert_eq!(delta.resolved.len(), 1);
        assert_eq!(delta.resolved[0].id, "gone");
    }

    #[test]
    fn informational_finding_does_not_fail_the_verdict() {
        let baseline = baseline_with(&[]);
        let mut info = finding("info", "src/a.rs");
        info.severity = Severity::Info;

        let delta = diff(&[info], &baseline);

        assert_eq!(delta.introduced.len(), 1);
        assert_eq!(delta.verdict(), Verdict::Pass);
    }

    #[test]
    fn heuristic_introduced_findings_are_advisory_and_do_not_fail() {
        // A new heuristic finding stays visible in the delta, but it can't
        // gate: heuristics are advisory by default (todo.md §17.2, §17.5).
        let baseline = baseline_with(&[]);
        let mut heuristic_fail = finding("hotspot:src/a.rs", "src/a.rs");
        heuristic_fail.rule = "hotspot".into();
        heuristic_fail.severity = Severity::Fail;
        heuristic_fail.evidence_class = EvidenceClass::Heuristic;

        let delta = diff(&[heuristic_fail], &baseline);

        assert_eq!(delta.introduced.len(), 1);
        assert_eq!(delta.verdict(), Verdict::Pass);
    }

    #[test]
    fn gating_fail_still_fails_alongside_advisory_findings() {
        let baseline = baseline_with(&[]);
        let mut derived_fail = finding("fail", "src/a.rs");
        derived_fail.severity = Severity::Fail;
        let mut heuristic = finding("hotspot:src/a.rs", "src/a.rs");
        heuristic.rule = "hotspot".into();
        heuristic.evidence_class = EvidenceClass::Heuristic;

        let delta = diff(&[derived_fail, heuristic], &baseline);

        assert_eq!(delta.verdict(), Verdict::Fail);
    }
}
