//! Architecture boundaries: crate-level dependency rules and cycle
//! detection, plus a second, independent module-level boundary layer within
//! a single crate (see todo.md §3.H "Architektur & Boundaries", §14.2 P1/P2
//! bullets 1-2, §9 "Modul-Boundaries").
//!
//! ## Crate-level boundaries
//!
//! [`BoundaryRule`]/[`evaluate`] are deliberately scoped to *crate-level*
//! dependency edges, fully knowable from `cargo_metadata` without a build.
//! `[layers]` (see todo.md §9) is a crate-level convenience on top of the
//! same model — it expands a compact layer/role/group assignment into the
//! same [`BoundaryRule`] edges a hand-written `[[boundary]]` entry produces.
//!
//! ## Module-level boundaries (`[[module_boundary]]`)
//!
//! [`ModuleBoundaryRule`] checks a second, independent boundary layer
//! *within* one crate — e.g. "the `domain` module must not reach
//! `io`/`cli`". Two Fast-Tier limitations, by design rather than oversight:
//!
//! - **Module path resolution is a directory-convention heuristic, not
//!   `mod`-graph resolution** — the same trade-off `deps.rs`'s
//!   `UsageDomain` classification documents. A `.rs` file's module path is
//!   derived purely from its position under `src/` (see
//!   `module_path_for_file`). A file wired into the build in an
//!   unconventional way — e.g. via a `#[path = "..."]` attribute — is
//!   missed.
//! - **Only `direct` reach is supported**, unlike crate-level
//!   [`BoundaryRule`]'s `direct`/`transitive` choice: `transitive` would
//!   need a real module call graph, which needs a Deep Tier judge doesn't
//!   have yet. Requesting it in `[[module_boundary]]` is a config error.
//!
//! `required` (crate-level boundaries' other half) is also not part of this
//! first slice — only `forbidden` is supported.
//!
//! ## `feature-graph-cycle` (always-on, no config needed)
//!
//! [`feature_graph_cycles`] reuses [`find_cycles`]/[`CrateGraph`] — the same
//! cycle-detection [`DEPENDENCY_CYCLE_RULE`] already uses, just over a
//! different graph: nodes are one crate's own declared `[features]` names,
//! edges are that feature's implication list, restricted to entries that
//! exactly name another feature of the *same* package (a `dep:foo`,
//! `pkg/feat`, or `pkg?/feat` entry names a dependency activation, not a
//! sibling feature, and is excluded — see `feature_implication_graph`).
//! Cargo tolerates a cyclic feature graph at resolution time (it's just a
//! fixpoint activation set, not an error), so this is a structural-hygiene
//! signal, not a claim that the build is broken.
//!
//! Deliberately **not** routed through [`evaluate`]/`cargo judge boundaries`
//! the way [`DEPENDENCY_CYCLE_RULE`] is: that pipeline requires a `judge.toml`
//! to exist at all ("boundaries are opt-in, nothing to check" — see
//! `main.rs`'s `run_boundaries`), a gate that makes sense for
//! `[[boundary]]`/`[[module_boundary]]` rules, which need explicit
//! configuration to mean anything, but not for this rule: a `[features]`
//! table is either cyclic or it isn't, a fact fully readable from
//! `cargo_metadata` alone, needing no project-intent config to interpret (see
//! todo.md §17 "Kein Raten von Projektabsicht" — the rule that motivates
//! config-gating elsewhere doesn't apply here, since there's no intent to
//! guess at). It runs unconditionally, alongside bare `cargo judge`/`audit`.
//!
//! ## `change-coupling-signal`
//!
//! `change_coupling_signals` is an empirical counterpart to the structural
//! boundary rules above: instead of checking declared dependency edges, it
//! asks whether two crates assigned to *different* `[layers]` (see
//! [`LayersConfig::assign`]) change together, in the same commit, far more
//! often than either changes on its own — a sign that whatever boundary the
//! layers were meant to express isn't holding in practice, even if no
//! `[[boundary]]` rule is technically violated.
//!
//! Architecture boundaries are checked only against explicit workspace
//! configuration. Without configured rules, judge reports no violations
//! rather than inferring an intended architecture.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::Path;

use cargo_metadata::MetadataCommand;
use serde::Deserialize;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{ItemUse, UseTree};

use crate::finding::{EvidenceClass, Finding, Location, OneBasedLine, Origin, Severity};
use crate::health_score::DeductionMultiplier;
use crate::ingest::{CrateInfo, Workspace};
use crate::rule_registry::{RuleLevel, RuleLevels};
use crate::rules::slopsquat::SlopsquatConfig;

/// Rule id used for both forbidden-edge and missing-required violations (see
/// todo.md §14.2 P1/P2 bullet 1).
pub const BOUNDARY_VIOLATION_RULE: &str = "crate-boundary-violation";
/// Bump when the boundary-violation rule's logic changes (see todo.md §5
/// "Regelversions-Schutz").
pub const BOUNDARY_VIOLATION_RULE_REVISION: u32 = 1;

/// Rule id used for detected dependency cycles.
pub const DEPENDENCY_CYCLE_RULE: &str = "dependency-cycle";
/// Bump when the cycle-detection rule's logic changes (see todo.md §5
/// "Regelversions-Schutz").
pub const DEPENDENCY_CYCLE_RULE_REVISION: u32 = 1;

/// Rule id used for `[[module_boundary]]` violations — deliberately distinct
/// from [`BOUNDARY_VIOLATION_RULE`]: a module-boundary finding makes a claim
/// on a heuristically-derived module view within one crate, a different
/// statement than a crate-to-crate dependency edge (see module docs
/// "Module-level boundaries").
pub const MODULE_BOUNDARY_VIOLATION_RULE: &str = "module-boundary-violation";
/// Bump when the rule's logic changes (see todo.md §5 "Regelversions-Schutz").
pub const MODULE_BOUNDARY_VIOLATION_RULE_REVISION: u32 = 1;

/// Rule id for a cyclic chain of feature implications within one crate's own
/// `[features]` table (see module docs "`feature-graph-cycle`", todo.md §H).
pub const FEATURE_GRAPH_CYCLE_RULE: &str = "feature-graph-cycle";
/// Bump when the rule's logic changes (see todo.md §5 "Regelversions-Schutz").
pub const FEATURE_GRAPH_CYCLE_RULE_REVISION: u32 = 1;

/// Whether a boundary is checked against direct neighbors only, or against
/// anything reachable via any number of hops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reach {
    Direct,
    Transitive,
}

impl Reach {
    fn label(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Transitive => "transitive",
        }
    }
}

/// One named boundary rule from `judge.toml` (see todo.md §14.2 P1/P2
/// bullet 1). A rule may name `forbidden` crates, `required` crates, or
/// both.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundaryRule {
    pub name: String,
    pub from: Vec<String>,
    #[serde(default)]
    pub forbidden: Vec<String>,
    #[serde(default)]
    pub required: Vec<String>,
    pub reach: Reach,
    /// Skips config validation for this rule when it names a crate the
    /// workspace doesn't have (see todo.md §14.2 P1/P2 bullet 2).
    #[serde(default)]
    pub allow_empty: bool,
}

/// One named `[[module_boundary]]` rule from `judge.toml` (see todo.md §9,
/// module docs "Module-level boundaries"): a boundary within a single
/// crate's module tree, scoped by directory-convention module paths rather
/// than crate names. Unlike [`BoundaryRule`], `from` is a single module path
/// prefix (not a list) and there is no `required`/`reach` choice — see the
/// module docs for why.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModuleBoundaryRule {
    pub name: String,
    /// The workspace crate this rule scopes to. Validated to exist, same as
    /// [`BoundaryRule::from`]/`forbidden`/`required`.
    #[serde(rename = "crate")]
    pub krate: String,
    /// A module path prefix relative to the crate root, e.g. `"domain"`
    /// matches `crate::domain` and any of its descendants.
    pub from: String,
    /// Module path prefixes `from` must not reference. Must be non-empty —
    /// a rule with no forbidden targets is vacuous.
    #[serde(default)]
    pub forbidden: Vec<String>,
    /// Only present so a `reach = "transitive"` entry (a field that exists
    /// on the crate-level `[[boundary]]` table) produces a clear config
    /// error instead of being silently accepted or rejected by serde as an
    /// unknown field. `None`/`Some(Reach::Direct)` are the only valid
    /// values — see module docs "Module-level boundaries".
    #[serde(default)]
    pub reach: Option<Reach>,
}

/// One named crate-type profile from `judge.toml` (see todo.md §4 "Health
/// Score", point 3 "Kontextrelativ"). Findings from a crate listed here have
/// their score deduction scaled by `deduction_multiplier` — e.g. a parser
/// crate can legitimately carry more complexity than a CLI crate, without
/// judge guessing that classification itself. Crates not named in any
/// profile use a multiplier of `1.0`.
#[derive(Debug, Clone, Deserialize)]
pub struct CrateProfile {
    pub name: String,
    pub crates: Vec<String>,
    /// Validated at deserialization (see [`DeductionMultiplier`]) — an
    /// out-of-range value is a config error, not a score. Missing means the
    /// default `1.0`.
    #[serde(default)]
    pub deduction_multiplier: DeductionMultiplier,
}

/// A named preset for `[layers]` (see todo.md §9 "Layer-Presets/Modul-
/// Boundaries"). Each preset expands a compact crate-to-layer/role/group
/// assignment into the same [`BoundaryRule`] edges a hand-written
/// `[[boundary]]` entry produces, via `generate_layer_rules`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LayerPreset {
    Layered,
    Hexagonal,
    FeatureSliced,
}

impl LayerPreset {
    fn label(self) -> &'static str {
        match self {
            Self::Layered => "layered",
            Self::Hexagonal => "hexagonal",
            Self::FeatureSliced => "feature-sliced",
        }
    }
}

/// The `judge.toml` `[layers]` table (see todo.md §9). Crates not named in
/// `assign` are ignored — never auto-assigned to a layer, since guessing
/// project intent is exactly what todo.md §17 forbids.
#[derive(Debug, Clone, Deserialize)]
pub struct LayersConfig {
    pub preset: LayerPreset,
    /// `layered` only: layer names from innermost (index 0, e.g. `"domain"`)
    /// to outermost (e.g. `"infrastructure"`). Inner layers may not reach
    /// outer layers; outer layers may freely reach inner ones.
    #[serde(default)]
    pub order: Vec<String>,
    /// `feature-sliced` only: the group name (a value used in `assign`)
    /// every other group may reference without being flagged.
    #[serde(default)]
    pub shared: Option<String>,
    /// Crate name -> layer/role/group name. For `layered`, values must be
    /// entries of `order`. For `hexagonal`, values must be `"core"`,
    /// `"ports"`, or `"adapters"`. For `feature-sliced`, values are
    /// free-form group names.
    #[serde(default)]
    pub assign: HashMap<String, String>,
}

/// The `judge.toml` `[[boundary]]`, `[layers]`, `[[crate_profile]]`, and
/// `[slopsquat]` tables (see todo.md §8, §9). `[slopsquat]` lives here rather
/// than in its own top-level config struct because this is already the one
/// struct every `judge.toml` table deserializes into (see `main.rs`'s
/// `load_judge_toml`).
#[derive(Debug, Clone, Deserialize, Default)]
pub struct BoundaryConfig {
    #[serde(rename = "boundary", default)]
    pub boundaries: Vec<BoundaryRule>,
    #[serde(rename = "module_boundary", default)]
    pub module_boundaries: Vec<ModuleBoundaryRule>,
    #[serde(default)]
    pub layers: Option<LayersConfig>,
    #[serde(rename = "crate_profile", default)]
    pub crate_profiles: Vec<CrateProfile>,
    /// Crate names configured as "internal" for `internal-leak` (see
    /// `crate::rules::api_surface_deep`, todo.md §3.H): a `pub fn`'s signature
    /// resolving to an ADT defined in one of these crates is flagged, on top
    /// of (not instead of) `semver-hazard`'s own unconditional
    /// `leaked_dependency_type` sub-case. Validated to exist in the
    /// workspace, same precedent as `[[boundary]]`'s
    /// `from`/`forbidden`/`required` (see `validate_internal_crates_config`).
    /// Empty by default — with no entries, `internal-leak` performs no
    /// analysis at all (todo.md §17 "Kein Raten von Projektabsicht": an
    /// architecture rule needs explicit config, not a guess).
    #[serde(default)]
    pub internal_crates: Vec<String>,
    #[serde(default)]
    pub slopsquat: SlopsquatConfig,
    #[serde(default)]
    pub rules: RulesConfig,
    #[serde(default)]
    pub feature_matrix: FeatureMatrixConfig,
    #[serde(default)]
    pub deep: DeepConfig,
    /// What the workspace must not lose (see `crate::assurance`).
    #[serde(default)]
    pub assurance: crate::assurance::AssuranceConfig,
}

/// The `judge.toml` `[deep]` table: Deep Tier load options.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct DeepConfig {
    /// Same as `--expand` on every Deep Tier command: expand proc macros
    /// and load build-script outputs. Runs the workspace's build scripts.
    #[serde(default)]
    pub expand: bool,
}

/// The `judge.toml` `[feature_matrix]` table (see `crate::rules::feature_matrix`,
/// `feature-gated-dead-code`). Each inner list of `combinations` is one
/// complete, explicit Cargo feature set to check reachability under — same
/// "internal_crates empty means no analysis" precedent as
/// [`BoundaryConfig::internal_crates`]: with `combinations` absent or empty
/// (the default), `feature-gated-dead-code` performs no analysis at all and
/// emits zero findings, never to be read as "no feature-gated dead code
/// found" (todo.md §17 "Kein Raten von Projektabsicht").
#[derive(Debug, Clone, Deserialize, Default)]
pub struct FeatureMatrixConfig {
    #[serde(default)]
    pub combinations: Vec<Vec<String>>,
}

/// The `judge.toml` `[rules.*]` tables — per-rule configuration, keyed by
/// rule id (see GitHub issues #5, #54). Every table accepts `level = "off" |
/// "advisory" | "gating"`; `[rules.catch-all-error]` additionally keeps its
/// rule-specific keys. An unknown rule id, an unknown level, or an unknown
/// key in a table without rule-specific keys is a parse error, so a broken
/// config fails (exit 2) before any analysis runs.
#[derive(Debug, Clone, Default)]
pub struct RulesConfig {
    pub catch_all_error: CatchAllErrorConfig,
    pub levels: RuleLevels,
}

impl<'de> Deserialize<'de> for RulesConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error as _;

        let tables = BTreeMap::<String, toml::Table>::deserialize(deserializer)?;
        let mut config = Self::default();
        for (rule, mut table) in tables {
            if crate::rule_registry::lookup(&rule).is_none() {
                return Err(D::Error::custom(format!(
                    "unknown rule id `{rule}` in [rules.{rule}] (see `cargo judge explain-rule <id>`)"
                )));
            }
            if let Some(value) = table.remove("level") {
                let level = value
                    .as_str()
                    .and_then(RuleLevel::parse)
                    .ok_or_else(|| {
                        D::Error::custom(format!(
                            "unknown level `{value}` in [rules.{rule}] level; expected \"off\", \"advisory\", or \"gating\""
                        ))
                    })?;
                config.levels.insert(rule.clone(), level);
            }
            if rule == crate::rules::slop::CATCH_ALL_ERROR_RULE {
                config.catch_all_error = CatchAllErrorConfig::deserialize(table)
                    .map_err(|err| D::Error::custom(format!("[rules.{rule}]: {err}")))?;
            } else if let Some(key) = table.keys().next() {
                return Err(D::Error::custom(format!(
                    "unknown key `{key}` in [rules.{rule}]; only `level` is supported for this rule"
                )));
            }
        }
        Ok(config)
    }
}

/// `[rules.catch-all-error]`: opts a codebase following the "thiserror for
/// error types, anyhow for propagation at public boundaries" convention out
/// of `catch-all-error` findings on `anyhow::Result`/`anyhow::Error` — but
/// not on `Box<dyn Error>`, which has no comparable convention argument (see
/// GitHub issue #5).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub struct CatchAllErrorConfig {
    #[serde(default)]
    pub allow_anyhow_at_boundary: bool,
}

/// A configuration error, distinct from a [`Finding`] — this means the rule
/// itself is unusable, not that it found a violation (see todo.md §14.2
/// P1/P2 bullet 2). The CLI turns this into `exit 2`, matching
/// `IngestError`/`GitError`/`BaselineError`.
#[derive(Debug)]
pub enum BoundaryConfigError {
    Metadata(cargo_metadata::Error),
    /// A rule's `from`/`forbidden`/`required` names a crate the workspace
    /// doesn't have, and `allow_empty` isn't set to permit that.
    UnknownCrate {
        rule: String,
        crate_name: String,
    },
    /// A `[layers]` preset is missing a required role/order assignment, or
    /// its `assign`/`order`/`shared` values are inconsistent (see todo.md
    /// §9).
    InvalidLayers(String),
    /// A `[[module_boundary]]` rule has an empty `forbidden` list, or
    /// requests `reach = "transitive"` (see [`ModuleBoundaryRule::reach`],
    /// module docs "Module-level boundaries").
    InvalidModuleBoundary(String),
    /// A `[[boundary]]` rule has neither `forbidden` nor `required` crates,
    /// so it can never fire — almost always a misspelled key.
    EmptyBoundaryRule(String),
}

impl std::fmt::Display for BoundaryConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Metadata(err) => write!(f, "failed to read cargo metadata: {err}"),
            Self::UnknownCrate { rule, crate_name } => write!(
                f,
                "boundary rule `{rule}` references unknown crate `{crate_name}` (set allow_empty = true to permit this)"
            ),
            Self::InvalidLayers(message) => write!(f, "invalid [layers] config: {message}"),
            Self::InvalidModuleBoundary(message) => {
                write!(f, "invalid [[module_boundary]] config: {message}")
            }
            Self::EmptyBoundaryRule(rule) => write!(
                f,
                "boundary rule `{rule}` has neither `forbidden` nor `required` crates, so it can never fire"
            ),
        }
    }
}

impl std::error::Error for BoundaryConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Metadata(err) => Some(err),
            Self::UnknownCrate { .. }
            | Self::InvalidLayers(_)
            | Self::InvalidModuleBoundary(_)
            | Self::EmptyBoundaryRule(_) => None,
        }
    }
}

/// The workspace-internal crate dependency graph: crate name -> names of
/// workspace crates it depends on. Dependency `kind` (normal/dev/build)
/// doesn't matter here — all of them count as an architectural edge, since
/// even a dev- or build-only dependency crosses the same boundary.
#[derive(Debug, Clone, Default)]
pub struct CrateGraph {
    pub edges: HashMap<String, Vec<String>>,
}

/// Runs a lightweight `cargo metadata --no-deps` call scoped to
/// `manifest_path` (or the current directory's workspace, if `None`) —
/// shared by [`build_crate_graph`] and [`feature_graph_cycles`], the two
/// callers needing raw `cargo_metadata::Metadata` rather than the derived
/// [`CrateGraph`].
fn workspace_metadata(
    manifest_path: Option<&Path>,
) -> Result<cargo_metadata::Metadata, BoundaryConfigError> {
    let mut cmd = MetadataCommand::new();
    if let Some(path) = manifest_path {
        cmd.manifest_path(path);
    }
    cmd.no_deps().exec().map_err(BoundaryConfigError::Metadata)
}

/// Builds a [`CrateGraph`] by running a lightweight `cargo metadata
/// --no-deps` call scoped to `manifest_path` (or the current directory's
/// workspace, if `None`). An edge `crate_a -> crate_b` exists whenever
/// `crate_a`'s `Cargo.toml` declares a dependency named `crate_b`, and
/// `crate_b` is itself a workspace member. Edges are sorted, so graph
/// traversal is deterministic.
pub fn build_crate_graph(manifest_path: Option<&Path>) -> Result<CrateGraph, BoundaryConfigError> {
    let metadata = workspace_metadata(manifest_path)?;

    let known_crate_names: HashSet<String> = metadata
        .packages
        .iter()
        .map(|package| package.name.clone())
        .collect();

    let mut edges: HashMap<String, Vec<String>> = HashMap::new();
    for package in &metadata.packages {
        let mut deps: Vec<String> = package
            .dependencies
            .iter()
            .map(|dep| dep.name.clone())
            .filter(|name| known_crate_names.contains(name))
            .collect();
        deps.sort();
        deps.dedup();
        edges.insert(package.name.clone(), deps);
    }

    Ok(CrateGraph { edges })
}

/// Sanitizes a crate name into a Mermaid-safe node identifier: Mermaid
/// flowchart syntax treats sequences like `-->` and `---` specially, so a
/// bare crate name (many of which contain hyphens, e.g. `cargo-judge`) is
/// not always a safe node id on its own. Every non-alphanumeric character
/// becomes `_`; the original name is still shown via the node's `["label"]`
/// (see [`CrateGraph::to_mermaid`]).
fn mermaid_node_id(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

impl CrateGraph {
    /// Crate names in this graph, sorted — the deterministic node order both
    /// [`Self::to_dot`] and [`Self::to_mermaid`] enumerate nodes and edges
    /// in.
    fn sorted_names(&self) -> Vec<&String> {
        let mut names: Vec<&String> = self.edges.keys().collect();
        names.sort();
        names
    }

    /// Renders one node line per crate (via `node_line`) followed by one
    /// edge line per workspace-internal dependency (via `edge_line`), in
    /// [`Self::sorted_names`] order — the shared traversal
    /// [`Self::to_dot`]/[`Self::to_mermaid`] both need; only the two
    /// renderers' distinct line formatting differs.
    fn render_lines(
        &self,
        mut node_line: impl FnMut(&str) -> String,
        mut edge_line: impl FnMut(&str, &str) -> String,
    ) -> String {
        let names = self.sorted_names();
        let mut out = String::new();
        for name in &names {
            out.push_str(&node_line(name));
        }
        for name in &names {
            for dep in &self.edges[*name] {
                out.push_str(&edge_line(name, dep));
            }
        }
        out
    }

    /// Renders this graph as Graphviz DOT source (todo.md §H) — a pure
    /// projection of `edges`, one node per crate plus one directed edge per
    /// workspace-internal dependency. No new graph is computed; this only
    /// changes how the existing [`build_crate_graph`] output is displayed.
    /// Crates and their dependency lists are printed in sorted order, so the
    /// output is deterministic run to run.
    pub fn to_dot(&self) -> String {
        let mut out = String::from("digraph crates {\n");
        out.push_str(&self.render_lines(
            |name| format!("  \"{name}\";\n"),
            |name, dep| format!("  \"{name}\" -> \"{dep}\";\n"),
        ));
        out.push_str("}\n");
        out
    }

    /// Renders this graph as a Mermaid `flowchart` (todo.md §H) — same
    /// edges as [`Self::to_dot`], Mermaid syntax instead of DOT. Node ids
    /// are sanitized (see `mermaid_node_id`); each node's original crate
    /// name is preserved as its display label.
    pub fn to_mermaid(&self) -> String {
        let mut out = String::from("flowchart TD\n");
        out.push_str(&self.render_lines(
            |name| format!("  {}[\"{name}\"]\n", mermaid_node_id(name)),
            |name, dep| format!("  {} --> {}\n", mermaid_node_id(name), mermaid_node_id(dep)),
        ));
        out
    }
}

/// Result of a full boundary evaluation: every violation and cycle found,
/// rendered as [`Finding`]s.
#[derive(Debug, Default)]
pub struct WorkspaceBoundaries {
    pub findings: Vec<Finding>,
}

/// Returns [`BoundaryConfigError::UnknownCrate`] unless `crate_name` is a
/// known workspace crate — the single check every `[[boundary]]`,
/// `[[module_boundary]]`, `internal_crates`, and `layers.assign` validator
/// reduces to (see todo.md §14.2 P1/P2 bullet 2).
fn require_known_crate(
    crate_names: &HashSet<&str>,
    rule_name: &str,
    crate_name: &str,
) -> Result<(), BoundaryConfigError> {
    if crate_names.contains(crate_name) {
        Ok(())
    } else {
        Err(BoundaryConfigError::UnknownCrate {
            rule: rule_name.to_string(),
            crate_name: crate_name.to_string(),
        })
    }
}

/// Every workspace crate's own name, as a lookup set — shared by
/// [`validate_internal_crates`] and [`evaluate`], the two callers that need
/// a full crate-name set rather than [`CrateGraph`]'s dependency edges.
fn workspace_crate_names(workspace: &Workspace) -> HashSet<&str> {
    workspace
        .crates
        .iter()
        .map(|krate| krate.name.as_str())
        .collect()
}

/// Validates that every crate name a rule references actually exists in the
/// workspace, unless the rule opts out via `allow_empty` (see todo.md §14.2
/// P1/P2 bullet 2).
fn validate_config(
    config: &BoundaryConfig,
    crate_names: &HashSet<&str>,
) -> Result<(), BoundaryConfigError> {
    for rule in &config.boundaries {
        if rule.forbidden.is_empty() && rule.required.is_empty() {
            return Err(BoundaryConfigError::EmptyBoundaryRule(rule.name.clone()));
        }
        if rule.allow_empty {
            continue;
        }
        for name in rule
            .from
            .iter()
            .chain(rule.forbidden.iter())
            .chain(rule.required.iter())
        {
            require_known_crate(crate_names, &rule.name, name)?;
        }
    }
    Ok(())
}

/// Validates that every crate named in `internal_crates` actually exists in
/// the workspace — same "hard config error, not a silent no-op" precedent as
/// [`validate_config`]/[`validate_module_boundary_config`] (see todo.md §17
/// "Kein Raten von Projektabsicht"). `internal_crates` has no `allow_empty`
/// escape hatch (unlike [`BoundaryRule`]) — a typo'd internal crate name is
/// always an error.
fn validate_internal_crates_config(
    config: &BoundaryConfig,
    crate_names: &HashSet<&str>,
) -> Result<(), BoundaryConfigError> {
    for name in &config.internal_crates {
        require_known_crate(crate_names, "internal_crates", name)?;
    }
    Ok(())
}

/// Validates `config.internal_crates` against `workspace`'s crate names —
/// exposed separately from [`evaluate`] since `internal-leak` (see
/// `crate::rules::api_surface_deep`) is evaluated by `cargo judge api-surface`, not
/// `cargo judge boundaries`, but must apply the exact same hard-error
/// precedent for an unknown crate name (see `validate_internal_crates_config`).
pub fn validate_internal_crates(
    workspace: &Workspace,
    config: &BoundaryConfig,
) -> Result<(), BoundaryConfigError> {
    validate_internal_crates_config(config, &workspace_crate_names(workspace))
}

/// Validates every `[[module_boundary]]` rule: its `crate` must name a
/// workspace crate, `forbidden` must be non-empty (an empty-scope rule is
/// vacuous — see todo.md §14.1), and `reach` must not request
/// `"transitive"` (see [`ModuleBoundaryRule::reach`]).
fn validate_module_boundary_config(
    config: &BoundaryConfig,
    crate_names: &HashSet<&str>,
) -> Result<(), BoundaryConfigError> {
    for rule in &config.module_boundaries {
        require_known_crate(crate_names, &rule.name, &rule.krate)?;
        if rule.forbidden.is_empty() {
            return Err(BoundaryConfigError::InvalidModuleBoundary(format!(
                "module boundary rule `{}` has no forbidden targets — a rule with no forbidden targets is vacuous",
                rule.name
            )));
        }
        if rule.reach == Some(Reach::Transitive) {
            return Err(BoundaryConfigError::InvalidModuleBoundary(format!(
                "module boundary rule `{}`: module boundaries only support direct reach in the Fast Tier",
                rule.name
            )));
        }
    }
    Ok(())
}

/// Every crate assigned to `group_name` in `assign`, in ascending crate-name
/// order (`assign` is pre-sorted by [`generate_layer_rules`], so this is
/// just a filter — deterministic without a re-sort).
fn group_crates(assigned: &[(&str, &str)], group_name: &str) -> Vec<String> {
    assigned
        .iter()
        .filter(|(_, group)| *group == group_name)
        .map(|(krate, _)| (*krate).to_string())
        .collect()
}

const HEXAGONAL_ROLES: [&str; 3] = ["core", "ports", "adapters"];

/// Builds a preset-generated [`BoundaryRule`]: transitive reach, no
/// `required`, `allow_empty` off — the shape both [`generate_layered_rules`]
/// and [`generate_feature_sliced_rules`] need for each of their pairwise
/// from/forbidden splits ([`generate_hexagonal_rules`] differs enough —
/// direct reach, a real `required` list — to stay separate).
fn transitive_preset_rule(name: String, from: Vec<String>, forbidden: Vec<String>) -> BoundaryRule {
    BoundaryRule {
        name,
        from,
        forbidden,
        required: Vec::new(),
        reach: Reach::Transitive,
        allow_empty: false,
    }
}

/// `layered`: for each layer, forbids that layer's crates from reaching
/// (directly or transitively) any crate assigned to a layer later in
/// `order` (i.e. further out). A layer with no crates assigned, or with no
/// outer layers to forbid, generates nothing.
fn generate_layered_rules(
    layers: &LayersConfig,
    assigned: &[(&str, &str)],
) -> Result<Vec<BoundaryRule>, BoundaryConfigError> {
    if layers.order.len() < 2 {
        return Err(BoundaryConfigError::InvalidLayers(
            "preset \"layered\" needs at least 2 entries in `order`".to_string(),
        ));
    }
    let known_layers: HashSet<&str> = layers.order.iter().map(String::as_str).collect();
    for (krate, group) in assigned {
        if !known_layers.contains(group) {
            return Err(BoundaryConfigError::InvalidLayers(format!(
                "`layers.assign` names crate `{krate}` as layer `{group}`, which is not in `order`"
            )));
        }
    }

    let mut rules = Vec::new();
    for (i, inner) in layers.order.iter().enumerate() {
        let from = group_crates(assigned, inner);
        if from.is_empty() {
            continue;
        }
        let forbidden: Vec<String> = layers.order[i + 1..]
            .iter()
            .flat_map(|outer| group_crates(assigned, outer))
            .collect();
        if forbidden.is_empty() {
            continue;
        }
        rules.push(transitive_preset_rule(
            format!("preset:layered:{inner}"),
            from,
            forbidden,
        ));
    }
    Ok(rules)
}

/// `hexagonal`: a minimal 3-role model (`core`, `ports`, `adapters`). `core`
/// must not reach `adapters`; `adapters` must not reach `core` directly, and
/// must reach `ports` directly (adapters reach the domain only through a
/// port). All three roles need at least one assigned crate.
fn generate_hexagonal_rules(
    assigned: &[(&str, &str)],
) -> Result<Vec<BoundaryRule>, BoundaryConfigError> {
    for (krate, role) in assigned {
        if !HEXAGONAL_ROLES.contains(role) {
            return Err(BoundaryConfigError::InvalidLayers(format!(
                "`layers.assign` names crate `{krate}` as role `{role}`, but preset \"hexagonal\" only knows {HEXAGONAL_ROLES:?}"
            )));
        }
    }
    let core = group_crates(assigned, "core");
    let ports = group_crates(assigned, "ports");
    let adapters = group_crates(assigned, "adapters");
    if core.is_empty() || ports.is_empty() || adapters.is_empty() {
        return Err(BoundaryConfigError::InvalidLayers(
            "preset \"hexagonal\" needs at least one crate assigned to each of \"core\", \"ports\", \"adapters\"".to_string(),
        ));
    }

    Ok(vec![
        BoundaryRule {
            name: "preset:hexagonal:core".to_string(),
            from: core.clone(),
            forbidden: adapters.clone(),
            required: Vec::new(),
            reach: Reach::Direct,
            allow_empty: false,
        },
        BoundaryRule {
            name: "preset:hexagonal:adapters".to_string(),
            from: adapters,
            forbidden: core,
            required: ports,
            reach: Reach::Direct,
            allow_empty: false,
        },
    ])
}

/// `feature-sliced`: every non-`shared` group is mutually isolated from
/// every other non-`shared` group (forbidden, both directions); `shared`
/// crates aren't restricted, and any group may reach them.
fn generate_feature_sliced_rules(
    layers: &LayersConfig,
    assigned: &[(&str, &str)],
) -> Result<Vec<BoundaryRule>, BoundaryConfigError> {
    if assigned.is_empty() {
        return Err(BoundaryConfigError::InvalidLayers(
            "preset \"feature-sliced\" needs at least one crate in `layers.assign`".to_string(),
        ));
    }
    let mut groups: Vec<&str> = assigned.iter().map(|(_, group)| *group).collect();
    groups.sort();
    groups.dedup();

    if let Some(shared) = &layers.shared
        && !groups.contains(&shared.as_str())
    {
        return Err(BoundaryConfigError::InvalidLayers(format!(
            "`layers.shared = \"{shared}\"` does not match any group in `layers.assign`"
        )));
    }

    let non_shared: Vec<&str> = groups
        .into_iter()
        .filter(|group| Some(*group) != layers.shared.as_deref())
        .collect();
    if non_shared.len() < 2 {
        return Err(BoundaryConfigError::InvalidLayers(
            "preset \"feature-sliced\" needs at least 2 non-shared groups in `layers.assign`"
                .to_string(),
        ));
    }

    let mut rules = Vec::new();
    for &from_group in &non_shared {
        let from = group_crates(assigned, from_group);
        let forbidden: Vec<String> = non_shared
            .iter()
            .filter(|&&group| group != from_group)
            .flat_map(|group| group_crates(assigned, group))
            .collect();
        rules.push(transitive_preset_rule(
            format!("preset:feature-sliced:{from_group}"),
            from,
            forbidden,
        ));
    }
    Ok(rules)
}

/// Expands `[layers]` into the [`BoundaryRule`]s its preset implies (see
/// todo.md §9). Validates that every crate named in `assign` exists in the
/// workspace and that the preset's required roles/order are satisfied,
/// before generating anything — an invalid `[layers]` config is an exit-2
/// condition, same as an invalid `[[boundary]]` rule.
fn generate_layer_rules(
    layers: &LayersConfig,
    crate_names: &HashSet<&str>,
) -> Result<Vec<BoundaryRule>, BoundaryConfigError> {
    let mut assigned: Vec<(&str, &str)> = layers
        .assign
        .iter()
        .map(|(krate, group)| (krate.as_str(), group.as_str()))
        .collect();
    assigned.sort();

    for (krate, _) in &assigned {
        require_known_crate(crate_names, "layers", krate)?;
    }

    match layers.preset {
        LayerPreset::Layered => generate_layered_rules(layers, &assigned),
        LayerPreset::Hexagonal => generate_hexagonal_rules(&assigned),
        LayerPreset::FeatureSliced => generate_feature_sliced_rules(layers, &assigned),
    }
}

/// Evaluates every rule in `config` against `workspace`'s crate dependency
/// graph, plus a whole-graph cycle scan, and returns the resulting findings.
/// Fails with [`BoundaryConfigError`] if a rule's config is invalid — that is
/// an exit-2 condition for the caller, not a finding.
pub fn evaluate(
    workspace: &Workspace,
    config: &BoundaryConfig,
) -> Result<WorkspaceBoundaries, BoundaryConfigError> {
    let crate_names = workspace_crate_names(workspace);
    validate_config(config, &crate_names)?;
    validate_module_boundary_config(config, &crate_names)?;
    validate_internal_crates_config(config, &crate_names)?;
    let layer_rules = match &config.layers {
        Some(layers) => generate_layer_rules(layers, &crate_names)?,
        None => Vec::new(),
    };

    let manifest = workspace.root.join("Cargo.toml");
    let graph = build_crate_graph(Some(&manifest))?;

    let mut findings = Vec::new();
    for rule in &config.boundaries {
        findings.extend(evaluate_rule(rule, &graph, workspace));
    }
    if let Some(layers) = &config.layers {
        let preset_source = format!("preset:{}", layers.preset.label());
        for rule in &layer_rules {
            for mut finding in evaluate_rule(rule, &graph, workspace) {
                finding.evidence = Some(serde_json::json!({ "source": preset_source }));
                findings.push(finding);
            }
        }
    }
    for cycle in find_cycles(&graph) {
        findings.push(cycle_finding(&cycle, workspace));
    }
    for rule in &config.module_boundaries {
        if let Some(krate) = workspace
            .crates
            .iter()
            .find(|krate| krate.name == rule.krate)
        {
            findings.extend(evaluate_module_boundary_rule(rule, krate));
        }
    }

    Ok(WorkspaceBoundaries { findings })
}

/// Breadth-first search from `start` over `graph`, returning every crate
/// name reachable (excluding `start` itself) plus BFS parent pointers for
/// shortest-path reconstruction. Neighbors are visited in the order
/// `CrateGraph::edges` lists them (sorted), so the result is deterministic.
fn bfs_from(graph: &CrateGraph, start: &str) -> (HashSet<String>, HashMap<String, String>) {
    let mut visited: HashSet<String> = HashSet::new();
    let mut parent: HashMap<String, String> = HashMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();

    visited.insert(start.to_string());
    queue.push_back(start.to_string());

    while let Some(current) = queue.pop_front() {
        if let Some(neighbors) = graph.edges.get(current.as_str()) {
            for neighbor in neighbors {
                if visited.insert(neighbor.clone()) {
                    parent.insert(neighbor.clone(), current.clone());
                    queue.push_back(neighbor.clone());
                }
            }
        }
    }

    visited.remove(start);
    (visited, parent)
}

/// Reconstructs the shortest path from `start` to `target` using BFS parent
/// pointers produced by [`bfs_from`].
fn reconstruct_path(parent: &HashMap<String, String>, start: &str, target: &str) -> Vec<String> {
    let mut path = vec![target.to_string()];
    let mut current = target.to_string();
    while current != start {
        let Some(prev) = parent.get(&current) else {
            break;
        };
        path.push(prev.clone());
        current = prev.clone();
    }
    path.reverse();
    path
}

/// Evaluates a single rule for every crate in its `from` list, producing one
/// [`Finding`] per forbidden-edge violation (with a representative path) and
/// at most one per `from` crate for a missing required dependency.
fn evaluate_rule(rule: &BoundaryRule, graph: &CrateGraph, workspace: &Workspace) -> Vec<Finding> {
    let mut findings = Vec::new();

    for from in &rule.from {
        match rule.reach {
            Reach::Direct => {
                let neighbors: &[String] = graph
                    .edges
                    .get(from.as_str())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                for forbidden in &rule.forbidden {
                    if neighbors.iter().any(|n| n == forbidden) {
                        let path = vec![from.clone(), forbidden.clone()];
                        findings.push(violation_finding(rule, &path, workspace));
                    }
                }
                if !rule.required.is_empty()
                    && !rule
                        .required
                        .iter()
                        .any(|r| neighbors.iter().any(|n| n == r))
                {
                    findings.push(missing_required_finding(rule, from, workspace));
                }
            }
            Reach::Transitive => {
                let (reachable, parent) = bfs_from(graph, from);
                for forbidden in &rule.forbidden {
                    if reachable.contains(forbidden) {
                        let path = reconstruct_path(&parent, from, forbidden);
                        findings.push(violation_finding(rule, &path, workspace));
                    }
                }
                if !rule.required.is_empty() && !rule.required.iter().any(|r| reachable.contains(r))
                {
                    findings.push(missing_required_finding(rule, from, workspace));
                }
            }
        }
    }

    findings
}

/// Builds a `boundary-violation` finding — the shape both [`violation_finding`]
/// and [`missing_required_finding`] share: `id_suffix` and `item_path` are
/// each caller's own distinct claim (a concrete offending path vs. a
/// required target never reached), and so is the location; everything else
/// about a crate-level boundary violation's shape (rule id, `Severity::Fail`,
/// `bounded_semantic`, no evidence payload) is identical.
fn boundary_violation_finding(rule_name: &str, id_suffix: &str, location: Location) -> Finding {
    Finding::new(
        format!("{BOUNDARY_VIOLATION_RULE}:{rule_name}:{id_suffix}"),
        BOUNDARY_VIOLATION_RULE,
        Severity::Fail,
        location,
        EvidenceClass::BoundedSemantic,
        Origin::Code,
        None,
    )
}

/// Where the first step of the crate path `path` is declared: the line of the
/// first crate's manifest that depends on the second.
fn first_step_location(path: &[String], item_path: String, workspace: &Workspace) -> Location {
    let declaration = path.first().zip(path.get(1)).and_then(|(from, to)| {
        let krate = workspace.crates.iter().find(|krate| krate.name == *from)?;
        let manifest = &krate.manifest_path;
        Some((
            manifest.clone(),
            crate::manifest::package_line(manifest, to),
        ))
    });
    let (file, line) =
        declaration.unwrap_or_else(|| (workspace.root.join("Cargo.toml"), OneBasedLine::FIRST));
    Location {
        file,
        line,
        item_path,
    }
}

fn violation_finding(rule: &BoundaryRule, path: &[String], workspace: &Workspace) -> Finding {
    let path_str = path.join(" -> ");
    let item_path = format!("{} [{}]: {path_str}", rule.name, rule.reach.label());
    boundary_violation_finding(
        &rule.name,
        &path_str,
        first_step_location(path, item_path, workspace),
    )
}

/// A missing dependency has no line of its own, so this points at the
/// workspace manifest as a whole.
fn missing_required_finding(rule: &BoundaryRule, from: &str, workspace: &Workspace) -> Finding {
    boundary_violation_finding(
        &rule.name,
        &format!("missing-required:{from}"),
        Location {
            file: workspace.root.join("Cargo.toml"),
            line: OneBasedLine::FIRST,
            item_path: format!(
                "{} [{}]: {from} does not reach any of [{}]",
                rule.name,
                rule.reach.label(),
                rule.required.join(", ")
            ),
        },
    )
}

fn cycle_finding(cycle: &[String], workspace: &Workspace) -> Finding {
    let path_str = cycle.join(" -> ");
    Finding {
        id: format!("{DEPENDENCY_CYCLE_RULE}:{path_str}").into(),
        rule: DEPENDENCY_CYCLE_RULE.into(),
        severity: Severity::Warn,
        location: first_step_location(cycle, path_str, workspace),
        evidence_class: EvidenceClass::BoundedSemantic,
        origin: Origin::Code,
        evidence: None,
        limitations: None,
        rule_level: None,
        caused_by: Vec::new(),
        causes: Vec::new(),
    }
}

// --- Module-level boundaries (`[[module_boundary]]`) --------------------
//
// See module docs "Module-level boundaries" for the two Fast-Tier
// limitations this section implements: directory-convention module path
// resolution, and direct-reach-only checking.

/// Derives a source file's module path purely from its position under
/// `crate_root/src/` — a directory-convention heuristic, not `mod`-graph
/// resolution (see module docs "Module-level boundaries"). Rust 2018+
/// convention: `src/foo/bar.rs` -> `Some("foo::bar")`, `src/foo.rs` ->
/// `Some("foo")`, `src/foo/mod.rs` -> `Some("foo")` (the older but still
/// valid `mod.rs` convention), `src/lib.rs`/`src/main.rs`/`src/bin/*.rs` ->
/// `Some("")` (the crate root module). Anything not under `src/` (e.g.
/// `build.rs`) returns `None` — it has no place in a module tree
/// `[[module_boundary]]` can reason about.
pub(crate) fn module_path_for_file(crate_root: &Path, file_path: &Path) -> Option<String> {
    let relative = file_path.strip_prefix(crate_root).ok()?;
    let mut components: Vec<String> = relative
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(name) => Some(name.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    if components.first().map(String::as_str) != Some("src") {
        return None;
    }
    components.remove(0);
    if components.is_empty() {
        return None;
    }
    if components.len() == 1 && matches!(components[0].as_str(), "lib.rs" | "main.rs") {
        return Some(String::new());
    }
    if components.first().map(String::as_str) == Some("bin") {
        return Some(String::new());
    }

    let last = components.last().cloned()?;
    if last == "mod.rs" {
        components.pop();
    } else {
        let stem = last.strip_suffix(".rs")?;
        let stem = stem.to_string();
        *components.last_mut().expect("just checked non-empty") = stem;
    }
    Some(components.join("::"))
}

/// Whether `module_path` is `prefix` itself, or a descendant of it — a
/// `::`-segment prefix match, not a raw string prefix match (`"io"` must not
/// match `"ioutils"`).
pub(crate) fn module_path_under(module_path: &str, prefix: &str) -> bool {
    module_path == prefix || module_path.starts_with(&format!("{prefix}::"))
}

/// Pairs each of `krate`'s source files with its derived module path (see
/// [`module_path_for_file`]), skipping any file the directory-convention
/// heuristic can't place (e.g. one wired into the build via a `#[path =
/// "..."]` attribute) — the shared prologue both the Fast-Tier
/// ([`evaluate_module_boundary_rule`]) and Deep-Tier
/// ([`crate::rules::boundaries_deep::analyze_workspace`]) `[[module_boundary]]`
/// walks start with, before applying their own (different) scope filter.
pub(crate) fn files_with_module_path(
    krate: &CrateInfo,
) -> impl Iterator<Item = (&crate::ingest::SourceFile, String)> {
    krate
        .source_files
        .iter()
        .filter_map(|file| module_path_for_file(&krate.root, &file.path).map(|path| (file, path)))
}

/// Whether `segments` (a fully crate-root-relative path, see
/// [`resolve_leading_segments`]) references something under `forbidden` — a
/// `::`-segment prefix match against `forbidden`'s own segments.
fn segments_match_forbidden(segments: &[String], forbidden: &str) -> bool {
    let forbidden_segments: Vec<&str> = forbidden.split("::").collect();
    if segments.len() < forbidden_segments.len() {
        return false;
    }
    segments
        .iter()
        .zip(forbidden_segments.iter())
        .all(|(segment, forbidden_segment)| segment == forbidden_segment)
}

/// Resolves a raw identifier-segment chain (from a `use` tree leaf or a
/// `syn::Path`) to a crate-root-relative module path, if and only if its
/// leading segment is `crate` or (one or more) `super` — see module docs
/// "Module-level boundaries": these are the only two forms judge resolves
/// without full `mod`-graph resolution. Any other leading segment (a local,
/// unqualified reference relative to the *current* module, an external
/// crate name, or `self`) returns `None` — not a violation judge can prove
/// without guessing.
fn resolve_leading_segments(
    current_module: &str,
    mut segments: Vec<String>,
) -> Option<Vec<String>> {
    if segments.is_empty() {
        return None;
    }
    let head = segments.remove(0);
    let mut resolved: Vec<String> = match head.as_str() {
        "crate" => Vec::new(),
        "super" => {
            let mut parts = current_module_segments(current_module);
            parts.pop()?;
            parts
        }
        _ => return None,
    };
    pop_leading_supers(&mut resolved, &mut segments)?;
    resolved.extend(segments);
    Some(resolved)
}

/// Pops one level off `parts` for each additional leading `super` segment
/// still at the front of `segments` (removing each as it's consumed) — the
/// "more than one `super`" continuation both [`resolve_leading_segments`]
/// and `module_graph::ReferenceCollector::resolve` need, once each has
/// already popped its own first, already-matched `super`. `None` if walking
/// up runs past the top of `parts`.
pub(crate) fn pop_leading_supers(
    parts: &mut Vec<String>,
    segments: &mut Vec<String>,
) -> Option<()> {
    while segments.first().map(String::as_str) == Some("super") {
        segments.remove(0);
        parts.pop()?;
    }
    Some(())
}

fn current_module_segments(current_module: &str) -> Vec<String> {
    if current_module.is_empty() {
        Vec::new()
    } else {
        current_module.split("::").map(str::to_string).collect()
    }
}

/// Collects every leaf path of a `use` tree as a flat segment chain,
/// including its leading identifier (`crate`, `super`, an external crate
/// name, ...) — mirrors `deps.rs`'s `DepItemCollector::walk_use_tree`, one
/// level shallower (it records the whole chain, not just one segment past a
/// target). A `use a::{b, c::d}` yields `[["a", "b"], ["a", "c", "d"]]`; a
/// glob `use a::*` yields `[["a"]]` (no synthetic wildcard segment).
/// `pub(crate)`: also used by `module_graph::ReferenceCollector`, which
/// needs the same leaf-segment walk over a `use` tree.
pub(crate) fn use_tree_leaf_segments(
    tree: &UseTree,
    acc: &mut Vec<String>,
    out: &mut Vec<Vec<String>>,
) {
    match tree {
        UseTree::Path(use_path) => {
            acc.push(use_path.ident.to_string());
            use_tree_leaf_segments(&use_path.tree, acc, out);
            acc.pop();
        }
        UseTree::Name(use_name) => {
            let mut leaf = acc.clone();
            leaf.push(use_name.ident.to_string());
            out.push(leaf);
        }
        UseTree::Rename(use_rename) => {
            let mut leaf = acc.clone();
            leaf.push(use_rename.ident.to_string());
            out.push(leaf);
        }
        UseTree::Glob(_) => out.push(acc.clone()),
        UseTree::Group(group) => {
            for item in &group.items {
                use_tree_leaf_segments(item, acc, out);
            }
        }
    }
}

/// Flattens a `syn::Path`'s identifier segments into owned strings — the
/// same shape [`use_tree_leaf_segments`] produces for one `use` leaf, just
/// for a path expression instead. `pub(crate)`: also used by
/// `module_graph::ReferenceCollector`, which needs the same extraction
/// before resolving a `visit_path` node.
pub(crate) fn path_segments(path: &syn::Path) -> Vec<String> {
    path.segments.iter().map(|s| s.ident.to_string()).collect()
}

/// Collects every `(line, forbidden target matched)` hit in one parsed file,
/// scanning `use` statements and `crate::`/`super::`-qualified path
/// expressions (see [`resolve_leading_segments`]).
struct ModuleBoundaryCollector<'a> {
    current_module: &'a str,
    forbidden: &'a [String],
    hits: Vec<(usize, String)>,
}

impl ModuleBoundaryCollector<'_> {
    fn record_if_forbidden(&mut self, segments: &[String], line: usize) {
        if let Some(forbidden) = self
            .forbidden
            .iter()
            .find(|forbidden| segments_match_forbidden(segments, forbidden))
        {
            self.hits.push((line, forbidden.clone()));
        }
    }
}

impl<'ast> Visit<'ast> for ModuleBoundaryCollector<'_> {
    fn visit_item_use(&mut self, node: &'ast ItemUse) {
        let mut leaves = Vec::new();
        use_tree_leaf_segments(&node.tree, &mut Vec::new(), &mut leaves);
        let line = node.span().start().line;
        for leaf in leaves {
            if let Some(resolved) = resolve_leading_segments(self.current_module, leaf) {
                self.record_if_forbidden(&resolved, line);
            }
        }
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        if let Some(resolved) = resolve_leading_segments(self.current_module, path_segments(node)) {
            self.record_if_forbidden(&resolved, node.span().start().line);
        }
        visit::visit_path(self, node);
    }
}

/// Evaluates one `[[module_boundary]]` rule against every source file of
/// `krate` whose derived module path (see [`module_path_for_file`]) falls
/// under `rule.from`. Files that fail to read or parse are silently skipped
/// — this is advisory (`bounded_semantic`, not a completeness proof)
/// evidence within the examined view, matching how `deps.rs`'s
/// `collect_used_items` treats the same failure mode. One finding per
/// violating file, at its earliest offending line — "a violation" is a file
/// referencing a forbidden module, not each individual reference.
fn evaluate_module_boundary_rule(rule: &ModuleBoundaryRule, krate: &CrateInfo) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (file, module_path) in files_with_module_path(krate) {
        if !module_path_under(&module_path, &rule.from) {
            continue;
        }
        let Ok(parsed) = crate::functions::read_and_parse_source(&file.path, |_| (), |_| ()) else {
            continue;
        };
        let ast = &parsed.ast;
        let mut collector = ModuleBoundaryCollector {
            current_module: &module_path,
            forbidden: &rule.forbidden,
            hits: Vec::new(),
        };
        collector.visit_file(ast);
        if let Some((line, forbidden)) = collector.hits.into_iter().min_by_key(|(line, _)| *line) {
            findings.push(module_boundary_finding(
                rule,
                &file.path,
                line,
                &module_path,
                &forbidden,
            ));
        }
    }
    findings
}

/// Renders a `module-boundary-violation` finding. `evidence_class` is
/// `bounded_semantic` — an explicitly configured edge over a heuristically
/// derived module view (see module docs "Module-level boundaries"), the
/// same class as `crate-boundary-violation` but with that extra unsureness
/// named honestly in `evidence`.
fn module_boundary_finding(
    rule: &ModuleBoundaryRule,
    file: &Path,
    line: usize,
    module_path: &str,
    forbidden: &str,
) -> Finding {
    let line = OneBasedLine::new(line).unwrap_or(OneBasedLine::FIRST);
    Finding {
        id: format!(
            "{MODULE_BOUNDARY_VIOLATION_RULE}:{}:{}:{line}",
            rule.name,
            file.display()
        )
        .into(),
        rule: MODULE_BOUNDARY_VIOLATION_RULE.into(),
        severity: Severity::Warn,
        location: Location {
            file: file.to_path_buf(),
            line,
            item_path: format!("{} [direct]: {module_path} -> {forbidden}", rule.name),
        },
        evidence_class: EvidenceClass::BoundedSemantic,
        origin: Origin::Code,
        evidence: Some(serde_json::json!({
            "module_path_resolution": "directory-convention heuristic, not module-graph resolution — e.g. #[path = \"...\"] attributes are not recognized"
        })),
        limitations: None,
        rule_level: None,
        caused_by: Vec::new(),
        causes: Vec::new(),
    }
}

/// Upper bound on the cycles [`find_cycles`] returns. The number of simple
/// cycles can grow exponentially with graph density; real crate and feature
/// graphs stay far below this, and a graph above it is already reported as
/// cyclic many times over.
const MAX_REPORTED_CYCLES: usize = 1000;

/// Finds every simple cycle in the whole `graph` (not scoped to any one rule),
/// up to [`MAX_REPORTED_CYCLES`]. Each DFS is rooted at the lexicographically
/// smallest node permitted in that traversal, so rotations of the same
/// directed cycle are produced once. The DFS only enters nodes that can still
/// reach the root, so dead-end branches are never explored.
pub fn find_cycles(graph: &CrateGraph) -> Vec<Vec<String>> {
    let mut node_names: Vec<String> = graph.edges.keys().cloned().collect();
    node_names.sort();

    let mut reverse: HashMap<&str, Vec<&str>> = HashMap::new();
    for (from, targets) in &graph.edges {
        for to in targets {
            reverse.entry(to.as_str()).or_default().push(from.as_str());
        }
    }

    struct Search<'a> {
        graph: &'a CrateGraph,
        start: &'a str,
        reaches_start: HashSet<&'a str>,
        visited: HashSet<String>,
        path: Vec<String>,
        cycles: &'a mut HashSet<Vec<String>>,
    }

    fn visit(search: &mut Search<'_>, current: &str) {
        let Some(neighbors) = search.graph.edges.get(current) else {
            return;
        };
        for neighbor in neighbors {
            if search.cycles.len() >= MAX_REPORTED_CYCLES {
                return;
            }
            if neighbor == search.start {
                let mut cycle = search.path.clone();
                cycle.push(search.start.to_string());
                search.cycles.insert(cycle);
            } else if search.reaches_start.contains(neighbor.as_str())
                && search.visited.insert(neighbor.clone())
            {
                search.path.push(neighbor.clone());
                visit(search, neighbor);
                search.path.pop();
                search.visited.remove(neighbor);
            }
        }
    }

    let mut found = HashSet::new();
    for start in &node_names {
        // Nodes (>= start) from which `start` is reachable.
        let mut reaches_start: HashSet<&str> = HashSet::new();
        let mut queue = vec![start.as_str()];
        while let Some(node) = queue.pop() {
            for &pred in reverse.get(node).map_or(&[][..], Vec::as_slice) {
                if pred >= start.as_str() && reaches_start.insert(pred) {
                    queue.push(pred);
                }
            }
        }
        let mut search = Search {
            graph,
            start,
            reaches_start,
            visited: HashSet::from([start.clone()]),
            path: vec![start.clone()],
            cycles: &mut found,
        };
        visit(&mut search, start);
    }

    let mut cycles: Vec<Vec<String>> = found.into_iter().collect();
    cycles.sort();
    cycles
}

/// Builds a `CrateGraph` over `package`'s own declared `[features]` table
/// (see module docs "`feature-graph-cycle`"): node = feature name, edge =
/// feature `a` implying feature `b`, restricted to implication-list entries
/// that exactly match another declared feature of this same package. A
/// `dep:foo`/`pkg/feat`/`pkg?/feat` entry names a dependency activation, not
/// a sibling feature — excluded, since it can never itself be a node in this
/// graph (it isn't a key in `package.features`), and resolving it further
/// would need cross-referencing `package.dependencies`, which this rule has
/// no need for.
fn feature_implication_graph(package: &cargo_metadata::Package) -> CrateGraph {
    let mut edges: HashMap<String, Vec<String>> = HashMap::new();
    for (feature_name, implications) in &package.features {
        let mut sibling_edges: Vec<String> = implications
            .iter()
            .filter(|name| package.features.contains_key(name.as_str()))
            .cloned()
            .collect();
        sibling_edges.sort();
        edges.insert(feature_name.clone(), sibling_edges);
    }
    CrateGraph { edges }
}

/// Runs `feature-graph-cycle` over every crate in the workspace rooted at
/// `manifest_path` (or the current directory's workspace, if `None`) — see
/// module docs "`feature-graph-cycle`" for why this is always-on rather than
/// routed through [`evaluate`]. One full `cargo metadata --no-deps` call,
/// same as [`build_crate_graph`].
pub fn feature_graph_cycles(
    manifest_path: Option<&Path>,
) -> Result<Vec<Finding>, BoundaryConfigError> {
    let metadata = workspace_metadata(manifest_path)?;

    let mut findings = Vec::new();
    for package in &metadata.packages {
        let graph = feature_implication_graph(package);
        let manifest = std::path::PathBuf::from(package.manifest_path.as_str());
        for cycle in find_cycles(&graph) {
            findings.push(feature_graph_cycle_finding(
                &cycle,
                &manifest,
                &package.name,
            ));
        }
    }
    findings.sort_by(|a, b| a.id.as_str().cmp(b.id.as_str()));
    Ok(findings)
}

/// Builds a `feature-graph-cycle` finding. Its evidence class is
/// `derived_fact` — unlike [`DEPENDENCY_CYCLE_RULE`]'s `bounded_semantic`
/// (scoped to the loaded workspace's own crate graph, which could in
/// principle have edges outside what was examined), a single package's own
/// `[features]` table is fully self-contained: `cargo_metadata` reports it
/// completely, with no partial-view caveat to hedge with (see module docs
/// "`feature-graph-cycle`").
fn feature_graph_cycle_finding(
    cycle: &[String],
    manifest_path: &Path,
    package_name: &str,
) -> Finding {
    let path_str = cycle.join(" -> ");
    Finding::new(
        format!("{FEATURE_GRAPH_CYCLE_RULE}:{package_name}:{path_str}"),
        FEATURE_GRAPH_CYCLE_RULE,
        Severity::Warn,
        Location {
            file: manifest_path.to_path_buf(),
            line: cycle.first().map_or(OneBasedLine::FIRST, |feature| {
                crate::manifest::feature_line(manifest_path, feature)
            }),
            item_path: format!("{package_name}: {path_str}"),
        },
        EvidenceClass::DerivedFact,
        Origin::Code,
        Some(serde_json::json!({
            "package": package_name,
            "cycle": cycle,
        })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempDir;
    use std::path::PathBuf;

    fn write_crate(dir: &TempDir, name: &str, deps: &[(&str, &str)]) {
        std::fs::create_dir_all(dir.join(name).join("src")).unwrap();
        let mut manifest =
            format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n");
        if !deps.is_empty() {
            manifest.push_str("\n[dependencies]\n");
            for (dep_name, rel_path) in deps {
                manifest.push_str(&format!("{dep_name} = {{ path = \"{rel_path}\" }}\n"));
            }
        }
        std::fs::write(dir.join(name).join("Cargo.toml"), manifest).unwrap();
        std::fs::write(
            dir.join(name).join("src/lib.rs"),
            format!("pub fn {name}() {{}}\n"),
        )
        .unwrap();
    }

    fn write_workspace_manifest(dir: &TempDir, members: &[&str]) {
        let members_toml = members
            .iter()
            .map(|m| format!("\"{m}\""))
            .collect::<Vec<_>>()
            .join(", ");
        std::fs::write(
            dir.join("Cargo.toml"),
            format!("[workspace]\nmembers = [{members_toml}]\nresolver = \"2\"\n"),
        )
        .unwrap();
    }

    fn rule(name: &str, from: &[&str], reach: Reach) -> BoundaryRule {
        BoundaryRule {
            name: name.to_string(),
            from: from.iter().map(|s| s.to_string()).collect(),
            forbidden: Vec::new(),
            required: Vec::new(),
            reach,
            allow_empty: false,
        }
    }

    #[test]
    fn transitive_forbidden_violation_reports_the_shortest_path() {
        let dir = TempDir::new("boundaries-transitive");
        write_crate(&dir, "ui", &[("core", "../core")]);
        write_crate(&dir, "core", &[("db", "../db")]);
        write_crate(&dir, "db", &[]);
        write_workspace_manifest(&dir, &["ui", "core", "db"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let mut r = rule("ui-must-not-touch-db", &["ui"], Reach::Transitive);
        r.forbidden = vec!["db".to_string()];
        let config = BoundaryConfig {
            boundaries: vec![r],
            crate_profiles: Vec::new(),
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert_eq!(result.findings.len(), 1);
        let finding = &result.findings[0];
        assert_eq!(finding.rule, BOUNDARY_VIOLATION_RULE);
        assert_eq!(finding.severity, Severity::Fail);
        assert!(finding.location.item_path.contains("ui -> core -> db"));
        assert_eq!(finding.location.file, dir.join("ui").join("Cargo.toml"));
        assert_eq!(
            finding.location.line, 7,
            "the line of ui's dependency on core"
        );
    }

    #[test]
    fn direct_reach_does_not_flag_a_transitive_only_dependency() {
        let dir = TempDir::new("boundaries-direct-no-violation");
        write_crate(&dir, "ui", &[("core", "../core")]);
        write_crate(&dir, "core", &[("db", "../db")]);
        write_crate(&dir, "db", &[]);
        write_workspace_manifest(&dir, &["ui", "core", "db"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let mut r = rule("ui-must-not-touch-db-direct", &["ui"], Reach::Direct);
        r.forbidden = vec!["db".to_string()];
        let config = BoundaryConfig {
            boundaries: vec![r],
            crate_profiles: Vec::new(),
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert!(result.findings.is_empty());
    }

    #[test]
    fn crate_boundary_violation_fires_regardless_of_cfg_gating_on_the_dependency_declaration() {
        // `crate-boundary-violation` is deliberately scoped to what
        // `cargo_metadata` reports for a crate's declared dependencies (see
        // module docs) — it never inspects the actual code, so it cannot be
        // cfg-aware either. `cargo metadata` (without `--filter-platform`,
        // which `build_crate_graph` never passes) reports every
        // `[target.'cfg(...)'.dependencies]` entry unconditionally,
        // regardless of the host running judge. This test documents that: a
        // dependency gated to `cfg(target_os = "windows")` still produces a
        // graph edge — and therefore still fires the rule — even though this
        // test itself does not run on Windows.
        let dir = TempDir::new("boundaries-cfg-gated-dependency");
        std::fs::create_dir_all(dir.join("ui").join("src")).unwrap();
        std::fs::write(
            dir.join("ui").join("Cargo.toml"),
            "[package]\nname = \"ui\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[target.'cfg(target_os = \"windows\")'.dependencies]\ndb = { path = \"../db\" }\n",
        )
        .unwrap();
        std::fs::write(dir.join("ui").join("src/lib.rs"), "pub fn ui() {}\n").unwrap();
        write_crate(&dir, "db", &[]);
        write_workspace_manifest(&dir, &["ui", "db"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let mut r = rule("ui-must-not-touch-db", &["ui"], Reach::Direct);
        r.forbidden = vec!["db".to_string()];
        let config = BoundaryConfig {
            boundaries: vec![r],
            crate_profiles: Vec::new(),
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].rule, BOUNDARY_VIOLATION_RULE);
    }

    #[test]
    fn required_rule_violates_when_unreachable() {
        let dir = TempDir::new("boundaries-required-missing");
        write_crate(&dir, "core", &[]);
        write_crate(&dir, "io-abstraction", &[]);
        write_workspace_manifest(&dir, &["core", "io-abstraction"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let mut r = rule("core-needs-approved-io", &["core"], Reach::Direct);
        r.required = vec!["io-abstraction".to_string()];
        let config = BoundaryConfig {
            boundaries: vec![r],
            crate_profiles: Vec::new(),
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert_eq!(result.findings.len(), 1);
        assert_eq!(result.findings[0].rule, BOUNDARY_VIOLATION_RULE);
    }

    #[test]
    fn required_rule_passes_when_reachable_direct() {
        let dir = TempDir::new("boundaries-required-direct-ok");
        write_crate(&dir, "io-abstraction", &[]);
        write_crate(&dir, "core", &[("io-abstraction", "../io-abstraction")]);
        write_workspace_manifest(&dir, &["core", "io-abstraction"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let mut r = rule("core-needs-approved-io", &["core"], Reach::Direct);
        r.required = vec!["io-abstraction".to_string()];
        let config = BoundaryConfig {
            boundaries: vec![r],
            crate_profiles: Vec::new(),
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert!(result.findings.is_empty());
    }

    #[test]
    fn required_rule_passes_when_reachable_transitively() {
        let dir = TempDir::new("boundaries-required-transitive-ok");
        write_crate(&dir, "io-abstraction", &[]);
        write_crate(&dir, "core", &[("mid", "../mid")]);
        write_crate(&dir, "mid", &[("io-abstraction", "../io-abstraction")]);
        write_workspace_manifest(&dir, &["core", "mid", "io-abstraction"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let mut r = rule("core-needs-approved-io", &["core"], Reach::Transitive);
        r.required = vec!["io-abstraction".to_string()];
        let config = BoundaryConfig {
            boundaries: vec![r],
            crate_profiles: Vec::new(),
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert!(result.findings.is_empty());
    }

    #[test]
    fn a_rule_naming_an_unknown_crate_is_a_config_error_by_default() {
        let dir = TempDir::new("boundaries-unknown-crate");
        write_crate(&dir, "ui", &[]);
        write_workspace_manifest(&dir, &["ui"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let mut r = rule("ui-must-not-touch-db", &["ui"], Reach::Transitive);
        r.forbidden = vec!["db".to_string()]; // "db" isn't a workspace crate
        let config = BoundaryConfig {
            boundaries: vec![r],
            crate_profiles: Vec::new(),
            ..Default::default()
        };

        let err = evaluate(&workspace, &config).unwrap_err();
        assert!(matches!(err, BoundaryConfigError::UnknownCrate { .. }));
    }

    #[test]
    fn internal_crates_naming_an_unknown_crate_is_a_config_error() {
        let dir = TempDir::new("boundaries-internal-crates-unknown");
        write_crate(&dir, "ui", &[]);
        write_workspace_manifest(&dir, &["ui"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            internal_crates: vec!["not-a-workspace-crate".to_string()],
            crate_profiles: Vec::new(),
            ..Default::default()
        };

        let err = evaluate(&workspace, &config).unwrap_err();
        assert!(matches!(err, BoundaryConfigError::UnknownCrate { .. }));

        // `validate_internal_crates` (the entry point `run_api_surface` uses,
        // since `internal-leak` is evaluated by `cargo judge api-surface`,
        // not `cargo judge boundaries`) must reject the same config the same
        // way.
        let err = validate_internal_crates(&workspace, &config).unwrap_err();
        assert!(matches!(err, BoundaryConfigError::UnknownCrate { .. }));
    }

    #[test]
    fn internal_crates_naming_a_real_workspace_crate_is_accepted() {
        let dir = TempDir::new("boundaries-internal-crates-known");
        write_crate(&dir, "ui", &[]);
        write_crate(&dir, "other", &[]);
        write_workspace_manifest(&dir, &["ui", "other"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            internal_crates: vec!["other".to_string()],
            crate_profiles: Vec::new(),
            ..Default::default()
        };

        assert!(evaluate(&workspace, &config).is_ok());
        assert!(validate_internal_crates(&workspace, &config).is_ok());
    }

    #[test]
    fn a_misspelled_boundary_key_is_a_parse_error() {
        let parsed = toml::from_str::<BoundaryConfig>(
            "[[boundary]]\nname = \"x\"\nfrom = [\"ui\"]\nforbiden = [\"db\"]\nreach = \"direct\"\n",
        );
        assert!(parsed.is_err());
    }

    #[test]
    fn a_boundary_rule_without_forbidden_or_required_is_rejected() {
        let config = BoundaryConfig {
            boundaries: vec![rule("never-fires", &["ui"], Reach::Direct)],
            ..Default::default()
        };
        let crate_names = HashSet::from(["ui"]);
        assert!(matches!(
            validate_config(&config, &crate_names),
            Err(BoundaryConfigError::EmptyBoundaryRule(name)) if name == "never-fires"
        ));
    }

    #[test]
    fn allow_empty_permits_a_rule_naming_an_unknown_crate() {
        let dir = TempDir::new("boundaries-unknown-crate-allowed");
        write_crate(&dir, "ui", &[]);
        write_workspace_manifest(&dir, &["ui"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let mut r = rule("ui-must-not-touch-db", &["ui"], Reach::Transitive);
        r.forbidden = vec!["db".to_string()];
        r.allow_empty = true;
        let config = BoundaryConfig {
            boundaries: vec![r],
            crate_profiles: Vec::new(),
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();
        assert!(result.findings.is_empty());
    }

    #[test]
    fn a_real_circular_workspace_produces_exactly_one_deduped_cycle_finding() {
        // Verified separately that `cargo metadata --no-deps` parses a
        // circular path-dependency workspace without error even though it
        // wouldn't build — so this goes through the real ingest/metadata
        // pipeline rather than a synthetic CrateGraph.
        let dir = TempDir::new("boundaries-cycle");
        write_crate(&dir, "a", &[("b", "../b")]);
        write_crate(&dir, "b", &[("a", "../a")]);
        write_workspace_manifest(&dir, &["a", "b"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();
        let config = BoundaryConfig::default();

        let result = evaluate(&workspace, &config).unwrap();

        let cycle_findings: Vec<_> = result
            .findings
            .iter()
            .filter(|f| f.rule == DEPENDENCY_CYCLE_RULE)
            .collect();
        assert_eq!(cycle_findings.len(), 1);
        assert_eq!(cycle_findings[0].severity, Severity::Warn);
        let location = &cycle_findings[0].location;
        assert_eq!(location.file, dir.join("a").join("Cargo.toml"));
        assert_eq!(location.line, 7, "the line of a's dependency on b");
    }

    #[test]
    fn dependency_cycle_fires_for_a_cycle_formed_only_through_a_dev_dependency() {
        // `CrateGraph::edges`'s doc comment states dependency `kind`
        // (normal/dev/build) doesn't matter — every kind counts as an
        // architectural edge. This documents that in practice: `a` depends
        // on `b` normally, `b` depends on `a` only as a `[dev-dependencies]`
        // entry (which never causes a real build-graph cycle, since dev-deps
        // aren't used to build `b` itself) — `dependency-cycle` still fires,
        // because `build_crate_graph` does not distinguish dependency kinds.
        let dir = TempDir::new("boundaries-dev-dependency-cycle");
        std::fs::create_dir_all(dir.join("a").join("src")).unwrap();
        std::fs::write(
            dir.join("a").join("Cargo.toml"),
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nb = { path = \"../b\" }\n",
        )
        .unwrap();
        std::fs::write(dir.join("a").join("src/lib.rs"), "pub fn a() {}\n").unwrap();
        std::fs::create_dir_all(dir.join("b").join("src")).unwrap();
        std::fs::write(
            dir.join("b").join("Cargo.toml"),
            "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dev-dependencies]\na = { path = \"../a\" }\n",
        )
        .unwrap();
        std::fs::write(dir.join("b").join("src/lib.rs"), "pub fn b() {}\n").unwrap();
        write_workspace_manifest(&dir, &["a", "b"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();
        let config = BoundaryConfig::default();

        let result = evaluate(&workspace, &config).unwrap();

        let cycle_findings: Vec<_> = result
            .findings
            .iter()
            .filter(|f| f.rule == DEPENDENCY_CYCLE_RULE)
            .collect();
        assert_eq!(cycle_findings.len(), 1);
    }

    #[test]
    fn find_cycles_dedupes_rotations_of_the_same_cycle() {
        let mut edges = HashMap::new();
        edges.insert("a".to_string(), vec!["b".to_string()]);
        edges.insert("b".to_string(), vec!["c".to_string()]);
        edges.insert("c".to_string(), vec!["a".to_string()]);
        let graph = CrateGraph { edges };

        let cycles = find_cycles(&graph);

        assert_eq!(cycles.len(), 1);
        assert_eq!(
            cycles[0],
            vec![
                "a".to_string(),
                "b".to_string(),
                "c".to_string(),
                "a".to_string()
            ]
        );
    }

    #[test]
    fn find_cycles_stops_at_the_cap_on_a_dense_graph() {
        let names: Vec<String> = (0..14).map(|i| format!("n{i:02}")).collect();
        let edges = names
            .iter()
            .map(|from| {
                let targets = names.iter().filter(|to| *to != from).cloned().collect();
                (from.clone(), targets)
            })
            .collect();

        let cycles = find_cycles(&CrateGraph { edges });

        assert_eq!(cycles.len(), MAX_REPORTED_CYCLES);
    }

    #[test]
    fn find_cycles_returns_empty_for_an_acyclic_graph() {
        let mut edges = HashMap::new();
        edges.insert("a".to_string(), vec!["b".to_string()]);
        edges.insert("b".to_string(), vec!["c".to_string()]);
        edges.insert("c".to_string(), vec![]);
        let graph = CrateGraph { edges };

        assert!(find_cycles(&graph).is_empty());
    }

    #[test]
    fn find_cycles_reports_overlapping_cycles() {
        let graph = CrateGraph {
            edges: HashMap::from([
                ("a".to_string(), vec!["b".to_string(), "c".to_string()]),
                ("b".to_string(), vec!["c".to_string()]),
                ("c".to_string(), vec!["a".to_string()]),
            ]),
        };

        let cycles = find_cycles(&graph);

        assert_eq!(
            cycles,
            vec![
                vec!["a", "b", "c", "a"]
                    .into_iter()
                    .map(str::to_string)
                    .collect::<Vec<_>>(),
                vec!["a", "c", "a"]
                    .into_iter()
                    .map(str::to_string)
                    .collect::<Vec<_>>(),
            ]
        );
    }

    // -- feature-graph-cycle --

    fn write_crate_with_features(dir: &TempDir, features_block: &str) -> PathBuf {
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("Cargo.toml"),
            format!(
                "[package]\nname = \"fixture\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n{features_block}\n"
            ),
        )
        .unwrap();
        std::fs::write(dir.join("src/lib.rs"), "pub fn hello() {}\n").unwrap();
        dir.join("Cargo.toml")
    }

    #[test]
    fn feature_graph_cycles_fires_for_a_two_feature_cycle() {
        let dir = TempDir::new("boundaries-feature-cycle-two");
        let manifest = write_crate_with_features(&dir, "[features]\na = [\"b\"]\nb = [\"a\"]\n");

        let findings = feature_graph_cycles(Some(&manifest)).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, FEATURE_GRAPH_CYCLE_RULE);
        assert_eq!(findings[0].evidence_class, EvidenceClass::DerivedFact);
        assert!(findings[0].is_gating());
        let cycle = findings[0].evidence.as_ref().unwrap()["cycle"].clone();
        assert_eq!(cycle, serde_json::json!(["a", "b", "a"]));
        assert_eq!(findings[0].location.line, 7, "the line of feature a");
    }

    /// The registry's curated `example.before` for this rule (see
    /// `rule_registry::RULE_REGISTRY`) must itself still trigger the rule —
    /// this is what keeps a landing-page-facing example from silently
    /// drifting away from what judge actually flags.
    #[test]
    fn feature_graph_cycle_registry_example_still_triggers_the_rule() {
        let example = crate::rule_registry::lookup(FEATURE_GRAPH_CYCLE_RULE)
            .expect("feature-graph-cycle has a registry entry")
            .example
            .expect("feature-graph-cycle has a curated example")
            .before;
        let dir = TempDir::new("boundaries-feature-cycle-registry-example");
        let manifest = write_crate_with_features(&dir, example);

        let findings = feature_graph_cycles(Some(&manifest)).unwrap();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule, FEATURE_GRAPH_CYCLE_RULE);
    }

    #[test]
    fn feature_graph_cycles_returns_empty_for_an_acyclic_feature_graph() {
        let dir = TempDir::new("boundaries-feature-cycle-acyclic");
        let manifest =
            write_crate_with_features(&dir, "[features]\ndefault = []\na = []\nfull = [\"a\"]\n");

        let findings = feature_graph_cycles(Some(&manifest)).unwrap();

        assert!(findings.is_empty());
    }

    #[test]
    fn feature_graph_cycles_ignores_dependency_activation_entries() {
        // "dep:foo" and "bar/baz" name dependency activations, not sibling
        // features — neither is a key in this package's own `[features]`
        // table, so they must not be treated as graph edges (and must not
        // cause an error just because "foo"/"bar" aren't declared features).
        let dir = TempDir::new("boundaries-feature-cycle-dep-activation");
        let manifest = write_crate_with_features(
            &dir,
            "[features]\na = [\"dep:foo\", \"bar/baz\"]\n\n[dependencies]\nfoo = { version = \"1\", optional = true }\nbar = \"1\"\n",
        );

        let findings = feature_graph_cycles(Some(&manifest)).unwrap();

        assert!(findings.is_empty());
    }

    #[test]
    fn feature_graph_cycles_errors_for_a_nonexistent_manifest() {
        let err = feature_graph_cycles(Some(Path::new("/nonexistent/judge-test/Cargo.toml")))
            .unwrap_err();
        assert!(matches!(err, BoundaryConfigError::Metadata(_)));
    }

    #[test]
    fn to_dot_renders_nodes_and_edges_in_sorted_order() {
        let graph = CrateGraph {
            edges: HashMap::from([
                ("b".to_string(), vec!["a".to_string()]),
                ("a".to_string(), vec![]),
            ]),
        };

        assert_eq!(
            graph.to_dot(),
            "digraph crates {\n  \"a\";\n  \"b\";\n  \"b\" -> \"a\";\n}\n"
        );
    }

    #[test]
    fn to_dot_declares_an_isolated_crate_with_no_edges() {
        let graph = CrateGraph {
            edges: HashMap::from([("lonely".to_string(), vec![])]),
        };

        assert_eq!(graph.to_dot(), "digraph crates {\n  \"lonely\";\n}\n");
    }

    #[test]
    fn to_mermaid_sanitizes_hyphenated_crate_names_into_node_ids() {
        let graph = CrateGraph {
            edges: HashMap::from([
                ("cargo-judge".to_string(), vec!["judge-mcp".to_string()]),
                ("judge-mcp".to_string(), vec![]),
            ]),
        };

        assert_eq!(
            graph.to_mermaid(),
            "flowchart TD\n  cargo_judge[\"cargo-judge\"]\n  judge_mcp[\"judge-mcp\"]\n  cargo_judge --> judge_mcp\n"
        );
    }

    #[test]
    fn to_mermaid_declares_an_isolated_crate_with_no_edges() {
        let graph = CrateGraph {
            edges: HashMap::from([("lonely".to_string(), vec![])]),
        };

        assert_eq!(graph.to_mermaid(), "flowchart TD\n  lonely[\"lonely\"]\n");
    }

    #[test]
    fn toml_from_str_round_trips_a_judge_toml_fixture() {
        let source = r#"
[[boundary]]
name = "ui-must-not-touch-db"
from = ["ui"]
forbidden = ["db"]
reach = "transitive"

[[boundary]]
name = "core-needs-approved-io"
from = ["core"]
required = ["io-abstraction"]
reach = "direct"
allow_empty = false
"#;
        let config: BoundaryConfig = toml::from_str(source).unwrap();

        assert_eq!(config.boundaries.len(), 2);
        assert_eq!(config.boundaries[0].name, "ui-must-not-touch-db");
        assert_eq!(config.boundaries[0].from, vec!["ui".to_string()]);
        assert_eq!(config.boundaries[0].forbidden, vec!["db".to_string()]);
        assert!(config.boundaries[0].required.is_empty());
        assert_eq!(config.boundaries[0].reach, Reach::Transitive);
        assert!(!config.boundaries[0].allow_empty);

        assert_eq!(config.boundaries[1].name, "core-needs-approved-io");
        assert_eq!(
            config.boundaries[1].required,
            vec!["io-abstraction".to_string()]
        );
        assert_eq!(config.boundaries[1].reach, Reach::Direct);
        assert!(!config.boundaries[1].allow_empty);
    }

    #[test]
    fn toml_from_str_round_trips_crate_profiles() {
        let source = r#"
[[crate_profile]]
name = "lenient"
crates = ["parser"]
deduction_multiplier = 0.5

[[crate_profile]]
name = "strict"
crates = ["cli"]
"#;
        let config: BoundaryConfig = toml::from_str(source).unwrap();

        assert_eq!(config.crate_profiles.len(), 2);
        assert_eq!(config.crate_profiles[0].name, "lenient");
        assert_eq!(config.crate_profiles[0].crates, vec!["parser".to_string()]);
        assert_eq!(config.crate_profiles[0].deduction_multiplier.value(), 0.5);
        // Missing `deduction_multiplier` defaults to 1.0.
        assert_eq!(config.crate_profiles[1].deduction_multiplier.value(), 1.0);
    }

    #[test]
    fn toml_from_str_round_trips_catch_all_error_rule_config() {
        let source = r#"
[rules.catch-all-error]
allow-anyhow-at-boundary = true
"#;
        let config: BoundaryConfig = toml::from_str(source).unwrap();

        assert!(config.rules.catch_all_error.allow_anyhow_at_boundary);
    }

    #[test]
    fn rules_tables_accept_a_level_for_any_registered_rule() {
        let source = r#"
[rules.catch-all-error]
level = "advisory"
allow-anyhow-at-boundary = true

[rules.duplicate-code]
level = "off"

[rules.silent-default]
level = "gating"
"#;
        let config: BoundaryConfig = toml::from_str(source).unwrap();

        assert!(config.rules.catch_all_error.allow_anyhow_at_boundary);
        let levels = &config.rules.levels;
        assert_eq!(levels.get("catch-all-error"), Some(RuleLevel::Advisory));
        assert_eq!(levels.get("duplicate-code"), Some(RuleLevel::Off));
        assert_eq!(levels.get("silent-default"), Some(RuleLevel::Gating));
        assert_eq!(levels.get("swallowed-result"), None);
    }

    #[test]
    fn rules_tables_reject_unknown_ids_levels_and_keys() {
        for (source, named) in [
            ("[rules.no-such-rule]\nlevel = \"off\"\n", "no-such-rule"),
            ("[rules.duplicate-code]\nlevel = \"strict\"\n", "strict"),
            ("[rules.duplicate-code]\nlevle = \"off\"\n", "levle"),
        ] {
            let err = toml::from_str::<BoundaryConfig>(source)
                .expect_err("an invalid [rules.*] table must not parse")
                .to_string();
            assert!(err.contains(named), "{named}: {err}");
        }
    }

    #[test]
    fn missing_rules_table_defaults_to_false() {
        let config: BoundaryConfig = toml::from_str("").unwrap();

        assert!(!config.rules.catch_all_error.allow_anyhow_at_boundary);
    }

    #[test]
    fn boundary_config_error_source_preserves_the_metadata_error() {
        let err =
            build_crate_graph(Some(Path::new("/nonexistent/judge-test/Cargo.toml"))).unwrap_err();
        let source = std::error::Error::source(&err).expect("Metadata must carry a source");
        assert!(source.downcast_ref::<cargo_metadata::Error>().is_some());
    }

    #[test]
    fn toml_from_str_round_trips_a_layers_preset_fixture() {
        let source = r#"
[layers]
preset = "layered"
order = ["domain", "application", "infrastructure"]

[layers.assign]
"core-domain" = "domain"
"app-service" = "application"
"infra-io" = "infrastructure"
"#;
        let config: BoundaryConfig = toml::from_str(source).unwrap();

        let layers = config.layers.expect("layers table must be present");
        assert_eq!(layers.preset, LayerPreset::Layered);
        assert_eq!(
            layers.order,
            vec![
                "domain".to_string(),
                "application".to_string(),
                "infrastructure".to_string()
            ]
        );
        assert_eq!(
            layers.assign.get("core-domain").map(String::as_str),
            Some("domain")
        );
        assert!(layers.shared.is_none());
    }

    fn layers_config(
        preset: LayerPreset,
        order: &[&str],
        shared: Option<&str>,
        assign: &[(&str, &str)],
    ) -> LayersConfig {
        LayersConfig {
            preset,
            order: order.iter().map(|s| s.to_string()).collect(),
            shared: shared.map(str::to_string),
            assign: assign
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn layered_preset_flags_inner_layer_reaching_outer_layer() {
        let dir = TempDir::new("layers-layered-violation");
        write_crate(&dir, "core-domain", &[("app-service", "../app-service")]);
        write_crate(&dir, "app-service", &[]);
        write_crate(&dir, "infra-io", &[]);
        write_workspace_manifest(&dir, &["core-domain", "app-service", "infra-io"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            layers: Some(layers_config(
                LayerPreset::Layered,
                &["domain", "application", "infrastructure"],
                None,
                &[
                    ("core-domain", "domain"),
                    ("app-service", "application"),
                    ("infra-io", "infrastructure"),
                ],
            )),
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert_eq!(result.findings.len(), 1);
        let finding = &result.findings[0];
        assert_eq!(finding.rule, BOUNDARY_VIOLATION_RULE);
        assert!(
            finding
                .location
                .item_path
                .contains("core-domain -> app-service")
        );
        assert_eq!(
            finding.evidence,
            Some(serde_json::json!({ "source": "preset:layered" }))
        );
    }

    #[test]
    fn layered_preset_allows_outer_layer_reaching_inner_layer() {
        let dir = TempDir::new("layers-layered-allowed");
        write_crate(&dir, "core-domain", &[]);
        write_crate(&dir, "app-service", &[("core-domain", "../core-domain")]);
        write_crate(&dir, "infra-io", &[]);
        write_workspace_manifest(&dir, &["core-domain", "app-service", "infra-io"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            layers: Some(layers_config(
                LayerPreset::Layered,
                &["domain", "application", "infrastructure"],
                None,
                &[
                    ("core-domain", "domain"),
                    ("app-service", "application"),
                    ("infra-io", "infrastructure"),
                ],
            )),
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert!(result.findings.is_empty());
    }

    #[test]
    fn feature_sliced_preset_flags_cross_group_reference_but_allows_shared() {
        let dir = TempDir::new("layers-feature-sliced");
        write_crate(
            &dir,
            "feature-a",
            &[("feature-b", "../feature-b"), ("common", "../common")],
        );
        write_crate(&dir, "feature-b", &[("common", "../common")]);
        write_crate(&dir, "common", &[]);
        write_workspace_manifest(&dir, &["feature-a", "feature-b", "common"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            layers: Some(layers_config(
                LayerPreset::FeatureSliced,
                &[],
                Some("shared"),
                &[
                    ("feature-a", "group-a"),
                    ("feature-b", "group-b"),
                    ("common", "shared"),
                ],
            )),
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert_eq!(result.findings.len(), 1);
        let finding = &result.findings[0];
        assert_eq!(finding.rule, BOUNDARY_VIOLATION_RULE);
        assert!(
            finding
                .location
                .item_path
                .contains("feature-a -> feature-b")
        );
        assert_eq!(
            finding.evidence,
            Some(serde_json::json!({ "source": "preset:feature-sliced" }))
        );
    }

    #[test]
    fn hexagonal_preset_flags_core_reaching_adapters() {
        let dir = TempDir::new("layers-hexagonal");
        write_crate(&dir, "core-crate", &[("adapter-crate", "../adapter-crate")]);
        write_crate(&dir, "adapter-crate", &[("port-crate", "../port-crate")]);
        write_crate(&dir, "port-crate", &[]);
        write_workspace_manifest(&dir, &["core-crate", "adapter-crate", "port-crate"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            layers: Some(layers_config(
                LayerPreset::Hexagonal,
                &[],
                None,
                &[
                    ("core-crate", "core"),
                    ("adapter-crate", "adapters"),
                    ("port-crate", "ports"),
                ],
            )),
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert_eq!(result.findings.len(), 1);
        let finding = &result.findings[0];
        assert_eq!(finding.rule, BOUNDARY_VIOLATION_RULE);
        assert!(
            finding
                .location
                .item_path
                .contains("core-crate -> adapter-crate")
        );
        assert_eq!(
            finding.evidence,
            Some(serde_json::json!({ "source": "preset:hexagonal" }))
        );
    }

    /// Undecidable fixture (todo.md §17.5): `layers.assign` is a
    /// `HashMap<String, String>` (see [`LayersConfig::assign`]) -- every
    /// crate gets exactly one group/role, full stop. A small crate that
    /// legitimately straddles two roles at once (common in small
    /// workspaces -- e.g. a tiny crate that defines both a domain type
    /// *and* the port trait an adapter needs to call it) cannot be
    /// expressed at all: the user must pick a single classification, and
    /// [`generate_hexagonal_rules`] has no way to know that choice erases
    /// real information. This fixture proves it structurally: the exact
    /// same dependency graph -- `adapter-crate` depending directly on the
    /// dual-role `shared-types` crate -- flips between "gating
    /// boundary-violation" and "no violation at all" purely because of
    /// which single role was assigned to `shared-types` in config, with the
    /// actual code and its actual dependency edges unchanged between the
    /// two runs. The same single-valued-role limitation applies identically
    /// to `layered`'s and `feature-sliced`'s `assign` (todo.md §9, all
    /// three presets share this one `LayersConfig::assign` field) -- this
    /// fixture stands in for all three rather than repeating the same root
    /// cause three times.
    #[test]
    fn hexagonal_preset_cannot_express_a_crate_that_legitimately_holds_two_roles_at_once() {
        let dir = TempDir::new("layers-hexagonal-dual-role");
        write_crate(&dir, "core-domain", &[]);
        write_crate(&dir, "shared-types", &[]);
        write_crate(
            &dir,
            "adapter-crate",
            &[
                ("shared-types", "../shared-types"),
                ("port-iface", "../port-iface"),
            ],
        );
        write_crate(&dir, "port-iface", &[]);
        write_workspace_manifest(
            &dir,
            &["core-domain", "shared-types", "adapter-crate", "port-iface"],
        );

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        // Classification A: the dual-role crate is assigned to "core" --
        // its domain-type half. `adapter-crate`'s real, intentional
        // dependency on it (to reach the port trait it also defines) is now
        // indistinguishable from an adapter illegitimately reaching into
        // the domain core.
        let config_core = BoundaryConfig {
            layers: Some(layers_config(
                LayerPreset::Hexagonal,
                &[],
                None,
                &[
                    ("core-domain", "core"),
                    ("shared-types", "core"),
                    ("adapter-crate", "adapters"),
                    ("port-iface", "ports"),
                ],
            )),
            ..Default::default()
        };
        let result_core = evaluate(&workspace, &config_core).unwrap();
        assert_eq!(result_core.findings.len(), 1, "{:?}", result_core.findings);
        assert!(
            result_core.findings[0]
                .location
                .item_path
                .contains("adapter-crate -> shared-types"),
            "classified as core, the adapter's legitimate use of the crate's port half now \
             reads as a domain-boundary violation: {:?}",
            result_core.findings[0]
        );

        // Classification B: the exact same crate, the exact same
        // dependency graph, assigned to "ports" instead -- its port half.
        // The identical edge now satisfies the "adapters must reach ports"
        // wiring and produces zero findings.
        let config_ports = BoundaryConfig {
            layers: Some(layers_config(
                LayerPreset::Hexagonal,
                &[],
                None,
                &[
                    ("core-domain", "core"),
                    ("shared-types", "ports"),
                    ("adapter-crate", "adapters"),
                    ("port-iface", "ports"),
                ],
            )),
            ..Default::default()
        };
        let result_ports = evaluate(&workspace, &config_ports).unwrap();
        assert!(
            result_ports.findings.is_empty(),
            "classified as ports, the identical edge is now the expected \
             adapters-reach-ports wiring: {:?}",
            result_ports.findings
        );
    }

    #[test]
    fn unknown_crate_in_layers_assign_is_a_config_error() {
        let dir = TempDir::new("layers-unknown-crate");
        write_crate(&dir, "ui", &[]);
        write_workspace_manifest(&dir, &["ui"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            layers: Some(layers_config(
                LayerPreset::Layered,
                &["domain", "application"],
                None,
                &[("does-not-exist", "domain")],
            )),
            ..Default::default()
        };

        let err = evaluate(&workspace, &config).unwrap_err();
        assert!(matches!(err, BoundaryConfigError::UnknownCrate { .. }));
    }

    #[test]
    fn handwritten_boundary_rule_and_layers_preset_both_fire() {
        let dir = TempDir::new("layers-and-handwritten-boundary");
        write_crate(&dir, "ui", &[("db", "../db")]);
        write_crate(&dir, "db", &[]);
        write_crate(&dir, "core-domain", &[("app-service", "../app-service")]);
        write_crate(&dir, "app-service", &[]);
        write_workspace_manifest(&dir, &["ui", "db", "core-domain", "app-service"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let mut handwritten = rule("ui-must-not-touch-db", &["ui"], Reach::Direct);
        handwritten.forbidden = vec!["db".to_string()];
        let config = BoundaryConfig {
            boundaries: vec![handwritten],
            layers: Some(layers_config(
                LayerPreset::Layered,
                &["domain", "application"],
                None,
                &[("core-domain", "domain"), ("app-service", "application")],
            )),
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert_eq!(result.findings.len(), 2);
        let handwritten_finding = result
            .findings
            .iter()
            .find(|f| f.location.item_path.contains("ui -> db"))
            .expect("handwritten rule must still fire");
        assert!(handwritten_finding.evidence.is_none());

        let preset_finding = result
            .findings
            .iter()
            .find(|f| f.location.item_path.contains("core-domain -> app-service"))
            .expect("preset rule must also fire");
        assert_eq!(
            preset_finding.evidence,
            Some(serde_json::json!({ "source": "preset:layered" }))
        );
    }

    // --- [[module_boundary]] -------------------------------------------

    fn module_boundary_rule(
        name: &str,
        krate: &str,
        from: &str,
        forbidden: &[&str],
    ) -> ModuleBoundaryRule {
        ModuleBoundaryRule {
            name: name.to_string(),
            krate: krate.to_string(),
            from: from.to_string(),
            forbidden: forbidden.iter().map(|s| s.to_string()).collect(),
            reach: None,
        }
    }

    #[test]
    fn module_boundary_flags_a_forbidden_qualified_path_reference() {
        let dir = TempDir::new("module-boundary-violation");
        write_crate(&dir, "my-core", &[]);
        write_workspace_manifest(&dir, &["my-core"]);
        std::fs::write(
            dir.join("my-core/src/lib.rs"),
            "pub mod domain;\npub mod io;\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("my-core/src/domain")).unwrap();
        std::fs::write(
            dir.join("my-core/src/domain/mod.rs"),
            "pub fn run() {\n    crate::io::read_file();\n}\n",
        )
        .unwrap();
        std::fs::write(dir.join("my-core/src/io.rs"), "pub fn read_file() {}\n").unwrap();

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            module_boundaries: vec![module_boundary_rule(
                "domain-no-io",
                "my-core",
                "domain",
                &["io"],
            )],
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        let findings: Vec<_> = result
            .findings
            .iter()
            .filter(|f| f.rule == MODULE_BOUNDARY_VIOLATION_RULE)
            .collect();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Warn);
        assert_eq!(findings[0].evidence_class, EvidenceClass::BoundedSemantic);
        assert!(findings[0].location.item_path.contains("domain -> io"));
        assert!(findings[0].location.file.ends_with("src/domain/mod.rs"));
    }

    #[test]
    fn module_boundary_does_not_flag_a_domain_module_with_no_io_reference() {
        let dir = TempDir::new("module-boundary-clean");
        write_crate(&dir, "my-core", &[]);
        write_workspace_manifest(&dir, &["my-core"]);
        std::fs::write(
            dir.join("my-core/src/lib.rs"),
            "pub mod domain;\npub mod io;\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("my-core/src/domain")).unwrap();
        std::fs::write(
            dir.join("my-core/src/domain/mod.rs"),
            "pub fn run() -> u32 {\n    42\n}\n",
        )
        .unwrap();
        std::fs::write(dir.join("my-core/src/io.rs"), "pub fn read_file() {}\n").unwrap();

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            module_boundaries: vec![module_boundary_rule(
                "domain-no-io",
                "my-core",
                "domain",
                &["io"],
            )],
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert!(
            result
                .findings
                .iter()
                .all(|f| f.rule != MODULE_BOUNDARY_VIOLATION_RULE)
        );
    }

    #[test]
    fn module_boundary_does_not_flag_a_reference_from_outside_the_from_module() {
        let dir = TempDir::new("module-boundary-out-of-scope");
        write_crate(&dir, "my-core", &[]);
        write_workspace_manifest(&dir, &["my-core"]);
        std::fs::write(
            dir.join("my-core/src/lib.rs"),
            "pub mod application;\npub mod io;\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("my-core/src/application")).unwrap();
        std::fs::write(
            dir.join("my-core/src/application/mod.rs"),
            "pub fn run() {\n    crate::io::read_file();\n}\n",
        )
        .unwrap();
        std::fs::write(dir.join("my-core/src/io.rs"), "pub fn read_file() {}\n").unwrap();

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            module_boundaries: vec![module_boundary_rule(
                "domain-no-io",
                "my-core",
                "domain",
                &["io"],
            )],
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert!(
            result
                .findings
                .iter()
                .all(|f| f.rule != MODULE_BOUNDARY_VIOLATION_RULE)
        );
    }

    #[test]
    fn module_boundary_does_not_flag_a_self_qualified_path_reference() {
        // Module docs "Module-level boundaries" call out that module path
        // resolution only handles `crate::`/`super::`-leading paths (see
        // `resolve_leading_segments`) — `self::` is deliberately not one of
        // them. This documents the resulting false negative: a `self::`
        // qualified reference to something that would be a violation via
        // `crate::` is not recognized at all.
        let dir = TempDir::new("module-boundary-self-path");
        write_crate(&dir, "my-core", &[]);
        write_workspace_manifest(&dir, &["my-core"]);
        std::fs::write(
            dir.join("my-core/src/lib.rs"),
            "pub mod domain;\npub mod io;\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("my-core/src/domain")).unwrap();
        std::fs::write(
            dir.join("my-core/src/domain/mod.rs"),
            "pub fn run() {\n    self::io::read_file();\n}\n",
        )
        .unwrap();
        std::fs::write(dir.join("my-core/src/io.rs"), "pub fn read_file() {}\n").unwrap();

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            module_boundaries: vec![module_boundary_rule(
                "domain-no-io",
                "my-core",
                "domain",
                &["io"],
            )],
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert!(
            result
                .findings
                .iter()
                .all(|f| f.rule != MODULE_BOUNDARY_VIOLATION_RULE),
            "a `self::`-qualified reference is not resolved, so it is never flagged \
             even though the equivalent `crate::io::...` reference would be"
        );
    }

    #[test]
    fn module_boundary_misses_a_violation_in_a_file_relocated_via_path_attribute() {
        // Module docs "Module-level boundaries" call out that module path
        // resolution is a directory-convention heuristic, not `mod`-graph
        // resolution — a file wired in via `#[path = "..."]` is misplaced.
        // Here `src/domain/mod.rs` pulls in a submodule whose *physical*
        // file lives under `src/shared/`, via `#[path = "../shared/..."]`.
        // `module_path_for_file` resolves to `shared::domain_impl`
        // — not `domain::domain_impl`, its logical position. A rule scoped
        // to `from = "domain"` therefore never examines this file at all,
        // even though it contains a real forbidden `crate::io` reference.
        let dir = TempDir::new("module-boundary-path-attribute");
        write_crate(&dir, "my-core", &[]);
        write_workspace_manifest(&dir, &["my-core"]);
        std::fs::write(
            dir.join("my-core/src/lib.rs"),
            "pub mod domain;\npub mod io;\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("my-core/src/domain")).unwrap();
        std::fs::write(
            dir.join("my-core/src/domain/mod.rs"),
            "#[path = \"../shared/domain_impl.rs\"]\nmod domain_impl;\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("my-core/src/shared")).unwrap();
        std::fs::write(
            dir.join("my-core/src/shared/domain_impl.rs"),
            "pub fn run() {\n    crate::io::read_file();\n}\n",
        )
        .unwrap();
        std::fs::write(dir.join("my-core/src/io.rs"), "pub fn read_file() {}\n").unwrap();

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            module_boundaries: vec![module_boundary_rule(
                "domain-no-io",
                "my-core",
                "domain",
                &["io"],
            )],
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        assert!(
            result
                .findings
                .iter()
                .all(|f| f.rule != MODULE_BOUNDARY_VIOLATION_RULE),
            "the relocated file resolves to module path `shared::domain_impl`, \
             not `domain::domain_impl`, so it falls outside the rule's `from` scope \
             and the real crate::io reference inside it is missed"
        );
    }

    #[test]
    fn module_boundary_rule_naming_an_unknown_crate_is_a_config_error() {
        let dir = TempDir::new("module-boundary-unknown-crate");
        write_crate(&dir, "my-core", &[]);
        write_workspace_manifest(&dir, &["my-core"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            module_boundaries: vec![module_boundary_rule(
                "domain-no-io",
                "does-not-exist",
                "domain",
                &["io"],
            )],
            ..Default::default()
        };

        let err = evaluate(&workspace, &config).unwrap_err();
        assert!(matches!(err, BoundaryConfigError::UnknownCrate { .. }));
    }

    #[test]
    fn module_boundary_rule_with_empty_forbidden_is_a_config_error() {
        let dir = TempDir::new("module-boundary-empty-forbidden");
        write_crate(&dir, "my-core", &[]);
        write_workspace_manifest(&dir, &["my-core"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            module_boundaries: vec![module_boundary_rule(
                "domain-no-io",
                "my-core",
                "domain",
                &[],
            )],
            ..Default::default()
        };

        let err = evaluate(&workspace, &config).unwrap_err();
        assert!(matches!(err, BoundaryConfigError::InvalidModuleBoundary(_)));
    }

    #[test]
    fn module_boundary_rule_with_transitive_reach_is_a_config_error() {
        let dir = TempDir::new("module-boundary-transitive-reach");
        write_crate(&dir, "my-core", &[]);
        write_workspace_manifest(&dir, &["my-core"]);

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let mut rule = module_boundary_rule("domain-no-io", "my-core", "domain", &["io"]);
        rule.reach = Some(Reach::Transitive);
        let config = BoundaryConfig {
            module_boundaries: vec![rule],
            ..Default::default()
        };

        let err = evaluate(&workspace, &config).unwrap_err();
        match err {
            BoundaryConfigError::InvalidModuleBoundary(message) => {
                assert!(message.contains("direct reach"));
            }
            other => panic!("expected InvalidModuleBoundary, got {other:?}"),
        }
    }

    #[test]
    fn module_boundary_matches_nested_modules_under_from_by_prefix() {
        let dir = TempDir::new("module-boundary-nested");
        write_crate(&dir, "my-core", &[]);
        write_workspace_manifest(&dir, &["my-core"]);
        std::fs::write(
            dir.join("my-core/src/lib.rs"),
            "pub mod domain;\npub mod io;\n",
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("my-core/src/domain/inner")).unwrap();
        std::fs::write(dir.join("my-core/src/domain/mod.rs"), "pub mod inner;\n").unwrap();
        std::fs::write(
            dir.join("my-core/src/domain/inner/thing.rs"),
            "pub fn run() {\n    crate::io::read_file();\n}\n",
        )
        .unwrap();
        std::fs::write(dir.join("my-core/src/io.rs"), "pub fn read_file() {}\n").unwrap();

        let workspace = crate::ingest::load(Some(&dir.join("Cargo.toml"))).unwrap();

        let config = BoundaryConfig {
            module_boundaries: vec![module_boundary_rule(
                "domain-no-io",
                "my-core",
                "domain",
                &["io"],
            )],
            ..Default::default()
        };

        let result = evaluate(&workspace, &config).unwrap();

        let findings: Vec<_> = result
            .findings
            .iter()
            .filter(|f| f.rule == MODULE_BOUNDARY_VIOLATION_RULE)
            .collect();
        assert_eq!(findings.len(), 1);
        assert!(
            findings[0]
                .location
                .file
                .ends_with("src/domain/inner/thing.rs")
        );
    }

    #[test]
    fn module_path_for_file_resolves_directory_convention() {
        let root = Path::new("/ws/my-core");
        assert_eq!(
            module_path_for_file(root, Path::new("/ws/my-core/src/lib.rs")),
            Some(String::new())
        );
        assert_eq!(
            module_path_for_file(root, Path::new("/ws/my-core/src/main.rs")),
            Some(String::new())
        );
        assert_eq!(
            module_path_for_file(root, Path::new("/ws/my-core/src/bin/tool.rs")),
            Some(String::new())
        );
        assert_eq!(
            module_path_for_file(root, Path::new("/ws/my-core/src/domain.rs")),
            Some("domain".to_string())
        );
        assert_eq!(
            module_path_for_file(root, Path::new("/ws/my-core/src/domain/mod.rs")),
            Some("domain".to_string())
        );
        assert_eq!(
            module_path_for_file(root, Path::new("/ws/my-core/src/domain/inner/thing.rs")),
            Some("domain::inner::thing".to_string())
        );
        assert_eq!(
            module_path_for_file(root, Path::new("/ws/my-core/build.rs")),
            None
        );
    }
}
