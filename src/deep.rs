//! Deep Tier: semantic analysis via `ra_ap_ide`/`ra_ap_load-cargo` (see
//! todo.md §2.1). Gated behind the `deep` feature — a default (Fast Tier)
//! build never compiles or links rust-analyzer.
//!
//! This module is deliberately just the *loading* and *reference-counting*
//! primitives. It does not yet build the full production/tests/all
//! reachability graph or `unused-pub-workspace` detector (see todo.md §14.2
//! P1) — those are the next step, once this foundation is proven correct
//! against a real workspace.
//!
//! The `ra_ap_*` crates are rust-analyzer's own internals, republished as
//! libraries — the API is undocumented for external use and version-pinned
//! (`=0.0.342`) for exactly that reason (see todo.md §11 "ra_ap_*-Wartungslast").

use std::cell::OnceCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use ra_ap_hir::{MacroKind, ModuleDef, PathResolution, Semantics};
use ra_ap_ide::{
    Analysis, AnalysisHost, FilePosition, FileRange, FindAllRefsConfig, GotoDefinitionConfig,
    RaFixtureConfig, RootDatabase,
};
use ra_ap_load_cargo::{LoadCargoConfig, ProcMacroServerChoice};
use ra_ap_project_model::{
    CargoConfig, ProjectManifest, ProjectWorkspace, ProjectWorkspaceKind, TargetDirectoryConfig,
};
use ra_ap_syntax::ast::{self, HasAttrs, HasName};
use ra_ap_syntax::{AstNode, SyntaxKind, SyntaxNode, SyntaxToken};
use ra_ap_vfs::{AbsPathBuf, Vfs, VfsPath};

pub use ra_ap_ide::FileId;
pub use ra_ap_project_model::CargoFeatures;

#[derive(Debug)]
pub enum DeepError {
    /// The workspace failed to load (manifest discovery, `cargo metadata`,
    /// or build-script execution failed inside `ra_ap_load-cargo`).
    Load(Box<dyn std::error::Error + Send + Sync>),
    /// A semantic query was canceled — normally only happens if the
    /// underlying database was mutated concurrently, which this module
    /// never does after `load`, so in practice this indicates an internal
    /// rust-analyzer panic recovery, not a normal condition to retry.
    Cancelled(String),
    /// The queried position did not resolve to a symbol at all (whitespace,
    /// a comment, or `cfg`-inactive code, say) — rust-analyzer answered
    /// `None`, not an empty result set. Kept distinct from a resolved
    /// symbol with zero references: only the latter may mean "no
    /// references"; treating this as an empty set would let "symbol not
    /// resolvable" masquerade as dead code (see todo.md §15.1).
    UnresolvedSymbol(String),
    /// A path could not be converted into the absolute UTF-8 form the
    /// analysis vfs requires (it was relative, or not valid UTF-8). The
    /// panicking `AbsPathBuf::assert_utf8` conversion used to make this a
    /// library panic (see todo.md §15.2); now it is a propagatable error.
    InvalidPath(PathBuf),
    /// `--expand` only: the toolchain's proc-macro server could not be
    /// found or did not start. Never a silent fallback to the unexpanded
    /// load (issue #56).
    ProcMacroServer(String),
    /// `--expand` only: running the workspace's build scripts (`cargo
    /// check`) failed. Carries cargo's own diagnostics, which name the
    /// failing build script.
    BuildScripts(String),
}

impl std::fmt::Display for DeepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Load(err) => {
                // Print the whole cause chain inline, matching the anyhow
                // `{err:#}` rendering this message had before the source
                // error was kept structured (see todo.md §15.2).
                write!(f, "failed to load workspace for deep analysis: {err}")?;
                let mut source = err.source();
                while let Some(cause) = source {
                    write!(f, ": {cause}")?;
                    source = cause.source();
                }
                Ok(())
            }
            Self::Cancelled(msg) => write!(f, "semantic query canceled: {msg}"),
            Self::UnresolvedSymbol(position) => write!(
                f,
                "semantic query at {position} did not resolve to a symbol — not the same as a \
                 symbol with zero references"
            ),
            Self::InvalidPath(path) => write!(
                f,
                "path is not absolute UTF-8 and cannot be mapped into the analysis vfs: {}",
                path.display()
            ),
            Self::ProcMacroServer(msg) => {
                write!(f, "--expand: proc-macro server failed to start: {msg}")
            }
            Self::BuildScripts(msg) => {
                write!(f, "--expand: build script failed: {}", msg.trim_end())
            }
        }
    }
}

impl std::error::Error for DeepError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Load(err) => Some(err.as_ref()),
            Self::Cancelled(_)
            | Self::UnresolvedSymbol(_)
            | Self::InvalidPath(_)
            | Self::ProcMacroServer(_)
            | Self::BuildScripts(_) => None,
        }
    }
}

/// A loaded workspace, ready for semantic queries. Building this runs a full
/// `cargo metadata`-equivalent workspace load and crate-graph construction —
/// seconds to minutes depending on workspace size (see todo.md §2.1's Deep
/// Tier cost estimate), unlike the Fast Tier's milliseconds.
pub struct DeepContext {
    host: AnalysisHost,
    vfs: Vfs,
    expanded: bool,
    /// The `--expand` build's target directory, which holds the build-script
    /// outputs.
    build_output_dir: Option<PathBuf>,
    /// Call edges the call hierarchy misses (see [`HiddenCalls`]), collected
    /// on first use.
    hidden_calls: OnceCell<HiddenCalls>,
    /// Keeps the proc-macro server process alive for the lifetime of the
    /// analysis — expansions run lazily during queries. `None` without
    /// `--expand`.
    _proc_macro_server: Option<Box<dyn std::any::Any>>,
}

impl DeepContext {
    /// Loads `workspace_root` (a directory containing a `Cargo.toml`) into a
    /// fresh in-memory analysis database. No proc-macro server and no build
    /// script execution: both are real fidelity trade-offs (macro-generated
    /// references and `OUT_DIR` code won't be visible), accepted for now to
    /// keep the first working version simple — see todo.md §3.A's own
    /// "im Zweifel nicht melden" stance on proc-macro blind spots.
    ///
    /// `sysroot: Some(RustLibSource::Discover)` is load-bearing, not
    /// cosmetic: `CargoConfig::default()` leaves `sysroot: None`, which
    /// `ra_ap_project_model` treats as "load no standard library at all"
    /// (`Sysroot::empty()`), not "auto-detect". Without a sysroot, `std`
    /// traits like `Iterator` and `Fn`/`FnMut` are unresolvable, so any
    /// inference that has to flow *through* them comes back `{unknown}` —
    /// concretely, the parameter type of an unannotated closure passed to
    /// `Iterator::filter`/`.any()`/etc. (inferred from `Iterator::filter`'s
    /// own `FnMut` bound) can't be determined, which makes any method call
    /// inside that closure (e.g. `file.kind.is_locally_reportable()` inside
    /// `.filter(|file| ...)`) invisible to `find_all_refs`/goto-definition,
    /// while a plain function taking the same type by value/reference
    /// resolves fine. Free-function call resolution is unaffected because it
    /// never needs type inference at all (path-based name resolution), which
    /// is why this blind spot was only caught by `unused-pub-workspace`
    /// dogfooding against real iterator-heavy code, not by the free-function
    /// only fixture below.
    ///
    /// `set_test: true` is the other half of the same fix, not independent:
    /// once a real sysroot resolves `cfg` options for real (instead of the
    /// empty/absent set `Sysroot::empty()` implies), `cfg(test)` correctly
    /// evaluates to `false` for a normal (non-`cargo test`) load — which
    /// would silently make every `#[test]`-attributed function and anything
    /// gated by an explicit `#[cfg(test)]` (e.g. `#[cfg(test)] mod tests`)
    /// invisible to analysis, breaking `include_tests: true` call resolution
    /// (`crate::reachability::why_live`'s and `is_reachable_from_entry`'s
    /// own `incoming_calls`-based BFS). `set_test: true` keeps `#[test]`
    /// code visible regardless, matching what a normal IDE session expects.
    ///
    /// `features: CargoFeatures::All` (`--all-features`-equivalent) is a
    /// third, later fix for the same class of blind spot: without it, a
    /// `pub fn` reachable only through a non-default Cargo feature resolves
    /// fine (`Some`, not `None`) but has zero visible callers, so
    /// `find_all_refs` legitimately reports zero references and the item is
    /// flagged dead — a silent false positive, not an `analysis_incomplete`,
    /// because nothing about the query itself failed. That violates todo.md
    /// §3.A/§7's "im Zweifel nicht melden" stance just as much as the
    /// proc-macro blind spot above. Loading with every feature active closes
    /// this the same way a real `cargo build --all-features` (as CI commonly
    /// runs) would see the call. Consequence for callers:
    /// [`crate::finding::AnalysisUniverse`] must describe the Deep Tier's
    /// feature selection as "all", not "default" — see
    /// `AnalysisUniverse::deep`.
    pub fn load(workspace_root: &Path) -> Result<Self, DeepError> {
        Self::load_with_features(workspace_root, CargoFeatures::All)
    }

    /// Same as [`load`](Self::load), but with an explicit Cargo feature
    /// selection instead of the `--all-features`-equivalent `CargoFeatures::All`.
    /// Used by [`crate::rules::feature_matrix`]'s `feature-gated-dead-code`, which
    /// needs one fresh, fully re-loaded workspace per user-configured feature
    /// combination rather than every feature active at once — every other
    /// fidelity trade-off documented on `load` above (no proc-macro
    /// expansion, no build-script execution, real `sysroot`, `set_test:
    /// true`) applies here unchanged.
    pub fn load_with_features(
        workspace_root: &Path,
        features: CargoFeatures,
    ) -> Result<Self, DeepError> {
        Self::load_with(workspace_root, features, false)
    }

    /// The general loader behind [`load`](Self::load) and
    /// [`load_with_features`](Self::load_with_features). `expand: false` is
    /// the default fidelity documented on `load`. `expand: true` is the
    /// opt-in `--expand` mode (issue #56): it runs the workspace's build
    /// scripts (`cargo check`, which executes workspace code) so `OUT_DIR`
    /// code is visible, and starts the active toolchain's sysroot proc-macro
    /// server so derive/attribute macro output is expanded. Either step
    /// failing is an error ([`DeepError::BuildScripts`],
    /// [`DeepError::ProcMacroServer`]), never a silent fallback to the
    /// unexpanded load.
    pub fn load_with(
        workspace_root: &Path,
        features: CargoFeatures,
        expand: bool,
    ) -> Result<Self, DeepError> {
        let mut cargo_config = CargoConfig {
            sysroot: Some(ra_ap_project_model::RustLibSource::Discover),
            set_test: true,
            features,
            ..CargoConfig::default()
        };
        if !expand {
            let load_config = LoadCargoConfig {
                load_out_dirs_from_check: false,
                with_proc_macro_server: ProcMacroServerChoice::None,
                prefill_caches: false,
                num_worker_threads: 1,
                proc_macro_processes: 0,
            };

            let (db, vfs, _proc_macro_server) = ra_ap_load_cargo::load_workspace_at(
                workspace_root,
                &cargo_config,
                &load_config,
                &|_progress| {},
            )
            .map_err(|err| DeepError::Load(err.into()))?;

            return Ok(Self {
                host: AnalysisHost::with_database(db),
                vfs,
                expanded: false,
                build_output_dir: None,
                hidden_calls: OnceCell::new(),
                _proc_macro_server: None,
            });
        }

        // Build into `<target-dir>/rust-analyzer`, like rust-analyzer
        // itself, so the check does not invalidate the user's own build.
        cargo_config.target_dir_config = TargetDirectoryConfig::UseSubdirectory;
        let root = std::env::current_dir()
            .map_err(|err| DeepError::Load(err.into()))?
            .join(workspace_root);
        let root = validated_utf8_abs(&root)?;
        let manifest =
            ProjectManifest::discover_single(&root).map_err(|err| DeepError::Load(err.into()))?;
        let mut workspace = ProjectWorkspace::load(manifest, &cargo_config, &|_progress| {})
            .map_err(|err| DeepError::Load(err.into()))?;

        let build_output_dir = match &workspace.kind {
            ProjectWorkspaceKind::Cargo { cargo, .. } => {
                Some(PathBuf::from(cargo.target_directory().as_str()))
            }
            _ => None,
        };
        let build_scripts = workspace
            .run_build_scripts(&cargo_config, &|_progress| {})
            .map_err(|err| DeepError::BuildScripts(format!("{err:#}")))?;
        if let Some(error) = build_scripts.error() {
            return Err(DeepError::BuildScripts(error.to_string()));
        }
        workspace.set_build_scripts(build_scripts);

        let server_path = match workspace.find_sysroot_proc_macro_srv() {
            Some(Ok(path)) => path,
            Some(Err(err)) => return Err(DeepError::ProcMacroServer(format!("{err:#}"))),
            None => {
                return Err(DeepError::ProcMacroServer(
                    "no sysroot found for the active toolchain".to_string(),
                ));
            }
        };
        let load_config = LoadCargoConfig {
            load_out_dirs_from_check: true,
            with_proc_macro_server: ProcMacroServerChoice::Explicit(server_path.clone()),
            prefill_caches: false,
            num_worker_threads: 1,
            proc_macro_processes: 1,
        };
        let (db, vfs, proc_macro_server) =
            ra_ap_load_cargo::load_workspace(workspace, &cargo_config.extra_env, &load_config)
                .map_err(|err| DeepError::Load(err.into()))?;
        let Some(proc_macro_server) = proc_macro_server else {
            return Err(DeepError::ProcMacroServer(format!(
                "could not spawn {server_path}"
            )));
        };

        Ok(Self {
            host: AnalysisHost::with_database(db),
            vfs,
            expanded: true,
            build_output_dir,
            hidden_calls: OnceCell::new(),
            _proc_macro_server: Some(Box::new(proc_macro_server)),
        })
    }

    /// Call edges the call hierarchy misses (see [`HiddenCalls`]).
    pub(crate) fn hidden_calls(&self) -> &HiddenCalls {
        self.hidden_calls.get_or_init(|| collect_hidden_calls(self))
    }

    /// Whether this context was loaded with `--expand` (proc macros
    /// expanded, build-script outputs loaded).
    pub fn is_expanded(&self) -> bool {
        self.expanded
    }

    /// The vfs path of `file_id`, for files the loader indexed that are not
    /// workspace source files known to `crate::ingest` — build-script
    /// output in `OUT_DIR`, say. `None` for a virtual (non-filesystem) path.
    pub fn file_path(&self, file_id: FileId) -> Option<PathBuf> {
        self.vfs
            .file_path(file_id)
            .as_path()
            .map(|path| PathBuf::from(path.as_str()))
    }

    /// A read-only snapshot for running semantic queries against.
    pub fn analysis(&self) -> Analysis {
        self.host.analysis()
    }

    /// The raw database, for callers that need `hir::Semantics` directly —
    /// `Analysis`'s facade doesn't expose the lower-level HIR APIs needed for
    /// call-edge classification (see [`crate::reachability::CallKind`]).
    pub fn raw_database(&self) -> &ra_ap_ide::RootDatabase {
        self.host.raw_database()
    }

    /// Resolves an absolute file path to the `FileId` the loader assigned it.
    ///
    /// Three-way outcome, kept distinct because the two failure-shaped cases
    /// mean different things (todo.md §17.5): a path that is not absolute
    /// UTF-8 (see `validated_utf8_abs`) cannot name a vfs file at all and
    /// is a real error, `Err(DeepError::InvalidPath)` — this should not
    /// happen for any path built by `crate::ingest`, and callers may treat it
    /// as such. A path that *is* well-formed but was never indexed (e.g.
    /// excluded, or not part of a crate the loader discovered — see
    /// `crate::rules::feature_matrix`'s `#[cfg]`-exclusion case) is a legitimate,
    /// expected skip, `Ok(None)`, never an error. Otherwise `Ok(Some(_))`.
    pub fn file_id(&self, path: &Path) -> Result<Option<FileId>, DeepError> {
        let abs_path = validated_utf8_abs(path)?;
        let vfs_path = VfsPath::from(abs_path);
        Ok(self
            .vfs
            .file_id(&vfs_path)
            .map(|(file_id, _excluded)| file_id))
    }
}

/// Where a [`HiddenCall`] is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallOrigin {
    /// In the authored text at the call site.
    Authored,
    /// In the body of a `macro_rules!` macro expanded at the call site.
    MacroRules,
    /// In generated code: proc-macro output or a build-script file.
    Generated,
}

/// One call edge the call hierarchy (`incoming_calls`) cannot see.
#[derive(Debug, Clone)]
pub(crate) struct HiddenCall {
    /// The calling function's position — for a function that is itself
    /// produced by a macro, the start of the source range its name maps back
    /// to.
    pub(crate) caller: FilePosition,
    pub(crate) caller_name: String,
    /// The call site, mapped back to a real file.
    pub(crate) site: FileRange,
    pub(crate) origin: CallOrigin,
    pub(crate) caller_is_test: bool,
}

/// Call edges rust-analyzer's call hierarchy misses, keyed by the callee's
/// `(FileId, offset)`. Its reference search looks for the function's own name
/// in the authored text, so it does not find
///
/// - a call written in the body of a `macro_rules!` macro,
/// - a call through a renamed import (`use health::run as run_health`),
/// - with `--expand`, a call whose name only appears in proc-macro output
///   (e.g. the path in `#[serde(default = "path")]`) or in a build-script file
///   pulled in with `include!`.
///
/// Also holds the reverse direction for functions whose name only exists
/// after expansion: authored calls *into* them.
#[derive(Debug, Default)]
pub(crate) struct HiddenCalls {
    callers: HashMap<(FileId, u32), Vec<HiddenCall>>,
    unnamed_functions: HashSet<(FileId, u32)>,
    trait_impl_methods: HashSet<(FileId, u32)>,
}

impl HiddenCalls {
    /// The callers of the function at `key` the call hierarchy misses.
    pub(crate) fn callers_of(&self, key: (FileId, u32)) -> &[HiddenCall] {
        self.callers.get(&key).map_or(&[], Vec::as_slice)
    }

    /// Whether `key` stands for a function whose name does not appear in the
    /// authored text — the call hierarchy has no position to start from for it.
    pub(crate) fn is_unnamed_function(&self, key: (FileId, u32)) -> bool {
        self.unnamed_functions.contains(&key)
    }

    /// Trait-impl methods outside test code that a macro produces: like
    /// authored ones, they are called through the trait.
    pub(crate) fn trait_impl_methods(&self) -> &HashSet<(FileId, u32)> {
        &self.trait_impl_methods
    }
}

/// A local function with its [`HiddenCallCollector::function_key`].
type KeyedFunction = (ra_ap_hir::Function, (FileId, u32));

/// An expansion to search, and whether a proc macro or build script wrote it.
type Expansion = (SyntaxNode, CallOrigin);

/// Walks every local crate's macro expansions and renamed imports for the
/// calls listed at [`HiddenCalls`].
fn collect_hidden_calls(ctx: &DeepContext) -> HiddenCalls {
    let db = ctx.raw_database();
    ra_ap_hir::attach_db(db, || {
        let mut local_files = BTreeSet::new();
        for krate in ra_ap_hir::Crate::all(db) {
            if !krate.origin(db).is_local() {
                continue;
            }
            for module in krate.modules(db) {
                if let Some(file_id) = module.definition_source_file_id(db).file_id() {
                    local_files.insert(file_id.file_id(db));
                }
            }
        }

        let mut collector = HiddenCallCollector {
            ctx,
            db,
            sema: Semantics::new(db),
            calls: HiddenCalls::default(),
            other_names: HashMap::new(),
        };
        for &file_id in &local_files {
            let source = collector.sema.parse_guess_edition(file_id);
            let mut expansions: Vec<Expansion> = Vec::new();
            for node in source.syntax().descendants() {
                if let Some(use_tree) = ast::UseTree::cast(node.clone()) {
                    collector.record_renamed_import(&use_tree);
                }
                expansions.extend(collector.expansions_at(&node, CallOrigin::MacroRules));
            }
            // Macro calls inside an expansion (e.g. a proc macro emitting
            // `include!`) are expanded too, to a fixed depth.
            let mut depth = 0;
            while !expansions.is_empty() && depth < 4 {
                let mut nested = Vec::new();
                for (root, origin) in &expansions {
                    for node in root.descendants() {
                        if ast::MacroCall::can_cast(node.kind()) {
                            nested.extend(collector.expansions_at(&node, *origin));
                        }
                        if let Some(function) = ast::Fn::cast(node.clone()) {
                            collector.record_expanded_function(&function);
                        }
                        collector.record_expanded_call(&node, *origin);
                    }
                }
                expansions = nested;
                depth += 1;
            }
        }
        for &file_id in &local_files {
            collector.record_calls_by_other_name(file_id);
        }
        collector.calls
    })
}

struct HiddenCallCollector<'a> {
    ctx: &'a DeepContext,
    db: &'a RootDatabase,
    sema: Semantics<'a, RootDatabase>,
    calls: HiddenCalls,
    /// Functions callable by a name their definition does not show in the
    /// authored text — a renamed import, or a function a macro names — with
    /// their keys.
    other_names: HashMap<String, Vec<KeyedFunction>>,
}

impl HiddenCallCollector<'_> {
    /// The macro expansions rooted at `node`: a `macro_rules!` or built-in
    /// macro call and, with `--expand`, a derive-annotated ADT's custom
    /// derives, an item's attribute proc macro, or a function-like proc macro
    /// / `include!` call. Built-in derives and attributes are skipped.
    /// `origin` is that of the code `node` is in.
    fn expansions_at(&self, node: &SyntaxNode, origin: CallOrigin) -> Vec<Expansion> {
        let (sema, db) = (&self.sema, self.db);
        let mut expansions = Vec::new();
        if let Some(call) = ast::MacroCall::cast(node.clone())
            && let Some(mac) = sema.resolve_macro_call(&call)
        {
            let kind = mac.kind(db);
            let is_generator = kind == MacroKind::ProcMacro
                || (kind == MacroKind::DeclarativeBuiltIn && mac.name(db).as_str() == "include");
            if (!is_generator || self.ctx.is_expanded())
                && let Some(expansion) = sema.expand_macro_call(&call)
            {
                let origin = if is_generator {
                    CallOrigin::Generated
                } else {
                    origin
                };
                expansions.push((expansion.value, origin));
            }
        }
        if !self.ctx.is_expanded() {
            return expansions;
        }
        if let Some(adt) = ast::Adt::cast(node.clone()) {
            for meta in adt.attrs().filter_map(|attr| attr.meta()) {
                if let Some(derived) = sema.expand_derive_macro(&meta) {
                    let derived = derived.into_iter().flatten();
                    expansions.extend(derived.map(|it| (it.value, CallOrigin::Generated)));
                }
            }
        }
        if let Some(item) = ast::Item::cast(node.clone())
            && sema
                .resolve_attr_macro_call(&item)
                .is_some_and(|mac| mac.kind(db) == MacroKind::Attr)
            && let Some(expansion) = sema.expand_attr_macro(&item)
        {
            expansions.push((expansion.value.value, CallOrigin::Generated));
        }
        expansions
    }

    /// The source range `node` maps back to, and whether its text is written
    /// there. It is not when `node` maps into a build-script output file or
    /// onto other text: a macro call, a string literal, a derive attribute, …
    fn source_range(&self, node: &SyntaxNode) -> (FileRange, bool) {
        let range = self.sema.original_range(node);
        let file_id = range.file_id.file_id(self.db);
        let range = FileRange {
            file_id,
            range: range.range,
        };
        let is_build_output = self.ctx.build_output_dir.as_ref().is_some_and(|dir| {
            self.ctx
                .file_path(file_id)
                .is_some_and(|path| path.starts_with(dir))
        });
        if is_build_output {
            return (range, false);
        }
        let source = self.sema.parse_guess_edition(file_id);
        let text = source.syntax().text();
        let authored = range.range.end() <= text.len() && text.slice(range.range) == node.text();
        (range, authored)
    }

    /// The `(FileId, offset)` key of `function`'s name — the identifier start
    /// for an authored function, the start of the mapped-back range for one a
    /// macro produces.
    fn function_key(&self, function: ra_ap_hir::Function) -> Option<(FileId, u32)> {
        let source = self.sema.source(function)?;
        let range = self.sema.original_range(source.value.name()?.syntax());
        Some((range.file_id.file_id(self.db), range.range.start().into()))
    }

    /// Notes `use path::to::function as name`, so that calls to `name` count
    /// as calls to the function.
    fn record_renamed_import(&mut self, use_tree: &ast::UseTree) {
        if let Some(name) = use_tree.rename().and_then(|rename| rename.name())
            && let Some(path) = use_tree.path()
            && let Some(PathResolution::Def(ModuleDef::Function(function))) =
                self.sema.resolve_path(&path)
            && function
                .module(self.db)
                .krate(self.db)
                .origin(self.db)
                .is_local()
            && let Some(key) = self.function_key(function)
        {
            self.add_other_name(name.text().to_string(), function, key);
        }
    }

    fn add_other_name(&mut self, name: String, function: ra_ap_hir::Function, key: (FileId, u32)) {
        self.other_names
            .entry(name)
            .or_default()
            .push((function, key));
    }

    /// Notes a function found in an expansion: a trait-impl method as called
    /// through its trait, any other one whose name is not authored as
    /// callable by that name.
    fn record_expanded_function(&mut self, function: &ast::Fn) {
        let (Some(name), Some(def)) = (function.name(), self.sema.to_def(function)) else {
            return;
        };
        let (range, authored) = self.source_range(name.syntax());
        let key = (range.file_id, range.range.start().into());
        if !authored {
            self.calls.unnamed_functions.insert(key);
        }
        let ancestors = || self.sema.ancestors_with_macros(function.syntax().clone());
        let is_macro_layer = |node: &SyntaxNode| {
            matches!(
                node.kind(),
                SyntaxKind::MACRO_ITEMS | SyntaxKind::MACRO_CALL
            )
        };
        let in_trait_impl = ancestors()
            .skip(1)
            .find(|node| !is_macro_layer(node))
            .and_then(ast::AssocItemList::cast)
            .and_then(|list| list.syntax().parent())
            .and_then(ast::Impl::cast)
            .is_some_and(|imp| imp.trait_().is_some());
        if in_trait_impl {
            let in_test_module = ancestors()
                .filter_map(ast::Module::cast)
                .flat_map(|module| module.attrs())
                .any(|attr| attr.syntax().text().to_string().replace(' ', "") == "#[cfg(test)]");
            if !in_test_module {
                self.calls.trait_impl_methods.insert(key);
            }
        } else if !authored {
            self.add_other_name(name.text().to_string(), def, key);
        }
    }

    /// Records the call into a local function at `node` (a path expression or
    /// method call in an expansion) when it is not written at the source it
    /// maps back to — the call hierarchy finds it otherwise.
    fn record_expanded_call(&mut self, node: &SyntaxNode, origin: CallOrigin) {
        let site = if let Some(path_expr) = ast::PathExpr::cast(node.clone()) {
            path_expr
                .path()
                .and_then(|path| path.segment())
                .and_then(|segment| segment.name_ref())
        } else {
            ast::MethodCallExpr::cast(node.clone()).and_then(|call| call.name_ref())
        };
        let Some(site) = site else { return };
        let (range, authored) = self.source_range(site.syntax());
        if authored {
            return;
        }
        if let Some(callee) = resolve_function(&self.sema, &site)
            && callee
                .module(self.db)
                .krate(self.db)
                .origin(self.db)
                .is_local()
            && let Some(key) = self.function_key(callee)
        {
            self.push_call(key, &site, range, origin);
        }
    }

    /// Records the authored calls in `file_id` that use one of the
    /// `other_names`, inside macro arguments too.
    fn record_calls_by_other_name(&mut self, file_id: FileId) {
        let source = self.sema.parse_guess_edition(file_id);
        let tokens = source
            .syntax()
            .descendants_with_tokens()
            .filter_map(|element| element.into_token())
            .filter(|token| token.kind() == SyntaxKind::IDENT);
        for token in tokens {
            let Some(functions) = self.other_names.get(token.text()).cloned() else {
                continue;
            };
            let name_ref = |token: SyntaxToken| token.parent().and_then(ast::NameRef::cast);
            let sites: Vec<ast::NameRef> = match name_ref(token.clone()) {
                Some(site) => vec![site],
                None => {
                    let descended = self.sema.descend_into_macros_exact(token.clone());
                    descended.into_iter().filter_map(name_ref).collect()
                }
            };
            for site in sites {
                let Some(callee) = resolve_function(&self.sema, &site) else {
                    continue;
                };
                let Some((_, key)) = functions.iter().find(|(function, _)| *function == callee)
                else {
                    continue;
                };
                let range = FileRange {
                    file_id,
                    range: token.text_range(),
                };
                self.push_call(*key, &site, range, CallOrigin::Authored);
            }
        }
    }

    /// Records a call at `site` (mapped back to `range`) to the function at
    /// `callee`. A site outside any function has no caller to record.
    fn push_call(
        &mut self,
        callee: (FileId, u32),
        site: &ast::NameRef,
        range: FileRange,
        origin: CallOrigin,
    ) {
        let Some((name, caller)) = self
            .sema
            .ancestors_with_macros(site.syntax().clone())
            .find_map(ast::Fn::cast)
            .and_then(|function| Some((function.name()?, function)))
        else {
            return;
        };
        let (caller_range, _) = self.source_range(name.syntax());
        self.calls
            .callers
            .entry(callee)
            .or_default()
            .push(HiddenCall {
                caller: FilePosition {
                    file_id: caller_range.file_id,
                    offset: caller_range.range.start(),
                },
                caller_name: name.text().to_string(),
                site: range,
                origin,
                caller_is_test: self
                    .sema
                    .to_def(&caller)
                    .is_some_and(|def| def.is_test(self.db)),
            });
    }
}

/// The function a path expression or method call at `name_ref` resolves to.
pub(crate) fn resolve_function(
    sema: &Semantics<'_, RootDatabase>,
    name_ref: &ast::NameRef,
) -> Option<ra_ap_hir::Function> {
    let parent = name_ref.syntax().parent()?;
    if let Some(call) = ast::MethodCallExpr::cast(parent.clone()) {
        return sema.resolve_method_call(&call);
    }
    let path = parent.ancestors().find_map(ast::Path::cast)?;
    match sema.resolve_path(&path)? {
        PathResolution::Def(ModuleDef::Function(function)) => Some(function),
        _ => None,
    }
}

/// Fallibly converts `path` into the absolute UTF-8 form the analysis vfs
/// requires. This is the non-panicking replacement for
/// `AbsPathBuf::assert_utf8`, which panics on exactly these two conditions
/// (relative path, non-UTF-8 path) — both come back as
/// [`DeepError::InvalidPath`] instead (todo.md §15.2). In practice every path
/// reaching the Deep Tier comes from `crate::ingest` (`cargo metadata` targets
/// and a walk rooted at each absolute manifest directory), so it is always
/// absolute — this boundary exists so a caller-constructed path can never
/// panic the library.
pub(crate) fn validated_utf8_abs(path: &Path) -> Result<AbsPathBuf, DeepError> {
    if path.is_absolute() && path.to_str().is_some() {
        Ok(AbsPathBuf::assert_utf8(path.to_path_buf()))
    } else {
        Err(DeepError::InvalidPath(path.to_path_buf()))
    }
}

/// Runs `find_all_refs` at `position` with a consistent config, shared by
/// [`reference_count`] and [`referencing_files`]. `include_tests` mirrors
/// todo.md §3.A's "getrennte Graphen für production, tests und all": `false`
/// computes production-only reachability (test-only usages don't count),
/// `true` counts every usage.
///
/// Three-state, not two: `find_all_refs` answering `None` means the position
/// didn't resolve to a symbol at all, and comes back as
/// [`DeepError::UnresolvedSymbol`] — only a `Some` result (possibly empty)
/// may mean "no references".
fn find_refs(
    analysis: &Analysis,
    position: FilePosition,
    include_tests: bool,
) -> Result<Vec<ra_ap_ide::ReferenceSearchResult>, DeepError> {
    let config = FindAllRefsConfig {
        search_scope: None,
        ra_fixture: RaFixtureConfig::default(),
        exclude_imports: false,
        exclude_tests: !include_tests,
    };
    analysis
        .find_all_refs(position, &config)
        .map_err(|err| DeepError::Cancelled(format!("{err:?}")))?
        .ok_or_else(|| DeepError::UnresolvedSymbol(describe_position(position)))
}

/// The best identification of a `FilePosition` available without a
/// `DeepContext` (queries only carry an `Analysis`): the vfs-assigned file id
/// plus the byte offset. Used by [`DeepError::UnresolvedSymbol`].
pub(crate) fn describe_position(position: FilePosition) -> String {
    format!(
        "{:?}, byte offset {}",
        position.file_id,
        u32::from(position.offset)
    )
}

/// Counts genuine (non-declaration) references to the item at `position`,
/// across the whole loaded workspace crate graph. `0` means the item is
/// unreferenced anywhere the Deep Tier could see (see the fidelity
/// trade-offs on [`DeepContext::load`]).
pub fn reference_count(
    analysis: &Analysis,
    position: FilePosition,
    include_tests: bool,
) -> Result<usize, DeepError> {
    let results = find_refs(analysis, position, include_tests)?;
    Ok(results
        .iter()
        .flat_map(|result| result.references.values())
        .map(Vec::len)
        .sum())
}

/// Whether the item declared at `position` is compiled in under the loaded
/// `#[cfg]` state. The name of a switched-off item has no definition.
pub(crate) fn is_compiled_in(
    analysis: &Analysis,
    position: FilePosition,
) -> Result<bool, DeepError> {
    let config = GotoDefinitionConfig {
        ra_fixture: RaFixtureConfig::default(),
    };
    Ok(analysis
        .goto_definition(position, &config)
        .map_err(|err| DeepError::Cancelled(format!("{err:?}")))?
        .is_some_and(|targets| !targets.info.is_empty()))
}

/// The set of files that contain at least one genuine reference to the item
/// at `position` — the basis for cross-crate usage checks like
/// `unused-pub-workspace` (see [`crate::rules::dead_code`]): map each file back to
/// its owning crate, and check whether any of them differs from the item's
/// own defining crate.
pub fn referencing_files(
    analysis: &Analysis,
    position: FilePosition,
    include_tests: bool,
) -> Result<std::collections::HashSet<FileId>, DeepError> {
    let results = find_refs(analysis, position, include_tests)?;
    Ok(results
        .iter()
        .flat_map(|result| result.references.keys().copied())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempDir;

    /// Writes a tiny real crate with one referenced and one dead `pub fn`,
    /// loads it through the Deep Tier, and proves `find_all_refs` actually
    /// distinguishes the two — the load-bearing assumption every detector
    /// built on top of this module depends on.
    #[test]
    fn reference_count_distinguishes_used_from_dead_pub_items() {
        let dir = TempDir::new("deep-reference-count");
        std::fs::write(
            dir.join("Cargo.toml"),
            r#"
[package]
name = "deep-fixture"
version = "0.1.0"
edition = "2021"
"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let lib_source = r#"pub fn used() -> i32 {
    1
}

pub fn dead() -> i32 {
    2
}

pub fn caller() -> i32 {
    used()
}
"#;
        std::fs::write(dir.join("src/lib.rs"), lib_source).unwrap();

        let ctx = DeepContext::load(&dir).expect("deep tier should load a trivial crate");
        let analysis = ctx.analysis();
        let file_id = ctx
            .file_id(&dir.join("src/lib.rs"))
            .expect("path should be valid for the vfs")
            .expect("lib.rs should be indexed by the vfs");

        // Byte offset of the `used` identifier in `pub fn used`.
        let used_offset = lib_source.find("used").unwrap() as u32;
        // Byte offset of the `dead` identifier in `pub fn dead`.
        let dead_offset = lib_source.find("dead").unwrap() as u32;

        let used_refs = reference_count(
            &analysis,
            FilePosition {
                file_id,
                offset: used_offset.into(),
            },
            true,
        )
        .unwrap();
        let dead_refs = reference_count(
            &analysis,
            FilePosition {
                file_id,
                offset: dead_offset.into(),
            },
            true,
        )
        .unwrap();

        assert_eq!(
            dead_refs, 0,
            "`dead` has no callers and must show 0 references"
        );
        assert_eq!(used_refs, 1, "`used` is called once, from `caller`");

        // Piggybacked on the already-loaded (expensive) context: a relative
        // path used to panic inside `AbsPathBuf::assert_utf8` and must now be
        // a real `Err(InvalidPath)`, distinct from the legitimate `Ok(None)`
        // "not indexed" skip (todo.md §17.5).
        assert!(
            matches!(
                ctx.file_id(Path::new("src/lib.rs")),
                Err(DeepError::InvalidPath(path)) if path == Path::new("src/lib.rs")
            ),
            "a relative path names no vfs file and must be InvalidPath, not a panic"
        );
    }

    /// A relative path must come back as [`DeepError::InvalidPath`] from the
    /// conversion boundary — the panic-free half of todo.md §15.2. Tested
    /// directly against the conversion function: `analyze_workspace` itself
    /// never constructs such paths (ingest walks absolute manifest
    /// directories), so no integration path can reach this case.
    #[test]
    fn a_relative_path_is_an_invalid_path_error_not_a_panic() {
        let err = validated_utf8_abs(Path::new("src/lib.rs")).unwrap_err();
        assert!(
            matches!(&err, DeepError::InvalidPath(path) if path == Path::new("src/lib.rs")),
            "expected InvalidPath carrying the offending path, got: {err:?}"
        );
    }

    /// Same boundary, other panic condition: a non-UTF-8 path (constructible
    /// from raw bytes on unix) must be [`DeepError::InvalidPath`], not a
    /// panic.
    #[cfg(unix)]
    #[test]
    fn a_non_utf8_path_is_an_invalid_path_error_not_a_panic() {
        use std::os::unix::ffi::OsStrExt;

        let non_utf8 = Path::new(std::ffi::OsStr::from_bytes(b"/tmp/\xff-not-utf8.rs"));
        assert!(
            non_utf8.is_absolute() && non_utf8.to_str().is_none(),
            "fixture must isolate the UTF-8 condition from the absoluteness condition"
        );
        let err = validated_utf8_abs(non_utf8).unwrap_err();
        assert!(
            matches!(&err, DeepError::InvalidPath(path) if path == non_utf8),
            "expected InvalidPath carrying the offending path, got: {err:?}"
        );
    }

    /// Same load-bearing assumption as
    /// [`reference_count_distinguishes_used_from_dead_pub_items`], but for a
    /// *method* referenced from another file through an unannotated closure
    /// passed to a `std` iterator adaptor (`file.kind.is_locally_reportable()`
    /// inside `.filter(|file| ...)`) — the exact shape that undercounted to
    /// zero before `DeepContext::load` set an explicit `sysroot` (see the
    /// doc comment on `load`). A free-function-only fixture can't catch this
    /// class of bug because free-function call resolution never needs type
    /// inference; this one specifically exercises the loading config, not
    /// just the reference-counting logic.
    #[test]
    fn reference_count_distinguishes_used_from_dead_pub_items_for_methods_too() {
        let dir = TempDir::new("deep-reference-count-methods");
        std::fs::write(
            dir.join("Cargo.toml"),
            r#"
[package]
name = "deep-fixture"
version = "0.1.0"
edition = "2021"
"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(
            dir.join("src/lib.rs"),
            r#"pub mod a;
pub mod b;
"#,
        )
        .unwrap();
        let a_source = r#"#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Authored,
    Generated,
}

impl SourceKind {
    pub const fn used(self) -> bool {
        matches!(self, Self::Authored)
    }

    pub const fn dead(self) -> bool {
        matches!(self, Self::Generated)
    }
}

pub struct SourceFile {
    pub kind: SourceKind,
}
"#;
        std::fs::write(dir.join("src/a.rs"), a_source).unwrap();
        std::fs::write(
            dir.join("src/b.rs"),
            r#"use crate::a::SourceFile;

pub fn count_used(files: &[SourceFile]) -> usize {
    files.iter().filter(|file| file.kind.used()).count()
}
"#,
        )
        .unwrap();

        let ctx = DeepContext::load(&dir).expect("deep tier should load a trivial crate");
        let analysis = ctx.analysis();
        let file_id = ctx
            .file_id(&dir.join("src/a.rs"))
            .expect("path should be valid for the vfs")
            .expect("a.rs should be indexed by the vfs");

        // Byte offset of the `used` identifier in `pub const fn used`.
        let used_offset = a_source.find("used").unwrap() as u32;
        // Byte offset of the `dead` identifier in `pub const fn dead`.
        let dead_offset = a_source.find("dead").unwrap() as u32;

        let used_refs = referencing_files(
            &analysis,
            FilePosition {
                file_id,
                offset: used_offset.into(),
            },
            true,
        )
        .unwrap();
        let dead_refs = referencing_files(
            &analysis,
            FilePosition {
                file_id,
                offset: dead_offset.into(),
            },
            true,
        )
        .unwrap();

        assert_eq!(
            dead_refs.len(),
            0,
            "`dead` has no callers and must show 0 referencing files"
        );
        assert_eq!(
            used_refs.len(),
            1,
            "`used` is called once from b.rs, through an unannotated closure passed to \
             `Iterator::filter` — the shape that undercounted to zero without an explicit sysroot"
        );
    }

    /// A position that doesn't name a symbol (whitespace between items, the
    /// inside of a comment) must come back as
    /// [`DeepError::UnresolvedSymbol`], never as a resolved-but-empty
    /// result — `Ok(0)` here is exactly what would let "symbol not
    /// resolvable" turn into a dead-code finding downstream (todo.md §15.1).
    #[test]
    fn a_position_not_on_a_symbol_is_an_unresolved_error_not_zero_references() {
        let dir = TempDir::new("deep-unresolved-position");
        std::fs::write(
            dir.join("Cargo.toml"),
            r#"
[package]
name = "deep-fixture"
version = "0.1.0"
edition = "2021"
"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let lib_source = r#"// a comment, not a symbol
pub fn item() -> i32 {
    1
}
"#;
        std::fs::write(dir.join("src/lib.rs"), lib_source).unwrap();

        let ctx = DeepContext::load(&dir).expect("deep tier should load a trivial crate");
        let analysis = ctx.analysis();
        let file_id = ctx
            .file_id(&dir.join("src/lib.rs"))
            .expect("path should be valid for the vfs")
            .expect("lib.rs should be indexed by the vfs");

        // Strictly inside the leading comment's text.
        let comment_offset = lib_source.find("comment").unwrap() as u32;
        // Strictly inside the body's indentation whitespace (not on a token
        // boundary, where rust-analyzer would pick an adjacent token).
        let whitespace_offset = lib_source.find("    1").unwrap() as u32 + 1;

        for offset in [comment_offset, whitespace_offset] {
            let position = FilePosition {
                file_id,
                offset: offset.into(),
            };
            let count_err = reference_count(&analysis, position, true).unwrap_err();
            assert!(
                matches!(count_err, DeepError::UnresolvedSymbol(_)),
                "offset {offset} names no symbol and must be UnresolvedSymbol, got: {count_err:?}"
            );
            let files_err = referencing_files(&analysis, position, true).unwrap_err();
            assert!(
                matches!(files_err, DeepError::UnresolvedSymbol(_)),
                "offset {offset} names no symbol and must be UnresolvedSymbol, got: {files_err:?}"
            );
        }

        // The control: a real identifier with zero references stays a
        // successfully resolved empty result, not an error.
        let item_offset = lib_source.find("item").unwrap() as u32;
        let refs = reference_count(
            &analysis,
            FilePosition {
                file_id,
                offset: item_offset.into(),
            },
            true,
        )
        .unwrap();
        assert_eq!(refs, 0, "`item` resolves fine and simply has no references");
    }

    /// `set_test: true` is the other half of the load-bearing loading
    /// config, alongside `sysroot`: once a real sysroot resolves `cfg`
    /// options for real, `cfg(test)` correctly evaluates to `false` for a
    /// normal (non-`cargo test`) load — which would silently hide every
    /// `#[test]`-attributed function (and anything gated by an explicit
    /// `#[cfg(test)]`, e.g. `#[cfg(test)] mod tests { ... }`) from analysis,
    /// making calls originating inside test code invisible to
    /// `find_all_refs`/`incoming_calls` alike. `set_test: true` tells the
    /// loader to treat `#[test]` items as active regardless — see the doc
    /// comment on `load`. This guards the `include_tests: true` half of
    /// [`reference_count`]/[`referencing_files`], which callers like
    /// `crate::reachability::why_live`'s own test suite otherwise rely on
    /// silently.
    #[test]
    fn reference_count_sees_a_call_originating_inside_cfg_test_code() {
        let dir = TempDir::new("deep-reference-count-cfg-test");
        std::fs::write(
            dir.join("Cargo.toml"),
            r#"
[package]
name = "deep-fixture"
version = "0.1.0"
edition = "2021"
"#,
        )
        .unwrap();
        std::fs::create_dir_all(dir.join("src")).unwrap();
        let lib_source = r#"pub fn helper() -> i32 {
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_test() {
        helper();
    }
}
"#;
        std::fs::write(dir.join("src/lib.rs"), lib_source).unwrap();

        let ctx = DeepContext::load(&dir).expect("deep tier should load a trivial crate");
        let analysis = ctx.analysis();
        let file_id = ctx
            .file_id(&dir.join("src/lib.rs"))
            .expect("path should be valid for the vfs")
            .expect("lib.rs should be indexed by the vfs");
        let helper_offset = lib_source.find("helper").unwrap() as u32;
        let position = FilePosition {
            file_id,
            offset: helper_offset.into(),
        };

        let with_tests = reference_count(&analysis, position, true).unwrap();
        let without_tests = reference_count(&analysis, position, false).unwrap();

        assert_eq!(
            with_tests, 1,
            "the call inside `#[cfg(test)] mod tests` containing `#[test] fn a_test` must be \
             visible when include_tests is true"
        );
        assert_eq!(
            without_tests, 0,
            "the same call must not count in production-only mode"
        );
    }

    /// Issue #56: under `--expand` a failing build script is an error that
    /// names the build script — never a silent fallback to the unexpanded
    /// load. Without `--expand` the build script never runs.
    #[test]
    fn a_failing_build_script_is_an_expand_error_naming_it() {
        let dir = TempDir::new("deep-failing-build-rs");
        crate::test_util::write_failing_build_rs_fixture(&dir);

        DeepContext::load_with(&dir, CargoFeatures::All, false)
            .expect("without --expand the build script does not run");
        let Err(err) = DeepContext::load_with(&dir, CargoFeatures::All, true) else {
            panic!("a failing build script must fail the --expand load");
        };
        assert!(matches!(err, DeepError::BuildScripts(_)), "{err:?}");
        let message = err.to_string();
        assert!(
            message.contains("build script") && message.contains("failing-build"),
            "the error must name the failing build script: {message}"
        );
    }

    #[test]
    fn deep_error_load_source_preserves_the_underlying_error() {
        let err = DeepError::Load(Box::new(std::io::Error::other("boom")));
        let source = std::error::Error::source(&err).expect("Load must carry a source");
        assert!(source.downcast_ref::<std::io::Error>().is_some());
        assert_eq!(
            err.to_string(),
            "failed to load workspace for deep analysis: boom"
        );
        assert!(std::error::Error::source(&DeepError::InvalidPath(PathBuf::from("x"))).is_none());
    }
}
