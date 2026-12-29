//! Finds the line of a `Cargo.toml` that declares a dependency or feature, so
//! that a finding about it points there instead of at the top of the file.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use toml::Spanned;

use crate::finding::{Location, OneBasedLine};
use crate::ingest::{DeclaredDependency, DependencyKind, Workspace};

/// A manifest key (or string in an array) with its byte offset. Parsed
/// separately from the `toml::Value` the rules read, which has no positions.
#[derive(Default)]
struct Entry {
    offset: usize,
    text: Option<String>,
    children: BTreeMap<String, Entry>,
}

impl Entry {
    fn get(&self, key: &str) -> Option<&Entry> {
        self.children.get(key)
    }
}

impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct EntryVisitor;

        impl<'de> Visitor<'de> for EntryVisitor {
            type Value = Entry;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a manifest value")
            }

            fn visit_bool<E>(self, _: bool) -> Result<Entry, E> {
                Ok(Entry::default())
            }

            fn visit_i64<E>(self, _: i64) -> Result<Entry, E> {
                Ok(Entry::default())
            }

            fn visit_f64<E>(self, _: f64) -> Result<Entry, E> {
                Ok(Entry::default())
            }

            fn visit_str<E>(self, text: &str) -> Result<Entry, E> {
                Ok(Entry {
                    text: Some(text.to_string()),
                    ..Entry::default()
                })
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Entry, A::Error> {
                let mut entry = Entry::default();
                while let Some(item) = seq.next_element::<Spanned<Entry>>()? {
                    let offset = item.span().start;
                    if let Some(text) = item.into_inner().text {
                        entry.children.entry(text).or_insert(Entry {
                            offset,
                            ..Entry::default()
                        });
                    }
                }
                Ok(entry)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Entry, A::Error> {
                let mut entry = Entry::default();
                while let Some(key) = map.next_key::<Spanned<String>>()? {
                    // Free-form, and never the subject of a finding.
                    if key.get_ref() == "metadata" {
                        map.next_value::<IgnoredAny>()?;
                        continue;
                    }
                    let offset = key.span().start;
                    let child = Entry {
                        offset,
                        ..map.next_value()?
                    };
                    entry.children.insert(key.into_inner(), child);
                }
                Ok(entry)
            }
        }

        deserializer.deserialize_any(EntryVisitor)
    }
}

/// The declarations of one `Cargo.toml` with their lines.
struct Manifest {
    text: String,
    root: Entry,
}

impl Manifest {
    /// `None` for a file that cannot be read or parsed: the rules report that
    /// themselves, here it only means that no line is known.
    fn read(path: &Path) -> Option<Self> {
        let text = std::fs::read_to_string(path).ok()?;
        let root = toml::from_str(&text).ok()?;
        Some(Self { text, root })
    }

    fn line(&self, entry: &Entry) -> OneBasedLine {
        let line = self.text[..entry.offset].matches('\n').count() + 1;
        OneBasedLine::new(line).expect("line count starts at 1")
    }

    /// The entry `dep` was read from. Its key is the name used in code, which
    /// for a renamed dependency is not the package name.
    fn dependency(&self, dep: &DeclaredDependency) -> Option<&Entry> {
        let owner = match &dep.target {
            // Cargo reports the platform reformatted.
            Some(platform) => {
                let compact = |text: &str| text.replace(char::is_whitespace, "");
                let targets = &self.root.get("target")?.children;
                let mut found = targets
                    .iter()
                    .filter(|(name, _)| compact(name) == compact(platform));
                found.next()?.1
            }
            None => &self.root,
        };
        let names: &[&str] = match dep.kind {
            DependencyKind::Normal => &["dependencies"],
            DependencyKind::Development => &["dev-dependencies", "dev_dependencies"],
            DependencyKind::Build => &["build-dependencies", "build_dependencies"],
        };
        names
            .iter()
            .filter_map(|table| owner.get(table))
            .flat_map(|table| &table.children)
            .find(|(key, _)| key.replace('-', "_") == dep.code_identifier)
            .map(|(_, entry)| entry)
    }

    /// The first entry of any dependency table, `[workspace.dependencies]`
    /// included, that declares the package `name`.
    fn package(&self, name: &str) -> Option<&Entry> {
        let targets = self.root.get("target").into_iter();
        std::iter::once(&self.root)
            .chain(self.root.get("workspace"))
            .chain(targets.flat_map(|targets| targets.children.values()))
            .flat_map(|owner| {
                [
                    "dependencies",
                    "dev-dependencies",
                    "dev_dependencies",
                    "build-dependencies",
                    "build_dependencies",
                ]
                .into_iter()
                .filter_map(|table| owner.get(table))
            })
            .flat_map(|table| &table.children)
            .filter(|(key, entry)| match entry.get("package") {
                Some(package) => package.text.as_deref() == Some(name),
                None => key.as_str() == name,
            })
            .map(|(_, entry)| entry)
            .min_by_key(|entry| entry.offset)
    }
}

/// The line that declares `dep` in `manifest`, line 1 if it is not found.
pub(crate) fn dependency_line(manifest: &Path, dep: &DeclaredDependency) -> OneBasedLine {
    Manifest::read(manifest)
        .and_then(|manifest| Some(manifest.line(manifest.dependency(dep)?)))
        .unwrap_or(OneBasedLine::FIRST)
}

/// The line that turns on `feature` for `dep`, or the line of `dep` when the
/// feature is inherited from the workspace.
pub(crate) fn dependency_feature_line(
    manifest: &Path,
    dep: &DeclaredDependency,
    feature: &str,
) -> OneBasedLine {
    Manifest::read(manifest)
        .and_then(|manifest| {
            let entry = manifest.dependency(dep)?;
            let feature = entry
                .get("features")
                .and_then(|features| features.get(feature));
            Some(manifest.line(feature.unwrap_or(entry)))
        })
        .unwrap_or(OneBasedLine::FIRST)
}

/// The line that declares `feature` in the `[features]` table.
pub(crate) fn feature_line(manifest: &Path, feature: &str) -> OneBasedLine {
    Manifest::read(manifest)
        .and_then(|manifest| Some(manifest.line(manifest.root.get("features")?.get(feature)?)))
        .unwrap_or(OneBasedLine::FIRST)
}

/// The line of the `rust-version` a workspace promises: `[workspace.package]`
/// before `[package]`.
pub(crate) fn rust_version_line(manifest: &Path) -> OneBasedLine {
    Manifest::read(manifest)
        .and_then(|manifest| {
            let workspace = manifest.root.get("workspace");
            let entry = workspace
                .and_then(|workspace| workspace.get("package")?.get("rust-version"))
                .or_else(|| manifest.root.get("package")?.get("rust-version"))?;
            Some(manifest.line(entry))
        })
        .unwrap_or(OneBasedLine::FIRST)
}

/// The manifests of a workspace, for findings about a package rather than about
/// one crate's declaration of it.
pub(crate) struct WorkspaceManifests {
    root: PathBuf,
    manifests: Vec<(PathBuf, Manifest)>,
}

impl WorkspaceManifests {
    pub(crate) fn of(workspace: &Workspace) -> Self {
        let members = workspace.crates.iter();
        Self::read(
            &workspace.root,
            members.map(|krate| krate.manifest_path.clone()),
        )
    }

    pub(crate) fn read(workspace_root: &Path, members: impl IntoIterator<Item = PathBuf>) -> Self {
        let root = workspace_root.join("Cargo.toml");
        let mut paths: Vec<PathBuf> = members.into_iter().filter(|path| *path != root).collect();
        paths.sort();
        paths.insert(0, root.clone());
        let manifests = paths
            .into_iter()
            .filter_map(|path| Some((path.clone(), Manifest::read(&path)?)))
            .collect();
        Self { root, manifests }
    }

    /// The line that declares the package `name` as a dependency: in the root
    /// manifest or else in the first member that does. `None` if it only comes
    /// in through other packages.
    pub(crate) fn declaration(&self, name: &str) -> Option<Location> {
        self.manifests.iter().find_map(|(path, manifest)| {
            Some(Location {
                file: path.clone(),
                line: manifest.line(manifest.package(name)?),
                item_path: name.to_string(),
            })
        })
    }

    /// The [`declaration`](Self::declaration) of `name`, or the root manifest
    /// as a whole.
    pub(crate) fn location(&self, name: &str) -> Location {
        self.declaration(name).unwrap_or_else(|| Location {
            file: self.root.clone(),
            line: OneBasedLine::FIRST,
            item_path: name.to_string(),
        })
    }
}

/// The line of `manifest` that declares a dependency on the package `name`,
/// line 1 if it is not found.
pub(crate) fn package_line(manifest: &Path, name: &str) -> OneBasedLine {
    Manifest::read(manifest)
        .and_then(|manifest| Some(manifest.line(manifest.package(name)?)))
        .unwrap_or(OneBasedLine::FIRST)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::TempDir;

    #[test]
    fn declarations_are_found_in_every_notation() {
        let dir = TempDir::new("manifest-lines");
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("src/lib.rs"), "").unwrap();
        for name in ["plain", "renamed-dep", "dotted", "unix-only", "helper"] {
            std::fs::create_dir_all(dir.join(name).join("src")).unwrap();
            std::fs::write(dir.join(name).join("src/lib.rs"), "").unwrap();
            std::fs::write(
                dir.join(name).join("Cargo.toml"),
                format!(
                    "[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n\n\
                     [features]\none = []\ntwo = []\n"
                ),
            )
            .unwrap();
        }
        let path = dir.join("Cargo.toml");
        std::fs::write(
            &path,
            r#"[package]
name = "fixture"
version = "0.1.0"
rust-version = "1.85"

[package.metadata.release]
date = 2026-01-01

[features]
default = []
"fancy" = []

[dependencies]
plain = { path = "plain", features = [
    "one",
    "two",
] }
alias = { package = "renamed-dep", path = "renamed-dep" }
dotted.path = "dotted"

[target.'cfg(any(unix,windows))'.dependencies.unix-only]
path = "unix-only"

[dev-dependencies]
plain = { path = "plain" }

[build-dependencies]
helper = { path = "helper" }
"#,
        )
        .unwrap();

        let workspace = crate::ingest::load(Some(&path)).unwrap();
        let krate = workspace
            .crates
            .iter()
            .find(|krate| krate.name == "fixture")
            .unwrap();
        let mut lines: Vec<(usize, &str, DependencyKind)> = krate
            .dependencies
            .iter()
            .map(|dep| {
                (
                    dependency_line(&path, dep).get(),
                    dep.name.as_str(),
                    dep.kind,
                )
            })
            .collect();
        lines.sort_by_key(|(line, _, _)| *line);
        assert_eq!(
            lines,
            [
                (14, "plain", DependencyKind::Normal),
                (18, "renamed-dep", DependencyKind::Normal),
                (19, "dotted", DependencyKind::Normal),
                (21, "unix-only", DependencyKind::Normal),
                (25, "plain", DependencyKind::Development),
                (28, "helper", DependencyKind::Build),
            ]
        );

        let plain = krate
            .dependencies
            .iter()
            .find(|dep| dep.name == "plain" && dep.kind == DependencyKind::Normal)
            .unwrap();
        assert_eq!(dependency_feature_line(&path, plain, "two").get(), 16);
        assert_eq!(dependency_feature_line(&path, plain, "inherited").get(), 14);
        assert_eq!(feature_line(&path, "fancy").get(), 11);
        assert_eq!(rust_version_line(&path).get(), 4);

        assert_eq!(package_line(&path, "renamed-dep").get(), 18);
        assert_eq!(package_line(&path, "plain").get(), 14);
        assert_eq!(package_line(&path, "alias").get(), 1);
    }
}
