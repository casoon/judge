//! `cargo judge skill`: the audit instructions for coding agents that ship with judge.

use crate::{CliError, CommandOutcome, SkillAction, SkillInstallOptions};
use std::io::Write;
use std::path::Path;

const NAME: &str = "crate-publish-audit";
const FILES: [(&str, &str); 3] = [
    (
        "SKILL.md",
        include_str!("../../skills/crate-publish-audit/SKILL.md"),
    ),
    (
        "references/defect-patterns.md",
        include_str!("../../skills/crate-publish-audit/references/defect-patterns.md"),
    ),
    (
        "scripts/crates_io.py",
        include_str!("../../skills/crate-publish-audit/scripts/crates_io.py"),
    ),
];

pub(crate) fn run_skill(
    action: SkillAction,
    out: &mut dyn Write,
) -> Result<CommandOutcome, CliError> {
    match action {
        SkillAction::Show => write!(out, "{}", FILES[0].1)?,
        SkillAction::Install(SkillInstallOptions { dir, force }) => {
            let dir = match dir {
                Some(dir) => dir,
                None => std::env::home_dir()
                    .ok_or_else(|| {
                        CliError::Config("no home directory; name one with --dir".to_string())
                    })?
                    .join(".claude/skills"),
            };
            install(&dir.join(NAME), force, out)?;
        }
    }
    Ok(CommandOutcome::Clean)
}

/// Checks every file before it writes one, so a refusal changes nothing.
fn install(target: &Path, force: bool, out: &mut dyn Write) -> Result<(), CliError> {
    let mut changed = Vec::new();
    for (name, _) in FILES
        .iter()
        .filter(|(name, text)| !is_current(&target.join(name), text))
    {
        if target.join(name).exists() {
            changed.push(*name);
        }
    }
    if !changed.is_empty() && !force {
        return Err(CliError::Config(format!(
            "{} differs from this version of judge ({}); --force overwrites it",
            target.display(),
            changed.join(", ")
        )));
    }
    for (name, text) in FILES {
        let path = target.join(name);
        if is_current(&path, text) {
            continue;
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&path, text)?;
    }
    writeln!(out, "{NAME} is installed in {}", target.display())?;
    Ok(())
}

fn is_current(path: &Path, text: &str) -> bool {
    std::fs::read(path).is_ok_and(|found| found == text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_keeps_changed_files_unless_forced() {
        let base = std::env::temp_dir().join(format!("judge-skill-{}", std::process::id()));
        let target = base.join(NAME);
        install(&target, false, &mut Vec::new()).unwrap();
        install(&target, false, &mut Vec::new()).unwrap();
        let skill = target.join("SKILL.md");
        std::fs::write(&skill, "mine").unwrap();
        std::fs::remove_file(target.join("scripts/crates_io.py")).unwrap();

        assert!(install(&target, false, &mut Vec::new()).is_err());
        assert_eq!(std::fs::read_to_string(&skill).unwrap(), "mine");
        assert!(!target.join("scripts/crates_io.py").exists());

        install(&target, true, &mut Vec::new()).unwrap();
        assert!(
            FILES
                .iter()
                .all(|(name, text)| is_current(&target.join(name), text))
        );
        std::fs::remove_dir_all(&base).unwrap();
    }

    /// The skill names leads by their JSON name, so a renamed one must fail here.
    #[test]
    fn the_skill_names_the_leads_that_exist() {
        use judge::publish::LeadKind;
        for kind in [
            LeadKind::StrSlice,
            LeadKind::AddressKey,
            LeadKind::BoundaryPanic,
            LeadKind::Recursion,
            LeadKind::SilentLimit,
            LeadKind::FloatParse,
            LeadKind::PlaceholderReplace,
            LeadKind::SilentDefault,
            LeadKind::ShiftInLoop,
        ] {
            let name = serde_json::to_string(&kind).unwrap();
            let name = name.trim_matches('"');
            assert!(FILES[0].1.contains(&format!("`{name}`")), "{name}");
            assert!(FILES[1].1.contains(&format!("`{name}`")), "{name}");
        }
    }
}
