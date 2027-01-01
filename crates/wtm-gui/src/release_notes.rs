//! What changed in the running version, from the changelog built into the
//! program. Shown offline; the entries themselves are in English.

use eframe::egui::{self, RichText, Ui};

const CHANGELOG: &str = include_str!("../../../CHANGELOG.md");

/// One `### Added` / `### Fixed` … group of a release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub title: String,
    /// One entry per bullet, its wrapped lines joined.
    pub entries: Vec<String>,
}

/// The release headed `## [version]`, or `None` when the changelog has no
/// such section.
pub fn section(changelog: &str, version: &str) -> Option<(String, Vec<Group>)> {
    let mut lines = changelog.lines();
    let heading = lines.find(|l| {
        l.strip_prefix("## [")
            .and_then(|rest| rest.split(']').next())
            .is_some_and(|v| v == version)
    })?;
    let date = heading
        .split_once("] - ")
        .map(|(_, d)| d.trim().to_owned())
        .unwrap_or_default();
    let mut groups: Vec<Group> = Vec::new();
    for line in lines.take_while(|l| !l.starts_with("## ")) {
        if let Some(title) = line.strip_prefix("### ") {
            groups.push(Group {
                title: title.trim().to_owned(),
                entries: Vec::new(),
            });
        } else if let Some(group) = groups.last_mut() {
            let text = line.trim();
            if let Some(entry) = line.strip_prefix("- ") {
                group.entries.push(entry.trim().to_owned());
            } else if !text.is_empty()
                && let Some(last) = group.entries.last_mut()
            {
                last.push(' ');
                last.push_str(text);
            }
        }
    }
    groups.retain(|g| !g.entries.is_empty());
    Some((date, groups))
}

/// Whether the built-in changelog includes a section for the running version.
/// Silent maintenance releases intentionally omit a changelog section.
#[cfg(test)]
pub(crate) fn has_current_notes() -> bool {
    current().is_some()
}

/// The running version's notes, or the unreleased ones in a development build.
fn current() -> Option<(String, String, Vec<Group>)> {
    let version = env!("CARGO_PKG_VERSION");
    section(CHANGELOG, version)
        .map(|(date, groups)| (version.to_owned(), date, groups))
        .or_else(|| {
            section(CHANGELOG, "Unreleased")
                .map(|(_, groups)| (version.to_owned(), String::new(), groups))
        })
}

/// Group titles of Keep a Changelog, in the interface language.
fn group_title(title: &str) -> &str {
    match title {
        "Added" => crate::i18n::tr("Added"),
        "Changed" => crate::i18n::tr("Changed"),
        "Fixed" => crate::i18n::tr("Fixed"),
        "Removed" => crate::i18n::tr("Removed"),
        "Security" => crate::i18n::tr("Security"),
        "Deprecated" => crate::i18n::tr("Deprecated"),
        other => other,
    }
}

/// `**bold**`, `*emphasis*`, `` `code` `` spans and `[text](target)` links of
/// an entry as plain text; a link shows its text.
fn plain(entry: &str) -> String {
    let text = entry.replace("**", "").replace(['*', '`'], "");
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        let link = after.find("](").and_then(|close| {
            let shown = &after[..close];
            let end = after[close + 2..].find(')')?;
            // Not a link: brackets inside, as in a TOML table name.
            (!shown.contains(['[', ']'])).then_some((close, close + 2 + end + 1))
        });
        match link {
            Some((close, next)) => {
                out.push_str(&rest[..open]);
                out.push_str(&after[..close]);
                rest = &after[next..];
            }
            None => {
                out.push_str(&rest[..=open]);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Extracts `(label, https_url)` markdown links from a changelog bullet so
/// official `https://` links render as clickable hyperlinks in the app.
fn https_links(entry: &str) -> Vec<(String, String)> {
    let mut links: Vec<(String, String)> = Vec::new();
    let mut rest = entry;
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        if let Some(close) = after.find("](") {
            let shown = &after[..close];
            let url_part = &after[close + 2..];
            if let Some(end) = url_part.find(')') {
                let target = url_part[..end].trim();
                if !shown.contains(['[', ']'])
                    && target.starts_with("https://")
                    && !links.iter().any(|(_, u)| u == target)
                {
                    let clean_label = shown.replace("**", "").replace(['*', '`'], "");
                    links.push((clean_label, target.to_owned()));
                }
                rest = &url_part[end + 1..];
                continue;
            }
        }
        rest = after;
    }
    links
}

/// A card with the notes of this version, its groups expandable.
pub fn show(ui: &mut Ui) {
    let Some((version, date, groups)) = current() else {
        return;
    };
    crate::theme::panel(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                RichText::new(crate::i18n::format("What's new in {0}", &[version]))
                    .strong()
                    .size(16.0),
            );
            if !date.is_empty() {
                ui.weak(date);
            }
        });
        let id = ui.make_persistent_id("release-notes-open");
        let mut open = ui.data(|d| d.get_temp::<Option<bool>>(id)).flatten();
        ui.horizontal(|ui| {
            if ui.small_button(crate::i18n::tr("Expand all")).clicked() {
                open = Some(true);
            }
            if ui.small_button(crate::i18n::tr("Collapse all")).clicked() {
                open = Some(false);
            }
        });
        for (i, group) in groups.iter().enumerate() {
            let header = egui::CollapsingHeader::new(format!(
                "{} ({})",
                group_title(&group.title),
                group.entries.len()
            ))
            .id_salt(("release-notes", i))
            .default_open(i == 0)
            .open(open);
            header.show(ui, |ui| {
                for entry in &group.entries {
                    ui.horizontal_top(|ui| {
                        ui.label("•");
                        ui.vertical(|ui| {
                            ui.add(egui::Label::new(plain(entry)).wrap());
                            let links = https_links(entry);
                            if !links.is_empty() {
                                ui.horizontal_wrapped(|ui| {
                                    for (label, url) in links {
                                        ui.hyperlink_to(label, url);
                                    }
                                });
                            }
                        });
                    });
                }
            });
        }
        // Expand/collapse all applies once; afterwards each group is free.
        ui.data_mut(|d| d.insert_temp::<Option<bool>>(id, None));
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "# Changelog\n\n## [Unreleased]\n\n### Added\n\n- Next thing.\n\n\
## [1.2.0] - 2026-01-02\n\n### Added\n\n- **Bold** first entry that\n  wraps onto two lines.\n\
- `code` second.\n\n### Fixed\n\n- A fix.\n\n### Removed\n\n## [1.1.0] - 2025-12-01\n\n### Added\n\n- Old.\n";

    #[test]
    fn a_release_section_ends_at_the_next_release_and_joins_wrapped_bullets() {
        let (date, groups) = section(SAMPLE, "1.2.0").unwrap();
        assert_eq!(date, "2026-01-02");
        assert_eq!(groups.len(), 2, "empty groups are dropped");
        assert_eq!(groups[0].title, "Added");
        assert_eq!(
            groups[0].entries,
            [
                "**Bold** first entry that wraps onto two lines.",
                "`code` second."
            ]
        );
        assert_eq!(groups[1].entries, ["A fix."]);
        assert_eq!(plain(&groups[0].entries[1]), "code second.");
        assert_eq!(plain("*Settings* → **AI**"), "Settings → AI");
        assert_eq!(
            plain(
                "**Core placement** ([design](docs/core-placement.md)). `[[pin]]` keeps [a](b) [c]"
            ),
            "Core placement (design). [[pin]] keeps a [c]"
        );
        assert_eq!(
            section(SAMPLE, "Unreleased").unwrap().1[0].entries,
            ["Next thing."]
        );
        assert!(section(SAMPLE, "9.9.9").is_none());
        // A version must match exactly, not as a prefix.
        assert!(section(SAMPLE, "1.2").is_none());
    }

    #[test]
    fn the_built_in_changelog_has_notes_for_this_build() {
        if let Some((_, _, groups)) = current() {
            assert!(groups.iter().any(|g| !g.entries.is_empty()));
        } else {
            // Silent maintenance releases have no section of their own; verify the
            // embedded changelog remains valid and non-empty.
            let (_, groups) = section(CHANGELOG, "4.0.1").expect("CHANGELOG.md has prior release");
            assert!(groups.iter().any(|g| !g.entries.is_empty()));
        }
    }
}
