//! Windowed, borderless, and full-screen game detection backed by Discord's
//! open-source Rich Presence detectable games master catalog plus known game
//! launcher library directories and engine shipping binary signatures.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const RAW_GAME_EXES: &str = include_str!("detectable_games_exes.txt");
const RAW_GAME_SUBPATHS: &str = include_str!("detectable_games_subpaths.txt");

/// Known game library directory markers (matches windowed, borderless, and fullscreen games).
pub const GAME_LIBRARY_PATH_MARKERS: &[&str] = &[
    "/steamapps/common/",
    "/epic games/",
    "/xboxgames/",
    "/gog galaxy/games/",
    "/riot games/",
    "/ubisoft game launcher/games/",
    "/ea games/",
    "/battlestate games/",
    "/hoyoverse/",
    "/genshin impact/",
    "/blizzard entertainment/",
    "/battle.net/games/",
    "/rockstar games/",
    "/2k games/",
    "/ankama/",
    "/arenanet/",
    "/wargaming.net/",
    "/itch/apps/",
];

/// Minecraft Java launcher runtime / instance markers when `javaw.exe` or `java.exe` runs a game.
const MINECRAFT_JAVA_PATH_MARKERS: &[&str] = &[
    "/.minecraft/",
    "/minecraft/",
    "/prismlauncher/",
    "/curseforge/",
    "/modrinth/",
    "/gdlauncher/",
    "/atlauncher/",
    "/lunarclient/",
    "/badlion/",
    "/feather/",
];

/// Auxiliary helper / crash / anti-cheat / installer executables inside game
/// directories that are not the game itself.
const NON_GAME_HELPER_EXES: &[&str] = &[
    "unitycrashhandler64.exe",
    "unitycrashhandler32.exe",
    "crashpad_handler.exe",
    "crashhandler.exe",
    "crashhandler64.exe",
    "crashreporter.exe",
    "unrealcefsubprocess.exe",
    "cefprocess.exe",
    "cefsubprocess.exe",
    "zfgamebrowser.exe",
    "easyanticheat.exe",
    "easyanticheat_eos.exe",
    "start_protected_game.exe",
    "beservice.exe",
    "beclient.exe",
    "unins000.exe",
    "unins001.exe",
    "dxsetup.exe",
    "vcredist_x64.exe",
    "vcredist_x86.exe",
    "vc_redist.x64.exe",
    "vc_redist.x86.exe",
];

struct DetectableCatalog {
    exes: HashSet<&'static str>,
    /// Keyed by lowercase basename (e.g. `"wow.exe"`) -> normalized slash-prefixed subpaths (e.g. `"/_retail_/wow.exe"`).
    subpaths_by_base: HashMap<&'static str, Vec<&'static str>>,
}

fn catalog() -> &'static DetectableCatalog {
    static CATALOG: OnceLock<DetectableCatalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        let exes: HashSet<&'static str> = RAW_GAME_EXES
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();

        let mut subpaths_by_base: HashMap<&'static str, Vec<&'static str>> = HashMap::new();
        for line in RAW_GAME_SUBPATHS.lines() {
            let sub = line.trim();
            if sub.is_empty() {
                continue;
            }
            if let Some(base) = sub.rsplit('/').next()
                && !base.is_empty()
            {
                subpaths_by_base.entry(base).or_default().push(sub);
            }
        }

        DetectableCatalog {
            exes,
            subpaths_by_base,
        }
    })
}

/// Number of unique game executable basenames compiled into the Discord detectable catalog.
pub fn detectable_game_exe_count() -> usize {
    catalog().exes.len()
}

/// Returns `true` if `exe_name` (and optional `exe_path`) is a known game
/// executable — supporting **windowed**, **borderless**, and **full-screen**
/// games via Discord's Rich Presence detectable games master catalog, Unreal
/// shipping binary conventions, Minecraft Java launcher paths, and known game
/// library folders.
pub fn is_detectable_game(exe_name: &str, exe_path: Option<&str>) -> bool {
    let lower = exe_name.trim().to_ascii_lowercase();
    if lower.is_empty() || !lower.ends_with(".exe") {
        return false;
    }

    if NON_GAME_HELPER_EXES.iter().any(|h| *h == lower)
        || crate::focus::is_non_game_app(&lower, exe_path)
    {
        return false;
    }

    let cat = catalog();

    // 1. O(1) match against Discord's Rich Presence detectable games executable catalog.
    if cat.exes.contains(lower.as_str()) {
        return true;
    }

    // 2. Unreal Engine standalone / windowed shipping binaries (`<Title>-Win64-Shipping.exe`).
    if lower.ends_with("-win64-shipping.exe") || lower.ends_with("-wingdk-shipping.exe") {
        return true;
    }

    // 3. Path-aware matching (Discord folder/exe subpaths, Minecraft Java runtimes, and game library dirs).
    if let Some(raw_path) = exe_path
        && !raw_path.is_empty()
    {
        let norm = raw_path.trim().to_ascii_lowercase().replace('\\', "/");

        if let Some(candidates) = cat.subpaths_by_base.get(lower.as_str())
            && candidates.iter().any(|sub| norm.ends_with(sub))
        {
            return true;
        }

        if (lower == "javaw.exe" || lower == "java.exe")
            && MINECRAFT_JAVA_PATH_MARKERS
                .iter()
                .any(|m| norm.contains(m))
        {
            return true;
        }

        if GAME_LIBRARY_PATH_MARKERS.iter().any(|m| norm.contains(m))
            && !lower.contains("launcher")
            && !lower.contains("updater")
            && !lower.contains("crash")
            && !lower.contains("unins")
            && !lower.contains("setup")
        {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discord_detectable_catalog_matches_windowed_games_without_false_positives() {
        assert!(detectable_game_exe_count() > 8_000);

        // Famous games detected in windowed mode by process image name alone (even outside Steam folders)
        for game in [
            "eldenring.exe",
            "Cyberpunk2077.exe",
            "VALORANT-Win64-Shipping.exe",
            "cs2.exe",
            "dota2.exe",
            "Overwatch.exe",
            "RocketLeague.exe",
            "bg3.exe",
            "r5apex.exe",
            "helldivers2.exe",
            "GenshinImpact.exe",
            "RobloxPlayerBeta.exe",
            "EscapeFromTarkov.exe",
            "Hearthstone.exe",
            "MyIndieGame-Win64-Shipping.exe",
        ] {
            assert!(
                is_detectable_game(game, None),
                "{game} should be recognized as a detectable game in windowed mode"
            );
        }

        // Minecraft Java detected when running inside a Minecraft launcher runtime/instance path,
        // while enterprise/IDE javaw.exe elsewhere is NOT misclassified as a game.
        assert!(is_detectable_game(
            "javaw.exe",
            Some(r"C:\Users\Gamer\AppData\Roaming\.minecraft\runtime\java-runtime-gamma\bin\javaw.exe")
        ));
        assert!(!is_detectable_game(
            "javaw.exe",
            Some(r"C:\Program Files\Eclipse Adoptium\jdk-21\bin\javaw.exe")
        ));

        // Common OS, browser, Office, IDE, CLI, and screen-recording binaries never match as games.
        for non_game in [
            "explorer.exe",
            "svchost.exe",
            "dwm.exe",
            "cmd.exe",
            "powershell.exe",
            "dotnet.exe",
            "gh.exe",
            "cargo.exe",
            "Code.exe",
            "WINWORD.EXE",
            "EXCEL.EXE",
            "chrome.exe",
            "helium.exe",
            "Discord.exe",
            "Medal.exe",
            "obs64.exe",
            "steam.exe",
            "alpha.exe",
            "beta.exe",
        ] {
            assert!(
                !is_detectable_game(non_game, None),
                "{non_game} must never be misclassified as a game"
            );
        }
    }
}
