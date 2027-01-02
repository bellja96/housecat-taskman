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
    "msedgewebview2.exe",
    "zfgamebrowser.exe",
    "easyanticheat.exe",
    "easyanticheat_eos.exe",
    "start_protected_game.exe",
    "beservice.exe",
    "beclient.exe",
    "dotnetfx40_client_x86_x64.exe",
    "unins000.exe",
    "unins001.exe",
    "dxsetup.exe",
    "vcredist_x64.exe",
    "vcredist_x86.exe",
    "vc_redist.x64.exe",
    "vc_redist.x86.exe",
];

/// Generic or colliding basenames present in Discord's raw detectable catalog
/// (e.g. `ai.exe` for Alien: Isolation vs. Microsoft Office AI, `sh.exe` for
/// SUPERHOT vs. Git shell, `rc.exe` for Radio Commander vs. Windows SDK,
/// `lms.exe` vs. Intel LMS, `downloader.exe` vs. AV updaters). These require
/// a matching game folder subpath or game library directory instead of bare
/// executable basename matching.
const AMBIGUOUS_CATALOG_EXES: &[&str] = &[
    "acc.exe",
    "acs.exe",
    "agent.exe",
    "app.exe",
    "aps.exe",
    "asc.exe",
    "bsh.exe",
    "build.exe",
    "cde.exe",
    "client.exe",
    "col.exe",
    "console.exe",
    "cos.exe",
    "daemon.exe",
    "dbf.exe",
    "dcs.exe",
    "dex.exe",
    "dlc.exe",
    "dnf.exe",
    "dnt.exe",
    "downloader.exe",
    "draw.exe",
    "driver.exe",
    "eco.exe",
    "edge.exe",
    "engine.exe",
    "era.exe",
    "ess.exe",
    "game.exe",
    "helper.exe",
    "hex.exe",
    "home.exe",
    "host.exe",
    "hta.exe",
    "install.exe",
    "installer.exe",
    "isr.exe",
    "launcher.exe",
    "lms.exe",
    "main.exe",
    "manager.exe",
    "med.exe",
    "monitor.exe",
    "msw.exe",
    "nsi.exe",
    "occt.exe",
    "off.exe",
    "osm.exe",
    "ota.exe",
    "ots.exe",
    "pas.exe",
    "pipe.exe",
    "pnp.exe",
    "pol.exe",
    "prog.exe",
    "rad.exe",
    "rds.exe",
    "repo.exe",
    "rms.exe",
    "rom.exe",
    "root.exe",
    "runner.exe",
    "server.exe",
    "service.exe",
    "setup.exe",
    "shell.exe",
    "snap.exe",
    "soc.exe",
    "sop.exe",
    "split.exe",
    "srs.exe",
    "ssp.exe",
    "start.exe",
    "sync.exe",
    "tag.exe",
    "tap.exe",
    "test.exe",
    "tms.exe",
    "tos.exe",
    "tot.exe",
    "tpm.exe",
    "tsa.exe",
    "update.exe",
    "updatemanager.exe",
    "updater.exe",
    "vup.exe",
    "worker.exe",
    "zero.exe",
];

fn requires_path_confirmation(lower_exe: &str) -> bool {
    let stem = lower_exe.strip_suffix(".exe").unwrap_or(lower_exe);
    // 1- to 2-letter pure alphabetic stems (`ai.exe`, `sh.exe`, `rc.exe`, `mc.exe`,
    // `ml.exe`, `dd.exe`, `vm.exe`, `wd.exe`, etc.) collide heavily with OS, Office,
    // compiler, and Unix tools; require folder subpath or game-library confirmation.
    if stem.len() <= 2 && stem.bytes().all(|b| b.is_ascii_alphabetic()) {
        return true;
    }
    AMBIGUOUS_CATALOG_EXES.contains(&lower_exe)
}

/// Returns `true` when `lower_exe` (`java.exe` / `javaw.exe`) runs inside a known
/// Minecraft launcher runtime or instance directory.
pub(crate) fn is_minecraft_java_path(lower_exe: &str, norm_slash_path: &str) -> bool {
    (lower_exe == "javaw.exe" || lower_exe == "java.exe")
        && MINECRAFT_JAVA_PATH_MARKERS
            .iter()
            .any(|m| norm_slash_path.contains(m))
}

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

    // 1. O(1) match against Discord's Rich Presence detectable games executable catalog
    //    for unambiguous game executable names. Short 1–2 letter stems (`ai.exe`, `sh.exe`,
    //    `rc.exe`) and generic utility names require folder-subpath or library confirmation
    //    in step 3 so Office/SDK/Git tools never trigger Game Focus.
    if !requires_path_confirmation(&lower) && cat.exes.contains(lower.as_str()) {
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

        if is_minecraft_java_path(&lower, &norm) {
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
            "ShellHost.exe",
            "ai.exe",
            "sh.exe",
            "rc.exe",
            "mc.exe",
            "ml.exe",
            "dd.exe",
            "split.exe",
            "ssp.exe",
            "LMS.exe",
            "downloader.exe",
            "updatemanager.exe",
            "dotnetfx40_client_x86_x64.exe",
        ] {
            assert!(
                !is_detectable_game(non_game, None),
                "{non_game} must never be misclassified as a game on bare basename"
            );
        }

        // Real-world OS, Microsoft Office AI, Git, Windows SDK, Visual Studio, and AV paths
        // never match even when their basename exists in Discord's catalog:
        for (exe, sys_path) in [
            ("ShellHost.exe", r"C:\Windows\System32\shellhost.exe"),
            (
                "ai.exe",
                r"C:\Program Files\Microsoft Office\root\vfs\ProgramFilesCommonX64\Microsoft Shared\Office16\AI\ai.exe",
            ),
            ("sh.exe", r"C:\Program Files\Git\bin\sh.exe"),
            ("dd.exe", r"C:\Program Files\Git\usr\bin\dd.exe"),
            (
                "rc.exe",
                r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\rc.exe",
            ),
            (
                "ml.exe",
                r"C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x86\ml.exe",
            ),
            (
                "LMS.exe",
                r"C:\Windows\System32\DriverStore\FileRepository\lms.inf_amd64\LMS.exe",
            ),
            (
                "downloader.exe",
                r"C:\Program Files\Bitdefender\Bitdefender Security\downloader.exe",
            ),
        ] {
            assert!(
                !is_detectable_game(exe, Some(sys_path)),
                "{exe} at {sys_path} must never be misclassified as a game"
            );
        }

        // Meanwhile, actual games with short basenames ARE still detected via their game folder subpath or library!
        assert!(is_detectable_game(
            "AI.exe",
            Some(r"D:\Games\Alien Isolation\AI.exe")
        ));
        assert!(is_detectable_game(
            "SH.exe",
            Some(r"C:\Program Files (x86)\Steam\steamapps\common\SUPERHOT\SH.exe")
        ));
        assert!(is_detectable_game(
            "rc.exe",
            Some(r"D:\GOG Games\Radio Commander\rc.exe")
        ));
    }
}
