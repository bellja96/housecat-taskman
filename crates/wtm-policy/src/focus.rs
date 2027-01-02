//! Automated Performance Focus Modes (`Game`, `Productivity`, `Media`, `General`).
//!
//! Classifies what the user is actively doing from the foreground window's
//! executable, installation path, and full-screen state, applies smooth
//! hysteresis so brief `Alt+Tab` switches never thrash the machine, boosts the
//! active foreground window's scheduling priority when needed, calms noisy
//! background session tasks, and tells the service which non-essential Windows
//! services and power settings to engage.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use wtm_core::control::ProcessRef;
use wtm_core::{ProcessInfo, protection_reason};

use crate::{Action, Decision, Key, PriorityLevel, Source, glob_match};

/// SDDL for `focus.json`: SYSTEM and Administrators full control; interactive users read.
pub const FOCUS_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";

/// Duration (1 hour) after which a manually selected Focus Mode automatically returns to Auto mode.
pub const MANUAL_OVERRIDE_SECS: u64 = 3600;

/// TaskCat's own executables — never calmed or treated as games.
const OWN_IMAGES: [&str; 4] = [
    "housecat-taskman.exe",
    "hck.exe",
    "hck-service.exe",
    "hck-updater.exe",
];

/// Exact or wildcard image names of screen-recording, clip-capture, streaming,
/// voice-chat, screenshare, and Windows audio/compositor processes that must
/// NEVER be deprioritized, throttled, or placed into Efficiency Mode (EcoQoS).
const CAPTURE_AND_COMMS_PATTERNS: &[&str] = &[
    // Medal.TV clip & screen recording
    "medal.exe",
    "medalencoder.exe",
    "medalrecorder.exe",
    "medalservice.exe",
    "medalclipper.exe",
    // OBS Studio & Streamlabs
    "obs*.exe",
    "enc-amf-test64.exe",
    "streamlabs*.exe",
    // Discord (voice, Go Live screenshare, overlay)
    "discord.exe",
    "discordptb.exe",
    "discordcanary.exe",
    "discorddevelopment.exe",
    // NVIDIA ShadowPlay / GeForce Experience / NVIDIA App
    "nvidia share.exe",
    "nvidia overlay.exe",
    "nvsphelper64.exe",
    "nvcontainer.exe",
    "shadowplay.exe",
    // AMD ReLive / Adrenalin capture
    "amddvr.exe",
    "amdrsserv.exe",
    "amdow.exe",
    "radeonsoftware.exe",
    // Xbox Game Bar / Windows Game DVR / Snipping Tool video capture
    "gamebar.exe",
    "gamebarftserver.exe",
    "bcastdvr.exe",
    "broadcastdvr.exe",
    "snippingtool.exe",
    // Steam Background Game Recording & Overlay
    "gamerecording.exe",
    "gameoverlayui.exe",
    "gameoverlayui64.exe",
    "ffmpeg.exe",
    // Outplayed / Overwolf / SteelSeries Moments / Insights / Powder
    "overwolf*.exe",
    "outplayed*.exe",
    "steelseriesgg.exe",
    "steelseriesmoments*.exe",
    "steelseriesengine*.exe",
    "insights*.exe",
    "powder*.exe",
    // Dedicated screen recorders & broadcasters
    "sharex.exe",
    "bdcam*.exe",
    "bdhkm64.exe",
    "action.exe",
    "action_x64.exe",
    "action_svc.exe",
    "xsplit*.exe",
    "twitchstudio*.exe",
    "meldstudio*.exe",
    "fraps*.exe",
    "camrecorder.exe",
    "camtasiastudio.exe",
    "clipchamp.exe",
    "prismlivestudio.exe",
    "tiktok live studio.exe",
    // Screenshare, conferencing, voice chat & low-latency streaming
    "ms-teams.exe",
    "teams.exe",
    "zoom.exe",
    "cpthost.exe",
    "slack.exe",
    "ciscocollabhost.exe",
    "webexmta.exe",
    "guilded.exe",
    "ts3client*.exe",
    "teamspeak.exe",
    "mumble.exe",
    "parsecd.exe",
    "pservice.exe",
    "sunshine.exe",
    "moonlight.exe",
    // Core Windows audio & DXGI/WGC desktop capture pipeline
    "audiodg.exe",
    "dwm.exe",
    "explorer.exe",
    "sihost.exe",
    "ctfmon.exe",
];

/// Installation directory markers for screen-recording, clipping, streaming,
/// and screenshare suites so versioned helper binaries and child encoders
/// inside their folders are also never deprioritized.
const CAPTURE_AND_COMMS_PATH_MARKERS: &[&str] = &[
    r"\medal\",
    r"\obs-studio\",
    r"\streamlabs obs\",
    r"\streamlabs desktop\",
    r"\discord\",
    r"\discordptb\",
    r"\discordcanary\",
    r"\discorddevelopment\",
    r"\overwolf\",
    r"\outplayed\",
    r"\steelseries\gg\",
    r"\sharex\",
    r"\bandicam\",
    r"\mirillis\action\",
    r"\xsplit\",
    r"\parsec\",
    r"\sunshine\",
    r"\meld studio\",
    r"\prism live studio\",
    r"\tiktok live studio\",
];

/// Returns `true` if `exe_name` (or optional `exe_path`) belongs to user
/// screen-recording, clip-capture, live-streaming, screenshare, or voice-chat
/// software (such as Medal.TV, OBS Studio, Discord, ShadowPlay, Outplayed,
/// ShareX, Teams, Zoom, Parsec, etc.) that must never be deprioritized.
pub fn is_screen_capture_or_comms(exe_name: &str, exe_path: Option<&str>) -> bool {
    let trimmed = exe_name.trim();
    if !trimmed.is_empty()
        && CAPTURE_AND_COMMS_PATTERNS
            .iter()
            .any(|pat| glob_match(pat, trimmed))
    {
        return true;
    }
    if let Some(path) = exe_path {
        let lower = path.to_ascii_lowercase();
        if CAPTURE_AND_COMMS_PATH_MARKERS
            .iter()
            .any(|m| lower.contains(m))
        {
            return true;
        }
    }
    false
}

/// Collects `(pid, create_time)` keys for every running screen-recording,
/// clip-capture, streaming, or screenshare/voice application AND every child
/// or descendant helper/encoder process spawned by it.
pub fn collect_capture_and_comms_keys<'a>(
    procs: &[ProcessInfo],
    mut path_of: impl FnMut(&ProcessInfo) -> Option<&'a str>,
) -> HashSet<Key> {
    let mut protected_pids: HashMap<u32, i64> = HashMap::new();
    let mut keys: HashSet<Key> = HashSet::new();

    for p in procs {
        let path = path_of(p);
        if is_screen_capture_or_comms(&p.name, path) {
            protected_pids.insert(p.pid, p.create_time);
            keys.insert((p.pid, p.create_time));
        }
    }

    if protected_pids.is_empty() {
        return keys;
    }

    // Propagate exemption down parent -> child encoder/capture worker trees
    // while verifying `parent.create_time <= child.create_time` against PID reuse.
    for _ in 0..4 {
        let mut added = false;
        for p in procs {
            let key = (p.pid, p.create_time);
            if keys.contains(&key) || p.parent_pid <= 4 {
                continue;
            }
            if let Some(&parent_ct) = protected_pids.get(&p.parent_pid)
                && parent_ct <= p.create_time
            {
                protected_pids.insert(p.pid, p.create_time);
                keys.insert(key);
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    keys
}

/// Convenience wrapper for [`collect_capture_and_comms_keys`] when image paths
/// are not available at the call site.
pub fn collect_capture_and_comms_keys_by_name(procs: &[ProcessInfo]) -> HashSet<Key> {
    collect_capture_and_comms_keys(procs, |_| None)
}

/// Web browsers: `General` during normal browsing, `Media` when full-screen video plays.
const BROWSER_EXES: [&str; 14] = [
    "chrome.exe",
    "msedge.exe",
    "firefox.exe",
    "helium.exe",
    "brave.exe",
    "opera.exe",
    "vivaldi.exe",
    "zen.exe",
    "librewolf.exe",
    "waterfox.exe",
    "arc.exe",
    "floorp.exe",
    "thorium.exe",
    "ungoogled-chromium.exe",
];

/// Dedicated media players (`Media` focus whenever active in the foreground).
const MEDIA_PLAYER_EXES: [&str; 16] = [
    "vlc.exe",
    "mpv.exe",
    "mpc-hc64.exe",
    "mpc-hc.exe",
    "mpc-be64.exe",
    "mpc-be.exe",
    "potplayermini64.exe",
    "potplayer64.exe",
    "kmplayer64.exe",
    "plex.exe",
    "plexhtpc.exe",
    "kodi.exe",
    "netflix.exe",
    "jellyfinmediaplayer.exe",
    "stremio.exe",
    "wmplayer.exe",
];

/// Office, IDE, creative production, and work-call apps (`Productivity` focus).
const PRODUCTIVITY_EXES: &[&str] = &[
    // Office & documents
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "olk.exe",
    "msaccess.exe",
    "mspub.exe",
    "onenote.exe",
    "soffice.bin",
    "swriter.exe",
    "scalc.exe",
    "simpress.exe",
    "acrord32.exe",
    "acrobat.exe",
    "notion.exe",
    "obsidian.exe",
    // IDEs & editors
    "code.exe",
    "cursor.exe",
    "windsurf.exe",
    "antigravity.exe",
    "devenv.exe",
    "rider64.exe",
    "idea64.exe",
    "pycharm64.exe",
    "clion64.exe",
    "rustrover64.exe",
    "goland64.exe",
    "webstorm64.exe",
    "phpstorm64.exe",
    "androidstudio64.exe",
    "zed.exe",
    "sublime_text.exe",
    "notepad++.exe",
    // Creative & CAD
    "photoshop.exe",
    "illustrator.exe",
    "indesign.exe",
    "afterfx.exe",
    "adobe premiere pro.exe",
    "lightroom.exe",
    "lightroomclassic.exe",
    "davinciresolve.exe",
    "resolve.exe",
    "blender.exe",
    "figma.exe",
    "krita.exe",
    "audacity.exe",
    "reaper.exe",
    "fl64.exe",
    "acad.exe",
    // Work calls & collaboration
    "ms-teams.exe",
    "zoom.exe",
];

/// Game launcher shells (not games themselves — remain `General` until an actual game launches).
const GAME_LAUNCHER_EXES: [&str; 13] = [
    "steam.exe",
    "steamwebhelper.exe",
    "epicgameslauncher.exe",
    "epicwebhelper.exe",
    "galaxyclient.exe",
    "riotclientservices.exe",
    "riotclientux.exe",
    "upc.exe",
    "eadesktop.exe",
    "eabackgroundservice.exe",
    "battle.net.exe",
    "playnite.desktopapp.exe",
    "playnite.fullscreenapp.exe",
];

/// Known game library directory markers (triggers `Game` focus even in borderless/windowed mode).
const GAME_LIBRARY_PATH_MARKERS: [&str; 11] = [
    r"\steamapps\common\",
    r"\epic games\",
    r"\xboxgames\",
    r"\gog galaxy\games\",
    r"\riot games\",
    r"\ubisoft game launcher\games\",
    r"\ea games\",
    r"\battlestate games\",
    r"\hoyoverse\",
    r"\genshin impact\",
    r"\minecraft\",
];

/// Shell, terminal, overlay, UAC, and utility windows that should never trigger
/// `Game` mode even if borderless/fullscreen.
const SHELL_OR_UTILITY_EXES: &[&str] = &[
    "explorer.exe",
    "shellhost.exe",
    "searchhost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "textinputhost.exe",
    "lockapp.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "runtimebroker.exe",
    "consent.exe",
    "credentialuibroker.exe",
    "useroobebroker.exe",
    "dllhost.exe",
    "backgroundtaskhost.exe",
    "taskhostw.exe",
    "sihost.exe",
    "ctfmon.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "audiodg.exe",
    "widgets.exe",
    "widgetservice.exe",
    "phoneexperiencehost.exe",
    "crossdeviceresume.exe",
    "mspcmanagerservice.exe",
    "securityhealthsystray.exe",
    "securityhealthhost.exe",
    "smartscreen.exe",
    "winlogon.exe",
    "logonui.exe",
    "snippingtool.exe",
    "screenclippinghost.exe",
    "pickerhost.exe",
    "prevhost.exe",
    "filecoauth.exe",
    "gameinputsvc.exe",
    "chsime.exe",
    "searchindexer.exe",
    "searchprotocolhost.exe",
    "searchfilterhost.exe",
    "taskmgr.exe",
    "windowsterminal.exe",
    "wt.exe",
    "openconsole.exe",
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "conhost.exe",
    "msiexec.exe",
    "werfault.exe",
    "wermgr.exe",
    "svchost.exe",
    "wmiprvse.exe",
    "msedgewebview2.exe",
    "discord.exe",
    "telegram.exe",
    "spotify.exe",
];

/// Core interactive Windows desktop shell, Start Menu, text/IME input, Settings,
/// and UAC elevation processes that must NEVER be calmed (`BelowNormal` + `EcoQoS`)
/// in the background while Focus Modes are active.
const WINDOWS_CORE_UX_EXES: &[&str] = &[
    "explorer.exe",
    "shellhost.exe",
    "searchhost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "textinputhost.exe",
    "lockapp.exe",
    "applicationframehost.exe",
    "systemsettings.exe",
    "runtimebroker.exe",
    "consent.exe",
    "credentialuibroker.exe",
    "useroobebroker.exe",
    "taskhostw.exe",
    "sihost.exe",
    "ctfmon.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "audiodg.exe",
    "securityhealthsystray.exe",
    "securityhealthhost.exe",
    "smartscreen.exe",
    "winlogon.exe",
    "logonui.exe",
    "snippingtool.exe",
    "screenclippinghost.exe",
    "pickerhost.exe",
    "chsime.exe",
    "taskmgr.exe",
];

/// Non-game parent processes whose spawned helper/worker children (such as
/// Microsoft Word's `ai.exe` Copilot process or VS Code / Visual Studio build
/// tools like `sh.exe`, `rc.exe`, `ml.exe`) belong to that non-game workload
/// and must never be auto-detected as standalone background games unless the
/// child binary actually lives inside a dedicated game library folder.
///
/// Note: `explorer.exe` and `GAME_LAUNCHER_EXES` (`steam.exe`, etc.) are
/// intentionally excluded here because users launch real standalone games from
/// Explorer and game launchers.
const NON_GAME_PARENT_HOSTS: &[&str] = &[
    "services.exe",
    "svchost.exe",
    "wmiprvse.exe",
    "msiexec.exe",
    "taskhostw.exe",
    "dllhost.exe",
    "runtimebroker.exe",
    "backgroundtaskhost.exe",
    "shellhost.exe",
    "shellexperiencehost.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "systemsettings.exe",
    "searchindexer.exe",
];

/// Installation path substrings that belong to Windows OS components, inbox
/// Windows Store system apps, Microsoft Office/Productivity suites, IDEs,
/// developer toolchains/SDKs, or security/driver utilities — never games.
const NON_GAME_INSTALL_PATH_MARKERS: &[&str] = &[
    // Windows system & Microsoft shared components
    "/system32/",
    "/syswow64/",
    "/systemapps/",
    "/immersivecontrolpanel/",
    "/winsxs/",
    "/programdata/microsoft/",
    "/program files/windows defender/",
    "/program files (x86)/windows defender/",
    "/program files/windows security/",
    "/program files/windows nt/",
    "/program files/windows mail/",
    "/program files/windows photo viewer/",
    "/program files/internet explorer/",
    "/common files/microsoft shared/",
    "/microsoft shared/",
    // Inbox Windows Store OS & Microsoft utility packages (excludes Xbox game packages)
    "/windowsapps/microsoft.windows",
    "/windowsapps/microsoftwindows.",
    "/windowsapps/microsoft.ui.",
    "/windowsapps/microsoft.net.",
    "/windowsapps/microsoft.vclibs",
    "/windowsapps/microsoft.desktopappinstaller",
    "/windowsapps/microsoft.commandpalette",
    "/windowsapps/microsoft.powertoys",
    "/windowsapps/microsoft.todos",
    "/windowsapps/microsoft.office",
    "/windowsapps/microsoft.outlook",
    "/windowsapps/microsoft.onenote",
    "/windowsapps/microsoft.teams",
    "/windowsapps/microsoft.paint",
    "/windowsapps/microsoft.screensketch",
    "/windowsapps/microsoft.yourphone",
    "/windowsapps/microsoft.bing",
    "/windowsapps/microsoft.copilot",
    "/windowsapps/microsoft.widgets",
    "/windowsapps/microsoft.edge",
    // Office, Productivity, Creative & IDE suites
    "/microsoft office/",
    "/office16/",
    "/office15/",
    "/libreoffice/",
    "/openoffice/",
    "/adobe/",
    "/jetbrains/",
    "/microsoft vs code/",
    "/vscode/",
    "/cursor/",
    "/windsurf/",
    "/antigravity/",
    "/notepad++/",
    "/sublime text/",
    "/obsidian/",
    "/notion/",
    "/figma/",
    // Developer toolchains, shells & SDKs
    "/git/",
    "/msys64/",
    "/msys2/",
    "/mingw",
    "/cygwin",
    "/windows kits/",
    "/microsoft visual studio/",
    "/microsoft sdks/",
    "/dotnet/",
    "/nodejs/",
    "/.cargo/",
    "/.rustup/",
    "/.vscode/",
    "/cmake/",
    "/llvm/",
    "/anaconda3/",
    "/miniconda3/",
    "/docker/",
    // Security, VPN, Cloud Sync & Hardware Utility suites
    "/housecat taskman/",
    "/housecattaskman/",
    "/bitdefender/",
    "/malwarebytes/",
    "/kaspersky/",
    "/norton/",
    "/mcafee/",
    "/avast/",
    "/avg/",
    "/eset/",
    "/crowdstrike/",
    "/sentinelone/",
    "/proton/",
    "/mullvad/",
    "/nordvpn/",
    "/tailscale/",
    "/wireguard/",
    "/cloudflare/",
    "/1password/",
    "/bitwarden/",
    "/syncthing/",
    "/dropbox/",
    "/onedrive/",
    "/google/drive",
    "/nvidia corporation/",
    "/intel/driver",
    "/intel/icls",
    "/realtek/",
    "/elgato/",
    "/lghub/",
    "/logitech/",
    "/razer/synapse",
    "/corsair/",
];

/// Returns `true` when `exe_path` points inside Windows OS directories
/// (`C:\Windows\...`), Microsoft Office / Shared folders, IDEs, developer
/// toolchains (`\Git\`, `\Windows Kits\`, `\Microsoft Visual Studio\`), or
/// security/system utility suites (while always allowing dedicated game
/// library folders like `\steamapps\common\` or `\XboxGames\`).
pub fn is_non_game_install_path(exe_path: Option<&str>) -> bool {
    let Some(raw) = exe_path else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    let norm = trimmed.to_ascii_lowercase().replace('\\', "/");

    // Dedicated game library folders always take precedence so a game installed
    // inside Steam, Epic, XboxGames, GOG, Riot, etc. is never excluded.
    if crate::detectable_games::GAME_LIBRARY_PATH_MARKERS
        .iter()
        .any(|m| norm.contains(m))
    {
        return false;
    }

    // Any `<drive>:/windows/...` or `\Device\...\Windows\...` OS binary (e.g. `C:\Windows\System32\shellhost.exe`).
    let is_windows_os_dir = norm.starts_with("/windows/")
        || (norm.as_bytes().get(1) == Some(&b':') && norm[2..].starts_with("/windows/"));
    if is_windows_os_dir {
        return true;
    }

    NON_GAME_INSTALL_PATH_MARKERS
        .iter()
        .any(|marker| norm.contains(marker))
}

/// Automated workload Focus Mode.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FocusMode {
    Game,
    Productivity,
    Media,
    #[default]
    General,
}

impl FocusMode {
    pub const ALL: [Self; 4] = [Self::Game, Self::Productivity, Self::Media, Self::General];

    pub fn label(self) -> &'static str {
        match self {
            Self::Game => "Game",
            Self::Productivity => "Productivity",
            Self::Media => "Media",
            Self::General => "General",
        }
    }

    pub fn tagline(self) -> &'static str {
        match self {
            Self::Game => {
                "Stays active while your game is open — fullscreen, borderless, or windowed"
            }
            Self::Productivity => "Responsive workspace for Office, coding, and creative apps",
            Self::Media => "Uninterrupted playback for full-screen video and streaming",
            Self::General => "Balanced everyday browsing and desktop responsiveness",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Game => {
                "Detects fullscreen, borderless & windowed games, keeps Game Focus active while you Alt+Tab to Discord, spares OBS & Medal.TV, and pauses background bloat."
            }
            Self::Productivity => {
                "Prioritizes Word, Excel, PowerPoint, IDEs, and creative tools while keeping Windows Search & printing ready and pausing background telemetry."
            }
            Self::Media => {
                "Detects full-screen video in browsers and media players, keeps your screen awake, protects audio/video decoding, and pauses noisy disk indexing."
            }
            Self::General => {
                "Restores paused Windows services and balanced power for everyday desktop apps while quietly preventing 100% CPU stalls."
            }
        }
    }

    /// Background process CPU threshold above which unrelated session tasks are calmed.
    pub fn background_calm_cpu_threshold(self) -> Option<f32> {
        match self {
            Self::Game => Some(2.0),
            Self::Media => Some(3.0),
            Self::Productivity => Some(5.0),
            Self::General => None,
        }
    }

    /// Safe allowlisted non-essential Windows service names to pause while in this mode.
    pub fn services_to_pause(self) -> &'static [&'static str] {
        match self {
            Self::Game => &[
                "WSearch",
                "SysMain",
                "DiagTrack",
                "MapsBroker",
                "fhsvc",
                "WerSvc",
            ],
            Self::Media => &["WSearch", "DiagTrack", "MapsBroker", "fhsvc"],
            // Keep WSearch and SysMain active for Office/Outlook/Explorer document lookup.
            Self::Productivity => &["DiagTrack", "MapsBroker", "fhsvc"],
            Self::General => &[],
        }
    }
}

fn default_true() -> bool {
    true
}

/// User preferences for automated Performance Focus Modes (`focus.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FocusPolicyConfig {
    /// Master switch for Performance Focus Modes (enabled by default; user can turn off to disable all profile actions).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Automatically detect `Game`, `Productivity`, `Media`, or `General` from the active window.
    #[serde(default = "default_true")]
    pub auto_detect: bool,
    /// Pinned mode used whenever `auto_detect == false`.
    pub manual_mode: FocusMode,
    /// Unix timestamp (seconds) when a manual mode selection automatically returns to `auto_detect = true` (1 hour).
    #[serde(default)]
    pub manual_until_unix: Option<u64>,
    /// Give `AboveNormal` scheduling priority to the active foreground window in focused modes.
    #[serde(default = "default_true")]
    pub boost_foreground: bool,
    /// Lower priority & enable Efficiency Mode (EcoQoS) on busy background tasks.
    #[serde(default = "default_true")]
    pub calm_background_apps: bool,
    /// Pause safe non-essential Windows services during `Game`, `Productivity`, and `Media` focus.
    #[serde(default = "default_true")]
    pub pause_nonessential_services: bool,
    /// Engage High Performance power plan in `Game` mode and keep display awake in `Media` / presentations.
    #[serde(default = "default_true")]
    pub high_perf_power_plan: bool,
}

impl Default for FocusPolicyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_detect: true,
            manual_mode: FocusMode::General,
            manual_until_unix: None,
            boost_foreground: true,
            calm_background_apps: true,
            pause_nonessential_services: true,
            high_perf_power_plan: true,
        }
    }
}

impl FocusPolicyConfig {
    pub fn load(path: &Path) -> Self {
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|_| "{}".into())
    }
}

/// Returns `true` when `lower_name` (already lowercased) is a known non-game
/// application (TaskCat, browser, media player, productivity app, game launcher
/// shell, OS shell, screen-recording / voice-comms tool, or an executable
/// located inside a Windows OS / Office / IDE / developer / security directory).
pub(crate) fn is_non_game_app(lower_name: &str, exe_path: Option<&str>) -> bool {
    OWN_IMAGES.contains(&lower_name)
        || PRODUCTIVITY_EXES.contains(&lower_name)
        || MEDIA_PLAYER_EXES.contains(&lower_name)
        || BROWSER_EXES.contains(&lower_name)
        || GAME_LAUNCHER_EXES.contains(&lower_name)
        || SHELL_OR_UTILITY_EXES.contains(&lower_name)
        || is_screen_capture_or_comms(lower_name, exe_path)
        || is_non_game_install_path(exe_path)
}

fn is_windows_core_ux_exe(exe_name: &str) -> bool {
    WINDOWS_CORE_UX_EXES
        .iter()
        .any(|u| u.eq_ignore_ascii_case(exe_name))
}

fn is_non_game_workload_parent(lower_name: &str) -> bool {
    OWN_IMAGES.contains(&lower_name)
        || PRODUCTIVITY_EXES.contains(&lower_name)
        || MEDIA_PLAYER_EXES.contains(&lower_name)
        || NON_GAME_PARENT_HOSTS.contains(&lower_name)
}

/// Collects `(pid, create_time)` keys of child/descendant helper processes
/// spawned by known non-game workloads (e.g. `WINWORD.EXE` spawning `ai.exe`,
/// or `Code.exe` / `devenv.exe` spawning `sh.exe` / `rc.exe` / `ml.exe`).
pub fn collect_non_game_descendant_keys(procs: &[ProcessInfo]) -> HashSet<Key> {
    let mut parent_tree: HashMap<u32, i64> = HashMap::new();
    for p in procs {
        let lower = p.name.trim().to_ascii_lowercase();
        if is_non_game_workload_parent(&lower) {
            parent_tree.insert(p.pid, p.create_time);
        }
    }
    let mut descendants = HashSet::new();
    if parent_tree.is_empty() {
        return descendants;
    }
    for _ in 0..4 {
        let mut added = false;
        for p in procs {
            let key = (p.pid, p.create_time);
            if descendants.contains(&key) || p.parent_pid <= 4 {
                continue;
            }
            if let Some(&parent_ct) = parent_tree.get(&p.parent_pid)
                && parent_ct <= p.create_time
            {
                parent_tree.insert(p.pid, p.create_time);
                descendants.insert(key);
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    descendants
}

fn is_explicit_game_library_or_minecraft_path(lower_name: &str, exe_path: Option<&str>) -> bool {
    let Some(raw) = exe_path else {
        return false;
    };
    if raw.is_empty() {
        return false;
    }
    let norm = raw.trim().to_ascii_lowercase().replace('\\', "/");
    crate::detectable_games::is_minecraft_java_path(lower_name, &norm)
        || (crate::detectable_games::GAME_LIBRARY_PATH_MARKERS
            .iter()
            .any(|m| norm.contains(m))
            && !lower_name.contains("launcher")
            && !lower_name.contains("updater")
            && !lower_name.contains("crash")
            && !lower_name.contains("unins")
            && !lower_name.contains("setup"))
}

/// Classifies the foreground application into one of the 4 Focus Modes.
pub fn classify_foreground(exe_name: &str, exe_path: Option<&str>, fullscreen: bool) -> FocusMode {
    let name = exe_name.trim().to_ascii_lowercase();
    if name.is_empty() || OWN_IMAGES.iter().any(|o| *o == name) {
        return FocusMode::General;
    }

    // 1. Productivity suites (Word, Excel, PowerPoint, IDEs, creative production)
    if PRODUCTIVITY_EXES.iter().any(|p| *p == name) {
        return FocusMode::Productivity;
    }

    // 2. Dedicated video/media players
    if MEDIA_PLAYER_EXES.iter().any(|m| *m == name) {
        return FocusMode::Media;
    }

    // 3. Web browsers: full-screen video playback -> Media; normal browsing -> General
    if BROWSER_EXES.iter().any(|b| *b == name) {
        return if fullscreen {
            FocusMode::Media
        } else {
            FocusMode::General
        };
    }

    // 4. Game launcher UIs, OS shells/overlays (`ShellHost.exe`, `consent.exe`, etc.),
    //    screen-recording / voice-comms tools, and any executable inside Windows OS,
    //    Office, IDE, developer SDK, or security directories stay General (never Game!).
    if GAME_LAUNCHER_EXES.iter().any(|l| *l == name)
        || SHELL_OR_UTILITY_EXES.iter().any(|s| *s == name)
        || is_screen_capture_or_comms(&name, exe_path)
        || is_non_game_install_path(exe_path)
    {
        return FocusMode::General;
    }

    // 5. Discord Rich Presence detectable games catalog & game library directories (windowed, borderless, or fullscreen)
    if crate::detectable_games::is_detectable_game(&name, exe_path) {
        return FocusMode::Game;
    }

    if let Some(p) = exe_path {
        let lower_path = p.to_ascii_lowercase();
        if GAME_LIBRARY_PATH_MARKERS
            .iter()
            .any(|marker| lower_path.contains(marker))
        {
            return FocusMode::Game;
        }
    }

    // 6. Any other non-system full-screen or borderless-fullscreen 3D/desktop app -> Game
    if fullscreen {
        return FocusMode::Game;
    }

    FocusMode::General
}

/// Emitted whenever the active Focus Mode changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FocusChange {
    pub from: FocusMode,
    pub to: FocusMode,
    pub trigger_app: Option<String>,
}

pub struct FocusTickInput<'a> {
    pub foreground_pid: Option<u32>,
    pub foreground_name: Option<&'a str>,
    pub foreground_path: Option<&'a str>,
    pub foreground_keys: &'a HashSet<Key>,
    pub fullscreen: bool,
    /// Optional precomputed `(pid, create_time)` set of screen-recording,
    /// streaming, and screenshare processes (resolved with full image paths).
    pub capture_exempt_keys: Option<&'a HashSet<Key>>,
    /// Optional `(pid, create_time) -> exe_path` map for running user-session
    /// processes so windowed games in library/subpath folders stay detected
    /// even while in the background.
    pub process_paths: Option<&'a HashMap<Key, String>>,
}

/// Consecutive 1 Hz ticks required before entering a new auto-detected focus mode.
const ENTER_HYSTERESIS_TICKS: u8 = 2;
/// Consecutive 1 Hz ticks required before dropping back to `General` on brief `Alt+Tab`.
const EXIT_TO_GENERAL_TICKS: u8 = 4;

/// Stateful Focus Mode decision engine.
#[derive(Debug, Default)]
pub struct FocusEngine {
    cfg: FocusPolicyConfig,
    active_mode: FocusMode,
    detected_mode: FocusMode,
    trigger_app: Option<String>,
    pending_candidate: Option<(FocusMode, u8)>,
    boosted_foreground: Option<(Key, ProcessRef)>,
    calmed_background: HashMap<Key, ProcessRef>,
    /// Games latched when they entered Game Focus (including custom fullscreen 3D games)
    /// so Game Focus stays active for the entire lifetime of the game process.
    latched_games: HashMap<Key, String>,
    /// All currently open game processes + their child processes (never calmed or throttled).
    running_game_keys: HashSet<Key>,
}

impl FocusEngine {
    pub fn new(cfg: FocusPolicyConfig) -> Self {
        let active_mode = if !cfg.enabled || cfg.auto_detect {
            FocusMode::General
        } else {
            cfg.manual_mode
        };
        Self {
            cfg,
            active_mode,
            detected_mode: FocusMode::General,
            trigger_app: None,
            pending_candidate: None,
            boosted_foreground: None,
            calmed_background: HashMap::new(),
            latched_games: HashMap::new(),
            running_game_keys: HashSet::new(),
        }
    }

    pub fn config(&self) -> &FocusPolicyConfig {
        &self.cfg
    }

    pub fn set_config(&mut self, mut cfg: FocusPolicyConfig) {
        if cfg.auto_detect {
            cfg.manual_until_unix = None;
        }
        if !cfg.enabled || !cfg.auto_detect {
            self.pending_candidate = None;
        }
        self.cfg = cfg;
    }

    /// Checks whether a manual Focus Mode override has reached its 1-hour expiry
    /// (`manual_until_unix <= now_unix`), automatically returning to `auto_detect = true`.
    /// Returns `true` when `self.cfg` changed and should be persisted to disk.
    pub fn check_manual_expiry(&mut self, now_unix: u64) -> bool {
        if !self.cfg.enabled || self.cfg.auto_detect {
            return false;
        }
        match self.cfg.manual_until_unix {
            Some(until) if now_unix >= until => {
                self.cfg.auto_detect = true;
                self.cfg.manual_until_unix = None;
                self.pending_candidate = None;
                true
            }
            Some(_) => false,
            None => {
                self.cfg.manual_until_unix = Some(now_unix.saturating_add(MANUAL_OVERRIDE_SECS));
                true
            }
        }
    }

    /// Running game `(pid, create_time)` keys (including child processes) so
    /// callers like `Governor` also protect open games when `Alt+Tab`bed.
    pub fn running_game_keys(&self) -> &HashSet<Key> {
        &self.running_game_keys
    }

    pub fn active_mode(&self) -> FocusMode {
        self.active_mode
    }

    pub fn detected_mode(&self) -> FocusMode {
        self.detected_mode
    }

    pub fn trigger_app(&self) -> Option<&str> {
        self.trigger_app.as_deref()
    }

    pub fn is_foreground_boosted(&self) -> bool {
        self.boosted_foreground.is_some()
    }

    pub fn calmed_count(&self) -> usize {
        self.calmed_background.len()
    }

    /// True when the active mode wants the High Performance power plan engaged.
    pub fn wants_high_perf_plan(&self) -> bool {
        self.cfg.enabled && self.cfg.high_perf_power_plan && self.active_mode == FocusMode::Game
    }

    /// True when the active mode should keep the display & system awake
    /// (`Media` mode, or full-screen `Productivity` presentation such as PowerPoint).
    pub fn wants_display_awake(&self, fullscreen: bool) -> bool {
        self.cfg.enabled
            && self.cfg.high_perf_power_plan
            && (self.active_mode == FocusMode::Media
                || (self.active_mode == FocusMode::Productivity && fullscreen))
    }

    /// Target list of allowlisted non-essential Windows service names to pause right now.
    pub fn desired_paused_services(&self) -> &'static [&'static str] {
        if self.cfg.enabled && self.cfg.pause_nonessential_services {
            self.active_mode.services_to_pause()
        } else {
            &[]
        }
    }

    pub fn tick(
        &mut self,
        input: FocusTickInput<'_>,
        procs: &[ProcessInfo],
    ) -> (Vec<Decision>, Option<FocusChange>) {
        let live: HashSet<Key> = procs.iter().map(|p| (p.pid, p.create_time)).collect();
        if let Some((k, _)) = &self.boosted_foreground
            && !live.contains(k)
        {
            self.boosted_foreground = None;
        }
        self.calmed_background.retain(|k, _| live.contains(k));
        self.latched_games.retain(|k, _| live.contains(k));

        let non_game_children = collect_non_game_descendant_keys(procs);

        // Discover every currently open game process in the interactive user session
        // (windowed, borderless, or fullscreen via Discord's detectable games catalog,
        // game library paths, or previously latched fullscreen games).
        let mut game_roots: HashMap<u32, i64> = HashMap::new();
        let mut open_games: Vec<&ProcessInfo> = Vec::new();
        for p in procs {
            if p.session_id == 0 || p.pid <= 4 || protection_reason(p.pid, &p.name).is_some() {
                continue;
            }
            let key = (p.pid, p.create_time);
            let lower_name = p.name.trim().to_ascii_lowercase();
            let path = input
                .process_paths
                .and_then(|m| m.get(&key).map(String::as_str))
                .or_else(|| {
                    (input.foreground_pid == Some(p.pid))
                        .then_some(input.foreground_path)
                        .flatten()
                });
            if is_non_game_app(&lower_name, path) {
                self.latched_games.remove(&key);
                continue;
            }
            // Helper/child processes spawned by Office, IDEs, media players, or Windows
            // service hosts (e.g. `WINWORD.EXE` -> `ai.exe`, `Code.exe` -> `sh.exe`/`rc.exe`)
            // are part of that parent workload — never standalone games unless their binary
            // explicitly resides inside a dedicated game library folder.
            if non_game_children.contains(&key)
                && !is_explicit_game_library_or_minecraft_path(&lower_name, path)
            {
                self.latched_games.remove(&key);
                continue;
            }
            if self.latched_games.contains_key(&key)
                || crate::detectable_games::is_detectable_game(&p.name, path)
            {
                game_roots.insert(p.pid, p.create_time);
                open_games.push(p);
            }
        }

        // Rebuild `running_game_keys` including child helper/renderer processes of open games.
        self.running_game_keys.clear();
        for (&pid, &ct) in &game_roots {
            self.running_game_keys.insert((pid, ct));
        }
        if !game_roots.is_empty() {
            let mut tree_pids = game_roots;
            for _ in 0..3 {
                let mut added = false;
                for p in procs {
                    let key = (p.pid, p.create_time);
                    if self.running_game_keys.contains(&key) || p.parent_pid <= 4 {
                        continue;
                    }
                    if let Some(&parent_ct) = tree_pids.get(&p.parent_pid)
                        && parent_ct <= p.create_time
                    {
                        tree_pids.insert(p.pid, p.create_time);
                        self.running_game_keys.insert(key);
                        added = true;
                    }
                }
                if !added {
                    break;
                }
            }
        }

        // Pick the primary open game (prefer foreground game if focused, else busiest running game).
        let primary_open_game: Option<&ProcessInfo> = if !open_games.is_empty() {
            input
                .foreground_pid
                .and_then(|fg_pid| open_games.iter().copied().find(|p| p.pid == fg_pid))
                .or_else(|| {
                    open_games
                        .iter()
                        .copied()
                        .max_by(|a, b| a.cpu_percent.total_cmp(&b.cpu_percent))
                })
        } else {
            None
        };

        let fg_classified = match input.foreground_name {
            Some(name) => classify_foreground(name, input.foreground_path, input.fullscreen),
            None => FocusMode::General,
        };

        // Game Focus stays detected the ENTIRE time any game process remains open,
        // even when the user switches to Discord, a browser, or another app!
        let raw_detected = if primary_open_game.is_some() {
            FocusMode::Game
        } else {
            fg_classified
        };
        self.detected_mode = raw_detected;

        // When Focus Modes are disabled by the user, roll back any active boost/calming immediately.
        if !self.cfg.enabled {
            self.pending_candidate = None;
            let previous_mode = self.active_mode;
            self.active_mode = FocusMode::General;
            self.trigger_app = input.foreground_name.map(str::to_owned);
            let change = (previous_mode != FocusMode::General).then(|| FocusChange {
                from: previous_mode,
                to: FocusMode::General,
                trigger_app: self.trigger_app.clone(),
            });
            let mut decisions = Vec::new();
            if let Some((_, old_ref)) = self.boosted_foreground.take() {
                decisions.push(Decision::Restore {
                    source: Source::FocusMode,
                    target: old_ref,
                    reason: "Focus Modes disabled".into(),
                });
            }
            for (_, target) in self.calmed_background.drain() {
                decisions.push(Decision::Restore {
                    source: Source::FocusMode,
                    target,
                    reason: "Focus Modes disabled".into(),
                });
            }
            return (decisions, change);
        }

        let previous_mode = self.active_mode;
        let next_mode = if !self.cfg.auto_detect {
            self.pending_candidate = None;
            self.cfg.manual_mode
        } else if raw_detected == self.active_mode {
            self.pending_candidate = None;
            self.active_mode
        } else {
            let needed = if raw_detected == FocusMode::General {
                // If we were in Game Focus and the last open game just exited, return cleanly after hysteresis;
                // while any game is still open, `raw_detected` stays `FocusMode::Game` above!
                EXIT_TO_GENERAL_TICKS
            } else {
                ENTER_HYSTERESIS_TICKS
            };
            let count = match self.pending_candidate {
                Some((cand, n)) if cand == raw_detected => n.saturating_add(1),
                _ => 1,
            };
            if count >= needed {
                self.pending_candidate = None;
                raw_detected
            } else {
                self.pending_candidate = Some((raw_detected, count));
                self.active_mode
            }
        };

        // Latch any newly confirmed foreground game (including custom fullscreen 3D games not in the static catalog)
        // so Game Focus remains active when the user Alt+Tabs to Discord or a browser while the game stays open!
        if next_mode == FocusMode::Game
            && fg_classified == FocusMode::Game
            && let Some(fg_pid) = input.foreground_pid
            && let Some(fg_p) = procs.iter().find(|p| p.pid == fg_pid && p.session_id != 0)
        {
            let key = (fg_p.pid, fg_p.create_time);
            let fg_lower = fg_p.name.trim().to_ascii_lowercase();
            let fg_path = input
                .foreground_path
                .or_else(|| input.process_paths.and_then(|m| m.get(&key).map(String::as_str)));
            if !is_non_game_app(&fg_lower, fg_path)
                && (!non_game_children.contains(&key)
                    || is_explicit_game_library_or_minecraft_path(&fg_lower, fg_path))
            {
                self.latched_games
                    .entry(key)
                    .or_insert_with(|| fg_p.name.clone());
                self.running_game_keys.insert(key);
            }
        }

        let effective_open_game: Option<&ProcessInfo> = primary_open_game.or_else(|| {
            procs
                .iter()
                .filter(|p| self.latched_games.contains_key(&(p.pid, p.create_time)))
                .max_by(|a, b| a.cpu_percent.total_cmp(&b.cpu_percent))
        });

        self.active_mode = next_mode;
        if next_mode == FocusMode::Game
            && let Some(g) = effective_open_game
        {
            self.trigger_app = Some(g.name.clone());
        } else if next_mode == FocusMode::General {
            self.trigger_app = input.foreground_name.map(str::to_owned);
        } else if (!self.cfg.auto_detect || raw_detected == next_mode || self.trigger_app.is_none())
            && let Some(name) = input.foreground_name
        {
            self.trigger_app = Some(
                if next_mode == FocusMode::Media
                    && input.fullscreen
                    && BROWSER_EXES
                        .iter()
                        .any(|b| b.eq_ignore_ascii_case(name))
                {
                    format!("{name} (Full-screen video)")
                } else {
                    name.to_owned()
                },
            );
        }

        let change = (next_mode != previous_mode).then(|| FocusChange {
            from: previous_mode,
            to: next_mode,
            trigger_app: self.trigger_app.clone(),
        });

        let mut decisions = Vec::new();

        // 1. Priority boost (`AboveNormal`):
        //    In Game Focus, keep the open game process boosted even while Alt+Tabbed to Discord!
        //    In Productivity / Media Focus, boost the active foreground window.
        let target_boost_proc = if self.active_mode == FocusMode::Game {
            effective_open_game.or_else(|| {
                input
                    .foreground_pid
                    .and_then(|pid| procs.iter().find(|p| p.pid == pid))
            })
        } else {
            input
                .foreground_pid
                .and_then(|pid| procs.iter().find(|p| p.pid == pid))
        }
        .filter(|p| {
            p.session_id != 0
                && protection_reason(p.pid, &p.name).is_none()
                && !OWN_IMAGES.iter().any(|o| o.eq_ignore_ascii_case(&p.name))
                && !SHELL_OR_UTILITY_EXES
                    .iter()
                    .any(|s| s.eq_ignore_ascii_case(&p.name))
        });

        let want_boost = self.cfg.boost_foreground && self.active_mode != FocusMode::General;
        let desired_fg = target_boost_proc
            .filter(|_| want_boost)
            .map(|p| ((p.pid, p.create_time), ProcessRef::from(p)));

        match (&self.boosted_foreground, &desired_fg) {
            (Some((old_k, old_ref)), Some((new_k, _))) if old_k == new_k => {
                let _ = old_ref;
            }
            (Some((_, old_ref)), None) => {
                decisions.push(Decision::Restore {
                    source: Source::FocusMode,
                    target: old_ref.clone(),
                    reason: "focus mode ended foreground boost".into(),
                });
                self.boosted_foreground = None;
            }
            (Some((_, old_ref)), Some((new_k, new_ref))) => {
                decisions.push(Decision::Restore {
                    source: Source::FocusMode,
                    target: old_ref.clone(),
                    reason: "foreground window switched".into(),
                });
                decisions.push(Decision::Apply {
                    source: Source::FocusMode,
                    target: new_ref.clone(),
                    action: Action::Priority(PriorityLevel::AboveNormal),
                    reason: format!("{} focus: active window boost", self.active_mode.label()),
                });
                self.boosted_foreground = Some((*new_k, new_ref.clone()));
            }
            (None, Some((new_k, new_ref))) => {
                decisions.push(Decision::Apply {
                    source: Source::FocusMode,
                    target: new_ref.clone(),
                    action: Action::Priority(PriorityLevel::AboveNormal),
                    reason: format!("{} focus: active window boost", self.active_mode.label()),
                });
                self.boosted_foreground = Some((*new_k, new_ref.clone()));
            }
            (None, None) => {}
        }

        // 2. Calm busy background user-session tasks when in a focused mode.
        let calm_threshold = if self.cfg.calm_background_apps {
            self.active_mode.background_calm_cpu_threshold()
        } else {
            None
        };

        let Some(min_cpu) = calm_threshold else {
            for (_, target) in self.calmed_background.drain() {
                decisions.push(Decision::Restore {
                    source: Source::FocusMode,
                    target,
                    reason: "returned to General focus".into(),
                });
            }
            return (decisions, change);
        };

        let fallback_capture_keys;
        let capture_exempt: &HashSet<Key> = match input.capture_exempt_keys {
            Some(set) => set,
            None => {
                fallback_capture_keys = collect_capture_and_comms_keys_by_name(procs);
                &fallback_capture_keys
            }
        };

        // Release any process that joined the foreground tree, is an open game, or is a protected screen-recorder / comms app.
        let joined: Vec<Key> = self
            .calmed_background
            .keys()
            .filter(|k| {
                input.foreground_keys.contains(k)
                    || self.running_game_keys.contains(k)
                    || capture_exempt.contains(k)
            })
            .copied()
            .collect();
        for k in joined {
            if let Some(target) = self.calmed_background.remove(&k) {
                decisions.push(Decision::Restore {
                    source: Source::FocusMode,
                    target,
                    reason: "exempt foreground, running game, or screen-recording app".into(),
                });
            }
        }

        let fg_session = input
            .foreground_pid
            .and_then(|pid| procs.iter().find(|p| p.pid == pid))
            .or(effective_open_game)
            .map(|p| p.session_id)
            .filter(|&s| s != 0);

        for p in procs {
            let key = (p.pid, p.create_time);
            if input.foreground_keys.contains(&key)
                || self.running_game_keys.contains(&key)
                || capture_exempt.contains(&key)
                || fg_session.is_some_and(|s| p.session_id != s)
                || p.session_id == 0
                || self.calmed_background.contains_key(&key)
                || !p.cpu_percent.is_finite()
                || p.cpu_percent < min_cpu
                || protection_reason(p.pid, &p.name).is_some()
                || OWN_IMAGES.iter().any(|n| n.eq_ignore_ascii_case(&p.name))
                || is_windows_core_ux_exe(&p.name)
                || is_screen_capture_or_comms(&p.name, None)
            {
                continue;
            }
            let target = ProcessRef::from(p);
            for action in [
                Action::Priority(PriorityLevel::BelowNormal),
                Action::EcoQos,
            ] {
                decisions.push(Decision::Apply {
                    source: Source::FocusMode,
                    target: target.clone(),
                    action,
                    reason: format!("{} focus: background task calmed", self.active_mode.label()),
                });
            }
            self.calmed_background.insert(key, target);
        }

        (decisions, change)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn proc(pid: u32, name: &str, cpu: f32) -> ProcessInfo {
        ProcessInfo {
            io: Default::default(),
            cycle_percent: 0.0,
            pid,
            parent_pid: 1,
            name: name.into(),
            cpu_percent: cpu,
            cpu_time: Duration::ZERO,
            working_set: 0,
            private_working_set: 0,
            private_bytes: 0,
            thread_count: 1,
            handle_count: 1,
            session_id: 1,
            base_priority: 8,
            gpu_percent: 0.0,
            gpu_memory: 0,
            io_read_rate: 0.0,
            io_write_rate: 0.0,
            net_rx_rate: 0.0,
            net_tx_rate: 0.0,
            suspended: false,
            create_time: i64::from(pid),
            memory: Default::default(),
            gpu_detail: Default::default(),
        }
    }

    #[test]
    fn classifies_game_productivity_media_and_general_workloads() {
        // Games: Steam library path (even windowed/borderless) or full-screen 3D app
        assert_eq!(
            classify_foreground(
                "eldenring.exe",
                Some(r"D:\SteamLibrary\steamapps\common\ELDEN RING\Game\eldenring.exe"),
                false
            ),
            FocusMode::Game
        );
        assert_eq!(
            classify_foreground("Cyberpunk2077.exe", None, true),
            FocusMode::Game
        );
        // Steam client itself is a launcher, not a game
        assert_eq!(
            classify_foreground("steam.exe", Some(r"C:\Program Files (x86)\Steam\steam.exe"), false),
            FocusMode::General
        );

        // Productivity: Word, Excel, PowerPoint, VS Code
        for app in ["WINWORD.EXE", "EXCEL.EXE", "POWERPNT.EXE", "Code.exe"] {
            assert_eq!(classify_foreground(app, None, false), FocusMode::Productivity);
            assert_eq!(classify_foreground(app, None, true), FocusMode::Productivity);
        }

        // Media: VLC always Media; browser is General normally and Media when full-screen video plays
        assert_eq!(classify_foreground("vlc.exe", None, false), FocusMode::Media);
        assert_eq!(classify_foreground("chrome.exe", None, false), FocusMode::General);
        assert_eq!(classify_foreground("chrome.exe", None, true), FocusMode::Media);
        assert_eq!(classify_foreground("helium.exe", None, true), FocusMode::Media);

        // General: Explorer, Discord, Terminal
        assert_eq!(classify_foreground("explorer.exe", None, false), FocusMode::General);
        assert_eq!(classify_foreground("WindowsTerminal.exe", None, true), FocusMode::General);
    }

    #[test]
    fn hysteresis_boosts_foreground_calms_background_and_rolls_back_cleanly() {
        let procs = [
            proc(10, "eldenring.exe", 55.0),
            proc(20, "updater.exe", 9.0),
            proc(30, "discord.exe", 4.0),
            proc(40, "idle.exe", 0.3),
        ];
        let fg_keys: HashSet<Key> = [(10, 10)].into_iter().collect();
        let mut engine = FocusEngine::new(FocusPolicyConfig::default());

        // Tick 1 of Game candidate: debounced (still General)
        let (d1, c1) = engine.tick(
            FocusTickInput {
                foreground_pid: Some(10),
                foreground_name: Some("eldenring.exe"),
                foreground_path: Some(r"C:\Program Files\Steam\steamapps\common\Elden Ring\eldenring.exe"),
                foreground_keys: &fg_keys,
                fullscreen: true,
                capture_exempt_keys: None,
                process_paths: None,
            },
            &procs,
        );
        assert!(c1.is_none() && d1.is_empty());
        assert_eq!(engine.active_mode(), FocusMode::General);

        // Tick 2: enters Game Focus, boosts eldenring.exe (10) and calms updater.exe (20), sparing discord.exe (30)
        let (d2, c2) = engine.tick(
            FocusTickInput {
                foreground_pid: Some(10),
                foreground_name: Some("eldenring.exe"),
                foreground_path: Some(r"C:\Program Files\Steam\steamapps\common\Elden Ring\eldenring.exe"),
                foreground_keys: &fg_keys,
                fullscreen: true,
                capture_exempt_keys: None,
                process_paths: None,
            },
            &procs,
        );
        assert_eq!(c2.unwrap().to, FocusMode::Game);
        assert!(engine.is_foreground_boosted());
        assert_eq!(engine.calmed_count(), 1);
        assert!(engine.wants_high_perf_plan());
        assert!(!engine.desired_paused_services().is_empty());
        assert!(d2.iter().any(|d| matches!(
            d,
            Decision::Apply {
                source: Source::FocusMode,
                target,
                action: Action::Priority(PriorityLevel::AboveNormal),
                ..
            } if target.pid == 10
        )));
        assert!(d2.iter().any(|d| matches!(
            d,
            Decision::Apply {
                source: Source::FocusMode,
                target,
                action: Action::EcoQos,
                ..
            } if target.pid == 20
        )));

        // Pinning General manually restores both boosted foreground and calmed background immediately
        engine.set_config(FocusPolicyConfig {
            auto_detect: false,
            manual_mode: FocusMode::General,
            ..FocusPolicyConfig::default()
        });
        let (d_exit, c_exit) = engine.tick(
            FocusTickInput {
                foreground_pid: Some(10),
                foreground_name: Some("eldenring.exe"),
                foreground_path: None,
                foreground_keys: &fg_keys,
                fullscreen: false,
                capture_exempt_keys: None,
                process_paths: None,
            },
            &procs,
        );
        assert_eq!(c_exit.unwrap().to, FocusMode::General);
        assert!(!engine.is_foreground_boosted());
        assert_eq!(engine.calmed_count(), 0);
        assert!(engine.desired_paused_services().is_empty());
        let restored_pids: HashSet<u32> = d_exit
            .iter()
            .filter_map(|d| match d {
                Decision::Restore {
                    source: Source::FocusMode,
                    target,
                    ..
                } => Some(target.pid),
                _ => None,
            })
            .collect();
        assert_eq!(restored_pids, [10, 20].into_iter().collect());
    }

    #[test]
    fn screen_recorders_and_screenshare_apps_are_never_deprioritized_and_auto_profiles_can_disable() {
        let mut medal_child = proc(32, "encoder-worker.exe", 18.0);
        medal_child.parent_pid = 31;
        medal_child.create_time = 100;

        let mut medal_main = proc(31, "Medal.exe", 6.5);
        medal_main.create_time = 50;

        let procs = [
            proc(10, "Valorant-Win64-Shipping.exe", 62.0),
            proc(20, "background-sync.exe", 12.0),
            medal_main,
            medal_child,
            proc(33, "MedalEncoder.exe", 22.0),
            proc(34, "obs64.exe", 15.0),
            proc(35, "obs-ffmpeg-mux.exe", 8.0),
            proc(36, "Discord.exe", 9.0),
            proc(37, "DiscordCanary.exe", 7.0),
            proc(38, "ShareX.exe", 5.0),
            proc(39, "Outplayed.exe", 6.0),
            proc(40, "ms-teams.exe", 11.0),
            proc(41, "Zoom.exe", 10.0),
            proc(42, "custom-helper.exe", 14.0),
        ];

        let exempt = collect_capture_and_comms_keys(&procs, |p| {
            if p.pid == 42 {
                Some(r"C:\Users\Gamer\AppData\Local\Medal\app-4.2600.0\custom-helper.exe")
            } else {
                None
            }
        });
        for protected_pid in [31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42] {
            assert!(
                exempt.iter().any(|(pid, _)| *pid == protected_pid),
                "PID {protected_pid} must be protected as screen-recording/screenshare software"
            );
        }

        // Default config has auto-profiles enabled by default (`enabled: true`, `auto_detect: true`).
        let default_cfg = FocusPolicyConfig::default();
        assert!(default_cfg.enabled && default_cfg.auto_detect);
        // Even an empty `{}` JSON file defaults to enabled = true & auto_detect = true.
        let parsed_empty: FocusPolicyConfig = serde_json::from_str("{}").unwrap();
        assert!(parsed_empty.enabled && parsed_empty.auto_detect);

        let fg_keys: HashSet<Key> = [(10, 10)].into_iter().collect();
        let mut engine = FocusEngine::new(default_cfg);
        for _ in 0..2 {
            let _ = engine.tick(
                FocusTickInput {
                    foreground_pid: Some(10),
                    foreground_name: Some("Valorant-Win64-Shipping.exe"),
                    foreground_path: Some(r"C:\Riot Games\VALORANT\live\ShooterGame\Binaries\Win64\Valorant-Win64-Shipping.exe"),
                    foreground_keys: &fg_keys,
                    fullscreen: true,
                    capture_exempt_keys: Some(&exempt),
                    process_paths: None,
                },
                &procs,
            );
        }
        assert_eq!(engine.active_mode(), FocusMode::Game);
        // ONLY background-sync.exe (PID 20) was calmed; ALL 12 recording/screenshare processes were untouched!
        assert_eq!(engine.calmed_count(), 1);
        assert!(engine.calmed_background.contains_key(&(20, 20)));

        // Disabling Focus Modes rolls back everything immediately.
        engine.set_config(FocusPolicyConfig {
            enabled: false,
            ..FocusPolicyConfig::default()
        });
        let (d_off, c_off) = engine.tick(
            FocusTickInput {
                foreground_pid: Some(10),
                foreground_name: Some("Valorant-Win64-Shipping.exe"),
                foreground_path: None,
                foreground_keys: &fg_keys,
                fullscreen: true,
                capture_exempt_keys: Some(&exempt),
                process_paths: None,
            },
            &procs,
        );
        assert_eq!(c_off.unwrap().to, FocusMode::General);
        assert_eq!(engine.active_mode(), FocusMode::General);
        assert!(!engine.is_foreground_boosted());
        assert_eq!(engine.calmed_count(), 0);
        assert!(!engine.wants_high_perf_plan());
        assert!(engine.desired_paused_services().is_empty());
        assert!(d_off.iter().any(|d| matches!(d, Decision::Restore { target, .. } if target.pid == 10)));
        assert!(d_off.iter().any(|d| matches!(d, Decision::Restore { target, .. } if target.pid == 20)));
    }

    #[test]
    fn windowed_game_stays_in_game_focus_while_alt_tabbed_to_discord_and_manual_override_expires_after_1h() {
        // Windowed game (cs2.exe, fullscreen = false) running alongside Discord and a background updater.
        let procs_while_open = [
            proc(10, "cs2.exe", 48.0),
            proc(20, "Discord.exe", 4.5),
            proc(30, "WINWORD.EXE", 2.0),
            proc(40, "background-updater.exe", 11.0),
        ];
        let mut engine = FocusEngine::new(FocusPolicyConfig::default());

        // Even if the user is already looking at Discord (`fullscreen: false`) when a windowed game opens,
        // Discord's detectable games catalog recognizes `cs2.exe` in `procs` and enters Game Focus!
        let discord_fg: HashSet<Key> = [(20, 20)].into_iter().collect();
        for _ in 0..2 {
            let _ = engine.tick(
                FocusTickInput {
                    foreground_pid: Some(20),
                    foreground_name: Some("Discord.exe"),
                    foreground_path: None,
                    foreground_keys: &discord_fg,
                    fullscreen: false,
                    capture_exempt_keys: None,
                    process_paths: None,
                },
                &procs_while_open,
            );
        }
        assert_eq!(engine.active_mode(), FocusMode::Game);
        assert_eq!(engine.trigger_app(), Some("cs2.exe"));
        assert!(engine.is_foreground_boosted(), "open game keeps AboveNormal boost");
        assert!(engine.running_game_keys().contains(&(10, 10)));

        // Switching to Word or Chrome for 10+ ticks while cs2.exe is still open NEVER drops out of Game Focus
        // and NEVER calms cs2.exe!
        let word_fg: HashSet<Key> = [(30, 30)].into_iter().collect();
        for _ in 0..10 {
            let _ = engine.tick(
                FocusTickInput {
                    foreground_pid: Some(30),
                    foreground_name: Some("WINWORD.EXE"),
                    foreground_path: None,
                    foreground_keys: &word_fg,
                    fullscreen: false,
                    capture_exempt_keys: None,
                    process_paths: None,
                },
                &procs_while_open,
            );
            assert_eq!(engine.active_mode(), FocusMode::Game);
            assert!(!engine.calmed_background.contains_key(&(10, 10)));
        }

        // Once cs2.exe closes, FocusEngine transitions cleanly out of Game Focus to Word's Productivity mode!
        let procs_after_close = [
            proc(20, "Discord.exe", 4.5),
            proc(30, "WINWORD.EXE", 2.0),
            proc(40, "background-updater.exe", 11.0),
        ];
        for _ in 0..2 {
            let _ = engine.tick(
                FocusTickInput {
                    foreground_pid: Some(30),
                    foreground_name: Some("WINWORD.EXE"),
                    foreground_path: None,
                    foreground_keys: &word_fg,
                    fullscreen: false,
                    capture_exempt_keys: None,
                    process_paths: None,
                },
                &procs_after_close,
            );
        }
        assert_eq!(engine.active_mode(), FocusMode::Productivity);

        // 1-hour manual mode auto-return test:
        engine.set_config(FocusPolicyConfig {
            enabled: true,
            auto_detect: false,
            manual_mode: FocusMode::Media,
            manual_until_unix: Some(10_000 + MANUAL_OVERRIDE_SECS),
            ..FocusPolicyConfig::default()
        });
        assert!(!engine.check_manual_expiry(10_000 + 3599));
        assert!(!engine.config().auto_detect);
        assert!(engine.check_manual_expiry(10_000 + 3600));
        assert!(engine.config().auto_detect);
        assert_eq!(engine.config().manual_until_unix, None);
    }

    #[test]
    fn word_spawning_ai_exe_and_shellhost_overlay_enter_productivity_not_game_and_spare_core_ux() {
        // Reproduces the exact Windows 11 + Microsoft Office session:
        // - `ShellHost.exe` (`C:\Windows\System32\shellhost.exe`) running in Session 1 (even if briefly fullscreen)
        // - `WINWORD.EXE` (PID 15324) open in the foreground
        // - `ai.exe` (PID 7404, parent_pid = 15324, Office Copilot worker) running in Session 1
        // - `sh.exe` (Git shell) and `rc.exe` (Windows SDK Resource Compiler) running in Session 1
        // - `consent.exe` (UAC) and `TextInputHost.exe` active in Session 1 (must NEVER be calmed)
        // - `noisy-thirdparty-helper.exe` (8.5% CPU) in Session 1 (SHOULD be calmed in Productivity Focus)
        let mut shell_host = proc(14704, "ShellHost.exe", 3.5);
        shell_host.create_time = 10;

        let mut word = proc(15324, "WINWORD.EXE", 4.2);
        word.create_time = 100;

        let mut office_ai = proc(7404, "ai.exe", 12.0);
        office_ai.parent_pid = 15324;
        office_ai.create_time = 105;

        let mut git_sh = proc(8532, "sh.exe", 6.0);
        git_sh.create_time = 110;

        let mut sdk_rc = proc(23860, "rc.exe", 7.0);
        sdk_rc.create_time = 115;

        let consent = proc(9001, "consent.exe", 9.0);
        let text_input = proc(9002, "TextInputHost.exe", 6.5);
        let search_host = proc(9003, "SearchHost.exe", 7.5);
        let noisy_bg = proc(9500, "noisy-thirdparty-helper.exe", 8.5);

        let procs = [
            shell_host,
            word,
            office_ai,
            git_sh,
            sdk_rc,
            consent,
            text_input,
            search_host,
            noisy_bg,
        ];

        let paths: HashMap<Key, String> = [
            (
                (14704, 10),
                r"C:\Windows\System32\shellhost.exe".to_string(),
            ),
            (
                (15324, 100),
                r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE".to_string(),
            ),
            (
                (7404, 105),
                r"C:\Program Files\Microsoft Office\root\vfs\ProgramFilesCommonX64\Microsoft Shared\Office16\AI\ai.exe".to_string(),
            ),
            (
                (8532, 110),
                r"C:\Program Files\Git\usr\bin\sh.exe".to_string(),
            ),
            (
                (23860, 115),
                r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\rc.exe".to_string(),
            ),
        ]
        .into_iter()
        .collect();

        let mut engine = FocusEngine::new(FocusPolicyConfig::default());

        // Step 1: Even if ShellHost.exe briefly covers the monitor (`fullscreen: true`),
        // it stays in General focus and is NEVER latched as a game!
        let shell_fg: HashSet<Key> = [(14704, 10)].into_iter().collect();
        for _ in 0..3 {
            let _ = engine.tick(
                FocusTickInput {
                    foreground_pid: Some(14704),
                    foreground_name: Some("ShellHost.exe"),
                    foreground_path: Some(r"C:\Windows\System32\shellhost.exe"),
                    foreground_keys: &shell_fg,
                    fullscreen: true,
                    capture_exempt_keys: None,
                    process_paths: Some(&paths),
                },
                &procs,
            );
        }
        assert_eq!(engine.active_mode(), FocusMode::General);
        assert!(engine.running_game_keys().is_empty());

        // Step 2: User focuses Microsoft Word (`WINWORD.EXE`, with child `ai.exe` in foreground tree).
        // FocusEngine enters Productivity Focus (NOT Game Focus!), boosts WINWORD.EXE (15324),
        // and never calms `consent.exe`, `TextInputHost.exe`, `SearchHost.exe`, or `ShellHost.exe`.
        let word_fg: HashSet<Key> = [(15324, 100), (7404, 105)].into_iter().collect();
        let mut last_decisions = Vec::new();
        for _ in 0..2 {
            let (d, _) = engine.tick(
                FocusTickInput {
                    foreground_pid: Some(15324),
                    foreground_name: Some("WINWORD.EXE"),
                    foreground_path: Some(
                        r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
                    ),
                    foreground_keys: &word_fg,
                    fullscreen: false,
                    capture_exempt_keys: None,
                    process_paths: Some(&paths),
                },
                &procs,
            );
            last_decisions = d;
        }

        assert_eq!(engine.active_mode(), FocusMode::Productivity);
        assert_eq!(engine.trigger_app(), Some("WINWORD.EXE"));
        assert!(engine.running_game_keys().is_empty());
        assert!(last_decisions.iter().any(|d| matches!(
            d,
            Decision::Apply {
                source: Source::FocusMode,
                target,
                action: Action::Priority(PriorityLevel::AboveNormal),
                ..
            } if target.pid == 15324
        )));

        // Core Windows UX & UAC processes were NEVER calmed:
        for core_ux_pid in [14704, 9001, 9002, 9003] {
            assert!(
                !engine
                    .calmed_background
                    .keys()
                    .any(|(pid, _)| *pid == core_ux_pid),
                "Windows core UX/UAC PID {core_ux_pid} must never be calmed"
            );
        }
        // Unrelated busy third-party background tasks ARE still calmed:
        assert!(
            engine
                .calmed_background
                .keys()
                .any(|(pid, _)| *pid == 9500)
        );
    }
}
