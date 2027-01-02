//! Configuration, rule engine and CPU governor for Housecat TaskMan.
//!
//! Everything here is pure decision logic: it consumes snapshots and emits
//! [`Decision`]s. Applying them (or only logging them in dry-run mode) is the
//! caller's job, which keeps this crate fully unit-testable.

#![forbid(unsafe_code)]

mod action;
mod app_power;
#[cfg(test)]
mod bench;
mod config;
mod cooling;
mod detectable_games;
mod focus;
mod game;
mod glob;
mod governor;
mod insights;
mod kill;
mod limits;
mod memory_guard;
mod placement;
mod presets;
mod reserve;
pub mod rule_editor;
mod rules;
mod swarm;
mod discord;

pub use action::{Action, Decision, IoLevel, MemoryLevel, PriorityLevel, Source};
pub use app_power::{
    ActiveEntry, AppPower, KeepAwake, PlanRequest, WhileRunning, choose_plan, keep_awake,
    remove_while_running, resolve_plan, set_while_running,
};
pub use config::{Config, ConfigError, DEFAULT_CONFIG_TOML, GovernorConfig, set_config_value};
pub use cooling::{CoolingMode, CoolingProfile, CurvePoint, smooth_duty};
pub use detectable_games::{detectable_game_exe_count, is_detectable_game};
pub use focus::{
     FOCUS_SDDL, FocusChange, FocusEngine, FocusMode, FocusPolicyConfig, FocusTickInput,
    MANUAL_OVERRIDE_SECS, classify_foreground, collect_capture_and_comms_keys,
    collect_capture_and_comms_keys_by_name, collect_non_game_descendant_keys,
    is_non_game_install_path, is_screen_capture_or_comms,
};
pub use game::{GameChange, GameMode, GameModeConfig};
pub use glob::glob_match;
pub use governor::Governor;
pub use insights::{
    AppStats, Finding, FindingKind, InsightPolicy, InsightsConfig, MinuteRow, NetBytes, analyze,
    summarize,
};
pub use kill::{
    KillEntry, KillWatch, PanicTarget, panic_targets, remove_kill_entry, set_kill_entry,
    text_matches,
};
pub use limits::{
    AppLimit, GroupId, GroupUsage, LimitPlanner, LimitScope, remove_app_limit, set_app_limit,
};
pub use memory_guard::{MemoryGuard, MemoryGuardConfig};
pub use placement::{
    CoreSpec, Entry, EntryKind, Inputs, Pin, Placement, PlacementConfig, Placer, Plan, Reservation,
    ReserveCores, Separate, Split, Tier, Why, processor_numbers, remove_entry, set_entry,
};
pub use presets::{Preset, set_preset};
pub use reserve::{RescueCore, RescueStep, ReserveConfig};
pub use rules::{Condition, Detail, Matcher, Rule, RuleEngine};
pub use swarm::{Swarm, SwarmConfig, SwarmWatch, find_swarms, live_parent};
pub use discord::{DISCORD_SDDL, DiscordConfig, webhook_url_looks_valid};

/// Identifies a process instance across PID reuse.
pub(crate) type Key = (u32, i64);
