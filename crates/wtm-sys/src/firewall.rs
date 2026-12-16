//! Cutting a program off the network with Windows Firewall: two rules, in
//! and out, that block its executable. They are named and grouped as
//! Housecat TaskMan's, so they are easy to find in Windows' own firewall settings too.
//! Removing them gives the program its network back. Needs administrator
//! rights.

use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, VARIANT_TRUE};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, INetFwRules, NET_FW_ACTION_ALLOW, NET_FW_ACTION_BLOCK,
    NET_FW_PROFILE2_ALL, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC,
    NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT, NET_FW_RULE_DIRECTION, NetFwPolicy2, NetFwRule,
};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
    IDispatch,
};
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::VARIANT;
use windows::core::{BSTR, Interface};

use crate::Result;

/// The rule group, as Windows' firewall settings show it.
pub const GROUP: &str = "HousecatTaskMan";

/// Blocks the program at `path` in both directions.
pub fn block(path: &str) -> Result<()> {
    let _com = ComScope::enter();
    let rules = firewall_rules()?;
    let existing = group_rules(&rules)?;
    for direction in [NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT] {
        let already = existing
            .iter()
            .any(|r| same_program(&r.program, path) && r.direction == direction);
        if !already {
            rules.add_block(path, direction)?;
        }
    }
    Ok(())
}

/// Removes the rules [`block`] made.
pub fn unblock(path: &str) -> Result<()> {
    let _com = ComScope::enter();
    let rules = firewall_rules()?;
    let mut names: Vec<String> = group_rules(&rules)?
        .into_iter()
        .filter(|r| same_program(&r.program, path))
        .map(|r| r.name)
        .collect();
    names.sort();
    names.dedup();
    for name in names {
        // SAFETY: plain COM call on a live interface. Removing by name drops
        // every rule carrying it.
        unsafe { rules.0.Remove(&BSTR::from(name.as_str()))? };
    }
    Ok(())
}

/// Removes every rule in Housecat TaskMan's group (on uninstall); returns how many
/// rule names were removed.
pub fn unblock_all() -> Result<usize> {
    let _com = ComScope::enter();
    let rules = firewall_rules()?;
    let mut names: Vec<String> = group_rules(&rules)?.into_iter().map(|r| r.name).collect();
    names.sort();
    names.dedup();
    for name in &names {
        // SAFETY: plain COM call on a live interface.
        unsafe { rules.0.Remove(&BSTR::from(name.as_str()))? };
    }
    Ok(names.len())
}

/// Summary of a Windows Firewall rule.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FirewallRuleInfo {
    pub name: String,
    pub program: String,
    pub remote_addresses: String,
    pub direction: String,
    pub action: String,
    pub enabled: bool,
    pub owned: bool,
}

/// Returns whether Windows Firewall is enabled on `(Domain, Private, Public)` profiles.
pub fn profiles_enabled() -> Result<(bool, bool, bool)> {
    let _com = ComScope::enter();
    // SAFETY: COM is initialised by `_com`.
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)? };
    // SAFETY: plain COM getters on a live interface.
    unsafe {
        let domain = policy.get_FirewallEnabled(NET_FW_PROFILE2_DOMAIN)?.as_bool();
        let private = policy.get_FirewallEnabled(NET_FW_PROFILE2_PRIVATE)?.as_bool();
        let public = policy.get_FirewallEnabled(NET_FW_PROFILE2_PUBLIC)?.as_bool();
        Ok((domain, private, public))
    }
}

/// Lists Windows Firewall rules. When `owned_only` is true, returns only rules
/// in TaskCat's `HousecatTaskMan` rule group; otherwise includes active Windows
/// Firewall rules (capped to 400 for UI responsiveness).
pub fn list_rules(owned_only: bool) -> Result<Vec<FirewallRuleInfo>> {
    let _com = ComScope::enter();
    let rules = firewall_rules()?;
    // SAFETY: plain COM calls on live interfaces.
    let items: IEnumVARIANT = unsafe { rules.0._NewEnum()? }.cast()?;
    let mut out = Vec::new();
    loop {
        let mut slot = [VARIANT::default()];
        let mut fetched = 0u32;
        // SAFETY: one writable slot and a writable count.
        let hr = unsafe { items.Next(&mut slot, &mut fetched) };
        if hr.is_err() || fetched == 0 {
            break;
        }
        let Ok(dispatch) = IDispatch::try_from(&slot[0]) else {
            continue;
        };
        let Ok(rule) = dispatch.cast::<INetFwRule>() else {
            continue;
        };
        // SAFETY: plain COM getters on a live interface.
        let info = unsafe {
            let group = rule.Grouping().ok().map(|b| b.to_string()).unwrap_or_default();
            let owned = group.eq_ignore_ascii_case(GROUP);
            if owned_only && !owned {
                continue;
            }
            let enabled = rule.Enabled().ok().is_some_and(|v| v.as_bool());
            if !owned && !enabled {
                continue;
            }
            let name = rule.Name().ok().map(|b| b.to_string()).unwrap_or_default();
            let program = rule
                .ApplicationName()
                .ok()
                .map(|b| b.to_string())
                .unwrap_or_default();
            let remote_addresses = rule
                .RemoteAddresses()
                .ok()
                .map(|b| b.to_string())
                .unwrap_or_default();
            let dir = rule.Direction().ok();
            let direction = if dir == Some(NET_FW_RULE_DIR_IN) {
                "Inbound".to_owned()
            } else {
                "Outbound".to_owned()
            };
            let act = rule.Action().ok();
            let action = if act == Some(NET_FW_ACTION_ALLOW) {
                "Allow".to_owned()
            } else {
                "Block".to_owned()
            };
            FirewallRuleInfo {
                name,
                program,
                remote_addresses,
                direction,
                action,
                enabled,
                owned,
            }
        };
        out.push(info);
        if !owned_only && out.len() >= 400 {
            break;
        }
    }
    out.sort_by(|a, b| b.owned.cmp(&a.owned).then_with(|| a.name.cmp(&b.name)));
    Ok(out)
}

/// Blocks a remote IP address in both directions under TaskCat's rule group.
pub fn block_ip(ip: &str, reason: &str) -> Result<()> {
    let ip = ip.trim();
    if ip.is_empty() {
        return Ok(());
    }
    let _com = ComScope::enter();
    let rules = firewall_rules()?;
    for direction in [NET_FW_RULE_DIR_IN, NET_FW_RULE_DIR_OUT] {
        let way = if direction == NET_FW_RULE_DIR_IN {
            "inbound"
        } else {
            "outbound"
        };
        let name = format!("{GROUP}: block {way} IP {ip}");
        // SAFETY: COM is initialised; remove any existing duplicate before adding.
        unsafe {
            let _ = rules.0.Remove(&BSTR::from(name.as_str()));
            let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
            rule.SetName(&BSTR::from(name.as_str()))?;
            rule.SetDescription(&BSTR::from(
                format!("Blocked by TaskCat Firewall: {reason}").as_str(),
            ))?;
            rule.SetRemoteAddresses(&BSTR::from(ip))?;
            rule.SetDirection(direction)?;
            rule.SetAction(NET_FW_ACTION_BLOCK)?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
            rule.SetGrouping(&BSTR::from(GROUP))?;
            rule.SetEnabled(VARIANT_TRUE)?;
            rules.0.Add(&rule)?;
        }
    }
    Ok(())
}

/// Removes a Windows Firewall rule by exact name.
pub fn remove_rule(name: &str) -> Result<()> {
    let _com = ComScope::enter();
    let rules = firewall_rules()?;
    // SAFETY: plain COM call on a live interface.
    unsafe { rules.0.Remove(&BSTR::from(name))? };
    Ok(())
}

/// Programs Housecat TaskMan has blocked: the paths of the rules in its group.
pub fn blocked() -> Result<Vec<String>> {
    let _com = ComScope::enter();
    let rules = firewall_rules()?;
    let mut programs: Vec<String> = Vec::new();
    for rule in group_rules(&rules)? {
        if !rule.program.is_empty() && !programs.iter().any(|p| same_program(p, &rule.program)) {
            programs.push(rule.program);
        }
    }
    programs.sort_by_key(|p| p.to_lowercase());
    Ok(programs)
}

/// Keeps COM initialised on this thread for the scope of one call. Declared
/// first in each function, so every interface is released before it drops.
struct ComScope {
    owned: bool,
}

impl ComScope {
    fn enter() -> Self {
        // SAFETY: balanced by `Drop` when it succeeds. A thread already in a
        // single-threaded apartment reports RPC_E_CHANGED_MODE and can still
        // make the calls below, so that is not treated as an error.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        Self {
            owned: hr.is_ok() && hr != RPC_E_CHANGED_MODE,
        }
    }
}

impl Drop for ComScope {
    fn drop(&mut self) {
        if self.owned {
            // SAFETY: pairs with the successful CoInitializeEx in `enter`.
            unsafe { CoUninitialize() };
        }
    }
}

/// The firewall's rule collection.
struct Rules(INetFwRules);

/// The parts of a Housecat TaskMan rule this module cares about.
struct GroupRule {
    name: String,
    program: String,
    direction: NET_FW_RULE_DIRECTION,
}

fn firewall_rules() -> Result<Rules> {
    // SAFETY: COM is initialised by the caller's `ComScope`.
    let policy: INetFwPolicy2 =
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)? };
    // SAFETY: plain COM call on a live interface.
    Ok(Rules(unsafe { policy.Rules()? }))
}

impl Rules {
    fn add_block(&self, path: &str, direction: NET_FW_RULE_DIRECTION) -> Result<()> {
        // SAFETY: COM is initialised; every setter takes owned values that
        // live across the call.
        unsafe {
            let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
            rule.SetName(&BSTR::from(rule_name(path, direction).as_str()))?;
            rule.SetDescription(&BSTR::from(
                "Network access blocked from Housecat TaskMan. Unblock it there, or delete this rule.",
            ))?;
            rule.SetApplicationName(&BSTR::from(path))?;
            rule.SetDirection(direction)?;
            rule.SetAction(NET_FW_ACTION_BLOCK)?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
            rule.SetGrouping(&BSTR::from(GROUP))?;
            rule.SetEnabled(VARIANT_TRUE)?;
            self.0.Add(&rule)?;
        }
        Ok(())
    }
}

/// Every rule in [`GROUP`]. Rules that fail to read are skipped.
fn group_rules(rules: &Rules) -> Result<Vec<GroupRule>> {
    // SAFETY: plain COM calls on live interfaces.
    let items: IEnumVARIANT = unsafe { rules.0._NewEnum()? }.cast()?;
    let mut found = Vec::new();
    loop {
        let mut slot = [VARIANT::default()];
        let mut fetched = 0u32;
        // SAFETY: one writable slot and a writable count.
        let hr = unsafe { items.Next(&mut slot, &mut fetched) };
        if hr.is_err() || fetched == 0 {
            break;
        }
        let Ok(dispatch) = IDispatch::try_from(&slot[0]) else {
            continue;
        };
        let Ok(rule) = dispatch.cast::<INetFwRule>() else {
            continue;
        };
        if let Some(entry) = read_group_rule(&rule) {
            found.push(entry);
        }
    }
    Ok(found)
}

fn read_group_rule(rule: &INetFwRule) -> Option<GroupRule> {
    // SAFETY: plain COM getters on a live interface; the BSTRs are owned.
    unsafe {
        if !rule
            .Grouping()
            .ok()?
            .to_string()
            .eq_ignore_ascii_case(GROUP)
        {
            return None;
        }
        Some(GroupRule {
            name: rule.Name().ok()?.to_string(),
            program: rule.ApplicationName().ok()?.to_string(),
            direction: rule.Direction().ok()?,
        })
    }
}

/// Windows paths are case-insensitive, and the firewall may hand a path back
/// with different casing than it was given.
fn same_program(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// A rule name that says whose it is, which way it blocks and for what, so
/// it reads well in Windows' firewall console.
fn rule_name(path: &str, direction: NET_FW_RULE_DIRECTION) -> String {
    let way = if direction == NET_FW_RULE_DIR_IN {
        "inbound"
    } else {
        "outbound"
    };
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    format!("{GROUP}: block {way} for {file} ({path})")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_names_identify_owner_direction_and_program() {
        let path = r"C:\Tools\app.exe";
        let inbound = rule_name(path, NET_FW_RULE_DIR_IN);
        let outbound = rule_name(path, NET_FW_RULE_DIR_OUT);
        assert!(inbound.starts_with(GROUP));
        assert!(inbound.contains("inbound") && inbound.contains("app.exe"));
        assert!(inbound.contains(path));
        assert!(outbound.contains("outbound"));
        assert_ne!(inbound, outbound);
        assert_ne!(inbound, rule_name(r"C:\Other\app.exe", NET_FW_RULE_DIR_IN));
    }

    #[test]
    fn program_paths_compare_without_case() {
        assert!(same_program(r"C:\A\B.exe", r"c:\a\b.EXE"));
        assert!(!same_program(r"C:\A\B.exe", r"C:\A\C.exe"));
    }

    #[test]
    fn listing_works_or_is_denied() {
        // Reading rules usually works unelevated; either way it must not panic.
        let _ = blocked();
    }

    /// The tests that change Housecat TaskMan's rule group take turns: one removing
    /// the whole group would take the other's rules from under it.
    static GROUP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn block_round_trip_when_elevated() {
        if !crate::shell::is_elevated().unwrap_or(false) {
            eprintln!("skipped: needs administrator rights");
            return;
        }
        let _turn = GROUP_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let path = format!(r"C:\HousecatTaskMan-test-{}\does-not-exist.exe", std::process::id());
        block(&path).unwrap();
        block(&path).unwrap(); // idempotent
        let listed = blocked().unwrap();
        assert_eq!(listed.iter().filter(|p| same_program(p, &path)).count(), 1);
        unblock(&path).unwrap();
        assert!(!blocked().unwrap().iter().any(|p| same_program(p, &path)));
    }

    /// Removes every Housecat TaskMan rule on the machine, so it only runs where
    /// HCK_SCM_TESTS is set (an elevated, disposable CI machine).
    #[test]
    fn unblock_all_empties_the_group() {
        if std::env::var_os("HCK_SCM_TESTS").is_none() {
            return;
        }
        let _turn = GROUP_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let path = format!(r"C:\HousecatTaskMan-test-{}\all.exe", std::process::id());
        block(&path).unwrap();
        assert!(unblock_all().unwrap() >= 2, "in and out");
        assert!(blocked().unwrap().is_empty());
        assert_eq!(unblock_all().unwrap(), 0);
    }
}
