//! Detects running third-party security suites (excluding Windows Defender) so
//! TaskCat automatically switches to Low-Memory Mode (disabling persistent
//! `clamd.exe`) and avoids conflicting with Norton, Kaspersky, Bitdefender,
//! ESET, Malwarebytes, Avast, AVG, McAfee, etc.

use wtm_sys::services::ServiceState;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CoexistenceReport {
    /// Names of third-party Anti-Virus / Endpoint Security products currently running.
    pub third_party_av: Vec<String>,
    /// Names of third-party Firewall suites currently running.
    pub third_party_firewall: Vec<String>,
}

impl CoexistenceReport {
    pub fn has_third_party_av(&self) -> bool {
        !self.third_party_av.is_empty()
    }

    pub fn has_third_party_firewall(&self) -> bool {
        !self.third_party_firewall.is_empty()
    }

    pub fn av_summary(&self) -> String {
        self.third_party_av.join(", ")
    }

    pub fn firewall_summary(&self) -> String {
        self.third_party_firewall.join(", ")
    }
}

struct VendorSig {
    product: &'static str,
    provides_firewall: bool,
    /// Lowercase exact names or prefixes (ending with `*`) of Windows services.
    services: &'static [&'static str],
}

/// Known third-party AV / Endpoint Security / Firewall services.
/// Windows Defender (`WinDefend`, `WdNisSvc`, `Sense`, `mpssvc`) is
/// intentionally excluded.
const THIRD_PARTY_VENDORS: &[VendorSig] = &[
    VendorSig {
        product: "Kaspersky",
        provides_firewall: true,
        services: &["avp*", "klif", "klnagent", "ksde*"],
    },
    VendorSig {
        product: "Norton",
        provides_firewall: true,
        services: &["nortonsecurity", "ns", "nsbu", "n360", "sepmasterservice", "symefasi"],
    },
    VendorSig {
        product: "Bitdefender",
        provides_firewall: true,
        services: &["vsserv", "bdservicehost", "bdauxsrv", "bdredline", "epprotectedservice"],
    },
    VendorSig {
        product: "ESET",
        provides_firewall: true,
        services: &["ekrn", "ekrnepfw"],
    },
    VendorSig {
        product: "Malwarebytes",
        provides_firewall: false,
        services: &["mbamservice"],
    },
    VendorSig {
        product: "Avast",
        provides_firewall: true,
        services: &["avastsvc", "aswtoolssvc", "avast! antivirus"],
    },
    VendorSig {
        product: "AVG",
        provides_firewall: true,
        services: &["avgsvc", "avgtoolssvc"],
    },
    VendorSig {
        product: "McAfee",
        provides_firewall: true,
        services: &["mcshield", "mfemms", "mcafeeframework", "mcapexe", "mfevtp"],
    },
    VendorSig {
        product: "Trend Micro",
        provides_firewall: true,
        services: &["amsp", "ntrtscan", "tmlisten"],
    },
    VendorSig {
        product: "Sophos",
        provides_firewall: true,
        services: &["savservice", "sophos endpoint defense service", "sntpservice"],
    },
    VendorSig {
        product: "CrowdStrike Falcon",
        provides_firewall: false,
        services: &["csfalconservice"],
    },
    VendorSig {
        product: "SentinelOne",
        provides_firewall: false,
        services: &["sentinelagent"],
    },
    VendorSig {
        product: "Webroot",
        provides_firewall: false,
        services: &["wrsvc"],
    },
    VendorSig {
        product: "F-Secure / WithSecure",
        provides_firewall: true,
        services: &["fsma", "fshoster", "fsulprothoster"],
    },
    VendorSig {
        product: "G DATA",
        provides_firewall: true,
        services: &["avkproxy", "avkwctl", "gdfwsvc"],
    },
    VendorSig {
        product: "Comodo",
        provides_firewall: true,
        services: &["cmdagent"],
    },
    VendorSig {
        product: "Panda",
        provides_firewall: true,
        services: &["psuaservice", "nanoservicemain"],
    },
    VendorSig {
        product: "ZoneAlarm",
        provides_firewall: true,
        services: &["vsmon"],
    },
];

fn matches_pattern(service_name_lower: &str, pattern: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        service_name_lower.starts_with(prefix)
    } else {
        service_name_lower == pattern
    }
}

/// Scans running Windows services for active third-party AV and Firewall
/// products (explicitly excluding Windows Defender). Fast (< 5 ms), no
/// subprocesses, safe to run on every launch.
pub fn detect_running() -> CoexistenceReport {
    let mut report = CoexistenceReport::default();
    let Ok(services) = wtm_sys::services::list_service_states() else {
        return report;
    };

    let running_names: Vec<String> = services
        .into_iter()
        .filter(|(_, state)| matches!(state, ServiceState::Running | ServiceState::StartPending))
        .map(|(name, _)| name.to_ascii_lowercase())
        .collect();

    for vendor in THIRD_PARTY_VENDORS {
        let active = running_names
            .iter()
            .any(|svc| vendor.services.iter().any(|pat| matches_pattern(svc, pat)));
        if active {
            report.third_party_av.push(vendor.product.to_owned());
            if vendor.provides_firewall {
                report.third_party_firewall.push(vendor.product.to_owned());
            }
        }
    }

    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_matching_handles_exact_and_prefix() {
        assert!(matches_pattern("avp21.18", "avp*"));
        assert!(matches_pattern("avp", "avp*"));
        assert!(matches_pattern("ekrn", "ekrn"));
        assert!(!matches_pattern("windefend", "avp*"));
        assert!(!matches_pattern("mpssvc", "ekrn"));
    }
}
