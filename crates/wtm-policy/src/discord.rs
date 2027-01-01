//! Discord webhook alert settings, kept in `discord.toml` next to `config.toml`:
//! the webhook URL contains a secret channel token, so only `SYSTEM` and
//! `Administrators` may read or write it.

use std::path::Path;

use serde::{Deserialize, Serialize};

/// Who may read and write `discord.toml` (`SYSTEM` and `Administrators` full control).
pub const DISCORD_SDDL: &str = "D:P(A;;FA;;;SY)(A;;FA;;;BA)";

const ALLOWED_WEBHOOK_PREFIXES: [&str; 4] = [
    "https://discord.com/api/webhooks/",
    "https://discordapp.com/api/webhooks/",
    "https://ptb.discord.com/api/webhooks/",
    "https://canary.discord.com/api/webhooks/",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DiscordConfig {
    pub enabled: bool,
    /// Full Discord channel webhook URL (`https://discord.com/api/webhooks/<id>/<token>`).
    pub webhook_url: String,
    /// Send security alerts (malware blocks, Data Defence holds, threat holds, tamper events).
    pub security_alerts: bool,
    /// Send system overload & runaway background app alerts.
    pub performance_alerts: bool,
    /// Optionally post notices when automated Performance Focus Modes switch.
    pub focus_transitions: bool,
}

impl Default for DiscordConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            webhook_url: String::new(),
            security_alerts: true,
            performance_alerts: true,
            focus_transitions: false,
        }
    }
}

impl DiscordConfig {
    /// Parses `discord.toml` without ever quoting line values in error messages
    /// so a misplaced webhook token can never leak into readable event logs.
    pub fn from_toml(text: &str) -> Result<Self, String> {
        let config: Self = toml::from_str(text).map_err(|e: toml::de::Error| match e.span() {
            Some(span) => {
                let line = text.as_bytes()[..span.start.min(text.len())]
                    .iter()
                    .filter(|&&b| b == b'\n')
                    .count()
                    + 1;
                format!("line {line} is not valid (check its quotes and the kind of value)")
            }
            None => "the Discord alert settings are not valid TOML".to_owned(),
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Loads `discord.toml`; returns disabled defaults when the file does not exist yet.
    pub fn load(path: &Path) -> Result<Self, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::from_toml(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("cannot read {}: {e}", path.display())),
        }
    }

    pub fn to_toml(&self) -> String {
        toml::to_string(self).unwrap_or_default()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.enabled && !webhook_url_looks_valid(&self.webhook_url) {
            return Err(
                "enter a valid Discord channel webhook URL (https://discord.com/api/webhooks/ID/TOKEN)"
                    .into(),
            );
        }
        Ok(())
    }
}

/// Validates that `url` is strictly an official HTTPS Discord channel webhook
/// (`https://[ptb.|canary.]discord[app].com/api/webhooks/<snowflake_id>/<token>`),
/// preventing SSRF to internal or arbitrary endpoints.
pub fn webhook_url_looks_valid(url: &str) -> bool {
    let trimmed = url.trim();
    if trimmed.len() > 512 || trimmed.chars().any(char::is_control) {
        return false;
    }
    let Some(tail) = ALLOWED_WEBHOOK_PREFIXES
        .iter()
        .find_map(|prefix| trimmed.strip_prefix(prefix))
    else {
        return false;
    };
    let tail = tail.trim_end_matches('/');
    let Some((id, token)) = tail.split_once('/') else {
        return false;
    };
    !token.contains('/')
        && (10..=24).contains(&id.len())
        && id.bytes().all(|b| b.is_ascii_digit())
        && token.len() >= 20
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_URL: &str =
        "https://discord.com/api/webhooks/132488104920123456/a8F9kLp2_xYzHousecatAlertToken99";

    #[test]
    fn validates_discord_webhook_urls_and_blocks_ssrf_hosts() {
        assert!(webhook_url_looks_valid(VALID_URL));
        assert!(webhook_url_looks_valid(
            "https://canary.discord.com/api/webhooks/132488104920123456/a8F9kLp2_xYzHousecatAlertToken99"
        ));
        assert!(webhook_url_looks_valid(
            "https://discordapp.com/api/webhooks/132488104920123456/a8F9kLp2_xYzHousecatAlertToken99/"
        ));

        for bad in [
            "",
            "http://discord.com/api/webhooks/132488104920123456/a8F9kLp2_xYzHousecatAlertToken99",
            "https://127.0.0.1/api/webhooks/132488104920123456/a8F9kLp2_xYzHousecatAlertToken99",
            "https://evil.example.com/api/webhooks/132488104920123456/a8F9kLp2_xYzHousecatAlertToken99",
            "https://discord.com/api/webhooks/notdigits/a8F9kLp2_xYzHousecatAlertToken99",
            "https://discord.com/api/webhooks/132488104920123456/short",
            "https://discord.com/api/webhooks/132488104920123456/a8F9kLp2_xYzHousecatAlertToken99?query=1",
        ] {
            assert!(!webhook_url_looks_valid(bad), "unexpectedly accepted: {bad}");
        }
    }

    #[test]
    fn parse_errors_never_echo_secret_webhook_token() {
        let text = format!("enabled = true\nwebhook_url = {VALID_URL}\n");
        let e = DiscordConfig::from_toml(&text).unwrap_err();
        assert!(!e.contains("HousecatAlertToken"), "{e}");
        assert!(e.starts_with("line 2 "), "{e}");
    }

    #[test]
    fn round_trips_and_defaults_to_disabled() {
        let cfg = DiscordConfig {
            enabled: true,
            webhook_url: VALID_URL.into(),
            security_alerts: true,
            performance_alerts: false,
            focus_transitions: true,
        };
        assert_eq!(DiscordConfig::from_toml(&cfg.to_toml()).unwrap(), cfg);
        assert!(!DiscordConfig::default().enabled);
    }
}
