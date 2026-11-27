use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::{fs, path::PathBuf};

#[derive(Clone, Deserialize)]
pub struct Settings {
    pub agent: AgentSettings,
    pub haproxy: HAProxySettings,
    pub system: SystemSettings,
}

#[derive(Clone, Deserialize)]
pub struct AgentSettings {
    pub id: Option<String>,
    pub server_url: String,
    #[serde(default)]
    pub allow_insecure_http: bool,
    pub token_file: PathBuf,
    #[serde(default = "default_heartbeat")]
    pub heartbeat_interval: u64,
    #[serde(default = "default_poll")]
    pub poll_timeout: u64,
}

#[derive(Clone, Deserialize)]
pub struct HAProxySettings {
    pub binary: PathBuf,
    pub main_config: PathBuf,
    pub managed_config: PathBuf,
    #[serde(default = "default_service")]
    pub service_name: String,
}

#[derive(Clone, Deserialize)]
pub struct SystemSettings {
    #[serde(default = "default_manager")]
    pub service_manager: String,
    // Runtime copy of [haproxy].service_name for service-management helpers.
    #[serde(default = "default_service")]
    pub service_name: String,
    pub state_file: PathBuf,
    pub backup_dir: PathBuf,
}

fn default_heartbeat() -> u64 {
    30
}
fn default_poll() -> u64 {
    10
}
fn default_service() -> String {
    "haproxy".into()
}
fn default_manager() -> String {
    "auto".into()
}

impl Settings {
    pub fn load(path: &str) -> Result<Self> {
        let content = fs::read_to_string(path).with_context(|| format!("read config {path}"))?;
        let mut settings: Self = toml::from_str(&content).context("parse agent config")?;
        settings.system.service_name = settings.haproxy.service_name.clone();
        let url = reqwest::Url::parse(&settings.agent.server_url).context("parse server_url")?;
        if url.scheme() != "https"
            && !(url.scheme() == "http" && settings.agent.allow_insecure_http)
        {
            bail!("server_url must use HTTPS; plain HTTP is allowed only when allow_insecure_http=true");
        }
        if settings.agent.heartbeat_interval < 5 || settings.agent.heartbeat_interval > 3600 {
            bail!("heartbeat_interval must be between 5 and 3600 seconds");
        }
        if settings.agent.poll_timeout > 25 {
            bail!("poll_timeout must be at most 25 seconds");
        }
        Ok(settings)
    }

    pub fn read_token(&self) -> Result<String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&self.agent.token_file)?.permissions().mode();
            if mode & 0o077 != 0 {
                bail!(
                    "agent token file must not be readable by group or others (expected mode 0600)"
                );
            }
        }
        let token = fs::read_to_string(&self.agent.token_file)
            .with_context(|| format!("read token file {}", self.agent.token_file.display()))?
            .trim()
            .to_string();
        if token.len() < 32 {
            bail!("agent token is missing or too short");
        }
        Ok(token)
    }
}
