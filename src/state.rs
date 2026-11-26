use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, path::Path};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct AgentState {
    pub agent_id: Option<String>,
    pub applied_revision: u64,
    pub applied_sha256: Option<String>,
    pub last_success_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub selinux_port_restore: BTreeMap<u16, Option<String>>,
}

impl AgentState {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let bytes = fs::read(path).with_context(|| format!("read state {}", path.display()))?;
        serde_json::from_slice(&bytes).context("parse agent state")
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create state directory {}", parent.display()))?;
        }
        let bytes = serde_json::to_vec_pretty(self)?;
        let temporary = path.with_extension("json.tmp");
        fs::write(&temporary, bytes)
            .with_context(|| format!("write state {}", temporary.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600))
                .context("protect Agent state file")?;
        }
        fs::rename(&temporary, path)
            .with_context(|| format!("replace state {}", path.display()))?;
        Ok(())
    }
}
