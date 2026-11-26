use crate::{config::Settings, state::AgentState, system};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::{IpAddr, ToSocketAddrs},
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

pub struct ApplyReport {
    pub success: bool,
    pub validation: String,
    pub reload: String,
    pub rollback: String,
    pub haproxy_status: String,
    pub error_code: String,
    pub error_message: String,
}

pub fn apply(
    settings: &Settings,
    state: &mut AgentState,
    revision: u64,
    expected_hash: &str,
    content: &str,
) -> ApplyReport {
    match apply_inner(settings, state, revision, expected_hash, content) {
        Ok(()) => ApplyReport {
            success: true,
            validation: "passed".into(),
            reload: "success".into(),
            rollback: "not_needed".into(),
            haproxy_status: system::service_status(&settings.system),
            error_code: String::new(),
            error_message: String::new(),
        },
        Err(failure) => failure,
    }
}

pub fn rollback_latest(settings: &Settings, state: &mut AgentState) -> Result<()> {
    let mut backups: Vec<_> = fs::read_dir(&settings.system.backup_dir)
        .with_context(|| {
            format!(
                "read backup directory {}",
                settings.system.backup_dir.display()
            )
        })?
        .flatten()
        .filter(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("cfg"))
        .collect();
    backups.sort_by_key(|entry| entry.metadata().and_then(|meta| meta.modified()).ok());
    let backup = backups
        .last()
        .context("no prior HAProxy configuration backup exists")?;
    restore_backup(&backup.path(), &settings.haproxy.managed_config)?;
    let previous_config = fs::read_to_string(&settings.haproxy.managed_config)
        .context("read restored managed HAProxy config")?;
    system::ensure_selinux_bind_ports(&previous_config, &mut state.selinux_port_restore)?;
    system::reload_service(&settings.system)?;
    system::cleanup_unused_selinux_bind_ports(&previous_config, &mut state.selinux_port_restore)
}

fn apply_inner(
    settings: &Settings,
    state: &mut AgentState,
    revision: u64,
    expected_hash: &str,
    content: &str,
) -> std::result::Result<(), ApplyReport> {
    if revision < state.applied_revision {
        return Err(failed(
            "STALE_REVISION",
            "configuration revision is older than the local applied revision",
            "not_run",
            "not_run",
            "not_needed",
            system::service_status(&settings.system),
        ));
    }
    let digest = hex_digest(content.as_bytes());
    if !digest.eq_ignore_ascii_case(expected_hash) {
        return Err(failed(
            "CONFIG_HASH_MISMATCH",
            "configuration SHA-256 does not match the server snapshot",
            "failed",
            "not_run",
            "not_needed",
            system::service_status(&settings.system),
        ));
    }
    if revision == state.applied_revision && state.applied_sha256.as_deref() == Some(expected_hash)
    {
        if fs::read(&settings.haproxy.managed_config)
            .map(|bytes| hex_digest(&bytes).eq_ignore_ascii_case(expected_hash))
            .unwrap_or(false)
        {
            return Ok(());
        }
    }
    if let Err(error) = validate_targets(content) {
        return Err(failed(
            "TARGET_VALIDATION_FAILED",
            &error.to_string(),
            "failed",
            "not_run",
            "not_needed",
            system::service_status(&settings.system),
        ));
    }
    let candidate = candidate_path(&settings.haproxy.managed_config, revision);
    if let Err(error) = system::atomic_write(&candidate, content.as_bytes(), 0o644) {
        return Err(failed(
            "CONFIG_WRITE_FAILED",
            &error.to_string(),
            "unknown",
            "not_run",
            "not_needed",
            system::service_status(&settings.system),
        ));
    }
    let validation = Command::new(&settings.haproxy.binary)
        .arg("-c")
        .arg("-f")
        .arg(&settings.haproxy.main_config)
        .arg("-f")
        .arg(&candidate)
        .output();
    let validation = match validation {
        Ok(output) if output.status.success() => "passed",
        Ok(output) => {
            let message = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let _ = fs::remove_file(&candidate);
            return Err(failed(
                "HAPROXY_CONFIG_INVALID",
                &message,
                "failed",
                "not_run",
                "not_needed",
                system::service_status(&settings.system),
            ));
        }
        Err(error) => {
            let _ = fs::remove_file(&candidate);
            return Err(failed(
                "HAPROXY_VALIDATION_UNAVAILABLE",
                &error.to_string(),
                "unknown",
                "not_run",
                "not_needed",
                system::service_status(&settings.system),
            ));
        }
    };

    let backup = match backup_current(settings, revision) {
        Ok(path) => path,
        Err(error) => {
            let _ = fs::remove_file(&candidate);
            return Err(failed(
                "CONFIG_BACKUP_FAILED",
                &error.to_string(),
                validation,
                "not_run",
                "not_needed",
                system::service_status(&settings.system),
            ));
        }
    };
    let previous_config = match fs::read_to_string(&settings.haproxy.managed_config) {
        Ok(config) => config,
        Err(error) => {
            let _ = fs::remove_file(&candidate);
            return Err(failed(
                "CONFIG_BACKUP_FAILED",
                &error.to_string(),
                validation,
                "not_run",
                "not_needed",
                system::service_status(&settings.system),
            ));
        }
    };
    if let Err(error) = system::ensure_selinux_bind_ports(content, &mut state.selinux_port_restore)
    {
        let _ = fs::remove_file(&candidate);
        let _ = system::sync_selinux_bind_ports(&previous_config, &mut state.selinux_port_restore);
        return Err(failed(
            "SELINUX_PORT_POLICY_FAILED",
            &error.to_string(),
            validation,
            "not_run",
            "not_needed",
            system::service_status(&settings.system),
        ));
    }
    if let Err(error) = fs::rename(&candidate, &settings.haproxy.managed_config) {
        let _ = fs::remove_file(&candidate);
        let _ = system::sync_selinux_bind_ports(&previous_config, &mut state.selinux_port_restore);
        return Err(failed(
            "CONFIG_REPLACE_FAILED",
            &error.to_string(),
            validation,
            "not_run",
            "not_needed",
            system::service_status(&settings.system),
        ));
    }
    if let Some(parent) = settings.haproxy.managed_config.parent() {
        if let Ok(directory) = fs::File::open(parent) {
            let _ = directory.sync_all();
        }
    }

    let reload_result = system::reload_service(&settings.system).and_then(|_| {
        system::cleanup_unused_selinux_bind_ports(content, &mut state.selinux_port_restore)
    });
    if reload_result.is_ok() && system::service_status(&settings.system) == "running" {
        Ok(())
    } else {
        let rollback = restore_backup(&backup, &settings.haproxy.managed_config)
            .and_then(|_| {
                system::sync_selinux_bind_ports(&previous_config, &mut state.selinux_port_restore)
            })
            .and_then(|_| system::reload_service(&settings.system));
        let rollback_status = if rollback.is_ok() {
            "success"
        } else {
            "failed"
        };
        let status = system::service_status(&settings.system);
        let message = if rollback.is_ok() {
            "HAProxy reload failed; previous managed configuration restored"
        } else {
            "HAProxy reload failed and previous configuration could not be fully restored"
        };
        Err(failed(
            "HAPROXY_RELOAD_FAILED",
            message,
            validation,
            "failed",
            rollback_status,
            status,
        ))
    }
}

fn backup_current(settings: &Settings, revision: u64) -> Result<PathBuf> {
    fs::create_dir_all(&settings.system.backup_dir).context("create HAProxy backup directory")?;
    let current = fs::read(&settings.haproxy.managed_config)
        .context("read currently applied managed config")?;
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let backup = settings
        .system
        .backup_dir
        .join(format!("relay-r{revision}-{stamp}.cfg"));
    system::atomic_write(&backup, &current, 0o600)?;
    prune_backups(&settings.system.backup_dir, 10);
    Ok(backup)
}

fn restore_backup(backup: &Path, target: &Path) -> Result<()> {
    let bytes = fs::read(backup).context("read previous HAProxy config backup")?;
    system::atomic_write(target, &bytes, 0o644).context("restore previous HAProxy config")
}

fn candidate_path(target: &Path, revision: u64) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("/tmp"));
    parent.join(format!(
        ".sublinkx-candidate-r{revision}-{}.cfg",
        std::process::id()
    ))
}

fn validate_targets(config: &str) -> Result<()> {
    crate::udp_proxy::validate_config(config)?;
    for line in config.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.first() != Some(&"server") {
            continue;
        }
        if fields.len() < 3 {
            bail!("malformed HAProxy server directive");
        }
        let (host, port) = split_host_port(fields[2])?;
        let addresses = (host, port)
            .to_socket_addrs()
            .context("resolve HAProxy backend host")?;
        let mut seen = false;
        for address in addresses {
            seen = true;
            if !public_address(address.ip()) {
                bail!("HAProxy backend resolves to a forbidden non-public address");
            }
        }
        if !seen {
            bail!("HAProxy backend host resolved to no addresses");
        }
    }
    Ok(())
}

fn split_host_port(value: &str) -> Result<(&str, u16)> {
    if let Some(rest) = value.strip_prefix('[') {
        let end = rest.find(']').context("malformed bracketed IPv6 backend")?;
        let host = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .context("missing backend port")?
            .parse()?;
        return Ok((host, port));
    }
    let (host, port) = value
        .rsplit_once(':')
        .context("backend address has no port")?;
    Ok((host, port.parse()?))
}

fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip == std::net::Ipv4Addr::BROADCAST
                || a == 0
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && b == 0 && c == 0)
                || (a == 192 && b == 0 && c == 2)
                || (a == 198 && (b == 18 || b == 19 || b == 51))
                || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return public_address(IpAddr::V4(mapped));
            }
            let segments = ip.segments();
            (segments[0] & 0xe000) == 0x2000
                && !(ip.is_loopback()
                    || ip.is_unspecified()
                    || ip.is_multicast()
                    || (segments[0] & 0xfe00) == 0xfc00
                    || (segments[0] & 0xffc0) == 0xfe80
                    || (segments[0] == 0x2001 && segments[1] == 0x0db8)
                    || ip.to_ipv4().is_some())
        }
    }
}

fn prune_backups(directory: &Path, keep: usize) {
    let mut entries: Vec<_> = match fs::read_dir(directory) {
        Ok(entries) => entries.flatten().collect(),
        Err(_) => return,
    };
    entries.retain(|entry| entry.path().extension().and_then(|ext| ext.to_str()) == Some("cfg"));
    entries.sort_by_key(|entry| entry.metadata().and_then(|meta| meta.modified()).ok());
    let excess = entries.len().saturating_sub(keep);
    for entry in entries.into_iter().take(excess) {
        let _ = fs::remove_file(entry.path());
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn failed(
    code: &str,
    message: &str,
    validation: &str,
    reload: &str,
    rollback: &str,
    status: String,
) -> ApplyReport {
    ApplyReport {
        success: false,
        validation: validation.into(),
        reload: reload.into(),
        rollback: rollback.into(),
        haproxy_status: status,
        error_code: code.into(),
        error_message: message.chars().take(2000).collect(),
    }
}
