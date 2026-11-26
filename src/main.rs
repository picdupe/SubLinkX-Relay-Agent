mod client;
mod config;
mod firewall;
mod haproxy;
mod state;
mod system;
mod udp_proxy;

use anyhow::{Context, Result};
use chrono::Utc;
use client::{ApiClient, RelayTask};
use config::Settings;
use serde_json::{json, Value};
use std::{env, process::Command, time::Duration};
use tokio::time;
use tracing::{error, info, warn};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_env_filter("info").init();
    if env::args().nth(1).as_deref() == Some("--cleanup-firewall") {
        firewall::reconcile("").context("remove SublinkX-managed host firewall rules")?;
        info!("SublinkX-managed host firewall rules removed");
        return Ok(());
    }
    let path = env::args()
        .nth(1)
        .unwrap_or_else(|| "/etc/sublinkx-agent/agent.toml".into());
    let settings = Settings::load(&path)?;
    let token = settings.read_token()?;
    let mut state = state::AgentState::load(&settings.system.state_file)?;
    system::ensure_managed_config_loaded(&settings, &mut state.selinux_port_restore)
        .context("prepare HAProxy service to load managed fragment")?;
    let mut udp_proxy = udp_proxy::UdpProxyManager::default();
    let initial_config = std::fs::read_to_string(&settings.haproxy.managed_config)
        .context("read managed configuration for UDP routes")?;
    udp_proxy.replace(&initial_config).await?;
    firewall::reconcile(&initial_config).context("reconcile relay ports in host firewall")?;
    state.save(&settings.system.state_file)?;
    let api = ApiClient::new(
        &settings.agent.server_url,
        token,
        settings.agent.allow_insecure_http,
    )?;
    let server_agent_id = api
        .enroll()
        .await
        .context("enroll Agent with configured token")?;
    if let Some(configured_id) = &settings.agent.id {
        if configured_id != &server_agent_id {
            anyhow::bail!("configured agent id does not match token identity");
        }
    }
    if let Some(stored_id) = &state.agent_id {
        if stored_id != &server_agent_id {
            anyhow::bail!("state file belongs to another Agent identity");
        }
    }
    state.agent_id = Some(server_agent_id);
    state.save(&settings.system.state_file)?;
    info!(
        "relay Agent enrolled; applied revision {}",
        state.applied_revision
    );

    loop {
        if let Err(error) = cycle(&api, &settings, &mut state, &mut udp_proxy).await {
            error!(error = %format!("{error:#}"), "Agent cycle failed");
            time::sleep(Duration::from_secs(5)).await;
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => { info!("shutdown requested"); return Ok(()); }
            _ = time::sleep(Duration::from_millis(100)) => {}
        }
    }
}

async fn cycle(
    api: &ApiClient,
    settings: &Settings,
    state: &mut state::AgentState,
    udp_proxy: &mut udp_proxy::UdpProxyManager,
) -> Result<()> {
    let status = api.status().await.context("read server Agent status")?;
    if state.agent_id.as_deref() != Some(status.agent_id.as_str()) {
        anyhow::bail!("Agent identity changed on the server");
    }
    let heartbeat = json!({
        "agent_id": status.agent_id,
        "agent_version": env!("CARGO_PKG_VERSION"),
        "os": os_description(),
        "architecture": architecture(),
        "service_manager": system::service_manager_name(&settings.system)?,
        "haproxy_version": haproxy_version(&settings.haproxy.binary),
        "haproxy_status": system::service_status(&settings.system),
        "applied_revision": state.applied_revision,
    });
    api.heartbeat(&heartbeat)
        .await
        .context("send Agent heartbeat")?;

    let wait = settings
        .agent
        .poll_timeout
        .min(settings.agent.heartbeat_interval.saturating_sub(1));
    let Some(task) = api.next_task(wait).await.context("poll next task")? else {
        return Ok(());
    };
    process_task(api, settings, state, udp_proxy, task).await
}

async fn process_task(
    api: &ApiClient,
    settings: &Settings,
    state: &mut state::AgentState,
    udp_proxy: &mut udp_proxy::UdpProxyManager,
    task: RelayTask,
) -> Result<()> {
    api.acknowledge(&task)
        .await
        .context("acknowledge task lease")?;
    let started = std::time::Instant::now();
    let latest_status = api
        .status()
        .await
        .context("check latest desired revision")?;
    if task.task_type != "apply_config" {
        return post_failure(
            api,
            &task,
            task.revision,
            &task.sha256,
            "UNSUPPORTED_TASK",
            "task type is not allowlisted",
            "unknown",
            "not_run",
            "not_needed",
            started,
        )
        .await;
    }
    if task.revision != latest_status.desired_revision || task.revision < state.applied_revision {
        return post_failure(
            api,
            &task,
            task.revision,
            &task.sha256,
            "SUPERSEDED_TASK",
            "task revision is no longer the current desired revision",
            "unknown",
            "not_run",
            "not_needed",
            started,
        )
        .await;
    }

    let config = match api.download_config(&task).await {
        Ok(config) => config,
        Err(error) => {
            return post_failure(
                api,
                &task,
                task.revision,
                &task.sha256,
                "CONFIG_DOWNLOAD_FAILED",
                &error.to_string(),
                "unknown",
                "not_run",
                "not_needed",
                started,
            )
            .await
        }
    };
    if config.revision != task.revision || !config.sha256.eq_ignore_ascii_case(&task.sha256) {
        return post_failure(
            api,
            &task,
            task.revision,
            &task.sha256,
            "CONFIG_METADATA_MISMATCH",
            "downloaded configuration metadata does not match task",
            "failed",
            "not_run",
            "not_needed",
            started,
        )
        .await;
    }
    let previous_state = state.clone();
    let previous_config = match std::fs::read_to_string(&settings.haproxy.managed_config) {
        Ok(contents) => contents,
        Err(error) => {
            return post_failure(
                api,
                &task,
                task.revision,
                &task.sha256,
                "LOCAL_CONFIG_READ_FAILED",
                &error.to_string(),
                "unknown",
                "not_run",
                "not_needed",
                started,
            )
            .await;
        }
    };
    if let Err(error) = firewall::ensure_open(&config.config) {
        let rollback = firewall::reconcile(&previous_config).is_ok();
        return post_failure(
            api,
            &task,
            task.revision,
            &task.sha256,
            "FIREWALL_UPDATE_FAILED",
            &error.to_string(),
            "passed",
            "not_run",
            if rollback { "success" } else { "failed" },
            started,
        )
        .await;
    }
    let report = haproxy::apply(settings, state, task.revision, &task.sha256, &config.config);
    let mut report = report;
    if report.success {
        if let Err(error) = udp_proxy.replace(&config.config).await {
            let rollback = haproxy::rollback_latest(settings, state);
            let firewall_rollback_ok = firewall::reconcile(&previous_config).is_ok();
            let udp_rollback_ok = if rollback.is_ok() {
                match std::fs::read_to_string(&settings.haproxy.managed_config) {
                    Ok(contents) => udp_proxy.replace(&contents).await.is_ok(),
                    Err(_) => false,
                }
            } else {
                false
            };
            report.success = false;
            report.validation = "passed".into();
            report.reload = "success".into();
            report.rollback = if rollback.is_ok() && udp_rollback_ok && firewall_rollback_ok {
                "success"
            } else {
                "failed"
            }
            .into();
            report.haproxy_status = if rollback.is_ok() && udp_rollback_ok && firewall_rollback_ok {
                system::service_status(&settings.system)
            } else {
                "degraded".into()
            };
            report.error_code = "UDP_PROXY_APPLY_FAILED".into();
            report.error_message = error.to_string();
        }
    }
    if report.success {
        if let Err(error) = firewall::reconcile(&config.config) {
            warn!(error = %format!("{error:#}"), "could not remove stale relay firewall rules");
        }
        state.applied_revision = task.revision;
        state.applied_sha256 = Some(task.sha256.clone());
        state.last_success_at = Some(Utc::now());
        if let Err(error) = state.save(&settings.system.state_file) {
            *state = previous_state;
            let rollback_status = if haproxy::rollback_latest(settings, state).is_ok() {
                let firewall_rollback_ok = firewall::reconcile(&previous_config).is_ok();
                if let Ok(restored_config) =
                    std::fs::read_to_string(&settings.haproxy.managed_config)
                {
                    let _ = udp_proxy.replace(&restored_config).await;
                }
                if firewall_rollback_ok {
                    "success"
                } else {
                    "failed"
                }
            } else {
                "failed"
            };
            let current_status = if rollback_status == "success" {
                system::service_status(&settings.system)
            } else {
                "degraded".into()
            };
            let result = result_body(
                &task,
                task.revision,
                &task.sha256,
                false,
                "passed",
                "success",
                rollback_status,
                &current_status,
                "LOCAL_STATE_WRITE_FAILED",
                &error.to_string(),
                started.elapsed().as_millis() as i64,
            );
            api.result(&task.task_id, &result)
                .await
                .context("report local state write failure")?;
            warn!(status = %current_status, "local state write failed after applying configuration");
            return Ok(());
        }
    }
    if !report.success && report.error_code != "UDP_PROXY_APPLY_FAILED" {
        if firewall::reconcile(&previous_config).is_err() {
            report.rollback = "failed".into();
            report.haproxy_status = "degraded".into();
        }
    }
    let result = result_body(
        &task,
        task.revision,
        &task.sha256,
        report.success,
        &report.validation,
        &report.reload,
        &report.rollback,
        &report.haproxy_status,
        &report.error_code,
        &report.error_message,
        started.elapsed().as_millis() as i64,
    );
    api.result(&task.task_id, &result)
        .await
        .context("report task result")?;
    if report.success {
        info!(revision = task.revision, "HAProxy config applied");
    } else {
        warn!(revision = task.revision, code = %report.error_code, "HAProxy config was not applied");
    }
    Ok(())
}

async fn post_failure(
    api: &ApiClient,
    task: &RelayTask,
    revision: u64,
    hash: &str,
    code: &str,
    message: &str,
    validation: &str,
    reload: &str,
    rollback: &str,
    started: std::time::Instant,
) -> Result<()> {
    let status = "unknown";
    let result = result_body(
        task,
        revision,
        hash,
        false,
        validation,
        reload,
        rollback,
        status,
        code,
        &sanitize_message(message),
        started.elapsed().as_millis() as i64,
    );
    api.result(&task.task_id, &result)
        .await
        .context("report failed task result")?;
    Ok(())
}

fn result_body(
    task: &RelayTask,
    revision: u64,
    hash: &str,
    success: bool,
    validation: &str,
    reload: &str,
    rollback: &str,
    status: &str,
    error_code: &str,
    error_message: &str,
    duration: i64,
) -> Value {
    json!({
        "attempt": task.attempt, "success": success, "revision": revision, "sha256": hash,
        "validation": validation, "reload": reload, "rollback": rollback,
        "haproxy_status": status, "error_code": error_code,
        "error_message": sanitize_message(error_message), "duration_ms": duration,
    })
}

fn sanitize_message(message: &str) -> String {
    let mut output = message.to_string();
    for key in [
        "token",
        "authorization",
        "password",
        "secret",
        "private_key",
    ] {
        let lower = output.to_ascii_lowercase();
        let needle = format!("{key}=");
        if let Some(index) = lower.find(&needle) {
            let end = output[index..]
                .find(char::is_whitespace)
                .map(|offset| index + offset)
                .unwrap_or(output.len());
            output.replace_range(index..end, &format!("{key}=[redacted]"));
        }
    }
    output.chars().take(2000).collect()
}

fn os_description() -> String {
    std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|contents| {
            contents
                .lines()
                .find(|line| line.starts_with("PRETTY_NAME="))
                .map(|line| {
                    line.trim_start_matches("PRETTY_NAME=")
                        .trim_matches('"')
                        .to_string()
                })
        })
        .unwrap_or_else(|| "Linux".into())
}

fn architecture() -> String {
    Command::new("uname")
        .arg("-m")
        .output()
        .ok()
        .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
        .unwrap_or_else(|| std::env::consts::ARCH.into())
}

fn haproxy_version(binary: &std::path::Path) -> String {
    Command::new(binary)
        .arg("-v")
        .output()
        .ok()
        .map(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .next()
                .unwrap_or("unknown")
                .chars()
                .take(64)
                .collect()
        })
        .unwrap_or_else(|| "unknown".into())
}
