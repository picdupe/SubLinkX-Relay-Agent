use crate::config::{Settings, SystemSettings};
use anyhow::{bail, Context, Result};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Copy)]
enum Manager {
    Systemd,
    OpenRc,
}

pub fn ensure_managed_config_loaded(
    settings: &Settings,
    selinux_port_restore: &mut BTreeMap<u16, Option<String>>,
) -> Result<()> {
    let manager = manager(&settings.system)?;
    if !settings.haproxy.main_config.exists() {
        bail!(
            "HAProxy main config does not exist: {}",
            settings.haproxy.main_config.display()
        );
    }
    if let Some(parent) = settings.haproxy.managed_config.parent() {
        fs::create_dir_all(parent).context("create managed config directory")?;
    }
    if !settings.haproxy.managed_config.exists() {
        fs::write(&settings.haproxy.managed_config, "").context("create empty managed config")?;
    }
    set_mode(&settings.haproxy.managed_config, 0o644)?;
    ensure_selinux_backend_connect()?;
    let managed_config = fs::read_to_string(&settings.haproxy.managed_config)
        .context("read managed HAProxy config")?;
    sync_selinux_bind_ports(&managed_config, selinux_port_restore)?;
    validate_configs(settings)?;

    if running_process_loads(settings)? {
        return Ok(());
    }

    fs::create_dir_all(&settings.system.backup_dir).context("create service backup directory")?;
    match manager {
        Manager::Systemd => install_systemd_dropin(settings),
        Manager::OpenRc => install_openrc_options(settings),
    }
}

fn ensure_selinux_backend_connect() -> Result<()> {
    let output = match Command::new("getenforce").output() {
        Ok(output) if output.status.success() => output,
        Ok(_) => bail!("could not determine SELinux mode before configuring HAProxy"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("check SELinux mode"),
    };
    if String::from_utf8_lossy(&output.stdout).trim() != "Enforcing" {
        return Ok(());
    }
    let output = Command::new("setsebool")
        .args(["-P", "haproxy_connect_any", "on"])
        .output()
        .context("enable SELinux haproxy_connect_any; install policycoreutils")?;
    require_success("enable SELinux haproxy_connect_any", output)
}

/// Label configured TCP listener ports for HAProxy on SELinux-enforcing hosts.
/// Relay routes can be added after installation, so this also runs for every
/// incoming managed configuration revision.
pub fn ensure_selinux_bind_ports(
    config: &str,
    restore_types: &mut BTreeMap<u16, Option<String>>,
) -> Result<()> {
    let ports = parse_bind_ports(config)?;
    if ports.is_empty() {
        return Ok(());
    }

    let mode = match Command::new("getenforce").output() {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).trim().to_owned()
        }
        Ok(_) => {
            bail!("could not determine SELinux mode before authorizing HAProxy listener ports")
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error).context("check SELinux mode"),
    };
    if mode != "Enforcing" {
        return Ok(());
    }

    for port in ports {
        if restore_types.contains_key(&port) {
            continue;
        }
        let existing_mapping = local_selinux_port_type(port)?;
        if existing_mapping
            .as_ref()
            .map(|(selinux_type, exact)| selinux_type == "http_port_t" && *exact)
            .unwrap_or(false)
        {
            // Adopt the exact customization made by prior Agent versions or
            // by the administrator for this active relay listener.
            restore_types.insert(port, None);
            continue;
        }

        let port_text = port.to_string();
        let add = Command::new("semanage")
            .args([
                "port",
                "-a",
                "-t",
                "http_port_t",
                "-p",
                "tcp",
                port_text.as_str(),
            ])
            .output()
            .with_context(|| {
                format!(
                    "authorize HAProxy TCP listener port {port}; install policycoreutils-python-utils"
                )
            })?;
        let restore_type = if add.status.success() {
            None
        } else {
            let detail = format!(
                "{} {}",
                String::from_utf8_lossy(&add.stdout),
                String::from_utf8_lossy(&add.stderr)
            );
            if !detail.to_ascii_lowercase().contains("already defined") {
                bail!(
                    "semanage could not authorize HAProxy TCP listener port {port}: {}",
                    detail.trim()
                );
            }
            let modify = Command::new("semanage")
                .args([
                    "port",
                    "-m",
                    "-t",
                    "http_port_t",
                    "-p",
                    "tcp",
                    port_text.as_str(),
                ])
                .output()
                .with_context(|| {
                    format!("update SELinux type for HAProxy TCP listener port {port}")
                })?;
            require_success(
                &format!("authorize HAProxy TCP listener port {port}"),
                modify,
            )?;
            existing_mapping.map(|(selinux_type, _)| selinux_type)
        };
        restore_types.insert(port, restore_type);
    }
    Ok(())
}

pub fn cleanup_unused_selinux_bind_ports(
    config: &str,
    restore_types: &mut BTreeMap<u16, Option<String>>,
) -> Result<()> {
    let active = parse_bind_ports(config)?;
    let stale: Vec<u16> = restore_types
        .keys()
        .copied()
        .filter(|port| !active.contains(port))
        .collect();
    for port in stale {
        restore_selinux_port(port, restore_types.get(&port).cloned().flatten())?;
        restore_types.remove(&port);
    }
    Ok(())
}

pub fn sync_selinux_bind_ports(
    config: &str,
    restore_types: &mut BTreeMap<u16, Option<String>>,
) -> Result<()> {
    ensure_selinux_bind_ports(config, restore_types)?;
    cleanup_unused_selinux_bind_ports(config, restore_types)
}

fn local_selinux_port_type(port: u16) -> Result<Option<(String, bool)>> {
    let output = Command::new("semanage")
        .args(["port", "-l", "-C"])
        .output()
        .context("read local SELinux port customizations")?;
    if !output.status.success() {
        bail!(
            "read local SELinux port customizations failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || fields[1] != "tcp" {
            continue;
        }
        if let Some(range) = fields[2..]
            .iter()
            .flat_map(|ports| ports.split(','))
            .find(|range| selinux_range_contains(range, port))
        {
            return Ok(Some((
                fields[0].to_owned(),
                range.parse::<u16>().ok() == Some(port),
            )));
        }
    }
    Ok(None)
}

fn selinux_range_contains(range: &str, port: u16) -> bool {
    if let Some((start, end)) = range.split_once('-') {
        return start
            .parse::<u16>()
            .ok()
            .zip(end.parse::<u16>().ok())
            .map(|(start, end)| (start..=end).contains(&port))
            .unwrap_or(false);
    }
    range.parse::<u16>().ok() == Some(port)
}

fn restore_selinux_port(port: u16, restore_type: Option<String>) -> Result<()> {
    let port_text = port.to_string();
    let remove_customization = restore_type.is_none();
    let output = match restore_type {
        Some(selinux_type) => Command::new("semanage")
            .args([
                "port",
                "-m",
                "-t",
                selinux_type.as_str(),
                "-p",
                "tcp",
                port_text.as_str(),
            ])
            .output()
            .with_context(|| format!("restore SELinux type for TCP port {port}"))?,
        None => Command::new("semanage")
            .args(["port", "-d", "-p", "tcp", port_text.as_str()])
            .output()
            .with_context(|| format!("remove Agent SELinux customization for TCP port {port}"))?,
    };
    if output.status.success() {
        return Ok(());
    }
    let detail = format!(
        "{} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if remove_customization
        && (detail.to_ascii_lowercase().contains("no such")
            || detail.to_ascii_lowercase().contains("not defined"))
    {
        return Ok(());
    }
    bail!(
        "could not restore SELinux port policy for TCP port {port}: {}",
        detail.trim()
    )
}

fn parse_bind_ports(config: &str) -> Result<BTreeSet<u16>> {
    let mut ports = BTreeSet::new();
    for (line_number, line) in config.lines().enumerate() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some("bind") {
            continue;
        }
        let address = fields.next().with_context(|| {
            format!(
                "missing address in HAProxy bind directive on line {}",
                line_number + 1
            )
        })?;
        let port_text = address
            .rsplit_once(':')
            .map(|(_, port)| port)
            .with_context(|| {
                format!(
                    "unsupported HAProxy bind address on line {}",
                    line_number + 1
                )
            })?;
        let port = port_text.parse::<u16>().with_context(|| {
            format!(
                "invalid TCP port in HAProxy bind directive on line {}",
                line_number + 1
            )
        })?;
        if port == 0 {
            bail!(
                "HAProxy bind port must be between 1 and 65535 (line {})",
                line_number + 1
            );
        }
        ports.insert(port);
    }
    Ok(ports)
}

fn manager(settings: &SystemSettings) -> Result<Manager> {
    match settings.service_manager.as_str() {
        "systemd" => Ok(Manager::Systemd),
        "openrc" => Ok(Manager::OpenRc),
        "auto" if Path::new("/run/systemd/system").exists() => Ok(Manager::Systemd),
        "auto" if Path::new("/run/openrc").exists() || Path::new("/sbin/openrc").exists() => {
            Ok(Manager::OpenRc)
        }
        value => bail!("unsupported service manager: {value}"),
    }
}

pub fn reload_service(settings: &SystemSettings) -> Result<()> {
    let manager = manager(settings)?;
    reload_or_start(manager, settings)?;
    if !service_active(manager, settings)? {
        bail!("HAProxy service is not active after reload");
    }
    Ok(())
}

pub fn service_status(settings: &SystemSettings) -> String {
    match manager(settings).and_then(|kind| service_active(kind, settings)) {
        Ok(true) => "running".into(),
        Ok(false) => "stopped".into(),
        Err(_) => "unknown".into(),
    }
}

pub fn service_manager_name(settings: &SystemSettings) -> Result<&'static str> {
    Ok(match manager(settings)? {
        Manager::Systemd => "systemd",
        Manager::OpenRc => "openrc",
    })
}

fn install_systemd_dropin(settings: &Settings) -> Result<()> {
    let service = safe_service_name(&settings.system.service_name)?;
    let start = systemd_property(service, "ExecStart")?;
    let reload = systemd_property(service, "ExecReload")?;
    let environment = systemd_environment(service)?;
    let main = settings.haproxy.main_config.to_string_lossy();
    let managed = settings.haproxy.managed_config.to_string_lossy();
    let mut start_args = parse_systemd_argv(&start)?;
    if !contains_config(&start_args, &main, &environment) {
        bail!(
            "systemd ExecStart is not a supported HAProxy command loading the configured main file"
        );
    }
    append_config(&mut start_args, &managed, &environment);
    ensure_safe_service_path(&managed)?;
    let master_worker = start_args.iter().any(|arg| arg == "-W" || arg == "-Ws");
    let reload_args = if reload.contains("USR2") && reload.contains("$MAINPID") {
        if !master_worker {
            bail!("systemd USR2 reload requires HAProxy master-worker mode");
        }
        vec![
            "/bin/kill".to_string(),
            "-USR2".to_string(),
            "$MAINPID".to_string(),
        ]
    } else {
        let mut args = match parse_systemd_argv(&reload) {
            Ok(args) => args,
            Err(_error) if master_worker && running_process_loads(settings)? => {
                vec![
                    "/bin/kill".to_string(),
                    "-USR2".to_string(),
                    "$MAINPID".to_string(),
                ]
            }
            Err(error) => return Err(error),
        };
        if args.is_empty() {
            bail!("systemd unit has no ExecReload; automatic safe reload cannot be configured");
        }
        if args
            .iter()
            .any(|arg| arg.to_ascii_lowercase().contains("haproxy"))
        {
            if !contains_config(&args, &main, &environment) {
                bail!("systemd ExecReload HAProxy command does not load the configured main file");
            }
            append_config(&mut args, &managed, &environment);
        } else {
            bail!("systemd ExecReload is not a supported HAProxy reload command");
        }
        args
    };

    let directory = PathBuf::from(format!("/etc/systemd/system/{service}.service.d"));
    let path = directory.join("10-sublinkx-relay.conf");
    let contents = format!(
        "[Service]\nExecStart=\nExecStart={}\nExecReload=\nExecReload={}\n",
        systemd_line(&start_args),
        systemd_line(&reload_args)
    );
    install_service_file(settings, Manager::Systemd, &path, contents.as_bytes())
}

fn install_openrc_options(settings: &Settings) -> Result<()> {
    let service = safe_service_name(&settings.system.service_name)?;
    let init_path = PathBuf::from(format!("/etc/init.d/{service}"));
    let conf_path = PathBuf::from(format!("/etc/conf.d/{service}"));
    let init = fs::read_to_string(&init_path)
        .with_context(|| format!("read OpenRC script {}", init_path.display()))?;
    let mut conf = fs::read_to_string(&conf_path).unwrap_or_default();
    let managed = settings.haproxy.managed_config.to_string_lossy();
    if !managed
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || "/._-".contains(ch))
    {
        bail!("managed config path contains characters unsupported by the OpenRC service adapter");
    }
    let marker = format!("# SublinkX managed config: {managed}");

    let variable = if init.contains("${EXTRAOPTS}") || init.contains("$EXTRAOPTS") {
        Some("EXTRAOPTS")
    } else if init.contains("${OPTIONS}") || init.contains("$OPTIONS") {
        Some("OPTIONS")
    } else {
        None
    };
    if let Some(variable) = variable {
        if !conf.contains(&marker) {
            conf.push_str(&format!(
                "\n{marker}\n{variable}=\"${{{variable}:-}} -f {managed}\"\n"
            ));
        }
        return install_service_file(settings, Manager::OpenRc, &conf_path, conf.as_bytes());
    }

    let patched_init = patch_alpine_haproxy_init(&init, &managed)?;
    if !conf.contains(&marker) {
        conf.push_str(&format!(
            "\n{marker}\nSUBLINKX_RELAY_CONFIG=\"{managed}\"\n"
        ));
    }
    install_openrc_service_files(
        settings,
        &init_path,
        patched_init.as_bytes(),
        &conf_path,
        conf.as_bytes(),
    )
}

fn patch_alpine_haproxy_init(init: &str, managed: &str) -> Result<String> {
    const ADAPTER_MARKER: &str = "# SublinkX managed HAProxy config adapter";
    const CONFIG_ARGUMENT: &str = "-f \"${CONF}\"";
    const MANAGED_ARGUMENT: &str = "-f \"${SUBLINKX_RELAY_CONFIG}\"";

    if init.contains(ADAPTER_MARKER) {
        if init.matches(MANAGED_ARGUMENT).count() == 3 {
            return Ok(init.to_owned());
        }
        bail!(
            "Alpine HAProxy init script contains a partial SublinkX adapter; refusing to modify it"
        );
    }

    let is_alpine_haproxy = init.contains("command=/usr/sbin/haproxy")
        && init.contains("start-stop-daemon")
        && init.contains("checkconfig() {")
        && init.contains("start() {")
        && init.contains("reload() {");
    if !is_alpine_haproxy {
        bail!("OpenRC script does not expose EXTRAOPTS or OPTIONS and is not a recognized Alpine HAProxy init script");
    }

    let mut checkconfig_commands = 0;
    let mut start_commands = 0;
    let mut reload_commands = 0;
    let mut patched = String::with_capacity(init.len() + MANAGED_ARGUMENT.len() * 3);
    for line in init.split_inclusive('\n') {
        let is_checkconfig = line.contains("$command -q -c") && line.contains(CONFIG_ARGUMENT);
        let is_start = line.contains("--start --") && line.contains(CONFIG_ARGUMENT);
        let is_reload = line.contains("$command -D")
            && line.contains("-sf $(cat \"${PIDFILE}\")")
            && line.contains(CONFIG_ARGUMENT);
        if is_checkconfig || is_start || is_reload {
            let replaced = line.replacen(
                CONFIG_ARGUMENT,
                &format!("{CONFIG_ARGUMENT} {MANAGED_ARGUMENT}"),
                1,
            );
            patched.push_str(&replaced);
            if is_checkconfig {
                checkconfig_commands += 1;
            }
            if is_start {
                start_commands += 1;
            }
            if is_reload {
                reload_commands += 1;
            }
        } else {
            patched.push_str(line);
        }
    }
    if (checkconfig_commands, start_commands, reload_commands) != (1, 1, 1) {
        bail!("recognized Alpine HAProxy init script does not have the expected check, start, and reload commands");
    }
    let marker_position = patched
        .find("checkconfig() {")
        .context("recognized Alpine HAProxy init script has no checkconfig function")?;
    patched.insert_str(marker_position, &format!("{ADAPTER_MARKER}: {managed}\n"));
    Ok(patched)
}

fn install_openrc_service_files(
    settings: &Settings,
    init_path: &Path,
    init_contents: &[u8],
    conf_path: &Path,
    conf_contents: &[u8],
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::create_dir_all(&settings.system.backup_dir).context("create service backup directory")?;
    let original_init = fs::read(init_path)
        .with_context(|| format!("read OpenRC script {}", init_path.display()))?;
    let original_conf = fs::read(conf_path).ok();
    let init_mode = fs::metadata(init_path)
        .with_context(|| format!("inspect OpenRC script {}", init_path.display()))?
        .permissions()
        .mode()
        & 0o7777;

    backup_existing(init_path, &settings.system.backup_dir)?;
    backup_existing(conf_path, &settings.system.backup_dir)?;
    let write_result = atomic_write(init_path, init_contents, init_mode)
        .and_then(|_| atomic_write(conf_path, conf_contents, 0o644));
    if let Err(error) = write_result {
        restore_openrc_file(init_path, Some(&original_init), init_mode);
        restore_openrc_file(conf_path, original_conf.as_deref(), 0o644);
        return Err(error).context("write managed OpenRC HAProxy configuration");
    }

    let result = (|| {
        restart_or_start(Manager::OpenRc, &settings.system)?;
        if !service_active(Manager::OpenRc, &settings.system)? {
            bail!("HAProxy OpenRC service did not become active after managed config setup");
        }
        if !running_process_loads(settings)? {
            bail!(
                "HAProxy is active but its process arguments do not include both configured files"
            );
        }
        Ok(())
    })();
    if let Err(error) = result {
        restore_openrc_file(init_path, Some(&original_init), init_mode);
        restore_openrc_file(conf_path, original_conf.as_deref(), 0o644);
        let _ = restart_or_start(Manager::OpenRc, &settings.system);
        return Err(error).context(
            "managed HAProxy OpenRC setup failed; prior service files restored where possible",
        );
    }
    Ok(())
}

fn restore_openrc_file(path: &Path, previous: Option<&[u8]>, mode: u32) {
    match previous {
        Some(contents) => {
            let _ = atomic_write(path, contents, mode);
        }
        None => {
            let _ = fs::remove_file(path);
        }
    }
}

fn install_service_file(
    settings: &Settings,
    manager: Manager,
    path: &Path,
    contents: &[u8],
) -> Result<()> {
    fs::create_dir_all(&settings.system.backup_dir).context("create service backup directory")?;
    let original = fs::read(path).ok();
    backup_existing(path, &settings.system.backup_dir)?;
    atomic_write(path, contents, 0o644)?;
    let result = (|| {
        if matches!(manager, Manager::Systemd) {
            let output = command("systemctl", &["daemon-reload"])?;
            require_success("systemd daemon-reload", output)?;
        }
        restart_or_start(manager, &settings.system)?;
        if !service_active(manager, &settings.system)? {
            bail!("HAProxy service did not become active after managed config setup");
        }
        if !running_process_loads(settings)? {
            bail!(
                "HAProxy is active but its process arguments do not include both configured files"
            );
        }
        Ok(())
    })();
    if let Err(error) = result {
        restore_service_file(path, original.as_deref(), manager, &settings.system);
        return Err(error.context("managed HAProxy service setup failed; prior service configuration restored where possible"));
    }
    Ok(())
}

fn restore_service_file(
    path: &Path,
    previous: Option<&[u8]>,
    manager: Manager,
    settings: &SystemSettings,
) {
    match previous {
        Some(contents) => {
            let _ = atomic_write(path, contents, 0o644);
        }
        None => {
            let _ = fs::remove_file(path);
        }
    }
    if matches!(manager, Manager::Systemd) {
        if let Ok(output) = command("systemctl", &["daemon-reload"]) {
            let _ = require_success("systemd daemon-reload", output);
        }
    }
    let _ = restart_or_start(manager, settings);
}

fn running_process_loads(settings: &Settings) -> Result<bool> {
    let main = fs::canonicalize(&settings.haproxy.main_config)
        .unwrap_or_else(|_| settings.haproxy.main_config.clone());
    let managed = fs::canonicalize(&settings.haproxy.managed_config)
        .unwrap_or_else(|_| settings.haproxy.managed_config.clone());
    let proc = match fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(_) => return Ok(false),
    };
    for entry in proc.flatten() {
        if !entry
            .file_name()
            .to_string_lossy()
            .chars()
            .all(|ch| ch.is_ascii_digit())
        {
            continue;
        }
        let args = match fs::read(entry.path().join("cmdline")) {
            Ok(bytes) => bytes,
            Err(_) => continue,
        };
        let args: Vec<String> = args
            .split(|byte| *byte == 0)
            .filter(|arg| !arg.is_empty())
            .map(|arg| String::from_utf8_lossy(arg).into_owned())
            .collect();
        if !args
            .first()
            .map(|arg| arg.to_ascii_lowercase().contains("haproxy"))
            .unwrap_or(false)
        {
            continue;
        }
        let files = config_files_from_args(&args);
        if files.iter().any(|path| path == &main) && files.iter().any(|path| path == &managed) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn config_files_from_args(args: &[String]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut index = 1;
    while index < args.len() {
        if args[index] == "-f" && index + 1 < args.len() {
            let path = PathBuf::from(&args[index + 1]);
            files.push(fs::canonicalize(&path).unwrap_or(path));
            index += 2;
        } else if let Some(path) = args[index].strip_prefix("-f") {
            if !path.is_empty() {
                let path = PathBuf::from(path);
                files.push(fs::canonicalize(&path).unwrap_or(path));
            }
            index += 1;
        } else {
            index += 1;
        }
    }
    files
}

fn validate_configs(settings: &Settings) -> Result<()> {
    let output = Command::new(&settings.haproxy.binary)
        .arg("-c")
        .arg("-f")
        .arg(&settings.haproxy.main_config)
        .arg("-f")
        .arg(&settings.haproxy.managed_config)
        .output()
        .with_context(|| {
            format!(
                "run HAProxy validation binary {}",
                settings.haproxy.binary.display()
            )
        })?;
    require_success("HAProxy configuration validation", output)
}

fn reload_or_start(manager: Manager, settings: &SystemSettings) -> Result<()> {
    if service_active(manager, settings)? {
        match manager {
            Manager::Systemd => {
                let service = safe_service_name(&settings.service_name)?;
                let output = command("systemctl", &["reload", service])?;
                require_success("systemctl reload", output)
            }
            Manager::OpenRc => {
                let service = safe_service_name(&settings.service_name)?;
                let output = command("rc-service", &[service, "reload"])?;
                require_success("rc-service reload", output)
            }
        }
    } else {
        match manager {
            Manager::Systemd => {
                let service = safe_service_name(&settings.service_name)?;
                let output = command("systemctl", &["start", service])?;
                require_success("systemctl start", output)
            }
            Manager::OpenRc => {
                let service = safe_service_name(&settings.service_name)?;
                let output = command("rc-service", &[service, "start"])?;
                require_success("rc-service start", output)
            }
        }
    }
}

fn restart_or_start(manager: Manager, settings: &SystemSettings) -> Result<()> {
    if service_active(manager, settings)? {
        match manager {
            Manager::Systemd => {
                let service = safe_service_name(&settings.service_name)?;
                let output = command("systemctl", &["restart", service])?;
                require_success("systemctl restart", output)
            }
            Manager::OpenRc => {
                let service = format!("{}", safe_service_name(&settings.service_name)?);
                let output = command("rc-service", &[&service, "restart"])?;
                require_success("rc-service restart", output)
            }
        }
    } else {
        match manager {
            Manager::Systemd => {
                let service = safe_service_name(&settings.service_name)?;
                let output = command("systemctl", &["start", service])?;
                require_success("systemctl start", output)
            }
            Manager::OpenRc => {
                let service = format!("{}", safe_service_name(&settings.service_name)?);
                let output = command("rc-service", &[&service, "start"])?;
                require_success("rc-service start", output)
            }
        }
    }
}

fn service_active(manager: Manager, settings: &SystemSettings) -> Result<bool> {
    match manager {
        Manager::Systemd => {
            let service = safe_service_name(&settings.service_name)?;
            Ok(Command::new("systemctl")
                .args(["is-active", "--quiet", service])
                .status()
                .map(|status| status.success())
                .unwrap_or(false))
        }
        Manager::OpenRc => {
            let service = safe_service_name(&settings.service_name)?;
            Ok(Command::new("rc-service")
                .args([service, "status"])
                .status()
                .map(|status| status.success())
                .unwrap_or(false))
        }
    }
}

fn systemd_property(service: &str, property: &str) -> Result<String> {
    let output = command(
        "systemctl",
        &["show", "--property", property, "--value", service],
    )?;
    if !output.status.success() {
        bail!(
            "systemctl show {property} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

fn systemd_environment(service: &str) -> Result<HashMap<String, String>> {
    let mut values = HashMap::new();
    let files = systemd_property(service, "EnvironmentFiles")?;
    for token in files.split_whitespace() {
        let path = token.trim_start_matches('-');
        if !path.starts_with('/') || !Path::new(path).is_file() {
            continue;
        }
        let contents = fs::read_to_string(path)
            .with_context(|| format!("read systemd environment file {path}"))?;
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                if valid_environment_name(key.trim()) {
                    values.insert(
                        key.trim().to_owned(),
                        unquote_environment_value(value.trim()),
                    );
                }
            }
        }
    }
    let inline = systemd_property(service, "Environment")?;
    for assignment in inline.split_whitespace() {
        if let Some((key, value)) = assignment.split_once('=') {
            if valid_environment_name(key) {
                values.insert(key.to_owned(), unquote_environment_value(value));
            }
        }
    }
    Ok(values)
}

fn valid_environment_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn unquote_environment_value(value: &str) -> String {
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        value[1..value.len() - 1].to_owned()
    } else {
        value.to_owned()
    }
}

fn expand_systemd_argument(
    argument: &str,
    environment: &HashMap<String, String>,
) -> Option<String> {
    let bytes = argument.as_bytes();
    let mut result = String::with_capacity(argument.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'$' {
            let ch = argument[index..].chars().next()?;
            result.push(ch);
            index += ch.len_utf8();
            continue;
        }
        index += 1;
        if index >= bytes.len() {
            return None;
        }
        if bytes[index] == b'$' {
            result.push('$');
            index += 1;
            continue;
        }
        let name = if bytes[index] == b'{' {
            index += 1;
            let start = index;
            while index < bytes.len() && bytes[index] != b'}' {
                index += 1;
            }
            if index >= bytes.len() {
                return None;
            }
            let name = &argument[start..index];
            index += 1;
            name
        } else {
            let start = index;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
            {
                index += 1;
            }
            if start == index {
                return None;
            }
            &argument[start..index]
        };
        result.push_str(environment.get(name)?);
    }
    Some(result)
}

fn parse_systemd_argv(property: &str) -> Result<Vec<String>> {
    let start = property
        .find("argv[]=")
        .context("systemd did not expose Exec command arguments")?
        + "argv[]=".len();
    let tail = &property[start..];
    let end = tail.find(" ;").unwrap_or(tail.len());
    let command = tail[..end].trim();
    if command.contains(['\'', '"', '`', '\n', '\r']) || !valid_systemd_expansions(command) {
        bail!("systemd command uses quoting or shell syntax unsupported by the safe adapter; only simple $NAME and ${{NAME}} systemd variable expansion is supported");
    }
    let args: Vec<String> = command.split_whitespace().map(str::to_owned).collect();
    if args.is_empty() || !args[0].to_ascii_lowercase().contains("haproxy") {
        bail!("systemd command is not a direct HAProxy command");
    }
    Ok(args)
}

fn valid_systemd_expansions(command: &str) -> bool {
    let bytes = command.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'$' {
            index += 1;
            continue;
        }
        index += 1;
        if index >= bytes.len() {
            return false;
        }
        if bytes[index] == b'$' {
            index += 1;
            continue;
        }
        if bytes[index] == b'{' {
            index += 1;
            let start = index;
            if index >= bytes.len() || !(bytes[index].is_ascii_alphabetic() || bytes[index] == b'_')
            {
                return false;
            }
            index += 1;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
            {
                index += 1;
            }
            if index == start || index >= bytes.len() || bytes[index] != b'}' {
                return false;
            }
            index += 1;
            continue;
        }
        if !(bytes[index].is_ascii_alphabetic() || bytes[index] == b'_') {
            return false;
        }
        index += 1;
        while index < bytes.len() && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
        {
            index += 1;
        }
    }
    true
}

fn append_config(args: &mut Vec<String>, config: &str, environment: &HashMap<String, String>) {
    if !contains_config(args, config, environment) {
        args.push("-f".into());
        args.push(config.into());
    }
}

fn contains_config(args: &[String], config: &str, environment: &HashMap<String, String>) -> bool {
    args.windows(2).any(|pair| {
        pair[0] == "-f" && expand_systemd_argument(&pair[1], environment).as_deref() == Some(config)
    }) || args.iter().any(|arg| {
        arg.strip_prefix("-f")
            .and_then(|value| expand_systemd_argument(value, environment))
            .as_deref()
            == Some(config)
    })
}

fn systemd_line(args: &[String]) -> String {
    args.join(" ")
}

fn safe_service_name(name: &str) -> Result<&str> {
    if name.is_empty()
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "@_.-".contains(ch))
    {
        bail!("invalid HAProxy service name");
    }
    Ok(name)
}

fn ensure_safe_service_path(path: &str) -> Result<()> {
    if !path
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || "/._-".contains(ch))
    {
        bail!("managed config path contains characters unsupported by the systemd service adapter");
    }
    Ok(())
}

fn backup_existing(path: &Path, backup_dir: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    fs::create_dir_all(backup_dir).context("create backup directory")?;
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    fs::copy(path, backup_dir.join(format!("{name}.{stamp}.bak")))
        .context("backup service configuration")?;
    Ok(())
}

pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = path.parent().context("target has no parent directory")?;
    fs::create_dir_all(parent).context("create target directory")?;
    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let temporary = parent.join(format!(".sublinkx-{}-{nonce}.tmp", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .context("create atomic temporary file")?;
    use std::io::Write;
    file.write_all(bytes)
        .context("write atomic temporary file")?;
    file.sync_all().context("sync atomic temporary file")?;
    set_mode(&temporary, mode)?;
    fs::rename(&temporary, path).context("atomically replace target file")?;
    if let Ok(directory) = fs::File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .with_context(|| format!("set mode on {}", path.display()))
}

fn command(program: &str, args: &[&str]) -> Result<Output> {
    Command::new(program)
        .args(args)
        .output()
        .with_context(|| format!("run {program}"))
}

fn require_success(action: &str, output: Output) -> Result<()> {
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    bail!("{action} failed ({}): {}", output.status, stderr.trim());
}
