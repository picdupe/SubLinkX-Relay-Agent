use anyhow::{bail, Context, Result};
use std::{
    collections::BTreeSet,
    env,
    ffi::OsStr,
    process::{Command, Output},
};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct PortRule {
    protocol: &'static str,
    port: u16,
}

#[derive(Clone, Debug)]
enum Backend {
    Firewalld {
        zones: Vec<String>,
        all_zones: Vec<String>,
    },
    Ufw,
    Nft {
        chains: Vec<NftChain>,
    },
    Iptables {
        binaries: Vec<String>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct NftChain {
    family: String,
    table: String,
    chain: String,
}

const UFW_MARKER_PREFIX: &str = "SublinkX-Relay-Agent-managed";
const FIREWALLD_PRIORITY: &str = "-32768";

/// Reconcile only SublinkX-owned rules. If no supported host firewall is active,
/// this deliberately does nothing; cloud security groups are outside the host.
pub fn reconcile(config: &str) -> Result<()> {
    apply_config(config, true)
}

pub fn ensure_open(config: &str) -> Result<()> {
    apply_config(config, false)
}

fn apply_config(config: &str, prune_stale: bool) -> Result<()> {
    let desired = relay_ports(config)?;
    let Some(backend) = detect_backend()? else {
        return Ok(());
    };
    match backend {
        Backend::Firewalld { zones, all_zones } => {
            reconcile_firewalld(&zones, &all_zones, &desired, prune_stale)
        }
        Backend::Ufw => reconcile_ufw(&desired, prune_stale),
        Backend::Nft { chains } => reconcile_nft(&chains, &desired, prune_stale),
        Backend::Iptables { binaries } => reconcile_iptables(&binaries, &desired, prune_stale),
    }
}

fn relay_ports(config: &str) -> Result<BTreeSet<PortRule>> {
    let mut ports = BTreeSet::new();
    let mut in_managed_frontend = false;
    for line in config.lines() {
        let trimmed = line.trim();
        if let Some(metadata) = trimmed.strip_prefix("# SUBLINKX-UDP-ROUTE\t") {
            let fields: Vec<_> = metadata.split('\t').collect();
            if fields.len() != 4 {
                bail!("malformed UDP relay metadata while reading firewall ports");
            }
            let port = fields[1]
                .parse::<u16>()
                .context("invalid UDP relay listen port")?;
            if port == 0 {
                bail!("UDP relay listen port must be between 1 and 65535");
            }
            ports.insert(PortRule {
                protocol: "udp",
                port,
            });
            continue;
        }
        if trimmed.starts_with("frontend sublinkx_relay_in_") {
            in_managed_frontend = true;
            continue;
        }
        if trimmed.starts_with("frontend ") || trimmed.starts_with("backend ") {
            in_managed_frontend = false;
        }
        if !in_managed_frontend || !trimmed.starts_with("bind ") {
            continue;
        }
        let bind = trimmed
            .split_whitespace()
            .nth(1)
            .context("malformed HAProxy bind directive")?;
        let port = parse_bind_port(bind)?;
        ports.insert(PortRule {
            protocol: "tcp",
            port,
        });
    }
    Ok(ports)
}

fn parse_bind_port(bind: &str) -> Result<u16> {
    let port = if let Some(ipv6) = bind.strip_prefix('[') {
        let closing = ipv6.find(']').context("malformed IPv6 HAProxy bind")?;
        ipv6[closing + 1..]
            .strip_prefix(':')
            .context("HAProxy bind is missing a port")?
    } else {
        bind.rsplit_once(':')
            .context("HAProxy bind is missing a port")?
            .1
    };
    let port = port.parse::<u16>().context("invalid HAProxy bind port")?;
    if port == 0 {
        bail!("HAProxy bind port must be between 1 and 65535");
    }
    Ok(port)
}

fn detect_backend() -> Result<Option<Backend>> {
    if command_exists("firewall-cmd")
        && run("firewall-cmd", &["--state"])
            .map(|out| out.status.success())
            .unwrap_or(false)
    {
        let default_zone = output_text(
            run("firewall-cmd", &["--get-default-zone"])?,
            "read firewalld default zone",
        )?;
        let active_output = output_text(
            run("firewall-cmd", &["--get-active-zones"])?,
            "read firewalld active zones",
        )?;
        let mut zones: Vec<String> = active_output
            .lines()
            .filter_map(|line| {
                let trimmed = line.trim();
                if trimmed.is_empty()
                    || trimmed.starts_with("interfaces:")
                    || trimmed.starts_with("sources:")
                {
                    None
                } else {
                    // Some firewalld versions append markers such as
                    // "(default, active)" to the zone name.
                    trimmed.split_whitespace().next().map(str::to_string)
                }
            })
            .collect();
        if zones.is_empty() {
            zones.push(default_zone.clone());
        }
        zones.sort();
        zones.dedup();
        let all_output = output_text(
            run("firewall-cmd", &["--get-zones"])?,
            "read firewalld zones",
        )?;
        let mut all_zones: Vec<String> =
            all_output.split_whitespace().map(str::to_string).collect();
        all_zones.extend(zones.iter().cloned());
        all_zones.sort();
        all_zones.dedup();
        return Ok(Some(Backend::Firewalld { zones, all_zones }));
    }

    if command_exists("ufw") {
        if let Ok(output) = run("ufw", &["status"]) {
            let text = String::from_utf8_lossy(&output.stdout);
            if output.status.success() && text.lines().any(|line| line.trim() == "Status: active") {
                return Ok(Some(Backend::Ufw));
            }
        }
    }

    if command_exists("nft") {
        if let Ok(output) = run("nft", &["-a", "list", "ruleset"]) {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                let chains = nft_filtering_input_chains(&text);
                if !chains.is_empty() {
                    return Ok(Some(Backend::Nft { chains }));
                }
            }
        }
    }

    let mut filtering_binaries = Vec::new();
    for binary in ["iptables", "ip6tables"] {
        let save = format!("{binary}-save");
        if !command_exists(&save) {
            continue;
        }
        if let Ok(output) = run(&save, &[] as &[&str]) {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                if iptables_filters_input(&text) {
                    filtering_binaries.push(binary.to_string());
                }
            }
        }
    }
    if !filtering_binaries.is_empty() {
        return Ok(Some(Backend::Iptables {
            binaries: filtering_binaries,
        }));
    }
    Ok(None)
}

fn reconcile_firewalld(
    zones: &[String],
    all_zones: &[String],
    desired: &BTreeSet<PortRule>,
    prune_stale: bool,
) -> Result<()> {
    for rule in desired {
        let rich = firewalld_rule(rule);
        for zone in zones {
            ensure_firewalld_rule(zone, &rich, false)?;
            ensure_firewalld_rule(zone, &rich, true)?;
        }
    }
    if !prune_stale {
        return Ok(());
    }
    for zone in all_zones {
        for permanent in [false, true] {
            let mut args = Vec::new();
            if permanent {
                args.push("--permanent".to_string());
            }
            args.push(format!("--zone={zone}"));
            args.push("--list-rich-rules".into());
            let output = output_text(run("firewall-cmd", &args)?, "list firewalld rich rules")?;
            for existing in output.lines() {
                if !existing.contains(&format!("priority=\"{FIREWALLD_PRIORITY}\"")) {
                    continue;
                }
                let Some(rule) = parse_firewalld_rule(existing) else {
                    continue;
                };
                if !desired.contains(&rule) {
                    args.pop();
                    args.push(format!("--remove-rich-rule={existing}"));
                    output_text(
                        run("firewall-cmd", &args)?,
                        "remove stale SublinkX firewalld rule",
                    )?;
                }
            }
        }
    }
    Ok(())
}

fn ensure_firewalld_rule(zone: &str, rule: &str, permanent: bool) -> Result<()> {
    let mut query = Vec::new();
    if permanent {
        query.push("--permanent".to_string());
    }
    query.push(format!("--zone={zone}"));
    query.push(format!("--query-rich-rule={rule}"));
    if run("firewall-cmd", &query)?.status.success() {
        return Ok(());
    }
    query.pop();
    query.push(format!("--add-rich-rule={rule}"));
    output_text(run("firewall-cmd", &query)?, "add SublinkX firewalld rule")?;
    Ok(())
}

fn firewalld_rule(rule: &PortRule) -> String {
    format!(
        "rule priority=\"{FIREWALLD_PRIORITY}\" port port=\"{}\" protocol=\"{}\" accept",
        rule.port, rule.protocol
    )
}

fn parse_firewalld_rule(line: &str) -> Option<PortRule> {
    if !line.contains(&format!("priority=\"{FIREWALLD_PRIORITY}\"")) {
        return None;
    }
    let port = attribute_after(line, "port port=\"")?.parse().ok()?;
    let protocol = attribute_after(line, "protocol=\"")?;
    let protocol = match protocol {
        "tcp" => "tcp",
        "udp" => "udp",
        _ => return None,
    };
    let rule = PortRule { protocol, port };
    // The priority is only an ownership marker if the rest of the rule is the
    // exact shape emitted by this Agent. Preserve administrator rules that use
    // the same priority but add source, destination, service, or logging clauses.
    (line.trim() == firewalld_rule(&rule)).then_some(rule)
}

fn attribute_after<'a>(value: &'a str, prefix: &str) -> Option<&'a str> {
    let tail = value.split_once(prefix)?.1;
    tail.split_once('"').map(|(value, _)| value)
}

fn reconcile_ufw(desired: &BTreeSet<PortRule>, prune_stale: bool) -> Result<()> {
    let status = output_text(run("ufw", &["status"])?, "read UFW rules")?;
    let existing = status
        .lines()
        .filter_map(ufw_marker_rule)
        .collect::<BTreeSet<_>>();
    for rule in desired.difference(&existing) {
        let marker = marker(rule);
        output_text(
            run(
                "ufw",
                &[
                    "prepend",
                    "allow",
                    "in",
                    "proto",
                    rule.protocol,
                    "to",
                    "any",
                    "port",
                    &rule.port.to_string(),
                    "comment",
                    &marker,
                ],
            )?,
            "add UFW relay port rule",
        )?;
    }
    if !prune_stale {
        return Ok(());
    }
    for rule in existing.difference(desired) {
        let marker = marker(rule);
        output_text(
            run(
                "ufw",
                &[
                    "--force",
                    "delete",
                    "allow",
                    "in",
                    "proto",
                    rule.protocol,
                    "to",
                    "any",
                    "port",
                    &rule.port.to_string(),
                    "comment",
                    &marker,
                ],
            )?,
            "remove stale UFW relay port rule",
        )?;
    }
    Ok(())
}

fn ufw_marker_rule(line: &str) -> Option<PortRule> {
    let marker = line.split('#').nth(1)?.trim();
    parse_marker(marker)
}

fn marker(rule: &PortRule) -> String {
    format!("{UFW_MARKER_PREFIX}-{}-{}", rule.protocol, rule.port)
}

fn parse_marker(marker: &str) -> Option<PortRule> {
    let suffix = marker.strip_prefix(&format!("{UFW_MARKER_PREFIX}-"))?;
    let (protocol, port) = suffix.split_once('-')?;
    let protocol = match protocol {
        "tcp" => "tcp",
        "udp" => "udp",
        _ => return None,
    };
    Some(PortRule {
        protocol,
        port: port.parse().ok()?,
    })
}

fn nft_filtering_input_chains(ruleset: &str) -> Vec<NftChain> {
    let mut table: Option<(String, String)> = None;
    let mut table_depth = 0usize;
    let mut chain: Option<String> = None;
    let mut chain_depth = 0usize;
    let mut output = Vec::new();
    let mut chain_is_filter = false;
    let mut chain_has_input_hook = false;
    let mut depth = 0usize;
    for line in ruleset.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("table ") {
            let fields: Vec<_> = trimmed.split_whitespace().collect();
            if fields.len() >= 3 {
                table = Some((
                    fields[1].to_string(),
                    fields[2].trim_end_matches('{').to_string(),
                ));
                table_depth = depth + trimmed.matches('{').count();
            }
            chain = None;
            chain_depth = 0;
            chain_is_filter = false;
            chain_has_input_hook = false;
        } else if trimmed.starts_with("chain ") {
            let fields: Vec<_> = trimmed.split_whitespace().collect();
            if fields.len() >= 2 {
                chain = Some(fields[1].trim_end_matches('{').to_string());
                chain_depth = depth + trimmed.matches('{').count();
            }
            chain_is_filter = false;
            chain_has_input_hook = false;
        }
        if chain.is_some() && trimmed.contains("type filter") {
            chain_is_filter = true;
        }
        if trimmed.contains("hook input") {
            if chain.is_some() {
                chain_has_input_hook = true;
            }
        }
        let opens = trimmed.matches('{').count();
        let closes = trimmed.matches('}').count();
        depth = depth.saturating_add(opens).saturating_sub(closes);

        if chain.is_some() && chain_depth > 0 && depth < chain_depth {
            if let Some(chain_name) = chain.take() {
                if chain_is_filter && chain_has_input_hook {
                    if let Some((family, table_name)) = &table {
                        output.push(NftChain {
                            family: family.clone(),
                            table: table_name.clone(),
                            chain: chain_name,
                        });
                    }
                }
                chain_is_filter = false;
                chain_has_input_hook = false;
                chain_depth = 0;
            }
        }
        if table.is_some() && table_depth > 0 && depth < table_depth {
            table = None;
            table_depth = 0;
            chain = None;
            chain_depth = 0;
            chain_is_filter = false;
            chain_has_input_hook = false;
        }
    }
    output.sort();
    output.dedup();
    output
}

fn reconcile_nft(
    chains: &[NftChain],
    desired: &BTreeSet<PortRule>,
    prune_stale: bool,
) -> Result<()> {
    if chains.is_empty() {
        bail!("nftables is active but no input chain could be identified");
    }
    let output = output_text(
        run("nft", &["-a", "list", "ruleset"])?,
        "read nftables rules",
    )?;
    let existing = nft_rules(&output);
    for chain in chains {
        for rule in desired {
            let tag = marker(rule);
            if existing
                .iter()
                .any(|(found_chain, found_tag, _)| found_chain == chain && found_tag == &tag)
            {
                continue;
            }
            output_text(
                run(
                    "nft",
                    &[
                        "insert",
                        "rule",
                        &chain.family,
                        &chain.table,
                        &chain.chain,
                        rule.protocol,
                        "dport",
                        &rule.port.to_string(),
                        "accept",
                        "comment",
                        &tag,
                    ],
                )?,
                "add nftables relay port rule",
            )?;
        }
    }
    if !prune_stale {
        return Ok(());
    }
    for (chain, tag, handle) in existing {
        let Some(rule) = parse_marker(&tag) else {
            continue;
        };
        if !desired.contains(&rule) {
            output_text(
                run(
                    "nft",
                    &[
                        "delete",
                        "rule",
                        &chain.family,
                        &chain.table,
                        &chain.chain,
                        "handle",
                        &handle,
                    ],
                )?,
                "remove stale nftables relay port rule",
            )?;
        }
    }
    Ok(())
}

fn nft_rules(ruleset: &str) -> Vec<(NftChain, String, String)> {
    let mut table: Option<(String, String)> = None;
    let mut table_depth = 0usize;
    let mut chain: Option<String> = None;
    let mut chain_depth = 0usize;
    let mut output = Vec::new();
    let mut depth = 0usize;
    for line in ruleset.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("table ") {
            let fields: Vec<_> = trimmed.split_whitespace().collect();
            if fields.len() >= 3 {
                table = Some((
                    fields[1].to_string(),
                    fields[2].trim_end_matches('{').to_string(),
                ));
                table_depth = depth + trimmed.matches('{').count();
            }
            chain = None;
            chain_depth = 0;
        } else if trimmed.starts_with("chain ") {
            let fields: Vec<_> = trimmed.split_whitespace().collect();
            if fields.len() >= 2 {
                chain = Some(fields[1].trim_end_matches('{').to_string());
                chain_depth = depth + trimmed.matches('{').count();
            }
        } else if trimmed.contains("comment \"")
            && trimmed.contains("SublinkX-Relay-Agent-managed-")
        {
            if let (Some((family, table)), Some(chain)) = (&table, &chain) {
                let Some(tag) = trimmed
                    .split("comment \"")
                    .nth(1)
                    .and_then(|s| s.split('"').next())
                else {
                    continue;
                };
                let Some(handle) = trimmed
                    .rsplit_once("# handle ")
                    .map(|(_, value)| value.trim())
                else {
                    continue;
                };
                output.push((
                    NftChain {
                        family: family.clone(),
                        table: table.clone(),
                        chain: chain.clone(),
                    },
                    tag.to_string(),
                    handle.to_string(),
                ));
            }
        }

        let opens = trimmed.matches('{').count();
        let closes = trimmed.matches('}').count();
        depth = depth.saturating_add(opens).saturating_sub(closes);
        if chain.is_some() && chain_depth > 0 && depth < chain_depth {
            chain = None;
            chain_depth = 0;
        }
        if table.is_some() && table_depth > 0 && depth < table_depth {
            table = None;
            table_depth = 0;
            chain = None;
            chain_depth = 0;
        }
    }
    output
}

fn iptables_filters_input(saved: &str) -> bool {
    saved.lines().any(|line| {
        line.starts_with(":INPUT DROP ")
            || (line.starts_with("-A INPUT ")
                && (line.contains(" -j DROP") || line.contains(" -j REJECT")))
    })
}

fn reconcile_iptables(
    binaries: &[String],
    desired: &BTreeSet<PortRule>,
    prune_stale: bool,
) -> Result<()> {
    for binary in binaries {
        let save_binary = format!("{binary}-save");
        let saved = output_text(
            run(&save_binary, &[] as &[&str])?,
            "read iptables relay rules",
        )?;
        let existing: BTreeSet<PortRule> = saved
            .lines()
            .filter_map(|line| {
                line.split("--comment ")
                    .nth(1)
                    .and_then(|v| v.split_whitespace().next())
                    .and_then(parse_marker)
            })
            .collect();
        for rule in desired.difference(&existing) {
            let tag = marker(rule);
            output_text(
                run(
                    binary,
                    &[
                        "-I",
                        "INPUT",
                        "1",
                        "-p",
                        rule.protocol,
                        "-m",
                        rule.protocol,
                        "--dport",
                        &rule.port.to_string(),
                        "-m",
                        "comment",
                        "--comment",
                        &tag,
                        "-j",
                        "ACCEPT",
                    ],
                )?,
                "add iptables relay port rule",
            )?;
        }
        if !prune_stale {
            continue;
        }
        for rule in existing.difference(desired) {
            let tag = marker(rule);
            let args = [
                "-D",
                "INPUT",
                "-p",
                rule.protocol,
                "-m",
                rule.protocol,
                "--dport",
                &rule.port.to_string(),
                "-m",
                "comment",
                "--comment",
                &tag,
                "-j",
                "ACCEPT",
            ];
            while run(binary, &args)
                .map(|output| output.status.success())
                .unwrap_or(false)
            {}
        }
    }
    Ok(())
}

fn command_exists(command: &str) -> bool {
    env::split_paths(&env::var_os("PATH").unwrap_or_default())
        .map(|directory| directory.join(command))
        .any(|path| path.is_file())
}

fn run<S: AsRef<OsStr>>(command: &str, args: &[S]) -> Result<Output> {
    Command::new(command)
        .args(args)
        .output()
        .with_context(|| format!("run {command}"))
}

fn output_text(output: Output, action: &str) -> Result<String> {
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        bail!(
            "{action} failed: {}",
            if stderr.is_empty() {
                "command returned a failure status"
            } else {
                &stderr
            }
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}
