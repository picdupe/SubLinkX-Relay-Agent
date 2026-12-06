use anyhow::{bail, Context, Result};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr, ToSocketAddrs},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::{mpsc, oneshot},
    task::{JoinHandle, JoinSet},
    time,
};

const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_CLIENT_SESSIONS: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq)]
struct Route {
    listen: SocketAddr,
    target: SocketAddr,
}

struct Listener {
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

#[derive(Default)]
pub struct UdpProxyManager {
    routes: Vec<Route>,
    listeners: Vec<Listener>,
}

impl UdpProxyManager {
    pub async fn replace(&mut self, config: &str) -> Result<()> {
        let desired = parse_routes(config)?;
        if desired == self.routes {
            return Ok(());
        }
        let previous = self.routes.clone();
        self.stop_all().await;
        match bind_all(&desired).await {
            Ok(listeners) => {
                self.routes = desired;
                self.listeners = listeners;
                Ok(())
            }
            Err(error) => {
                match bind_all(&previous).await {
                    Ok(listeners) => self.listeners = listeners,
                    Err(restore_error) => {
                        self.routes.clear();
                        self.listeners.clear();
                        return Err(error.context(format!(
                            "failed to restore previous UDP listeners: {restore_error:#}"
                        )));
                    }
                }
                self.routes = previous;
                Err(error)
            }
        }
    }

    async fn stop_all(&mut self) {
        for listener in self.listeners.drain(..) {
            let _ = listener.stop.send(());
            let _ = listener.task.await;
        }
    }
}

pub fn validate_config(config: &str) -> Result<()> {
    parse_routes(config).map(|_| ())
}

async fn bind_all(routes: &[Route]) -> Result<Vec<Listener>> {
    let mut listeners: Vec<Listener> = Vec::with_capacity(routes.len());
    for route in routes {
        let bound = if route.listen.is_ipv6() {
            bind_ipv6_listener(route.listen)
        } else {
            UdpSocket::bind(route.listen).await
        };
        let socket = match bound {
            Ok(socket) => Arc::new(socket),
            Err(error) => {
                for listener in listeners.drain(..) {
                    let _ = listener.stop.send(());
                    let _ = listener.task.await;
                }
                return Err(error)
                    .with_context(|| format!("bind UDP relay listener {}", route.listen));
            }
        };
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(run_listener(socket, route.target, stopped));
        listeners.push(Listener { stop, task });
    }
    Ok(listeners)
}

fn bind_ipv6_listener(address: SocketAddr) -> std::io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_only_v6(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    UdpSocket::from_std(socket.into())
}

async fn run_listener(socket: Arc<UdpSocket>, target: SocketAddr, mut stop: oneshot::Receiver<()>) {
    let mut clients: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut sessions: JoinSet<SocketAddr> = JoinSet::new();
    let mut buffer = vec![0_u8; 65_535];
    loop {
        tokio::select! {
            _ = &mut stop => break,
            received = socket.recv_from(&mut buffer) => {
                let Ok((length, client)) = received else { continue };
                let sender = if let Some(sender) = clients.get(&client) {
                    sender.clone()
                } else {
                    if clients.len() >= MAX_CLIENT_SESSIONS {
                        continue;
                    }
                    let (sender, receiver) = mpsc::channel(64);
                    let socket_clone = Arc::clone(&socket);
                    sessions.spawn(run_session(socket_clone, target, client, receiver));
                    clients.insert(client, sender.clone());
                    sender
                };
                if let Err(error) = sender.try_send(buffer[..length].to_vec()) {
                    if matches!(error, mpsc::error::TrySendError::Closed(_)) {
                        clients.remove(&client);
                    }
                }
            }
            completed = sessions.join_next(), if !sessions.is_empty() => {
                if let Some(Ok(client)) = completed {
                    clients.remove(&client);
                }
            }
        }
    }
    sessions.abort_all();
    while sessions.join_next().await.is_some() {}
}

async fn run_session(
    relay_socket: Arc<UdpSocket>,
    target: SocketAddr,
    client: SocketAddr,
    mut packets: mpsc::Receiver<Vec<u8>>,
) -> SocketAddr {
    let bind_address = if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let Ok(upstream) = UdpSocket::bind(bind_address).await else {
        return client;
    };
    if upstream.connect(target).await.is_err() {
        return client;
    }
    let mut response = vec![0_u8; 65_535];
    let mut last_activity = time::Instant::now();
    loop {
        let idle = SESSION_IDLE_TIMEOUT.saturating_sub(last_activity.elapsed());
        tokio::select! {
            packet = packets.recv() => {
                let Some(packet) = packet else { break };
                if upstream.send(&packet).await.is_err() { break; }
                last_activity = time::Instant::now();
            }
            received = upstream.recv(&mut response) => {
                let Ok(length) = received else { break };
                if relay_socket.send_to(&response[..length], client).await.is_err() { break; }
                last_activity = time::Instant::now();
            }
            _ = time::sleep(idle) => break,
        }
    }
    client
}

fn parse_routes(config: &str) -> Result<Vec<Route>> {
    let mut routes = Vec::new();
    for line in config.lines() {
        let Some(metadata) = line.trim().strip_prefix("# SUBLINKX-UDP-ROUTE\t") else {
            continue;
        };
        let fields: Vec<_> = metadata.split('\t').collect();
        if fields.len() != 4 {
            bail!("malformed SUBLINKX UDP route metadata");
        }
        let listen_ip: IpAddr = fields[0]
            .parse()
            .context("UDP listen address must be an IP address")?;
        let listen_port: u16 = fields[1].parse().context("invalid UDP listen port")?;
        let target_port: u16 = fields[3].parse().context("invalid UDP target port")?;
        if listen_port == 0 || target_port == 0 {
            bail!("UDP ports must be between 1 and 65535");
        }
        let target_host = fields[2].trim_matches(['[', ']']);
        let targets: Vec<_> = (target_host, target_port)
            .to_socket_addrs()
            .context("resolve UDP relay target")?
            .collect();
        let target = targets
            .into_iter()
            .find(|address| public_address(address.ip()))
            .context("UDP relay target did not resolve to a public IP")?;
        let listen = SocketAddr::new(listen_ip, listen_port);
        if routes.iter().any(|route: &Route| route.listen == listen) {
            bail!("duplicate UDP listen address {listen}");
        }
        routes.push(Route { listen, target });
    }
    Ok(routes)
}

fn public_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip == std::net::Ipv4Addr::BROADCAST
                || octets[0] == 0
                || (octets[0] == 100 && (64..=127).contains(&octets[1]))
                || (octets[0] == 192 && octets[1] == 0 && matches!(octets[2], 0 | 2))
                || (octets[0] == 198 && matches!(octets[1], 18 | 19 | 51))
                || (octets[0] == 203 && octets[1] == 0 && octets[2] == 113))
        }
        IpAddr::V6(ip) => {
            if let Some(mapped) = ip.to_ipv4_mapped() {
                return public_address(IpAddr::V4(mapped));
            }
            let segments = ip.segments();
            (segments[0] & 0xe000) == 0x2000
                && !ip.is_loopback()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && (segments[0] & 0xfe00) != 0xfc00
                && (segments[0] & 0xffc0) != 0xfe80
                && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
        }
    }
}
