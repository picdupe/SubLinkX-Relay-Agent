# SublinkX Relay Agent

Relay Agent for managing HAProxy forwarding routes through SublinkX.

## Install

Run either command as a user with `sudo` access. The installer detects the Linux distribution, installs HAProxy and the build environment, downloads the Agent source, and installs the `sra` management command. It does not enroll or start the Agent.

Using `curl`:

```bash
curl -fsSL https://raw.githubusercontent.com/picdupe/SubLinkX-Relay-Agent/main/install.sh | sudo bash
```

Using `wget`:

```bash
wget -qO- https://raw.githubusercontent.com/picdupe/SubLinkX-Relay-Agent/main/install.sh | sudo bash
```

After the installer finishes, start the management menu:

```bash
sudo sra
```

Choose **1. 安装 Agent** in the menu to enter the SublinkX management URL and one-time Agent token, build the Agent, and install and start its service. Choose HTTP only for an isolated, trusted development network; HTTPS is recommended.

## Manage

Run `sudo sra` to install or update the Agent, rotate its token, view configuration and logs, control the service, or uninstall it.
