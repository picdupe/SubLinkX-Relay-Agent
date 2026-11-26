# SublinkX Relay Agent

Relay Agent for managing HAProxy forwarding routes through SublinkX.

## Install

Run the installer as root. Alpine commonly opens a root shell and may not have `sudo` installed, so use the direct commands below. If logged in as a non-root user with `sudo` installed, add `sudo` before `bash`. The installer detects the Linux distribution, installs HAProxy and the build environment, downloads the Agent source, and installs the `sra` management command. It does not enroll or start the Agent.

Using `curl`:

```bash
curl -fsSL https://raw.githubusercontent.com/picdupe/SubLinkX-Relay-Agent/main/install.sh | bash
```

Using `wget`:

```bash
wget -qO- https://raw.githubusercontent.com/picdupe/SubLinkX-Relay-Agent/main/install.sh | bash
```

For a non-root shell with `sudo` installed, use `curl -fsSL https://raw.githubusercontent.com/picdupe/SubLinkX-Relay-Agent/main/install.sh | sudo bash` or `wget -qO- https://raw.githubusercontent.com/picdupe/SubLinkX-Relay-Agent/main/install.sh | sudo bash`.

After the installer finishes, start the management menu:

```bash
sra
```

If you are not logged in as root, run `sudo sra` (when `sudo` is installed).

Choose **1. 安装 Agent** in the menu to enter the SublinkX management URL and one-time Agent token, build the Agent, and install and start its service. Choose HTTP only for an isolated, trusted development network; HTTPS is recommended.

## Manage

As root, run `sra` to install or update the Agent, rotate its token, view configuration and logs, control the service, or uninstall it. From a non-root account with `sudo` installed, run `sudo sra`.
