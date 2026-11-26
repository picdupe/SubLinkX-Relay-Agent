# SublinkX Relay Agent

Relay Agent for managing HAProxy forwarding routes through SublinkX.

## Install

Run the installer as root. Alpine commonly opens a root shell and may not have `sudo` installed, so use the direct commands below. If logged in as a non-root user with `sudo` installed, add `sudo` before `bash`. The installer detects the Linux distribution, installs HAProxy and the runtime tools, downloads the Agent source, and installs the `sra` management command. It does not install Rust/Cargo or enroll and start the Agent.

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

Choose **1. 安装 Agent** in the menu to select a build method, then enter the SublinkX management URL and one-time Agent token. Downloading a prebuilt Agent is recommended for small disks; compiling on the server installs Rust build tools if needed. The same choice is available when updating with **2. 更新 Agent**. Choose HTTP only for an isolated, trusted development network; HTTPS is recommended.

Prebuilt binaries are published for x86_64 and aarch64 as static musl executables. To publish a new version, push a version tag such as `v0.2.1`; the GitHub Actions workflow builds both architectures and attaches checksum-verified binaries to the GitHub release. The menu downloads the latest release and checks its SHA-256 checksum before replacing the installed Agent. The prebuilt download option is available after the first tagged release has completed.

## Manage

As root, run `sra` to install or update the Agent, rotate its token, view configuration and logs, control the service, or uninstall it. From a non-root account with `sudo` installed, run `sudo sra`.
