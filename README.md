# outwatch

**outwatch** is a headless, console-based replacement for the OpenSnitch GUI
(`opensnitch-ui`) for SSH-managed Linux servers — no Qt, PyQt, X11/Wayland or
display server required.

> **Inspired by [OpenSnitch](https://github.com/evilsocket/opensnitch)** by
> Simone Margaritelli and contributors. outwatch is an independent console
> reimplementation, wire-compatible with OpenSnitch's `ui.proto` protocol and
> upstream `opensnitchd` interception daemon.
>
> **License:** GPL-3.0-or-later, the same license as OpenSnitch. See
> [LICENSE](LICENSE) and
> [License and attribution](REFERENCE.md#license-and-attribution).

## TL;DR

- **`outwatchd`** — outwatch's headless daemon (replaces `opensnitch-ui`),
  protocol-compatible with the upstream OpenSnitch interception daemon
  (`opensnitchd`). `outwatch serve` remains an alias.
- **`outwatch`** — console CLI and numbered interactive menus.
- Unknown outbound connections are **denied immediately by default** and added
  to a persistent review queue.
- Review/approve by destination hostname, IP, network, port, executable
  path/name, command line/URI, user, PID, checksum, environment variable, or
  **regexp** — e.g. matching dynamically named `/tmp/test<digits>/curl`.
- Also includes rules, nodes, events, statistics, nftables firewall, netstat,
  process monitor, alerts, preferences, hooks/downloaders and a systemd unit.
- **Standalone:** the upstream OpenSnitch daemon and eBPF C sources are vendored
  under `third_party/opensnitch/`; release packages and portable tarball bundle
  a built `opensnitchd` + eBPF objects, so no separate `opensnitch` package is
  needed.
- **SSH:** inbound SSH is not outbound-intercepted. Run `sudo outwatch setup`
  once before first daemon start to disable upstream `FlushConnsOnStart` (which
  can kill existing public-IP SSH sockets).

## Install

Download from [GitHub Releases](https://github.com/suinswofi/outwatch/releases):

```bash
# Debian / Ubuntu
sudo apt install ./outwatch_0.1.8-1_amd64.deb

# Fedora / RHEL / Rocky / Alma
sudo dnf install ./outwatch-0.1.8-1.x86_64.rpm

# Portable — no apt/dnf/pip needed (extract and run ./outwatch or ./outwatchd)
tar xzf outwatch-0.1.8-portable-linux-x86_64.tar.gz
cd outwatch-0.1.8-portable
```

Source tarball: extract `outwatch-0.1.8-source.tar.gz`, then run
`./bin/outwatch --help` (needs `python3-grpcio` / `python3-protobuf`) or install
with `python3 -m pip install .`. Full details in
[REFERENCE.md](REFERENCE.md#downloads-and-release-artifacts).

## Quick start

```bash
sudo outwatch setup                 # SSH-safe daemon config + systemd drop-ins
sudo systemctl enable --now outwatchd
outwatch status
outwatch queue list
outwatch queue approve 12 --by host,path
outwatch menu                       # interactive console menus
```

`outwatchd.service` has `Wants=opensnitch.service`, so systemd starts the
upstream OpenSnitch-compatible daemon automatically if installed.

### Regexp example

```bash
# Approve a queued connection whose executable is in /tmp/test<digits>/curl
outwatch queue approve 12 --by 'regexp:path=^/tmp/test[0-9]+/curl$'

# Or add a permanent regexp rule directly
outwatch rules add --name allow-tmp-test --action allow --duration always \
  --condition 'regexp:process.path=^/tmp/test[0-9]+/curl$'
```

## Documentation

- **[REFERENCE.md](REFERENCE.md)** — architecture, full CLI reference, selector
  table, OpenSnitch-style default options, SSH/setup details, firewall/tasks,
  configuration, testing layers and license attribution.
- **[LICENSE](LICENSE)** — GNU GPL v3.0.
