# outwatch — Reference and Details

> For the quick overview and install TL;DR, see [README.md](README.md).

**outwatch** is a headless, console-based replacement for the OpenSnitch GUI
(`opensnitch-ui`) designed for Linux servers managed over SSH.

> **Direct inspiration:** outwatch is an independent, console-first
> reimplementation inspired by and wire-compatible with
> [OpenSnitch](https://github.com/evilsocket/opensnitch), the GNU/Linux
> application firewall by Simone Margaritelli and contributors. Its daemon is
> called **`outwatchd`** and speaks the OpenSnitch `ui.proto` gRPC protocol, so
> it works with the upstream OpenSnitch-compatible interception daemon
> (`opensnitchd`) while replacing the PyQt desktop UI with a terminal/SSH
> workflow.
>
> **License:** outwatch is distributed under the **GNU General Public License
> v3.0 (GPL-3.0-or-later)**, the same license used by OpenSnitch. See
> [LICENSE](LICENSE) and the [License and attribution](#license-and-attribution)
> section below.

### Daemon naming and compatibility

- **`outwatchd`** — outwatch's headless daemon/service. It replaces the
  `opensnitch-ui` process, implements the same local gRPC "UI" service, and is
  protocol-compatible with the upstream OpenSnitch daemon.
- **`outwatch`** — the console CLI and interactive menu front-end that talks to
  `outwatchd`.
- **OpenSnitch-compatible daemon (`opensnitchd`)** — the interception engine
  (netfilter/eBPF packet filtering). outwatch vendors its upstream source and
  eBPF C programs in `third_party/opensnitch/`, and release packages/portable
  tarballs bundle a build of it plus the eBPF objects. It is wire-compatible
  with `outwatchd` and uses the `opensnitch.service` systemd unit. You do not
  need the separate upstream `opensnitch` package or `opensnitch-ui`.

`outwatchd` requires **no Qt, no PyQt, no X11/Wayland and no display server**.
The `outwatch serve` command remains available as an alias for `outwatchd`.

Unknown outbound connections are **denied immediately by default** and added to
a persistent review queue. You review that queue from the console — interactively
or with commands — and approve/deny items by destination hostname, IP, network,
port, command line, executable path, user, PID, checksum, environment variable,
and more.

---

## How it works (no GUI involved)

```
                   local Unix socket (gRPC "UI" protocol)
┌──────────────────────┐                                     ┌────────────────────┐
│ OpenSnitch daemon    │                                     │ outwatchd          │
│ (opensnitchd,        │ ◄─────────────────────────────────► │ headless daemon    │
│  compatible)         │                                     │ (console UI)       │
│                      │                                     │                    │
└──────────┬───────────┘                                     └─────────┬──────────┘
           │ netfilter / eBPF                                          │ SQLite + control socket
           ▼                                                           ▼
      Linux kernel                                           ┌────────────────────┐
                                                             │ outwatch CLI /     │
                                                             │ interactive menus  │
                                                             │ over SSH           │
                                                             └────────────────────┘
```


The word "UI" in OpenSnitch's `ui.proto` is just the name of the gRPC service
that the OpenSnitch-compatible daemon connects to. It is **not** a graphical UI.
`outwatchd` implements that service headlessly; the human-facing application is
a plain terminal CLI and numbered interactive menu.

---

## Feature translation (OpenSnitch UI → outwatch)

| OpenSnitch GUI feature | outwatch console equivalent |
|---|---|
| Connection prompt popup with timeout / allow / deny / reject | Immediate default deny + persistent queue; review later with `outwatch queue` or menu `1` |
| Prompt advanced fields (dest IP, port, UID, checksum, env) | Approval selectors (`--by host,ip,network,port,path,cmdline,user,pid,md5,sha1,env:NAME,...`) or composite AND rules |
| Rules editor (simple, regexp, network, range, list, lists) | `outwatch rules add/show/edit/delete/enable/disable/duplicate/export/import/apply` + menu `2` |
| Rules tree: permanent/temporary, per-node | `outwatch rules list --kind permanent` or `--kind temporary` (optional `--node`); temporary rule expiry timers |
| Nodes view, node config, start/stop interception, node monitor | `outwatch nodes ...`, `nodes config`, `nodes interception on` or `off`, `nodes monitor` |
| Events/connections table with search, details, new rule from event, CSV export | `outwatch events list/show/new-rule/export/clear` + menu `4` |
| Statistics tabs (hosts, processes, addresses, ports, users) | `outwatch stats hosts`, `procs`, `addrs`, `ports`, `users` + menu `5` |
| System firewall (nftables): enable/disable, input/output policy, chains/rules, reorder, allow in/out services, profiles | `outwatch fw ...` + menu `6` (including raw JSON edit) |
| Netstat sockets monitor | `outwatch netstat start/stop/show` + menu `7` |
| Process details monitor (status, descriptors, I/O, maps, stack, env) | `outwatch process start/stop/show --tab ...` + menu `8` |
| Alerts | `outwatch alerts list/show/delete/clear` + menu `9` |
| Preferences (timeouts, default action/duration, rule duration filter, DB, gRPC server options, auth/TLS, notifications, persistence) | `outwatch config ...` + menu `10` |
| Plugins/actions: downloader, list subscriptions, notifications | `outwatch actions ...` + menu `11`; `notify_command`/`queue_notify_command` hooks; color highlighting |
| SQLite history, old-record purge, vacuum/optimize | `outwatch config db ...` + menu `12` |
| Tray menu: enable/disable interception, quit | `outwatch nodes interception ...`, `outwatch shutdown`, menu `13` |
| Autostart | `contrib/outwatchd.service` systemd unit |

---

## Downloads and release artifacts

Release artifacts are published on the public GitHub Releases page
(<https://github.com/suinswofi/outwatch/releases>; `gh release download` also works):

- **Debian / Ubuntu:** `outwatch_<version>-1_amd64.deb`
- **Fedora / RHEL / Rocky / Alma:** `outwatch-<version>-1.x86_64.rpm`
- **Portable (no apt/dnf/pip needed):** `outwatch-<version>-portable-linux-x86_64.tar.gz`
- **Source release:** `outwatch-<version>-source.tar.gz`
- **Python wheel:** `outwatch-<version>-py3-none-any.whl`
- **Checksums:** `SHA256SUMS`

### Debian / Ubuntu (.deb)

```bash
# from a downloaded release asset
sudo apt install ./outwatch_0.1.8-1_amd64.deb
# or if using dpkg directly:
sudo dpkg -i outwatch_0.1.8-1_amd64.deb
sudo apt -f install   # resolve python3-grpcio / python3-protobuf if missing

sudo outwatch setup
sudo systemctl enable --now outwatchd
# outwatchd.service has Wants=opensnitch.service, so systemd starts the
# bundled OpenSnitch-compatible daemon automatically.
outwatch status
```

The package is standalone: it installs `/usr/bin/outwatch`,
`/usr/bin/outwatchd`, `/usr/bin/opensnitchd` (built from the vendored source),
`/usr/lib/outwatch`, `/usr/lib/opensnitchd/ebpf/*.o`, `/etc/outwatch/config.json`,
safe `/etc/opensnitchd/*` configs/rules, `outwatchd.service`,
`opensnitch.service`, tmpfiles entry, and SSH-safety systemd drop-ins. It
provides/conflicts with the upstream `opensnitch` package (do not install both).
Runtime dependencies are `python3`, `python3-grpcio`, `python3-protobuf`,
`libnetfilter-queue1`, `libnfnetlink0` and `libc6`.

### Fedora / RHEL / Rocky / Alma (.rpm)

```bash
sudo dnf install ./outwatch-0.1.8-1.x86_64.rpm
# or: sudo rpm -i outwatch-0.1.8-1.x86_64.rpm
# (install python3-grpcio and python3-protobuf first if your repos need it)

sudo outwatch setup
sudo systemctl enable --now outwatchd
# outwatchd.service has Wants=opensnitch.service, so systemd starts the
# bundled OpenSnitch-compatible daemon automatically.
outwatch status
```

### Portable tarball (no apt/dnf/pip)

Extract anywhere and run directly. It needs only `python3` on the host
(Linux x86_64, Python 3.9–3.13). Runtime wheels for `grpcio`, `protobuf` and
`typing_extensions` are bundled inside the tarball and extracted to a per-user
cache (`~/.cache/outwatch/...`) on first run — no network, package manager, or
`pip` required.

```bash
tar xzf outwatch-0.1.8-portable-linux-x86_64.tar.gz
cd outwatch-0.1.8-portable
./outwatch --help
./outwatch status
sudo ./outwatch setup            # SSH-safe daemon setup
sudo ./outwatchd                 # run the outwatch daemon (or ./outwatch serve)
```

To run it as a service from a portable directory, point a unit at the absolute
path of the extracted `outwatchd` script (for example
`ExecStart=/opt/outwatch-0.1.8-portable/outwatchd`). For system-wide CLI
symlinks:

```bash
sudo ln -s /opt/outwatch-0.1.8-portable/outwatch /usr/local/bin/outwatch
sudo ln -s /opt/outwatch-0.1.8-portable/outwatchd /usr/local/bin/outwatchd
```

The portable tarball is also standalone: it bundles `opensnitchd`, the eBPF
objects under `ebpf/`, and a relative-path config under `opensnitchd-config/`.
From the extracted directory:

```bash
sudo ./outwatch setup --daemon-config ./opensnitchd-config/default-config.json --no-dropin
sudo ./outwatchd &                # or run under systemd/tmux
sudo ./opensnitchd -config-file ./opensnitchd-config/default-config.json
```

Run `opensnitchd` from the extracted directory (its config uses relative
`./ebpf` and `./opensnitchd-config/...` paths).

### Source tarball (manual install)

```bash
tar xzf outwatch-0.1.8-source.tar.gz
cd outwatch-0.1.8

# Option A: run straight from the checkout (requires python3-grpcio/protobuf)
./bin/outwatch --help

# Option B: install with pip (creates `outwatch` and `outwatchd` entry points)
python3 -m pip install .
# or: make install

# Option C: install into a virtualenv / pipx
python3 -m venv ~/.venvs/outwatch && ~/.venvs/outwatch/bin/pip install .
```

Source installs do not include a systemd unit by default; copy
`contrib/outwatchd.service` to `/etc/systemd/system/` and adjust `ExecStart` if
your `outwatchd` binary is not at `/usr/local/bin/outwatchd`. To build the
vendored OpenSnitch-compatible daemon and eBPF objects from source:

```bash
python3 scripts/build_opensnitchd.py
# outputs build/opensnitchd/{opensnitchd,ebpf/*.o}
```

Build prerequisites: Go >= 1.25, a C compiler with `libnetfilter_queue` headers
(`libnetfilter-queue-dev`/`libnfnetlink-dev` on Debian/Ubuntu, or
`libnetfilter_queue-devel` on Fedora), `clang`, `llc`/`llvm-strip`, and kernel
headers (`linux-headers-$(uname -r)` / `kernel-devel`).

### Building release artifacts from source

```bash
python3 scripts/build_release.py
# or: make release
```

This writes standalone `.deb`, `.rpm`, source and portable tarballs (including
`opensnitchd` + eBPF objects built from `third_party/opensnitch/`), a Python
wheel and `SHA256SUMS` into `dist/`. Building the `.rpm` requires `rpmbuild`
(from the `rpm`/`rpm-build` package); the `.deb` builder requires `dpkg-deb`;
the portable tarball uses `pip download` to fetch manylinux wheels; the
vendored daemon/eBPF build requires the prerequisites listed above.

---

## Installation

Requirements: Linux, Python 3.9+, `grpcio`, `protobuf`. Release packages and
the portable tarball include the vendored OpenSnitch-compatible interception
daemon and eBPF objects, so no separate `opensnitch` package is required. No
GUI packages are needed.

From a source checkout:

```bash
cd outwatch
python3 -m pip install .
# or run directly without installing:
./bin/outwatch --help
```

If your distro blocks system pip installs:

```bash
python3 -m pip install --break-system-packages .
# or use pipx / a virtualenv
```

System packages that may be needed on a minimal server:

```bash
sudo apt install python3 python3-pip
```

### Run outwatchd

The bundled daemon config (`/etc/opensnitchd/default-config.json`) connects to
`unix:///tmp/osui.sock`, which is also outwatchd's default. If you changed it,
`outwatch setup` aligns the daemon's `Server.Address` with outwatchd's
`ui_socket` automatically.

```bash
sudo outwatchd
```

Or install it as a systemd service:

```bash
sudo cp contrib/outwatchd.service /etc/systemd/system/outwatchd.service
sudo systemctl daemon-reload
sudo systemctl enable --now outwatchd
```

`outwatchd.service` declares `After=opensnitch.service` and
`Wants=opensnitch.service`, so enabling/starting `outwatchd` also starts the
bundled OpenSnitch-compatible daemon. You only need one
`systemctl enable --now outwatchd` command.

Check status:

```bash
outwatch status
```

---

## First-time setup and SSH safety

**Short answer on SSH:** OpenSnitch interception is **outbound-only**. An SSH
session where you connect from your workstation **into** the server is an
inbound connection; the server's SSH replies belong to that established/related
connection and are not queued as new outbound connections. So outwatchd's
default-deny rule does **not** block your inbound SSH session.

**The real first-run risk** is the upstream OpenSnitch daemon's stock config
(the vendored package ships a safe config, but older/custom configs may have
it): `"Internal": {"FlushConnsOnStart": true}`. On first firewall
load/reload the daemon flushes conntrack and calls `KillAllSockets()`, which
kills TCP/UDP/SCTP sockets whose destination is not an RFC1918/ULA private
address. An existing SSH session from a public IP can therefore be dropped
immediately when the daemon first starts. (Sessions from private LAN IPs are
skipped, but public-IP sessions are not.) Also, outbound SSH connections
initiated *from* the server are outbound traffic and are subject to
interception.

### Automatic setup (no manual file editing)

Run this once before starting the daemon the first time:

```bash
sudo outwatch setup
```

It safely patches `/etc/opensnitchd/default-config.json`:

- sets `Internal.FlushConnsOnStart` to `false` (protects existing SSH sockets),
- sets `DefaultAction` to outwatch's `default_action` (default `deny`, so the
  daemon is fail-closed even before outwatchd connects),
- aligns `Server.Address` with outwatchd's `ui_socket` (default
  `unix:///tmp/osui.sock`),
- fills in missing firewall/rules defaults,
- creates a timestamped backup of the original config,
- installs systemd drop-ins for both `opensnitch.service` and
  `opensnitchd.service` that re-run the safety patch before every daemon start.

Verify without modifying anything:

```bash
sudo outwatch setup --check
```

If the daemon config does not exist yet, `outwatch setup` creates a complete
safe default config; `outwatch setup --if-exists` skips creation. The `.deb` and
`.rpm` packages ship the same systemd drop-ins automatically and their
post-install script patches an existing daemon config, so package users do not
need to edit any file by hand.

> **Security note:** while outwatchd is connected, it overrides the daemon's
> `DefaultAction` to `deny` (the default). With `outwatch setup`, the daemon's
> own on-disk default is also `deny`, so it stays fail-closed if outwatchd is
> stopped.

---

## Default options (OpenSnitch-style)

outwatch exposes the same default prompt options as the OpenSnitch GUI
preferences, with console-friendly names:

| Option | Default | Values | Meaning |
|---|---|---|---|
| `default_action` | `deny` | `deny`, `allow`, `reject` | Action applied to unknown connections when no rule matches |
| `default_duration` | `always` (forever) | `once`, `30s`, `5m`, `15m`, `30m`, `1h`, `12h`, `until restart`, `always`/`forever` | Duration of the automatic default rule and default for queue review |
| `default_target` | `executable` | `executable`, `command_line`, `destination_port`, `destination_ip`, `user_id`, `pid` | Field matched by the automatic default rule and the default selector used when reviewing a queued item |
| `timeout` | `15` | seconds | Kept for OpenSnitch compatibility; outwatch denies immediately and queues instead of waiting for a popup |

These are configurable from the console in three ways:

```bash
# 1) Dedicated interactive menu
outwatch config defaults
# or: outwatch menu -> 10) Preferences -> 1) Default options

# 2) Non-interactive config commands (aliases and 0..5 indexes accepted)
outwatch config set default_action deny
outwatch config set default_duration forever      # stored canonically as "always"
outwatch config set default_target executable     # or 0; "by command line"/1, etc.
outwatch config get default_target

# 3) Raw JSON editor / full config listing
outwatch config edit
outwatch config list
```

When a connection is intercepted, the automatic rule returned to the
OpenSnitch-compatible daemon uses these defaults: action=`default_action`, duration=`default_duration`, and
operator built from `default_target` (falling back to the next usable field if
the process has no executable path, e.g. executable → command line → port → IP).
The connection is also added to the review queue.

With the default `deny` + `always`/forever + `executable`, the first unknown
connection from an executable creates an automatic `outwatch-deny-*` rule for
that executable (saved by the daemon and recorded in outwatch's database) and
queues the connection. When you later approve a queued item, outwatch removes
the matching automatic `outwatch-deny-*` rule before applying your allow rule,
so the approval takes effect immediately and other destinations from that
executable are queued again for review. If `default_duration` is a temporary
duration, the usual temporary-rule expiry applies.

`queue approve`/`deny`/`reject` use `default_target` as the default `--by`
selector (so `outwatch queue approve ID` approves by executable path by
default), and use `default_duration` unless `queue_approve_duration` is set.

---

## Queue workflow (default deny + review later)

When the OpenSnitch-compatible daemon asks outwatchd about an unknown connection:

1. outwatch immediately returns a `deny` rule (duration `once`) so the packet is
   dropped right away.
2. The connection details are stored in a persistent SQLite queue. Repeated
   attempts from the same process/command to the same destination are grouped
   together with a hit counter instead of flooding the queue.
3. You review later with a command or the interactive menu.

```bash
# See what is waiting
outwatch queue list

# Inspect full details (env, checksums, process tree, cwd, source, ...)
outwatch queue show 12

# Approve using the default target (executable by default)
outwatch queue approve 12

# Approve by destination hostname only
outwatch queue approve 12 --by host

# Approve only for this executable AND this host, forever
outwatch queue approve 12 --by host,path --duration always

# Approve by destination IP network (/16) and port
outwatch queue approve 12 --by network:16,port

# Block the destination hostname permanently
outwatch queue deny 12 --by host --duration always

# Reject (kill socket) instead of drop, or just dismiss without a rule
outwatch queue reject 12 --by ip
outwatch queue dismiss 12

# Approve interactively with the menu wizard
outwatch queue review
# or: outwatch menu  -> 1) Pending connection queue
```

### Available approval selectors

Pass one or many (comma separated) with `--by`; multiple selectors become an
AND/list rule. In the interactive wizard you can pick them by number.

| Selector | Rule generated |
|---|---|
| `host` / `hostname` | `dest.host` exact match (falls back to `dest.ip` if no hostname) |
| `ip` / `dst_ip` | `dest.ip` exact match |
| `network` / `network:16` | `dest.network` CIDR (default `/24` IPv4, `/64` IPv6) |
| `domain` | regexp on `dest.host` matching the host and all subdomains |
| `port` | `dest.port` |
| `proto` | `protocol` |
| `path` / `exe` / `executable` | `process.path` |
| `exe_name` | regexp matching executable basename anywhere |
| `cmdline` / `command` | `process.command` (full command line) |
| `user` / `uid` | `user.id` |
| `pid` | `process.id` |
| `md5` / `sha1` | process checksum |
| `env:NAME` | `process.env.NAME` |
| `src_ip`, `src_port` | source address/port |
| `connection` | executable path + destination host/IP + destination port |
| `all-fields` | path + cmdline + host/IP + port + protocol + user |
| `regexp:<operand>=<pattern>` | regexp rule on any operand; e.g. `regexp:path=^/tmp/test[0-9]+/curl$` matches dynamically named `/tmp/test<digits>/curl` executables (case-insensitive unless `--sensitive`) |

Other flags for `approve`/`deny`/`reject`:
`--action allow|deny|reject`, `--duration always|until\ restart|once|30s|5m|15m|30m|1h|12h`,
`--node ADDR`, `--apply-all`, `--name`, `--description`, `--precedence`,
`--nolog`, `--sensitive`, `--force`, `--no-notify`, `--json`.

---

## Interactive console

```bash
outwatch menu
# or jump directly to a section:
outwatch menu queue
outwatch menu rules
outwatch menu fw
```

Numbered menus cover:

1. Pending connection queue
2. Rules (add/edit/delete/toggle/change/duplicate/export/import/apply)
3. Nodes (config, interception, monitor, delete)
4. Connection events (view/new rule/filter/export/clear)
5. Statistics
6. System firewall
7. Netstat / sockets monitor
8. Process monitor
9. Alerts
10. Preferences (includes Default options: action / duration / target)
11. Hooks / downloaders / subscriptions
12. Database maintenance
13. Server status / shutdown

Everything is line-oriented and works over any SSH session or serial console.

---

## CLI reference

Global options (before or after the subcommand): `--config FILE`,
`--data-dir DIR`, `--run-dir DIR`, `--rules-dir DIR`, `--json`.

### Rules

```bash
outwatch rules list [--node N] [--text T] [--kind permanent|temporary] [--enabled|--disabled]
outwatch rules show NAME [--node N]
outwatch rules add --name NAME --action allow|deny|reject --duration always \
    --condition dest.host=example.com --condition path=/usr/bin/curl \
    [--precedence] [--nolog] [--sensitive] [--disabled] [--node N] [--apply-all]
outwatch rules add --interactive
outwatch rules edit NAME [--action ...] [--duration ...] [--description ...] [--precedence|--no-precedence] [--nolog|--no-nolog] [--enabled|--disabled] [--new-name ...] [--interactive]
outwatch rules delete NAME [--node N] [--yes]
outwatch rules enable|disable NAME [--node N]
outwatch rules duplicate NAME [--new-name ...] [--node N]
outwatch rules apply NAME --node TARGET | --all-nodes
outwatch rules export [--node N] [--names a,b] [--out DIR_OR_FILE] [--single-file]
outwatch rules import PATH [--node N] [--apply-all]
```

Condition syntax for `rules add`:

```
[type:]operand=value
```

- `type` is one of `simple` (default), `regexp`, `network`, `range`, `lists`.
- Operands include `dest.host`, `dest.ip`, `dest.network`, `dest.port`,
  `protocol`, `process.path`, `process.command`, `process.id`, `user.id`,
  `user.name`, `process.hash.md5`, `process.hash.sha1`, `source.ip`,
  `source.port`, `source.network`, `process.env.NAME`, `iface.in`, `iface.out`,
  `process.parent.path`, `lists.domains`, `lists.domains_regexp`, `lists.ips`,
  `lists.nets`, `lists.hash.md5`.
- Friendly aliases work too: `host`, `ip`, `port`, `path`, `exe`, `cmdline`,
  `user`, `pid`, `md5`, `sha1`, `proto`.
- Multiple `--condition`/`--and` flags create an AND/list rule.
- Exported JSON is directly compatible with upstream `opensnitchd` rule files
  and the OpenSnitch GUI rule format.

Examples:

```bash
outwatch rules add --name allow-curl --action allow --duration always \
  --condition path=/usr/bin/curl --condition dest.host=example.com

outwatch rules add --name block-tracker --action deny --duration always \
  --condition regexp:dest.host='(^|.*\.)tracker\.example$'

outwatch rules add --name allow-lan --action allow --duration always \
  --condition network:dest.network=192.168.0.0/16

outwatch rules add --name allow-range --action allow --duration always \
  --condition range:dest.port=8000-9000

# regexp rule for executables inside dynamically named /tmp/test<digits> dirs
outwatch rules add --name allow-tmp-test --action allow --duration always \
  --condition 'regexp:process.path=^/tmp/test[0-9]+/curl$'

# approve a queued item using the same regexp as a queue selector
outwatch queue approve 12 --by 'regexp:path=^/tmp/test[0-9]+/curl$'

# regexp on command line (URI) or hostname
outwatch rules add --name allow-uri --action allow --duration always \
  --condition 'regexp:process.command=^curl .*https://api\.example\.com/v[0-9]+/'
outwatch rules add --name allow-subdomains --action allow --duration always \
  --condition 'regexp:dest.host=^(|.*\.)example\.com$'
```

### Nodes

```bash
outwatch nodes list
outwatch nodes show ADDR
outwatch nodes config ADDR                    # show daemon config JSON
outwatch nodes config ADDR --set DefaultAction=deny --set LogLevel=2
outwatch nodes config ADDR --edit             # edit JSON in $EDITOR
outwatch nodes interception ADDR on|off
outwatch nodes monitor ADDR start|stop|show [--interval 5s]
outwatch nodes delete ADDR [--yes]
```

### Events and statistics

```bash
outwatch events list [--limit N] [--action allow|deny|reject] [--node N] [--text T] [--where SQL]
outwatch events show ID
outwatch events new-rule ID --by host,path --action allow --duration always
outwatch events export --out events.csv
outwatch events clear --yes
outwatch stats summary
outwatch stats hosts|procs|addrs|ports|users [--limit N]
outwatch stats clear --yes
```

### System firewall (nftables)

```bash
outwatch fw status [--node N]
outwatch fw list [--node N] [--raw]
outwatch fw enable|disable|reload [--node N]
outwatch fw policy in|out accept|drop [--node N]
outwatch fw rule-add --direction out --target accept --expr dport:443 \
  --expr dest_ip:10.0.0.0/8 --description "allow https to LAN"
outwatch fw rule-delete UUID
outwatch fw rule-enable|rule-disable UUID
outwatch fw rule-target UUID accept|drop|reject|...
outwatch fw rule-move UUID up|down
outwatch fw service in --port 22 --proto tcp
outwatch fw profiles
outwatch fw profile-apply accept-input|accept-output|drop-input|drop-output|FILE
outwatch fw edit [--node N]     # raw firewall JSON in $EDITOR
```

Expressions use `statement:value[:option]`, e.g. `dport:443:tcp`,
`sport:53:udp`, `dest_ip:192.168.1.0/24`, `ct_state:established,related`,
`iifname:lo`, `log:outwatch:info`, `quota:10/mbytes:over`,
`limit:10/mbytes/minute:over`, or `raw:ct state=established`.

### Netstat, process details, alerts

```bash
outwatch netstat start [--node N] [--interval 5s] [--proto 0] [--family 0] [--state 0]
outwatch netstat show [--node N] [--text T] [--state-filter 1] [--proto-filter 6] [--family-filter 2]
outwatch netstat stop [--node N]
outwatch netstat clear --yes

outwatch process start PID [--node N] [--interval 5s]
outwatch process show PID [--tab status|descriptors|iostats|maps|stack|env|raw]
outwatch process stop PID [--node N]

outwatch alerts list [--limit N]
outwatch alerts show ID
outwatch alerts delete ID
outwatch alerts clear --yes
```

### Configuration, hooks, downloaders, maintenance

```bash
outwatch config list
outwatch config get KEY
outwatch config set KEY VALUE
outwatch config defaults      # interactive menu for action/duration/target
outwatch config edit
outwatch config reset --yes
outwatch config path
outwatch config db stats|purge [--days N]|vacuum|optimize|clear TABLE --yes

outwatch actions status
outwatch actions hooks show
outwatch actions hooks set --notify-command 'logger -t outwatch' --queue-command 'notify-send ...'
outwatch actions downloaders list
outwatch actions downloaders add --name blocklists --interval 12 --units hours \
  --url https://example.com/list.txt=/etc/opensnitchd/lists/domains.txt
outwatch actions downloaders run blocklists
outwatch actions downloaders delete blocklists
outwatch actions subscriptions list|add|delete|run

outwatch tasks list|show|start|stop|clear
outwatch shutdown
```

---

## Configuration and files

Defaults depend on privileges:

- Running as **root**:
  - config: `/etc/outwatch/config.json`
  - data/SQLite: `/var/lib/outwatch/outwatch.db`
  - runtime/control socket: `/run/outwatch/control.sock`
  - gRPC UI socket: `unix:///tmp/osui.sock` (matches OpenSnitch default)
- Running as a **normal user**:
  - config: `~/.config/outwatch/config.json`
  - data: `~/.local/share/outwatch/outwatch.db`
  - runtime: `~/.local/run/outwatch/`
- Override everything with `--config`, `--data-dir`, `--run-dir`, or
  `OUTWATCH_HOME=/some/dir`.

Important settings:

| Key | Default | Meaning |
|---|---|---|
| `ui_socket` | `unix:///tmp/osui.sock` | gRPC UI service address the OpenSnitch-compatible daemon connects to |
| `control_socket` | runtime dir + `control.sock` | local socket used by CLI to talk to the running server |
| `default_action` | `deny` | action applied to unknown connections while connected |
| `default_duration` | `always` (forever) | duration of the automatic default rule and default for queue review |
| `default_target` | `executable` | field matched by the automatic default rule / default queue selector |
| `timeout` | `15` | compatibility option (no popup wait; outwatch denies immediately) |
| `queue_enabled` | `true` | enqueue denied connections for review |
| `queue_approve_action` | `allow` | action used when approving a queue item |
| `queue_approve_duration` | `""` | optional override; empty means use `default_duration` |
| `auto_match_existing_rules` | `true` | re-apply matching DB rules on `AskRule` |
| `ignore_rules` / `ignore_temporary_rules` | `false` / `1` | OpenSnitch-style temporary rule filtering |
| `db_purge_oldest` / `db_max_days` / `db_purge_interval` | `true` / `7` / `5` | history cleanup |
| `persist_interception_state` / `interception_enabled` | `false` / `true` | restore paused interception after reconnect |
| `notify_command` / `queue_notify_command` | `""` | external hook commands (receive JSON on stdin + `OUTWATCH_*` env) |
| `auth_type` | `none` | `none`, `tls`, or `mtls` for the gRPC UI socket |
| `auth_cert`, `auth_certkey`, `auth_ca_cert` | `""` | TLS material when enabled |
| `downloaders` / `list_subscriptions` | `[]` | scheduled list/resource download tasks |

The server reads config at startup; CLI changes that matter at runtime call a
`reload_config` control request. Socket/auth/server option changes require
restarting `outwatchd` (systemd does this automatically).

---

## Vendored OpenSnitch daemon and eBPF sources

To make the repository and release artifacts standalone, the upstream
OpenSnitch interception daemon and eBPF C programs are vendored under
`third_party/opensnitch/`:

- `third_party/opensnitch/daemon/` — upstream Go daemon source (version 1.9.0),
  including `daemon/vendor/` Go module dependencies and generated
  `daemon/ui/protocol/ui*.pb.go` for offline builds.
- `third_party/opensnitch/ebpf_prog/` — eBPF C programs (`opensnitch.c`,
  `opensnitch-procs.c`, `opensnitch-dns.c`), headers and Makefile.
- `third_party/opensnitch/LICENSE` and `README.md` — GPL-3.0 license and
  upstream attribution/commit.

Build both the daemon and eBPF objects from source:

```bash
python3 scripts/build_opensnitchd.py
# or: make daemon
```

Outputs go to `build/opensnitchd/opensnitchd` and
`build/opensnitchd/ebpf/*.o`. Release `.deb`/`.rpm` packages install the binary
to `/usr/bin/opensnitchd` and the objects to `/usr/lib/opensnitchd/ebpf/`, and
ship safe `/etc/opensnitchd/*` defaults. The portable tarball includes the same
binary/objects with relative-path config under `opensnitchd-config/`.

The eBPF objects are built against the kernel headers available at build time
(`KERNEL_DIR`/`KERNEL_HEADERS` can override). On a different kernel, rebuild
with that kernel's headers (`make daemon`) or configure the daemon to use
`ProcMonitorMethod: proc`/`audit`.

---

## Testing

```bash
# Full test suite (deterministic, no root required)
make test
# or: python3 -m unittest discover -v -s tests -p 'test_*.py'

# Optional: real-kernel E2E with vendored opensnitchd + real curl
# (builds build/opensnitchd from third_party/opensnitch, uses unshare -rn or root)
make test-real

# Optional: live internet test that curls https://example.com through outwatch
make test-live

# Optional: full release build test (deb + rpm + portable + source + wheel)
# builds vendored opensnitchd + eBPF from source first
make test-release-build
```

What the tests actually exercise:

- **Unit tests** (`tests/test_outwatch.py`): rule matching/selectors/import-export
  compatibility, firewall expressions/profiles/proto round-trips, database queue
  dedupe, OpenSnitch-style default action/duration/target options, setup config
  patching/backups/drop-ins.
- **gRPC E2E tests** (`E2ETests` in `tests/test_outwatch.py`): real outwatch
  gRPC server and CLI subprocesses with a fake daemon stream —
  Subscribe/Notifications/Ping/PostAlert/AskRule, queue approval, rule/firewall
  notifications, tasks, temporary rule expiry, offline outbox flush.
- **Real `curl` harness** (`tests/test_curl_harness.py`, always runs): starts a
  local HTTP server and a TCP gate that calls outwatch's real gRPC `AskRule`
  before relaying bytes. Real `curl` processes are approved by executable path,
  executable name regex, command line/URI, DNS hostname, destination network,
  user id, and regexp path for dynamically named `/tmp/test<digits>/curl`
  directories; tests verify allow/deny/delete and rule specificity.
- **Live network curl test** (`OUTWATCH_LIVE_NETWORK_TESTS=1`): real
  `curl https://example.com/` through an HTTP CONNECT gate that applies outwatch
  allow/deny decisions (denied first, queued, approved by host+path, succeeds).
- **Source-build tests** (`tests/test_source_build.py`): verify the vendored
  daemon/eBPF sources, generated Go protocol stubs and Go vendor tree exist;
  run `scripts/build_opensnitchd.py` into a temp directory and verify the
  resulting daemon reports version 1.9.0 and that all three eBPF objects are
  valid `EM_BPF` ELF files; verify the source tarball contains all vendored
  sources and excludes build/dist/.git. Skipped only when Go/clang/llc/kernel
  headers/libnetfilter_queue headers are unavailable.
- **Full release-build test** (`tests/test_release_build.py`,
  `make test-release-build`): builds the entire release from source into a
  temp directory and verifies `.deb`, `.rpm`, portable tarball, source tarball
  and Python wheel all exist and contain `opensnitchd`, eBPF objects, configs,
  systemd units, docs, vendored sources and dependencies. Gated behind
  `OUTWATCH_TEST_RELEASE_BUILD=1` (and skips if `rpmbuild`/`dpkg-deb` etc. are
  missing).
- **Real-kernel E2E** (`tests/test_real_daemon.py`, `make test-real`): builds the
  vendored upstream OpenSnitch daemon + eBPF objects from
  `third_party/opensnitch/` via `scripts/build_opensnitchd.py`, runs it with
  real outwatchd inside an isolated network namespace (`unshare -rn`, or as
  root), and drives real `curl` traffic through the kernel NFQUEUE interception
  path:
  1. first `curl` is denied by default and queued;
  2. approving the queue item removes the automatic deny rule and `curl` succeeds;
  3. adding a deny rule blocks `curl`;
  4. deleting the deny rule lets `curl` succeed again;
  5. connection events are reported via Ping and stored; rule files are persisted.

---

## Notes and deliberate console adaptations

- **No desktop notifications, tray icon, Qt themes, or GUI dialogs.** Alerts and
  queue events are logged, stored in SQLite, and optionally forwarded to a
  command via `notify_command` / `queue_notify_command`.
- **Prompt timeout is replaced by immediate deny + queue.** This is intentional
  for headless servers: nothing blocks waiting for a human, and every denied
  unknown connection remains reviewable.
- **Temporary rules** use server-side timers and are disabled in the DB and
  pushed to the daemon when they expire; expired/until-restart rules are
  disabled when the server starts.
- **List subscription plugin** is represented as a scheduled downloader task
  (the daemon's `lists.*` rule operands consume the downloaded files).
- `proto/ui.proto` and generated stubs mirror the OpenSnitch protocol for wire
  compatibility. See `LICENSE` (GPL-3.0, same as OpenSnitch).

---

## License and attribution

### Inspired by OpenSnitch

outwatch would not exist without **OpenSnitch**, the GNU/Linux application
firewall created by Simone Margaritelli and maintained by Gustavo Iñiguez Goia
and the OpenSnitch contributors:

- Project: <https://github.com/evilsocket/opensnitch>
- Source reference used for protocol and feature parity: the OpenSnitch source
  tree (`daemon/`, `ui/`, and `proto/ui.proto`).

outwatch is an independent console reimplementation and is **not** affiliated
with or endorsed by the OpenSnitch project. It reuses the OpenSnitch daemon
unmodified and implements the same local gRPC UI service headlessly. The
protocol definition `proto/ui.proto` and the generated protobuf/gRPC stubs in
`outwatch/proto/` are derived from OpenSnitch's `proto/ui.proto` for wire
compatibility. Feature behavior, rule formats, operand names, firewall
expressions, and preference semantics follow OpenSnitch so existing daemons and
rule files continue to work.

### License

outwatch is free software: you can redistribute it and/or modify it under the
terms of the **GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version** (GPL-3.0-or-later).

outwatch is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with
this program. If not, see <https://www.gnu.org/licenses/>. The full license
text is included in [LICENSE](LICENSE), copied from the OpenSnitch project
license.

### Third-party notices

- **OpenSnitch** — Copyright (C) 2018 Simone Margaritelli and OpenSnitch
  contributors. Licensed under GPL-3.0-or-later.
  <https://github.com/evilsocket/opensnitch>
- `proto/ui.proto` and generated `outwatch/proto/ui_pb2*.py` are derived from
  OpenSnitch's protocol definition and remain under the OpenSnitch project's
  GPL-3.0-or-later terms.
- `third_party/opensnitch/` contains vendored upstream OpenSnitch daemon and
  eBPF sources (upstream commit
  `a1353848ba1b660320e90cefea782c3fba272c00`), licensed GPL-3.0-or-later. See
  `third_party/opensnitch/README.md` and `third_party/opensnitch/LICENSE`.
- Runtime dependencies: `grpcio` (Apache-2.0) and `protobuf` (BSD-3-Clause).
