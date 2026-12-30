"""First-time setup helpers for the OpenSnitch-compatible daemon config.

The upstream OpenSnitch daemon ships with ``Internal.FlushConnsOnStart: true``.
On first start that flushes conntrack and kills non-private sockets, which can
drop an existing SSH session from a public IP.  ``outwatch setup`` patches the
daemon configuration safely (with a backup) and installs a systemd drop-in so
the safety settings are re-applied before every daemon start.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import stat
import subprocess
import tempfile
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_DAEMON_CONFIG_PATH = "/etc/opensnitchd/default-config.json"
DROPIN_CONTENT = (
    "[Service]\n"
    "ExecStartPre=-/usr/bin/outwatch setup --quiet --if-exists --no-dropin\n"
)


def default_daemon_config(ui_socket: str, default_action: str, rules_path: str) -> Dict[str, Any]:
    return {
        "Server": {
            "Address": ui_socket,
            "Authentication": {
                "Type": "simple",
                "TLSOptions": {
                    "CACert": "",
                    "ServerCert": "",
                    "ClientCert": "",
                    "ClientKey": "",
                    "SkipVerify": False,
                    "ClientAuthType": "no-client-cert",
                },
            },
            "LogFile": "/var/log/opensnitchd.log",
        },
        "DefaultAction": default_action,
        "DefaultDuration": "once",
        "InterceptUnknown": False,
        "ProcMonitorMethod": "ebpf",
        "LogLevel": 2,
        "LogUTC": True,
        "LogMicro": False,
        "Firewall": "nftables",
        "FwOptions": {
            "ConfigPath": "/etc/opensnitchd/system-fw.json",
            "MonitorInterval": "15s",
            "QueueBypass": True,
        },
        "Rules": {
            "Path": rules_path if rules_path.endswith("/") else rules_path + "/",
            "EnableChecksums": False,
        },
        "Ebpf": {"EventsWorkers": 8, "QueueEventsSize": 0},
        "Stats": {"MaxEvents": 250, "MaxStats": 25, "Workers": 6},
        "Internal": {"GCPercent": 100, "FlushConnsOnStart": False},
    }


def _ensure_dict(parent: Dict[str, Any], key: str) -> Dict[str, Any]:
    value = parent.get(key)
    if not isinstance(value, dict):
        value = {}
        parent[key] = value
    return value


def _set(parent: Dict[str, Any], key: str, value: Any, dotted: str, changes: List[Tuple[str, Any, Any]]) -> None:
    old = parent.get(key, None)
    if old != value:
        parent[key] = value
        changes.append((dotted, old, value))


def apply_safe_settings(
    config: Dict[str, Any],
    ui_socket: str,
    default_action: str,
    rules_path: str,
    flush_conns_on_start: bool = False,
) -> Tuple[Dict[str, Any], List[Tuple[str, Any, Any]]]:
    """Return a patched copy of a daemon config and a list of changes."""
    cfg = copy.deepcopy(config) if isinstance(config, dict) else {}
    changes: List[Tuple[str, Any, Any]] = []

    server = _ensure_dict(cfg, "Server")
    _set(server, "Address", ui_socket, "Server.Address", changes)
    auth = _ensure_dict(server, "Authentication")
    if "Type" not in auth:
        _set(auth, "Type", "simple", "Server.Authentication.Type", changes)
    if "TLSOptions" not in auth or not isinstance(auth.get("TLSOptions"), dict):
        _set(
            auth,
            "TLSOptions",
            {
                "CACert": "",
                "ServerCert": "",
                "ClientCert": "",
                "ClientKey": "",
                "SkipVerify": False,
                "ClientAuthType": "no-client-cert",
            },
            "Server.Authentication.TLSOptions",
            changes,
        )

    _set(cfg, "DefaultAction", default_action, "DefaultAction", changes)
    if not cfg.get("Firewall"):
        _set(cfg, "Firewall", "nftables", "Firewall", changes)
    rules = _ensure_dict(cfg, "Rules")
    if not rules.get("Path"):
        _set(rules, "Path", rules_path if rules_path.endswith("/") else rules_path + "/", "Rules.Path", changes)
    fw_options = _ensure_dict(cfg, "FwOptions")
    if not fw_options.get("ConfigPath"):
        _set(fw_options, "ConfigPath", "/etc/opensnitchd/system-fw.json", "FwOptions.ConfigPath", changes)
    if not fw_options.get("MonitorInterval"):
        _set(fw_options, "MonitorInterval", "15s", "FwOptions.MonitorInterval", changes)
    internal = _ensure_dict(cfg, "Internal")
    _set(
        internal,
        "FlushConnsOnStart",
        bool(flush_conns_on_start),
        "Internal.FlushConnsOnStart",
        changes,
    )
    return cfg, changes


def _atomic_write_json(path: str, data: Dict[str, Any]) -> None:
    directory = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(directory, exist_ok=True)
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        mode = 0o644
    fd, tmp = tempfile.mkstemp(prefix=".outwatch-daemon-", suffix=".json", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)
            f.write("\n")
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _backup_path(path: str) -> str:
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    candidate = f"{path}.outwatch-backup-{stamp}"
    idx = 1
    while os.path.exists(candidate):
        candidate = f"{path}.outwatch-backup-{stamp}-{idx}"
        idx += 1
    return candidate


def _executable_path() -> str:
    found = shutil.which("outwatch")
    if found:
        return os.path.abspath(found)
    if os.path.exists("/usr/bin/outwatch"):
        return "/usr/bin/outwatch"
    argv0 = os.path.abspath(os.environ.get("_", "")) if os.environ.get("_") else ""
    if argv0 and os.path.basename(argv0).startswith("outwatch"):
        return argv0
    return "/usr/bin/outwatch"


def install_dropin(
    dropin_dir: str = "/etc/systemd/system",
    unit_names: Optional[List[str]] = None,
) -> List[str]:
    """Install systemd drop-ins that run the safety setup before daemon start."""
    unit_names = unit_names or ["opensnitch.service", "opensnitchd.service"]
    exe = _executable_path()
    content = (
        "[Service]\n"
        f"ExecStartPre=-{exe} setup --quiet --if-exists --no-dropin\n"
    )
    written: List[str] = []
    for unit in unit_names:
        path = os.path.join(dropin_dir, f"{unit}.d", "10-outwatch-safety.conf")
        os.makedirs(os.path.dirname(path), exist_ok=True)
        existing = None
        try:
            with open(path, "r", encoding="utf-8") as fd:
                existing = fd.read()
        except OSError:
            pass
        if existing != content:
            with open(path, "w", encoding="utf-8") as fd:
                fd.write(content)
            os.chmod(path, 0o644)
        written.append(path)
    if dropin_dir == "/etc/systemd/system" and os.path.isdir("/run/systemd/system"):
        try:
            subprocess.run(
                ["systemctl", "daemon-reload"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
        except Exception:
            pass
    return written


def check_config(
    path: str,
    ui_socket: str,
    default_action: str,
) -> Dict[str, Any]:
    exists = os.path.isfile(path)
    data: Dict[str, Any] = {}
    error = ""
    if exists:
        try:
            with open(path, "r", encoding="utf-8") as fd:
                raw = json.load(fd)
            if isinstance(raw, dict):
                data = raw
            else:
                error = "daemon config is not a JSON object"
        except Exception as exc:
            error = str(exc)
    internal = data.get("Internal") if isinstance(data.get("Internal"), dict) else {}
    flush = bool(internal.get("FlushConnsOnStart", False))
    server = data.get("Server") if isinstance(data.get("Server"), dict) else {}
    address = server.get("Address", "")
    action = data.get("DefaultAction", "")
    safe = exists and not error and not flush
    return {
        "path": path,
        "exists": exists,
        "error": error,
        "flush_conns_on_start": flush,
        "server_address": address,
        "address_matches_ui_socket": address == ui_socket,
        "default_action": action,
        "default_action_matches": action == default_action,
        "safe_for_existing_ssh": safe,
    }


def setup_daemon(
    path: str,
    ui_socket: str,
    default_action: str,
    rules_path: str,
    *,
    if_exists: bool = False,
    flush_conns_on_start: bool = False,
    backup: bool = True,
    dropin: bool = True,
    dropin_dir: str = "/etc/systemd/system",
) -> Dict[str, Any]:
    result: Dict[str, Any] = {
        "path": path,
        "created": False,
        "changed": False,
        "backup": "",
        "changes": [],
        "dropins": [],
        "error": "",
    }
    exists = os.path.isfile(path)
    if not exists and if_exists:
        result["skipped"] = True
        if dropin:
            result["dropins"] = install_dropin(dropin_dir)
        return result
    original: Dict[str, Any] = {}
    if exists:
        try:
            with open(path, "r", encoding="utf-8") as fd:
                loaded = json.load(fd)
            if not isinstance(loaded, dict):
                result["error"] = "daemon config is not a JSON object"
                return result
            original = loaded
        except Exception as exc:
            result["error"] = f"cannot read daemon config: {exc}"
            return result
    else:
        original = default_daemon_config(ui_socket, default_action, rules_path)
        result["created"] = True
        # Also record what differs from an empty config for the summary.
    patched, changes = apply_safe_settings(
        original, ui_socket, default_action, rules_path, flush_conns_on_start
    )
    result["changes"] = changes
    if not exists or changes:
        if exists and backup:
            bpath = _backup_path(path)
            try:
                shutil.copy2(path, bpath)
                result["backup"] = bpath
            except OSError as exc:
                result["error"] = f"cannot create backup: {exc}"
                return result
        try:
            _atomic_write_json(path, patched)
        except OSError as exc:
            result["error"] = f"cannot write daemon config: {exc}"
            return result
        result["changed"] = True
    if dropin:
        try:
            result["dropins"] = install_dropin(dropin_dir)
        except OSError as exc:
            result["error"] = f"cannot install systemd drop-in: {exc}"
    return result
