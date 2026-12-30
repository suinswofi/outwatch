"""Configuration handling for outwatch.

Configuration is stored as JSON so it is easy to inspect and edit on a
headless server.  Every setting has a sensible default; only values that
differ from the defaults need to be present in the file.
"""

from __future__ import annotations

import copy
import json
import os
import tempfile
import threading
from typing import Any, Dict, Optional

APP_NAME = "outwatch"
VERSION = "0.1.7"

# Actions
ACTION_ALLOW = "allow"
ACTION_DENY = "deny"
ACTION_REJECT = "reject"
ACTIONS = (ACTION_ALLOW, ACTION_DENY, ACTION_REJECT)

# Rule durations understood by the OpenSnitch daemon / UI
DURATION_ONCE = "once"
DURATION_30S = "30s"
DURATION_5M = "5m"
DURATION_15M = "15m"
DURATION_30M = "30m"
DURATION_1H = "1h"
DURATION_12H = "12h"
DURATION_UNTIL_RESTART = "until restart"
DURATION_ALWAYS = "always"

DURATIONS = [
    DURATION_ONCE,
    DURATION_30S,
    DURATION_5M,
    DURATION_15M,
    DURATION_30M,
    DURATION_1H,
    DURATION_12H,
    DURATION_UNTIL_RESTART,
    DURATION_ALWAYS,
]
TEMPORARY_DURATIONS = [
    DURATION_ONCE,
    DURATION_30S,
    DURATION_5M,
    DURATION_15M,
    DURATION_30M,
    DURATION_1H,
    DURATION_12H,
    DURATION_UNTIL_RESTART,
]

# Rule types
RULE_TYPE_SIMPLE = "simple"
RULE_TYPE_REGEXP = "regexp"
RULE_TYPE_NETWORK = "network"
RULE_TYPE_RANGE = "range"
RULE_TYPE_LIST = "list"
RULE_TYPE_LISTS = "lists"
RULE_TYPES = (
    RULE_TYPE_SIMPLE,
    RULE_TYPE_REGEXP,
    RULE_TYPE_NETWORK,
    RULE_TYPE_RANGE,
    RULE_TYPE_LIST,
    RULE_TYPE_LISTS,
)

# Operands (identical to the OpenSnitch daemon)
OPERAND_TRUE = "true"
OPERAND_PROCESS_ID = "process.id"
OPERAND_PROCESS_PATH = "process.path"
OPERAND_PROCESS_PARENT_PATH = "process.parent.path"
OPERAND_PROCESS_COMMAND = "process.command"
OPERAND_PROCESS_ENV_PREFIX = "process.env."
OPERAND_PROCESS_HASH_MD5 = "process.hash.md5"
OPERAND_PROCESS_HASH_SHA1 = "process.hash.sha1"
OPERAND_USER_ID = "user.id"
OPERAND_USER_NAME = "user.name"
OPERAND_IFACE_OUT = "iface.out"
OPERAND_IFACE_IN = "iface.in"
OPERAND_SOURCE_IP = "source.ip"
OPERAND_SOURCE_PORT = "source.port"
OPERAND_DEST_IP = "dest.ip"
OPERAND_DEST_HOST = "dest.host"
OPERAND_DEST_PORT = "dest.port"
OPERAND_DEST_NETWORK = "dest.network"
OPERAND_SOURCE_NETWORK = "source.network"
OPERAND_PROTOCOL = "protocol"
OPERAND_LIST = "list"
OPERAND_LIST_DOMAINS = "lists.domains"
OPERAND_LIST_DOMAINS_REGEXP = "lists.domains_regexp"
OPERAND_LIST_IPS = "lists.ips"
OPERAND_LIST_NETS = "lists.nets"
OPERAND_LIST_HASH_MD5 = "lists.hash.md5"

OPERANDS = [
    OPERAND_PROCESS_ID,
    OPERAND_PROCESS_PATH,
    OPERAND_PROCESS_PARENT_PATH,
    OPERAND_PROCESS_COMMAND,
    OPERAND_PROCESS_HASH_MD5,
    OPERAND_PROCESS_HASH_SHA1,
    OPERAND_USER_ID,
    OPERAND_USER_NAME,
    OPERAND_IFACE_OUT,
    OPERAND_IFACE_IN,
    OPERAND_SOURCE_IP,
    OPERAND_SOURCE_PORT,
    OPERAND_DEST_IP,
    OPERAND_DEST_HOST,
    OPERAND_DEST_PORT,
    OPERAND_DEST_NETWORK,
    OPERAND_SOURCE_NETWORK,
    OPERAND_PROTOCOL,
    OPERAND_LIST_DOMAINS,
    OPERAND_LIST_DOMAINS_REGEXP,
    OPERAND_LIST_IPS,
    OPERAND_LIST_NETS,
    OPERAND_LIST_HASH_MD5,
]

# Friendly aliases accepted by the CLI/wizards
OPERAND_ALIASES = {
    "pid": OPERAND_PROCESS_ID,
    "process_id": OPERAND_PROCESS_ID,
    "path": OPERAND_PROCESS_PATH,
    "exe": OPERAND_PROCESS_PATH,
    "executable": OPERAND_PROCESS_PATH,
    "process_path": OPERAND_PROCESS_PATH,
    "parent_path": OPERAND_PROCESS_PARENT_PATH,
    "cmdline": OPERAND_PROCESS_COMMAND,
    "command": OPERAND_PROCESS_COMMAND,
    "cmd": OPERAND_PROCESS_COMMAND,
    "md5": OPERAND_PROCESS_HASH_MD5,
    "sha1": OPERAND_PROCESS_HASH_SHA1,
    "uid": OPERAND_USER_ID,
    "user_id": OPERAND_USER_ID,
    "user": OPERAND_USER_ID,
    "username": OPERAND_USER_NAME,
    "iface": OPERAND_IFACE_OUT,
    "iface_out": OPERAND_IFACE_OUT,
    "iface_in": OPERAND_IFACE_IN,
    "src_ip": OPERAND_SOURCE_IP,
    "src_port": OPERAND_SOURCE_PORT,
    "ip": OPERAND_DEST_IP,
    "dst_ip": OPERAND_DEST_IP,
    "dest_ip": OPERAND_DEST_IP,
    "host": OPERAND_DEST_HOST,
    "hostname": OPERAND_DEST_HOST,
    "dst_host": OPERAND_DEST_HOST,
    "dest_host": OPERAND_DEST_HOST,
    "port": OPERAND_DEST_PORT,
    "dst_port": OPERAND_DEST_PORT,
    "dest_port": OPERAND_DEST_PORT,
    "network": OPERAND_DEST_NETWORK,
    "dst_network": OPERAND_DEST_NETWORK,
    "dest_network": OPERAND_DEST_NETWORK,
    "src_network": OPERAND_SOURCE_NETWORK,
    "proto": OPERAND_PROTOCOL,
    "protocol": OPERAND_PROTOCOL,
}

# OpenSnitch UI "default target" options (what field a default/quick rule matches)
TARGET_EXECUTABLE = "executable"
TARGET_COMMAND_LINE = "command_line"
TARGET_DESTINATION_PORT = "destination_port"
TARGET_DESTINATION_IP = "destination_ip"
TARGET_USER_ID = "user_id"
TARGET_PID = "pid"
DEFAULT_TARGETS = [
    TARGET_EXECUTABLE,
    TARGET_COMMAND_LINE,
    TARGET_DESTINATION_PORT,
    TARGET_DESTINATION_IP,
    TARGET_USER_ID,
    TARGET_PID,
]
TARGET_LABELS = {
    TARGET_EXECUTABLE: "by executable",
    TARGET_COMMAND_LINE: "by command line",
    TARGET_DESTINATION_PORT: "by destination port",
    TARGET_DESTINATION_IP: "by destination ip",
    TARGET_USER_ID: "by user id",
    TARGET_PID: "by PID",
}
TARGET_SELECTORS = {
    TARGET_EXECUTABLE: "path",
    TARGET_COMMAND_LINE: "cmdline",
    TARGET_DESTINATION_PORT: "port",
    TARGET_DESTINATION_IP: "ip",
    TARGET_USER_ID: "user",
    TARGET_PID: "pid",
}
TARGET_ALIASES = {
    "0": TARGET_EXECUTABLE,
    "executable": TARGET_EXECUTABLE,
    "exe": TARGET_EXECUTABLE,
    "path": TARGET_EXECUTABLE,
    "process.path": TARGET_EXECUTABLE,
    "process_path": TARGET_EXECUTABLE,
    "by executable": TARGET_EXECUTABLE,
    "1": TARGET_COMMAND_LINE,
    "command_line": TARGET_COMMAND_LINE,
    "commandline": TARGET_COMMAND_LINE,
    "command line": TARGET_COMMAND_LINE,
    "cmdline": TARGET_COMMAND_LINE,
    "command": TARGET_COMMAND_LINE,
    "process.command": TARGET_COMMAND_LINE,
    "by command line": TARGET_COMMAND_LINE,
    "2": TARGET_DESTINATION_PORT,
    "destination_port": TARGET_DESTINATION_PORT,
    "dest_port": TARGET_DESTINATION_PORT,
    "port": TARGET_DESTINATION_PORT,
    "dest.port": TARGET_DESTINATION_PORT,
    "by destination port": TARGET_DESTINATION_PORT,
    "3": TARGET_DESTINATION_IP,
    "destination_ip": TARGET_DESTINATION_IP,
    "dest_ip": TARGET_DESTINATION_IP,
    "ip": TARGET_DESTINATION_IP,
    "dest.ip": TARGET_DESTINATION_IP,
    "by destination ip": TARGET_DESTINATION_IP,
    "4": TARGET_USER_ID,
    "user_id": TARGET_USER_ID,
    "user": TARGET_USER_ID,
    "uid": TARGET_USER_ID,
    "user.id": TARGET_USER_ID,
    "by user id": TARGET_USER_ID,
    "5": TARGET_PID,
    "pid": TARGET_PID,
    "process_id": TARGET_PID,
    "process.id": TARGET_PID,
    "by pid": TARGET_PID,
}


def normalize_target(value: Any) -> str:
    """Return the canonical default-target name for a config/CLI value."""
    if value is None:
        return TARGET_EXECUTABLE
    if isinstance(value, bool):
        value = int(value)
    if isinstance(value, int):
        if 0 <= value < len(DEFAULT_TARGETS):
            return DEFAULT_TARGETS[value]
        raise ValueError(f"invalid default target index: {value}")
    key = str(value).strip().lower()
    if key in TARGET_ALIASES:
        return TARGET_ALIASES[key]
    if key.isdigit() and 0 <= int(key) < len(DEFAULT_TARGETS):
        return DEFAULT_TARGETS[int(key)]
    raise ValueError(
        "invalid default target '%s'; expected one of: %s"
        % (value, ", ".join(DEFAULT_TARGETS))
    )


def target_selector(value: Any) -> str:
    """Return the queue/rule selector used for a default-target setting."""
    return TARGET_SELECTORS[normalize_target(value)]


# OpenSnitch UI defaults
DEFAULT_TIMEOUT = 15
DEFAULT_POPUP_TEMPLATE = "%rule.action% action applied %node.addr%\nCommand line: %conn.process_args%"

# Notifications / gRPC action constants (mirrors ui_pb2.Action)
ACTION_NONE = 0
ACTION_ENABLE_INTERCEPTION = 1
ACTION_DISABLE_INTERCEPTION = 2
ACTION_ENABLE_FIREWALL = 3
ACTION_DISABLE_FIREWALL = 4
ACTION_RELOAD_FW_RULES = 5
ACTION_CHANGE_CONFIG = 6
ACTION_ENABLE_RULE = 7
ACTION_DISABLE_RULE = 8
ACTION_DELETE_RULE = 9
ACTION_CHANGE_RULE = 10
ACTION_LOG_LEVEL = 11
ACTION_STOP = 12
ACTION_TASK_START = 13
ACTION_TASK_STOP = 14

NOTIFICATION_ACTIONS = {
    "enable_interception": ACTION_ENABLE_INTERCEPTION,
    "disable_interception": ACTION_DISABLE_INTERCEPTION,
    "enable_firewall": ACTION_ENABLE_FIREWALL,
    "disable_firewall": ACTION_DISABLE_FIREWALL,
    "reload_fw_rules": ACTION_RELOAD_FW_RULES,
    "change_config": ACTION_CHANGE_CONFIG,
    "enable_rule": ACTION_ENABLE_RULE,
    "disable_rule": ACTION_DISABLE_RULE,
    "delete_rule": ACTION_DELETE_RULE,
    "change_rule": ACTION_CHANGE_RULE,
    "log_level": ACTION_LOG_LEVEL,
    "stop": ACTION_STOP,
    "task_start": ACTION_TASK_START,
    "task_stop": ACTION_TASK_STOP,
}


def _default_dirs() -> Dict[str, str]:
    """Return default config/data/runtime directories for the current user."""
    env_home = os.environ.get("OUTWATCH_HOME")
    if env_home:
        base = os.path.abspath(os.path.expanduser(env_home))
        return {
            "home": base,
            "config_dir": os.path.join(base, "config"),
            "data_dir": os.path.join(base, "data"),
            "run_dir": os.path.join(base, "run"),
            "rules_dir": os.path.join(base, "rules"),
        }

    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return {
            "home": "/",
            "config_dir": "/etc/outwatch",
            "data_dir": "/var/lib/outwatch",
            "run_dir": "/run/outwatch",
            "rules_dir": "/etc/opensnitchd/rules",
        }

    home = os.path.expanduser("~")
    xdg_config = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    xdg_data = os.environ.get("XDG_DATA_HOME") or os.path.join(home, ".local", "share")
    xdg_run = os.environ.get("XDG_RUNTIME_DIR") or os.path.join(home, ".local", "run")
    return {
        "home": home,
        "config_dir": os.path.join(xdg_config, "outwatch"),
        "data_dir": os.path.join(xdg_data, "outwatch"),
        "run_dir": os.path.join(xdg_run, "outwatch"),
        "rules_dir": "/etc/opensnitchd/rules",
    }


DEFAULT_CONFIG: Dict[str, Any] = {
    # gRPC UI service address that the OpenSnitch-compatible daemon connects to.
    "ui_socket": "unix:///tmp/osui.sock",
    # Local control socket used by the CLI to talk to the running server.
    "control_socket": "",
    "db_file": "",
    "rules_path": "/etc/opensnitchd/rules",
    "daemon_config_file": "/etc/opensnitchd/default-config.json",

    # Prompt/queue behaviour.  Unknown connections are denied immediately and
    # added to the review queue.  Approving an item creates a normal OpenSnitch
    # rule and pushes it to the daemon(s).
    "default_action": ACTION_DENY,
    "default_duration": DURATION_ALWAYS,
    "default_target": TARGET_EXECUTABLE,
    "timeout": DEFAULT_TIMEOUT,
    "queue_enabled": True,
    # Empty means "use default_duration" (kept as a separate override option).
    "queue_approve_duration": "",
    "queue_approve_action": ACTION_ALLOW,
    "auto_approve": False,
    "auto_match_existing_rules": True,
    "queue_notify_command": "",

    # Rule duration filtering (same as the OpenSnitch UI preferences).
    "ignore_rules": False,
    "ignore_temporary_rules": 1,

    # Persistence / maintenance
    "db_purge_oldest": True,
    "db_max_days": 7,
    "db_purge_interval": 5,
    "db_jrnl_wal": True,

    # Server / gRPC options
    "server_max_message_length": "4MiB",
    "server_max_workers": 20,
    "server_max_clients": 0,
    "server_keepalive": 5000,
    "server_keepalive_timeout": 20000,
    "log_level": "INFO",
    "log_file": "",
    "auth_type": "none",  # none | tls | mtls
    "auth_ca_cert": "",
    "auth_cert": "",
    "auth_certkey": "",

    # Interception state persistence (like the UI tray pause state)
    "persist_interception_state": False,
    "interception_enabled": True,

    # Notifications / hooks
    "notifications_enabled": True,
    "notifications_missed_popup_tmpl": DEFAULT_POPUP_TEMPLATE,
    "notify_command": "",

    # Node/daemon configuration defaults applied when saving node configs
    "node_config_overrides": {},

    # Actions/automation (console equivalents of the GUI plugins)
    "downloaders": [],
    "list_subscriptions": [],

    # Display
    "color": True,
    "table_width": 0,
    "columns": {},
    "stats_refresh_interval": 2,
}

# Keys that cannot be changed through the generic config editor
READONLY_CONFIG_KEYS = {"db_file", "control_socket"}


class Config:
    """JSON backed configuration manager."""

    _lock = threading.RLock()

    def __init__(
        self,
        config_file: Optional[str] = None,
        data_dir: Optional[str] = None,
        run_dir: Optional[str] = None,
        rules_dir: Optional[str] = None,
    ):
        dirs = _default_dirs()
        self.dirs = dirs
        if data_dir:
            dirs["data_dir"] = os.path.abspath(os.path.expanduser(data_dir))
        if run_dir:
            dirs["run_dir"] = os.path.abspath(os.path.expanduser(run_dir))
        if rules_dir:
            dirs["rules_dir"] = os.path.abspath(os.path.expanduser(rules_dir))

        if config_file:
            self.config_file = os.path.abspath(os.path.expanduser(config_file))
        else:
            env_cfg = os.environ.get("OUTWATCH_CONFIG")
            self.config_file = env_cfg or os.path.join(dirs["config_dir"], "config.json")

        self.data: Dict[str, Any] = copy.deepcopy(DEFAULT_CONFIG)
        self._apply_derived_defaults()
        self.load()

    def _apply_derived_defaults(self) -> None:
        d = self.dirs
        if not self.data.get("db_file"):
            self.data["db_file"] = os.path.join(d["data_dir"], "outwatch.db")
        if not self.data.get("control_socket"):
            self.data["control_socket"] = os.path.join(d["run_dir"], "control.sock")
        if not self.data.get("rules_path"):
            self.data["rules_path"] = d["rules_dir"]

    def load(self) -> None:
        with self._lock:
            loaded: Dict[str, Any] = {}
            try:
                with open(self.config_file, "r", encoding="utf-8") as fd:
                    raw = json.load(fd)
                    if isinstance(raw, dict):
                        loaded = raw
            except FileNotFoundError:
                pass
            except Exception:
                # Corrupt config should not prevent emergency console access.
                loaded = {}
            merged = copy.deepcopy(DEFAULT_CONFIG)
            merged.update(loaded)
            self.data = merged
            self._apply_derived_defaults()

    def save(self) -> None:
        with self._lock:
            os.makedirs(os.path.dirname(self.config_file) or ".", exist_ok=True)
            fd, tmp = tempfile.mkstemp(
                prefix=".config-", suffix=".json", dir=os.path.dirname(self.config_file) or "."
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    json.dump(self.data, f, indent=2, sort_keys=True)
                    f.write("\n")
                os.replace(tmp, self.config_file)
                try:
                    os.chmod(self.config_file, 0o600)
                except OSError:
                    pass
            finally:
                if os.path.exists(tmp):
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass

    def ensure_dirs(self) -> None:
        for path in (
            self.dirs["config_dir"],
            self.dirs["data_dir"],
            self.dirs["run_dir"],
            os.path.dirname(self.config_file),
            os.path.dirname(self.get("db_file")),
            os.path.dirname(self.get("control_socket")),
        ):
            if path:
                try:
                    os.makedirs(path, exist_ok=True)
                except OSError:
                    pass
        try:
            os.chmod(self.dirs["run_dir"], 0o700)
        except OSError:
            pass

    # dict-like helpers
    def get(self, key: str, default: Any = None) -> Any:
        return self.data.get(key, default if default is not None else DEFAULT_CONFIG.get(key))

    def set(self, key: str, value: Any, save: bool = True) -> None:
        self.data[key] = value
        if save:
            self.save()

    def update(self, values: Dict[str, Any], save: bool = True) -> None:
        self.data.update(values)
        if save:
            self.save()

    def reset(self) -> None:
        self.data = copy.deepcopy(DEFAULT_CONFIG)
        self._apply_derived_defaults()
        self.save()

    def __getitem__(self, key: str) -> Any:
        return self.data[key]

    def __contains__(self, key: str) -> bool:
        return key in self.data

    def as_dict(self) -> Dict[str, Any]:
        return copy.deepcopy(self.data)

    # convenience getters
    @property
    def db_file(self) -> str:
        return self.get("db_file")

    @property
    def ui_socket(self) -> str:
        return self.get("ui_socket")

    @property
    def control_socket(self) -> str:
        return self.get("control_socket")

    def max_message_length(self) -> int:
        value = str(self.get("server_max_message_length", "4MiB")).strip().lower()
        mapping = {
            "4mib": 4 * 1024 * 1024,
            "8mib": 8 * 1024 * 1024,
            "16mib": 16 * 1024 * 1024,
        }
        if value in mapping:
            return mapping[value]
        try:
            return int(value)
        except ValueError:
            return 4 * 1024 * 1024

    def duration_filter(self) -> list:
        """Return durations that should not be stored in the DB."""
        if not self.get("ignore_rules", False):
            return []
        idx = int(self.get("ignore_temporary_rules", 1) or 0)
        return list(TEMPORARY_DURATIONS[:idx])

    def apply_rule_duration_filter(self) -> None:
        """Kept for parity with the OpenSnitch preferences behaviour."""
        # The actual filtering is done by callers via duration_filter().
        return None


def parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in ("1", "true", "yes", "on", "y")


def parse_value(value: str) -> Any:
    """Parse a CLI string into bool/int/float/JSON/list where sensible."""
    text = value.strip()
    low = text.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low == "null" or low == "none":
        return None
    try:
        return int(text)
    except ValueError:
        pass
    try:
        return float(text)
    except ValueError:
        pass
    if (text.startswith("{") and text.endswith("}")) or (
        text.startswith("[") and text.endswith("]")
    ):
        try:
            return json.loads(text)
        except ValueError:
            pass
    if "," in text:
        return [part.strip() for part in text.split(",") if part.strip() != ""]
    return text
