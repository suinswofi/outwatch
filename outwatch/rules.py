"""Rule creation, matching, conversion and import/export helpers."""

from __future__ import annotations

import ipaddress
import json
import os
import pwd
import re
import time
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple

from google.protobuf import json_format

from . import config as C
from .proto import ui_pb2


# --------------------------------------------------------------------- helpers
def slugify(value: str) -> str:
    value = str(value).lower()
    value = re.sub(r"[^a-z0-9]+", "-", value)
    value = re.sub(r"-+", "-", value).strip("-")
    return value or "rule"


def duration_to_seconds(duration: str) -> int:
    mapping = {
        C.DURATION_ONCE: 1,
        C.DURATION_30S: 30,
        C.DURATION_5M: 300,
        C.DURATION_15M: 900,
        C.DURATION_30M: 1800,
        C.DURATION_1H: 3600,
        C.DURATION_12H: 43200,
    }
    return mapping.get(duration, 0)


def parse_duration(value: str) -> str:
    v = str(value or "").strip().lower()
    aliases = {
        "once": C.DURATION_ONCE,
        "30s": C.DURATION_30S,
        "5m": C.DURATION_5M,
        "15m": C.DURATION_15M,
        "30m": C.DURATION_30M,
        "1h": C.DURATION_1H,
        "12h": C.DURATION_12H,
        "until restart": C.DURATION_UNTIL_RESTART,
        "until_restart": C.DURATION_UNTIL_RESTART,
        "until-reboot": C.DURATION_UNTIL_RESTART,
        "session": C.DURATION_UNTIL_RESTART,
        "always": C.DURATION_ALWAYS,
        "forever": C.DURATION_ALWAYS,
        "permanent": C.DURATION_ALWAYS,
    }
    return aliases.get(v, str(value).strip())


def parse_action(value: str) -> str:
    v = str(value or "").strip().lower()
    aliases = {"allow": "allow", "accept": "allow", "deny": "deny", "drop": "deny", "block": "deny", "reject": "reject"}
    return aliases.get(v, v)


def new_operator(
    op_type: str,
    operand: str,
    data: str = "",
    sensitive: bool = False,
    items: Optional[List[ui_pb2.Operator]] = None,
) -> ui_pb2.Operator:
    op = ui_pb2.Operator()
    op.type = op_type
    op.operand = operand
    op.data = data or ""
    op.sensitive = bool(sensitive)
    if items:
        op.list.extend(items)
    return op


def new_rule(
    name: str,
    action: str,
    duration: str,
    operator: ui_pb2.Operator,
    description: str = "",
    enabled: bool = True,
    precedence: bool = False,
    nolog: bool = False,
    created: Optional[int] = None,
) -> ui_pb2.Rule:
    rule = ui_pb2.Rule()
    rule.created = int(created if created is not None else time.time())
    rule.name = name
    rule.description = description or ""
    rule.enabled = bool(enabled)
    rule.precedence = bool(precedence)
    rule.nolog = bool(nolog)
    rule.action = parse_action(action)
    rule.duration = parse_duration(duration)
    rule.operator.CopyFrom(operator)
    return rule


def normalize_operand(operand: str) -> str:
    raw = str(operand or "").strip()
    low = raw.lower()
    if low.startswith("process.env."):
        return C.OPERAND_PROCESS_ENV_PREFIX + raw[len("process.env."):]
    if low in C.OPERAND_ALIASES:
        return C.OPERAND_ALIASES[low]
    return raw


def operator_to_string(op: ui_pb2.Operator) -> str:
    if op.operand == C.OPERAND_LIST or op.type == C.RULE_TYPE_LIST:
        return " AND ".join(f"({operator_to_string(sub)})" for sub in op.list)
    if op.type == C.RULE_TYPE_REGEXP:
        return f"{op.operand} matches '{op.data}'"
    if op.type == C.RULE_TYPE_NETWORK:
        return f"{op.operand} in {op.data}"
    if op.type == C.RULE_TYPE_RANGE:
        return f"{op.operand} in {op.data}"
    if op.type == C.RULE_TYPE_LISTS:
        return f"{op.operand} in list dir '{op.data}'"
    return f"{op.operand} is '{op.data}'"


def rule_summary(rule: ui_pb2.Rule) -> str:
    state = "enabled" if rule.enabled else "disabled"
    return f"{rule.name} [{state}] {rule.action} {rule.duration}: if {operator_to_string(rule.operator)}"


# ------------------------------------------------------------- proto <-> dict
def rule_to_dict(rule: ui_pb2.Rule) -> Dict[str, Any]:
    return json_format.MessageToDict(rule, preserving_proto_field_name=True)


def rule_from_dict(data: Dict[str, Any]) -> ui_pb2.Rule:
    rule = ui_pb2.Rule()
    json_format.ParseDict(data, rule, ignore_unknown_fields=True)
    return rule


def rule_to_json(rule: ui_pb2.Rule) -> str:
    """Serialize a rule in the format accepted by opensnitchd rule files."""
    d = rule_to_dict(rule)
    created = d.pop("created", None)
    if created is not None:
        try:
            d["created"] = datetime.fromtimestamp(int(created)).astimezone().isoformat()
        except Exception:
            d["created"] = str(created)
    # Keep the standard OpenSnitch field order/shape.
    out = {
        "created": d.get("created", ""),
        "updated": "",
        "name": d.get("name", ""),
        "description": d.get("description", ""),
        "action": d.get("action", ""),
        "duration": d.get("duration", ""),
        "operator": d.get("operator", {}),
        "enabled": d.get("enabled", True),
        "precedence": d.get("precedence", False),
        "nolog": d.get("nolog", False),
    }
    return json.dumps(out, indent=4)


def rule_from_json(text: str) -> ui_pb2.Rule:
    data = json.loads(text)
    return rule_from_export_dict(data)


def rule_from_export_dict(data: Dict[str, Any]) -> ui_pb2.Rule:
    rule = ui_pb2.Rule()
    created = data.get("created")
    if isinstance(created, str) and created:
        try:
            dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
            rule.created = int(dt.timestamp())
        except Exception:
            rule.created = int(time.time())
    elif isinstance(created, (int, float)):
        rule.created = int(created)
    else:
        rule.created = int(time.time())
    rule.name = data.get("name", "")
    rule.description = data.get("description", "") or ""
    rule.enabled = bool(data.get("enabled", True))
    rule.precedence = bool(data.get("precedence", False))
    rule.nolog = bool(data.get("nolog", False))
    rule.action = parse_action(data.get("action", "deny"))
    rule.duration = parse_duration(data.get("duration", C.DURATION_ALWAYS))
    op_data = data.get("operator") or {}
    op = rule.operator
    op.type = op_data.get("type", C.RULE_TYPE_SIMPLE)
    op.operand = op_data.get("operand", "")
    op.sensitive = bool(op_data.get("sensitive", False))
    op.data = op_data.get("data", "") or ""
    if op.type == C.RULE_TYPE_LIST or op.operand == C.OPERAND_LIST:
        for sub in op_data.get("list") or []:
            item = op.list.add()
            item.type = sub.get("type", C.RULE_TYPE_SIMPLE)
            item.operand = sub.get("operand", "")
            item.data = sub.get("data", "") or ""
            item.sensitive = bool(sub.get("sensitive", False))
        op.type = C.RULE_TYPE_LIST
        op.operand = C.OPERAND_LIST
        op.data = ""
    return rule


# ----------------------------------------------------------- DB row <-> proto
def _bool_from_db(value: Any) -> bool:
    return str(value) == "True" or value is True


def rule_from_row(row: Any) -> ui_pb2.Rule:
    rule = ui_pb2.Rule()
    rule.name = row["name"] or ""
    rule.description = row["description"] or ""
    rule.enabled = _bool_from_db(row["enabled"])
    rule.precedence = _bool_from_db(row["precedence"])
    rule.nolog = _bool_from_db(row["nolog"])
    rule.action = row["action"] or ""
    rule.duration = row["duration"] or ""
    created = row["created"] or ""
    try:
        rule.created = int(datetime.strptime(created, "%Y-%m-%d %H:%M:%S").timestamp())
    except Exception:
        rule.created = int(time.time())
    op_type = row["operator_type"] or C.RULE_TYPE_SIMPLE
    operand = row["operator_operand"] or ""
    data = row["operator_data"] or ""
    sensitive = _bool_from_db(row["operator_sensitive"])
    rule.operator.type = op_type
    rule.operator.operand = operand
    rule.operator.sensitive = sensitive
    if op_type == C.RULE_TYPE_LIST or operand == C.OPERAND_LIST:
        rule.operator.type = C.RULE_TYPE_LIST
        rule.operator.operand = C.OPERAND_LIST
        rule.operator.data = ""
        try:
            items = json.loads(data) if data else []
        except Exception:
            items = []
        for item in items:
            sub = rule.operator.list.add()
            sub.type = item.get("type", C.RULE_TYPE_SIMPLE)
            sub.operand = item.get("operand", "")
            sub.data = item.get("data", "") or ""
            sub.sensitive = bool(item.get("sensitive", False))
    else:
        rule.operator.data = data
    return rule


def rule_to_row(rule: ui_pb2.Rule, node: str, ts: Optional[str] = None) -> Dict[str, Any]:
    op = rule.operator
    op_type = op.type or C.RULE_TYPE_SIMPLE
    operand = op.operand or ""
    if op_type == C.RULE_TYPE_LIST or operand == C.OPERAND_LIST:
        items = [
            {
                "type": sub.type,
                "operand": sub.operand,
                "data": sub.data or "",
                "sensitive": bool(sub.sensitive),
            }
            for sub in op.list
        ]
        data = json.dumps(items)
        op_type = C.RULE_TYPE_LIST
        operand = C.OPERAND_LIST
    else:
        data = op.data or ""
    try:
        created = datetime.fromtimestamp(int(rule.created)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        created = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return {
        "time": ts or datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "node": node,
        "name": rule.name,
        "description": rule.description or "",
        "enabled": str(bool(rule.enabled)),
        "precedence": str(bool(rule.precedence)),
        "nolog": str(bool(rule.nolog)),
        "action": rule.action,
        "duration": rule.duration,
        "operator_type": op_type,
        "operator_sensitive": str(bool(op.sensitive)),
        "operator_operand": operand,
        "operator_data": data,
        "created": created,
    }


def unique_rule_name(db: Any, rule_name: str, node: str) -> str:
    rule_name = rule_name[:120]
    if db.get_rule_row(rule_name, node) is None:
        return rule_name
    for idx in range(0, 1000):
        candidate = f"{rule_name}-{idx}"[:128]
        if db.get_rule_row(candidate, node) is None:
            return candidate
    return f"{rule_name}-{int(time.time())}"[:128]


def auto_rule_name(
    action: str,
    duration: str,
    operator: ui_pb2.Operator,
    is_list: bool = False,
    prefix: str = "",
) -> str:
    base = f"{action} {duration} {'list' if is_list else 'simple'}"
    data = ""
    if operator.type == C.RULE_TYPE_LIST:
        data = " ".join(sub.data for sub in operator.list)
    else:
        data = operator.data
    name = slugify(f"{base} {data}")[:128]
    if prefix:
        name = f"{slugify(prefix)}-{name}"[:128]
    return name


# ----------------------------------------------------------- rule matching
def _conn_get(conn: Any, key: str, default: Any = "") -> Any:
    if isinstance(conn, dict):
        return conn.get(key, default)
    return getattr(conn, key, default)


def _conn_args(conn: Any) -> str:
    args = _conn_get(conn, "process_args", []) or []
    if isinstance(args, (list, tuple)):
        return " ".join(str(x) for x in args)
    return str(args)


def _conn_checksum(conn: Any, operand: str) -> str:
    checksums = _conn_get(conn, "process_checksums", {}) or {}
    if isinstance(checksums, str):
        try:
            checksums = json.loads(checksums)
        except Exception:
            checksums = {}
    if operand == C.OPERAND_PROCESS_HASH_MD5:
        return str(checksums.get("process.hash.md5", checksums.get("md5", "")))
    return str(checksums.get("process.hash.sha1", checksums.get("sha1", "")))


def _conn_env(conn: Any, name: str) -> str:
    env = _conn_get(conn, "process_env", {}) or {}
    if isinstance(env, str):
        try:
            env = json.loads(env)
        except Exception:
            env = {}
    return str(env.get(name, ""))


def _conn_tree_paths(conn: Any) -> List[str]:
    tree = _conn_get(conn, "process_tree", []) or []
    if isinstance(tree, str):
        try:
            tree = json.loads(tree)
        except Exception:
            tree = []
    paths = []
    for item in tree:
        if isinstance(item, dict):
            paths.append(str(item.get("key", "")))
            paths.append(str(item.get("value", "")))
        else:
            try:
                paths.append(str(item.key))
                paths.append(str(item.value))
            except Exception:
                paths.append(str(item))
    return [p for p in paths if p]


def _username(uid: Any) -> str:
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except Exception:
        return ""


def _match_simple(value: str, data: str, sensitive: bool) -> bool:
    if sensitive:
        return value == data
    return value.lower() == data.lower()


def _match_regexp(value: str, pattern: str, sensitive: bool) -> bool:
    flags = 0 if sensitive else re.IGNORECASE
    try:
        return re.search(pattern, value, flags) is not None
    except re.error:
        return False


def _match_range(value: str, data: str) -> bool:
    try:
        lo, hi = data.replace(" ", "").split("-", 1)
        return int(lo) <= int(value) <= int(hi)
    except Exception:
        return False


def _load_list_entries(directory: str, operand: str) -> List[str]:
    entries: List[str] = []
    if not directory or not os.path.isdir(directory):
        return entries
    try:
        names = sorted(os.listdir(directory))
    except OSError:
        return entries
    for name in names:
        if name.startswith(".") or "." not in name:
            continue
        path = os.path.join(directory, name)
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fd:
                for line in fd:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    entries.append(line)
        except OSError:
            continue
    return entries


def _match_lists(value: str, operand: str, directory: str, sensitive: bool) -> bool:
    if not value:
        return False
    entries = _load_list_entries(directory, operand)
    if operand == C.OPERAND_LIST_DOMAINS:
        host = value if sensitive else value.lower()
        for entry in entries:
            item = entry.strip()
            if not sensitive:
                item = item.lower()
            if item == host:
                return True
            if item.startswith("*.") and host.endswith(item[1:]):
                return True
            if item.startswith(".") and (host == item[1:] or host.endswith(item)):
                return True
        return False
    if operand == C.OPERAND_LIST_DOMAINS_REGEXP:
        return any(_match_regexp(value, entry, sensitive) for entry in entries)
    if operand in (C.OPERAND_LIST_IPS, C.OPERAND_LIST_NETS):
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return False
        for entry in entries:
            try:
                if "/" in entry:
                    if ip in ipaddress.ip_network(entry, strict=False):
                        return True
                elif ipaddress.ip_address(entry) == ip:
                    return True
            except ValueError:
                continue
        return False
    if operand == C.OPERAND_LIST_HASH_MD5:
        return any(value.lower() == entry.lower() for entry in entries)
    return False


def _operand_value(conn: Any, operand: str) -> Optional[str]:
    if operand == C.OPERAND_PROCESS_PATH:
        return str(_conn_get(conn, "process_path", ""))
    if operand == C.OPERAND_PROCESS_ID:
        return str(_conn_get(conn, "process_id", ""))
    if operand == C.OPERAND_PROCESS_COMMAND:
        return _conn_args(conn)
    if operand == C.OPERAND_DEST_HOST:
        return str(_conn_get(conn, "dst_host", ""))
    if operand == C.OPERAND_DEST_IP:
        return str(_conn_get(conn, "dst_ip", ""))
    if operand == C.OPERAND_DEST_PORT:
        return str(_conn_get(conn, "dst_port", ""))
    if operand == C.OPERAND_SOURCE_IP:
        return str(_conn_get(conn, "src_ip", ""))
    if operand == C.OPERAND_SOURCE_PORT:
        return str(_conn_get(conn, "src_port", ""))
    if operand == C.OPERAND_PROTOCOL:
        return str(_conn_get(conn, "protocol", ""))
    if operand == C.OPERAND_USER_ID:
        return str(_conn_get(conn, "user_id", ""))
    if operand == C.OPERAND_USER_NAME:
        uid = _conn_get(conn, "user_id", "")
        return _username(uid)
    if operand == C.OPERAND_PROCESS_HASH_MD5 or operand == C.OPERAND_PROCESS_HASH_SHA1:
        return _conn_checksum(conn, operand)
    if operand.startswith(C.OPERAND_PROCESS_ENV_PREFIX):
        return _conn_env(conn, operand[len(C.OPERAND_PROCESS_ENV_PREFIX):])
    if operand == C.OPERAND_PROCESS_PARENT_PATH:
        paths = _conn_tree_paths(conn)
        return paths[0] if paths else ""
    if operand in (C.OPERAND_IFACE_IN, C.OPERAND_IFACE_OUT):
        return str(_conn_get(conn, operand, ""))
    return None


def operator_matches(op: ui_pb2.Operator, conn: Any) -> bool:
    if op.operand == C.OPERAND_TRUE:
        return True
    if op.operand == C.OPERAND_LIST or op.type == C.RULE_TYPE_LIST:
        return all(operator_matches(sub, conn) for sub in op.list)
    if op.type == C.RULE_TYPE_LISTS:
        operand = op.operand
        if operand == C.OPERAND_LIST_DOMAINS:
            value = str(_conn_get(conn, "dst_host", ""))
        elif operand == C.OPERAND_LIST_DOMAINS_REGEXP:
            value = str(_conn_get(conn, "dst_host", ""))
        elif operand in (C.OPERAND_LIST_IPS, C.OPERAND_LIST_NETS):
            value = str(_conn_get(conn, "dst_ip", ""))
        elif operand == C.OPERAND_LIST_HASH_MD5:
            value = _conn_checksum(conn, C.OPERAND_PROCESS_HASH_MD5)
        else:
            return False
        return _match_lists(value, operand, op.data, bool(op.sensitive))

    operand = op.operand
    if op.type == C.RULE_TYPE_NETWORK:
        if operand == C.OPERAND_DEST_NETWORK:
            ip_value = str(_conn_get(conn, "dst_ip", ""))
        elif operand == C.OPERAND_SOURCE_NETWORK:
            ip_value = str(_conn_get(conn, "src_ip", ""))
        elif operand == C.OPERAND_DEST_IP:
            ip_value = str(_conn_get(conn, "dst_ip", ""))
        elif operand == C.OPERAND_SOURCE_IP:
            ip_value = str(_conn_get(conn, "src_ip", ""))
        else:
            return False
        try:
            ip = ipaddress.ip_address(ip_value)
            return ip in ipaddress.ip_network(op.data, strict=False)
        except ValueError:
            return False
    if operand == C.OPERAND_PROCESS_PARENT_PATH:
        paths = _conn_tree_paths(conn)
        for path in paths:
            if op.type == C.RULE_TYPE_REGEXP:
                if _match_regexp(path, op.data, bool(op.sensitive)):
                    return True
            elif _match_simple(path, op.data, bool(op.sensitive)):
                return True
        return False

    if operand in (C.OPERAND_PROCESS_HASH_MD5, C.OPERAND_PROCESS_HASH_SHA1):
        value = _conn_checksum(conn, operand)
        if value == "":
            # OpenSnitch deliberately treats missing hashes as matching.
            return True
    else:
        value = _operand_value(conn, operand)
        if value is None:
            return False

    if op.type == C.RULE_TYPE_REGEXP:
        return _match_regexp(value, op.data, bool(op.sensitive))
    if op.type == C.RULE_TYPE_NETWORK:
        try:
            ip = ipaddress.ip_address(str(_conn_get(conn, "dst_ip" if operand == C.OPERAND_DEST_NETWORK else "src_ip", value)))
            return ip in ipaddress.ip_network(op.data, strict=False)
        except ValueError:
            return False
    if op.type == C.RULE_TYPE_RANGE:
        return _match_range(value, op.data)
    return _match_simple(value, op.data, bool(op.sensitive))


def rule_matches(rule: ui_pb2.Rule, conn: Any) -> bool:
    if not rule.enabled:
        return False
    return operator_matches(rule.operator, conn)


def validate_operator(op: ui_pb2.Operator) -> List[str]:
    errors: List[str] = []
    if op.type == C.RULE_TYPE_LIST or op.operand == C.OPERAND_LIST:
        if len(op.list) == 0:
            errors.append("list operator has no sub-operators")
        for sub in op.list:
            errors.extend(validate_operator(sub))
        return errors
    if op.type not in C.RULE_TYPES:
        errors.append(f"unknown rule type: {op.type}")
    if not op.operand:
        errors.append("operand cannot be empty")
    if op.type == C.RULE_TYPE_REGEXP:
        try:
            re.compile(op.data)
        except re.error as exc:
            errors.append(f"invalid regexp: {exc}")
    elif op.type == C.RULE_TYPE_NETWORK:
        try:
            ipaddress.ip_network(op.data, strict=False)
        except ValueError as exc:
            errors.append(f"invalid network: {exc}")
    elif op.type == C.RULE_TYPE_RANGE:
        try:
            lo, hi = op.data.replace(" ", "").split("-", 1)
            int(lo)
            int(hi)
        except Exception:
            errors.append("range must be in the format min-max")
    elif op.type == C.RULE_TYPE_LISTS:
        if not op.data:
            errors.append("list directory cannot be empty")
    elif op.type == C.RULE_TYPE_SIMPLE:
        if not op.operand:
            errors.append("operand cannot be empty")
    return errors


def validate_rule(rule: ui_pb2.Rule) -> List[str]:
    errors: List[str] = []
    if not rule.name:
        errors.append("rule name cannot be empty")
    if rule.action not in C.ACTIONS:
        errors.append(f"invalid action: {rule.action}")
    if rule.duration not in C.DURATIONS:
        errors.append(f"invalid duration: {rule.duration}")
    errors.extend(validate_operator(rule.operator))
    return errors


# ------------------------------------------------- connection based selectors
SELECTOR_HELP = {
    "host": "destination hostname (falls back to destination IP)",
    "hostname": "alias for host",
    "ip": "destination IP address",
    "dst_ip": "alias for ip",
    "network": "destination IP network (default /24 IPv4, /64 IPv6; use network:16 to override)",
    "domain": "destination hostname and all subdomains (regexp)",
    "port": "destination port",
    "proto": "protocol (tcp4, udp6, ...)",
    "protocol": "alias for proto",
    "path": "executable path (process.path)",
    "exe": "alias for path",
    "executable": "alias for path",
    "exe_name": "executable basename anywhere on disk (regexp on process.path)",
    "cmdline": "full command line (process.command)",
    "command": "alias for cmdline",
    "user": "user id that owns the process (user.id)",
    "uid": "alias for user",
    "pid": "process id",
    "md5": "process md5 checksum",
    "sha1": "process sha1 checksum",
    "env:NAME": "process environment variable NAME",
    "src_ip": "source IP address",
    "src_port": "source port",
    "connection": "executable path + destination host/IP + destination port",
    "all-fields": "path + cmdline + host/IP + port + protocol + user (very specific)",
    "regexp:<operand>=<pattern>": "regexp match on any operand, e.g. regexp:path=^/tmp/test[0-9]+$",
}


def _selector_token(selector: str) -> Tuple[str, Optional[str]]:
    selector = selector.strip()
    if ":" in selector:
        name, arg = selector.split(":", 1)
        return name.strip().lower(), arg.strip()
    return selector.lower(), None


def _conn_dict(conn: Any) -> Dict[str, Any]:
    if isinstance(conn, dict):
        return conn
    if hasattr(conn, "to_dict"):
        return conn.to_dict()
    # sqlite row or proto message
    if hasattr(conn, "keys"):
        return {k: conn[k] for k in conn.keys()}
    return {}


_REGEX_SELECTOR_PREFIXES = ("regexp:", "regex:", "re:")


def _parse_regex_selector(selector: str) -> Tuple[str, str]:
    low = selector.lower()
    for prefix in _REGEX_SELECTOR_PREFIXES:
        if low.startswith(prefix):
            rest = selector[len(prefix):]
            break
    else:
        raise ValueError(f"not a regexp selector: {selector}")
    if "=" in rest:
        operand_raw, pattern = rest.split("=", 1)
    elif ":" in rest:
        operand_raw, pattern = rest.split(":", 1)
    else:
        raise ValueError(
            "regexp selector format is regexp:<operand>=<pattern>, "
            "e.g. regexp:path=^/tmp/test[0-9]+$"
        )
    operand_raw = operand_raw.strip()
    pattern = pattern.strip()
    if not operand_raw or not pattern:
        raise ValueError("regexp selector requires both an operand and a pattern")
    low_op = operand_raw.lower()
    if low_op.startswith("env:"):
        operand = C.OPERAND_PROCESS_ENV_PREFIX + operand_raw[len("env:"):]
    elif low_op == "exe_name":
        operand = C.OPERAND_PROCESS_PATH
    else:
        operand = normalize_operand(operand_raw)
    try:
        re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"invalid regexp '{pattern}': {exc}")
    return operand, pattern


def _make_operator_for_selector(conn: Dict[str, Any], selector: str) -> List[ui_pb2.Operator]:
    if selector.lower().startswith(_REGEX_SELECTOR_PREFIXES):
        operand, pattern = _parse_regex_selector(selector)
        return [new_operator(C.RULE_TYPE_REGEXP, operand, pattern)]
    name, arg = _selector_token(selector)
    if name in ("host", "hostname"):
        host = str(conn.get("dst_host") or "")
        if host:
            return [new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_DEST_HOST, host)]
        ip = str(conn.get("dst_ip") or "")
        if not ip:
            raise ValueError("connection has no destination host or IP")
        return [new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_DEST_IP, ip)]
    if name in ("ip", "dst_ip", "dest_ip"):
        ip = str(conn.get("dst_ip") or "")
        if not ip:
            raise ValueError("connection has no destination IP")
        return [new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_DEST_IP, ip)]
    if name in ("network", "dst_network", "dest_network"):
        ip_s = str(conn.get("dst_ip") or "")
        if not ip_s:
            raise ValueError("connection has no destination IP")
        ip = ipaddress.ip_address(ip_s)
        if arg:
            try:
                prefix = int(arg)
            except ValueError:
                raise ValueError(f"invalid network prefix: {arg}")
        else:
            prefix = 24 if ip.version == 4 else 64
        net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
        return [new_operator(C.RULE_TYPE_NETWORK, C.OPERAND_DEST_NETWORK, str(net))]
    if name in ("domain", "host_regexp"):
        host = str(conn.get("dst_host") or "")
        if not host:
            raise ValueError("connection has no destination hostname")
        escaped = r"\.".join(re.escape(p) for p in host.strip(".").split("."))
        pattern = rf"^(|.*\.){escaped}$"
        return [new_operator(C.RULE_TYPE_REGEXP, C.OPERAND_DEST_HOST, pattern)]
    if name in ("port", "dst_port", "dest_port"):
        port = str(conn.get("dst_port", ""))
        if port == "":
            raise ValueError("connection has no destination port")
        return [new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_DEST_PORT, port)]
    if name in ("proto", "protocol"):
        proto = str(conn.get("protocol") or "")
        if not proto:
            raise ValueError("connection has no protocol")
        return [new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_PROTOCOL, proto)]
    if name in ("path", "exe", "executable"):
        path = str(conn.get("process_path") or "")
        if not path:
            raise ValueError("connection has no process path")
        return [new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_PROCESS_PATH, path)]
    if name in ("exe_name", "basename"):
        path = str(conn.get("process_path") or "")
        if not path:
            raise ValueError("connection has no process path")
        base = os.path.basename(path)
        pattern = rf"^(|.*/){re.escape(base)}$"
        return [new_operator(C.RULE_TYPE_REGEXP, C.OPERAND_PROCESS_PATH, pattern)]
    if name in ("cmdline", "command", "cmd"):
        args = conn.get("process_args") or ""
        if isinstance(args, (list, tuple)):
            args = " ".join(str(x) for x in args)
        args = str(args)
        if not args:
            path = str(conn.get("process_path") or "")
            if not path:
                raise ValueError("connection has no command line")
            args = path
        return [new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_PROCESS_COMMAND, args)]
    if name in ("user", "uid", "user_id"):
        uid = str(conn.get("uid", conn.get("user_id", "")))
        if uid == "":
            raise ValueError("connection has no user id")
        return [new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_USER_ID, uid)]
    if name in ("pid", "process_id"):
        pid = str(conn.get("pid", conn.get("process_id", "")))
        if pid == "":
            raise ValueError("connection has no pid")
        return [new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_PROCESS_ID, pid)]
    if name == "md5":
        checksums = conn.get("process_checksums") or conn.get("checksums") or {}
        if isinstance(checksums, str):
            try:
                checksums = json.loads(checksums)
            except Exception:
                checksums = {}
        md5 = checksums.get(C.OPERAND_PROCESS_HASH_MD5, checksums.get("md5", "")) if isinstance(checksums, dict) else ""
        if not md5:
            raise ValueError("connection has no md5 checksum")
        return [new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_PROCESS_HASH_MD5, md5, False)]
    if name == "sha1":
        checksums = conn.get("process_checksums") or conn.get("checksums") or {}
        if isinstance(checksums, str):
            try:
                checksums = json.loads(checksums)
            except Exception:
                checksums = {}
        sha1 = checksums.get(C.OPERAND_PROCESS_HASH_SHA1, checksums.get("sha1", "")) if isinstance(checksums, dict) else ""
        if not sha1:
            raise ValueError("connection has no sha1 checksum")
        return [new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_PROCESS_HASH_SHA1, sha1, False)]
    if name == "env":
        if not arg:
            raise ValueError("env selector requires a variable name, e.g. env:HOME")
        env = conn.get("process_env") or conn.get("env") or {}
        if isinstance(env, str):
            try:
                env = json.loads(env)
            except Exception:
                env = {}
        if arg not in env:
            raise ValueError(f"connection has no environment variable {arg}")
        return [new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_PROCESS_ENV_PREFIX + arg, str(env[arg]))]
    if name == "src_ip":
        ip = str(conn.get("src_ip") or "")
        if not ip:
            raise ValueError("connection has no source IP")
        return [new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_SOURCE_IP, ip)]
    if name == "src_port":
        port = str(conn.get("src_port", ""))
        if port == "":
            raise ValueError("connection has no source port")
        return [new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_SOURCE_PORT, port)]
    if name == "connection":
        items: List[ui_pb2.Operator] = []
        for sub in ("path", "host", "port"):
            try:
                items.extend(_make_operator_for_selector(conn, sub))
            except ValueError:
                if sub == "host":
                    items.extend(_make_operator_for_selector(conn, "ip"))
                elif sub == "port" and str(conn.get("dst_port", "")) in ("", "0"):
                    pass
                else:
                    raise
        if len(items) == 1:
            return items
        return [new_operator(C.RULE_TYPE_LIST, C.OPERAND_LIST, "", False, items)]
    if name == "all-fields":
        items = []
        for sub in ("path", "cmdline", "host", "port", "proto", "user"):
            try:
                items.extend(_make_operator_for_selector(conn, sub))
            except ValueError:
                continue
        if not items:
            raise ValueError("connection has no usable fields")
        if len(items) == 1:
            return items
        return [new_operator(C.RULE_TYPE_LIST, C.OPERAND_LIST, "", False, items)]
    raise ValueError(f"unknown selector '{selector}'. Known selectors: {', '.join(SELECTOR_HELP)}")


def build_operator_for_selectors(
    conn: Dict[str, Any], selectors: Iterable[str], sensitive: bool = False
) -> ui_pb2.Operator:
    ops: List[ui_pb2.Operator] = []
    for selector in selectors:
        selector = selector.strip()
        if not selector:
            continue
        ops.extend(_make_operator_for_selector(conn, selector))
    if not ops:
        raise ValueError("no selectors provided")
    if len(ops) == 1:
        op = ops[0]
        op.sensitive = bool(sensitive)
        return op
    for op in ops:
        if op.type != C.RULE_TYPE_LIST:
            op.sensitive = bool(sensitive)
    return new_operator(C.RULE_TYPE_LIST, C.OPERAND_LIST, "", False, ops)


_TARGET_FALLBACK_SELECTORS = {
    C.TARGET_EXECUTABLE: ["path", "cmdline", "port", "ip"],
    C.TARGET_COMMAND_LINE: ["cmdline", "path", "port", "ip"],
    C.TARGET_DESTINATION_PORT: ["port", "ip", "path", "cmdline"],
    C.TARGET_DESTINATION_IP: ["ip", "port", "path", "cmdline"],
    C.TARGET_USER_ID: ["user", "path", "port", "ip"],
    C.TARGET_PID: ["pid", "path", "port", "ip"],
}


def default_selectors_for_target(conn: Dict[str, Any], target: Any) -> List[str]:
    """Pick the first usable selector for an OpenSnitch default-target option.

    Mirrors the GUI fallback behaviour when a process has no command line or
    the connection lacks some fields: executable -> command line -> port -> IP.
    """
    canonical = C.normalize_target(target)
    candidates = _TARGET_FALLBACK_SELECTORS.get(canonical, ["path", "port", "ip"])
    for selector in candidates:
        try:
            _make_operator_for_selector(conn, selector)
            return [selector]
        except ValueError:
            continue
    raise ValueError(
        f"connection has no usable field for default target '{canonical}'"
    )


def _split_selector_string(value: str) -> List[str]:
    """Split comma-separated selectors without breaking regex quantifiers."""
    parts: List[str] = []
    buf: List[str] = []
    depth_square = depth_brace = depth_paren = 0
    escaped = False
    for ch in value:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == "[":
            depth_square += 1
        elif ch == "]" and depth_square > 0:
            depth_square -= 1
        elif ch == "{":
            depth_brace += 1
        elif ch == "}" and depth_brace > 0:
            depth_brace -= 1
        elif ch == "(":
            depth_paren += 1
        elif ch == ")" and depth_paren > 0:
            depth_paren -= 1
        if ch == "," and depth_square == 0 and depth_brace == 0 and depth_paren == 0:
            part = "".join(buf).strip()
            if part:
                parts.append(part)
            buf = []
        else:
            buf.append(ch)
    part = "".join(buf).strip()
    if part:
        parts.append(part)
    return parts


def parse_selectors(value: Any) -> List[str]:
    if isinstance(value, (list, tuple)):
        parts = []
        for item in value:
            parts.extend(parse_selectors(str(item)))
        return parts
    return _split_selector_string(str(value or ""))


def build_rule_from_connection(
    conn: Dict[str, Any],
    selectors: Iterable[str],
    action: str = C.ACTION_ALLOW,
    duration: str = C.DURATION_ALWAYS,
    name: Optional[str] = None,
    description: str = "",
    enabled: bool = True,
    precedence: bool = False,
    nolog: bool = False,
    sensitive: bool = False,
) -> ui_pb2.Rule:
    selectors = list(selectors)
    operator = build_operator_for_selectors(conn, selectors, sensitive=sensitive)
    action = parse_action(action)
    duration = parse_duration(duration)
    if not name:
        name = auto_rule_name(action, duration, operator, operator.type == C.RULE_TYPE_LIST)
    if not description:
        desc_bits = []
        if conn.get("dst_host"):
            desc_bits.append(str(conn.get("dst_host")))
        elif conn.get("dst_ip"):
            desc_bits.append(str(conn.get("dst_ip")))
        if conn.get("dst_port"):
            desc_bits.append(f"port {conn.get('dst_port')}")
        if conn.get("process_path"):
            desc_bits.append(str(conn.get("process_path")))
        description = "Approved by outwatch: " + " ".join(desc_bits)
    rule = new_rule(
        name=name,
        action=action,
        duration=duration,
        operator=operator,
        description=description,
        enabled=enabled,
        precedence=precedence,
        nolog=nolog,
    )
    return rule


# -------------------------------------------------------------- queue helpers
def queue_row_to_connection(row: Any) -> Dict[str, Any]:
    """Convert a queue DB row into the connection dict shape."""
    def _load(value: Any, default: Any) -> Any:
        if not value:
            return default
        try:
            return json.loads(value)
        except Exception:
            return default

    args = str(row["process_args"] or "")
    return {
        "protocol": row["protocol"] or "",
        "src_ip": row["src_ip"] or "",
        "src_port": int(row["src_port"] or 0),
        "dst_ip": row["dst_ip"] or "",
        "dst_host": row["dst_host"] or "",
        "dst_port": int(row["dst_port"] or 0),
        "user_id": int(row["uid"] or 0) if str(row["uid"] or "").lstrip("-").isdigit() else 0,
        "process_id": int(row["pid"] or 0) if str(row["pid"] or "").lstrip("-").isdigit() else 0,
        "process_path": row["process_path"] or "",
        "process_cwd": row["process_cwd"] or "",
        "process_args": args.split(" ") if args else [],
        "process_env": _load(row["process_env"], {}),
        "process_checksums": _load(row["process_checksums"], {}),
        "process_tree": _load(row["process_tree"], []),
    }


def connection_from_proto(conn: ui_pb2.Connection) -> Dict[str, Any]:
    return json_format.MessageToDict(conn, preserving_proto_field_name=True)


def connection_to_proto(conn: Dict[str, Any]) -> ui_pb2.Connection:
    pb = ui_pb2.Connection()
    json_format.ParseDict(conn, pb, ignore_unknown_fields=True)
    return pb
