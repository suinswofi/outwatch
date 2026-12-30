"""System firewall (nftables) configuration helpers.

The daemon represents its system firewall as a SysFirewall protobuf message.
We keep the same JSON structure (proto field names preserved) so the console
can inspect, edit and push it back to the daemon with RELOAD_FW_RULES.
"""

from __future__ import annotations

import copy
import ipaddress
import json
import uuid
from typing import Any, Dict, List, Optional, Tuple

from google.protobuf import json_format

from . import config as C
from .proto import ui_pb2

FW_VERSION = 1
DEFAULT_FAMILY = "inet"
DEFAULT_TABLE = "opensnitch"

POLICIES = ("accept", "drop")
TARGETS = (
    "accept",
    "drop",
    "reject",
    "return",
    "queue",
    "redirect",
    "tproxy",
    "snat",
    "dnat",
    "masquerade",
    "log",
    "stop",
)
HOOKS = ("input", "output", "forward", "prerouting", "postrouting")
OPERATORS = ("==", "!=", ">=", ">", "<=", "<")


# ------------------------------------------------------------------- profiles
def _profile_accept_output() -> Dict[str, Any]:
    return {
        "Name": "accept-mangle-output",
        "Table": DEFAULT_TABLE,
        "Family": DEFAULT_FAMILY,
        "Priority": "",
        "Type": "mangle",
        "Hook": "output",
        "Policy": "accept",
        "Rules": [],
    }


def _profile_accept_input() -> Dict[str, Any]:
    return {
        "Name": "accept-filter-input",
        "Table": DEFAULT_TABLE,
        "Family": DEFAULT_FAMILY,
        "Priority": "",
        "Type": "filter",
        "Hook": "input",
        "Policy": "accept",
        "Rules": [],
    }


def _profile_drop_output() -> Dict[str, Any]:
    return {
        "Name": "drop-mangle-output",
        "Table": DEFAULT_TABLE,
        "Family": DEFAULT_FAMILY,
        "Priority": "",
        "Type": "mangle",
        "Hook": "output",
        "Policy": "drop",
        "Rules": [
            {
                "Enabled": True,
                "Description": "[profile-drop-outbound] allow established,related connections",
                "UUID": "profile-drop-outbound-e1fc1a1c-c21c-11ec-9a2a-3c970e298b0c",
                "Expressions": [
                    {
                        "Statement": {
                            "Op": "",
                            "Name": "ct",
                            "Values": [{"Key": "state", "Value": "established,related"}],
                        }
                    }
                ],
                "Target": "accept",
                "TargetParameters": "",
            }
        ],
    }


def _profile_drop_input() -> Dict[str, Any]:
    return {
        "Name": "drop-filter-input",
        "Table": DEFAULT_TABLE,
        "Family": DEFAULT_FAMILY,
        "Priority": "",
        "Type": "filter",
        "Hook": "input",
        "Policy": "drop",
        "Rules": [
            {
                "Enabled": True,
                "Description": "[profile-drop-inbound] allow localhost connections",
                "UUID": "profile-drop-inbound-2d7e6fe4-c21d-11ec-99a6-3c970e298b0c",
                "Expressions": [
                    {"Statement": {"Op": "", "Name": "iifname", "Values": [{"Key": "lo", "Value": ""}]}}
                ],
                "Target": "accept",
                "TargetParameters": "",
            },
            {
                "Enabled": True,
                "Description": "[profile-drop-inbound] allow established,related connections",
                "UUID": "profile-drop-inbound-e1fc1a1c-c21c-11ec-9a2a-3c970e298b0c",
                "Expressions": [
                    {
                        "Statement": {
                            "Op": "",
                            "Name": "ct",
                            "Values": [
                                {"Key": "state", "Value": "related"},
                                {"Key": "state", "Value": "established"},
                            ],
                        }
                    }
                ],
                "Target": "accept",
                "TargetParameters": "",
            },
        ],
    }


PROFILES = {
    "accept-input": _profile_accept_input,
    "accept-output": _profile_accept_output,
    "drop-input": _profile_drop_input,
    "drop-output": _profile_drop_output,
}


def profile_names() -> List[str]:
    return list(PROFILES.keys())


def get_profile(name: str) -> Dict[str, Any]:
    fn = PROFILES.get(name)
    if fn is None:
        raise ValueError(f"unknown profile '{name}'. Known profiles: {', '.join(PROFILES)}")
    return fn()


# ------------------------------------------------------------- default config
def default_sysfw() -> Dict[str, Any]:
    """Create a sensible default system firewall configuration."""
    chains = [
        _chain_dict("filter_forward", "filter", "forward"),
        _chain_dict("filter_output", "filter", "output"),
        _chain_dict("filter_input", "filter", "input"),
        _chain_dict("filter_prerouting", "filter", "prerouting"),
        _chain_dict("mangle_prerouting", "mangle", "prerouting"),
        _chain_dict("mangle_postrouting", "mangle", "postrouting"),
        _chain_dict("nat_prerouting", "natdest", "prerouting"),
        _chain_dict("nat_postrouting", "natsource", "postrouting"),
        _chain_dict("nat_input", "natsource", "input"),
        _chain_dict("nat_output", "natdest", "output"),
        _chain_dict("mangle_output", "mangle", "output"),
        _chain_dict("mangle_forward", "mangle", "forward"),
    ]
    return {
        "Enabled": False,
        "Version": FW_VERSION,
        "SystemRules": [{"Chains": chains}],
    }


def _chain_dict(
    name: str,
    ctype: str,
    hook: str,
    table: str = DEFAULT_TABLE,
    family: str = DEFAULT_FAMILY,
    policy: str = "accept",
) -> Dict[str, Any]:
    return {
        "Name": name,
        "Table": table,
        "Family": family,
        "Priority": "",
        "Type": ctype,
        "Hook": hook,
        "Policy": policy,
        "Rules": [],
    }


# ----------------------------------------------------------- proto <-> dict
def sysfw_from_proto(pb: ui_pb2.SysFirewall) -> Dict[str, Any]:
    return json_format.MessageToDict(pb, preserving_proto_field_name=True)


def sysfw_to_proto(data: Dict[str, Any]) -> ui_pb2.SysFirewall:
    pb = ui_pb2.SysFirewall()
    json_format.ParseDict(data or {}, pb, ignore_unknown_fields=True)
    return pb


def sysfw_from_json(text: str) -> Dict[str, Any]:
    if not text:
        return default_sysfw()
    try:
        data = json.loads(text)
    except Exception:
        return default_sysfw()
    if not isinstance(data, dict):
        return default_sysfw()
    data.setdefault("Enabled", False)
    data.setdefault("Version", FW_VERSION)
    data.setdefault("SystemRules", [{"Chains": []}])
    return data


def sysfw_to_json(data: Dict[str, Any]) -> str:
    return json.dumps(data, indent=2)


def normalize_sysfw(data: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not data:
        return default_sysfw()
    fw = copy.deepcopy(data)
    fw.setdefault("Enabled", False)
    fw.setdefault("Version", FW_VERSION)
    if not fw.get("SystemRules"):
        fw["SystemRules"] = [{"Chains": []}]
    return fw


# ------------------------------------------------------------ chain/rules access
def iter_chains(fw: Dict[str, Any]):
    for ruleset in fw.get("SystemRules") or []:
        for chain in ruleset.get("Chains") or []:
            yield chain


def find_chain(
    fw: Dict[str, Any],
    name: Optional[str] = None,
    table: Optional[str] = None,
    family: Optional[str] = None,
    ctype: Optional[str] = None,
    hook: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    for chain in iter_chains(fw):
        if name is not None and chain.get("Name") != name:
            continue
        if table is not None and chain.get("Table") != table:
            continue
        if family is not None and chain.get("Family") != family:
            continue
        if ctype is not None and chain.get("Type") != ctype:
            continue
        if hook is not None and chain.get("Hook") != hook:
            continue
        return chain
    return None


def ensure_chain(
    fw: Dict[str, Any],
    ctype: str,
    hook: str,
    table: str = DEFAULT_TABLE,
    family: str = DEFAULT_FAMILY,
    name: Optional[str] = None,
) -> Dict[str, Any]:
    name = name or f"{ctype}_{hook}"
    chain = find_chain(fw, name=name, table=table, family=family, ctype=ctype, hook=hook)
    if chain is not None:
        return chain
    chain = _chain_dict(name, ctype, hook, table=table, family=family)
    if not fw.get("SystemRules"):
        fw["SystemRules"] = [{"Chains": []}]
    # Prefer the ruleset that already contains chains (usually the last one).
    target_set = fw["SystemRules"][-1]
    target_set.setdefault("Chains", []).append(chain)
    return chain


def chain_for_direction(direction: str, target: str = "") -> Tuple[str, str, str, str]:
    """Return (name, type, hook, table) for a UI-like direction."""
    d = (direction or "out").lower()
    t = (target or "").lower()
    if d in ("out", "output"):
        if t in ("tproxy", "dnat", "redirect"):
            return ("nat_output", "natdest", "output", "opensnitch")
        return ("mangle_output", "mangle", "output", "opensnitch")
    if d in ("in", "input"):
        return ("filter_input", "filter", "input", "opensnitch")
    if d == "forward":
        return ("mangle_forward", "mangle", "forward", "opensnitch")
    if d == "prerouting":
        return ("nat_prerouting", "natdest", "prerouting", "opensnitch")
    if d == "postrouting":
        return ("nat_postrouting", "natsource", "postrouting", "opensnitch")
    raise ValueError(f"unknown direction '{direction}'")


def get_policy(fw: Dict[str, Any], hook: str, ctype: str, family: str = DEFAULT_FAMILY) -> Optional[str]:
    chain = find_chain(fw, table=DEFAULT_TABLE, family=family, ctype=ctype, hook=hook)
    if chain is None:
        return None
    return chain.get("Policy")


def set_policy(fw: Dict[str, Any], hook: str, ctype: str, policy: str, family: str = DEFAULT_FAMILY) -> bool:
    chain = find_chain(fw, table=DEFAULT_TABLE, family=family, ctype=ctype, hook=hook)
    if chain is None:
        return False
    chain["Policy"] = policy
    return True


def new_fw_rule(
    description: str = "",
    target: str = "accept",
    target_parameters: str = "",
    enabled: bool = True,
    expressions: Optional[List[Dict[str, Any]]] = None,
    rule_uuid: Optional[str] = None,
) -> Dict[str, Any]:
    rule: Dict[str, Any] = {
        "UUID": rule_uuid or str(uuid.uuid4()),
        "Enabled": bool(enabled),
        "Description": description or "",
        "Target": (target or "accept").lower(),
        "TargetParameters": target_parameters or "",
        "Expressions": expressions or [],
    }
    return rule


def new_expression(op: str, name: str, values: List[Tuple[str, str]]) -> Dict[str, Any]:
    return {
        "Statement": {
            "Op": op or "",
            "Name": name or "",
            "Values": [{"Key": str(k), "Value": str(v)} for k, v in values],
        }
    }


def build_expression(
    statement: str,
    value: str,
    op: str = "",
    proto: str = "tcp",
    options: str = "",
) -> Dict[str, Any]:
    """Build a firewall expression from a friendly statement name.

    Supported statements: dport, sport, dest_ip, source_ip, iifname, oifname,
    ct_state, ct_mark, ct_set, meta_mark, meta_set_mark, meta, icmp, icmpv6,
    log, counter, quota, limit, raw.
    """
    st = statement.strip().lower()
    val = value.strip()
    if st == "raw":
        # format: NAME KEY=VALUE[,KEY=VALUE] [op]
        parts = val.split()
        if not parts:
            raise ValueError("raw expression requires 'name key=value ...'")
        name = parts[0]
        key_values: List[Tuple[str, str]] = []
        for token in parts[1:]:
            if "=" in token:
                k, v = token.split("=", 1)
                key_values.append((k, v))
            elif token in OPERATORS:
                op = token
            else:
                key_values.append((token, ""))
        return new_expression(op, name, key_values)
    if st in ("dport", "sport", "dest_port", "source_port"):
        key = "dport" if st in ("dport", "dest_port") else "sport"
        p = (proto or "tcp").lower()
        if p in ("tcp", "udp", "udplite", "sctp", "dccp"):
            if "," in val or "-" in val or val.isdigit():
                return new_expression(op, p, [(key, val.replace(" ", ""))])
        if p in ("tcp,udp", "tcp+udp", "all"):
            return new_expression(op, "meta", [("l4proto", "tcp,udp"), (key, val)])
        return new_expression(op, p, [(key, val)])
    if st in ("dest_ip", "dst_ip", "daddr", "source_ip", "src_ip", "saddr"):
        key = "daddr" if st in ("dest_ip", "dst_ip", "daddr") else "saddr"
        if "/" in val:
            net = ipaddress.ip_network(val, strict=False)
            first, last = str(net[0]), str(net[-1])
            val = f"{first}-{last}"
            name = "ip6" if net.version == 6 else "ip"
        else:
            if "-" in val:
                first = val.split("-", 1)[0]
                name = "ip6" if ":" in first else "ip"
            else:
                ip = ipaddress.ip_address(val)
                name = "ip6" if ip.version == 6 else "ip"
        return new_expression(op, name, [(key, val)])
    if st in ("iifname", "oifname", "input_iface", "output_iface"):
        name = "iifname" if st in ("iifname", "input_iface") else "oifname"
        return new_expression(op, name, [(val, "")])
    if st in ("ct_state", "ctstate", "state"):
        return new_expression(op, "ct", [("state", val.replace(" ", ""))])
    if st in ("ct_mark", "ctmark"):
        return new_expression(op, "ct", [("mark", val)])
    if st == "ct_set":
        return new_expression(op, "ct", [("set", ""), ("mark", val)])
    if st in ("meta_mark", "mark"):
        return new_expression(op, "meta", [("mark", val)])
    if st == "meta_set_mark":
        return new_expression(op, "meta", [("set", ""), ("mark", val)])
    if st == "meta":
        key = options or "mark"
        return new_expression(op, "meta", [(key, val)])
    if st in ("icmp", "icmpv6"):
        return new_expression(op, st, [("type", val.replace(" ", ""))])
    if st == "log":
        values = []
        if val:
            values.append(("prefix", val))
        if options:
            values.append(("level", options))
        return new_expression(op, "log", values)
    if st == "counter":
        values = [("packets", "")]
        if val:
            values.append(("name", val))
        return new_expression(op, "counter", values)
    if st == "quota":
        # value: 10/mbytes or over 10/mbytes
        over = options or "over"
        if "/" in val:
            amount, unit = val.split("/", 1)
        else:
            amount, unit = val, "mbytes"
        return new_expression(op, "quota", [(over, ""), (unit, amount)])
    if st == "limit":
        # value: 10/mbytes/minute
        over = options or "over"
        parts = val.split("/")
        if len(parts) == 3:
            amount, rate, time = parts
        elif len(parts) == 2:
            amount, rate = parts
            time = "second"
        else:
            amount, rate, time = val, "mbytes", "second"
        return new_expression(
            op, "limit", [(over, ""), ("units", amount), ("rate-units", rate), ("time-units", time)]
        )
    raise ValueError(f"unknown firewall statement '{statement}'")


def expression_to_string(expr: Dict[str, Any]) -> str:
    st = expr.get("Statement", {})
    name = st.get("Name", "")
    op = st.get("Op", "")
    values = st.get("Values", []) or []
    parts = []
    for v in values:
        key = v.get("Key", "")
        val = v.get("Value", "")
        if key and val:
            parts.append(f"{key} {val}")
        elif key:
            parts.append(key)
        elif val:
            parts.append(val)
    joiner = f" {op} " if op else " "
    return f"{name}{joiner}{', '.join(parts)}" if parts else name


def rule_to_array(chain: Dict[str, Any], rule: Dict[str, Any], node: str = "") -> Dict[str, Any]:
    return {
        "uuid": rule.get("UUID", ""),
        "node": node,
        "chain": chain.get("Name", ""),
        "table": chain.get("Table", ""),
        "family": chain.get("Family", ""),
        "type": chain.get("Type", ""),
        "hook": chain.get("Hook", ""),
        "policy": chain.get("Policy", ""),
        "enabled": bool(rule.get("Enabled", False)),
        "description": rule.get("Description", ""),
        "expressions": " ; ".join(expression_to_string(e) for e in rule.get("Expressions", []) or []),
        "target": rule.get("Target", ""),
        "target_parameters": rule.get("TargetParameters", ""),
        "position": rule.get("Position", 0),
    }


def list_rules(fw: Dict[str, Any], node: str = "") -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for chain in iter_chains(fw):
        for idx, rule in enumerate(chain.get("Rules") or []):
            row = rule_to_array(chain, rule, node)
            row["index"] = idx
            rows.append(row)
    return rows


def find_rule(fw: Dict[str, Any], rule_uuid: str) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    for chain in iter_chains(fw):
        for rule in chain.get("Rules") or []:
            if rule.get("UUID") == rule_uuid:
                return chain, rule
    return None, None


def is_duplicated(fw: Dict[str, Any], chain: Dict[str, Any], rule: Dict[str, Any]) -> bool:
    for existing in chain.get("Rules") or []:
        if existing.get("UUID") == rule.get("UUID"):
            return True
        a = copy.deepcopy(existing)
        b = copy.deepcopy(rule)
        a.pop("UUID", None)
        b.pop("UUID", None)
        if json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True):
            return True
    return False


def add_rule(fw: Dict[str, Any], rule: Dict[str, Any], chain: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
    if chain is None:
        raise ValueError("chain is required")
    if is_duplicated(fw, chain, rule):
        return False, "duplicated"
    chain.setdefault("Rules", []).append(rule)
    return True, ""


def update_rule(fw: Dict[str, Any], rule_uuid: str, new_rule: Dict[str, Any]) -> Tuple[bool, str]:
    chain, rule = find_rule(fw, rule_uuid)
    if chain is None or rule is None:
        return False, "rule not found"
    new_rule["UUID"] = rule_uuid
    idx = chain["Rules"].index(rule)
    chain["Rules"][idx] = new_rule
    return True, ""


def delete_rule(fw: Dict[str, Any], rule_uuid: str) -> Tuple[bool, str]:
    chain, rule = find_rule(fw, rule_uuid)
    if chain is None or rule is None:
        return False, "rule not found"
    chain["Rules"].remove(rule)
    return True, ""


def set_rule_enabled(fw: Dict[str, Any], rule_uuid: str, enabled: bool) -> Tuple[bool, str]:
    _, rule = find_rule(fw, rule_uuid)
    if rule is None:
        return False, "rule not found"
    rule["Enabled"] = bool(enabled)
    return True, ""


def change_rule_target(fw: Dict[str, Any], rule_uuid: str, target: str) -> Tuple[bool, str]:
    _, rule = find_rule(fw, rule_uuid)
    if rule is None:
        return False, "rule not found"
    rule["Target"] = target.lower()
    return True, ""


def move_rule(fw: Dict[str, Any], rule_uuid: str, delta: int) -> Tuple[bool, str]:
    chain, rule = find_rule(fw, rule_uuid)
    if chain is None or rule is None:
        return False, "rule not found"
    rules = chain.setdefault("Rules", [])
    idx = rules.index(rule)
    new_idx = max(0, min(len(rules) - 1, idx + delta))
    if new_idx == idx:
        return False, "already at boundary"
    rules.pop(idx)
    rules.insert(new_idx, rule)
    return True, ""


def apply_profile(fw: Dict[str, Any], profile: Dict[str, Any]) -> Tuple[bool, str]:
    """Apply a profile (policy + profile rules) to the firewall config."""
    try:
        target = find_chain(
            fw,
            table=profile.get("Table", DEFAULT_TABLE),
            family=profile.get("Family", DEFAULT_FAMILY),
            ctype=profile.get("Type", ""),
            hook=profile.get("Hook", ""),
        )
        if target is None:
            # create the chain if it doesn't exist
            target = _chain_dict(
                profile.get("Name", f"{profile.get('Type')}_{profile.get('Hook')}"),
                profile.get("Type", "filter"),
                profile.get("Hook", "input"),
                table=profile.get("Table", DEFAULT_TABLE),
                family=profile.get("Family", DEFAULT_FAMILY),
                policy=profile.get("Policy", "accept"),
            )
            fw.setdefault("SystemRules", [{"Chains": []}])[-1].setdefault("Chains", []).append(target)
        target["Policy"] = profile.get("Policy", "accept")
        for rule in profile.get("Rules") or []:
            rule = copy.deepcopy(rule)
            if not rule.get("UUID"):
                rule["UUID"] = str(uuid.uuid4())
            if is_duplicated(fw, target, rule):
                continue
            target.setdefault("Rules", []).append(rule)
        return True, ""
    except Exception as exc:
        return False, str(exc)


def delete_profile(fw: Dict[str, Any], profile: Dict[str, Any]) -> Tuple[bool, str]:
    """Remove profile rules and restore accept policy where appropriate."""
    target = find_chain(
        fw,
        table=profile.get("Table", DEFAULT_TABLE),
        family=profile.get("Family", DEFAULT_FAMILY),
        ctype=profile.get("Type", ""),
        hook=profile.get("Hook", ""),
    )
    if target is None:
        return False, "profile chain not found"
    profile_uuids = {r.get("UUID") for r in profile.get("Rules") or [] if r.get("UUID")}
    target["Rules"] = [r for r in target.get("Rules") or [] if r.get("UUID") not in profile_uuids]
    if profile.get("Policy") == "drop":
        target["Policy"] = "accept"
    return True, ""


def allow_service_rule(direction: str, port: str, proto: str = "tcp", description: str = "") -> Dict[str, Any]:
    """Build an allow rule for an inbound/outbound service port."""
    d = (direction or "in").lower()
    if d in ("out", "output"):
        chain_name, ctype, hook, table = chain_for_direction("out", "accept")
        chain_desc = f"allow outbound port {proto}/{port}"
    else:
        chain_name, ctype, hook, table = chain_for_direction("in", "accept")
        chain_desc = f"allow inbound port {proto}/{port}"
    expr = build_expression("dport", port, proto=proto)
    return {
        "chain": {
            "Name": chain_name,
            "Table": table,
            "Family": DEFAULT_FAMILY,
            "Priority": "",
            "Type": ctype,
            "Hook": hook,
            "Policy": "accept",
        },
        "rule": new_fw_rule(
            description=description or chain_desc,
            target="accept",
            expressions=[expr],
            enabled=True,
        ),
    }


def ensure_direction_chain(fw: Dict[str, Any], direction: str, target: str = "") -> Dict[str, Any]:
    name, ctype, hook, table = chain_for_direction(direction, target)
    return ensure_chain(fw, ctype, hook, table=table, name=name)
