"""Interactive numbered-menu console UI (works over SSH, no curses needed)."""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
from typing import Any, Dict, List, Optional

from . import config as C
from . import display as D
from . import firewall as fwmod
from . import rules as R
from .cli import (
    _apply_policy,
    _find_rule,
    _fw_node,
    _parse_fw_expr,
    print_queue,
    print_queue_detail,
    print_rules,
)
from .client import App, OutwatchError
from .db import now_str
from .proto import ui_pb2


# ------------------------------------------------------------------ input helpers
def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default != "" else ""
    try:
        value = input(f"{prompt}{suffix}: ")
    except EOFError:
        print()
        return default
    value = value.strip()
    return value if value != "" else default


def ask_required(prompt: str, default: str = "") -> str:
    while True:
        value = ask(prompt, default)
        if value != "":
            return value
        print("  value is required")


def ask_bool(prompt: str, default: bool = False) -> bool:
    default_s = "Y/n" if default else "y/N"
    value = ask(f"{prompt} ({default_s})", "").lower()
    if value == "":
        return default
    return value in ("y", "yes", "1", "true", "on")


def ask_choice(prompt: str, choices: List[str], default: Optional[str] = None) -> str:
    print(f"  {prompt}:")
    for idx, choice in enumerate(choices, 1):
        marker = " (default)" if default is not None and choice == default else ""
        print(f"    {idx}) {choice}{marker}")
    raw = ask("  choose", default or "")
    if raw in choices:
        return raw
    try:
        idx = int(raw)
        if 1 <= idx <= len(choices):
            return choices[idx - 1]
    except ValueError:
        pass
    if default is not None:
        return default
    return choices[0]


def pause() -> None:
    try:
        input("\nPress Enter to continue...")
    except EOFError:
        print()


def line() -> None:
    print("-" * min(D.terminal_width(), 100))


# ------------------------------------------------------------------ queue menu
def _queue_approve_wizard(app: App, row: Any, action: str) -> Optional[Dict[str, Any]]:
    print_queue_detail(row)
    line()
    selectors_list = [
        "host",
        "ip",
        "network",
        "domain",
        "port",
        "proto",
        "path",
        "exe_name",
        "cmdline",
        "user",
        "pid",
        "md5",
        "sha1",
        "env:NAME",
        "connection",
        "all-fields",
        "regexp:<operand>=<pattern>",
        "src_ip",
        "src_port",
    ]
    print("Available selectors (use names or numbers, comma separated):")
    for idx, name in enumerate(selectors_list, 1):
        print(f"  {idx:2d}) {name:<12} - {R.SELECTOR_HELP.get(name, '')}")
    try:
        default_sel = C.target_selector(app.cfg.get("default_target", C.TARGET_EXECUTABLE))
    except Exception:
        default_sel = "host"
    raw = ask(f"Selectors (e.g. host,path or 1,7; default target: {app.cfg.get('default_target')})", default_sel)
    selectors = []
    for token in R.parse_selectors(raw):
        token = token.strip()
        if token.isdigit() and 1 <= int(token) <= len(selectors_list):
            selectors.append(selectors_list[int(token) - 1])
        else:
            selectors.append(token)
    # allow env variable name prompt
    expanded = []
    for s in selectors:
        if s == "env:NAME":
            expanded.append("env:" + ask_required("  Environment variable name"))
        elif s == "regexp:<operand>=<pattern>":
            operand = ask("  regexp operand (e.g. path, cmdline, host)", "path")
            pattern = ask_required("  regexp pattern")
            expanded.append(f"regexp:{operand}={pattern}")
        else:
            expanded.append(s)
    selectors = expanded
    if action == C.ACTION_ALLOW:
        action = ask_choice("Action", ["allow", "deny", "reject"], default="allow")
    else:
        action = ask_choice("Action", ["deny", "reject"], default=action)
    default_duration = (
        app.cfg.get("queue_approve_duration")
        or app.cfg.get("default_duration")
        or C.DURATION_ALWAYS
    )
    duration = ask_choice(
        "Duration",
        [C.DURATION_ALWAYS, C.DURATION_UNTIL_RESTART, C.DURATION_30M, C.DURATION_1H, C.DURATION_12H, C.DURATION_5M, C.DURATION_15M, C.DURATION_30S, C.DURATION_ONCE],
        default=str(default_duration),
    )
    apply_all = ask_bool("Apply rule to all known nodes?", False)
    name = ask("Rule name (blank = auto)", "")
    description = ask("Description (blank = auto)", "")
    precedence = ask_bool("Give precedence over other rules?", False)
    nolog = ask_bool("Disable logging for matching connections (nolog)?", False)
    sensitive = ask_bool("Case-sensitive matching?", False)
    if not ask_bool("Save and apply this rule?", True):
        return None
    try:
        if action == C.ACTION_ALLOW:
            res = app.approve_queue(
                row["id"], selectors=selectors, action=action, duration=duration,
                apply_all=apply_all, name=name or None, description=description,
                precedence=precedence, nolog=nolog, sensitive=sensitive,
            )
        else:
            res = app.deny_queue(
                row["id"], action=action, selectors=selectors, duration=duration,
                apply_all=apply_all, name=name or None, description=description,
                precedence=precedence, nolog=nolog, sensitive=sensitive,
            )
    except OutwatchError as exc:
        D.error(str(exc))
        return None
    D.success(f"queue item #{row['id']} {res['status']}: rule '{res['rule_name']}'")
    print("  " + R.rule_summary(res["rule"]))
    for removed in res.get("removed_auto_rules", []):
        print(f"  removed automatic default rule: {removed}")
    for addr, r in res.get("results", []):
        if r.get("queued"):
            D.warn(f"{addr}: queued for delivery ({r.get('message','')})")
        elif r.get("ok"):
            D.success(f"{addr}: applied")
        else:
            D.error(f"{addr}: {r.get('error','failed')}")
    return res


def run_queue_menu(app: App) -> None:
    show_status = "pending"
    text_filter = ""
    while True:
        D.print_header(f"Pending connection queue ({app.db.queue_counts()['pending']} pending)")
        rows = app.db.list_queue(status=show_status, limit=100, text=text_filter or None)
        if rows:
            print_queue(rows)
        else:
            print("(no queue items)")
        print()
        print("Commands: [a]pprove ID  [d]eny ID  [r]eject ID  [v]iew ID  dismiss [x] ID  [s]how all  [f]ilter  [c]lear resolved  [0] back")
        cmd = ask("queue>", "").lower()
        if cmd in ("0", "b", "back", "q"):
            return
        if cmd == "":
            continue
        if cmd == "s":
            show_status = "all" if show_status != "all" else "pending"
            continue
        if cmd == "f":
            text_filter = ask("filter text (blank clears)", text_filter)
            continue
        if cmd == "c":
            if ask_bool("Delete resolved (approved/blocked/dismissed) items?", False):
                n = app.db.clear_queue(only_resolved=True)
                D.success(f"removed {n} item(s)")
            continue
        parts = cmd.split()
        op = parts[0]
        if op in ("a", "approve", "d", "deny", "r", "reject", "v", "view", "x", "dismiss") and len(parts) < 2:
            parts.append(ask("  ID"))
        if len(parts) < 2:
            print("unknown command")
            continue
        try:
            qid = int(parts[1])
        except ValueError:
            print("invalid ID")
            continue
        row = app.db.get_queue(qid)
        if row is None:
            D.error(f"queue item not found: {qid}")
            pause()
            continue
        if op in ("v", "view"):
            print_queue_detail(row)
            pause()
        elif op in ("a", "approve"):
            _queue_approve_wizard(app, row, C.ACTION_ALLOW)
            pause()
        elif op in ("d", "deny"):
            _queue_approve_wizard(app, row, C.ACTION_DENY)
            pause()
        elif op in ("r", "reject"):
            _queue_approve_wizard(app, row, C.ACTION_REJECT)
            pause()
        elif op in ("x", "dismiss"):
            app.db.set_queue_status(qid, "dismissed")
            D.success(f"queue item #{qid} dismissed")
            pause()


# ---------------------------------------------------------------- rule wizards
COMMON_OPERANDS = [
    "dest.host",
    "dest.ip",
    "dest.network",
    "dest.port",
    "protocol",
    "process.path",
    "process.command",
    "user.id",
    "process.id",
    "process.hash.md5",
    "process.hash.sha1",
    "source.ip",
    "source.port",
    "process.env.NAME",
    "iface.out",
    "process.parent.path",
]


def _ask_condition() -> ui_pb2.Operator:
    print("  Operand choices:")
    for idx, operand in enumerate(COMMON_OPERANDS, 1):
        print(f"    {idx:2d}) {operand}")
    print("    c) custom operand")
    raw = ask("  operand (name or number)", "1")
    if raw.isdigit() and 1 <= int(raw) <= len(COMMON_OPERANDS):
        operand = COMMON_OPERANDS[int(raw) - 1]
    elif raw == "c":
        operand = ask_required("  custom operand (e.g. process.env.HOME)")
    else:
        operand = raw
    if operand == "process.env.NAME":
        operand = "process.env." + ask_required("  environment variable name")
    operand = R.normalize_operand(operand)
    op_type = ask_choice("  Match type", [C.RULE_TYPE_SIMPLE, C.RULE_TYPE_REGEXP, C.RULE_TYPE_NETWORK, C.RULE_TYPE_RANGE, C.RULE_TYPE_LISTS], default=C.RULE_TYPE_SIMPLE)
    if op_type == C.RULE_TYPE_LISTS:
        data = ask_required("  List directory path")
    elif op_type == C.RULE_TYPE_NETWORK:
        data = ask_required("  Network CIDR (e.g. 10.0.0.0/8)")
    elif op_type == C.RULE_TYPE_RANGE:
        data = ask_required("  Range (e.g. 1000-2000)")
    elif op_type == C.RULE_TYPE_REGEXP:
        data = ask_required("  Regular expression")
    else:
        data = ask_required("  Value")
    sensitive = ask_bool("  Case sensitive?", False)
    return R.new_operator(op_type, operand, data, sensitive)


def rule_add_wizard(app: App, node: Optional[str] = None) -> int:
    print(D.colorize("Add rule", "bold"))
    action = ask_choice("Action", ["allow", "deny", "reject"], default="allow")
    duration = ask_choice(
        "Duration",
        list(C.DURATIONS),
        default=str(app.cfg.get("default_duration", C.DURATION_ALWAYS)),
    )
    description = ask("Description", "")
    conditions = [_ask_condition()]
    while ask_bool("Add another condition (AND)?", False):
        conditions.append(_ask_condition())
    if len(conditions) == 1:
        operator = conditions[0]
    else:
        operator = R.new_operator(C.RULE_TYPE_LIST, C.OPERAND_LIST, "", False, conditions)
    name = ask("Rule name (blank = auto)", "") or R.auto_rule_name(action, duration, operator, operator.type == C.RULE_TYPE_LIST)
    enabled = ask_bool("Enabled?", True)
    precedence = ask_bool("Precedence?", False)
    nolog = ask_bool("NoLog?", False)
    nodes = [r["addr"] for r in app.db.list_nodes()]
    apply_all = False
    if nodes and node is None:
        print("  Nodes:")
        for idx, addr in enumerate(nodes, 1):
            print(f"    {idx}) {addr}")
        print("    a) all nodes")
        choice = ask("  apply to", "1")
        if choice.lower() == "a":
            apply_all = True
        else:
            try:
                node = nodes[int(choice) - 1]
            except Exception:
                node = nodes[0]
    try:
        res = app.add_rule_manual(
            name=name, action=action, duration=duration, operator=operator,
            description=description, enabled=enabled, precedence=precedence,
            nolog=nolog, node=node, apply_all=apply_all,
        )
    except OutwatchError as exc:
        D.error(str(exc))
        pause()
        return 1
    D.success(f"rule added: {name}")
    for addr, r in res.get("results", []):
        if r.get("queued"):
            D.warn(f"{addr}: queued ({r.get('message','')})")
        elif r.get("ok"):
            D.success(f"{addr}: applied")
        else:
            D.error(f"{addr}: {r.get('error','failed')}")
    pause()
    return 0


def rule_edit_wizard(app: App, row: Any) -> int:
    rule = R.rule_from_row(row)
    print(D.colorize(f"Edit rule {rule.name} on {row['node']}", "bold"))
    print("Current: " + R.rule_summary(rule))
    rule.name = ask("Name", rule.name)
    rule.description = ask("Description", rule.description)
    rule.action = ask_choice("Action", ["allow", "deny", "reject"], default=rule.action)
    rule.duration = ask_choice("Duration", list(C.DURATIONS), default=rule.duration)
    rule.enabled = ask_bool("Enabled?", rule.enabled)
    rule.precedence = ask_bool("Precedence?", rule.precedence)
    rule.nolog = ask_bool("NoLog?", rule.nolog)
    if ask_bool("Edit conditions?", False):
        conditions = [_ask_condition()]
        while ask_bool("Add another condition (AND)?", False):
            conditions.append(_ask_condition())
        if len(conditions) == 1:
            rule.operator.CopyFrom(conditions[0])
        else:
            rule.operator.CopyFrom(R.new_operator(C.RULE_TYPE_LIST, C.OPERAND_LIST, "", False, conditions))
    errors = R.validate_rule(rule)
    if errors:
        D.error("; ".join(errors))
        pause()
        return 1
    old_name = row["name"]
    try:
        app.db.add_rule_row(R.rule_to_row(rule, row["node"]), replace=True)
        if old_name != rule.name:
            app.db.delete_rule(old_name, row["node"])
        res = app.notify_rule(row["node"], C.ACTION_CHANGE_RULE, rule)
        if old_name != rule.name:
            app.notify_rule(row["node"], C.ACTION_DELETE_RULE, ui_pb2.Rule(name=old_name))
    except Exception as exc:
        D.error(str(exc))
        pause()
        return 1
    D.success(f"rule updated: {rule.name}")
    if res.get("queued"):
        D.warn(f"queued for delivery ({res.get('message','')})")
    elif not res.get("ok"):
        D.error(res.get("error", "failed"))
    pause()
    return 0


def _resolve_rule_row(app: App, name: str) -> Optional[Any]:
    rows = app.db.query("SELECT * FROM rules WHERE name=?", (name,))
    if not rows:
        D.error(f"rule not found: {name}")
        return None
    if len(rows) == 1:
        return rows[0]
    print("Rule exists on multiple nodes:")
    for idx, row in enumerate(rows, 1):
        print(f"  {idx}) {row['node']}")
    choice = ask("choose node", "1")
    try:
        return rows[int(choice) - 1]
    except Exception:
        return rows[0]


def run_rules_menu(app: App) -> None:
    text_filter = ""
    kind = None
    while True:
        D.print_header("Rules")
        rows = app.db.list_rules(text=text_filter or None, kind=kind)
        print_rules(rows)
        print()
        print("Commands: [a]dd  [e]dit NAME  [d]elete NAME  [t]oggle NAME  [c]hange action/duration  [u]plicate NAME  [x] export  [i]mport  [p] apply to node  [f]ilter  [0] back")
        cmd = ask("rules>", "").lower()
        if cmd in ("0", "b", "back", "q"):
            return
        if cmd == "":
            continue
        parts = cmd.split(maxsplit=1)
        op = parts[0]
        arg = parts[1].strip() if len(parts) > 1 else ""
        if op == "a":
            rule_add_wizard(app)
        elif op == "f":
            text_filter = ask("filter text (blank clears)", text_filter)
            kind = ask_choice("Rule kind", ["all", "permanent", "temporary"], default="all")
            if kind == "all":
                kind = None
        elif op == "x":
            outdir = ask("output directory", os.path.expanduser("~"))
            try:
                written = app.export_rules(node=None, outdir=outdir)
                D.success(f"exported {len(written)} rule file(s) to {outdir}")
            except Exception as exc:
                D.error(str(exc))
            pause()
        elif op == "i":
            path = ask_required("file or directory to import")
            try:
                res = app.import_rules(path)
                D.success(f"imported {len(res['imported'])} rule(s)")
                for p, err in res["errors"]:
                    D.error(f"{p}: {err}")
            except Exception as exc:
                D.error(str(exc))
            pause()
        elif op in ("e", "d", "t", "c", "u", "p"):
            if not arg:
                arg = ask("  rule name")
            row = _resolve_rule_row(app, arg)
            if row is None:
                pause()
                continue
            if op == "e":
                rule_edit_wizard(app, row)
            elif op == "d":
                if ask_bool(f"Delete rule '{row['name']}' from {row['node']}?", False):
                    try:
                        res = app.delete_rule(row["name"], node=row["node"])
                        D.success("rule deleted")
                        if res.get("queued"):
                            D.warn("queued for delivery")
                        elif not res.get("ok"):
                            D.error(res.get("error", "failed"))
                    except Exception as exc:
                        D.error(str(exc))
                    pause()
            elif op == "t":
                try:
                    res = app.enable_rule(row["name"], row["node"], str(row["enabled"]) != "True")
                    D.success("rule toggled")
                    if res.get("queued"):
                        D.warn("queued for delivery")
                    elif not res.get("ok"):
                        D.error(res.get("error", "failed"))
                except Exception as exc:
                    D.error(str(exc))
                pause()
            elif op == "c":
                field = ask_choice("Field", ["action", "duration", "precedence", "nolog", "description"], default="action")
                if field == "action":
                    value = ask_choice("Value", ["allow", "deny", "reject"], default=row["action"])
                elif field == "duration":
                    value = ask_choice("Value", list(C.DURATIONS), default=row["duration"])
                elif field in ("precedence", "nolog"):
                    value = ask_bool("Value?", str(row[field]) == "True")
                else:
                    value = ask("Value", row["description"] or "")
                try:
                    res = app.change_rule_field(row["name"], row["node"], field, value)
                    D.success("rule updated")
                    if res.get("queued"):
                        D.warn("queued for delivery")
                    elif not res.get("ok"):
                        D.error(res.get("error", "failed"))
                except Exception as exc:
                    D.error(str(exc))
                pause()
            elif op == "u":
                new_name = ask("New rule name", f"{row['name']}-duplicated")
                try:
                    rule = R.rule_from_row(row)
                    rule.name = R.unique_rule_name(app.db, new_name, row["node"])
                    res = app.save_and_apply_rule(rule, node=row["node"])
                    D.success(f"rule duplicated: {rule.name}")
                    if res.get("queued"):
                        D.warn("queued for delivery")
                except Exception as exc:
                    D.error(str(exc))
                pause()
            elif op == "p":
                nodes = [r["addr"] for r in app.db.list_nodes()]
                if not nodes:
                    D.error("no nodes known")
                    pause()
                    continue
                for idx, addr in enumerate(nodes, 1):
                    print(f"  {idx}) {addr}")
                choice = ask("target node number", "1")
                try:
                    target = nodes[int(choice) - 1]
                except Exception:
                    target = nodes[0]
                try:
                    rule = R.rule_from_row(row)
                    res = app.save_and_apply_rule(rule, node=target)
                    D.success(f"rule applied to {target}")
                    if res.get("queued"):
                        D.warn("queued for delivery")
                except Exception as exc:
                    D.error(str(exc))
                pause()
        else:
            print("unknown command")


# ---------------------------------------------------------------- nodes menu
def _node_config_menu(app: App, node: str) -> None:
    while True:
        cfg = app.node_config(node)
        D.print_header(f"Node configuration: {node}")
        print(json.dumps(cfg, indent=2, sort_keys=True))
        print()
        print("Commands: set KEY VALUE   [e]dit raw JSON   [a]pply   [0] back")
        cmd = ask("node-config>", "")
        if cmd in ("0", "b", "back", "q"):
            return
        if cmd == "":
            continue
        if cmd.startswith("set "):
            parts = cmd.split(maxsplit=2)
            if len(parts) < 3:
                print("usage: set KEY VALUE")
                continue
            key, raw = parts[1], parts[2]
            cfg[key] = C.parse_value(raw)
            try:
                res = app.save_node_config(node, cfg)
                D.success(f"{key} set")
                if res.get("queued"):
                    D.warn("queued for delivery")
                elif not res.get("ok"):
                    D.error(res.get("error", "failed"))
            except Exception as exc:
                D.error(str(exc))
            continue
        if cmd == "a":
            try:
                res = app.save_node_config(node, cfg)
                D.success("configuration applied")
                if res.get("queued"):
                    D.warn("queued for delivery")
                elif not res.get("ok"):
                    D.error(res.get("error", "failed"))
            except Exception as exc:
                D.error(str(exc))
            pause()
            continue
        if cmd == "e":
            from .cli import _editor_edit, _parse_json_arg

            text = _editor_edit(json.dumps(cfg, indent=2))
            try:
                cfg = _parse_json_arg(text)
                res = app.save_node_config(node, cfg)
                D.success("configuration saved and applied")
                if res.get("queued"):
                    D.warn("queued for delivery")
                elif not res.get("ok"):
                    D.error(res.get("error", "failed"))
            except Exception as exc:
                D.error(str(exc))
            pause()
            continue
        print("unknown command")


def run_nodes_menu(app: App) -> None:
    while True:
        D.print_header("Nodes")
        nodes = app.server_status().get("nodes", [])
        rows = []
        for n in nodes:
            rows.append(
                [
                    n.get("addr", ""), n.get("status", ""), n.get("hostname", ""),
                    n.get("daemon_version", n.get("version", "")), n.get("uptime", ""),
                    n.get("rules", ""), n.get("connections", ""), n.get("dropped", ""),
                    "yes" if n.get("is_firewall_running") else "no", n.get("last_seen", ""),
                ]
            )
        D.print_table(
            ["Node", "Status", "Hostname", "Daemon/Kernel", "Uptime", "Rules", "Cons", "Dropped", "FW", "Last Seen"],
            rows, max_widths={0: 28, 3: 24, 9: 26}, colors={1: D.action_color},
            empty_message="(no nodes known)",
        )
        print()
        print("Commands: [c]onfig ADDR  [i]nterception ADDR on|off  [m]onitor ADDR  [s]how ADDR  [d]elete ADDR  [0] back")
        cmd = ask("nodes>", "").lower()
        if cmd in ("0", "b", "back", "q"):
            return
        if cmd == "":
            continue
        parts = cmd.split()
        op = parts[0]
        if len(parts) < 2:
            print("usage: <command> ADDR")
            continue
        addr = parts[1]
        row = app.db.get_node(addr)
        if row is None and op != "d":
            D.error(f"node not found: {addr}")
            pause()
            continue
        if op in ("c", "config"):
            _node_config_menu(app, addr)
        elif op in ("i", "interception"):
            state = parts[2] if len(parts) > 2 else ask_choice("state", ["on", "off"], default="on")
            try:
                res = app.set_interception(addr, state == "on")
                D.success(f"interception {state} sent")
                if res.get("queued"):
                    D.warn("queued for delivery")
                elif not res.get("ok"):
                    D.error(res.get("error", "failed"))
            except Exception as exc:
                D.error(str(exc))
            pause()
        elif op in ("s", "show"):
            data = dict(row)
            for key in ("config", "firewall"):
                if data.get(key):
                    try:
                        data[key] = json.loads(data[key])
                    except Exception:
                        pass
            D.print_kv(data)
            pause()
        elif op in ("d", "delete"):
            if ask_bool(f"Delete node '{addr}' from database?", False):
                app.db.delete_node(addr)
                D.success("node deleted")
            pause()
        elif op in ("m", "monitor"):
            action = parts[2] if len(parts) > 2 else ask_choice("monitor action", ["show", "start", "stop"], default="show")
            if action == "start":
                res = app.start_task(addr, "node-monitor", {"node": addr, "interval": "5s"})
                D.success("node monitor started")
                if not res.get("ok") and not res.get("queued"):
                    D.error(res.get("error", "failed"))
                pause()
            elif action == "stop":
                res = app.stop_task(addr, "node-monitor", {"node": addr, "interval": "5s"})
                D.success("node monitor stopped")
                pause()
            else:
                rows2 = app.db.get_task_data("node-monitor", node=addr)
                if not rows2:
                    D.warn("no node monitor data; start it first")
                else:
                    data = json.loads(rows2[0]["data"])
                    loads = data.get("Loads") or [0, 0, 0]
                    print(f"Updated: {rows2[0]['updated']}")
                    print(f"Load avg: {loads[0]/100000:.2f}, {loads[1]/100000:.2f}, {loads[2]/100000:.2f}")
                    print(f"RAM: {D.format_bytes(data.get('Totalram',0))} total, {D.format_bytes(data.get('Freeram',0))} free")
                    print(f"Swap: {D.format_bytes(data.get('Totalswap',0))} total, {D.format_bytes(data.get('Freeswap',0))} free")
                    print(f"Processes: {data.get('Procs','')}")
                    print(f"System uptime: {D.format_uptime(data.get('Uptime',0))}")
                pause()
        else:
            print("unknown command")


# --------------------------------------------------------------- events menu
def run_events_menu(app: App) -> None:
    text = ""
    action = None
    while True:
        D.print_header("Connection events")
        rows = app.db.list_connections(limit=100, action=action, text=text or None)
        table = []
        for r in rows:
            table.append(
                [
                    r["id"], r["time"], r["node"], r["action"], r["protocol"],
                    f"{r['src_ip']}:{r['src_port']}", f"{r['dst_ip']}:{r['dst_port']}",
                    r["dst_host"], r["uid"], r["pid"], r["process"], r["process_args"], r["rule"],
                ]
            )
        D.print_table(
            ["ID", "Time", "Node", "Action", "Proto", "Source", "Destination", "Host", "UID", "PID", "Process", "Cmdline", "Rule"],
            table, max_widths={1: 19, 2: 18, 6: 24, 7: 24, 10: 28, 11: 42, 12: 24},
            colors={3: D.action_color}, empty_message="(no events)",
        )
        print()
        print("Commands: [v]iew ID  [n]ew rule from ID  [f]ilter  [a]ction filter  [e]xport CSV  [c]lear  [0] back")
        cmd = ask("events>", "").lower()
        if cmd in ("0", "b", "back", "q"):
            return
        if cmd == "":
            continue
        parts = cmd.split(maxsplit=1)
        op = parts[0]
        arg = parts[1].strip() if len(parts) > 1 else ""
        if op == "f":
            text = ask("filter text (blank clears)", text)
        elif op == "a":
            action = ask_choice("Action filter", ["all", "allow", "deny", "reject"], default="all")
            if action == "all":
                action = None
        elif op == "c":
            if ask_bool("Delete all connection events?", False):
                n = app.db.clear_connections()
                D.success(f"removed {n} events")
            pause()
        elif op == "e":
            out = ask("output CSV file", "connections.csv")
            rows = app.db.list_connections(limit=0, action=action, text=text or None)
            import csv

            cols = ["id", "time", "node", "action", "protocol", "src_ip", "src_port", "dst_ip", "dst_host", "dst_port", "uid", "pid", "process", "process_args", "process_cwd", "rule"]
            with open(out, "w", newline="", encoding="utf-8") as fd:
                w = csv.writer(fd)
                w.writerow(cols)
                for r in rows:
                    w.writerow([r[c] for c in cols])
            D.success(f"exported {len(rows)} events to {out}")
            pause()
        elif op in ("v", "n"):
            if not arg:
                arg = ask("event ID")
            try:
                row = app.db.query_one("SELECT * FROM connections WHERE id=?", (int(arg),))
            except ValueError:
                row = None
            if row is None:
                D.error("event not found")
                pause()
                continue
            if op == "v":
                D.print_kv(dict(row))
                pause()
            else:
                conn = dict(row)
                print("Available selectors: " + ", ".join(R.SELECTOR_HELP.keys()))
                default_sel = app.default_selectors(conn)[0]
                selectors = R.parse_selectors(ask(f"Selectors (default target: {app.cfg.get('default_target')})", default_sel))
                act = ask_choice("Action", ["allow", "deny", "reject"], default="allow")
                duration = ask_choice(
                    "Duration",
                    list(C.DURATIONS),
                    default=str(app.cfg.get("default_duration", C.DURATION_ALWAYS)),
                )
                try:
                    rule = R.build_rule_from_connection(conn, selectors, action=act, duration=duration)
                    res = app.save_and_apply_rule(rule, node=row["node"])
                    D.success(f"rule created: {rule.name}")
                    print("  " + R.rule_summary(rule))
                    if res.get("queued"):
                        D.warn("queued for delivery")
                    elif not res.get("ok"):
                        D.error(res.get("error", "failed"))
                except Exception as exc:
                    D.error(str(exc))
                pause()
        else:
            print("unknown command")


# ---------------------------------------------------------------- stats menu
def run_stats_menu(app: App) -> None:
    while True:
        D.print_header("Statistics")
        status = app.server_status()
        counts = app.db.stats()
        q = app.db.queue_counts()
        print(f"Server: {'running' if status.get('running') else 'not running'}   Connections: {counts['connections']}   Rules: {counts['rules']}   Nodes: {counts['nodes']}   Alerts: {counts['alerts']}")
        print(f"Queue: {q['pending']} pending, {q['approved']} approved, {q['blocked']} blocked, {q['dismissed']} dismissed")
        print("Commands: [1] top hosts  [2] top processes  [3] top addresses  [4] top ports  [5] top users  [c]lear  [0] back")
        cmd = ask("stats>", "").lower()
        if cmd in ("0", "b", "back", "q"):
            return
        mapping = {"1": "hosts", "2": "procs", "3": "addrs", "4": "ports", "5": "users"}
        if cmd in mapping:
            rows = app.db.list_stat_items(mapping[cmd], limit=50)
            D.print_table(["What", "Hits"], [[r["what"], r["hits"]] for r in rows], max_widths={0: 90}, empty_message="(no stats)")
            pause()
        elif cmd == "c":
            if ask_bool("Clear aggregated statistics?", False):
                app.db.clear_stats()
                D.success("statistics cleared")
                pause()


# ------------------------------------------------------------- firewall menu
FW_STATEMENTS = [
    "dport", "sport", "dest_ip", "source_ip", "iifname", "oifname",
    "ct_state", "ct_mark", "ct_set", "meta_mark", "meta_set_mark", "meta",
    "icmp", "icmpv6", "log", "counter", "quota", "limit", "raw",
]


def _fw_add_rule_wizard(app: App, node: str) -> None:
    print(D.colorize("Add firewall rule", "bold"))
    direction = ask_choice("Direction", ["out", "in", "forward", "prerouting", "postrouting"], default="out")
    target = ask_choice("Target", list(fwmod.TARGETS), default="accept")
    description = ask("Description", "")
    target_params = ask("Target parameters (blank if none)", "")
    exprs = []
    while True:
        print("Statements: " + ", ".join(FW_STATEMENTS))
        stmt = ask("Statement", "dport")
        if stmt == "dport" or stmt == "sport":
            value = ask_required("Port(s)")
            proto = ask_choice("Protocol", ["tcp", "udp", "tcp,udp", "udplite", "sctp", "dccp"], default="tcp")
            spec = f"{stmt}:{value}:{proto}"
        elif stmt in ("dest_ip", "source_ip"):
            value = ask_required("IP / CIDR / range")
            spec = f"{stmt}:{value}"
        elif stmt in ("iifname", "oifname"):
            spec = f"{stmt}:{ask_required('Interface')}"
        elif stmt == "ct_state":
            spec = f"ct_state:{ask_required('States (e.g. established,related)')}"
        elif stmt in ("ct_mark", "ct_set", "meta_mark", "meta_set_mark"):
            spec = f"{stmt}:{ask_required('Mark (decimal)')}"
        elif stmt == "meta":
            key = ask("Meta key (mark/l4proto)", "mark")
            spec = f"meta:{ask_required('Value')}:{key}"
        elif stmt in ("icmp", "icmpv6"):
            spec = f"{stmt}:{ask_required('ICMP type(s)')}"
        elif stmt == "log":
            prefix = ask("Log prefix", "outwatch")
            level = ask_choice("Log level", ["info", "warn", "err", "debug", "notice"], default="info")
            spec = f"log:{prefix}:{level}"
        elif stmt == "counter":
            spec = f"counter:{ask('Counter name (optional)', '')}"
        elif stmt in ("quota", "limit"):
            value = ask_required("Value (e.g. 10/mbytes or 10/mbytes/minute)")
            over = ask_choice("Mode", ["over", "until"], default="over")
            spec = f"{stmt}:{value}:{over}"
        elif stmt == "raw":
            spec = f"raw:{ask_required('name key=value ...')}"
        else:
            D.error("unknown statement")
            continue
        try:
            exprs.append(_parse_fw_expr(spec))
        except Exception as exc:
            D.error(str(exc))
            continue
        if not ask_bool("Add another expression?", False):
            break
    enabled = ask_bool("Enabled?", True)
    if not ask_bool("Add and reload firewall?", True):
        return
    try:
        fw = app.get_firewall(node)
        chain_name, ctype, hook, table = fwmod.chain_for_direction(direction, target)
        chain = fwmod.ensure_chain(fw, ctype, hook, table=table, name=chain_name)
        rule = fwmod.new_fw_rule(
            description=description, target=target, target_parameters=target_params,
            enabled=enabled, expressions=exprs,
        )
        ok, err = fwmod.add_rule(fw, rule, chain)
        if not ok:
            raise OutwatchError(err)
        res = app.save_firewall(node, fw, reload=True)
        D.success(f"rule added: {rule['UUID']}")
        if res.get("queued"):
            D.warn("queued for delivery")
        elif not res.get("ok"):
            D.error(res.get("error", "failed"))
    except Exception as exc:
        D.error(str(exc))
    pause()


def run_fw_menu(app: App) -> None:
    node = app.pick_node()
    if not node:
        D.error("no nodes known; connect the OpenSnitch-compatible daemon first")
        pause()
        return
    while True:
        try:
            fw = app.get_firewall(node)
        except Exception as exc:
            D.error(str(exc))
            pause()
            return
        D.print_header(f"System firewall (node: {node})")
        pin = fwmod.get_policy(fw, "input", "filter")
        pout = fwmod.get_policy(fw, "output", "mangle")
        print(
            f"Enabled: {D.color_value(fw.get('Enabled', False))}   Version: {fw.get('Version')}   "
            f"INPUT policy: {D.color_value(pin)}   OUTPUT policy: {D.color_value(pout)}"
        )
        rows = fwmod.list_rules(fw, node)
        table = [[r["chain"], r["enabled"], r["target"], r["target_parameters"], r["expressions"], r["description"], r["uuid"]] for r in rows]
        D.print_table(
            ["Chain", "Enabled", "Target", "Params", "Expressions", "Description", "UUID"],
            table, max_widths={4: 44, 5: 32, 6: 36}, colors={1: D.action_color, 2: D.action_color},
            empty_message="(no firewall rules)",
        )
        print()
        print("Commands: [a]dd rule  [d]elete UUID  [t]oggle UUID  [g]oal target UUID TARGET  [m]ove UUID up|down  [s]ervice in|out  [p]olicy in|out accept|drop  [e]nable/disable fw  [r]eload  [j]son edit  [n]ode  [0] back")
        cmd = ask("fw>", "").lower()
        if cmd in ("0", "b", "back", "q"):
            return
        if cmd == "":
            continue
        parts = cmd.split()
        op = parts[0]
        try:
            if op == "a":
                _fw_add_rule_wizard(app, node)
            elif op in ("e", "enable", "disable"):
                enable = op == "enable" or (op == "e" and ask_bool("Enable firewall?", not fw.get("Enabled", False)))
                res = app.set_firewall_enabled(node, enable)
                D.success(f"firewall {'enabled' if enable else 'disabled'}")
                if res.get("queued"):
                    D.warn("queued for delivery")
                elif not res.get("ok"):
                    D.error(res.get("error", "failed"))
                pause()
            elif op == "r":
                res = app.save_firewall(node, fw, reload=True)
                D.success("firewall reload requested")
                if res.get("queued"):
                    D.warn("queued for delivery")
                elif not res.get("ok"):
                    D.error(res.get("error", "failed"))
                pause()
            elif op == "j":
                from .cli import _editor_edit, _parse_json_arg

                text = _editor_edit(json.dumps(fw, indent=2))
                fw = _parse_json_arg(text)
                res = app.save_firewall(node, fw, reload=True)
                D.success("firewall JSON saved")
                if not res.get("ok") and not res.get("queued"):
                    D.error(res.get("error", "failed"))
                pause()
            elif op == "n":
                nodes = [r["addr"] for r in app.db.list_nodes()]
                for idx, addr in enumerate(nodes, 1):
                    print(f"  {idx}) {addr}")
                choice = ask("node", "1")
                node = nodes[int(choice) - 1]
            elif op == "d":
                if len(parts) < 2:
                    D.error("usage: d UUID")
                else:
                    ok, err = fwmod.delete_rule(fw, parts[1])
                    if not ok:
                        raise OutwatchError(err)
                    res = app.save_firewall(node, fw, reload=True)
                    D.success("rule deleted")
                    if not res.get("ok") and not res.get("queued"):
                        D.error(res.get("error", "failed"))
                    pause()
            elif op in ("t", "toggle"):
                if len(parts) < 2:
                    D.error("usage: t UUID")
                else:
                    _, rule = fwmod.find_rule(fw, parts[1])
                    if rule is None:
                        raise OutwatchError("rule not found")
                    fwmod.set_rule_enabled(fw, parts[1], not rule.get("Enabled", False))
                    res = app.save_firewall(node, fw, reload=True)
                    D.success("rule toggled")
                    if not res.get("ok") and not res.get("queued"):
                        D.error(res.get("error", "failed"))
                    pause()
            elif op in ("g", "goal"):
                if len(parts) < 3:
                    D.error("usage: g UUID TARGET")
                else:
                    ok, err = fwmod.change_rule_target(fw, parts[1], parts[2])
                    if not ok:
                        raise OutwatchError(err)
                    res = app.save_firewall(node, fw, reload=True)
                    D.success("rule target updated")
                    if not res.get("ok") and not res.get("queued"):
                        D.error(res.get("error", "failed"))
                    pause()
            elif op == "m":
                if len(parts) < 3:
                    D.error("usage: m UUID up|down")
                else:
                    ok, err = fwmod.move_rule(fw, parts[1], -1 if parts[2].startswith("u") else 1)
                    if not ok:
                        raise OutwatchError(err)
                    res = app.save_firewall(node, fw, reload=True)
                    D.success("rule moved")
                    if not res.get("ok") and not res.get("queued"):
                        D.error(res.get("error", "failed"))
                    pause()
            elif op == "s":
                direction = parts[1] if len(parts) > 1 else ask_choice("direction", ["in", "out"], default="in")
                port = parts[2] if len(parts) > 2 else ask_required("port")
                proto = parts[3] if len(parts) > 3 else ask_choice("protocol", ["tcp", "udp"], default="tcp")
                spec = fwmod.allow_service_rule(direction, port, proto)
                chain = fwmod.ensure_chain(fw, spec["chain"]["Type"], spec["chain"]["Hook"], table=spec["chain"]["Table"], name=spec["chain"]["Name"])
                ok, err = fwmod.add_rule(fw, spec["rule"], chain)
                if not ok:
                    raise OutwatchError(err)
                res = app.save_firewall(node, fw, reload=True)
                D.success(f"allow {direction} {proto}/{port} added")
                if not res.get("ok") and not res.get("queued"):
                    D.error(res.get("error", "failed"))
                pause()
            elif op == "p":
                direction = parts[1] if len(parts) > 1 else ask_choice("direction", ["in", "out"], default="in")
                policy = parts[2] if len(parts) > 2 else ask_choice("policy", ["accept", "drop"], default="accept")
                res = _apply_policy(app, node, direction, policy)
                D.success(f"policy {direction}={policy} applied")
                if not res.get("ok") and not res.get("queued"):
                    D.error(res.get("error", "failed"))
                pause()
            else:
                print("unknown command")
        except Exception as exc:
            D.error(str(exc))
            pause()


# ------------------------------------------------------------- netstat menu
def run_netstat_menu(app: App) -> None:
    node = app.pick_node()
    if not node:
        D.error("no nodes known; connect the OpenSnitch-compatible daemon first")
        pause()
        return
    while True:
        D.print_header(f"Netstat / sockets monitor (node: {node})")
        rows = app.db.list_sockets(node=node, limit=500)
        table = [
            [r["proc_comm"], r["proc_pid"], r["proto"], f"{r['src_ip']}:{r['src_port']}", f"{r['dst_ip']}:{r['dst_port']}", r["state"], r["uid"], r["iface"], r["family"], r["proc_path"]]
            for r in rows
        ]
        D.print_table(
            ["Comm", "PID", "Proto", "Source", "Destination", "State", "UID", "Iface", "Family", "Path"],
            table, max_widths={3: 24, 4: 24, 9: 32}, empty_message="(no netstat data)",
        )
        print()
        print("Commands: [s]tart  [t]op  [r]efresh  [f]ilter  [n]ode  [c]lear  [0] back")
        cmd = ask("netstat>", "").lower()
        if cmd in ("0", "b", "back", "q"):
            return
        if cmd == "":
            continue
        if cmd in ("s", "start"):
            interval = ask("interval", "5s")
            proto = ask("proto filter (0=all, 6=TCP, 17=UDP)", "0")
            family = ask("family filter (0=all, 2=AF_INET, 10=AF_INET6)", "0")
            state = ask("state filter (0=all, 1=Established, 10=LISTEN)", "0")
            try:
                res = app.start_task(node, "sockets-monitor", {"interval": interval, "state": int(state), "proto": int(proto), "family": int(family)})
                D.success("netstat monitor started")
                if not res.get("ok") and not res.get("queued"):
                    D.error(res.get("error", "failed"))
            except Exception as exc:
                D.error(str(exc))
            pause()
        elif cmd in ("t", "stop"):
            res = app.stop_task(node, "sockets-monitor", {})
            D.success("netstat monitor stopped")
            if not res.get("ok") and not res.get("queued"):
                D.error(res.get("error", "failed"))
            pause()
        elif cmd == "c":
            if ask_bool("Clear cached netstat data?", False):
                app.db.clear_sockets()
                D.success("netstat cache cleared")
            pause()
        elif cmd == "n":
            nodes = [r["addr"] for r in app.db.list_nodes()]
            for idx, addr in enumerate(nodes, 1):
                print(f"  {idx}) {addr}")
            choice = ask("node", "1")
            try:
                node = nodes[int(choice) - 1]
            except Exception:
                pass


# ------------------------------------------------------------- process menu
def run_process_menu(app: App) -> None:
    node = app.pick_node()
    if not node:
        D.error("no nodes known; connect the OpenSnitch-compatible daemon first")
        pause()
        return
    pid = ""
    while True:
        D.print_header(f"Process monitor (node: {node})")
        rows = app.db.get_task_data("process", node=node)
        if rows:
            D.print_table(
                ["PID", "Updated", "Bytes"],
                [[r["key"], r["updated"], len(r["data"] or "")] for r in rows],
                empty_message="(none)",
            )
        else:
            print("(no monitored processes)")
        print()
        print("Commands: [s]tart PID  [t]op PID  [v]iew PID  [n]ode  [0] back")
        cmd = ask("process>", "").lower()
        if cmd in ("0", "b", "back", "q"):
            return
        if cmd == "":
            continue
        parts = cmd.split()
        op = parts[0]
        if op == "n":
            nodes = [r["addr"] for r in app.db.list_nodes()]
            for idx, addr in enumerate(nodes, 1):
                print(f"  {idx}) {addr}")
            choice = ask("node", "1")
            try:
                node = nodes[int(choice) - 1]
            except Exception:
                pass
            continue
        if len(parts) < 2:
            pid = ask("PID", pid or "")
        else:
            pid = parts[1]
        if not pid:
            continue
        if op in ("s", "start"):
            res = app.start_task(node, "pid-monitor", {"interval": "5s", "pid": str(pid)})
            D.success(f"process monitor started for PID {pid}")
            if not res.get("ok") and not res.get("queued"):
                D.error(res.get("error", "failed"))
            pause()
        elif op in ("t", "stop"):
            res = app.stop_task(node, "pid-monitor", {"interval": "5s", "pid": str(pid)})
            D.success(f"process monitor stopped for PID {pid}")
            pause()
        elif op in ("v", "view"):
            rows2 = app.db.get_task_data("process", node=node, key=str(pid))
            if not rows2:
                D.warn("no process data yet")
                pause()
                continue
            proc = json.loads(rows2[0]["data"])
            print(f"Process {proc.get('ID')}  Comm: {proc.get('Comm')}  Path: {proc.get('Path')}")
            print(f"Args: {' '.join(proc.get('Args') or [])}")
            print(f"CWD: {proc.get('CWD')}  UID: {proc.get('UID')}  PPID: {proc.get('PPID')}")
            if proc.get("Checksums"):
                print(f"Checksums: {proc.get('Checksums')}")
            tab = ask_choice(
                "View tab",
                ["status", "descriptors", "iostats", "maps", "stack", "env", "raw"],
                default="status",
            )
            if tab == "status":
                print(proc.get("Status", ""))
            elif tab == "descriptors":
                for d in proc.get("Descriptors") or []:
                    print(f"{d.get('Size','')}  {d.get('ModTime','')}  {d.get('Name','')} -> {d.get('SymLink','')}")
            elif tab == "iostats":
                print(json.dumps(proc.get("IOStats") or {}, indent=2))
            elif tab == "maps":
                print(proc.get("Maps", ""))
            elif tab == "stack":
                print(proc.get("Stack", ""))
            elif tab == "env":
                for k, v in sorted((proc.get("Env") or {}).items()):
                    print(f"{k}={v}")
            else:
                print(json.dumps(proc, indent=2))
            pause()


# ---------------------------------------------------------------- alerts menu
def run_alerts_menu(app: App) -> None:
    while True:
        D.print_header("Alerts")
        rows = app.db.list_alerts(limit=100)
        table = [[r["id"], r["time"], r["node"], r["type"], r["priority"], r["what"], r["action"], r["body"]] for r in rows]
        D.print_table(
            ["ID", "Time", "Node", "Type", "Priority", "What", "Action", "Body"],
            table, max_widths={1: 26, 2: 20, 7: 60}, empty_message="(no alerts)",
        )
        print()
        print("Commands: [v]iew ID  [d]elete ID  [c]lear  [0] back")
        cmd = ask("alerts>", "").lower()
        if cmd in ("0", "b", "back", "q"):
            return
        if cmd == "":
            continue
        parts = cmd.split()
        op = parts[0]
        if op == "c":
            if ask_bool("Delete all alerts?", False):
                app.db.clear_alerts()
                D.success("alerts cleared")
            pause()
        elif op in ("v", "d"):
            if len(parts) < 2:
                parts.append(ask("alert ID"))
            try:
                aid = int(parts[1])
            except ValueError:
                continue
            if op == "v":
                row = app.db.query_one("SELECT * FROM alerts WHERE id=?", (aid,))
                if row is None:
                    D.error("alert not found")
                else:
                    D.print_kv(dict(row))
                pause()
            else:
                app.db.delete_alert(aid)
                D.success("alert deleted")
                pause()


# ------------------------------------------------------------ preferences menu
PREF_GROUPS = {
    "1": (
        "Default options (OpenSnitch-style)",
        ["default_action", "default_duration", "default_target", "timeout"],
    ),
    "2": (
        "Queue / prompt defaults",
        [
            "queue_enabled", "queue_approve_action", "queue_approve_duration",
            "auto_approve", "auto_match_existing_rules", "queue_notify_command",
        ],
    ),
    "3": ("Rule duration filter", ["ignore_rules", "ignore_temporary_rules"]),
    "4": ("Database", ["db_purge_oldest", "db_max_days", "db_purge_interval", "db_jrnl_wal"]),
    "5": (
        "Server / gRPC (restart serve after changes)",
        [
            "ui_socket", "server_max_message_length", "server_max_workers",
            "server_max_clients", "server_keepalive", "server_keepalive_timeout",
            "log_level", "log_file", "auth_type", "auth_ca_cert", "auth_cert", "auth_certkey",
        ],
    ),
    "6": (
        "Notifications / hooks",
        ["notifications_enabled", "notify_command", "notifications_missed_popup_tmpl"],
    ),
    "7": (
        "Interception persistence",
        ["persist_interception_state", "interception_enabled"],
    ),
    "8": ("Display", ["color", "table_width", "stats_refresh_interval"]),
}

DURATION_MENU_CHOICES = [
    C.DURATION_ONCE,
    C.DURATION_30S,
    C.DURATION_5M,
    C.DURATION_15M,
    C.DURATION_30M,
    C.DURATION_1H,
    C.DURATION_12H,
    C.DURATION_UNTIL_RESTART,
    C.DURATION_ALWAYS,
]


def _ask_duration_value(prompt: str, current: str, allow_empty: bool = False) -> str:
    choices = list(DURATION_MENU_CHOICES)
    labels = [c + (" (forever)" if c == C.DURATION_ALWAYS else "") for c in choices]
    if allow_empty:
        labels.insert(0, "(use default_duration)")
        raw = ask_choice(prompt, labels, default="(use default_duration)" if not current else (current + (" (forever)" if current == C.DURATION_ALWAYS else "")))
        if raw == "(use default_duration)":
            return ""
        return raw.replace(" (forever)", "")
    raw = ask_choice(
        prompt,
        labels,
        default=current + (" (forever)" if current == C.DURATION_ALWAYS else ""),
    )
    return raw.replace(" (forever)", "")


def run_default_options_menu(app: App) -> None:
    """Dedicated menu for OpenSnitch-style default action/duration/target."""
    while True:
        D.print_header("Default options (OpenSnitch-style)")
        action = app.cfg.get("default_action", C.ACTION_DENY)
        duration = app.cfg.get("default_duration", C.DURATION_ALWAYS)
        target = app.cfg.get("default_target", C.TARGET_EXECUTABLE)
        try:
            target = C.normalize_target(target)
        except Exception:
            pass
        q_action = app.cfg.get("queue_approve_action", C.ACTION_ALLOW)
        q_duration = app.cfg.get("queue_approve_duration", "") or "(uses default_duration)"
        timeout = app.cfg.get("timeout", C.DEFAULT_TIMEOUT)
        print(f"  1) Default action          = {action}   (applied to unknown connections; default: deny)")
        print(f"  2) Default duration        = {duration}" + (" (forever)" if duration == C.DURATION_ALWAYS else "") + "   (default: always/forever)")
        label = C.TARGET_LABELS.get(target, "")
        print(f"  3) Default target          = {target} ({label}; selector: {C.target_selector(target)})   (default: executable)")
        print(f"  4) Prompt timeout          = {timeout}s   (compatibility option; outwatch denies immediately and queues)")
        print(f"  5) Queue approve action    = {q_action}   (action used when approving a queue item)")
        print(f"  6) Queue approve duration  = {q_duration}   (blank/empty uses default_duration)")
        print("  7) Queue unknown connections = " + ("enabled" if app.cfg.get("queue_enabled", True) else "disabled"))
        print("  0) Back")
        cmd = ask("defaults>", "0")
        if cmd in ("0", "b", "back", "q", ""):
            return
        try:
            if cmd == "1":
                value = ask_choice("Default action for unknown connections", ["deny", "allow", "reject"], default=str(action))
                app.set_config("default_action", value)
                D.success(f"default_action = {value}")
            elif cmd == "2":
                value = _ask_duration_value("Default duration", str(duration))
                app.set_config("default_duration", value)
                D.success(f"default_duration = {value}")
            elif cmd == "3":
                choices = [f"{t} ({C.TARGET_LABELS.get(t, '')})" for t in C.DEFAULT_TARGETS]
                current_choice = f"{target} ({C.TARGET_LABELS.get(target, '')})"
                raw = ask_choice("Default target", choices, default=current_choice)
                value = raw.split(" ", 1)[0]
                app.set_config("default_target", value)
                D.success(f"default_target = {value} (selector: {C.target_selector(value)})")
            elif cmd == "4":
                raw = ask("Prompt timeout seconds", str(timeout))
                value = int(raw)
                app.set_config("timeout", value)
                D.success(f"timeout = {value}")
            elif cmd == "5":
                value = ask_choice("Queue approve action", ["allow", "deny", "reject"], default=str(q_action))
                app.set_config("queue_approve_action", value)
                D.success(f"queue_approve_action = {value}")
            elif cmd == "6":
                value = _ask_duration_value(
                    "Queue approve duration",
                    "" if app.cfg.get("queue_approve_duration", "") == "" else str(app.cfg.get("queue_approve_duration")),
                    allow_empty=True,
                )
                app.set_config("queue_approve_duration", value)
                D.success(f"queue_approve_duration = {value or '(uses default_duration)'}")
            elif cmd == "7":
                value = ask_bool("Queue unknown connections?", bool(app.cfg.get("queue_enabled", True)))
                app.set_config("queue_enabled", value)
                D.success(f"queue_enabled = {value}")
            else:
                print("unknown choice")
                continue
        except Exception as exc:
            D.error(str(exc))
        pause()


def _pref_edit_group(app: App, group_key: str) -> None:
    title, keys = PREF_GROUPS[group_key]
    while True:
        D.print_header(title)
        for idx, key in enumerate(keys, 1):
            val = app.cfg.get(key)
            if key == "queue_approve_duration" and not val:
                val = "(uses default_duration)"
            print(f"  {idx:2d}) {key} = {json.dumps(val) if isinstance(val, (dict, list)) else val}")
        print("  0) back")
        choice = ask("key number or name to change", "0")
        if choice in ("0", "b", "back", ""):
            return
        key = None
        if choice.isdigit() and 1 <= int(choice) <= len(keys):
            key = keys[int(choice) - 1]
        elif choice in keys:
            key = choice
        if key is None:
            print("unknown key")
            continue
        current = app.cfg.get(key)
        try:
            if key in ("default_action", "queue_approve_action"):
                value = ask_choice(f"New value for {key}", ["deny", "allow", "reject"], default=str(current))
            elif key == "default_duration":
                value = _ask_duration_value(f"New value for {key}", str(current))
            elif key == "queue_approve_duration":
                value = _ask_duration_value(
                    f"New value for {key}",
                    "" if not current else str(current),
                    allow_empty=True,
                )
            elif key == "default_target":
                choices = [f"{t} ({C.TARGET_LABELS.get(t, '')})" for t in C.DEFAULT_TARGETS]
                try:
                    cur_t = C.normalize_target(current)
                except Exception:
                    cur_t = C.TARGET_EXECUTABLE
                raw = ask_choice(
                    f"New value for {key}",
                    choices,
                    default=f"{cur_t} ({C.TARGET_LABELS.get(cur_t, '')})",
                )
                value = raw.split(" ", 1)[0]
            elif isinstance(current, bool):
                value = ask_bool(f"New value for {key}", current)
            else:
                raw = ask(f"New value for {key} (current: {current})", "")
                if raw == "":
                    continue
                value = C.parse_value(raw)
            app.set_config(key, value)
            D.success(f"{key} = {value}")
        except Exception as exc:
            D.error(str(exc))
        pause()


def run_preferences_menu(app: App) -> None:
    while True:
        D.print_header("Preferences")
        print("  1) Default options (action / duration / target)")
        print("  2) Queue / prompt defaults")
        print("  3) Rule duration filter")
        print("  4) Database settings")
        print("  5) Server / gRPC settings")
        print("  6) Notifications / hooks")
        print("  7) Interception persistence")
        print("  8) Display")
        print("  9) Edit all settings as JSON ($EDITOR)")
        print(" 10) Database maintenance")
        print(" 11) Reset all settings to defaults")
        print("  0) Back")
        cmd = ask("prefs>", "0")
        if cmd in ("0", "b", "back", "q"):
            return
        if cmd == "1":
            run_default_options_menu(app)
        elif cmd in PREF_GROUPS:
            _pref_edit_group(app, cmd)
        elif cmd == "9":
            from .cli import _editor_edit, _parse_json_arg

            text = _editor_edit(json.dumps(app.cfg.as_dict(), indent=2))
            try:
                data = _parse_json_arg(text)
                merged = dict(C.DEFAULT_CONFIG)
                merged.update(data)
                app.cfg.data = merged
                app.cfg._apply_derived_defaults()
                app.cfg.save()
                app.control("reload_config", timeout=2.0)
                D.success("configuration saved")
            except Exception as exc:
                D.error(str(exc))
            pause()
        elif cmd == "10":
            run_db_menu(app)
        elif cmd == "11":
            if ask_bool("Reset all settings to defaults?", False):
                app.cfg.reset()
                app.control("reload_config", timeout=2.0)
                D.success("configuration reset")
                pause()


def run_db_menu(app: App) -> None:
    while True:
        D.print_header("Database maintenance")
        D.print_kv(app.db.stats())
        print("Commands: [p]urge old connections  [v]acuum  [o]ptimize  [c]lear table  [0] back")
        cmd = ask("db>", "").lower()
        if cmd in ("0", "b", "back", "q"):
            return
        if cmd == "p":
            days = ask("max days to keep", str(app.cfg.get("db_max_days", 7)))
            try:
                n = app.purge_oldest(int(days))
                D.success(f"purged {n} record(s)")
            except Exception as exc:
                D.error(str(exc))
            pause()
        elif cmd == "v":
            app.db.vacuum()
            D.success("vacuum done")
            pause()
        elif cmd == "o":
            app.db.optimize()
            D.success("optimize done")
            pause()
        elif cmd == "c":
            table = ask_choice("Table", ["connections", "alerts", "sockets", "queue", "hosts", "procs", "addrs", "ports", "users"], default="connections")
            if ask_bool(f"Clear table '{table}'?", False):
                app.db.clean_table(table)
                D.success(f"table {table} cleared")
            pause()


# --------------------------------------------------------------- actions menu
def run_actions_menu(app: App) -> None:
    while True:
        D.print_header("Hooks / downloaders / subscriptions")
        print(f"  notify_command       = {app.cfg.get('notify_command','') or '(none)'}")
        print(f"  queue_notify_command = {app.cfg.get('queue_notify_command','') or '(none)'}")
        dls = app.cfg.get("downloaders", []) or []
        subs = app.cfg.get("list_subscriptions", []) or []
        print(f"  downloaders: {len(dls)}   list_subscriptions: {len(subs)}")
        for item in dls:
            print(f"    - downloader {item.get('name')}: every {item.get('interval')} {item.get('units')} ({len(item.get('urls') or [])} urls)")
        for item in subs:
            print(f"    - subscription {item.get('name')}: {item.get('url')} -> {item.get('localfile')}")
        print()
        print("Commands: [h]ooks edit  [a]dd downloader  [s]ubscription add  [r]un downloader NAME  [d]elete NAME  [v]iew results  [0] back")
        cmd = ask("actions>", "").lower()
        if cmd in ("0", "b", "back", "q"):
            return
        if cmd == "":
            continue
        if cmd == "h":
            print("Leave blank to keep current value.")
            nc = ask("notify_command", app.cfg.get("notify_command", ""))
            qc = ask("queue_notify_command", app.cfg.get("queue_notify_command", ""))
            tpl = ask("notifications_missed_popup_tmpl", app.cfg.get("notifications_missed_popup_tmpl", ""))
            app.set_config("notify_command", nc)
            app.set_config("queue_notify_command", qc)
            app.set_config("notifications_missed_popup_tmpl", tpl)
            D.success("hooks updated")
            pause()
        elif cmd in ("a", "s"):
            name = ask_required("name")
            interval = ask("interval", "12")
            units = ask_choice("units", ["seconds", "minutes", "hours", "days"], default="hours")
            if cmd == "a":
                urls = []
                while True:
                    remote = ask("remote URL (blank to finish)", "")
                    if not remote:
                        break
                    localfile = ask_required("local file")
                    urls.append({"remote": remote, "localfile": localfile, "enabled": True})
                items = [i for i in (app.cfg.get("downloaders", []) or []) if i.get("name") != name]
                items.append({"name": name, "interval": C.parse_value(interval), "units": units, "urls": urls})
                app.set_config("downloaders", items)
            else:
                url = ask_required("subscription URL")
                localfile = ask_required("local file")
                items = [i for i in (app.cfg.get("list_subscriptions", []) or []) if i.get("name") != name]
                items.append({"name": name, "url": url, "localfile": localfile, "interval": C.parse_value(interval), "units": units, "enabled": True})
                app.set_config("list_subscriptions", items)
            D.success("saved")
            pause()
        elif cmd == "r":
            name = ask_required("downloader name")
            from .server import DownloaderManager

            mgr = DownloaderManager(app.cfg, app.db, __import__("threading").Event())
            try:
                result = mgr.run_named(name)
                D.print_kv(result)
            except Exception as exc:
                D.error(str(exc))
            pause()
        elif cmd == "d":
            name = ask_required("name to delete")
            for key in ("downloaders", "list_subscriptions"):
                items = app.cfg.get(key, []) or []
                new_items = [i for i in items if i.get("name") != name]
                if len(new_items) != len(items):
                    app.set_config(key, new_items)
                    D.success(f"deleted from {key}: {name}")
            pause()
        elif cmd == "v":
            rows = app.db.get_task_data("downloader")
            if not rows:
                print("(no downloader results)")
            for row in rows:
                print(f"--- {row['key']} ({row['updated']}) ---")
                try:
                    D.print_kv(json.loads(row["data"]))
                except Exception:
                    print(row["data"])
            pause()


# ---------------------------------------------------------------- status menu
def run_status_menu(app: App) -> None:
    while True:
        D.print_header("Server status")
        status = app.server_status()
        D.print_kv(
            {
                "running": status.get("running"),
                "version": status.get("version", C.VERSION),
                "ui_socket": status.get("ui_socket", app.cfg.ui_socket),
                "control_socket": status.get("control_socket", app.cfg.control_socket),
                "config_file": status.get("config_file", app.cfg.config_file),
                "db_file": status.get("db_file", app.cfg.db_file),
                "uptime": D.format_uptime(status.get("uptime", 0)),
                "queue": status.get("queue"),
                "nodes": status.get("nodes", []),
            }
        )
        print()
        print("Commands: [r]efresh  [s]hutdown server  [0] back")
        cmd = ask("status>", "0").lower()
        if cmd in ("0", "b", "back", "q"):
            return
        if cmd == "s":
            if ask_bool("Stop the running outwatchd daemon?", False):
                resp = app.control("shutdown", timeout=3.0)
                if resp and resp.get("ok"):
                    D.success("shutdown requested")
                else:
                    D.error((resp or {}).get("error", "server not running"))
            pause()


# ------------------------------------------------------------------ top menu
def _header(app: App) -> None:
    status = app.server_status()
    running = status.get("running", False)
    q = status.get("queue", {})
    nodes = status.get("nodes", [])
    online = sum(1 for n in nodes if n.get("status") == "online")
    print()
    print(D.colorize("outwatch", "cyan", bold=True) + f" v{C.VERSION}  console for OpenSnitch daemon")
    print(
        f"server: {D.colorize('running' if running else 'not running', 'green' if running else 'yellow')}   "
        f"nodes: {online} online/{len(nodes)} known   "
        f"queue: {D.colorize(str(q.get('pending',0)) + ' pending', 'yellow' if q.get('pending') else 'green')}   "
        f"db: {app.cfg.db_file}"
    )


def run_menu(app: App, start: Optional[str] = None) -> None:
    D.set_color(bool(app.cfg.get("color", True)))
    sections = {
        "queue": run_queue_menu,
        "pending": run_queue_menu,
        "rules": run_rules_menu,
        "nodes": run_nodes_menu,
        "events": run_events_menu,
        "stats": run_stats_menu,
        "fw": run_fw_menu,
        "firewall": run_fw_menu,
        "netstat": run_netstat_menu,
        "process": run_process_menu,
        "alerts": run_alerts_menu,
        "config": run_preferences_menu,
        "preferences": run_preferences_menu,
        "actions": run_actions_menu,
        "db": run_db_menu,
        "status": run_status_menu,
    }
    if start:
        fn = sections.get(start.lower())
        if fn is None:
            D.error(f"unknown menu section: {start}")
        else:
            fn(app)
            return
    while True:
        _header(app)
        q = app.db.queue_counts()
        print()
        print(f"  1) Pending connection queue ({q['pending']} pending)")
        print("  2) Rules")
        print("  3) Nodes")
        print("  4) Connection events")
        print("  5) Statistics")
        print("  6) System firewall")
        print("  7) Netstat / sockets monitor")
        print("  8) Process monitor")
        print("  9) Alerts")
        print(" 10) Preferences")
        print(" 11) Hooks / downloaders / subscriptions")
        print(" 12) Database maintenance")
        print(" 13) Server status")
        print("  0) Quit")
        choice = ask("outwatch>", "0")
        if choice in ("0", "q", "quit", "exit"):
            return
        mapping = {
            "1": run_queue_menu,
            "2": run_rules_menu,
            "3": run_nodes_menu,
            "4": run_events_menu,
            "5": run_stats_menu,
            "6": run_fw_menu,
            "7": run_netstat_menu,
            "8": run_process_menu,
            "9": run_alerts_menu,
            "10": run_preferences_menu,
            "11": run_actions_menu,
            "12": run_db_menu,
            "13": run_status_menu,
        }
        fn = mapping.get(choice) or sections.get(choice.lower())
        if fn is None:
            print("invalid choice")
            continue
        try:
            fn(app)
        except KeyboardInterrupt:
            print()
            continue
        except Exception as exc:
            D.error(str(exc))
            pause()
