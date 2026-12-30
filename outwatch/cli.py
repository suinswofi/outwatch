"""Command line interface for outwatch."""

from __future__ import annotations

import argparse
import csv
import json
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from . import config as C
from . import display as D
from . import firewall as fwmod
from . import rules as R
from .client import App, OutwatchError
from .db import now_str
from .proto import ui_pb2


# --------------------------------------------------------------------- helpers
def _app(args: argparse.Namespace) -> App:
    app = App.create(
        config_file=getattr(args, "config", None),
        data_dir=getattr(args, "data_dir", None),
        run_dir=getattr(args, "run_dir", None),
        rules_dir=getattr(args, "rules_dir", None),
    )
    D.set_color(bool(app.cfg.get("color", True)))
    return app


def _print_json_if(args: argparse.Namespace, data: Any) -> bool:
    if getattr(args, "json", False):
        D.print_json(data)
        return True
    return False


def _confirm(message: str, yes: bool = False) -> bool:
    if yes:
        return True
    try:
        answer = input(f"{message} [y/N]: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    return answer in ("y", "yes")


def _report_notification(res: Dict[str, Any], label: str = "Applied") -> None:
    if res.get("queued"):
        D.warn(f"{label}: queued for delivery ({res.get('message', 'server offline')})")
        return
    if res.get("ok"):
        if res.get("results"):
            for addr, r in res["results"]:
                if r.get("queued"):
                    D.warn(f"{addr}: queued ({r.get('message','')})")
                elif r.get("ok"):
                    D.success(f"{addr}: {label}")
                else:
                    D.error(f"{addr}: {r.get('error', 'failed')}")
        else:
            D.success(label)
    else:
        D.error(res.get("error", "operation failed"))


def _find_rule(app: App, name: str, node: Optional[str] = None):
    if node:
        row = app.db.get_rule_row(name, node)
        if row is None:
            raise OutwatchError(f"rule not found: {name} on {node}")
        return row
    rows = app.db.query("SELECT * FROM rules WHERE name=?", (name,))
    if not rows:
        raise OutwatchError(f"rule not found: {name}")
    if len(rows) > 1:
        nodes = ", ".join(r["node"] for r in rows)
        raise OutwatchError(f"rule '{name}' exists on multiple nodes ({nodes}); specify --node")
    return rows[0]


def _parse_condition(spec: str) -> ui_pb2.Operator:
    spec = spec.strip()
    op_type = C.RULE_TYPE_SIMPLE
    if "=" in spec:
        left, data = spec.split("=", 1)
        if ":" in left:
            maybe_type, operand = left.split(":", 1)
            if maybe_type in C.RULE_TYPES:
                op_type = maybe_type
            else:
                operand = left
        else:
            operand = left
    elif spec.count(":") >= 2:
        op_type, operand, data = spec.split(":", 2)
    elif ":" in spec:
        operand, data = spec.split(":", 1)
    else:
        raise OutwatchError(f"invalid condition '{spec}'; use operand=value or type:operand=value")
    operand = R.normalize_operand(operand.strip())
    if not operand:
        raise OutwatchError(f"empty operand in condition '{spec}'")
    return R.new_operator(op_type.strip() or C.RULE_TYPE_SIMPLE, operand, data)


def _build_operator_from_args(args: argparse.Namespace) -> ui_pb2.Operator:
    specs: List[str] = []
    for cond in getattr(args, "condition", None) or []:
        specs.append(cond)
    operand = getattr(args, "operand", None)
    data = getattr(args, "data", None)
    if operand is not None:
        op_type = getattr(args, "type", None) or C.RULE_TYPE_SIMPLE
        if data is None:
            if "=" in operand:
                specs.append(f"{op_type}:{operand}" if op_type else operand)
            else:
                raise OutwatchError("--data is required with --operand")
        else:
            specs.append(f"{op_type}:{operand}={data}")
    if not specs:
        raise OutwatchError("no rule conditions given (use --condition or --operand/--data)")
    ops = [_parse_condition(s) for s in specs]
    sensitive = bool(getattr(args, "sensitive", False))
    if len(ops) == 1:
        ops[0].sensitive = sensitive
        return ops[0]
    for op in ops:
        if op.type != C.RULE_TYPE_LIST:
            op.sensitive = sensitive
    return R.new_operator(C.RULE_TYPE_LIST, C.OPERAND_LIST, "", False, ops)


def _parse_fw_expr(spec: str) -> Dict[str, Any]:
    """Parse CLI firewall expression specs like 'dport:443' or 'ct_state:established,related'."""
    spec = spec.strip()
    if not spec:
        raise OutwatchError("empty firewall expression")
    op = ""
    parts = spec.split(":")
    statement = parts[0]
    value = parts[1] if len(parts) > 1 else ""
    option = parts[2] if len(parts) > 2 else ""
    if statement == "raw":
        value = spec.split(":", 1)[1] if ":" in spec else ""
        return fwmod.build_expression("raw", value, op)
    if statement in ("dport", "sport", "dest_port", "source_port"):
        return fwmod.build_expression(statement, value, op, proto=option or "tcp")
    if statement in ("log",):
        return fwmod.build_expression("log", value, op, options=option or "info")
    if statement in ("quota", "limit", "meta"):
        return fwmod.build_expression(statement, value, op, options=option or ("over" if statement != "meta" else "mark"))
    return fwmod.build_expression(statement, value, op, options=option)


def _print_rule(rule: ui_pb2.Rule, as_json: bool = False) -> None:
    if as_json:
        D.print_json(json.loads(R.rule_to_json(rule)))
        return
    print(D.colorize(rule.name, "bold"))
    print(f"  Action:      {D.color_value(rule.action)}")
    print(f"  Duration:    {rule.duration}")
    print(f"  Enabled:     {D.color_value(rule.enabled)}")
    print(f"  Precedence:  {rule.precedence}")
    print(f"  NoLog:       {rule.nolog}")
    print(f"  Description: {rule.description}")
    print(f"  Operator:    {R.operator_to_string(rule.operator)}")
    print(f"  Created:     {datetime.fromtimestamp(rule.created).strftime('%Y-%m-%d %H:%M:%S') if rule.created else ''}")


def _rule_row_values(row: Any) -> List[Any]:
    return [
        row["node"],
        row["name"],
        row["enabled"],
        row["action"],
        row["duration"],
        row["operator_type"],
        row["operator_operand"],
        row["operator_data"],
        row["description"],
        row["precedence"],
        row["nolog"],
        row["created"],
    ]


RULE_HEADERS = [
    "Node", "Name", "Enabled", "Action", "Duration", "Type", "Operand", "Data",
    "Description", "Prec", "NoLog", "Created",
]
RULE_WIDTHS = {0: 22, 1: 28, 7: 34, 8: 30, 11: 19}


def print_rules(rows: List[Any]) -> None:
    D.print_table(
        RULE_HEADERS,
        [_rule_row_values(r) for r in rows],
        max_widths=RULE_WIDTHS,
        colors={2: D.action_color, 3: D.action_color},
        empty_message="(no rules)",
    )


def print_queue(rows: List[Any]) -> None:
    table = []
    for row in rows:
        dest = row["dst_host"] or row["dst_ip"]
        if row["dst_port"] and str(row["dst_port"]) != "0":
            dest = f"{dest}:{row['dst_port']}"
        table.append(
            [
                row["id"],
                row["status"],
                row["hits"],
                row["last_seen"],
                row["node"],
                row["protocol"],
                dest,
                D.uid_to_user(row["uid"]) if str(row["uid"]) not in ("", "0") else str(row["uid"]),
                row["pid"],
                row["process_path"],
                row["process_args"],
                row["rule_name"] or "",
            ]
        )
    D.print_table(
        ["ID", "Status", "Hits", "Last Seen", "Node", "Proto", "Destination", "User", "PID", "Process", "Cmdline", "Rule"],
        table,
        max_widths={3: 19, 4: 20, 6: 30, 7: 16, 9: 28, 10: 42, 11: 28},
        colors={1: D.action_color},
        empty_message="(queue is empty)",
    )


def print_queue_detail(row: Any) -> None:
    print(D.colorize(f"Queue item #{row['id']}", "bold"))
    print(f"  Status:      {D.color_value(row['status'])}")
    print(f"  Node:        {row['node']}")
    print(f"  First seen:  {row['first_seen']}")
    print(f"  Last seen:   {row['last_seen']} (hits: {row['hits']})")
    print(f"  Protocol:    {row['protocol']}")
    print(f"  Source:      {row['src_ip']}:{row['src_port']} (last: {row['last_src_port']})")
    print(f"  Destination: {row['dst_host'] or '-'} / {row['dst_ip']}:{row['dst_port']}")
    print(f"  User:        {D.uid_to_user(row['uid'])}")
    print(f"  PID:         {row['pid']}")
    print(f"  Executable:  {row['process_path']}")
    print(f"  Cmdline:     {row['process_args']}")
    print(f"  CWD:         {row['process_cwd']}")
    if row["rule_name"]:
        print(f"  Rule:        {row['rule_name']} ({row['action']})")
    if row["reviewed_at"]:
        print(f"  Reviewed:    {row['reviewed_at']}")
    try:
        env = json.loads(row["process_env"] or "{}")
        if env:
            print("  Environment:")
            for key in sorted(env):
                print(f"    {key}={env[key]}")
    except Exception:
        pass
    try:
        checksums = json.loads(row["process_checksums"] or "{}")
        if checksums:
            print("  Checksums:")
            for key, value in checksums.items():
                print(f"    {key}: {value}")
    except Exception:
        pass
    try:
        tree = json.loads(row["process_tree"] or "[]")
        if tree:
            print("  Process tree:")
            for item in tree:
                if isinstance(item, dict):
                    print(f"    pid {item.get('value','?')}: {item.get('key','')}")
                else:
                    print(f"    {item}")
    except Exception:
        pass
    print("  Selectors available for approval: " + ", ".join(R.SELECTOR_HELP.keys()))


def _fw_node(app: App, args: argparse.Namespace) -> str:
    node = getattr(args, "node", None) or app.pick_node()
    if not node:
        raise OutwatchError("no nodes known; connect the OpenSnitch-compatible daemon first or pass --node")
    return node


def _parse_json_arg(value: str) -> Dict[str, Any]:
    try:
        data = json.loads(value)
    except Exception as exc:
        raise OutwatchError(f"invalid JSON: {exc}")
    if not isinstance(data, dict):
        raise OutwatchError("JSON value must be an object")
    return data


def _editor_edit(initial: str, suffix: str = ".json") -> str:
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vi"
    fd, path = tempfile.mkstemp(prefix="outwatch-", suffix=suffix)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(initial)
        subprocess.run([*editor.split(), path], check=False)
        with open(path, "r", encoding="utf-8") as f:
            return f.read()
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


# ================================================================== commands
def cmd_serve(args: argparse.Namespace) -> int:
    app = _app(args)
    from .server import run_server

    if getattr(args, "log_level", None):
        app.cfg.set("log_level", args.log_level.upper(), save=False)
    run_server(app.cfg, app.db)
    return 0


def cmd_menu(args: argparse.Namespace) -> int:
    app = _app(args)
    D.set_color(bool(app.cfg.get("color", True)))
    from .menu import run_menu

    run_menu(app, start=getattr(args, "section", None))
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    app = _app(args)
    status = app.server_status()
    if _print_json_if(args, status):
        return 0
    running = status.get("running", False)
    print(f"outwatch: {D.colorize('running' if running else 'not running (offline view)', 'green' if running else 'yellow')}")
    print(f"config:   {app.cfg.config_file}")
    print(f"database: {app.cfg.db_file}")
    print(f"ui sock:  {app.cfg.ui_socket}")
    print(f"ctl sock: {app.cfg.control_socket}")
    if running:
        print(f"uptime:   {D.format_uptime(status.get('uptime', 0))}")
    q = status.get("queue", {})
    print(f"queue:    {q.get('pending',0)} pending, {q.get('approved',0)} approved, {q.get('blocked',0)} blocked, {q.get('dismissed',0)} dismissed")
    nodes = status.get("nodes", [])
    if not nodes:
        print(D.colorize("nodes:    none connected", "yellow"))
        return 0
    rows = []
    for n in nodes:
        rows.append(
            [
                n.get("addr", ""),
                n.get("status", ""),
                n.get("hostname", ""),
                n.get("daemon_version", n.get("version", "")),
                "yes" if n.get("is_firewall_running") else "no",
                n.get("uptime", ""),
                n.get("rules", ""),
                n.get("connections", ""),
                n.get("dropped", ""),
                n.get("last_seen", ""),
            ]
        )
    D.print_table(
        ["Node", "Status", "Hostname", "Kernel/Daemon", "FW", "Uptime", "Rules", "Cons", "Dropped", "Last Seen"],
        rows,
        max_widths={0: 26, 3: 24, 9: 26},
        colors={1: D.action_color},
    )
    return 0


# ------------------------------------------------------------------- queue
def cmd_queue(args: argparse.Namespace) -> int:
    app = _app(args)
    sub = getattr(args, "queue_cmd", None) or "list"
    if sub == "list":
        rows = app.db.list_queue(
            status=getattr(args, "status", "pending"),
            limit=getattr(args, "limit", 100),
            node=getattr(args, "node", None),
            text=getattr(args, "text", None),
        )
        if _print_json_if(args, [dict(r) for r in rows]):
            return 0
        print_queue(rows)
        return 0
    if sub == "show":
        row = app.db.get_queue(args.id)
        if row is None:
            D.error(f"queue item not found: {args.id}")
            return 1
        if _print_json_if(args, dict(row)):
            return 0
        print_queue_detail(row)
        return 0
    if sub in ("approve", "deny", "reject"):
        action = {"approve": C.ACTION_ALLOW, "deny": C.ACTION_DENY, "reject": C.ACTION_REJECT}[sub]
        if getattr(args, "action", None):
            action = R.parse_action(args.action)
        raw_by = getattr(args, "by", None)
        selectors = R.parse_selectors(raw_by) if raw_by else None
        try:
            if action == C.ACTION_ALLOW:
                res = app.approve_queue(
                    args.id,
                    selectors=selectors,
                    action=action,
                    duration=getattr(args, "duration", None),
                    node=getattr(args, "node", None),
                    apply_all=getattr(args, "apply_all", False),
                    name=getattr(args, "name", None),
                    description=getattr(args, "description", "") or "",
                    enabled=not getattr(args, "disabled", False),
                    precedence=getattr(args, "precedence", False),
                    nolog=getattr(args, "nolog", False),
                    sensitive=getattr(args, "sensitive", False),
                    force=getattr(args, "force", False),
                    notify=not getattr(args, "no_notify", False),
                )
            else:
                res = app.deny_queue(
                    args.id,
                    action=action,
                    selectors=selectors,
                    duration=getattr(args, "duration", None),
                    node=getattr(args, "node", None),
                    apply_all=getattr(args, "apply_all", False),
                    name=getattr(args, "name", None),
                    description=getattr(args, "description", "") or "",
                    precedence=getattr(args, "precedence", False),
                    nolog=getattr(args, "nolog", False),
                    sensitive=getattr(args, "sensitive", False),
                    force=getattr(args, "force", False),
                    notify=not getattr(args, "no_notify", False),
                )
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(
            args,
            {
                "rule_name": res["rule_name"],
                "status": res["status"],
                "rule": R.rule_to_dict(res["rule"]),
                "results": res["results"],
                "removed_auto_rules": res.get("removed_auto_rules", []),
            },
        ):
            return 0
        D.success(f"queue item #{args.id} {res['status']}: rule '{res['rule_name']}'")
        print("  " + R.rule_summary(res["rule"]))
        for removed in res.get("removed_auto_rules", []):
            print(f"  removed automatic default rule: {removed}")
        _report_notification(res, "Rule applied")
        return 0 if res.get("ok") else 1
    if sub == "dismiss":
        try:
            app.dismiss_queue(args.id)
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        D.success(f"queue item #{args.id} dismissed")
        return 0
    if sub == "clear":
        if getattr(args, "all", False):
            if not _confirm("Delete ALL queue items?", args.yes):
                return 1
            n = app.db.clear_queue()
        elif getattr(args, "resolved", False):
            if not _confirm("Delete resolved queue items?", args.yes):
                return 1
            n = app.db.clear_queue(only_resolved=True)
        else:
            status = getattr(args, "status", "dismissed")
            if not _confirm(f"Delete queue items with status '{status}'?", args.yes):
                return 1
            n = app.db.clear_queue(status=status)
        D.success(f"removed {n} queue item(s)")
        return 0
    if sub == "counts":
        counts = app.db.queue_counts()
        if _print_json_if(args, counts):
            return 0
        D.print_kv(counts)
        return 0
    if sub == "review":
        from .menu import run_queue_menu

        run_queue_menu(app)
        return 0
    return 1


# ------------------------------------------------------------------- rules
def cmd_rules(args: argparse.Namespace) -> int:
    app = _app(args)
    sub = getattr(args, "rules_cmd", None) or "list"
    if sub == "list":
        rows = app.db.list_rules(
            node=getattr(args, "node", None),
            text=getattr(args, "text", None),
            kind=getattr(args, "kind", None),
            enabled=True if getattr(args, "enabled", False) else (False if getattr(args, "disabled", False) else None),
        )
        if getattr(args, "limit", 0):
            rows = rows[: args.limit]
        if _print_json_if(args, [dict(r) for r in rows]):
            return 0
        print_rules(rows)
        return 0
    if sub == "show":
        try:
            row = _find_rule(app, args.name, getattr(args, "node", None))
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        rule = R.rule_from_row(row)
        if _print_json_if(args, json.loads(R.rule_to_json(rule))):
            return 0
        print(f"Node: {row['node']}")
        _print_rule(rule)
        return 0
    if sub == "add":
        if getattr(args, "interactive", False):
            from .menu import rule_add_wizard

            return rule_add_wizard(app)
        try:
            operator = _build_operator_from_args(args)
            action = R.parse_action(getattr(args, "action", None) or C.ACTION_ALLOW)
            duration = R.parse_duration(getattr(args, "duration", None) or app.cfg.get("default_duration") or C.DURATION_ALWAYS)
            name = getattr(args, "name", None) or R.auto_rule_name(action, duration, operator)
            res = app.add_rule_manual(
                name=name,
                action=action,
                duration=duration,
                operator=operator,
                description=getattr(args, "description", "") or "",
                enabled=not getattr(args, "disabled", False),
                precedence=getattr(args, "precedence", False),
                nolog=getattr(args, "nolog", False),
                node=getattr(args, "node", None),
                apply_all=getattr(args, "apply_all", False),
                notify=not getattr(args, "no_notify", False),
            )
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        names = ", ".join(r.name for _, r in res.get("nodes", []))
        if _print_json_if(args, {"nodes": names, "results": res.get("results", [])}):
            return 0
        D.success(f"rule added: {names}")
        _report_notification(res, "Rule applied")
        return 0 if res.get("ok") else 1
    if sub in ("delete", "rm"):
        try:
            row = _find_rule(app, args.name, getattr(args, "node", None))
            if not _confirm(f"Delete rule '{row['name']}' from {row['node']}?", getattr(args, "yes", False)):
                return 1
            res = app.delete_rule(
                row["name"], node=row["node"], apply_all=getattr(args, "apply_all", False),
                notify=not getattr(args, "no_notify", False),
            )
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, res):
            return 0
        D.success(f"rule deleted: {row['name']}")
        _report_notification(res, "Deletion applied")
        return 0 if res.get("ok") else 1
    if sub in ("enable", "disable"):
        try:
            row = _find_rule(app, args.name, getattr(args, "node", None))
            res = app.enable_rule(
                row["name"], row["node"], sub == "enable",
                notify=not getattr(args, "no_notify", False),
            )
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, res):
            return 0
        D.success(f"rule {sub}d: {row['name']}")
        _report_notification(res, "Rule updated")
        return 0 if res.get("ok") else 1
    if sub == "edit":
        try:
            row = _find_rule(app, args.name, getattr(args, "node", None))
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        rule = R.rule_from_row(row)
        changed = False
        if getattr(args, "interactive", False):
            from .menu import rule_edit_wizard

            return rule_edit_wizard(app, row)
        if getattr(args, "action", None):
            rule.action = R.parse_action(args.action)
            changed = True
        if getattr(args, "duration", None):
            rule.duration = R.parse_duration(args.duration)
            changed = True
        if getattr(args, "description", None) is not None:
            rule.description = args.description
            changed = True
        if getattr(args, "precedence", None) is not None:
            rule.precedence = args.precedence
            changed = True
        if getattr(args, "nolog", None) is not None:
            rule.nolog = args.nolog
            changed = True
        if getattr(args, "enabled", None) is not None:
            rule.enabled = args.enabled
            changed = True
        if getattr(args, "new_name", None):
            old_name = rule.name
            rule.name = args.new_name
            changed = True
        else:
            old_name = rule.name
        if not changed:
            D.warn("nothing to change (pass --action/--duration/--description/--precedence/--nolog/--enabled/--new-name or --interactive)")
            return 0
        try:
            if rule.duration not in app.cfg.duration_filter():
                app.db.add_rule_row(R.rule_to_row(rule, row["node"]), replace=True)
            res = app.notify_rule(row["node"], C.ACTION_CHANGE_RULE, rule) if not getattr(args, "no_notify", False) else {"ok": True}
            if old_name != rule.name:
                app.db.delete_rule(old_name, row["node"])
                stub = ui_pb2.Rule(name=old_name)
                app.notify_rule(row["node"], C.ACTION_DELETE_RULE, stub)
        except Exception as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, {"rule": R.rule_to_dict(rule), "result": res}):
            return 0
        D.success(f"rule updated: {rule.name}")
        _print_rule(rule)
        _report_notification(res, "Rule applied")
        return 0 if res.get("ok") else 1
    if sub == "duplicate":
        try:
            row = _find_rule(app, args.name, getattr(args, "node", None))
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        rule = R.rule_from_row(row)
        base = args.new_name or f"{rule.name}-duplicated"
        rule.name = R.unique_rule_name(app.db, base, row["node"])
        res = app.save_and_apply_rule(
            rule, node=row["node"], apply_all=getattr(args, "apply_all", False),
            notify=not getattr(args, "no_notify", False), unique_name=True,
        )
        if _print_json_if(args, res):
            return 0
        D.success(f"rule duplicated: {rule.name}")
        _report_notification(res, "Rule applied")
        return 0 if res.get("ok") else 1
    if sub == "apply":
        try:
            row = _find_rule(app, args.name, getattr(args, "from_node", None))
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        rule = R.rule_from_row(row)
        target = getattr(args, "node", None)
        if not target and not getattr(args, "all_nodes", False):
            D.error("specify --node TARGET or --all-nodes")
            return 1
        res = app.save_and_apply_rule(
            rule, node=target, apply_all=getattr(args, "all_nodes", False),
            notify=not getattr(args, "no_notify", False),
        )
        if _print_json_if(args, res):
            return 0
        D.success(f"rule '{rule.name}' applied")
        _report_notification(res, "Rule applied")
        return 0 if res.get("ok") else 1
    if sub == "export":
        names = R.parse_selectors(getattr(args, "names", "") or "") if getattr(args, "names", None) else None
        try:
            written = app.export_rules(
                node=getattr(args, "node", None),
                names=names,
                outdir=getattr(args, "out", None),
                single_file=getattr(args, "single_file", False),
            )
        except Exception as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, written):
            return 0
        for path in written:
            print(path)
        D.success(f"exported {len(written)} file(s)")
        return 0
    if sub == "import":
        try:
            res = app.import_rules(
                args.path,
                node=getattr(args, "node", None),
                apply_all=getattr(args, "apply_all", False),
                notify=not getattr(args, "no_notify", False),
            )
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, {"imported": len(res["imported"]), "errors": res["errors"]}):
            return 0
        for path, name, _ in res["imported"]:
            D.success(f"imported {name} from {path}")
        for path, err in res["errors"]:
            D.error(f"{path}: {err}")
        return 0 if res.get("ok") else 1
    return 1


# ------------------------------------------------------------------- nodes
def cmd_nodes(args: argparse.Namespace) -> int:
    app = _app(args)
    sub = getattr(args, "nodes_cmd", None) or "list"
    if sub == "list":
        status = app.server_status()
        nodes = status.get("nodes", [])
        if _print_json_if(args, nodes):
            return 0
        rows = []
        for n in nodes:
            rows.append(
                [
                    n.get("addr", ""),
                    n.get("status", ""),
                    n.get("hostname", ""),
                    n.get("daemon_version", n.get("version", "")),
                    n.get("uptime", ""),
                    n.get("rules", ""),
                    n.get("connections", ""),
                    n.get("dropped", ""),
                    "yes" if n.get("is_firewall_running") else "no",
                    n.get("last_seen", ""),
                ]
            )
        D.print_table(
            ["Node", "Status", "Hostname", "Daemon/Kernel", "Uptime", "Rules", "Cons", "Dropped", "FW", "Last Seen"],
            rows,
            max_widths={0: 28, 3: 24, 9: 26},
            colors={1: D.action_color},
            empty_message="(no nodes known)",
        )
        return 0
    if sub == "show":
        node = args.addr
        row = app.db.get_node(node)
        if row is None:
            D.error(f"node not found: {node}")
            return 1
        data = dict(row)
        for key in ("config", "firewall"):
            if data.get(key):
                try:
                    data[key] = json.loads(data[key])
                except Exception:
                    pass
        if _print_json_if(args, data):
            return 0
        D.print_kv(data)
        return 0
    if sub == "config":
        node = args.addr
        row = app.db.get_node(node)
        if row is None:
            D.error(f"node not found: {node}")
            return 1
        if getattr(args, "edit", False):
            cfg = app.node_config(node)
            text = _editor_edit(json.dumps(cfg, indent=2))
            try:
                cfg = _parse_json_arg(text)
            except OutwatchError as exc:
                D.error(str(exc))
                return 1
            res = app.save_node_config(node, cfg)
            _report_notification(res, "Configuration applied")
            return 0 if res.get("ok") else 1
        if getattr(args, "set", None):
            cfg = app.node_config(node)
            for item in args.set:
                if "=" not in item:
                    D.error(f"invalid assignment (expected KEY=VALUE): {item}")
                    return 1
                key, value = item.split("=", 1)
                cfg[key] = C.parse_value(value)
            res = app.save_node_config(node, cfg)
            if _print_json_if(args, {"config": cfg, "result": res}):
                return 0
            _report_notification(res, "Configuration applied")
            return 0 if res.get("ok") else 1
        cfg = app.node_config(node)
        if _print_json_if(args, cfg):
            return 0
        print(json.dumps(cfg, indent=2, sort_keys=True))
        return 0
    if sub == "interception":
        node = args.addr
        if args.state not in ("on", "off"):
            D.error("state must be 'on' or 'off'")
            return 1
        res = app.set_interception(node, args.state == "on")
        if _print_json_if(args, res):
            return 0
        _report_notification(res, f"Interception {args.state}")
        return 0 if res.get("ok") else 1
    if sub == "delete":
        if not _confirm(f"Delete node '{args.addr}' from the database?", args.yes):
            return 1
        app.db.delete_node(args.addr)
        D.success(f"node deleted: {args.addr}")
        return 0
    if sub == "monitor":
        action = getattr(args, "monitor_cmd", None) or "show"
        node = args.addr or app.pick_node()
        if not node:
            D.error("no node specified and none known")
            return 1
        if action == "start":
            interval = getattr(args, "interval", "5s") or "5s"
            res = app.start_task(node, "node-monitor", {"node": node, "interval": interval})
            if _print_json_if(args, res):
                return 0
            _report_notification(res, "Node monitor started")
            return 0 if res.get("ok") else 1
        if action == "stop":
            res = app.stop_task(node, "node-monitor", {"node": node, "interval": "5s"})
            if _print_json_if(args, res):
                return 0
            _report_notification(res, "Node monitor stopped")
            return 0 if res.get("ok") else 1
        rows = app.db.get_task_data("node-monitor", node=node)
        if not rows:
            D.warn("no node monitor data (start it with: outwatch nodes monitor start NODE)")
            return 1
        data = json.loads(rows[0]["data"])
        if _print_json_if(args, data):
            return 0
        loads = data.get("Loads") or [0, 0, 0]
        print(f"Node: {node}")
        print(f"  Updated:     {rows[0]['updated']}")
        print(f"  Load avg:    {loads[0]/100000:.2f}, {loads[1]/100000:.2f}, {loads[2]/100000:.2f}")
        print(f"  RAM:         {D.format_bytes(data.get('Totalram',0))} total, {D.format_bytes(data.get('Freeram',0))} free")
        print(f"  Swap:        {D.format_bytes(data.get('Totalswap',0))} total, {D.format_bytes(data.get('Freeswap',0))} free")
        print(f"  Processes:   {data.get('Procs','')}")
        print(f"  System up:   {D.format_uptime(data.get('Uptime',0))}")
        return 0
    return 1


# ------------------------------------------------------------------- events
def cmd_events(args: argparse.Namespace) -> int:
    app = _app(args)
    sub = getattr(args, "events_cmd", None) or "list"
    if sub == "list":
        rows = app.db.list_connections(
            limit=getattr(args, "limit", 100),
            action=getattr(args, "action", None),
            node=getattr(args, "node", None),
            text=getattr(args, "text", None),
            where=getattr(args, "where", None),
        )
        if _print_json_if(args, [dict(r) for r in rows]):
            return 0
        table = []
        for r in rows:
            table.append(
                [
                    r["id"], r["time"], r["node"], r["action"], r["protocol"],
                    f"{r['src_ip']}:{r['src_port']}",
                    f"{r['dst_ip']}:{r['dst_port']}",
                    r["dst_host"],
                    r["uid"], r["pid"], r["process"], r["process_args"], r["rule"],
                ]
            )
        D.print_table(
            ["ID", "Time", "Node", "Action", "Proto", "Source", "Destination", "Host", "UID", "PID", "Process", "Cmdline", "Rule"],
            table,
            max_widths={1: 19, 2: 18, 6: 24, 7: 24, 10: 28, 11: 42, 12: 24},
            colors={3: D.action_color},
            empty_message="(no connection events)",
        )
        return 0
    if sub == "show":
        row = app.db.query_one("SELECT * FROM connections WHERE id=?", (args.id,))
        if row is None:
            D.error(f"event not found: {args.id}")
            return 1
        if _print_json_if(args, dict(row)):
            return 0
        D.print_kv(dict(row))
        return 0
    if sub == "clear":
        if not _confirm("Delete all connection events?", args.yes):
            return 1
        n = app.db.clear_connections()
        D.success(f"removed {n} connection event(s)")
        return 0
    if sub == "new-rule":
        row = app.db.query_one("SELECT * FROM connections WHERE id=?", (args.id,))
        if row is None:
            D.error(f"event not found: {args.id}")
            return 1
        conn = dict(row)
        # normalize names for selector builder
        conn["uid"] = row["uid"]
        conn["pid"] = row["pid"]
        selectors = R.parse_selectors(args.by) if args.by else app.default_selectors(conn)
        try:
            rule = R.build_rule_from_connection(
                conn,
                selectors,
                action=args.action or C.ACTION_ALLOW,
                duration=R.parse_duration(args.duration or app.cfg.get("default_duration") or C.DURATION_ALWAYS),
                name=args.name,
                description=args.description or "",
            )
            res = app.save_and_apply_rule(
                rule, node=args.node or row["node"],
                apply_all=args.apply_all, notify=not args.no_notify,
            )
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, res):
            return 0
        D.success(f"rule created from event: {rule.name}")
        _print_rule(rule)
        _report_notification(res, "Rule applied")
        return 0 if res.get("ok") else 1
    if sub == "export":
        rows = app.db.list_connections(
            limit=args.limit, action=args.action, node=args.node, text=args.text, where=args.where
        )
        out = args.out or "connections.csv"
        cols = ["id", "time", "node", "action", "protocol", "src_ip", "src_port", "dst_ip", "dst_host", "dst_port", "uid", "pid", "process", "process_args", "process_cwd", "rule"]
        with open(out, "w", newline="", encoding="utf-8") as fd:
            writer = csv.writer(fd)
            writer.writerow(cols)
            for r in rows:
                writer.writerow([r[c] if c in r.keys() else "" for c in cols])
        D.success(f"exported {len(rows)} events to {out}")
        return 0
    return 1


# ------------------------------------------------------------------- stats
def cmd_stats(args: argparse.Namespace) -> int:
    app = _app(args)
    sub = getattr(args, "stats_cmd", None) or "summary"
    if sub == "summary":
        status = app.server_status()
        counts = app.db.stats()
        data = {
            "server": status,
            "db": counts,
            "queue": app.db.queue_counts(),
        }
        if _print_json_if(args, data):
            return 0
        print(f"Server: {'running' if status.get('running') else 'not running'}")
        print(f"Connections: {counts.get('connections',0)}")
        print(f"Rules:       {counts.get('rules',0)}")
        print(f"Nodes:       {counts.get('nodes',0)}")
        print(f"Alerts:      {counts.get('alerts',0)}")
        print(f"Sockets:     {counts.get('sockets',0)}")
        print(f"Queue:       {app.db.queue_counts()}")
        print(f"DB size:     {D.format_bytes(counts.get('db_size',0))}")
        return 0
    if sub in ("hosts", "procs", "addrs", "ports", "users"):
        rows = app.db.list_stat_items(sub, limit=getattr(args, "limit", 50))
        if _print_json_if(args, [dict(r) for r in rows]):
            return 0
        D.print_table(["What", "Hits"], [[r["what"], r["hits"]] for r in rows], max_widths={0: 80}, empty_message="(no stats)")
        return 0
    if sub == "clear":
        if not _confirm("Clear all aggregated statistics?", args.yes):
            return 1
        app.db.clear_stats()
        D.success("statistics cleared")
        return 0
    return 1


# ----------------------------------------------------------------- firewall
def _apply_policy(app: App, node: str, direction: str, policy: str) -> Dict[str, Any]:
    fw = app.get_firewall(node)
    direction = direction.lower()
    if direction in ("in", "input"):
        ctype, hook = "filter", "input"
    elif direction in ("out", "output"):
        ctype, hook = "mangle", "output"
    else:
        raise OutwatchError("direction must be input/in or output/out")
    if policy not in ("accept", "drop"):
        raise OutwatchError("policy must be accept or drop")
    # ensure chain exists
    fwmod.ensure_chain(fw, ctype, hook, name=f"{ctype}_{hook}")
    fwmod.set_policy(fw, hook, ctype, policy)
    if direction in ("in", "input"):
        if policy == "drop":
            fwmod.apply_profile(fw, fwmod.get_profile("drop-input"))
        else:
            fwmod.delete_profile(fw, fwmod.get_profile("drop-input"))
    else:
        if policy == "drop":
            fwmod.apply_profile(fw, fwmod.get_profile("drop-output"))
        else:
            fwmod.delete_profile(fw, fwmod.get_profile("drop-output"))
    return app.save_firewall(node, fw, reload=True)


def cmd_fw(args: argparse.Namespace) -> int:
    app = _app(args)
    sub = getattr(args, "fw_cmd", None) or "list"
    if sub == "profiles":
        names = fwmod.profile_names()
        if _print_json_if(args, names):
            return 0
        for name in names:
            print(name)
        pdir = "/etc/opensnitchd/system-fw.d/profiles"
        if os.path.isdir(pdir):
            for name in sorted(os.listdir(pdir)):
                if name.endswith(".profile"):
                    print(f"{name} ({os.path.join(pdir, name)})")
        return 0
    try:
        node = _fw_node(app, args)
    except OutwatchError as exc:
        D.error(str(exc))
        return 1
    if sub == "list":
        try:
            fw = app.get_firewall(node)
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        if getattr(args, "raw", False):
            if _print_json_if(args, fw):
                return 0
            print(json.dumps(fw, indent=2))
            return 0
        rows = fwmod.list_rules(fw, node)
        if _print_json_if(args, rows):
            return 0
        if not rows:
            D.warn("no system firewall rules configured for this node")
            return 0
        table = [
            [r["node"], r["chain"], r["enabled"], r["target"], r["target_parameters"], r["expressions"], r["description"], r["uuid"]]
            for r in rows
        ]
        D.print_table(
            ["Node", "Chain", "Enabled", "Target", "Params", "Expressions", "Description", "UUID"],
            table,
            max_widths={0: 20, 5: 44, 6: 32, 7: 36},
            colors={2: D.action_color, 3: D.action_color},
        )
        return 0
    if sub == "status":
        try:
            fw = app.get_firewall(node)
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        row = app.db.get_node(node)
        cfg = app.node_config(node)
        pin = fwmod.get_policy(fw, "input", "filter")
        pout = fwmod.get_policy(fw, "output", "mangle")
        chains = list(fwmod.iter_chains(fw))
        rules = fwmod.list_rules(fw, node)
        backend = cfg.get("Firewall", "nftables")
        data = {
            "node": node,
            "enabled": bool(fw.get("Enabled")),
            "version": fw.get("Version"),
            "backend": backend,
            "input_policy": pin,
            "output_policy": pout,
            "chains": len(chains),
            "rules": len(rules),
            "compatible": backend != "iptables" and int(fw.get("Version") or 0) != 0,
        }
        if _print_json_if(args, data):
            return 0
        D.print_kv(data)
        if not data["compatible"]:
            D.warn("firewall configuration is incompatible or uses iptables; GUI-compatible system rules need nftables and version != 0")
        return 0
    if sub in ("enable", "disable"):
        res = app.set_firewall_enabled(node, sub == "enable")
        if _print_json_if(args, res):
            return 0
        _report_notification(res, f"Firewall {sub}d")
        return 0 if res.get("ok") else 1
    if sub == "policy":
        try:
            res = _apply_policy(app, node, args.direction, args.policy)
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, res):
            return 0
        _report_notification(res, f"Policy {args.direction}={args.policy} applied")
        return 0 if res.get("ok") else 1
    if sub == "rule-add":
        try:
            fw = app.get_firewall(node)
            direction = args.direction or "out"
            target = args.target or "accept"
            chain_name, ctype, hook, table = fwmod.chain_for_direction(direction, target)
            chain = fwmod.ensure_chain(fw, ctype, hook, table=table, name=chain_name)
            exprs = [_parse_fw_expr(e) for e in (args.expr or [])]
            if not exprs:
                raise OutwatchError("at least one --expr is required")
            rule = fwmod.new_fw_rule(
                description=args.description or "",
                target=target,
                target_parameters=args.target_params or "",
                enabled=not args.disabled,
                expressions=exprs,
            )
            ok, err = fwmod.add_rule(fw, rule, chain)
            if not ok:
                raise OutwatchError(err)
            res = app.save_firewall(node, fw, reload=not args.no_reload)
        except (OutwatchError, ValueError) as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, {"rule": rule, "result": res}):
            return 0
        D.success(f"firewall rule added: {rule['UUID']}")
        _report_notification(res, "Firewall reloaded")
        return 0 if res.get("ok") else 1
    if sub == "rule-delete":
        try:
            fw = app.get_firewall(node)
            ok, err = fwmod.delete_rule(fw, args.uuid)
            if not ok:
                raise OutwatchError(err)
            res = app.save_firewall(node, fw, reload=not args.no_reload)
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, res):
            return 0
        D.success("firewall rule deleted")
        _report_notification(res, "Firewall reloaded")
        return 0 if res.get("ok") else 1
    if sub in ("rule-enable", "rule-disable"):
        try:
            fw = app.get_firewall(node)
            ok, err = fwmod.set_rule_enabled(fw, args.uuid, sub == "rule-enable")
            if not ok:
                raise OutwatchError(err)
            res = app.save_firewall(node, fw, reload=not args.no_reload)
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, res):
            return 0
        D.success(f"firewall rule {sub.split('-')[1]}d")
        _report_notification(res, "Firewall reloaded")
        return 0 if res.get("ok") else 1
    if sub == "rule-target":
        try:
            fw = app.get_firewall(node)
            ok, err = fwmod.change_rule_target(fw, args.uuid, args.target)
            if not ok:
                raise OutwatchError(err)
            res = app.save_firewall(node, fw, reload=not args.no_reload)
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, res):
            return 0
        D.success("firewall rule target updated")
        _report_notification(res, "Firewall reloaded")
        return 0 if res.get("ok") else 1
    if sub == "rule-move":
        delta = -1 if args.direction in ("up", "-1") else 1
        try:
            fw = app.get_firewall(node)
            ok, err = fwmod.move_rule(fw, args.uuid, delta)
            if not ok:
                raise OutwatchError(err)
            res = app.save_firewall(node, fw, reload=not args.no_reload)
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, res):
            return 0
        D.success("firewall rule moved")
        _report_notification(res, "Firewall reloaded")
        return 0 if res.get("ok") else 1
    if sub == "service":
        try:
            fw = app.get_firewall(node)
            spec = fwmod.allow_service_rule(args.direction, args.port, args.proto or "tcp", args.description or "")
            chain = fwmod.ensure_chain(
                fw, spec["chain"]["Type"], spec["chain"]["Hook"],
                table=spec["chain"]["Table"], name=spec["chain"]["Name"],
            )
            ok, err = fwmod.add_rule(fw, spec["rule"], chain)
            if not ok:
                raise OutwatchError(err)
            res = app.save_firewall(node, fw, reload=True)
        except (OutwatchError, ValueError) as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, {"rule": spec["rule"], "result": res}):
            return 0
        D.success(f"allow {args.direction} service {args.proto or 'tcp'}/{args.port} added")
        _report_notification(res, "Firewall reloaded")
        return 0 if res.get("ok") else 1
    if sub == "profile-apply":
        try:
            fw = app.get_firewall(node)
            name = args.name
            if os.path.isfile(name):
                with open(name, "r", encoding="utf-8") as fd:
                    data = json.load(fd)
                profile = data.get("Profile", data)
            else:
                profile = fwmod.get_profile(name)
            ok, err = fwmod.apply_profile(fw, profile)
            if not ok:
                raise OutwatchError(err)
            res = app.save_firewall(node, fw, reload=True)
        except (OutwatchError, ValueError) as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, res):
            return 0
        D.success(f"profile applied: {args.name}")
        _report_notification(res, "Firewall reloaded")
        return 0 if res.get("ok") else 1
    if sub == "reload":
        try:
            fw = app.get_firewall(node)
            res = app.save_firewall(node, fw, reload=True)
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, res):
            return 0
        _report_notification(res, "Firewall reloaded")
        return 0 if res.get("ok") else 1
    if sub == "edit":
        try:
            fw = app.get_firewall(node)
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        text = _editor_edit(json.dumps(fw, indent=2))
        try:
            fw = _parse_json_arg(text)
            res = app.save_firewall(node, fw, reload=True)
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        if _print_json_if(args, res):
            return 0
        _report_notification(res, "Firewall reloaded")
        return 0 if res.get("ok") else 1
    return 1


# ------------------------------------------------------------------ netstat
def cmd_netstat(args: argparse.Namespace) -> int:
    app = _app(args)
    sub = getattr(args, "netstat_cmd", None) or "show"
    node = getattr(args, "node", None) or app.pick_node()
    if sub in ("start", "stop"):
        if not node:
            D.error("no node specified and none known")
            return 1
        if sub == "start":
            data = {
                "interval": args.interval or "5s",
                "state": int(args.state),
                "proto": int(args.proto),
                "family": int(args.family),
            }
            res = app.start_task(node, "sockets-monitor", data)
            if _print_json_if(args, res):
                return 0
            _report_notification(res, f"Netstat monitor started on {node}")
            return 0 if res.get("ok") else 1
        res = app.stop_task(node, "sockets-monitor", {})
        if _print_json_if(args, res):
            return 0
        _report_notification(res, f"Netstat monitor stopped on {node}")
        return 0 if res.get("ok") else 1
    if sub == "clear":
        if not _confirm("Clear cached netstat sockets?", getattr(args, "yes", False)):
            return 1
        app.db.clear_sockets()
        D.success("netstat cache cleared")
        return 0
    rows = app.db.list_sockets(node=getattr(args, "node", None), limit=getattr(args, "limit", 500))
    text = (getattr(args, "text", None) or "").lower()
    if text:
        rows = [
            r for r in rows
            if any(text in str(r[k] or "").lower() for k in r.keys())
        ]
    if getattr(args, "state_filter", None) is not None:
        rows = [r for r in rows if str(r["state"]) == str(args.state_filter)]
    if getattr(args, "proto_filter", None) is not None:
        rows = [r for r in rows if str(r["proto"]) == str(args.proto_filter)]
    if getattr(args, "family_filter", None) is not None:
        rows = [r for r in rows if str(r["family"]) == str(args.family_filter)]
    if _print_json_if(args, [dict(r) for r in rows]):
        return 0
    table = []
    for r in rows:
        table.append(
            [
                r["node"], r["proc_comm"], r["proc_pid"], r["proto"],
                f"{r['src_ip']}:{r['src_port']}",
                f"{r['dst_ip']}:{r['dst_port']}",
                r["state"], r["uid"], r["iface"], r["family"], r["proc_path"], r["last_seen"],
            ]
        )
    D.print_table(
        ["Node", "Comm", "PID", "Proto", "Source", "Destination", "State", "UID", "Iface", "Family", "Path", "Seen"],
        table,
        max_widths={0: 18, 4: 24, 5: 24, 10: 30, 11: 19},
        empty_message="(no netstat data; start with: outwatch netstat start --node NODE)",
    )
    return 0


# ------------------------------------------------------------------ process
def cmd_process(args: argparse.Namespace) -> int:
    app = _app(args)
    sub = getattr(args, "process_cmd", None) or "show"
    node = getattr(args, "node", None) or app.pick_node()
    if sub in ("start", "stop"):
        if not node:
            D.error("no node specified and none known")
            return 1
        pid = str(args.pid)
        if sub == "start":
            res = app.start_task(node, "pid-monitor", {"interval": args.interval or "5s", "pid": pid})
            if _print_json_if(args, res):
                return 0
            _report_notification(res, f"Process monitor started for PID {pid} on {node}")
            return 0 if res.get("ok") else 1
        res = app.stop_task(node, "pid-monitor", {"interval": args.interval or "5s", "pid": pid})
        if _print_json_if(args, res):
            return 0
        _report_notification(res, f"Process monitor stopped for PID {pid} on {node}")
        return 0 if res.get("ok") else 1
    pid = str(getattr(args, "pid", "") or "")
    rows = app.db.get_task_data("process", node=node, key=pid) if pid else app.db.get_task_data("process", node=node)
    if not rows:
        D.warn(f"no process data for PID {pid or '*'} (start with: outwatch process start PID --node NODE)")
        return 1
    row = rows[0]
    try:
        proc = json.loads(row["data"])
    except Exception as exc:
        D.error(f"invalid process data: {exc}")
        return 1
    if _print_json_if(args, proc):
        return 0
    tab = (getattr(args, "tab", None) or "status").lower()
    print(D.colorize(f"Process {proc.get('ID', row['key'])} on {row['node']} (updated {row['updated']})", "bold"))
    print(f"  Comm:       {proc.get('Comm','')}")
    print(f"  Path:       {proc.get('Path','')}")
    print(f"  Args:       {' '.join(proc.get('Args') or [])}")
    print(f"  CWD:        {proc.get('CWD','')}")
    print(f"  UID/PPID:   {proc.get('UID','')} / {proc.get('PPID','')}")
    if proc.get("Checksums"):
        print(f"  Checksums:  {proc.get('Checksums')}")
    tree = proc.get("Tree") or []
    if tree:
        print("  Tree:       " + " -> ".join(f"{t.get('key','')} ({t.get('value','')})" for t in reversed(tree)))
    statm = proc.get("Statm") or {}
    if statm:
        pages = 4096
        print(
            f"  Memory:     VIRT {D.format_bytes(statm.get('Size',0)*pages)}, "
            f"RSS {D.format_bytes(statm.get('Resident',0)*pages)}, "
            f"Data {D.format_bytes(statm.get('Data',0)*pages)}, "
            f"Text {D.format_bytes(statm.get('Text',0)*pages)}, "
            f"Lib {D.format_bytes(statm.get('Lib',0)*pages)}"
        )
    if tab == "status":
        print(proc.get("Status", ""))
    elif tab == "descriptors":
        print(f"{'Size':<12}{'Time':<40}{'Name':<8} -> SymLink")
        for d in proc.get("Descriptors") or []:
            print(f"{str(d.get('Size','')):<12}{str(d.get('ModTime','')):<40}{str(d.get('Name','')):<8} -> {d.get('SymLink','')}")
    elif tab == "iostats":
        io = proc.get("IOStats") or {}
        for key, value in io.items():
            print(f"  {key}: {value}")
    elif tab == "maps":
        print(proc.get("Maps", ""))
    elif tab == "stack":
        print(proc.get("Stack", ""))
    elif tab == "env":
        env = proc.get("Env") or {}
        if not env:
            print("<no environment variables>")
        for key in sorted(env):
            print(f"  {key}={env[key]}")
    elif tab == "raw":
        print(json.dumps(proc, indent=2))
    else:
        D.error(f"unknown tab '{tab}' (status, descriptors, iostats, maps, stack, env, raw)")
        return 1
    return 0


# ------------------------------------------------------------------- alerts
def cmd_alerts(args: argparse.Namespace) -> int:
    app = _app(args)
    sub = getattr(args, "alerts_cmd", None) or "list"
    if sub == "list":
        rows = app.db.list_alerts(limit=getattr(args, "limit", 100))
        if _print_json_if(args, [dict(r) for r in rows]):
            return 0
        table = [[r["id"], r["time"], r["node"], r["type"], r["priority"], r["what"], r["action"], r["body"]] for r in rows]
        D.print_table(
            ["ID", "Time", "Node", "Type", "Priority", "What", "Action", "Body"],
            table,
            max_widths={1: 26, 2: 20, 7: 60},
            empty_message="(no alerts)",
        )
        return 0
    if sub == "show":
        row = app.db.query_one("SELECT * FROM alerts WHERE id=?", (args.id,))
        if row is None:
            D.error(f"alert not found: {args.id}")
            return 1
        if _print_json_if(args, dict(row)):
            return 0
        D.print_kv(dict(row))
        return 0
    if sub == "delete":
        app.db.delete_alert(args.id)
        D.success(f"alert deleted: {args.id}")
        return 0
    if sub == "clear":
        if not _confirm("Delete all alerts?", args.yes):
            return 1
        app.db.clear_alerts()
        D.success("alerts cleared")
        return 0
    return 1


# ------------------------------------------------------------------- config
def cmd_config(args: argparse.Namespace) -> int:
    app = _app(args)
    sub = getattr(args, "config_cmd", None) or "list"
    if sub in ("list", "show"):
        data = app.cfg.as_dict()
        if _print_json_if(args, data):
            return 0
        print(json.dumps(data, indent=2, sort_keys=True))
        return 0
    if sub == "defaults":
        from .menu import run_default_options_menu

        run_default_options_menu(app)
        return 0
    if sub == "path":
        data = {
            "config_file": app.cfg.config_file,
            "data_dir": app.cfg.dirs["data_dir"],
            "run_dir": app.cfg.dirs["run_dir"],
            "db_file": app.cfg.db_file,
            "ui_socket": app.cfg.ui_socket,
            "control_socket": app.cfg.control_socket,
        }
        if _print_json_if(args, data):
            return 0
        D.print_kv(data)
        return 0
    if sub == "get":
        if args.key not in app.cfg.data:
            D.error(f"unknown config key: {args.key}")
            return 1
        value = app.cfg.get(args.key)
        if _print_json_if(args, value):
            return 0
        print(json.dumps(value, indent=2) if isinstance(value, (dict, list)) else value)
        return 0
    if sub == "set":
        try:
            value = C.parse_value(args.value)
            app.set_config(args.key, value)
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        D.success(f"{args.key} = {value}")
        return 0
    if sub == "edit":
        text = _editor_edit(json.dumps(app.cfg.as_dict(), indent=2))
        try:
            data = _parse_json_arg(text)
        except OutwatchError as exc:
            D.error(str(exc))
            return 1
        merged = dict(C.DEFAULT_CONFIG)
        merged.update(data)
        app.cfg.data = merged
        app.cfg._apply_derived_defaults()
        app.cfg.save()
        app.control("reload_config", timeout=2.0)
        D.success("configuration saved")
        return 0
    if sub == "reset":
        if not _confirm("Reset configuration to defaults?", args.yes):
            return 1
        app.cfg.reset()
        app.control("reload_config", timeout=2.0)
        D.success("configuration reset")
        return 0
    if sub == "db":
        db_sub = getattr(args, "db_cmd", None) or "stats"
        if db_sub == "stats":
            data = app.db.stats()
            if _print_json_if(args, data):
                return 0
            D.print_kv(data)
            return 0
        if db_sub == "purge":
            days = getattr(args, "days", None)
            n = app.purge_oldest(days)
            D.success(f"purged {n} old connection record(s)")
            return 0
        if db_sub == "vacuum":
            app.db.vacuum()
            D.success("database vacuumed")
            return 0
        if db_sub == "optimize":
            app.db.optimize()
            D.success("database optimized")
            return 0
        if db_sub == "clear":
            if not _confirm(f"Clear table '{args.table}'?", args.yes):
                return 1
            app.db.clean_table(args.table)
            D.success(f"table {args.table} cleared")
            return 0
    return 1


# ------------------------------------------------------------------ actions
def cmd_actions(args: argparse.Namespace) -> int:
    app = _app(args)
    sub = getattr(args, "actions_cmd", None) or "status"
    if sub == "status":
        data = {
            "downloaders": app.cfg.get("downloaders", []),
            "list_subscriptions": app.cfg.get("list_subscriptions", []),
            "notify_command": app.cfg.get("notify_command", ""),
            "queue_notify_command": app.cfg.get("queue_notify_command", ""),
            "results": [dict(r) for r in app.db.get_task_data("downloader")],
        }
        if _print_json_if(args, data):
            return 0
        D.print_kv(data)
        return 0
    if sub == "hooks":
        action = getattr(args, "hooks_cmd", None) or "show"
        if action == "show":
            data = {
                "notifications_enabled": app.cfg.get("notifications_enabled"),
                "notify_command": app.cfg.get("notify_command", ""),
                "queue_notify_command": app.cfg.get("queue_notify_command", ""),
                "notifications_missed_popup_tmpl": app.cfg.get("notifications_missed_popup_tmpl", ""),
            }
            if _print_json_if(args, data):
                return 0
            D.print_kv(data)
            return 0
        if action == "set":
            if args.notify_command is not None:
                app.set_config("notify_command", args.notify_command)
            if args.queue_command is not None:
                app.set_config("queue_notify_command", args.queue_command)
            if args.template is not None:
                app.set_config("notifications_missed_popup_tmpl", args.template)
            D.success("hooks updated")
            return 0
    if sub in ("downloaders", "subscriptions"):
        key = "downloaders" if sub == "downloaders" else "list_subscriptions"
        action = getattr(args, "dl_cmd", None) or "list"
        items = list(app.cfg.get(key, []) or [])
        if action == "list":
            if _print_json_if(args, items):
                return 0
            if not items:
                print("(none)")
            for item in items:
                if sub == "downloaders":
                    urls = item.get("urls") or []
                    print(
                        f"{item.get('name','')}: every {item.get('interval','')} {item.get('units','')} "
                        f"({len(urls)} url(s))"
                    )
                    for u in urls:
                        print(f"    {u.get('remote','')} -> {u.get('localfile','')} enabled={u.get('enabled',True)}")
                else:
                    print(f"{item.get('name','')}: {item.get('url','')} -> {item.get('localfile','')} every {item.get('interval','')} {item.get('units','')}")
            return 0
        if action == "add":
            if sub == "downloaders":
                urls = []
                for spec in args.url or []:
                    if "=" in spec:
                        remote, localfile = spec.split("=", 1)
                    else:
                        remote, localfile = spec, ""
                    urls.append({"remote": remote, "localfile": localfile, "enabled": True})
                item = {
                    "name": args.name,
                    "interval": args.interval or 12,
                    "units": args.units or "hours",
                    "urls": urls,
                }
            else:
                item = {
                    "name": args.name,
                    "url": args.url_single or "",
                    "localfile": args.localfile or "",
                    "interval": args.interval or 12,
                    "units": args.units or "hours",
                    "enabled": True,
                }
            items = [i for i in items if i.get("name") != item["name"]]
            items.append(item)
            app.set_config(key, items)
            D.success(f"{sub[:-1]} saved: {args.name}")
            return 0
        if action == "delete":
            new_items = [i for i in items if i.get("name") != args.name]
            if len(new_items) == len(items):
                D.error(f"not found: {args.name}")
                return 1
            app.set_config(key, new_items)
            D.success(f"deleted: {args.name}")
            return 0
        if action == "run":
            from .server import DownloaderManager

            mgr = DownloaderManager(app.cfg, app.db, __import__("threading").Event())
            try:
                result = mgr.run_named(args.name)
            except ValueError as exc:
                D.error(str(exc))
                return 1
            if _print_json_if(args, result):
                return 0
            D.print_kv(result)
            return 0 if result.get("ok") else 1
    return 1


# -------------------------------------------------------------------- tasks
def cmd_tasks(args: argparse.Namespace) -> int:
    app = _app(args)
    sub = getattr(args, "tasks_cmd", None) or "list"
    if sub == "list":
        rows = app.db.query("SELECT task,node,key,updated,length(data) AS bytes FROM task_data ORDER BY task,node,key")
        if _print_json_if(args, [dict(r) for r in rows]):
            return 0
        D.print_table(
            ["Task", "Node", "Key", "Updated", "Bytes"],
            [[r["task"], r["node"], r["key"], r["updated"], r["bytes"]] for r in rows],
            max_widths={1: 28},
            empty_message="(no task data)",
        )
        return 0
    if sub == "show":
        rows = app.db.get_task_data(args.name, node=getattr(args, "node", None))
        if _print_json_if(args, [dict(r) for r in rows]):
            return 0
        for row in rows:
            print(f"--- {row['task']} node={row['node']} key={row['key']} updated={row['updated']} ---")
            try:
                print(json.dumps(json.loads(row["data"]), indent=2))
            except Exception:
                print(row["data"])
        return 0
    if sub in ("start", "stop"):
        node = getattr(args, "node", None) or app.pick_node()
        if not node:
            D.error("no node specified and none known")
            return 1
        data = _parse_json_arg(args.data or "{}")
        if sub == "start":
            res = app.start_task(node, args.name, data)
        else:
            res = app.stop_task(node, args.name, data)
        if _print_json_if(args, res):
            return 0
        _report_notification(res, f"Task {sub} sent")
        return 0 if res.get("ok") else 1
    if sub == "clear":
        app.db.clear_task_data(task=getattr(args, "name", None), node=getattr(args, "node", None))
        D.success("task data cleared")
        return 0
    return 1


def cmd_setup(args: argparse.Namespace) -> int:
    app = _app(args)
    from . import setup as S

    daemon_config = (
        getattr(args, "daemon_config", None)
        or app.cfg.get("daemon_config_file")
        or S.DEFAULT_DAEMON_CONFIG_PATH
    )
    ui_socket = getattr(args, "ui_socket", None) or app.cfg.ui_socket
    action_raw = getattr(args, "default_action", None) or app.cfg.get("default_action", C.ACTION_DENY)
    default_action = R.parse_action(action_raw)
    if default_action not in C.ACTIONS:
        D.error(f"invalid default action: {action_raw}")
        return 1
    rules_path = app.cfg.get("rules_path", "/etc/opensnitchd/rules")

    if getattr(args, "check", False):
        info = S.check_config(daemon_config, ui_socket, default_action)
        if _print_json_if(args, info):
            return 0 if info["safe_for_existing_ssh"] else 1
        print(f"Daemon config: {info['path']}")
        if not info["exists"]:
            D.warn("daemon config not found (is the OpenSnitch-compatible daemon installed?)")
            return 1
        if info["error"]:
            D.error(f"cannot parse daemon config: {info['error']}")
            return 1
        print(f"  Internal.FlushConnsOnStart: {info['flush_conns_on_start']}")
        print(f"  DefaultAction:              {info['default_action']} (expected {default_action})")
        print(f"  Server.Address:             {info['server_address']} (outwatchd ui_socket: {ui_socket})")
        if info["flush_conns_on_start"]:
            D.error("UNSAFE for existing SSH sessions: Internal.FlushConnsOnStart is true")
            print("  Run: sudo outwatch setup")
            return 1
        if not info["address_matches_ui_socket"]:
            D.warn("Server.Address does not match outwatchd ui_socket; run: sudo outwatch setup")
        if not info["default_action_matches"]:
            D.warn(f"DefaultAction differs from outwatch default ({default_action}); run: sudo outwatch setup")
        D.success("SSH-safe: Internal.FlushConnsOnStart is disabled")
        return 0

    result = S.setup_daemon(
        daemon_config,
        ui_socket,
        default_action,
        rules_path,
        if_exists=getattr(args, "if_exists", False),
        flush_conns_on_start=getattr(args, "flush_conns", False),
        backup=not getattr(args, "no_backup", False),
        dropin=not getattr(args, "no_dropin", False),
        dropin_dir=getattr(args, "dropin_dir", "/etc/systemd/system") or "/etc/systemd/system",
    )
    if result.get("error"):
        if not getattr(args, "quiet", False):
            D.error(result["error"])
        return 1
    if _print_json_if(args, result):
        return 0
    if getattr(args, "quiet", False):
        return 0
    if result.get("skipped"):
        D.warn(f"daemon config not found, nothing to patch: {daemon_config}")
        for path in result.get("dropins", []):
            print(f"  installed systemd drop-in: {path}")
        return 0
    if result["created"]:
        D.success(f"created safe daemon config: {daemon_config}")
    elif result["changed"]:
        D.success(f"updated daemon config: {daemon_config}")
    else:
        D.success(f"daemon config already safe: {daemon_config}")
    if result.get("backup"):
        print(f"  backup: {result['backup']}")
    for key, old, new in result.get("changes", []):
        print(f"  {key}: {old!r} -> {new!r}")
    for path in result.get("dropins", []):
        print(f"  installed systemd drop-in: {path}")
    print()
    print("SSH safety: Internal.FlushConnsOnStart=false (existing SSH sockets will not be killed)")
    print("Next steps:")
    print("  sudo systemctl enable --now outwatchd")
    print("  # outwatchd.service has Wants=opensnitch.service, so systemd starts")
    print("  # the upstream OpenSnitch-compatible daemon service automatically.")
    print("  outwatch status")
    print("  outwatch queue list")
    return 0


def cmd_shutdown(args: argparse.Namespace) -> int:
    app = _app(args)
    resp = app.control("shutdown", timeout=3.0)
    if not resp or not resp.get("ok"):
        D.error((resp or {}).get("error", "server is not running"))
        return 1
    D.success("outwatchd is shutting down")
    return 0


# ================================================================== argparse
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="outwatch",
        description="Headless console UI for the OpenSnitch daemon (outwatch).",
    )
    parser.add_argument("--config", help="path to config.json")
    parser.add_argument("--data-dir", help="override data directory")
    parser.add_argument("--run-dir", help="override runtime/socket directory")
    parser.add_argument("--rules-dir", help="override default rules directory")
    parser.add_argument("--json", action="store_true", help="output JSON where supported")
    parser.add_argument("--version", action="version", version=f"outwatch {C.VERSION}")

    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("serve", aliases=["daemon"], help="run outwatchd, the headless gRPC UI service (also available as the outwatchd command)")
    p.add_argument("--log-level", help="DEBUG, INFO, WARNING, ERROR")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("menu", help="interactive console menu")
    p.add_argument("section", nargs="?", help="optional section: queue, rules, nodes, events, stats, fw, netstat, process, alerts, config, actions")
    p.set_defaults(func=cmd_menu)

    p = sub.add_parser("status", help="show server, node and queue status")
    p.set_defaults(func=cmd_status)

    # queue
    q = sub.add_parser("queue", aliases=["q", "pending"], help="review the pending connection queue")
    qsub = q.add_subparsers(dest="queue_cmd")
    ql = qsub.add_parser("list", help="list queue items")
    ql.add_argument("--status", default="pending", choices=["pending", "approved", "blocked", "dismissed", "all"])
    ql.add_argument("--limit", type=int, default=100)
    ql.add_argument("--node")
    ql.add_argument("--text")
    ql.set_defaults(func=cmd_queue)
    qs = qsub.add_parser("show", help="show full details of a queue item")
    qs.add_argument("id", type=int)
    qs.set_defaults(func=cmd_queue)
    for name in ("approve", "deny", "reject"):
        qa = qsub.add_parser(name, help=f"{name} a queued connection and create a rule")
        qa.add_argument("id", type=int)
        qa.add_argument("--action", choices=["allow", "deny", "reject"], help="action (default depends on subcommand)")
        qa.add_argument("--by", default=None, help="comma separated selectors (default: default_target setting, i.e. executable -> path); supports regexp:<operand>=<pattern>: " + ", ".join(R.SELECTOR_HELP.keys()))
        qa.add_argument("--duration", help="always, until restart, once, 30s, 5m, 15m, 30m, 1h, 12h")
        qa.add_argument("--node", help="node address (defaults to the queue item's node)")
        qa.add_argument("--apply-all", action="store_true")
        qa.add_argument("--name")
        qa.add_argument("--description", default="")
        qa.add_argument("--disabled", action="store_true")
        qa.add_argument("--precedence", action="store_true")
        qa.add_argument("--nolog", action="store_true")
        qa.add_argument("--sensitive", action="store_true")
        qa.add_argument("--force", action="store_true")
        qa.add_argument("--no-notify", action="store_true")
        qa.set_defaults(func=cmd_queue)
    qd = qsub.add_parser("dismiss", help="dismiss a queue item without creating a rule")
    qd.add_argument("id", type=int)
    qd.set_defaults(func=cmd_queue)
    qc = qsub.add_parser("clear", help="clear queue items")
    qc.add_argument("--status", default="dismissed")
    qc.add_argument("--resolved", action="store_true")
    qc.add_argument("--all", action="store_true")
    qc.add_argument("--yes", action="store_true")
    qc.set_defaults(func=cmd_queue)
    qcnt = qsub.add_parser("counts", help="queue counts")
    qcnt.set_defaults(func=cmd_queue)
    qrev = qsub.add_parser("review", help="interactive review of the pending queue")
    qrev.set_defaults(func=cmd_queue)

    # rules
    r = sub.add_parser("rules", help="manage OpenSnitch rules")
    rsub = r.add_subparsers(dest="rules_cmd")
    rl = rsub.add_parser("list", help="list rules")
    rl.add_argument("--node")
    rl.add_argument("--text")
    rl.add_argument("--kind", choices=["permanent", "temporary"])
    rl.add_argument("--enabled", action="store_true")
    rl.add_argument("--disabled", action="store_true")
    rl.add_argument("--limit", type=int, default=0)
    rl.set_defaults(func=cmd_rules)
    rs = rsub.add_parser("show", help="show a rule")
    rs.add_argument("name")
    rs.add_argument("--node")
    rs.set_defaults(func=cmd_rules)
    ra = rsub.add_parser("add", help="add a rule")
    ra.add_argument("--name")
    ra.add_argument("--description", default="")
    ra.add_argument("--action", default="allow", choices=["allow", "deny", "reject"])
    ra.add_argument("--duration", default=None)
    ra.add_argument("--condition", "--and", dest="condition", action="append", help="type:operand=value, e.g. dest.host=example.com or regexp:process.path=^/tmp/test[0-9]+$ (repeatable; multiple become a list/AND rule)")
    ra.add_argument("--operand", help="operand alias, e.g. dest.host or path")
    ra.add_argument("--data", help="operand data")
    ra.add_argument("--type", default="simple", choices=list(C.RULE_TYPES))
    ra.add_argument("--sensitive", action="store_true")
    ra.add_argument("--disabled", action="store_true")
    ra.add_argument("--precedence", action="store_true")
    ra.add_argument("--nolog", action="store_true")
    ra.add_argument("--node")
    ra.add_argument("--apply-all", action="store_true")
    ra.add_argument("--no-notify", action="store_true")
    ra.add_argument("--interactive", action="store_true")
    ra.set_defaults(func=cmd_rules)
    for name in ("delete", "rm", "enable", "disable"):
        rp = rsub.add_parser(name, help=f"{name} a rule")
        rp.add_argument("name")
        rp.add_argument("--node")
        rp.add_argument("--apply-all", action="store_true")
        rp.add_argument("--no-notify", action="store_true")
        rp.add_argument("--yes", action="store_true")
        rp.set_defaults(func=cmd_rules)
    re_ = rsub.add_parser("edit", help="edit rule fields")
    re_.add_argument("name")
    re_.add_argument("--node")
    re_.add_argument("--action", choices=["allow", "deny", "reject"])
    re_.add_argument("--duration")
    re_.add_argument("--description")
    re_.add_argument("--precedence", action="store_true", default=None)
    re_.add_argument("--no-precedence", dest="precedence", action="store_false")
    re_.add_argument("--nolog", action="store_true", default=None)
    re_.add_argument("--no-nolog", dest="nolog", action="store_false")
    re_.add_argument("--enabled", action="store_true", default=None)
    re_.add_argument("--disabled", dest="enabled", action="store_false")
    re_.add_argument("--new-name")
    re_.add_argument("--no-notify", action="store_true")
    re_.add_argument("--interactive", action="store_true")
    re_.set_defaults(func=cmd_rules)
    rd = rsub.add_parser("duplicate", help="duplicate a rule")
    rd.add_argument("name")
    rd.add_argument("--node")
    rd.add_argument("--new-name")
    rd.add_argument("--apply-all", action="store_true")
    rd.add_argument("--no-notify", action="store_true")
    rd.set_defaults(func=cmd_rules)
    rap = rsub.add_parser("apply", help="apply an existing rule to another node")
    rap.add_argument("name")
    rap.add_argument("--from-node")
    rap.add_argument("--node", help="target node")
    rap.add_argument("--all-nodes", action="store_true")
    rap.add_argument("--no-notify", action="store_true")
    rap.set_defaults(func=cmd_rules)
    rx = rsub.add_parser("export", help="export rules to JSON files")
    rx.add_argument("--node")
    rx.add_argument("--names", help="comma separated rule names")
    rx.add_argument("--out", help="output directory or single file")
    rx.add_argument("--single-file", action="store_true")
    rx.set_defaults(func=cmd_rules)
    ri = rsub.add_parser("import", help="import rules from JSON file/directory")
    ri.add_argument("path")
    ri.add_argument("--node")
    ri.add_argument("--apply-all", action="store_true")
    ri.add_argument("--no-notify", action="store_true")
    ri.set_defaults(func=cmd_rules)

    # nodes
    n = sub.add_parser("nodes", help="manage connected daemon nodes")
    nsub = n.add_subparsers(dest="nodes_cmd")
    nl = nsub.add_parser("list")
    nl.set_defaults(func=cmd_nodes)
    ns = nsub.add_parser("show")
    ns.add_argument("addr")
    ns.set_defaults(func=cmd_nodes)
    nc = nsub.add_parser("config", help="get/edit/set daemon configuration")
    nc.add_argument("addr")
    nc.add_argument("--set", action="append", help="KEY=VALUE (repeatable)")
    nc.add_argument("--edit", action="store_true")
    nc.set_defaults(func=cmd_nodes)
    ni = nsub.add_parser("interception", help="enable/disable interception")
    ni.add_argument("addr")
    ni.add_argument("state", choices=["on", "off"])
    ni.set_defaults(func=cmd_nodes)
    nd = nsub.add_parser("delete", help="delete node from database")
    nd.add_argument("addr")
    nd.add_argument("--yes", action="store_true")
    nd.set_defaults(func=cmd_nodes)
    nm = nsub.add_parser("monitor", help="node resource monitor")
    nm.add_argument("addr", nargs="?")
    nm.add_argument("monitor_cmd", nargs="?", choices=["start", "stop", "show"], default="show")
    nm.add_argument("--interval", default="5s")
    nm.set_defaults(func=cmd_nodes)

    # events
    e = sub.add_parser("events", help="connection events from the daemon statistics")
    esub = e.add_subparsers(dest="events_cmd")
    el = esub.add_parser("list")
    el.add_argument("--limit", type=int, default=100)
    el.add_argument("--action", choices=["allow", "deny", "reject"])
    el.add_argument("--node")
    el.add_argument("--text")
    el.add_argument("--where", help="raw SQL WHERE clause")
    el.set_defaults(func=cmd_events)
    es = esub.add_parser("show")
    es.add_argument("id", type=int)
    es.set_defaults(func=cmd_events)
    ec = esub.add_parser("clear")
    ec.add_argument("--yes", action="store_true")
    ec.set_defaults(func=cmd_events)
    en = esub.add_parser("new-rule", help="create a rule from a stored event")
    en.add_argument("id", type=int)
    en.add_argument("--by", default=None)
    en.add_argument("--action", default="allow", choices=["allow", "deny", "reject"])
    en.add_argument("--duration", default=None)
    en.add_argument("--node")
    en.add_argument("--apply-all", action="store_true")
    en.add_argument("--name")
    en.add_argument("--description", default="")
    en.add_argument("--no-notify", action="store_true")
    en.set_defaults(func=cmd_events)
    ee = esub.add_parser("export")
    ee.add_argument("--out", default="connections.csv")
    ee.add_argument("--limit", type=int, default=0)
    ee.add_argument("--action", choices=["allow", "deny", "reject"])
    ee.add_argument("--node")
    ee.add_argument("--text")
    ee.add_argument("--where")
    ee.set_defaults(func=cmd_events)

    # stats
    st = sub.add_parser("stats", help="statistics")
    stsub = st.add_subparsers(dest="stats_cmd")
    sts = stsub.add_parser("summary")
    sts.set_defaults(func=cmd_stats)
    for name in ("hosts", "procs", "addrs", "ports", "users"):
        sp = stsub.add_parser(name)
        sp.add_argument("--limit", type=int, default=50)
        sp.set_defaults(func=cmd_stats)
    stc = stsub.add_parser("clear")
    stc.add_argument("--yes", action="store_true")
    stc.set_defaults(func=cmd_stats)

    # firewall
    fw = sub.add_parser("fw", aliases=["firewall"], help="system firewall (nftables) rules")
    fwsub = fw.add_subparsers(dest="fw_cmd")
    fwl = fwsub.add_parser("list")
    fwl.add_argument("--node")
    fwl.add_argument("--raw", action="store_true")
    fwl.set_defaults(func=cmd_fw)
    fws = fwsub.add_parser("status")
    fws.add_argument("--node")
    fws.set_defaults(func=cmd_fw)
    for name in ("enable", "disable", "reload"):
        fp = fwsub.add_parser(name)
        fp.add_argument("--node")
        fp.set_defaults(func=cmd_fw)
    fwp = fwsub.add_parser("policy")
    fwp.add_argument("--node")
    fwp.add_argument("direction", choices=["in", "out", "input", "output"])
    fwp.add_argument("policy", choices=["accept", "drop"])
    fwp.set_defaults(func=cmd_fw)
    fwa = fwsub.add_parser("rule-add")
    fwa.add_argument("--node")
    fwa.add_argument("--direction", default="out", choices=list(fwmod.HOOKS) + ["in", "out"])
    fwa.add_argument("--target", default="accept", choices=list(fwmod.TARGETS))
    fwa.add_argument("--target-params", default="")
    fwa.add_argument("--description", default="")
    fwa.add_argument("--expr", action="append", help="expression, e.g. dport:443 or ct_state:established,related")
    fwa.add_argument("--disabled", action="store_true")
    fwa.add_argument("--no-reload", action="store_true")
    fwa.set_defaults(func=cmd_fw)
    for name in ("rule-delete", "rule-enable", "rule-disable"):
        fp = fwsub.add_parser(name)
        fp.add_argument("uuid")
        fp.add_argument("--node")
        fp.add_argument("--no-reload", action="store_true")
        fp.set_defaults(func=cmd_fw)
    fwt = fwsub.add_parser("rule-target")
    fwt.add_argument("uuid")
    fwt.add_argument("target", choices=list(fwmod.TARGETS))
    fwt.add_argument("--node")
    fwt.add_argument("--no-reload", action="store_true")
    fwt.set_defaults(func=cmd_fw)
    fwm = fwsub.add_parser("rule-move")
    fwm.add_argument("uuid")
    fwm.add_argument("direction", choices=["up", "down"])
    fwm.add_argument("--node")
    fwm.add_argument("--no-reload", action="store_true")
    fwm.set_defaults(func=cmd_fw)
    fwsrv = fwsub.add_parser("service", help="allow inbound/outbound service port")
    fwsrv.add_argument("direction", choices=["in", "out"])
    fwsrv.add_argument("--port", required=True)
    fwsrv.add_argument("--proto", default="tcp")
    fwsrv.add_argument("--description", default="")
    fwsrv.add_argument("--node")
    fwsrv.set_defaults(func=cmd_fw)
    fwprof = fwsub.add_parser("profiles")
    fwprof.set_defaults(func=cmd_fw)
    fwpa = fwsub.add_parser("profile-apply")
    fwpa.add_argument("name", help="built-in profile name or path to .profile file")
    fwpa.add_argument("--node")
    fwpa.set_defaults(func=cmd_fw)
    fwe = fwsub.add_parser("edit", help="edit raw firewall JSON in $EDITOR")
    fwe.add_argument("--node")
    fwe.set_defaults(func=cmd_fw)

    # netstat
    nt = sub.add_parser("netstat", help="socket monitor (netstat view)")
    ntsub = nt.add_subparsers(dest="netstat_cmd")
    for name in ("start", "stop"):
        np = ntsub.add_parser(name)
        np.add_argument("--node")
        np.add_argument("--interval", default="5s")
        np.add_argument("--state", type=int, default=0)
        np.add_argument("--proto", type=int, default=0)
        np.add_argument("--family", type=int, default=0)
        np.set_defaults(func=cmd_netstat)
    nshow = ntsub.add_parser("show")
    nshow.add_argument("--node")
    nshow.add_argument("--limit", type=int, default=500)
    nshow.add_argument("--text")
    nshow.add_argument("--state-filter")
    nshow.add_argument("--proto-filter")
    nshow.add_argument("--family-filter")
    nshow.set_defaults(func=cmd_netstat)
    nclear = ntsub.add_parser("clear")
    nclear.add_argument("--yes", action="store_true")
    nclear.set_defaults(func=cmd_netstat)

    # process
    pr = sub.add_parser("process", help="process details monitor")
    prsub = pr.add_subparsers(dest="process_cmd")
    for name in ("start", "stop"):
        pp = prsub.add_parser(name)
        pp.add_argument("pid", type=int)
        pp.add_argument("--node")
        pp.add_argument("--interval", default="5s")
        pp.set_defaults(func=cmd_process)
    pshow = prsub.add_parser("show")
    pshow.add_argument("pid", nargs="?", default="")
    pshow.add_argument("--node")
    pshow.add_argument("--tab", default="status", choices=["status", "descriptors", "iostats", "maps", "stack", "env", "raw"])
    pshow.set_defaults(func=cmd_process)

    # alerts
    al = sub.add_parser("alerts", help="alerts from the daemon")
    alsub = al.add_subparsers(dest="alerts_cmd")
    allist = alsub.add_parser("list")
    allist.add_argument("--limit", type=int, default=100)
    allist.set_defaults(func=cmd_alerts)
    alshow = alsub.add_parser("show")
    alshow.add_argument("id", type=int)
    alshow.set_defaults(func=cmd_alerts)
    aldel = alsub.add_parser("delete")
    aldel.add_argument("id", type=int)
    aldel.set_defaults(func=cmd_alerts)
    alclr = alsub.add_parser("clear")
    alclr.add_argument("--yes", action="store_true")
    alclr.set_defaults(func=cmd_alerts)

    # config
    cf = sub.add_parser("config", help="preferences and database maintenance")
    cfsub = cf.add_subparsers(dest="config_cmd")
    cfl = cfsub.add_parser("list")
    cfl.set_defaults(func=cmd_config)
    cfdef = cfsub.add_parser("defaults", help="interactive menu for default action/duration/target")
    cfdef.set_defaults(func=cmd_config)
    cfgp = cfsub.add_parser("path")
    cfgp.set_defaults(func=cmd_config)
    cfget = cfsub.add_parser("get")
    cfget.add_argument("key")
    cfget.set_defaults(func=cmd_config)
    cfset = cfsub.add_parser("set")
    cfset.add_argument("key")
    cfset.add_argument("value")
    cfset.set_defaults(func=cmd_config)
    cfedit = cfsub.add_parser("edit")
    cfedit.set_defaults(func=cmd_config)
    cfreset = cfsub.add_parser("reset")
    cfreset.add_argument("--yes", action="store_true")
    cfreset.set_defaults(func=cmd_config)
    cfdb = cfsub.add_parser("db")
    cfdb.add_argument("db_cmd", nargs="?", default="stats", choices=["stats", "purge", "vacuum", "optimize", "clear"])
    cfdb.add_argument("--days", type=int)
    cfdb.add_argument("--table", default="connections", choices=["connections", "alerts", "sockets", "queue", "hosts", "procs", "addrs", "ports", "users"])
    cfdb.add_argument("--yes", action="store_true")
    cfdb.set_defaults(func=cmd_config)

    # actions
    ac = sub.add_parser("actions", help="hooks, downloaders and list subscriptions")
    acsub = ac.add_subparsers(dest="actions_cmd")
    acst = acsub.add_parser("status")
    acst.set_defaults(func=cmd_actions)
    ach = acsub.add_parser("hooks")
    achsub = ach.add_subparsers(dest="hooks_cmd")
    achshow = achsub.add_parser("show")
    achshow.set_defaults(func=cmd_actions)
    achset = achsub.add_parser("set")
    achset.add_argument("--notify-command")
    achset.add_argument("--queue-command")
    achset.add_argument("--template")
    achset.set_defaults(func=cmd_actions)
    for name in ("downloaders", "subscriptions"):
        dl = acsub.add_parser(name)
        dlsub = dl.add_subparsers(dest="dl_cmd")
        dll = dlsub.add_parser("list")
        dll.set_defaults(func=cmd_actions)
        dla = dlsub.add_parser("add")
        dla.add_argument("--name", required=True)
        dla.add_argument("--interval", default="12")
        dla.add_argument("--units", default="hours", choices=["seconds", "minutes", "hours", "days"])
        if name == "downloaders":
            dla.add_argument("--url", action="append", help="REMOTE=LOCALFILE (repeatable)")
        else:
            dla.add_argument("--url", dest="url_single", default="")
            dla.add_argument("--localfile", default="")
        dla.set_defaults(func=cmd_actions)
        dld = dlsub.add_parser("delete")
        dld.add_argument("name")
        dld.set_defaults(func=cmd_actions)
        dlr = dlsub.add_parser("run")
        dlr.add_argument("name")
        dlr.set_defaults(func=cmd_actions)

    # tasks
    tk = sub.add_parser("tasks", help="raw daemon tasks / task data")
    tksub = tk.add_subparsers(dest="tasks_cmd")
    tkl = tksub.add_parser("list")
    tkl.set_defaults(func=cmd_tasks)
    tks = tksub.add_parser("show")
    tks.add_argument("name")
    tks.add_argument("--node")
    tks.set_defaults(func=cmd_tasks)
    for name in ("start", "stop"):
        tkp = tksub.add_parser(name)
        tkp.add_argument("name")
        tkp.add_argument("--node")
        tkp.add_argument("--data", default="{}")
        tkp.set_defaults(func=cmd_tasks)
    tkc = tksub.add_parser("clear")
    tkc.add_argument("--name")
    tkc.add_argument("--node")
    tkc.set_defaults(func=cmd_tasks)

    p = sub.add_parser("setup", help="safely configure the OpenSnitch-compatible daemon for first use (SSH-safe)")
    p.add_argument("--daemon-config", help="path to the OpenSnitch-compatible daemon default-config.json")
    p.add_argument("--ui-socket", help="gRPC UI socket to configure (default from outwatch config)")
    p.add_argument("--default-action", choices=["deny", "allow", "reject"], help="daemon DefaultAction (default: outwatch default_action)")
    p.add_argument("--flush-conns", action="store_true", help="allow the daemon to flush/kill connections on start (not recommended for SSH)")
    p.add_argument("--if-exists", action="store_true", help="only patch the config if it already exists")
    p.add_argument("--no-backup", action="store_true", help="do not create a timestamped backup")
    p.add_argument("--no-dropin", action="store_true", help="do not install systemd drop-ins")
    p.add_argument("--dropin-dir", default="/etc/systemd/system", help="systemd unit directory for drop-ins")
    p.add_argument("--check", action="store_true", help="check daemon config SSH safety without modifying anything")
    p.add_argument("--quiet", action="store_true", help="suppress normal output")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("shutdown", help="stop the running outwatchd daemon")
    p.set_defaults(func=cmd_shutdown)

    _add_global_options_to_subparsers(parser)
    return parser


def _add_global_options_to_subparsers(parser: argparse.ArgumentParser) -> None:
    """Allow global flags such as --json after the subcommand as well."""
    seen = set()
    stack = [parser]
    while stack:
        current = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        for action in current._actions:
            if isinstance(action, argparse._SubParsersAction):
                for subparser in action.choices.values():
                    stack.append(subparser)
        if current is not parser:
            current.add_argument("--config", default=argparse.SUPPRESS)
            current.add_argument("--data-dir", dest="data_dir", default=argparse.SUPPRESS)
            current.add_argument("--run-dir", dest="run_dir", default=argparse.SUPPRESS)
            current.add_argument("--rules-dir", dest="rules_dir", default=argparse.SUPPRESS)
            current.add_argument("--json", action="store_true", default=argparse.SUPPRESS)


def outwatchd_main(argv: Optional[List[str]] = None) -> int:
    """Entry point for the ``outwatchd`` daemon command (alias of ``outwatch serve``)."""
    args = list(sys.argv[1:] if argv is None else argv)
    if not any(arg in ("serve", "daemon") for arg in args):
        args.append("serve")
    return main(args)


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        args.func = cmd_menu
        for attr in ("config", "data_dir", "run_dir", "rules_dir", "json", "section"):
            if not hasattr(args, attr):
                setattr(args, attr, None if attr != "json" else False)
        args.section = None
    try:
        return int(args.func(args) or 0)
    except OutwatchError as exc:
        D.error(str(exc))
        return 1
    except KeyboardInterrupt:
        print()
        return 130
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
