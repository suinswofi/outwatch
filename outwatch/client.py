"""Shared application logic used by both the CLI and the console menus."""

from __future__ import annotations

import json
import os
import shlex
import socket
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Optional, Tuple

from google.protobuf import json_format

from . import config as C
from . import firewall as fwmod
from . import rules as R
from .db import Database, now_str
from .proto import ui_pb2


class OutwatchError(Exception):
    pass


def _control_socket_path(socket_path: str) -> str:
    if socket_path.startswith("unix://"):
        path = socket_path[len("unix://"):]
        return path if path.startswith("/") else "/" + path.lstrip("/")
    if socket_path.startswith("unix:"):
        return socket_path[len("unix:"):]
    return socket_path


def control_request(socket_path: str, payload: Dict[str, Any], timeout: float = 10.0) -> Optional[Dict[str, Any]]:
    """Send a JSON request to the running outwatch server.

    Returns None when the server is not reachable.
    """
    if not socket_path:
        return None
    socket_path = _control_socket_path(socket_path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect(socket_path)
    except OSError:
        try:
            sock.close()
        except OSError:
            pass
        return None
    try:
        data = json.dumps(payload, default=str).encode("utf-8") + b"\n"
        sock.sendall(data)
        chunks = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            if b"\n" in chunk:
                break
        raw = b"".join(chunks).decode("utf-8", errors="replace").strip()
        if not raw:
            return {"ok": False, "error": "empty response from server"}
        return json.loads(raw.splitlines()[0])
    except Exception as exc:
        return {"ok": False, "error": f"control request failed: {exc}"}
    finally:
        try:
            sock.close()
        except OSError:
            pass


def run_hook_command(command: str, payload: Dict[str, Any]) -> None:
    if not command:
        return
    try:
        args = shlex.split(command)
        if not args:
            return
        env = os.environ.copy()
        env["OUTWATCH_EVENT"] = str(payload.get("event", ""))
        env["OUTWATCH_JSON"] = json.dumps(payload, default=str)
        for key, value in payload.items():
            if isinstance(value, (str, int, float, bool)):
                env[f"OUTWATCH_{str(key).upper()}"] = str(value)
        subprocess.run(
            args,
            input=json.dumps(payload, default=str),
            text=True,
            env=env,
            timeout=10,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    except Exception:
        pass


class App:
    def __init__(self, config: C.Config, db: Database):
        self.cfg = config
        self.db = db
        self.db.init()

    @classmethod
    def create(
        cls,
        config_file: Optional[str] = None,
        data_dir: Optional[str] = None,
        run_dir: Optional[str] = None,
        rules_dir: Optional[str] = None,
    ) -> "App":
        cfg = C.Config(
            config_file=config_file, data_dir=data_dir, run_dir=run_dir, rules_dir=rules_dir
        )
        cfg.ensure_dirs()
        db = Database(cfg.db_file, wal=bool(cfg.get("db_jrnl_wal", True)))
        db.init()
        return cls(cfg, db)

    # ---------------------------------------------------------------- control
    def control(self, cmd: str, timeout: float = 10.0, **kwargs: Any) -> Optional[Dict[str, Any]]:
        payload = {"cmd": cmd}
        payload.update(kwargs)
        return control_request(self.cfg.control_socket, payload, timeout=timeout)

    def server_running(self) -> bool:
        resp = self.control("ping", timeout=1.0)
        return bool(resp and resp.get("ok"))

    def server_status(self) -> Dict[str, Any]:
        resp = self.control("status", timeout=3.0)
        if resp and resp.get("ok"):
            return resp.get("data", {})
        counts = self.db.queue_counts()
        return {
            "running": False,
            "nodes": [
                {
                    "addr": row["addr"],
                    "hostname": row["hostname"],
                    "status": row["status"],
                    "is_firewall_running": bool(row["is_firewall_running"]),
                    "version": row["daemon_version"],
                    "uptime": row["daemon_uptime"],
                    "rules": row["daemon_rules"],
                    "connections": row["cons"],
                    "dropped": row["cons_dropped"],
                    "last_seen": row["last_seen"],
                }
                for row in self.db.list_nodes()
            ],
            "queue": counts,
            "config_file": self.cfg.config_file,
            "db_file": self.cfg.db_file,
        }

    # ----------------------------------------------------------- notifications
    def _node_exists(self, node: str) -> bool:
        return self.db.get_node(node) is not None

    def send_notification(
        self,
        node: Optional[str],
        action_type: int,
        data: str = "",
        rules: Optional[List[Dict[str, Any]]] = None,
        sys_firewall: Optional[Dict[str, Any]] = None,
        timeout: float = 10.0,
        queue_if_offline: bool = True,
    ) -> Dict[str, Any]:
        """Send a Notification to one node (or all when node is None)."""
        rules = rules or []
        payload = {
            "node": node or "",
            "type": int(action_type),
            "data": data or "",
            "rules": rules,
            "sys_firewall": sys_firewall,
        }
        resp = self.control("notify", timeout=timeout, **payload)
        if resp is None:
            if queue_if_offline:
                oid = self.db.add_outbox(node, action_type, data, rules, sys_firewall)
                return {"ok": True, "queued": True, "outbox_id": oid, "message": "server not running; queued"}
            return {"ok": False, "error": "server not running"}
        if resp.get("ok"):
            return {
                "ok": True,
                "queued": False,
                "code": (resp.get("reply") or {}).get("code", 0),
                "data": (resp.get("reply") or {}).get("data", ""),
                "results": resp.get("results"),
            }
        error = str(resp.get("error", "unknown error"))
        # If the node is offline/not connected, queue it for later delivery.
        if queue_if_offline and ("not connected" in error or "offline" in error or "no node" in error or "timeout" in error):
            oid = self.db.add_outbox(node, action_type, data, rules, sys_firewall)
            return {"ok": True, "queued": True, "outbox_id": oid, "message": error}
        return {"ok": False, "error": error}

    def notify_rule(self, node: Optional[str], action_type: int, rule: ui_pb2.Rule, **kwargs: Any) -> Dict[str, Any]:
        return self.send_notification(
            node, action_type, "", [R.rule_to_dict(rule)], **kwargs
        )

    # ------------------------------------------------------------------ nodes
    def active_nodes(self) -> List[Dict[str, Any]]:
        status = self.server_status()
        return status.get("nodes", [])

    def pick_node(self, node: Optional[str] = None, prefer_online: bool = True) -> Optional[str]:
        if node:
            return node
        nodes = self.db.list_nodes()
        if not nodes:
            return None
        if prefer_online:
            for row in nodes:
                if row["status"] == "online":
                    return row["addr"]
        return nodes[0]["addr"]

    def node_config(self, node: str) -> Dict[str, Any]:
        row = self.db.get_node(node)
        if row is None:
            raise OutwatchError(f"node not found: {node}")
        try:
            return json.loads(row["config"] or "{}")
        except Exception:
            return {}

    def save_node_config(self, node: str, node_config: Dict[str, Any], notify: bool = True) -> Dict[str, Any]:
        data = json.dumps(node_config, indent=4)
        self.db.update_node(node, config=data, last_connection=now_str())
        if not notify:
            return {"ok": True}
        return self.send_notification(node, C.ACTION_CHANGE_CONFIG, data=data)

    def set_interception(self, node: Optional[str], enable: bool) -> Dict[str, Any]:
        action = C.ACTION_ENABLE_INTERCEPTION if enable else C.ACTION_DISABLE_INTERCEPTION
        if node is None:
            # broadcast to all nodes
            results = []
            for row in self.db.list_nodes():
                results.append((row["addr"], self.send_notification(row["addr"], action)))
            return {"ok": all(r[1].get("ok") for r in results), "results": results}
        result = self.send_notification(node, action)
        if result.get("ok"):
            self.db.update_node(node, is_firewall_running=1 if enable else 0)
        if self.cfg.get("persist_interception_state", False):
            self.cfg.set("interception_enabled", bool(enable))
        return result

    # ------------------------------------------------------------------ rules
    def _target_nodes(self, node: Optional[str], apply_all: bool) -> List[str]:
        if apply_all:
            nodes = [row["addr"] for row in self.db.list_nodes()]
            return nodes or ([node] if node else [])
        if node:
            return [node]
        picked = self.pick_node()
        return [picked] if picked else []

    def save_and_apply_rule(
        self,
        rule: ui_pb2.Rule,
        node: Optional[str] = None,
        apply_all: bool = False,
        notify: bool = True,
        unique_name: bool = True,
    ) -> Dict[str, Any]:
        errors = R.validate_rule(rule)
        if errors:
            raise OutwatchError("; ".join(errors))
        nodes = self._target_nodes(node, apply_all)
        if not nodes:
            raise OutwatchError("no nodes known; connect opensnitchd first or pass --node")
        results = []
        saved_nodes = []
        duration = rule.duration
        filtered = duration in self.cfg.duration_filter()
        for addr in nodes:
            r = ui_pb2.Rule()
            r.CopyFrom(rule)
            if unique_name:
                r.name = R.unique_rule_name(self.db, r.name, addr)
            if not filtered:
                row = R.rule_to_row(r, addr)
                self.db.add_rule_row(row, replace=True)
            saved_nodes.append((addr, r))
            if notify:
                res = self.notify_rule(addr, C.ACTION_CHANGE_RULE, r)
                results.append((addr, res))
        return {"ok": all(res.get("ok", False) for _, res in results), "results": results, "nodes": saved_nodes, "filtered": filtered}

    def add_rule_manual(
        self,
        name: str,
        action: str,
        duration: str,
        operator: ui_pb2.Operator,
        description: str = "",
        enabled: bool = True,
        precedence: bool = False,
        nolog: bool = False,
        node: Optional[str] = None,
        apply_all: bool = False,
        notify: bool = True,
    ) -> Dict[str, Any]:
        rule = R.new_rule(
            name=name,
            action=action,
            duration=duration,
            operator=operator,
            description=description,
            enabled=enabled,
            precedence=precedence,
            nolog=nolog,
        )
        return self.save_and_apply_rule(rule, node=node, apply_all=apply_all, notify=notify)

    def delete_rule(self, name: str, node: Optional[str] = None, apply_all: bool = False, notify: bool = True) -> Dict[str, Any]:
        nodes = self._target_nodes(node, apply_all)
        if not nodes:
            raise OutwatchError("no nodes known")
        results = []
        for addr in nodes:
            row = self.db.get_rule_row(name, addr)
            if row is None:
                # maybe rule exists under another node when node=None
                continue
            rule = R.rule_from_row(row)
            self.db.delete_rule(name, addr)
            if notify:
                stub = ui_pb2.Rule(name=name)
                res = self.notify_rule(addr, C.ACTION_DELETE_RULE, stub)
                results.append((addr, res))
            else:
                results.append((addr, {"ok": True}))
        if not results:
            # try deleting by name without node from DB
            if self.db.delete_rule(name):
                return {"ok": True, "results": []}
            raise OutwatchError(f"rule not found: {name}")
        return {"ok": all(r.get("ok", False) for _, r in results), "results": results}

    def enable_rule(self, name: str, node: str, enabled: bool, notify: bool = True) -> Dict[str, Any]:
        row = self.db.get_rule_row(name, node)
        if row is None:
            raise OutwatchError(f"rule not found: {name} on {node}")
        rule = R.rule_from_row(row)
        rule.enabled = bool(enabled)
        self.db.set_rule_enabled(name, node, enabled)
        if not notify:
            return {"ok": True}
        action = C.ACTION_ENABLE_RULE if enabled else C.ACTION_DISABLE_RULE
        return self.notify_rule(node, action, rule)

    def change_rule_field(self, name: str, node: str, field: str, value: Any, notify: bool = True) -> Dict[str, Any]:
        row = self.db.get_rule_row(name, node)
        if row is None:
            raise OutwatchError(f"rule not found: {name} on {node}")
        rule = R.rule_from_row(row)
        if field == "action":
            rule.action = R.parse_action(str(value))
            db_val = rule.action
        elif field == "duration":
            rule.duration = R.parse_duration(str(value))
            db_val = rule.duration
        elif field == "precedence":
            rule.precedence = bool(value)
            db_val = str(bool(value))
        elif field == "nolog":
            rule.nolog = bool(value)
            db_val = str(bool(value))
        elif field == "enabled":
            rule.enabled = bool(value)
            db_val = str(bool(value))
        elif field == "description":
            rule.description = str(value)
            db_val = str(value)
        else:
            raise OutwatchError(f"unsupported rule field: {field}")
        self.db.update_rule_field(name, node, field, db_val)
        if not notify:
            return {"ok": True}
        return self.notify_rule(node, C.ACTION_CHANGE_RULE, rule)

    def export_rules(
        self, node: Optional[str], names: Optional[List[str]] = None, outdir: Optional[str] = None, single_file: bool = False
    ) -> List[str]:
        rows = self.db.list_rules(node=node)
        if names:
            wanted = set(names)
            rows = [r for r in rows if r["name"] in wanted]
        written = []
        if outdir and single_file:
            os.makedirs(os.path.dirname(os.path.abspath(outdir)) or ".", exist_ok=True)
            data = []
            for row in rows:
                rule = R.rule_from_row(row)
                data.append(json.loads(R.rule_to_json(rule)))
            with open(outdir, "w", encoding="utf-8") as fd:
                json.dump(data, fd, indent=4)
            written.append(outdir)
            return written
        for row in rows:
            rule = R.rule_from_row(row)
            filename = rule.name if rule.name.endswith(".json") else rule.name + ".json"
            if outdir:
                os.makedirs(outdir, exist_ok=True)
                path = os.path.join(outdir, filename)
            else:
                path = filename
            with open(path, "w", encoding="utf-8") as fd:
                fd.write(R.rule_to_json(rule) + "\n")
            written.append(path)
        return written

    def import_rules(
        self,
        path: str,
        node: Optional[str] = None,
        apply_all: bool = False,
        notify: bool = True,
    ) -> Dict[str, Any]:
        if not os.path.exists(path):
            raise OutwatchError(f"path not found: {path}")
        files: List[str] = []
        if os.path.isdir(path):
            for name in sorted(os.listdir(path)):
                if name.endswith(".json"):
                    files.append(os.path.join(path, name))
        else:
            files.append(path)
        imported = []
        errors = []
        for file_path in files:
            try:
                with open(file_path, "r", encoding="utf-8") as fd:
                    data = json.load(fd)
                items = data if isinstance(data, list) else [data]
                for item in items:
                    rule = R.rule_from_export_dict(item)
                    if not rule.name:
                        rule.name = os.path.splitext(os.path.basename(file_path))[0]
                    res = self.save_and_apply_rule(
                        rule, node=node, apply_all=apply_all, notify=notify
                    )
                    imported.append((file_path, rule.name, res))
            except Exception as exc:
                errors.append((file_path, str(exc)))
        return {"ok": len(errors) == 0, "imported": imported, "errors": errors}

    # ------------------------------------------------------------------ queue
    def default_selectors(self, conn: Dict[str, Any]) -> List[str]:
        """Default queue/rule selectors based on OpenSnitch's default target."""
        try:
            return R.default_selectors_for_target(
                conn, self.cfg.get("default_target", C.TARGET_EXECUTABLE)
            )
        except Exception:
            return ["host"]

    def _remove_conflicting_auto_deny(
        self, nodes: List[str], conn: Dict[str, Any], notify: bool = True
    ) -> List[str]:
        """Remove auto-generated default-deny rules that match an approved item.

        With default action=deny, duration=forever and target=executable, the
        first unknown connection creates an ``outwatch-deny-*`` rule for the
        executable. Approving a queued connection for a specific destination
        must lift that blanket deny so the new allow rule takes effect and
        other destinations are queued for review again.
        """
        removed: List[str] = []
        for addr in nodes:
            for row in self.db.list_rules(node=addr):
                name = row["name"] or ""
                if not name.startswith("outwatch-deny-"):
                    continue
                if str(row["enabled"]) != "True":
                    continue
                rule = R.rule_from_row(row)
                if not R.rule_matches(rule, conn):
                    continue
                self.db.delete_rule(name, addr)
                if notify:
                    self.notify_rule(addr, C.ACTION_DELETE_RULE, ui_pb2.Rule(name=name))
                removed.append(name)
        return removed

    def _queue_target_nodes(self, row: Any, node: Optional[str], apply_all: bool) -> List[str]:
        if apply_all:
            nodes = [r["addr"] for r in self.db.list_nodes()]
            if not nodes and (node or row["node"]):
                nodes = [node or row["node"]]
            return nodes
        chosen = node or row["node"]
        if not chosen:
            chosen = self.pick_node()
        return [chosen] if chosen else []

    def approve_queue(
        self,
        queue_id: int,
        selectors: Optional[Iterable[str]] = None,
        action: Optional[str] = None,
        duration: Optional[str] = None,
        node: Optional[str] = None,
        apply_all: bool = False,
        name: Optional[str] = None,
        description: str = "",
        enabled: bool = True,
        precedence: bool = False,
        nolog: bool = False,
        sensitive: bool = False,
        force: bool = False,
        notify: bool = True,
    ) -> Dict[str, Any]:
        row = self.db.get_queue(queue_id)
        if row is None:
            raise OutwatchError(f"queue item not found: {queue_id}")
        if row["status"] in ("approved", "blocked") and not force:
            raise OutwatchError(
                f"queue item {queue_id} already {row['status']} (rule: {row['rule_name']}); use --force to create another rule"
            )
        conn = R.queue_row_to_connection(row)
        if not selectors:
            selectors = self.default_selectors(conn)
        else:
            selectors = R.parse_selectors(selectors)
        action = R.parse_action(action or self.cfg.get("queue_approve_action", C.ACTION_ALLOW))
        default_duration = (
            self.cfg.get("queue_approve_duration")
            or self.cfg.get("default_duration")
            or C.DURATION_ALWAYS
        )
        duration = R.parse_duration(duration or default_duration)
        rule = R.build_rule_from_connection(
            conn,
            selectors,
            action=action,
            duration=duration,
            name=name,
            description=description,
            enabled=enabled,
            precedence=precedence,
            nolog=nolog,
            sensitive=sensitive,
        )
        errors = R.validate_rule(rule)
        if errors:
            raise OutwatchError("; ".join(errors))
        nodes = self._queue_target_nodes(row, node, apply_all)
        if not nodes:
            raise OutwatchError("no node associated with this queue item; pass --node")
        removed_auto_rules: List[str] = []
        if action == C.ACTION_ALLOW:
            removed_auto_rules = self._remove_conflicting_auto_deny(nodes, conn, notify=notify)
        results = []
        applied_rule_name = rule.name
        for idx, addr in enumerate(nodes):
            r = ui_pb2.Rule()
            r.CopyFrom(rule)
            r.name = R.unique_rule_name(self.db, r.name, addr)
            if idx == 0:
                applied_rule_name = r.name
            if r.duration not in self.cfg.duration_filter():
                self.db.add_rule_row(R.rule_to_row(r, addr), replace=True)
            if notify:
                res = self.notify_rule(addr, C.ACTION_CHANGE_RULE, r)
                results.append((addr, res))
            else:
                results.append((addr, {"ok": True}))
        status = "approved" if action == C.ACTION_ALLOW else "blocked"
        self.db.set_queue_status(queue_id, status, action=action, rule_name=applied_rule_name)
        return {
            "ok": all(res.get("ok", False) for _, res in results),
            "results": results,
            "rule": rule,
            "rule_name": applied_rule_name,
            "status": status,
            "nodes": nodes,
            "removed_auto_rules": removed_auto_rules,
        }

    def deny_queue(
        self,
        queue_id: int,
        action: str = C.ACTION_DENY,
        selectors: Optional[Iterable[str]] = None,
        duration: Optional[str] = None,
        node: Optional[str] = None,
        apply_all: bool = False,
        name: Optional[str] = None,
        description: str = "",
        precedence: bool = False,
        nolog: bool = False,
        sensitive: bool = False,
        force: bool = False,
        notify: bool = True,
    ) -> Dict[str, Any]:
        default_duration = (
            self.cfg.get("queue_approve_duration")
            or self.cfg.get("default_duration")
            or C.DURATION_ALWAYS
        )
        return self.approve_queue(
            queue_id,
            selectors=selectors,
            action=action,
            duration=duration or default_duration,
            node=node,
            apply_all=apply_all,
            name=name,
            description=description,
            precedence=precedence,
            nolog=nolog,
            sensitive=sensitive,
            force=force,
            notify=notify,
        )

    def dismiss_queue(self, queue_id: int) -> None:
        row = self.db.get_queue(queue_id)
        if row is None:
            raise OutwatchError(f"queue item not found: {queue_id}")
        self.db.set_queue_status(queue_id, "dismissed")

    # --------------------------------------------------------------- firewall
    def get_firewall(self, node: str) -> Dict[str, Any]:
        row = self.db.get_node(node)
        if row is None:
            raise OutwatchError(f"node not found: {node}")
        if row["firewall"]:
            try:
                return fwmod.normalize_sysfw(json.loads(row["firewall"]))
            except Exception:
                pass
        return fwmod.default_sysfw()

    def save_firewall(self, node: str, fw: Dict[str, Any], reload: bool = True, notify: bool = True) -> Dict[str, Any]:
        fw = fwmod.normalize_sysfw(fw)
        data = fwmod.sysfw_to_json(fw)
        self.db.update_node(node, firewall=data, is_firewall_running=1 if fw.get("Enabled") else 0)
        if not reload or not notify:
            return {"ok": True}
        # ensure proto validates
        fwmod.sysfw_to_proto(fw)
        return self.send_notification(
            node, C.ACTION_RELOAD_FW_RULES, sys_firewall=fw
        )

    def set_firewall_enabled(self, node: str, enable: bool) -> Dict[str, Any]:
        fw = self.get_firewall(node)
        fw["Enabled"] = bool(enable)
        # Match the UI workaround: send current config, then enabled/disabled.
        res = self.save_firewall(node, fw, reload=True)
        if res.get("ok"):
            self.db.update_node(node, is_firewall_running=1 if enable else 0)
        return res

    # ------------------------------------------------------------------- tasks
    def start_task(self, node: str, name: str, data: Dict[str, Any]) -> Dict[str, Any]:
        payload = json.dumps({"name": name, "data": data})
        return self.send_notification(node, C.ACTION_TASK_START, data=payload, timeout=5.0)

    def stop_task(self, node: str, name: str, data: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        payload = json.dumps({"name": name, "data": data or {}})
        return self.send_notification(node, C.ACTION_TASK_STOP, data=payload, timeout=5.0)

    # ------------------------------------------------------------- maintenance
    def purge_oldest(self, max_days: Optional[int] = None) -> int:
        days = int(max_days if max_days is not None else self.cfg.get("db_max_days", 7))
        return self.db.purge_oldest(days)

    def set_config(self, key: str, value: Any) -> None:
        if key in C.READONLY_CONFIG_KEYS:
            raise OutwatchError(f"setting '{key}' is read-only")
        try:
            if key in ("default_action", "queue_approve_action"):
                value = R.parse_action(str(value))
                if value not in C.ACTIONS:
                    raise ValueError(f"invalid action: {value}")
            elif key in ("default_duration", "queue_approve_duration"):
                if value in ("", None):
                    value = ""
                else:
                    value = R.parse_duration(str(value))
                    if value and value not in C.DURATIONS:
                        raise ValueError(f"invalid duration: {value}")
            elif key == "default_target":
                value = C.normalize_target(value)
        except ValueError as exc:
            raise OutwatchError(str(exc))
        self.cfg.set(key, value)
        self.control("reload_config", timeout=2.0)
