"""Headless OpenSnitch-compatible UI gRPC service and control server."""

from __future__ import annotations

import json
import logging
import os
import queue
import signal
import socket
import sys
import threading
import time
import urllib.request
from concurrent import futures
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

import grpc
from google.protobuf import json_format

from . import config as C
from . import firewall as fwmod
from . import rules as R
from .client import App, run_hook_command
from .db import Database, now_str
from .proto import ui_pb2, ui_pb2_grpc

log = logging.getLogger("outwatch.server")


def setup_logging(cfg: C.Config, level: Optional[str] = None) -> None:
    lvl_name = (level or cfg.get("log_level", "INFO") or "INFO").upper()
    lvl = getattr(logging, lvl_name, logging.INFO)
    handlers: List[logging.Handler] = []
    log_file = cfg.get("log_file", "")
    if log_file:
        try:
            os.makedirs(os.path.dirname(os.path.abspath(log_file)) or ".", exist_ok=True)
            handlers.append(logging.FileHandler(log_file))
        except OSError:
            handlers.append(logging.StreamHandler(sys.stderr))
    else:
        handlers.append(logging.StreamHandler(sys.stderr))
    logging.basicConfig(
        level=lvl,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        handlers=handlers,
        force=True,
    )


def normalize_peer(peer: Optional[str]) -> str:
    """Map a gRPC peer string to a stable node address.

    Unix peers become ``unix:/local`` (matching OpenSnitch's fallback) and TCP
    peers drop the ephemeral client port so a daemon reconnecting keeps the
    same node address and its rules.
    """
    if not peer or peer in ("unix", "unix:"):
        return "unix:/local"
    if peer.startswith("ipv4:"):
        parts = peer.split(":")
        if len(parts) >= 2:
            return "ipv4:" + parts[1]
    if peer.startswith("ipv6:"):
        rest = peer[len("ipv6:"):]
        if rest.startswith("["):
            idx = rest.rfind("]:")
            if idx != -1:
                return "ipv6:" + rest[: idx + 1]
        else:
            idx = rest.rfind(":")
            if idx != -1:
                return "ipv6:" + rest[:idx]
    return peer


def unix_path_from_target(target: str) -> Optional[str]:
    if not target:
        return None
    if target.startswith("unix://"):
        path = target[len("unix://"):]
        if path.startswith("/"):
            return path
        return "/" + path.lstrip("/")
    if target.startswith("unix:"):
        return target[len("unix:"):]
    return None


class PendingReply:
    def __init__(self, ntype: int):
        self.type = ntype
        self.event = threading.Event()
        self.reply: Optional[ui_pb2.NotificationReply] = None


class NodeSession:
    def __init__(self, addr: str, peer: str):
        self.addr = addr
        self.peer = peer
        self.online = True
        self.last_seen = datetime.now()
        self.notifications: "queue.Queue[Optional[ui_pb2.Notification]]" = queue.Queue()
        self.pending: Dict[int, PendingReply] = {}
        self.task_streams: Dict[int, Dict[str, Any]] = {}
        self.stop_event = threading.Event()
        self.stream_active = False
        self.data: Optional[ui_pb2.ClientConfig] = None
        self.config: Dict[str, Any] = {}
        self.firewall: Dict[str, Any] = {}
        self.lock = threading.RLock()


class UIService(ui_pb2_grpc.UIServicer):
    def __init__(self, cfg: C.Config, db: Database):
        self.cfg = cfg
        self.db = db
        self.sessions: Dict[str, NodeSession] = {}
        self.peer_to_node: Dict[str, str] = {}
        self.lock = threading.RLock()
        self._id_counter = 0
        self._timers: Dict[Tuple[str, str], threading.Timer] = {}
        self._stop = threading.Event()
        self.app = App(cfg, db)
        self.started_at = time.time()

    # --------------------------------------------------------------- helpers
    def _next_id(self) -> int:
        with self.lock:
            self._id_counter += 1
            return time.time_ns() + (self._id_counter % 1000)

    def _node_addr_for_peer(self, raw_peer: Optional[str], create: bool = False) -> str:
        raw_peer = raw_peer or ""
        normalized = normalize_peer(raw_peer)
        with self.lock:
            if raw_peer in self.peer_to_node:
                return self.peer_to_node[raw_peer]
            if normalized in self.sessions:
                self.peer_to_node[raw_peer] = normalized
                return normalized
            for addr, session in self.sessions.items():
                if session.peer == raw_peer:
                    self.peer_to_node[raw_peer] = addr
                    return addr
            if create:
                self.peer_to_node[raw_peer] = normalized
                return normalized
            online = [s for s in self.sessions.values() if s.online]
            if len(online) == 1:
                return online[0].addr
            return normalized

    def _get_session(self, addr: str) -> Optional[NodeSession]:
        with self.lock:
            return self.sessions.get(addr)

    def _online_sessions(self) -> List[NodeSession]:
        with self.lock:
            return [s for s in self.sessions.values() if s.online]

    def _notify_hook(self, event: str, payload: Dict[str, Any], command_key: str = "notify_command") -> None:
        cmd = self.cfg.get(command_key, "") or self.cfg.get("notify_command", "")
        if not cmd:
            return
        payload = dict(payload)
        payload["event"] = event
        threading.Thread(target=run_hook_command, args=(cmd, payload), daemon=True).start()

    # ------------------------------------------------------------ notification
    def send_notification(
        self,
        node: Optional[str],
        action_type: int,
        data: str = "",
        rules: Optional[List[ui_pb2.Rule]] = None,
        sys_firewall: Optional[ui_pb2.SysFirewall] = None,
        timeout: float = 10.0,
    ) -> Dict[str, Any]:
        if node is None or node == "":
            sessions = self._online_sessions()
            if not sessions:
                return {"ok": False, "error": "no nodes connected"}
            results = []
            for session in sessions:
                res = self.send_notification(
                    session.addr, action_type, data=data, rules=rules,
                    sys_firewall=sys_firewall, timeout=timeout,
                )
                results.append((session.addr, res))
            return {
                "ok": all(res.get("ok", False) for _, res in results),
                "results": results,
                "error": "; ".join(f"{a}: {r.get('error','')}" for a, r in results if not r.get("ok")),
            }
        session = self._get_session(node)
        if session is None or not session.online:
            return {"ok": False, "error": f"node not connected: {node}"}

        nid = self._next_id()
        noti = ui_pb2.Notification(id=nid, type=int(action_type), data=data or "")
        if rules:
            for rule in rules:
                noti.rules.add().CopyFrom(rule)
        if sys_firewall is not None:
            noti.sysFirewall.CopyFrom(sys_firewall)

        task_info: Optional[Dict[str, Any]] = None
        if action_type == C.ACTION_TASK_START:
            try:
                parsed = json.loads(data or "{}")
                task_info = {
                    "name": parsed.get("name", ""),
                    "data": parsed.get("data") or {},
                }
            except Exception:
                task_info = {"name": "", "data": {}}

        pending: Optional[PendingReply] = None
        with session.lock:
            if action_type == C.ACTION_TASK_START and task_info is not None:
                session.task_streams[nid] = task_info
            elif action_type == C.ACTION_TASK_STOP:
                try:
                    parsed = json.loads(data or "{}")
                    stop_name = parsed.get("name", "")
                    stop_data = parsed.get("data") or {}
                except Exception:
                    stop_name, stop_data = "", {}
                for tid in list(session.task_streams.keys()):
                    info = session.task_streams[tid]
                    if info.get("name") == stop_name:
                        # For pid-monitor include pid in comparison when present.
                        if stop_name == "pid-monitor":
                            if str(info.get("data", {}).get("pid", "")) != str(stop_data.get("pid", "")):
                                continue
                        session.task_streams.pop(tid, None)
            else:
                pending = PendingReply(action_type)
                session.pending[nid] = pending

        # Schedule expiry for rule-related notifications.
        if rules and action_type in (
            C.ACTION_CHANGE_RULE,
            C.ACTION_ENABLE_RULE,
            C.ACTION_DISABLE_RULE,
        ):
            for rule in rules:
                if action_type == C.ACTION_DISABLE_RULE:
                    self._cancel_rule_timer(node, rule.name)
                else:
                    self._schedule_rule_timer(node, rule)

        session.notifications.put(noti)

        if action_type in (C.ACTION_TASK_START, C.ACTION_TASK_STOP):
            return {"ok": True, "reply": {"code": 0, "data": ""}, "no_wait": True}

        if pending is None:
            return {"ok": True, "reply": {"code": 0, "data": ""}}
        if not pending.event.wait(timeout):
            with session.lock:
                session.pending.pop(nid, None)
            return {"ok": False, "error": f"timeout waiting for reply from {node}"}
        reply = pending.reply
        if reply is None:
            return {"ok": False, "error": "empty reply"}
        code = int(reply.code)
        return {
            "ok": code == 0,
            "reply": {"code": code, "data": reply.data},
            "error": reply.data if code != 0 else "",
        }

    def _handle_reply(self, session: NodeSession, reply: ui_pb2.NotificationReply) -> None:
        if reply.id == 0:
            return
        with session.lock:
            pending = session.pending.pop(reply.id, None)
            if pending is not None:
                pending.reply = reply
                pending.event.set()
            task_info = session.task_streams.get(reply.id)
        if task_info is not None:
            if reply.code != 0:
                self.db.set_task_data("task_error", session.addr, task_info.get("name", "task"), reply.data)
                return
            if not reply.data:
                return
            self._handle_task_data(session.addr, task_info, reply.data)

    def _handle_task_data(self, node: str, task_info: Dict[str, Any], data: str) -> None:
        name = task_info.get("name", "")
        tdata = task_info.get("data") or {}
        try:
            if name == "pid-monitor":
                pid = str(tdata.get("pid", ""))
                self.db.set_task_data("process", node, pid, data)
            elif name == "sockets-monitor":
                self._store_sockets(node, data)
                self.db.set_task_data("netstat", node, "last", data)
            elif name == "node-monitor":
                self.db.set_task_data("node-monitor", node, tdata.get("node", node), data)
            else:
                self.db.set_task_data(name or "task", node, "last", data)
        except Exception as exc:
            log.warning("task data handling error (%s): %s", name, exc)

    def _store_sockets(self, node: str, data: str) -> None:
        payload = json.loads(data)
        rows = []
        now = now_str()
        processes = payload.get("Processes") or {}
        for item in payload.get("Table") or []:
            if not item:
                continue
            sock = item.get("Socket") or {}
            sid = sock.get("ID") or {}
            iface = sid.get("Interface", "")
            if item.get("Iface"):
                iface = item.get("Iface")
            pid = item.get("PID", -1)
            proc_comm = proc_path = ""
            proc_pid = ""
            if pid is not None and int(pid) != -1 and str(pid) in processes:
                proc_pid = str(pid)
                proc = processes[str(pid)] or {}
                proc_path = proc.get("Path", "")
                proc_comm = proc.get("Comm", "")
            rows.append(
                {
                    "last_seen": now,
                    "src_port": sid.get("SourcePort", ""),
                    "src_ip": sid.get("Source", ""),
                    "dst_ip": sid.get("Destination", ""),
                    "dst_port": sid.get("DestinationPort", ""),
                    "proto": item.get("Proto", ""),
                    "uid": sock.get("UID", ""),
                    "inode": sock.get("INode", ""),
                    "iface": iface,
                    "family": sock.get("Family", ""),
                    "state": sock.get("State", ""),
                    "cookies": sid.get("Cookie", ""),
                    "rqueue": sock.get("RQueue", ""),
                    "wqueue": sock.get("WQueue", ""),
                    "expires": sock.get("Expires", ""),
                    "retrans": sock.get("Retrans", ""),
                    "timer": sock.get("Timer", ""),
                    "mark": sock.get("Mark", ""),
                    "proc_pid": proc_pid,
                    "proc_comm": proc_comm,
                    "proc_path": proc_path,
                }
            )
        self.db.replace_sockets(node, rows)

    def _format_connection_message(self, conn: Dict[str, Any], rule: ui_pb2.Rule, node: str) -> str:
        hostname = ""
        session = self._get_session(node)
        if session and session.data:
            hostname = session.data.name or ""
        args = conn.get("process_args") or []
        if isinstance(args, (list, tuple)):
            args = " ".join(str(x) for x in args)
        replacements = {
            "%rule.action%": rule.action,
            "%conn.time%": now_str(),
            "%conn.srcport%": str(conn.get("src_port", "")),
            "%conn.srcip%": str(conn.get("src_ip", "")),
            "%conn.dsthost%": str(conn.get("dst_host", "")),
            "%conn.dstip%": str(conn.get("dst_ip", "")),
            "%conn.dstport%": str(conn.get("dst_port", "")),
            "%conn.proto%": str(conn.get("protocol", "")),
            "%conn.process%": str(conn.get("process_path", "")),
            "%conn.process_cwd%": str(conn.get("process_cwd", "")),
            "%conn.process_args%": str(args),
            "%conn.action%": rule.action,
            "%node.addr%": node,
            "%node.hostname%": hostname,
        }
        template = self.cfg.get("notifications_missed_popup_tmpl", "") or C.DEFAULT_POPUP_TEMPLATE
        text = template
        for key, value in replacements.items():
            text = text.replace(key, value)
        return text

    # ------------------------------------------------------------- gRPC calls
    def Subscribe(self, node_config, context):
        raw_peer = context.peer() or ""
        peer = raw_peer
        addr = normalize_peer(raw_peer)
        cfg_json = node_config.config or "{}"
        try:
            cfg_dict = json.loads(cfg_json)
        except Exception:
            cfg_dict = {}

        # Effective configuration returned to the daemon: DefaultAction is
        # forced to the configured default (deny) while connected.
        newconf = ui_pb2.ClientConfig()
        newconf.CopyFrom(node_config)
        action = R.parse_action(self.cfg.get("default_action", C.ACTION_DENY))
        if action not in C.ACTIONS:
            action = C.ACTION_DENY
        cfg_dict["DefaultAction"] = action
        overrides = self.cfg.get("node_config_overrides", {}) or {}
        if isinstance(overrides, dict):
            cfg_dict.update(overrides)
        newconf.config = json.dumps(cfg_dict)
        # Clear rules in reply? UI returns copy with same rules; daemon doesn't use rules from reply.
        newconf.rules.clear()

        fw_dict = fwmod.sysfw_from_proto(node_config.systemFirewall)
        now = now_str()
        self.db.upsert_node(
            addr,
            hostname=node_config.name or "",
            version=node_config.version or "",
            daemon_version=node_config.version or "",
            config=newconf.config,
            firewall=fwmod.sysfw_to_json(fw_dict),
            is_firewall_running=1 if node_config.isFirewallRunning else 0,
            status="online",
            last_connection=now,
            last_seen=now,
            log_level=int(node_config.logLevel or 0),
        )
        filtered = self.cfg.duration_filter()
        for rule in node_config.rules:
            if rule.duration in filtered:
                continue
            self.db.add_rule_row(R.rule_to_row(rule, addr), replace=True)
            self._schedule_rule_timer(addr, rule)

        with self.lock:
            session = self.sessions.get(addr)
            if session is None or session.peer != peer:
                session = NodeSession(addr, peer)
                self.sessions[addr] = session
            session.peer = peer
            session.online = True
            session.last_seen = datetime.now()
            session.data = newconf
            session.config = cfg_dict
            session.firewall = fw_dict
            self.peer_to_node[peer] = addr

        log.info(
            "node subscribed: %s hostname=%s version=%s rules=%d firewall=%s",
            addr, node_config.name, node_config.version, len(node_config.rules),
            node_config.isFirewallRunning,
        )

        # Restore persisted interception-disabled state if requested.
        if self.cfg.get("persist_interception_state", False):
            wanted = bool(self.cfg.get("interception_enabled", True))
            if not wanted and node_config.isFirewallRunning:
                threading.Thread(
                    target=self.send_notification,
                    args=(addr, C.ACTION_DISABLE_INTERCEPTION),
                    daemon=True,
                ).start()

        # Flush queued notifications for this node shortly after subscription.
        threading.Thread(target=self.flush_outbox, daemon=True).start()
        return newconf

    def Ping(self, request, context):
        raw_peer = context.peer() or ""
        addr = self._node_addr_for_peer(raw_peer)
        stats = request.stats
        session = self._get_session(addr)
        now = now_str()
        try:
            hostname = session.data.name if session and session.data else ""
            version = session.data.version if session and session.data else ""
            self.db.upsert_node(
                addr,
                hostname=hostname,
                version=version,
                daemon_version=stats.daemon_version or "",
                daemon_uptime=str(timedelta(seconds=int(stats.uptime or 0))),
                daemon_rules=str(stats.rules),
                cons=str(stats.connections),
                cons_dropped=str(stats.dropped),
                status="online",
                last_connection=now,
                last_seen=now,
            )
            if session:
                session.last_seen = datetime.now()
                session.online = True

            for event in stats.events:
                event_dict = json_format.MessageToDict(event, preserving_proto_field_name=True)
                added = self.db.add_connection(addr, event_dict)
                rule_name = event.rule.name if event.HasField("rule") else ""
                if added and rule_name:
                    self.db.execute(
                        "UPDATE rules SET time=? WHERE name=? AND node=?",
                        (now, rule_name, addr),
                    )

            for table, mapping in (
                ("hosts", stats.by_host),
                ("procs", stats.by_executable),
                ("addrs", stats.by_address),
                ("ports", stats.by_port),
                ("users", stats.by_uid),
            ):
                if len(mapping) == 0:
                    continue
                items = []
                for what, hits in mapping.items():
                    if table == "users":
                        try:
                            import pwd
                            what = f"{pwd.getpwuid(int(what)).pw_name} ({what})"
                        except Exception:
                            pass
                    items.append((str(what), int(hits)))
                self.db.replace_stat_items(table, items)
        except Exception as exc:
            log.warning("Ping handling error for %s: %s", addr, exc)
        return ui_pb2.PingReply(id=request.id)

    def AskRule(self, request, context):
        raw_peer = context.peer() or ""
        addr = self._node_addr_for_peer(raw_peer)
        conn = json_format.MessageToDict(request, preserving_proto_field_name=True)

        # 1) If an enabled rule in our database already matches, re-apply it
        # (duration once so the daemon doesn't duplicate it on disk).
        if self.cfg.get("auto_match_existing_rules", True):
            try:
                rows = self.db.list_rules(node=addr)
                # Mirror the daemon's rule loader: rules are evaluated in name
                # order; an allow match is kept unless a deny/reject (or a
                # precedence rule) matches as well, which wins immediately.
                rows = sorted(rows, key=lambda r: r["name"] or "")
                match = None
                for row in rows:
                    rule = R.rule_from_row(row)
                    if not R.rule_matches(rule, conn):
                        continue
                    match = rule
                    if rule.action in (C.ACTION_DENY, C.ACTION_REJECT) or rule.precedence:
                        break
                if match is not None:
                    reply = ui_pb2.Rule()
                    reply.CopyFrom(match)
                    reply.duration = C.DURATION_ONCE
                    reply.created = int(time.time())
                    return reply
            except Exception as exc:
                log.warning("AskRule existing-rule matching error: %s", exc)

        queue_id = None
        is_new = False
        if self.cfg.get("queue_enabled", True):
            try:
                queue_id, is_new = self.db.enqueue_connection(conn, addr)
            except Exception as exc:
                log.warning("AskRule enqueue error: %s", exc)

        action = R.parse_action(self.cfg.get("default_action", C.ACTION_DENY))
        if self.cfg.get("auto_approve", False):
            action = C.ACTION_ALLOW
        if action not in C.ACTIONS:
            action = C.ACTION_DENY
        duration = R.parse_duration(
            self.cfg.get("default_duration", C.DURATION_ALWAYS) or C.DURATION_ALWAYS
        )
        if duration not in C.DURATIONS:
            duration = C.DURATION_ALWAYS
        target = self.cfg.get("default_target", C.TARGET_EXECUTABLE)

        # Build the automatic default rule from the configured default target
        # (executable by default), with the configured default action/duration.
        operator = None
        try:
            selectors = R.default_selectors_for_target(conn, target)
            operator = R.build_operator_for_selectors(conn, selectors)
        except Exception:
            operator = None
        if operator is None:
            operator = R.new_operator(C.RULE_TYPE_SIMPLE, C.OPERAND_TRUE, "")
        # Never persist a catch-all rule (operator=true) with a long duration:
        # that would block/allow every connection globally.
        if operator.operand == C.OPERAND_TRUE and duration != C.DURATION_ONCE:
            duration = C.DURATION_ONCE

        action_label = "allow" if action == C.ACTION_ALLOW else action
        name = R.auto_rule_name(
            action, duration, operator,
            is_list=(operator.type == C.RULE_TYPE_LIST),
            prefix="outwatch",
        )
        name = R.unique_rule_name(self.db, name, addr)
        desc = f"Outwatch default {action_label}"
        if queue_id:
            desc += f" (queue #{queue_id})"
        rule = R.new_rule(
            name=name,
            action=action,
            duration=duration,
            operator=operator,
            description=desc,
            enabled=True,
            precedence=False,
            nolog=False,
        )
        if duration != C.DURATION_ONCE and duration not in self.cfg.duration_filter():
            self.db.add_rule_row(R.rule_to_row(rule, addr), replace=True)
            self._schedule_rule_timer(addr, rule)
        if action == C.ACTION_ALLOW and queue_id and self.cfg.get("auto_approve", False):
            self.db.set_queue_status(queue_id, "approved", action=action, rule_name=rule.name)
        if is_new:
            host = conn.get("dst_host") or conn.get("dst_ip")
            log.info(
                "queued #%s: %s %s:%s -> %s:%s cmd=%r",
                queue_id, conn.get("protocol"), conn.get("src_ip"), conn.get("src_port"),
                host, conn.get("dst_port"), " ".join(conn.get("process_args") or []),
            )
            message = self._format_connection_message(conn, rule, addr)
            self._notify_hook(
                "connection_queued",
                {
                    "queue_id": queue_id,
                    "node": addr,
                    "connection": conn,
                    "rule": R.rule_to_dict(rule),
                    "message": message,
                    "title": conn.get("process_path") or f"{conn.get('dst_host') or conn.get('dst_ip')}:{conn.get('dst_port')}",
                },
                command_key="queue_notify_command",
            )
        return rule

    def Notifications(self, node_iter, context):
        raw_peer = context.peer() or ""
        peer = raw_peer
        addr = self._node_addr_for_peer(raw_peer)
        session = self._get_session(addr)
        if session is None:
            # Subscribe may not have been processed yet; try creating one.
            with self.lock:
                session = NodeSession(addr, peer)
                self.sessions[addr] = session
                self.peer_to_node[peer] = addr
        session.peer = peer
        session.online = True
        session.stop_event.clear()
        session.stream_active = True
        session.last_seen = datetime.now()
        log.info("notifications stream started: %s (%s)", addr, peer)

        def reader():
            try:
                for reply in node_iter:
                    session.last_seen = datetime.now()
                    self._handle_reply(session, reply)
            except Exception as exc:
                log.debug("notifications reader ended for %s: %s", addr, exc)
            finally:
                session.stop_event.set()
                # wake the generator if it is waiting on the queue
                try:
                    session.notifications.put_nowait(None)
                except Exception:
                    pass

        thread = threading.Thread(target=reader, name=f"notif-reader-{addr}", daemon=True)
        thread.start()

        try:
            while not self._stop.is_set() and not session.stop_event.is_set():
                try:
                    noti = session.notifications.get(timeout=0.5)
                except queue.Empty:
                    continue
                if noti is None:
                    break
                if noti.type <= 0:
                    break
                yield noti
        except Exception as exc:
            log.debug("notifications generator ended for %s: %s", addr, exc)
        finally:
            session.online = False
            session.stream_active = False
            session.stop_event.set()
            with session.lock:
                for pending in session.pending.values():
                    if not pending.event.is_set():
                        pending.reply = ui_pb2.NotificationReply(id=0, code=1, data="node disconnected")
                        pending.event.set()
                session.pending.clear()
                session.task_streams.clear()
            self.db.update_node(addr, status="offline", last_seen=now_str())
            with self.lock:
                if self.sessions.get(addr) is session:
                    self.sessions.pop(addr, None)
                if self.peer_to_node.get(peer) == addr:
                    self.peer_to_node.pop(peer, None)
            log.info("notifications stream closed: %s (%s)", addr, peer)
        return node_iter

    def PostAlert(self, alert, context):
        raw_peer = context.peer() or ""
        addr = self._node_addr_for_peer(raw_peer)
        alert_dict = json_format.MessageToDict(alert, preserving_proto_field_name=True)
        body = ""
        for key in ("text", "proc", "conn", "rule", "fwrule"):
            if key in alert_dict:
                val = alert_dict[key]
                body = val if isinstance(val, str) else json.dumps(val, sort_keys=True)
                break
        record = {
            "node": addr,
            "type": str(alert_dict.get("type", "")),
            "action": str(alert_dict.get("action", "")),
            "priority": str(alert_dict.get("priority", "")),
            "what": str(alert_dict.get("what", "")),
            "body": body,
            "status": 0,
        }
        try:
            self.db.add_alert(record)
        except Exception as exc:
            log.warning("PostAlert store error: %s", exc)
        log.info("alert from %s: %s %s", addr, alert_dict.get("type"), body[:200])
        self._notify_hook("alert", record)
        return ui_pb2.MsgResponse(id=alert.id if alert.id else 0)

    # ------------------------------------------------------- temp rule expiry
    def _schedule_rule_timer(self, node: str, rule: ui_pb2.Rule) -> None:
        if rule.duration == C.DURATION_ALWAYS:
            self._cancel_rule_timer(node, rule.name)
            return
        timeout = R.duration_to_seconds(rule.duration)
        if timeout <= 0:
            return
        created = int(rule.created or time.time())
        remaining = max(0.1, created + timeout - time.time())
        self._cancel_rule_timer(node, rule.name)
        timer = threading.Timer(remaining, self._expire_rule, args=(node, rule.name))
        timer.daemon = True
        with self.lock:
            self._timers[(node, rule.name)] = timer
        timer.start()

    def _cancel_rule_timer(self, node: str, name: str) -> None:
        with self.lock:
            timer = self._timers.pop((node, name), None)
        if timer is not None:
            timer.cancel()

    def _expire_rule(self, node: str, name: str) -> None:
        with self.lock:
            self._timers.pop((node, name), None)
        row = self.db.get_rule_row(name, node)
        if row is None:
            return
        rule = R.rule_from_row(row)
        if not rule.enabled or rule.duration == C.DURATION_ALWAYS:
            return
        self.db.set_rule_enabled(name, node, False)
        rule.enabled = False
        log.info("temporary rule expired: %s on %s", name, node)
        try:
            self.send_notification(node, C.ACTION_DISABLE_RULE, rules=[rule], timeout=3.0)
        except Exception:
            pass

    def expire_rules_on_start(self) -> None:
        now = time.time()
        for row in self.db.list_rules():
            if str(row["enabled"]) != "True":
                continue
            duration = row["duration"] or ""
            if duration == C.DURATION_ALWAYS:
                continue
            rule = R.rule_from_row(row)
            timeout = R.duration_to_seconds(duration)
            created = int(rule.created or now)
            if duration == C.DURATION_UNTIL_RESTART or timeout <= 0 or now > created + timeout:
                self.db.set_rule_enabled(row["name"], row["node"], False)
            else:
                self._schedule_rule_timer(row["node"], rule)

    # ------------------------------------------------------------- outbox etc.
    def flush_outbox(self) -> int:
        sent_count = 0
        for row in self.db.pending_outbox():
            node = row["node"] or None
            action_type = int(row["type"])
            rules = []
            try:
                raw_rules = json.loads(row["rules"] or "[]")
                for item in raw_rules:
                    rules.append(R.rule_from_dict(item))
            except Exception as exc:
                self.db.mark_outbox(row["id"], True, f"invalid rules: {exc}")
                continue
            sysfw = None
            if row["sys_firewall"]:
                try:
                    sysfw = fwmod.sysfw_to_proto(json.loads(row["sys_firewall"]))
                except Exception as exc:
                    self.db.mark_outbox(row["id"], True, f"invalid firewall: {exc}")
                    continue
            # Only attempt if target node(s) are online.
            if node is not None:
                session = self._get_session(node)
                if session is None or not session.online:
                    continue
            elif not self._online_sessions():
                continue
            res = self.send_notification(
                node, action_type, data=row["data"] or "", rules=rules,
                sys_firewall=sysfw, timeout=5.0,
            )
            if res.get("ok"):
                self.db.mark_outbox(row["id"], True, "")
                sent_count += 1
            else:
                err = res.get("error", "")
                if "not connected" in err or "timeout" in err or "no nodes" in err:
                    self.db.mark_outbox(row["id"], False, err)
                else:
                    self.db.mark_outbox(row["id"], True, err)
        return sent_count

    def status(self) -> Dict[str, Any]:
        nodes = []
        online_map = {s.addr: s for s in self._online_sessions()}
        seen = set()
        for session in online_map.values():
            seen.add(session.addr)
            data = session.data
            row = self.db.get_node(session.addr)
            nodes.append(
                {
                    "addr": session.addr,
                    "hostname": (data.name if data else "") or (row["hostname"] if row else ""),
                    "version": (data.version if data else "") or (row["version"] if row else ""),
                    "daemon_version": (row["daemon_version"] if row else "") or "",
                    "status": "online",
                    "is_firewall_running": bool(row["is_firewall_running"]) if row else (bool(data.isFirewallRunning) if data else False),
                    "last_seen": session.last_seen.isoformat(),
                    "stream_active": session.stream_active,
                    "uptime": row["daemon_uptime"] if row else "",
                    "rules": row["daemon_rules"] if row else "",
                    "connections": row["cons"] if row else "",
                    "dropped": row["cons_dropped"] if row else "",
                }
            )
        for row in self.db.list_nodes():
            if row["addr"] in seen:
                continue
            nodes.append(
                {
                    "addr": row["addr"],
                    "hostname": row["hostname"] or "",
                    "version": row["version"] or "",
                    "daemon_version": row["daemon_version"] or "",
                    "status": row["status"] or "offline",
                    "is_firewall_running": bool(row["is_firewall_running"]),
                    "last_seen": row["last_seen"] or "",
                    "stream_active": False,
                    "uptime": row["daemon_uptime"] or "",
                    "rules": row["daemon_rules"] or "",
                    "connections": row["cons"] or "",
                    "dropped": row["cons_dropped"] or "",
                }
            )
        return {
            "running": True,
            "version": C.VERSION,
            "ui_socket": self.cfg.ui_socket,
            "control_socket": self.cfg.control_socket,
            "config_file": self.cfg.config_file,
            "db_file": self.cfg.db_file,
            "uptime": int(time.time() - self.started_at),
            "nodes": nodes,
            "queue": self.db.queue_counts(),
        }


# ------------------------------------------------------------------ control
class ControlServer:
    def __init__(self, service: UIService, server: "OutwatchServer"):
        self.service = service
        self.server = server
        self.socket_path = unix_path_from_target(service.cfg.control_socket) or service.cfg.control_socket
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()

    def start(self) -> None:
        path = self.socket_path
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        if os.path.exists(path):
            try:
                os.unlink(path)
            except OSError:
                pass
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.bind(path)
        try:
            os.chmod(path, 0o660)
        except OSError:
            pass
        sock.listen(32)
        sock.settimeout(0.5)
        self._sock = sock
        self._thread = threading.Thread(target=self._loop, name="outwatch-control", daemon=True)
        self._thread.start()
        log.info("control socket listening on %s", path)

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(15.0)
            buf = b""
            while b"\n" not in buf:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf += chunk
            if not buf:
                return
            req = json.loads(buf.decode("utf-8", errors="replace").splitlines()[0])
            resp = self._dispatch(req)
            conn.sendall(json.dumps(resp, default=str).encode("utf-8") + b"\n")
        except Exception as exc:
            try:
                conn.sendall(json.dumps({"ok": False, "error": str(exc)}).encode("utf-8") + b"\n")
            except OSError:
                pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _dispatch(self, req: Dict[str, Any]) -> Dict[str, Any]:
        cmd = req.get("cmd")
        if cmd == "ping":
            return {"ok": True, "data": {"pong": True}}
        if cmd == "status":
            return {"ok": True, "data": self.service.status()}
        if cmd == "reload_config":
            self.service.cfg.load()
            return {"ok": True}
        if cmd == "notify":
            node = req.get("node") or None
            action_type = int(req.get("type", 0))
            data = req.get("data") or ""
            rules = []
            try:
                for item in req.get("rules") or []:
                    rules.append(R.rule_from_dict(item))
            except Exception as exc:
                return {"ok": False, "error": f"invalid rule: {exc}"}
            sysfw = None
            if req.get("sys_firewall"):
                try:
                    sysfw = fwmod.sysfw_to_proto(req.get("sys_firewall"))
                except Exception as exc:
                    return {"ok": False, "error": f"invalid firewall config: {exc}"}
            res = self.service.send_notification(
                node, action_type, data=data, rules=rules, sys_firewall=sysfw
            )
            return res
        if cmd == "flush_outbox":
            return {"ok": True, "data": {"sent": self.service.flush_outbox()}}
        if cmd == "shutdown":
            threading.Thread(target=self.server.request_stop, daemon=True).start()
            return {"ok": True, "data": {"shutting_down": True}}
        return {"ok": False, "error": f"unknown control command: {cmd}"}

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        try:
            if os.path.exists(self.socket_path):
                os.unlink(self.socket_path)
        except OSError:
            pass


# --------------------------------------------------------------- downloaders
class DownloaderManager:
    """Simple console equivalent of the GUI downloader/list-subscription plugins."""

    def __init__(self, cfg: C.Config, db: Database, stop_event: threading.Event):
        self.cfg = cfg
        self.db = db
        self.stop_event = stop_event
        self._last_run: Dict[str, float] = {}
        self._thread: Optional[threading.Thread] = None

    def tasks(self) -> List[Dict[str, Any]]:
        result = []
        for item in self.cfg.get("downloaders", []) or []:
            if isinstance(item, dict):
                t = dict(item)
                t.setdefault("name", "downloader")
                result.append(t)
        for item in self.cfg.get("list_subscriptions", []) or []:
            if not isinstance(item, dict):
                continue
            urls = []
            if item.get("url"):
                urls.append(
                    {
                        "remote": item.get("url"),
                        "localfile": item.get("localfile", ""),
                        "enabled": item.get("enabled", True),
                    }
                )
            for url in item.get("urls") or []:
                urls.append(url)
            result.append(
                {
                    "name": item.get("name", "subscription"),
                    "interval": item.get("interval", 12),
                    "units": item.get("units", "hours"),
                    "urls": urls,
                    "subscription": True,
                }
            )
        return result

    @staticmethod
    def _interval_seconds(task: Dict[str, Any]) -> float:
        try:
            value = float(task.get("interval", 1))
        except (TypeError, ValueError):
            value = 1.0
        units = str(task.get("units", "hours")).lower()
        mult = {"seconds": 1, "minutes": 60, "hours": 3600, "days": 86400}.get(units, 3600)
        return max(1.0, value * mult)

    def start(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="outwatch-downloaders", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self.stop_event.wait(5.0):
            self.run_due()

    def run_due(self) -> None:
        now = time.time()
        for task in self.tasks():
            name = task.get("name", "downloader")
            interval = self._interval_seconds(task)
            last = self._last_run.get(name, 0)
            if now - last >= interval:
                self._last_run[name] = now
                try:
                    self.run_task(task)
                except Exception as exc:
                    self.db.set_task_data(
                        "downloader", "local", name, {"name": name, "ok": False, "error": str(exc)}
                    )

    def run_task(self, task: Dict[str, Any]) -> Dict[str, Any]:
        name = task.get("name", "downloader")
        results = []
        ok_all = True
        for url in task.get("urls") or []:
            if not url.get("enabled", True):
                continue
            remote = url.get("remote", "")
            localfile = url.get("localfile", "")
            if not remote or not localfile:
                ok_all = False
                results.append({"remote": remote, "ok": False, "error": "empty url or localfile"})
                continue
            try:
                os.makedirs(os.path.dirname(os.path.abspath(localfile)) or ".", exist_ok=True)
                req = urllib.request.Request(
                    remote, headers={"User-Agent": f"outwatch/{C.VERSION}"}
                )
                with urllib.request.urlopen(req, timeout=30) as resp:
                    data = resp.read()
                tmp = localfile + ".outwatch.tmp"
                with open(tmp, "wb") as fd:
                    fd.write(data)
                os.replace(tmp, localfile)
                results.append({"remote": remote, "ok": True, "bytes": len(data)})
            except Exception as exc:
                ok_all = False
                results.append({"remote": remote, "ok": False, "error": str(exc)})
        payload = {"name": name, "ok": ok_all, "results": results, "updated": now_str()}
        self.db.set_task_data("downloader", "local", name, payload)
        return payload

    def run_named(self, name: str) -> Dict[str, Any]:
        for task in self.tasks():
            if task.get("name") == name:
                return self.run_task(task)
        raise ValueError(f"downloader not found: {name}")


# ------------------------------------------------------------- server wrapper
class OutwatchServer:
    def __init__(self, cfg: C.Config, db: Database):
        self.cfg = cfg
        self.db = db
        self.service = UIService(cfg, db)
        self.grpc_server: Optional[grpc.Server] = None
        self.control: Optional[ControlServer] = None
        self._stop = threading.Event()
        self._threads: List[threading.Thread] = []
        self._downloaders = DownloaderManager(cfg, db, self._stop)

    def _credentials(self):
        auth_type = str(self.cfg.get("auth_type", "none") or "none").lower()
        if auth_type in ("none", "simple", ""):
            return None
        cert_file = self.cfg.get("auth_cert", "")
        key_file = self.cfg.get("auth_certkey", "")
        if not cert_file or not key_file:
            raise RuntimeError("TLS auth requires auth_cert and auth_certkey")
        with open(cert_file, "rb") as fd:
            cert = fd.read()
        with open(key_file, "rb") as fd:
            key = fd.read()
        root = None
        ca_file = self.cfg.get("auth_ca_cert", "")
        if ca_file:
            with open(ca_file, "rb") as fd:
                root = fd.read()
        require_client_auth = auth_type == "mtls"
        return grpc.ssl_server_credentials(
            [(key, cert)], root_certificates=root, require_client_auth=require_client_auth
        )

    def start(self) -> None:
        self.cfg.ensure_dirs()
        self.db.reset_node_statuses()
        self.service.expire_rules_on_start()

        target = self.cfg.ui_socket
        path = unix_path_from_target(target)
        if path:
            os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
            if os.path.exists(path):
                try:
                    os.unlink(path)
                except OSError:
                    pass
        max_workers = max(4, int(self.cfg.get("server_max_workers", 20) or 20))
        keepalive = int(self.cfg.get("server_keepalive", 5000) or 0)
        keepalive_timeout = int(self.cfg.get("server_keepalive_timeout", 20000) or 0)
        options = [
            ("grpc.max_send_message_length", self.cfg.max_message_length()),
            ("grpc.max_receive_message_length", self.cfg.max_message_length()),
            ("grpc.so_reuseport", 0),
        ]
        if keepalive > 0:
            options.append(("grpc.keepalive_time_ms", keepalive))
            options.append(("grpc.keepalive_permit_without_calls", True))
        if keepalive_timeout > 0:
            options.append(("grpc.keepalive_timeout_ms", keepalive_timeout))
        max_clients = int(self.cfg.get("server_max_clients", 0) or 0)
        if max_clients > 0:
            options.append(("grpc.max_allowed_incoming_connections", max_clients))
        self.grpc_server = grpc.server(
            futures.ThreadPoolExecutor(max_workers=max_workers),
            options=options,
        )
        ui_pb2_grpc.add_UIServicer_to_server(self.service, self.grpc_server)
        credentials = self._credentials()
        if credentials is not None:
            port = self.grpc_server.add_secure_port(target, credentials)
        else:
            port = self.grpc_server.add_insecure_port(target)
        if not port:
            raise RuntimeError(f"could not bind gRPC UI service on {target}")
        if path:
            try:
                os.chmod(path, 0o660)
            except OSError:
                pass
        self.grpc_server.start()
        log.info("outwatch gRPC UI service listening on %s", target)

        self.control = ControlServer(self.service, self)
        self.control.start()

        self._threads.append(
            threading.Thread(target=self._outbox_loop, name="outwatch-outbox", daemon=True)
        )
        self._threads.append(
            threading.Thread(target=self._cleaner_loop, name="outwatch-cleaner", daemon=True)
        )
        for thread in self._threads:
            thread.start()
        self._downloaders.start()
        log.info("outwatch %s started (pid %d)", C.VERSION, os.getpid())

    def _outbox_loop(self) -> None:
        last_clean = 0.0
        while not self._stop.wait(0.5):
            try:
                self.service.flush_outbox()
                if time.time() - last_clean > 300:
                    self.db.delete_sent_outbox()
                    last_clean = time.time()
            except Exception as exc:
                log.debug("outbox loop error: %s", exc)

    def _cleaner_loop(self) -> None:
        interval = max(1, int(self.cfg.get("db_purge_interval", 5) or 5)) * 60
        while not self._stop.wait(interval):
            try:
                if self.cfg.get("db_purge_oldest", True):
                    removed = self.service.app.purge_oldest()
                    if removed > 0:
                        log.info("purged %d old connection records", removed)
                self.db.optimize()
            except Exception as exc:
                log.debug("cleaner loop error: %s", exc)

    def request_stop(self) -> None:
        self._stop.set()

    def stop(self) -> None:
        self._stop.set()
        # wake notification generators
        for session in list(self.service.sessions.values()):
            session.stop_event.set()
            try:
                session.notifications.put_nowait(None)
            except Exception:
                pass
        if self.control is not None:
            self.control.stop()
        if self.grpc_server is not None:
            try:
                self.grpc_server.stop(grace=1.0).wait(timeout=3.0)
            except Exception:
                try:
                    self.grpc_server.stop(0)
                except Exception:
                    pass
        with self.service.lock:
            for timer in self.service._timers.values():
                timer.cancel()
            self.service._timers.clear()
        path = unix_path_from_target(self.cfg.ui_socket)
        if path and os.path.exists(path):
            try:
                os.unlink(path)
            except OSError:
                pass
        log.info("outwatch stopped")

    def serve_forever(self) -> None:
        self.start()
        try:
            while not self._stop.wait(0.5):
                pass
        finally:
            self.stop()


def run_server(cfg: C.Config, db: Database) -> None:
    setup_logging(cfg)
    server = OutwatchServer(cfg, db)

    def _signal(signum, frame):
        log.info("received signal %s, stopping", signum)
        server.request_stop()

    signal.signal(signal.SIGINT, _signal)
    signal.signal(signal.SIGTERM, _signal)
    server.serve_forever()
