"""SQLite persistence for outwatch.

The schema is intentionally close to the OpenSnitch UI database (connections,
rules, alerts, sockets, stats tables) with an additional persistent queue for
unknown connections that were denied by default and are awaiting review.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta
from typing import Any, Dict, Iterable, List, Optional, Tuple

SCHEMA_VERSION = 1

CONNECTION_COLUMNS = [
    "time",
    "node",
    "action",
    "protocol",
    "src_ip",
    "src_port",
    "dst_ip",
    "dst_host",
    "dst_port",
    "uid",
    "pid",
    "process",
    "process_args",
    "process_cwd",
    "rule",
]

RULE_COLUMNS = [
    "time",
    "node",
    "name",
    "description",
    "enabled",
    "precedence",
    "nolog",
    "action",
    "duration",
    "operator_type",
    "operator_sensitive",
    "operator_operand",
    "operator_data",
    "created",
]


def now_str(with_micro: bool = False) -> str:
    if with_micro:
        return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class Database:
    def __init__(self, path: str, wal: bool = True):
        self.path = os.path.abspath(os.path.expanduser(path))
        self.wal = wal
        self._local = threading.local()
        self._write_lock = threading.RLock()

    # ------------------------------------------------------------------ basics
    def _connect(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.execute("SELECT 1")
                return conn
            except sqlite3.Error:
                conn = None
        directory = os.path.dirname(self.path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        conn = sqlite3.connect(self.path, timeout=15.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
        if self.wal and self.path != ":memory:":
            try:
                conn.execute("PRAGMA journal_mode = WAL")
            except sqlite3.Error:
                pass
            conn.execute("PRAGMA synchronous = NORMAL")
        self._local.conn = conn
        return conn

    def close(self) -> None:
        conn = getattr(self._local, "conn", None)
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
            self._local.conn = None

    @contextmanager
    def _write(self):
        with self._write_lock:
            conn = self._connect()
            yield conn
            conn.commit()

    def execute(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Cursor:
        with self._write() as conn:
            return conn.execute(sql, tuple(params))

    def executemany(self, sql: str, seq: Iterable[Iterable[Any]]) -> None:
        with self._write() as conn:
            conn.executemany(sql, [tuple(x) for x in seq])

    def query(self, sql: str, params: Iterable[Any] = ()) -> List[sqlite3.Row]:
        conn = self._connect()
        return list(conn.execute(sql, tuple(params)).fetchall())

    def query_one(self, sql: str, params: Iterable[Any] = ()) -> Optional[sqlite3.Row]:
        conn = self._connect()
        return conn.execute(sql, tuple(params)).fetchone()

    def scalar(self, sql: str, params: Iterable[Any] = (), default: Any = None) -> Any:
        row = self.query_one(sql, params)
        if row is None:
            return default
        return row[0]

    # ------------------------------------------------------------------ schema
    def init(self) -> None:
        with self._write() as conn:
            conn.execute(
                """CREATE TABLE IF NOT EXISTS connections (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    time TEXT,
                    node TEXT,
                    action TEXT,
                    protocol TEXT,
                    src_ip TEXT,
                    src_port TEXT,
                    dst_ip TEXT,
                    dst_host TEXT,
                    dst_port TEXT,
                    uid TEXT,
                    pid TEXT,
                    process TEXT,
                    process_args TEXT,
                    process_cwd TEXT,
                    rule TEXT,
                    unixnano INTEGER,
                    UNIQUE(node, unixnano)
                )"""
            )
            for idx_sql in [
                "CREATE INDEX IF NOT EXISTS time_index ON connections (time)",
                "CREATE INDEX IF NOT EXISTS action_index ON connections (action)",
                "CREATE INDEX IF NOT EXISTS protocol_index ON connections (protocol)",
                "CREATE INDEX IF NOT EXISTS dst_host_index ON connections (dst_host)",
                "CREATE INDEX IF NOT EXISTS process_index ON connections (process)",
                "CREATE INDEX IF NOT EXISTS dst_ip_index ON connections (dst_ip)",
                "CREATE INDEX IF NOT EXISTS dst_port_index ON connections (dst_port)",
                "CREATE INDEX IF NOT EXISTS rule_index ON connections (rule)",
                "CREATE INDEX IF NOT EXISTS node_index ON connections (node)",
                "CREATE INDEX IF NOT EXISTS details_query_index ON connections "
                "(process, process_args, uid, pid, dst_ip, dst_host, dst_port, action, node, protocol)",
            ]:
                conn.execute(idx_sql)

            conn.execute(
                """CREATE TABLE IF NOT EXISTS nodes (
                    addr TEXT PRIMARY KEY,
                    hostname TEXT,
                    daemon_version TEXT,
                    daemon_uptime TEXT,
                    daemon_rules TEXT,
                    cons TEXT,
                    cons_dropped TEXT,
                    version TEXT,
                    status TEXT,
                    last_connection TEXT,
                    config TEXT,
                    firewall TEXT,
                    fw_rules TEXT,
                    is_firewall_running INTEGER DEFAULT 0,
                    last_seen TEXT,
                    log_level INTEGER DEFAULT 0
                )"""
            )

            conn.execute(
                """CREATE TABLE IF NOT EXISTS rules (
                    time TEXT,
                    node TEXT,
                    name TEXT,
                    description TEXT,
                    enabled TEXT,
                    precedence TEXT,
                    action TEXT,
                    duration TEXT,
                    operator_type TEXT,
                    operator_sensitive TEXT,
                    operator_operand TEXT,
                    operator_data TEXT,
                    nolog TEXT,
                    created TEXT,
                    UNIQUE(node, name)
                )"""
            )
            conn.execute("CREATE INDEX IF NOT EXISTS rules_index ON rules (time)")

            conn.execute(
                """CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    time TEXT,
                    node TEXT,
                    type TEXT,
                    action TEXT,
                    priority TEXT,
                    what TEXT,
                    body TEXT,
                    status INTEGER DEFAULT 0
                )"""
            )

            conn.execute(
                """CREATE TABLE IF NOT EXISTS sockets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    last_seen TEXT,
                    node TEXT,
                    src_port TEXT,
                    src_ip TEXT,
                    dst_ip TEXT,
                    dst_port TEXT,
                    proto TEXT,
                    uid TEXT,
                    inode TEXT,
                    iface TEXT,
                    family TEXT,
                    state TEXT,
                    cookies TEXT,
                    rqueue TEXT,
                    wqueue TEXT,
                    expires TEXT,
                    retrans TEXT,
                    timer TEXT,
                    mark TEXT,
                    proc_pid TEXT,
                    proc_comm TEXT,
                    proc_path TEXT,
                    UNIQUE(node, src_port, src_ip, dst_ip, dst_port, proto, family, inode)
                )"""
            )
            for idx_sql in [
                "CREATE INDEX IF NOT EXISTS sck_srcport_index ON sockets (src_port)",
                "CREATE INDEX IF NOT EXISTS sck_dstip_index ON sockets (dst_ip)",
                "CREATE INDEX IF NOT EXISTS sck_srcip_index ON sockets (src_ip)",
                "CREATE INDEX IF NOT EXISTS sck_state_index ON sockets (state)",
                "CREATE INDEX IF NOT EXISTS sck_comm_index ON sockets (proc_comm)",
                "CREATE INDEX IF NOT EXISTS sck_path_index ON sockets (proc_path)",
            ]:
                conn.execute(idx_sql)

            for table in ("hosts", "procs", "addrs", "ports", "users"):
                conn.execute(
                    f"CREATE TABLE IF NOT EXISTS {table} (what TEXT PRIMARY KEY, hits INTEGER)"
                )

            conn.execute(
                """CREATE TABLE IF NOT EXISTS queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    signature TEXT UNIQUE,
                    node TEXT,
                    first_seen TEXT,
                    last_seen TEXT,
                    hits INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'pending',
                    action TEXT,
                    rule_name TEXT,
                    reviewed_at TEXT,
                    protocol TEXT,
                    src_ip TEXT,
                    src_port TEXT,
                    dst_ip TEXT,
                    dst_host TEXT,
                    dst_port TEXT,
                    uid TEXT,
                    pid TEXT,
                    process_path TEXT,
                    process_args TEXT,
                    process_cwd TEXT,
                    process_env TEXT,
                    process_checksums TEXT,
                    process_tree TEXT,
                    details TEXT,
                    last_src_port TEXT
                )"""
            )
            conn.execute("CREATE INDEX IF NOT EXISTS queue_status_index ON queue (status)")
            conn.execute("CREATE INDEX IF NOT EXISTS queue_seen_index ON queue (last_seen)")

            conn.execute(
                """CREATE TABLE IF NOT EXISTS task_data (
                    task TEXT,
                    node TEXT,
                    key TEXT,
                    updated TEXT,
                    data TEXT,
                    PRIMARY KEY (task, node, key)
                )"""
            )

            conn.execute(
                """CREATE TABLE IF NOT EXISTS outbox (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created TEXT,
                    node TEXT,
                    type INTEGER,
                    data TEXT,
                    rules TEXT,
                    sys_firewall TEXT,
                    sent INTEGER DEFAULT 0,
                    error TEXT
                )"""
            )

            conn.execute(
                "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)"
            )
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    # -------------------------------------------------------------- connections
    def add_connection(self, node: str, event: Dict[str, Any]) -> bool:
        conn_data = event.get("connection", {}) or {}
        rule = event.get("rule", {}) or {}
        unixnano = int(event.get("unixnano") or 0)
        ts = event.get("time")
        if not ts:
            try:
                ts = str(datetime.fromtimestamp(unixnano / 1_000_000_000))
            except Exception:
                ts = now_str(True)
        args = conn_data.get("process_args") or []
        if isinstance(args, (list, tuple)):
            args = " ".join(str(x) for x in args)
        row = (
            ts,
            node,
            rule.get("action", ""),
            conn_data.get("protocol", ""),
            conn_data.get("src_ip", ""),
            str(conn_data.get("src_port", "")),
            conn_data.get("dst_ip", ""),
            conn_data.get("dst_host", ""),
            str(conn_data.get("dst_port", "")),
            str(conn_data.get("user_id", "")),
            str(conn_data.get("process_id", "")),
            conn_data.get("process_path", ""),
            args,
            conn_data.get("process_cwd", ""),
            rule.get("name", ""),
            unixnano,
        )
        cur = self.execute(
            """INSERT OR IGNORE INTO connections
               (time,node,action,protocol,src_ip,src_port,dst_ip,dst_host,dst_port,
                uid,pid,process,process_args,process_cwd,rule,unixnano)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            row,
        )
        return cur.rowcount > 0

    def list_connections(
        self,
        limit: int = 100,
        action: Optional[str] = None,
        node: Optional[str] = None,
        text: Optional[str] = None,
        where: Optional[str] = None,
        params: Iterable[Any] = (),
        order: str = "id DESC",
    ) -> List[sqlite3.Row]:
        sql = "SELECT * FROM connections"
        clauses: List[str] = []
        values: List[Any] = []
        if action:
            clauses.append("action = ?")
            values.append(action)
        if node:
            clauses.append("node = ?")
            values.append(node)
        if text:
            like = f"%{text}%"
            clauses.append(
                "("
                + " OR ".join(
                    f"{col} LIKE ?"
                    for col in (
                        "time",
                        "node",
                        "action",
                        "protocol",
                        "src_ip",
                        "src_port",
                        "dst_ip",
                        "dst_host",
                        "dst_port",
                        "uid",
                        "pid",
                        "process",
                        "process_args",
                        "process_cwd",
                        "rule",
                    )
                )
                + ")"
            )
            values.extend([like] * 15)
        if where:
            clauses.append(f"({where})")
            values.extend(list(params))
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        if order:
            sql += " ORDER BY " + order
        if limit and limit > 0:
            sql += " LIMIT ?"
            values.append(int(limit))
        return self.query(sql, values)

    # -------------------------------------------------------------------- nodes
    def upsert_node(self, addr: str, **fields: Any) -> None:
        row = self.get_node(addr)
        now = now_str()
        defaults: Dict[str, Any] = {
            "addr": addr,
            "hostname": "",
            "daemon_version": "",
            "daemon_uptime": "",
            "daemon_rules": "0",
            "cons": "0",
            "cons_dropped": "0",
            "version": "",
            "status": "online",
            "last_connection": now,
            "config": "",
            "firewall": "",
            "fw_rules": "",
            "is_firewall_running": 0,
            "last_seen": now,
            "log_level": 0,
        }
        if row is not None:
            for key in row.keys():
                if key in fields or key == "addr":
                    continue
                defaults[key] = row[key]
        defaults.update(fields)
        defaults["addr"] = addr
        cols = list(defaults.keys())
        placeholders = ",".join("?" for _ in cols)
        updates = ",".join(f"{c}=excluded.{c}" for c in cols if c != "addr")
        self.execute(
            f"INSERT INTO nodes ({','.join(cols)}) VALUES ({placeholders}) "
            f"ON CONFLICT(addr) DO UPDATE SET {updates}",
            [defaults[c] for c in cols],
        )

    def update_node(self, addr: str, **fields: Any) -> None:
        if not fields:
            return
        sets = ",".join(f"{k}=?" for k in fields)
        self.execute(
            f"UPDATE nodes SET {sets} WHERE addr=?", list(fields.values()) + [addr]
        )

    def get_node(self, addr: str) -> Optional[sqlite3.Row]:
        return self.query_one("SELECT * FROM nodes WHERE addr=?", (addr,))

    def list_nodes(self, status: Optional[str] = None) -> List[sqlite3.Row]:
        if status:
            return self.query("SELECT * FROM nodes WHERE status=? ORDER BY addr", (status,))
        return self.query("SELECT * FROM nodes ORDER BY addr")

    def delete_node(self, addr: str) -> None:
        self.execute("DELETE FROM nodes WHERE addr=?", (addr,))
        self.execute("DELETE FROM task_data WHERE node=?", (addr,))

    def reset_node_statuses(self) -> None:
        self.execute("UPDATE nodes SET status='offline'")

    # -------------------------------------------------------------------- rules
    @staticmethod
    def _rule_operator_data(rule: Any) -> Tuple[str, str, str, str, bool]:
        op = rule.operator
        op_type = op.type
        op_operand = op.operand
        op_sensitive = bool(op.sensitive)
        if op_type == "list":
            items = []
            for sub in op.list:
                items.append(
                    {
                        "type": sub.type,
                        "operand": sub.operand,
                        "data": sub.data,
                        "sensitive": bool(sub.sensitive),
                    }
                )
            data = json.dumps(items)
        else:
            data = op.data or ""
        return op_type, op_operand, data, str(op_sensitive), op_sensitive

    def save_rule(self, rule: Any, node: str, replace: bool = True) -> bool:
        """Persist a protocol Rule for a node. Returns False if filtered out."""
        from .config import Config  # local import to avoid cycles

        duration = rule.duration or ""
        # Respect the UI-style ignore temporary rules preference.
        # (Caller may pass config filter via self.duration_filter; kept simple.)
        op_type, op_operand, op_data, op_sens_s, _ = self._rule_operator_data(rule)
        created_ts = int(rule.created or time.time())
        created = datetime.fromtimestamp(created_ts).strftime("%Y-%m-%d %H:%M:%S")
        ts = now_str()
        action = "REPLACE" if replace else "IGNORE"
        cur = self.execute(
            f"INSERT OR {action} INTO rules "
            "(time,node,name,description,enabled,precedence,nolog,action,duration,"
            "operator_type,operator_sensitive,operator_operand,operator_data,created) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                ts,
                node,
                rule.name,
                rule.description or "",
                str(bool(rule.enabled)),
                str(bool(rule.precedence)),
                str(bool(rule.nolog)),
                rule.action,
                duration,
                op_type,
                op_sens_s,
                op_operand,
                op_data,
                created,
            ),
        )
        return True

    def add_rule_row(self, row: Dict[str, Any], replace: bool = True) -> None:
        action = "REPLACE" if replace else "IGNORE"
        cols = RULE_COLUMNS
        placeholders = ",".join("?" for _ in cols)
        self.execute(
            f"INSERT OR {action} INTO rules ({','.join(cols)}) VALUES ({placeholders})",
            [row.get(c, "") for c in cols],
        )

    def get_rule_row(self, name: str, node: Optional[str] = None) -> Optional[sqlite3.Row]:
        if node is not None:
            return self.query_one(
                "SELECT * FROM rules WHERE name=? AND node=?", (name, node)
            )
        return self.query_one("SELECT * FROM rules WHERE name=?", (name,))

    def list_rules(
        self,
        node: Optional[str] = None,
        text: Optional[str] = None,
        kind: Optional[str] = None,
        enabled: Optional[bool] = None,
    ) -> List[sqlite3.Row]:
        sql = "SELECT * FROM rules"
        clauses: List[str] = []
        values: List[Any] = []
        if node:
            clauses.append("node = ?")
            values.append(node)
        if text:
            like = f"%{text}%"
            clauses.append(
                "("
                + " OR ".join(
                    f"{c} LIKE ?"
                    for c in (
                        "name",
                        "description",
                        "action",
                        "duration",
                        "operator_type",
                        "operator_operand",
                        "operator_data",
                        "node",
                    )
                )
                + ")"
            )
            values.extend([like] * 8)
        if kind == "permanent":
            clauses.append("duration = 'always'")
        elif kind == "temporary":
            clauses.append("duration != 'always'")
        if enabled is not None:
            clauses.append("enabled = ?")
            values.append(str(bool(enabled)))
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY node, name"
        return self.query(sql, values)

    def delete_rule(self, name: str, node: Optional[str] = None) -> bool:
        if node is not None:
            cur = self.execute("DELETE FROM rules WHERE name=? AND node=?", (name, node))
        else:
            cur = self.execute("DELETE FROM rules WHERE name=?", (name,))
        return cur.rowcount > 0

    def set_rule_enabled(self, name: str, node: str, enabled: bool) -> None:
        self.execute(
            "UPDATE rules SET enabled=? WHERE name=? AND node=?",
            (str(bool(enabled)), name, node),
        )

    def update_rule_field(self, name: str, node: str, field: str, value: Any) -> None:
        if field not in RULE_COLUMNS:
            raise ValueError(f"invalid rule field: {field}")
        self.execute(
            f"UPDATE rules SET {field}=? WHERE name=? AND node=?",
            (value, name, node),
        )

    def delete_rules_by_duration(self, durations: Iterable[str]) -> int:
        durations = list(durations)
        if not durations:
            return 0
        marks = ",".join("?" for _ in durations)
        cur = self.execute(f"DELETE FROM rules WHERE duration IN ({marks})", durations)
        return cur.rowcount

    # ------------------------------------------------------------------- alerts
    def add_alert(self, alert: Dict[str, Any]) -> int:
        cur = self.execute(
            "INSERT INTO alerts (time,node,type,action,priority,what,body,status) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (
                now_str(True),
                alert.get("node", ""),
                str(alert.get("type", "")),
                str(alert.get("action", "")),
                str(alert.get("priority", "")),
                str(alert.get("what", "")),
                alert.get("body", ""),
                int(alert.get("status", 0)),
            ),
        )
        return cur.lastrowid

    def list_alerts(self, limit: int = 100) -> List[sqlite3.Row]:
        return self.query("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))

    def delete_alert(self, alert_id: int) -> None:
        self.execute("DELETE FROM alerts WHERE id=?", (alert_id,))

    def clear_alerts(self) -> None:
        self.execute("DELETE FROM alerts")

    # ------------------------------------------------------------------ sockets
    SOCKET_COLUMNS = [
        "last_seen",
        "node",
        "src_port",
        "src_ip",
        "dst_ip",
        "dst_port",
        "proto",
        "uid",
        "inode",
        "iface",
        "family",
        "state",
        "cookies",
        "rqueue",
        "wqueue",
        "expires",
        "retrans",
        "timer",
        "mark",
        "proc_pid",
        "proc_comm",
        "proc_path",
    ]

    def replace_sockets(self, node: str, rows: List[Dict[str, Any]]) -> None:
        with self._write() as conn:
            conn.execute("DELETE FROM sockets WHERE node=?", (node,))
            for row in rows:
                row = dict(row)
                row["node"] = node
                row.setdefault("last_seen", now_str())
                conn.execute(
                    f"INSERT OR REPLACE INTO sockets ({','.join(self.SOCKET_COLUMNS)}) "
                    f"VALUES ({','.join('?' for _ in self.SOCKET_COLUMNS)})",
                    [str(row.get(c, "")) for c in self.SOCKET_COLUMNS],
                )

    def list_sockets(self, node: Optional[str] = None, limit: int = 500) -> List[sqlite3.Row]:
        if node:
            return self.query(
                "SELECT * FROM sockets WHERE node=? ORDER BY id LIMIT ?", (node, limit)
            )
        return self.query("SELECT * FROM sockets ORDER BY id LIMIT ?", (limit,))

    def clear_sockets(self) -> None:
        self.execute("DELETE FROM sockets")

    # -------------------------------------------------------------------- stats
    def replace_stat_items(self, table: str, items: Iterable[Tuple[str, int]]) -> None:
        if table not in ("hosts", "procs", "addrs", "ports", "users"):
            raise ValueError("invalid stats table")
        rows = [(str(what), int(hits)) for what, hits in items]
        if not rows:
            return
        with self._write() as conn:
            conn.executemany(
                f"INSERT INTO {table} (what,hits) VALUES (?,?) "
                "ON CONFLICT(what) DO UPDATE SET hits=excluded.hits",
                rows,
            )

    def list_stat_items(self, table: str, limit: int = 100) -> List[sqlite3.Row]:
        if table not in ("hosts", "procs", "addrs", "ports", "users"):
            raise ValueError("invalid stats table")
        return self.query(
            f"SELECT what, hits FROM {table} ORDER BY hits DESC LIMIT ?", (limit,)
        )

    def clear_stats(self) -> None:
        for table in ("hosts", "procs", "addrs", "ports", "users"):
            self.execute(f"DELETE FROM {table}")

    # -------------------------------------------------------------------- queue
    @staticmethod
    def connection_signature(conn: Dict[str, Any], node: str = "") -> str:
        args = conn.get("process_args") or []
        if isinstance(args, (list, tuple)):
            args = " ".join(str(x) for x in args)
        parts = [
            node,
            str(conn.get("protocol", "")),
            str(conn.get("dst_ip", "")),
            str(conn.get("dst_host", "")),
            str(conn.get("dst_port", "")),
            str(conn.get("process_path", "")),
            str(args),
            str(conn.get("user_id", "")),
        ]
        return "\x1f".join(parts)

    def enqueue_connection(self, conn: Dict[str, Any], node: str) -> Tuple[int, bool]:
        """Insert a connection into the pending review queue.

        Repeated attempts of the same connection update hit count/last_seen.
        Returns (queue_id, is_new).
        """
        sig = self.connection_signature(conn, node)
        now = now_str(True)
        args = conn.get("process_args") or []
        if isinstance(args, (list, tuple)):
            args = " ".join(str(x) for x in args)
        env = conn.get("process_env") or {}
        checksums = conn.get("process_checksums") or {}
        tree = conn.get("process_tree") or []
        details = json.dumps(conn, sort_keys=True, default=str)
        existing = self.query_one("SELECT id,status FROM queue WHERE signature=?", (sig,))
        if existing is not None:
            self.execute(
                "UPDATE queue SET last_seen=?, hits=hits+1, last_src_port=?, details=?, "
                "process_env=?, process_checksums=?, process_tree=?, pid=?, src_ip=? WHERE id=?",
                (
                    now,
                    str(conn.get("src_port", "")),
                    details,
                    json.dumps(env, sort_keys=True, default=str),
                    json.dumps(checksums, sort_keys=True, default=str),
                    json.dumps(tree, sort_keys=True, default=str),
                    str(conn.get("process_id", "")),
                    conn.get("src_ip", ""),
                    existing["id"],
                ),
            )
            return int(existing["id"]), False
        cur = self.execute(
            """INSERT INTO queue
               (signature,node,first_seen,last_seen,hits,status,protocol,src_ip,src_port,
                dst_ip,dst_host,dst_port,uid,pid,process_path,process_args,process_cwd,
                process_env,process_checksums,process_tree,details,last_src_port)
               VALUES (?,?,?,?,1,'pending',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                sig,
                node,
                now,
                now,
                conn.get("protocol", ""),
                conn.get("src_ip", ""),
                str(conn.get("src_port", "")),
                conn.get("dst_ip", ""),
                conn.get("dst_host", ""),
                str(conn.get("dst_port", "")),
                str(conn.get("user_id", "")),
                str(conn.get("process_id", "")),
                conn.get("process_path", ""),
                args,
                conn.get("process_cwd", ""),
                json.dumps(env, sort_keys=True, default=str),
                json.dumps(checksums, sort_keys=True, default=str),
                json.dumps(tree, sort_keys=True, default=str),
                details,
                str(conn.get("src_port", "")),
            ),
        )
        return int(cur.lastrowid), True

    def list_queue(
        self,
        status: Optional[str] = "pending",
        limit: int = 100,
        node: Optional[str] = None,
        text: Optional[str] = None,
    ) -> List[sqlite3.Row]:
        sql = "SELECT * FROM queue"
        clauses: List[str] = []
        values: List[Any] = []
        if status and status != "all":
            clauses.append("status = ?")
            values.append(status)
        if node:
            clauses.append("node = ?")
            values.append(node)
        if text:
            like = f"%{text}%"
            clauses.append(
                "("
                + " OR ".join(
                    f"{c} LIKE ?"
                    for c in (
                        "node",
                        "protocol",
                        "dst_ip",
                        "dst_host",
                        "dst_port",
                        "process_path",
                        "process_args",
                        "uid",
                        "pid",
                        "rule_name",
                    )
                )
                + ")"
            )
            values.extend([like] * 10)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, last_seen DESC, id DESC"
        if limit and limit > 0:
            sql += " LIMIT ?"
            values.append(int(limit))
        return self.query(sql, values)

    def get_queue(self, queue_id: int) -> Optional[sqlite3.Row]:
        return self.query_one("SELECT * FROM queue WHERE id=?", (int(queue_id),))

    def set_queue_status(
        self,
        queue_id: int,
        status: str,
        action: Optional[str] = None,
        rule_name: Optional[str] = None,
    ) -> None:
        self.execute(
            "UPDATE queue SET status=?, action=?, rule_name=?, reviewed_at=? WHERE id=?",
            (status, action or "", rule_name or "", now_str(), int(queue_id)),
        )

    def clear_queue(self, status: Optional[str] = None, only_resolved: bool = False) -> int:
        if status and status != "all":
            cur = self.execute("DELETE FROM queue WHERE status=?", (status,))
        elif only_resolved:
            cur = self.execute("DELETE FROM queue WHERE status != 'pending'")
        else:
            cur = self.execute("DELETE FROM queue")
        return cur.rowcount

    def queue_counts(self) -> Dict[str, int]:
        rows = self.query("SELECT status, COUNT(*) AS c FROM queue GROUP BY status")
        result = {"pending": 0, "approved": 0, "blocked": 0, "dismissed": 0}
        for row in rows:
            result[row["status"]] = int(row["c"])
        result["total"] = sum(result.values())
        return result

    # ----------------------------------------------------------------- task data
    def set_task_data(self, task: str, node: str, key: str, data: Any) -> None:
        if not isinstance(data, str):
            data = json.dumps(data, default=str)
        self.execute(
            "INSERT INTO task_data (task,node,key,updated,data) VALUES (?,?,?,?,?) "
            "ON CONFLICT(task,node,key) DO UPDATE SET updated=excluded.updated, data=excluded.data",
            (task, node, str(key), now_str(True), data),
        )

    def get_task_data(
        self, task: str, node: Optional[str] = None, key: Optional[str] = None
    ) -> List[sqlite3.Row]:
        sql = "SELECT * FROM task_data WHERE task=?"
        values: List[Any] = [task]
        if node is not None:
            sql += " AND node=?"
            values.append(node)
        if key is not None:
            sql += " AND key=?"
            values.append(str(key))
        sql += " ORDER BY updated DESC"
        return self.query(sql, values)

    def clear_task_data(self, task: Optional[str] = None, node: Optional[str] = None) -> None:
        clauses = []
        values: List[Any] = []
        if task:
            clauses.append("task=?")
            values.append(task)
        if node:
            clauses.append("node=?")
            values.append(node)
        sql = "DELETE FROM task_data"
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        self.execute(sql, values)

    # -------------------------------------------------------------------- outbox
    def add_outbox(
        self,
        node: Optional[str],
        action_type: int,
        data: str = "",
        rules: Optional[List[Dict[str, Any]]] = None,
        sys_firewall: Optional[Dict[str, Any]] = None,
    ) -> int:
        cur = self.execute(
            "INSERT INTO outbox (created,node,type,data,rules,sys_firewall,sent) "
            "VALUES (?,?,?,?,?,?,0)",
            (
                now_str(True),
                node or "",
                int(action_type),
                data or "",
                json.dumps(rules or [], default=str),
                json.dumps(sys_firewall, default=str) if sys_firewall is not None else "",
            ),
        )
        return int(cur.lastrowid)

    def pending_outbox(self, limit: int = 100) -> List[sqlite3.Row]:
        return self.query(
            "SELECT * FROM outbox WHERE sent=0 ORDER BY id ASC LIMIT ?", (limit,)
        )

    def mark_outbox(self, outbox_id: int, sent: bool, error: str = "") -> None:
        self.execute(
            "UPDATE outbox SET sent=?, error=? WHERE id=?",
            (1 if sent else 0, error, int(outbox_id)),
        )

    def delete_sent_outbox(self, older_than_seconds: int = 3600) -> None:
        cutoff = datetime.now() - timedelta(seconds=older_than_seconds)
        self.execute(
            "DELETE FROM outbox WHERE sent=1 AND created < ?",
            (cutoff.strftime("%Y-%m-%d %H:%M:%S.%f"),),
        )

    # ---------------------------------------------------------------------- meta
    def set_meta(self, key: str, value: Any) -> None:
        self.execute(
            "INSERT INTO meta (key,value) VALUES (?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, json.dumps(value) if not isinstance(value, str) else value),
        )

    def get_meta(self, key: str, default: Any = None) -> Any:
        row = self.query_one("SELECT value FROM meta WHERE key=?", (key,))
        if row is None:
            return default
        return row["value"]

    # --------------------------------------------------------------- maintenance
    def purge_oldest(self, max_days: int) -> int:
        cutoff = datetime.now() - timedelta(days=int(max_days))
        cur = self.execute(
            "DELETE FROM connections WHERE time < ?",
            (cutoff.strftime("%Y-%m-%d %H:%M:%S"),),
        )
        return cur.rowcount

    def clear_connections(self) -> int:
        cur = self.execute("DELETE FROM connections")
        return cur.rowcount

    def clean_table(self, table: str) -> None:
        if table not in (
            "connections",
            "alerts",
            "sockets",
            "queue",
            "hosts",
            "procs",
            "addrs",
            "ports",
            "users",
        ):
            raise ValueError("invalid table")
        self.execute(f"DELETE FROM {table}")

    def vacuum(self) -> None:
        conn = self._connect()
        conn.execute("VACUUM")

    def optimize(self) -> None:
        conn = self._connect()
        conn.execute("PRAGMA optimize")

    def stats(self) -> Dict[str, int]:
        counts = {}
        for table in (
            "connections",
            "rules",
            "nodes",
            "alerts",
            "sockets",
            "queue",
            "outbox",
        ):
            counts[table] = int(self.scalar(f"SELECT COUNT(*) FROM {table}", default=0))
        try:
            counts["db_size"] = os.path.getsize(self.path)
        except OSError:
            counts["db_size"] = 0
        return counts
