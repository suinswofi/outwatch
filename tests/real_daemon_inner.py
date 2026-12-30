#!/usr/bin/env python3
"""Inner scenario for the optional real-kernel opensnitchd E2E test.

Run inside a fresh network namespace (unshare -rn) or as root.  Starts a local
HTTP server, outwatchd (real gRPC service) and a real upstream opensnitchd
binary, then verifies real curl traffic is blocked/queued by default, allowed
after queue approval, blocked by a deny rule, and allowed again after deleting
that rule.
"""

from __future__ import annotations

import functools
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from outwatch import config as C  # noqa: E402
from outwatch import firewall as fwmod  # noqa: E402
from outwatch import setup as S  # noqa: E402

MARKER = "OUTWATCH_REAL_E2E_OK"


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (MARKER + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _wait(predicate, timeout=15.0, interval=0.2):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            last = predicate()
            if last:
                return last
        except Exception as exc:
            last = exc
        time.sleep(interval)
    raise AssertionError(f"timed out waiting; last={last!r}")


def main() -> int:
    opensnitchd = sys.argv[1]
    libdir = sys.argv[2] if len(sys.argv) > 2 else ""
    work = Path(tempfile.mkdtemp(prefix="outwatch-real-e2e-"))
    for sub in ("etc", "rules", "ow/data", "ow/run", "ow/config"):
        (work / sub).mkdir(parents=True, exist_ok=True)

    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{port}/"

    ui_socket = "unix://" + str(work / "osui.sock")
    daemon_cfg = S.default_daemon_config(ui_socket, "deny", str(work / "rules"))
    daemon_cfg["ProcMonitorMethod"] = "proc"
    daemon_cfg["Server"]["LogFile"] = str(work / "opensnitchd.log")
    daemon_cfg["FwOptions"]["ConfigPath"] = str(work / "etc" / "system-fw.json")
    daemon_cfg_path = work / "etc" / "default-config.json"
    daemon_cfg_path.write_text(json.dumps(daemon_cfg, indent=2), encoding="utf-8")
    (work / "etc" / "system-fw.json").write_text(
        json.dumps(fwmod.default_sysfw(), indent=2), encoding="utf-8"
    )

    cfg = C.Config(
        config_file=str(work / "ow" / "config" / "config.json"),
        data_dir=str(work / "ow" / "data"),
        run_dir=str(work / "ow" / "run"),
    )
    cfg.data.update(
        {
            "ui_socket": ui_socket,
            "control_socket": str(work / "ow" / "run" / "control.sock"),
            "db_file": str(work / "ow" / "data" / "outwatch.db"),
            "color": False,
        }
    )
    cfg.save()

    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    env["OUTWATCH_HOME"] = str(work / "ow")

    def ow(*args, timeout=20):
        return subprocess.run(
            [sys.executable, "-m", "outwatch", "--config", str(work / "ow" / "config" / "config.json"), *args],
            capture_output=True, text=True, timeout=timeout, env=env,
        )

    def curl():
        return subprocess.run(
            ["curl", "-sS", "--max-time", "2", "--connect-timeout", "2", url],
            capture_output=True, text=True, timeout=10,
        )

    ow_proc = None
    os_proc = None
    try:
        ow_proc = subprocess.Popen(
            [sys.executable, "-m", "outwatch", "--config", str(work / "ow" / "config" / "config.json"), "serve"],
            stdout=open(work / "outwatch.log", "w"),
            stderr=subprocess.STDOUT,
            env=env,
        )
        _wait(lambda: os.path.exists(work / "ow" / "run" / "control.sock"), timeout=10)

        os_env = os.environ.copy()
        if libdir:
            os_env["LD_LIBRARY_PATH"] = libdir + (":" + os_env["LD_LIBRARY_PATH"] if os_env.get("LD_LIBRARY_PATH") else "")
        os_proc = subprocess.Popen(
            [
                opensnitchd,
                "-config-file", str(daemon_cfg_path),
                "-rules-path", str(work / "rules"),
                "-fw-config-file", str(work / "etc" / "system-fw.json"),
                "-process-monitor-method", "proc",
                "-log-file", str(work / "opensnitchd.log"),
                "-debug",
            ],
            stdout=open(work / "opensnitchd.stdout", "w"),
            stderr=subprocess.STDOUT,
            env=os_env,
        )

        def node_online():
            res = ow("status", "--json")
            if res.returncode != 0:
                return False
            data = json.loads(res.stdout)
            return any(n.get("status") == "online" for n in data.get("nodes", []))

        _wait(node_online, timeout=20)

        # 1) Unknown connection is denied by default and queued.
        r1 = curl()
        assert r1.returncode != 0, f"first curl unexpectedly succeeded: {r1.stdout!r}"
        queue = _wait(lambda: json.loads(ow("queue", "list", "--json").stdout) or None, timeout=10)
        assert len(queue) >= 1, "no queued connection after denied curl"
        item = queue[0]
        assert item["process_path"].endswith("/curl"), item
        assert int(item["dst_port"]) == port, item
        qid = item["id"]

        # 2) Approve the queued connection; curl must now succeed.
        approve = ow("queue", "approve", str(qid), "--by", "ip,port", "--json")
        assert approve.returncode == 0, approve.stderr + approve.stdout
        approve_data = json.loads(approve.stdout)
        assert approve_data["removed_auto_rules"], approve_data
        r2 = curl()
        assert r2.returncode == 0, f"curl failed after approval: {r2.stderr}"
        assert MARKER in r2.stdout, r2.stdout

        # 3) Add a deny rule by executable path; curl must be blocked.
        curl_bin = shutil.which("curl") or "/usr/bin/curl"
        add = ow(
            "rules", "add", "--name", "zz-deny-curl", "--action", "deny",
            "--duration", "always", "--condition", f"path={curl_bin}", "--json",
        )
        assert add.returncode == 0, add.stderr + add.stdout
        r3 = curl()
        assert r3.returncode != 0, "curl succeeded despite deny rule"

        # 4) Delete the deny rule; curl must succeed again.
        delete = ow("rules", "delete", "zz-deny-curl", "--yes", "--json")
        assert delete.returncode == 0, delete.stderr + delete.stdout
        r4 = curl()
        assert r4.returncode == 0, f"curl failed after deleting deny rule: {r4.stderr}"
        assert MARKER in r4.stdout

        # 5) Connection events were reported via Ping and stored in SQLite.
        def has_events():
            res = ow("events", "list", "--json")
            if res.returncode != 0:
                return None
            events = json.loads(res.stdout)
            return events if events else None

        events = _wait(has_events, timeout=10)
        assert any(e["process"].endswith("/curl") for e in events), events

        # 6) Daemon persisted the allow rule to the rules directory.
        def rule_files():
            files = list((work / "rules").glob("*.json"))
            return files if files else None

        files = _wait(rule_files, timeout=5)
        assert any("allow" in f.name for f in files), [f.name for f in files]
        assert not any("zz-deny-curl" in f.name for f in files), [f.name for f in files]

        print("REAL_E2E_OK")
        return 0
    finally:
        for proc in (os_proc, ow_proc):
            if proc is not None and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    proc.kill()
        server.shutdown()
        if os.environ.get("OUTWATCH_E2E_KEEP") != "1":
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
