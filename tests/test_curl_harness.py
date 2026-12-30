"""End-to-end tests with real curl processes and real HTTP/TLS traffic.

The deterministic test runs a local HTTP server and a small TCP gate that asks
outwatch (via the real gRPC UI service) before relaying each connection.  The
optional live test (OUTWATCH_LIVE_NETWORK_TESTS=1) curls https://example.com
through an HTTP CONNECT gate that applies the same outwatch decisions.
"""

from __future__ import annotations

import http.server
import ipaddress
import json
import os
import queue
import select
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import grpc

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from outwatch import config as C
from outwatch.db import Database
from outwatch.proto import ui_pb2, ui_pb2_grpc
from outwatch.server import OutwatchServer

MARKER = "OUTWATCH_CURL_HARNESS_OK"
CURL = shutil.which("curl") or "/usr/bin/curl"


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (MARKER + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _relay(a: socket.socket, b: socket.socket, timeout: float = 6.0) -> None:
    deadline = time.time() + timeout
    sockets = [a, b]
    while sockets and time.time() < deadline:
        try:
            readable, _, _ = select.select(sockets, [], [], 0.5)
        except (OSError, ValueError):
            break
        if not readable:
            continue
        for sock in readable:
            other = b if sock is a else a
            try:
                data = sock.recv(65536)
            except OSError:
                data = b""
            if not data:
                return
            try:
                other.sendall(data)
            except OSError:
                return


class _LocalGate(threading.Thread):
    """TCP gate that forwards to a local HTTP server only if outwatch allows.

    It reads the HTTP request headers first so it can populate ``dst_host``
    from the Host header (simulating the DNS name OpenSnitch would observe)
    and it reports a configurable process argv so command-line rules can be
    tested with real curl invocations.
    """

    def __init__(self, ask_rule, upstream_port: int, process_path: str):
        super().__init__(daemon=True)
        self.ask_rule = ask_rule
        self.upstream_port = upstream_port
        self.process_path = process_path
        self.process_args = ["curl", f"http://127.0.0.1/"]
        self.stop_event = threading.Event()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.seen_rules = []

    def run(self):
        while not self.stop_event.is_set():
            try:
                conn, addr = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    @staticmethod
    def _parse_host_header(buf: bytes) -> str:
        text = buf.decode("latin1", errors="replace")
        for line in text.split("\r\n"):
            if line.lower().startswith("host:"):
                host = line.split(":", 1)[1].strip()
                if host.startswith("["):
                    host = host[1:].split("]", 1)[0]
                elif ":" in host:
                    host = host.rsplit(":", 1)[0]
                return host
        return ""

    def _handle(self, conn: socket.socket, addr):
        upstream = None
        try:
            conn.settimeout(3)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 65536:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
            if not buf:
                return
            host = self._parse_host_header(buf)
            dst_host = host
            if host:
                try:
                    ipaddress.ip_address(host)
                    dst_host = ""
                except ValueError:
                    pass
            info = {
                "protocol": "tcp4",
                "src_ip": "127.0.0.1",
                "src_port": addr[1],
                "dst_ip": "127.0.0.1",
                "dst_host": dst_host,
                "dst_port": self.port,
                "user_id": os.getuid(),
                "process_id": os.getpid(),
                "process_path": self.process_path,
                "process_cwd": os.getcwd(),
                "process_args": list(self.process_args),
            }
            rule = self.ask_rule(info)
            self.seen_rules.append(rule.action)
            if rule.action != "allow":
                return
            upstream = socket.create_connection(("127.0.0.1", self.upstream_port), timeout=3)
            upstream.settimeout(3)
            upstream.sendall(buf)
            _relay(conn, upstream)
        except Exception:
            pass
        finally:
            for sock in (conn, upstream):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

    def stop(self):
        self.stop_event.set()
        try:
            self.listener.close()
        except OSError:
            pass


class _ConnectGate(threading.Thread):
    """Minimal HTTP CONNECT proxy gate for live HTTPS curl tests."""

    def __init__(self, ask_rule, process_path: str):
        super().__init__(daemon=True)
        self.ask_rule = ask_rule
        self.process_path = process_path
        self.stop_event = threading.Event()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(16)
        self.listener.settimeout(0.2)
        self.port = self.listener.getsockname()[1]
        self.seen_rules = []

    def run(self):
        while not self.stop_event.is_set():
            try:
                conn, addr = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def _handle(self, conn: socket.socket, addr):
        upstream = None
        try:
            conn.settimeout(5)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 16384:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            first_line = buf.split(b"\r\n", 1)[0].decode("latin1", errors="replace")
            parts = first_line.split()
            if len(parts) < 2 or parts[0].upper() != "CONNECT":
                return
            host_port = parts[1]
            if host_port.startswith("["):
                host, _, port_s = host_port[1:].partition("]:")
            else:
                host, _, port_s = host_port.rpartition(":")
            port = int(port_s)
            try:
                dst_ip = socket.gethostbyname(host)
            except OSError:
                dst_ip = host
            info = {
                "protocol": "tcp4",
                "src_ip": "127.0.0.1",
                "src_port": addr[1],
                "dst_ip": dst_ip,
                "dst_host": host,
                "dst_port": port,
                "user_id": os.getuid(),
                "process_id": os.getpid(),
                "process_path": self.process_path,
                "process_cwd": os.getcwd(),
                "process_args": ["curl", f"https://{host}/"],
            }
            rule = self.ask_rule(info)
            self.seen_rules.append(rule.action)
            if rule.action != "allow":
                return
            upstream = socket.create_connection((host, port), timeout=8)
            upstream.settimeout(8)
            conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            _relay(conn, upstream, timeout=12.0)
        except Exception:
            pass
        finally:
            for sock in (conn, upstream):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

    def stop(self):
        self.stop_event.set()
        try:
            self.listener.close()
        except OSError:
            pass


class CurlHarnessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        home = self.tmp.name
        self.cfg_file = os.path.join(home, "config.json")
        self.ui_socket = "unix://" + os.path.join(home, "ui.sock")
        self.control_socket = os.path.join(home, "control.sock")
        self.db_file = os.path.join(home, "outwatch.db")
        cfg = C.Config(
            config_file=self.cfg_file,
            data_dir=os.path.join(home, "data"),
            run_dir=os.path.join(home, "run"),
        )
        cfg.data.update(
            {
                "ui_socket": self.ui_socket,
                "control_socket": self.control_socket,
                "db_file": self.db_file,
                "color": False,
            }
        )
        cfg.save()
        self.cfg = cfg
        self.db = Database(self.db_file)
        self.db.init()
        self.server = OutwatchServer(cfg, self.db)
        self.server.start()
        time.sleep(0.4)
        self.channel = grpc.insecure_channel(self.ui_socket)
        self.stub = ui_pb2_grpc.UIStub(self.channel)
        self.sendq = queue.Queue()
        self.notif_q = queue.Queue()
        self._start_daemon()
        self.http = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        self.http_port = self.http.server_address[1]
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.gates = []

    def tearDown(self):
        for gate in self.gates:
            gate.stop()
        self.sendq.put(None)
        time.sleep(0.2)
        self.server.request_stop()
        time.sleep(0.3)
        self.server.stop()
        self.channel.close()
        self.http.shutdown()
        self.http.server_close()
        self.db.close()
        self.tmp.cleanup()

    def _start_daemon(self):
        cc = ui_pb2.ClientConfig(
            name="curltest",
            version="6.8.0-test",
            config=json.dumps({"DefaultAction": "allow", "Firewall": "nftables", "LogLevel": 1}),
            isFirewallRunning=True,
        )
        self.stub.Subscribe(cc)

        def gen():
            yield ui_pb2.NotificationReply(id=0, code=ui_pb2.OK)
            while True:
                item = self.sendq.get()
                if item is None:
                    break
                yield item

        def reader():
            try:
                for msg in self.stub.Notifications(gen()):
                    self.notif_q.put(msg)
                    self.sendq.put(ui_pb2.NotificationReply(id=msg.id, code=ui_pb2.OK))
            except Exception:
                pass

        threading.Thread(target=reader, daemon=True).start()
        time.sleep(0.3)

    def ask_rule(self, info):
        conn = ui_pb2.Connection()
        conn.protocol = info["protocol"]
        conn.src_ip = info["src_ip"]
        conn.src_port = info["src_port"]
        conn.dst_ip = info["dst_ip"]
        conn.dst_host = info["dst_host"]
        conn.dst_port = info["dst_port"]
        conn.user_id = info["user_id"]
        conn.process_id = info["process_id"]
        conn.process_path = info["process_path"]
        conn.process_cwd = info["process_cwd"]
        conn.process_args.extend(info["process_args"])
        return self.stub.AskRule(conn)

    def cli(self, *args, timeout=20):
        env = os.environ.copy()
        env["PYTHONPATH"] = str(ROOT)
        return subprocess.run(
            [sys.executable, "-m", "outwatch", "--config", self.cfg_file, *args],
            capture_output=True, text=True, timeout=timeout, env=env,
        )

    def _curl(self, *args, timeout=20):
        env = os.environ.copy()
        env.pop("NO_PROXY", None)
        env.pop("no_proxy", None)
        return subprocess.run(
            [CURL, "-sS", "--max-time", "6", "--connect-timeout", "4", *args],
            capture_output=True, text=True, timeout=timeout, env=env,
        )

    def _wait_queue(self, status="pending", timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            rows = self.db.list_queue(status)
            if rows:
                return rows
            time.sleep(0.1)
        return []

    def _new_gate(self):
        gate = _LocalGate(self.ask_rule, self.http_port, CURL)
        gate.start()
        self.gates.append(gate)
        return gate

    def _run_curl(self, gate, host="127.0.0.1", path="/", extra=None):
        extra = list(extra or [])
        if host == "127.0.0.1":
            url = f"http://127.0.0.1:{gate.port}{path}"
        else:
            url = f"http://{host}:{gate.port}{path}"
            extra = ["--resolve", f"{host}:{gate.port}:127.0.0.1", *extra]
        args = ["-sS", "--max-time", "6", "--connect-timeout", "4", *extra, url]
        gate.process_args = [CURL, *args]
        result = self._curl(*args)
        return result, " ".join([CURL, *args]), url

    def _approve_and_verify(self, selector, host="127.0.0.1", path="/", extra=None):
        gate = self._new_gate()
        r1, cmdline, url = self._run_curl(gate, host=host, path=path, extra=extra)
        self.assertNotEqual(r1.returncode, 0, f"first curl should be denied: {r1.stdout!r}")
        pending = self._wait_queue("pending")
        self.assertEqual(len(pending), 1, pending)
        item = pending[0]
        res = self.cli("queue", "approve", str(item["id"]), "--by", selector, "--json")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["rule"]["action"], "allow")
        r2, _, _ = self._run_curl(gate, host=host, path=path, extra=extra)
        self.assertEqual(r2.returncode, 0, f"curl failed after approval by {selector}: {r2.stderr}")
        self.assertIn(MARKER, r2.stdout)
        return gate, item, data, cmdline

    def _dynamic_curl_copy(self):
        import random
        while True:
            name = f"test{random.randint(100000, 999999999)}"
            directory = Path("/tmp") / name
            try:
                directory.mkdir()
                break
            except FileExistsError:
                continue
        dest = directory / "curl"
        shutil.copy2(CURL, dest)
        os.chmod(dest, 0o755)
        self.addCleanup(shutil.rmtree, directory, True)
        return dest

    def _run_dynamic_curl(self, gate, curl_bin, path="/"):
        url = f"http://127.0.0.1:{gate.port}{path}"
        args = ["-sS", "--max-time", "6", "--connect-timeout", "4", url]
        gate.process_path = str(curl_bin)
        gate.process_args = [str(curl_bin), *args]
        return subprocess.run(
            [str(curl_bin), *args],
            capture_output=True, text=True, timeout=20,
        )

    def test_approve_curl_by_regexp_path_dynamic_tmp_dir(self):
        curl_bin = self._dynamic_curl_copy()
        self.assertRegex(str(curl_bin), r"^/tmp/test[0-9]+/curl$")
        gate = self._new_gate()
        r1 = self._run_dynamic_curl(gate, curl_bin)
        self.assertNotEqual(r1.returncode, 0, "first dynamic-dir curl should be denied")
        pending = self._wait_queue("pending")
        self.assertEqual(len(pending), 1, pending)
        self.assertEqual(pending[0]["process_path"], str(curl_bin))
        item = pending[0]

        pattern = "^/tmp/test[0-9]+/curl$"
        # approval selector applies the regexp to the executable's directory
        res = self.cli(
            "queue", "approve", str(item["id"]),
            "--by", f"regexp:path={pattern}", "--json",
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        data = json.loads(res.stdout)
        op = data["rule"]["operator"]
        self.assertEqual(op["type"], "regexp")
        self.assertEqual(op["operand"], "process.path")
        self.assertEqual(op["data"], pattern)

        r2 = self._run_dynamic_curl(gate, curl_bin)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertIn(MARKER, r2.stdout)

        # A different randomly named /tmp/test<digits> directory also matches.
        other_bin = self._dynamic_curl_copy()
        self.assertNotEqual(str(other_bin), str(curl_bin))
        r3 = self._run_dynamic_curl(gate, other_bin)
        self.assertEqual(r3.returncode, 0, r3.stderr)
        self.assertIn(MARKER, r3.stdout)

        # A non-matching path is denied and queued again.
        nonmatch_dir = Path(tempfile.mkdtemp(prefix="other", dir="/tmp"))
        self.addCleanup(shutil.rmtree, nonmatch_dir, True)
        nonmatch_bin = nonmatch_dir / "curl"
        shutil.copy2(CURL, nonmatch_bin)
        os.chmod(nonmatch_bin, 0o755)
        r4 = self._run_dynamic_curl(gate, nonmatch_bin)
        self.assertNotEqual(r4.returncode, 0, "non-matching path should be denied")
        pending = self._wait_queue("pending")
        self.assertEqual(len(pending), 1, pending)
        self.assertEqual(pending[0]["process_path"], str(nonmatch_bin))

    def test_rules_add_regexp_condition_with_real_curl(self):
        curl_bin = self._dynamic_curl_copy()
        pattern = "^/tmp/test[0-9]+/curl$"
        res = self.cli(
            "rules", "add", "--name", "allow-tmp-test-dirs",
            "--action", "allow", "--duration", "always",
            "--condition", f"regexp:process.path={pattern}", "--json",
        )
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        data = json.loads(res.stdout)
        rule = self.db.get_rule_row("allow-tmp-test-dirs", "unix:/local")
        self.assertIsNotNone(rule)
        self.assertEqual(rule["operator_type"], "regexp")
        self.assertEqual(rule["operator_operand"], "process.path")
        self.assertEqual(rule["operator_data"], pattern)

        gate = self._new_gate()
        r = self._run_dynamic_curl(gate, curl_bin)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(MARKER, r.stdout)
        self.assertEqual(len(self._wait_queue("pending", timeout=0.5)), 0)

    def test_approve_curl_by_executable_path(self):
        gate, item, data, cmdline = self._approve_and_verify("path")
        op = data["rule"]["operator"]
        self.assertEqual(op["type"], "simple")
        self.assertEqual(op["operand"], "process.path")
        self.assertEqual(op["data"], CURL)

    def test_approve_curl_by_executable_name(self):
        gate, item, data, cmdline = self._approve_and_verify("exe_name")
        op = data["rule"]["operator"]
        self.assertEqual(op["type"], "regexp")
        self.assertEqual(op["operand"], "process.path")
        self.assertEqual(op["data"], "^(|.*/)curl$")

    def test_approve_curl_by_command_line_uri(self):
        gate, item, data, cmdline = self._approve_and_verify("cmdline", path="/api/v1/items?format=json")
        op = data["rule"]["operator"]
        self.assertEqual(op["type"], "simple")
        self.assertEqual(op["operand"], "process.command")
        self.assertIn("/api/v1/items?format=json", op["data"])
        self.assertIn(CURL, op["data"])
        # A different URI/command line must not match the cmdline-specific rule.
        r_other, _, _ = self._run_curl(gate, path="/other")
        self.assertNotEqual(r_other.returncode, 0, "different URI should be denied again")
        pending = self._wait_queue("pending")
        self.assertEqual(len(pending), 1, pending)
        self.assertNotEqual(pending[0]["id"], item["id"])

    def test_approve_curl_by_dns_hostname(self):
        gate, item, data, cmdline = self._approve_and_verify("host", host="app.example.test")
        op = data["rule"]["operator"]
        self.assertEqual(op["type"], "simple")
        self.assertEqual(op["operand"], "dest.host")
        self.assertEqual(op["data"], "app.example.test")
        # Another hostname through the same gate is still denied/queued.
        r_other, _, _ = self._run_curl(gate, host="other.example.test")
        self.assertNotEqual(r_other.returncode, 0, "different hostname should be denied")
        pending = self._wait_queue("pending")
        self.assertEqual(len(pending), 1, pending)
        self.assertNotEqual(pending[0]["id"], item["id"])

    def test_approve_curl_by_network(self):
        gate, item, data, cmdline = self._approve_and_verify("network:24")
        op = data["rule"]["operator"]
        self.assertEqual(op["type"], "network")
        self.assertEqual(op["operand"], "dest.network")
        self.assertEqual(op["data"], "127.0.0.0/24")

    def test_approve_curl_by_user(self):
        gate, item, data, cmdline = self._approve_and_verify("user")
        op = data["rule"]["operator"]
        self.assertEqual(op["type"], "simple")
        self.assertEqual(op["operand"], "user.id")
        self.assertEqual(op["data"], str(os.getuid()))

    def test_real_curl_denied_then_approved_then_denied(self):
        gate = _LocalGate(self.ask_rule, self.http_port, CURL)
        gate.start()
        self.gates.append(gate)
        url = f"http://127.0.0.1:{gate.port}/"

        # 1) First curl is denied by default and queued.
        r1 = self._curl(url)
        self.assertNotEqual(r1.returncode, 0, f"denied curl unexpectedly succeeded: {r1.stdout!r}")
        pending = self._wait_queue("pending")
        self.assertEqual(len(pending), 1, pending)
        item = pending[0]
        self.assertEqual(int(item["dst_port"]), gate.port)
        self.assertTrue(item["process_path"].endswith("curl"))

        # 2) Approve via CLI; second curl must succeed with real response body.
        res = self.cli("queue", "approve", str(item["id"]), "--by", "ip,port", "--json")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        data = json.loads(res.stdout)
        self.assertEqual(data["rule"]["action"], "allow")
        r2 = self._curl(url)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertIn(MARKER, r2.stdout)
        # notifications were pushed to the daemon stream
        seen_types = []
        deadline = time.time() + 2
        while time.time() < deadline:
            try:
                msg = self.notif_q.get(timeout=0.1)
                seen_types.append(msg.type)
            except queue.Empty:
                break
        self.assertIn(ui_pb2.CHANGE_RULE, seen_types)

        # 3) Add a deny rule by executable path; real curl must be blocked.
        add = self.cli(
            "rules", "add", "--name", "zz-deny-curl", "--action", "deny",
            "--duration", "always", "--condition", f"path={CURL}", "--json",
        )
        self.assertEqual(add.returncode, 0, add.stderr + add.stdout)
        r3 = self._curl(url)
        self.assertNotEqual(r3.returncode, 0, f"curl succeeded despite deny rule: {r3.stdout!r}")

        # 4) Delete the deny rule; real curl succeeds again.
        delete = self.cli("rules", "delete", "zz-deny-curl", "--yes", "--json")
        self.assertEqual(delete.returncode, 0, delete.stderr + delete.stdout)
        r4 = self._curl(url)
        self.assertEqual(r4.returncode, 0, r4.stderr)
        self.assertIn(MARKER, r4.stdout)

    @unittest.skipUnless(
        os.environ.get("OUTWATCH_LIVE_NETWORK_TESTS") == "1",
        "set OUTWATCH_LIVE_NETWORK_TESTS=1 to curl https://example.com through the gate",
    )
    def test_live_curl_to_example_com_through_outwatch(self):
        gate = _ConnectGate(self.ask_rule, CURL)
        gate.start()
        self.gates.append(gate)
        proxy = f"http://127.0.0.1:{gate.port}"
        curl_args = ["--proxy", proxy, "https://example.com/"]

        # 1) Default deny blocks live HTTPS request.
        r1 = self._curl(*curl_args, timeout=30)
        self.assertNotEqual(r1.returncode, 0, "live curl unexpectedly succeeded while denied")
        pending = self._wait_queue("pending")
        self.assertEqual(len(pending), 1, pending)
        item = pending[0]
        self.assertEqual(item["dst_host"], "example.com")
        self.assertEqual(int(item["dst_port"]), 443)

        # 2) Approve by hostname and process path; live curl must succeed.
        res = self.cli("queue", "approve", str(item["id"]), "--by", "host,path", "--json")
        self.assertEqual(res.returncode, 0, res.stderr + res.stdout)
        r2 = self._curl(*curl_args, timeout=30)
        self.assertEqual(r2.returncode, 0, r2.stderr)
        self.assertIn("Example Domain", r2.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
