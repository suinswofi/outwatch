import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import grpc

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from outwatch import config as C
from outwatch import firewall as fwmod
from outwatch import rules as R
from outwatch.client import App
from outwatch.db import Database
from outwatch.proto import ui_pb2, ui_pb2_grpc
from outwatch.server import OutwatchServer


SAMPLE_RULE = {
    "created": "2025-04-09T23:21:35-06:00",
    "updated": "2025-04-09T23:21:35-06:00",
    "name": "000-allow-localhost",
    "description": "Allow connections to localhost.",
    "action": "allow",
    "duration": "always",
    "operator": {
        "operand": "dest.ip",
        "data": "127.0.0.1",
        "type": "simple",
        "list": [],
        "sensitive": False,
    },
    "enabled": True,
    "precedence": True,
    "nolog": True,
}

SAMPLE_LIST_RULE = {
    "created": "2023-10-03T18:06:52+01:00",
    "name": "rule-with-operator-list",
    "enabled": True,
    "precedence": True,
    "action": "allow",
    "duration": "always",
    "operator": {
        "type": "list",
        "operand": "list",
        "sensitive": False,
        "list": [
            {"type": "simple", "operand": "process.path", "sensitive": False, "data": "/usr/bin/telnet"},
            {"type": "simple", "operand": "dest.port", "data": "53", "sensitive": False},
        ],
    },
}


def make_conn(**overrides):
    conn = {
        "protocol": "tcp4",
        "src_ip": "10.0.0.5",
        "src_port": 50000,
        "dst_ip": "1.2.3.4",
        "dst_host": "example.com",
        "dst_port": 443,
        "user_id": 1000,
        "process_id": 1234,
        "process_path": "/usr/bin/curl",
        "process_cwd": "/home/u",
        "process_args": ["curl", "https://example.com"],
        "process_env": {"HOME": "/home/u", "MODE": "test"},
        "process_checksums": {"process.hash.md5": "abcd", "process.hash.sha1": "1234"},
        "process_tree": [{"key": "/usr/bin/bash", "value": 100}],
    }
    conn.update(overrides)
    return conn


class RuleTests(unittest.TestCase):
    def test_duration_parsing(self):
        self.assertEqual(R.parse_duration("forever"), C.DURATION_ALWAYS)
        self.assertEqual(R.parse_duration("until_restart"), C.DURATION_UNTIL_RESTART)
        self.assertEqual(R.parse_action("drop"), C.ACTION_DENY)
        self.assertEqual(R.duration_to_seconds("5m"), 300)
        self.assertEqual(R.duration_to_seconds("always"), 0)

    def test_import_export_compat(self):
        rule = R.rule_from_export_dict(SAMPLE_RULE)
        self.assertEqual(rule.name, "000-allow-localhost")
        self.assertEqual(rule.action, "allow")
        self.assertEqual(rule.operator.operand, "dest.ip")
        self.assertTrue(rule.precedence)
        self.assertTrue(rule.nolog)
        exported = json.loads(R.rule_to_json(rule))
        self.assertEqual(exported["name"], rule.name)
        self.assertEqual(exported["operator"]["operand"], "dest.ip")
        rule2 = R.rule_from_export_dict(SAMPLE_LIST_RULE)
        self.assertEqual(rule2.operator.type, "list")
        self.assertEqual(len(rule2.operator.list), 2)
        self.assertEqual(rule2.operator.list[0].operand, "process.path")
        exported2 = json.loads(R.rule_to_json(rule2))
        self.assertEqual(len(exported2["operator"]["list"]), 2)

    def test_selectors_and_matching(self):
        conn = make_conn()
        rule = R.build_rule_from_connection(conn, ["host", "path"], action="allow", duration="always")
        self.assertEqual(rule.operator.type, "list")
        self.assertTrue(R.rule_matches(rule, conn))
        self.assertFalse(R.rule_matches(rule, make_conn(dst_host="other.com")))
        self.assertFalse(R.rule_matches(rule, make_conn(process_path="/usr/bin/wget")))

        host_rule = R.build_rule_from_connection(conn, ["host"])
        self.assertEqual(host_rule.operator.operand, "dest.host")
        self.assertEqual(host_rule.operator.data, "example.com")
        self.assertTrue(R.rule_matches(host_rule, make_conn(dst_host="EXAMPLE.COM")))
        self.assertFalse(R.rule_matches(host_rule, make_conn(dst_host="example.com", dst_ip="9.9.9.9", dst_port=80) if False else make_conn(dst_host="evil.com")))

        # fallback to IP when host is empty
        ip_rule = R.build_rule_from_connection(make_conn(dst_host=""), ["host"])
        self.assertEqual(ip_rule.operator.operand, "dest.ip")
        self.assertEqual(ip_rule.operator.data, "1.2.3.4")

        # network
        net_rule = R.build_rule_from_connection(conn, ["network:16"])
        self.assertEqual(net_rule.operator.type, "network")
        self.assertEqual(net_rule.operator.data, "1.2.0.0/16")
        self.assertTrue(R.rule_matches(net_rule, make_conn(dst_ip="1.2.99.99")))
        self.assertFalse(R.rule_matches(net_rule, make_conn(dst_ip="1.3.0.1")))

        # cmdline / user / pid / md5 / env
        cmd_rule = R.build_rule_from_connection(conn, ["cmdline"])
        self.assertEqual(cmd_rule.operator.operand, "process.command")
        self.assertTrue(R.rule_matches(cmd_rule, make_conn()))
        env_rule = R.build_rule_from_connection(conn, ["env:MODE"])
        self.assertEqual(env_rule.operator.operand, "process.env.MODE")
        self.assertTrue(R.rule_matches(env_rule, make_conn()))
        self.assertFalse(R.rule_matches(env_rule, make_conn(process_env={"MODE": "other"})))
        md5_rule = R.build_rule_from_connection(conn, ["md5"])
        self.assertTrue(R.rule_matches(md5_rule, make_conn()))
        self.assertFalse(R.rule_matches(md5_rule, make_conn(process_checksums={"process.hash.md5": "ffff"})))
        user_rule = R.build_rule_from_connection(conn, ["user"])
        self.assertTrue(R.rule_matches(user_rule, make_conn()))
        self.assertFalse(R.rule_matches(user_rule, make_conn(user_id=0)))

        # domain wildcard
        domain_rule = R.build_rule_from_connection(conn, ["domain"])
        self.assertEqual(domain_rule.operator.type, "regexp")
        self.assertTrue(R.rule_matches(domain_rule, make_conn(dst_host="example.com")))
        self.assertTrue(R.rule_matches(domain_rule, make_conn(dst_host="api.example.com")))
        self.assertFalse(R.rule_matches(domain_rule, make_conn(dst_host="notexample.com")))

        # connection selector = path + host + port
        conn_rule = R.build_rule_from_connection(conn, ["connection"])
        self.assertEqual(conn_rule.operator.type, "list")
        self.assertTrue(R.rule_matches(conn_rule, conn))
        self.assertFalse(R.rule_matches(conn_rule, make_conn(dst_port=80)))

    def test_regexp_network_range_lists(self):
        conn = make_conn()
        regex = R.new_rule("r", "deny", "always", R.new_operator("regexp", "dest.host", r"^.*\.example\.com$"))
        self.assertTrue(R.rule_matches(regex, make_conn(dst_host="api.example.com")))
        self.assertFalse(R.rule_matches(regex, make_conn(dst_host="example.org")))
        case = R.new_rule("r", "deny", "always", R.new_operator("simple", "dest.host", "EXAMPLE.com", True))
        self.assertFalse(R.rule_matches(case, make_conn(dst_host="example.com")))
        rng = R.new_rule("r", "deny", "always", R.new_operator("range", "dest.port", "1000-2000"))
        self.assertTrue(R.rule_matches(rng, make_conn(dst_port=1500)))
        self.assertFalse(R.rule_matches(rng, make_conn(dst_port=443)))

        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "domains.txt"), "w") as fd:
                fd.write("# comment\nexample.com\n*.evil.test\n")
            with open(os.path.join(d, "ips.txt"), "w") as fd:
                fd.write("1.2.3.0/24\n5.6.7.8\n")
            domains = R.new_rule("d", "deny", "always", R.new_operator("lists", "lists.domains", d))
            self.assertTrue(R.rule_matches(domains, make_conn(dst_host="example.com")))
            self.assertTrue(R.rule_matches(domains, make_conn(dst_host="a.evil.test")))
            self.assertFalse(R.rule_matches(domains, make_conn(dst_host="other.test")))
            ips = R.new_rule("i", "deny", "always", R.new_operator("lists", "lists.ips", d))
            self.assertTrue(R.rule_matches(ips, make_conn(dst_ip="1.2.3.99")))
            self.assertTrue(R.rule_matches(ips, make_conn(dst_ip="5.6.7.8")))
            self.assertFalse(R.rule_matches(ips, make_conn(dst_ip="9.9.9.9")))

    def test_default_options(self):
        cfg = C.Config(config_file=os.path.join(tempfile.gettempdir(), "outwatch-nonexistent-test.json"))
        self.assertEqual(cfg.get("default_action"), C.ACTION_DENY)
        self.assertEqual(cfg.get("default_duration"), C.DURATION_ALWAYS)
        self.assertEqual(cfg.get("default_target"), C.TARGET_EXECUTABLE)
        self.assertEqual(C.normalize_target(0), C.TARGET_EXECUTABLE)
        self.assertEqual(C.normalize_target("by command line"), C.TARGET_COMMAND_LINE)
        self.assertEqual(C.normalize_target(2), C.TARGET_DESTINATION_PORT)
        self.assertEqual(C.normalize_target(5), C.TARGET_PID)
        self.assertEqual(C.target_selector("executable"), "path")
        self.assertEqual(C.target_selector("command_line"), "cmdline")
        self.assertEqual(C.target_selector("destination_port"), "port")
        self.assertEqual(C.target_selector("destination_ip"), "ip")
        self.assertEqual(C.target_selector("user_id"), "user")
        self.assertEqual(C.target_selector("pid"), "pid")
        conn = make_conn()
        self.assertEqual(R.default_selectors_for_target(conn, "executable"), ["path"])
        self.assertEqual(R.default_selectors_for_target(conn, "command_line"), ["cmdline"])
        self.assertEqual(R.default_selectors_for_target(conn, "destination_port"), ["port"])
        self.assertEqual(R.default_selectors_for_target(conn, "destination_ip"), ["ip"])
        self.assertEqual(R.default_selectors_for_target(conn, "user_id"), ["user"])
        self.assertEqual(R.default_selectors_for_target(conn, "pid"), ["pid"])
        # fallback when executable path is missing
        self.assertEqual(
            R.default_selectors_for_target(make_conn(process_path=""), "executable"),
            ["cmdline"],
        )

    def test_regexp_selector_and_parse_selectors(self):
        conn = make_conn(process_path="/tmp/test123345585184845")
        rule = R.build_rule_from_connection(
            conn, ["regexp:path=^/tmp/test[0-9]+$"], action="allow", duration="always"
        )
        self.assertEqual(rule.operator.type, C.RULE_TYPE_REGEXP)
        self.assertEqual(rule.operator.operand, C.OPERAND_PROCESS_PATH)
        self.assertEqual(rule.operator.data, "^/tmp/test[0-9]+$")
        self.assertTrue(R.rule_matches(rule, conn))
        self.assertFalse(R.rule_matches(rule, make_conn(process_path="/tmp/testabc")))
        self.assertFalse(R.rule_matches(rule, make_conn(process_path="/tmp/test123/sub")))

        # regex on other operands + alias normalization
        host_rule = R.build_rule_from_connection(
            conn, [r"regexp:host=^(|.*\.)example\.com$"], action="allow"
        )
        self.assertEqual(host_rule.operator.operand, C.OPERAND_DEST_HOST)
        self.assertTrue(R.rule_matches(host_rule, make_conn(dst_host="api.example.com")))
        self.assertFalse(R.rule_matches(host_rule, make_conn(dst_host="example.org")))
        cmd_rule = R.build_rule_from_connection(
            conn, [r"regexp:cmdline=curl .*https://example\.com.*"], action="allow"
        )
        self.assertEqual(cmd_rule.operator.operand, C.OPERAND_PROCESS_COMMAND)
        self.assertTrue(R.rule_matches(cmd_rule, conn))

        # comma-safe selector parsing with regex quantifiers
        parsed = R.parse_selectors("host,regexp:path=^/tmp/test[0-9]{1,3}$,port")
        self.assertEqual(parsed, ["host", "regexp:path=^/tmp/test[0-9]{1,3}$", "port"])
        combined = R.build_rule_from_connection(
            conn, parsed, action="allow", duration="always"
        )
        self.assertEqual(combined.operator.type, C.RULE_TYPE_LIST)
        self.assertEqual(len(combined.operator.list), 3)
        self.assertEqual(combined.operator.list[1].type, C.RULE_TYPE_REGEXP)
        # invalid regexp is rejected
        with self.assertRaises(ValueError):
            R.build_rule_from_connection(conn, ["regexp:path=("], action="allow")

    def test_validation(self):
        bad = R.new_rule("", "nope", "bad", R.new_operator("regexp", "dest.host", "["))
        errors = R.validate_rule(bad)
        self.assertTrue(any("name" in e for e in errors))
        self.assertTrue(any("action" in e for e in errors))
        self.assertTrue(any("duration" in e for e in errors))
        self.assertTrue(any("regexp" in e for e in errors))


class FirewallTests(unittest.TestCase):
    def test_default_and_profiles(self):
        fw = fwmod.default_sysfw()
        names = [c["Name"] for c in fw["SystemRules"][0]["Chains"]]
        self.assertIn("filter_input", names)
        self.assertIn("mangle_output", names)
        self.assertEqual(fwmod.get_policy(fw, "input", "filter"), "accept")
        ok, err = fwmod.apply_profile(fw, fwmod.get_profile("drop-input"))
        self.assertTrue(ok, err)
        self.assertEqual(fwmod.get_policy(fw, "input", "filter"), "drop")
        rules = fwmod.list_rules(fw, "node1")
        self.assertEqual(len(rules), 2)
        fwmod.delete_profile(fw, fwmod.get_profile("drop-input"))
        self.assertEqual(fwmod.get_policy(fw, "input", "filter"), "accept")
        self.assertEqual(len(fwmod.list_rules(fw, "node1")), 0)

    def test_rule_operations_and_proto(self):
        fw = fwmod.default_sysfw()
        chain = fwmod.ensure_chain(fw, "mangle", "output", name="mangle_output")
        expr = fwmod.build_expression("dport", "443", proto="tcp")
        rule = fwmod.new_fw_rule("allow https", "accept", expressions=[expr])
        ok, err = fwmod.add_rule(fw, rule, chain)
        self.assertTrue(ok, err)
        ok, err = fwmod.add_rule(fw, dict(rule), chain)
        self.assertFalse(ok)
        rules = fwmod.list_rules(fw)
        found = [r for r in rules if r["uuid"] == rule["UUID"]]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["expressions"], "tcp dport 443")
        ok, _ = fwmod.set_rule_enabled(fw, rule["UUID"], False)
        self.assertTrue(ok)
        self.assertFalse([r for r in fwmod.list_rules(fw) if r["uuid"] == rule["UUID"]][0]["enabled"])
        ok, _ = fwmod.change_rule_target(fw, rule["UUID"], "drop")
        self.assertEqual([r for r in fwmod.list_rules(fw) if r["uuid"] == rule["UUID"]][0]["target"], "drop")
        # proto round trip
        pb = fwmod.sysfw_to_proto(fw)
        fw2 = fwmod.sysfw_from_proto(pb)
        self.assertEqual(len(fwmod.list_rules(fw2)), 1)
        ok, _ = fwmod.delete_rule(fw, rule["UUID"])
        self.assertTrue(ok)
        self.assertEqual(len(fwmod.list_rules(fw)), 0)

    def test_build_expression_variants(self):
        self.assertEqual(fwmod.build_expression("dest_ip", "10.0.0.0/8")["Statement"]["Name"], "ip")
        self.assertEqual(fwmod.build_expression("source_ip", "2001:db8::/32")["Statement"]["Name"], "ip6")
        self.assertEqual(fwmod.build_expression("ct_state", "established,related")["Statement"]["Name"], "ct")
        self.assertEqual(fwmod.build_expression("iifname", "lo")["Statement"]["Values"][0], {"Key": "lo", "Value": ""})
        self.assertEqual(fwmod.build_expression("dport", "53", proto="udp")["Statement"]["Name"], "udp")
        svc = fwmod.allow_service_rule("in", "22")
        self.assertEqual(svc["rule"]["Target"], "accept")
        self.assertEqual(svc["rule"]["Expressions"][0]["Statement"]["Name"], "tcp")


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(os.path.join(self.tmp.name, "test.db"))
        self.db.init()

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_queue_dedupe_and_rules(self):
        conn = make_conn()
        qid, new = self.db.enqueue_connection(conn, "node1")
        self.assertTrue(new)
        qid2, new2 = self.db.enqueue_connection(make_conn(process_id=9999, src_port=40000), "node1")
        self.assertFalse(new2)
        self.assertEqual(qid, qid2)
        row = self.db.get_queue(qid)
        self.assertEqual(row["hits"], 2)
        self.assertEqual(row["pid"], "9999")
        self.assertEqual(self.db.queue_counts()["pending"], 1)
        self.db.set_queue_status(qid, "approved", "allow", "rule1")
        self.assertEqual(self.db.queue_counts()["approved"], 1)
        self.assertEqual(self.db.queue_counts()["pending"], 0)

        rule = R.new_rule("r1", "allow", "always", R.new_operator("simple", "dest.host", "example.com"))
        self.db.add_rule_row(R.rule_to_row(rule, "node1"))
        row = self.db.get_rule_row("r1", "node1")
        back = R.rule_from_row(row)
        self.assertEqual(back.name, "r1")
        self.assertEqual(back.action, "allow")
        self.assertEqual(back.operator.data, "example.com")
        self.assertTrue(R.rule_matches(back, conn))

        event = {"time": "2026-01-01 00:00:00", "unixnano": 12345, "connection": conn, "rule": {"name": "r1", "action": "allow"}}
        self.assertTrue(self.db.add_connection("node1", event))
        self.assertFalse(self.db.add_connection("node1", event))
        self.assertEqual(len(self.db.list_connections()), 1)

    def test_outbox(self):
        oid = self.db.add_outbox("node1", C.ACTION_CHANGE_RULE, rules=[{"name": "x"}])
        rows = self.db.pending_outbox()
        self.assertEqual(rows[0]["id"], oid)
        self.db.mark_outbox(oid, True, "")
        self.assertEqual(len(self.db.pending_outbox()), 0)


class SetupTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "default-config.json")
        self.unsafe = {
            "Server": {"Address": "unix:///wrong.sock", "Authentication": {"Type": "simple"}},
            "DefaultAction": "allow",
            "Firewall": "nftables",
            "Internal": {"GCPercent": 100, "FlushConnsOnStart": True},
            "CustomSetting": {"keep": True},
        }
        with open(self.path, "w", encoding="utf-8") as fd:
            json.dump(self.unsafe, fd)

    def tearDown(self):
        self.tmp.cleanup()

    def test_setup_patches_safely_with_backup_and_dropin(self):
        from outwatch import setup as S

        unsafe_info = S.check_config(self.path, "unix:///tmp/osui.sock", "deny")
        self.assertFalse(unsafe_info["safe_for_existing_ssh"])
        self.assertTrue(unsafe_info["flush_conns_on_start"])
        self.assertFalse(unsafe_info["address_matches_ui_socket"])

        dropin_dir = os.path.join(self.tmp.name, "systemd")
        res = S.setup_daemon(
            self.path, "unix:///tmp/osui.sock", "deny", "/etc/opensnitchd/rules",
            dropin=True, dropin_dir=dropin_dir,
        )
        self.assertEqual(res["error"], "")
        self.assertTrue(res["changed"])
        self.assertTrue(res["backup"])
        self.assertTrue(os.path.isfile(res["backup"]))
        with open(self.path, "r", encoding="utf-8") as fd:
            patched = json.load(fd)
        self.assertEqual(patched["Server"]["Address"], "unix:///tmp/osui.sock")
        self.assertEqual(patched["DefaultAction"], "deny")
        self.assertFalse(patched["Internal"]["FlushConnsOnStart"])
        self.assertEqual(patched["Internal"]["GCPercent"], 100)
        self.assertEqual(patched["CustomSetting"], {"keep": True})
        # backup keeps original unsafe value
        with open(res["backup"], "r", encoding="utf-8") as fd:
            backup = json.load(fd)
        self.assertTrue(backup["Internal"]["FlushConnsOnStart"])
        safe_info = S.check_config(self.path, "unix:///tmp/osui.sock", "deny")
        self.assertTrue(safe_info["safe_for_existing_ssh"])
        self.assertTrue(safe_info["address_matches_ui_socket"])
        self.assertTrue(safe_info["default_action_matches"])
        # idempotent
        res2 = S.setup_daemon(
            self.path, "unix:///tmp/osui.sock", "deny", "/etc/opensnitchd/rules",
            dropin=True, dropin_dir=dropin_dir,
        )
        self.assertFalse(res2["changed"])
        self.assertEqual(len(res2["dropins"]), 2)
        for path in res2["dropins"]:
            self.assertTrue(os.path.isfile(path))
            with open(path, "r", encoding="utf-8") as fd:
                content = fd.read()
            self.assertIn("ExecStartPre=", content)
            self.assertIn("setup --quiet --if-exists --no-dropin", content)

    def test_setup_if_exists_and_create(self):
        from outwatch import setup as S

        missing = os.path.join(self.tmp.name, "missing.json")
        skipped = S.setup_daemon(
            missing, "unix:///tmp/osui.sock", "deny", "/etc/opensnitchd/rules",
            if_exists=True, dropin=False,
        )
        self.assertTrue(skipped.get("skipped"))
        self.assertFalse(os.path.exists(missing))
        created = S.setup_daemon(
            missing, "unix:///tmp/osui.sock", "deny", "/etc/opensnitchd/rules",
            dropin=False,
        )
        self.assertTrue(created["created"])
        self.assertTrue(os.path.isfile(missing))
        with open(missing, "r", encoding="utf-8") as fd:
            data = json.load(fd)
        self.assertFalse(data["Internal"]["FlushConnsOnStart"])
        self.assertEqual(data["DefaultAction"], "deny")
        self.assertEqual(data["Server"]["Address"], "unix:///tmp/osui.sock")
        self.assertEqual(data["Firewall"], "nftables")

    def test_setup_cli(self):
        env = os.environ.copy()
        env["PYTHONPATH"] = ROOT
        env["OUTWATCH_HOME"] = self.tmp.name
        res = subprocess.run(
            [
                sys.executable, "-m", "outwatch", "setup",
                "--daemon-config", self.path, "--no-dropin", "--json",
            ],
            env=env, capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertTrue(data["changed"])
        self.assertFalse(data.get("skipped", False))
        check = subprocess.run(
            [
                sys.executable, "-m", "outwatch", "setup",
                "--daemon-config", self.path, "--check",
            ],
            env=env, capture_output=True, text=True, timeout=20,
        )
        self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
        self.assertIn("SSH-safe", check.stdout)


class E2ETests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        self.cfg_file = os.path.join(self.home, "config.json")
        self.ui_socket = "unix://" + os.path.join(self.home, "ui.sock")
        self.control_socket = os.path.join(self.home, "control.sock")
        self.db_file = os.path.join(self.home, "outwatch.db")
        cfg = C.Config(config_file=self.cfg_file, data_dir=os.path.join(self.home, "data"), run_dir=os.path.join(self.home, "run"))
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
        self.stream_stop = threading.Event()
        self.notifs_received = []

    def tearDown(self):
        self.sendq.put(None)
        time.sleep(0.2)
        self.server.request_stop()
        time.sleep(0.3)
        self.server.stop()
        self.channel.close()
        self.db.close()
        self.tmp.cleanup()

    def start_daemon(self):
        cc = ui_pb2.ClientConfig(
            name="testhost",
            version="6.8.0-test",
            config=json.dumps({"DefaultAction": "allow", "Firewall": "nftables", "LogLevel": 1}),
            isFirewallRunning=True,
        )
        resp = self.stub.Subscribe(cc)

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
                    self.notifs_received.append(msg)
                    self.notif_q.put(msg)
                    self.sendq.put(ui_pb2.NotificationReply(id=msg.id, code=ui_pb2.OK))
            except Exception:
                pass

        threading.Thread(target=reader, daemon=True).start()
        time.sleep(0.3)
        return resp

    def cli(self, *args, timeout=20):
        env = os.environ.copy()
        env["PYTHONPATH"] = ROOT
        return subprocess.run(
            [sys.executable, "-m", "outwatch", "--config", self.cfg_file, *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def test_full_flow(self):
        resp = self.start_daemon()
        self.assertEqual(json.loads(resp.config)["DefaultAction"], "deny")
        self.assertEqual(self.db.list_nodes()[0]["addr"], "unix:/local")

        conn = ui_pb2.Connection(
            protocol="tcp4", src_ip="10.0.0.5", src_port=50000,
            dst_ip="1.2.3.4", dst_host="example.com", dst_port=443,
            user_id=1000, process_id=1234, process_path="/usr/bin/curl",
            process_cwd="/home/u", process_args=["curl", "https://example.com"],
        )
        rule = self.stub.AskRule(conn)
        self.assertEqual(rule.action, "deny")
        self.assertEqual(rule.duration, "always")
        self.assertEqual(rule.operator.operand, "process.path")
        self.assertEqual(rule.operator.data, "/usr/bin/curl")
        self.assertTrue(rule.name.startswith("outwatch-deny-"))
        pending = self.db.list_queue("pending")
        self.assertEqual(len(pending), 1)
        qid = pending[0]["id"]
        # automatic default deny rule was persisted to the DB
        auto_rule = self.db.get_rule_row(rule.name, "unix:/local")
        self.assertIsNotNone(auto_rule)
        self.assertEqual(auto_rule["action"], "deny")
        self.assertEqual(auto_rule["duration"], "always")
        # repeat AskRule is answered by the existing auto rule and stays deduped
        rule_repeat = self.stub.AskRule(conn)
        self.assertEqual(rule_repeat.action, "deny")
        self.assertEqual(rule_repeat.duration, "once")
        self.assertEqual(len(self.db.list_queue("pending")), 1)

        # Ping stores events and aggregated stats
        stats = ui_pb2.Statistics(
            daemon_version="1.7.0", rules=1, uptime=100, connections=2,
            accepted=1, dropped=1, rule_hits=1, rule_misses=1,
        )
        ev = stats.events.add()
        ev.time = "2026-01-01 00:00:00"
        ev.unixnano = time.time_ns()
        ev.rule.action = "deny"
        ev.rule.name = "outwatch-default-deny"
        ev.connection.CopyFrom(conn)
        stats.by_host["example.com"] = 1
        pong = self.stub.Ping(ui_pb2.PingRequest(id=42, stats=stats))
        self.assertEqual(pong.id, 42)
        self.assertEqual(len(self.db.list_connections()), 1)
        self.assertEqual(self.db.list_stat_items("hosts")[0]["what"], "example.com")
        node = self.db.get_node("unix:/local")
        self.assertEqual(node["cons"], "2")
        self.assertEqual(node["cons_dropped"], "1")

        # Alert
        alert = ui_pb2.Alert(
            id=7, type=ui_pb2.Alert.INFO, action=ui_pb2.Alert.SHOW_ALERT,
            priority=ui_pb2.Alert.LOW, what=ui_pb2.Alert.GENERIC, text="hello alert",
        )
        self.stub.PostAlert(alert)
        self.assertEqual(len(self.db.list_alerts()), 1)

        # CLI approve creates a rule and pushes CHANGE_RULE to the daemon
        res = self.cli("queue", "approve", str(qid), "--by", "host,path", "--json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "approved")
        self.assertEqual(data["rule"]["action"], "allow")
        self.assertEqual(data["rule"]["duration"], "always")
        self.assertEqual(len(self.db.list_rules()), 1)
        self.assertEqual(self.db.list_queue("all")[0]["status"], "approved")
        got = []
        deadline = time.time() + 5
        change_msg = None
        while time.time() < deadline:
            msg = self.notif_q.get(timeout=5)
            got.append(msg)
            if msg.type == ui_pb2.CHANGE_RULE:
                change_msg = msg
                break
        self.assertIsNotNone(change_msg)
        self.assertTrue(any(m.type == ui_pb2.DELETE_RULE for m in got))
        self.assertEqual(len(change_msg.rules), 1)
        self.assertEqual(change_msg.rules[0].name, data["rule_name"])
        self.assertEqual(change_msg.rules[0].operator.type, "list")
        self.assertEqual(len(change_msg.rules[0].operator.list), 2)
        self.assertEqual(data["removed_auto_rules"], [rule.name])
        # wait for daemon reply to be processed
        time.sleep(0.2)
        # AskRule now auto-matches the approved rule and returns allow
        rule2 = self.stub.AskRule(conn)
        self.assertEqual(rule2.action, "allow")
        self.assertEqual(rule2.duration, "once")

        # CLI rules add / list / delete
        res = self.cli(
            "rules", "add", "--name", "block-bad", "--action", "deny", "--duration", "always",
            "--condition", "dest.host=evil.com", "--json",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        msg2 = self.notif_q.get(timeout=5)
        self.assertEqual(msg2.rules[0].name, "block-bad")
        self.assertEqual(msg2.rules[0].action, "deny")
        self.assertEqual(len(self.db.list_rules()), 2)

        # CLI firewall add/list
        res = self.cli("fw", "rule-add", "--direction", "out", "--target", "accept", "--expr", "dport:443", "--description", "allow https", "--json")
        self.assertEqual(res.returncode, 0, res.stderr)
        fw_res = json.loads(res.stdout)
        self.assertTrue(fw_res["rule"]["UUID"])
        msg3 = self.notif_q.get(timeout=5)
        self.assertEqual(msg3.type, ui_pb2.RELOAD_FW_RULES)
        self.assertTrue(msg3.sysFirewall.Enabled is False)
        self.assertGreaterEqual(len(msg3.sysFirewall.SystemRules[0].Chains), 12)
        res = self.cli("fw", "list", "--json")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(len(json.loads(res.stdout)), 1)

        # CLI status / queue show / stats
        self.assertEqual(self.cli("status", "--json").returncode, 0)
        self.assertEqual(self.cli("queue", "show", str(qid), "--json").returncode, 0)
        self.assertEqual(self.cli("stats", "summary", "--json").returncode, 0)

    def test_default_options_applied_and_configurable(self):
        # Change defaults at runtime through App.set_config (same path as CLI/menu)
        app = App(self.cfg, self.db)
        app.set_config("default_duration", "forever")
        self.assertEqual(self.cfg.get("default_duration"), C.DURATION_ALWAYS)
        app.set_config("default_target", "by command line")
        self.assertEqual(self.cfg.get("default_target"), C.TARGET_COMMAND_LINE)
        app.set_config("default_target", "executable")
        app.set_config("default_action", "drop")
        self.assertEqual(self.cfg.get("default_action"), C.ACTION_DENY)
        # invalid target rejected
        with self.assertRaises(Exception):
            app.set_config("default_target", "bogus-target")
        self.start_daemon()
        # default target executable -> queue approve without --by uses path
        conn = ui_pb2.Connection(
            protocol="tcp4", src_ip="10.0.0.5", src_port=50000,
            dst_ip="1.2.3.4", dst_host="example.com", dst_port=443,
            user_id=1000, process_id=1234, process_path="/usr/bin/curl",
            process_cwd="/home/u", process_args=["curl", "https://example.com"],
        )
        rule = self.stub.AskRule(conn)
        self.assertEqual(rule.operator.operand, "process.path")
        self.assertEqual(rule.duration, "always")
        self.assertEqual(rule.action, "deny")
        qid = self.db.list_queue("pending")[0]["id"]
        res = self.cli("queue", "approve", str(qid), "--json")
        self.assertEqual(res.returncode, 0, res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["rule"]["operator"]["operand"], "process.path")
        self.assertEqual(data["rule"]["operator"]["data"], "/usr/bin/curl")
        self.assertEqual(data["rule"]["duration"], "always")
        self.assertEqual(data["rule"]["action"], "allow")
        self.assertEqual(data["removed_auto_rules"], [rule.name])

        # change target/duration/action and verify AskRule honours them
        self.cfg.set("default_target", "destination_port")
        self.cfg.set("default_duration", "30s")
        self.cfg.set("default_action", "reject")
        conn2 = ui_pb2.Connection(
            protocol="tcp4", src_ip="10.0.0.5", src_port=50001,
            dst_ip="9.9.9.9", dst_host="other.example", dst_port=8443,
            user_id=1000, process_id=2345, process_path="/usr/bin/wget",
            process_cwd="/home/u", process_args=["wget", "https://other.example"],
        )
        rule2 = self.stub.AskRule(conn2)
        self.assertEqual(rule2.action, "reject")
        self.assertEqual(rule2.duration, "30s")
        self.assertEqual(rule2.operator.operand, "dest.port")
        self.assertEqual(rule2.operator.data, "8443")

    def test_task_and_expiry_and_offline_outbox(self):
        self.start_daemon()
        # Start a pid-monitor task via CLI; no reply expected
        res = self.cli("process", "start", "1234", "--json")
        self.assertEqual(res.returncode, 0, res.stderr)
        msg = self.notif_q.get(timeout=5)
        self.assertEqual(msg.type, ui_pb2.TASK_START)
        payload = json.loads(msg.data)
        self.assertEqual(payload["name"], "pid-monitor")
        self.assertEqual(payload["data"]["pid"], "1234")
        # Simulate streaming task data from daemon
        proc = {
            "ID": 1234, "Comm": "curl", "Path": "/usr/bin/curl", "Args": ["curl", "x"],
            "CWD": "/tmp", "UID": 1000, "PPID": 1, "Status": "Name:\tcurl\n",
            "Env": {"HOME": "/tmp"}, "Descriptors": [], "IOStats": {"RChar": 10},
            "Statm": {"Size": 10, "Resident": 5, "Data": 2, "Text": 1, "Lib": 0},
        }
        self.sendq.put(ui_pb2.NotificationReply(id=msg.id, code=ui_pb2.OK, data=json.dumps(proc)))
        time.sleep(0.3)
        res = self.cli("process", "show", "1234", "--json")
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(json.loads(res.stdout)["Comm"], "curl")

        # Temporary rule expires and is disabled in DB
        rule = R.new_rule("temp-rule", "allow", "once", R.new_operator("simple", "dest.host", "tmp.example"))
        self.db.add_rule_row(R.rule_to_row(rule, "unix:/local"))
        self.server.service.send_notification("unix:/local", C.ACTION_CHANGE_RULE, rules=[rule])
        msg = self.notif_q.get(timeout=5)
        time.sleep(1.4)
        row = self.db.get_rule_row("temp-rule", "unix:/local")
        self.assertIsNotNone(row)
        self.assertEqual(row["enabled"], "False")

        # Stop server: CLI rule add goes to outbox; server restart flushes it
        self.sendq.put(None)
        self.server.request_stop()
        time.sleep(0.3)
        self.server.stop()
        self.channel.close()
        self.server = OutwatchServer(self.cfg, self.db)
        # keep server stopped: CLI uses offline outbox
        res = self.cli(
            "rules", "add", "--name", "offline-rule", "--action", "deny", "--duration", "always",
            "--condition", "dest.host=offline.example", "--node", "unix:/local", "--json",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(len(self.db.pending_outbox()), 1)

    def test_outbox_flush_after_restart(self):
        # create outbox while server is not running
        self.server.request_stop()
        time.sleep(0.2)
        self.server.stop()
        self.channel.close()
        res = self.cli(
            "rules", "add", "--name", "queued-rule", "--action", "allow", "--duration", "always",
            "--condition", "dest.host=queued.example", "--node", "unix:/local", "--json",
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(len(self.db.pending_outbox()), 1)
        # restart server and connect daemon
        self.server = OutwatchServer(self.cfg, self.db)
        self.server.start()
        time.sleep(0.4)
        self.channel = grpc.insecure_channel(self.ui_socket)
        self.stub = ui_pb2_grpc.UIStub(self.channel)
        self.start_daemon()
        msg = self.notif_q.get(timeout=5)
        self.assertEqual(msg.type, ui_pb2.CHANGE_RULE)
        self.assertEqual(msg.rules[0].name, "queued-rule")
        time.sleep(0.7)
        self.assertEqual(len(self.db.pending_outbox()), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
