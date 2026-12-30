"""Optional real-kernel end-to-end test using upstream opensnitchd + curl.

Run via ``make test-real`` (which downloads opensnitchd first) or set
OPENSNITCHD_BIN / OPENSNITCHD_LIBDIR manually.  Skipped automatically when
opensnitchd, curl, or a network namespace / root is unavailable.
"""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INNER = Path(__file__).resolve().parent / "real_daemon_inner.py"


def _find_opensnitchd():
    env_bin = os.environ.get("OPENSNITCHD_BIN")
    if env_bin and os.path.isfile(env_bin):
        return env_bin, os.environ.get("OPENSNITCHD_LIBDIR", "")
    cached = ROOT / "build" / "test-deps" / "opensnitchd-root" / "usr" / "bin" / "opensnitchd"
    libdir = ROOT / "build" / "test-deps" / "opensnitchd-root" / "usr" / "lib" / "x86_64-linux-gnu"
    if cached.is_file():
        return str(cached), str(libdir) if libdir.is_dir() else ""
    which = shutil.which("opensnitchd")
    if which:
        return which, os.environ.get("OPENSNITCHD_LIBDIR", "")
    return None, ""


def _netns_wrapper():
    if os.geteuid() == 0:
        return []
    unshare = shutil.which("unshare")
    if not unshare:
        return None
    try:
        res = subprocess.run([unshare, "-rn", "true"], capture_output=True, timeout=5)
    except Exception:
        return None
    if res.returncode != 0:
        return None
    return [unshare, "-rn"]


class RealDaemonE2ETests(unittest.TestCase):
    def test_real_opensnitchd_blocks_and_allows_real_curl(self):
        if sys.platform != "linux":
            self.skipTest("Linux only")
        if not shutil.which("curl"):
            self.skipTest("curl not installed")
        binary, libdir = _find_opensnitchd()
        if not binary:
            self.skipTest(
                "opensnitchd not available; run scripts/fetch_opensnitchd.py or `make test-real`"
            )
        wrapper = _netns_wrapper()
        if wrapper is None:
            self.skipTest("need root or unprivileged user+network namespace (unshare -rn)")

        work = tempfile.mkdtemp(prefix="outwatch-real-e2e-wrap-")
        try:
            if wrapper:
                # Bring loopback up inside the fresh network namespace.
                inner_cmd = " ".join(
                    shlex.quote(x) for x in (sys.executable, str(INNER), binary, libdir)
                )
                cmd = [
                    *wrapper,
                    "bash", "-c",
                    f"ip link set lo up && exec {inner_cmd}",
                ]
            else:
                cmd = [sys.executable, str(INNER), binary, libdir]
            env = os.environ.copy()
            env["PYTHONPATH"] = str(ROOT)
            res = subprocess.run(
                cmd, capture_output=True, text=True, timeout=90, env=env, cwd=work
            )
            if res.returncode != 0:
                self.fail(
                    "real opensnitchd E2E failed\n"
                    f"STDOUT:\n{res.stdout[-4000:]}\nSTDERR:\n{res.stderr[-4000:]}"
                )
            self.assertIn("REAL_E2E_OK", res.stdout)
        finally:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
