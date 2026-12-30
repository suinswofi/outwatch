"""Optional full release build test (deb, rpm, portable, source, wheel).

Enable with OUTWATCH_TEST_RELEASE_BUILD=1 (or `make test-release-build`).
Skipped automatically when build prerequisites (Go, clang/llc, kernel headers,
libnetfilter_queue headers, dpkg-deb, rpmbuild) are missing.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

try:
    from tests.build_test_utils import ROOT, release_build_prereqs
except ImportError:
    from build_test_utils import ROOT, release_build_prereqs

sys.path.insert(0, str(ROOT))
from outwatch import config as C  # noqa: E402


class ReleaseBuildTests(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("OUTWATCH_TEST_RELEASE_BUILD") == "1",
        "set OUTWATCH_TEST_RELEASE_BUILD=1 (or run `make test-release-build`)",
    )
    def test_full_release_build_from_source(self):
        missing = release_build_prereqs()
        if missing:
            self.skipTest("release build prerequisites missing: " + ", ".join(missing))
        version = C.VERSION
        with tempfile.TemporaryDirectory(prefix="outwatch-release-build-") as tmp:
            dist = Path(tmp) / "dist"
            res = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "build_release.py"), "--dist-dir", str(dist)],
                capture_output=True, text=True, timeout=600, cwd=str(ROOT),
            )
            self.assertEqual(
                res.returncode, 0,
                f"release build failed\nSTDOUT:\n{res.stdout[-4000:]}\nSTDERR:\n{res.stderr[-4000:]}",
            )
            deb = dist / f"outwatch_{version}-1_amd64.deb"
            rpm = dist / f"outwatch-{version}-1.x86_64.rpm"
            portable = dist / f"outwatch-{version}-portable-linux-x86_64.tar.gz"
            source = dist / f"outwatch-{version}-source.tar.gz"
            wheel = dist / f"outwatch-{version}-py3-none-any.whl"
            for artifact in (deb, rpm, portable, source, wheel, dist / "SHA256SUMS"):
                self.assertTrue(artifact.is_file(), f"missing artifact: {artifact}")
                self.assertGreater(artifact.stat().st_size, 0, artifact)

            # .deb contents
            listing = subprocess.run(
                ["dpkg-deb", "-c", str(deb)], capture_output=True, text=True, timeout=30, check=True
            ).stdout
            for needle in (
                "./usr/bin/outwatch",
                "./usr/bin/outwatchd",
                "./usr/bin/opensnitchd",
                "./usr/lib/opensnitchd/ebpf/opensnitch.o",
                "./usr/lib/opensnitchd/ebpf/opensnitch-procs.o",
                "./usr/lib/opensnitchd/ebpf/opensnitch-dns.o",
                "./etc/opensnitchd/default-config.json",
                "./lib/systemd/system/opensnitch.service",
                "./lib/systemd/system/outwatchd.service",
                "./usr/share/doc/outwatch/REFERENCE.md",
            ):
                self.assertIn(needle, listing)
            control = subprocess.run(
                ["dpkg-deb", "-f", str(deb), "Depends", "Provides", "Conflicts"],
                capture_output=True, text=True, timeout=15, check=True,
            ).stdout
            self.assertIn("libnetfilter-queue1", control)
            self.assertIn("Provides: opensnitch", control)
            self.assertIn("Conflicts: opensnitch", control)

            # .rpm contents
            if shutil.which("rpm"):
                rpm_list = subprocess.run(
                    ["rpm", "-qlp", str(rpm)], capture_output=True, text=True, timeout=30, check=True
                ).stdout
                for needle in (
                    "/usr/bin/opensnitchd",
                    "/usr/lib/opensnitchd/ebpf/opensnitch.o",
                    "/etc/opensnitchd/default-config.json",
                    "/usr/lib/systemd/system/opensnitch.service",
                    "/usr/share/doc/outwatch/REFERENCE.md",
                ):
                    self.assertIn(needle, rpm_list)
                rpm_req = subprocess.run(
                    ["rpm", "-qpR", str(rpm)], capture_output=True, text=True, timeout=30, check=True
                ).stdout
                self.assertIn("libnetfilter_queue.so.1", rpm_req)
                self.assertIn("python3-grpcio", rpm_req)

            # portable tarball contents
            with tarfile.open(portable, "r:gz") as tf:
                names = tf.getnames()
            p = f"outwatch-{version}-portable"
            for suffix in (
                "outwatch",
                "outwatchd",
                "opensnitchd",
                "libexec/opensnitchd",
                "ebpf/opensnitch.o",
                "ebpf/opensnitch-procs.o",
                "ebpf/opensnitch-dns.o",
                "opensnitchd-config/default-config.json",
                "lib/outwatch/cli.py",
                "README.md",
                "REFERENCE.md",
                "LICENSE",
            ):
                self.assertIn(f"{p}/{suffix}", names)
            self.assertTrue(any(n.startswith(f"{p}/wheels/grpcio-") for n in names))
            self.assertTrue(any(n.startswith(f"{p}/wheels/protobuf-") for n in names))

            # source tarball contents
            with tarfile.open(source, "r:gz") as tf:
                snames = tf.getnames()
            s = f"outwatch-{version}"
            for suffix in (
                "third_party/opensnitch/daemon/go.mod",
                "third_party/opensnitch/daemon/vendor/modules.txt",
                "third_party/opensnitch/ebpf_prog/opensnitch.c",
                "scripts/build_opensnitchd.py",
            ):
                self.assertIn(f"{s}/{suffix}", snames)

            # python wheel contents
            with zipfile.ZipFile(wheel) as zf:
                wnames = zf.namelist()
            self.assertIn("outwatch/cli.py", wnames)
            self.assertIn("outwatch/setup.py", wnames)
            self.assertTrue(any(n.endswith("entry_points.txt") for n in wnames))


if __name__ == "__main__":
    unittest.main(verbosity=2)
