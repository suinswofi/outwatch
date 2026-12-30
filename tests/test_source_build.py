"""Tests that the repo builds the vendored daemon/eBPF from source."""

from __future__ import annotations

import os
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

try:
    from tests.build_test_utils import ROOT, find_tool, source_build_prereqs
except ImportError:  # unittest discover -s tests
    from build_test_utils import ROOT, find_tool, source_build_prereqs


class SourceBuildTests(unittest.TestCase):
    def test_vendored_daemon_and_ebpf_sources_present(self):
        third = ROOT / "third_party" / "opensnitch"
        required = [
            third / "README.md",
            third / "LICENSE",
            third / "daemon" / "go.mod",
            third / "daemon" / "main.go",
            third / "daemon" / "vendor" / "modules.txt",
            third / "daemon" / "ui" / "protocol" / "ui.pb.go",
            third / "daemon" / "ui" / "protocol" / "ui_grpc.pb.go",
            third / "daemon" / "data" / "default-config.json",
            third / "daemon" / "data" / "system-fw.json",
            third / "ebpf_prog" / "opensnitch.c",
            third / "ebpf_prog" / "opensnitch-procs.c",
            third / "ebpf_prog" / "opensnitch-dns.c",
            third / "ebpf_prog" / "Makefile",
            ROOT / "scripts" / "build_opensnitchd.py",
        ]
        for path in required:
            self.assertTrue(path.is_file(), f"missing vendored/build file: {path}")
        # Upstream Go sources must be present, not only compiled binaries.
        go_files = list((third / "daemon").rglob("*.go"))
        self.assertGreater(len(go_files), 100)
        c_files = list((third / "ebpf_prog").glob("*.c"))
        self.assertGreaterEqual(len(c_files), 3)
        self.assertIn("a1353848ba1b660320e90cefea782c3fba272c00", (third / "README.md").read_text())

    def test_build_daemon_and_ebpf_from_vendored_source(self):
        missing = source_build_prereqs()
        if missing:
            self.skipTest("source build prerequisites missing: " + ", ".join(missing))
        with tempfile.TemporaryDirectory(prefix="outwatch-source-build-") as tmp:
            out = Path(tmp) / "out"
            res = subprocess.run(
                [sys.executable, str(ROOT / "scripts" / "build_opensnitchd.py"), "--out-dir", str(out)],
                capture_output=True, text=True, timeout=240, cwd=str(ROOT),
            )
            self.assertEqual(res.returncode, 0, f"build failed\nSTDOUT:\n{res.stdout[-3000:]}\nSTDERR:\n{res.stderr[-3000:]}")

            binary = out / "opensnitchd"
            self.assertTrue(binary.is_file(), res.stdout)
            self.assertTrue(os.access(binary, os.X_OK))
            env = os.environ.copy()
            libdir = out / "lib"
            if libdir.is_dir():
                env["LD_LIBRARY_PATH"] = str(libdir) + (
                    ":" + env["LD_LIBRARY_PATH"] if env.get("LD_LIBRARY_PATH") else ""
                )
            ver = subprocess.run([str(binary), "-version"], capture_output=True, text=True, timeout=15, env=env)
            self.assertEqual(ver.returncode, 0, ver.stderr)
            self.assertIn("1.9.0", ver.stdout)

            ebpf_dir = out / "ebpf"
            for name in ("opensnitch.o", "opensnitch-procs.o", "opensnitch-dns.o"):
                obj = ebpf_dir / name
                self.assertTrue(obj.is_file(), f"missing eBPF object: {obj}")
                data = obj.read_bytes()[:64]
                self.assertEqual(data[:4], b"\x7fELF", name)
                endian = "<" if data[5] == 1 else ">"
                e_machine = struct.unpack(endian + "H", data[18:20])[0]
                self.assertEqual(e_machine, 247, f"{name} is not an eBPF ELF (e_machine={e_machine})")

    def test_source_tarball_contains_vendored_sources(self):
        with tempfile.TemporaryDirectory(prefix="outwatch-source-tar-") as tmp:
            dist = Path(tmp) / "dist"
            res = subprocess.run(
                [
                    sys.executable, str(ROOT / "scripts" / "build_release.py"),
                    "--dist-dir", str(dist),
                    "--skip-daemon-build", "--skip-deb", "--skip-rpm",
                    "--skip-portable", "--skip-wheel",
                ],
                capture_output=True, text=True, timeout=120, cwd=str(ROOT),
            )
            self.assertEqual(res.returncode, 0, res.stdout[-2000:] + res.stderr[-2000:])
            tars = list(dist.glob("outwatch-*-source.tar.gz"))
            self.assertEqual(len(tars), 1, list(dist.iterdir()))
            with tarfile.open(tars[0], "r:gz") as tf:
                names = tf.getnames()
            prefix = tars[0].name[: -len("-source.tar.gz")]
            required_suffixes = [
                "third_party/opensnitch/README.md",
                "third_party/opensnitch/LICENSE",
                "third_party/opensnitch/daemon/go.mod",
                "third_party/opensnitch/daemon/vendor/modules.txt",
                "third_party/opensnitch/daemon/ui/protocol/ui.pb.go",
                "third_party/opensnitch/ebpf_prog/opensnitch.c",
                "third_party/opensnitch/ebpf_prog/opensnitch-procs.c",
                "third_party/opensnitch/ebpf_prog/opensnitch-dns.c",
                "scripts/build_opensnitchd.py",
                "packaging/launcher.py",
                "outwatch/cli.py",
                "README.md",
                "REFERENCE.md",
                "LICENSE",
            ]
            for suffix in required_suffixes:
                self.assertIn(f"{prefix}/{suffix}", names)
            self.assertFalse(any(n.startswith(f"{prefix}/build/") for n in names))
            self.assertFalse(any(n.startswith(f"{prefix}/dist/") for n in names))
            self.assertFalse(any("/.git/" in n for n in names))


if __name__ == "__main__":
    unittest.main(verbosity=2)
