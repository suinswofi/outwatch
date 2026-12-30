"""Helpers for source-build and release-build tests."""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def find_tool(name: str):
    env_name = {
        "go": "GO_BIN",
        "clang": "CLANG",
        "llc": "LLC",
        "llvm-strip": "LLVM_STRIP",
    }.get(name)
    if env_name and os.environ.get(env_name):
        path = os.environ[env_name]
        if os.path.isfile(path):
            return path
    found = shutil.which(name)
    if found:
        return found
    for candidate in sorted(glob.glob(f"/usr/lib/llvm-*/bin/{name}"), reverse=True):
        if os.access(candidate, os.X_OK):
            return candidate
    if name == "go":
        for candidate in ("/usr/local/go/bin/go", "/usr/lib/go/bin/go"):
            if os.path.isfile(candidate):
                return candidate
    return None


def kernel_headers_available() -> bool:
    if os.environ.get("KERNEL_DIR") and os.environ.get("KERNEL_HEADERS"):
        return os.path.isdir(os.environ["KERNEL_DIR"]) and os.path.isdir(os.environ["KERNEL_HEADERS"])
    release = os.uname().release
    for candidate in (
        f"/lib/modules/{release}/build",
        f"/lib/modules/{release}/source",
        f"/usr/src/linux-headers-{release}",
    ):
        if os.path.isdir(candidate):
            return True
    return False


def libnetfilter_headers_available() -> bool:
    # CGO_CFLAGS / PKG_CONFIG_PATH can point at an extracted sysroot.
    if os.environ.get("CGO_CFLAGS") and "include" in os.environ.get("CGO_CFLAGS", ""):
        if os.environ.get("PKG_CONFIG_PATH") or os.environ.get("PKG_CONFIG_SYSROOT_DIR"):
            return True
    if Path("/usr/include/libnetfilter_queue/libnetfilter_queue.h").is_file():
        return True
    pkg_config = shutil.which("pkg-config")
    if pkg_config:
        try:
            res = subprocess.run(
                [pkg_config, "--exists", "libnetfilter_queue"],
                env=os.environ.copy(),
                timeout=5,
            )
            if res.returncode == 0:
                return True
        except Exception:
            pass
    return False


def source_build_prereqs():
    missing = []
    if not find_tool("go"):
        missing.append("go (Go >= 1.25)")
    if not find_tool("clang"):
        missing.append("clang")
    if not find_tool("llc"):
        missing.append("llc (llvm)")
    if not kernel_headers_available():
        missing.append("kernel headers")
    if not libnetfilter_headers_available():
        missing.append("libnetfilter_queue headers/pkg-config")
    return missing


def release_build_prereqs():
    missing = source_build_prereqs()
    if not shutil.which("dpkg-deb"):
        missing.append("dpkg-deb")
    if not shutil.which("rpmbuild"):
        missing.append("rpmbuild")
    return missing
