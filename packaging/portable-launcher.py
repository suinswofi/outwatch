#!/usr/bin/env python3
"""Portable launcher for outwatch.

Runs from an extracted tarball without apt/dnf/pip.  Runtime dependencies
(grpcio, protobuf, typing_extensions) are shipped as manylinux wheels in the
adjacent ``wheels/`` directory and extracted into a per-user cache directory
on first run.  Python 3.9-3.13 on x86_64 Linux is supported.
"""

import hashlib
import os
import platform
import re
import shutil
import sys
import tempfile
import zipfile

VERSION = "0.1.0"
SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
LIB_DIR = os.path.join(SCRIPT_DIR, "lib")
WHEELS_DIR = os.path.join(SCRIPT_DIR, "wheels")


def _version_key(version):
    parts = re.findall(r"\d+", version)
    return tuple(int(p) for p in parts) if parts else (0,)


def _wheel_info(filename):
    if not filename.endswith(".whl"):
        return None
    base = filename[:-4]
    parts = base.split("-")
    if len(parts) < 5:
        return None
    distribution = parts[0].lower().replace("_", "-")
    version = parts[1]
    py_tags = parts[-3].split(".")
    abi_tags = parts[-2].split(".")
    plat_tags = parts[-1].split(".")
    return distribution, version, py_tags, abi_tags, plat_tags


def _wheel_compatible(info):
    distribution, version, py_tags, abi_tags, plat_tags = info
    if platform.machine() not in ("x86_64", "AMD64"):
        return False
    if not any(
        tag == "any"
        or tag.endswith("_x86_64")
        and ("manylinux" in tag or tag.startswith("linux_"))
        for tag in plat_tags
    ):
        return False
    cur_major, cur_minor = sys.version_info[0], sys.version_info[1]
    if "py3" in py_tags and "none" in abi_tags:
        return True
    for py_tag in py_tags:
        m = re.match(r"cp(\d)(\d+)$", py_tag)
        if not m:
            continue
        wheel_ver = (int(m.group(1)), int(m.group(2)))
        if f"cp{wheel_ver[0]}{wheel_ver[1]}" in abi_tags and wheel_ver == (cur_major, cur_minor):
            return True
        if "abi3" in abi_tags and (cur_major, cur_minor) >= wheel_ver:
            return True
    return False


def _select_wheels():
    if not os.path.isdir(WHEELS_DIR):
        return []
    by_dist = {}
    for name in sorted(os.listdir(WHEELS_DIR)):
        info = _wheel_info(name)
        if info is None or not _wheel_compatible(info):
            continue
        dist, version, _, _, _ = info
        path = os.path.join(WHEELS_DIR, name)
        current = by_dist.get(dist)
        if current is None or _version_key(version) > _version_key(current[1]):
            by_dist[dist] = (name, version, path)
    return [v for v in by_dist.values()]


def _cache_candidates(key):
    env_cache = os.environ.get("OUTWATCH_PORTABLE_CACHE")
    if env_cache:
        yield os.path.join(env_cache, key)
    xdg = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    yield os.path.join(xdg, "outwatch", key)
    yield os.path.join(tempfile.gettempdir(), f"outwatch-portable-{os.getuid()}-{key}")


def _ensure_vendor():
    wheels = _select_wheels()
    if not wheels:
        return None
    names = sorted(w[0] for w in wheels)
    digest = hashlib.sha256(",".join(names).encode("utf-8")).hexdigest()[:12]
    key = f"portable-{VERSION}-py{sys.version_info[0]}{sys.version_info[1]}-{digest}"
    marker_content = "\n".join(names)
    for base in _cache_candidates(key):
        marker = os.path.join(base, ".ready")
        try:
            if os.path.isfile(marker):
                with open(marker, "r", encoding="utf-8") as fd:
                    if fd.read().strip() == marker_content.strip():
                        return base
            parent = os.path.dirname(base)
            os.makedirs(parent, exist_ok=True)
            tmp = tempfile.mkdtemp(prefix=".outwatch-", dir=parent)
            try:
                for name, version, path in wheels:
                    with zipfile.ZipFile(path) as zf:
                        zf.extractall(tmp)
                with open(os.path.join(tmp, ".ready"), "w", encoding="utf-8") as fd:
                    fd.write(marker_content)
                try:
                    os.replace(tmp, base)
                    return base
                except OSError:
                    shutil.rmtree(tmp, ignore_errors=True)
                    if os.path.isfile(marker):
                        return base
            finally:
                if os.path.isdir(tmp):
                    shutil.rmtree(tmp, ignore_errors=True)
        except OSError:
            continue
    return None


vendor = _ensure_vendor()
if vendor:
    sys.path.insert(0, vendor)
if os.path.isdir(LIB_DIR):
    sys.path.insert(0, LIB_DIR)

try:
    from outwatch.cli import main, outwatchd_main  # noqa: E402
except ImportError as exc:
    sys.stderr.write(
        "outwatch portable: unable to load bundled dependencies for Python "
        f"{sys.version_info[0]}.{sys.version_info[1]} ({exc}).\n"
        "Supported: Linux x86_64 with Python 3.9-3.13. "
        "Alternatively install python3-grpcio and python3-protobuf.\n"
    )
    sys.exit(1)

if __name__ == "__main__":
    if os.path.basename(sys.argv[0]).startswith("outwatchd"):
        sys.exit(outwatchd_main())
    sys.exit(main())
