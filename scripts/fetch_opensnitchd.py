#!/usr/bin/env python3
"""Fetch a real upstream opensnitchd binary for the optional kernel E2E test.

Downloads the pinned upstream OpenSnitch release .deb and, if needed,
libnetfilter-queue1, then extracts them into build/test-deps/.  Works without
root and without dpkg by using a tiny ar archive extractor.
"""

from __future__ import annotations

import io
import os
import shutil
import subprocess
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEPS = ROOT / "build" / "test-deps"
ROOTDIR = DEPS / "opensnitchd-root"
DOWNLOADS = DEPS / "downloads"

OPENSNITCH_VERSION = "1.8.0"
OPENSNITCH_URL = (
    f"https://github.com/evilsocket/opensnitch/releases/download/"
    f"v{OPENSNITCH_VERSION}/opensnitch_{OPENSNITCH_VERSION}-1_amd64.deb"
)
LIBNFQ_URL = (
    "http://archive.ubuntu.com/ubuntu/pool/universe/libn/libnetfilter-queue/"
    "libnetfilter-queue1_1.0.5-4build1_amd64.deb"
)


def log(msg: str) -> None:
    print(f"[fetch-opensnitchd] {msg}", flush=True)


def download(url: str, dest: Path) -> Path:
    if dest.exists() and dest.stat().st_size > 0:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    log(f"downloading {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "outwatch-test-fetch/1.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read()
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    tmp.write_bytes(data)
    os.replace(tmp, dest)
    return dest


def _ar_members(data: bytes):
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("not an ar archive")
    pos = 8
    while pos + 60 <= len(data):
        header = data[pos:pos + 60]
        pos += 60
        name = header[0:16].decode("utf-8", errors="replace").strip()
        size = int(header[48:58].decode("ascii").strip() or "0")
        content = data[pos:pos + size]
        pos += size
        if pos % 2:
            pos += 1
        yield name, content


def extract_deb(deb: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    if shutil.which("dpkg-deb"):
        subprocess.run(["dpkg-deb", "-x", str(deb), str(dest)], check=True)
        return
    data = deb.read_bytes()
    for name, content in _ar_members(data):
        if name.startswith("data.tar"):
            with tarfile.open(fileobj=io.BytesIO(content), mode="r:*") as tf:
                tf.extractall(dest)
            return
    raise RuntimeError(f"no data.tar member found in {deb}")


def main() -> int:
    DEPS.mkdir(parents=True, exist_ok=True)
    os_deb = download(OPENSNITCH_URL, DOWNLOADS / f"opensnitch_{OPENSNITCH_VERSION}-1_amd64.deb")
    extract_deb(os_deb, ROOTDIR)

    binary = ROOTDIR / "usr" / "bin" / "opensnitchd"
    libdir = ROOTDIR / "usr" / "lib" / "x86_64-linux-gnu"
    libnfq = libdir / "libnetfilter_queue.so.1"
    if not libnfq.exists():
        try:
            nfq_deb = download(LIBNFQ_URL, DOWNLOADS / "libnetfilter-queue1.deb")
            extract_deb(nfq_deb, ROOTDIR)
        except Exception as exc:
            log(f"warning: could not fetch libnetfilter-queue1: {exc}")
            log("if libnetfilter_queue.so.1 is installed system-wide the test may still work")
    if not binary.exists():
        log(f"ERROR: opensnitchd binary not found at {binary}")
        return 1
    log(f"opensnitchd: {binary}")
    log(f"libdir:      {libdir}")
    print(f"OPENSNITCHD_BIN={binary}")
    print(f"OPENSNITCHD_LIBDIR={libdir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
