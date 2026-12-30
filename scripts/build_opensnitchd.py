#!/usr/bin/env python3
"""Build the vendored OpenSnitch-compatible daemon and eBPF objects.

Sources live in third_party/opensnitch/ (daemon/ + ebpf_prog/).  Output goes to
build/opensnitchd/:
  opensnitchd
  ebpf/opensnitch.o
  ebpf/opensnitch-procs.o
  ebpf/opensnitch-dns.o
  lib/  (optional runtime helper libs copied from NFQ_LIBDIR)

Build prerequisites:
  - Go >= 1.25 (set GO_BIN if not in PATH)
  - C compiler + libnetfilter_queue headers (libnetfilter-queue-dev /
    libnfnetlink-dev on Debian/Ubuntu; libnetfilter_queue-devel on Fedora)
  - clang + llc + llvm-strip + kernel headers for eBPF objects (or pass
    --skip-ebpf)
"""

from __future__ import annotations

import argparse
import glob
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
THIRD = ROOT / "third_party" / "opensnitch"
DAEMON_SRC = THIRD / "daemon"
EBPF_SRC = THIRD / "ebpf_prog"
OUT = ROOT / "build" / "opensnitchd"


def log(msg: str) -> None:
    print(f"[build-opensnitchd] {msg}", flush=True)


def find_go() -> str:
    env = os.environ.get("GO_BIN")
    if env and Path(env).is_file():
        return env
    found = shutil.which("go")
    if found:
        return found
    for candidate in ("/usr/local/go/bin/go", "/tmp/gotool/go/bin/go"):
        if Path(candidate).is_file():
            return candidate
    raise RuntimeError("Go compiler not found (install Go >= 1.25 or set GO_BIN)")


def find_llvm_tool(name: str) -> str | None:
    env_name = {"llc": "LLC", "clang": "CLANG", "llvm-strip": "LLVM_STRIP"}.get(name)
    if env_name and os.environ.get(env_name):
        return os.environ[env_name]
    found = shutil.which(name)
    if found:
        return found
    candidates = sorted(glob.glob(f"/usr/lib/llvm-*/bin/{name}"), reverse=True)
    for candidate in candidates:
        if os.access(candidate, os.X_OK):
            return candidate
    return None


def build_daemon(go_bin: str, out_dir: Path = OUT) -> Path:
    log("building opensnitchd from vendored Go source")
    out_bin = out_dir / "opensnitchd"
    out_dir.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.setdefault("GOTOOLCHAIN", "local")
    env["GOFLAGS"] = "-mod=vendor"
    env["CGO_ENABLED"] = "1"
    go_dir = str(Path(go_bin).parent)
    env["PATH"] = go_dir + os.pathsep + env.get("PATH", "")
    cmd = [go_bin, "build", "-mod=vendor", "-o", str(out_bin), "."]
    log("+ " + " ".join(cmd))
    res = subprocess.run(cmd, cwd=str(DAEMON_SRC), env=env)
    if res.returncode != 0:
        raise RuntimeError("opensnitchd Go build failed")
    os.chmod(out_bin, 0o755)
    return out_bin


def detect_kernel_paths() -> tuple[str, str]:
    kernel_ver = os.environ.get("KERNEL_VER") or os.uname().release
    kernel_dir = os.environ.get("KERNEL_DIR")
    if not kernel_dir:
        for candidate in (
            f"/lib/modules/{kernel_ver}/build",
            f"/lib/modules/{kernel_ver}/source",
        ):
            if os.path.isdir(candidate):
                kernel_dir = os.path.realpath(candidate)
                break
    kernel_headers = os.environ.get("KERNEL_HEADERS")
    if not kernel_headers:
        for candidate in (
            f"/usr/src/linux-headers-{kernel_ver}",
            kernel_dir,
        ):
            if candidate and os.path.isdir(candidate):
                kernel_headers = candidate
                break
    if not kernel_dir or not kernel_headers:
        raise RuntimeError(
            "kernel headers/build dir not found; set KERNEL_DIR and KERNEL_HEADERS "
            "(or install linux-headers / kernel-devel)"
        )
    return kernel_dir, kernel_headers


def build_ebpf(out_dir: Path = OUT) -> list[Path]:
    log("building eBPF objects from vendored C sources")
    clang = find_llvm_tool("clang")
    llc = find_llvm_tool("llc")
    strip = find_llvm_tool("llvm-strip")
    if not clang or not llc:
        raise RuntimeError(
            "clang and llc are required to build eBPF objects "
            "(install clang/llvm or pass --skip-ebpf)"
        )
    kernel_dir, kernel_headers = detect_kernel_paths()
    out_ebpf = out_dir / "ebpf"
    out_ebpf.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    # Put llc/clang directories first so upstream Makefile picks them up.
    extra_path = []
    for tool in (clang, llc, strip):
        if tool:
            d = str(Path(tool).parent)
            if d not in extra_path:
                extra_path.append(d)
    env["PATH"] = os.pathsep.join(extra_path) + os.pathsep + env.get("PATH", "")
    env["CC"] = clang
    env["LLC"] = llc
    with tempfile.TemporaryDirectory(prefix="outwatch-ebpf-") as tmp:
        work = Path(tmp) / "ebpf_prog"
        shutil.copytree(EBPF_SRC, work)
        cmd = [
            "make",
            f"KERNEL_DIR={kernel_dir}",
            f"KERNEL_HEADERS={kernel_headers}",
            f"CC={clang}",
            f"LLC={llc}",
        ]
        log("+ " + " ".join(cmd))
        res = subprocess.run(cmd, cwd=str(work), env=env)
        if res.returncode != 0:
            raise RuntimeError("eBPF build failed")
        objects = []
        for src in sorted(work.glob("*.o")):
            dest = out_ebpf / src.name
            shutil.copy2(src, dest)
            if strip:
                subprocess.run([strip, "-g", str(dest)], check=False)
            os.chmod(dest, 0o644)
            objects.append(dest)
    if not objects:
        raise RuntimeError("no eBPF objects were produced")
    for obj in objects:
        log(f"eBPF object: {obj}")
    return objects


def copy_runtime_libs(out_dir: Path = OUT) -> None:
    src = os.environ.get("NFQ_LIBDIR")
    if not src or not os.path.isdir(src):
        return
    libdir = out_dir / "lib"
    libdir.mkdir(parents=True, exist_ok=True)
    for name in ("libnetfilter_queue.so.1", "libnfnetlink.so.0"):
        for candidate in (Path(src) / name, Path(src) / (name + ".0.2.0")):
            pass
        matches = sorted(Path(src).glob(name + "*"))
        if matches:
            dest = libdir / name
            try:
                if dest.exists() or dest.is_symlink():
                    dest.unlink()
                shutil.copy2(matches[0], dest)
                log(f"runtime lib: {dest}")
            except OSError as exc:
                log(f"warning: could not copy {name}: {exc}")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build vendored OpenSnitch daemon and eBPF objects")
    parser.add_argument("--skip-ebpf", action="store_true", help="only build the Go daemon binary")
    parser.add_argument("--skip-daemon", action="store_true", help="only build eBPF objects")
    parser.add_argument("--out-dir", default=str(OUT), help="output directory (default: build/opensnitchd)")
    args = parser.parse_args(argv)

    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    if not args.skip_daemon:
        go_bin = find_go()
        build_daemon(go_bin, out_dir)
    if not args.skip_ebpf:
        build_ebpf(out_dir)
    copy_runtime_libs(out_dir)
    log(f"done: {out_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
