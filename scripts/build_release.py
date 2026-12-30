#!/usr/bin/env python3
"""Build release artifacts for outwatch.

Outputs into ./dist:
  - outwatch_<version>-<release>_all.deb
  - outwatch-<version>-<release>.noarch.rpm
  - outwatch-<version>-source.tar.gz
  - outwatch-<version>-portable-linux-x86_64.tar.gz
  - outwatch-<version>-py3-none-any.whl (if pip wheel is available)
  - SHA256SUMS
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from outwatch import config as C  # noqa: E402
from outwatch import firewall as fwmod  # noqa: E402
from outwatch import setup as S  # noqa: E402

PKG_NAME = "outwatch"
RELEASE = "1"
PYTHON_VERSIONS = ["39", "310", "311", "312", "313"]
EXCLUDE_NAMES = {
    ".git", "dist", "build", "__pycache__", ".venv", "venv", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", "*.egg-info", "*.pyc", "*.pyo", "*.db",
    "*.db-wal", "*.db-shm", "*.sock",
}


def log(msg: str) -> None:
    print(f"[build-release] {msg}", flush=True)


def run(cmd, **kwargs):
    log("+ " + " ".join(str(c) for c in cmd))
    return subprocess.run(cmd, check=True, **kwargs)


def ignore_build_files(directory, names):
    ignored = []
    for name in names:
        if name in EXCLUDE_NAMES or name.endswith((".pyc", ".pyo", ".egg-info")):
            ignored.append(name)
    return ignored


def copy_package(dst_lib: Path) -> None:
    dst = dst_lib / "outwatch"
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(ROOT / "outwatch", dst, ignore=ignore_build_files)


def default_root_config() -> dict:
    cfg = copy.deepcopy(C.DEFAULT_CONFIG)
    cfg.update(
        {
            "ui_socket": "unix:///tmp/osui.sock",
            "control_socket": "/run/outwatch/control.sock",
            "db_file": "/var/lib/outwatch/outwatch.db",
            "rules_path": "/etc/opensnitchd/rules",
        }
    )
    return cfg


def write_file(path: Path, content: str, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)


def normalize_tree(root: Path, executables=()) -> None:
    executables = {str(Path(p).resolve()) for p in executables}
    for dirpath, _, filenames in os.walk(root):
        os.chmod(dirpath, 0o755)
        for name in filenames:
            path = Path(dirpath) / name
            mode = 0o755 if str(path.resolve()) in executables else 0o644
            os.chmod(path, mode)


def stage_install_tree(stage: Path, bindir: str = "/usr/bin") -> None:
    if stage.exists():
        shutil.rmtree(stage)
    copy_package(stage / "usr" / "lib" / "outwatch")
    launcher = (ROOT / "packaging" / "launcher.py").read_text(encoding="utf-8")
    write_file(stage / bindir.lstrip("/") / "outwatch", launcher, 0o755)
    write_file(stage / bindir.lstrip("/") / "outwatchd", launcher, 0o755)
    # Vendored OpenSnitch-compatible daemon + eBPF objects
    daemon_bin = ROOT / "build" / "opensnitchd" / "opensnitchd"
    if not daemon_bin.is_file():
        raise RuntimeError(f"missing {daemon_bin}; run scripts/build_opensnitchd.py first")
    shutil.copy2(daemon_bin, stage / bindir.lstrip("/") / "opensnitchd")
    ebpf_dir = ROOT / "build" / "opensnitchd" / "ebpf"
    dst_ebpf = stage / "usr" / "lib" / "opensnitchd" / "ebpf"
    dst_ebpf.mkdir(parents=True, exist_ok=True)
    for obj in sorted(ebpf_dir.glob("*.o")):
        shutil.copy2(obj, dst_ebpf / obj.name)
    # Standalone daemon configs/rules
    etcd = stage / "etc" / "opensnitchd"
    daemon_cfg = S.default_daemon_config(
        "unix:///tmp/osui.sock", "deny", "/etc/opensnitchd/rules/"
    )
    daemon_cfg["Server"]["LogFile"] = "/var/log/opensnitchd.log"
    write_file(etcd / "default-config.json", json.dumps(daemon_cfg, indent=4) + "\n")
    write_file(etcd / "system-fw.json", json.dumps(fwmod.default_sysfw(), indent=2) + "\n")
    shutil.copy2(
        ROOT / "third_party" / "opensnitch" / "daemon" / "data" / "network_aliases.json",
        etcd / "network_aliases.json",
    )
    (etcd / "rules").mkdir(parents=True, exist_ok=True)
    for rule_file in sorted((ROOT / "third_party" / "opensnitch" / "daemon" / "data" / "rules").glob("*.json")):
        shutil.copy2(rule_file, etcd / "rules" / rule_file.name)
    (etcd / "tasks").mkdir(parents=True, exist_ok=True)
    shutil.copy2(
        ROOT / "third_party" / "opensnitch" / "daemon" / "data" / "tasks" / "tasks.json",
        etcd / "tasks" / "tasks.json",
    )
    daemon_unit = (ROOT / "packaging" / "opensnitch.service.in").read_text(encoding="utf-8").replace("@BINDIR@", bindir)
    write_file(stage / "usr" / "lib" / "systemd" / "system" / "opensnitch.service", daemon_unit, 0o644)
    write_file(
        stage / "etc" / "outwatch" / "config.json",
        json.dumps(default_root_config(), indent=2, sort_keys=True) + "\n",
        0o644,
    )
    unit_tpl = (ROOT / "packaging" / "outwatchd.service.in").read_text(encoding="utf-8")
    unit = unit_tpl.replace("@BINDIR@", bindir)
    write_file(stage / "usr" / "lib" / "systemd" / "system" / "outwatchd.service", unit, 0o644)
    dropin = (ROOT / "packaging" / "opensnitch-safety.conf").read_text(encoding="utf-8")
    for unit_name in ("opensnitch.service", "opensnitchd.service"):
        write_file(
            stage / "etc" / "systemd" / "system" / f"{unit_name}.d" / "10-outwatch-safety.conf",
            dropin,
            0o644,
        )
    tmpfiles = stage / "usr" / "lib" / "tmpfiles.d" / "outwatch.conf"
    tmpfiles.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(ROOT / "packaging" / "outwatch.tmpfiles.conf", tmpfiles)
    os.chmod(tmpfiles, 0o644)
    docdir = stage / "usr" / "share" / "doc" / "outwatch"
    docdir.mkdir(parents=True, exist_ok=True)
    for doc in ("README.md", "REFERENCE.md", "LICENSE"):
        shutil.copy2(ROOT / doc, docdir / doc)
    normalize_tree(
        stage,
        executables=[
            stage / bindir.lstrip("/") / "outwatch",
            stage / bindir.lstrip("/") / "outwatchd",
            stage / bindir.lstrip("/") / "opensnitchd",
        ],
    )


def build_deb(dist: Path, build: Path, version: str) -> Path:
    log("building .deb")
    stage = build / "stage-deb"
    stage_install_tree(stage)
    # Debian convention: units in /lib/systemd/system
    for unit_name in ("outwatchd.service", "opensnitch.service"):
        src_unit = stage / "usr" / "lib" / "systemd" / "system" / unit_name
        dst_unit = stage / "lib" / "systemd" / "system" / unit_name
        dst_unit.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src_unit), str(dst_unit))
    try:
        shutil.rmtree(stage / "usr" / "lib" / "systemd")
    except FileNotFoundError:
        pass

    debian = stage / "DEBIAN"
    debian.mkdir(parents=True, exist_ok=True)
    installed_size = 0
    for dirpath, _, filenames in os.walk(stage):
        if "DEBIAN" in Path(dirpath).parts:
            continue
        for name in filenames:
            try:
                installed_size += os.path.getsize(os.path.join(dirpath, name))
            except OSError:
                pass
    control = f"""Package: {PKG_NAME}
Version: {version}-{RELEASE}
Section: admin
Priority: optional
Architecture: amd64
Maintainer: outwatch maintainers <outwatch@localhost>
Installed-Size: {max(1, installed_size // 1024)}
Depends: python3 (>= 3.9), python3-grpcio, python3-protobuf, libnetfilter-queue1, libnfnetlink0, libc6
Provides: opensnitch
Conflicts: opensnitch
Replaces: opensnitch
Homepage: https://github.com/suinswofi/outwatch
Description: Headless console UI and standalone OpenSnitch-compatible firewall daemon
 outwatch is a console-based replacement for the OpenSnitch GUI (opensnitch-ui)
 designed for headless Linux servers managed over SSH. It bundles a build of the
 OpenSnitch-compatible interception daemon and eBPF objects, denies unknown
 connections by default, queues them for review, and provides interactive menus
 and CLI commands for rules, nodes, statistics, firewall rules, alerts and
 preferences.
"""
    write_file(debian / "control", control)
    write_file(
        debian / "conffiles",
        "/etc/outwatch/config.json\n"
        "/etc/systemd/system/opensnitch.service.d/10-outwatch-safety.conf\n"
        "/etc/systemd/system/opensnitchd.service.d/10-outwatch-safety.conf\n"
        "/etc/opensnitchd/default-config.json\n"
        "/etc/opensnitchd/system-fw.json\n"
        "/etc/opensnitchd/network_aliases.json\n"
        "/etc/opensnitchd/rules/000-allow-localhost.json\n"
        "/etc/opensnitchd/rules/000-allow-localhost6.json\n"
        "/etc/opensnitchd/tasks/tasks.json\n",
    )
    write_file(
        debian / "postinst",
        "#!/bin/sh\nset -e\n"
        "if [ -f /etc/opensnitchd/default-config.json ] && [ -x /usr/bin/outwatch ]; then\n"
        "    /usr/bin/outwatch setup --quiet --if-exists --no-dropin >/dev/null 2>&1 || true\n"
        "fi\n"
        "if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi\n"
        "exit 0\n",
        0o755,
    )
    write_file(
        debian / "prerm",
        '#!/bin/sh\nset -e\nif [ "$1" = "remove" ] && [ -d /run/systemd/system ]; then systemctl stop outwatchd.service opensnitch.service >/dev/null 2>&1 || true; fi\nexit 0\n',
        0o755,
    )
    write_file(
        debian / "postrm",
        "#!/bin/sh\nset -e\nif [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || true; fi\nexit 0\n",
        0o755,
    )
    out = dist / f"{PKG_NAME}_{version}-{RELEASE}_amd64.deb"
    run(["dpkg-deb", "--build", "--root-owner-group", str(stage), str(out)])
    return out


def build_rpm(dist: Path, build: Path, version: str) -> Path:
    log("building .rpm")
    rpmbuild = shutil.which("rpmbuild")
    if not rpmbuild:
        raise RuntimeError("rpmbuild not found in PATH (install rpm-build / rpm package)")
    stage = build / "stage-rpm"
    stage_install_tree(stage)
    top = build / "rpmbuild"
    for sub in ("BUILD", "BUILDROOT", "RPMS", "SOURCES", "SPECS", "SRPMS"):
        (top / sub).mkdir(parents=True, exist_ok=True)
    files_tar = top / "SOURCES" / f"outwatch-files-{version}.tar.gz"
    with tarfile.open(files_tar, "w:gz") as tf:
        tf.add(stage, arcname=f"outwatch-files-{version}")

    spec = f"""%global debug_package %{{nil}}
%global _build_id_links none
%define __os_install_post %{{nil}}
%define _binary_payload w2.xzdio

Name:           {PKG_NAME}
Version:        {version}
Release:        {RELEASE}
Summary:        Headless console UI and standalone OpenSnitch-compatible firewall daemon
License:        GPL-3.0-or-later
URL:            https://github.com/suinswofi/outwatch
Source0:        outwatch-files-{version}.tar.gz
BuildArch:      x86_64
Provides:       opensnitch
Conflicts:      opensnitch

Requires: python3 >= 3.9
Requires: python3-grpcio
Requires: python3-protobuf

%description
outwatch is a console-based replacement for the OpenSnitch GUI (opensnitch-ui)
designed for headless Linux servers managed over SSH. It bundles a build of the
OpenSnitch-compatible interception daemon and eBPF objects, denies unknown
connections by default, queues them for review, and provides interactive menus
and CLI commands for rules, nodes, statistics, firewall rules, alerts and
preferences.

%prep
%setup -q -n outwatch-files-{version}

%install
mkdir -p %{{buildroot}}
cp -a . %{{buildroot}}/

%files
/usr/bin/outwatch
/usr/bin/outwatchd
/usr/bin/opensnitchd
/usr/lib/outwatch
/usr/lib/opensnitchd/ebpf
/usr/lib/systemd/system/outwatchd.service
/usr/lib/systemd/system/opensnitch.service
/usr/lib/tmpfiles.d/outwatch.conf
%config(noreplace) /etc/outwatch/config.json
%config(noreplace) /etc/opensnitchd/default-config.json
%config(noreplace) /etc/opensnitchd/system-fw.json
%config(noreplace) /etc/opensnitchd/network_aliases.json
%config(noreplace) /etc/opensnitchd/rules/000-allow-localhost.json
%config(noreplace) /etc/opensnitchd/rules/000-allow-localhost6.json
%config(noreplace) /etc/opensnitchd/tasks/tasks.json
%config(noreplace) /etc/systemd/system/opensnitch.service.d/10-outwatch-safety.conf
%config(noreplace) /etc/systemd/system/opensnitchd.service.d/10-outwatch-safety.conf
/usr/share/doc/outwatch/README.md
/usr/share/doc/outwatch/REFERENCE.md
/usr/share/doc/outwatch/LICENSE

%post
if [ -f /etc/opensnitchd/default-config.json ] && [ -x /usr/bin/outwatch ]; then
    /usr/bin/outwatch setup --quiet --if-exists --no-dropin >/dev/null 2>&1 || :
fi
if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || :; fi

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then systemctl stop outwatchd.service opensnitch.service >/dev/null 2>&1 || :; fi

%postun
if [ -d /run/systemd/system ]; then systemctl daemon-reload >/dev/null 2>&1 || :; fi

%changelog
* Tue Dec 29 2026 outwatch maintainers <outwatch@localhost> - {version}-{RELEASE}
- Initial release
"""
    spec_path = top / "SPECS" / f"{PKG_NAME}.spec"
    write_file(spec_path, spec)
    env = os.environ.copy()
    run([rpmbuild, "-bb", "--define", f"_topdir {top}", str(spec_path)], env=env)
    rpms = sorted((top / "RPMS").glob("*/*.rpm"))
    if not rpms:
        raise RuntimeError("rpmbuild did not produce an rpm")
    out = dist / f"{PKG_NAME}-{version}-{RELEASE}.x86_64.rpm"
    shutil.copy2(rpms[0], out)
    return out


def build_source(dist: Path, version: str) -> Path:
    log("building source tarball")
    out = dist / f"{PKG_NAME}-{version}-source.tar.gz"
    prefix = f"{PKG_NAME}-{version}"
    with tarfile.open(out, "w:gz") as tf:
        for dirpath, dirnames, filenames in os.walk(ROOT):
            rel_dir = Path(dirpath).relative_to(ROOT)
            dirnames[:] = sorted(
                d for d in dirnames
                if d not in EXCLUDE_NAMES and not d.endswith(".egg-info")
            )
            for name in sorted(filenames):
                if name in EXCLUDE_NAMES or name.endswith((".pyc", ".pyo", ".db", ".sock")):
                    continue
                full = Path(dirpath) / name
                rel = full.relative_to(ROOT)
                tf.add(full, arcname=str(Path(prefix) / rel))
    return out


def download_wheels(wheels_dir: Path, python_versions) -> None:
    wheels_dir.mkdir(parents=True, exist_ok=True)
    for pyver in python_versions:
        log(f"downloading portable wheels for cp{pyver}")
        cmd = [
            sys.executable, "-m", "pip", "download", "--quiet",
            "--only-binary=:all:", "--dest", str(wheels_dir),
            "--platform", "manylinux2014_x86_64",
            "--implementation", "cp", "--python-version", str(pyver),
            "--abi", f"cp{pyver}", "--no-deps",
            "grpcio", "protobuf", "typing-extensions",
        ]
        try:
            run(cmd)
        except subprocess.CalledProcessError as exc:
            log(f"warning: wheel download failed for cp{pyver}: {exc}")


def build_portable(dist: Path, build: Path, version: str) -> Path:
    log("building portable tarball")
    root = build / "portable" / f"{PKG_NAME}-{version}-portable"
    if root.exists():
        shutil.rmtree(root)
    copy_package(root / "lib")
    launcher = (ROOT / "packaging" / "portable-launcher.py").read_text(encoding="utf-8")
    launcher = re.sub(r'VERSION = "[^"]*"', f'VERSION = "{version}"', launcher, count=1)
    write_file(root / "outwatch", launcher, 0o755)
    write_file(root / "outwatchd", launcher, 0o755)
    for doc in ("README.md", "REFERENCE.md", "LICENSE"):
        shutil.copy2(ROOT / doc, root / doc)
    # Standalone vendored daemon + eBPF objects + relative-path config
    daemon_bin = ROOT / "build" / "opensnitchd" / "opensnitchd"
    libexec = root / "libexec"
    libexec.mkdir(parents=True, exist_ok=True)
    shutil.copy2(daemon_bin, libexec / "opensnitchd")
    # Wrapper so the portable daemon finds bundled runtime libs if present.
    wrapper = (
        "#!/bin/sh\n"
        'DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\n'
        'export LD_LIBRARY_PATH="$DIR/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"\n'
        'exec "$DIR/libexec/opensnitchd" "$@"\n'
    )
    write_file(root / "opensnitchd", wrapper, 0o755)
    runtime_lib_src = ROOT / "build" / "opensnitchd" / "lib"
    if runtime_lib_src.is_dir():
        (root / "lib").mkdir(parents=True, exist_ok=True)
        for lib in sorted(runtime_lib_src.iterdir()):
            if lib.is_file():
                shutil.copy2(lib, root / "lib" / lib.name)
    shutil.copytree(ROOT / "build" / "opensnitchd" / "ebpf", root / "ebpf")
    pconf = root / "opensnitchd-config"
    pconf.mkdir(parents=True, exist_ok=True)
    daemon_cfg = S.default_daemon_config(
        "unix:///tmp/osui.sock", "deny", "./opensnitchd-config/rules/"
    )
    daemon_cfg["Server"]["LogFile"] = "/var/log/opensnitchd.log"
    daemon_cfg["FwOptions"]["ConfigPath"] = "./opensnitchd-config/system-fw.json"
    daemon_cfg["Ebpf"]["ModulesPath"] = "./ebpf"
    write_file(pconf / "default-config.json", json.dumps(daemon_cfg, indent=4) + "\n")
    write_file(pconf / "system-fw.json", json.dumps(fwmod.default_sysfw(), indent=2) + "\n")
    shutil.copy2(
        ROOT / "third_party" / "opensnitch" / "daemon" / "data" / "network_aliases.json",
        pconf / "network_aliases.json",
    )
    (pconf / "rules").mkdir(parents=True, exist_ok=True)
    for rule_file in sorted((ROOT / "third_party" / "opensnitch" / "daemon" / "data" / "rules").glob("*.json")):
        shutil.copy2(rule_file, pconf / "rules" / rule_file.name)
    (pconf / "tasks").mkdir(parents=True, exist_ok=True)
    shutil.copy2(
        ROOT / "third_party" / "opensnitch" / "daemon" / "data" / "tasks" / "tasks.json",
        pconf / "tasks" / "tasks.json",
    )
    download_wheels(root / "wheels", PYTHON_VERSIONS)
    normalize_tree(
        root,
        executables=[root / "outwatch", root / "outwatchd", root / "opensnitchd", libexec / "opensnitchd"],
    )
    out = dist / f"{PKG_NAME}-{version}-portable-linux-x86_64.tar.gz"
    with tarfile.open(out, "w:gz") as tf:
        tf.add(root, arcname=f"{PKG_NAME}-{version}-portable")
    return out


def build_python_wheel(dist: Path) -> Path | None:
    log("building Python wheel")
    try:
        run(
            [
                sys.executable, "-m", "pip", "wheel", "--quiet", "--no-deps",
                "--no-build-isolation", "-w", str(dist), str(ROOT),
            ]
        )
    except subprocess.CalledProcessError as exc:
        log(f"warning: Python wheel build failed: {exc}")
        return None
    wheels = sorted(dist.glob(f"{PKG_NAME}-*.whl"))
    return wheels[-1] if wheels else None


def write_checksums(dist: Path) -> Path:
    lines = []
    for path in sorted(dist.iterdir()):
        if path.name == "SHA256SUMS" or not path.is_file():
            continue
        h = hashlib.sha256()
        with open(path, "rb") as fd:
            for chunk in iter(lambda: fd.read(1024 * 1024), b""):
                h.update(chunk)
        lines.append(f"{h.hexdigest()}  {path.name}")
    out = dist / "SHA256SUMS"
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build outwatch release artifacts")
    parser.add_argument("--dist-dir", default=str(ROOT / "dist"))
    parser.add_argument("--skip-deb", action="store_true")
    parser.add_argument("--skip-rpm", action="store_true")
    parser.add_argument("--skip-source", action="store_true")
    parser.add_argument("--skip-portable", action="store_true")
    parser.add_argument("--skip-wheel", action="store_true")
    parser.add_argument("--skip-daemon-build", action="store_true", help="use existing build/opensnitchd output")
    args = parser.parse_args(argv)

    version = C.VERSION
    dist = Path(args.dist_dir).resolve()
    build = ROOT / "build" / "release"
    dist.mkdir(parents=True, exist_ok=True)
    if build.exists():
        shutil.rmtree(build)
    build.mkdir(parents=True, exist_ok=True)

    if not args.skip_daemon_build:
        log("building vendored opensnitchd + eBPF objects")
        run([sys.executable, str(ROOT / "scripts" / "build_opensnitchd.py")])

    artifacts = []
    if not args.skip_deb:
        artifacts.append(build_deb(dist, build, version))
    if not args.skip_rpm:
        artifacts.append(build_rpm(dist, build, version))
    if not args.skip_source:
        artifacts.append(build_source(dist, version))
    if not args.skip_portable:
        artifacts.append(build_portable(dist, build, version))
    if not args.skip_wheel:
        wheel = build_python_wheel(dist)
        if wheel:
            artifacts.append(wheel)
    write_checksums(dist)
    log(f"version: {version}")
    for path in artifacts:
        log(f"artifact: {path} ({path.stat().st_size} bytes)")
    log(f"checksums: {dist / 'SHA256SUMS'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
