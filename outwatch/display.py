"""Console rendering helpers (no external dependencies)."""

from __future__ import annotations

import json
import os
import pwd
import shutil
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence

ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
    "white": "\033[37m",
    "grey": "\033[90m",
}

_COLOR_ENABLED = sys.stdout.isatty() or bool(os.environ.get("FORCE_COLOR"))


def set_color(enabled: bool) -> None:
    global _COLOR_ENABLED
    _COLOR_ENABLED = bool(enabled) and (sys.stdout.isatty() or os.environ.get("FORCE_COLOR"))


def colorize(text: Any, color: str, bold: bool = False) -> str:
    text = "" if text is None else str(text)
    if not _COLOR_ENABLED or color not in ANSI:
        return text
    prefix = ANSI["bold"] if bold else ""
    return f"{prefix}{ANSI[color]}{text}{ANSI['reset']}"


def action_color(value: Any) -> str:
    v = str(value or "").lower()
    if v in ("allow", "accept", "true", "online", "approved", "running", "enabled", "ok"):
        return "green"
    if v in ("deny", "drop", "false", "blocked", "dropped", "disabled"):
        return "red"
    if v in ("reject", "pending", "warning"):
        return "magenta" if v == "reject" else "yellow"
    if v in ("dismissed", "offline"):
        return "grey"
    return "white"


def color_value(value: Any, color: Optional[str] = None) -> str:
    text = "" if value is None else str(value)
    return colorize(text, color or action_color(text))


def _cell_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list, tuple)):
        return json.dumps(value, default=str)
    text = str(value)
    return text.replace("\n", " ").replace("\r", " ")


def terminal_width() -> int:
    return shutil.get_terminal_size((140, 40)).columns


def truncate(text: str, width: int) -> str:
    if width <= 0:
        return text
    if len(text) <= width:
        return text
    if width <= 3:
        return text[:width]
    return text[: width - 3] + "..."


def print_table(
    headers: Sequence[str],
    rows: Iterable[Sequence[Any]],
    max_widths: Optional[Dict[int, int]] = None,
    colors: Optional[Dict[int, Any]] = None,
    empty_message: str = "(no rows)",
) -> None:
    rows = [[_cell_text(c) for c in row] for row in rows]
    if not rows:
        print(empty_message)
        return
    ncols = len(headers)
    widths = [len(str(h)) for h in headers]
    for row in rows:
        for idx in range(ncols):
            val = row[idx] if idx < len(row) else ""
            widths[idx] = max(widths[idx], min(len(val), 80))
    if max_widths:
        for idx, width in max_widths.items():
            if idx < ncols:
                widths[idx] = min(widths[idx], width)
    # fit to terminal width
    total = sum(widths) + 2 * (ncols - 1)
    tw = terminal_width()
    if total > tw and ncols > 1:
        excess = total - tw
        while excess > 0:
            largest = max(range(ncols), key=lambda i: widths[i])
            if widths[largest] <= 4:
                break
            widths[largest] -= 1
            excess -= 1
    header_line = "  ".join(
        colorize(str(h).ljust(widths[i]), "bold") for i, h in enumerate(headers)
    )
    print(header_line)
    print("  ".join("-" * widths[i] for i in range(ncols)))
    for row in rows:
        cells = []
        for idx in range(ncols):
            val = row[idx] if idx < len(row) else ""
            val = truncate(val, widths[idx])
            val = val.ljust(widths[idx])
            col = None
            if colors and idx in colors:
                spec = colors[idx]
                if callable(spec):
                    col = spec(row[idx] if idx < len(row) else "")
                elif isinstance(spec, dict):
                    col = spec.get(str(row[idx] if idx < len(row) else "").lower())
                else:
                    col = spec
            if col:
                val = colorize(val, col)
            cells.append(val)
        print("  ".join(cells))


def print_kv(data: Dict[str, Any], indent: int = 0) -> None:
    pad = " " * indent
    for key, value in data.items():
        if isinstance(value, dict):
            print(f"{pad}{colorize(str(key) + ':', 'bold')}")
            print_kv(value, indent + 2)
        elif isinstance(value, (list, tuple)):
            if not value:
                print(f"{pad}{colorize(str(key) + ':', 'bold')} []")
            else:
                print(f"{pad}{colorize(str(key) + ':', 'bold')}")
                for item in value:
                    if isinstance(item, dict):
                        print(f"{pad}  -")
                        print_kv(item, indent + 4)
                    else:
                        print(f"{pad}  - {item}")
        else:
            print(f"{pad}{colorize(str(key) + ':', 'bold')} {value}")


def print_json(data: Any) -> None:
    print(json.dumps(data, indent=2, default=str, sort_keys=True))


def uid_to_user(uid: Any) -> str:
    try:
        pw = pwd.getpwuid(int(uid))
        return f"{pw.pw_name} ({uid})"
    except Exception:
        return str(uid)


def format_uptime(seconds: Any) -> str:
    try:
        seconds = int(seconds)
    except Exception:
        return str(seconds)
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days:
        return f"{days}d {hours}h {minutes}m"
    if hours:
        return f"{hours}h {minutes}m"
    if minutes:
        return f"{minutes}m {secs}s"
    return f"{secs}s"


def format_bytes(value: Any) -> str:
    try:
        value = float(value)
    except Exception:
        return str(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return str(value)


def print_header(title: str) -> None:
    print()
    print(colorize(f"=== {title} ===", "cyan", bold=True))


def warn(message: str) -> None:
    print(colorize(f"WARNING: {message}", "yellow"))


def error(message: str) -> None:
    print(colorize(f"ERROR: {message}", "red"))


def success(message: str) -> None:
    print(colorize(message, "green"))
