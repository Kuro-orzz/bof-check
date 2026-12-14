"""Optional cross-check with flawfinder (``--with-flawfinder``).

bof-check does not compete with flawfinder: it runs it on the same files, marks the
findings both tools agree on, and lists what only flawfinder reported.
"""

from __future__ import annotations

import csv
import io
import os
import shutil
import subprocess
import sys
from pathlib import Path

from bofcheck.scan import ScanResult, display_path


class FlawfinderError(Exception):
    """flawfinder is missing or failed."""


def _command() -> list[str]:
    exe = shutil.which("flawfinder")
    if exe:
        return [exe]
    probe = subprocess.run([sys.executable, "-m", "flawfinder", "--version"],
                           capture_output=True, text=True)
    if probe.returncode == 0:
        return [sys.executable, "-m", "flawfinder"]
    raise FlawfinderError("không tìm thấy flawfinder (pip install flawfinder)")


def run_flawfinder(files: list[Path]) -> list[dict[str, str]]:
    cmd = _command() + ["--csv", "--minlevel=0", "--quiet", *map(str, files)]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", env={**os.environ, "PYTHONIOENCODING": "utf-8"})
    if proc.returncode not in (0, 1):
        raise FlawfinderError(f"flawfinder lỗi (exit {proc.returncode}): {proc.stderr.strip()}")
    return list(csv.DictReader(io.StringIO(proc.stdout)))


def merge_flawfinder(result: ScanResult, files: list[Path]) -> None:
    """Annotate ``result`` in place with what flawfinder saw."""
    try:
        rows = run_flawfinder(files)
    except FlawfinderError as exc:
        result.flawfinder_note = str(exc)
        return
    hits = {(display_path(Path(r["File"])), int(r["Line"]), r["Name"]): r for r in rows}
    matched: set[tuple[str, int, str]] = set()
    for f in result.findings:
        key = (f.path, f.line, f.function)
        f.flawfinder = key in hits
        if f.flawfinder:
            matched.add(key)
    result.flawfinder_only = [
        {"path": k[0], "line": str(k[1]), "function": k[2], "level": r.get("Level", ""),
         "category": r.get("Category", ""), "warning": r.get("Warning", ""),
         "cwe": r.get("CWEs", "")}
        for k, r in sorted(hits.items()) if k not in matched
    ]
