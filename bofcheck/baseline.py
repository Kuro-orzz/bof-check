"""Baseline of known findings (``.bofcheck-baseline.json``).

Fingerprints ignore line numbers so that unrelated edits do not turn old findings
into "new" ones: they hash the file path, the function, the normalized source line
and the occurrence index of that triple within the file.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from pathlib import Path

from bofcheck.scan import Finding, ScanResult

DEFAULT_BASELINE_PATH = Path(".bofcheck-baseline.json")
BASELINE_VERSION = 1


class BaselineError(Exception):
    """Unreadable or malformed baseline file."""


def _normalize(snippet: str) -> str:
    return re.sub(r"\s+", " ", snippet).strip()


def assign_fingerprints(findings: list[Finding]) -> None:
    seen: dict[tuple[str, str, str], int] = {}
    for f in sorted(findings, key=lambda f: (f.path, f.line, f.column)):
        key = (f.path, f.function, _normalize(f.snippet))
        occurrence = seen.get(key, 0)
        seen[key] = occurrence + 1
        digest = hashlib.sha256("\x1f".join((*key, str(occurrence))).encode("utf-8"))
        f.fingerprint = digest.hexdigest()[:20]


def _baselined(result: ScanResult) -> list[Finding]:
    """Findings worth remembering: active, and able to overflow."""
    return [f for f in result.active if f.verdict.rank >= 1]


def write_baseline(result: ScanResult, path: Path = DEFAULT_BASELINE_PATH) -> int:
    assign_fingerprints(result.findings)
    entries = [
        {"fingerprint": f.fingerprint, "path": f.path, "line": f.line,
         "function": f.function, "verdict": f.verdict.value, "snippet": f.snippet}
        for f in _baselined(result)
    ]
    data = {
        "version": BASELINE_VERSION,
        "tool": "bof-check",
        "generated": datetime.now().isoformat(timespec="seconds"),
        "findings": entries,
    }
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return len(entries)


def load_baseline(path: Path = DEFAULT_BASELINE_PATH) -> set[str]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise BaselineError(f"chưa có baseline {path}: chạy `bofcheck baseline update` "
                            "trước") from exc
    except (OSError, json.JSONDecodeError) as exc:
        raise BaselineError(f"không đọc được baseline {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("version") != BASELINE_VERSION:
        raise BaselineError(f"{path}: không phải baseline bof-check phiên bản {BASELINE_VERSION}")
    return {e["fingerprint"] for e in data.get("findings", []) if "fingerprint" in e}


def apply_baseline(result: ScanResult, path: Path = DEFAULT_BASELINE_PATH) -> int:
    """Mark each finding new/known; returns the number of new findings."""
    known = load_baseline(path)
    assign_fingerprints(result.findings)
    for f in result.findings:
        f.is_new = f.fingerprint not in known
    result.baseline_file = path.as_posix()
    return sum(1 for f in _baselined(result) if f.is_new)
