"""Shared fixtures: the real KB, both scan engines, and a helper to scan a snippet."""

from __future__ import annotations

import textwrap
from collections.abc import Callable
from pathlib import Path

import pytest

from bofcheck.kb import KnowledgeBase, load_kb
from bofcheck.scan import Engine, Finding, clang_available, scan_file

FIXTURES = Path(__file__).parent / "fixtures"

PRELUDE = """\
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <wchar.h>
"""

ScanCode = Callable[..., list[Finding]]


@pytest.fixture(scope="session")
def kb() -> KnowledgeBase:
    return load_kb()


@pytest.fixture(params=["regex", "clang"])
def engine(request: pytest.FixtureRequest) -> Engine:
    """Run a test once per engine; clang runs strictly (a parse error fails the test)."""
    if request.param == "clang" and not clang_available():
        pytest.skip("libclang is not installed")
    return Engine(request.param)


@pytest.fixture
def scan_code(tmp_path: Path, kb: KnowledgeBase) -> ScanCode:
    def run(code: str, engine: Engine = Engine.REGEX, *, prelude: bool = True,
            name: str = "t.c") -> list[Finding]:
        path = tmp_path / name
        path.write_text((PRELUDE if prelude else "") + textwrap.dedent(code), encoding="utf-8")
        return scan_file(path, kb, engine).findings

    return run


def summary(findings: list[Finding], *, include_suppressed: bool = False) -> list[tuple[str, str]]:
    """(function, verdict) pairs in source order."""
    return [(f.function, f.verdict.value) for f in findings
            if include_suppressed or not f.suppressed]
