"""Load and validate the bof-check knowledge base (``functions.yaml``).

The knowledge base (KB) is the single source of truth for verdicts: whether a C
library function can cause a buffer overflow does not depend on the compiler
version, so the scanner only looks entries up here.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from functools import cached_property
from pathlib import Path
from typing import Any

import yaml

DEFAULT_KB_PATH = Path(__file__).resolve().parent.parent / "functions.yaml"

DEFAULT_CATEGORIES: tuple[str, ...] = (
    "input",
    "copy",
    "concat",
    "format-to-buffer",
    "memory",
    "path",
)
ACCESS_VALUES: tuple[str, ...] = ("write", "read", "none")
ARG_KEYS: tuple[str, ...] = ("dest", "size", "format")

_REQUIRED_KEYS = (
    "name",
    "overflow_possible",
    "access",
    "category",
    "condition",
    "reason",
    "safe_alternative",
    "availability",
    "cwe",
    "sources",
)
_OPTIONAL_KEYS = ("args", "needs_manual_review")
_AVAILABILITY_KEYS = ("always", "standard", "removed_in", "note")


class Verdict(StrEnum):
    """Whether a call to the function can overflow its destination buffer."""

    TRUE = "true"
    MAYBE = "maybe"
    FALSE = "false"

    @classmethod
    def from_yaml(cls, value: Any) -> Verdict:
        # YAML parses `true`/`false` as booleans and `maybe` as a string.
        if value is True:
            return cls.TRUE
        if value is False:
            return cls.FALSE
        if value == "maybe":
            return cls.MAYBE
        raise ValueError(f"overflow_possible must be true, maybe or false, got {value!r}")

    @property
    def rank(self) -> int:
        """Severity rank used for sorting (higher is worse)."""
        return {Verdict.TRUE: 2, Verdict.MAYBE: 1, Verdict.FALSE: 0}[self]


class KBError(Exception):
    """Raised when ``functions.yaml`` violates the schema."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        details = "\n".join(f"  - {e}" for e in errors)
        super().__init__(f"invalid knowledge base ({len(errors)} error(s)):\n{details}")


@dataclass(frozen=True)
class Availability:
    """Informational availability notes; never affects the verdict."""

    always: bool
    standard: str | None = None
    removed_in: str | None = None
    note: str | None = None


ArgIndex = int | tuple[int, ...]


@dataclass(frozen=True)
class FunctionEntry:
    """One function in the knowledge base."""

    name: str
    verdict: Verdict
    access: str
    category: str
    condition: str | None
    reason: str
    safe_alternative: tuple[str, ...]
    availability: Availability
    cwe: tuple[int, ...]
    sources: tuple[str, ...]
    args: dict[str, ArgIndex] = field(default_factory=dict)
    needs_manual_review: bool = False


@dataclass(frozen=True)
class KnowledgeBase:
    """Validated knowledge base."""

    version: int
    generated: str | None
    categories: tuple[str, ...]
    general_sources: tuple[str, ...]
    functions: tuple[FunctionEntry, ...]

    def get(self, name: str) -> FunctionEntry | None:
        return self._index.get(name)

    @property
    def names(self) -> frozenset[str]:
        return frozenset(self._index)

    @cached_property
    def _index(self) -> dict[str, FunctionEntry]:
        return {f.name: f for f in self.functions}

    def by_verdict(self, verdict: Verdict) -> list[FunctionEntry]:
        return [f for f in self.functions if f.verdict is verdict]

    def all_sources(self) -> list[str]:
        """Every cited URL, de-duplicated, in first-seen order."""
        seen: dict[str, None] = {}
        for url in self.general_sources:
            seen.setdefault(url, None)
        for entry in self.functions:
            for url in entry.sources:
                seen.setdefault(url, None)
        return list(seen)


# --------------------------------------------------------------------------- parsing


def _is_url(value: Any) -> bool:
    return isinstance(value, str) and value.startswith(("https://", "http://"))


def _is_index(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _parse_args(name: str, raw: Any, errors: list[str]) -> dict[str, ArgIndex]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        errors.append(f"{name}: args must be a mapping")
        return {}
    parsed: dict[str, ArgIndex] = {}
    for key, value in raw.items():
        if key not in ARG_KEYS:
            errors.append(f"{name}: unknown args key {key!r} (allowed: {', '.join(ARG_KEYS)})")
        elif _is_index(value):
            parsed[key] = value
        elif key == "size" and isinstance(value, list) and value and all(map(_is_index, value)):
            parsed[key] = tuple(value)
        else:
            errors.append(f"{name}: args.{key} must be a non-negative int"
                          + (" or a list of them" if key == "size" else ""))
    return parsed


def _parse_availability(name: str, raw: Any, errors: list[str]) -> Availability:
    if not isinstance(raw, dict) or not isinstance(raw.get("always"), bool):
        errors.append(f"{name}: availability must be a mapping with a boolean 'always'")
        return Availability(always=False)
    for key in raw:
        if key not in _AVAILABILITY_KEYS:
            errors.append(f"{name}: unknown availability key {key!r}")
    for key in ("standard", "removed_in", "note"):
        if raw.get(key) is not None and not isinstance(raw[key], str):
            errors.append(f"{name}: availability.{key} must be a string")
    return Availability(
        always=raw["always"],
        standard=raw.get("standard"),
        removed_in=raw.get("removed_in"),
        note=raw.get("note"),
    )


def _str_list(name: str, key: str, raw: Any, errors: list[str]) -> tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(x, str) and x.strip() for x in raw):
        errors.append(f"{name}: {key} must be a list of non-empty strings")
        return ()
    return tuple(raw)


def _parse_entry(
    raw: Any, position: int, categories: tuple[str, ...], errors: list[str]
) -> FunctionEntry | None:
    if not isinstance(raw, dict):
        errors.append(f"functions[{position}]: entry must be a mapping")
        return None
    name = raw.get("name")
    if not isinstance(name, str) or not name.isidentifier():
        errors.append(f"functions[{position}]: 'name' must be a C identifier, got {name!r}")
        return None

    missing = [k for k in _REQUIRED_KEYS if k not in raw]
    if missing:
        errors.append(f"{name}: missing key(s): {', '.join(missing)}")
        return None
    unknown = [k for k in raw if k not in _REQUIRED_KEYS + _OPTIONAL_KEYS]
    if unknown:
        errors.append(f"{name}: unknown key(s): {', '.join(unknown)}")

    start = len(errors)
    try:
        verdict = Verdict.from_yaml(raw["overflow_possible"])
    except ValueError as exc:
        errors.append(f"{name}: {exc}")
        verdict = Verdict.MAYBE

    access = raw["access"]
    if access not in ACCESS_VALUES:
        errors.append(f"{name}: access must be one of {', '.join(ACCESS_VALUES)}")
    category = raw["category"]
    if category not in categories:
        errors.append(f"{name}: unknown category {category!r}")

    condition = raw["condition"]
    if condition is not None and (not isinstance(condition, str) or not condition.strip()):
        errors.append(f"{name}: condition must be null or a non-empty string")
        condition = None
    if verdict is Verdict.MAYBE and not condition:
        errors.append(f"{name}: overflow_possible 'maybe' requires a condition")

    reason = raw["reason"]
    if not isinstance(reason, str) or not reason.strip():
        errors.append(f"{name}: reason must be a non-empty string")

    # A function that can overflow must write and must offer a safer path;
    # a control-group function must not write.
    if verdict is not Verdict.FALSE and access != "write":
        errors.append(f"{name}: overflow_possible {verdict.value} requires access 'write'")
    if verdict is Verdict.FALSE and access == "write":
        errors.append(f"{name}: overflow_possible false is inconsistent with access 'write'")

    alternatives = raw["safe_alternative"]
    if alternatives == []:
        safe_alternative: tuple[str, ...] = ()
    else:
        safe_alternative = _str_list(name, "safe_alternative", alternatives, errors)
    if verdict is not Verdict.FALSE and not safe_alternative:
        errors.append(f"{name}: functions that can overflow need at least one safe_alternative")

    cwe = raw["cwe"]
    if not isinstance(cwe, list) or not cwe or not all(_is_index(c) and c > 0 for c in cwe):
        errors.append(f"{name}: cwe must be a non-empty list of positive ints")
        cwe = []

    sources = raw["sources"]
    if not isinstance(sources, list) or not sources:
        errors.append(f"{name}: sources must be a non-empty list of URLs")
        sources = []
    else:
        for url in sources:
            if not _is_url(url):
                errors.append(f"{name}: source is not an http(s) URL: {url!r}")

    review = raw.get("needs_manual_review", False)
    if not isinstance(review, bool):
        errors.append(f"{name}: needs_manual_review must be a boolean")
        review = False

    availability = _parse_availability(name, raw["availability"], errors)
    args = _parse_args(name, raw.get("args"), errors)

    if len(errors) > start:
        return None
    return FunctionEntry(
        name=name,
        verdict=verdict,
        access=access,
        category=category,
        condition=condition,
        reason=reason,
        safe_alternative=safe_alternative,
        availability=availability,
        cwe=tuple(cwe),
        sources=tuple(sources),
        args=args,
        needs_manual_review=review,
    )


def parse_kb(data: Any) -> KnowledgeBase:
    """Validate already-parsed YAML data and build a :class:`KnowledgeBase`."""
    errors: list[str] = []
    if not isinstance(data, dict) or "functions" not in data:
        raise KBError(["top level must be a mapping with a 'functions' list"])

    meta = data.get("meta") or {}
    if not isinstance(meta, dict):
        errors.append("meta must be a mapping")
        meta = {}
    categories = tuple(meta.get("categories") or DEFAULT_CATEGORIES)
    general_sources = meta.get("general_sources") or []
    if not isinstance(general_sources, list):
        errors.append("meta.general_sources must be a list")
        general_sources = []
    for url in general_sources:
        if not _is_url(url):
            errors.append(f"meta.general_sources: not an http(s) URL: {url!r}")

    raw_functions = data["functions"]
    if not isinstance(raw_functions, list) or not raw_functions:
        raise KBError(errors + ["'functions' must be a non-empty list"])

    entries: list[FunctionEntry] = []
    seen: set[str] = set()
    for position, raw in enumerate(raw_functions):
        entry = _parse_entry(raw, position, categories, errors)
        if entry is None:
            continue
        if entry.name in seen:
            errors.append(f"{entry.name}: duplicate entry")
            continue
        seen.add(entry.name)
        entries.append(entry)

    if errors:
        raise KBError(errors)
    return KnowledgeBase(
        version=int(meta.get("version", 1)),
        generated=str(meta["generated"]) if meta.get("generated") else None,
        categories=categories,
        general_sources=tuple(general_sources),
        functions=tuple(entries),
    )


def load_kb(path: Path | str = DEFAULT_KB_PATH) -> KnowledgeBase:
    """Read and validate a knowledge-base file."""
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise KBError([f"cannot read {path}: {exc}"]) from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise KBError([f"{path}: YAML syntax error: {exc}"]) from exc
    return parse_kb(data)
