"""Step 4 (optional): is each function still usable with a given compiler + libc?

For every (function, toolchain) pair two tiny programs are built:

1. ``-std=c11 -c`` with ``-Werror=implicit-function-declaration``: is the function
   *declared* by the headers, and does using it emit a *deprecated* warning?
2. a link test (``-std=gnu11 -fno-builtin``, implicit declarations allowed): does the
   C library still export the symbol, and does the linker warn about it?

This answers availability only; it never changes the BOF verdict of the KB.
Toolchains run either in Docker images (``gcc:13``, ``silkeh/clang:18``...) or as
local compilers. No hardening flags are used.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Protocol

from bofcheck.kb import KnowledgeBase

DEFAULT_IMAGES = (
    "gcc:9", "gcc:11", "gcc:13", "gcc:14",
    "silkeh/clang:14", "silkeh/clang:17", "silkeh/clang:18",
)
DEFAULT_REPORT_PATH = Path("reports") / "availability.md"

# Safe alternatives whose availability is the interesting part (strlcpy, Annex K...).
ALTERNATIVES = ("strlcpy", "strlcat", "wcslcpy", "snprintf", "getline",
                "strcpy_s", "gets_s", "memcpy_s")


@dataclass(frozen=True)
class Probe:
    headers: tuple[str, ...]
    call: str
    annex_k: bool = False


_S, _W = ("stdio.h",), ("wchar.h",)
PROBES: dict[str, Probe] = {
    "gets": Probe(_S, "gets(buf)"),
    "scanf": Probe(_S, 'scanf("%63s", buf)'),
    "fscanf": Probe(_S, 'fscanf(fp, "%63s", buf)'),
    "sscanf": Probe(_S, 'sscanf(src, "%63s", buf)'),
    "vscanf": Probe(_S, 'vscanf("%s", ap)'),
    "vfscanf": Probe(_S, 'vfscanf(fp, "%s", ap)'),
    "vsscanf": Probe(_S, 'vsscanf(src, "%s", ap)'),
    "fgets": Probe(_S, "fgets(buf, sizeof buf, fp)"),
    "strcpy": Probe(("string.h",), "strcpy(buf, src)"),
    "stpcpy": Probe(("string.h",), "stpcpy(buf, src)"),
    "wcscpy": Probe(_W, 'wcscpy(wbuf, L"x")'),
    "strncpy": Probe(("string.h",), "strncpy(buf, src, sizeof buf)"),
    "stpncpy": Probe(("string.h",), "stpncpy(buf, src, sizeof buf)"),
    "wcsncpy": Probe(_W, 'wcsncpy(wbuf, L"x", 64)'),
    "strcat": Probe(("string.h",), "strcat(buf, src)"),
    "wcscat": Probe(_W, 'wcscat(wbuf, L"x")'),
    "strncat": Probe(("string.h",), "strncat(buf, src, 8)"),
    "wcsncat": Probe(_W, 'wcsncat(wbuf, L"x", 8)'),
    "sprintf": Probe(_S, 'sprintf(buf, "%s", src)'),
    "vsprintf": Probe(_S, 'vsprintf(buf, "%s", ap)'),
    "memcpy": Probe(("string.h",), "memcpy(buf, src, 1)"),
    "memmove": Probe(("string.h",), "memmove(buf, src, 1)"),
    "memset": Probe(("string.h",), "memset(buf, 0, sizeof buf)"),
    "bcopy": Probe(("strings.h",), "bcopy(src, buf, 1)"),
    "read": Probe(("unistd.h",), "read(fd, buf, sizeof buf)"),
    "fread": Probe(_S, "fread(buf, 1, sizeof buf, fp)"),
    "recv": Probe(("sys/types.h", "sys/socket.h"), "recv(fd, buf, sizeof buf, 0)"),
    "getwd": Probe(("unistd.h",), "getwd(buf)"),
    "realpath": Probe(("stdlib.h",), "realpath(src, NULL)"),
    "strcmp": Probe(("string.h",), "strcmp(buf, src)"),
    "strncmp": Probe(("string.h",), "strncmp(buf, src, 4)"),
    "strlen": Probe(("string.h",), "strlen(src)"),
    "memcmp": Probe(("string.h",), "memcmp(buf, src, 1)"),
    # safe alternatives
    "strlcpy": Probe(("string.h",), "strlcpy(buf, src, sizeof buf)"),
    "strlcat": Probe(("string.h",), "strlcat(buf, src, sizeof buf)"),
    "wcslcpy": Probe(_W, 'wcslcpy(wbuf, L"x", 64)'),
    "snprintf": Probe(_S, 'snprintf(buf, sizeof buf, "%s", src)'),
    "getline": Probe(_S, "getline(&line, &cap, fp)"),
    "strcpy_s": Probe(("string.h",), "strcpy_s(buf, sizeof buf, src)", annex_k=True),
    "gets_s": Probe(_S, "gets_s(buf, sizeof buf)", annex_k=True),
    "memcpy_s": Probe(("string.h",), "memcpy_s(buf, sizeof buf, src, 1)", annex_k=True),
}

STATUSES = ("ok", "deprecated", "unavailable")


def probe_source(name: str, probe: Probe) -> str:
    """C translation unit using ``name`` once; also links (it has a main)."""
    lines = ["#define _DEFAULT_SOURCE"]  # expose POSIX/BSD declarations under -std=c11
    if probe.annex_k:
        lines.append("#define __STDC_WANT_LIB_EXT1__ 1")
    for header in ("stdarg.h", "stddef.h", "stdio.h", *probe.headers):
        lines.append(f"#include <{header}>")
    lines += [
        "#include <wchar.h>",
        "void probe(va_list ap);",
        "void probe(va_list ap) {",
        "    char buf[4096]; wchar_t wbuf[64]; const char *src = \"x\";",
        "    FILE *fp = stdin; int fd = 0; char *line = 0; size_t cap = 0;",
        "    (void)buf; (void)wbuf; (void)src; (void)fp; (void)fd; (void)line; (void)cap;",
        "    (void)ap;",
        f"    (void){probe.call};",
        "}",
        "int main(void) { return 0; }",
        "",
    ]
    return "\n".join(lines)


# ------------------------------------------------------------------ toolchains


class Runner(Protocol):
    label: str

    def run(self, args: list[str], timeout: int = 60) -> tuple[int, str]: ...
    def start(self, workdir: Path) -> None: ...
    def stop(self) -> None: ...
    def describe(self) -> tuple[str, str]: ...


class LocalRunner:
    """A compiler installed on this machine (e.g. MinGW gcc on Windows)."""

    def __init__(self, compiler: str) -> None:
        exe = shutil.which(compiler)
        if exe is None:
            raise AvailabilityError(f"không tìm thấy compiler {compiler!r}")
        self.compiler, self.label, self.workdir = exe, f"local:{compiler}", Path()

    def start(self, workdir: Path) -> None:
        self.workdir = workdir

    def stop(self) -> None:
        pass

    def run(self, args: list[str], timeout: int = 60) -> tuple[int, str]:
        proc = subprocess.run([self.compiler, *args], cwd=self.workdir, capture_output=True,
                              text=True, errors="replace", timeout=timeout)
        return proc.returncode, proc.stdout + proc.stderr

    def describe(self) -> tuple[str, str]:
        _, out = self.run(["--version"])
        _, machine = self.run(["-dumpmachine"])
        return out.splitlines()[0] if out else "?", machine.strip() or "?"


class DockerRunner:
    """A compiler inside a Docker image; one long-lived container per image."""

    def __init__(self, image: str, compiler: str | None = None) -> None:
        self.image, self.label = image, image
        self.compiler = compiler or ("clang" if "clang" in image else "gcc")
        self.container: str | None = None

    def start(self, workdir: Path) -> None:
        proc = subprocess.run(
            ["docker", "run", "-d", "--rm", "--network", "none", "-v", f"{workdir}:/work",
             "-w", "/work", "--entrypoint", "sleep", self.image, "infinity"],
            capture_output=True, text=True)
        if proc.returncode != 0:
            raise AvailabilityError(f"{self.image}: docker run lỗi: {proc.stderr.strip()}")
        self.container = proc.stdout.strip()

    def stop(self) -> None:
        if self.container:
            subprocess.run(["docker", "rm", "-f", self.container], capture_output=True)
            self.container = None

    def _exec(self, cmd: list[str], timeout: int) -> tuple[int, str]:
        assert self.container is not None
        proc = subprocess.run(["docker", "exec", self.container, *cmd], capture_output=True,
                              text=True, errors="replace", timeout=timeout)
        return proc.returncode, proc.stdout + proc.stderr

    def run(self, args: list[str], timeout: int = 60) -> tuple[int, str]:
        return self._exec([self.compiler, *args], timeout)

    def describe(self) -> tuple[str, str]:
        _, out = self.run(["--version"])
        _, libc = self._exec(["sh", "-c", "ldd --version 2>&1 | head -n1"], 30)
        return out.splitlines()[0] if out else "?", libc.strip() or "?"


class AvailabilityError(Exception):
    """Docker/compiler problem that prevents measuring a toolchain."""


def docker_available() -> bool:
    if shutil.which("docker") is None:
        return False
    return subprocess.run(["docker", "info"], capture_output=True).returncode == 0


def image_exists(image: str) -> tuple[bool, str]:
    """Check the tag locally, then in the registry (no pull)."""
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode == 0:
        return True, "có sẵn trên máy"
    proc = subprocess.run(["docker", "manifest", "inspect", image], capture_output=True,
                          text=True, timeout=60)
    if proc.returncode == 0:
        return True, "có trên registry"
    return False, proc.stderr.strip() or "không tìm thấy tag"


# ------------------------------------------------------------------ measuring


@dataclass
class Cell:
    status: str
    declared: bool
    deprecated: bool
    links: bool
    compile_note: str = ""
    link_warning: str = ""


@dataclass
class Toolchain:
    label: str
    compiler: str
    libc: str
    error: str | None = None


@dataclass
class AvailabilityResult:
    toolchains: list[Toolchain] = field(default_factory=list)
    cells: dict[str, dict[str, Cell]] = field(default_factory=dict)  # function -> label -> cell
    generated: str = field(default_factory=lambda: datetime.now().isoformat(timespec="seconds"))


def _mentions(line: str, name: str) -> bool:
    return re.search(rf"['‘`\"]{re.escape(name)}['’\"]", line) is not None


def classify(name: str, compile_rc: int, compile_out: str, link_rc: int,
             link_out: str) -> Cell:
    """Turn compiler/linker output into a Cell (pure, unit-tested)."""
    lines = compile_out.splitlines()
    # Match the name right after "function", not in "did you mean 'fgets'?" hints.
    undeclared = re.search(
        r"(?:implicit declaration of function|undeclared function|implicitly declaring "
        rf"library function) ['‘`\"]{re.escape(name)}['’\"]", compile_out) is not None
    missing_header = re.search(r"No such file or directory|file not found", compile_out)
    deprecated = any(_mentions(ln, name) and "deprecated" in ln for ln in lines)
    declared = not undeclared and not missing_header
    link_warning = next((ln.split("warning:", 1)[1].strip() for ln in link_out.splitlines()
                         if "warning:" in ln and name in ln and "implicit" not in ln), "")
    if not declared:
        status = "unavailable"
    elif deprecated or link_warning:
        status = "deprecated"
    else:
        status = "ok"
    first_error = next((ln.strip() for ln in lines if "error" in ln), "")
    return Cell(status=status, declared=declared, deprecated=deprecated, links=link_rc == 0,
                compile_note=first_error[:200], link_warning=link_warning[:200])


def measure(runner: Runner, functions: Iterable[str], workdir: Path,
            progress: Callable[[str], None] = lambda _: None) -> tuple[Toolchain,
                                                                     dict[str, Cell]]:
    cells: dict[str, Cell] = {}
    runner.start(workdir)
    try:
        compiler, libc = runner.describe()
        for name in functions:
            probe = PROBES[name]
            src = workdir / f"p_{name}.c"
            src.write_text(probe_source(name, probe), encoding="utf-8", newline="\n")
            c_rc, c_out = runner.run(["-std=c11", "-c", src.name, "-o", f"p_{name}.o",
                                      "-Werror=implicit-function-declaration"])
            l_rc, l_out = runner.run(["-std=gnu11", "-fno-builtin", "-w",
                                      "-Wno-error=implicit-function-declaration",
                                      src.name, "-o", f"p_{name}.out"])
            cells[name] = classify(name, c_rc, c_out, l_rc, l_out)
            progress(f"{runner.label}: {name} -> {cells[name].status}")
    finally:
        runner.stop()
    return Toolchain(runner.label, compiler, libc), cells


def functions_to_probe(kb: KnowledgeBase, only: list[str] | None = None) -> list[str]:
    names = [f.name for f in kb.functions] + list(ALTERNATIVES)
    if only:
        unknown = sorted(set(only) - set(PROBES))
        if unknown:
            raise AvailabilityError(f"không có probe cho: {', '.join(unknown)}")
        names = [n for n in names if n in only]
    missing = [n for n in names if n not in PROBES]
    if missing:
        raise AvailabilityError(f"thiếu probe cho hàm KB: {', '.join(missing)}")
    return names


def run_availability(runners: list[Runner], functions: list[str],
                     progress: Callable[[str], None] = lambda _: None) -> AvailabilityResult:
    result = AvailabilityResult()
    for runner in runners:
        with tempfile.TemporaryDirectory(prefix="bofcheck-avail-") as tmp:
            try:
                toolchain, cells = measure(runner, functions, Path(tmp), progress)
            except (AvailabilityError, OSError, subprocess.SubprocessError) as exc:
                result.toolchains.append(Toolchain(runner.label, "?", "?", error=str(exc)))
                progress(f"{runner.label}: bỏ qua ({exc})")
                continue
        result.toolchains.append(toolchain)
        for name, cell in cells.items():
            result.cells.setdefault(name, {})[toolchain.label] = cell
    return result


# ------------------------------------------------------------------ report

_STATUS_CELL = {"ok": "ok", "deprecated": "**deprecated**", "unavailable": "**unavailable**"}


def _cell_text(cell: Cell | None) -> str:
    if cell is None:
        return "—"
    text = _STATUS_CELL[cell.status]
    if cell.status == "unavailable" and cell.links:
        text += " †"
    return text


def milestones(result: AvailabilityResult, names: list[str]) -> list[str]:
    """Functions whose status changes between toolchains of the same family."""
    out = []
    measured = [t for t in result.toolchains if t.error is None]
    labels = [t.label for t in measured]
    libc = {t.label: _short_libc(t.libc) for t in measured}
    for name in names:
        row = result.cells.get(name, {})
        for family in ("gcc", "clang", "local"):
            fam = [lb for lb in labels if lb.split(":")[0].endswith(family) and lb in row]
            changes = [(a, b) for a, b in zip(fam, fam[1:], strict=False)
                       if row[a].status != row[b].status]
            for a, b in changes:
                cause = f" (libc: {libc[a]} → {libc[b]})" if libc[a] != libc[b] else ""
                out.append(f"`{name}`: {row[a].status} ở `{a}` → **{row[b].status}** ở "
                           f"`{b}`{cause}")
    return out


def _short_libc(libc: str) -> str:
    m = re.search(r"GLIBC[^)]*\)\s*([\d.]+)", libc)
    return f"glibc {m.group(1)}" if m else libc


def render_availability(result: AvailabilityResult, kb: KnowledgeBase) -> str:
    ok_chains = [t for t in result.toolchains if t.error is None]
    labels = [t.label for t in ok_chains]
    kb_names = [f.name for f in kb.functions if f.name in result.cells]
    alt_names = [n for n in ALTERNATIVES if n in result.cells]

    def table(names: list[str], with_verdict: bool) -> list[str]:
        head = "| Hàm |" + (" Gây BOF? |" if with_verdict else "") + \
            "".join(f" `{lb}` |" for lb in labels)
        sep = "|---|" + ("---|" if with_verdict else "") + "---|" * len(labels)
        rows = [head, sep]
        for name in names:
            row = f"| `{name}` |"
            if with_verdict:
                entry = kb.get(name)
                row += f" {entry.verdict.value if entry else '—'} |"
            row += "".join(f" {_cell_text(result.cells[name].get(lb))} |" for lb in labels)
            rows.append(row)
        return rows

    out = [
        "# Khả dụng của hàm theo compiler / libc",
        "",
        f"> Sinh bởi `bofcheck availability` lúc {result.generated}. Bảng này chỉ trả lời "
        "*hàm còn khai báo/link được không*; **không** ảnh hưởng verdict gây BOF trong "
        "`reports/bof-functions.md`.",
        "",
        "## Môi trường đo",
        "",
        "| Toolchain | Compiler | libc / target |",
        "|---|---|---|",
    ]
    for t in result.toolchains:
        if t.error:
            out.append(f"| `{t.label}` | *bỏ qua: {t.error}* | — |")
        else:
            out.append(f"| `{t.label}` | {t.compiler} | {t.libc} |")
    out += [
        "",
        "## Cách đo",
        "",
        "- **Khai báo:** compile `-std=c11 -c -Werror=implicit-function-declaration`, không "
        "cờ hardening. Snippet có `#define _DEFAULT_SOURCE` để thấy cả hàm POSIX/BSD; hàm "
        "Annex K có thêm `__STDC_WANT_LIB_EXT1__ 1`.",
        "- **Link:** build thử `-std=gnu11 -fno-builtin` (cho phép khai báo ngầm) để xem libc "
        "còn export symbol không và linker có cảnh báo không.",
        "- `ok`: khai báo, không cảnh báo. `deprecated`: khai báo nhưng compiler hoặc linker "
        "cảnh báo. `unavailable`: header không khai báo dưới `-std=c11`. "
        "**†** = không khai báo nhưng **vẫn link được** (symbol còn giữ để tương thích ngược).",
        "- Khả dụng phụ thuộc **header + libc đi kèm image** nhiều hơn phiên bản compiler: "
        "xem cột libc ở trên.",
        "",
        "## Mốc thay đổi",
        "",
    ]
    changes = milestones(result, kb_names + alt_names)
    out += [f"- {c}" for c in changes] or ["- Không có hàm nào đổi trạng thái giữa các "
                                           "phiên bản đã đo."]
    never = [n for n in kb_names + alt_names
             if all(c.status == "unavailable" for c in result.cells[n].values())]
    if never:
        out.append("- Không khai báo ở **mọi** toolchain đã đo: "
                   + ", ".join(f"`{n}`" for n in never) + ".")
    out += ["", "## Hàm trong knowledge base", ""]
    out += table(kb_names, with_verdict=True)
    out += ["", "## Hàm thay thế an toàn", ""]
    out += table(alt_names, with_verdict=False)

    notes = []
    for name in kb_names + alt_names:
        for label, cell in result.cells[name].items():
            if cell.link_warning:
                notes.append(f"- `{name}` @ `{label}`: linker cảnh báo *{cell.link_warning}*")
    if notes:
        out += ["", "## Cảnh báo của linker", "", *notes]
    out.append("")
    return "\n".join(out)


def build_runners(images: list[str], local: list[str],
                  progress: Callable[[str], None] = lambda _: None) -> tuple[list[Runner],
                                                                           list[Toolchain]]:
    """Runners for every usable toolchain, plus Toolchain rows for the skipped ones."""
    runners: list[Runner] = []
    skipped: list[Toolchain] = []
    for compiler in local:
        try:
            runners.append(LocalRunner(compiler))
        except AvailabilityError as exc:
            skipped.append(Toolchain(f"local:{compiler}", "?", "?", error=str(exc)))
    if images:
        if not docker_available():
            progress("Docker không chạy: bỏ qua các image")
            skipped += [Toolchain(i, "?", "?", error="Docker không khả dụng") for i in images]
            return runners, skipped
        for image in images:
            exists, detail = image_exists(image)
            progress(f"{image}: {detail}")
            if exists:
                runners.append(DockerRunner(image))
            else:
                skipped.append(Toolchain(image, "?", "?", error=f"tag không tồn tại: {detail}"))
    return runners, skipped


def write_availability(result: AvailabilityResult, kb: KnowledgeBase,
                       output: Path = DEFAULT_REPORT_PATH) -> tuple[Path, Path]:
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render_availability(result, kb), encoding="utf-8", newline="\n")
    raw = output.with_suffix(".json")
    data = {"generated": result.generated,
            "toolchains": [asdict(t) for t in result.toolchains],
            "cells": {n: {lb: asdict(c) for lb, c in row.items()}
                      for n, row in result.cells.items()}}
    raw.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return output, raw
