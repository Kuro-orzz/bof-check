"""Availability table (optional step): classification, report, CLI without Docker."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from bofcheck import availability as av
from bofcheck.cli import main
from bofcheck.kb import KnowledgeBase


def test_every_kb_function_and_alternative_has_a_probe(kb: KnowledgeBase) -> None:
    names = av.functions_to_probe(kb)
    assert set(names) == {f.name for f in kb.functions} | set(av.ALTERNATIVES)
    assert av.functions_to_probe(kb, ["gets", "strlcpy"]) == ["gets", "strlcpy"]
    with pytest.raises(av.AvailabilityError):
        av.functions_to_probe(kb, ["nope"])


def test_probe_source_shape() -> None:
    src = av.probe_source("strcpy_s", av.PROBES["strcpy_s"])
    assert src.startswith("#define _DEFAULT_SOURCE\n#define __STDC_WANT_LIB_EXT1__ 1\n")
    assert "(void)strcpy_s(buf, sizeof buf, src);" in src
    assert "int main(void)" in src
    assert "__STDC_WANT_LIB_EXT1__" not in av.probe_source("gets", av.PROBES["gets"])


# Real compiler messages (gcc 13 / clang 18 / glibc), trimmed.
GCC_IMPLICIT = ("p_gets.c:13:11: error: implicit declaration of function 'gets'; "
                "did you mean 'fgets'? [-Werror=implicit-function-declaration]")
CLANG_UNDECLARED = ("p_gets.c:13:11: error: call to undeclared function 'gets'; ISO C99 "
                    "and later do not support implicit function declarations")
CLANG_OLD = "p_gets.c:13:11: error: implicit declaration of function 'gets' is invalid in C99"
GCC_UTF8 = "p_gets.c:13:11: error: implicit declaration of function ‘gets’"
DEPRECATED = "p_getwd.c:13:5: warning: 'getwd' is deprecated [-Wdeprecated-declarations]"
LINK_WARN = "/usr/bin/ld: p_gets.c:(.text+0x2a): warning: the `gets' function is dangerous " \
            "and should not be used."


@pytest.mark.parametrize(("name", "c_rc", "c_out", "l_rc", "l_out", "status", "links"), [
    ("strcpy", 0, "", 0, "", "ok", True),
    ("gets", 1, GCC_IMPLICIT, 0, LINK_WARN, "unavailable", True),
    ("gets", 1, CLANG_UNDECLARED, 0, "", "unavailable", True),
    ("gets", 1, CLANG_OLD, 1, "undefined reference to `gets'", "unavailable", False),
    ("gets", 1, GCC_UTF8, 0, "", "unavailable", True),
    ("getwd", 0, DEPRECATED, 0, "", "deprecated", True),
    ("gets", 0, "", 0, LINK_WARN, "deprecated", True),
    ("recv", 1, "p_recv.c:6:10: fatal error: sys/socket.h: No such file or directory", 1, "",
     "unavailable", False),
    ("fgets", 0, GCC_IMPLICIT, 0, "", "ok", True),  # message about another function
])
def test_classify(name: str, c_rc: int, c_out: str, l_rc: int, l_out: str, status: str,
                  links: bool) -> None:
    cell = av.classify(name, c_rc, c_out, l_rc, l_out)
    assert (cell.status, cell.links) == (status, links)


def test_classify_keeps_link_warning_text() -> None:
    cell = av.classify("gets", 0, "", 0, LINK_WARN)
    assert cell.link_warning.startswith("the `gets' function is dangerous")


def _result() -> av.AvailabilityResult:
    ok = av.Cell("ok", True, False, True)
    gone = av.Cell("unavailable", False, False, True)
    dep = av.Cell("deprecated", True, True, True, link_warning="getwd is dangerous")
    result = av.AvailabilityResult(toolchains=[
        av.Toolchain("gcc:9", "gcc 9.5", "ldd (Debian GLIBC 2.31-13+deb11u9) 2.31"),
        av.Toolchain("gcc:14", "gcc 14.2", "ldd (Debian GLIBC 2.41-12+deb13u5) 2.41"),
        av.Toolchain("silkeh/clang:18", "?", "?", error="Docker không khả dụng"),
    ])
    result.cells = {
        "gets": {"gcc:9": ok, "gcc:14": gone},
        "getwd": {"gcc:9": dep, "gcc:14": dep},
        "strlcpy": {"gcc:9": gone, "gcc:14": gone},
    }
    return result


def test_milestones_and_report(kb: KnowledgeBase, tmp_path: Path) -> None:
    result = _result()
    assert av.milestones(result, ["gets", "getwd", "strlcpy"]) == [
        "`gets`: ok ở `gcc:9` → **unavailable** ở `gcc:14` (libc: glibc 2.31 → glibc 2.41)"]
    md_path, json_path = av.write_availability(result, kb, tmp_path / "a.md")
    md = md_path.read_text(encoding="utf-8")
    assert "| `gets` | true | ok | **unavailable** † |" in md
    assert "| `strlcpy` | **unavailable** † | **unavailable** † |" in md
    assert "*bỏ qua: Docker không khả dụng*" in md
    assert "Không khai báo ở **mọi** toolchain đã đo: `strlcpy`" in md
    assert "linker cảnh báo *getwd is dangerous*" in md
    assert "không** ảnh hưởng verdict" in md
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["cells"]["gets"]["gcc:14"]["status"] == "unavailable"


def test_build_runners_without_docker(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(av, "docker_available", lambda: False)
    runners, skipped = av.build_runners(["gcc:13"], ["definitely-not-a-compiler"])
    assert runners == []
    assert [(t.label, t.error) for t in skipped] == [
        ("local:definitely-not-a-compiler", "không tìm thấy compiler "
                                            "'definitely-not-a-compiler'"),
        ("gcc:13", "Docker không khả dụng")]


def test_build_runners_skips_missing_tags(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(av, "docker_available", lambda: True)
    monkeypatch.setattr(av, "image_exists",
                        lambda image: (image == "gcc:13", "ok" if image == "gcc:13" else "404"))
    runners, skipped = av.build_runners(["gcc:13", "gcc:99"], [])
    assert [r.label for r in runners] == ["gcc:13"]
    assert skipped[0].label == "gcc:99" and "404" in (skipped[0].error or "")


def test_cli_requires_a_toolchain(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["availability", "--no-docker"]) == 2
    assert "không có toolchain" in capsys.readouterr().err


@pytest.mark.skipif(shutil.which("gcc") is None, reason="no local gcc")
def test_cli_local_gcc_end_to_end(tmp_path: Path) -> None:
    out = tmp_path / "avail.md"
    code = main(["availability", "--no-docker", "--local", "gcc", "-q",
                 "--function", "strcpy", "--function", "strcmp", "-o", str(out)])
    assert code == 0
    data = json.loads(out.with_suffix(".json").read_text(encoding="utf-8"))
    assert data["cells"]["strcpy"]["local:gcc"]["status"] == "ok"
    assert data["cells"]["strcmp"]["local:gcc"]["links"] is True
