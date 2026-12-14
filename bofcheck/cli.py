"""Command-line entry point: ``bofcheck <command>``.

Exit codes: 0 = OK, 1 = failing findings, 2 = usage / knowledge-base / scan error.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from bofcheck.baseline import (
    DEFAULT_BASELINE_PATH,
    BaselineError,
    apply_baseline,
    assign_fingerprints,
    write_baseline,
)
from bofcheck.kb import DEFAULT_KB_PATH, KBError, KnowledgeBase, Verdict, load_kb
from bofcheck.report_kb import DEFAULT_REPORT_PATH, write_kb_report
from bofcheck.report_scan import FORMATS, default_output, write_scan_report
from bofcheck.scan import DEFAULT_EXTENSIONS, Engine, ScanError, ScanResult, scan_paths


def _cmd_build_kb(args: argparse.Namespace) -> int:
    kb = load_kb(args.kb)
    counts = {v: len(kb.by_verdict(v)) for v in Verdict}
    print(f"{args.kb}: OK - {len(kb.functions)} functions "
          f"(true={counts[Verdict.TRUE]}, maybe={counts[Verdict.MAYBE]}, "
          f"false={counts[Verdict.FALSE]}), {len(kb.all_sources())} unique sources")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    kb = load_kb(args.kb)
    path = write_kb_report(kb, args.output)
    print(f"wrote {path}")
    return 0


def _run_scan(args: argparse.Namespace) -> tuple[ScanResult, KnowledgeBase]:
    kb = load_kb(args.kb)
    extensions = tuple(e if e.startswith(".") else f".{e}" for e in args.ext.split(","))
    result = scan_paths(args.paths, kb, recursive=args.recursive, engine=Engine(args.engine),
                        clang_args=tuple(args.clang_arg), extensions=extensions)
    assign_fingerprints(result.findings)
    return result, kb


def _print_summary(result: ScanResult, fail_on: Verdict) -> None:
    for f in result.active:
        if f.verdict is Verdict.FALSE:
            continue
        new = "" if f.is_new is None else (" [mới]" if f.is_new else " [baseline]")
        print(f"{f.path}:{f.line}:{f.column}: [{f.verdict.value}]{new} {f.function}: {f.analysis}")
    suppressed = sum(1 for f in result.findings if f.suppressed)
    print(f"-- {len(result.files)} file: true={result.count(Verdict.TRUE)} "
          f"maybe={result.count(Verdict.MAYBE)} false={result.count(Verdict.FALSE)} "
          f"suppressed={suppressed} failing={len(result.failing(fail_on))}")


def _cmd_scan(args: argparse.Namespace) -> int:
    formats = args.format or ["md"]
    if args.output and len(formats) > 1:
        raise ScanError("--output chỉ dùng được với một --format")
    result, kb = _run_scan(args)
    if args.baseline is not None:
        apply_baseline(result, args.baseline)
    if args.with_flawfinder:
        from bofcheck.flawfinder import merge_flawfinder

        merge_flawfinder(result, [Path(fs.path) for fs in result.files])
        if result.flawfinder_note:
            print(f"warning: {result.flawfinder_note}", file=sys.stderr)
    fail_on = Verdict(args.fail_on)
    for fmt in dict.fromkeys(formats):
        out = args.output or default_output(result, fmt, args.report_dir)
        print(f"wrote {write_scan_report(result, kb, fmt, out, fail_on)}")
    _print_summary(result, fail_on)
    return 1 if result.failing(fail_on) else 0


def _cmd_availability(args: argparse.Namespace) -> int:
    from bofcheck import availability as av

    kb = load_kb(args.kb)
    images = [] if args.no_docker else (args.image or list(av.DEFAULT_IMAGES))
    if not images and not args.local:
        raise av.AvailabilityError("không có toolchain nào: bỏ --no-docker hoặc thêm --local")
    functions = av.functions_to_probe(kb, args.function)

    def progress(msg: str) -> None:
        print(msg, file=sys.stderr if args.quiet else sys.stdout)

    runners, skipped = av.build_runners(images, args.local, progress)
    result = av.run_availability(runners, functions, progress)
    result.toolchains += skipped
    md, raw = av.write_availability(result, kb, args.output)
    measured = sum(1 for t in result.toolchains if t.error is None)
    print(f"wrote {md} and {raw} ({measured}/{len(result.toolchains)} toolchain đo được)")
    return 0 if measured else 2


def _cmd_baseline_update(args: argparse.Namespace) -> int:
    result, _ = _run_scan(args)
    count = write_baseline(result, args.file)
    print(f"wrote {args.file} ({count} finding)")
    return 0


def _add_scan_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("paths", nargs="+", type=Path, help=".c/.h files or directories")
    p.add_argument("-r", "--recursive", action="store_true", help="descend into subdirectories")
    p.add_argument("--engine", choices=[e.value for e in Engine], default=Engine.AUTO.value,
                   help="call detection: libclang if usable, else regex (default: auto)")
    p.add_argument("--clang-arg", action="append", default=[], metavar="ARG",
                   help="extra argument for libclang, e.g. --clang-arg=-Iinclude")
    p.add_argument("--ext", default=",".join(DEFAULT_EXTENSIONS),
                   help="file extensions scanned in directories (default: %(default)s)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bofcheck",
        description="Knowledge base and scanner for C functions that can cause buffer overflow.",
    )
    parser.add_argument("--kb", type=Path, default=DEFAULT_KB_PATH,
                        help="path to functions.yaml (default: %(default)s)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("build-kb", help="validate functions.yaml and print a summary")
    p.set_defaults(func=_cmd_build_kb)

    p = sub.add_parser("report", help="generate reports/bof-functions.md from the KB")
    p.add_argument("-o", "--output", type=Path, default=DEFAULT_REPORT_PATH,
                   help="output Markdown file (default: %(default)s)")
    p.set_defaults(func=_cmd_report)

    p = sub.add_parser("scan", help="scan C sources; exit 1 when a call can overflow")
    _add_scan_options(p)
    p.add_argument("--format", action="append", choices=FORMATS,
                   help="report format, repeatable (default: md)")
    p.add_argument("-o", "--output", type=Path, help="report path (default: reports/scan-*)")
    p.add_argument("--report-dir", type=Path, default=Path("reports"),
                   help="directory for default report paths (default: %(default)s)")
    p.add_argument("--baseline", nargs="?", type=Path, const=DEFAULT_BASELINE_PATH,
                   metavar="FILE", help="only fail on findings missing from the baseline "
                   f"(default file: {DEFAULT_BASELINE_PATH})")
    p.add_argument("--fail-on", choices=["true", "maybe"], default="true",
                   help="lowest verdict that fails the run (default: %(default)s)")
    p.add_argument("--with-flawfinder", action="store_true",
                   help="also run flawfinder and mark findings both tools report")
    p.set_defaults(func=_cmd_scan)

    p = sub.add_parser("baseline", help="manage the baseline of known findings")
    bsub = p.add_subparsers(dest="baseline_command", required=True)
    u = bsub.add_parser("update", help="scan and record current findings as the baseline")
    _add_scan_options(u)
    u.add_argument("--file", type=Path, default=DEFAULT_BASELINE_PATH,
                   help="baseline file (default: %(default)s)")
    u.set_defaults(func=_cmd_baseline_update)

    p = sub.add_parser("availability",
                       help="(optional) table of function availability per compiler/libc")
    p.add_argument("--image", action="append", metavar="IMAGE",
                   help="Docker image, repeatable (default: gcc 9/11/13/14, clang 14/17/18)")
    p.add_argument("--local", action="append", default=[], metavar="CC",
                   help="also measure a local compiler, e.g. --local gcc")
    p.add_argument("--no-docker", action="store_true", help="only measure --local compilers")
    p.add_argument("--function", action="append", metavar="NAME",
                   help="limit to these functions (repeatable)")
    p.add_argument("-o", "--output", type=Path, default=Path("reports") / "availability.md",
                   help="Markdown output; raw data goes next to it as .json")
    p.add_argument("-q", "--quiet", action="store_true", help="progress to stderr")
    p.set_defaults(func=_cmd_availability)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    # Vietnamese output must not crash on legacy Windows console code pages.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = build_parser().parse_args(argv)
    from bofcheck.availability import AvailabilityError

    try:
        return args.func(args)
    except (KBError, ScanError, BaselineError, AvailabilityError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
