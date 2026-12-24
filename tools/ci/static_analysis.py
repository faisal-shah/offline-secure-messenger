#!/usr/bin/env python3
"""Run GCC's static analyzer over first-party simulator C sources.

Usage:
    ./dev build sim
    python3 tools/ci/static_analysis.py

The simulator build exports `osm/build/compile_commands.json`, so each file is
analyzed with the exact flags used by the normal build. Third-party sources
(vendored TweetNaCl) are skipped. Only GCC analyzer diagnostics and compile
errors fail the run; ordinary compiler warnings are reported by the build.
"""
from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DEFAULT_BUILD = REPO / "osm" / "build"
EXCLUDED = {"tweetnacl.c"}


def analyzer_command(entry: dict) -> list[str]:
    src = Path(entry["file"]).resolve()
    args = shlex.split(entry["command"])
    cmd: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg == "-o":
            i += 2
            continue
        if arg == "-c":
            i += 1
            continue
        if arg in ("-MF", "-MT", "-MQ", "-include"):
            i += 2
            continue
        if arg in ("-MD", "-MMD"):
            i += 1
            continue
        if Path(arg).resolve() == src:
            i += 1
            continue
        cmd.append(arg)
        i += 1
    cmd += [
        "-fsyntax-only",
        "-fanalyzer",
        "-Wno-analyzer-too-complex",
        "-fdiagnostics-color=never",
        str(src),
    ]
    return cmd


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--build-dir",
        type=Path,
        default=DEFAULT_BUILD,
        help=f"simulator build directory (default: {DEFAULT_BUILD})",
    )
    args = parser.parse_args()

    commands_path = args.build_dir.resolve() / "compile_commands.json"
    if not commands_path.is_file():
        print(
            f"error: {commands_path} not found; run ./dev build sim first",
            file=sys.stderr,
        )
        return 2
    try:
        entries = json.loads(commands_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read {commands_path}: {exc}", file=sys.stderr)
        return 2

    selected: dict[Path, dict] = {}
    src_root = (REPO / "osm" / "src").resolve()
    for entry in entries:
        src = Path(entry["file"]).resolve()
        if src.suffix != ".c" or src.name in EXCLUDED:
            continue
        try:
            src.relative_to(src_root)
        except ValueError:
            continue
        selected.setdefault(src, entry)
    if not selected:
        print("error: no first-party simulator C sources found", file=sys.stderr)
        return 2

    failures: list[tuple[Path, str]] = []
    for src in sorted(selected):
        rel = src.relative_to(REPO)
        entry = selected[src]
        try:
            res = subprocess.run(
                analyzer_command(entry),
                cwd=entry["directory"],
                text=True,
                capture_output=True,
                timeout=180,
            )
        except subprocess.TimeoutExpired:
            failures.append((rel, "analyzer timed out after 180 s"))
            continue
        except OSError as exc:
            failures.append((rel, f"could not run compiler: {exc}"))
            continue
        analyzer_lines = [
            line for line in res.stderr.splitlines()
            if "-Wanalyzer-" in line
        ]
        if res.returncode != 0 or analyzer_lines:
            detail = res.stderr.strip() or f"exit status {res.returncode}"
            failures.append((rel, detail))

    if failures:
        for rel, detail in failures:
            print(f"FAIL {rel}\n{detail}\n", file=sys.stderr)
        print(
            f"static analysis failed: {len(failures)} of {len(selected)} "
            "files reported problems",
            file=sys.stderr,
        )
        return 1
    print(f"static analysis passed: {len(selected)} first-party C files, 0 findings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
