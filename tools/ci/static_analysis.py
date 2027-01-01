#!/usr/bin/env python3
"""Run GCC's static analyzer over first-party C sources.

Usage:
    ./dev build sim
    python3 tools/ci/static_analysis.py --scope simulator

    ./dev firmware build
    python3 tools/ci/static_analysis.py --scope firmware

The simulator scope reads `osm/build/compile_commands.json` and analyzes
first-party sources under `osm/src/` (vendored TweetNaCl is skipped). The
firmware scope reads `firmware/build/compile_commands.json` and analyzes
first-party sources under `firmware/main/` and `firmware/components/` with the
ESP-IDF Xtensa compiler's flags. Each file is analyzed with the exact flags
used by the normal build. Only GCC analyzer diagnostics and compile errors fail
the run; ordinary compiler warnings are reported by the build.
"""
from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
DEFAULT_BUILD_DIRS = {
    "simulator": REPO / "osm" / "build",
    "firmware": REPO / "firmware" / "build",
}
BUILD_HINTS = {
    "simulator": "./dev build sim",
    "firmware": "./dev firmware build",
}
EXCLUDED = {"tweetnacl.c"}


def analyzer_command(entry: dict, output: str | Path) -> list[str]:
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
    # GCC only runs the analyzer when actually compiling to an object file.
    # -fsyntax-only silently skips -fanalyzer and reports zero findings.
    cmd += [
        "-fanalyzer",
        "-Wno-analyzer-too-complex",
        "-fdiagnostics-color=never",
        "-c",
        "-o",
        str(output),
        str(src),
    ]
    return cmd


def is_first_party(src: Path, scope: str) -> bool:
    if src.suffix != ".c" or src.name in EXCLUDED:
        return False
    if scope == "simulator":
        try:
            src.relative_to(REPO / "osm" / "src")
        except ValueError:
            return False
        return True
    for sub in ("main", "components"):
        try:
            src.relative_to(REPO / "firmware" / sub)
        except ValueError:
            continue
        return True
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--scope",
        choices=sorted(DEFAULT_BUILD_DIRS),
        default="simulator",
        help="source tree/profile to analyze (default: simulator)",
    )
    parser.add_argument(
        "--build-dir",
        type=Path,
        default=None,
        help="build directory (default: osm/build or firmware/build for the scope)",
    )
    args = parser.parse_args()

    build_dir = (args.build_dir or DEFAULT_BUILD_DIRS[args.scope]).resolve()
    commands_path = build_dir / "compile_commands.json"
    if not commands_path.is_file():
        print(
            f"error: {commands_path} not found; run {BUILD_HINTS[args.scope]} first",
            file=sys.stderr,
        )
        return 2
    try:
        entries = json.loads(commands_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read {commands_path}: {exc}", file=sys.stderr)
        return 2

    selected: dict[Path, dict] = {}
    for entry in entries:
        src = Path(entry["file"]).resolve()
        if is_first_party(src, args.scope):
            selected.setdefault(src, entry)
    if not selected:
        print(
            f"error: no first-party {args.scope} C sources found in {commands_path}",
            file=sys.stderr,
        )
        return 2

    failures: list[tuple[Path, str]] = []
    with tempfile.TemporaryDirectory(prefix="osm-static-analysis-") as tmp:
        tmp_dir = Path(tmp)
        for index, src in enumerate(sorted(selected)):
            rel = src.relative_to(REPO)
            entry = selected[src]
            obj = tmp_dir / f"{index:04d}-{src.stem}.o"
            try:
                res = subprocess.run(
                    analyzer_command(entry, obj),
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
            f"{args.scope} files reported problems",
            file=sys.stderr,
        )
        return 1
    print(
        f"static analysis passed: {len(selected)} first-party {args.scope} "
        "C files, 0 findings"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
