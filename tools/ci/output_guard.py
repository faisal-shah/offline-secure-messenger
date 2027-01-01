"""Shared output-directory guard for staging/release/catalog tools.

These tools replace an output directory recursively. Reject filesystem roots,
the repository (or its ancestors), repository source/root entries such as
`.git`/`VERSION`, and any explicitly protected source/build/staged tree.
Inside the repository only named build-output roots are writable.
"""
from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
ALLOWED_REPO_OUTPUT_ROOTS = frozenset({
    "_site",
    "site",
    "dist",
    "release",
    "release-download",
})


def validate_output_path(
    out_path: Path | str,
    *,
    repo_root: Path | str = REPO_ROOT,
    action: str = "replace",
    extra_protected: tuple[Path | str, ...] = (),
) -> Path:
    out = Path(out_path).resolve()
    root = Path(repo_root).resolve()
    noun = "protected output directory" if action == "replace" else "protected directory"

    def fail() -> None:
        raise ValueError(f"refusing to {action} {noun}: {out}")

    if out == Path(out.anchor) or out == Path.home().resolve():
        fail()
    if out == root or out in root.parents:
        fail()
    if root in out.parents:
        rel = out.relative_to(root)
        if not rel.parts or rel.parts[0] not in ALLOWED_REPO_OUTPUT_ROOTS:
            fail()
    for protected_path in extra_protected:
        protected = Path(protected_path).resolve()
        if out == protected or out in protected.parents or protected in out.parents:
            fail()
    return out
