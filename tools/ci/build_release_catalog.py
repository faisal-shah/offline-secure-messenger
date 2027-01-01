#!/usr/bin/env python3
"""Build the Companion App's stable firmware catalog from GitHub Releases.

GitHub release asset downloads do not send CORS headers, so the static web
app cannot fetch release binaries directly from github.com. This script runs
in the Pages catalog workflow: it queries the repository's stable GitHub
Releases (non-draft, non-prerelease `v*` tags), downloads every
`osm_firmware-<profile>.osmfw` asset, verifies it against the release's
`SHA256SUMS`, copies it under `firmware/releases/<tag>/` for same-origin
downloads, and writes `firmware/manifest.json` listing all stable packages
(newest release first).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

from osm_dev.osmfw_header import (  # noqa: E402
    HEADER_SIZE, MAGIC, decode_field, unpack_prefix,
)

MAX_IMAGE_SIZE = 0x200000  # ES3C35P 2 MB OTA slot
PROTECTED_SOURCE_DIRS = (
    "firmware", "osm", "companion-app", "tools", "tests", "docs", ".github",
)


def parse_header(blob: bytes) -> dict:
    if len(blob) < HEADER_SIZE:
        raise ValueError("truncated header")
    (magic, ver, image_size, secure_version, flags, board, version,
     build, image_sha512, reserved) = unpack_prefix(blob)
    if magic != MAGIC or ver != 1 or flags != 0 or reserved != b"\x00" * 8:
        raise ValueError("invalid .osmfw header")
    if image_size == 0:
        raise ValueError("image size must be nonzero")
    if image_size > MAX_IMAGE_SIZE:
        raise ValueError("image exceeds 2 MiB OTA slot size")
    if len(blob) != HEADER_SIZE + image_size:
        raise ValueError("file size does not match header")
    if hashlib.sha512(blob[HEADER_SIZE:]).digest() != image_sha512:
        raise ValueError("image SHA-512 mismatch")
    try:
        return {
            "board": decode_field(board, "board"),
            "version": decode_field(version, "version"),
            "build": decode_field(build, "build"),
            "secure_version": secure_version,
            "image_size": image_size,
            "image_sha512": image_sha512.hex(),
        }
    except ValueError as exc:
        raise ValueError(str(exc).split(" (", 1)[0]) from exc


def validate_out_dir(out_path: Path) -> Path:
    out = out_path.resolve()
    if out == Path(out.anchor) or out == Path.home().resolve():
        raise ValueError(f"refusing to replace protected output directory: {out}")
    if out == REPO_ROOT or out in REPO_ROOT.parents:
        raise ValueError(f"refusing to replace protected output directory: {out}")
    for name in PROTECTED_SOURCE_DIRS:
        source = REPO_ROOT / name
        if out == source or source in out.parents:
            raise ValueError(f"refusing to replace source tree: {out}")
    return out


def _remove_path(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


PROFILES = ("dev", "prod")
STABLE_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+$")
PACKAGE_NAME_RE = re.compile(r"^osm_firmware-(dev|prod)\.osmfw$")
MAX_RELEASES = 20
MANIFEST_SCHEMA = 2
DEFAULT_API = "https://api.github.com"
USER_AGENT = "osm-release-catalog"

AssetFetcher = Callable[[str, str | None], bytes]


def parse_sha256sums(text: str) -> dict[str, str]:
    sums: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            raise ValueError(f"malformed SHA256SUMS line: {line!r}")
        digest, name = parts
        name = name.lstrip("*")
        if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
            raise ValueError(f"invalid SHA256SUMS digest: {digest!r}")
        if "/" in name or "\\" in name or name in ("", ".", ".."):
            raise ValueError(f"unsafe SHA256SUMS name: {name!r}")
        sums[name] = digest.lower()
    return sums


def _parse_time(value: object) -> datetime:
    if not isinstance(value, str) or not value:
        return datetime.min.replace(tzinfo=timezone.utc)
    text = value.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return datetime.min.replace(tzinfo=timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _asset_map(release: dict) -> dict[str, dict]:
    assets = release.get("assets")
    if not isinstance(assets, list):
        return {}
    result: dict[str, dict] = {}
    for asset in assets:
        if not isinstance(asset, dict):
            continue
        name = asset.get("name")
        if not isinstance(name, str) or not name:
            continue
        url = asset.get("browser_download_url")
        if not isinstance(url, str) or not url:
            url = asset.get("url")
        if not isinstance(url, str) or not url:
            continue
        result[name] = asset
    return result


def _asset_url(asset: dict, token: str | None = None) -> str:
    # With a token, use the API asset endpoint (Accept: application/octet-stream)
    # so private repositories can authenticate the download; public/no-token
    # builds keep the direct browser_download_url.
    if token:
        url = asset.get("url")
        if isinstance(url, str) and url:
            return url
    url = asset.get("browser_download_url")
    if isinstance(url, str) and url:
        return url
    return str(asset.get("url") or "")


class _AuthSafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strip Authorization when a GitHub API redirect leaves api.github.com."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            old_host = urllib.parse.urlparse(req.full_url).hostname
            new_host = urllib.parse.urlparse(newurl).hostname
            if old_host != new_host:
                new.remove_header("Authorization")
        return new


def fetch_url(url: str, token: str | None = None) -> bytes:
    headers = {"User-Agent": USER_AGENT, "Accept": "application/octet-stream"}
    if token and urllib.parse.urlparse(url).hostname == "api.github.com":
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    if headers.get("Authorization"):
        opener = urllib.request.build_opener(_AuthSafeRedirectHandler())
        with opener.open(req, timeout=60) as resp:
            return resp.read()
    with urllib.request.urlopen(req, timeout=60) as resp:
        return resp.read()


MAX_RELEASE_PAGES = 100


def fetch_releases(
    api_url: str,
    repository: str,
    token: str | None = None,
    *,
    opener: Callable[[urllib.request.Request], object] | None = None,
) -> list[dict]:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    releases: list[dict] = []
    for page in range(1, MAX_RELEASE_PAGES + 1):
        url = (f"{api_url.rstrip('/')}/repos/{repository}/releases"
               f"?per_page=100&page={page}")
        req = urllib.request.Request(url, headers=headers)
        try:
            if opener is not None:
                with opener(req) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
            else:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raise RuntimeError(
                f"GitHub releases request failed: HTTP {exc.code} for {url}"
            ) from exc
        if not isinstance(data, list):
            raise RuntimeError("GitHub releases response was not a JSON list")
        releases.extend(data)
        if len(data) < 100:
            return releases
    raise RuntimeError(
        f"GitHub releases pagination exceeded {MAX_RELEASE_PAGES} pages")


def select_stable_releases(releases: list[dict]) -> list[dict]:
    stable: list[tuple[datetime, str, dict]] = []
    for release in releases:
        if not isinstance(release, dict):
            continue
        if release.get("draft") or release.get("prerelease"):
            continue
        tag = release.get("tag_name")
        if not isinstance(tag, str) or not STABLE_TAG_RE.fullmatch(tag):
            continue
        published = release.get("published_at") or release.get("created_at")
        stable.append((_parse_time(published), tag, release))
    stable.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return [release for _, _, release in stable[:MAX_RELEASES]]


def build_catalog_from_releases(
    releases: list[dict],
    out_dir: Path,
    fetch_asset: AssetFetcher,
    *,
    token: str | None = None,
) -> dict:
    out = validate_out_dir(out_dir)
    out.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".osm-catalog-",
                                    dir=str(out.parent)))
    try:
        release_root = staging / "releases"
        release_root.mkdir(parents=True, exist_ok=True)
        packages: list[dict] = []
        releases_meta: list[dict] = []
        cache: dict[str, bytes] = {}

        def get_asset(url: str) -> bytes:
            if url not in cache:
                cache[url] = fetch_asset(url, token)
            return cache[url]

        for release in select_stable_releases(releases):
            tag = str(release["tag_name"])
            assets = _asset_map(release)
            package_assets = [
                (PACKAGE_NAME_RE.fullmatch(name).group(1), name, asset)
                for name, asset in assets.items()
                if PACKAGE_NAME_RE.fullmatch(name)
            ]
            if not package_assets:
                continue
            if not re.fullmatch(r"[A-Za-z0-9._-]+", tag):
                raise ValueError(f"unsafe release tag: {tag!r}")
            if "SHA256SUMS" not in assets:
                raise ValueError(f"{tag}: missing SHA256SUMS release asset")
            sums_text = get_asset(
                _asset_url(assets["SHA256SUMS"], token)).decode("utf-8")
            sums = parse_sha256sums(sums_text)
            published_at = (release.get("published_at") or
                            release.get("created_at") or "")
            html_url = release.get("html_url") or ""
            release_added = False
            for profile, name, asset in sorted(package_assets):
                blob = get_asset(_asset_url(asset, token))
                digest = sha256_bytes(blob)
                if name not in sums:
                    raise ValueError(
                        f"{tag}/{name} is missing from release SHA256SUMS"
                    )
                if sums[name] != digest:
                    raise ValueError(
                        f"{tag}/{name} SHA-256 does not match release SHA256SUMS"
                    )
                try:
                    meta = parse_header(blob)
                except ValueError as exc:
                    raise ValueError(f"{tag}/{name}: {exc}") from exc
                if meta["version"] != tag[1:]:
                    raise ValueError(
                        f"{tag}/{name}: header version {meta['version']!r} "
                        f"does not match release tag {tag}"
                    )
                dest_dir = release_root / tag
                dest_dir.mkdir(parents=True, exist_ok=True)
                dest = dest_dir / name
                dest.write_bytes(blob)
                rel_file = f"releases/{tag}/{name}"
                packages.append({
                    "profile": profile,
                    "key": profile,
                    "channel": "stable",
                    "release": tag,
                    "released_at": published_at,
                    "release_url": html_url,
                    "prerelease": False,
                    "board": meta["board"],
                    "version": meta["version"],
                    "build": meta["build"],
                    "secure_version": meta["secure_version"],
                    "image_size": meta["image_size"],
                    "file": rel_file,
                    "size": len(blob),
                    "sha256": digest,
                })
                release_added = True
            if release_added:
                releases_meta.append({
                    "tag": tag,
                    "published_at": published_at,
                    "url": html_url,
                    "channel": "stable",
                })

        packages.sort(key=lambda p: PROFILES.index(p["profile"]))
        packages.sort(key=lambda p: (p["released_at"], p["release"]),
                      reverse=True)
        manifest = {
            "schema": MANIFEST_SCHEMA,
            "channel": "stable",
            "releases": releases_meta,
            "packages": packages,
        }
        (staging / "manifest.json").write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )
        backup = None
        if out.exists() or out.is_symlink():
            backup = out.parent / f".{out.name}.backup-{uuid.uuid4().hex}"
            os.replace(out, backup)
        try:
            os.replace(staging, out)
        except Exception:
            if backup is not None and not out.exists():
                os.replace(backup, out)
                backup = None
            raise
        staging = None
        if backup is not None:
            _remove_path(backup)
        return manifest
    except Exception:
        if staging is not None:
            _remove_path(staging)
        raise


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", required=True, type=Path,
                    help="site firmware directory (writes manifest.json + releases/)")
    ap.add_argument("--releases-file", type=Path,
                    help="optional local GitHub releases API JSON instead of fetching")
    ap.add_argument("--repository", default=os.environ.get("GITHUB_REPOSITORY", ""),
                    help="owner/repo (default: GITHUB_REPOSITORY)")
    ap.add_argument("--api-url", default=os.environ.get("GITHUB_API_URL", DEFAULT_API))
    args = ap.parse_args(argv)

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if args.releases_file:
        releases = json.loads(args.releases_file.read_text(encoding="utf-8"))
        if not isinstance(releases, list):
            ap.error("--releases-file must contain a JSON list")
    else:
        if not args.repository:
            ap.error("--repository or GITHUB_REPOSITORY is required")
        releases = fetch_releases(args.api_url, args.repository, token)
    try:
        manifest = build_catalog_from_releases(
            releases, args.out_dir, fetch_url, token=token
        )
    except ValueError as exc:
        ap.error(str(exc))
    print(
        f"Stable firmware catalog: {len(manifest['releases'])} release(s), "
        f"{len(manifest['packages'])} package(s) in {args.out_dir}"
    )
    for pkg in manifest["packages"]:
        print(
            f"  {pkg['release']} {pkg['profile']} {pkg['file']} "
            f"v{pkg['version']} build {pkg['build']} {pkg['size']} bytes"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
