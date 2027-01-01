# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pytest",
# ]
# ///
"""Tests for the ./dev developer CLI and simulator/session tooling."""
from __future__ import annotations

import json
import os
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "tools"))
sys.path.insert(0, str(REPO / "tools" / "ci"))

from osm_dev.util import (  # noqa: E402
    ToolError, pick_free_port, port_open, proc_alive, tail_file,
    tcp_listening,
)


def dev_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = os.environ.copy()
    if extra:
        env.update(extra)
    return env


def run_dev(args: list[str], *, env: dict[str, str] | None = None,
            timeout: float = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(REPO / "dev"), *args],
        cwd=REPO,
        env=dev_env(env),
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def wait_port(port: int, timeout: float = 8.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if port_open(port):
            return True
        time.sleep(0.05)
    return False


def test_dev_help_and_version():
    res = run_dev(["--help"])
    assert res.returncode == 0
    for command in ("doctor", "build", "run", "up", "down", "test", "firmware"):
        assert command in res.stdout
    res = run_dev(["--version"])
    assert res.returncode == 0
    assert "dev tooling" in res.stdout
    res = run_dev(["test", "--list"])
    assert res.returncode == 0
    assert "qemu" in res.stdout and "asan" in res.stdout
    res = run_dev(["firmware", "build", "--help"])
    assert res.returncode == 0 and "--update-keys-file" in res.stdout


def test_simulator_cli_help_version_and_data_dir(tmp_path):
    binary = REPO / "osm" / "build" / "secure_communicator"
    if not binary.is_file():
        res = run_dev(["build", "sim"], timeout=180)
        assert res.returncode == 0, res.stdout + res.stderr
    res = subprocess.run([str(binary), "--help"], text=True, capture_output=True)
    assert res.returncode == 0
    assert "--data-dir" in res.stdout and "--test" in res.stdout
    res = subprocess.run([str(binary), "--version"], text=True, capture_output=True)
    assert res.returncode == 0
    assert "Offline Secure Messenger" in res.stdout
    res = subprocess.run([str(binary), "--bogus"], text=True, capture_output=True)
    assert res.returncode == 2
    assert "Unknown option" in res.stderr

    data_dir = tmp_path / "nested" / "device"
    port = pick_free_port(19350)
    env = os.environ.copy()
    env["SDL_VIDEODRIVER"] = "dummy"
    proc = subprocess.Popen(
        [str(binary), "--data-dir", str(data_dir), "--port", str(port)],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        assert wait_port(port), "simulator did not listen with --data-dir"
        assert data_dir.is_dir()
        assert (data_dir / "osm_data.img").is_file()
        assert (data_dir / "device_root.bin").is_file()
    finally:
        if proc_alive(proc.pid):
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(timeout=3)


def test_tcp_listening_checks_listen_state_without_connecting():
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    try:
        assert tcp_listening(port)
        listener.settimeout(0.1)
        try:
            conn, _ = listener.accept()
            conn.close()
            raise AssertionError("tcp_listening opened a client connection")
        except socket.timeout:
            pass
    finally:
        listener.close()
    assert not tcp_listening(port)


def test_tail_file_reads_only_requested_tail(tmp_path):
    path = tmp_path / "large.log"
    lines = [f"line {i:05d}" for i in range(12000)]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert tail_file(path, 3) == "\n".join(lines[-3:])
    assert tail_file(path, 1) == lines[-1]
    assert tail_file(path, 12000) == "\n".join(lines)
    assert tail_file(path, 12001) == "\n".join(lines)
    assert tail_file(path, 0) == "\n".join(lines)
    assert tail_file(path, -2) == "\n".join(lines[2:])
    assert tail_file(tmp_path / "missing.log", 5) == ""
    crlf = tmp_path / "crlf.log"
    crlf.write_bytes(b"one\r\ntwo\r\nthree\r\n")
    assert tail_file(crlf, 2) == "two\nthree"
    utf8 = tmp_path / "utf8.log"
    utf8.write_text("a\n\u00e9\n\U0001f600\n", encoding="utf-8")
    assert tail_file(utf8, 2) == "\u00e9\n\U0001f600"


def test_run_single_reset_removes_simulator_state(tmp_path, monkeypatch):
    from osm_dev import session

    binary = REPO / "osm" / "build" / "secure_communicator"
    monkeypatch.setattr(session, "ensure_sim", lambda *args, **kwargs: binary)
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0)

    monkeypatch.setattr(session.subprocess, "run", fake_run)
    (tmp_path / "osm_data.img").write_bytes(b"data")
    (tmp_path / "device_root.bin").write_bytes(b"root")
    (tmp_path / "device_clock.json").write_text('{"offset":0,"tz_min":0,"tz_set":0}')
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.dat").write_text("keep")
    (tmp_path / "sdcard").symlink_to(outside, target_is_directory=True)
    (tmp_path / "screenshots").mkdir()
    (tmp_path / "screenshots" / "a.bmp").write_bytes(b"bmp")
    (tmp_path / "keep.txt").write_text("keep")

    rc = session.run_single(
        port=19377, data_dir=str(tmp_path), reset=True,
        no_build=True, headless=True,
    )
    assert rc == 0
    for name in (
        "osm_data.img", "device_root.bin", "device_clock.json",
        "sdcard", "screenshots",
    ):
        assert not (tmp_path / name).exists(), name
        assert not (tmp_path / name).is_symlink(), name
    assert (tmp_path / "keep.txt").read_text() == "keep"
    assert (outside / "keep.dat").is_file()
    assert len(calls) == 1
    cmd, kwargs = calls[0]
    assert cmd == [str(binary), "--port", "19377"]
    assert kwargs["cwd"] == str(tmp_path)
    assert kwargs["env"]["SDL_VIDEODRIVER"] == "dummy"


def test_resolve_suites_groups_dedupe_and_unknown():
    from osm_dev.test_runner import (
        SUITE_DESCRIPTIONS, SUITE_GROUPS, resolve_suites,
    )

    for group, members in SUITE_GROUPS.items():
        assert members
        for member in members:
            assert member in SUITE_DESCRIPTIONS or member in SUITE_GROUPS, (
                group, member
            )
    assert resolve_suites([]) == resolve_suites(["standard"])
    assert resolve_suites(["quick"]) == [
        "tooling", "node", "bridge", "builtin", "fido2",
    ]
    assert resolve_suites(["node", "quick", "node", "builtin"]) == [
        "node", "tooling", "bridge", "builtin", "fido2",
    ]
    resolved_all = resolve_suites(["all"])
    assert len(resolved_all) == len(set(resolved_all))
    for name in resolve_suites(["standard"]) + ["asan", "qemu"]:
        assert name in resolved_all
    with pytest.raises(ToolError, match="Unknown test suite 'bogus'"):
        resolve_suites(["bogus"])
    with pytest.raises(ToolError, match="Choose from:"):
        resolve_suites(["standard", "bogus"])


def test_cli_rejects_mutually_exclusive_firmware_profiles(capsys):
    from osm_dev.cli import _build_parser

    with pytest.raises(SystemExit) as exc:
        _build_parser().parse_args(["firmware", "build", "--prod", "--qemu"])
    assert exc.value.code == 2
    assert "not allowed with argument" in capsys.readouterr().err


def test_udev_rule_looks_valid():
    rule = REPO / "tools" / "udev" / "99-osm-esp32s3.rules"
    text = rule.read_text()
    assert 'idVendor}=="303a"' in text
    assert 'idProduct}=="1001"' in text
    assert 'idProduct}=="8053"' in text
    assert 'SUBSYSTEM!="usb|tty|hidraw|input"' in text
    assert 'GROUP="plugdev"' in text
    if shutil.which("udevadm"):
        res = subprocess.run(["udevadm", "verify", str(rule)],
                             text=True, capture_output=True)
        assert res.returncode == 0, res.stdout + res.stderr


def test_custom_update_key_table_generator(tmp_path):
    ci_dir = str(REPO / "tools" / "ci")
    if ci_dir not in sys.path:
        sys.path.insert(0, ci_dir)
    import gen_update_keys as guk

    key_a = "11" * 32
    key_b = "AA" * 32
    parsed = guk.parse_update_keys(
        "# owner key table\n"
        f"alice={key_a}\n"
        f"  {key_b.lower()}  # bare key auto-labelled key2\n")
    assert [label for label, _ in parsed] == ["alice", "key2"]
    assert parsed[0][1] == bytes.fromhex(key_a)
    assert parsed[1][1] == bytes.fromhex(key_b)

    header = guk.render_header(parsed, "owner.conf")
    assert '#define OSM_FW_UPDATE_KEYS_LABEL "custom"' in header
    assert '0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11' in header
    assert '{ "alice", {' in header and '{ "key2", {' in header
    assert "OSM_FW_UPDATE_KEY_COUNT" in header

    for bad in (
        "",
        "# only comments\n",
        "alice=1234\n",
        "bad!label=" + key_a + "\n",
        "alice=" + key_a + "\nother=" + key_a + "\n",
        f"alice={key_a}\n" * 2,
        "".join(f"k{i}={i:02x}" * 0 + f"k{i}=" + f"{i+1:02x}" * 32 + "\n"
                for i in range(9)),
    ):
        with pytest.raises(ValueError):
            guk.parse_update_keys(bad)

    inp = tmp_path / "owner.conf"
    inp.write_text(f"alice={key_a}\n", encoding="utf-8")
    out = tmp_path / "generated.h"
    assert guk.main(["--input", str(inp), "--output", str(out)]) == 0
    first = out.read_text()
    first_mtime = out.stat().st_mtime_ns
    assert guk.main(["--input", str(inp), "--output", str(out)]) == 0
    assert out.stat().st_mtime_ns == first_mtime
    assert out.read_text() == first

    bad_in = tmp_path / "bad.conf"
    bad_in.write_text("alice=nothex\n", encoding="utf-8")
    assert guk.main(["--input", str(bad_in), "--output", str(tmp_path / "x.h")]) == 1


def test_owner_init_bundle_generation(tmp_path):
    script = REPO / "tools" / "osm_dev" / "owner_init.py"
    out = tmp_path / "owner-bundle"
    res = subprocess.run(
        ["uv", "run", "--with", "pynacl", "--no-project", "python3",
         str(script), "--out", str(out), "--label", "alice",
         "--no-secure-boot-key", "--with-device-root-key"],
        cwd=REPO, text=True, capture_output=True, timeout=60)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "public key" in res.stdout
    assert "update seed" in res.stdout

    assert stat.S_IMODE(out.stat().st_mode) == 0o700
    expected_modes = {
        "update_signing_key.hex": 0o600,
        "update_keys.conf": 0o600,
        "hmac_up_key.bin": 0o600,
        "README.txt": 0o600,
    }
    for name, mode in expected_modes.items():
        path = out / name
        assert path.is_file(), name
        assert stat.S_IMODE(path.stat().st_mode) == mode, name
    assert not (out / "secure_boot_signing_key.pem").exists()
    seed_lines = [line for line in (out / "update_signing_key.hex").read_text().splitlines()
                  if line and not line.startswith("#")]
    assert len(seed_lines) == 1 and len(seed_lines[0]) == 64
    assert bytes.fromhex(seed_lines[0]) not in (out / "README.txt").read_bytes()
    assert seed_lines[0] not in res.stdout
    assert len((out / "hmac_up_key.bin").read_bytes()) == 32
    keys_text = (out / "update_keys.conf").read_text()
    ci_dir = str(REPO / "tools" / "ci")
    if ci_dir not in sys.path:
        sys.path.insert(0, ci_dir)
    import gen_update_keys as guk
    parsed = guk.parse_update_keys(keys_text)
    assert parsed[0][0] == "alice" and len(parsed[0][1]) == 32
    readme = (out / "README.txt").read_text()
    assert "--update-keys-file" in readme and "--key-file" in readme
    assert "never reuse" in readme.lower()

    # Refuse to overwrite an existing non-empty bundle directory.
    res2 = subprocess.run(
        ["uv", "run", "--with", "pynacl", "--no-project", "python3",
         str(script), "--out", str(out), "--no-secure-boot-key"],
        cwd=REPO, text=True, capture_output=True, timeout=60)
    assert res2.returncode == 1 and "not empty" in res2.stderr

    # A Secure Boot key generation failure must not leave a partial bundle.
    fake = tmp_path / "fake_espsecure.py"
    fake.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(3)\n")
    fake.chmod(0o755)
    failed_out = tmp_path / "failed-bundle"
    res3 = subprocess.run(
        ["uv", "run", "--with", "pynacl", "--no-project", "python3",
         str(script), "--out", str(failed_out), "--espsecure", str(fake),
         "--with-device-root-key"],
        cwd=REPO, text=True, capture_output=True, timeout=60)
    assert res3.returncode == 1 and "failed to generate Secure Boot key" in res3.stderr
    assert not failed_out.exists()
    existing_empty = tmp_path / "existing-empty"
    existing_empty.mkdir()
    res4 = subprocess.run(
        ["uv", "run", "--with", "pynacl", "--no-project", "python3",
         str(script), "--out", str(existing_empty), "--espsecure", str(fake)],
        cwd=REPO, text=True, capture_output=True, timeout=60)
    assert res4.returncode == 1
    assert existing_empty.is_dir() and not any(existing_empty.iterdir())


def test_fw_pack_keygen_and_inspect_safety(tmp_path):
    script = REPO / "tools" / "osm_dev" / "fw_pack.py"

    def run(args, check=True):
        res = subprocess.run(
            ["uv", "run", "--with", "pynacl", "--no-project", "python3",
             str(script), *args],
            cwd=REPO, text=True, capture_output=True, timeout=60)
        if check:
            assert res.returncode == 0, res.stdout + res.stderr
        return res

    key = tmp_path / "owner_seed.hex"
    res = run(["keygen", "--output", str(key), "--public-hex"])
    pub1 = res.stdout.strip()
    assert len(pub1) == 64 and stat.S_IMODE(key.stat().st_mode) == 0o600
    original = key.read_bytes()
    res = run(["keygen", "--output", str(key)], check=False)
    assert res.returncode == 1 and "already exists" in res.stderr
    assert key.read_bytes() == original
    pub2 = run(["keygen", "--output", str(key), "--force",
                "--public-hex"]).stdout.strip()
    assert pub2 != pub1 and "already exists" not in pub2

    # Small fake package for inspect behavior (pack does not validate image).
    img = tmp_path / "img.bin"
    img.write_bytes(b"\xe9" + b"\x00" * 63)
    pkg = tmp_path / "pkg.osmfw"
    run(["pack", "--image", str(img), "--output", str(pkg),
         "--version", "0.2.0", "--dev-key"])
    res = run(["inspect", str(pkg)], check=False)
    assert res.returncode == 2 and "requires --pubkey-hex" in res.stderr
    for bad_pub in ("abcd", "aa" * 33, "aa " + "bb" * 31):
        res = run(["inspect", str(pkg), "--pubkey-hex", bad_pub], check=False)
        assert res.returncode == 2, bad_pub
        assert "must be 64 hex characters" in res.stderr, bad_pub
    zero_pkg = tmp_path / "zero-sec.osmfw"
    res = run(["pack", "--image", str(img), "--output", str(zero_pkg),
               "--version", "0.2.0", "--dev-key", "--secure-version", "0"],
              check=False)
    assert res.returncode == 2 and "secure_version must be" in res.stderr
    assert not zero_pkg.exists()
    res = run(["inspect", str(pkg), "--dev-key"])
    import json
    meta = json.loads(res.stdout)
    assert meta["signature_verified"] is True
    res = run(["inspect", str(pkg), "--parse-only"])
    assert json.loads(res.stdout)["signature_verified"] is False
    blob = bytearray(pkg.read_bytes())
    blob[-1] ^= 1
    bad = tmp_path / "bad.osmfw"
    bad.write_bytes(bytes(blob))
    res = run(["inspect", str(bad), "--dev-key"], check=False)
    assert res.returncode == 1 and "verification failed" in res.stderr

    # pack reports malformed input/output paths cleanly and enforces the
    # ES3C35P 2 MiB OTA slot limit before signing.
    res = run(["pack", "--image", str(tmp_path / "missing.bin"),
               "--output", str(tmp_path / "missing.osmfw"),
               "--version", "0.2.0", "--dev-key"], check=False)
    assert res.returncode == 2 and "cannot read image" in res.stderr, res.stderr
    huge = tmp_path / "huge.bin"
    huge.write_bytes(b"\xe9" + b"\x00" * 0x200000)
    res = run(["pack", "--image", str(huge),
               "--output", str(tmp_path / "huge.osmfw"),
               "--version", "0.2.0", "--dev-key"], check=False)
    assert res.returncode == 2 and "OTA slot limit" in res.stderr, res.stderr
    assert not (tmp_path / "huge.osmfw").exists()
    nested = tmp_path / "nested" / "dir" / "out.osmfw"
    run(["pack", "--image", str(img), "--output", str(nested),
         "--version", "0.2.0", "--dev-key"])
    assert nested.is_file()


def test_pack_firmware_checks_image_and_trust_table(tmp_path):
    script = REPO / "tools" / "ci" / "pack_firmware.py"
    version = (REPO / "VERSION").read_text().strip()
    sec = int((REPO / "SECURITY_VERSION").read_text().strip())
    img = tmp_path / "osm_firmware.bin"
    raw = bytearray(4096)
    raw[0] = 0xE9
    struct.pack_into("<I", raw, 32, 0xABCD5432)
    struct.pack_into("<I", raw, 36, sec)
    raw[48:48 + len(version)] = version.encode()
    raw[80:80 + len("osm_firmware")] = b"osm_firmware"
    img.write_bytes(bytes(raw))
    out = tmp_path / "dev.osmfw"
    res = subprocess.run(
        ["uv", "run", "--with", "pynacl", "--no-project", "python3",
         str(script), "--profile", "dev", "--image", str(img),
         "--out", str(out)],
        cwd=REPO, text=True, capture_output=True, timeout=60)
    assert res.returncode == 0, res.stdout + res.stderr
    assert out.is_file()

    # The dev seed is not trusted by the built-in production trust table.
    bad = tmp_path / "prod-bad.osmfw"
    res = subprocess.run(
        ["uv", "run", "--with", "pynacl", "--no-project", "python3",
         str(script), "--profile", "prod", "--image", str(img),
         "--out", str(bad), "--key-file",
         str(REPO / "tools" / "osm_dev" / "dev_fw_signing_key.hex")],
        cwd=REPO, text=True, capture_output=True, timeout=60)
    assert res.returncode != 0 and "not present in the firmware update trust table" in res.stderr
    assert not bad.exists()

    # A custom public table allows the owner key for a custom-key image.
    pub_res = subprocess.run(
        ["uv", "run", "--with", "pynacl", "--no-project", "python3",
         "-c", "import sys; sys.path.insert(0, 'tools'); from osm_dev import fw_pack; "
               "print(fw_pack.public_key_bytes(fw_pack._read_key_text("
               "fw_pack.DEV_KEY_FILE.read_text())).hex())"],
        cwd=REPO, text=True, capture_output=True, timeout=60)
    assert pub_res.returncode == 0, pub_res.stderr
    keys = tmp_path / "update_keys.conf"
    keys.write_text(f"owner={pub_res.stdout.strip()}\n")
    ok = tmp_path / "owner.osmfw"
    res = subprocess.run(
        ["uv", "run", "--with", "pynacl", "--no-project", "python3",
         str(script), "--profile", "prod", "--image", str(img),
         "--out", str(ok), "--key-file",
         str(REPO / "tools" / "osm_dev" / "dev_fw_signing_key.hex"),
         "--update-keys-file", str(keys)],
        cwd=REPO, text=True, capture_output=True, timeout=60)
    assert res.returncode == 0, res.stdout + res.stderr
    assert ok.is_file()

    # SECURITY_VERSION must exist and be a positive integer; package build
    # requires an explicit secure_version.
    probe_script = tmp_path / "security_probe.py"
    probe_script.write_text(
        "import sys, tempfile\n"
        "from pathlib import Path\n"
        "sys.path.insert(0, 'tools')\n"
        "from osm_dev import fw_pack as fp\n"
        "old = fp.SECURITY_VERSION_FILE\n"
        "d = Path(tempfile.mkdtemp())\n"
        "try:\n"
        "    fp.SECURITY_VERSION_FILE = d / 'missing'\n"
        "    try:\n"
        "        fp._read_security_version()\n"
        "    except ValueError as exc:\n"
        "        assert 'positive integer' in str(exc), exc\n"
        "    else:\n"
        "        raise AssertionError('missing SECURITY_VERSION accepted')\n"
        "    bad = d / 'bad'\n"
        "    bad.write_text('0\\n')\n"
        "    fp.SECURITY_VERSION_FILE = bad\n"
        "    try:\n"
        "        fp._read_security_version()\n"
        "    except ValueError as exc:\n"
        "        assert '>= 1' in str(exc), exc\n"
        "    else:\n"
        "        raise AssertionError('zero SECURITY_VERSION accepted')\n"
        "finally:\n"
        "    fp.SECURITY_VERSION_FILE = old\n"
        "try:\n"
        "    fp.build_package(b'x', version='0.2.1', build='b',\n"
        "                     board='es3c35p', seed=bytes(32))\n"
        "except TypeError:\n"
        "    pass\n"
        "else:\n"
        "    raise AssertionError('missing secure_version accepted')\n",
        encoding="utf-8")
    probe = subprocess.run(
        ["uv", "run", "--with", "pynacl", "--no-project", "python3",
         str(probe_script)],
        cwd=REPO, text=True, capture_output=True, timeout=60)
    assert probe.returncode == 0, probe.stdout + probe.stderr

    # Enforce the ES3C35P 2 MB OTA slot limit for dev and production.
    huge = tmp_path / "huge.bin"
    huge.write_bytes(raw + b"\x00" * 0x200000)
    res = subprocess.run(
        ["uv", "run", "--with", "pynacl", "--no-project", "python3",
         str(script), "--profile", "dev", "--image", str(huge),
         "--out", str(tmp_path / "huge.osmfw")],
        cwd=REPO, text=True, capture_output=True, timeout=60)
    assert res.returncode != 0 and "OTA slot limit" in res.stderr
    huge_prod = tmp_path / "huge-prod.bin"
    huge_prod.write_bytes(raw + b"\x00" * 0x200000)
    res = subprocess.run(
        ["uv", "run", "--with", "pynacl", "--no-project", "python3",
         str(script), "--profile", "prod", "--image", str(huge_prod),
         "--out", str(tmp_path / "huge-prod.osmfw"), "--key-file",
         str(REPO / "tools" / "osm_dev" / "dev_fw_signing_key.hex"),
         "--update-keys-file", str(keys)],
        cwd=REPO, text=True, capture_output=True, timeout=60)
    assert res.returncode != 0 and "OTA slot limit" in res.stderr


def test_firmware_helper_defaults(tmp_path):
    from osm_dev import firmware

    fw_root = tmp_path / "firmware"
    fw_root.mkdir()
    for name in (
        "sdkconfig.defaults",
        "sdkconfig.qemu.defaults",
        "sdkconfig.production.defaults",
    ):
        (fw_root / name).write_text("")

    qemu_sdkconfig, qemu_defaults = firmware._defaults_paths(
        "qemu", None, firmware_dir=fw_root
    )
    assert qemu_sdkconfig == fw_root / "sdkconfig.qemu"
    assert "sdkconfig.qemu.defaults" in qemu_defaults
    dev_sdkconfig, dev_defaults = firmware._defaults_paths(
        "dev", None, firmware_dir=fw_root
    )
    assert dev_sdkconfig == fw_root / "sdkconfig"
    assert dev_defaults == str(fw_root / "sdkconfig.defaults")

    with pytest.raises(ToolError):
        firmware._defaults_paths("prod", None, firmware_dir=fw_root)
    key = tmp_path / "key.pem"
    key.write_text("test")
    prod_sdkconfig, prod_defaults = firmware._defaults_paths(
        "prod", key, firmware_dir=fw_root
    )
    assert prod_sdkconfig == fw_root / "sdkconfig.prod"
    assert "sdkconfig.production.defaults" in prod_defaults
    overlay = fw_root / "sdkconfig.prod.signing"
    assert overlay.is_file()
    assert overlay.read_text() == (
        f'CONFIG_SECURE_BOOT_SIGNING_KEY="{key.resolve()}"\n'
    )
    assert str(overlay) in prod_defaults

    prod_cfg = (REPO / "firmware" / "sdkconfig.production.defaults").read_text()
    for required in (
            "CONFIG_SECURE_BOOT=y",
            "CONFIG_SECURE_BOOT_V2_ENABLED=y",
            "CONFIG_SECURE_FLASH_ENCRYPTION_MODE_RELEASE=y",
            "CONFIG_SECURE_DISABLE_ROM_DL_MODE=y",
            "CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK=y",
            "CONFIG_APP_REPRODUCIBLE_BUILD=y",
            "CONFIG_OSM_REQUIRE_EFUSE_ROOT=y",
            "CONFIG_ESP_CONSOLE_NONE=y",
            "CONFIG_ESP_CONSOLE_SECONDARY_NONE=y",
            "CONFIG_LOG_DEFAULT_LEVEL_NONE=y"):
        assert required in prod_cfg, required
    assert "# CONFIG_OSM_DEBUG_UI is not set" in prod_cfg
    dev_cfg = (REPO / "firmware" / "sdkconfig.defaults").read_text()
    assert "CONFIG_ESP_TASK_WDT_PANIC=y" in dev_cfg
    assert "CONFIG_COMPILER_STACK_CHECK_MODE_NORM=y" in dev_cfg


def test_flash_firmware_uses_single_build_flash_invocation(tmp_path, monkeypatch):
    from osm_dev import firmware

    build_dir = tmp_path / "firmware" / "build"
    build_dir.mkdir(parents=True)
    (build_dir / "osm_firmware.bin").write_bytes(b"bin")
    (build_dir / "osm_firmware.elf").write_bytes(b"elf")
    sdkconfig = build_dir / "sdkconfig"
    sdkconfig.write_text("")
    port = tmp_path / "ttyACM0"
    port.write_text("")
    monkeypatch.setattr(firmware, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(firmware, "_require_port", lambda arg: port)
    monkeypatch.setattr(firmware, "_check_port_access", lambda p: None)
    monkeypatch.setattr(
        firmware, "_prepare_firmware_build",
        lambda *args, **kwargs: (build_dir, ["-B", str(build_dir)], sdkconfig),
    )
    calls = []

    def fake_run_in_idf(argv, **kwargs):
        calls.append((argv, kwargs.get("cwd")))
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(firmware, "run_in_idf", fake_run_in_idf)
    assert firmware.flash_firmware(port_arg=str(port), build=True) == 0
    assert len(calls) == 1
    argv, cwd = calls[0]
    assert argv == [
        "idf.py", "-B", str(build_dir), "build", "flash", "-p", str(port),
    ]
    assert cwd == firmware.FIRMWARE_DIR

    calls.clear()
    assert firmware.flash_firmware(port_arg=str(port), build=False) == 0
    assert calls == [(
        ["idf.py", "-B", "build", "-p", str(port), "flash"],
        firmware.FIRMWARE_DIR,
    )]


def test_firmware_idf_probe():
    from osm_dev import firmware

    if firmware.find_idf() is None:
        pytest.skip("ESP-IDF not installed on this machine")
    assert firmware.find_idf() is not None
    probe = firmware.idf_probe()
    assert probe and probe.get("OPENOCD"), "OpenOCD expected in ESP-IDF tools"
    assert probe.get("GDB"), "Xtensa GDB expected in ESP-IDF tools"


def test_firmware_idf_probe_caches_failure_as_none(monkeypatch):
    from osm_dev import firmware

    monkeypatch.setattr(firmware, "_IDF_PROBE_CACHE", None)
    monkeypatch.setattr(
        firmware, "find_idf",
        lambda: firmware.IdfEnv(Path("/fake/idf"), Path("/fake/tools")))
    calls = []
    outputs = ["EXPORT=FAIL\n", "GDB=/bin/gdb\nOPENOCD=/bin/openocd\n"]

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        return subprocess.CompletedProcess(
            cmd, 0, stdout=outputs[len(calls) - 1], stderr="")

    monkeypatch.setattr(firmware, "run_command", fake_run)
    assert firmware.idf_probe() is None
    assert firmware.idf_probe() is None
    assert len(calls) == 1
    assert firmware._IDF_PROBE_CACHE == {}
    probe = firmware.idf_probe(force=True)
    assert probe and probe.get("GDB") == "/bin/gdb" and len(calls) == 2
    assert firmware.idf_probe() is probe and len(calls) == 2


def test_production_signing_key_pem_contents_not_echoed(monkeypatch):
    from osm_dev import firmware

    pem = "-----BEGIN PRIVATE KEY-----\nSECRET-MATERIAL\nEND"
    with pytest.raises(ToolError) as exc:
        firmware._defaults_paths("prod", Path(pem))
    msg = str(exc.value)
    assert "SECRET-MATERIAL" not in msg and "BEGIN PRIVATE" not in msg, msg

    monkeypatch.setattr(
        firmware, "find_idf",
        lambda: firmware.IdfEnv(Path("/fake/idf"), Path("/fake/tools")))
    monkeypatch.setenv("OSM_PRODUCTION_SIGNING_KEY", pem)
    with pytest.raises(ToolError) as exc2:
        firmware._prepare_firmware_build("prod", None, None)
    msg2 = str(exc2.value)
    assert "SECRET-MATERIAL" not in msg2 and "BEGIN PRIVATE" not in msg2, msg2


def test_qemu_build_command_passes_extra_args_as_single_value():
    from osm_dev import firmware

    args, _ = firmware.qemu_build_command("-serial mon:stdio")
    assert args.count("--qemu-extra-args") == 1
    idx = args.index("--qemu-extra-args")
    assert args[idx + 1] == "-m 8M -serial mon:stdio"
    assert len(args) == idx + 2
    black, _ = firmware.qemu_build_command()
    bi = black.index("--qemu-extra-args")
    assert black[bi + 1] == "-m 8M"
    with pytest.raises(ToolError):
        firmware.qemu_build_command(["bad"])


def test_stop_session_does_not_unlink_replacement_session(tmp_path, monkeypatch):
    from osm_dev import session as sess

    old = {
        "version": 1, "id": "old", "created_at": 1,
        "devices": [{
            "role": "sim", "name": "Alice", "slug": "alice",
            "pid": 111, "pgid": 111, "cmdline_hint": "x",
        }],
        "web": None, "ports": [19200],
    }
    new = {
        "version": 1, "id": "new", "created_at": 2,
        "devices": [{
            "role": "sim", "name": "Alice", "slug": "alice",
            "pid": 222, "pgid": 222, "cmdline_hint": "x",
        }],
        "web": None, "ports": [19200],
    }
    session_file = tmp_path / "session.json"
    session_file.write_text("{}")
    current = {"value": old}
    stopped = []
    monkeypatch.setattr(sess, "session_path", lambda: session_file)
    monkeypatch.setattr(sess, "load_session", lambda: current["value"])

    def stop_entries(entries):
        stopped.extend(e["pid"] for e in entries)
        current["value"] = new

    monkeypatch.setattr(sess, "_stop_entries", stop_entries)
    # The replacement lands while we are stopping old process groups.
    sess.stop_session(quiet=True)
    assert stopped == [111]
    assert session_file.is_file()
    # A second call: file belongs to new, so new must be stopped/removed.
    assert sess.stop_session(quiet=True) is True
    assert stopped == [111, 222]
    assert not session_file.exists()


def test_qemu_marker_tracker_requires_zero_failures_and_expected_counts():
    from osm_dev import firmware

    def run(lines):
        tracker = firmware.QemuTestTracker()
        for line in lines:
            if tracker.feed(line):
                break
        assert tracker.result_seen
        return tracker.validation_error()

    good = [
        "OSM_QEMU_TEST:PHASE1_PASS pass=47 fail=0",
        "OSM_QEMU_TEST:PHASE2_PASS pass=69 fail=0",
        "OSM_QEMU_TEST:PHASE3_PASS pass=12 fail=0",
        "OSM_QEMU_TEST:RESULT:PASS pass=128 fail=0",
    ]
    assert run(good) is None
    # pass=0 is not accepted, even with a PASS token.
    assert "expected 128" in run([
        "OSM_QEMU_TEST:PHASE1_PASS pass=0 fail=0",
        "OSM_QEMU_TEST:PHASE2_PASS pass=0 fail=0",
        "OSM_QEMU_TEST:PHASE3_PASS pass=0 fail=0",
        "OSM_QEMU_TEST:RESULT:PASS pass=0 fail=0",
    ])
    # Any failure count invalidates a PASS marker.
    err = run([
        "OSM_QEMU_TEST:PHASE1_PASS pass=47 fail=0",
        "OSM_QEMU_TEST:PHASE2_PASS pass=69 fail=0",
        "OSM_QEMU_TEST:PHASE3_PASS pass=12 fail=0",
        "OSM_QEMU_TEST:RESULT:PASS pass=128 fail=1",
    ])
    assert err and "fail=1" in err, err
    # Phase failure and missing/mismatched phase counts also fail.
    err = run([
        "OSM_QEMU_TEST:PHASE1_PASS pass=47 fail=1",
        "OSM_QEMU_TEST:PHASE2_PASS pass=69 fail=0",
        "OSM_QEMU_TEST:PHASE3_PASS pass=12 fail=0",
        "OSM_QEMU_TEST:RESULT:PASS pass=128 fail=0",
    ])
    assert err and "PHASE1_PASS" in err and "fail=1" in err, err
    err = run([
        "OSM_QEMU_TEST:PHASE1_PASS pass=47 fail=0",
        "OSM_QEMU_TEST:PHASE2_PASS pass=69 fail=0",
        "OSM_QEMU_TEST:RESULT:PASS pass=128 fail=0",
    ])
    assert err and "missing phase" in err, err
    err = run([
        "OSM_QEMU_TEST:PHASE1_PASS pass=47 fail=0",
        "OSM_QEMU_TEST:PHASE2_PASS pass=69 fail=0",
        "OSM_QEMU_TEST:PHASE3_PASS pass=11 fail=0",
        "OSM_QEMU_TEST:RESULT:PASS pass=128 fail=0",
    ])
    assert err and "sum to 127" in err, err
    # Legacy markers without counts or explicit FAIL are rejected.
    err = run([
        "OSM_QEMU_TEST:RESULT:PASS pass=128",
    ])
    assert err and "missing pass/fail" in err, err
    err = run([
        "OSM_QEMU_TEST:PHASE1_PASS pass=47 fail=0",
        "OSM_QEMU_TEST:PHASE2_PASS pass=69 fail=0",
        "OSM_QEMU_TEST:PHASE3_PASS pass=12 fail=0",
        "OSM_QEMU_TEST:RESULT:FAIL pass=128 fail=2",
    ])
    assert err and "RESULT:FAIL" in err, err


def test_foreground_cleanup_stops_only_its_own_session(tmp_path, monkeypatch):
    from osm_dev import session as sess

    old = {
        "version": 1, "id": "old-session", "created_at": 1,
        "devices": [{
            "role": "sim", "name": "Alice", "slug": "alice",
            "pid": 111, "pgid": 111, "cmdline_hint": "secure_communicator",
            "log": str(tmp_path / "alice.log"),
        }],
        "web": None, "ports": [19200], "web_url": None,
    }
    new = {
        "version": 1, "id": "new-session", "created_at": 2,
        "devices": [{
            "role": "sim", "name": "Alice", "slug": "alice",
            "pid": 222, "pgid": 222, "cmdline_hint": "secure_communicator",
            "log": str(tmp_path / "alice2.log"),
        }],
        "web": None, "ports": [19200], "web_url": None,
    }
    (tmp_path / "alice.log").write_text("")
    session_file = tmp_path / "session.json"
    session_file.write_text("{}")
    stopped: list[int] = []
    monkeypatch.setattr(sess, "session_path", lambda: session_file)
    monkeypatch.setattr(sess, "load_session", lambda: new)
    monkeypatch.setattr(sess, "_stop_entries",
                        lambda entries: stopped.extend(e["pid"] for e in entries))
    monkeypatch.setattr(sess, "_process_expected", lambda entry: False)

    class DummyThread:
        def join(self, timeout=None):
            pass

    monkeypatch.setattr(sess, "_follower_thread",
                        lambda *a, **k: DummyThread())
    assert sess.run_foreground(old) == 0
    # Only the exiting session's process was stopped; the replacement
    # session and its state file were left untouched.
    assert stopped == [111], stopped
    assert session_file.is_file()

    # When the on-disk session is still ours, cleanup removes the file too.
    monkeypatch.setattr(sess, "load_session", lambda: old)
    assert sess.stop_session(quiet=True, expected=old) is True
    assert stopped == [111, 111], stopped
    assert not session_file.exists()


def test_session_rejects_web_port_overlap_and_no_web_conflict(tmp_path, monkeypatch):
    from osm_dev import session as sess

    with pytest.raises(ToolError, match="cannot be combined with --no-web"):
        sess.start_session(count=1, no_web=True, web_port=8787, no_build=True)

    state_root = tmp_path / "state"
    monkeypatch.setattr(sess, "_check_display", lambda headless: None)
    monkeypatch.setattr(sess, "ensure_sim",
                        lambda variant, build=True: Path("/bin/true"))
    monkeypatch.setattr(sess, "load_session", lambda: None)
    monkeypatch.setattr(sess, "state_root", lambda: state_root)
    monkeypatch.setattr(sess, "session_path",
                        lambda: state_root / "session.json")
    monkeypatch.setattr(sess, "_find_free_port_range",
                        lambda count, port_base: [19200, 19201])

    def no_spawn(*args, **kwargs):
        raise AssertionError("spawn must not run after port validation error")

    monkeypatch.setattr(sess.subprocess, "Popen", no_spawn)
    with pytest.raises(ToolError, match="conflicts with simulator TCP port"):
        sess.start_session(count=2, port_base=19201, web_port=19201,
                           no_build=True)


def test_session_start_status_logs_and_stop(tmp_path):
    binary = REPO / "osm" / "build" / "secure_communicator"
    if not binary.is_file():
        res = run_dev(["build", "sim"], timeout=180)
        assert res.returncode == 0, res.stdout + res.stderr
    state_dir = tmp_path / "state"
    web_port = pick_free_port(8790)
    env = {"OSM_DEV_STATE_DIR": str(state_dir)}
    started = False
    try:
        res = run_dev([
            "up", "--detach", "--headless", "--no-open", "--no-build",
            "--count", "2", "--web-port", str(web_port),
        ], env=env, timeout=30)
        assert res.returncode == 0, res.stdout + res.stderr
        started = True
        session_file = state_dir / "session.json"
        assert session_file.is_file()
        session = json.loads(session_file.read_text())
        assert len(session["devices"]) == 2
        ports = [int(d["port"]) for d in session["devices"]]
        assert all(port_open(p) for p in ports)
        assert session["web_url"] == f"http://127.0.0.1:{web_port}/"
        with urllib.request.urlopen(
                f"http://127.0.0.1:{web_port}/api/devices", timeout=3) as resp:
            devices = json.loads(resp.read().decode())["devices"]
        assert set(ports).issubset({int(d["port"]) for d in devices})

        res = run_dev(["status"], env=env)
        assert res.returncode == 0
        assert "running" in res.stdout and "Alice" in res.stdout

        res = run_dev(["logs", "alice", "--lines", "5"], env=env)
        assert res.returncode == 0
        assert "--- Alice" in res.stdout

        # A single simulator launcher should also build/use the same binary.
        res = run_dev(["run", "--help"])
        assert res.returncode == 0 and "--data-dir" in res.stdout
    finally:
        if started:
            res = run_dev(["down"], env=env, timeout=15)
            assert res.returncode == 0
    assert not (state_dir / "session.json").exists()
    assert not any(port_open(p) for p in ports)
    res = run_dev(["status"], env=env)
    assert res.returncode == 0
    assert "No active OSM dev session" in res.stdout


def test_stage_web_includes_totp_and_vendored_qr_assets(tmp_path, capsys):
    import stage_web

    out = tmp_path / "site"
    assert stage_web.main(["--out", str(out)]) == 0
    for name in (
        "index.html", "styles.css", "app.js", "protocol.js",
        "transports.js", "firmware.js", "totp.js",
        "vendor/jsQR.js", "vendor/JSQR_LICENSE.txt", "vendor/README.md",
    ):
        assert (out / name).is_file(), name
    index = (out / "index.html").read_text()
    assert './vendor/jsQR.js' in index and './app.js' in index
    assert "Apache License" in (out / "vendor" / "JSQR_LICENSE.txt").read_text()
    app = (out / "app.js").read_text()
    assert './totp.js' in app
    # Refuses to stage into the repository itself.
    capsys.readouterr()
    with pytest.raises(SystemExit) as exc:
        stage_web.main(["--out", str(REPO)])
    assert exc.value.code == 2
    assert "refusing to stage into protected directory" in capsys.readouterr().err

    # Other repository source trees must not be wiped either.
    fake_repo = tmp_path / "fake_repo"
    docs_dir = fake_repo / "docs"
    docs_dir.mkdir(parents=True)
    marker = docs_dir / "keep.md"
    marker.write_text("keep\n", encoding="utf-8")
    old_root = stage_web.REPO_ROOT
    stage_web.REPO_ROOT = fake_repo
    try:
        for target in (docs_dir, fake_repo / "firmware",
                       fake_repo / "osm" / "src"):
            with pytest.raises(SystemExit) as exc:
                stage_web.main(["--source", str(REPO / "companion-app"),
                                "--out", str(target)])
            assert exc.value.code == 2
        assert marker.read_text(encoding="utf-8") == "keep\n"
    finally:
        stage_web.REPO_ROOT = old_root


def test_stage_web_rejects_git_root_files_and_symlink_sources(tmp_path, capsys):
    import stage_web

    fake_repo = tmp_path / "repo"
    for rel in (".git/config", "VERSION", "dev", "docs/keep.md"):
        path = fake_repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("keep\n", encoding="utf-8")
    old_root = stage_web.REPO_ROOT
    stage_web.REPO_ROOT = fake_repo
    try:
        for target in (fake_repo / ".git", fake_repo / "VERSION",
                       fake_repo / "dev"):
            capsys.readouterr()
            with pytest.raises(SystemExit) as exc:
                stage_web.main(["--source", str(REPO / "companion-app"),
                                "--out", str(target)])
            assert exc.value.code == 2
            assert "refusing to stage into protected directory" in capsys.readouterr().err
        assert (fake_repo / ".git/config").read_text() == "keep\n"
        assert (fake_repo / "VERSION").read_text() == "keep\n"
        assert (fake_repo / "dev").read_text() == "keep\n"

        # A symlinked static file must not leak outside source.
        src = tmp_path / "web"
        shutil.copytree(REPO / "companion-app", src)
        secret = tmp_path / "secret.txt"
        secret.write_text("do-not-stage\n", encoding="utf-8")
        (src / "app.js").unlink()
        (src / "app.js").symlink_to(secret)
        out = tmp_path / "site"
        capsys.readouterr()
        with pytest.raises(SystemExit) as exc:
            stage_web.main(["--source", str(src), "--out", str(out)])
        assert exc.value.code == 2
        assert "symlinked" in capsys.readouterr().err
        assert not out.exists()
    finally:
        stage_web.REPO_ROOT = old_root


def test_output_guards_reject_git_and_root_entries_in_firmware_and_catalog(
        tmp_path, monkeypatch):
    import build_release_catalog as brc
    import stage_firmware as sf

    fake_repo = tmp_path / "repo"
    marker = fake_repo / ".git" / "config"
    marker.parent.mkdir(parents=True)
    marker.write_text("keep\n", encoding="utf-8")
    version = fake_repo / "VERSION"
    version.write_text("0.7.3\n", encoding="utf-8")
    releases = tmp_path / "releases.json"
    releases.write_text("[]", encoding="utf-8")

    monkeypatch.setattr(brc, "REPO_ROOT", fake_repo)
    for target in (fake_repo / ".git", fake_repo / "VERSION", fake_repo / "dev"):
        with pytest.raises(SystemExit) as exc:
            brc.main(["--out-dir", str(target),
                      "--releases-file", str(releases)])
        assert exc.value.code == 2
    assert marker.read_text() == "keep\n" and version.read_text() == "0.7.3\n"

    build_dir = tmp_path / "build"
    build_dir.mkdir()
    old_root = sf.REPO_ROOT
    sf.REPO_ROOT = fake_repo
    try:
        for target in (fake_repo / ".git", fake_repo / "VERSION",
                       fake_repo / "dev"):
            with pytest.raises(SystemExit) as exc:
                sf.main(["--profile", "dev", "--build-dir", str(build_dir),
                         "--out", str(target)])
            assert exc.value.code == 2
        assert marker.read_text() == "keep\n" and version.read_text() == "0.7.3\n"
    finally:
        sf.REPO_ROOT = old_root


def test_stage_firmware_rewrites_and_stages_outputs(tmp_path):
    import stage_firmware as sf
    from firmware_assets import (
        IMAGE_ASSETS, image_path_map, staged_elf_file, staged_release_files,
    )

    mapping = image_path_map("dev")
    assert mapping == {
        "osm_firmware.bin": "osm_firmware-dev.bin",
        "bootloader/bootloader.bin": "bootloader-dev.bin",
        "partition_table/partition-table.bin": "partition-table-dev.bin",
        "ota_data_initial.bin": "ota_data_initial-dev.bin",
    }
    assert sf.rewrite_path("osm_firmware.bin", mapping) == "osm_firmware-dev.bin"
    assert sf.rewrite_path(
        "/tmp/build/bootloader/bootloader.bin", mapping
    ) == "bootloader-dev.bin"
    with pytest.raises(ValueError, match="unexpected firmware image path"):
        sf.rewrite_path("unknown.bin", mapping)
    ambiguous = {
        "a/same.bin": "a-out.bin",
        "b/same.bin": "b-out.bin",
    }
    assert sf.rewrite_path("a/same.bin", ambiguous) == "a-out.bin"
    with pytest.raises(ValueError, match="unexpected firmware image path"):
        sf.rewrite_path("c/same.bin", ambiguous)

    flash_args = (
        "--flash_mode dio\n"
        "--flash_freq 80m\n"
        "--flash_size 8MB\n"
        "\n"
        "0x0 bootloader/bootloader.bin\n"
        "0x8000 partition_table/partition-table.bin\n"
        "0x10000 osm_firmware.bin\n"
        "0x20000 ota_data_initial.bin\n"
    )
    rewritten = sf.rewrite_flash_args(flash_args, mapping)
    assert rewritten == (
        "--flash_mode dio\n"
        "--flash_freq 80m\n"
        "--flash_size 8MB\n"
        "\n"
        "0x0 bootloader-dev.bin\n"
        "0x8000 partition-table-dev.bin\n"
        "0x10000 osm_firmware-dev.bin\n"
        "0x20000 ota_data_initial-dev.bin\n"
    )
    with pytest.raises(ValueError, match="unexpected flash_args line"):
        sf.rewrite_flash_args("not-an-offset path.bin\n", mapping)
    with pytest.raises(ValueError, match="flash_args is missing images"):
        sf.rewrite_flash_args("0x10000 osm_firmware.bin\n", mapping)

    flasher_args = {
        "flash_files": {
            "0x0": "bootloader/bootloader.bin",
            "0x8000": "partition_table/partition-table.bin",
            "0x10000": "osm_firmware.bin",
            "0x20000": "ota_data_initial.bin",
        },
        "bootloader": {"file": "bootloader/bootloader.bin", "offset": "0x0"},
        "app": {"file": "osm_firmware.bin", "offset": "0x10000"},
        "partition-table": {
            "file": "partition_table/partition-table.bin",
            "offset": "0x8000",
        },
        "otadata": {"file": "ota_data_initial.bin", "offset": "0x20000"},
        "extra": {"keep": True},
    }
    rewritten_json = sf.rewrite_flasher_args(
        json.dumps(flasher_args), mapping
    )
    data = json.loads(rewritten_json)
    assert data["flash_files"] == {
        "0x0": "bootloader-dev.bin",
        "0x8000": "partition-table-dev.bin",
        "0x10000": "osm_firmware-dev.bin",
        "0x20000": "ota_data_initial-dev.bin",
    }
    assert data["bootloader"]["file"] == "bootloader-dev.bin"
    assert data["app"]["file"] == "osm_firmware-dev.bin"
    assert data["partition-table"]["file"] == "partition-table-dev.bin"
    assert data["otadata"]["file"] == "ota_data_initial-dev.bin"
    assert data["extra"] == {"keep": True}
    assert rewritten_json.endswith("\n")
    with pytest.raises(ValueError, match="has no flash_files map"):
        sf.rewrite_flasher_args("{}", mapping)

    build_dir = tmp_path / "build"
    for src, _ in IMAGE_ASSETS:
        target = build_dir / src
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"image:" + src.encode())
    (build_dir / "osm_firmware.elf").write_bytes(b"\x7fELF-data")
    (build_dir / "flash_args").write_text(flash_args, encoding="utf-8")
    (build_dir / "flasher_args.json").write_text(
        json.dumps(flasher_args), encoding="utf-8"
    )
    out = tmp_path / "staged"
    assert sf.main([
        "--profile", "dev", "--build-dir", str(build_dir),
        "--out", str(out), "--elf",
    ]) == 0
    for name in (*staged_release_files("dev"), staged_elf_file("dev")):
        assert (out / name).is_file(), name
    assert "0x10000 osm_firmware-dev.bin" in (
        out / "flash_args-dev.txt"
    ).read_text()
    assert (out / "osm_firmware-dev.bin").read_bytes() == b"image:osm_firmware.bin"

    with pytest.raises(SystemExit) as exc:
        sf.main([
            "--profile", "dev", "--build-dir", str(tmp_path / "missing"),
            "--out", str(tmp_path / "should-not-exist"),
        ])
    assert exc.value.code == 2

    # Never allow --out to point inside the firmware source tree (it would
    # reset/delete firmware/main or firmware/components before staging).
    fake_repo = tmp_path / "repo"
    src_dir = fake_repo / "firmware" / "main"
    src_dir.mkdir(parents=True)
    marker = src_dir / "keep.c"
    marker.write_text("int main(void){return 0;}\n", encoding="utf-8")
    old_root = sf.REPO_ROOT
    sf.REPO_ROOT = fake_repo
    try:
        for target in (fake_repo / "firmware",
                       fake_repo / "firmware" / "main",
                       fake_repo / "firmware" / "components" / "osm_board"):
            with pytest.raises(SystemExit) as exc:
                sf.main([
                    "--profile", "dev", "--build-dir", str(build_dir),
                    "--out", str(target),
                ])
            assert exc.value.code == 2
        assert marker.read_text(encoding="utf-8") == (
            "int main(void){return 0;}\n")
    finally:
        sf.REPO_ROOT = old_root


def test_fw_pack_explicit_key_file_overrides_environment(tmp_path):
    script = REPO / "tools" / "osm_dev" / "fw_pack.py"

    def run(args, env=None, check=True):
        res = subprocess.run(
            ["uv", "run", "--with", "pynacl", "--no-project", "python3",
             str(script), *args],
            cwd=REPO, env=env, text=True, capture_output=True, timeout=60)
        if check:
            assert res.returncode == 0, res.stdout + res.stderr
        return res

    key_a = tmp_path / "a.hex"
    key_b = tmp_path / "b.hex"
    pub_a = run(["keygen", "--output", str(key_a), "--public-hex"]).stdout.strip()
    pub_b = run(["keygen", "--output", str(key_b), "--public-hex"]).stdout.strip()
    assert pub_a != pub_b
    img = tmp_path / "img.bin"
    img.write_bytes(b"\xe9" + b"\x00" * 63)
    pkg = tmp_path / "pkg.osmfw"
    env = os.environ.copy()
    env["OSM_FW_SIGNING_KEY"] = key_a.read_text().strip()
    res = run([
        "pack", "--image", str(img), "--output", str(pkg),
        "--key-file", str(key_b), "--version", "0.2.0",
    ], env=env)
    assert json.loads(res.stdout)["public_key_hex"] == pub_b
    missing_pkg = tmp_path / "missing-key.osmfw"
    res = run([
        "pack", "--image", str(img), "--output", str(missing_pkg),
        "--key-file", str(tmp_path / "missing.hex"), "--version", "0.2.0",
    ], env=env, check=False)
    assert res.returncode == 2 and "cannot read signing key file" in res.stderr
    assert not missing_pkg.exists()


def test_usb_mode_port_option_after_subcommand(monkeypatch):
    from osm_dev import usb_mode

    seen: list[object] = []
    monkeypatch.setattr(
        usb_mode, "usb_status",
        lambda port=None: (seen.append(port) or {
            "active": "0", "one_shot": "0", "timeout_s": "0", "armed": "0"}))
    assert usb_mode.main(["status", "--port", "/dev/ttyTX"]) == 0
    assert seen[-1] == "/dev/ttyTX"
    assert usb_mode.main(["--port", "/dev/ttyTY", "status"]) == 0
    assert seen[-1] == "/dev/ttyTY"
    monkeypatch.setattr(
        usb_mode, "arm_one_shot",
        lambda port, seconds: (seen.append((port, seconds)) or "OK"))
    assert usb_mode.main(
        ["arm", "--seconds", "60", "--yes", "--port", "/dev/ttyTZ"]) == 0
    assert seen[-1] == ("/dev/ttyTZ", 60)


def test_hw_ui_retries_read_only_query_after_dropped_response(monkeypatch):
    from osm_dev import hw_ui

    ui = object.__new__(hw_ui.FirmwareUi)
    ui.fd = -1
    ui.buf = b""
    ui.raw_log = bytearray()
    sent = []
    replies = iter([TimeoutError("dropped"), "CMD:UI:screen=HOSTS,modals=0\n"])
    monkeypatch.setattr(hw_ui, "_is_read_only_command",
                        hw_ui._is_read_only_command)
    monkeypatch.setattr(hw_ui.time, "sleep", lambda _s: None)

    def fake_drain(_duration):
        ui.buf = b"partial"

    def fake_send(line):
        sent.append(line)

    calls = {"read": 0}

    def fake_read(_timeout):
        calls["read"] += 1
        value = next(replies)
        if isinstance(value, Exception):
            raise value
        return value.rstrip("\n")

    monkeypatch.setattr(ui, "_drain", fake_drain)
    monkeypatch.setattr(ui, "_send", fake_send)
    monkeypatch.setattr(ui, "_read_response", fake_read)
    assert ui.cmd("CMD:UI_STATE") == "CMD:UI:screen=HOSTS,modals=0"
    assert sent == ["CMD:UI_STATE", "CMD:UI_STATE"]
    assert calls["read"] == 2
    assert ui.buf == b""

    # Side-effecting commands must never be replayed after a timeout.
    ui2 = object.__new__(hw_ui.FirmwareUi)
    ui2.fd = -1
    ui2.buf = b""
    ui2.raw_log = bytearray()
    sent2 = []

    def fake_send2(line):
        sent2.append(line)

    def fail_read(_timeout):
        raise TimeoutError("dropped")

    monkeypatch.setattr(ui2, "_drain", lambda _d: None)
    monkeypatch.setattr(ui2, "_send", fake_send2)
    monkeypatch.setattr(ui2, "_read_response", fail_read)
    with pytest.raises(TimeoutError):
        ui2.cmd("CMD:TAP_OBJ:unlock_btn")
    assert sent2 == ["CMD:TAP_OBJ:unlock_btn"]


def test_wait_for_console_identity_never_falls_back_to_other_board(monkeypatch):
    from osm_dev import hw_ui

    monkeypatch.setattr(hw_ui, "candidate_ttys", lambda port, identity: [])
    monkeypatch.setattr(
        hw_ui, "default_port",
        lambda: (_ for _ in ()).throw(AssertionError("default_port used")))
    monkeypatch.setattr(hw_ui.time, "sleep", lambda _s: None)
    with pytest.raises(RuntimeError, match="did not become ready"):
        hw_ui.wait_for_console(identity={"serial": "TARGET"}, timeout=0.001)


def test_session_start_lock_rejects_concurrent_start(tmp_path, monkeypatch):
    from osm_dev import session as sess

    monkeypatch.setattr(sess, "state_root", lambda: tmp_path)
    with sess._session_start_lock():
        with pytest.raises(ToolError, match="already in progress"):
            with sess._session_start_lock():
                pass
        with pytest.raises(ToolError, match="already in progress"):
            sess.start_session(count=1, no_web=True, no_build=True)
    with sess._session_start_lock():
        pass


def test_static_analysis_command_and_source_selection(tmp_path):
    import static_analysis as sa

    src = REPO / "osm" / "src" / "app.c"
    entry = {
        "directory": str(REPO / "osm" / "build"),
        "file": str(src),
        "command": (
            "cc -Iinclude -DDEBUG=1 -o CMakeFiles/app.dir/app.c.o -c -MD "
            f"-MF deps.d -MT app.c -include prelude.h {src} -Wall"
        ),
    }
    obj = tmp_path / "app-analyzer.o"
    cmd = sa.analyzer_command(entry, obj)
    assert cmd[0] == "cc"
    assert "-Iinclude" in cmd and "-DDEBUG=1" in cmd and "-Wall" in cmd
    for removed in (
        "-MD", "-MF", "-MT", "-include",
        "CMakeFiles/app.dir/app.c.o", "deps.d", "prelude.h",
    ):
        assert removed not in cmd, removed
    assert "-fsyntax-only" not in cmd
    assert cmd.count("-c") == 1 and cmd.count("-o") == 1
    assert cmd[cmd.index("-o") + 1] == str(obj)
    assert cmd[-7:] == [
        "-fanalyzer",
        "-Wno-analyzer-too-complex",
        "-fdiagnostics-color=never",
        "-c",
        "-o",
        str(obj),
        str(src.resolve()),
    ]
    assert cmd.count(str(src.resolve())) == 1

    assert sa.is_first_party(REPO / "osm" / "src" / "app.c", "simulator")
    assert sa.is_first_party(
        REPO / "osm" / "src" / "data" / "device.c", "simulator"
    )
    assert not sa.is_first_party(
        REPO / "osm" / "src" / "tweetnacl.c", "simulator"
    )
    assert not sa.is_first_party(
        REPO / "osm" / "lvgl" / "src" / "lvgl.c", "simulator"
    )
    assert not sa.is_first_party(
        REPO / "firmware" / "main" / "main.c", "simulator"
    )
    assert not sa.is_first_party(
        REPO / "osm" / "src" / "app.h", "simulator"
    )
    assert sa.is_first_party(REPO / "firmware" / "main" / "main.c", "firmware")
    assert sa.is_first_party(
        REPO / "firmware" / "components" / "osm_board" / "board.c",
        "firmware",
    )
    assert not sa.is_first_party(
        REPO / "firmware" / "managed_components" / "x" / "y.c", "firmware"
    )
    assert not sa.is_first_party(
        REPO / "firmware" / "components" / "x" / "tweetnacl.c", "firmware"
    )
    assert not sa.is_first_party(
        REPO / "osm" / "src" / "app.c", "firmware"
    )


def test_static_analysis_runs_analyzer_on_faulty_source(tmp_path, monkeypatch):
    import static_analysis as sa

    faulty = tmp_path / "faulty.c"
    faulty.write_text(
        "#include <stdlib.h>\n"
        "int fault(void) {\n"
        "    char *p = malloc(8);\n"
        "    free(p);\n"
        "    return p[0];\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "compile_commands.json").write_text(
        json.dumps([{
            "directory": str(tmp_path),
            "file": str(faulty),
            "command": f"cc -c {faulty}",
        }]),
        encoding="utf-8",
    )
    monkeypatch.setattr(sa, "REPO", tmp_path)
    monkeypatch.setattr(sa, "is_first_party", lambda src, scope: src == faulty)
    monkeypatch.setattr(
        sys, "argv",
        ["static_analysis.py", "--scope", "simulator",
         "--build-dir", str(tmp_path)],
    )
    assert sa.main() == 1
    assert not (tmp_path / "faulty.o").exists()


def test_usb_mode_validation_helpers(capsys):
    from osm_dev import usb_mode

    assert usb_mode._parse_kv(
        "CMD:USB_STATE:active=1,one_shot=0,timeout_s=300,armed=1",
        "CMD:USB_STATE:",
    ) == {
        "active": "1",
        "one_shot": "0",
        "timeout_s": "300",
        "armed": "1",
    }
    with pytest.raises(RuntimeError, match="unexpected response"):
        usb_mode._parse_kv("CMD:OTHER:active=1", "CMD:USB_STATE:")
    for seconds in (usb_mode.MIN_SECONDS - 1, usb_mode.MAX_SECONDS + 1):
        with pytest.raises(ValueError, match="seconds must be in"):
            usb_mode.arm_one_shot(None, seconds)
    assert usb_mode.main(["arm"]) == 2
    assert "without --yes" in capsys.readouterr().err
    with pytest.raises(SystemExit) as exc:
        usb_mode.main(["not-a-command"])
    assert exc.value.code == 2


def test_docs_version_and_validation_snapshot_consistency():
    import re

    version = (REPO / "VERSION").read_text(encoding="utf-8").strip()
    security = (REPO / "SECURITY_VERSION").read_text(encoding="utf-8").strip()
    assert re.fullmatch(r"\d+\.\d+\.\d+", version), version
    assert re.fullmatch(r"[1-9][0-9]*", security), security
    agents = (REPO / "AGENTS.md").read_text(encoding="utf-8")
    root_line = next(line for line in agents.splitlines()
                     if line.startswith("| Root metadata |"))
    assert f"`VERSION` (`{version}`)" in root_line, root_line
    assert f"`SECURITY_VERSION` (`{security}`)" in root_line, root_line

    snapshot_tokens = (
        "cce3857-dirty", "1,648,592", "0x1927d0", "1,380,352",
        "0x151000", "1,380,608", "934,240", "0xe4160",
    )
    docs = [
        REPO / "README.md", REPO / "AGENTS.md",
        REPO / "firmware" / "README.md", REPO / "osm" / "README.md",
        REPO / "osm" / "DESIGN.md",
        *sorted((REPO / "docs").glob("*.md")),
    ]
    current_build_claim = re.compile(
        r"(?is)\bcurrent\b[^.\n]{0,160}(?:" +
        "|".join(re.escape(tok) for tok in snapshot_tokens) + ")")
    for path in docs:
        text = path.read_text(encoding="utf-8")
        if any(tok in text for tok in snapshot_tokens):
            assert re.search(r"(?i)snapshot|historical", text), path
            match = current_build_claim.search(text)
            assert match is None, (path, match.group(0))

    fido_docs = "\n".join(path.read_text(encoding="utf-8") for path in (
        REPO / "README.md", REPO / "docs" / "USER_GUIDE.md",
        REPO / "docs" / "FIDO2_TOKEN_EXPLORATION.md",
    ))
    assert "OSMFIDO 1" in fido_docs and "re-provision" in fido_docs


def test_make_release_validates_tag_version_and_notes(tmp_path):
    import make_release as mr
    from firmware_assets import (
        staged_package_file, staged_release_files,
    )

    version = (REPO / "VERSION").read_text(encoding="utf-8").strip()
    staged = tmp_path / "staged"
    staged.mkdir()
    for name in (*staged_release_files("dev"), staged_package_file("dev")):
        (staged / name).write_bytes(f"asset:{name}".encode())
    out = tmp_path / "release"
    assert mr.main([
        "--tag", f"v{version}", "--staged", str(staged),
        "--out", str(out),
    ]) == 0
    assets = out / "assets"
    for name in (*staged_release_files("dev"), staged_package_file("dev")):
        assert (assets / name).is_file(), name
    sums = (assets / "SHA256SUMS").read_text(encoding="utf-8")
    for name in (*staged_release_files("dev"), staged_package_file("dev")):
        import hashlib
        digest = hashlib.sha256(((assets / name).read_bytes())).hexdigest()
        assert f"{digest}  {name}" in sums, name
    notes = (out / "RELEASE_NOTES.md").read_text(encoding="utf-8")
    assert "OSMFIDO 2" in notes and "OSMFIDO 1" in notes
    assert "re-provisioned" in notes

    for tag, needle in (
            ("0.6.0", "must match vMAJOR.MINOR.PATCH"),
            ("v0.0.0", "does not match VERSION")):
        bad_out = tmp_path / f"bad_{tag}"
        res = subprocess.run(
            [sys.executable, str(REPO / "tools" / "ci" / "make_release.py"),
             "--tag", tag, "--staged", str(staged),
             "--out", str(bad_out)],
            cwd=REPO, text=True, capture_output=True, timeout=60)
        assert res.returncode == 2, (tag, res.stdout, res.stderr)
        assert needle in res.stderr, (tag, res.stderr)
        assert not bad_out.exists(), tag

    # A production package staged without its required production images must
    # not be silently dropped from the release.
    partial = tmp_path / "partial_prod"
    partial.mkdir()
    for name in (*staged_release_files("dev"), staged_package_file("dev"),
                 staged_package_file("prod")):
        (partial / name).write_bytes(b"asset")
    res = subprocess.run(
        [sys.executable, str(REPO / "tools" / "ci" / "make_release.py"),
         "--tag", f"v{version}", "--staged", str(partial),
         "--out", str(tmp_path / "bad_prod")],
        cwd=REPO, text=True, capture_output=True, timeout=60)
    assert res.returncode == 2, (res.stdout, res.stderr)
    assert "incomplete production firmware assets" in res.stderr, res.stderr
    assert not (tmp_path / "bad_prod").exists()


def test_release_catalog_paginates_release_pages():
    import io
    import build_release_catalog as brc

    def release(tag, prerelease):
        return {
            "tag_name": tag, "draft": False, "prerelease": prerelease,
            "published_at": "2026-12-20T00:00:00Z", "assets": [],
        }

    page1 = [release(f"v1.0.{i}", True) for i in range(100)]
    page2 = [release("v1.2.3", False), release("v1.2.4", True)]

    class Response(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    requested: list[tuple[str, str | None]] = []

    def opener(req):
        requested.append((req.full_url, req.get_header("Authorization")))
        data = page2 if "page=2" in req.full_url else page1
        return Response(json.dumps(data).encode("utf-8"))

    releases = brc.fetch_releases(
        "https://api.example", "o/r", "secret-token", opener=opener)
    assert len(releases) == 102
    assert len(requested) == 2
    assert requested[0][0].endswith("releases?per_page=100&page=1")
    assert requested[1][0].endswith("releases?per_page=100&page=2")
    assert all(h == "Bearer secret-token" for _, h in requested)
    assert [r["tag_name"] for r in brc.select_stable_releases(releases)] == [
        "v1.2.3"]

    # Authenticated catalog builds use the API asset endpoint (works for
    # private repos); public/no-token builds use browser_download_url.
    asset = {
        "browser_download_url": "https://github.com/o/r/releases/download/v1/x",
        "url": "https://api.github.com/repos/o/r/releases/assets/7",
    }
    assert brc._asset_url(asset) == asset["browser_download_url"]
    assert brc._asset_url(asset, None) == asset["browser_download_url"]
    assert brc._asset_url(asset, "tok") == asset["url"]
    assert brc._asset_url({"browser_download_url": asset["browser_download_url"]},
                          "tok") == asset["browser_download_url"]


def test_release_catalog_rejects_protected_out_dirs(tmp_path, monkeypatch):
    import build_release_catalog as brc

    fake_repo = tmp_path / "repo"
    keep = fake_repo / "firmware" / "main" / "keep.c"
    keep.parent.mkdir(parents=True)
    keep.write_text("int main(void){return 0;}\n", encoding="utf-8")
    releases_file = tmp_path / "releases.json"
    releases_file.write_text("[]", encoding="utf-8")
    monkeypatch.setattr(brc, "REPO_ROOT", fake_repo)
    for target in (fake_repo, fake_repo / "firmware",
                   fake_repo / "firmware" / "main",
                   fake_repo / "osm" / "src"):
        with pytest.raises(SystemExit) as exc:
            brc.main(["--out-dir", str(target),
                      "--releases-file", str(releases_file)])
        assert exc.value.code == 2
        assert keep.read_text(encoding="utf-8") == "int main(void){return 0;}\n"


def test_release_catalog_builds_only_stable_releases(tmp_path):
    import hashlib
    import build_release_catalog as brc

    def make_pkg(version: str, build: str, size: int = 1024) -> bytes:
        image = bytearray(size)
        image[0] = 0xE9
        header = bytearray(256)
        struct.pack_into(
            "<8sIIII32s32s32s64s8s", header, 0,
            b"OSMFW1\x00\x00", 1, size, 1, 0,
            b"es3c35p", version.encode("ascii"), build.encode("ascii"),
            hashlib.sha512(bytes(image)).digest(), b"\x00" * 8,
        )
        return bytes(header) + bytes(image)

    pkg_020_dev = make_pkg("0.2.0", "olddev")
    pkg_021_dev = make_pkg("0.2.1", "newdev")
    pkg_021_prod = make_pkg("0.2.1", "newprod")
    pkg_rc = make_pkg("0.2.2", "rc")
    pkg_draft = make_pkg("0.2.3", "draft")
    assets: dict[str, bytes] = {}

    def release(tag, published, names, *, draft=False, prerelease=False):
        for name, blob in names.items():
            assets[f"https://example.test/{tag}/{name}"] = blob
        return {
            "tag_name": tag,
            "draft": draft,
            "prerelease": prerelease,
            "published_at": published,
            "html_url": f"https://github.com/o/r/releases/tag/{tag}",
            "assets": [
                {"name": name, "browser_download_url": f"https://example.test/{tag}/{name}"}
                for name in names
            ],
        }

    def sums(items):
        return "".join(
            f"{hashlib.sha256(blob).hexdigest()}  {name}\n"
            for name, blob in sorted(items.items())
        ).encode()

    releases = [
        release("v0.2.0", "2026-12-20T00:00:00Z", {
            "osm_firmware-dev.osmfw": pkg_020_dev,
            "SHA256SUMS": sums({"osm_firmware-dev.osmfw": pkg_020_dev}),
        }),
        release("v0.2.1", "2026-12-24T00:00:00Z", {
            "osm_firmware-dev.osmfw": pkg_021_dev,
            "osm_firmware-prod.osmfw": pkg_021_prod,
            "SHA256SUMS": sums({
                "osm_firmware-dev.osmfw": pkg_021_dev,
                "osm_firmware-prod.osmfw": pkg_021_prod,
            }),
        }),
        release("v0.2.2-rc1", "2026-12-25T00:00:00Z", {
            "osm_firmware-dev.osmfw": pkg_rc,
        }, prerelease=True),
        release("v0.2.3", "2026-12-26T00:00:00Z", {
            "osm_firmware-dev.osmfw": pkg_draft,
        }, draft=True),
        release("v0.2.4", "2026-12-27T00:00:00Z", {
            "flash_args-dev.txt": b"x",
        }),
        release("nightly", "2026-12-28T00:00:00Z", {
            "osm_firmware-dev.osmfw": pkg_rc,
        }),
    ]
    out = tmp_path / "firmware"
    manifest = brc.build_catalog_from_releases(
        releases, out, lambda url, token: assets[url])
    assert manifest["schema"] == 2
    assert manifest["channel"] == "stable"
    assert [r["tag"] for r in manifest["releases"]] == ["v0.2.1", "v0.2.0"]
    pkgs = manifest["packages"]
    assert [p["release"] for p in pkgs] == ["v0.2.1", "v0.2.1", "v0.2.0"]
    assert [p["profile"] for p in pkgs] == ["dev", "prod", "dev"]
    assert pkgs[0]["file"] == "releases/v0.2.1/osm_firmware-dev.osmfw"
    assert (out / pkgs[0]["file"]).read_bytes() == pkg_021_dev
    assert pkgs[0]["sha256"] == hashlib.sha256(pkg_021_dev).hexdigest()
    assert pkgs[0]["size"] == len(pkg_021_dev)
    assert pkgs[0]["version"] == "0.2.1" and pkgs[0]["build"] == "newdev"
    assert pkgs[0]["channel"] == "stable" and pkgs[0]["prerelease"] is False
    saved = json.loads((out / "manifest.json").read_text())
    assert saved == manifest

    # Version/header mismatch and checksum mismatch fail closed.
    bad_tag = release("v0.2.1", "2026-12-24T00:00:00Z", {
        "osm_firmware-dev.osmfw": pkg_020_dev,
        "SHA256SUMS": sums({"osm_firmware-dev.osmfw": pkg_020_dev}),
    })
    with pytest.raises(ValueError, match="does not match release tag"):
        brc.build_catalog_from_releases(
            [bad_tag], tmp_path / "bad1", lambda url, token: assets[url])

    bad_sum = release("v0.2.1", "2026-12-24T00:00:00Z", {
        "osm_firmware-dev.osmfw": pkg_021_dev,
        "SHA256SUMS": f"{'0' * 64}  osm_firmware-dev.osmfw\n".encode(),
    })
    with pytest.raises(ValueError, match="SHA-256 does not match"):
        brc.build_catalog_from_releases(
            [bad_sum], tmp_path / "bad2", lambda url, token: assets[url])

    missing_sums = release("v0.2.1", "2026-12-24T00:00:00Z", {
        "osm_firmware-dev.osmfw": pkg_021_dev,
    })
    with pytest.raises(ValueError, match="missing SHA256SUMS"):
        brc.build_catalog_from_releases(
            [missing_sums], tmp_path / "bad3",
            lambda url, token: assets[url])

    missing_entry = release("v0.2.1", "2026-12-24T00:00:00Z", {
        "osm_firmware-dev.osmfw": pkg_021_dev,
        "osm_firmware-prod.osmfw": pkg_021_prod,
        "SHA256SUMS": sums({"osm_firmware-prod.osmfw": pkg_021_prod}),
    })
    with pytest.raises(ValueError, match="missing from release SHA256SUMS"):
        brc.build_catalog_from_releases(
            [missing_entry], tmp_path / "bad4",
            lambda url, token: assets[url])

    # A refresh that fails during validation must leave the previous catalog
    # and release files intact (atomic staging, no early deletion).
    bad_hash_pkg = bytearray(pkg_021_dev)
    bad_hash_pkg[0x78] ^= 0xFF
    bad_hash_pkg = bytes(bad_hash_pkg)
    before_manifest = (out / "manifest.json").read_bytes()
    bad_refresh = release("v0.2.5", "2026-12-29T00:00:00Z", {
        "osm_firmware-dev.osmfw": bad_hash_pkg,
        "SHA256SUMS": sums({"osm_firmware-dev.osmfw": bad_hash_pkg}),
    })
    with pytest.raises(ValueError, match="image SHA-512 mismatch"):
        brc.build_catalog_from_releases(
            [bad_refresh], out, lambda url, token: {
                f"https://example.test/v0.2.5/osm_firmware-dev.osmfw": bad_hash_pkg,
                f"https://example.test/v0.2.5/SHA256SUMS":
                    sums({"osm_firmware-dev.osmfw": bad_hash_pkg}),
            }[url])
    assert (out / "manifest.json").read_bytes() == before_manifest
    assert (out / "releases" / "v0.2.1" / "osm_firmware-dev.osmfw").read_bytes() == pkg_021_dev
    assert not list(out.parent.glob(".osm-catalog-*"))

    # A refresh with no packages replaces stale output with an empty catalog.
    empty = brc.build_catalog_from_releases([], out, lambda url, token: b"")
    assert empty["releases"] == [] and empty["packages"] == []
    assert not (out / "releases" / "v0.2.1").exists()

    # Manifest schema and package metadata are fully populated.
    assert set(manifest) == {"schema", "channel", "releases", "packages"}
    assert manifest["releases"][0] == {
        "tag": "v0.2.1",
        "published_at": "2026-12-24T00:00:00Z",
        "url": "https://github.com/o/r/releases/tag/v0.2.1",
        "channel": "stable",
    }
    for pkg in pkgs:
        assert set(pkg) == {
            "profile", "key", "channel", "release", "released_at",
            "release_url", "prerelease", "board", "version", "build",
            "secure_version", "image_size", "file", "size", "sha256",
        }
        assert pkg["profile"] == pkg["key"]
        assert pkg["channel"] == "stable" and pkg["prerelease"] is False
        assert pkg["board"] == "es3c35p" and pkg["secure_version"] == 1
        assert pkg["file"] == (
            f"releases/{pkg['release']}/osm_firmware-{pkg['profile']}.osmfw"
        )

    # Header validation fails closed for every malformed field.
    assert brc.parse_header(pkg_020_dev) == {
        "board": "es3c35p",
        "version": "0.2.0",
        "build": "olddev",
        "secure_version": 1,
        "image_size": 1024,
        "image_sha512": hashlib.sha512(pkg_020_dev[256:]).hexdigest(),
    }
    with pytest.raises(ValueError, match="truncated header"):
        brc.parse_header(b"OSMFW1" + b"\x00" * 100)

    def mutate(offset, data, length=None):
        blob = bytearray(pkg_020_dev)
        if length is None:
            blob[offset:offset + len(data)] = data
        else:
            blob[offset:offset + length] = data
        return bytes(blob)

    bad_headers = [
        (mutate(0, b"BROKEN00", 8), "invalid .osmfw header"),
        (mutate(8, struct.pack("<I", 2)), "invalid .osmfw header"),
        (mutate(20, struct.pack("<I", 1)), "invalid .osmfw header"),
        (mutate(184, b"\x01" * 8, 8), "invalid .osmfw header"),
        (mutate(24, b"\x00" * 32, 32), "invalid board field"),
        (mutate(56, b"\x01" + b"\x00" * 31, 32), "invalid version field"),
        (mutate(88, b"x" * 32, 32), "invalid build field"),
        (mutate(0x78, b"\xff", 1), "image SHA-512 mismatch"),
        (mutate(256, b"\xEA", 1), "image SHA-512 mismatch"),
        (mutate(12, struct.pack("<I", 0), 4), "image size must be nonzero"),
        (mutate(12, struct.pack("<I", 0x200001), 4), "OTA slot size"),
        (pkg_020_dev[:-1], "file size does not match header"),
        (pkg_020_dev + b"\x00", "file size does not match header"),
    ]
    for blob, message in bad_headers:
        with pytest.raises(ValueError, match=message):
            brc.parse_header(blob)

    sums_map = brc.parse_sha256sums(
        f"{'A' * 64}  osm_firmware-dev.osmfw\n"
        f"{'b' * 64} *bootloader-dev.bin\n"
        "\n"
    )
    assert sums_map == {
        "osm_firmware-dev.osmfw": "a" * 64,
        "bootloader-dev.bin": "b" * 64,
    }
    for bad_sums in (
        "abc  osm_firmware-dev.osmfw\n",
        f"{'a' * 63}  osm_firmware-dev.osmfw\n",
        f"{'a' * 64}  ../escape.osmfw\n",
        f"{'a' * 64}  dir/file.osmfw\n",
        f"{'a' * 64}\n",
    ):
        with pytest.raises(ValueError):
            brc.parse_sha256sums(bad_sums)

    # At most 20 newest stable releases are selected, newest first.
    many = [
        {
            "tag_name": f"v1.0.{i}",
            "draft": False,
            "prerelease": False,
            "published_at": f"2026-01-{i + 1:02d}T00:00:00Z",
        }
        for i in range(25)
    ]
    selected = brc.select_stable_releases(many)
    assert [item["tag_name"] for item in selected] == [
        f"v1.0.{i}" for i in range(24, 4, -1)
    ]


def test_hw_ui_usb_tty_scanning_and_dynamic_candidates(tmp_path):
    from osm_dev import hw_ui

    sysfs = tmp_path / "sysfs"
    devdir = tmp_path / "dev"
    devdir.mkdir()

    def add_usb(devpath: str, vid: str, pid: str, serial: str,
                acm: str, iface: str | None = None):
        usb = sysfs / "devices" / "usb1" / devpath
        usb.mkdir(parents=True)
        (usb / "idVendor").write_text(vid + "\n")
        (usb / "idProduct").write_text(pid + "\n")
        (usb / "serial").write_text(serial + "\n")
        parent = usb
        if iface is not None:
            intf = usb / f"{devpath}:1.{iface}"
            intf.mkdir()
            (intf / "bInterfaceNumber").write_text(f"{int(iface):02x}\n")
            parent = intf
        ttydir = parent / "tty" / acm
        ttydir.mkdir(parents=True)
        cls = sysfs / "class" / "tty" / acm
        cls.mkdir(parents=True)
        os.symlink(ttydir, cls / "device")
        (devdir / acm).write_text("")

    add_usb("1-1.3", "303a", "1001", "SER-USJ", "ttyACM0")
    add_usb("1-1.4", "303a", "8053", "SER-COMP", "ttyACM1", iface="4")
    tty_glob = str(devdir / "ttyACM*")

    infos = hw_ui.scan_osm_ttys(str(sysfs / "class" / "tty"), tty_glob)
    assert [(i["tty"].rsplit("/", 1)[-1], i["pid"], i["interface"])
            for i in infos] == [("ttyACM0", 0x1001, None),
                                ("ttyACM1", 0x8053, 4)], infos
    desc = hw_ui.describe_ports(str(sysfs / "class" / "tty"), tty_glob)
    assert "303a:1001" in desc and "303a:8053" in desc and "iface=4" in desc
    assert "SER-COMP" in desc

    ident = hw_ui.usb_info_for_tty("/dev/ttyACM1",
                                   str(sysfs / "class" / "tty"))
    assert ident and ident["vid"] == 0x303a and ident["pid"] == 0x8053
    assert ident["serial"] == "SER-COMP" and ident["interface"] == 4
    root = str(sysfs / "class" / "tty")
    cands = hw_ui.candidate_ttys(identity=ident, sysfs_root=root,
                                 tty_glob=tty_glob)
    # An identified board never falls back to a different physical device.
    assert [Path(c).name for c in cands] == ["ttyACM1"], cands
    # A stale port hint now owned by another board is ignored too.
    cands = hw_ui.candidate_ttys(port_hint=str(devdir / "ttyACM0"),
                                 identity=ident, sysfs_root=root,
                                 tty_glob=tty_glob)
    assert [Path(c).name for c in cands] == ["ttyACM1"], cands
    # Without a stored identity, an explicit port hint is still pinned to
    # that port and never falls through to another attached board.
    cands = hw_ui.candidate_ttys(port_hint=str(devdir / "ttyACM1"),
                                 sysfs_root=root, tty_glob=tty_glob)
    assert cands == [str(devdir / "ttyACM1")], cands
    missing = str(devdir / "ttyACM9")
    assert hw_ui.candidate_ttys(port_hint=missing, sysfs_root=root,
                                tty_glob=tty_glob) == [missing]
    # USB mode switches (USJ <-> composite) change PID/serial but keep the
    # physical USB devpath, so that board remains reachable after re-enum.
    switched = {"vid": 0x303A, "pid": 0x1001, "serial": "SER-CHANGED",
                "devpath": "1-1.4", "interface": None}
    cands = hw_ui.candidate_ttys(identity=switched, sysfs_root=root,
                                 tty_glob=tty_glob)
    assert [Path(c).name for c in cands] == ["ttyACM1"], cands
    # A disconnected board with no match yields no candidates rather than
    # silently driving the other attached board.
    gone = {"vid": 0x303A, "pid": 0x1001, "serial": "SER-GONE",
            "devpath": "1-9.9", "interface": None}
    assert hw_ui.candidate_ttys(identity=gone, sysfs_root=root,
                                tty_glob=tty_glob) == []

    monkeypatch = pytest.MonkeyPatch()
    try:
        monkeypatch.setattr(hw_ui, "scan_osm_ttys", lambda *a, **k: [infos[1]])
        monkeypatch.delenv("OSM_PORT", raising=False)
        try:
            hw_ui.default_port()
        except RuntimeError as exc:
            msg = str(exc)
            assert "303a:8053" in msg and "Detected OSM USB serial" in msg, msg
        else:
            raise AssertionError("composite-only host must not be used as USJ console")
    finally:
        monkeypatch.undo()


def test_usb_power_dual_board_target_selection(monkeypatch):
    from osm_dev import usb_power

    fake_devices = [
        {"devpath": "1-1.3.1", "vid": 0x303A, "pid": 0x1001,
         "serial": "CC:68:C7:8D:06:38", "ttys": ["/dev/ttyACM0"],
         "hub_path": "1-1.3", "port": 1},
        {"devpath": "1-1.3.3", "vid": 0x303A, "pid": 0x1001,
         "serial": "CC:68:C7:8D:F3:BC", "ttys": ["/dev/ttyACM1"],
         "hub_path": "1-1.3", "port": 3},
    ]
    monkeypatch.setattr(usb_power, "list_osm_devices",
                        lambda: [dict(d) for d in fake_devices])
    monkeypatch.setattr(usb_power, "_usb_devpath_for_tty",
                        lambda tty: {"/dev/ttyACM0": "1-1.3.1",
                                     "/dev/ttyACM1": "1-1.3.3"}[tty])
    monkeypatch.setattr(usb_power, "_osm_usb_info",
                        lambda dp: next((d for d in fake_devices
                                         if d["devpath"] == dp), None))

    with pytest.raises(RuntimeError, match="multiple OSM boards"):
        usb_power.resolve_osm_devpath()
    assert usb_power.resolve_osm_devpath(tty="/dev/ttyACM1") == "1-1.3.3"
    assert usb_power.resolve_osm_devpath(
        serial="CC:68:C7:8D:06:38") == "1-1.3.1"
    # Case-insensitive USB serial matching.
    assert usb_power.resolve_osm_devpath(
        serial="cc:68:c7:8d:f3:bc") == "1-1.3.3"
    assert usb_power.resolve_osm_devpath(devpath="1-1.3.3") == "1-1.3.3"
    with pytest.raises(RuntimeError, match="not attached at USB devpath"):
        usb_power.resolve_osm_devpath(devpath="1-1.3.2")
    with pytest.raises(RuntimeError, match="only one"):
        usb_power.resolve_osm_devpath(tty="/dev/ttyACM1",
                                      devpath="1-1.3.3")

    calls = []
    monkeypatch.setattr(usb_power, "find_hub_port_for_devpath",
                        lambda dp: calls.append(dp) or f"port:{dp}")
    assert usb_power.find_hub_port(tty="/dev/ttyACM1") == "port:1-1.3.3"
    assert usb_power.find_hub_port(serial="CC:68:C7:8D:06:38") == "port:1-1.3.1"
    # Explicit hub/port also targets a powered-off port while both boards are
    # otherwise attached, and validates selectors when both are supplied.
    assert usb_power.find_hub_port("1-1.3", 3) == "port:1-1.3.3"
    assert usb_power.find_hub_port("1-1.3", 3, tty="/dev/ttyACM1") == "port:1-1.3.3"
    with pytest.raises(RuntimeError, match="not 1-1.3.3"):
        usb_power.find_hub_port("1-1.3", 3, tty="/dev/ttyACM0")
    with pytest.raises(RuntimeError, match="must be supplied together"):
        usb_power.find_hub_port("1-1.3", None)


def test_write_build_id_header_tracks_git_state_without_needless_rewrites(tmp_path):
    import shutil
    import subprocess

    cmake = shutil.which("cmake")
    if not cmake:
        pytest.skip("cmake not available")
    repo = tmp_path / "repo"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "file.txt").write_text("one\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "file.txt"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.email=t@example.com",
         "-c", "user.name=Test", "commit", "-q", "-m", "init"],
        check=True)
    head = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--short", "HEAD"],
        check=True, text=True, capture_output=True).stdout.strip()
    header = tmp_path / "build" / "osm_build_id.h"
    script = REPO / "tools" / "ci" / "write_build_id.cmake"

    def run():
        subprocess.run(
            [cmake, f"-DSOURCE_DIR={repo}", f"-DOUTPUT={header}",
             "-P", str(script)],
            check=True)

    run()
    text = header.read_text(encoding="utf-8")
    assert f'"{head}"' in text, text
    assert "-dirty" not in text
    # An untracked file does not alter the build identity.
    (repo / "untracked.txt").write_text("x\n", encoding="utf-8")
    os.utime(header, (1_000_000, 1_000_000))
    before = header.read_text(encoding="utf-8")
    run()
    assert header.read_text(encoding="utf-8") == before
    assert int(header.stat().st_mtime) == 1_000_000, (
        "unchanged build identity rewrote the generated header")
    # A tracked edit flips the dirty suffix and rewrites the header.
    (repo / "file.txt").write_text("two\n", encoding="utf-8")
    run()
    text = header.read_text(encoding="utf-8")
    assert f'"{head}-dirty"' in text, text
    assert int(header.stat().st_mtime) != 1_000_000
