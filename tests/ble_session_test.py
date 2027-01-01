# /// script
# requires-python = ">=3.10"
# dependencies = ["pytest"]
# ///
"""Compile and run the pure BLE session state-machine host tests."""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_ble_session_state_machine_host_units():
    src = ROOT / "osm" / "src" / "transport"
    test_c = ROOT / "tests" / "ble_session_host_test.c"
    with tempfile.TemporaryDirectory(prefix="osm_ble_session_") as tmp:
        exe = Path(tmp) / "ble_session_host_test"
        cmd = [
            "gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
            f"-I{src}", str(src / "ble_session.c"), str(test_c), "-o", str(exe),
        ]
        build = subprocess.run(cmd, capture_output=True, text=True)
        assert build.returncode == 0, build.stdout + build.stderr
        run = subprocess.run([str(exe)], capture_output=True, text=True,
                             timeout=10)
        assert run.returncode == 0, run.stdout + run.stderr
        assert "BLE_SESSION_TESTS_PASSED" in run.stdout, run.stdout

        qexe = Path(tmp) / "transport_qemu_host_test"
        qcmd = [
            "gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
            f"-I{ROOT / 'osm' / 'src'}", f"-I{ROOT / 'firmware' / 'main'}",
            str(ROOT / "firmware" / "main" / "transport_qemu.c"),
            str(ROOT / "tests" / "transport_qemu_host_test.c"),
            "-o", str(qexe),
        ]
        qbuild = subprocess.run(qcmd, capture_output=True, text=True)
        assert qbuild.returncode == 0, qbuild.stdout + qbuild.stderr
        qrun = subprocess.run([str(qexe)], capture_output=True, text=True,
                              timeout=10)
        assert qrun.returncode == 0, qrun.stdout + qrun.stderr
        assert "TRANSPORT_QEMU_TESTS_PASSED" in qrun.stdout, qrun.stdout


if __name__ == "__main__":
    sys.exit(subprocess.call([sys.executable, "-m", "pytest", __file__, "-q"]))
