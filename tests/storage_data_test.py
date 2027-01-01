# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "cryptography",
#     "pillow",
#     "pynacl",
#     "pytest",
# ]
# ///
"""Storage robustness, fail-closed corruption and JSON escaping tests.

Covers the chunked OSM2 authenticated file format through the desktop
simulator (multi-chunk roundtrip, non-first-chunk tamper/truncate/append/
reorder rejection, SD mirror adoption and stale-mirror fallback), leftover
``.tmp`` handling, corrupt device-tier file fail-closed behavior, and JSON
escaping/Unicode/control-character roundtrips for messages, contacts,
passwords and TOTP entries.
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from osm_touch_helpers import (  # noqa: E402
    OsmProc, TcpClient, start_ready, make_peer_keys, b64url_decode,
    encrypt_from_peer, osm_pubkey,
)
from pm_test_helpers import (  # noqa: E402
    add_field, create_entry, enter_edit_mode, leave_edit_mode,
    open_password_manager, pm_state,
)
from totp_test_helpers import (  # noqa: E402
    TOTP_RFC_SHA1, open_authenticator, provision_entry, totp_entry,
    totp_state,
)

CHAR_UUID_RX = 0xFE03
PIN = "123456"


@contextmanager
def _env(**values):
    saved = {k: os.environ.get(k) for k in values}
    try:
        for k, v in values.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = str(v)
        yield
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _start_ready(work: str, sd: bool = False, name: str = "Alice",
                 auto_pair: bool = True):
    with _env(OSM_AUTO_UNLOCK_PIN=None,
              OSM_SD_DISABLE="0" if sd else "1"):
        return start_ready(name, work_dir=work, auto_pair=auto_pair)


def _spawn(work: str, *, sd: bool = False, auto_unlock=PIN,
           name: str = "Alice"):
    with _env(OSM_AUTO_UNLOCK_PIN=auto_unlock,
              OSM_SD_DISABLE="0" if sd else "1"):
        return OsmProc(name=name, work_dir=work, clean=False,
                       auto_pair=True).start()


def _kill_proc(o: OsmProc) -> str:
    if not o:
        return ""
    if o.p and o.p.poll() is None:
        o.p.kill()
        o.p.wait()
    return o.stop()


def _has(lines, needle: str) -> bool:
    return any(needle in line for line in lines)


def _device_pubkey(o: OsmProc) -> bytes:
    for line in o.cmd("CMD:IDENTITY"):
        if line.startswith("CMD:IDENTITY:"):
            return base64.b64decode(line.split(":", 2)[2])
    raise AssertionError("no device identity")


def _encrypt_from_peer(plaintext, dev_pub: bytes, peer_sk: bytes) -> bytes:
    import nacl.bindings
    if isinstance(plaintext, str):
        plaintext = plaintext.encode()
    nonce = nacl.bindings.randombytes(24)
    ct = nacl.bindings.crypto_box(plaintext, nonce, dev_pub, peer_sk)
    return base64.b64encode(nonce + ct)


def _pair_and_establish(o: OsmProc, ca: TcpClient | None = None,
                        peer: str = "Peer"):
    if ca is None:
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True), ca.last_error
    assert _has(o.cmd(f"CMD:ADD:{peer}"), f"CMD:OK:add:{peer}")
    ca.poll_until(
        lambda ms: any(d.startswith(b"OSM:KEY:") for _, d in ms), timeout=3)
    sk, pk = make_peer_keys()
    ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + base64.b64encode(pk))
    o.wait_for(lambda: o.state()["pending"] >= 1, desc="pending key")
    assert _has(o.cmd(f"CMD:ASSIGN:{peer}"), "ESTABLISHED")
    o.wait_for(lambda: o.state()["outbox"] == 0, desc="KEX outbox ACK")
    return ca, sk, pk


def _write_work(dest: Path, baseline: dict, sd_bytes: bytes | None):
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "osm_data.img").write_bytes(baseline["old_img"])
    (dest / "device_root.bin").write_bytes(baseline["device_root"])
    if sd_bytes is not None:
        sd_dir = dest / "sdcard"
        sd_dir.mkdir(exist_ok=True)
        (sd_dir / "osm_messages.dat").write_bytes(sd_bytes)


@pytest.fixture(scope="module")
def sd_baseline(tmp_path_factory):
    work = str(tmp_path_factory.mktemp("sd_baseline"))
    old_texts = [f"old msg {i:02d} " + "A" * 850 for i in range(10)]
    newer_text = "NEWER-SD-ONLY"
    o = o2 = None
    try:
        o = _start_ready(work, sd=True)
        ca, _sk, _pk = _pair_and_establish(o)
        for text in old_texts:
            assert _has(o.cmd(f"CMD:SEND:Peer:{text}"), "CMD:OK:send:Peer:")
        assert len(o.state()["messages"]) == len(old_texts)
        ca.disconnect()
        o.stop()
        o = None
        old_img = Path(work, "osm_data.img").read_bytes()

        o2 = _spawn(work, sd=True, auto_unlock=PIN)
        assert _has(o2.cmd(f"CMD:SEND:Peer:{newer_text}"), "CMD:OK:send:Peer:")
        assert any(m["text"] == newer_text for m in o2.state()["messages"])
        o2.stop()
        o2 = None
        sd_path = Path(work, "sdcard", "osm_messages.dat")
        newer_sd = sd_path.read_bytes()
        assert newer_sd.startswith(b"OSM2")
        assert (len(newer_sd) - 32) % 4112 == 0
        assert (len(newer_sd) - 32) // 4112 >= 3
        root = Path(work, "device_root.bin").read_bytes()
        yield {
            "old_img": old_img,
            "newer_sd": newer_sd,
            "device_root": root,
            "old_texts": old_texts,
            "newer_text": newer_text,
        }
    finally:
        for proc in (o, o2):
            if proc:
                _kill_proc(proc)
        shutil.rmtree(work, ignore_errors=True)


# ---- OSM2 multi-chunk roundtrip + SD adoption --------------------------------

def test_osm2_multichunk_roundtrip_and_sd_adoption(sd_baseline, tmp_path):
    old_texts = sd_baseline["old_texts"]
    newer = sd_baseline["newer_text"]

    # Internal only (SD disabled): multi-chunk encrypted file roundtrips all
    # messages and the image contains no plaintext.
    w1 = tmp_path / "internal"
    _write_work(w1, sd_baseline, None)
    assert b"OSM2" in sd_baseline["old_img"]
    for text in (old_texts[0], old_texts[-1]):
        assert text.encode() not in sd_baseline["old_img"]
    o = _spawn(str(w1), sd=False, auto_unlock=PIN)
    try:
        assert o.state()["locked"] == 0
        assert [m["text"] for m in o.state()["messages"]] == old_texts
    finally:
        o.stop()

    # A newer authenticated SD archive is adopted at boot and synced back to
    # internal storage; with SD disabled afterward the history is still there.
    w2 = tmp_path / "adopt"
    _write_work(w2, sd_baseline, sd_baseline["newer_sd"])
    o = _spawn(str(w2), sd=True, auto_unlock=PIN)
    try:
        texts = [m["text"] for m in o.state()["messages"]]
        assert texts == old_texts + [newer]
        assert _has(o.cmd("CMD:LOCK_STATE"), "sd=1")
    finally:
        o.stop()
    o = _spawn(str(w2), sd=False, auto_unlock=PIN)
    try:
        assert _has(o.cmd("CMD:LOCK_STATE"), "sd=0")
        assert [m["text"] for m in o.state()["messages"]] == old_texts + [newer]
    finally:
        o.stop()


# ---- OSM2 non-first-chunk tamper / truncate / append / reorder ---------------

def _flip_chunk(data: bytes, chunk: int) -> bytes:
    b = bytearray(data)
    b[32 + 4112 * chunk + 100] ^= 0xFF
    return bytes(b)


def _swap_chunks(data: bytes) -> bytes:
    chunks = [data[32 + i * 4112:32 + (i + 1) * 4112]
              for i in range((len(data) - 32) // 4112)]
    chunks[1], chunks[2] = chunks[2], chunks[1]
    return data[:32] + b"".join(chunks)


MUTATIONS = [
    ("flip-chunk-1", lambda d: _flip_chunk(d, 1)),
    ("flip-chunk-2", lambda d: _flip_chunk(d, 2)),
    ("truncate-last-chunk", lambda d: d[:-4112]),
    ("truncate-tail", lambda d: d[:-10]),
    ("append-junk", lambda d: d + b"JUNK"),
    ("swap-chunks-1-2", _swap_chunks),
]


@pytest.mark.parametrize("label,mutate", MUTATIONS,
                         ids=[label for label, _ in MUTATIONS])
def test_sd_mirror_rejects_corrupt_nonfirst_chunks(sd_baseline, tmp_path,
                                                   label, mutate):
    work = tmp_path / label
    _write_work(work, sd_baseline, mutate(sd_baseline["newer_sd"]))
    o = _spawn(str(work), sd=True, auto_unlock=PIN)
    try:
        st = o.state()
        assert st["locked"] == 0, (label, st)
        # Tampered newer mirror is rejected; older internal encrypted copy is
        # used and the device stays healthy (not a vault corruption).
        assert [m["text"] for m in st["messages"]] == sd_baseline["old_texts"]
        assert sd_baseline["newer_text"] not in [m["text"] for m in st["messages"]]
        rec = o.cmd("CMD:RECOVERY_STATE")
        assert _has(rec, "available=0") and _has(rec, "storage=0"), (label, rec)
        assert _has(o.cmd("CMD:LOCK_STATE"), "corrupt=0")
    finally:
        o.stop()


# ---- leftover .tmp files ----------------------------------------------------

def test_tmp_leftovers_are_ignored_and_replaced(sd_baseline, tmp_path):
    # SD-side stale .tmp/.bak files are ignored; the next save overwrites
    # and commits the temp file away.
    work = tmp_path / "sd_tmp"
    _write_work(work, sd_baseline, sd_baseline["newer_sd"])
    sd_file = work / "sdcard" / "osm_messages.dat"
    (work / "sdcard" / "osm_messages.dat.tmp").write_bytes(b"garbage tmp")
    (work / "sdcard" / "osm_messages.dat.bak").write_bytes(b"garbage bak")
    o = _spawn(str(work), sd=True, auto_unlock=PIN)
    try:
        assert [m["text"] for m in o.state()["messages"]] == \
            sd_baseline["old_texts"] + [sd_baseline["newer_text"]]
        assert _has(o.cmd("CMD:SEND:Peer:after sd tmp"), "CMD:OK:send:Peer:")
        assert not (work / "sdcard" / "osm_messages.dat.tmp").exists()
        raw = sd_file.read_bytes()
        assert raw.startswith(b"OSM2") and (len(raw) - 32) % 4112 == 0
        assert b"after sd tmp" not in raw
    finally:
        o.stop()

    # Internal-side stale .tmp in LittleFS is ignored on load and replaced on
    # the next write; normal history/corruption status is unaffected.
    work2 = tmp_path / "internal_tmp"
    _write_work(work2, sd_baseline, None)
    o = _spawn(str(work2), sd=False, auto_unlock=PIN)
    try:
        assert _has(o.cmd("CMD:TEST_CORRUPT:data_messages.json.tmp"),
                    "CMD:OK:corrupt")
    finally:
        o.stop()
    o = _spawn(str(work2), sd=False, auto_unlock=PIN)
    try:
        assert [m["text"] for m in o.state()["messages"]] == \
            sd_baseline["old_texts"]
        assert _has(o.cmd("CMD:RECOVERY_STATE"), "available=0")
        assert _has(o.cmd("CMD:SEND:Peer:after internal tmp"),
                    "CMD:OK:send:Peer:")
    finally:
        o.stop()
    o = _spawn(str(work2), sd=False, auto_unlock=PIN)
    try:
        texts = [m["text"] for m in o.state()["messages"]]
        assert texts == sd_baseline["old_texts"] + ["after internal tmp"]
    finally:
        o.stop()


# ---- corrupt device-tier files fail closed ---------------------------------

def test_corrupt_hosts_file_fails_closed_without_overwrite(tmp_path):
    work = tmp_path / "hosts"
    work.mkdir()
    o = _start_ready(str(work), sd=False)
    ca = TcpClient(o.port, "Laptop")
    try:
        assert ca.connect(pair=True), ca.last_error
        assert len(o.state()["hosts"]) == 1
        assert _has(o.cmd("CMD:TEST_CORRUPT:data_hosts.json"),
                    "CMD:OK:corrupt")
        ca.disconnect()
        _kill_proc(o)
        o = None

        o2 = _spawn(str(work), sd=False, auto_unlock=PIN)
        try:
            assert o2.ui_state()["screen"] == "LOCK"
            ls = o2.cmd("CMD:LOCK_STATE")
            assert _has(ls, "locked=1") and _has(ls, "corrupt=0"), ls
            rec = o2.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "available=1") and _has(rec, "storage=1"), rec
            assert o2.find("recovery_erase_btn", name_only=True) is not None
            assert o2.find("lock_pin_input", name_only=True) is None
            assert o2.state()["hosts"] == []
        finally:
            o2.stop()

        # Boot again: file was not silently overwritten/repaired.
        o3 = _spawn(str(work), sd=False, auto_unlock=PIN)
        try:
            rec = o3.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "available=1") and _has(rec, "storage=1"), rec
            assert o3.state()["hosts"] == []
        finally:
            o3.stop()
    finally:
        if ca:
            ca.disconnect()
        if o:
            _kill_proc(o)


def test_corrupt_device_file_fails_closed_without_overwrite(tmp_path):
    work = tmp_path / "device"
    work.mkdir()
    o = _start_ready(str(work), sd=False)
    old_id = o.device_info()["id"]
    try:
        assert _has(o.cmd("CMD:TEST_CORRUPT:data_device.json"),
                    "CMD:OK:corrupt")
        _kill_proc(o)
        o = None

        o2 = _spawn(str(work), sd=False, auto_unlock=PIN)
        try:
            assert o2.ui_state()["screen"] == "LOCK"
            ls = o2.cmd("CMD:LOCK_STATE")
            assert _has(ls, "locked=1") and _has(ls, "corrupt=0"), ls
            rec = o2.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "available=1") and _has(rec, "storage=1"), rec
            assert o2.find("recovery_erase_btn", name_only=True) is not None
            assert o2.device_info()["id"] != old_id
        finally:
            o2.stop()

        # Boot again: the corrupt device file was not overwritten with the
        # regenerated fallback identity; fail-closed persists.
        o3 = _spawn(str(work), sd=False, auto_unlock=PIN)
        try:
            rec = o3.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "available=1") and _has(rec, "storage=1"), rec
        finally:
            o3.stop()
    finally:
        if o:
            _kill_proc(o)


def test_device_file_requires_current_writer_fields(tmp_path):
    base = tmp_path / "base"
    base.mkdir()
    o = _start_ready(str(base), sd=False)
    try:
        device_id = o.device_info()["id"]
    finally:
        _kill_proc(o)

    valid = {
        "id": device_id,
        "name": "Alice",
        "active_host": "",
        "brightness": 65,
        "screen_dim_ms": 20000,
        "screen_off_ms": 60000,
    }
    variants = []
    for field in valid:
        payload = dict(valid)
        del payload[field]
        variants.append((f"missing_{field}", payload))
    for label, key, value in (
        ("invalid_id", "id", "OSM-BAD"),
        ("invalid_active_host", "active_host", "../bad"),
        ("invalid_brightness", "brightness", 4),
        ("invalid_dim", "screen_dim_ms", 99),
        ("invalid_off_order", "screen_off_ms", 10000),
    ):
        payload = dict(valid)
        payload[key] = value
        variants.append((label, payload))

    import json
    for idx, (label, payload) in enumerate(variants):
        work = tmp_path / f"case_{idx}_{label}"
        shutil.copytree(base, work)
        o = OsmProc(name="Alice", work_dir=str(work), clean=False,
                    auto_pair=True).start()
        try:
            raw = json.dumps(payload).encode()
            b64 = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
            assert _has(o.cmd(f"CMD:TEST_WRITE:data_device.json:{b64}"),
                        "CMD:OK:test_write"), label
        finally:
            _kill_proc(o)
        o2 = _spawn(str(work), sd=False, auto_unlock=None)
        try:
            assert o2.ui_state()["screen"] == "LOCK", label
            rec = o2.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "available=1") and _has(rec, "storage=1"), (label, rec)
            ls = o2.cmd("CMD:LOCK_STATE")
            assert _has(ls, "locked=1") and _has(ls, "corrupt=0"), (label, ls)
        finally:
            o2.stop()

    # Malformed JSON that still contains valid key/value substrings must fail
    # closed too (no substring-scanning acceptance).
    good = json.dumps(valid).encode()
    malformed = [
        ("truncated", good[:-1]),
        ("trailing_garbage", good + b" junk"),
        ("leading_garbage", b"junk" + good),
        ("duplicate_id",
         b'{"id":"' + valid["id"].encode() + b'","id":"' +
         valid["id"].encode() + b'","name":"Alice","active_host":"",'
         b'"brightness":65,"screen_dim_ms":20000,"screen_off_ms":60000}'),
        ("number_suffix",
         good.replace(b'"brightness": 65', b'"brightness": 65xyz')),
        ("string_number",
         good.replace(b'"brightness": 65', b'"brightness": "65"')),
    ]
    for idx, (label, raw) in enumerate(malformed):
        work = tmp_path / f"malformed_{idx}_{label}"
        shutil.copytree(base, work)
        o = OsmProc(name="Alice", work_dir=str(work), clean=False,
                    auto_pair=True).start()
        try:
            assert _has(o.cmd(f"CMD:TEST_WRITE:data_device.json:{_b64url(raw)}"),
                        "CMD:OK:test_write"), label
        finally:
            _kill_proc(o)
        o2 = _spawn(str(work), sd=False, auto_unlock=None)
        try:
            assert o2.ui_state()["screen"] == "LOCK", label
            rec = o2.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "available=1") and _has(rec, "storage=1"), (label, rec)
        finally:
            o2.stop()


def test_lock_config_requires_current_kdf_iterations(tmp_path):
    import json
    work = tmp_path / "lock_floor"
    work.mkdir()
    o = _start_ready(str(work), sd=False)
    _kill_proc(o)
    o = OsmProc(name="Alice", work_dir=str(work), clean=False,
                auto_pair=True).start()
    try:
        low = {
            "version": 1,
            "iter": 95999,
            "salt": "00" * 16,
            "nonce": "00" * 24,
            "wrapped": "00" * 48,
            "auto_lock_min": 5,
            "failed": 0,
        }
        raw = json.dumps(low).encode()
        b64 = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        assert _has(o.cmd(f"CMD:TEST_WRITE:data_lock.json:{b64}"),
                    "CMD:OK:test_write")
    finally:
        _kill_proc(o)
    o2 = _spawn(str(work), sd=False, auto_unlock=None)
    try:
        ls = o2.cmd("CMD:LOCK_STATE")
        assert _has(ls, "locked=1") and _has(ls, "pin=1") and \
            _has(ls, "corrupt=1"), ls
        rec = o2.cmd("CMD:RECOVERY_STATE")
        assert _has(rec, "available=1") and _has(rec, "storage=0") and \
            _has(rec, "lock=1"), rec
    finally:
        o2.stop()


def test_lock_config_rejects_malformed_and_noncanonical_fields(tmp_path):
    base = tmp_path / "base"
    _setup_baseline(base)
    valid = {
        "version": 1, "iter": 96000,
        "salt": "00" * 16, "nonce": "00" * 24, "wrapped": "00" * 48,
        "auto_lock_min": 5, "failed": 0,
    }
    dup_version = (
        b'{"version":1,"version":1,"iter":96000,'
        b'"salt":"' + b"00" * 16 + b'","nonce":"' + b"00" * 24 +
        b'","wrapped":"' + b"00" * 48 +
        b'","auto_lock_min":5,"failed":0}'
    )
    cases = [
        ("missing_auto", json.dumps({k: v for k, v in valid.items()
                                     if k != "auto_lock_min"}).encode()),
        ("version_2", json.dumps(dict(valid, version=2)).encode()),
        ("duplicate_version", dup_version),
        ("trailing_garbage", json.dumps(valid).encode() + b" junk"),
        ("failed_too_high", json.dumps(dict(valid, failed=1000001)).encode()),
        ("iter_below_floor", json.dumps(dict(valid, iter=95999)).encode()),
        ("extra_field", json.dumps(dict(valid, extra=1)).encode()),
        ("invalid_salt_hex", json.dumps(dict(valid, salt="zz" * 16)).encode()),
        ("auto_lock_too_high", json.dumps(dict(valid, auto_lock_min=61)).encode()),
    ]
    for label, raw in cases:
        work = tmp_path / f"lock_{label}"
        shutil.copytree(base, work)
        o = _spawn(str(work), sd=False, auto_unlock=None)
        try:
            assert _has(o.cmd(f"CMD:TEST_WRITE:data_lock.json:{_b64url(raw)}"),
                        "CMD:OK:test_write"), label
        finally:
            _kill_proc(o)
        o2 = _spawn(str(work), sd=False, auto_unlock=None)
        try:
            ls = o2.cmd("CMD:LOCK_STATE")
            assert _has(ls, "locked=1") and _has(ls, "pin=1") and \
                _has(ls, "corrupt=1"), (label, ls)
            rec = o2.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "available=1") and _has(rec, "lock=1"), (label, rec)
        finally:
            o2.stop()


def test_corrupt_locked_inbox_fails_closed_discards_on_unlock(tmp_path):
    work = tmp_path / "inbox"
    work.mkdir()
    o = _start_ready(str(work), sd=False)
    try:
        assert _has(o.cmd("CMD:LOCK"), "CMD:OK:lock")
        assert _has(o.cmd("CMD:TEST_CORRUPT:data_locked_inbox.json"),
                    "CMD:OK:corrupt")
        _kill_proc(o)
        o = None

        # Boot locked (no auto-unlock override needed). The corrupt legacy
        # locked-inbox file is flagged but does not block a normal unlock.
        o2 = _spawn(str(work), sd=False, auto_unlock=None)
        try:
            ls = o2.cmd("CMD:LOCK_STATE")
            assert _has(ls, "locked=1") and _has(ls, "corrupt=0"), ls
            assert _has(ls, "transport=0"), ls
            rec = o2.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "available=0") and _has(rec, "inbox=1"), rec
            assert _has(rec, "storage=0")
            assert o2.state()["inbox"] == 0

            # Locked boot is unreachable (TCP listener is closed).
            probe = TcpClient(o2.port, "LockedProbe")
            assert not probe.connect(pair=False, timeout=0.4)
            assert probe.sock is None

            # Unlock succeeds, starts the transport and discards the
            # unreadable queue so the next boot is healthy.
            assert _has(o2.cmd(f"CMD:UNLOCK:{PIN}"), "CMD:OK:unlock")
            assert o2.state()["locked"] == 0
            ls = o2.cmd("CMD:LOCK_STATE")
            assert _has(ls, "transport=1"), ls
            rec = o2.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "available=0") and _has(rec, "inbox=0"), rec
        finally:
            o2.stop()

        o3 = _spawn(str(work), sd=False, auto_unlock=PIN)
        try:
            assert o3.state()["locked"] == 0
            rec = o3.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "available=0") and _has(rec, "inbox=0"), rec
        finally:
            o3.stop()
    finally:
        if o:
            _kill_proc(o)



# ---- strict fail-closed fixtures for hosts/identity/vault stores -------------

def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _setup_baseline(base: Path) -> None:
    base.mkdir()
    o = _start_ready(str(base), sd=False)
    _kill_proc(o)


def test_partial_and_malformed_device_stores_fail_closed(tmp_path):
    base = tmp_path / "base"
    _setup_baseline(base)

    valid_host = {
        "id": "host-12345678", "name": "Laptop",
        "token": "aa" * 16, "totp_key": "bb" * 32, "paired": 1700000000,
    }
    host_cases = {
        "partial_second": (
            json.dumps([valid_host, {"id": "host-2", "name": "Bad"}]).encode()
        ),
        "field_bleed": (
            b'[{"id":"host-a","name":"A"},'
            b'{"id":"host-b","name":"B","token":"' + b"aa" * 16 +
            b'","totp_key":"' + b"bb" * 32 + b'","paired":1}]'
        ),
        "duplicate_id": json.dumps([valid_host, dict(valid_host, name="Other")]).encode(),
        "extra_field": json.dumps([dict(valid_host, extra=1)]).encode(),
        "trailing_garbage": json.dumps([valid_host]).encode() + b" junk",
    }
    for label, raw in host_cases.items():
        work = tmp_path / f"hosts_{label}"
        shutil.copytree(base, work)
        o = _spawn(str(work), sd=False, auto_unlock=None)
        try:
            assert _has(o.cmd(f"CMD:TEST_WRITE:data_hosts.json:{_b64url(raw)}"),
                        "CMD:OK:test_write"), label
        finally:
            _kill_proc(o)
        img_before = (work / "osm_data.img").read_bytes()
        o2 = _spawn(str(work), sd=False, auto_unlock=None)
        try:
            assert o2.ui_state()["screen"] == "LOCK", label
            rec = o2.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "available=1") and _has(rec, "storage=1"), (label, rec)
            assert o2.state()["hosts"] == [], label
        finally:
            o2.stop()
        assert (work / "osm_data.img").read_bytes() == img_before, label

    inbox_raw = (b'[\n  {"env":"OSM:MSG:OK","host":"host-1","ts":1},\n'
                 b'  {"env":"OSM:MSG:BAD","host":"host-1"}\n]\n')
    work = tmp_path / "inbox_partial"
    shutil.copytree(base, work)
    o = _spawn(str(work), sd=False, auto_unlock=None)
    try:
        assert _has(o.cmd(f"CMD:TEST_WRITE:data_locked_inbox.json:{_b64url(inbox_raw)}"),
                    "CMD:OK:test_write")
    finally:
        _kill_proc(o)
    o2 = _spawn(str(work), sd=False, auto_unlock=None)
    try:
        rec = o2.cmd("CMD:RECOVERY_STATE")
        assert _has(rec, "inbox=1") and _has(rec, "available=0"), rec
        ls = o2.cmd("CMD:LOCK_STATE")
        assert _has(ls, "locked=1") and _has(ls, "inbox=0"), ls
        assert _has(o2.cmd(f"CMD:UNLOCK:{PIN}"), "CMD:OK:unlock")
        rec = o2.cmd("CMD:RECOVERY_STATE")
        assert _has(rec, "inbox=0"), rec
    finally:
        o2.stop()


def test_partial_and_malformed_vault_stores_fail_closed(tmp_path):
    base = tmp_path / "base"
    _setup_baseline(base)
    pub_b64 = base64.b64encode(bytes(32)).decode()
    priv_b64 = base64.b64encode(bytes(32)).decode()
    pk_b64 = base64.b64encode(bytes(32)).decode()
    cases = [
        ("contacts_missing_pubkey", "data_contacts.json",
         b'[{"id":1,"name":"A","status":2,"unread":0,"pubkey":""},'
         b'{"id":2,"name":"B","status":2,"unread":0}]'),
        ("contacts_bad_utf8", "data_contacts.json",
         b'[{"id":1,"name":"Bad\xff","status":2,"unread":0,"pubkey":""}]'),
        ("messages_missing_fields", "data_messages.json",
         b'{"rev":1,"messages":[\n  {"id":1}\n]}\n'),
        ("messages_bad_utf8", "data_messages.json",
         b'{"rev":1,"messages":[\n'
         b'  {"id":1,"cid":1,"dir":0,"ts":1,"text":"bad\xff"}\n'
         b']}\n'),
        ("messages_duplicate_id", "data_messages.json",
         b'{"rev":1,"messages":[\n'
         b'  {"id":1, "cid":1, "dir":0, "ts":1, "text":"a"},\n'
         b'  {"id":1, "cid":1, "dir":0, "ts":2, "text":"b"}\n'
         b']}\n'),
        ("pending_partial", "data_pending_keys.json",
         b'[{"pubkey":"' + pk_b64.encode() +
         b'","received":1},{"pubkey":"notbase64","received":2}]'),
        ("outbox_missing_id", "data_outbox.json",
         b'[\n  {"uuid":1,"data":"OSM:MSG:AAAA","host":""}\n]\n'),
        ("identity_mismatched_keys", "data_identity.json",
         json.dumps({"pubkey": pub_b64, "privkey": priv_b64}).encode()),
        ("identity_missing_colon", "data_identity.json",
         b'{"pubkey" "' + pub_b64.encode() + b'","privkey":"' +
         priv_b64.encode() + b'"}'),
        ("contacts_id_uint32_max", "data_contacts.json",
         b'[{"id":4294967295,"name":"A","status":2,"unread":0,"pubkey":""}]'),
        ("messages_id_uint32_max", "data_messages.json",
         b'{"rev":1,"messages":[\n'
         b'  {"id":4294967295,"cid":1,"dir":0,"ts":1,"text":"a"}\n'
         b']}\n'),
        ("messages_rev_uint32_max", "data_messages.json",
         b'{"rev":4294967295,"messages":[\n]}\n'),
    ]
    for label, filename, raw in cases:
        work = tmp_path / label
        shutil.copytree(base, work)
        o = _spawn(str(work), sd=False, auto_unlock=PIN)
        try:
            assert _has(o.cmd(f"CMD:TEST_WRITE_VAULT:{filename}:{_b64url(raw)}"),
                        "CMD:OK:test_write_vault"), label
        finally:
            _kill_proc(o)
        o2 = _spawn(str(work), sd=False, auto_unlock=PIN)
        try:
            assert o2.ui_state()["screen"] == "LOCK", label
            rec = o2.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "available=1") and _has(rec, "storage=1"), (label, rec)
            ls = o2.cmd("CMD:LOCK_STATE")
            assert _has(ls, "locked=1") and _has(ls, "pin=1"), (label, ls)
        finally:
            o2.stop()


def test_near_max_contact_and_message_ids_wrap_without_corruption(tmp_path):
    work = tmp_path / "id_wrap"
    work.mkdir()
    o = None
    try:
        o = _start_ready(str(work), sd=False)
        _, peer_pk = make_peer_keys()
        edge_pub = base64.b64encode(peer_pk).decode("ascii")
        contacts_raw = (
            b'[{"id":4294967294,"name":"Edge","status":2,"unread":0,'
            b'"pubkey":"' + edge_pub.encode("ascii") + b'"}]')
        messages_raw = (
            b'{"rev":1,"messages":[\n'
            b'  {"id":4294967294,"cid":1,"dir":0,"ts":1,"text":"edge"}\n'
            b']}\n')
        assert _has(o.cmd(f"CMD:TEST_WRITE_VAULT:data_contacts.json:"
                          f"{_b64url(contacts_raw)}"), "CMD:OK:test_write_vault")
        assert _has(o.cmd(f"CMD:TEST_WRITE_VAULT:data_messages.json:"
                          f"{_b64url(messages_raw)}"), "CMD:OK:test_write_vault")
        _kill_proc(o)
        o = None

        o = _spawn(str(work), sd=False, auto_unlock=PIN)
        assert _has(o.cmd("CMD:LOCK"), "CMD:OK:lock")
        # Reload vault with near-max IDs (unlock via boot env on restart).
        _kill_proc(o)
        o = _spawn(str(work), sd=False, auto_unlock=PIN)
        st = o.state()
        assert [c["name"] for c in st["contacts"]] == ["Edge"], st
        assert [m["text"] for m in st["messages"]] == ["edge"], st
        assert _has(o.cmd("CMD:ADD:Next"), "CMD:OK:add:Next")
        assert _has(o.cmd("CMD:SEND:Edge:after-wrap"), "CMD:OK:send:Edge:")
        st = o.state()
        assert len(st["contacts"]) == 2, st
        assert any(m["text"] == "after-wrap" for m in st["messages"]), st
        ids = [m["id"] for m in st["messages"]]
        assert all(i != 0 and i != 0xFFFFFFFF for i in ids), ids
    finally:
        if o:
            _kill_proc(o)
    # A restart must accept the stores saved after wrap.
    o = _spawn(str(work), sd=False, auto_unlock=PIN)
    try:
        st = o.state()
        assert [c["name"] for c in st["contacts"]] == ["Edge", "Next"], st
        assert any(m["text"] == "after-wrap" for m in st["messages"]), st
        rec = o.cmd("CMD:RECOVERY_STATE")
        assert _has(rec, "available=0"), rec
    finally:
        _kill_proc(o)


def test_sd_mount_rejects_non_directory_root(tmp_path):
    base = tmp_path / "base"
    _setup_baseline(base)
    work = tmp_path / "work"
    shutil.copytree(base, work)
    bad = tmp_path / "not_a_card"
    bad.write_text("regular file")
    with _env(OSM_SD_ROOT=str(bad)):
        o = _spawn(str(work), sd=True, auto_unlock=PIN)
        try:
            ls = o.cmd("CMD:LOCK_STATE")
            assert _has(ls, "locked=0") and _has(ls, "sd=0"), ls
        finally:
            _kill_proc(o)


def test_sd_backup_mirror_recovered_after_interrupted_fatfs_commit(
        sd_baseline, tmp_path):
    old_texts = sd_baseline["old_texts"]
    newer = sd_baseline["newer_text"]
    work = tmp_path / "sd_bak_recover"
    _write_work(work, sd_baseline, None)
    sd_dir = work / "sdcard"
    sd_dir.mkdir(exist_ok=True)
    # Interrupted FATFS commit: main file moved to .bak, new file not yet in
    # place.
    (sd_dir / "osm_messages.dat.bak").write_bytes(sd_baseline["newer_sd"])
    o = _spawn(str(work), sd=True, auto_unlock=PIN)
    try:
        assert [m["text"] for m in o.state()["messages"]] == old_texts + [newer]
        # A later save commits main and cleans the stale backup.
        assert o.state()["contacts"], "fixture contact missing"
        peer = o.state()["contacts"][0]["name"]
        assert _has(o.cmd(f"CMD:SEND:{peer}:after-backup"), f"CMD:OK:send:{peer}:")
        assert (sd_dir / "osm_messages.dat").is_file()
        assert not (sd_dir / "osm_messages.dat.bak").exists()
    finally:
        _kill_proc(o)


def test_clock_save_failure_rolls_back_in_memory_time(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("chmod cannot block writes as root")
    work = tmp_path / "clock"
    work.mkdir()
    o = None
    try:
        o = start_ready("Alice", work_dir=str(work), open_contacts=False)
        o.tap_obj("status_clock_btn")
        assert o.ui_state()["screen"] == "TIME"
        o.open_textarea("date_input")
        o.backspace(10)
        o.type_text("2031-07-04")
        o.open_textarea("time_input")
        o.backspace(5)
        o.type_text("9:45")
        if o.text("time_ampm_btn") != "AM":
            o.tap_obj("time_ampm_btn")
        before = o.clock()["epoch"]
        os.chmod(work, 0o555)
        try:
            o.tap_obj("time_save_btn")
            assert o.text("time_message") == "Could not save clock"
            clk = o.clock()
            assert abs(clk["epoch"] - before) <= 5, clk
            assert "2031-07-04" not in clk["local"], clk
            assert not (work / "device_clock.json").exists()
        finally:
            os.chmod(work, 0o755)
        o.tap_obj("time_save_btn")
        assert o.text("time_message") == "Clock updated"
        assert o.clock()["local"].startswith("2031-07-04T09:45")
    finally:
        if o:
            _kill_proc(o)


def test_host_time_sync_failure_leaves_clock_and_timezone_unchanged(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("chmod cannot block writes as root")
    work = tmp_path / "time_sync_fail"
    work.mkdir()
    o = ca = None
    try:
        o = _start_ready(str(work), sd=False)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True), ca.last_error
        before = o.clock()
        target = int(before["epoch"]) + 90000
        os.chmod(work, 0o555)
        try:
            ca.send_message(CHAR_UUID_RX, f"OSM:TIME:{target}:120".encode())
            time.sleep(0.35)
            during = o.clock()
            assert abs(during["epoch"] - before["epoch"]) <= 5, (before, during)
            assert during["tz"] == before["tz"], (before, during)
            assert not (work / "device_clock.json").exists()
        finally:
            os.chmod(work, 0o755)
        ca.send_message(CHAR_UUID_RX, f"OSM:TIME:{target}:120".encode())
        o.wait_for(lambda: abs(o.clock()["epoch"] - target) <= 5 and
                   o.clock()["tz"] == 120, timeout=4.0,
                   desc="clock sync after storage recovery")
    finally:
        if ca:
            ca.disconnect()
        if o:
            _kill_proc(o)


def test_messages_sd_mirror_not_committed_on_internal_save_failure(tmp_path):
    work = tmp_path / "sd_rollback"
    work.mkdir()
    o = None
    try:
        o = _start_ready(str(work), sd=True)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True), ca.last_error
        ca, _sk, _pk = _pair_and_establish(o, ca)
        ca.disconnect()
        assert _has(o.cmd("CMD:SEND:Peer:keep-sd"), "CMD:OK:send:Peer:")
        sd_path = work / "sdcard" / "osm_messages.dat"
        assert sd_path.is_file()
        sd_before = sd_path.read_bytes()

        _arm(o, "data_messages.json:write:io")
        assert _has(o.cmd("CMD:DELETE:Peer"), "CMD:ERR:delete_failed:Peer")
        st = o.state()
        assert any(c["name"] == "Peer" for c in st["contacts"])
        assert any(m["text"] == "keep-sd" for m in st["messages"])
        assert sd_path.read_bytes() == sd_before
        _kill_proc(o)
        o = None

        o2 = _spawn(str(work), sd=True, auto_unlock=PIN)
        try:
            st = o2.state()
            assert any(c["name"] == "Peer" for c in st["contacts"])
            assert any(m["text"] == "keep-sd" for m in st["messages"])
        finally:
            o2.stop()
    finally:
        if o:
            _kill_proc(o)


# ---- JSON escaping / Unicode / control characters ---------------------------

def test_json_escaping_unicode_and_control_roundtrip(tmp_path):
    work = tmp_path / "escapes"
    work.mkdir()
    o = _start_ready(str(work), sd=False)
    ca = None
    try:
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True), ca.last_error
        ca, peer_sk, _peer_pk = _pair_and_establish(o, ca)
        dev_pub = _device_pubkey(o)

        # Contact: Unicode name roundtrips; JSON-hostile/control characters
        # are rejected at validation.
        cname = "Zoë 日本語 Équipe"
        assert _has(o.cmd(f"CMD:ADD_CONTACT:{cname}:0:"),
                    f"CMD:OK:add_contact:{cname}")
        before = len(o.state()["contacts"])
        for bad in ('Bad"Name', "Bad\\Name", "Bad\tName"):
            resp = o.cmd(f"CMD:ADD_CONTACT:{bad}:0:")
            assert _has(resp, "CMD:ERR:invalid_contact_name"), (bad, resp)
        assert len(o.state()["contacts"]) == before

        # Message: quotes/backslash/tab/Unicode/colon via plaintext command.
        out_text = 'q"uote back\\slash tab\tcolon: unicode café 日本語'
        assert _has(o.cmd(f"CMD:SEND:Peer:{out_text}"), "CMD:OK:send:Peer:")
        assert any(m["text"] == out_text for m in o.state()["messages"])

        # Inbound encrypted message with CR/LF/control chars roundtrips
        # through the JSON store (verified again after restart below).
        control_text = 'line1\nline2\ttab\rcr\x01ctrl "q" \\ unicode Ω'
        cipher = _encrypt_from_peer(control_text, dev_pub, peer_sk)
        ca.send_message(CHAR_UUID_RX, b"OSM:MSG:" + cipher)

        def raw_state():
            return "\n".join(o.state_lines())

        o.wait_for(lambda: control_text in raw_state(),
                   desc="control-char message stored")
        ca.poll(timeout=0.1)

        # Password Manager: quotes/backslash title and field value roundtrip.
        pw_title = 'P"w\\Title'
        pw_value = 'V"al\\ue'
        open_password_manager(o)
        create_entry(o, pw_title)
        enter_edit_mode(o)
        add_field(o, "pm_type_password_btn", pw_value)
        leave_edit_mode(o)
        assert o.text("pm_entry_title") == pw_title
        assert o.text("pm_field_value:0") == pw_value
        assert pm_state(o) == {"entries": 1, "fields": 1,
                               "locked": False, "vault": True}

        # TOTP: quotes/backslash/Unicode title/issuer/account provisioned and
        # stored; control-character metadata is rejected.
        totp_title = 'A"B\\C Ω'
        totp_issuer = 'Iss"Ω'
        totp_account = 'acct\\"@例.jp'
        assert provision_entry(
            o, ca, totp_entry(title=totp_title, issuer=totp_issuer,
                              account=totp_account,
                              secret=TOTP_RFC_SHA1)) == "OSM:TOTP_OK:1"
        assert totp_state(o) == {"entries": 1, "locked": False, "vault": True}
        bad = totp_entry(title="bad\ntitle", issuer="x", account="y",
                         secret=TOTP_RFC_SHA1)
        assert provision_entry(o, ca, bad).startswith("OSM:TOTP_ERR:")
        assert totp_state(o)["entries"] == 1
        ca.disconnect()
        ca = None

        err = o.stop()
        o = None
        for secret in (control_text, pw_value, TOTP_RFC_SHA1):
            assert secret not in err, secret

        # Restart and verify every store roundtripped through JSON/OSM2.
        o = _spawn(str(work), sd=False, auto_unlock=PIN)
        assert o.state()["locked"] == 0
        joined = "\n".join(o.state_lines())
        assert control_text in joined
        assert out_text in o.state()["messages"][0]["text"] or \
            any(m["text"] == out_text for m in o.state()["messages"])
        contact_names = [c.get("name") for c in o.state()["contacts"]]
        assert cname in contact_names or \
            any(c["name"] == cname for c in o.state()["contacts"])

        open_password_manager(o)
        assert o.find("pm_entry_row:1", name_only=True) is not None
        o.tap_obj("pm_entry_row:1")
        assert o.text("pm_entry_title") == pw_title
        assert o.text("pm_field_value:0") == pw_value

        # Return home via Back, then open Authenticator and verify metadata.
        for _ in range(4):
            if o.ui_state()["screen"] == "HOME":
                break
            o.tap_obj("back_btn")
        assert o.ui_state()["screen"] == "HOME", o.ui_state()
        open_authenticator(o)
        assert o.text("totp_entry_name:1") == totp_title
        o.tap_obj("totp_entry_row:1")
        assert o.text("totp_entry_title") == totp_title
        assert o.text("totp_issuer") == "Issuer: " + totp_issuer
        assert o.text("totp_account") == "Account: " + totp_account
    finally:
        if ca:
            ca.disconnect()
        if o:
            o.cleanup()


# ---- Persistence failure injection and rollback semantics -------------------

def _arm(o: OsmProc, rule: str) -> None:
    assert _has(o.cmd(f"CMD:TEST_FAIL_STORAGE:{rule}"),
                "CMD:OK:test_fail_storage")


def test_lock_storage_faults_block_unlock_and_pending_save(tmp_path):
    work = tmp_path / "lock_faults"
    work.mkdir()
    o = _start_ready(str(work), sd=False)
    try:
        assert _has(o.cmd("CMD:LOCK"), "CMD:OK:lock")
        # A clean unlock does not rewrite data_lock.json: an armed write fault
        # must remain unconsumed and the unlock still succeeds.
        _arm(o, "data_lock.json:write:io")
        assert _has(o.cmd(f"CMD:UNLOCK:{PIN}"), "CMD:OK:unlock")
        assert _has(o.cmd("CMD:LOCK"), "CMD:OK:lock")

        # The armed fault is still pending, so recording this wrong attempt
        # fails closed and reports a storage error instead of a plain retry.
        assert _has(o.cmd("CMD:UNLOCK:000000"), "CMD:ERR:storage_fault")
        st = o.cmd("CMD:LOCK_STATE")
        assert _has(st, "locked=1") and _has(st, "failed=1"), st

        # Pending save: even the correct PIN is refused until persistence
        # succeeds; the vault key stays unavailable.
        _arm(o, "data_lock.json:write:io")
        assert _has(o.cmd(f"CMD:UNLOCK:{PIN}"), "CMD:ERR:storage_fault")
        st = o.cmd("CMD:LOCK_STATE")
        assert _has(st, "locked=1") and _has(st, "failed=1"), st
        pm = o.cmd("CMD:PM_STATE")
        assert _has(pm, "locked=1") and _has(pm, "vault=0"), pm

        # Once storage recovers, the pending save is retried before PIN
        # verification, then a successful unlock clears and persists failure.
        assert _has(o.cmd(f"CMD:UNLOCK:{PIN}"), "CMD:OK:unlock")
        st = o.cmd("CMD:LOCK_STATE")
        assert _has(st, "locked=0") and _has(st, "failed=0"), st

        # Clearing a persisted failure streak must fail closed if the save
        # fails after PIN verification: lock the vault and keep the old state.
        assert _has(o.cmd("CMD:LOCK"), "CMD:OK:lock")
        assert _has(o.cmd("CMD:UNLOCK:000000"), "CMD:ERR:wrong_pin")
        assert _has(o.cmd("CMD:LOCK_STATE"), "failed=1")
        _arm(o, "data_lock.json:write:io")
        assert _has(o.cmd(f"CMD:UNLOCK:{PIN}"), "CMD:ERR:storage_fault")
        st = o.cmd("CMD:LOCK_STATE")
        assert _has(st, "locked=1") and _has(st, "failed=1"), st
        pm = o.cmd("CMD:PM_STATE")
        assert _has(pm, "vault=0"), pm

        assert _has(o.cmd(f"CMD:UNLOCK:{PIN}"), "CMD:OK:unlock")
        st = o.cmd("CMD:LOCK_STATE")
        assert _has(st, "locked=0") and _has(st, "failed=0"), st
    finally:
        _kill_proc(o)


def test_contact_delete_rolls_back_and_reports_storage_failures(tmp_path):
    work = tmp_path / "contact_delete"
    work.mkdir()
    o = _start_ready(str(work), sd=False)
    ca = None
    try:
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True), ca.last_error
        ca, _sk, _pk = _pair_and_establish(o, ca)
        ca.disconnect()
        ca = None
        assert _has(o.cmd("CMD:SEND:Peer:keep-me"),
                    "CMD:OK:send:Peer:")
        st = o.state()
        assert any(c["name"] == "Peer" for c in st["contacts"])
        assert any(m["text"] == "keep-me" for m in st["messages"])
        assert st["outbox"] == 1

        # Message-store failure aborts before deleting anything.
        _arm(o, "data_messages.json:write:io")
        assert _has(o.cmd("CMD:DELETE:Peer"), "CMD:ERR:delete_failed:Peer")
        st = o.state()
        assert any(c["name"] == "Peer" for c in st["contacts"])
        assert any(m["text"] == "keep-me" for m in st["messages"])
        assert st["outbox"] == 1

        # Outbox-store failure rolls the whole delete back: contact, message
        # history and queued envelopes all remain intact and retryable.
        _arm(o, "data_outbox.json:write:io")
        assert _has(o.cmd("CMD:DELETE:Peer"), "CMD:ERR:delete_failed:Peer")
        st = o.state()
        assert any(c["name"] == "Peer" for c in st["contacts"])
        assert any(m["text"] == "keep-me" for m in st["messages"])
        assert st["outbox"] == 1

        # Contact-store failure restores the row at its original index and
        # rolls back dependent message/outbox deletions as well.
        _arm(o, "data_contacts.json:write:io")
        assert _has(o.cmd("CMD:DELETE:Peer"), "CMD:ERR:delete_failed:Peer")
        st = o.state()
        assert [c["name"] for c in st["contacts"]] == ["Peer"]
        assert any(m["text"] == "keep-me" for m in st["messages"])
        assert st["outbox"] == 1

        assert _has(o.cmd("CMD:DELETE:Peer"), "CMD:OK:delete:Peer")
        st = o.state()
        assert not st["contacts"] and st["outbox"] == 0
        assert not st["messages"]
    finally:
        if ca:
            ca.disconnect()
        _kill_proc(o)


def test_contact_rename_rewrites_queued_envelopes_and_rolls_back(tmp_path):
    work = tmp_path / "contact_rename"
    work.mkdir()
    o = ca = None
    try:
        o = _start_ready(str(work), sd=False)
        assert _has(o.cmd("CMD:ADD:Old"), "CMD:OK:add:Old")
        assert _has(o.cmd("CMD:ADD:Keep"), "CMD:OK:add:Keep")
        assert o.state()["outbox"] == 2

        # Outbox persistence failure leaves the contact and queue unchanged.
        _arm(o, "data_outbox.json:write:io")
        assert _has(o.cmd("CMD:RENAME:Old:New"), "CMD:ERR:rename_failed")
        st = o.state()
        assert [c["name"] for c in st["contacts"]] == ["Old", "Keep"]
        assert st["outbox"] == 2

        # Contact persistence failure rolls the outbox rewrite back too.
        _arm(o, "data_contacts.json:write:io")
        assert _has(o.cmd("CMD:RENAME:Old:New"), "CMD:ERR:rename_failed")
        st = o.state()
        assert [c["name"] for c in st["contacts"]] == ["Old", "Keep"]
        assert st["outbox"] == 2

        # Successful rename rewrites the queued key envelope recipient.
        assert _has(o.cmd("CMD:RENAME:Old:New"), "CMD:OK:renamed")
        assert [c["name"] for c in o.state()["contacts"]] == ["New", "Keep"]
        assert o.state()["outbox"] == 2
        # Renaming then deleting leaves no orphan envelope under the old name.
        assert _has(o.cmd("CMD:RENAME:Keep:Kept"), "CMD:OK:renamed")
        assert _has(o.cmd("CMD:DELETE:Kept"), "CMD:OK:delete:Kept")
        st = o.state()
        assert [c["name"] for c in st["contacts"]] == ["New"]
        assert st["outbox"] == 1

        # Connecting the host delivers the renamed recipient, not the old name.
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True), ca.last_error
        msgs = ca.poll_until(
            lambda ms: any(d.startswith(b"OSM:KEY:") for _, d in ms),
            timeout=3)
        keys = [d.decode() for _, d in msgs if d.startswith(b"OSM:KEY:")]
        assert keys, msgs
        recipients = [b64url_decode(k[len("OSM:KEY:"):].split(":", 1)[0])
                      for k in keys]
        assert recipients == ["New"], recipients
        assert not any(b"Old" in k.encode() or b"Keep" in k.encode()
                       for k in keys)
    finally:
        if ca:
            ca.disconnect()
        if o:
            _kill_proc(o)


def test_incoming_message_and_pending_key_failures_roll_back(tmp_path):
    work = tmp_path / "inbound_rollback"
    work.mkdir()
    o = ca = None
    try:
        o = _start_ready(str(work), sd=False)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True), ca.last_error
        ca, sk, pk = _pair_and_establish(o, ca, "Peer")
        dev_pub = base64.b64decode(osm_pubkey(o))

        # Message persistence failure: no ACK, no in-memory message, no unread.
        ct = encrypt_from_peer("first persisted later", sk, dev_pub)
        env = b"OSM:MSG:" + ct.encode()
        msg_id = ca.compute_msg_id(env)
        _arm(o, "data_messages.json:write:io")
        ca.send_message(CHAR_UUID_RX, env)
        time.sleep(0.3)
        st = o.state()
        assert st["messages"] == [], st
        assert st["unread"].get("Peer", 0) == 0, st
        assert msg_id not in ca.acks_received
        # Retry succeeds once storage is available.
        ca.send_message(CHAR_UUID_RX, env)
        o.wait_for(lambda: len(o.state()["messages"]) == 1 and
                   o.state()["unread"].get("Peer") == 1,
                   timeout=4.0, desc="message retry persisted")

        # Unread-counter persistence failure also rolls the message back so a
        # retry yields one message with the correct unread count.
        ct2 = encrypt_from_peer("second persisted later", sk, dev_pub)
        env2 = b"OSM:MSG:" + ct2.encode()
        _arm(o, "data_contacts.json:write:io")
        ca.send_message(CHAR_UUID_RX, env2)
        time.sleep(0.3)
        st = o.state()
        assert len(st["messages"]) == 1, st
        assert st["unread"].get("Peer") == 1, st
        ca.send_message(CHAR_UUID_RX, env2)
        o.wait_for(lambda: len(o.state()["messages"]) == 2 and
                   o.state()["unread"].get("Peer") == 2,
                   timeout=4.0, desc="message retry after unread failure")

        # Pending key persistence failure does not leave a RAM-only key that a
        # later save could persist; retry stores it once.
        _, peer_pub = make_peer_keys()
        key_env = b"OSM:KEY:" + base64.b64encode(peer_pub)
        _arm(o, "data_pending_keys.json:write:io")
        ca.send_message(CHAR_UUID_RX, key_env)
        time.sleep(0.3)
        assert o.state()["pending_keys"] == [], o.state()
        ca.send_message(CHAR_UUID_RX, key_env)
        o.wait_for(lambda: len(o.state()["pending_keys"]) == 1,
                   timeout=4.0, desc="pending key retry persisted")

        # If both the contact-unread save and the compensating message-remove
        # save fail, fail closed instead of leaving an unlocked disk/RAM
        # mismatch that resurrects the message on reboot.
        ct3 = encrypt_from_peer("rollback also fails", sk, dev_pub)
        env3 = b"OSM:MSG:" + ct3.encode()
        _arm(o, "data_contacts.json:write:io")
        _arm(o, "data_messages.json:write:io:1:100000")
        ca.send_message(CHAR_UUID_RX, env3)
        o.wait_for(lambda: o.ui_state().get("screen") == "LOCK",
                   timeout=5.0, desc="inbound rollback fail-closed")
        ls = o.cmd("CMD:LOCK_STATE")
        assert _has(ls, "locked=1"), ls
        rec = o.cmd("CMD:RECOVERY_STATE")
        assert _has(rec, "available=1") and _has(rec, "storage=1"), rec
        st = o.state()
        assert st["messages"] == [] and st["contacts"] == [], st
        lines = o.state_lines()
        assert not any("rollback also fails" in line for line in lines), lines
    finally:
        if ca:
            ca.disconnect()
        if o:
            _kill_proc(o)


def test_pairing_and_host_rename_storage_rollbacks(tmp_path):
    work = tmp_path / "pair_rollback"
    work.mkdir()
    o = _start_ready(str(work), sd=False, auto_pair=False)
    ca = None
    try:
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=False), ca.last_error
        ca.pair_request(host_name="Laptop")
        o.wait_for(lambda: o.find("pair_approve_btn", name_only=True),
                   desc="pair prompt")
        _arm(o, "data_hosts.json:write:io")
        assert _has(o.cmd("CMD:PAIR_APPROVE"), "CMD:ERR:pair_failed")
        assert o.state()["hosts"] == []
        # The prompt remains available for retry and no encrypted token was
        # sent to the browser.
        assert o.find("pair_approve_btn", name_only=True)
        extra = ca._poll_new(0.3)
        assert not any(d.startswith(b"OSM:PAIR_OK2:") for _, d in extra), extra

        assert _has(o.cmd("CMD:PAIR_APPROVE"), "CMD:OK:pair_approve")
        assert ca._wait_auth(b"OSM:PAIR_OK2:", 3.0), ca.last_error
        st = o.state()
        assert len(st["hosts"]) == 1 and st["hosts"][0]["name"] == "Laptop"
        host_id = st["hosts"][0]["id"]
        assert st["active_host"] == host_id
        ca.disconnect()

        # Reconnect with a new name: host-name persistence failure rejects
        # auth and keeps the stored name unchanged.
        _arm(o, "data_hosts.json:write:io")
        assert not ca.connect(pair=True, host_name="Renamed")
        assert "HELLO_ERR:storage" in ca.last_error, ca.last_error
        st = o.state()
        assert len(st["hosts"]) == 1 and st["hosts"][0]["name"] == "Laptop", st
        ca.disconnect()

        assert ca.connect(pair=True, host_name="Renamed"), ca.last_error
        st = o.state()
        assert len(st["hosts"]) == 1 and st["hosts"][0]["name"] == "Renamed", st
        assert st["hosts"][0]["id"] == host_id
        assert st["active_host"] == host_id
    finally:
        if ca:
            ca.disconnect()
        _kill_proc(o)


def test_pairing_rollback_reload_failure_fails_closed(tmp_path):
    work = tmp_path / "pair_rollback_reload"
    work.mkdir()
    o = ca = None
    try:
        o = _start_ready(str(work), sd=False, auto_pair=False)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=False), ca.last_error
        ca.pair_request(host_name="Laptop")
        o.wait_for(lambda: o.find("pair_approve_btn", name_only=True),
                   desc="pair prompt")
        # First host save succeeds; delivery of PAIR_OK2 fails; the rollback
        # host save fails too (skip first) and the reload also fails.
        _arm(o, "data_hosts.json:write:io:1:1")
        _arm(o, "data_hosts.json:read:io")
        assert _has(o.cmd("CMD:TEST_FAIL_SEND:1"), "CMD:OK:test_fail_send:1")
        assert _has(o.cmd("CMD:PAIR_APPROVE"), "CMD:ERR:pair_failed")
        o.wait_for(lambda: o.ui_state().get("screen") == "LOCK",
                   timeout=5.0, desc="pairing rollback fail-closed")
        ls = o.cmd("CMD:LOCK_STATE")
        assert _has(ls, "locked=1"), ls
        rec = o.cmd("CMD:RECOVERY_STATE")
        assert _has(rec, "available=1") and _has(rec, "storage=1"), rec
        assert o.state()["hosts"] == []
        assert not any(d.startswith(b"OSM:PAIR_OK2:") for _, d in ca.poll(0.2))
        o.cmd("CMD:TEST_FAIL_SEND:0")
    finally:
        if ca:
            ca.disconnect()
        _kill_proc(o)


def test_unprovisioned_setup_rejects_host_pairing_and_auth(tmp_path):
    work = tmp_path / "setup_pairing"
    work.mkdir()
    o = ca = None
    try:
        with _env(OSM_AUTO_UNLOCK_PIN=None, OSM_SD_DISABLE="1"):
            o = OsmProc(name="Alice", work_dir=str(work), clean=True,
                        auto_pair=True).start()
        assert o.ui_state().get("screen") == "SETUP", o.ui_state()
        ca = TcpClient(o.port, "EarlyHost")
        assert ca.connect(pair=False), ca.last_error
        ca.pair_request(host_name="EarlyHost")
        msgs = ca.poll_until(
            lambda ms: any(d.startswith(b"OSM:PAIR_DENIED:") for _, d in ms),
            timeout=2.0)
        denied = [d for _, d in msgs if d.startswith(b"OSM:PAIR_DENIED:")]
        assert denied == [b"OSM:PAIR_DENIED:busy"], msgs
        assert o.find("pair_approve_btn", name_only=True) is None
        assert o.state()["hosts"] == []

        # AUTH_REQ on an unprovisioned device is dropped without challenge or
        # response and leaves no authenticated session.
        ca.send_message(CHAR_UUID_RX, b"OSM:AUTH_REQ:host-12345678:Laptop")
        extra = ca.poll(timeout=0.3)
        assert not any(d.startswith((b"OSM:AUTH_", b"OSM:HELLO_",
                                     b"OSM:UNPAIRED:"))
                       for _, d in extra), extra
        assert o.state()["hosts"] == []
    finally:
        if ca:
            ca.disconnect()
        _kill_proc(o)


def test_locked_inbox_partial_trim_save_failure_fails_closed(tmp_path):
    work = tmp_path / "inbox_partial_trim"
    work.mkdir()
    o = ca = o2 = None
    try:
        o = _start_ready(str(work), sd=False)
        ca = TcpClient(o.port, "Phone")
        assert ca.connect(pair=True), ca.last_error
        # Fill the pending-key queue with 8 distinct keys.
        for i in range(8):
            _, pk = make_peer_keys()
            ca.send_message(CHAR_UUID_RX,
                            b"OSM:KEY:" + base64.b64encode(pk))
            o.wait_for(lambda: o.state()["pending"] == i + 1,
                       desc=f"pending key {i + 1}")
        # Stage a two-entry locked inbox: one valid new key that must be
        # deferred because the queue is full, and one harmless legacy entry.
        _, extra_pk = make_peer_keys()
        extra_b64 = base64.b64encode(extra_pk).decode()
        raw = (b'[\n  {"env":"OSM:KEY:' + extra_b64.encode() +
               b'","host":"host-12345678","ts":1},\n'
               b'  {"env":"OSM:MSG:LEGACY","host":"host-12345678","ts":2}\n]\n')
        assert _has(o.cmd(f"CMD:TEST_WRITE:data_locked_inbox.json:{_b64url(raw)}"),
                    "CMD:OK:test_write")
        _kill_proc(o)
        o = None
        ca.disconnect()
        ca = None

        o2 = _spawn(str(work), sd=False, auto_unlock=None)
        assert o2.state().get("inbox") == 2
        # Unlock processes the legacy entry and defers the full-queue key;
        # persisting the trimmed one-entry inbox fails -> fail closed.
        _arm(o2, "data_locked_inbox.json:write:io")
        res = o2.cmd(f"CMD:UNLOCK:{PIN}")
        assert _has(res, "CMD:ERR:unlock_failed"), res
        ls = o2.cmd("CMD:LOCK_STATE")
        assert _has(ls, "locked=1") and _has(ls, "transport=0"), ls
        rec = o2.cmd("CMD:RECOVERY_STATE")
        assert _has(rec, "available=1") and _has(rec, "storage=1"), rec
        assert o2.ui_state().get("screen") == "LOCK"
    finally:
        if ca:
            ca.disconnect()
        if o:
            _kill_proc(o)
        if o2:
            _kill_proc(o2)


def test_locked_inbox_handler_failure_halts_and_preserves_remaining_entries(tmp_path):
    work = tmp_path / "inbox_handler_fail"
    work.mkdir()
    o = ca = o2 = o3 = None
    try:
        o = _start_ready(str(work), sd=False)
        ca, peer_sk, _peer_pk = _pair_and_establish(o)
        dev_pub = _device_pubkey(o)
        cipher = _encrypt_from_peer("locked entry", dev_pub, peer_sk).decode()
        raw = (b'[\n  {"env":"OSM:MSG:' + cipher.encode() +
               b'","host":"host-12345678","ts":1},\n'
               b'  {"env":"OSM:MSG:LEGACY","host":"host-12345678","ts":2}\n]\n')
        assert _has(o.cmd(f"CMD:TEST_WRITE:data_locked_inbox.json:{_b64url(raw)}"),
                    "CMD:OK:test_write")
        _kill_proc(o)
        o = None
        ca.disconnect()
        ca = None

        o2 = _spawn(str(work), sd=False, auto_unlock=None)
        assert o2.state().get("inbox") == 2
        # First entry decrypts and saves, the unread-counter save fails, and
        # the compensating message save also fails, so the handler fails
        # closed. Processing must stop immediately instead of dropping the
        # remaining entries and clearing the on-disk inbox.
        _arm(o2, "data_contacts.json:write:io")
        _arm(o2, "data_messages.json:write:io:1:1")
        res = o2.cmd(f"CMD:UNLOCK:{PIN}")
        assert _has(res, "CMD:ERR:unlock_failed"), res
        ls = o2.cmd("CMD:LOCK_STATE")
        assert _has(ls, "locked=1") and _has(ls, "transport=0"), ls
        rec = o2.cmd("CMD:RECOVERY_STATE")
        assert _has(rec, "available=1") and _has(rec, "storage=1"), rec
        assert o2.ui_state().get("screen") == "LOCK"
        _kill_proc(o2)
        o2 = None

        o3 = _spawn(str(work), sd=False, auto_unlock=None)
        assert o3.state().get("inbox") == 2
    finally:
        if ca:
            ca.disconnect()
        if o:
            _kill_proc(o)
        if o2:
            _kill_proc(o2)
        if o3:
            _kill_proc(o3)


def test_missing_device_or_hosts_record_on_provisioned_device_fails_closed(tmp_path):
    # Missing data_device.json while lock/vault files exist.
    work = tmp_path / "missing_device"
    work.mkdir()
    o = o2 = None
    try:
        o = _start_ready(str(work), sd=False)
        assert _has(o.cmd("CMD:TEST_REMOVE:data_device.json"),
                    "CMD:OK:test_remove")
        _kill_proc(o)
        o = None
        o2 = _spawn(str(work), sd=False, auto_unlock=None)
        assert o2.ui_state().get("screen") == "LOCK"
        rec = o2.cmd("CMD:RECOVERY_STATE")
        assert _has(rec, "available=1") and _has(rec, "storage=1"), rec
    finally:
        _kill_proc(o)
        if o2:
            o2.stop()

    # Missing data_hosts.json while data_device.json still targets a host.
    work2 = tmp_path / "missing_hosts"
    work2.mkdir()
    o = ca = o2 = None
    try:
        o = _start_ready(str(work2), sd=False)
        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=True), ca.last_error
        st = o.state()
        assert st["active_host"] and len(st["hosts"]) == 1, st
        assert _has(o.cmd("CMD:TEST_REMOVE:data_hosts.json"),
                    "CMD:OK:test_remove")
        _kill_proc(o)
        o = None
        ca.disconnect()
        ca = None
        o2 = _spawn(str(work2), sd=False, auto_unlock=None)
        assert o2.ui_state().get("screen") == "LOCK"
        rec = o2.cmd("CMD:RECOVERY_STATE")
        assert _has(rec, "available=1") and _has(rec, "storage=1"), rec
    finally:
        if ca:
            ca.disconnect()
        _kill_proc(o)
        if o2:
            o2.stop()


def test_setup_identity_failure_rolls_back_and_allows_retry(tmp_path):
    work = tmp_path / "setup_rollback"
    work.mkdir()
    o = None
    try:
        with _env(OSM_AUTO_UNLOCK_PIN=None, OSM_SD_DISABLE="1"):
            o = OsmProc(name="Alice", work_dir=str(work), clean=True,
                        auto_pair=True).start()
        o.wait_for(lambda: o.ui_state().get("screen") == "SETUP",
                   desc="fresh setup screen")
        o.tap_obj("generate_keypair_btn")
        o.tap_obj("setup_continue_btn")
        o.open_textarea("setup_pin_input")
        o.type_text(PIN)
        o.open_textarea("setup_pin_confirm")
        o.type_text(PIN)

        _arm(o, "data_identity.json:write:io")
        o.tap_obj("setup_pin_save_btn")
        o.wait_for(lambda: o.text("setup_pin_error") == "Could not create vault",
                   timeout=10.0, desc="identity save error")
        assert o.ui_state()["screen"] == "SETUP", o.ui_state()
        st = o.cmd("CMD:LOCK_STATE")
        assert _has(st, "pin=0") and _has(st, "locked=0"), st
        assert _has(st, "transport=1"), st

        # Retry after storage recovers: the rolled-back vault config can be
        # recreated and the same modal fields finish setup.
        o.tap_obj("setup_pin_save_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "HOME",
                   timeout=10.0, desc="home after retry")
        st = o.cmd("CMD:LOCK_STATE")
        assert _has(st, "pin=1") and _has(st, "locked=0"), st
    finally:
        _kill_proc(o)


def test_setup_rollback_failure_fails_closed_to_recovery(tmp_path):
    work = tmp_path / "setup_rollback_fail"
    work.mkdir()
    o = None
    try:
        with _env(OSM_AUTO_UNLOCK_PIN=None, OSM_SD_DISABLE="1"):
            o = OsmProc(name="Alice", work_dir=str(work), clean=True,
                        auto_pair=True).start()
        o.wait_for(lambda: o.ui_state().get("screen") == "SETUP",
                   desc="fresh setup screen")
        o.tap_obj("generate_keypair_btn")
        o.tap_obj("setup_continue_btn")
        o.open_textarea("setup_pin_input")
        o.type_text(PIN)
        o.open_textarea("setup_pin_confirm")
        o.type_text(PIN)

        # Identity save fails after the lock config was written; removing
        # that lock config also fails. The vault must fail closed to the
        # lock-screen recovery path rather than leaving an inconsistent setup.
        _arm(o, "data_identity.json:write:io")
        _arm(o, "data_lock.json:remove:io")
        o.tap_obj("setup_pin_save_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "LOCK",
                   timeout=10.0, desc="lock recovery screen")
        rec = o.cmd("CMD:RECOVERY_STATE")
        assert _has(rec, "available=1") and _has(rec, "storage=1"), rec
        st = o.cmd("CMD:LOCK_STATE")
        assert _has(st, "locked=1") and _has(st, "pin=1"), st
    finally:
        _kill_proc(o)


def test_outbox_routing_is_persisted_before_sending(tmp_path):
    work = tmp_path / "outbox_routing"
    work.mkdir()
    o = _start_ready(str(work), sd=False, auto_pair=False)
    ca = None
    try:
        # Queue a key-exchange envelope while no host is paired: it has no
        # routing host yet.
        assert _has(o.cmd("CMD:ADD:PendingPeer"),
                    "CMD:OK:add:PendingPeer")
        st = o.state()
        assert st["outbox"] == 1 and st["active_host"] == ""

        ca = TcpClient(o.port, "Laptop")
        assert ca.connect(pair=False), ca.last_error
        ca.pair_request(host_name="Laptop")
        o.wait_for(lambda: o.find("pair_approve_btn", name_only=True),
                   desc="pair prompt")
        # Fail outbox persistence while the host is connected and the poll
        # loop keeps trying to route/flush the queued envelope. Nothing may
        # be transmitted before the routing write succeeds.
        _arm(o, "data_outbox.json:write:io:0:100000")
        assert _has(o.cmd("CMD:PAIR_APPROVE"), "CMD:OK:pair_approve")
        assert ca._wait_auth(b"OSM:PAIR_OK2:", 3.0), ca.last_error
        extra = ca.poll(timeout=0.6)
        assert not any(d.startswith(b"OSM:KEY:") for _, d in extra), extra
        st = o.state()
        assert len(st["hosts"]) == 1 and st["outbox"] == 1, st

        # Once storage recovers, the routing write is persisted before the
        # envelope is transmitted; the client ACK clears the queued entry.
        assert _has(o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR"),
                    "CMD:OK:test_fail_storage")
        host_id = st["hosts"][0]["id"]
        assert _has(o.cmd(f"CMD:SET_ACTIVE_HOST:{host_id}"),
                    "CMD:OK:set_active_host")
        msgs = ca.poll_until(
            lambda ms: any(d.startswith(b"OSM:KEY:") for _, d in ms),
            timeout=3.0)
        assert any(d.startswith(b"OSM:KEY:") for _, d in msgs), msgs
        o.wait_for(lambda: o.state()["outbox"] == 0, desc="outbox ACKed")
    finally:
        if ca:
            ca.disconnect()
        _kill_proc(o)


def test_locked_inbox_clear_remove_failure_rewrites_empty_and_never_replays(tmp_path):
    work = tmp_path / "inbox_remove_fail"
    work.mkdir()
    o = o2 = None
    try:
        o = _start_ready(str(work), sd=False)
        assert _has(o.cmd("CMD:LOCK"), "CMD:OK:lock")
        assert _has(o.cmd("CMD:TEST_LOCKED_INBOX:2"),
                    "CMD:OK:test_locked_inbox")
        assert o.state().get("inbox") == 2
        # Removing the file fails; the clear path must still persist an empty
        # queue atomically instead of leaving processed entries for replay.
        _arm(o, "data_locked_inbox.json:remove:io")
        assert _has(o.cmd(f"CMD:UNLOCK:{PIN}"), "CMD:OK:unlock")
        assert o.state()["inbox"] == 0
        _kill_proc(o)
        o = None

        o2 = _spawn(str(work), sd=False, auto_unlock=None)
        try:
            ls = o2.cmd("CMD:LOCK_STATE")
            assert _has(ls, "locked=1") and _has(ls, "inbox=0"), ls
            rec = o2.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "inbox=0") and _has(rec, "available=0"), rec
            assert _has(o2.cmd(f"CMD:UNLOCK:{PIN}"), "CMD:OK:unlock")
            assert o2.state()["inbox"] == 0
        finally:
            o2.stop()
            o2 = None
    finally:
        _kill_proc(o2)
        _kill_proc(o)


def test_locked_inbox_clear_total_failure_fails_closed(tmp_path):
    work = tmp_path / "inbox_clear_fail"
    work.mkdir()
    o = o2 = None
    try:
        o = _start_ready(str(work), sd=False)
        assert _has(o.cmd("CMD:LOCK"), "CMD:OK:lock")
        assert _has(o.cmd("CMD:TEST_LOCKED_INBOX:2"),
                    "CMD:OK:test_locked_inbox")
        # Both remove and the empty-rewrite fallback fail: unlock must not
        # proceed with an unlockable inbox whose entries would replay.
        _arm(o, "data_locked_inbox.json:any:io:0:2")
        res = o.cmd(f"CMD:UNLOCK:{PIN}")
        assert _has(res, "CMD:ERR:unlock_failed"), res
        ls = o.cmd("CMD:LOCK_STATE")
        assert _has(ls, "locked=1") and _has(ls, "transport=0"), ls
        rec = o.cmd("CMD:RECOVERY_STATE")
        assert _has(rec, "available=1") and _has(rec, "storage=1"), rec
        assert o.ui_state().get("screen") == "LOCK"
        _kill_proc(o)
        o = None

        # After storage recovers, a reboot can unlock and clear normally.
        o2 = _spawn(str(work), sd=False, auto_unlock=None)
        try:
            assert _has(o2.cmd(f"CMD:UNLOCK:{PIN}"), "CMD:OK:unlock")
            assert o2.state()["inbox"] == 0
        finally:
            o2.stop()
            o2 = None
    finally:
        _kill_proc(o2)
        _kill_proc(o)


def test_contact_delete_outbox_reload_failure_does_not_restore_after_lock(tmp_path):
    work = tmp_path / "delete_outbox_reload_fail"
    work.mkdir()
    o = None
    try:
        o = _start_ready(str(work), sd=False)
        _, peer_pk = make_peer_keys()
        assert _has(o.cmd(
            "CMD:ADD_CONTACT:SecretPeer:2:" +
            base64.b64encode(peer_pk).decode()), "CMD:OK:add_contact")
        assert _has(o.cmd("CMD:SEND:SecretPeer:TOP-SECRET-PLAINTEXT"),
                    "CMD:OK:send:SecretPeer:")
        st = o.state()
        assert st["outbox"] == 1 and st["messages"], st

        # Messages are persisted as removed first; then outbox persist fails
        # and the outbox reload also fails, so the storage boundary fails
        # closed and wipes vault RAM. The delete caller must not restore its
        # plaintext message/outbox backups after the lock.
        _arm(o, "data_outbox.json:write:io")
        _arm(o, "data_outbox.json:read:io")
        res = o.cmd("CMD:DELETE:SecretPeer")
        assert _has(res, "CMD:ERR:delete_failed:SecretPeer"), res
        ls = o.cmd("CMD:LOCK_STATE")
        assert _has(ls, "locked=1"), ls
        rec = o.cmd("CMD:RECOVERY_STATE")
        assert _has(rec, "available=1") and _has(rec, "storage=1"), rec
        st = o.state()
        assert st["messages"] == [] and st["contacts"] == [], st
        assert st["outbox"] == 0 and st["locked"] == 1, st
        lines = o.state_lines()
        assert not any("TOP-SECRET-PLAINTEXT" in line for line in lines), lines
    finally:
        _kill_proc(o)


def test_unpair_reassigns_outbox_across_outbox_write_failure(tmp_path):
    work = tmp_path / "unpair_outbox"
    work.mkdir()
    o = None
    host_a = host_b = None
    try:
        o = _start_ready(str(work), sd=False)
        host_a, _sk, _pk = _pair_and_establish(o)
        host_b = TcpClient(o.port, "Phone")
        assert host_b.connect(pair=True), host_b.last_error
        st = o.state()
        assert len(st["hosts"]) == 2

        assert _has(o.cmd(f"CMD:SET_ACTIVE_HOST:{host_a.host_id}"),
                    "CMD:OK:set_active_host")
        # Send while host A will not ACK so the outbox entry remains targeted
        # at A, then fail every outbox persistence write across the unpair.
        assert _has(o.cmd("CMD:SEND:Peer:reroute"), "CMD:OK:send:Peer:")
        assert o.state()["outbox"] == 1
        _arm(o, "data_outbox.json:write:io:0:100000")
        assert _has(o.cmd(f"CMD:UNPAIR_HOST:{host_a.host_id}"),
                    "CMD:OK:unpair_host")
        st = o.state()
        assert len(st["hosts"]) == 1 and st["active_host"] == host_b.host_id
        # While the write keeps failing, nothing must be stranded to host A;
        # host B must not receive the envelope until routing persists.
        time.sleep(0.3)
        assert not any(d.startswith(b"OSM:MSG:")
                       for _, d in host_b.poll(timeout=0.3))
        st = o.state()
        assert st["outbox"] == 1, st

        # Once storage recovers, the persisted stale host id is normalized
        # (or the cleared in-memory routing assigned) to active host B and
        # the envelope is delivered + ACKed.
        assert _has(o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR"),
                    "CMD:OK:test_fail_storage")
        msgs = host_b.poll_until(
            lambda ms: any(d.startswith(b"OSM:MSG:") for _, d in ms),
            timeout=3.0)
        assert any(d.startswith(b"OSM:MSG:") for _, d in msgs), msgs
        o.wait_for(lambda: o.state()["outbox"] == 0, desc="outbox ACKed")
    finally:
        if host_a:
            host_a.disconnect()
        if host_b:
            host_b.disconnect()
        _kill_proc(o)
