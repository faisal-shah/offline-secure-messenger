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
import os
import shutil
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from osm_touch_helpers import (  # noqa: E402
    OsmProc, TcpClient, start_ready, make_peer_keys,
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


def test_corrupt_locked_inbox_fails_closed_discards_on_unlock(tmp_path):
    work = tmp_path / "inbox"
    work.mkdir()
    o = _start_ready(str(work), sd=False)
    ca = TcpClient(o.port, "Laptop")
    try:
        assert ca.connect(pair=True), ca.last_error
        assert _has(o.cmd("CMD:LOCK"), "CMD:OK:lock")
        ca.send_message(CHAR_UUID_RX, b"OSM:MSG:QUEUED-INBOX")
        o.wait_for(lambda: o.state()["inbox"] == 1, desc="locked inbox queued")
        assert _has(o.cmd("CMD:TEST_CORRUPT:data_locked_inbox.json"),
                    "CMD:OK:corrupt")
        ca.disconnect()
        _kill_proc(o)
        o = None

        # Boot locked (no auto-unlock override needed).
        o2 = _spawn(str(work), sd=False, auto_unlock=None)
        try:
            ls = o2.cmd("CMD:LOCK_STATE")
            assert _has(ls, "locked=1") and _has(ls, "corrupt=0"), ls
            rec = o2.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "available=0") and _has(rec, "inbox=1"), rec
            assert _has(rec, "storage=0")
            assert o2.state()["inbox"] == 0

            # Reconnect the authenticated host; a new ciphertext must not be
            # accepted/ACKed while the corrupt inbox refuses overwrite.
            ca.port = o2.port
            assert ca.connect(pair=True), ca.last_error
            ca.acks_received.clear()
            env = b"OSM:MSG:NEW-WHILE-CORRUPT"
            ca.send_message(CHAR_UUID_RX, env)
            ca.send_message(CHAR_UUID_RX, b"OSM:DIAG_REQ")
            msgs = ca.poll_until(
                lambda ms: any(d.startswith(b"OSM:DIAG:") for _, d in ms),
                timeout=3)
            assert any(d.startswith(b"OSM:DIAG:") for _, d in msgs), msgs
            assert ca.compute_msg_id(env) not in ca.acks_received
            assert o2.state()["inbox"] == 0

            # Unlock succeeds and discards the unreadable queue; the corrupt
            # file is cleared so the next boot is healthy.
            assert _has(o2.cmd(f"CMD:UNLOCK:{PIN}"), "CMD:OK:unlock")
            assert o2.state()["locked"] == 0
            rec = o2.cmd("CMD:RECOVERY_STATE")
            assert _has(rec, "available=0") and _has(rec, "inbox=0"), rec
            ca.disconnect()
            ca = None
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
        if ca:
            ca.disconnect()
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

        # Outbox-store failure reloads the persisted queue and keeps the
        # contact; the already-persisted message removal is not resurrected.
        _arm(o, "data_outbox.json:write:io")
        assert _has(o.cmd("CMD:DELETE:Peer"), "CMD:ERR:delete_failed:Peer")
        st = o.state()
        assert any(c["name"] == "Peer" for c in st["contacts"])
        assert not any(m["text"] == "keep-me" for m in st["messages"])
        assert st["outbox"] == 1

        # Contact-store failure restores the row at its original index; the
        # dependent deletions remain persisted so a retry can complete.
        _arm(o, "data_contacts.json:write:io")
        assert _has(o.cmd("CMD:DELETE:Peer"), "CMD:ERR:delete_failed:Peer")
        st = o.state()
        assert [c["name"] for c in st["contacts"]] == ["Peer"]
        assert st["outbox"] == 0

        assert _has(o.cmd("CMD:DELETE:Peer"), "CMD:OK:delete:Peer")
        st = o.state()
        assert not st["contacts"] and st["outbox"] == 0
        assert not st["messages"]
    finally:
        if ca:
            ca.disconnect()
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
        assert _has(st, "pin=0"), st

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
