# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pynacl",
#     "pytest",
#     "pillow",
# ]
# ///
"""Nearby device-to-device contact exchange touch tests (320x480 simulator).

The simulator replaces only the BLE transport with deterministic CMD hooks
(CMD:PEER_SIM_*); the wire payload, validation, approval prompt, contact
commit, rollback, lock and timeout behavior are the shared peer.c/scr_nearby.c
code paths used by firmware.
"""
import base64
import os
import re
import shutil
import sys
import tempfile
import time
from urllib.parse import unquote

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from osm_touch_helpers import (  # noqa: E402
    CHAR_UUID_RX, OsmProc, TcpClient, make_peer_keys, osm_pubkey, start_ready,
    unlock_via_ui,
)

def b64_pub(key_bytes):
    return base64.b64encode(key_bytes).decode()


def peer_state(o):
    lines = o.cmd("CMD:PEER_STATE")
    for line in lines:
        prefix = "CMD:OK:peer_state:"
        if not line.startswith(prefix):
            continue
        out = {}
        for kv in line[len(prefix):].split(","):
            if "=" in kv:
                k, v = kv.split("=", 1)
                out[k] = v
        return {
            "state": int(out.get("state", -1)),
            "prompt": int(out.get("prompt", -1)),
            "prompt_status": int(out.get("prompt_status", -1)),
            "candidates": int(out.get("candidates", 0)),
            "scanning": int(out.get("scanning", 0)),
            "result": unquote(out.get("result", "")),
            "error": unquote(out.get("error", "")),
        }
    raise AssertionError(f"no peer_state response: {lines!r}")


def peer_response(o):
    lines = o.cmd("CMD:PEER_SIM_RESPONSE")
    for line in lines:
        prefix = "CMD:OK:peer_response:"
        if not line.startswith(prefix):
            continue
        out = {}
        for kv in line[len(prefix):].split(","):
            if "=" in kv:
                k, v = kv.split("=", 1)
                out[k] = v
        return {
            "ok": int(out.get("ok", 0)),
            "status": int(out.get("status", -1)),
            "name": unquote(out.get("name", "")),
            "id": unquote(out.get("id", "")),
            "own_key": int(out.get("own_key", 0)),
        }
    raise AssertionError(f"no peer_response: {lines!r}")


def wait_peer(o, pred, timeout=4.0, desc="peer state"):
    return o.wait_for(lambda: (lambda st: st if pred(st) else None)(
        peer_state(o)), timeout=timeout, desc=desc)


def wait_prompt_modal(o, state, timeout=4.0):
    if state == "visible":
        o.wait_for(lambda: o.find("peer_prompt_title", name_only=True) is not None,
                   timeout=timeout, desc="peer prompt modal")
    elif state == "hidden":
        o.wait_for(lambda: o.find("peer_prompt_title", name_only=True) is None,
                   timeout=timeout, desc="peer modal closed")


def open_nearby(o):
    o.tap_obj("nearby_btn")
    o.wait_for(lambda: o.ui_state().get("screen") == "NEARBY",
               desc="nearby screen")
    wait_peer(o, lambda s: s["state"] == 1 and s["scanning"] == 1,
              desc="nearby scanning")


def nearby_scan_candidate(o, name, rssi=-40, scan_done=True):
    o.cmd(f"CMD:PEER_SIM_FOUND:{name}:{rssi}")
    if scan_done:
        o.cmd("CMD:PEER_SIM_SCAN_DONE")
    wait_peer(o, lambda s: s["candidates"] >= 1 and
              (not scan_done or s["state"] == 2),
              desc=f"candidate {name}")


def set_peer(o, status, name, dev_id, pub_b64):
    lines = o.cmd(f"CMD:PEER_SIM_PEER:{status}:{name}:{dev_id}:{pub_b64}")
    assert any(l.startswith("CMD:OK:peer_peer") for l in lines), lines


def test_nearby_initiator_scan_exchange_back_and_cancel():
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_init_")
    o = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        assert o.ui_state()["screen"] == "CONTACTS"
        nearby = o.find("nearby_btn", name_only=True)
        add = o.find("add_contact_btn", name_only=True)
        back = o.find("back_btn", name_only=True)
        assert nearby and add and back
        assert o.find("settings_btn", name_only=True) is None
        assert o.text("nearby_btn") == "\uf1eb Nearby"
        assert len({(nearby["cx"], nearby["cy"]),
                    (add["cx"], add["cy"]),
                    (back["cx"], back["cy"])}) == 3

        # Opening Nearby starts a scan; Back cancels it.
        open_nearby(o)
        assert o.text("nearby_name:0") == ""
        assert o.text("nearby_empty") == "Looking for devices..."
        assert "Searching for nearby OSM devices" in o.text("nearby_status")
        assert o.text("nearby_action_btn") == "Stop scan"
        o.tap_obj("nearby_action_btn")
        wait_peer(o, lambda s: s["state"] == 2 and s["scanning"] == 0,
                  desc="manual scan stop")
        assert "No nearby devices found" in o.text("nearby_status")
        assert o.text("nearby_action_btn") == "Scan again"
        o.tap_obj("nearby_action_btn")
        wait_peer(o, lambda s: s["state"] == 1, desc="rescan")
        o.tap_obj("back_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "CONTACTS",
                   desc="back to contacts")
        wait_peer(o, lambda s: s["state"] == 0 and s["scanning"] == 0,
                  desc="cancel on back")

        # Leaving Nearby through the Home gesture cancels the active scan.
        open_nearby(o)
        nearby_scan_candidate(o, "Temp")
        from osm_touch_helpers import swipe_home
        swipe_home(o)
        o.wait_for(lambda: o.ui_state()["screen"] == "HOME",
                   desc="home after nearby swipe")
        wait_peer(o, lambda s: s["state"] == 0 and s["scanning"] == 0,
                  desc="home swipe cancels scan")
        o.tap_obj("home_app_contacts")
        o.wait_for(lambda: o.ui_state()["screen"] == "CONTACTS",
                   desc="contacts after home")

        # Full initiator path: scan -> list -> connect -> contact commit.
        open_nearby(o)
        o.cmd("CMD:PEER_SIM_FOUND:Bob:-44")
        o.cmd("CMD:PEER_SIM_FOUND:Carol:-77")
        o.cmd("CMD:PEER_SIM_SCAN_DONE")
        wait_peer(o, lambda s: s["state"] == 2 and s["candidates"] == 2,
                  desc="two candidates")
        o.wait_for(lambda: o.text("nearby_name:1") == "Carol",
                   desc="candidate rows")
        assert o.text("nearby_name:0") == "Bob"
        assert "-44 dBm" in o.text("nearby_sub:0")
        assert "-77 dBm" in o.text("nearby_sub:1")
        assert "Tap a device below" in o.text("nearby_status")
        b0 = o.find("nearby_row:0", name_only=True)
        b1 = o.find("nearby_row:1", name_only=True)
        assert b0 and b1 and b1["y1"] >= b0["y2"]
        o.screenshot("nearby_01_scan_list")

        _, bob_pk = make_peer_keys()
        bob_pub = b64_pub(bob_pk)
        set_peer(o, 0, "Bob", "OSM-b0b0b0b0b0b0", bob_pub)
        o.tap_obj("nearby_row:0")
        st = wait_peer(o, lambda s: s["state"] == 7,
                       desc="initiator success")
        assert st["result"] == "Bob"
        o.wait_for(lambda: "Added: Bob" in o.text("nearby_status"),
                   desc="success status text")
        status = o.text("nearby_status")
        assert "ID: OSM-b0b0b0b0b0b0" in status, status
        assert re.search(r"Code: \d{3} \d{3} \(compare both screens\)",
                         status), status
        assert "Secure channel" not in status
        assert o.text("nearby_action_btn") == "Done"
        o.screenshot("nearby_02_success")
        contacts = o.state()["contacts"]
        assert len(contacts) == 1
        assert contacts[0]["name"] == "Bob"
        assert contacts[0]["status"] == "ESTABLISHED"
        assert contacts[0]["pubkey"] == bob_pub
        o.tap_obj("nearby_action_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "CONTACTS",
                   desc="done returns contacts")
        assert o.find("contact_row:Bob", name_only=True)
        assert "Bob" in (o.text("contact_name:Bob") or "")

        # Cancel while waiting for the peer response.
        open_nearby(o)
        nearby_scan_candidate(o, "Dave")
        o.cmd("CMD:PEER_SIM_PEER:0:X:Y:not-a-key")  # disable simulated peer
        o.tap_obj("nearby_row:0")
        wait_peer(o, lambda s: s["state"] == 6,
                  desc="waiting for approval")
        assert "Waiting for Dave to approve" in o.text("nearby_status")
        assert o.text("nearby_action_btn") == "Cancel"
        # A remote request while this device is actively initiating is BUSY.
        _, eve_pk = make_peer_keys()
        lvl = o.cmd(f"CMD:PEER_SIM_REQUEST:Eve:OSM-eeeeeeeeeeee:"
                    f"{b64_pub(eve_pk)}")
        assert any(l.startswith("CMD:OK:peer_request") for l in lvl), lvl
        assert peer_response(o)["status"] == 2
        assert peer_state(o)["prompt"] == 0
        o.tap_obj("nearby_action_btn")
        wait_peer(o, lambda s: s["state"] == 0, desc="cancel initiator")
        assert o.text("nearby_action_btn") == "Scan again"
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_nearby_responder_prompt_approve_deny_duplicates_and_validation():
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_resp_")
    o = None
    try:
        o = start_ready("Bob", work_dir=work, auto_pair=False)
        device = o.device_info()
        own_id = device["id"]
        assert own_id
        own_pub = osm_pubkey(o)
        assert own_pub.endswith("=")

        # Remote request shows a top-layer prompt over Contacts.
        _, alice_pk = make_peer_keys()
        alice_pub = b64_pub(alice_pk)
        o.cmd(f"CMD:PEER_SIM_REQUEST:Alice:OSM-111122223333:{alice_pub}")
        st = wait_peer(o, lambda s: s["prompt"] == 1 and
                       s["prompt_status"] == 7, desc="pending prompt")
        assert st["state"] == 0
        wait_prompt_modal(o, "visible")
        assert o.text("peer_prompt_title") == "Nearby Contact Request"
        assert o.text("peer_prompt_name") == "Alice"
        assert o.text("peer_prompt_id") == "ID: OSM-111122223333"
        assert "Only approve someone physically with you" in o.text(
            "peer_prompt_hint")
        assert o.text("peer_prompt_approve_btn") == "Approve"
        assert o.text("peer_prompt_deny_btn") == "Deny"
        resp = peer_response(o)
        # Non-OK responses carry status+nonce only; no identity disclosure.
        assert resp["ok"] == 1 and resp["status"] == 7
        assert resp["name"] == "" and resp["id"] == ""
        assert resp["own_key"] == 0
        # Prompt blocks the bottom-edge Home gesture.
        o.swipe(160, 470, 160, 300, steps=10)
        time.sleep(0.15)
        assert o.ui_state()["screen"] == "CONTACTS"
        assert o.find("peer_prompt_title", name_only=True) is not None
        o.screenshot("nearby_03_request_prompt")

        # A second request while the first prompt is open is rejected BUSY.
        _, carol_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Carol:OSM-222233334444:{b64_pub(carol_pk)}")
        resp = peer_response(o)
        assert resp["status"] == 2, resp
        assert peer_state(o)["prompt"] == 1
        assert o.text("peer_prompt_name") == "Alice"

        # Approve commits an established contact and returns own identity.
        o.tap_obj("peer_prompt_approve_btn")
        st = wait_peer(o, lambda s: s["prompt"] == 2 and
                       s["prompt_status"] == 0, desc="approve result")
        assert o.text("peer_prompt_title") == "Contact Added"
        assert o.text("peer_prompt_name") == "Alice"
        hint = o.text("peer_prompt_hint")
        assert "Saved as Alice" in hint and "compare" in hint
        assert re.search(r"Code \d{3} \d{3}", hint), hint
        assert "Secure channel" not in hint
        assert o.text("peer_prompt_approve_btn") == "OK"
        resp = peer_response(o)
        assert resp["status"] == 0 and resp["own_key"] == 1
        assert resp["name"] == "Bob" and resp["id"] == own_id
        contacts = o.state()["contacts"]
        assert len(contacts) == 1
        assert contacts[0]["name"] == "Alice"
        assert contacts[0]["status"] == "ESTABLISHED"
        assert contacts[0]["pubkey"] == alice_pub
        # Contacts list behind the modal refreshed.
        assert o.find("contact_row:Alice", name_only=True)
        o.screenshot("nearby_04_prompt_added")

        # While the result modal is visible, a new request is rejected BUSY
        # and must not replace the result under the user's finger.
        _, intruder_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Intruder:OSM-999900001111:"
              f"{b64_pub(intruder_pk)}")
        assert peer_response(o)["status"] == 2
        assert peer_state(o)["prompt"] == 2
        assert o.text("peer_prompt_title") == "Contact Added"
        assert o.text("peer_prompt_name") == "Alice"
        o.tap_obj("peer_prompt_approve_btn")  # OK dismisses result
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss result")
        wait_prompt_modal(o, "hidden")

        # A request from a pending (non-established) contact key still asks
        # for confirmation instead of silently upgrading the contact.
        _, pend_pk = make_peer_keys()
        pend_pub = b64_pub(pend_pk)
        o.cmd(f"CMD:ADD_CONTACT:PendPeer:1:{pend_pub}")
        o.cmd(f"CMD:PEER_SIM_REQUEST:PendName:OSM-888877776666:{pend_pub}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="pending key prompt")
        assert o.text("peer_prompt_name") == "PendName"
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 2 and
                  s["prompt_status"] == 0, desc="pending key approved")
        assert "Saved as PendPeer" in o.text("peer_prompt_hint")
        contacts = o.state()["contacts"]
        assert [c["name"] for c in contacts] == ["Alice", "PendPeer"]
        assert contacts[1]["status"] == "ESTABLISHED"
        assert contacts[1]["pubkey"] == pend_pub
        assert o.find("peer_prompt_approve_btn", name_only=True)
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss pend result")

        # Duplicate same pubkey returns EXISTS with identity and no prompt.
        o.cmd(f"CMD:PEER_SIM_REQUEST:AliceTwo:OSM-999988887777:{alice_pub}")
        resp = peer_response(o)
        assert resp["status"] == 8 and resp["own_key"] == 1
        assert resp["name"] == "Bob" and resp["id"] == own_id
        assert peer_state(o)["prompt"] == 0
        assert len(o.state()["contacts"]) == 2
        assert o.state()["contacts"][0]["name"] == "Alice"

        # Same name with a different key prompts and gets a unique contact name.
        _, alice2_pk = make_peer_keys()
        alice2_pub = b64_pub(alice2_pk)
        o.cmd(f"CMD:PEER_SIM_REQUEST:Alice:OSM-333344445555:{alice2_pub}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="collision prompt")
        assert o.text("peer_prompt_name") == "Alice"
        assert "Name already in use" in o.text("peer_prompt_hint")
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 2 and
                  s["prompt_status"] == 0, desc="collision result")
        assert o.text("peer_prompt_name") == "Alice"
        assert "Saved as Alice (2)" in o.text("peer_prompt_hint")
        contacts = o.state()["contacts"]
        assert [c["name"] for c in contacts] == ["Alice", "PendPeer",
                                                 "Alice (2)"]
        assert contacts[2]["status"] == "ESTABLISHED"
        assert contacts[2]["pubkey"] == alice2_pub
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss collision")

        # Deny returns DENIED and does not add a contact.
        _, mallory_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Mallory:OSM-444455556666:"
              f"{b64_pub(mallory_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="deny prompt")
        o.tap_obj("peer_prompt_deny_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="denied")
        wait_prompt_modal(o, "hidden")
        resp = peer_response(o)
        assert resp["status"] == 1 and resp["name"] == ""
        assert resp["own_key"] == 0
        assert len(o.state()["contacts"]) == 3

        # Self identity (by id, pubkey, or both) is rejected BAD.
        _, other_pk = make_peer_keys()
        for name, dev_id, pub in (
            ("SelfBoth", own_id, own_pub),
            ("SelfId", own_id, b64_pub(other_pk)),
            ("SelfKey", "OSM-abcdefabcdef", own_pub),
        ):
            o.cmd(f"CMD:PEER_SIM_REQUEST:{name}:{dev_id}:{pub}")
            resp = peer_response(o)
            assert resp["status"] == 5, (name, resp)
            assert peer_state(o)["prompt"] == 0
        assert len(o.state()["contacts"]) == 3

        # Malformed requests (bad key, invalid name) reply BAD, no prompt.
        o.cmd("CMD:PEER_SIM_REQUEST:BadKey:OSM-abcdefabcdef:not-a-valid-key")
        resp = peer_response(o)
        assert resp["status"] == 5 and resp["name"] == "" and resp["own_key"] == 0
        assert peer_state(o)["prompt"] == 0
        _, edge_pk = make_peer_keys()
        o.cmd(f'CMD:PEER_SIM_REQUEST:Bad"Name:OSM-abcdefabcdef:'
              f"{b64_pub(edge_pk)}")
        resp = peer_response(o)
        assert resp["status"] == 5 and resp["name"] == ""
        assert peer_state(o)["prompt"] == 0
        assert len(o.state()["contacts"]) == 3

        # Storage failure on approval: no contact, STORAGE response, result
        # modal keeps the requester name and shows the failure reason.
        o.cmd("CMD:TEST_FAIL_STORAGE:data_contacts.json:write:io")
        _, eve_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Eve:OSM-555566667777:{b64_pub(eve_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="eve prompt")
        o.tap_obj("peer_prompt_approve_btn")
        st = wait_peer(o, lambda s: s["prompt"] == 2 and
                       s["prompt_status"] == 4, desc="storage failure")
        assert o.text("peer_prompt_title") == "Request Failed"
        assert o.text("peer_prompt_name") == "Eve"
        assert "Could not save contact" in o.text("peer_prompt_hint")
        assert "No contact was added" in o.text("peer_prompt_hint")
        resp = peer_response(o)
        assert resp["status"] == 4 and resp["name"] == ""
        assert len(o.state()["contacts"]) == 3
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss failure")
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        # Retrying after the fault clears succeeds.
        o.cmd(f"CMD:PEER_SIM_REQUEST:Eve:OSM-555566667777:{b64_pub(eve_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="eve retry prompt")
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 2 and
                  s["prompt_status"] == 0, desc="eve retry ok")
        assert "Saved as Eve" in o.text("peer_prompt_hint")
        assert [c["name"] for c in o.state()["contacts"]] == [
            "Alice", "PendPeer", "Alice (2)", "Eve"]
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss eve result")

        # If the requester's link is gone at approval time, no contact is
        # added and the result reports the disconnected requester.
        _, ghost_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Ghost:OSM-666677778888:"
              f"{b64_pub(ghost_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="ghost prompt")
        o.cmd("CMD:PEER_SIM_REQLINK:0")
        o.tap_obj("peer_prompt_approve_btn")
        st = wait_peer(o, lambda s: s["prompt"] == 2 and
                       s["prompt_status"] == 6, desc="ghost approval failed")
        assert o.text("peer_prompt_title") == "Request Failed"
        assert o.text("peer_prompt_name") == "Ghost"
        assert "Requester disconnected" in o.text("peer_prompt_hint")
        assert len(o.state()["contacts"]) == 4
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss ghost")
        o.cmd("CMD:PEER_SIM_REQLINK:1")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_nearby_prompt_generation_and_publish_failure_paths():
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_pubfail_")
    o = None
    try:
        o = start_ready("Bob", work_dir=work, auto_pair=False)

        # A held Approve press must not approve a different request that
        # replaces the prompt before release.
        _, alice_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Alice:OSM-111111111111:"
              f"{b64_pub(alice_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="guard prompt A")
        rect = o.find("peer_prompt_approve_btn", name_only=True)
        assert rect
        o.touch_down(rect["cx"], rect["cy"])
        o.cmd("CMD:PEER_SIM_DISCONNECT:requester")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="prompt A gone")
        wait_prompt_modal(o, "hidden")
        _, carol_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Carol:OSM-222222222222:"
              f"{b64_pub(carol_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="guard prompt B")
        wait_prompt_modal(o, "visible")
        assert o.text("peer_prompt_name") == "Carol"
        o.touch_up()
        time.sleep(0.2)
        assert peer_state(o)["prompt"] == 1
        assert o.text("peer_prompt_name") == "Carol"
        assert o.state()["contacts"] == []
        o.tap_obj("peer_prompt_deny_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="deny guard prompt B")

        # OK publication fails after a successful commit: the local commit is
        # rolled back and the responder reports the disconnected requester.
        _, frank_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Frank:OSM-333333333333:"
              f"{b64_pub(frank_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="frank prompt")
        assert any(l.startswith("CMD:OK:peer_resp_fail:1") for l in
                   o.cmd("CMD:PEER_SIM_RESP_FAIL:1"))
        o.tap_obj("peer_prompt_approve_btn")
        st = wait_peer(o, lambda s: s["prompt"] == 2 and
                       s["prompt_status"] == 6, desc="frank publish failed")
        assert o.text("peer_prompt_title") == "Request Failed"
        assert "Requester disconnected" in o.text("peer_prompt_hint")
        assert o.state()["contacts"] == []
        assert any(l.startswith("CMD:OK:peer_resp_fail:0") for l in
                   o.cmd("CMD:PEER_SIM_RESP_FAIL:0"))
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss frank")

        # If rollback persistence also fails, keep the contact and clearly
        # report that only the local save happened.
        _, grace_pk = make_peer_keys()
        assert any(l.startswith("CMD:OK:test_fail_storage") for l in
                   o.cmd("CMD:TEST_FAIL_STORAGE:data_contacts.json:write:io:1:1"))
        o.cmd(f"CMD:PEER_SIM_REQUEST:Grace:OSM-444444444444:"
              f"{b64_pub(grace_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="grace prompt")
        o.cmd("CMD:PEER_SIM_RESP_FAIL:1")
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 2 and
                  s["prompt_status"] == 0, desc="grace local only")
        assert o.text("peer_prompt_title") == "Contact Added"
        hint = o.text("peer_prompt_hint")
        assert "Saved as Grace" in hint
        assert "did not get confirmation" in hint
        assert [c["name"] for c in o.state()["contacts"]] == ["Grace"]
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss grace")
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        o.cmd("CMD:PEER_SIM_RESP_FAIL:0")

        # Initiator receives EXISTS from a responder that already has the
        # contact: identity is validated/committed without a code comparison.
        open_nearby(o)
        nearby_scan_candidate(o, "KnownPeer")
        _, known_pk = make_peer_keys()
        known_pub = b64_pub(known_pk)
        set_peer(o, 8, "KnownPeer", "OSM-555555555555", known_pub)
        o.tap_obj("nearby_row:0")
        st = wait_peer(o, lambda s: s["state"] == 7,
                       desc="initiator exists response")
        assert st["result"] == "KnownPeer"
        o.wait_for(lambda: "Added: KnownPeer - ID: OSM-555555555555 "
                   "(existing contact on other device)" in
                   o.text("nearby_status"),
                   desc="matched existing copy")
        status = o.text("nearby_status")
        assert "compare both screens" not in status
        names = [c["name"] for c in o.state()["contacts"]]
        assert names == ["Grace", "KnownPeer"], names
        known = o.state()["contacts"][1]
        assert known["status"] == "ESTABLISHED"
        assert known["pubkey"] == known_pub
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_nearby_timeouts_failures_and_scan_auto_complete(monkeypatch):
    monkeypatch.setenv("OSM_PEER_SCAN_MS", "450")
    monkeypatch.setenv("OSM_PEER_RESPONSE_TIMEOUT_MS", "700")
    monkeypatch.setenv("OSM_PEER_PROMPT_TIMEOUT_MS", "550")
    monkeypatch.setenv("OSM_PEER_RESULT_MS", "800")
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_to_")
    o = None
    try:
        o = start_ready("Carol", work_dir=work, auto_pair=False)
        # Scan auto-completes on timeout with empty result.
        open_nearby(o)
        wait_peer(o, lambda s: s["state"] == 2 and s["scanning"] == 0,
                  timeout=2.0, desc="scan auto complete")
        assert "No nearby devices found" in o.text("nearby_status")

        # Radio/host reset while scanning fails cleanly instead of leaving a
        # stale scan until its timeout.
        o.tap_obj("nearby_action_btn")
        wait_peer(o, lambda s: s["state"] == 1, desc="rescan before link lost")
        o.cmd("CMD:PEER_SIM_LINK_LOST")
        st = wait_peer(o, lambda s: s["state"] == 8,
                       desc="scan failed on link lost")
        assert "Bluetooth reset" in st["error"], st
        assert "Bluetooth reset" in o.text("nearby_status")

        # Connection failure and service-discovery failure.
        for cf, rf, needle in (
            (1, 0, "Could not connect to device"),
            (0, 1, "Device does not support nearby exchange"),
        ):
            o.cmd(f"CMD:PEER_SIM_FAIL:{cf}:{rf}")
            o.tap_obj("nearby_action_btn")
            wait_peer(o, lambda s: s["state"] == 1, desc="rescan")
            nearby_scan_candidate(o, "BadDevice")
            o.tap_obj("nearby_row:0")
            st = wait_peer(o, lambda s: s["state"] == 8,
                           desc="connect/service failure")
            assert needle in st["error"], st
            assert needle in o.text("nearby_status")
        o.cmd("CMD:PEER_SIM_FAIL:0:0")

        # No peer response -> initiator response timeout.
        o.tap_obj("nearby_action_btn")
        wait_peer(o, lambda s: s["state"] == 1, desc="rescan timeout")
        nearby_scan_candidate(o, "SlowPeer")
        o.cmd("CMD:PEER_SIM_PEER:0:X:Y:bad-key")
        o.tap_obj("nearby_row:0")
        st = wait_peer(o, lambda s: s["state"] == 8, timeout=2.0,
                       desc="response timeout")
        assert "Request timed out" in st["error"], st
        assert "Request timed out" in o.text("nearby_status")

        # Bluetooth disconnect while waiting fails cleanly.
        o.tap_obj("nearby_action_btn")
        wait_peer(o, lambda s: s["state"] == 1, desc="rescan disconnect")
        nearby_scan_candidate(o, "DropMe")
        o.cmd("CMD:PEER_SIM_PEER:0:X:Y:bad-key")
        o.tap_obj("nearby_row:0")
        wait_peer(o, lambda s: s["state"] == 6, desc="waiting disconnect")
        o.cmd("CMD:PEER_SIM_DISCONNECT:initiator")
        st = wait_peer(o, lambda s: s["state"] == 8,
                       desc="initiator disconnected")
        assert "Bluetooth disconnected" in st["error"], st
        assert "Bluetooth disconnected" in o.text("nearby_status")

        # Requester disconnect clears a pending responder prompt; timeout
        # clears it and answers TIMEOUT.
        _, erin_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Erin:OSM-112233445566:{b64_pub(erin_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="requester prompt")
        wait_prompt_modal(o, "visible")
        o.cmd("CMD:PEER_SIM_DISCONNECT:requester")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="requester gone")
        wait_prompt_modal(o, "hidden")
        assert o.state()["contacts"] == []
        _, dave_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Dave:OSM-112233445566:{b64_pub(dave_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="timeout prompt")
        wait_prompt_modal(o, "visible")
        wait_peer(o, lambda s: s["prompt"] == 0, timeout=2.0,
                  desc="prompt timeout")
        assert peer_response(o)["status"] == 6
        wait_prompt_modal(o, "hidden")
        assert o.state()["contacts"] == []

        # Remote error statuses propagate their messages.
        _, bob_pk = make_peer_keys()
        o.tap_obj("nearby_action_btn")
        wait_peer(o, lambda s: s["state"] == 1, desc="rescan status")
        nearby_scan_candidate(o, "DenyMe")
        set_peer(o, 1, "DenyMe", "OSM-aabbccddeeff", b64_pub(bob_pk))
        o.tap_obj("nearby_row:0")
        st = wait_peer(o, lambda s: s["state"] == 8,
                       desc="peer denied initiator")
        assert "Request denied" in st["error"]
        assert o.state()["contacts"] == []

        # Peer answer using our own public key is rejected as invalid.
        own_pub = osm_pubkey(o)
        o.tap_obj("nearby_action_btn")
        wait_peer(o, lambda s: s["state"] == 1, desc="rescan self")
        nearby_scan_candidate(o, "Reflect")
        set_peer(o, 0, "Reflect", "OSM-aabbccddeeff", own_pub)
        o.tap_obj("nearby_row:0")
        st = wait_peer(o, lambda s: s["state"] == 8,
                       desc="self response rejected")
        assert "Invalid response from device" in st["error"]

        # Result timeout override: failure results auto-dismiss, while
        # successful results keep the comparison code until explicit OK.
        _, fail_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:FailResult:OSM-7777aaaa8888:"
              f"{b64_pub(fail_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="fail result prompt")
        o.cmd("CMD:PEER_SIM_RESP_FAIL:1")
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 2 and
                  s["prompt_status"] == 6, desc="fail result shown")
        wait_peer(o, lambda s: s["prompt"] == 0, timeout=2.0,
                  desc="failure result auto-dismiss")
        o.cmd("CMD:PEER_SIM_RESP_FAIL:0")
        _, ok_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:OkResult:OSM-8888aaaa9999:"
              f"{b64_pub(ok_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="ok result prompt")
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 2 and
                  s["prompt_status"] == 0, desc="ok result shown")
        time.sleep(1.1)
        assert peer_state(o)["prompt"] == 2
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="ok result dismissed")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_nearby_contacts_full_lock_restart_and_storage_rollback():
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_full_")
    o = o2 = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        open_nearby(o)
        nearby_scan_candidate(o, "RealPeer")
        _, real_pk = make_peer_keys()
        real_pub = b64_pub(real_pk)
        set_peer(o, 0, "RealPeer", "OSM-123456789abc", real_pub)
        # Initiator-side storage failure rolls back the contact commit.
        o.cmd("CMD:TEST_FAIL_STORAGE:data_contacts.json:write:io")
        o.tap_obj("nearby_row:0")
        st = wait_peer(o, lambda s: s["state"] == 8,
                       desc="initiator storage failure")
        assert "Could not save contact" in st["error"]
        assert o.state()["contacts"] == []
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        o.tap_obj("nearby_action_btn")
        wait_peer(o, lambda s: s["state"] == 1, desc="rescan after storage")
        nearby_scan_candidate(o, "RealPeer")
        o.tap_obj("nearby_row:0")
        st = wait_peer(o, lambda s: s["state"] == 7,
                       desc="retry success")
        assert st["result"] == "RealPeer"
        contacts = o.state()["contacts"]
        assert len(contacts) == 1 and contacts[0]["pubkey"] == real_pub
        o.tap_obj("nearby_action_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "CONTACTS",
                   desc="contacts after retry")

        # Fill remaining contacts to MAX_CONTACTS (32), including one
        # PENDING_SENT placeholder that can be upgraded in place.
        for i in range(30):
            lines = o.cmd(f"CMD:ADD:Fill{i:02d}")
            assert any(l.startswith("CMD:OK:add:") for l in lines), (i, lines)
        out_before_pend = o.state()["outbox"]
        lines = o.cmd("CMD:ADD:PendFull")
        assert any(l.startswith("CMD:OK:add:PendFull:") for l in lines), lines
        assert o.state()["outbox"] == out_before_pend + 1
        contacts = o.state()["contacts"]
        assert len(contacts) == 32, len(contacts)

        # Same-name placeholder upgrade needs no new slot, so it is allowed
        # even while 32/32 contacts are used.
        _, up_pk = make_peer_keys()
        up_pub = b64_pub(up_pk)
        o.cmd(f"CMD:PEER_SIM_REQUEST:PendFull:OSM-777700001111:{up_pub}")
        wait_peer(o, lambda s: s["prompt"] == 1,
                  desc="placeholder upgrade allowed at full")
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 2 and s["prompt_status"] == 0,
                  desc="placeholder upgraded at full")
        st = o.state()
        assert len(st["contacts"]) == 32
        pf = [c for c in st["contacts"] if c["name"] == "PendFull"]
        assert len(pf) == 1 and pf[0]["status"] == "ESTABLISHED"
        assert pf[0]["pubkey"] == up_pub
        assert st["outbox"] == out_before_pend
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss upgrade")

        # Responder full: new peer gets FULL without a prompt; existing peer
        # (same pubkey) still succeeds idempotently.
        _, new_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Overflow:OSM-777788889999:"
              f"{b64_pub(new_pk)}")
        assert peer_response(o)["status"] == 3
        assert peer_state(o)["prompt"] == 0
        o.cmd(f"CMD:PEER_SIM_REQUEST:RealAgain:OSM-777788889999:{real_pub}")
        resp = peer_response(o)
        assert resp["status"] == 8 and resp["own_key"] == 1
        assert peer_state(o)["prompt"] == 0
        assert len(o.state()["contacts"]) == 32

        # Initiator full is refused before sending a request so the responder
        # cannot commit a one-sided contact.
        open_nearby(o)
        nearby_scan_candidate(o, "FullPeer")
        set_peer(o, 0, "FullPeer", "OSM-777788889999", b64_pub(new_pk))
        o.tap_obj("nearby_row:0")
        st = wait_peer(o, lambda s: s["state"] == 8,
                       desc="initiator contacts full")
        assert "Contacts full" in st["error"], st
        assert len(o.state()["contacts"]) == 32
        o.tap_obj("back_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "CONTACTS",
                   desc="contacts before lock")
        open_nearby(o)
        o.cmd("CMD:LOCK")
        o.wait_for(lambda: o.ui_state()["screen"] == "LOCK", desc="lock")
        st = peer_state(o)
        assert st["state"] == 0 and st["scanning"] == 0 and st["prompt"] == 0
        unlock_via_ui(o, open_contacts=False)
        assert o.ui_state()["screen"] == "HOME"
        assert peer_state(o)["state"] == 0

        # Lock while a responder prompt is pending clears it and adds nothing.
        _, pending_pk = make_peer_keys()
        # Contacts are full, so remove one pending contact first.
        o.cmd("CMD:DELETE:Fill00")
        o.cmd(f"CMD:PEER_SIM_REQUEST:PendingGuy:OSM-777788889999:"
              f"{b64_pub(pending_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="pending before lock")
        o.cmd("CMD:LOCK")
        o.wait_for(lambda: o.ui_state()["screen"] == "LOCK",
                   desc="lock with prompt")
        assert peer_state(o)["prompt"] == 0
        unlock_via_ui(o, open_contacts=False)
        assert peer_state(o)["prompt"] == 0
        names = [c["name"] for c in o.state()["contacts"]]
        assert "PendingGuy" not in names
        assert "RealPeer" in names

        # Contact persists across restart.
        o.stop()
        o = None
        o2 = OsmProc(name="Alice", work_dir=work, clean=False,
                     auto_pair=False).start()
        o2.wait_for(lambda: o2.ui_state()["screen"] == "LOCK",
                    desc="locked after restart")
        unlock_via_ui(o2, open_contacts=False)
        contacts = o2.state()["contacts"]
        real = [c for c in contacts if c["name"] == "RealPeer"]
        assert len(real) == 1
        assert real[0]["status"] == "ESTABLISHED"
        assert real[0]["pubkey"] == real_pub
        assert peer_state(o2)["state"] == 0
    finally:
        if o:
            o.cleanup()
        if o2:
            o2.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_nearby_firmware_update_busy_and_prompt_wake(monkeypatch):
    # Screen-off wake check uses short power timeouts in the same instance.
    monkeypatch.setenv("OSM_SCREEN_POWER", "1")
    monkeypatch.setenv("OSM_SCREEN_DIM_MS", "400")
    monkeypatch.setenv("OSM_SCREEN_OFF_MS", "1500")
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_fw_")
    o = ca = None
    try:
        o = start_ready("Dana", work_dir=work, auto_pair=True)

        # Build a signed dev package and pair a host while idle.
        sys.path.insert(0, os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "tools"))
        import osm_dev.fw_pack as fw
        seed = fw._read_key_text(fw.DEV_KEY_FILE.read_text())
        sec = fw._read_security_version()
        import struct
        img = bytearray(4096)
        img[0] = 0xE9
        struct.pack_into("<I", img, 32, 0xABCD5432)
        ver = b"0.2.1"
        img[48:48 + len(ver)] = ver
        proj = b"osm_firmware"
        img[80:80 + len(proj)] = proj
        blob = fw.build_package(bytes(img), version="0.2.1", build="nearby",
                                board="es3c35p", seed=seed,
                                secure_version=sec)
        ca = TcpClient(o.port, "CA")
        assert ca.connect(pair=True), ca.last_error

        # An active update prompt aborts an already-pending nearby request.
        _, ryan_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Ryan:OSM-101010101010:"
              f"{b64_pub(ryan_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="pre-update prompt")
        wait_prompt_modal(o, "visible")
        ca.send_message(CHAR_UUID_RX,
                        b"OSM:FW_BEGIN:" + fw.header_b64url(blob).encode())
        deadline = time.time() + 5.0
        got_prompt = False
        while time.time() < deadline and not got_prompt:
            for _, data in ca.poll(0.05):
                if data == b"OSM:FW_STATUS:prompt":
                    got_prompt = True
            if o.find("update_title", name_only=True):
                got_prompt = True
        assert got_prompt, "firmware update prompt not shown"
        st = wait_peer(o, lambda s: s["prompt"] == 0,
                       desc="update aborted nearby prompt")
        assert peer_response(o)["status"] == 2
        wait_prompt_modal(o, "hidden")

        # New nearby requests are rejected BUSY while the update is active.
        o.cmd(f"CMD:PEER_SIM_REQUEST:Ryan:OSM-101010101010:"
              f"{b64_pub(ryan_pk)}")
        assert peer_response(o)["status"] == 2
        assert peer_state(o)["prompt"] == 0
        o.tap_obj("update_cancel_btn")
        o.wait_for(lambda: o.find("update_title", name_only=True) is None,
                   timeout=4.0, desc="fw prompt dismissed")

        # Prompt wakes the screen from off and is shown normally.
        o.wait_for(lambda: (o.diag() or {}).get("screen") == "off",
                   timeout=4.0, desc="screen off")
        o.cmd(f"CMD:PEER_SIM_REQUEST:Ryan:OSM-101010101010:"
              f"{b64_pub(ryan_pk)}")
        o.wait_for(lambda: (o.diag() or {}).get("screen") == "on",
                   timeout=3.0, desc="prompt woke screen")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="woken prompt")
        wait_prompt_modal(o, "visible")
        assert o.text("peer_prompt_name") == "Ryan"
        o.tap_obj("peer_prompt_deny_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="deny woken prompt")
    finally:
        if ca:
            try:
                ca.disconnect()
            except Exception:
                pass
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_nearby_rssi_updates_name_preference_and_busy_ui():
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_rssi_")
    work2 = tempfile.mkdtemp(prefix="osm_ui_nearby_setup_")
    o = o2 = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=False)
        open_nearby(o)
        o.cmd("CMD:PEER_SIM_FOUND:Bob:-50")
        wait_peer(o, lambda s: s["candidates"] == 1, desc="rssi candidate")
        o.wait_for(lambda: o.text("nearby_name:0") == "Bob",
                   desc="first candidate row")
        # Partial/incomplete names never overwrite a complete name; a later
        # complete name update is accepted.
        o.cmd("CMD:PEER_SIM_NAME:0:BobShort:0")
        o.cmd("CMD:PEER_SIM_RSSI:0:-50")
        time.sleep(0.1)
        assert o.text("nearby_name:0") == "Bob"
        # A first shortened report is not marked complete; a longer shortened
        # report replaces it and a complete report supersedes both.
        o.cmd("CMD:PEER_SIM_FOUND:LongShort:-60:0")
        wait_peer(o, lambda s: s["candidates"] == 2,
                  desc="incomplete candidate")
        o.wait_for(lambda: o.text("nearby_name:1") == "LongShort",
                   desc="incomplete first name")
        o.cmd("CMD:PEER_SIM_NAME:1:LongShortLonger:0")
        o.wait_for(lambda: o.text("nearby_name:1") == "LongShortLonger",
                   desc="longer incomplete name")
        o.cmd("CMD:PEER_SIM_NAME:1:LongShortDone:1")
        o.wait_for(lambda: o.text("nearby_name:1") == "LongShortDone",
                   desc="complete name update")
        o.cmd("CMD:PEER_SIM_NAME:1:LatePart:0")
        time.sleep(0.1)
        assert o.text("nearby_name:1") == "LongShortDone"
        o.cmd("CMD:PEER_SIM_NAME:0:BobComplete:1")
        o.wait_for(lambda: o.text("nearby_name:0") == "BobComplete",
                   desc="complete name update")

        # RSSI updates and automatic scan completion while a touch is held on
        # a row must not rebuild it; the release still selects Bob and shows
        # the new signal strength.
        _, bob_pk = make_peer_keys()
        bob_pub = b64_pub(bob_pk)
        set_peer(o, 0, "BobComplete", "OSM-b0b0b0b0b0b0", bob_pub)
        rect = o.find("nearby_row:0", name_only=True)
        assert rect
        o.touch_down(rect["cx"], rect["cy"])
        o.cmd("CMD:PEER_SIM_RSSI:0:-73")
        o.wait_for(lambda: "-73 dBm" in o.text("nearby_sub:0"),
                   desc="rssi label updated in place")
        o.cmd("CMD:PEER_SIM_RSSI:0:-61")
        o.cmd("CMD:PEER_SIM_SCAN_DONE")
        wait_peer(o, lambda s: s["state"] == 2 and s["scanning"] == 0,
                  desc="scan completed during held touch")
        o.touch_up()
        st = wait_peer(o, lambda s: s["state"] == 7,
                       desc="tap survived RSSI updates and scan completion")
        assert st["result"] == "BobComplete"
        o.tap_obj("nearby_action_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "CONTACTS",
                   desc="contacts after rssi test")

        # An open modal/keyboard makes nearby reject incoming requests BUSY
        # without disturbing the modal or showing the prompt.
        o.tap_obj("add_contact_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "1",
                   desc="add contact modal open")
        o.open_textarea("contact_name_input")
        assert o.ui_state()["keyboard"] == "1"
        _, busy_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:BusyName:OSM-555544443333:"
              f"{b64_pub(busy_pk)}")
        assert peer_response(o)["status"] == 2
        assert peer_state(o)["prompt"] == 0
        assert o.find("peer_prompt_title", name_only=True) is None
        assert o.ui_state()["modals"] == "1"
        o.tap_obj("modal_cancel_btn")
        o.wait_for(lambda: o.ui_state()["modals"] == "0" and
                   o.ui_state()["keyboard"] == "0",
                   desc="modal closed")
        o.cmd(f"CMD:PEER_SIM_REQUEST:BusyName:OSM-555544443333:"
              f"{b64_pub(busy_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="request after modal")
        o.tap_obj("peer_prompt_deny_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="deny after modal")

        # Unprovisioned device on Setup rejects nearby requests as BUSY.
        o2 = OsmProc(name="Fresh", work_dir=work2,
                     auto_pair=False).start()
        assert o2.ui_state()["screen"] == "SETUP"
        _, fresh_pk = make_peer_keys()
        o2.cmd(f"CMD:PEER_SIM_REQUEST:FreshPeer:OSM-abcdefabcdef:"
               f"{b64_pub(fresh_pk)}")
        resp = peer_response(o2)
        assert resp["status"] == 2
        assert peer_state(o2)["prompt"] == 0
        assert o2.find("peer_prompt_title", name_only=True) is None
        assert o2.ui_state()["screen"] == "SETUP"
    finally:
        if o:
            o.cleanup()
        if o2:
            o2.cleanup()
        shutil.rmtree(work, ignore_errors=True)
        shutil.rmtree(work2, ignore_errors=True)


def test_nearby_incoming_request_does_not_postpone_auto_lock():
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_autolock_")
    o = None
    try:
        o = start_ready("Auto", work_dir=work, auto_pair=False)
        lines = o.cmd("CMD:SET_AUTO_LOCK:1")
        assert any(l.startswith("CMD:OK:auto_lock:1") for l in lines), lines
        # Age the vault idle timer so the 1-minute auto-lock is imminent.
        lines = o.cmd("CMD:SIM_IDLE:58500")
        assert any(l.startswith("CMD:OK:sim_idle:") for l in lines), lines
        _, incoming_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Incoming:OSM-121212121212:"
              f"{b64_pub(incoming_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="incoming prompt")
        wait_prompt_modal(o, "visible")
        # The incoming request wakes/shows the prompt but must not refresh the
        # vault auto-lock deadline; the device locks on schedule and the
        # unanswered prompt is cancelled.
        o.wait_for(lambda: o.ui_state()["screen"] == "LOCK",
                   timeout=5.0, desc="auto lock with pending request")
        assert o.state()["locked"] == 1
        assert peer_state(o)["prompt"] == 0
        wait_prompt_modal(o, "hidden")
        assert o.state()["contacts"] == []
        unlock_via_ui(o, open_contacts=False)
        assert o.ui_state()["screen"] == "HOME"
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_nearby_reconciles_pending_keys_and_upgrades_pending_contact():
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_reconcile_")
    o = ca = None
    try:
        o = start_ready("Bob", work_dir=work, auto_pair=True)
        own_pub = osm_pubkey(o)

        # A manually added PENDING_SENT contact (own-key placeholder + queued
        # key envelope) is upgraded in place by a nearby exchange.
        lines = o.cmd("CMD:ADD:PendUp")
        assert any(l.startswith("CMD:OK:add:PendUp:") for l in lines), lines
        st = o.state()
        assert [c["name"] for c in st["contacts"]] == ["PendUp"]
        assert st["contacts"][0]["status"] == "PENDING_SENT"
        assert st["contacts"][0]["pubkey"] == own_pub
        assert st["outbox"] >= 1
        _, k1 = make_peer_keys()
        k1_pub = b64_pub(k1)
        o.cmd(f"CMD:PEER_SIM_REQUEST:PendUp:OSM-aaaa11112222:{k1_pub}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="pending upgrade prompt")
        assert "Name already in use" not in o.text("peer_prompt_hint")
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 2 and
                  s["prompt_status"] == 0, desc="pending upgraded")
        assert "Saved as PendUp" in o.text("peer_prompt_hint")
        st = o.state()
        assert len(st["contacts"]) == 1
        assert st["contacts"][0]["name"] == "PendUp"
        assert st["contacts"][0]["status"] == "ESTABLISHED"
        assert st["contacts"][0]["pubkey"] == k1_pub
        assert st["outbox"] == 0, st
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss upgrade")

        # Failed OK publication rolls an upgraded pending contact back to its
        # placeholder state (and leaves its key envelope alone).
        lines = o.cmd("CMD:ADD:PendRoll")
        assert any(l.startswith("CMD:OK:add:PendRoll:") for l in lines), lines
        _, k2 = make_peer_keys()
        k2_pub = b64_pub(k2)
        o.cmd(f"CMD:PEER_SIM_REQUEST:PendRoll:OSM-bbbb11112222:{k2_pub}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="rollback prompt")
        o.cmd("CMD:PEER_SIM_RESP_FAIL:1")
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 2 and
                  s["prompt_status"] == 6, desc="upgrade rollback")
        assert "Requester disconnected" in o.text("peer_prompt_hint")
        st = o.state()
        pend = [c for c in st["contacts"] if c["name"] == "PendRoll"]
        assert len(pend) == 1
        assert pend[0]["status"] == "PENDING_SENT"
        assert pend[0]["pubkey"] == own_pub
        assert st["outbox"] >= 1
        o.cmd("CMD:PEER_SIM_RESP_FAIL:0")
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss rollback")
        o.cmd("CMD:DELETE:PendRoll")
        o.wait_for(lambda: all(c["name"] != "PendRoll"
                               for c in o.state()["contacts"]),
                   desc="delete PendRoll")

        # A key queued in pending_keys (from a paired host) is removed when
        # the same peer key is exchanged over Nearby.
        ca = TcpClient(o.port, "Host")
        assert ca.connect(pair=True), ca.last_error
        _, k3 = make_peer_keys()
        k3_pub = b64_pub(k3)
        ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + k3_pub.encode())
        o.wait_for(lambda: o.state()["pending_keys"] == [k3_pub],
                   timeout=4.0, desc="pending key queued")
        o.cmd(f"CMD:PEER_SIM_REQUEST:HostPeer:OSM-cccc11112222:{k3_pub}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="host peer prompt")
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 2 and
                  s["prompt_status"] == 0, desc="host peer added")
        st = o.state()
        assert st["pending_keys"] == []
        hp = [c for c in st["contacts"] if c["name"] == "HostPeer"]
        assert len(hp) == 1 and hp[0]["status"] == "ESTABLISHED"
        assert hp[0]["pubkey"] == k3_pub
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss host peer")

        # Local-only success (OK publication failed and rollback save also
        # failed) must still reconcile pending keys and queued key envelopes.
        lines = o.cmd("CMD:ADD:LocalOnly")
        assert any(l.startswith("CMD:OK:add:LocalOnly:") for l in lines), lines
        _, k4 = make_peer_keys()
        k4_pub = b64_pub(k4)
        ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + k4_pub.encode())
        o.wait_for(lambda: o.state()["pending_keys"] == [k4_pub],
                   timeout=4.0, desc="local-only pending key")
        assert o.state()["outbox"] >= 1
        o.cmd(f"CMD:PEER_SIM_REQUEST:LocalOnly:OSM-dddd11112222:{k4_pub}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="local-only prompt")
        # Fail the commit's rollback save (second contacts write), then break
        # OK response publication so the approval takes the local-only path.
        assert "CMD:OK:test_fail_storage" in "\n".join(
            o.cmd("CMD:TEST_FAIL_STORAGE:data_contacts.json:write:io:1:1"))
        assert "CMD:OK:peer_resp_fail" in "\n".join(
            o.cmd("CMD:PEER_SIM_RESP_FAIL:1"))
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 2 and s["prompt_status"] == 0,
                  desc="local-only success")
        st = o.state()
        lo = [c for c in st["contacts"] if c["name"] == "LocalOnly"]
        assert len(lo) == 1 and lo[0]["status"] == "ESTABLISHED"
        assert lo[0]["pubkey"] == k4_pub
        assert st["pending_keys"] == []
        assert st["outbox"] == 0
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
        o.cmd("CMD:PEER_SIM_RESP_FAIL:0")
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss local-only")
    finally:
        if ca:
            try:
                ca.disconnect()
            except Exception:
                pass
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_nearby_upgrade_pending_blocks_stale_assign_key():
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_assign_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        ca = TcpClient(o.port, "Host")
        assert ca.connect(pair=True), ca.last_error

        # Pending contact + incoming host key opens Assign Key with a row.
        lines = o.cmd("CMD:ADD:Target")
        assert any(l.startswith("CMD:OK:add:Target:") for l in lines), lines
        _, k1 = make_peer_keys()
        k1_pub = b64_pub(k1)
        ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + k1_pub.encode())
        o.wait_for(lambda: o.ui_state()["screen"] == "ASSIGN_KEY",
                   timeout=4.0, desc="assign key screen")
        o.wait_for(lambda: o.find("assign:Target", name_only=True) is not None,
                   desc="assign Target row")

        # A nearby exchange upgrades Target to an established contact with
        # k2 while the Assign Key screen is open behind the prompt. The stale
        # assign row must be removed and the established key must not be
        # overwritten with pending key k1.
        _, k2 = make_peer_keys()
        k2_pub = b64_pub(k2)
        o.cmd(f"CMD:PEER_SIM_REQUEST:Target:OSM-201020102010:{k2_pub}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="upgrade prompt")
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 2 and
                  s["prompt_status"] == 0, desc="upgrade approved")
        assert o.find("assign:Target", name_only=True) is None
        assert o.state()["pending_keys"] == [k1_pub]
        target = [c for c in o.state()["contacts"] if c["name"] == "Target"]
        assert len(target) == 1 and target[0]["status"] == "ESTABLISHED"
        assert target[0]["pubkey"] == k2_pub

        # Keep the Assign Key screen from being influenced by the result.
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss result")
        assert o.ui_state()["screen"] == "ASSIGN_KEY"
        assert o.find("assign:Target", name_only=True) is None
        assert o.state()["pending_keys"] == [k1_pub]
    finally:
        if ca:
            try:
                ca.disconnect()
            except Exception:
                pass
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_nearby_rollback_reload_failure_fails_closed():
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_rollback_")
    o = None
    try:
        o = start_ready("Bob", work_dir=work, auto_pair=True)
        _, k = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:FailRoll:OSM-313131313131:{b64_pub(k)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="rollback prompt")
        # Requester link fails after commit so the responder tries to roll the
        # contact back. The rollback delete save fails (skip the initial commit
        # save) and its reload read fails too: the only safe outcome is lock.
        assert any(l.startswith("CMD:OK:peer_resp_fail")
                   for l in o.cmd("CMD:PEER_SIM_RESP_FAIL:1"))
        assert any(l.startswith("CMD:OK:test_fail_storage") for l in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_contacts.json:write:io:1:1"))
        assert any(l.startswith("CMD:OK:test_fail_storage") for l in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_contacts.json:read:io:0:1"))
        o.tap_obj("peer_prompt_approve_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "LOCK",
                   timeout=5.0, desc="fail-closed lock screen")
        ls = o.cmd("CMD:LOCK_STATE")
        assert any("locked=1" in l for l in ls), ls
        rec = o.cmd("CMD:RECOVERY_STATE")
        assert any("available=1" in l and "storage=1" in l for l in rec), rec
        assert o.state()["contacts"] == []
        st = peer_state(o)
        assert st["prompt"] == 0 and st["state"] == 0, st
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_nearby_cleanup_outbox_reload_failure_fails_closed():
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_cleanup_fail_")
    o = None
    try:
        o = start_ready("Bob", work_dir=work, auto_pair=True)
        assert any(l.startswith("CMD:OK:add:Pending")
                   for l in o.cmd("CMD:ADD:Pending"))
        assert o.state()["outbox"] == 1
        _, k = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Pending:OSM-414141414141:{b64_pub(k)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="cleanup prompt")
        # The nearby upgrade queues cleanup of the pending contact's key
        # envelope; failing its outbox save and rollback load must fail closed
        # instead of showing a success modal while locked.
        assert any(l.startswith("CMD:OK:test_fail_storage") for l in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_outbox.json:write:io"))
        assert any(l.startswith("CMD:OK:test_fail_storage") for l in o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_outbox.json:read:io"))
        o.tap_obj("peer_prompt_approve_btn")
        o.wait_for(lambda: o.ui_state().get("screen") == "LOCK",
                   timeout=5.0, desc="fail-closed lock screen")
        ls = o.cmd("CMD:LOCK_STATE")
        assert any("locked=1" in l for l in ls), ls
        rec = o.cmd("CMD:RECOVERY_STATE")
        assert any("available=1" in l and "storage=1" in l for l in rec), rec
        st = peer_state(o)
        assert st["prompt"] == 0 and st["state"] == 0, st
        assert o.state()["contacts"] == []
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_nearby_passive_wake_rate_limit(monkeypatch):
    monkeypatch.setenv("OSM_SCREEN_POWER", "1")
    monkeypatch.setenv("OSM_SCREEN_DIM_MS", "150")
    monkeypatch.setenv("OSM_SCREEN_OFF_MS", "400")
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_wakelimit_")
    o = None
    try:
        o = start_ready("Wake", work_dir=work, auto_pair=False)
        o.wait_for(lambda: (o.diag() or {}).get("screen") == "off",
                   timeout=4.0, desc="screen off before first request")
        _, pk1 = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:WakeA:OSM-1111aaaa2222:{b64_pub(pk1)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="first wake request")
        o.wait_for(lambda: (o.diag() or {}).get("screen") == "on",
                   timeout=2.0, desc="first request wakes display")
        o.cmd("CMD:PEER_SIM_DISCONNECT:requester")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="first prompt cleared")
        o.wait_for(lambda: (o.diag() or {}).get("screen") == "off",
                   timeout=3.0, desc="screen off before second request")

        # Second request without local interaction must not wake the display.
        _, pk2 = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:WakeB:OSM-2222bbbb3333:{b64_pub(pk2)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="second request accepted")
        time.sleep(0.2)
        assert (o.diag() or {}).get("screen") == "off"
        assert o.find("peer_prompt_title", name_only=True) is None
        o.cmd("CMD:PEER_SIM_DISCONNECT:requester")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="second prompt cleared")

        # Local touch arms passive wake again.
        o.tap(160, 240)
        o.wait_for(lambda: (o.diag() or {}).get("screen") == "on",
                   timeout=2.0, desc="touch wakes display")
        o.wait_for(lambda: (o.diag() or {}).get("screen") == "off",
                   timeout=3.0, desc="screen off after touch")
        _, pk3 = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:WakeC:OSM-3333cccc4444:{b64_pub(pk3)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="third wake request")
        o.wait_for(lambda: (o.diag() or {}).get("screen") == "on",
                   timeout=2.0, desc="request wakes after local activity")
        o.tap_obj("peer_prompt_deny_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="deny third prompt")
    finally:
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_nearby_pairing_and_prompt_mutual_busy():
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_pair_")
    o = ca = None
    try:
        o = start_ready("Eve", work_dir=work, auto_pair=False)
        ca = TcpClient(o.port, "HostA")
        assert ca.connect(pair=False), ca.last_error
        _, ryan_pk = make_peer_keys()
        ryan_pub = b64_pub(ryan_pk)

        # Pending nearby prompt rejects a new companion pairing as busy.
        o.cmd(f"CMD:PEER_SIM_REQUEST:Ryan:OSM-101010101010:{ryan_pub}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="nearby prompt")
        ca.pair_request()
        msgs = ca.poll_until(
            lambda ms: any(d == b"OSM:PAIR_DENIED:busy" for _, d in ms),
            timeout=2)
        assert any(d == b"OSM:PAIR_DENIED:busy" for _, d in msgs)
        assert o.find("pair_approve_btn", name_only=True) is None
        o.tap_obj("peer_prompt_deny_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="deny nearby")

        # Pending companion pairing prompt rejects a nearby request as busy.
        ca.pair_request()
        o.wait_for(lambda: o.find("pair_approve_btn", name_only=True),
                   desc="pairing prompt")
        _, other_pk = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:Other:OSM-202020202020:"
              f"{b64_pub(other_pk)}")
        assert peer_response(o)["status"] == 2
        assert peer_state(o)["prompt"] == 0
        o.tap_obj("pair_deny_btn")
        o.wait_for(lambda: o.find("pair_approve_btn", name_only=True) is None,
                   desc="pairing denied")
        assert o.state()["hosts"] == []

        # After the pairing prompt is dismissed, nearby works again.
        o.cmd(f"CMD:PEER_SIM_REQUEST:Other:OSM-202020202020:"
              f"{b64_pub(other_pk)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="nearby prompt works")
        o.tap_obj("peer_prompt_deny_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="deny final")
    finally:
        if ca:
            try:
                ca.disconnect()
            except Exception:
                pass
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_nearby_cleanup_failure_is_reported():
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_cleanup_warn_")
    o = ca = None
    try:
        o = start_ready("Alice", work_dir=work, auto_pair=True)
        ca = TcpClient(o.port, "Host")
        assert ca.connect(pair=True), ca.last_error
        _, k1 = make_peer_keys()
        k1_pub = b64_pub(k1)

        # Responder approval: pending-key cleanup save fails, so the stale key
        # remains and the result modal must say cleanup failed.
        ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + k1_pub.encode())
        o.wait_for(lambda: o.state()["pending_keys"] == [k1_pub],
                   timeout=4.0, desc="pending key queued")
        o.tap_obj("back_btn")
        o.wait_for(lambda: o.ui_state()["screen"] == "CONTACTS",
                   desc="back to contacts")
        assert "CMD:OK:test_fail_storage" in "\n".join(o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_pending_keys.json:write:io"))
        o.cmd(f"CMD:PEER_SIM_REQUEST:CleanFail:OSM-aaaa00001111:{k1_pub}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="cleanup prompt")
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 2 and
                  s["prompt_status"] == 0, desc="cleanup prompt result")
        hint = o.text("peer_prompt_hint") or ""
        assert "Saved as CleanFail" in hint, hint
        assert "Could not clean up queued key exchange" in hint, hint
        st = o.state()
        assert st["pending_keys"] == [k1_pub], st
        assert any(c["name"] == "CleanFail" and c["status"] == "ESTABLISHED"
                   for c in st["contacts"]), st
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="dismiss cleanup result")
        o.cmd("CMD:TEST_FAIL_STORAGE:CLEAR")

        # Initiator result: the same cleanup failure is visible in the status
        # line instead of silently looking fully reconciled.
        if o.ui_state()["screen"] != "CONTACTS":
            o.tap_obj("back_btn")
            o.wait_for(lambda: o.ui_state()["screen"] == "CONTACTS",
                       desc="contacts before nearby")
        open_nearby(o)
        nearby_scan_candidate(o, "InitClean")
        set_peer(o, 0, "InitClean", "OSM-bbbb00002222", k1_pub)
        assert "CMD:OK:test_fail_storage" in "\n".join(o.cmd(
            "CMD:TEST_FAIL_STORAGE:data_pending_keys.json:write:io"))
        o.tap_obj("nearby_row:0")
        wait_peer(o, lambda s: s["state"] == 7, desc="initiator success")
        status = o.text("nearby_status") or ""
        assert "Key cleanup failed" in status, status
        assert o.state()["pending_keys"] == [k1_pub]
    finally:
        if ca:
            ca.disconnect()
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)


def test_pending_key_during_nearby_preserves_scan_prompt_and_result_code():
    work = tempfile.mkdtemp(prefix="osm_ui_nearby_key_")
    o = ca = None
    try:
        o = start_ready("Bob", work_dir=work, auto_pair=True)
        ca = TcpClient(o.port, "Host")
        assert ca.connect(pair=True), ca.last_error
        open_nearby(o)
        nearby_scan_candidate(o, "ScanPeer", scan_done=False)

        _, k1 = make_peer_keys()
        k1_pub = b64_pub(k1)
        ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + k1_pub.encode())
        o.wait_for(lambda: o.state()["pending_keys"] == [k1_pub],
                   timeout=4.0, desc="pending key during scan")
        assert o.ui_state()["screen"] == "NEARBY"
        st = peer_state(o)
        assert st["state"] == 1 and st["scanning"] == 1 and st["candidates"] >= 1, st
        assert o.find("nearby_row:0", name_only=True) is not None

        # Complete the scan and receive a nearby request prompt; an incoming
        # host key must not escape Nearby or replace the approval prompt.
        o.cmd("CMD:PEER_SIM_SCAN_DONE")
        wait_peer(o, lambda s: s["state"] == 2,
                  desc="scan done after pending key")
        _, k2 = make_peer_keys()
        o.cmd(f"CMD:PEER_SIM_REQUEST:PromptPeer:OSM-555566667777:{b64_pub(k2)}")
        wait_peer(o, lambda s: s["prompt"] == 1, desc="responder prompt")
        wait_prompt_modal(o, "visible")
        assert o.text("peer_prompt_name") == "PromptPeer"
        _, k3 = make_peer_keys()
        k3_pub = b64_pub(k3)
        ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + k3_pub.encode())
        o.wait_for(lambda: o.state()["pending_keys"] == [k1_pub, k3_pub],
                   timeout=4.0, desc="pending key during prompt")
        assert o.ui_state()["screen"] == "NEARBY"
        wait_prompt_modal(o, "visible")
        assert o.text("peer_prompt_name") == "PromptPeer"

        # Approve and capture the safety code; another incoming key while the
        # result modal is showing must preserve both the modal and the code.
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 2 and s["prompt_status"] == 0,
                  desc="prompt approved")
        hint = o.text("peer_prompt_hint") or ""
        assert "Saved as PromptPeer" in hint, hint
        assert re.search(r"Code \d{3} \d{3}", hint), hint
        _, k4 = make_peer_keys()
        k4_pub = b64_pub(k4)
        ca.send_message(CHAR_UUID_RX, b"OSM:KEY:" + k4_pub.encode())
        o.wait_for(lambda: o.state()["pending_keys"] ==
                   [k1_pub, k3_pub, k4_pub],
                   timeout=4.0, desc="pending key during result modal")
        assert o.ui_state()["screen"] == "NEARBY"
        assert o.text("peer_prompt_hint") == hint
        st = peer_state(o)
        assert st["prompt"] == 2 and st["prompt_status"] == 0, st
        wait_prompt_modal(o, "visible")

        # Dismissing the result leaves Nearby open with all keys still queued.
        o.tap_obj("peer_prompt_approve_btn")
        wait_peer(o, lambda s: s["prompt"] == 0, desc="result dismissed")
        assert o.ui_state()["screen"] == "NEARBY"
        assert o.state()["pending_keys"] == [k1_pub, k3_pub, k4_pub]
    finally:
        if ca:
            try:
                ca.disconnect()
            except Exception:
                pass
        if o:
            o.cleanup()
        shutil.rmtree(work, ignore_errors=True)
