"""Unit tests for the USB CDC host adapter framing (no hardware needed)."""
from __future__ import annotations

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from usb_cdc_client import SerialSocket, UsbCdcClient  # noqa: E402
from osm_touch_helpers import (  # noqa: E402
    ACK_ID_LEN, CHAR_UUID_FW, CHAR_UUID_RX, CHAR_UUID_TX, FRAG_FLAG_ACK,
    FRAG_FLAG_END, FRAG_FLAG_START, MTU, TcpClient,
)


class FakeSerial:
    def __init__(self):
        self.rx = bytearray()
        self.tx = bytearray()
        self.timeout = 0.05
        self.closed = False

    @property
    def in_waiting(self):
        return len(self.rx)

    def read(self, n):
        if not self.rx:
            return b""
        data = bytes(self.rx[:n])
        del self.rx[:n]
        return data

    def write(self, data):
        self.tx.extend(data)
        return len(data)

    def flush(self):
        pass

    def close(self):
        self.closed = True


def test_serial_socket_and_cdc_frames_round_trip():
    ser = FakeSerial()
    sock = SerialSocket(ser)
    try:
        sock.recv(8)
    except BlockingIOError:
        pass
    else:
        raise AssertionError("empty serial read should raise BlockingIOError")
    ser.rx.extend(b"abc")
    assert sock.recv(8) == b"abc"
    sock.sendall(b"xyz")
    assert bytes(ser.tx) == b"xyz"
    sock.setblocking(False)
    assert ser.timeout == sock.read_timeout
    sock.close()
    assert ser.closed


def test_usb_cdc_client_wire_framing_matches_firmware():
    ser = FakeSerial()
    client = UsbCdcClient.from_serial(ser, "USB Test", host_id="usb-host-1")
    msg = b"OSM:FW_BEGIN:" + b"A" * 300
    client.send_message(CHAR_UUID_RX, msg)
    tx = bytes(ser.tx)
    pos = 0
    frags = []
    while pos < len(tx):
        assert pos + 6 <= len(tx), "truncated CDC frame header"
        ln, uuid = struct.unpack("!IH", tx[pos:pos + 6])
        assert uuid == CHAR_UUID_RX
        assert ln <= MTU and ln >= 3
        frags.append(tx[pos + 6:pos + 6 + ln])
        pos += 6 + ln
    assert pos == len(tx)
    assert len(frags) >= 2
    flags, seq = struct.unpack("<BH", frags[0][:3])
    assert flags == FRAG_FLAG_START and seq == 0
    total = struct.unpack("<H", frags[0][3:5])[0]
    assert total == len(msg)
    last_flags, last_seq = struct.unpack("<BH", frags[-1][:3])
    assert last_flags & FRAG_FLAG_END and last_seq == len(frags) - 1

    # Incoming reply (START|END) is parsed and ACKed with the message id.
    reply = b"OSM:HELLO_OK2:OSM-AABBCCDDEEFF:bmFtZQ==:0.4.0:abc:host-1234:grant"
    frag = struct.pack("<BH", FRAG_FLAG_START | FRAG_FLAG_END, 0)
    frag += struct.pack("<H", len(reply)) + reply
    ser.rx.extend(struct.pack("!IH", len(frag), CHAR_UUID_TX) + frag)
    ser.tx.clear()
    msgs = client.poll(timeout=0.3)
    assert any(d == reply for _, d in msgs), msgs
    tx = bytes(ser.tx)
    assert tx[:6] == struct.pack("!IH", 3 + ACK_ID_LEN, CHAR_UUID_RX)
    assert tx[6] == FRAG_FLAG_ACK
    assert len(tx) == 6 + 3 + ACK_ID_LEN
    client.disconnect()
    assert ser.closed


def test_usb_cdc_stream_frames_are_raw_binary_uuid_frames():
    ser = FakeSerial()
    client = UsbCdcClient.from_serial(ser, "USB Stream", host_id="usb-host-fw")
    payload = bytes(range(64))
    client.send_stream_frame(0x12345678, payload)
    tx = bytes(ser.tx)
    assert tx[:6] == struct.pack("!IH", 4 + len(payload), CHAR_UUID_FW)
    assert tx[6:10] == struct.pack("<I", 0x12345678)
    assert tx[10:] == payload
    client.disconnect()


def test_cdc_mux_socket_separates_debug_lines_and_protocol_frames():
    ser = FakeSerial()
    client = UsbCdcClient.from_serial(ser, "USB Mux", host_id="usb-host-2")
    reply = b"OSM:HELLO_OK2:OSM-AABBCCDDEEFF:bmFtZQ==:0.4.0:abc:host-1234:grant"
    frag = struct.pack("<BH", FRAG_FLAG_START | FRAG_FLAG_END, 0)
    frag += struct.pack("<H", len(reply)) + reply
    frame = struct.pack("!IH", len(frag), CHAR_UUID_TX) + frag
    # Coalesce one protocol frame and two debug text replies in a single read.
    ser.rx.extend(frame + b"CMD:PONG:debug_ui:test\n"
                  b"CMD:OK:hid_type:res=0,sink=usb-hid,ms=1\n")
    msgs = client.poll(timeout=0.3)
    assert any(d == reply for _, d in msgs), msgs
    assert client.debug_lines() == [
        "CMD:PONG:debug_ui:test",
        "CMD:OK:hid_type:res=0,sink=usb-hid,ms=1",
    ]

    # A debug command writes a plain text line and waits for its reply.
    ser.rx.extend(b"CMD:PONG:debug_ui:test\n")
    assert client.debug_cmd("CMD:PING", timeout=1.0) == "CMD:PONG:debug_ui:test"
    assert bytes(ser.tx).endswith(b"CMD:PING\n")
    client.disconnect()


def test_cdc_mux_handles_fragmented_headers_and_debug_boundaries():
    ser = FakeSerial()
    client = UsbCdcClient.from_serial(ser, "USB Split", host_id="usb-host-3")
    reply = b"OSM:PAIR_OK2:short"
    frag = struct.pack("<BH", FRAG_FLAG_START | FRAG_FLAG_END, 0)
    frag += struct.pack("<H", len(reply)) + reply
    frame = struct.pack("!IH", len(frag), CHAR_UUID_TX) + frag
    # Byte-split frame, then a split debug line, then another frame.
    for b in frame:
        ser.rx.append(b)
        msgs = client.poll(timeout=0.02)
        if msgs:
            assert msgs == [(CHAR_UUID_TX, reply)], msgs
            break
    else:
        raise AssertionError("split frame was not assembled")

    ser.rx.extend(b"CMD:PARTIAL")
    assert client.poll(timeout=0.05) == []
    ser.rx.extend(b"_LINE\r\n")
    client.poll(timeout=0.05)
    assert client.debug_lines() == ["CMD:PARTIAL_LINE"]
    assert client.debug_lines() == []

    # Malformed zero-length header is dropped; the next valid frame parses.
    ser.rx.extend(b"\x00\x00\x00\x00" + frame)
    msgs = client.poll(timeout=0.3)
    assert any(uuid == CHAR_UUID_TX and data == reply for uuid, data in msgs), msgs
    client.disconnect()


def test_usb_cdc_client_single_frame_framing_and_bad_header_resync():
    ser = FakeSerial()
    client = UsbCdcClient.from_serial(ser, "USB Small", host_id="usb-host-4")
    client.send_message(CHAR_UUID_RX, b"hello")
    tx = bytes(ser.tx)
    # One START|END fragment: 3-byte header + 2-byte total + 5-byte payload.
    assert tx[:6] == struct.pack("!IH", 10, CHAR_UUID_RX)
    assert tx[6:9] == struct.pack("<BH", FRAG_FLAG_START | FRAG_FLAG_END, 0)
    assert tx[9:11] == struct.pack("<H", 5)
    assert tx[11:] == b"hello"

    # Oversized length header is dropped and the following valid frame parses.
    reply = b"OSM:HELLO_OK2:OSM-AABBCCDDEEFF:bmFtZQ==:0.4.0:abc:host-1234:grant"
    frag = struct.pack("<BH", FRAG_FLAG_START | FRAG_FLAG_END, 0)
    frag += struct.pack("<H", len(reply)) + reply
    frame = struct.pack("!IH", len(frag), CHAR_UUID_TX) + frag
    ser.rx.extend(b"\x00\x00\x04\x01" + frame)
    msgs = client.poll(timeout=0.3)
    assert any(uuid == CHAR_UUID_TX and data == reply for uuid, data in msgs), msgs

    # A full 6-byte invalid header must be consumed before resynchronizing;
    # its UUID bytes must not become a bogus debug line.
    ser.rx.extend(b"\x00\x00\x04\x01\xfe\x02" + frame + b"CMD:PONG:ok\n")
    msgs = client.poll(timeout=0.3)
    assert any(uuid == CHAR_UUID_TX and data == reply for uuid, data in msgs), msgs
    assert client.debug_lines() == ["CMD:PONG:ok"]
    client.disconnect()

    # TcpClient drops stale partial receive/reassembly state across reconnect.
    tcp = TcpClient(0, "Stale")
    tcp._rxbuf.extend(b"partial-header")
    tcp._asm_buf.extend(b"partial-fragment")
    tcp._asm_seq = 4
    tcp._asm_active = True
    tcp.disconnect()
    assert tcp._rxbuf == bytearray() and tcp._asm_buf == bytearray()
    assert tcp._asm_seq == 0 and tcp._asm_active is False
