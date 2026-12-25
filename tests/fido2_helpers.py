"""Reusable CBOR and CTAPHID/HID/BLE FIDO2 framing helpers for tests.

Kept dependency-free so both the simulator FIDO2 suite and the hardware
tests (which import CBOR decode/encode for CTAP2 payloads) can share one
canonical implementation.
"""
from __future__ import annotations

import struct


# ---- CBOR (canonical encoder matching CTAP2 / python-fido2 ordering) ----

def _cbor_head(major: int, n: int) -> bytes:
    m = major << 5
    if n < 24:
        return bytes([m | n])
    if n <= 0xFF:
        return bytes([m | 24, n])
    if n <= 0xFFFF:
        return struct.pack(">BH", m | 25, n)
    if n <= 0xFFFFFFFF:
        return struct.pack(">BI", m | 26, n)
    return struct.pack(">BQ", m | 27, n)


def cbor_encode(value) -> bytes:
    if isinstance(value, bool):
        return b"\xf5" if value else b"\xf4"
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        return _cbor_head(2, len(value)) + bytes(value)
    if isinstance(value, str):
        b = value.encode("utf-8")
        return _cbor_head(3, len(b)) + b
    if isinstance(value, (list, tuple)):
        return _cbor_head(4, len(value)) + b"".join(cbor_encode(v) for v in value)
    if isinstance(value, dict):
        items = [(cbor_encode(k), cbor_encode(v)) for k, v in value.items()]
        items.sort(key=lambda kv: (kv[0][0], len(kv[0]), kv[0]))
        return _cbor_head(5, len(items)) + b"".join(k + v for k, v in items)
    raise TypeError(type(value))


def cbor_decode(data: bytes):
    def parse(i: int, depth: int = 0):
        if depth > 16 or i >= len(data):
            raise ValueError("cbor depth/truncated")
        b = data[i]
        i += 1
        major, ai = b >> 5, b & 0x1F
        if ai < 24:
            v = ai
        elif ai == 24:
            v = data[i]
            i += 1
        elif ai == 25:
            v = struct.unpack_from(">H", data, i)[0]
            i += 2
        elif ai == 26:
            v = struct.unpack_from(">I", data, i)[0]
            i += 4
        elif ai == 27:
            v = struct.unpack_from(">Q", data, i)[0]
            i += 8
        else:
            raise ValueError("indefinite length rejected")
        if major == 0:
            return v, i
        if major == 1:
            return -1 - v, i
        if major == 2:
            return data[i:i + v], i + v
        if major == 3:
            return data[i:i + v].decode("utf-8"), i + v
        if major == 4:
            out = []
            for _ in range(v):
                x, i = parse(i, depth + 1)
                out.append(x)
            return out, i
        if major == 5:
            out = {}
            for _ in range(v):
                k, i = parse(i, depth + 1)
                val, i = parse(i, depth + 1)
                out[k] = val
            return out, i
        if major == 7:
            if ai == 20:
                return False, i
            if ai == 21:
                return True, i
            if ai == 22:
                return None, i
        raise ValueError(f"unsupported CBOR major={major} ai={ai}")

    val, end = parse(0)
    if end != len(data):
        raise ValueError("trailing CBOR bytes")
    return val


def assert_canonical_cbor(raw: bytes):
    decoded = cbor_decode(raw)
    assert cbor_encode(decoded) == raw, (
        f"non-canonical CBOR: {raw.hex()} != {cbor_encode(decoded).hex()}"
    )
    return decoded


# ---- CTAPHID HID report framing (64-byte reports) ----

def hid_packets(cid: int, cmd: int, data: bytes = b""):
    pkts = []
    first = data[:57]
    rem = data[57:]
    hdr = struct.pack(">IBH", cid, cmd, len(data))
    pkts.append((hdr + first).ljust(64, b"\0"))
    seq = 0
    while rem:
        chunk = rem[:59]
        rem = rem[59:]
        pkts.append((struct.pack(">I", cid) + bytes([seq & 0x7F]) + chunk)
                    .ljust(64, b"\0"))
        seq += 1
    return pkts


def decode_hid_messages(packets: list[bytes]):
    msgs = []
    i = 0
    while i < len(packets):
        p = packets[i]
        if len(p) != 64:
            i += 1
            continue
        cid = struct.unpack(">I", p[:4])[0]
        first = p[4]
        if first & 0x80:
            cmd = first
            ln = struct.unpack(">H", p[5:7])[0]
            take = min(57, ln)
            chunks = [p[7:7 + take]]
            need = ln - take
            i += 1
            ok = True
            while need > 0 and i < len(packets):
                cont = packets[i]
                i += 1
                if struct.unpack(">I", cont[:4])[0] != cid or (cont[4] & 0x80):
                    ok = False
                    break
                take = min(59, need)
                chunks.append(cont[5:5 + take])
                need -= take
            if ok and need == 0:
                msgs.append((cid, cmd, b"".join(chunks)))
        else:
            i += 1
    return msgs


# ---- BLE FIDO framing ----

def ble_fragments(cmd: int, data: bytes, max_frag: int = 64):
    frames = []
    first_cap = max_frag - 3
    first = data[:first_cap]
    frames.append(bytes([cmd, len(data) >> 8, len(data) & 0xFF]) + first)
    off = len(first)
    seq = 0
    while off < len(data):
        cap = max_frag - 1
        chunk = data[off:off + cap]
        off += len(chunk)
        frames.append(bytes([seq & 0x7F]) + chunk)
        seq += 1
    return frames


def decode_ble_messages(fragments: list[bytes]):
    msgs = []
    current = None
    for frag in fragments:
        if not frag:
            continue
        if frag[0] & 0x80:
            stat = frag[0]
            ln = (frag[1] << 8) | frag[2]
            data = bytearray(frag[3:3 + min(len(frag) - 3, ln)])
            need = ln - len(data)
            if need <= 0:
                msgs.append((stat, bytes(data)))
                current = None
            else:
                current = [stat, bytearray(data), need]
        elif current is not None:
            take = min(len(frag) - 1, current[2])
            current[1].extend(frag[1:1 + take])
            current[2] -= take
            if current[2] <= 0:
                msgs.append((current[0], bytes(current[1])))
                current = None
    return msgs
