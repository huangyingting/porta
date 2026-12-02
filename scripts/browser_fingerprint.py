#!/usr/bin/env python3
"""Capture and compare TLS and QUIC client hellos, to keep Porta's browser profiles current.

`capture` listens on loopback and records the ClientHello of each connection: over TCP the
first TLS handshake message, over QUIC the CRYPTO data of the Initial packets, which it
decrypts with the Initial keys every observer can derive, along with each Initial's layout.
`show` prints a recorded hello with its JA4 fingerprint, and `compare` reports how two hellos
differ once GREASE values, extension order and other per-connection randomness are set aside.

Record Chrome, then Porta, and compare (QUIC decryption needs the `cryptography` package):

    scripts/browser_fingerprint.py capture tcp 18443 /tmp/chrome &
    google-chrome --headless=new --user-data-dir="$(mktemp -d)" \\
        --host-resolver-rules='MAP fp.example.com:443 127.0.0.1:18443' https://fp.example.com/
    scripts/browser_fingerprint.py capture quic 14433 /tmp/chrome &
    google-chrome --headless=new --user-data-dir="$(mktemp -d)" --enable-quic \\
        --origin-to-force-quic-on=fp.example.com:443 \\
        --host-resolver-rules='MAP fp.example.com:443 127.0.0.1:14433' https://fp.example.com/

Point a client at the same ports with `--server https://fp.example.com --relay-address
127.0.0.1:PORT --transport h2|h3`, recording into another directory, then run
`scripts/browser_fingerprint.py compare /tmp/chrome/tcp-0.hex /tmp/porta/tcp-0.hex`.
"""

import argparse
import hashlib
import json
import socket
import struct
import sys
import time
from pathlib import Path

QUIC_V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")


def is_grease(value):
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def name(value):
    return "GREASE" if is_grease(value) else f"{value:04x}"


def varint(data, offset):
    length = 1 << (data[offset] >> 6)
    value = data[offset] & 0x3F
    for byte in data[offset + 1 : offset + length]:
        value = value << 8 | byte
    return value, offset + length


def u16_list(data):
    return [struct.unpack_from("!H", data, i)[0] for i in range(0, len(data) - 1, 2)]


def protocols(data):
    names, offset = [], 2
    while offset < len(data):
        length = data[offset]
        names.append(data[offset + 1 : offset + 1 + length].decode(errors="replace"))
        offset += 1 + length
    return names


def transport_parameters(data):
    parameters, offset = [], 0
    while offset < len(data):
        identifier, offset = varint(data, offset)
        length, offset = varint(data, offset)
        value = data[offset : offset + length]
        offset += length
        if identifier % 31 == 27:
            parameters.append({"id": "GREASE", "len": length})
            continue
        entry = {"id": hex(identifier), "value": value.hex()}
        if identifier not in (0x00, 0x02, 0x0F, 0x10, 0x11, 0x3128) and value:
            number, end = varint(value, 0)
            if end == length:
                entry["value"] = number
        parameters.append(entry)
    return parameters


def parse_hello(message):
    """Summarizes a ClientHello handshake message."""
    if message[0] != 1:
        raise ValueError("not a ClientHello")
    body = message[4 : 4 + int.from_bytes(message[1:4], "big")]
    offset = 2 + 32
    session_id = body[offset]
    offset += 1 + session_id
    (length,) = struct.unpack_from("!H", body, offset)
    suites = u16_list(body[offset + 2 : offset + 2 + length])
    offset += 2 + length
    offset += 1 + body[offset]
    (length,) = struct.unpack_from("!H", body, offset)
    offset += 2
    end = offset + length
    extensions = []
    while offset < end:
        kind, length = struct.unpack_from("!HH", body, offset)
        data = body[offset + 4 : offset + 4 + length]
        offset += 4 + length
        entry = {"type": name(kind), "len": length}
        if kind == 0x000A:
            entry["groups"] = [name(v) for v in u16_list(data[2:])]
        elif kind == 0x000D:
            entry["algorithms"] = [name(v) for v in u16_list(data[2:])]
        elif kind in (0x0010, 0x44CD):
            entry["protocols"] = protocols(data)
        elif kind == 0x0033:
            shares, cursor = [], 2
            while cursor < len(data):
                group, size = struct.unpack_from("!HH", data, cursor)
                shares.append([name(group), size])
                cursor += 4 + size
            entry["shares"] = shares
        elif kind == 0x002B:
            entry["versions"] = [name(v) for v in u16_list(data[1:])]
        elif kind == 0x001B:
            entry["algorithms"] = [name(v) for v in u16_list(data[1:])]
        elif kind == 0x0039:
            entry["parameters"] = transport_parameters(data)
        elif kind == 0xFE0D:
            entry["payload"] = struct.unpack_from("!H", data, 40)[0] if len(data) > 41 else None
        elif kind != 0x0000 and length:
            entry["body"] = data.hex()
        extensions.append(entry)
    return {
        "session_id": session_id,
        "suites": [name(s) for s in suites],
        "extensions": extensions,
        "length": len(message),
    }


def ja4(hello):
    """The JA4 fingerprint of a parsed hello (QUIC when it has transport parameters)."""
    kinds = [e["type"] for e in hello["extensions"] if e["type"] != "GREASE"]
    suites = sorted(s for s in hello["suites"] if s != "GREASE")
    alpn = next((e["protocols"][0] for e in hello["extensions"] if e["type"] == "0010"), "00")
    algorithms = next(
        (e["algorithms"] for e in hello["extensions"] if e["type"] == "000d"), []
    )
    quic = "0039" in kinds
    head = (
        f"{'q' if quic else 't'}13{'d' if '0000' in kinds else 'i'}"
        f"{len(suites):02d}{len(kinds):02d}{alpn[0]}{alpn[-1]}"
    )
    suite_hash = hashlib.sha256(",".join(suites).encode()).hexdigest()[:12]
    listed = sorted(k for k in kinds if k not in ("0000", "0010"))
    signed = ",".join(a for a in algorithms if a != "GREASE")
    extension_hash = hashlib.sha256(f"{','.join(listed)}_{signed}".encode()).hexdigest()[:12]
    return f"{head}_{suite_hash}_{extension_hash}"


def structure(hello):
    """What a hello commits to once GREASE values, order and random fields are set aside."""
    extensions = {}
    for entry in hello["extensions"]:
        kept = {k: v for k, v in entry.items() if k not in ("type", "len", "payload")}
        if entry["type"] == "0039":
            # Version information carries a GREASE version and the source
            # connection ID is random, so only their lengths are compared.
            kept = {
                "parameters": sorted(
                    (p["id"], len(p["value"]) if p["id"] in ("0x11", "0xf") else p["value"])
                    for p in entry["parameters"]
                    if p["id"] != "GREASE"
                )
            }
        extensions.setdefault(entry["type"], []).append(kept)
    edges = [hello["extensions"][0]["type"], hello["extensions"][-1]["type"]]
    return {
        "suites": hello["suites"],
        "session_id": hello["session_id"],
        "extensions": extensions,
        "grease_edges": [edge == "GREASE" for edge in edges],
    }


def capture_tcp(port, output, count):
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(8)
    for index in range(count):
        connection, _ = server.accept()
        buffered, message = b"", b""
        with connection:
            while len(message) < 4 or len(message) < 4 + int.from_bytes(message[1:4], "big"):
                while len(buffered) < 5 or len(buffered) < 5 + int.from_bytes(buffered[3:5], "big"):
                    chunk = connection.recv(65536)
                    if not chunk:
                        raise SystemExit("the client closed before sending its hello")
                    buffered += chunk
                length = int.from_bytes(buffered[3:5], "big")
                message += buffered[5 : 5 + length]
                buffered = buffered[5 + length :]
        path = output / f"tcp-{index}.hex"
        path.write_text(message.hex())
        print(path, ja4(parse_hello(message)))


def hkdf_label(secret, label, length):
    from cryptography.hazmat.primitives import hashes, hmac

    full = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full)]) + full + b"\x00"
    mac = hmac.HMAC(secret, hashes.SHA256())
    mac.update(info + b"\x01")
    return mac.finalize()[:length]


def open_initials(datagram):
    """Decrypts the client Initial packets in `datagram`."""
    from cryptography.hazmat.primitives import hashes, hmac
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    packets, offset = [], 0
    while offset < len(datagram) and datagram[offset] & 0x80 and (datagram[offset] >> 4) & 3 == 0:
        first = datagram[offset]
        cursor = offset + 5
        dst_cid = datagram[cursor + 1 : cursor + 1 + datagram[cursor]]
        cursor += 1 + len(dst_cid)
        src_cid_len = datagram[cursor]
        cursor += 1 + src_cid_len
        token, cursor = varint(datagram, cursor)
        cursor += token
        length, cursor = varint(datagram, cursor)
        mac = hmac.HMAC(QUIC_V1_SALT, hashes.SHA256())
        mac.update(dst_cid)
        client = hkdf_label(mac.finalize(), b"client in", 32)
        key, iv, hp = (hkdf_label(client, label, size) for label, size in ((b"quic key", 16), (b"quic iv", 12), (b"quic hp", 16)))
        sample = datagram[cursor + 4 : cursor + 20]
        mask = Cipher(algorithms.AES(hp), modes.ECB()).encryptor().update(sample)
        first ^= mask[0] & 0x0F
        number_len = (first & 3) + 1
        number_bytes = bytes(datagram[cursor + i] ^ mask[1 + i] for i in range(number_len))
        number = int.from_bytes(number_bytes, "big")
        header = bytes([first]) + datagram[offset + 1 : cursor] + number_bytes
        nonce = bytes(a ^ b for a, b in zip(iv, number.to_bytes(12, "big")))
        payload = AESGCM(key).decrypt(nonce, datagram[cursor + number_len : cursor + length], header)
        packets.append({
            "dst_cid": dst_cid.hex(), "src_cid_len": src_cid_len, "token": token,
            "number": number, "number_len": number_len, "payload": payload,
        })
        offset = cursor + length
    return packets


def frames(payload):
    layout, crypto, offset = [], [], 0
    while offset < len(payload):
        kind = payload[offset]
        if kind == 0:
            start = offset
            while offset < len(payload) and payload[offset] == 0:
                offset += 1
            layout.append(f"PADDING {offset - start}")
        elif kind == 1:
            layout.append("PING")
            offset += 1
        elif kind == 6:
            at, offset = varint(payload, offset + 1)
            length, offset = varint(payload, offset)
            crypto.append((at, payload[offset : offset + length]))
            layout.append(f"CRYPTO {at}+{length}")
            offset += length
        else:
            layout.append(f"frame {kind:#x}")
            break
    return layout, crypto


def capture_quic(port, output, seconds):
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", port))
    server.settimeout(0.5)
    connections, deadline = {}, time.time() + seconds
    while time.time() < deadline:
        try:
            datagram, _ = server.recvfrom(65536)
        except socket.timeout:
            continue
        for packet in open_initials(datagram):
            connection = connections.setdefault(
                packet["dst_cid"], {"start": time.time(), "initials": [], "crypto": {}}
            )
            layout, crypto = frames(packet["payload"])
            connection["initials"].append({
                "ms": round((time.time() - connection["start"]) * 1000),
                "datagram": len(datagram), "number": packet["number"],
                "number_len": packet["number_len"], "dst_cid_len": len(packet["dst_cid"]) // 2,
                "src_cid_len": packet["src_cid_len"], "token": packet["token"], "frames": layout,
            })
            for at, data in crypto:
                connection["crypto"][at] = data
    for index, connection in enumerate(connections.values()):
        message = b""
        for at in sorted(connection["crypto"]):
            data = connection["crypto"][at]
            message = message[:at] + data + message[at + len(data) :]
        path = output / f"quic-{index}.hex"
        path.write_text(message.hex())
        (output / f"quic-{index}-initials.json").write_text(json.dumps(connection["initials"], indent=1))
        print(path, ja4(parse_hello(message)))


def load(path):
    return parse_hello(bytes.fromhex(Path(path).read_text().strip()))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    capture = commands.add_parser("capture", help="record client hellos sent to a loopback port")
    capture.add_argument("transport", choices=["tcp", "quic"])
    capture.add_argument("port", type=int)
    capture.add_argument("output", type=Path)
    capture.add_argument("--count", type=int, default=3, help="TCP connections to record")
    capture.add_argument("--seconds", type=float, default=20, help="how long to record QUIC")
    show = commands.add_parser("show", help="print recorded hellos")
    show.add_argument("hellos", nargs="+")
    compare = commands.add_parser("compare", help="compare two recorded hellos")
    compare.add_argument("expected")
    compare.add_argument("actual")
    arguments = parser.parse_args()

    if arguments.command == "capture":
        arguments.output.mkdir(parents=True, exist_ok=True)
        if arguments.transport == "tcp":
            capture_tcp(arguments.port, arguments.output, arguments.count)
        else:
            capture_quic(arguments.port, arguments.output, arguments.seconds)
    elif arguments.command == "show":
        for path in arguments.hellos:
            hello = load(path)
            print(path, ja4(hello))
            print(json.dumps(hello, indent=1))
    else:
        expected, actual = load(arguments.expected), load(arguments.actual)
        print("JA4", ja4(expected), ja4(actual))
        left, right = structure(expected), structure(actual)
        differences = [key for key in left if left[key] != right[key]]
        for key in differences:
            if key == "extensions":
                for kind in sorted(set(left[key]) | set(right[key])):
                    if left[key].get(kind) != right[key].get(kind):
                        print(f"extension {kind}: {left[key].get(kind)} != {right[key].get(kind)}")
            else:
                print(f"{key}: {left[key]} != {right[key]}")
        if differences:
            sys.exit(1)
        print("the hellos have the same structure")


if __name__ == "__main__":
    main()
