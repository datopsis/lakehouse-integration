"""Bounded public ServerHello metadata. Never retain packets, secrets or TLS keys.

The BPF admits only IPv4 TCP payloads starting with a ServerHello. A 2048-byte
snapshot normally includes the selected group before the public key share. Split
hellos/extensions not present in that prefix remain unknown; no reassembly or
inference from ClientHello offers. Group IDs: IANA TLS Supported Groups registry.
"""

import ipaddress
import json
import os
import signal
import struct
import subprocess
import sys
from pathlib import Path

GROUPS = {
    23: "secp256r1",
    24: "secp384r1",
    25: "secp521r1",
    29: "X25519",
    30: "X448",
    4588: "X25519MLKEM768",
}
CIPHERS = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}
HRR = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
OFFSET = "((tcp[12] & 0xf0) >> 2)"
FILTER = f"ip and tcp and tcp[{OFFSET}] = 22 and tcp[{OFFSET} + 5] = 2"


def server_hello(payload):
    if len(payload) < 44 or payload[0] != 22 or payload[5] != 2 or payload[43] > 32:
        return None
    if payload[11:43] == HRR:
        return None  # A retry request is not a negotiated connection.
    pos = 44 + payload[43]
    if pos + 5 > len(payload):
        return None
    cipher = int.from_bytes(payload[pos : pos + 2], "big")
    extent = int.from_bytes(payload[pos + 3 : pos + 5], "big")
    pos += 5
    end = pos + extent
    version = payload[9:11]
    group = None
    seen = set()
    while pos + 4 <= min(end, len(payload)):
        kind, size = struct.unpack_from("!HH", payload, pos)
        pos += 4
        if pos + size > end:
            return None
        if kind in seen:
            return None
        seen.add(kind)
        available = payload[pos : min(pos + size, len(payload))]
        if kind == 43 and size == 2 and len(available) == 2:
            version = available
        if kind == 51 and size >= 4 and len(available) >= 4:
            # key_share is a TLS 1.3 extension. Its public key can exceed snaplen;
            # the selected group and key-length header precede that key.
            if int.from_bytes(available[2:4], "big") + 4 != size:
                return None
            group = int.from_bytes(available[:2], "big")
            version = b"\x03\x04"
        pos += size
    complete = len(payload) >= 9 + int.from_bytes(payload[6:9], "big")
    return {
        "protocol": {b"\x03\x04": "TLSv1.3", b"\x03\x03": "TLSv1.2"}.get(version, "unknown"),
        "group": GROUPS.get(group, f"unknown:{group}" if group is not None else None),
        "group_id": group,
        "cipher": CIPHERS.get(cipher, f"0x{cipher:04x}"),
        "complete_hello": complete,
        "handshake": (
            "PSK/resumed"
            if 41 in seen
            else "full"
            if complete and version == b"\x03\x04"
            else "unknown (TLS1.2 or truncated hello)"
        ),
    }


def packet_metadata(packet, linktype):
    offset = {1: 14, 113: 16, 276: 20, 101: 0}.get(linktype)
    if offset is None or len(packet) < offset + 40:
        return None
    ip = packet[offset:]
    if ip[0] >> 4 != 4 or ip[9] != 6 or int.from_bytes(ip[6:8], "big") & 0x3FFF:
        return None
    ihl = (ip[0] & 15) * 4
    tcp = ip[ihl:]
    if ihl < 20 or len(tcp) < 20:
        return None
    header = (tcp[12] >> 4) * 4
    if header < 20:
        return None
    hello = server_hello(tcp[header:])
    if hello is None:
        return None
    server_port, client_port, sequence = struct.unpack_from("!HHI", tcp)
    return {
        **hello,
        "server_ip": str(ipaddress.IPv4Address(ip[12:16])),
        "client_ip": str(ipaddress.IPv4Address(ip[16:20])),
        "server_port": server_port,
        "client_port": client_port,
        "sequence": sequence,
    }


def read_exact(stream, size):
    data = b""
    while len(data) < size:
        block = stream.read(size - len(data))
        if not block:
            return data
        data += block
    return data


def pcap_metadata(stream, ready=lambda: None):
    header = read_exact(stream, 24)
    if len(header) != 24 or header[:4] not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        raise ValueError("Unsupported or absent pcap header")
    order = "<" if header[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    linktype = struct.unpack_from(order + "I", header, 20)[0]
    if linktype not in (1, 113, 276, 101):
        raise ValueError("Unsupported capture link type")
    ready()
    rows, seen = [], set()
    while header := read_exact(stream, 16):
        if len(header) != 16:
            raise ValueError("Truncated pcap packet header")
        seconds, micros, size, _ = struct.unpack(order + "IIII", header)
        if size > 2048:
            raise ValueError("Capture exceeds bounded snapshot")
        packet = read_exact(stream, size)
        if len(packet) != size:
            raise ValueError("Truncated pcap packet")
        row = packet_metadata(packet, linktype)
        if row:
            key = tuple(
                row[name]
                for name in ("server_ip", "server_port", "client_ip", "client_port", "sequence")
            )
            if key not in seen:
                seen.add(key)
                rows.append({**row, "timestamp": seconds + micros / 1e6})
    return rows


def worker(directory):
    """CI-only privileged worker; parent stops this exact worker PID, never a name."""
    directory = Path(directory)
    os.umask(0o022)  # Files contain only public metadata; parent must read them.
    (directory / "pid").write_text(str(os.getpid()))
    with (directory / "tcpdump.log").open("w") as errors:
        process = subprocess.Popen(
            ["tcpdump", "-i", "any", "-n", "-s", "2048", "-U", "-c", "100000", "-w", "-", FILTER],
            stdout=subprocess.PIPE,
            stderr=errors,
            env=dict(os.environ, LC_ALL="C"),
        )

        def stop(*_):
            if process.poll() is None:
                process.send_signal(signal.SIGINT)

        signal.signal(signal.SIGINT, stop)
        signal.signal(signal.SIGTERM, stop)
        try:
            # Ready before reading a possibly packet-buffered pcap global header.
            # The parent also waits for tcpdump's "listening on" diagnostic.
            (directory / "ready").write_text("ready\n")
            rows = pcap_metadata(process.stdout)
            result = process.wait(timeout=10)
            if result not in (0, -signal.SIGINT):
                raise RuntimeError("Metadata capture failed")
            (directory / "hellos.json").write_text(json.dumps(rows))
        finally:
            stop()
            process.wait(timeout=10)


if __name__ == "__main__":
    worker(sys.argv[1])
