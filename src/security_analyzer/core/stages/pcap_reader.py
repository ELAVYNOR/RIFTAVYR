"""Dependency-free streaming PCAP/PCAPNG metadata reader.

Read-only metadata extraction. The capture is consumed record-by-record; there is no
file-size or packet-count coverage ceiling. Only one captured frame is resident at a time.
"""
from __future__ import annotations

import ipaddress
import struct
from pathlib import Path
from typing import Any, BinaryIO

_PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">",
    b"\x4d\x3c\xb2\xa1": "<", b"\xa1\xb2\x3c\x4d": ">",
}
_FRAME_METADATA_PREFIX_BYTES = 4 * 1024 * 1024


def _ip(raw: bytes) -> str:
    return str(ipaddress.ip_address(raw))


def _dns_query(payload: bytes) -> str | None:
    if len(payload) < 13:
        return None
    flags, qd = struct.unpack(">HH", payload[2:6])
    if flags & 0x8000 or qd < 1:
        return None
    labels: list[str] = []
    i = 12
    while i < len(payload) and len(labels) < 32:
        n = payload[i]
        if n == 0:
            return ".".join(labels).lower() or None
        if n & 0xC0 or i + 1 + n > len(payload):
            return None
        labels.append(payload[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    return None


def _sni(payload: bytes) -> str | None:
    """Server name from a TLS ClientHello (first record only)."""
    try:
        if len(payload) < 48 or payload[0] != 0x16 or payload[1] != 3 or payload[5] != 1:
            return None
        i = 43
        i += 1 + payload[i]
        i += 2 + struct.unpack(">H", payload[i:i + 2])[0]
        i += 1 + payload[i]
        end = i + 2 + struct.unpack(">H", payload[i:i + 2])[0]
        i += 2
        end = min(end, len(payload))
        while i + 4 <= end:
            ext, size = struct.unpack(">HH", payload[i:i + 4])
            i += 4
            if ext == 0 and size >= 5 and i + 5 <= end:
                length = struct.unpack(">H", payload[i + 3:i + 5])[0]
                return payload[i + 5:i + 5 + length].decode("ascii", "replace").lower() or None
            i += size
    except (struct.error, IndexError):
        return None
    return None


def _decode(link: int, data: bytes, acc: dict[str, Any]) -> None:
    proto = None
    if link == 1 and len(data) >= 14:
        proto, off = struct.unpack(">H", data[12:14])[0], 14
        while proto == 0x8100 and len(data) >= off + 4:
            proto, off = struct.unpack(">H", data[off + 2:off + 4])[0], off + 4
    elif link == 113 and len(data) >= 16:
        proto, off = struct.unpack(">H", data[14:16])[0], 16
    elif link == 276 and len(data) >= 20:
        proto, off = struct.unpack(">H", data[0:2])[0], 20
    elif link in (101, 228, 229) and data:
        proto, off = (0x0800 if data[0] >> 4 == 4 else 0x86DD), 0
    elif link == 0 and len(data) > 4:
        proto, off = (0x0800 if data[4] >> 4 == 4 else 0x86DD), 4
    if proto not in (0x0800, 0x86DD):
        return
    ip = data[off:]
    if proto == 0x0800:
        if len(ip) < 20:
            return
        ihl = (ip[0] & 0x0F) * 4
        if ihl < 20 or struct.unpack(">H", ip[6:8])[0] & 0x1FFF:
            return
        nh, src, dst, body = ip[9], ip[12:16], ip[16:20], ip[ihl:]
    else:
        if len(ip) < 40:
            return
        nh, src, dst, body = ip[6], ip[8:24], ip[24:40], ip[40:]
        for _ in range(4):
            if nh in (0, 43, 60) and len(body) >= 8:
                nh, body = body[0], body[(body[1] + 1) * 8:]
            else:
                break
    acc["src"].add(_ip(src))
    acc["dst"].add(_ip(dst))
    if nh == 6 and len(body) >= 20:
        _sp, dp = struct.unpack(">HH", body[:4])
        payload = body[(body[12] >> 4) * 4:]
        acc["tcp_ports"].add(dp)
        name = _sni(payload)
        if name:
            acc["sni"].add(name)
    elif nh == 17 and len(body) >= 8:
        sp, dp = struct.unpack(">HH", body[:4])
        acc["udp_ports"].add(dp)
        if 53 in (sp, dp):
            name = _dns_query(body[8:])
            if name:
                acc["dns"].add(name)


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    """Read exactly size bytes in chunks, or return a short buffer at EOF."""
    chunks = bytearray()
    while len(chunks) < size:
        chunk = stream.read(min(1024 * 1024, size - len(chunks)))
        if not chunk:
            break
        chunks.extend(chunk)
    return bytes(chunks)


def _skip_exact(stream: BinaryIO, size: int) -> bool:
    remaining = size
    while remaining:
        chunk = stream.read(min(1024 * 1024, remaining))
        if not chunk:
            return False
        remaining -= len(chunk)
    return True


def _walk_pcap(stream: BinaryIO, endian: str, acc: dict[str, Any]) -> None:
    header = _read_exact(stream, 24)
    if len(header) != 24:
        raise ValueError("truncated PCAP global header")
    link = struct.unpack(endian + "I", header[20:24])[0] & 0x0FFFFFFF
    while True:
        record = _read_exact(stream, 16)
        if not record:
            return
        if len(record) != 16:
            raise ValueError("truncated PCAP packet header")
        incl = struct.unpack(endian + "I", record[8:12])[0]
        prefix_size = min(incl, _FRAME_METADATA_PREFIX_BYTES)
        data = _read_exact(stream, prefix_size)
        if len(data) != prefix_size or not _skip_exact(stream, incl - prefix_size):
            raise ValueError("truncated PCAP packet data")
        acc["packets"] += 1
        if incl > prefix_size:
            acc["frame_metadata_prefix_truncated"] += 1
        _decode(link, data, acc)


def _walk_pcapng(stream: BinaryIO, acc: dict[str, Any]) -> None:
    endian, links = "<", []
    first = _read_exact(stream, 12)
    if len(first) < 12 or first[:4] != b"\x0a\x0d\x0d\x0a":
        raise ValueError("invalid PCAPNG section header")
    bom = first[8:12]
    if bom == b"\x1a\x2b\x3c\x4d":
        endian = ">"
    elif bom != b"\x4d\x3c\x2b\x1a":
        raise ValueError("invalid PCAPNG byte-order magic")
    total_len = struct.unpack(endian + "I", first[4:8])[0]
    if total_len < 28 or total_len % 4:
        raise ValueError("invalid PCAPNG section header length")
    remainder = _read_exact(stream, total_len - 12)
    if len(remainder) != total_len - 12:
        raise ValueError("truncated PCAPNG section header")
    if struct.unpack(endian + "I", remainder[-4:])[0] != total_len:
        raise ValueError("PCAPNG section length trailer mismatch")
    while True:
        header = _read_exact(stream, 8)
        if not header:
            return
        if len(header) != 8:
            raise ValueError("truncated PCAPNG block header")
        btype, blen = struct.unpack(endian + "II", header)
        if blen < 12 or blen % 4:
            raise ValueError("invalid PCAPNG block length")
        payload_len = blen - 12
        if btype == 1:
            payload_prefix = _read_exact(stream, min(payload_len, 8))
            if len(payload_prefix) != min(payload_len, 8):
                raise ValueError("truncated PCAPNG interface block")
            if not _skip_exact(stream, payload_len - len(payload_prefix)):
                raise ValueError("truncated PCAPNG interface block")
            trailer = _read_exact(stream, 4)
            if len(trailer) != 4 or struct.unpack(endian + "I", trailer)[0] != blen:
                raise ValueError("PCAPNG block length trailer mismatch")
            if len(payload_prefix) >= 8:
                links.append(struct.unpack(endian + "H", payload_prefix[:2])[0])
            continue
        if btype == 6:
            fixed = _read_exact(stream, 20)
            if len(fixed) != 20:
                raise ValueError("truncated PCAPNG enhanced packet header")
            iface, _hi, _lo, cap, _orig = struct.unpack(endian + "IIIII", fixed)
            if iface >= len(links) or cap > payload_len - 20:
                raise ValueError("invalid PCAPNG enhanced packet block")
            prefix_size = min(cap, _FRAME_METADATA_PREFIX_BYTES)
            packet = _read_exact(stream, prefix_size)
            if len(packet) != prefix_size or not _skip_exact(stream, cap - prefix_size):
                raise ValueError("truncated PCAPNG packet data")
            remaining_payload = payload_len - 20 - cap
            if not _skip_exact(stream, remaining_payload):
                raise ValueError("truncated PCAPNG packet options")
            trailer = _read_exact(stream, 4)
            if len(trailer) != 4 or struct.unpack(endian + "I", trailer)[0] != blen:
                raise ValueError("PCAPNG block length trailer mismatch")
            acc["packets"] += 1
            if cap > prefix_size:
                acc["frame_metadata_prefix_truncated"] += 1
            _decode(links[iface], packet, acc)
            continue
        if btype == 3:
            fixed = _read_exact(stream, 4)
            if len(fixed) != 4:
                raise ValueError("truncated PCAPNG simple packet header")
            cap = payload_len - 4
            prefix_size = min(cap, _FRAME_METADATA_PREFIX_BYTES)
            packet = _read_exact(stream, prefix_size)
            if len(packet) != prefix_size or not _skip_exact(stream, cap - prefix_size):
                raise ValueError("truncated PCAPNG simple packet data")
            trailer = _read_exact(stream, 4)
            if len(trailer) != 4 or struct.unpack(endian + "I", trailer)[0] != blen:
                raise ValueError("PCAPNG block length trailer mismatch")
            if links:
                acc["packets"] += 1
                if cap > prefix_size:
                    acc["frame_metadata_prefix_truncated"] += 1
                _decode(links[0], packet, acc)
            continue
        if not _skip_exact(stream, payload_len):
            raise ValueError("truncated PCAPNG block")
        trailer = _read_exact(stream, 4)
        if len(trailer) != 4 or struct.unpack(endian + "I", trailer)[0] != blen:
            raise ValueError("PCAPNG block length trailer mismatch")


def summarize_pcap(path: str | Path) -> dict[str, Any] | None:
    """Stream a complete PCAP/PCAPNG file and return metadata-only evidence."""
    p = Path(str(path))
    try:
        if p.is_symlink() or not p.is_file():
            return None
        with p.open("rb") as stream:
            magic = _read_exact(stream, 4)
            stream.seek(0)
            acc: dict[str, Any] = {"packets": 0, "frame_metadata_prefix_truncated": 0,
                                   "src": set(), "dst": set(), "tcp_ports": set(),
                                   "udp_ports": set(), "dns": set(), "sni": set()}
            if magic == b"\x0a\x0d\x0d\x0a":
                _walk_pcapng(stream, acc)
            elif magic in _PCAP_MAGIC:
                _walk_pcap(stream, _PCAP_MAGIC[magic], acc)
            else:
                return None
    except (OSError, struct.error, ValueError, IndexError):
        return None
    if not acc["packets"]:
        return None
    return {"packets": acc["packets"], "source_ips": sorted(acc["src"]),
            "destination_ips": sorted(acc["dst"]),
            "tcp_destination_ports": sorted(acc["tcp_ports"]),
            "udp_destination_ports": sorted(acc["udp_ports"]),
            "dns_queries": sorted(acc["dns"]), "tls_server_names": sorted(acc["sni"]),
            "reader": "builtin_pcap_reader",
            "frame_metadata_prefix_truncated": acc["frame_metadata_prefix_truncated"]}
