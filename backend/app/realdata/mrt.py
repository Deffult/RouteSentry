"""Minimal MRT reader (RFC 6396) for RouteViews archives.

The back-test has to read real BGP history, so this module reads the three MRT
shapes the archives actually use: TABLE_DUMP (v1, the 2008 dumps), TABLE_DUMP_V2
(modern RIBs) and BGP4MP updates. It is pure standard library and deliberately
small.

It is also cross-checked against an independent implementation (`mrtparse`) by
`tests/test_mrt.py`, so a parsing bug cannot silently decide the back-test.
"""
from __future__ import annotations

import bz2
import gzip
import ipaddress
import struct
from collections.abc import Iterator
from typing import NamedTuple

MRT_HEADER = struct.Struct(">IHHI")
AS_TRANS = 23456
AS_SET = 1
AS_SEQUENCE = 2
ATTR_AS_PATH = 2
ATTR_AS4_PATH = 17

TABLE_DUMP = 12
TABLE_DUMP_V2 = 13
BGP4MP = 16
BGP4MP_ET = 17
MESSAGE_SUBTYPES = (1, 4, 6, 7)


class Record(NamedTuple):
    """One announcement as seen by one collector peer."""

    ts: int
    peer_as: int
    peer_ip: str
    prefix: str
    path: tuple[int, ...]
    withdrawn: bool = False

    @property
    def origin(self) -> int | None:
        return self.path[-1] if self.path else None


def _open(path: str):
    if path.endswith(".bz2"):
        return bz2.open(path, "rb")
    if path.endswith(".gz"):
        return gzip.open(path, "rb")
    return open(path, "rb")


def _prefix(data: bytes, bits: int, version: int = 4) -> str:
    width = 4 if version == 4 else 16
    if bits > width * 8 or len(data) < (bits + 7) // 8:
        raise ValueError(f"bad prefix length /{bits} in a {len(data)}-byte field")
    raw = data[: (bits + 7) // 8] + b"\x00" * (width - (bits + 7) // 8)
    if version == 4:
        return f"{raw[0]}.{raw[1]}.{raw[2]}.{raw[3]}/{bits}"
    return f"{ipaddress.IPv6Address(raw)}/{bits}"


def _as_path(value: bytes, four_byte: bool) -> tuple[int, ...]:
    """Decode an AS_PATH attribute, keeping prepends. AS_SET segments are dropped."""
    out: list[int] = []
    i, size = 0, 4 if four_byte else 2
    while i + 2 <= len(value):
        kind, count = value[i], value[i + 1]
        i += 2
        for _ in range(count):
            if i + size > len(value):
                return tuple(out)
            asn = int.from_bytes(value[i : i + size], "big")
            i += size
            if kind == AS_SET:
                return tuple(out)  # a set has no single origin; skip the route
            out.append(asn)
    return tuple(out)


def _attributes(blob: bytes, four_byte: bool) -> tuple[int, ...]:
    """Return the AS path from a path-attribute block, honouring AS4_PATH."""
    path: tuple[int, ...] = ()
    path4: tuple[int, ...] | None = None
    i = 0
    while i + 3 <= len(blob):
        flags, code = blob[i], blob[i + 1]
        i += 2
        if flags & 0x10:
            if i + 2 > len(blob):
                break
            length = int.from_bytes(blob[i : i + 2], "big")
            i += 2
        else:
            length = blob[i]
            i += 1
        value = blob[i : i + length]
        i += length
        if code == ATTR_AS_PATH:
            path = _as_path(value, four_byte)
        elif code == ATTR_AS4_PATH:
            path4 = _as_path(value, True)
    # RFC 6793 section 4.2.3: AS4_PATH only matters where AS_PATH says AS_TRANS.
    if path4:
        if AS_TRANS in path and len(path4) <= len(path):
            return path[: len(path) - len(path4)] + path4
        if len(path4) > len(path):
            return path4
    return path


def _bgp_message(body: bytes, four_byte: bool, peer_as: int, peer_ip: str, ts: int) -> Iterator[Record]:
    if len(body) < 19 or body[18] != 2:  # only UPDATE carries reachability
        return
    version = 6 if len(peer_ip) > 15 else 4
    i = 19
    withdrawn_len = int.from_bytes(body[i : i + 2], "big")
    i += 2
    withdrawn: list[str] = []
    end = i + withdrawn_len
    while i < end:
        bits = body[i]
        i += 1
        n = (bits + 7) // 8
        withdrawn.append(_prefix(body[i : i + n], bits, version))
        i += n
    i = end
    if i + 2 > len(body):
        return
    attr_len = int.from_bytes(body[i : i + 2], "big")
    i += 2
    path = _attributes(body[i : i + attr_len], four_byte)
    i += attr_len
    for prefix in withdrawn:
        yield Record(ts, peer_as, peer_ip, prefix, (), True)
    while i < len(body):
        bits = body[i]
        i += 1
        n = (bits + 7) // 8
        yield Record(ts, peer_as, peer_ip, _prefix(body[i : i + n], bits, version), path)
        i += n


def _peer_table(body: bytes, peers: list[tuple[int, str]]) -> None:
    peers.clear()
    view_len = int.from_bytes(body[4:6], "big")
    i = 6 + view_len
    count = int.from_bytes(body[i : i + 2], "big")
    i += 2
    for _ in range(count):
        ptype = body[i]
        i += 1 + 4  # peer type, BGP id
        width = 16 if ptype & 0x01 else 4
        ip = body[i : i + width]
        i += width
        as_size = 4 if ptype & 0x02 else 2
        peer_as = int.from_bytes(body[i : i + as_size], "big")
        i += as_size
        peers.append((peer_as, str(ipaddress.ip_address(ip))))


def _one(ts: int, mtype: int, subtype: int, body: bytes,
         peers: list[tuple[int, str]]) -> Iterator[Record]:
    """Decode one MRT record; `peers` carries the PEER_INDEX_TABLE between records."""
    if mtype == TABLE_DUMP:
        if len(body) < 22:
            return
        bits = body[8]
        peer_ip = str(ipaddress.IPv4Address(body[14:18]))
        peer_as = int.from_bytes(body[18:20], "big")
        attr_len = int.from_bytes(body[20:22], "big")
        yield Record(ts, peer_as, peer_ip, _prefix(body[4:8], bits),
                     _attributes(body[22 : 22 + attr_len], False))
    elif mtype == TABLE_DUMP_V2:
        if subtype == 1:
            _peer_table(body, peers)
        elif subtype in (2, 4):  # RIB_IPV4_UNICAST / RIB_IPV6_UNICAST
            version = 4 if subtype == 2 else 6
            bits = body[4]
            n = (bits + 7) // 8
            prefix = _prefix(body[5 : 5 + n], bits, version)
            i = 5 + n
            count = int.from_bytes(body[i : i + 2], "big")
            i += 2
            for _ in range(count):
                index = int.from_bytes(body[i : i + 2], "big")
                i += 6  # peer index, originated time
                attr_len = int.from_bytes(body[i : i + 2], "big")
                i += 2
                attrs = body[i : i + attr_len]
                i += attr_len
                if index < len(peers):
                    peer_as, peer_ip = peers[index]
                    yield Record(ts, peer_as, peer_ip, prefix, _attributes(attrs, True))
    elif mtype == BGP4MP and subtype in MESSAGE_SUBTYPES:
        four_byte = subtype in (4, 7)
        size = 4 if four_byte else 2
        peer_as = int.from_bytes(body[0:size], "big")
        afi = int.from_bytes(body[2 * size + 2 : 2 * size + 4], "big")
        width = 16 if afi == 2 else 4
        ip_start = 2 * size + 4
        peer_ip = str(ipaddress.ip_address(body[ip_start : ip_start + width]))
        message = body[ip_start + 2 * width :]
        yield from _bgp_message(message, four_byte, peer_as, peer_ip, ts)


def records(path: str) -> Iterator[Record]:
    """Yield every announcement in an MRT file, whatever its dialect.

    Truncated or malformed records are skipped, not fatal: archive files
    occasionally contain a partial write, and a back-test must not stop on one.
    """
    peers: list[tuple[int, str]] = []
    with _open(path) as fh:
        while True:
            header = fh.read(12)
            if len(header) < 12:
                return
            ts, mtype, subtype, length = MRT_HEADER.unpack(header)
            body = fh.read(length)
            if len(body) < length:
                return
            if mtype == BGP4MP_ET:  # same record plus a 4-byte microsecond field
                body = body[4:]
                mtype = BGP4MP
            try:
                yield from _one(ts, mtype, subtype, body, peers)
            except (ValueError, IndexError, struct.error):
                continue
