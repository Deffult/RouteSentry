"""The real-data path is tested offline, on archives this test builds itself."""
from __future__ import annotations

import bz2
import struct

import pytest

from app.detector import detect
from app.realdata import baseline as baseline_mod
from app.realdata import observe
from app.realdata.asrel import CUSTOMER, PEER, PROVIDER, RelIndex
from app.realdata.mrt import records

MRT = struct.Struct(">IHHI")


def _attr(code: int, value: bytes) -> bytes:
    return bytes([0x40, code, len(value)]) + value


def _as_path(*asns: int, four_byte: bool = False) -> bytes:
    width = 4 if four_byte else 2
    body = bytes([2, len(asns)]) + b"".join(a.to_bytes(width, "big") for a in asns)
    return _attr(2, body)


def _prefix_bytes(prefix: str) -> tuple[int, bytes]:
    addr, bits = prefix.split("/")
    octets = bytes(int(part) for part in addr.split("."))
    bits = int(bits)
    return bits, octets[: (bits + 7) // 8]


def _bgp4mp_update(ts: int, peer_as: int, prefix: str, path: tuple[int, ...],
                   withdrawn: bool = False) -> bytes:
    bits, octets = _prefix_bytes(prefix)
    nlri = b"" if withdrawn else bytes([bits]) + octets
    withdrawn_routes = bytes([bits]) + octets if withdrawn else b""
    attrs = b"" if withdrawn else _as_path(*path, four_byte=True)
    message = (b"\xff" * 16 + struct.pack(">H", 19 + 2 + len(withdrawn_routes) + 2 + len(attrs) + len(nlri))
               + b"\x02" + struct.pack(">H", len(withdrawn_routes)) + withdrawn_routes
               + struct.pack(">H", len(attrs)) + attrs + nlri)
    body = (peer_as.to_bytes(4, "big") + peer_as.to_bytes(4, "big") + b"\x00\x00"
            + b"\x00\x01" + bytes([192, 0, 2, 1]) + bytes([192, 0, 2, 2]) + message)
    return MRT.pack(ts, 16, 4, len(body)) + body


def _td_v1(ts: int, peer_as: int, prefix: str, path: tuple[int, ...]) -> bytes:
    bits, octets = _prefix_bytes(prefix)
    attrs = _as_path(*path)
    body = (b"\x00\x00" + b"\x00\x01" + octets.ljust(4, b"\x00") + bytes([bits, 1])
            + (0).to_bytes(4, "big") + bytes([192, 0, 2, 9]) + peer_as.to_bytes(2, "big")
            + struct.pack(">H", len(attrs)) + attrs)
    return MRT.pack(ts, 12, 1, len(body)) + body


def _td_v2(ts: int, entries: list[tuple[int, str, tuple[int, ...]]]) -> bytes:
    """A peer table plus one RIB entry group."""
    peers = [(a, p) for a, _, p in entries]
    table = b"".join(b"\x02" + bytes([0, 0, 0, 1]) + bytes([192, 0, 2, 1])
                     + asn.to_bytes(4, "big") for asn, _ in peers)
    head = b"\x00\x00\x00\x00" + b"\x00\x00" + struct.pack(">H", len(peers)) + table
    out = MRT.pack(ts, 13, 1, len(head)) + head
    bits, octets = _prefix_bytes(entries[0][1])
    body = (b"\x00\x00\x00\x01" + bytes([bits]) + octets + struct.pack(">H", len(entries)))
    for index, (_, _, path) in enumerate(entries):
        attrs = _as_path(*path, four_byte=True)
        body += struct.pack(">H", index) + (0).to_bytes(4, "big") + struct.pack(">H", len(attrs)) + attrs
    return out + MRT.pack(ts, 13, 2, len(body)) + body


def _write(tmp_path, name: str, *chunks: bytes) -> str:
    path = tmp_path / name
    with bz2.open(path, "wb") as fh:
        for chunk in chunks:
            fh.write(chunk)
    return str(path)


def test_reads_every_archive_dialect(tmp_path):
    path = _write(tmp_path, "mixed.bz2",
                  _td_v1(1000, 65001, "192.0.2.0/24", (65001, 65010)),
                  _td_v2(1001, [(65002, "198.51.100.0/24", (65002, 65011))]),
                  _bgp4mp_update(1002, 65003, "203.0.113.0/24", (65003, 65004, 65012)))
    got = list(records(path))
    assert [(r.peer_as, r.prefix, r.path) for r in got] == [
        (65001, "192.0.2.0/24", (65001, 65010)),
        (65002, "198.51.100.0/24", (65002, 65011)),
        (65003, "203.0.113.0/24", (65003, 65004, 65012)),
    ]
    assert [r.ts for r in got] == [1000, 1001, 1002]


def test_withdrawal_has_no_path(tmp_path):
    path = _write(tmp_path, "w.bz2", _bgp4mp_update(5, 65003, "203.0.113.0/24", (), withdrawn=True))
    (record,) = list(records(path))
    assert record.withdrawn and record.path == ()


def test_malformed_record_is_skipped_not_fatal(tmp_path):
    broken = MRT.pack(6, 16, 4, 4) + b"\x00\x01\x02\x03"  # far too short for a BGP4MP header
    path = _write(tmp_path, "broken.bz2", broken,
                  _td_v1(7, 65001, "192.0.2.0/24", (65001,)))
    assert [r.prefix for r in records(path)] == ["192.0.2.0/24"]


def test_baseline_cover_finds_the_most_specific_covering_prefix():
    base = baseline_mod.Baseline({"192.0.2.0/24": {65001}, "192.0.0.0/16": {65001}})
    import ipaddress
    assert base.cover(ipaddress.ip_network("192.0.2.128/25")) == "192.0.2.0/24"
    assert base.cover(ipaddress.ip_network("192.0.99.0/24")) == "192.0.0.0/16"
    assert base.cover(ipaddress.ip_network("198.51.100.0/24")) is None


def test_relationships_read_both_caida_layouts(tmp_path):
    old = tmp_path / "old.txt"
    old.write_text("# comment\n65001|65002|-1\n65003|65004|0\n")
    new = tmp_path / "new.txt"
    new.write_text("# source:topology|BGP|20190601|ripe|rrc00\n65001|65002|-1|bgp\n65003|65004|0|bgp\n")
    for path in (old, new):
        rel = RelIndex.load(str(path))
        assert rel.relation(65001, 65002) == CUSTOMER
        assert rel.relation(65002, 65001) == PROVIDER
        assert rel.relation(65003, 65004) == PEER
        assert rel.relation(65001, 65004) is None
        assert rel.known(65001) and not rel.known(65999)


def test_detects_a_hijack_in_a_synthetic_archive(tmp_path):
    """End to end: build an archive where 65002 hijacks 65001's prefix."""
    rib = _write(tmp_path, "rib.bz2", _td_v1(100, 65001, "192.0.2.0/24", (65001,)))
    updates = _write(
        tmp_path, "updates.bz2",
        _bgp4mp_update(200, 65003, "192.0.2.0/24", (65003, 65002)),
        _bgp4mp_update(200, 65004, "192.0.2.0/24", (65004, 65003, 65002)),
    )
    base = baseline_mod.from_rib([rib])
    rel = RelIndex({RelIndex.key(65003, 65004): PEER, RelIndex.key(65004, 65003): PEER,
                    RelIndex.key(65003, 65002): CUSTOMER, RelIndex.key(65002, 65003): PROVIDER})

    class World:
        asns = (65003, 65004)
        roas: tuple = ()

        def relationships(self):
            return rel

    found = detect(observe.events([updates], 0, 10_000), World(), base, population=2)
    assert found, "the hijack must raise an incident"
    top = found[0]
    assert top["suspect_asn"] == 65002
    assert top["kind"] in ("origin_hijack", "subprefix_hijack", "forged_origin_hijack")
    assert top["prefixes"] == ["192.0.2.0/24"]


@pytest.mark.parametrize("prefix", ["192.0.2.0/24", "2001:db8::/32"])
def test_observe_collapses_prepends(prefix):
    path = (65001, 65002, 65002, 65002, 65003)
    assert observe.collapse(path) == (65001, 65002, 65003)


def test_extended_timestamp_records_are_read(tmp_path):
    """BGP4MP_ET (type 17) is a BGP4MP record plus a microsecond field."""
    record = _bgp4mp_update(1003, 65005, "203.0.113.0/24", (65005, 65012))
    extended = MRT.pack(1003, 17, 4, len(record) - 12 + 4) + b"\x00\x00\x00\x00" + record[12:]
    path = _write(tmp_path, "et.bz2", extended)
    (got,) = list(records(path))
    assert (got.ts, got.peer_as, got.prefix, got.path) == (1003, 65005, "203.0.113.0/24", (65005, 65012))
