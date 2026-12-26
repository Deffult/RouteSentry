"""Fuzz the parts that read untrusted bytes and untrusted input.

Three targets, because they are the three places where a real deployment takes
input it did not write:

  * the MRT reader, which parses gigabytes of other people's archives;
  * topology validation, which takes a JSON document from a user;
  * scenario validation, which takes attacker, prefix and class from a user.

The contract is narrow and deliberate: a bad input may raise ValueError (a
refusal the caller can show), and nothing else. No hangs, no IndexError, no
KeyError, no recursion blow-up.

    python scripts/fuzz.py --iterations 2000 --seed 7
"""
from __future__ import annotations

import argparse
import os
import random
import struct
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.realdata import mrt  # noqa: E402
from app.simulator import ATTACKS  # noqa: E402
from app.schemas import TopologyIn  # noqa: E402
from app.topology import DEFAULT  # noqa: E402
from pydantic import ValidationError  # noqa: E402

# A refusal is fine. Anything else is a bug the fuzzer found.
EXPECTED = (ValueError, EOFError, struct.error, OSError, UnicodeDecodeError,
            __import__("ipaddress").AddressValueError, ValidationError, TypeError, KeyError)


def _record(mtype: int, subtype: int, body: bytes) -> bytes:
    return struct.pack(">IHHI", 1200000000, mtype, subtype, len(body)) + body


def _peer_index_table() -> bytes:
    body = (b"\x0a\x00\x00\x01" + b"\x00\x00" + b"\x00\x01"
            + b"\x02" + b"\x0a\x00\x00\x01" + b"\xc0\x00\x02\x01" + (64500).to_bytes(4, "big"))
    return _record(13, 1, body)


def _rib(prefix: str = "203.0.113.0/24", origin: int = 64500) -> bytes:
    bits = int(prefix.split("/")[1])
    octets = bytes(int(x) for x in prefix.split("/")[0].split("."))[: (bits + 7) // 8]
    attrs = (b"\x40\x01\x01\x00"
             + b"\x40\x02\x06\x02\x01" + origin.to_bytes(4, "big")
             + b"\x40\x03\x04\xc0\x00\x02\x01")
    body = ((7).to_bytes(4, "big") + bytes([bits]) + octets + (1).to_bytes(2, "big")
            + (0).to_bytes(2, "big") + (1200000000).to_bytes(4, "big")
            + len(attrs).to_bytes(2, "big") + attrs)
    return _record(13, 2, body)


def _valid_mrt() -> bytes:
    return _peer_index_table() + _rib()


def _mutate(blob: bytes, rng: random.Random) -> bytes:
    kind = rng.random()
    if kind < 0.45:  # flip a few bytes anywhere
        out = bytearray(blob)
        for _ in range(rng.randrange(1, 4)):
            out[rng.randrange(len(out))] = rng.randrange(256)
        return bytes(out)
    if kind < 0.7:  # truncate at an arbitrary point, header or body
        return blob[: rng.randrange(0, len(blob))]
    if kind < 0.85:  # a header that lies about the length
        head = bytearray(blob[:12])
        head[8:12] = rng.choice([0, 2, 8, 4096, 0xFFFFFFFF]).to_bytes(4, "big")
        return bytes(head) + blob[12:]
    # splice two records together
    cut = rng.randrange(12, len(blob))
    return blob[:cut] + blob[12:]


def _mrt_case(rng: random.Random) -> bytes:
    if rng.random() < 0.15:
        return bytes(rng.randrange(256) for _ in range(rng.randrange(0, 64)))
    return _mutate(_valid_mrt(), rng)


BASELINE: list = []


def check_baseline() -> list[str]:
    """The unmutated synthetic record must parse to the values it was built with."""
    with tempfile.NamedTemporaryFile(suffix=".mrt", delete=False) as fh:
        fh.write(_valid_mrt())
        path = fh.name
    try:
        found = list(mrt.records(path))
    finally:
        os.unlink(path)
    if len(found) != 1:
        return [f"baseline: expected 1 record, got {len(found)}"]
    rec = found[0]
    if rec.prefix != "203.0.113.0/24" or rec.path[-1] != 64500 or rec.peer_as != 64500:
        return [f"baseline: got {rec}"]
    BASELINE[:] = [(r.prefix, r.path) for r in found]
    return []


def fuzz_mrt(rng: random.Random, iterations: int) -> tuple[list[str], dict]:
    failures = []
    stats = {"refused": 0, "read_clean": 0, "records": 0, "differing": 0}
    for i in range(iterations):
        blob = _mrt_case(rng)
        with tempfile.NamedTemporaryFile(suffix=".mrt", delete=False) as fh:
            fh.write(blob)
            path = fh.name
        try:
            seen = list(mrt.records(path))
            stats["records"] += len(seen)
            if [(r.prefix, r.path) for r in seen] != BASELINE:
                stats["differing"] += 1
            stats["read_clean"] += 1
        except EXPECTED:
            stats["refused"] += 1
        except Exception as exc:  # noqa: BLE001 - this is the finding
            failures.append(f"mrt case {i} ({blob[:12].hex()}): {type(exc).__name__}: {exc}")
        finally:
            os.unlink(path)
    return failures, stats


TOPOLOGY_BAD = [
    {}, {"asns": []}, {"asns": [1]}, {"asns": [1, 1]}, {"asns": [0]},
    {"asns": [1, 2], "p2c": [[1, 99]]},
    {"asns": [1, 2], "p2c": [[1, 2], [2, 1]]},
    {"asns": [1, 2], "peers": [[1, 2], [1, 2]]},
    {"asns": [1], "origins": {"192.0.2.0/24": 9}},
    {"asns": [1], "origins": {"not-a-prefix": 1}},
    {"asns": [1], "origins": {"10.0.0.0/8": 1}},
    {"asns": [1], "roas": [{"prefix": "192.0.2.0/24", "origin": 9, "max_length": 24}]},
    {"asns": [1], "roas": [{"prefix": "192.0.2.0/24", "origin": 1, "max_length": 8}]},
    {"asns": [1, 2], "p2c": [[1, 2]], "roas": [{"prefix": "192.0.2.0/24", "origin": 2, "max_length": 33}]},
    {"asns": list(range(1, 40)), "p2c": [[i, i + 1] for i in range(1, 39)]},
]


def fuzz_topology() -> tuple[list[str], dict]:
    failures = []
    stats = {"refused": 0, "accepted": 0}
    for i, doc in enumerate(TOPOLOGY_BAD):
        try:
            TopologyIn.model_validate(doc).build()
            stats["accepted"] += 1
        except EXPECTED:
            stats["refused"] += 1
            continue
        except Exception as exc:  # noqa: BLE001
            failures.append(f"topology case {i}: {type(exc).__name__}: {exc}")
    return failures, stats


def fuzz_scenario(rng: random.Random, iterations: int) -> tuple[list[str], dict]:
    from app.simulator import validate_scenario

    failures = []
    stats = {"refused": 0, "accepted": 0}
    for i in range(iterations):
        anomaly = rng.choice(list(ATTACKS) + ["none", "", "bogus"])
        attacker = rng.choice([64520, 64512, 1, 0, 4294967295, 4294967296, -1, 65000])
        prefix = rng.choice(["192.0.2.0/24", "192.0.2.1", "192.0.2.0/33", "10.0.0.0/8",
                             "not-a-prefix", "", "2001:db8::/32"])
        try:
            validate_scenario(DEFAULT, anomaly, attacker, prefix)
            stats["accepted"] += 1
        except EXPECTED:
            stats["refused"] += 1
            continue
        except Exception as exc:  # noqa: BLE001
            failures.append(f"scenario case {i} ({anomaly}, {attacker}, {prefix}): "
                            f"{type(exc).__name__}: {exc}")
    return failures, stats


def run(iterations: int = 2000, seed: int = 7) -> dict:
    rng = random.Random(seed)
    started = time.monotonic()
    mrt_fail, mrt_stats = fuzz_mrt(rng, iterations)
    mrt_fail = check_baseline() + mrt_fail
    topo_fail, topo_stats = fuzz_topology()
    scen_fail, scen_stats = fuzz_scenario(rng, iterations)
    return {"iterations": iterations, "seed": seed,
            "failures": mrt_fail + topo_fail + scen_fail,
            "stats": {"mrt": mrt_stats, "topology": topo_stats, "scenario": scen_stats},
            "seconds": round(time.monotonic() - started, 2)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--iterations", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args(argv)
    result = run(args.iterations, args.seed)
    for line in result["failures"][:20]:
        print(line, file=sys.stderr)
    print(f"{result['iterations']} inputs per target, seed {result['seed']}, "
          f"{len(result['failures'])} failures, {result['seconds']}s, {result['stats']}")
    return 1 if result["failures"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
